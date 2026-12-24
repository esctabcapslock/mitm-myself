//! The origin's side: one HTTP/2 session, or HTTP/1.1 connections, reopened when needed.
use super::{body::Outgoing, Local, HANDSHAKE_TIMEOUT, MAX_HEAD};
use crate::tls::{AsyncTls, TlsStream};
use http::{header, HeaderMap, HeaderValue, Method, Request, Response, Uri, Version};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    cell::RefCell,
    ffi::CString,
    io,
    net::{SocketAddr, TcpStream},
};

type H2Sender = hyper::client::conn::http2::SendRequest<Outgoing>;

/// The origin connection: one multiplexed HTTP/2 session, or HTTP/1.1 connections.
pub(super) enum Upstream {
    H2 {
        /// Locked while redialing, so waiting streams share the new session.
        sender: tokio::sync::Mutex<H2Sender>,
        dial: Dial,
    },
    H1 {
        idle: RefCell<Vec<hyper::client::conn::http1::SendRequest<Outgoing>>>,
        dial: Dial,
    },
}

/// What a further connection to the origin needs, ECH included.
#[derive(Clone)]
pub(super) struct Dial {
    pub(super) peer: SocketAddr,
    pub(super) name: String,
    pub(super) bundle: CString,
    pub(super) ech: Option<Vec<u8>>,
}

impl Dial {
    /// Opens another connection. The handshake blocks, so it runs off the relay thread.
    async fn connect(&self, h2: bool) -> io::Result<TlsStream> {
        let dial = self.clone();
        tokio::task::spawn_blocking(move || {
            let socket = TcpStream::connect_timeout(&dial.peer, HANDSHAKE_TIMEOUT)?;
            socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
            socket.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
            TlsStream::connect_origin(
                socket,
                &dial.name,
                Some(&dial.bundle),
                h2,
                dial.ech.as_deref(),
            )
            .map(|(session, _)| session)
        })
        .await
        .map_err(io::Error::other)?
    }
}

impl Upstream {
    pub(super) async fn start(session: TlsStream, h2: bool, dial: Dial) -> io::Result<Self> {
        let session = session.into_async()?;
        if h2 {
            return Ok(Self::H2 {
                sender: tokio::sync::Mutex::new(h2_session(session).await?),
                dial,
            });
        }
        let first = h1_session(session).await?;
        Ok(Self::H1 {
            idle: RefCell::new(vec![first]),
            dial,
        })
    }

    pub(super) async fn send(
        &self,
        method: Method,
        uri: &Uri,
        authority: &str,
        mut headers: HeaderMap,
        body: Outgoing,
    ) -> io::Result<Response<Incoming>> {
        let target = uri.path_and_query().map_or("/", |path| path.as_str());
        match self {
            Self::H2 { sender, dial } => {
                // Only "te: trailers" is allowed over HTTP/2; gRPC needs it.
                if headers
                    .get(header::TE)
                    .is_some_and(|value| value.as_bytes() != b"trailers")
                {
                    headers.remove(header::TE);
                }
                headers.remove(header::HOST);
                let uri = Uri::builder()
                    .scheme("https")
                    .authority(authority)
                    .path_and_query(target)
                    .build()
                    .map_err(io::Error::other)?;
                let mut request = build(method, uri, Version::HTTP_2, headers, body);
                let mut retried = false;
                loop {
                    let mut session = live(sender, dial).await?;
                    let error = match session.try_send_request(request).await {
                        Ok(response) => return Ok(response),
                        Err(error) => error,
                    };
                    // The session can close before the request leaves; only an unsent one is
                    // handed back, so nothing is sent twice.
                    let mut error = error;
                    match error.take_message() {
                        Some(unsent) if !retried => request = unsent,
                        _ => return Err(io::Error::other(error.into_error())),
                    }
                    retried = true;
                }
            }
            Self::H1 { idle, dial } => {
                headers.remove(header::TE);
                // HTTP/2 may split cookies across fields; HTTP/1.1 needs them as one.
                let cookies: Vec<_> = headers
                    .get_all(header::COOKIE)
                    .iter()
                    .map(HeaderValue::as_bytes)
                    .collect();
                if cookies.len() > 1 {
                    let cookies = HeaderValue::from_bytes(&cookies.join(&b"; "[..]))
                        .map_err(io::Error::other)?;
                    headers.insert(header::COOKIE, cookies);
                }
                headers.insert(
                    header::HOST,
                    HeaderValue::from_str(authority).map_err(io::Error::other)?,
                );
                let uri = Uri::try_from(target).map_err(io::Error::other)?;
                let request = build(method, uri, Version::HTTP_11, headers, body);
                let ready = {
                    let mut idle = idle.borrow_mut();
                    idle.retain(|sender| !sender.is_closed());
                    idle.iter()
                        .position(hyper::client::conn::http1::SendRequest::is_ready)
                        .map(|index| idle.swap_remove(index))
                };
                let mut sender = match ready {
                    Some(sender) => sender,
                    None => {
                        let session =
                            tokio::time::timeout(HANDSHAKE_TIMEOUT, dial.connect(false)).await??;
                        h1_session(session.into_async()?).await?
                    }
                };
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(io::Error::other)?;
                // Reused once the response is read, if the origin keeps it open.
                idle.borrow_mut().push(sender);
                Ok(response)
            }
        }
    }
}

/// The origin's HTTP/2 session, replaced by a new one if the origin closed it.
async fn live(sender: &tokio::sync::Mutex<H2Sender>, dial: &Dial) -> io::Result<H2Sender> {
    let mut sender = sender.lock().await;
    if sender.ready().await.is_err() {
        let session = tokio::time::timeout(HANDSHAKE_TIMEOUT, dial.connect(true)).await??;
        if !session.h2() {
            return Err(io::Error::other("the server no longer offers HTTP/2"));
        }
        *sender = h2_session(session.into_async()?).await?;
    }
    Ok(sender.clone())
}

async fn h2_session(tls: AsyncTls) -> io::Result<H2Sender> {
    let (sender, connection) = hyper::client::conn::http2::Builder::new(Local)
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEAD)
        .handshake(TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    tokio::task::spawn_local(connection);
    Ok(sender)
}

async fn h1_session(
    tls: AsyncTls,
) -> io::Result<hyper::client::conn::http1::SendRequest<Outgoing>> {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    tokio::task::spawn_local(connection);
    Ok(sender)
}

fn build(
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    body: Outgoing,
) -> Request<Outgoing> {
    let mut request = Request::new(body);
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.version_mut() = version;
    *request.headers_mut() = headers;
    request
}
