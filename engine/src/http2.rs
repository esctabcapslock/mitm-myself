//! HTTP/2 from the app, inspected stream by stream and relayed to the origin over HTTP/2 or
//! HTTP/1.1, whichever the origin negotiates.
use crate::{
    https::Transfer,
    request::{decode_body, Budget, MAX_BODY},
};
use bytes::Bytes;
use http::{
    header::{self, HeaderName},
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    cell::{Cell, RefCell},
    ffi::{CStr, CString},
    future::Future,
    io,
    net::{SocketAddr, TcpStream},
    pin::{pin, Pin},
    rc::Rc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};

/// Request line and headers, as for HTTP/1.1.
const MAX_HEAD: u32 = 65_536;
const MAX_STREAMS: u32 = 100;
/// How long a request body of unknown length may pause before it is streamed. The app may be
/// waiting for the reply before it sends more, as gRPC calls do.
const BODY_PAUSE: Duration = Duration::from_secs(5);
const GRPC_PAUSE: Duration = Duration::from_millis(250);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Model replies can take minutes to start.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(600);
/// A connection with no open stream for this long is closed, so idle connections the app keeps
/// do not hold relay threads.
const IDLE_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
const IDLE_CHECK: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 5_000 });

/// One stream's request, waiting for the inspector.
struct Job {
    view: Vec<u8>,
    partial: bool,
    reply: oneshot::Sender<io::Result<Option<Vec<u8>>>>,
}

struct Totals {
    sent: Cell<u64>,
    received: Cell<u64>,
    partial: Cell<bool>,
    refused: RefCell<Option<String>>,
    /// Streams being handled or whose response is still being relayed.
    active: Cell<usize>,
    idle_since: Cell<Instant>,
}

impl Default for Totals {
    fn default() -> Self {
        Self {
            sent: Cell::default(),
            received: Cell::default(),
            partial: Cell::default(),
            refused: RefCell::default(),
            active: Cell::default(),
            idle_since: Cell::new(Instant::now()),
        }
    }
}

/// Counts one stream as active until dropped.
struct Active(Rc<Totals>);

impl Active {
    fn new(totals: &Rc<Totals>) -> Self {
        totals.active.set(totals.active.get() + 1);
        Self(totals.clone())
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.set(self.0.active.get() - 1);
        self.0.idle_since.set(Instant::now());
    }
}

/// Relays one HTTP/2 connection whose app session already negotiated h2. `inspect` sees each
/// request as HTTP/1.1-style text and may return a replacement body; an error refuses that
/// stream only.
pub(crate) fn relay(
    downstream: crate::tls::TlsStream,
    origin: TcpStream,
    host: &str,
    port: u16,
    ca_bundle: Option<&CStr>,
    ech: Option<&[u8]>,
    mut inspect: impl FnMut(&[u8], bool) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<Transfer> {
    let bundle = ca_bundle.ok_or_else(|| io::Error::other("No origin trust roots"))?;
    let peer = origin.peer_addr()?;
    let (session, origin_ech) =
        crate::tls::TlsStream::connect_origin(origin, host, Some(bundle), true, ech)
            .map_err(stage("server TLS"))?;
    let tls = session.description().unwrap_or_default();
    let origin_h2 = session.h2();
    let dial = Dial {
        peer,
        name: host.to_owned(),
        bundle: bundle.to_owned(),
        ech: ech.map(<[u8]>::to_vec),
    };
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let downstream = downstream.into_async()?;
        let upstream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            Upstream::start(session, origin_h2, dial),
        )
        .await?
        .map_err(stage("server TLS"))?;

        let (jobs, mut pending) = mpsc::channel::<Job>(1);
        let totals = Rc::new(Totals::default());
        let shared = Rc::new(Shared {
            upstream,
            authority,
            jobs,
            totals: totals.clone(),
        });
        let service = hyper::service::service_fn(move |request| handle(shared.clone(), request));
        let mut builder = hyper::server::conn::http2::Builder::new(Local);
        builder
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_STREAMS)
            .max_header_list_size(MAX_HEAD)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20));
        let mut connection = pin!(builder.serve_connection(TokioIo::new(downstream), service));
        let mut tick = tokio::time::interval(IDLE_CHECK);
        let mut closing = false;
        // The inspector borrows its caller, so it runs here instead of in the stream tasks.
        loop {
            tokio::select! {
                result = &mut connection => {
                    match result {
                        Err(error) if !app_went_away(&error) => {
                            return Err(stage("relaying HTTP/2")(described(&error)));
                        }
                        _ => break,
                    }
                }
                Some(job) = pending.recv() => {
                    let _ = job.reply.send(inspect(&job.view, job.partial));
                }
                _ = tick.tick(), if !closing => {
                    if totals.active.get() == 0 && totals.idle_since.get().elapsed() >= IDLE_TIMEOUT {
                        // Sends GOAWAY; the app opens a new connection for its next request.
                        connection.as_mut().graceful_shutdown();
                        closing = true;
                    }
                }
            }
        }
        let refused = totals.refused.borrow_mut().take();
        Ok(Transfer {
            sent: totals.sent.get(),
            received: totals.received.get(),
            tls: Some(tls),
            partial: totals.partial.get(),
            protocol: "HTTP/2",
            refused,
            host: host.to_owned(),
            ech: crate::tls::Ech::NotOffered,
            origin_ech,
        })
    })
}

/// The app closed or reset its connection, which ends the relay rather than failing it.
fn app_went_away(error: &hyper::Error) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<io::Error>() {
            return matches!(
                io.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
            );
        }
        source = current.source();
    }
    false
}

/// hyper's own message is generic; its source says what went wrong.
fn described(error: &hyper::Error) -> io::Error {
    match std::error::Error::source(error) {
        Some(source) => io::Error::other(format!("{error}: {source}")),
        None => io::Error::other(error.to_string()),
    }
}

fn stage(step: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{step}: {error}"))
}

/// Runs hyper's connection tasks on the current `LocalSet`.
#[derive(Clone, Copy)]
pub(crate) struct Local;

impl<F: Future + 'static> hyper::rt::Executor<F> for Local {
    fn execute(&self, future: F) {
        tokio::task::spawn_local(future);
    }
}

struct Shared {
    upstream: Upstream,
    authority: String,
    jobs: mpsc::Sender<Job>,
    totals: Rc<Totals>,
}

type Reply = Response<Counted>;

fn status(code: StatusCode) -> Reply {
    let mut response = Response::new(Counted {
        inner: None,
        received: None,
        _active: None,
    });
    *response.status_mut() = code;
    response
}

async fn handle(shared: Rc<Shared>, request: Request<Incoming>) -> io::Result<Reply> {
    let active = Active::new(&shared.totals);
    if request.method() == Method::CONNECT {
        return Ok(status(StatusCode::NOT_IMPLEMENTED));
    }
    if request.uri().scheme_str() != Some("https") {
        return Ok(status(StatusCode::BAD_REQUEST));
    }
    // The stream must be for the host the certificate was issued for.
    let matches = |value: &str| {
        // The default port may be spelled out.
        let value = value.strip_suffix(":443").unwrap_or(value);
        value.eq_ignore_ascii_case(&shared.authority)
    };
    let host_header = request
        .headers()
        .get(header::HOST)
        .map(|value| value.to_str().unwrap_or(""));
    if !request
        .uri()
        .authority()
        .is_some_and(|a| matches(a.as_str()))
        || host_header.is_some_and(|value| !matches(value))
    {
        return Ok(status(StatusCode::MISDIRECTED_REQUEST));
    }

    let (parts, body) = request.into_parts();
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    let mut budget = Budget::default();
    let grpc = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"));
    // A body of declared length is sure to end, so it is waited for.
    let pause = match declared {
        Some(_) => None,
        None if grpc => Some(GRPC_PAUSE),
        None => Some(BODY_PAUSE),
    };
    let (buffered, rest) = buffer(body, declared, pause, &mut budget).await?;
    let encoding = joined(&parts.headers, &header::CONTENT_ENCODING);
    let decoded = match (&encoding, rest.is_none()) {
        (Some(Some(encoding)), true) => decode_body(encoding, &buffered),
        _ => None,
    };
    let partial = rest.is_some() || (encoding.is_some() && decoded.is_none());
    shared
        .totals
        .partial
        .set(shared.totals.partial.get() || partial);

    let view = view(&parts, "HTTP/2", decoded.as_deref().unwrap_or(&buffered));
    let (reply, answer) = oneshot::channel();
    shared
        .jobs
        .send(Job {
            view,
            partial,
            reply,
        })
        .await
        .map_err(|_| io::Error::other("inspection stopped"))?;
    let replacement = match answer
        .await
        .map_err(|_| io::Error::other("inspection stopped"))?
    {
        Ok(replacement) => replacement,
        Err(error) => {
            // A refused stream is reset; other streams on the connection go on.
            shared
                .totals
                .refused
                .borrow_mut()
                .get_or_insert_with(|| error.to_string());
            return Err(error);
        }
    };
    // Streamed or undecodable bodies cannot be replaced under their original framing.
    let replacement = replacement.filter(|_| !partial);

    let mut headers = parts.headers;
    strip_hop_by_hop(&mut headers);
    headers.remove(header::CONTENT_LENGTH);
    let body = match replacement {
        Some(body) => {
            headers.remove(header::CONTENT_ENCODING);
            Outgoing::new(Bytes::from(body), None, None, budget, &shared.totals)
        }
        None => {
            let length = rest.as_ref().and(declared);
            Outgoing::new(Bytes::from(buffered), rest, length, budget, &shared.totals)
        }
    };
    let response = tokio::time::timeout(
        RESPONSE_TIMEOUT,
        shared
            .upstream
            .send(parts.method, &parts.uri, &shared.authority, headers, body),
    )
    .await??;
    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    parts.version = Version::HTTP_2;
    Ok(Response::from_parts(
        parts,
        Counted {
            inner: Some(body),
            received: Some(shared.totals.clone()),
            _active: Some(active),
        },
    ))
}

/// All values of a header joined as one list; `Some(None)` if a value is not text.
pub(crate) fn joined(headers: &HeaderMap, name: &HeaderName) -> Option<Option<String>> {
    let values: Vec<_> = headers.get_all(name).iter().collect();
    if values.is_empty() {
        return None;
    }
    Some(
        values
            .iter()
            .map(|value| value.to_str().ok())
            .collect::<Option<Vec<_>>>()
            .map(|values| values.join(", ")),
    )
}

/// Buffers the body for inspection, up to the limit and the shared memory budget.
/// A larger body, or one that stops for `pause`, is returned as its buffered start and the
/// unread rest.
async fn buffer(
    mut body: Incoming,
    declared: Option<u64>,
    pause: Option<Duration>,
    budget: &mut Budget,
) -> io::Result<(Vec<u8>, Option<Incoming>)> {
    use http_body_util::BodyExt;
    if declared.is_some_and(|length| length > MAX_BODY as u64) {
        return Ok((Vec::new(), Some(body)));
    }
    let mut buffered = Vec::new();
    loop {
        let next = match pause {
            Some(pause) => match tokio::time::timeout(pause, body.frame()).await {
                Ok(next) => next,
                Err(_) => return Ok((buffered, Some(body))),
            },
            None => body.frame().await,
        };
        let Some(frame) = next else {
            return Ok((buffered, None));
        };
        let frame = frame.map_err(io::Error::other)?;
        // Request trailers are dropped, as for HTTP/1.1.
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if buffered.len() + data.len() > MAX_BODY || !budget.take(data.len()) {
            buffered.extend_from_slice(&data);
            return Ok((buffered, Some(body)));
        }
        buffered.extend_from_slice(&data);
    }
}

/// The request as HTTP/1.1-style text, so rules and previews read it like any other.
pub(crate) fn view(parts: &http::request::Parts, version: &str, body: &[u8]) -> Vec<u8> {
    let target = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    let mut text = format!("{} {target} {version}\r\n", parts.method).into_bytes();
    if let Some(authority) = parts.uri.authority() {
        text.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
    }
    for (name, value) in &parts.headers {
        if name == header::HOST {
            continue;
        }
        text.extend_from_slice(name.as_str().as_bytes());
        text.extend_from_slice(b": ");
        text.extend_from_slice(value.as_bytes());
        text.extend_from_slice(b"\r\n");
    }
    text.extend_from_slice(b"\r\n");
    text.extend_from_slice(body);
    text
}

/// Removes connection-specific headers, including any the Connection header names.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

type H2Sender = hyper::client::conn::http2::SendRequest<Outgoing>;

/// The origin connection: one multiplexed HTTP/2 session, or HTTP/1.1 connections.
enum Upstream {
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
struct Dial {
    peer: SocketAddr,
    name: String,
    bundle: CString,
    ech: Option<Vec<u8>>,
}

impl Dial {
    /// Opens another connection. The handshake blocks, so it runs off the relay thread.
    async fn connect(&self, h2: bool) -> io::Result<crate::tls::TlsStream> {
        let dial = self.clone();
        tokio::task::spawn_blocking(move || {
            let socket = TcpStream::connect_timeout(&dial.peer, HANDSHAKE_TIMEOUT)?;
            socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
            socket.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
            crate::tls::TlsStream::connect_origin(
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
    async fn start(session: crate::tls::TlsStream, h2: bool, dial: Dial) -> io::Result<Self> {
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

    async fn send(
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

async fn h2_session(tls: crate::tls::AsyncTls) -> io::Result<H2Sender> {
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
    tls: crate::tls::AsyncTls,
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

/// The request body sent to the origin: the buffered start, then any streamed rest.
struct Outgoing {
    start: Option<Bytes>,
    rest: Option<Incoming>,
    length: Option<u64>,
    sent: Rc<Totals>,
    _budget: Budget,
}

impl Outgoing {
    fn new(
        start: Bytes,
        rest: Option<Incoming>,
        length: Option<u64>,
        budget: Budget,
        totals: &Rc<Totals>,
    ) -> Self {
        Self {
            start: (!start.is_empty()).then_some(start),
            rest,
            length,
            sent: totals.clone(),
            _budget: budget,
        }
    }
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if let Some(start) = this.start.take() {
            this.sent
                .sent
                .set(this.sent.sent.get() + start.len() as u64);
            return Poll::Ready(Some(Ok(Frame::data(start))));
        }
        let Some(rest) = &mut this.rest else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(rest).poll_frame(context);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.sent.sent.set(this.sent.sent.get() + data.len() as u64);
                }
            }
            Poll::Ready(None) => this.rest = None,
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.start.is_none() && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let start = self.start.as_ref().map_or(0, |start| start.len() as u64);
        match (&self.rest, self.length) {
            (None, _) => SizeHint::with_exact(start),
            (Some(_), Some(length)) => SizeHint::with_exact(length),
            (Some(_), None) => SizeHint::default(),
        }
    }
}

/// The origin's response body, counted as it is relayed.
struct Counted {
    inner: Option<Incoming>,
    received: Option<Rc<Totals>>,
    /// Keeps the stream active until hyper drops the body.
    _active: Option<Active>,
}

impl Body for Counted {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let Some(inner) = &mut this.inner else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(inner).poll_frame(context);
        if let (Poll::Ready(Some(Ok(frame))), Some(totals)) = (&polled, &this.received) {
            if let Some(data) = frame.data_ref() {
                totals
                    .received
                    .set(totals.received.get() + data.len() as u64);
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        certificate::{generate_root, issue_server, Identity},
        tls::TlsStream as OpenSslStream,
        Engine,
    };
    use http_body_util::{BodyExt, Full};
    use rustls::pki_types::ServerName;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc as channel, Arc,
        },
        thread,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    const H2: &[u8] = b"h2";

    /// What the origin received and what the client got back.
    struct Outcome {
        inspected: Vec<Vec<u8>>,
        forwarded: Vec<u8>,
        replies: Vec<(u16, Bytes)>,
        /// The relay closed the idle connection while the client kept it open.
        closed_when_idle: bool,
    }

    struct Certificates {
        root: Vec<u8>,
        leaf: Identity,
        bundle: CString,
        file: std::path::PathBuf,
    }

    fn certificates() -> Certificates {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let root = generate_root().unwrap();
        let (cert, key) = (root.certificate_der().unwrap(), root.key_der().unwrap());
        let leaf = issue_server("example.org", &cert, &key.0).unwrap();
        let file = std::env::temp_dir().join(format!(
            "relay-h2-test-{}-{}.pem",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&file, crate::https::tests::pem(&cert)).unwrap();
        Certificates {
            root: cert,
            leaf,
            bundle: CString::new(file.to_str().unwrap()).unwrap(),
            file,
        }
    }

    /// An HTTP/1.1 origin that records one request and answers it.
    fn h1_origin(listener: TcpListener, leaf: Identity, seen: channel::Sender<Vec<u8>>) {
        thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut tls = OpenSslStream::accept(socket, &leaf).unwrap();
            let mut request = Vec::new();
            let mut byte = [0; 1];
            let mut end = None;
            while end.is_none_or(|end| request.len() < end) && tls.read(&mut byte).unwrap() > 0 {
                request.push(byte[0]);
                if end.is_none() && request.ends_with(b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map_or(0, |value| value.trim().parse::<usize>().unwrap());
                    end = Some(request.len() + length);
                }
            }
            seen.send(request).unwrap();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            let _ = tls.finish();
        });
    }

    /// An HTTP/2 origin that records each request as text and answers "ok".
    fn h2_origin(listener: TcpListener, leaf: Identity, seen: channel::Sender<Vec<u8>>) {
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let local = tokio::task::LocalSet::new();
            local.block_on(&runtime, async move {
                let (socket, _) = listener.accept().unwrap();
                socket.set_nonblocking(true).unwrap();
                let socket = tokio::net::TcpStream::from_std(socket).unwrap();
                let config = crate::http3::tls_server_config(&leaf, &[H2]).unwrap();
                let tls = TlsAcceptor::from(Arc::new(config))
                    .accept(socket)
                    .await
                    .unwrap();
                let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await?.to_bytes();
                        seen.send(view(&parts, "HTTP/2", &body)).unwrap();
                        Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(Local)
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        });
    }

    /// Sends `requests` as one HTTP/2 client through the relay to an origin of the given kind.
    fn exchange(
        h2_upstream: bool,
        replacements: &str,
        requests: Vec<Request<Full<Bytes>>>,
    ) -> Outcome {
        let certificates = certificates();
        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_address = origin_listener.local_addr().unwrap();
        let proxy_address = proxy_listener.local_addr().unwrap();
        let origin_leaf = Identity {
            certificate: certificates.leaf.certificate.clone(),
            key: certificates.leaf.key.clone(),
        };
        let (seen, forwarded) = channel::channel();
        if h2_upstream {
            h2_origin(origin_listener, origin_leaf, seen);
        } else {
            h1_origin(origin_listener, origin_leaf, seen);
        }

        let mut engine = Engine::default();
        assert!(engine.set_replacements(replacements));
        let bundle = certificates.bundle.clone();
        let leaf = Identity {
            certificate: certificates.leaf.certificate.clone(),
            key: certificates.leaf.key.clone(),
        };
        let proxy = thread::spawn(move || {
            let (client, _) = proxy_listener.accept().unwrap();
            let origin = TcpStream::connect(origin_address).unwrap();
            let mut inspected = Vec::new();
            let mut issue = |_: &str| {
                Ok(Identity {
                    certificate: leaf.certificate.clone(),
                    key: leaf.key.clone(),
                })
            };
            let result = crate::https::relay(
                client,
                origin,
                "example.org",
                443,
                crate::https::Server {
                    ech: None,
                    issue: &mut issue,
                    origin_ech: &|_, _| None,
                },
                Some(&bundle),
                |request, _| {
                    inspected.push(request.to_vec());
                    let body =
                        &request[request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
                    engine
                        .replace(body)
                        .map_err(|_| io::Error::other("too large"))
                },
            );
            (inspected, result.map(|transfer| transfer.protocol))
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificates.root.clone().into()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        let replies = local.block_on(&runtime, async move {
            let socket = tokio::net::TcpStream::connect(proxy_address).await.unwrap();
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![H2.to_vec()];
            let tls = TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from("example.org").unwrap(), socket)
                .await
                .unwrap();
            let (mut sender, connection) = hyper::client::conn::http2::Builder::new(Local)
                .handshake(TokioIo::new(tls))
                .await
                .unwrap();
            let driver = tokio::task::spawn_local(connection);
            let mut replies = Vec::new();
            for request in requests {
                let response = sender.send_request(request).await.unwrap();
                let status = response.status().as_u16();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                replies.push((status, body));
            }
            let closed = tokio::time::timeout(Duration::from_secs(5), driver)
                .await
                .is_ok();
            (replies, closed)
        });
        let (replies, closed_when_idle) = replies;
        // Closes the client connection, so the relay sees the end.
        drop(local);
        drop(runtime);
        let (inspected, protocol) = proxy.join().unwrap();
        assert_eq!(protocol.unwrap(), "HTTP/2");
        let _ = std::fs::remove_file(certificates.file);
        Outcome {
            inspected,
            forwarded: forwarded
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or_default(),
            replies,
            closed_when_idle,
        }
    }

    fn post(authority: &str, body: &'static str) -> Request<Full<Bytes>> {
        Request::post(format!("https://{authority}/a"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(body.as_bytes())))
            .unwrap()
    }

    #[test]
    fn relays_h2_to_an_http_1_1_origin_with_replacement() {
        let outcome = exchange(
            false,
            "token=[0-9]+ => token=REDACTED!",
            vec![post("example.org", "name=ann&token=12345")],
        );
        assert_eq!(outcome.replies, vec![(200, Bytes::from_static(b"ok"))]);
        assert!(
            outcome.closed_when_idle,
            "idle connections must not hold the relay"
        );
        assert_eq!(outcome.inspected.len(), 1);
        let inspected = String::from_utf8(outcome.inspected[0].clone()).unwrap();
        assert!(inspected.starts_with("POST /a HTTP/2\r\nhost: example.org\r\n"));
        assert!(inspected.ends_with("\r\n\r\nname=ann&token=12345"));
        let forwarded = String::from_utf8(outcome.forwarded).unwrap();
        assert!(forwarded.starts_with("POST /a HTTP/1.1\r\n"), "{forwarded}");
        assert!(forwarded.contains("host: example.org\r\n"), "{forwarded}");
        assert!(forwarded.contains("content-length: 24\r\n"), "{forwarded}");
        assert!(forwarded.ends_with("\r\n\r\nname=ann&token=REDACTED!"));
    }

    #[test]
    fn relays_h2_to_an_h2_origin_and_refuses_other_hosts() {
        let outcome = exchange(
            true,
            "token=[0-9]+ => token=REDACTED!",
            vec![
                post("other.example", "token=1"),
                post("example.org", "name=ann&token=12345"),
            ],
        );
        assert_eq!(
            outcome.replies,
            vec![(421, Bytes::new()), (200, Bytes::from_static(b"ok")),]
        );
        assert_eq!(
            outcome.inspected.len(),
            1,
            "misdirected streams are not inspected"
        );
        let forwarded = String::from_utf8(outcome.forwarded).unwrap();
        assert!(
            forwarded.starts_with("POST /a HTTP/2\r\nhost: example.org\r\n"),
            "{forwarded}"
        );
        assert!(
            forwarded.ends_with("\r\n\r\nname=ann&token=REDACTED!"),
            "{forwarded}"
        );
    }

    #[test]
    fn split_cookies_are_joined_without_changing_their_values() {
        let mut request = post("example.org:443", "a=1");
        for cookie in ["prefs={\"a\":1, \"b\":2}", "id=7"] {
            request
                .headers_mut()
                .append(header::COOKIE, HeaderValue::from_static(cookie));
        }
        // The spelled-out default port names the same host.
        let outcome = exchange(false, "", vec![request]);
        assert_eq!(outcome.replies, vec![(200, Bytes::from_static(b"ok"))]);
        let forwarded = String::from_utf8(outcome.forwarded).unwrap();
        assert!(
            forwarded.contains("cookie: prefs={\"a\":1, \"b\":2}; id=7\r\n"),
            "{forwarded}"
        );
    }

    /// Accepts `connections` HTTP/2 sessions and closes each after one request.
    fn one_request_origin(listener: TcpListener, leaf: Identity, connections: usize) {
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let local = tokio::task::LocalSet::new();
            local.block_on(&runtime, async move {
                let config = Arc::new(crate::http3::tls_server_config(&leaf, &[H2]).unwrap());
                for _ in 0..connections {
                    let (socket, _) = listener.accept().unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let socket = tokio::net::TcpStream::from_std(socket).unwrap();
                    let tls = TlsAcceptor::from(config.clone())
                        .accept(socket)
                        .await
                        .unwrap();
                    let served = Rc::new(tokio::sync::Notify::new());
                    let notify = served.clone();
                    let service = hyper::service::service_fn(move |_: Request<Incoming>| {
                        notify.notify_one();
                        async { Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::new()))) }
                    });
                    let mut connection = pin!(hyper::server::conn::http2::Builder::new(Local)
                        .serve_connection(TokioIo::new(tls), service));
                    tokio::select! {
                        _ = &mut connection => continue,
                        () = served.notified() => {}
                    }
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            });
        });
    }

    #[test]
    fn a_session_the_origin_closed_is_replaced() {
        let certificates = certificates();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        one_request_origin(listener, certificates.leaf, 3);
        let bundle = certificates.bundle;
        let (session, _) = OpenSslStream::connect_origin(
            TcpStream::connect(peer).unwrap(),
            "example.org",
            Some(&bundle),
            true,
            None,
        )
        .unwrap();
        let dial = Dial {
            peer,
            name: "example.org".to_owned(),
            bundle,
            ech: None,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let upstream = Upstream::start(session, true, dial).await.unwrap();
            let totals = Rc::new(Totals::default());
            // The second request follows at once, so it can meet the session while it closes.
            for pause in [0, 0, 200] {
                tokio::time::sleep(Duration::from_millis(pause)).await;
                let body = Outgoing::new(Bytes::new(), None, None, Budget::default(), &totals);
                let uri = Uri::from_static("https://example.org/a");
                let response = upstream
                    .send(Method::GET, &uri, "example.org", HeaderMap::new(), body)
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            }
        });
        let _ = std::fs::remove_file(certificates.file);
    }

    /// Sends one message, then keeps the stream open without sending more.
    struct Unfinished(Option<Bytes>);

    impl Body for Unfinished {
        type Data = Bytes;
        type Error = hyper::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
            match self.0.take() {
                Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
                None => Poll::Pending,
            }
        }
    }

    #[test]
    fn a_body_that_pauses_is_streamed_instead_of_awaited() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let (client, server) = tokio::io::duplex(65_536);
            let service = hyper::service::service_fn(|request: Request<Incoming>| async {
                let mut budget = Budget::default();
                let pause = Some(Duration::from_millis(50));
                let (start, rest) = buffer(request.into_body(), None, pause, &mut budget).await?;
                assert!(rest.is_some(), "the unread rest is kept");
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from(start))))
            });
            tokio::task::spawn_local(
                hyper::server::conn::http2::Builder::new(Local)
                    .serve_connection(TokioIo::new(server), service),
            );
            let (mut sender, connection) = hyper::client::conn::http2::Builder::new(Local)
                .handshake(TokioIo::new(client))
                .await
                .unwrap();
            tokio::task::spawn_local(connection);
            let request = Request::post("https://example.org/a")
                .body(Unfinished(Some(Bytes::from_static(b"first"))))
                .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
                .await
                .expect("the reply must not wait for the end of the body")
                .unwrap();
            let body = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, Bytes::from_static(b"first"));
        });
    }
}
