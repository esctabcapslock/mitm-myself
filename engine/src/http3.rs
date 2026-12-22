//! Authenticated HTTP/3 connections to the original destination.
pub mod initial;

use crate::certificate::Identity;
use bytes::{Buf, Bytes};
use http::{Request, Response};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use std::{
    error::Error,
    future::{poll_fn, Future},
    io,
    net::SocketAddr,
    os::unix::net::UnixStream,
    sync::Arc,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const ALPN: &[u8] = b"h3";
const MAX_BODY: usize = 16 * 1024 * 1024;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

/// Connects to the original IP while authenticating the DNS hostname.
pub async fn request(
    destination: SocketAddr,
    host: &str,
    roots: RootCertStore,
    request: Request<Bytes>,
) -> Result<Response<Bytes>> {
    let uri = request.uri();
    if !crate::valid_host(host)
        || host.parse::<std::net::IpAddr>().is_ok()
        || uri.scheme_str() != Some("https")
        || !uri
            .host()
            .is_some_and(|name| name.eq_ignore_ascii_case(host))
        || uri.port_u16().unwrap_or(443) != destination.port()
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid HTTP/3 origin").into());
    }

    tokio::time::timeout(
        EXCHANGE_TIMEOUT,
        exchange(destination, host, roots, request),
    )
    .await?
}

async fn exchange(
    destination: SocketAddr,
    host: &str,
    roots: RootCertStore,
    request: Request<Bytes>,
) -> Result<Response<Bytes>> {
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let bind = if destination.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    };
    let endpoint = quinn::Endpoint::client(bind)?;
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let connection = endpoint.connect_with(config, destination, host)?.await?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection)).await?;

    let driver = tokio::task::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
    let _driver = AbortOnDrop(driver.abort_handle());
    let (parts, body) = request.into_parts();
    let mut stream = sender.send_request(Request::from_parts(parts, ())).await?;
    if !body.is_empty() {
        stream.send_data(body).await?;
    }
    stream.finish().await?;

    let (parts, _) = stream.recv_response().await?.into_parts();
    let mut body = Vec::new();
    while let Some(chunk) = stream.recv_data().await? {
        append_body(&mut body, chunk)?;
    }
    Ok(Response::from_parts(parts, Bytes::from(body)))
}

fn append_body(body: &mut Vec<u8>, mut chunk: impl Buf) -> io::Result<()> {
    let size = chunk.remaining();
    if size > MAX_BODY - body.len() {
        return Err(io::Error::other("HTTP/3 body exceeds inspection limit"));
    }
    body.extend_from_slice(&chunk.copy_to_bytes(size));
    Ok(())
}

/// TLS for the app side, using a host identity issued by the local inspection CA.
pub(crate) fn tls_server_config(
    identity: &Identity,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig> {
    let invalid_identity =
        |_| io::Error::new(io::ErrorKind::InvalidData, "Invalid TLS server identity");
    let certificate = identity.certificate_der().map_err(invalid_identity)?;
    let mut key = identity.key_der().map_err(invalid_identity)?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::try_from(std::mem::take(&mut key.0))?,
        )?;
    tls.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(tls)
}

/// Origin trust roots from a PEM bundle.
pub(crate) fn load_roots(ca_bundle: &std::path::Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(ca_bundle)? {
        roots.add(certificate?)?;
    }
    if roots.is_empty() {
        return Err(io::Error::other("No origin trust roots").into());
    }
    Ok(roots)
}

/// Configures downstream QUIC using a host identity issued by the local inspection CA.
pub fn server_config(identity: &Identity) -> Result<quinn::ServerConfig> {
    let tls = tls_server_config(identity, &[ALPN])?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let mut transport = quinn::TransportConfig::default();
    transport.mtu_discovery_config(None);
    server.transport_config(Arc::new(transport));
    Ok(server)
}

/// Runs one intercepted QUIC connection on an already-bound UDP socket.
pub fn relay_socket(
    socket: std::net::UdpSocket,
    bridge: (UnixStream, u16),
    destination: SocketAddr,
    host: &str,
    identity: &Identity,
    ca_bundle: &std::path::Path,
    inspect: impl FnMut(Seen<'_>) -> io::Result<Option<Vec<u8>>>,
) -> Result<()> {
    let roots = load_roots(ca_bundle)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        socket.set_nonblocking(true)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config(identity)?),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        let (cancellation, port) = bridge;
        let expected_peer = SocketAddr::from(([127, 0, 0, 1], port));
        until_cancelled(cancellation, async {
            let incoming = tokio::time::timeout(EXCHANGE_TIMEOUT, async {
                loop {
                    let incoming = endpoint
                        .accept()
                        .await
                        .ok_or_else(|| io::Error::other("HTTP/3 endpoint closed"))?;
                    if incoming.remote_address() == expected_peer {
                        return Ok::<_, io::Error>(incoming);
                    }
                    incoming.ignore();
                }
            })
            .await??;
            relay(incoming, destination, host, roots, inspect).await
        })
        .await
    })
}

async fn until_cancelled<T>(
    cancellation: UnixStream,
    exchange: impl Future<Output = Result<T>>,
) -> Result<T> {
    cancellation.set_nonblocking(true)?;
    let cancellation = tokio::net::UnixStream::from_std(cancellation)?;
    let mut cancelled = std::pin::pin!(cancellation.readable());
    let mut exchange = std::pin::pin!(exchange);
    poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted).into()));
        }
        exchange.as_mut().poll(cx)
    })
    .await
}

/// What the inspector is shown for one stream.
pub enum Seen<'a> {
    /// The request as HTTP/1.1-style text, body decoded, before it is sent. `partial` is true
    /// when the body could not be decoded. Returning a body replaces it; an error refuses
    /// the stream.
    Request { text: &'a [u8], partial: bool },
    /// The origin's response, after the request was sent. The result is ignored.
    Response(&'a Response<Bytes>),
}

/// Relays downstream HTTP/3 streams to their authenticated original destination.
/// Each request is inspected before it is sent, and each response before it is relayed.
pub async fn relay(
    downstream: quinn::Incoming,
    destination: SocketAddr,
    host: &str,
    roots: RootCertStore,
    mut inspect: impl FnMut(Seen<'_>) -> io::Result<Option<Vec<u8>>>,
) -> Result<()> {
    let transport = tokio::time::timeout(EXCHANGE_TIMEOUT, downstream).await??;
    let mut connection = h3::server::Connection::new(h3_quinn::Connection::new(transport)).await?;

    while let Some(resolver) = connection.accept().await? {
        tokio::time::timeout(EXCHANGE_TIMEOUT, async {
            let (headers, mut stream) = resolver.resolve_request().await?;
            if headers.method() == http::Method::CONNECT {
                stream
                    .send_response(Response::builder().status(501).body(())?)
                    .await?;
                stream.finish().await?;
                return Ok::<_, Box<dyn Error + Send + Sync>>(());
            }

            let mut body = Vec::new();
            while let Some(chunk) = stream.recv_data().await? {
                append_body(&mut body, chunk)?;
            }
            let (mut parts, ()) = headers.into_parts();
            let encoding = crate::http2::joined(&parts.headers, &http::header::CONTENT_ENCODING);
            let decoded = match &encoding {
                Some(Some(encoding)) => crate::request::decode_body(encoding, &body),
                _ => None,
            };
            let partial = encoding.is_some() && decoded.is_none();
            let text = crate::http2::view(&parts, "HTTP/3", decoded.as_deref().unwrap_or(&body));
            let replacement = match inspect(Seen::Request {
                text: &text,
                partial,
            }) {
                Ok(replacement) => replacement,
                Err(_) => {
                    // Refused before anything was sent; other streams go on.
                    stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                    return Ok(());
                }
            };
            // An undecodable body cannot be replaced under its original label.
            let body = match replacement.filter(|_| !partial) {
                Some(replacement) => {
                    parts.headers.remove(http::header::CONTENT_ENCODING);
                    parts.headers.remove(http::header::CONTENT_LENGTH);
                    replacement
                }
                None => body,
            };
            let response = request(
                destination,
                host,
                roots.clone(),
                Request::from_parts(parts, Bytes::from(body)),
            )
            .await?;
            inspect(Seen::Response(&response))?;
            let (parts, body) = response.into_parts();
            stream
                .send_response(Response::from_parts(parts, ()))
                .await?;
            if !body.is_empty() {
                stream.send_data(body).await?;
            }
            stream.finish().await?;
            Ok(())
        })
        .await??;
    }
    Ok(())
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::{generate_root, issue_server};

    #[test]
    fn lock_cancels_the_pending_http3_inspection() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        sender.shutdown(std::net::Shutdown::Both)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let result = tokio::time::timeout(
                    Duration::from_secs(1),
                    until_cancelled::<()>(receiver, std::future::pending()),
                )
                .await?;
                let error = result.unwrap_err().downcast::<io::Error>()?;
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                Ok(())
            })
    }

    #[test]
    fn inspects_http3_at_original_address_with_verified_name() -> Result<()> {
        relay_case(false)
    }

    #[test]
    fn refused_http3_request_never_reaches_the_origin() -> Result<()> {
        relay_case(true)
    }

    fn relay_case(refuse: bool) -> Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let root = generate_root().unwrap();
                let root_der = root.certificate_der().unwrap();
                let leaf =
                    issue_server("example.test", &root_der, &root.key_der().unwrap().0).unwrap();
                let mut roots = RootCertStore::empty();
                roots.add(CertificateDer::from(root_der))?;
                let server =
                    quinn::Endpoint::server(server_config(&leaf)?, "127.0.0.1:0".parse()?)?;
                let address = server.local_addr()?;
                let (arrived, arrivals) = std::sync::mpsc::channel();
                let task = tokio::spawn(async move {
                    let transport = server.accept().await.unwrap().await.unwrap();
                    let mut connection =
                        h3::server::Connection::new(h3_quinn::Connection::new(transport))
                            .await
                            .unwrap();
                    let (request, mut stream) = connection
                        .accept()
                        .await
                        .unwrap()
                        .unwrap()
                        .resolve_request()
                        .await
                        .unwrap();
                    arrived.send(()).unwrap();
                    assert_eq!(request.uri().path(), "/test");
                    let mut data = stream.recv_data().await.unwrap().unwrap();
                    // The origin gets the body the inspector returned.
                    assert_eq!(data.copy_to_bytes(data.remaining()), "replaced");
                    stream.send_response(Response::new(())).await.unwrap();
                    stream
                        .send_data(Bytes::from_static(b"verified"))
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    while let Ok(Some(_)) = connection.accept().await {}
                });
                let local_ca = generate_root().unwrap();
                let local_cert = local_ca.certificate_der().unwrap();
                let local_leaf =
                    issue_server("example.test", &local_cert, &local_ca.key_der().unwrap().0)
                        .unwrap();
                let mut local_roots = RootCertStore::empty();
                local_roots.add(CertificateDer::from(local_cert))?;
                let proxy =
                    quinn::Endpoint::server(server_config(&local_leaf)?, "127.0.0.1:0".parse()?)?;
                let proxy_address = proxy.local_addr()?;
                let (observed, inspection) = std::sync::mpsc::channel();
                let relay_task = tokio::spawn(async move {
                    let incoming = proxy.accept().await.unwrap();
                    relay(incoming, address, "example.test", roots, |seen| {
                        match seen {
                            Seen::Request { text, .. } => {
                                observed.send(text.to_vec()).unwrap();
                                if refuse {
                                    return Err(io::Error::other("refused"));
                                }
                                return Ok(Some(b"replaced".to_vec()));
                            }
                            Seen::Response(response) => {
                                observed.send(response.body().to_vec()).unwrap();
                            }
                        }
                        Ok(None)
                    })
                    .await
                });
                let response = exchange(
                    proxy_address,
                    "example.test",
                    local_roots,
                    Request::post(format!("https://example.test:{}/test", address.port()))
                        .body(Bytes::from_static(b"synthetic"))?,
                )
                .await;
                if refuse {
                    assert!(response.is_err());
                    assert!(arrivals.try_recv().is_err(), "origin got a refused request");
                    assert!(inspection.try_recv().is_ok(), "the request was inspected");
                    relay_task.abort();
                    task.abort();
                    return Ok(());
                }
                assert_eq!(response?.body(), "verified");
                let request_text = String::from_utf8(inspection.try_recv()?)?;
                assert!(
                    request_text.starts_with("POST /test HTTP/3\r\n"),
                    "{request_text}"
                );
                assert!(
                    request_text.ends_with("\r\n\r\nsynthetic"),
                    "{request_text}"
                );
                assert_eq!(inspection.try_recv()?, b"verified");
                relay_task.abort();
                task.abort();
                Ok(())
            })
    }
}
