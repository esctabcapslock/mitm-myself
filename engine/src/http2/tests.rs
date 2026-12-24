use super::{body::Outgoing, stream::buffer, *};
use crate::{
    certificate::{generate_root, issue_server, Identity},
    request::Budget,
    tls::TlsStream as OpenSslStream,
    Engine,
};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use rustls::pki_types::ServerName;
use std::{
    ffi::CString,
    io::{Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc as channel, Arc,
    },
    task::{Context, Poll},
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
    std::fs::write(&file, crate::test_support::pem(&cert)).unwrap();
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
fn exchange(h2_upstream: bool, replacements: &str, requests: Vec<Request<Full<Bytes>>>) -> Outcome {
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
