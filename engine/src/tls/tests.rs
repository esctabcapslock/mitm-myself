//! Checks that OpenSSL accepts ECH under the proxy's own key, recovers the inner name, and
//! hands a client holding a stale key fresh retry configs instead of failing open.
use super::{
    openssl::{taken, Handle, Owned, SSL_set_options},
    origin::{configure_origin_name, configure_origin_trust, origin_name},
    Ech, EchKeys, TlsStream, ECH_RETRY_SENT, HTTP_1_1,
};
use crate::certificate::{generate_root, issue_server, Identity};
use std::{
    ffi::{c_int, CStr, CString},
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    ptr, thread,
};

const SUCCESS: c_int = 1;
/// GREASE sent, and the server answered with retry configs it could not have used.
const GREASE_ANSWERED: c_int = 3;
const FAILED_WITH_RETRY: c_int = -105;
const OPTION_GREASE: u64 = 1 << 37;
const PUBLIC_NAME: &str = "public.example";

#[link(name = "ssl")]
extern "C" {
    fn TLS_client_method() -> Handle;
    fn OSSL_ECHSTORE_new(library: Handle, properties: *const std::ffi::c_char) -> Handle;
    fn OSSL_ECHSTORE_free(store: Handle);
    fn OSSL_ECHSTORE_read_echconfiglist(store: Handle, input: Handle) -> c_int;
    fn SSL_set1_echstore(tls: Handle, store: Handle) -> c_int;
    fn SSL_set1_ech_config_list(tls: Handle, list: *const u8, length: usize) -> c_int;
    fn SSL_ech_get1_status(
        tls: Handle,
        inner: *mut *mut std::ffi::c_char,
        outer: *mut *mut std::ffi::c_char,
    ) -> c_int;
    fn SSL_ech_get1_retry_config(tls: Handle, list: *mut *mut u8, length: *mut usize) -> c_int;
    fn SSL_new(context: Handle) -> Handle;
    fn SSL_free(tls: Handle);
    fn SSL_set_fd(tls: Handle, fd: c_int) -> c_int;
    fn SSL_connect(tls: Handle) -> c_int;
}

#[link(name = "crypto")]
extern "C" {
    fn CRYPTO_free(pointer: Handle, file: *const std::ffi::c_char, line: c_int);
}

unsafe extern "C" fn free_store(store: Handle) {
    unsafe { OSSL_ECHSTORE_free(store) }
}

/// The server side: what the proxy saw, or why it refused.
type Seen = io::Result<(String, Ech)>;

enum Offer<'a> {
    /// A base64 ECHConfigList, as fetched from DNS.
    Dns(&'a str),
    /// Binary retry configs from a rejected attempt.
    Retry(&'a [u8]),
    Grease,
}

#[derive(Debug)]
struct Outcome {
    connected: bool,
    status: c_int,
    retry: Option<Vec<u8>>,
    /// The reply to `request`, read until the server closes.
    reply: Vec<u8>,
}

fn connect(address: SocketAddr, host: &str, bundle: &CStr, offer: &Offer) -> Outcome {
    exchange(address, host, bundle, offer, None)
}

fn exchange(
    address: SocketAddr,
    host: &str,
    bundle: &CStr,
    offer: &Offer,
    request: Option<&[u8]>,
) -> Outcome {
    let socket = TcpStream::connect(address).unwrap();
    unsafe {
        let context = TlsStream::context(TLS_client_method()).unwrap();
        configure_origin_trust(&context, Some(bundle), HTTP_1_1).unwrap();
        let tls = Owned(SSL_new(context.0), SSL_free);
        assert_eq!(SSL_set_fd(tls.0, socket.as_raw_fd()), 1);
        configure_origin_name(tls.0, &origin_name(host).unwrap()).unwrap();
        let _store = match offer {
            Offer::Dns(list) => {
                let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
                let input = super::reading_bio(list.as_bytes()).unwrap();
                assert_eq!(OSSL_ECHSTORE_read_echconfiglist(store.0, input.0), 1);
                assert_eq!(SSL_set1_echstore(tls.0, store.0), 1);
                Some(store)
            }
            Offer::Retry(list) => {
                assert_eq!(
                    SSL_set1_ech_config_list(tls.0, list.as_ptr(), list.len()),
                    1
                );
                None
            }
            Offer::Grease => {
                SSL_set_options(tls.0, OPTION_GREASE);
                None
            }
        };
        let connected = SSL_connect(tls.0) == 1;
        let mut reply = Vec::new();
        let tls = match request {
            Some(request) if connected => {
                use std::io::{Read, Write};
                let mut stream = TlsStream {
                    tls,
                    socket: socket.try_clone().unwrap(),
                };
                stream.write_all(request).unwrap();
                let _ = stream.read_to_end(&mut reply);
                stream.tls
            }
            _ => tls,
        };
        let (mut inner, mut outer) = (ptr::null_mut(), ptr::null_mut());
        let status = SSL_ech_get1_status(tls.0, &mut inner, &mut outer);
        taken(inner);
        taken(outer);
        let (mut list, mut length) = (ptr::null_mut(), 0);
        let retry = (SSL_ech_get1_retry_config(tls.0, &mut list, &mut length) == 1
            && !list.is_null())
        .then(|| {
            let bytes = std::slice::from_raw_parts(list, length).to_vec();
            CRYPTO_free(list.cast(), ptr::null(), 0);
            bytes
        });
        Outcome {
            connected,
            status,
            retry,
            reply,
        }
    }
}

struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Fixture {
    root: Identity,
    bundle: CString,
    _file: TempFile,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = generate_root().unwrap();
        let path = std::env::temp_dir().join(format!("ech-{label}-{}.pem", std::process::id()));
        std::fs::write(
            &path,
            crate::test_support::pem(&root.certificate_der().unwrap()),
        )
        .unwrap();
        let bundle = CString::new(path.to_str().unwrap()).unwrap();
        Self {
            root,
            bundle,
            _file: TempFile(path),
        }
    }

    /// One handshake against a proxy holding `pem`, refusing names listed in `refuse`.
    fn round(&self, pem: &str, host: &str, offer: &Offer, refuse: &'static str) -> (Seen, Outcome) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (certificate, key) = (
            self.root.certificate_der().unwrap(),
            self.root.key_der().unwrap().0.clone(),
        );
        let pem = pem.to_owned();
        // The helper routes ECH by the outer name, GREASE by the name the app sent.
        let routed = match offer {
            Offer::Grease => host.to_owned(),
            _ => PUBLIC_NAME.to_owned(),
        };
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let keys = EchKeys::from_pem(&pem).unwrap();
            let mut issue = |name: &str| {
                if name == refuse {
                    return Err(format!("{name} is blocked"));
                }
                issue_server(name, &certificate, &key).map_err(|_| "no certificate".to_owned())
            };
            TlsStream::accept_named(socket, Some(&keys), &routed, &mut issue)
                .map(|named| (named.name, named.ech))
        });
        let outcome = connect(address, host, &self.bundle, offer);
        (server.join().unwrap(), outcome)
    }
}

fn proxy_key() -> String {
    EchKeys::generate(PUBLIC_NAME).unwrap()
}

#[test]
fn ech_under_the_proxy_key_reveals_the_inner_name() {
    let fixture = Fixture::new("accept");
    let pem = proxy_key();
    let list = EchKeys::config_list(&pem).unwrap();
    let (seen, outcome) = fixture.round(&pem, "inner.example", &Offer::Dns(&list), "");
    assert!(outcome.connected, "{outcome:?} {seen:?}");
    assert_eq!(outcome.status, SUCCESS);
    let (name, ech) = seen.unwrap();
    assert_eq!(name, "inner.example");
    assert_eq!(
        ech,
        Ech::Accepted {
            outer: PUBLIC_NAME.to_owned()
        }
    );
}

#[test]
fn stale_key_gets_retry_configs_and_reconnects_with_ech() {
    let fixture = Fixture::new("retry");
    let proxy = proxy_key();
    // The app cached the real site's key, which the proxy cannot decrypt.
    let cached = EchKeys::config_list(&proxy_key()).unwrap();
    let (seen, first) = fixture.round(&proxy, "inner.example", &Offer::Dns(&cached), "");
    assert!(!first.connected, "{first:?} {seen:?}");
    assert_eq!(first.status, FAILED_WITH_RETRY, "{first:?} {seen:?}");
    let reason = seen.unwrap_err().to_string();
    assert!(reason.starts_with(ECH_RETRY_SENT), "{reason}");
    assert!(reason.contains(PUBLIC_NAME), "{reason}");
    let retry = first.retry.expect("retry configs");
    let (seen, second) = fixture.round(&proxy, "inner.example", &Offer::Retry(&retry), "");
    assert!(second.connected, "{second:?} {seen:?}");
    assert_eq!(second.status, SUCCESS);
    assert_eq!(seen.unwrap().0, "inner.example");
}

#[test]
fn grease_is_inspected_under_its_real_name() {
    let fixture = Fixture::new("grease");
    let (seen, outcome) = fixture.round(&proxy_key(), "inner.example", &Offer::Grease, "");
    assert!(outcome.connected, "{outcome:?} {seen:?}");
    assert_eq!(outcome.status, GREASE_ANSWERED);
    assert_eq!(seen.unwrap(), ("inner.example".to_owned(), Ech::Grease));
}

#[test]
fn a_refused_inner_name_stops_the_handshake() {
    let fixture = Fixture::new("refuse");
    let pem = proxy_key();
    let list = EchKeys::config_list(&pem).unwrap();
    let (seen, outcome) = fixture.round(
        &pem,
        "blocked.example",
        &Offer::Dns(&list),
        "blocked.example",
    );
    assert!(!outcome.connected);
    let error = seen.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "blocked.example is blocked");
}

#[test]
fn plain_clients_are_named_by_their_server_name() {
    let fixture = Fixture::new("plain");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut issue =
            |name: &str| issue_server(name, &certificate, &key).map_err(|_| String::new());
        TlsStream::accept_named(socket, None, "plain.example", &mut issue)
            .map(|named| (named.name, named.ech))
    });
    let socket = TcpStream::connect(address).unwrap();
    let client = TlsStream::connect(socket, "plain.example", Some(&fixture.bundle));
    assert!(client.is_ok());
    assert_eq!(
        server.join().unwrap().unwrap(),
        ("plain.example".to_owned(), Ech::NotOffered)
    );
}

#[test]
fn relay_inspects_ech_traffic_under_the_inner_name() {
    use std::io::{Read, Write};
    let fixture = Fixture::new("relay");
    let pem = proxy_key();
    let list = EchKeys::config_list(&pem).unwrap();
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_address = origin_listener.local_addr().unwrap();
    let origin_leaf = issue_server("inner.example", &certificate, &key).unwrap();
    let origin = thread::spawn(move || {
        let (socket, _) = origin_listener.accept().unwrap();
        let mut tls = TlsStream::accept(socket, &origin_leaf).unwrap();
        let mut seen = Vec::new();
        let mut byte = [0_u8; 1];
        while !seen.ends_with(b"\r\n\r\n") && tls.read(&mut byte).is_ok_and(|n| n > 0) {
            seen.push(byte[0]);
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        let _ = tls.finish();
        seen
    });
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let bundle = fixture.bundle.clone();
    let proxy = thread::spawn(move || {
        let (client, _) = proxy_listener.accept().unwrap();
        let origin = TcpStream::connect(origin_address).unwrap();
        let keys = EchKeys::from_pem(&pem).unwrap();
        let mut issue = |name: &str| {
            issue_server(name, &certificate, &key).map_err(|_| "no certificate".to_owned())
        };
        let mut inspected = Vec::new();
        let transfer = crate::https::relay(
            client,
            origin,
            PUBLIC_NAME,
            443,
            crate::https::Server {
                ech: Some(&keys),
                issue: &mut issue,
                origin_ech: &|_, _| None,
            },
            Some(&bundle),
            |request, _| {
                inspected.extend_from_slice(request);
                Ok(None)
            },
        )
        .unwrap();
        (transfer.host, transfer.ech, inspected)
    });
    let request = b"GET /a HTTP/1.1\r\nHost: inner.example\r\n\r\n";
    let outcome = exchange(
        proxy_address,
        "inner.example",
        &fixture.bundle,
        &Offer::Dns(&list),
        Some(request),
    );
    assert!(outcome.connected, "{outcome:?}");
    assert_eq!(outcome.status, SUCCESS);
    assert!(outcome.reply.ends_with(b"ok"), "{outcome:?}");
    let (host, ech, inspected) = proxy.join().unwrap();
    assert_eq!(host, "inner.example");
    assert_eq!(
        ech,
        Ech::Accepted {
            outer: PUBLIC_NAME.to_owned()
        }
    );
    assert_eq!(inspected, request);
    let forwarded = String::from_utf8(origin.join().unwrap()).unwrap();
    assert!(forwarded.contains("Host: inner.example"), "{forwarded}");
}

/// An app that negotiates h2 inside ECH under the proxy's key.
fn h2_request(address: SocketAddr, bundle: &CStr, list: &str) -> (u16, Vec<u8>) {
    use http_body_util::{BodyExt, Empty};
    let socket = TcpStream::connect(address).unwrap();
    let stream = unsafe {
        let context = TlsStream::context(TLS_client_method()).unwrap();
        configure_origin_trust(&context, Some(bundle), b"\x02h2").unwrap();
        let tls = Owned(SSL_new(context.0), SSL_free);
        assert_eq!(SSL_set_fd(tls.0, socket.as_raw_fd()), 1);
        configure_origin_name(tls.0, &origin_name("inner.example").unwrap()).unwrap();
        let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
        let input = super::reading_bio(list.as_bytes()).unwrap();
        assert_eq!(OSSL_ECHSTORE_read_echconfiglist(store.0, input.0), 1);
        assert_eq!(SSL_set1_echstore(tls.0, store.0), 1);
        assert_eq!(SSL_connect(tls.0), 1);
        TlsStream { tls, socket }
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let io = hyper_util::rt::TokioIo::new(stream.into_async().unwrap());
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(crate::http2::Local, io)
                .await
                .unwrap();
        tokio::task::spawn_local(connection);
        let request = http::Request::get("https://inner.example/a")
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body.to_vec())
    })
}

#[test]
fn ech_apps_keep_http2() {
    use std::io::{Read, Write};
    let fixture = Fixture::new("h2");
    let pem = proxy_key();
    let list = EchKeys::config_list(&pem).unwrap();
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_address = origin_listener.local_addr().unwrap();
    let origin_leaf = issue_server("inner.example", &certificate, &key).unwrap();
    thread::spawn(move || {
        let (socket, _) = origin_listener.accept().unwrap();
        let mut tls = TlsStream::accept(socket, &origin_leaf).unwrap();
        let mut seen = Vec::new();
        let mut byte = [0_u8; 1];
        while !seen.ends_with(b"\r\n\r\n") && tls.read(&mut byte).is_ok_and(|n| n > 0) {
            seen.push(byte[0]);
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        // Held open until the relay closes it.
        let _ = tls.read(&mut byte);
    });
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let bundle = fixture.bundle.clone();
    let proxy = thread::spawn(move || {
        let (client, _) = proxy_listener.accept().unwrap();
        let origin = TcpStream::connect(origin_address).unwrap();
        let keys = EchKeys::from_pem(&pem).unwrap();
        let mut issue = |name: &str| {
            issue_server(name, &certificate, &key).map_err(|_| "no certificate".to_owned())
        };
        let mut inspected = Vec::new();
        let transfer = crate::https::relay(
            client,
            origin,
            PUBLIC_NAME,
            443,
            crate::https::Server {
                ech: Some(&keys),
                issue: &mut issue,
                origin_ech: &|_, _| None,
            },
            Some(&bundle),
            |request, _| {
                inspected.extend_from_slice(request);
                Ok(None)
            },
        )
        .unwrap();
        (transfer.protocol, transfer.host, transfer.ech, inspected)
    });
    let (status, body) = h2_request(proxy_address, &fixture.bundle, &list);
    assert_eq!((status, body.as_slice()), (200, b"ok".as_slice()));
    let (protocol, host, ech, inspected) = proxy.join().unwrap();
    assert_eq!(protocol, "HTTP/2");
    assert_eq!(host, "inner.example");
    assert_eq!(
        ech,
        Ech::Accepted {
            outer: PUBLIC_NAME.to_owned()
        }
    );
    let inspected = String::from_utf8(inspected).unwrap();
    assert!(inspected.starts_with("GET /a HTTP/2"), "{inspected}");
}

#[test]
fn a_malformed_client_hello_is_explained_by_its_extensions() {
    use std::io::Write;
    // Two server name extensions, which TLS forbids.
    let name = b"\x00\x00\x0c\x00\x0a\x00\x00\x07a.example";
    let mut extensions = Vec::new();
    for _ in 0..2 {
        extensions.extend_from_slice(&[0, 0, 0, name.len() as u8 - 3]);
        extensions.extend_from_slice(&name[3..]);
    }
    let mut hello = vec![3, 3];
    hello.extend_from_slice(&[0; 32]);
    hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut message = vec![1, 0];
    message.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    message.extend_from_slice(&hello);
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(message.len() as u16).to_be_bytes());
    record.extend_from_slice(&message);

    let fixture = Fixture::new("malformed");
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut issue =
            |name: &str| issue_server(name, &certificate, &key).map_err(|_| String::new());
        TlsStream::accept_named(socket, None, "a.example", &mut issue).map(|named| named.name)
    });
    let mut client = TcpStream::connect(address).unwrap();
    client.write_all(&record).unwrap();
    let error = server.join().unwrap().unwrap_err();
    let reason = error.to_string();
    assert!(reason.contains("extensions 0,0)"), "{reason}");
    let failure = super::HandshakeFailure::of(&error).unwrap();
    assert_eq!(failure.hello, message);
    assert!(failure.hello_hex().unwrap().starts_with("0100"));
    assert!(
        !reason.contains("rejected the proxy certificate"),
        "{reason}"
    );
}

#[link(name = "ssl")]
extern "C" {
    fn SSL_get1_session(tls: Handle) -> Handle;
    fn SSL_set_session(tls: Handle, session: Handle) -> c_int;
    fn SSL_SESSION_free(session: Handle);
    fn SSL_read(tls: Handle, output: Handle, size: c_int) -> c_int;
}

unsafe extern "C" fn free_session(session: Handle) {
    unsafe { SSL_SESSION_free(session) }
}

/// One handshake that may resume `session`; returns the new session after reading a byte.
fn resuming(
    address: SocketAddr,
    bundle: &CStr,
    grease: bool,
    session: Option<&Owned>,
) -> (bool, Option<Owned>) {
    let socket = TcpStream::connect(address).unwrap();
    unsafe {
        let context = TlsStream::context(TLS_client_method()).unwrap();
        configure_origin_trust(&context, Some(bundle), HTTP_1_1).unwrap();
        let tls = Owned(SSL_new(context.0), SSL_free);
        assert_eq!(SSL_set_fd(tls.0, socket.as_raw_fd()), 1);
        configure_origin_name(tls.0, &origin_name("inner.example").unwrap()).unwrap();
        if grease {
            SSL_set_options(tls.0, OPTION_GREASE);
        }
        if let Some(session) = session {
            assert_eq!(SSL_set_session(tls.0, session.0), 1);
        }
        if SSL_connect(tls.0) != 1 {
            return (false, None);
        }
        // Tickets arrive after the handshake.
        let mut byte = [0_u8; 1];
        SSL_read(tls.0, byte.as_mut_ptr().cast(), 1);
        let session = SSL_get1_session(tls.0);
        (
            true,
            (!session.is_null()).then(|| Owned(session, free_session)),
        )
    }
}

fn resumption_case(grease: bool) -> Vec<io::Result<String>> {
    use std::io::Write;
    let fixture = Fixture::new(if grease { "resume-grease" } else { "resume" });
    let pem = proxy_key();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let server = thread::spawn(move || {
        let mut results = Vec::new();
        for _ in 0..2 {
            let (socket, _) = listener.accept().unwrap();
            let keys = EchKeys::from_pem(&pem).unwrap();
            let mut issue = |name: &str| {
                issue_server(name, &certificate, &key).map_err(|_| "no certificate".to_owned())
            };
            results.push(
                TlsStream::accept_named(socket, Some(&keys), "inner.example", &mut issue).map(
                    |mut named| {
                        let _ = named.stream.write_all(b"x");
                        named.name
                    },
                ),
            );
        }
        results
    });
    let (connected, session) = resuming(address, &fixture.bundle, grease, None);
    assert!(connected);
    let session = session.expect("a session ticket");
    let (resumed, _) = resuming(address, &fixture.bundle, grease, Some(&session));
    let results = server.join().unwrap();
    assert!(resumed, "{results:?}");
    results
}

#[test]
fn a_ticket_from_an_earlier_connection_falls_back_to_a_full_handshake() {
    for result in resumption_case(false) {
        assert_eq!(result.unwrap(), "inner.example");
    }
}

#[test]
fn grease_with_a_stale_ticket_still_connects() {
    for result in resumption_case(true) {
        assert_eq!(result.unwrap(), "inner.example");
    }
}

/// A TLS 1.3 ClientHello for `name` whose last extension is a pre_shared_key with a ticket the
/// server cannot decrypt, as an app presents after the proxy issued that ticket on an earlier
/// connection.
fn hello_with_stale_ticket(name: &str) -> Vec<u8> {
    fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    let mut server_name = vec![0];
    server_name.extend_from_slice(&(name.len() as u16).to_be_bytes());
    server_name.extend_from_slice(name.as_bytes());
    let mut list = (server_name.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&server_name);
    let mut extensions = extension(0, &list);
    extensions.extend(extension(10, &[0, 2, 0, 0x1d]));
    extensions.extend(extension(13, &[0, 4, 4, 3, 8, 4]));
    extensions.extend(extension(43, &[2, 3, 4]));
    extensions.extend(extension(45, &[1, 1]));
    let mut share = vec![0, 36, 0, 0x1d, 0, 32];
    share.extend_from_slice(&[9; 32]);
    extensions.extend(extension(51, &share));
    // One opaque identity and a binder of SHA-256 size; neither can verify.
    let mut psk = vec![0, 50, 0, 44];
    psk.extend_from_slice(&[7; 44]);
    psk.extend_from_slice(&[0, 0, 0, 1]);
    psk.extend_from_slice(&[0, 33, 32]);
    psk.extend_from_slice(&[5; 32]);
    extensions.extend(extension(41, &psk));
    let mut hello = vec![3, 3];
    hello.extend_from_slice(&[1; 32]);
    hello.extend_from_slice(&[32]);
    hello.extend_from_slice(&[2; 32]);
    hello.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut message = vec![1, 0];
    message.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    message.extend_from_slice(&hello);
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(message.len() as u16).to_be_bytes());
    record.extend_from_slice(&message);
    record
}

#[test]
fn a_ticket_the_proxy_cannot_decrypt_gets_a_full_handshake() {
    use std::io::{Read, Write};
    let fixture = Fixture::new("stale-ticket");
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let pem = proxy_key();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let keys = EchKeys::from_pem(&pem).unwrap();
        let mut issue = |name: &str| {
            issue_server(name, &certificate, &key).map_err(|_| "no certificate".to_owned())
        };
        TlsStream::accept_named(socket, Some(&keys), "app.example", &mut issue).map(|_| ())
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .write_all(&hello_with_stale_ticket("app.example"))
        .unwrap();
    // A full handshake answers with a ServerHello record; a refusal sends an alert.
    let mut header = [0_u8; 5];
    client.read_exact(&mut header).unwrap();
    drop(client);
    let outcome = server.join().unwrap();
    assert_eq!(
        header[0], 22,
        "expected a handshake record, got {header:?}: {outcome:?}"
    );
}

/// Each handshake a test server answered: the name it saw and the app-side ECH outcome.
type Handshakes = thread::JoinHandle<Vec<io::Result<(String, Ech)>>>;

/// A server reached by the proxy: it holds `pem` as its ECH key, or has none, and answers
/// `connections` handshakes. Returns the name and ECH outcome of each.
fn origin(fixture: &Fixture, pem: Option<String>, connections: usize) -> (SocketAddr, Handshakes) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (certificate, key) = (
        fixture.root.certificate_der().unwrap(),
        fixture.root.key_der().unwrap().0.clone(),
    );
    let server = thread::spawn(move || {
        let keys = pem.map(|pem| EchKeys::from_pem(&pem).unwrap());
        (0..connections)
            .map(|_| {
                let (socket, _) = listener.accept().unwrap();
                let mut issue = |name: &str| {
                    issue_server(name, &certificate, &key).map_err(|_| "no certificate".to_owned())
                };
                TlsStream::accept_named(socket, keys.as_ref(), PUBLIC_NAME, &mut issue)
                    .map(|named| (named.name, named.ech))
            })
            .collect()
    });
    (address, server)
}

fn reach(
    fixture: &Fixture,
    address: SocketAddr,
    list: Option<&str>,
) -> io::Result<super::OriginEch> {
    let socket = TcpStream::connect(address).unwrap();
    TlsStream::connect_origin(
        socket,
        "inner.example",
        Some(&fixture.bundle),
        false,
        list.map(str::as_bytes),
    )
    .map(|(_, ech)| ech)
}

#[test]
fn the_server_leg_keeps_the_name_encrypted() {
    use super::OriginEch;
    let fixture = Fixture::new("origin-ech");
    let key = proxy_key();
    let list = EchKeys::config_list(&key).unwrap();
    let (address, server) = origin(&fixture, Some(key), 1);
    assert_eq!(
        reach(&fixture, address, Some(&list)).unwrap(),
        OriginEch::Accepted
    );
    let seen = server.join().unwrap().pop().unwrap().unwrap();
    assert_eq!(seen.0, "inner.example");
    assert!(matches!(seen.1, Ech::Accepted { .. }), "{seen:?}");

    // A key the server has since replaced: its retry key is used on a new connection.
    let stale = EchKeys::config_list(&proxy_key()).unwrap();
    let (address, server) = origin(&fixture, Some(proxy_key()), 2);
    assert_eq!(
        reach(&fixture, address, Some(&stale)).unwrap(),
        OriginEch::AcceptedOnRetry
    );
    let seen = server.join().unwrap();
    assert_eq!(seen[1].as_ref().unwrap().0, "inner.example");

    // Without a published config, the name is sent as before.
    let (address, server) = origin(&fixture, None, 1);
    assert_eq!(
        reach(&fixture, address, None).unwrap(),
        OriginEch::Unavailable
    );
    assert_eq!(
        server.join().unwrap()[0].as_ref().unwrap().0,
        "inner.example"
    );
}

#[test]
fn only_a_server_that_proves_its_public_name_can_turn_ech_off() {
    use super::OriginEch;
    let fixture = Fixture::new("origin-declined");
    let list = EchKeys::config_list(&proxy_key()).unwrap();
    // The server no longer supports ECH: it answers as its public name, then is reached plainly.
    let (address, server) = origin(&fixture, None, 2);
    assert_eq!(
        reach(&fixture, address, Some(&list)).unwrap(),
        OriginEch::Declined
    );
    let seen = server.join().unwrap();
    assert_eq!(seen[1].as_ref().unwrap().0, "inner.example");

    // A connection cut before the server proves anything must not lead to a plain retry.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let cutter = thread::spawn(move || {
        drop(listener.accept().unwrap());
        listener.set_nonblocking(true).unwrap();
        thread::sleep(std::time::Duration::from_millis(300));
        // Any second connection would be the fallback.
        listener.accept().is_ok()
    });
    assert!(reach(&fixture, address, Some(&list)).is_err());
    assert!(
        !cutter.join().unwrap(),
        "fell back to sending the name in the clear"
    );
}

#[test]
fn an_ech_config_that_cannot_be_used_counts_as_none() {
    use super::OriginEch;
    let fixture = Fixture::new("origin-unusable");
    let malformed: &[u8] = b"\x00\x04abcd";
    // A well-formed list whose only config has an unknown version.
    let unknown: &[u8] = b"\x00\x08\xfe\x01\x00\x04abcd";
    for list in [malformed, unknown] {
        // The first connection is dropped before anything is sent.
        let (address, server) = origin(&fixture, None, 2);
        let socket = TcpStream::connect(address).unwrap();
        let bundle = Some(fixture.bundle.as_c_str());
        let (_, ech) =
            TlsStream::connect_origin(socket, "inner.example", bundle, false, Some(list)).unwrap();
        assert_eq!(ech, OriginEch::Unavailable);
        let seen = server.join().unwrap();
        assert_eq!(seen[1].as_ref().unwrap().0, "inner.example");
    }
}

#[test]
fn origin_timeouts_apply_to_the_socket_an_ech_retry_opened() {
    use std::time::Duration;
    let fixture = Fixture::new("origin-timeouts");
    let list = EchKeys::config_list(&proxy_key()).unwrap();
    let (address, server) = origin(&fixture, Some(proxy_key()), 2);
    let socket = TcpStream::connect(address).unwrap();
    let bundle = Some(fixture.bundle.as_c_str());
    let (stream, _) = TlsStream::connect_origin(
        socket,
        "inner.example",
        bundle,
        false,
        Some(list.as_bytes()),
    )
    .unwrap();
    let (read, write) = (Duration::from_secs(600), Duration::from_secs(120));
    stream.set_timeouts(read, write).unwrap();
    assert_eq!(stream.socket.read_timeout().unwrap(), Some(read));
    assert_eq!(stream.socket.write_timeout().unwrap(), Some(write));
    server.join().unwrap();
}
