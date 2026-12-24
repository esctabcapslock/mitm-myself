use super::*;
use crate::test_support::pem;

#[test]
fn an_ech_required_alert_after_the_handshake_is_a_retry() {
    let alert = || {
        io::Error::other(format!(
            "relaying HTTP/2: connection error: TLS transfer failed ({})",
            crate::tls::ECH_REQUIRED
        ))
    };
    let retried = retry_outcome(alert(), &Ech::Grease, "public.example").to_string();
    assert!(retried.starts_with(crate::tls::ECH_RETRY_SENT), "{retried}");
    assert!(retried.contains("outer name public.example)"), "{retried}");
    // Without an unreadable ECH offer the alert is a plain failure.
    let plain = retry_outcome(alert(), &Ech::NotOffered, "public.example").to_string();
    assert!(plain.starts_with("relaying HTTP/2"), "{plain}");
}

struct Outcome {
    reply: io::Result<Vec<u8>>,
    /// Request as the inspector saw it.
    inspected: Option<Vec<u8>>,
    /// Request as the origin received it.
    forwarded: Option<Vec<u8>>,
}

/// Runs one exchange through the relay; the client offers `alpn` and sends `request`.
fn exchange(alpn: &[u8], request: &'static [u8], replacements: &str) -> Outcome {
    use crate::{
        certificate::{generate_root, issue_server},
        Engine,
    };
    use std::{
        ffi::CString,
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        thread,
    };

    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let root = generate_root().unwrap();
    let (cert, key) = (root.certificate_der().unwrap(), root.key_der().unwrap());
    let leaf = issue_server("example.org", &cert, &key.0).unwrap();
    let file = std::env::temp_dir().join(format!(
        "relay-test-{}-{}.pem",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&file, pem(&cert)).unwrap();
    let bundle = CString::new(file.to_str().unwrap()).unwrap();
    let mut engine = Engine::default();
    assert!(engine.set_replacements(replacements));

    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (origin_address, proxy_address) = (
        origin_listener.local_addr().unwrap(),
        proxy_listener.local_addr().unwrap(),
    );
    let origin_leaf = crate::certificate::Identity {
        certificate: leaf.certificate.clone(),
        key: leaf.key.clone(),
    };
    let (forwarded_sender, forwarded) = mpsc::channel();
    thread::spawn(move || {
        let Ok((socket, _)) = origin_listener.accept() else {
            return;
        };
        let Ok(mut tls) = TlsStream::accept(socket, &origin_leaf) else {
            return;
        };
        let mut seen = Vec::new();
        let mut byte = [0_u8; 1];
        let mut body_end = None;
        while body_end.is_none_or(|end| seen.len() < end)
            && tls.read(&mut byte).is_ok_and(|n| n > 0)
        {
            seen.push(byte[0]);
            if body_end.is_none() && seen.ends_with(b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&seen).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                body_end = Some(seen.len() + length);
            }
        }
        let _ = forwarded_sender.send(seen);
        let _ = tls
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\nok");
        let _ = tls.finish();
    });
    let (sender, inspected) = mpsc::channel();
    let relay_bundle = bundle.clone();
    let proxy = thread::spawn(move || {
        let (client, _) = proxy_listener.accept().unwrap();
        let origin = TcpStream::connect(origin_address).unwrap();
        let (certificate, key) = (cert, key);
        let mut issue = |name: &str| {
            issue_server(name, &certificate, &key.0).map_err(|_| "no certificate".to_owned())
        };
        let _ = relay(
            client,
            origin,
            "example.org",
            443,
            Server {
                ech: None,
                issue: &mut issue,
                origin_ech: &|_, _| None,
            },
            Some(&relay_bundle),
            |request, _| {
                sender.send(request.to_vec()).unwrap();
                let body =
                    &request[request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
                engine
                    .replace(body)
                    .map_err(|_| io::Error::other("too large"))
            },
        );
    });

    let client = TcpStream::connect(proxy_address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let reply = TlsStream::connect_offering_only(client, "example.org", &bundle, alpn).and_then(
        |mut tls| {
            tls.write_all(request)?;
            let mut reply = Vec::new();
            let mut chunk = [0_u8; 256];
            loop {
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) if !reply.is_empty() => break,
                    Ok(0) => break,
                    Ok(n) => reply.extend_from_slice(&chunk[..n]),
                    Err(error) => return Err(error),
                }
            }
            Ok(reply)
        },
    );
    proxy.join().unwrap();
    let _ = std::fs::remove_file(file);
    Outcome {
        reply,
        inspected: inspected.try_recv().ok(),
        forwarded: forwarded.recv_timeout(Duration::from_secs(2)).ok(),
    }
}

#[test]
fn websocket_frames_flow_both_ways_after_the_inspected_handshake() {
    use crate::certificate::{generate_root, issue_server};
    use std::{ffi::CString, net::TcpListener, sync::mpsc, thread};

    let root = generate_root().unwrap();
    let (cert, key) = (root.certificate_der().unwrap(), root.key_der().unwrap());
    let leaf = issue_server("example.org", &cert, &key.0).unwrap();
    let file = std::env::temp_dir().join(format!("relay-ws-{}.pem", std::process::id()));
    std::fs::write(&file, pem(&cert)).unwrap();
    let bundle = CString::new(file.to_str().unwrap()).unwrap();
    let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (origin_address, proxy_address) = (
        origin_listener.local_addr().unwrap(),
        proxy_listener.local_addr().unwrap(),
    );
    // The origin answers the handshake, then echoes frames in upper case until the app leaves.
    let (head_sender, head) = mpsc::channel();
    thread::spawn(move || {
        let (socket, _) = origin_listener.accept().unwrap();
        let mut tls = TlsStream::accept(socket, &leaf).unwrap();
        let mut seen = Vec::new();
        let mut byte = [0_u8; 1];
        while !seen.ends_with(b"\r\n\r\n") && tls.read(&mut byte).unwrap() == 1 {
            seen.push(byte[0]);
        }
        head_sender.send(seen).unwrap();
        tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .unwrap();
        let mut chunk = [0_u8; 64];
        while let Ok(read) = tls.read(&mut chunk) {
            if read == 0 {
                break;
            }
            tls.write_all(&chunk[..read].to_ascii_uppercase()).unwrap();
        }
    });
    let relay_bundle = bundle.clone();
    let (inspected_sender, inspected) = mpsc::channel();
    let proxy = thread::spawn(move || {
        let (client, _) = proxy_listener.accept().unwrap();
        let origin = TcpStream::connect(origin_address).unwrap();
        let mut issue =
            |name: &str| issue_server(name, &cert, &key.0).map_err(|_| "no certificate".to_owned());
        relay(
            client,
            origin,
            "example.org",
            443,
            Server {
                ech: None,
                issue: &mut issue,
                origin_ech: &|_, _| None,
            },
            Some(&relay_bundle),
            |request, _| {
                inspected_sender.send(request.to_vec()).unwrap();
                Ok(None)
            },
        )
    });

    const HANDSHAKE: &[u8] = b"GET /live HTTP/1.1\r\nHost: example.org\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c2FtcGxlIG5vbmNlIDAwMQ==\r\n\r\n";
    let client = TcpStream::connect(proxy_address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tls =
        TlsStream::connect_offering_only(client, "example.org", &bundle, b"\x08http/1.1").unwrap();
    tls.write_all(HANDSHAKE).unwrap();
    let mut reply = Vec::new();
    let mut byte = [0_u8; 1];
    while !reply.ends_with(b"\r\n\r\n") && tls.read(&mut byte).unwrap() == 1 {
        reply.push(byte[0]);
    }
    assert!(
        reply.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    // Frames go both ways for as long as the app keeps talking.
    for message in [&b"first"[..], b"second"] {
        tls.write_all(message).unwrap();
        let mut echoed = vec![0_u8; message.len()];
        tls.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, message.to_ascii_uppercase());
    }
    tls.finish().unwrap();
    let transfer = proxy.join().unwrap().unwrap();
    let _ = std::fs::remove_file(file);
    assert_eq!(transfer.protocol, "WebSocket");
    assert_eq!(inspected.recv().unwrap(), HANDSHAKE);
    let head = String::from_utf8(head.recv().unwrap()).unwrap();
    assert!(
        head.ends_with("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"),
        "{head}"
    );
    assert_eq!(transfer.received, reply.len() as u64 + 11);
}

const GET: &[u8] = b"GET /a HTTP/1.1\r\nHost: example.org\r\n\r\n";
const POST: &[u8] =
    b"POST /a HTTP/1.1\r\nHost: example.org\r\nContent-Length: 20\r\n\r\nname=ann&token=12345";

#[test]
fn relay_inspects_and_forwards_an_http_1_1_exchange() {
    let outcome = exchange(b"\x08http/1.1", GET, "");
    let reply = String::from_utf8(outcome.reply.unwrap()).unwrap();
    // The proxy closes after one exchange, so the app must not reuse the connection.
    assert_eq!(
        reply,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    );
    assert_eq!(outcome.inspected.unwrap(), GET);
    assert_eq!(
        outcome.forwarded.unwrap(),
        b"GET /a HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn response_heads_are_marked_closing_after_interim_ones() {
    let mut reply = Vec::new();
    let server = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nconnection : Keep-Alive\r\nX-A: 1\r\n\r\nrest";
    let mut reader = &server[..];
    let read = closing_head(&mut reader, &mut reply).unwrap();
    assert_eq!(read, server.len() as u64 - 4);
    assert_eq!(
        reply,
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nX-A: 1\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(reader, b"rest");
}

#[test]
fn relay_replaces_body_text_and_fixes_content_length() {
    let outcome = exchange(b"\x08http/1.1", POST, "token=[0-9]+ => token=REDACTED!");
    assert!(outcome.reply.is_ok());
    assert_eq!(outcome.inspected.unwrap(), POST);
    assert_eq!(
        outcome.forwarded.unwrap(),
        b"POST /a HTTP/1.1\r\nHost: example.org\r\nContent-Length: 24\r\nConnection: close\r\n\r\nname=ann&token=REDACTED!"
    );
}
