//! One HTTP/1.1 exchange over separate client and origin TLS sessions.
pub use crate::request::{MAX_BODY, MAX_INSPECTED};
use crate::{
    request::{decode_body, forward_chunks, request, Rest},
    tls::{Ech, EchKeys, Issuer, TlsStream},
};
use std::{
    ffi::CStr,
    io::{self, BufReader, Read, Write},
    net::TcpStream,
    time::Duration,
};

/// Relays one connection between an intercepted client socket and its origin socket.
/// The inspector receives each bounded plaintext request and may return a replacement body.
/// Its flag is true when only part of the request could be shown to it (streamed or undecodable
/// body), so it can refuse the request instead of letting rules be bypassed.
/// The forwarded request keeps its other headers and gets a matching Content-Length.
/// Apps that negotiate h2 are relayed over HTTP/2, one inspection per stream; others make one
/// HTTP/1.1 exchange. Both run over the same OpenSSL session, which also handles ECH.
/// The app's handshake comes first, so the origin is reached under the name it revealed,
/// which ECH can hide from `host` (then the outer public name).
/// Returns the bytes sent to and received from the origin and its TLS session.
pub fn relay(
    client: TcpStream,
    origin: TcpStream,
    host: &str,
    port: u16,
    server: Server<'_, '_>,
    ca_bundle: Option<&CStr>,
    mut inspect: impl FnMut(&[u8], bool) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<Transfer> {
    for socket in [&client, &origin] {
        socket.set_read_timeout(Some(Duration::from_secs(15)))?;
        socket.set_write_timeout(Some(Duration::from_secs(15)))?;
    }
    // The socket is shared with the TLS stream, so its timeouts can be relaxed later.
    let client_control = client.try_clone()?;
    let named =
        TlsStream::accept_named(client, server.ech, host, server.issue).map_err(|error| {
            // A refusal or an ECH retry is the outcome itself, not a failed step.
            if error.kind() == io::ErrorKind::PermissionDenied
                || error.to_string().starts_with(crate::tls::ECH_RETRY_SENT)
            {
                error
            } else if let Some(failure) = crate::tls::HandshakeFailure::of(&error) {
                // Keeps the ClientHello so the failure can be diagnosed.
                io::Error::other(crate::tls::HandshakeFailure {
                    message: format!("app TLS: {}", failure.message),
                    hello: failure.hello.clone(),
                })
            } else {
                stage("app TLS")(error)
            }
        })?;
    let (name, ech) = (named.name, named.ech);
    // Without decryption the handshake carries the name the helper routed by.
    if !matches!(ech, Ech::Accepted { .. }) && !name.eq_ignore_ascii_case(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("app TLS: server name {name} does not match {host}"),
        ));
    }
    // Some apps, such as Firefox, finish the handshake before ending it to retry ECH, so the
    // alert arrives with the first read.
    let retried = |error: io::Error| retry_outcome(error, &ech, &name);
    let config = (server.origin_ech)(&name, port);
    if named.h2 {
        let mut transfer = crate::http2::relay(
            named.stream,
            origin,
            &name,
            port,
            ca_bundle,
            config.as_deref(),
            inspect,
        )
        .map_err(retried)?;
        transfer.ech = ech;
        return Ok(transfer);
    }
    let mut downstream = BufReader::new(named.stream);
    let (mut upstream, origin_ech) =
        TlsStream::connect_origin(origin, &name, ca_bundle, false, config.as_deref())
            .map_err(stage("server TLS"))?;
    let captured = request(&mut downstream, &name, port)
        .map_err(retried)
        .map_err(|error| {
            if error.to_string().starts_with(crate::tls::ECH_RETRY_SENT) {
                error
            } else {
                stage("reading the request")(error)
            }
        })?;
    // Rules and the preview see a compressed body decoded. If a rule changes it, the new body is
    // sent as plain text without the Content-Encoding header.
    let decoded = match (&captured.encoding, captured.rest == Rest::None) {
        (Some(encoding), true) => decode_body(encoding, captured.body()),
        _ => None,
    };
    let partial = captured.rest != Rest::None || (captured.encoding.is_some() && decoded.is_none());
    let replacement = match &decoded {
        Some(plain) => {
            let mut view = captured.inspected[..captured.header_len].to_vec();
            view.extend_from_slice(plain);
            inspect(&view, partial)?
        }
        None => inspect(&captured.inspected, partial)?,
    };
    // Streamed bodies cannot be replaced, and neither can ones whose coding is not understood:
    // the replacement would be sent under the wrong label.
    let replacement = replacement.filter(|_| {
        captured.rest == Rest::None && (captured.encoding.is_none() || decoded.is_some())
    });
    let forwarded = captured.wire(
        replacement.as_deref().unwrap_or(captured.body()),
        replacement.is_none(),
    );
    upstream
        .write_all(&forwarded)
        .map_err(stage("sending to the server"))?;
    let mut sent = forwarded.len() as u64;
    if captured.websocket {
        // The handshake was inspected; the frames that follow are relayed as they are.
        let early = downstream.buffer().to_vec();
        let tls = upstream.description();
        let (up, down) = websocket(downstream.into_inner(), upstream, &early)
            .map_err(stage("relaying WebSocket"))?;
        return Ok(Transfer {
            sent: sent + up,
            received: down,
            tls,
            partial,
            protocol: "WebSocket",
            refused: None,
            host: name,
            ech,
            origin_ech,
        });
    }
    // Uploads and model replies can pause for minutes, so idle limits are longer from here on.
    client_control.set_read_timeout(Some(Duration::from_secs(120)))?;
    client_control.set_write_timeout(Some(Duration::from_secs(120)))?;
    // Set through the session, because an ECH retry replaces the first origin socket.
    upstream.set_timeouts(Duration::from_secs(600), Duration::from_secs(120))?;
    match captured.rest {
        Rest::None => {}
        Rest::Length(length) => {
            let copied = io::copy(&mut (&mut downstream).take(length), &mut upstream)
                .map_err(stage("sending the request body"))?;
            if copied != length {
                return Err(stage("sending the request body")(
                    io::ErrorKind::UnexpectedEof.into(),
                ));
            }
            sent += copied;
        }
        Rest::Chunked(next) => {
            // The buffered chunks go out as one chunk, then the rest as received.
            let buffered = captured.body();
            if !buffered.is_empty() {
                upstream
                    .write_all(format!("{:x}\r\n", buffered.len()).as_bytes())
                    .and_then(|()| upstream.write_all(buffered))
                    .and_then(|()| upstream.write_all(b"\r\n"))
                    .map_err(stage("sending the request body"))?;
                sent += buffered.len() as u64;
            }
            sent += forward_chunks(&mut downstream, &mut upstream, Some(next))
                .map_err(stage("sending the request body"))?;
        }
    }
    let mut downstream = downstream.into_inner();
    let mut upstream = BufReader::new(upstream);
    let head =
        closing_head(&mut upstream, &mut downstream).map_err(stage("relaying the response"))?;
    let received =
        head + io::copy(&mut upstream, &mut downstream).map_err(stage("relaying the response"))?;
    let upstream = upstream.into_inner();
    downstream.finish()?;
    Ok(Transfer {
        sent,
        received,
        tls: upstream.description(),
        partial,
        protocol: "HTTP/1.1",
        refused: None,
        host: name,
        ech,
        origin_ech,
    })
}

/// Relays the response head, marked so the app does not reuse the connection: the proxy makes
/// one exchange per connection, and a request sent on a closed one is reset. Interim (1xx)
/// heads pass unchanged. Returns the bytes read from the server.
fn closing_head(server: &mut impl io::BufRead, app: &mut impl Write) -> io::Result<u64> {
    use io::BufRead as _;
    const MAX_HEAD: usize = 64 * 1024;
    let mut read = 0;
    loop {
        let mut head = Vec::new();
        loop {
            let start = head.len();
            let n = (&mut *server)
                .take((MAX_HEAD - start) as u64)
                .read_until(b'\n', &mut head)?;
            if n == 0 || !head.ends_with(b"\n") {
                // Too long, or the server ended early: pass along what arrived.
                app.write_all(&head)?;
                return Ok(read + head.len() as u64);
            }
            if matches!(&head[start..], b"\r\n" | b"\n") {
                break;
            }
        }
        read += head.len() as u64;
        let interim = head.starts_with(b"HTTP/1.1 1") || head.starts_with(b"HTTP/1.0 1");
        if interim && !head.starts_with(b"HTTP/1.1 101") {
            app.write_all(&head)?;
            continue;
        }
        let mut lines: Vec<&[u8]> = head.split_inclusive(|&byte| byte == b'\n').collect();
        let end = lines.pop().unwrap_or(b"\r\n");
        let mut out = Vec::with_capacity(head.len() + 19);
        for line in lines {
            let name = line.split(|&byte| byte == b':').next().unwrap_or_default();
            let name = name.trim_ascii();
            if !["connection", "keep-alive", "proxy-connection"]
                .iter()
                .any(|hop| name.eq_ignore_ascii_case(hop.as_bytes()))
            {
                out.extend_from_slice(line);
            }
        }
        out.extend_from_slice(b"Connection: close\r\n");
        out.extend_from_slice(end);
        app.write_all(&out)?;
        return Ok(read);
    }
}

/// Relays both ways until either side ends, starting with bytes the app sent after its handshake.
/// Returns the bytes sent to and received from the server. The connection lasts as long as the
/// app and server keep it, as it would without the proxy.
fn websocket(app: TlsStream, server: TlsStream, early: &[u8]) -> io::Result<(u64, u64)> {
    use tokio::io::AsyncWriteExt;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let (mut app_read, mut app_write) = tokio::io::split(app.into_async()?);
        let (mut server_read, mut server_write) = tokio::io::split(server.into_async()?);
        server_write.write_all(early).await?;
        let upload = async {
            let copied = tokio::io::copy(&mut app_read, &mut server_write).await;
            let _ = server_write.shutdown().await;
            copied
        };
        let download = async {
            let copied = tokio::io::copy(&mut server_read, &mut app_write).await;
            let _ = app_write.shutdown().await;
            copied
        };
        let (mut upload, mut download) = (std::pin::pin!(upload), std::pin::pin!(download));
        // One side ending lets the other finish; one side failing ends both.
        let (up, down) = tokio::select! {
            up = &mut upload => match up {
                Ok(_) => (up, download.await),
                Err(_) => (up, Ok(0)),
            },
            down = &mut download => match down {
                Ok(_) => (upload.await, down),
                Err(_) => (Ok(0), down),
            },
        };
        // An app or server that drops the connection ends the relay rather than failing it.
        let ended = |result: io::Result<u64>| match result {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                Ok(0)
            }
            other => other,
        };
        Ok((ended(up)? + early.len() as u64, ended(down)?))
    })
}

/// The app's ECH could not be read and it ended the session to retry with the proxy's key.
fn retry_outcome(error: io::Error, ech: &Ech, outer: &str) -> io::Error {
    if matches!(ech, Ech::Grease) && error.to_string().contains(crate::tls::ECH_REQUIRED) {
        crate::tls::ech_retry_sent(outer)
    } else {
        error
    }
}

/// How the proxy presents itself to the app.
pub struct Server<'a, 'b> {
    /// The proxy's ECH key, so ECH ClientHellos can be decrypted or answered with retry configs.
    pub ech: Option<&'a EchKeys>,
    /// Issues the certificate for the name the app asked for, or refuses it with a reason.
    pub issue: &'a mut Issuer<'b>,
    /// The ECHConfigList a server publishes, by name and port, so the connection to it can
    /// keep the name encrypted.
    pub origin_ech: &'a dyn Fn(&str, u16) -> Option<Vec<u8>>,
}

/// Adds the step that failed to an error, so a failed inspection can say why.
fn stage(step: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{step}: {error}"))
}

/// What one relayed connection moved, and the TLS session the origin negotiated.
pub struct Transfer {
    pub sent: u64,
    pub received: u64,
    pub tls: Option<String>,
    /// A body was streamed or could not be decoded, so rules saw only part of it.
    pub partial: bool,
    /// HTTP version spoken with the app.
    pub protocol: &'static str,
    /// Why the inspector refused a stream, when others on the connection may have gone on.
    pub refused: Option<String>,
    /// The name the app connected to; under ECH, the decrypted inner name.
    pub host: String,
    pub ech: Ech,
    /// Whether the connection to the server used ECH.
    pub origin_ech: crate::tls::OriginEch,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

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

    pub(crate) fn pem(der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
        for (index, chunk) in der.chunks(3).enumerate() {
            let value = chunk.iter().enumerate().fold(0_u32, |all, (i, byte)| {
                all | u32::from(*byte) << (16 - 8 * i)
            });
            for i in 0..4 {
                text.push(if i <= chunk.len() {
                    char::from(TABLE[(value >> (18 - 6 * i) & 63) as usize])
                } else {
                    '='
                });
            }
            if index % 16 == 15 {
                text.push('\n');
            }
        }
        text + "\n-----END CERTIFICATE-----\n"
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
        let reply = TlsStream::connect_offering_only(client, "example.org", &bundle, alpn)
            .and_then(|mut tls| {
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
            });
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
            let mut issue = |name: &str| {
                issue_server(name, &cert, &key.0).map_err(|_| "no certificate".to_owned())
            };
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
            TlsStream::connect_offering_only(client, "example.org", &bundle, b"\x08http/1.1")
                .unwrap();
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
}
