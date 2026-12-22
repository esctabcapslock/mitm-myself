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
    // The sockets are shared with the TLS streams, so timeouts can be relaxed later.
    let (client_control, origin_control) = (client.try_clone()?, origin.try_clone()?);
    let named = TlsStream::accept_named(client, server.ech, server.issue).map_err(|error| {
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
    if named.h2 {
        let mut transfer =
            crate::http2::relay(named.stream, origin, &name, port, ca_bundle, inspect)?;
        transfer.ech = ech;
        return Ok(transfer);
    }
    let mut downstream = BufReader::new(named.stream);
    let mut upstream = TlsStream::connect(origin, &name, ca_bundle).map_err(stage("server TLS"))?;
    let captured = request(&mut downstream, &name, port).map_err(stage("reading the request"))?;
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
    // Uploads and model replies can pause for minutes, so idle limits are longer from here on.
    client_control.set_read_timeout(Some(Duration::from_secs(120)))?;
    client_control.set_write_timeout(Some(Duration::from_secs(120)))?;
    origin_control.set_read_timeout(Some(Duration::from_secs(600)))?;
    origin_control.set_write_timeout(Some(Duration::from_secs(120)))?;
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
    let received =
        io::copy(&mut upstream, &mut downstream).map_err(stage("relaying the response"))?;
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
    })
}

/// How the proxy presents itself to the app.
pub struct Server<'a, 'b> {
    /// The proxy's ECH key, so ECH ClientHellos can be decrypted or answered with retry configs.
    pub ech: Option<&'a EchKeys>,
    /// Issues the certificate for the name the app asked for, or refuses it with a reason.
    pub issue: &'a mut Issuer<'b>,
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
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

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
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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

    const GET: &[u8] = b"GET /a HTTP/1.1\r\nHost: example.org\r\n\r\n";
    const POST: &[u8] =
        b"POST /a HTTP/1.1\r\nHost: example.org\r\nContent-Length: 20\r\n\r\nname=ann&token=12345";

    #[test]
    fn relay_inspects_and_forwards_an_http_1_1_exchange() {
        let outcome = exchange(b"\x08http/1.1", GET, "");
        let reply = String::from_utf8(outcome.reply.unwrap()).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(reply.ends_with("ok"));
        assert_eq!(outcome.inspected.unwrap(), GET);
        assert_eq!(
            outcome.forwarded.unwrap(),
            b"GET /a HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"
        );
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
