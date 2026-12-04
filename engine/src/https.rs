//! One HTTP/1.1 exchange over separate client and origin TLS sessions.
use crate::{certificate::Identity, tls::TlsStream};
use std::{
    ffi::CStr,
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    time::Duration,
};

const MAX_REQUEST: usize = 65_536;

fn invalid_request() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Unsupported HTTP/1.1 request")
}

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn read_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    remaining: &mut usize,
) -> io::Result<()> {
    line.clear();
    let bytes = reader.take(*remaining as u64).read_until(b'\n', line)?;
    *remaining -= bytes;
    if !line.ends_with(b"\r\n") {
        return Err(invalid_request());
    }
    Ok(())
}

struct Request {
    /// Request line, headers, and body as received.
    inspected: Vec<u8>,
    /// Request line and forwarded headers, without Content-Length.
    head: Vec<u8>,
    has_length: bool,
    header_len: usize,
}

impl Request {
    fn body(&self) -> &[u8] {
        &self.inspected[self.header_len..]
    }

    fn wire(&self, body: &[u8]) -> Vec<u8> {
        let mut wire = self.head.clone();
        if self.has_length {
            wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        wire.extend_from_slice(b"Connection: close\r\n\r\n");
        wire.extend_from_slice(body);
        wire
    }
}

fn request(reader: &mut impl BufRead, host: &str, port: u16) -> io::Result<Request> {
    let mut wire = Vec::new();
    let mut headers = Vec::new();
    let mut remaining = MAX_REQUEST;
    let mut content_length = None;
    let mut has_host = false;
    let mut line = Vec::new();

    read_line(reader, &mut line, &mut remaining)?;
    let start = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| invalid_request())?;
    let mut parts = start.split(' ');
    let method = parts.next().ok_or_else(invalid_request)?;
    let path = parts.next().ok_or_else(invalid_request)?;
    if method.is_empty()
        || !method.bytes().all(token)
        || matches!(method, "CONNECT" | "TRACE")
        || !path.starts_with('/')
        || !path.bytes().all(|byte| byte.is_ascii_graphic())
        || parts.next() != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        return Err(invalid_request());
    }
    wire.extend_from_slice(&line);
    headers.extend_from_slice(&line);

    loop {
        read_line(reader, &mut line, &mut remaining)?;
        headers.extend_from_slice(&line);
        if line == b"\r\n" {
            break;
        }
        let value_end = line.len() - 2;
        let split = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or_else(invalid_request)?;
        let (key, value) = (&line[..split], &line[split + 1..value_end]);
        if key.is_empty()
            || !key.iter().copied().all(token)
            || value
                .iter()
                .any(|&byte| byte < 32 && byte != b'\t' || byte == 127)
        {
            return Err(invalid_request());
        }
        let key = std::str::from_utf8(key).map_err(|_| invalid_request())?;
        let text_value = std::str::from_utf8(value).map(str::trim).unwrap_or("");
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                let authority = format!("{host}:{port}");
                if has_host
                    || !(text_value.eq_ignore_ascii_case(&authority)
                        || port == 443 && text_value.eq_ignore_ascii_case(host))
                {
                    return Err(invalid_request());
                }
                has_host = true;
            }
            "content-length" => {
                if content_length.is_some()
                    || text_value.is_empty()
                    || !text_value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(invalid_request());
                }
                content_length = Some(text_value.parse::<usize>().map_err(|_| invalid_request())?);
                continue;
            }
            "transfer-encoding" | "upgrade" | "expect" | "trailer" => return Err(invalid_request()),
            "connection" | "proxy-connection" => {
                if !text_value.split(',').all(|value| {
                    matches!(
                        value.trim().to_ascii_lowercase().as_str(),
                        "close" | "keep-alive"
                    )
                }) {
                    return Err(invalid_request());
                }
                continue;
            }
            "proxy-authorization" | "keep-alive" | "te" => continue,
            _ => {}
        }
        wire.extend_from_slice(&line);
    }

    let body_len = content_length.unwrap_or(0);
    if !has_host || body_len > remaining {
        return Err(invalid_request());
    }
    let header_len = headers.len();
    headers.resize(header_len + body_len, 0);
    reader.read_exact(&mut headers[header_len..])?;
    Ok(Request {
        inspected: headers,
        head: wire,
        has_length: content_length.is_some(),
        header_len,
    })
}

/// Relays one exchange between an intercepted client socket and its origin socket.
/// The inspector receives the exact bounded plaintext request and may return a replacement body.
/// The forwarded request keeps its other headers and gets a matching Content-Length.
pub fn relay(
    client: TcpStream,
    origin: TcpStream,
    host: &str,
    port: u16,
    identity: &Identity,
    ca_bundle: Option<&CStr>,
    inspect: impl FnOnce(&[u8]) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<()> {
    for socket in [&client, &origin] {
        socket.set_read_timeout(Some(Duration::from_secs(15)))?;
        socket.set_write_timeout(Some(Duration::from_secs(15)))?;
    }
    let mut upstream = TlsStream::connect(origin, host, ca_bundle)?;
    let mut downstream = BufReader::new(TlsStream::accept(client, identity)?);
    let captured = request(&mut downstream, host, port)?;
    let replacement = inspect(&captured.inspected)?;
    upstream.write_all(&captured.wire(replacement.as_deref().unwrap_or(captured.body())))?;
    let mut downstream = downstream.into_inner();
    io::copy(&mut upstream, &mut downstream)?;
    downstream.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_rejects_ambiguous_framing_and_wrong_authority() {
        for headers in [
            "Host: other.example\r\n",
            "Host: example.org\r\nContent-Length: 0\r\nContent-Length: 0\r\n",
            "Host: example.org\r\nTransfer-Encoding: chunked\r\n",
        ] {
            let input = format!("POST / HTTP/1.1\r\n{headers}\r\n");
            assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
        }

        let input = b"POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\npingGET";
        let parsed = request(&mut input.as_slice(), "example.org", 443).unwrap();
        assert_eq!(parsed.inspected, &input[..input.len() - 3]);
        let wire = parsed.wire(parsed.body());
        assert!(wire.ends_with(b"Content-Length: 4\r\nConnection: close\r\n\r\nping"));
        assert!(parsed
            .wire(b"longer")
            .ends_with(b"Content-Length: 6\r\nConnection: close\r\n\r\nlonger"));
    }

    const H2: &[u8] = b"\x02h2";

    fn pem(der: &[u8]) -> String {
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
        let origin_leaf = Identity {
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
            let _ = relay(
                client,
                origin,
                "example.org",
                443,
                &leaf,
                Some(&relay_bundle),
                |request| {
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

    #[test]
    fn relay_refuses_clients_that_offer_only_h2() {
        let outcome = exchange(H2, GET, "");
        assert!(outcome.reply.is_err());
        assert!(outcome.inspected.is_none());
    }
}
