//! One HTTP/1.1 exchange over separate client and origin TLS sessions.
use crate::{certificate::Identity, tls::TlsStream};
use std::{
    ffi::CStr,
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

/// Request line and headers.
const MAX_HEAD: usize = 65_536;
/// Largest body held in memory for inspection and replacement. Larger bodies are streamed.
pub const MAX_BODY: usize = 32 * 1024 * 1024;
/// Largest request, headers included, that rules are applied to.
pub const MAX_INSPECTED: usize = MAX_HEAD + MAX_BODY;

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

/// Bytes all connections may hold in request buffers together. A body that does not fit is
/// streamed without inspection instead of growing memory without bound.
const BUFFER_BUDGET: usize = 256 * 1024 * 1024;
static BUFFERED: AtomicUsize = AtomicUsize::new(0);

/// A share of the buffer budget, returned when dropped.
#[derive(Default)]
struct Budget(usize);

impl Budget {
    fn take(&mut self, bytes: usize) -> bool {
        let mut used = BUFFERED.load(Ordering::Relaxed);
        loop {
            if used.saturating_add(bytes) > BUFFER_BUDGET {
                return false;
            }
            match BUFFERED.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.0 += bytes;
                    return true;
                }
                Err(now) => used = now,
            }
        }
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        BUFFERED.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// A body that is forwarded as it arrives instead of being held for inspection.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Rest {
    None,
    Length(u64),
    /// Chunked body that outgrew the buffer. The chunk after the buffered ones has this size.
    Chunked(u64),
}

struct Request {
    _budget: Budget,
    /// Content-Encoding as received, if any.
    encoding: Option<String>,
    rest: Rest,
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

    /// The forwarded request. The original Content-Encoding is kept only when the body is the original.
    fn wire(&self, body: &[u8], keep_encoding: bool) -> Vec<u8> {
        let mut wire = self.head.clone();
        if let (true, Some(encoding)) = (keep_encoding, &self.encoding) {
            wire.extend_from_slice(format!("Content-Encoding: {encoding}\r\n").as_bytes());
        }
        if let Rest::Length(length) = self.rest {
            wire.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        } else if matches!(self.rest, Rest::Chunked(_)) {
            wire.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        } else if self.has_length {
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
    let mut remaining = MAX_HEAD;
    let mut chunked = false;
    let mut encoding = None;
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
            "transfer-encoding" => {
                // Only plain chunked framing is understood; it is forwarded as received.
                if chunked || !text_value.eq_ignore_ascii_case("chunked") {
                    return Err(invalid_request());
                }
                chunked = true;
                // Forwarded again only if the body has to be streamed.
                continue;
            }
            "content-encoding" => {
                if encoding.is_some() {
                    return Err(invalid_request());
                }
                // Forwarded again only if the body is left as it was.
                encoding = Some(text_value.to_owned());
                continue;
            }
            "upgrade" | "expect" | "trailer" => return Err(invalid_request()),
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

    if !has_host || (chunked && content_length.is_some()) {
        return Err(invalid_request());
    }
    let body_len = content_length.unwrap_or(0);
    let header_len = headers.len();
    let mut rest = Rest::None;
    let mut budget = Budget::default();
    let mut has_length = content_length.is_some();
    if chunked {
        // Decoded into one buffered body so it can be inspected and replaced like any other.
        // A body that outgrows the buffer is streamed from the next chunk on.
        has_length = true;
        let mut line = Vec::new();
        let mut total = 0usize;
        loop {
            let size = chunk_size(reader, &mut line)?;
            if size == 0 {
                loop {
                    line.clear();
                    if reader.by_ref().take(4096).read_until(b'\n', &mut line)? == 0
                        || !line.ends_with(b"\r\n")
                    {
                        return Err(invalid_request());
                    }
                    if line == b"\r\n" {
                        break;
                    }
                }
                break;
            }
            if (total as u64).saturating_add(size) > MAX_BODY as u64 || !budget.take(size as usize)
            {
                rest = Rest::Chunked(size);
                has_length = false;
                break;
            }
            let start = headers.len();
            headers.resize(start + size as usize, 0);
            reader.read_exact(&mut headers[start..])?;
            let mut end = [0u8; 2];
            reader.read_exact(&mut end)?;
            if &end != b"\r\n" {
                return Err(invalid_request());
            }
            total += size as usize;
        }
    } else if body_len > MAX_BODY || !budget.take(body_len) {
        rest = Rest::Length(body_len as u64);
    } else {
        headers.resize(header_len + body_len, 0);
        reader.read_exact(&mut headers[header_len..])?;
    }
    Ok(Request {
        _budget: budget,
        encoding,
        rest,
        inspected: headers,
        head: wire,
        has_length,
        header_len,
    })
}

/// Reads at most the buffer limit, or `None` if the data is invalid or larger.
fn read_limited(reader: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= MAX_BODY).then_some(out)
}

/// Decodes a body that carries gzip, deflate, br, or zstd, or a list of them.
/// Returns `None` for an unknown coding or invalid data.
fn decode_body(encoding: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut current = std::borrow::Cow::Borrowed(data);
    // The list is in the order the codings were applied, so undo them from the end.
    for coding in encoding.rsplit(',') {
        current = match coding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => current,
            "gzip" | "x-gzip" => read_limited(flate2::read::MultiGzDecoder::new(&*current))?.into(),
            // Some senders omit the zlib wrapper that HTTP calls for.
            "deflate" => read_limited(flate2::read::ZlibDecoder::new(&*current))
                .or_else(|| read_limited(flate2::read::DeflateDecoder::new(&*current)))?
                .into(),
            "br" => read_limited(brotli_decompressor::Decompressor::new(&*current, 4096))?.into(),
            "zstd" => {
                read_limited(ruzstd::decoding::StreamingDecoder::new(&*current).ok()?)?.into()
            }
            _ => return None,
        };
    }
    Some(current.into_owned())
}

/// Relays one exchange between an intercepted client socket and its origin socket.
/// The inspector receives the exact bounded plaintext request and may return a replacement body.
/// The forwarded request keeps its other headers and gets a matching Content-Length.
/// Returns the bytes sent to and received from the origin and its TLS session.
pub fn relay(
    client: TcpStream,
    origin: TcpStream,
    host: &str,
    port: u16,
    identity: &Identity,
    ca_bundle: Option<&CStr>,
    inspect: impl FnOnce(&[u8]) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<Transfer> {
    for socket in [&client, &origin] {
        socket.set_read_timeout(Some(Duration::from_secs(15)))?;
        socket.set_write_timeout(Some(Duration::from_secs(15)))?;
    }
    // The sockets are shared with the TLS streams, so timeouts can be relaxed later.
    let (client_control, origin_control) = (client.try_clone()?, origin.try_clone()?);
    let mut upstream = TlsStream::connect(origin, host, ca_bundle).map_err(stage("server TLS"))?;
    let mut downstream = BufReader::new(
        TlsStream::accept(client, identity)
            .map_err(stage("app TLS (certificate not accepted?)"))?,
    );
    let captured = request(&mut downstream, host, port).map_err(stage("reading the request"))?;
    // Rules and the preview see a compressed body decoded. If a rule changes it, the new body is
    // sent as plain text without the Content-Encoding header.
    let decoded = match (&captured.encoding, captured.rest == Rest::None) {
        (Some(encoding), true) => decode_body(encoding, captured.body()),
        _ => None,
    };
    let replacement = match &decoded {
        Some(plain) => {
            let mut view = captured.inspected[..captured.header_len].to_vec();
            view.extend_from_slice(plain);
            inspect(&view)?
        }
        None => inspect(&captured.inspected)?,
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
        partial: captured.rest != Rest::None || (captured.encoding.is_some() && decoded.is_none()),
    })
}

/// Adds the step that failed to an error, so a failed inspection can say why.
fn stage(step: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{step}: {error}"))
}

/// Reads one chunk-size line, ignoring extensions.
fn chunk_size(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<u64> {
    line.clear();
    if reader.by_ref().take(4096).read_until(b'\n', line)? == 0 || !line.ends_with(b"\r\n") {
        return Err(invalid_request());
    }
    std::str::from_utf8(&line[..line.len() - 2])
        .ok()
        .and_then(|text| text.split(';').next())
        .map(str::trim)
        // `from_str_radix` also takes a sign; framing allows hex digits only.
        .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|text| u64::from_str_radix(text, 16).ok())
        // Keeps `size + 2` and the casts below from overflowing.
        .filter(|size| *size <= i64::MAX as u64)
        .ok_or_else(invalid_request)
}

/// Forwards chunked framing as received, starting at a chunk of known size if given.
/// Returns the bytes written.
fn forward_chunks(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    mut first: Option<u64>,
) -> io::Result<u64> {
    let mut written = 0u64;
    let mut line = Vec::new();
    loop {
        let size = match first.take() {
            Some(size) => size,
            None => chunk_size(reader, &mut line)?,
        };
        let head = format!("{size:x}\r\n");
        writer.write_all(head.as_bytes())?;
        written += head.len() as u64;
        if size == 0 {
            // Optional trailers end with an empty line.
            loop {
                line.clear();
                if reader.by_ref().take(4096).read_until(b'\n', &mut line)? == 0
                    || !line.ends_with(b"\r\n")
                {
                    return Err(invalid_request());
                }
                writer.write_all(&line)?;
                written += line.len() as u64;
                if line == b"\r\n" {
                    return Ok(written);
                }
            }
        }
        // The chunk data and its closing CRLF.
        let wanted = size.checked_add(2).ok_or_else(invalid_request)?;
        let copied = io::copy(&mut reader.by_ref().take(wanted), writer)?;
        if copied != wanted {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        written += copied;
    }
}

/// What one relayed exchange moved, and the TLS session the origin negotiated.
pub struct Transfer {
    pub sent: u64,
    pub received: u64,
    pub tls: Option<String>,
    /// The body was streamed or could not be decoded, so rules saw only part of it.
    pub partial: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn compressed_bodies_are_decoded_and_bad_ones_are_left_alone() {
        let text = br#"{"messages":[{"content":"hello hello hello"}]}"#;
        // Made with the reference encoders of each format.
        let samples = [
            ("gzip", {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(text).unwrap();
                encoder.finish().unwrap()
            }),
            ("deflate", from_hex("789cab56ca4d2d2e4e4c4f2d56b28aae564acecf2b49cd2b51b252ca48cdc9c9574022956a636b01868b10b8")),
            ("deflate", from_hex("ab56ca4d2d2e4e4c4f2d56b28aae564acecf2b49cd2b51b252ca48cdc9c9574022956a636b01")),
            ("br", from_hex("1b2d00f88dd315f32384752f45b6f652a7ab0f36e0442cc9f2c1ef034800051cac47532c3db901")),
            ("zstd", from_hex("28b52ffd202e55010034027b226d65737361676573223a5b7b22636f6e74656e74223a2268656c6c6f20227d5d7d0100c7284e")),
        ];
        for (coding, packed) in samples {
            assert_ne!(packed, text, "{coding}");
            assert_eq!(
                decode_body(coding, &packed).as_deref(),
                Some(&text[..]),
                "{coding}"
            );
        }
        // Codings listed in order are undone from the end.
        let gzipped = {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(text).unwrap();
            encoder.finish().unwrap()
        };
        assert_eq!(
            decode_body("identity, gzip", &gzipped).as_deref(),
            Some(&text[..])
        );
        for (coding, data) in [
            ("gzip", &b"not gzip"[..]),
            ("br", b"\xff\xff"),
            ("zstd", b"nope"),
            ("compress", b"x"),
        ] {
            assert!(decode_body(coding, data).is_none(), "{coding}");
        }

        let input = format!(
            "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Encoding: GZip\r\nContent-Length: {}\r\n\r\n",
            gzipped.len()
        );
        let mut bytes = input.into_bytes();
        bytes.extend_from_slice(&gzipped);
        let parsed = request(&mut bytes.as_slice(), "example.org", 443).unwrap();
        assert_eq!(parsed.encoding.as_deref(), Some("GZip"));
        assert_eq!(parsed.body(), gzipped);
        // The header is kept for the original body and dropped for a replacement.
        assert!(String::from_utf8_lossy(&parsed.wire(parsed.body(), true))
            .contains("Content-Encoding: GZip\r\n"));
        assert!(!String::from_utf8_lossy(&parsed.wire(b"new", false)).contains("Content-Encoding"));
    }

    #[test]
    fn large_bodies_stream_and_chunked_bodies_are_decoded() {
        let large = format!(
            "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let parsed = request(&mut large.as_bytes(), "example.org", 443).unwrap();
        assert_eq!(parsed.rest, Rest::Length(MAX_BODY as u64 + 1));
        assert!(parsed.body().is_empty());
        let wire = parsed.wire(&[], true);
        assert!(wire.ends_with(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_BODY + 1
            )
            .as_bytes()
        ));

        // Small chunked bodies are joined, so rules see them whole and a length is sent.
        let chunked = b"POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n3;x=1\r\npon\r\n0\r\nTrail: 1\r\n\r\n";
        let parsed = request(&mut chunked.as_slice(), "example.org", 443).unwrap();
        assert_eq!(parsed.rest, Rest::None);
        assert_eq!(parsed.body(), b"pingpon");
        let wire = parsed.wire(parsed.body(), true);
        assert!(!String::from_utf8_lossy(&wire).contains("Transfer-Encoding"));
        assert!(wire.ends_with(b"Content-Length: 7\r\nConnection: close\r\n\r\npingpon"));

        // Bad framing is rejected.
        for bad in ["zz\r\n", "4\r\nping", "4\r\npingXX"] {
            let input = format!(
                "POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n{bad}"
            );
            assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
        }

        // The rest of an oversized chunked body is forwarded as received.
        let mut out = Vec::new();
        let written =
            forward_chunks(&mut b"ping\r\n0\r\n\r\n".as_slice(), &mut out, Some(4)).unwrap();
        assert_eq!(out, b"4\r\nping\r\n0\r\n\r\n");
        assert_eq!(written, out.len() as u64);
    }

    #[test]
    fn oversized_chunk_sizes_and_duplicate_encodings_are_rejected() {
        for bad in [
            "4\r\nping\r\nffffffffffffffff\r\n",
            "+4\r\nping\r\n0\r\n\r\n",
            "ffffffffffffffff\r\n",
        ] {
            let input = format!(
                "POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n{bad}"
            );
            // Must fail or stream, never panic or allocate the claimed size.
            let _ = request(&mut input.as_bytes(), "example.org", 443);
        }
        let input = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\n\r\n";
        assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
        let mut out = Vec::new();
        assert!(forward_chunks(&mut b"".as_slice(), &mut out, Some(u64::MAX)).is_err());
    }

    #[test]
    fn request_rejects_ambiguous_framing_and_wrong_authority() {
        for headers in [
            "Host: other.example\r\n",
            "Host: example.org\r\nContent-Length: 0\r\nContent-Length: 0\r\n",
            "Host: example.org\r\nTransfer-Encoding: gzip, chunked\r\n",
            "Host: example.org\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n",
        ] {
            let input = format!("POST / HTTP/1.1\r\n{headers}\r\n");
            assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
        }

        let input = b"POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\npingGET";
        let parsed = request(&mut input.as_slice(), "example.org", 443).unwrap();
        assert_eq!(parsed.inspected, &input[..input.len() - 3]);
        let wire = parsed.wire(parsed.body(), true);
        assert!(wire.ends_with(b"Content-Length: 4\r\nConnection: close\r\n\r\nping"));
        assert!(parsed
            .wire(b"longer", false)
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
