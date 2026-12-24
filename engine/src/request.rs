//! Reading one HTTP/1.1 request: framing, size limits, chunked bodies, and content decoding.
mod budget;
mod chunked;
mod encoding;
#[cfg(test)]
mod tests;

pub(crate) use budget::Budget;
pub(crate) use chunked::forward_chunks;
pub(crate) use encoding::decode_body;

use chunked::{chunk_error, chunk_size};
use std::io::{self, BufRead, Read};

/// Request line and headers.
const MAX_HEAD: usize = 65_536;
/// Largest body held in memory for inspection and replacement. Larger bodies are streamed.
pub const MAX_BODY: usize = 32 * 1024 * 1024;
/// Largest request, headers included, that rules are applied to.
pub const MAX_INSPECTED: usize = MAX_HEAD + MAX_BODY;

/// A request that breaks HTTP/1.1 framing. The reason names the rule, never header values or
/// the path, which can carry credentials.
fn malformed(reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Malformed HTTP/1.1 request ({reason})"),
    )
}

/// Reason for a connection the app closed before its request began, as browsers do with
/// connections they opened in advance and did not need.
pub(crate) const NO_REQUEST: &str = "the app closed the connection without sending a request";

/// A well-formed request that uses a feature the relay does not handle, named so it can be told apart.
fn unsupported(feature: &str) -> io::Error {
    let feature: String = feature.chars().take(60).collect();
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Unsupported HTTP/1.1 request ({feature})"),
    )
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
    if line.ends_with(b"\r\n") {
        Ok(())
    } else if *remaining == 0 {
        Err(malformed(&format!("headers over {} KiB", MAX_HEAD / 1024)))
    } else if line.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the connection closed mid-request",
        ))
    } else {
        Err(malformed("a line not ending in CRLF"))
    }
}

/// A body that is forwarded as it arrives instead of being held for inspection.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Rest {
    None,
    Length(u64),
    /// Chunked body that outgrew the buffer. The chunk after the buffered ones has this size.
    Chunked(u64),
}

pub(crate) struct Request {
    pub(crate) _budget: Budget,
    /// Content-Encoding as received, if any.
    pub(crate) encoding: Option<String>,
    pub(crate) rest: Rest,
    /// Request line, headers, and body as received.
    pub(crate) inspected: Vec<u8>,
    /// Request line and forwarded headers, without Content-Length.
    pub(crate) head: Vec<u8>,
    pub(crate) has_length: bool,
    pub(crate) header_len: usize,
    /// A WebSocket handshake: after the reply the connection carries WebSocket frames.
    pub(crate) websocket: bool,
}

impl Request {
    pub(crate) fn body(&self) -> &[u8] {
        &self.inspected[self.header_len..]
    }

    /// The forwarded request. The original Content-Encoding is kept only when the body is the original.
    pub(crate) fn wire(&self, body: &[u8], keep_encoding: bool) -> Vec<u8> {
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
        wire.extend_from_slice(if self.websocket {
            &b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"[..]
        } else {
            b"Connection: close\r\n\r\n"
        });
        // A streamed body follows separately, in its own framing.
        if self.rest == Rest::None {
            wire.extend_from_slice(body);
        }
        wire
    }
}

pub(crate) fn request(reader: &mut impl BufRead, host: &str, port: u16) -> io::Result<Request> {
    let mut wire = Vec::new();
    let mut headers = Vec::new();
    let mut remaining = MAX_HEAD;
    let mut chunked = false;
    let mut encoding = None;
    let mut content_length = None;
    let mut has_host = false;
    let mut websocket = false;
    let mut connection_upgrade = false;
    let mut line = Vec::new();

    read_line(reader, &mut line, &mut remaining).map_err(|error| {
        if line.is_empty() && error.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(io::ErrorKind::UnexpectedEof, NO_REQUEST)
        } else {
            error
        }
    })?;
    let start = std::str::from_utf8(&line[..line.len() - 2])
        .map_err(|_| malformed("request line is not text"))?;
    let mut parts = start.split(' ');
    let (method, path, version) = (parts.next(), parts.next(), parts.next());
    let (Some(method), Some(path), Some(version), None) = (method, path, version, parts.next())
    else {
        return Err(malformed("request line is not method, target, and version"));
    };
    if method.is_empty() || !method.bytes().all(token) {
        return Err(malformed("invalid method"));
    }
    if matches!(method, "CONNECT" | "TRACE") {
        return Err(unsupported(&format!("{method} method")));
    }
    if !path.starts_with('/') {
        // Such as `*` for OPTIONS, or a full URL meant for a proxy.
        return Err(unsupported("request target that is not a path"));
    }
    if !path.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(malformed("invalid characters in the path"));
    }
    if version != "HTTP/1.1" {
        return Err(unsupported(&format!("version {version}")));
    }
    let is_get = method == "GET";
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
            .ok_or_else(|| malformed("a header line without a colon"))?;
        let (key, value) = (&line[..split], &line[split + 1..value_end]);
        if key.is_empty() || !key.iter().copied().all(token) {
            return Err(malformed("an invalid header name"));
        }
        // Tokens are ASCII.
        let key = std::str::from_utf8(key).map_err(|_| malformed("an invalid header name"))?;
        if value
            .iter()
            .any(|&byte| byte < 32 && byte != b'\t' || byte == 127)
        {
            return Err(malformed(&format!(
                "control characters in the {key} header"
            )));
        }
        let text_value = std::str::from_utf8(value).map(str::trim).unwrap_or("");
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                let authority = format!("{host}:{port}");
                if has_host {
                    return Err(malformed("more than one Host header"));
                }
                if !(text_value.eq_ignore_ascii_case(&authority)
                    || port == 443 && text_value.eq_ignore_ascii_case(host))
                {
                    // A name, not a secret; shown so a mismatch can be understood.
                    let shown: String = text_value.chars().take(80).collect();
                    return Err(unsupported(&format!(
                        "Host {shown} on a connection to {host}"
                    )));
                }
                has_host = true;
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err(malformed("more than one Content-Length"));
                }
                if text_value.is_empty() || !text_value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(malformed("invalid Content-Length"));
                }
                content_length = Some(
                    text_value
                        .parse::<usize>()
                        .map_err(|_| malformed("invalid Content-Length"))?,
                );
                continue;
            }
            "transfer-encoding" => {
                // Only plain chunked framing is understood; it is forwarded as received.
                if chunked {
                    return Err(malformed("more than one Transfer-Encoding"));
                }
                if !text_value.eq_ignore_ascii_case("chunked") {
                    let shown: String = text_value.chars().take(40).collect();
                    return Err(unsupported(&format!("Transfer-Encoding: {shown}")));
                }
                chunked = true;
                // Forwarded again only if the body has to be streamed.
                continue;
            }
            "content-encoding" => {
                if encoding.is_some() {
                    return Err(malformed("more than one Content-Encoding"));
                }
                // Forwarded again only if the body is left as it was.
                encoding = Some(text_value.to_owned());
                continue;
            }
            "upgrade" => {
                if websocket || !text_value.eq_ignore_ascii_case("websocket") {
                    return Err(unsupported(&format!("Upgrade: {text_value}")));
                }
                websocket = true;
                continue;
            }
            "expect" => return Err(unsupported(&format!("Expect: {text_value}"))),
            "trailer" => return Err(unsupported("Trailer header")),
            "connection" | "proxy-connection" => {
                for value in text_value.split(',') {
                    match value.trim().to_ascii_lowercase().as_str() {
                        "close" | "keep-alive" => {}
                        "upgrade" => connection_upgrade = true,
                        other => return Err(unsupported(&format!("Connection: {other}"))),
                    }
                }
                continue;
            }
            "proxy-authorization" | "keep-alive" | "te" => continue,
            _ => {}
        }
        wire.extend_from_slice(&line);
    }

    if !has_host {
        return Err(malformed("no Host header"));
    }
    if chunked && content_length.is_some() {
        return Err(malformed("both Content-Length and chunked framing"));
    }
    // A WebSocket handshake is a bodiless GET that asks for the upgrade in Connection too.
    if websocket && (!is_get || !connection_upgrade || chunked || content_length.unwrap_or(0) > 0) {
        return Err(unsupported(
            "WebSocket handshake that is not a bodiless GET",
        ));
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
                        return Err(chunk_error());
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
                return Err(chunk_error());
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
        websocket,
    })
}
