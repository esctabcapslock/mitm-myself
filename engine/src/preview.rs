//! Request text for display in the connection list.
use std::fmt::Write as _;

/// Request text for display, kept as received (the vault encrypts it): headers with line
/// breaks normalized, then the body as text or hex, cut at 64 KiB on a character boundary.
pub fn request_preview(request: &[u8]) -> String {
    const LIMIT: usize = 65_536;
    let boundary = request.windows(4).position(|bytes| bytes == b"\r\n\r\n");
    let (head, rest) = match boundary {
        Some(end) => (&request[..end], &request[end + 4..]),
        None => (request, &[][..]),
    };
    let head = String::from_utf8_lossy(head);
    let mut out = String::new();
    for line in head.split("\r\n") {
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    match std::str::from_utf8(rest) {
        Ok(body)
            if !body
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\r' | '\n')) =>
        {
            out.push_str(body);
        }
        _ => {
            const BINARY_PREFIX: &str = "\n[binary body: hex]\n";
            out.insert_str(0, BINARY_PREFIX);
            let count = rest.len().min(LIMIT.saturating_sub(out.len()) / 2);
            for byte in &rest[..count] {
                write!(out, "{byte:02x}").expect("writing to a string succeeds");
            }
            if count < rest.len() && out.len() <= LIMIT {
                out.push_str("\n… (truncated)");
                return out;
            }
        }
    }
    if out.len() > LIMIT {
        let mut end = LIMIT;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("\n… (truncated)");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_preview_preserves_bytes() {
        let preview = request_preview(b"POST / HTTP/1.1\r\nCookie: synthetic\r\n\r\n\x00A\xff");
        assert_eq!(
            preview,
            "\n[binary body: hex]\nPOST / HTTP/1.1\nCookie: synthetic\n\n0041ff"
        );
    }

    #[test]
    fn text_preview_is_kept_as_received() {
        let preview = request_preview(
            b"POST /a?api_key=one HTTP/1.1\r\nAuthorization: Bearer two\r\n\r\n{\"password\": \"three\"}",
        );
        assert_eq!(
            preview,
            "POST /a?api_key=one HTTP/1.1\nAuthorization: Bearer two\n\n{\"password\": \"three\"}"
        );
    }

    #[test]
    fn long_preview_is_cut_on_a_character_boundary() {
        let body = "é".repeat(40_000);
        let preview = request_preview(format!("POST / HTTP/1.1\r\n\r\n{body}").as_bytes());
        assert!(preview.ends_with("\n… (truncated)") && preview.len() < 65_600);
    }
}
