//! Request text for display in the connection list.
use std::{fmt::Write as _, sync::OnceLock};

/// Words that mark a header, query, form, or JSON field as a credential.
const SECRET_WORDS: &str =
    "authorization|cookie|token|secret|key|password|passwd|credential|session|signature";

fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SECRET_WORDS.split('|').any(|word| name.contains(word))
}

/// Replaces values of credential-like fields in query strings, forms, and JSON strings.
fn redact_fields(text: &str) -> std::borrow::Cow<'_, str> {
    static PATTERNS: OnceLock<(regex::Regex, regex::Regex)> = OnceLock::new();
    let (json, form) = PATTERNS.get_or_init(|| {
        let json = format!(r#"(?i)("[^"\\]*(?:{SECRET_WORDS})[^"\\]*"\s*:\s*)"(?:[^"\\]|\\.)*""#);
        let form = format!(r#"(?i)((?:^|[?&;])[^=&\s"]*(?:{SECRET_WORDS})[^=&\s"]*=)[^&\s#"]*"#);
        (
            regex::Regex::new(&json).expect("valid pattern"),
            regex::Regex::new(&form).expect("valid pattern"),
        )
    });
    let first = json.replace_all(text, "$1\"[redacted]\"");
    match form.replace_all(&first, "${1}[redacted]") {
        std::borrow::Cow::Borrowed(_) => first,
        std::borrow::Cow::Owned(done) => done.into(),
    }
}

/// Request text for display: credential-like headers, query values, form fields, and JSON
/// strings are replaced, and the text is cut at 64 KiB on a character boundary.
/// Other secrets inside free text are not recognized.
pub fn redacted_preview(request: &[u8]) -> String {
    const LIMIT: usize = 65_536;
    let boundary = request.windows(4).position(|bytes| bytes == b"\r\n\r\n");
    let (head, rest) = match boundary {
        Some(end) => (&request[..end], &request[end + 4..]),
        None => (request, &[][..]),
    };
    let head = String::from_utf8_lossy(head);
    let mut out = String::new();
    for (index, line) in head.split("\r\n").enumerate() {
        match line.split_once(':') {
            Some((name, _)) if index > 0 && is_secret_name(name.trim()) => {
                out.push_str(name);
                out.push_str(": [redacted]");
            }
            _ if index == 0 => out.push_str(&redact_fields(line)),
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    out.push('\n');
    match std::str::from_utf8(rest) {
        Ok(body)
            if !body
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\r' | '\n')) =>
        {
            out.push_str(&redact_fields(body));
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
    fn binary_preview_preserves_bytes_and_redacts_headers() {
        let preview = redacted_preview(b"POST / HTTP/1.1\r\nCookie: synthetic\r\n\r\n\x00A\xff");
        assert_eq!(
            preview,
            "\n[binary body: hex]\nPOST / HTTP/1.1\nCookie: [redacted]\n\n0041ff"
        );
    }

    #[test]
    fn preview_hides_credential_like_fields() {
        let preview = redacted_preview(
            b"POST /a?api_key=one&q=2 HTTP/1.1\r\nX-Goog-Api-Key: two\r\nHost: example.org\r\n\r\n{\"password\": \"three\", \"name\": \"ann\"}",
        );
        for secret in ["one", "two", "three"] {
            assert!(!preview.contains(secret), "{secret}: {preview}");
        }
        assert!(preview.contains("q=2") && preview.contains("\"name\": \"ann\""));
        assert!(redacted_preview(b"POST / HTTP/1.1\r\n\r\ntoken=four&a=b").contains("a=b"));
    }
}
