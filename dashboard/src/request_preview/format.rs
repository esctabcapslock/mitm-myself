//! Formats bodies: indented JSON and source, hex dumps, and JSON tokens to color.
use std::fmt::Write as _;

#[derive(Clone, Copy)]
pub(super) enum Token {
    Key,
    String,
    Number,
    Literal,
    Punctuation,
}

pub(super) fn format_source(mime: &str, body: &str) -> Option<String> {
    let language = match mime {
        "text/html" => tidy::Language::Html,
        "application/xml" | "text/xml" => tidy::Language::Xml,
        mime if mime.ends_with("+xml") => tidy::Language::Xml,
        "text/javascript"
        | "application/javascript"
        | "text/ecmascript"
        | "application/ecmascript"
        | "application/x-javascript" => tidy::Language::hint("js")?,
        "text/css" => tidy::Language::hint("css")?,
        "application/yaml" | "application/x-yaml" | "text/yaml" | "text/x-yaml" => {
            tidy::Language::Yaml
        }
        mime if mime.ends_with("+yaml") => tidy::Language::Yaml,
        _ => return None,
    };
    let mut options = tidy::Options::default();
    options.xml.whitespace = tidy::Whitespace::Auto;
    let formatted =
        tidy::format(body, language, &options, None, &mut tidy::embed::Verbatim).ok()?;
    (formatted.len() <= 256 * 1024).then_some(formatted)
}

pub(super) fn decode_hex(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.len().is_multiple_of(2) {
        return None;
    }
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[high, low]| {
            let high = char::from(high).to_digit(16)?;
            let low = char::from(low).to_digit(16)?;
            Some((high * 16 + low) as u8)
        })
        .collect()
}

pub(super) fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        write!(out, "{:08x}  ", row * 16).expect("writing to a string succeeds");
        for byte in chunk {
            write!(out, "{byte:02x} ").expect("writing to a string succeeds");
        }
        out.push_str(&"   ".repeat(16 - chunk.len()));
        out.push_str(" |");
        for &byte in chunk {
            out.push(if (b' '..=b'~').contains(&byte) {
                char::from(byte)
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

pub(super) fn json_tokens(json: &str) -> Vec<(std::ops::Range<usize>, Token)> {
    let bytes = json.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let start = index;
        index += 1;
        let token = match byte {
            b'"' => {
                while let Some(&byte) = bytes.get(index) {
                    index += 1;
                    match byte {
                        // A cut preview can end in the middle of an escape.
                        b'\\' => index = (index + 1).min(bytes.len()),
                        b'"' => break,
                        _ => {}
                    }
                }
                if json[index..].trim_start().starts_with(':') {
                    Token::Key
                } else {
                    Token::String
                }
            }
            b'{' | b'}' | b'[' | b']' | b':' | b',' => Token::Punctuation,
            byte if byte.is_ascii_whitespace() => continue,
            _ => {
                while bytes.get(index).is_some_and(|byte| {
                    !byte.is_ascii_whitespace() && !matches!(byte, b',' | b']' | b'}')
                }) {
                    index += 1;
                }
                if matches!(byte, b't' | b'f' | b'n') {
                    Token::Literal
                } else {
                    Token::Number
                }
            }
        };
        tokens.push((start..index, token));
    }
    tokens
}

/// Indents JSON, keeping key order, duplicate keys and number spelling. Unless `partial`, the
/// body must be valid; a partial one is indented as far as it goes.
pub(super) fn format_json(body: &str, partial: bool) -> Option<String> {
    if !partial {
        serde_json::from_str::<Box<serde_json::value::RawValue>>(body).ok()?;
    }
    let tokens = json_tokens(body);
    let mut out = String::new();
    let mut depth = 0usize;
    let mut previous = "";
    for (range, _) in &tokens {
        let token = &body[range.clone()];
        if matches!(token, "}" | "]") {
            depth = if partial {
                depth.saturating_sub(1)
            } else {
                depth.checked_sub(1)?
            };
        }
        if (matches!(previous, "{" | "[" | ",") || matches!(token, "}" | "]"))
            && !matches!((previous, token), ("{", "}") | ("[", "]"))
        {
            out.push('\n');
            out.push_str(&"  ".repeat(depth));
        }
        out.push_str(token);
        if out.len() > 256 * 1024 {
            return None;
        }
        match token {
            "{" | "[" => {
                depth += 1;
                if depth > 128 {
                    return None;
                }
            }
            ":" => out.push(' '),
            _ => {}
        }
        previous = token;
    }
    Some(out)
}
