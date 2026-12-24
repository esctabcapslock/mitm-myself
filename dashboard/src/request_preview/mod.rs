//! A stored request, prepared for viewing.
mod format;
mod text_layout;
mod viewer;

use format::{decode_hex, format_json, format_source, json_tokens, Token};
use std::cell::OnceCell;

const BINARY_PREFIX: &str = "\n[binary body: hex]\n";
const TRUNCATED: &str = "\n… (truncated)";

pub struct Preview {
    request: String,
    formatted: Option<String>,
    binary: Option<Vec<u8>>,
    hex: OnceCell<String>,
    segments: Vec<(std::ops::Range<usize>, Token)>,
    body_start: usize,
    truncated: bool,
}

impl Preview {
    pub fn new(stored: String) -> Self {
        let encoded = stored.strip_prefix(BINARY_PREFIX);
        let request = encoded.unwrap_or(&stored);
        let truncated = request.ends_with(TRUNCATED);
        let body_start = request
            .split_once("\n\n")
            .map_or(request.len(), |(head, _)| head.len() + 2);
        let body = &request[body_start..];
        let binary = encoded.and_then(|_| decode_hex(body.strip_suffix(TRUNCATED).unwrap_or(body)));
        let mime = request[..body_start]
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| {
                value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            });
        let mime = mime.as_deref().unwrap_or("");
        let complete = body.strip_suffix(TRUNCATED).unwrap_or(body);
        let typed_json =
            matches!(mime, "application/json" | "text/json") || mime.ends_with("+json");
        // Untyped bodies count as JSON only when they parse.
        let is_json = typed_json
            || (complete.trim_start().starts_with(['{', '['])
                && serde_json::from_str::<Box<serde_json::value::RawValue>>(complete).is_ok());
        let formatted = if encoded.is_some() || complete.trim().is_empty() {
            None
        } else if is_json {
            // A truncated preview cannot parse, so it is indented as far as it goes.
            format_json(complete, truncated)
        } else if truncated {
            None
        } else {
            format_source(mime, body)
        };
        let segments = if is_json {
            formatted.as_deref().map_or_else(Vec::new, json_tokens)
        } else {
            Vec::new()
        };
        let request = match &binary {
            Some(bytes) => {
                let mut raw = request[..body_start].to_owned();
                raw.push_str(&String::from_utf8_lossy(bytes).replace('\0', "\u{FFFD}"));
                if truncated {
                    raw.push_str(TRUNCATED);
                }
                raw
            }
            None => request.to_owned(),
        };
        Self {
            request,
            formatted,
            binary,
            hex: OnceCell::new(),
            segments,
            body_start,
            truncated,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.request.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{format::hex_dump, text_layout::hanging_indent, *};
    use eframe::egui;

    #[test]
    fn json_preview_preserves_order_duplicates_and_escapes() {
        let source = r#"{"z":1e999,"z":"a\\b","a":[true,null,{}]}"#;
        let preview = Preview::new(format!(
            "POST / HTTP/1.1\ncontent-type: Application/Example+JSON; charset=utf-8\n\n{source}"
        ));
        assert_eq!(
            preview.formatted.as_deref(),
            Some(concat!(
                "{\n  \"z\": 1e999,\n",
                "  \"z\": \"a\\\\b\",\n",
                "  \"a\": [\n    true,\n    null,\n    {}\n  ]\n}"
            ))
        );
        assert!(format_json("{\"a\":", false).is_none());
        // A truncated preview is still indented.
        assert_eq!(
            format_json("{\"a\":[1,{\"b\":\"cut", true).as_deref(),
            Some("{\n  \"a\": [\n    1,\n    {\n      \"b\": \"cut")
        );
        // The cut can fall between a backslash and the character it escapes.
        assert_eq!(
            format_json("{\"a\":\"cut\\", true).as_deref(),
            Some("{\n  \"a\": \"cut\\")
        );
    }

    #[test]
    fn structured_previews_insert_line_breaks_and_keep_the_raw_request() {
        for (mime, body, expected) in [
            (
                "application/example+xml",
                "<root><item/><item/></root>",
                "  <item",
            ),
            (
                "text/html",
                "<main><p>One</p><p>Two</p></main>",
                "  <p>Two</p>",
            ),
            (
                "application/javascript",
                "function run(){return 1;}",
                "  return 1;",
            ),
            ("text/css", "body{color:red}", "  color: red;"),
            ("application/yaml", "sample: {one: 1, two: 2}", "one: 1"),
        ] {
            let raw = format!("POST / HTTP/1.1\nContent-Type: {mime}; charset=utf-8\n\n{body}");
            let preview = Preview::new(raw.clone());
            let formatted = preview.formatted.as_deref().unwrap();
            assert_ne!(formatted.trim_end(), body, "{mime}");
            assert!(formatted.contains(expected), "{mime}: {formatted}");
            assert_eq!(preview.request, raw);
        }
    }

    #[test]
    fn wrapped_rows_continue_at_their_line_indentation() {
        let context = egui::Context::default();
        let mut rows = Vec::new();
        let mut output = context.run_ui(egui::RawInput::default(), |ui| {
            let font = egui::FontId::monospace(13.0);
            let text = "top\n    words words words words words words words words words\nend";
            let mut job = egui::text::LayoutJob::single_section(
                text.to_owned(),
                egui::TextFormat::simple(font.clone(), egui::Color32::WHITE),
            );
            let space = ui.fonts_mut(|fonts| fonts.glyph_width(&font, ' '));
            hanging_indent(&mut job, space, 160.0);
            job.wrap.max_width = 160.0;
            let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
            rows = galley
                .rows
                .iter()
                .map(|row| {
                    (
                        row.pos.x + row.row.glyphs.first().map_or(0.0, |glyph| glyph.pos.x),
                        row.ends_with_newline,
                    )
                })
                .collect();
            rows.push((space * 4.0, false));
        });
        // The frame's font texture is not uploaded anywhere in a test.
        output.textures_delta.clear();
        let indent = rows.pop().unwrap().0;
        // "top", then the indented line and its continuations, then "end".
        assert!(rows.len() >= 5, "{rows:?}");
        // The indented line's first row starts with its own spaces; only continuations shift.
        assert_eq!((rows[0].0, rows[1].0), (0.0, 0.0));
        for (x, _) in &rows[2..rows.len() - 1] {
            assert!((x - indent).abs() < 0.5, "{rows:?}");
        }
        assert_eq!(rows.last().unwrap().0, 0.0);
    }

    #[test]
    fn binary_preview_uses_stored_bytes_for_hex() {
        let preview = Preview::new(format!(
            "{BINARY_PREFIX}POST / HTTP/1.1\n\n0041ff{TRUNCATED}"
        ));
        assert_eq!(preview.binary.as_deref(), Some(&[0, b'A', 255][..]));
        assert!(preview.truncated);
        assert_eq!(
            hex_dump(&[0, b'A', 255]),
            format!("00000000  00 41 ff {} |.A.|\n", "   ".repeat(13))
        );
    }
}
