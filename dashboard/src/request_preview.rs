use crate::ui::{components, theme};
use eframe::egui;
use std::{cell::OnceCell, fmt::Write as _};

const BINARY_PREFIX: &str = "\n[binary body: hex]\n";
const TRUNCATED: &str = "\n… (truncated)";

#[derive(Clone, Copy, Default, PartialEq)]
enum Mode {
    #[default]
    Raw,
    Formatted,
    Wrapped,
    Hex,
}

pub struct Preview {
    request: String,
    formatted: Option<String>,
    binary: Option<Vec<u8>>,
    hex: OnceCell<String>,
    segments: Vec<(std::ops::Range<usize>, Token)>,
    body_start: usize,
    truncated: bool,
}

#[derive(Clone, Copy)]
enum Token {
    Key,
    String,
    Number,
    Literal,
    Punctuation,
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
        let is_json = matches!(mime, "application/json" | "text/json") || mime.ends_with("+json");
        let formatted = if encoded.is_some() || truncated || body.trim().is_empty() {
            None
        } else if is_json {
            format_json(body)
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

    pub fn show(
        &self,
        ui: &mut egui::Ui,
        id: u64,
        text: impl Fn(&'static str, &'static str) -> &'static str,
    ) {
        let colors = theme::palette(ui);
        let view_id = ui.scope_id().with(("request-preview", id));
        let bytes = self.binary.as_deref().unwrap_or_else(|| {
            let body = &self.request[self.body_start..];
            body.strip_suffix(TRUNCATED).unwrap_or(body).as_bytes()
        });
        let default = if self.binary.is_some() {
            Mode::Hex
        } else {
            Mode::Raw
        };
        let mut mode = ui
            .data(|data| data.get_temp::<Mode>(view_id))
            .unwrap_or(default);
        let mut modes = vec![(Mode::Raw, text("Raw", "원문"))];
        if self.formatted.is_some() {
            modes.push((Mode::Formatted, text("Formatted", "정리")));
        } else if !bytes.is_empty() && self.binary.is_none() {
            modes.push((Mode::Wrapped, text("Wrap body", "본문 줄바꿈")));
        }
        if !bytes.is_empty() {
            modes.push((Mode::Hex, "Hex"));
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(selected) = components::segmented(ui, mode, &modes) {
                mode = selected;
            }
            if let Some(formatted) = &self.formatted {
                ui.menu_button(text("Copy", "복사"), |ui| {
                    if ui.button(text("Full request", "전체 요청")).clicked() {
                        ui.ctx().copy_text(self.request.clone());
                        ui.close();
                    }
                    if ui.button(text("Formatted body", "정리된 본문")).clicked() {
                        ui.ctx().copy_text(formatted.clone());
                        ui.close();
                    }
                });
            } else if ui.button(text("Copy request", "요청 복사")).clicked() {
                ui.ctx().copy_text(self.request.clone());
            }
        });
        ui.data_mut(|data| data.insert_temp(view_id, mode));
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(colors.bg)
            .stroke(egui::Stroke::new(1.0, colors.border))
            .corner_radius(theme::RADIUS_SMALL)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::new([mode != Mode::Wrapped, true])
                    .id_salt((view_id, mode as u8))
                    .min_scrolled_height(120.0)
                    .max_height(360.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        let label = match (mode, &self.formatted) {
                            (Mode::Formatted, Some(formatted)) => {
                                egui::Label::new(self.highlight(ui, formatted))
                            }
                            (Mode::Hex, _) => egui::Label::new(
                                egui::RichText::new(self.hex.get_or_init(|| hex_dump(bytes)))
                                    .monospace(),
                            ),
                            (Mode::Wrapped, _) => egui::Label::new(
                                egui::RichText::new(&self.request[self.body_start..]).monospace(),
                            )
                            .wrap(),
                            _ => egui::Label::new(egui::RichText::new(&self.request).monospace()),
                        };
                        let label = if mode == Mode::Wrapped {
                            label
                        } else {
                            label.extend()
                        };
                        ui.add(label.selectable(true));
                    });
            });
        if self.truncated && mode == Mode::Hex {
            ui.label(text("Preview truncated.", "미리보기가 잘렸습니다."));
        }
    }

    fn highlight(&self, ui: &egui::Ui, formatted: &str) -> egui::text::LayoutJob {
        let colors = theme::palette(ui);
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let mut job = egui::text::LayoutJob::default();
        let mut end = 0;
        let mut append = |text: &str, color| {
            job.append(
                text,
                0.0,
                egui::TextFormat {
                    font_id: font.clone(),
                    color,
                    ..Default::default()
                },
            );
        };
        for (range, token) in &self.segments {
            append(&formatted[end..range.start], colors.text);
            let color = match token {
                Token::Key if ui.visuals().dark_mode => colors.series[1],
                Token::Key => egui::Color32::from_rgb(25, 83, 153),
                Token::String => colors.good,
                Token::Number => colors.series[3],
                Token::Literal => colors.critical,
                Token::Punctuation => colors.text,
            };
            append(&formatted[range.clone()], color);
            end = range.end;
        }
        append(&formatted[end..], colors.text);
        job
    }
}

fn format_source(mime: &str, body: &str) -> Option<String> {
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

fn decode_hex(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.len().is_multiple_of(2) {
        return None;
    }
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            Some((high * 16 + low) as u8)
        })
        .collect()
}

fn hex_dump(bytes: &[u8]) -> String {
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

fn json_tokens(json: &str) -> Vec<(std::ops::Range<usize>, Token)> {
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
                        b'\\' => index += 1,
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

fn format_json(body: &str) -> Option<String> {
    // Validate nesting while keeping the original key order, duplicate keys and number spelling.
    serde_json::from_str::<Box<serde_json::value::RawValue>>(body).ok()?;
    let tokens = json_tokens(body);
    let mut out = String::new();
    let mut depth = 0usize;
    let mut previous = "";
    for (range, _) in &tokens {
        let token = &body[range.clone()];
        if matches!(token, "}" | "]") {
            depth = depth.checked_sub(1)?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(format_json("{\"a\":").is_none());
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
