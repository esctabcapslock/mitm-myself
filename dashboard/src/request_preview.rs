use crate::ui::{components, theme};
use eframe::egui;
use egui_phosphor::regular as icons;
use std::{cell::OnceCell, fmt::Write as _};

const BINARY_PREFIX: &str = "\n[binary body: hex]\n";
const TRUNCATED: &str = "\n… (truncated)";

#[derive(Clone, Copy, Default, PartialEq)]
enum Mode {
    #[default]
    Raw,
    Formatted,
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

    /// The request viewer, with a button that opens the same view in a large overlay.
    pub fn show(&self, ui: &mut egui::Ui, id: u64, text: impl Fn(&'static str) -> &'static str) {
        // Not tied to the surrounding layout, so the inline and large views share settings.
        let state_id = egui::Id::unique(("request-preview", id));
        let mut state = ui
            .data(|data| data.get_temp::<ViewState>(state_id))
            .unwrap_or_default();
        self.viewer(ui, state_id, &mut state, &text, 360.0, false);
        if state.large {
            let screen = ui.ctx().content_rect();
            let mut close = false;
            let modal = egui::Modal::new(state_id.with("large")).show(ui.ctx(), |ui| {
                ui.set_width((screen.width() * 0.9).max(320.0));
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(text("Request")).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        close =
                            components::icon_button(ui, true, icons::X, text("Close large view"));
                    });
                });
                let height = (screen.height() * 0.9 - 140.0).max(200.0);
                self.viewer(ui, state_id, &mut state, &text, height, true);
            });
            if close || modal.should_close() {
                state.large = false;
            }
        }
        ui.data_mut(|data| data.insert_temp(state_id, state));
    }

    fn viewer(
        &self,
        ui: &mut egui::Ui,
        state_id: egui::Id,
        state: &mut ViewState,
        text: &impl Fn(&'static str) -> &'static str,
        max_height: f32,
        large: bool,
    ) {
        let colors = theme::palette(ui);
        let bytes = self.binary.as_deref().unwrap_or_else(|| {
            let body = &self.request[self.body_start..];
            body.strip_suffix(TRUNCATED).unwrap_or(body).as_bytes()
        });
        let default = if self.binary.is_some() {
            Mode::Hex
        } else if self.formatted.is_some() {
            Mode::Formatted
        } else {
            Mode::Raw
        };
        let mut mode = state.mode.unwrap_or(default);
        let mut modes = vec![(Mode::Raw, text("Raw"))];
        if self.formatted.is_some() {
            modes.push((Mode::Formatted, text("Formatted")));
        }
        if !bytes.is_empty() {
            modes.push((Mode::Hex, "Hex"));
        }
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if let Some(selected) = components::segmented(ui, mode, &modes) {
                mode = selected;
                state.current = 0;
                state.reveal = true;
            }
            if mode != Mode::Hex {
                let mut wrap = !state.no_wrap;
                if ui
                    .checkbox(&mut wrap, egui::RichText::new(text("Wrap lines")).small())
                    .changed()
                {
                    state.no_wrap = !wrap;
                }
            }
            ui.add_space(6.0);
            if let Some(formatted) = &self.formatted {
                ui.menu_button(egui::RichText::new(icons::COPY).size(14.0), |ui| {
                    if ui.button(text("Full request")).clicked() {
                        ui.ctx().copy_text(self.request.clone());
                        ui.close();
                    }
                    if ui.button(text("Formatted body")).clicked() {
                        ui.ctx().copy_text(formatted.clone());
                        ui.close();
                    }
                })
                .response
                .on_hover_text(text("Copy"));
            } else if components::small_icon_button(ui, true, icons::COPY, text("Copy request")) {
                ui.ctx().copy_text(self.request.clone());
            }
            if components::small_icon_button(
                ui,
                state.zoom > ZOOM_MIN,
                icons::MINUS,
                text("Smaller text"),
            ) {
                state.zoom -= 1;
            }
            if components::small_icon_button(
                ui,
                state.zoom < ZOOM_MAX,
                icons::PLUS,
                text("Larger text"),
            ) {
                state.zoom += 1;
            }
            if !large
                && components::small_icon_button(
                    ui,
                    true,
                    icons::ARROWS_OUT,
                    text("Open large view"),
                )
            {
                state.large = true;
            }
        });
        state.mode = Some(mode);

        let content: &str = match (mode, &self.formatted) {
            (Mode::Formatted, Some(formatted)) => formatted,
            (Mode::Hex, _) => self.hex.get_or_init(|| hex_dump(bytes)),
            _ => &self.request,
        };
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(egui::RichText::new(icons::MAGNIFYING_GLASS).color(colors.muted));
            let field = ui.add(
                egui::TextEdit::singleline(&mut state.query)
                    .hint_text(text("Find"))
                    .desired_width((ui.available_width() - 150.0).clamp(120.0, 280.0)),
            );
            if field.changed() {
                state.current = 0;
                state.reveal = true;
            }
            let count = find(content, &state.query).len();
            let step = |state: &mut ViewState, forward: bool| {
                if count > 0 {
                    state.current = if forward {
                        (state.current + 1) % count
                    } else {
                        (state.current + count - 1) % count
                    };
                    state.reveal = true;
                }
            };
            if field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
                step(state, !ui.input(|input| input.modifiers.shift));
                field.request_focus();
            }
            if components::small_icon_button(ui, count > 0, icons::CARET_UP, text("Previous match"))
            {
                step(state, false);
            }
            if components::small_icon_button(ui, count > 0, icons::CARET_DOWN, text("Next match")) {
                step(state, true);
            }
            // Fixed width, so the row does not shift as the count changes.
            ui.allocate_ui(egui::vec2(72.0, ui.spacing().interact_size.y), |ui| {
                let status = match count {
                    _ if state.query.is_empty() => String::new(),
                    0 => text("No matches").to_owned(),
                    count => format!("{}/{count}", state.current.min(count - 1) + 1),
                };
                ui.label(egui::RichText::new(status).small().color(colors.muted));
            });
        });
        let matches = find(content, &state.query);
        state.current = state.current.min(matches.len().saturating_sub(1));

        ui.add_space(4.0);
        let wrap = !state.no_wrap && mode != Mode::Hex;
        let font = egui::FontId::monospace(13.0 * (1.0 + f32::from(state.zoom) * 0.125));
        // Hex rows carry their own offsets.
        let gutter = if mode == Mode::Hex {
            0.0
        } else {
            let digits = content.split('\n').count().to_string().len() as f32;
            let digit = ui.fonts_mut(|fonts| {
                fonts
                    .layout_no_wrap("0".to_owned(), font.clone(), colors.muted)
                    .size()
                    .x
            });
            (digits * digit + 14.0).min(127.0)
        };
        let segments: &[(std::ops::Range<usize>, Token)] = if mode == Mode::Formatted {
            &self.segments
        } else {
            &[]
        };
        egui::Frame::new()
            .fill(colors.bg)
            .stroke(egui::Stroke::new(1.0, colors.border))
            .corner_radius(theme::RADIUS_SMALL)
            .inner_margin(egui::Margin::symmetric(4, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::new([!wrap, true])
                    .id_salt((state_id, mode as u8, large))
                    .min_scrolled_height(120.0)
                    .max_height(max_height)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        let current = state.current;
                        let mut layouter =
                            |ui: &egui::Ui, buffer: &dyn egui::TextBuffer, wrap_width: f32| {
                                let mut job = highlight(
                                    ui,
                                    buffer.as_str(),
                                    segments,
                                    &matches,
                                    current,
                                    &font,
                                );
                                job.wrap.max_width = if wrap { wrap_width } else { f32::INFINITY };
                                ui.fonts_mut(|fonts| fonts.layout_job(job))
                            };
                        let mut readonly = content;
                        let output = egui::TextEdit::multiline(&mut readonly)
                            .code_editor()
                            .frame(egui::Frame::NONE)
                            .margin(egui::Margin {
                                left: gutter as i8,
                                right: 4,
                                ..egui::Margin::ZERO
                            })
                            .desired_rows(1)
                            .desired_width(if wrap {
                                ui.available_width()
                            } else {
                                f32::INFINITY
                            })
                            .layouter(&mut layouter)
                            .show(ui);
                        if gutter > 0.0 {
                            paint_line_numbers(ui, &output, &font, colors.muted);
                        }
                        if std::mem::take(&mut state.reveal) {
                            if let Some(found) = matches.get(state.current) {
                                let cursor = egui::text::CCursor::new(
                                    content[..found.start].chars().count(),
                                );
                                let rect = output
                                    .galley
                                    .pos_from_cursor(cursor)
                                    .translate(output.galley_pos.to_vec2());
                                ui.scroll_to_rect(rect.expand(24.0), Some(egui::Align::Center));
                            }
                        }
                    });
            });
        if self.truncated {
            ui.label(
                egui::RichText::new(if mode == Mode::Formatted {
                    text("Formatted from a truncated preview. The end is missing.")
                } else {
                    text("Preview truncated.")
                })
                .small()
                .color(colors.muted),
            );
        }
    }
}

/// Numbers each source line in the left margin. Wrapped continuation rows get no number.
fn paint_line_numbers(
    ui: &egui::Ui,
    output: &egui::text_edit::TextEditOutput,
    font: &egui::FontId,
    color: egui::Color32,
) {
    let painter = ui.painter();
    let clip = ui.clip_rect();
    let mut line = 1usize;
    let mut starts_line = true;
    for row in &output.galley.rows {
        let top = output.galley_pos.y + row.pos.y;
        if starts_line && top <= clip.bottom() && top + row.row.size.y >= clip.top() {
            painter.text(
                egui::pos2(output.galley_pos.x - 8.0, top),
                egui::Align2::RIGHT_TOP,
                line.to_string(),
                font.clone(),
                color,
            );
        }
        starts_line = row.ends_with_newline;
        if starts_line {
            line += 1;
        }
    }
}

const ZOOM_MIN: i8 = -2;
const ZOOM_MAX: i8 = 8;
/// More matches than this are not highlighted, to keep the view responsive.
const MAX_MATCHES: usize = 10_000;

/// Per-request viewer settings kept between frames.
#[derive(Clone, Default)]
struct ViewState {
    mode: Option<Mode>,
    query: String,
    current: usize,
    /// Text size steps of 12.5% from the default.
    zoom: i8,
    /// Long lines run past the edge instead of wrapping.
    no_wrap: bool,
    large: bool,
    /// Scroll the current match into view on the next frame.
    reveal: bool,
}

/// Byte ranges of `query` in `content`, ignoring ASCII case.
fn find(content: &str, query: &str) -> Vec<std::ops::Range<usize>> {
    if query.is_empty() {
        return Vec::new();
    }
    // ASCII lowercasing keeps byte offsets, so ranges stay on character boundaries.
    let haystack = content.to_ascii_lowercase();
    let needle = query.to_ascii_lowercase();
    haystack
        .match_indices(&needle)
        .take(MAX_MATCHES)
        .map(|(start, found)| start..start + found.len())
        .collect()
}

/// Colors tokens and marks matches; the current match is marked more strongly.
fn highlight(
    ui: &egui::Ui,
    content: &str,
    segments: &[(std::ops::Range<usize>, Token)],
    matches: &[std::ops::Range<usize>],
    current: usize,
    font: &egui::FontId,
) -> egui::text::LayoutJob {
    let colors = theme::palette(ui);
    let color = |token: Token| match token {
        Token::Key if ui.visuals().dark_mode => colors.series[1],
        Token::Key => egui::Color32::from_rgb(25, 83, 153),
        Token::String => colors.good,
        Token::Number => colors.series[3],
        Token::Literal => colors.critical,
        Token::Punctuation => colors.text,
    };
    // Spans that cover the whole text, in order.
    let mut spans = Vec::new();
    let mut end = 0;
    for (range, token) in segments
        .iter()
        .filter(|(range, _)| range.end <= content.len())
    {
        if range.start > end {
            spans.push((end..range.start, colors.text));
        }
        spans.push((range.clone(), color(*token)));
        end = range.end;
    }
    spans.push((end..content.len(), colors.text));

    let mut cuts: Vec<usize> = spans
        .iter()
        .map(|(range, _)| range.start)
        .chain(matches.iter().flat_map(|found| [found.start, found.end]))
        .chain([0, content.len()])
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut job = egui::text::LayoutJob::default();
    let (mut span, mut found) = (0, 0);
    for pair in cuts.windows(2) {
        let (start, stop) = (pair[0], pair[1]);
        while spans[span].0.end <= start && span + 1 < spans.len() {
            span += 1;
        }
        while found < matches.len() && matches[found].end <= start {
            found += 1;
        }
        let background = match matches.get(found) {
            Some(range) if range.start <= start && found == current => {
                colors.warning.gamma_multiply(0.7)
            }
            Some(range) if range.start <= start => colors.warning.gamma_multiply(0.3),
            _ => egui::Color32::TRANSPARENT,
        };
        job.append(
            &content[start..stop],
            0.0,
            egui::text::TextFormat {
                font_id: font.clone(),
                color: spans[span].1,
                background,
                ..Default::default()
            },
        );
    }
    job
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

/// Indents JSON, keeping key order, duplicate keys and number spelling. Unless `partial`, the
/// body must be valid; a partial one is indented as far as it goes.
fn format_json(body: &str, partial: bool) -> Option<String> {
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
        assert!(format_json("{\"a\":", false).is_none());
        // A truncated preview is still indented.
        assert_eq!(
            format_json("{\"a\":[1,{\"b\":\"cut", true).as_deref(),
            Some("{\n  \"a\": [\n    1,\n    {\n      \"b\": \"cut")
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
