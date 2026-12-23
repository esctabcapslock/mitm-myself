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
                        close = components::tool_button(
                            ui,
                            true,
                            icons::X,
                            text("Close large view"),
                            None,
                        )
                        .clicked();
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
        let wrap_label = text("Wrap lines (⌥Z)");
        // One toolbar row when there is room: view switcher, search, then tools. Narrower,
        // the tools and then the search move to rows of their own.
        let (mut tools_inline, mut find_inline) = (false, false);
        ui.horizontal(|ui| {
            // A single view needs no switcher.
            if modes.len() > 1 {
                if let Some(selected) = components::segmented(ui, mode, &modes) {
                    mode = selected;
                    state.current = 0;
                    state.reveal = true;
                }
                ui.add_space(4.0);
            }
            let room = ui.available_width() - Self::tools_width(mode, large) - 12.0;
            tools_inline = room >= 0.0;
            find_inline = room >= 240.0;
            if find_inline {
                find_bar(ui, state, self.content(mode, bytes), text, room);
            }
            if tools_inline {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    self.tools(ui, state, text, wrap_label, mode, large);
                });
            }
        });
        if !tools_inline {
            ui.horizontal(|ui| self.tools(ui, state, text, wrap_label, mode, large));
        }
        state.mode = Some(mode);
        let content = self.content(mode, bytes);
        if !find_inline {
            find_bar(ui, state, content, text, ui.available_width());
        }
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
            // Room for the digits with 8 points either side, within the margin's range.
            (digits * digit + 16.0).min(117.0)
        };
        let segments: &[(std::ops::Range<usize>, Token)] = if mode == Mode::Formatted {
            &self.segments
        } else {
            &[]
        };
        let mut text_focused = false;
        let frame =
            egui::Frame::new()
                .fill(colors.bg)
                .stroke(egui::Stroke::new(1.0, colors.border))
                .corner_radius(theme::RADIUS_SMALL)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing = egui::Vec2::ZERO;
                    // Rows found in the text, painted in the fixed number column once it is laid out.
                    let mut numbers: Vec<(f32, usize)> = Vec::new();
                    let scrolled =
                        ui.horizontal_top(|ui| {
                            // The number column stays put while the text scrolls sideways, as in editors.
                            ui.add_space(gutter + TEXT_PADDING);
                            egui::ScrollArea::new([!wrap, true])
                                .id_salt((state_id, mode as u8, large))
                                .min_scrolled_height(120.0)
                                .max_height(max_height)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.vertical(|ui| {
                                        // The area takes its parent's row layout; the text runs top to bottom.
                                        ui.add_space(TEXT_PADDING);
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
                                    if !wrap {
                                        job.wrap.max_width = f32::INFINITY;
                                        return ui.fonts_mut(|fonts| fonts.layout_job(job));
                                    }
                                    let space = ui.fonts_mut(|fonts| fonts.glyph_width(&font, ' '));
                                    hanging_indent(&mut job, space, wrap_width);
                                    job.wrap.max_width = wrap_width;
                                    ui.fonts_mut(|fonts| fonts.layout_job(job))
                                };
                                        let mut readonly = content;
                                        let output = egui::TextEdit::multiline(&mut readonly)
                                            .code_editor()
                                            .frame(egui::Frame::NONE)
                                            .desired_rows(1)
                                            .desired_width(if wrap {
                                                ui.available_width() - TEXT_PADDING
                                            } else {
                                                f32::INFINITY
                                            })
                                            .layouter(&mut layouter)
                                            .show(ui);
                                        ui.add_space(TEXT_PADDING);
                                        text_focused = output.response.has_focus();
                                        if gutter > 0.0 {
                                            numbers = line_rows(&output);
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
                                                ui.scroll_to_rect(
                                                    rect.expand(24.0),
                                                    Some(egui::Align::Center),
                                                );
                                            }
                                        }
                                    })
                                })
                        });
                    if gutter > 0.0 {
                        let view = scrolled.inner.inner_rect;
                        let column = egui::Rect::from_x_y_ranges(
                            scrolled.response.rect.left()..=scrolled.response.rect.left() + gutter,
                            scrolled.response.rect.y_range(),
                        );
                        // A quiet band behind the numbers, ruled off from the text.
                        ui.painter().rect_filled(
                            column,
                            egui::CornerRadius {
                                nw: theme::RADIUS_SMALL,
                                sw: theme::RADIUS_SMALL,
                                ..Default::default()
                            },
                            colors.tile,
                        );
                        ui.painter().vline(
                            column.right(),
                            column.y_range(),
                            egui::Stroke::new(1.0, colors.border),
                        );
                        let painter = ui.painter().with_clip_rect(egui::Rect::from_x_y_ranges(
                            column.x_range(),
                            view.y_range(),
                        ));
                        for (top, line) in numbers {
                            painter.text(
                                egui::pos2(column.right() - 8.0, top),
                                egui::Align2::RIGHT_TOP,
                                line.to_string(),
                                font.clone(),
                                colors.muted,
                            );
                        }
                    }
                });
        // ⌥Z toggles wrapping, as in code editors, while the pointer or focus is on the text.
        let toggle = mode != Mode::Hex
            && (frame.response.contains_pointer() || text_focused)
            && ui.input_mut(|input| {
                let pressed = input.events.iter().position(|event| {
                    matches!(event, egui::Event::Key { key, physical_key, pressed: true, modifiers, .. }
                        if modifiers.alt && !modifiers.command
                            && (*key == egui::Key::Z || *physical_key == Some(egui::Key::Z)))
                });
                pressed.map(|index| input.events.remove(index)).is_some()
            });
        if toggle {
            state.no_wrap = !state.no_wrap;
        }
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

impl Preview {
    /// The text shown for a view. The final line break is left out, so no empty last line is
    /// numbered; the blank line that ends the headers stays.
    fn content<'a>(&'a self, mode: Mode, bytes: &[u8]) -> &'a str {
        let content: &str = match (mode, &self.formatted) {
            (Mode::Formatted, Some(formatted)) => formatted,
            (Mode::Hex, _) => self.hex.get_or_init(|| hex_dump(bytes)),
            _ => &self.request,
        };
        content
            .strip_suffix('\n')
            .map_or(content, |rest| rest.strip_suffix('\r').unwrap_or(rest))
    }

    /// Width of the tools: 28-point buttons, 9-point rules, and 2 points between items.
    fn tools_width(mode: Mode, large: bool) -> f32 {
        let (buttons, rules) = (
            3 + u8::from(mode != Mode::Hex) + u8::from(!large),
            1 + u8::from(mode != Mode::Hex),
        );
        let items = f32::from(buttons + rules);
        f32::from(buttons) * 28.0 + f32::from(rules) * 9.0 + (items - 1.0) * 2.0
    }

    /// View tools, in reading order even when laid out right to left.
    fn tools(
        &self,
        ui: &mut egui::Ui,
        state: &mut ViewState,
        text: &impl Fn(&'static str) -> &'static str,
        wrap_label: &'static str,
        mode: Mode,
        large: bool,
    ) {
        #[derive(Clone, Copy)]
        enum Tool {
            Wrap,
            Smaller,
            Larger,
            Copy,
            Large,
            Rule,
        }
        ui.spacing_mut().item_spacing.x = 2.0;
        let mut tools = Vec::with_capacity(7);
        if mode != Mode::Hex {
            tools.extend([Tool::Wrap, Tool::Rule]);
        }
        tools.extend([Tool::Smaller, Tool::Larger, Tool::Rule, Tool::Copy]);
        if !large {
            tools.push(Tool::Large);
        }
        if ui.layout().prefer_right_to_left() {
            tools.reverse();
        }
        for tool in tools {
            match tool {
                Tool::Wrap => {
                    let on = !state.no_wrap;
                    let icon = icons::ARROW_ELBOW_DOWN_LEFT;
                    if components::tool_button(ui, true, icon, wrap_label, Some(on)).clicked() {
                        state.no_wrap = on;
                    }
                }
                Tool::Smaller => {
                    let enabled = state.zoom > ZOOM_MIN;
                    let label = text("Smaller text");
                    if components::tool_button(ui, enabled, icons::MINUS, label, None).clicked() {
                        state.zoom -= 1;
                    }
                }
                Tool::Larger => {
                    let enabled = state.zoom < ZOOM_MAX;
                    let label = text("Larger text");
                    if components::tool_button(ui, enabled, icons::PLUS, label, None).clicked() {
                        state.zoom += 1;
                    }
                }
                Tool::Copy => self.copy_button(ui, text),
                Tool::Large => {
                    let label = text("Open large view");
                    if components::tool_button(ui, true, icons::ARROWS_OUT, label, None).clicked() {
                        state.large = true;
                    }
                }
                Tool::Rule => components::tool_separator(ui),
            }
        }
    }

    fn copy_button(&self, ui: &mut egui::Ui, text: &impl Fn(&'static str) -> &'static str) {
        let Some(formatted) = &self.formatted else {
            if components::tool_button(ui, true, icons::COPY, text("Copy request"), None).clicked()
            {
                ui.ctx().copy_text(self.request.clone());
            }
            return;
        };
        let response = components::tool_button(ui, true, icons::COPY, text("Copy"), None);
        egui::Popup::menu(&response).show(|ui| {
            if ui.button(text("Full request")).clicked() {
                ui.ctx().copy_text(self.request.clone());
                ui.close();
            }
            if ui.button(text("Formatted body")).clicked() {
                ui.ctx().copy_text(formatted.clone());
                ui.close();
            }
        });
    }
}

/// Search field with the match count and steps inside one frame, so nothing shifts as it changes.
fn find_bar(
    ui: &mut egui::Ui,
    state: &mut ViewState,
    content: &str,
    text: &impl Fn(&'static str) -> &'static str,
    width: f32,
) {
    let colors = theme::palette(ui);
    let count = find(content, &state.query).len();
    egui::Frame::new()
        .fill(colors.tile)
        .stroke(egui::Stroke::new(1.0, colors.border))
        .corner_radius(theme::RADIUS_SMALL)
        .inner_margin(egui::Margin::symmetric(8, 0))
        .show(ui, |ui| {
            // The frame adds its margin and stroke around this.
            ui.set_width(width - 18.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                ui.label(egui::RichText::new(icons::MAGNIFYING_GLASS).color(colors.muted));
                ui.add_space(4.0);
                let status = match count {
                    _ if state.query.is_empty() => String::new(),
                    0 => text("No matches").to_owned(),
                    count => format!("{}/{count}", state.current.min(count - 1) + 1),
                };
                // Steps and count sit at the right edge; the field takes what is left.
                let tail = 2.0 * 28.0 + 84.0;
                let field = ui.add(
                    egui::TextEdit::singleline(&mut state.query)
                        .hint_text(text("Find"))
                        .frame(egui::Frame::NONE)
                        // Margins are ignored without a frame; the height centers the text.
                        .min_size(egui::vec2(0.0, 28.0))
                        .align(egui::Align2::LEFT_CENTER)
                        .desired_width((ui.available_width() - tail).max(60.0)),
                );
                if field.changed() {
                    state.current = 0;
                    state.reveal = true;
                }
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
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if components::tool_button(
                        ui,
                        count > 0,
                        icons::CARET_DOWN,
                        text("Next match"),
                        None,
                    )
                    .clicked()
                    {
                        step(state, true);
                    }
                    if components::tool_button(
                        ui,
                        count > 0,
                        icons::CARET_UP,
                        text("Previous match"),
                        None,
                    )
                    .clicked()
                    {
                        step(state, false);
                    }
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(status).small().color(if count == 0 {
                        colors.muted
                    } else {
                        colors.text
                    }));
                });
            });
        });
}

/// Makes a line's wrapped continuation rows start at its indentation, as code editors do,
/// rather than at the left edge. Sections are split at line breaks so each carries its line's indent.
fn hanging_indent(job: &mut egui::text::LayoutJob, space: f32, width: f32) {
    let text = job.text.as_str();
    let indent_at = |line_start: usize| {
        let columns: usize = text[line_start..]
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum();
        // Deep nesting still leaves at least half the width for text.
        (columns as f32 * space).min(width / 2.0)
    };
    let mut sections = Vec::with_capacity(job.sections.len());
    for section in std::mem::take(&mut job.sections) {
        let (first, last) = (section.byte_range.start.0, section.byte_range.end.0);
        let mut start = first;
        loop {
            let line_start = text[..start].rfind('\n').map_or(0, |at| at + 1);
            let end = text[start..last]
                .find('\n')
                .map_or(last, |at| start + at + 1);
            sections.push(egui::text::LayoutSection {
                leading_space: if start == first {
                    section.leading_space
                } else {
                    0.0
                },
                byte_range: egui::text::ByteIndex(start)..egui::text::ByteIndex(end),
                wrap_indent: indent_at(line_start),
                format: section.format.clone(),
            });
            if end >= last {
                break;
            }
            start = end;
        }
    }
    job.sections = sections;
}

/// Where each source line starts on screen, with its number. Wrapped continuation rows get none.
fn line_rows(output: &egui::text_edit::TextEditOutput) -> Vec<(f32, usize)> {
    let mut rows = Vec::new();
    let mut line = 1usize;
    let mut starts_line = true;
    for row in &output.galley.rows {
        if starts_line {
            rows.push((output.galley_pos.y + row.pos.y, line));
        }
        starts_line = row.ends_with_newline;
        if starts_line {
            line += 1;
        }
    }
    rows
}

/// Space between the text and the frame or number column.
const TEXT_PADDING: f32 = 8.0;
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
