//! The request viewer: view switcher, search, tools, and the numbered text.
use super::{
    format::{hex_dump, Token},
    text_layout::{find, hanging_indent, highlight, line_rows},
    Preview, TRUNCATED,
};
use crate::ui::{components, theme};
use eframe::egui;
use egui_phosphor::regular as icons;

#[derive(Clone, Copy, Default, PartialEq)]
enum Mode {
    #[default]
    Raw,
    Formatted,
    Hex,
}

/// Space between the text and the frame or number column.
const TEXT_PADDING: f32 = 8.0;
const ZOOM_MIN: i8 = -2;
const ZOOM_MAX: i8 = 8;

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

impl Preview {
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
