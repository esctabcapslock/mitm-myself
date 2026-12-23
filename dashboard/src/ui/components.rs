use super::theme::{palette, Weight as _, GAP, GAP_LARGE, RADIUS_SMALL};
use eframe::egui::{self, Color32, CursorIcon, RichText, Sense, Stroke, StrokeKind, Vec2};

/// One tab: icon, label, and an optional status dot that explains itself on hover.
#[cfg(target_os = "macos")]
pub struct TabItem<'a, T> {
    pub value: T,
    pub icon: &'a str,
    pub label: &'a str,
    pub status: Option<(Tone, &'a str)>,
}

/// Tabs with an accent underline on the selected one.
/// A filled dot means attention or active, a hollow dot means off or locked.
#[cfg(target_os = "macos")]
pub fn tabs<T: PartialEq + Copy>(ui: &mut egui::Ui, current: &mut T, items: &[TabItem<T>]) {
    let colors = palette(ui);
    ui.horizontal(|ui| {
        ui.set_min_height(30.0);
        ui.spacing_mut().item_spacing.x = GAP_LARGE + 4.0;
        let mut selected_rect = None;
        for (index, item) in items.iter().enumerate() {
            let selected = *current == item.value;
            let mut text = RichText::new(format!("{} {}", item.icon, item.label))
                .color(if selected { colors.text } else { colors.muted });
            if selected {
                text = text.bold();
            }
            let group = ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.add(egui::Label::new(text).selectable(false));
                if let Some((tone, _)) = item.status {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    let color = tone.color(colors);
                    if matches!(tone, Tone::Neutral) {
                        ui.painter()
                            .circle_stroke(rect.center(), 3.5, Stroke::new(1.5, color));
                    } else {
                        ui.painter().circle_filled(rect.center(), 4.5, color);
                    }
                }
            });
            let rect = group.response.rect;
            let response = ui
                .interact(rect, ui.scope_id().with(("tab", index)), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            let accessible = match item.status {
                Some((_, status)) => format!("{}, {status}", item.label),
                None => item.label.to_owned(),
            };
            response
                .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &accessible));
            if let Some((_, status)) = item.status {
                response.clone().on_hover_text(status);
            }
            if response.clicked() {
                *current = item.value;
            }
            if selected {
                selected_rect = Some(rect);
            }
            if response.has_focus() {
                ui.painter().rect_stroke(
                    rect.expand(3.0),
                    RADIUS_SMALL,
                    Stroke::new(2.0, colors.accent),
                    StrokeKind::Outside,
                );
            }
        }
        // The underline glides to the selected tab.
        if let Some(rect) = selected_rect {
            let id = ui.scope_id().with("underline");
            let start = ui
                .ctx()
                .animate_value_with_time(id.with(0), rect.min.x, 0.18);
            let end = ui
                .ctx()
                .animate_value_with_time(id.with(1), rect.max.x, 0.18);
            ui.painter().hline(
                start..=end,
                rect.center().y + 14.0,
                Stroke::new(2.0, colors.accent),
            );
        }
    });
}

pub fn swatch(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().rect_filled(rect, 2.0, color);
}

/// Large number with a small label below. The swatch ties it to a chart series.
pub fn stat(ui: &mut egui::Ui, label: &str, value: &str, swatch_color: Option<Color32>) {
    let colors = palette(ui);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(RichText::new(value).size(24.0).bold().color(colors.text));
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = GAP - 2.0;
            if let Some(color) = swatch_color {
                swatch(ui, color);
            }
            ui.label(RichText::new(label).small().color(colors.muted));
        });
    });
}

/// Meaning of a status. Always pair it with an icon and text.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub enum Tone {
    Neutral,
    Good,
    Warning,
    Critical,
}

#[cfg(target_os = "macos")]
impl Tone {
    pub fn color(self, colors: &super::theme::Palette) -> Color32 {
        match self {
            Self::Neutral => colors.muted,
            Self::Good => colors.good,
            Self::Warning => colors.warning,
            Self::Critical => colors.critical,
        }
    }
}

/// Section title inside a screen.
#[cfg(target_os = "macos")]
pub fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(GAP);
    ui.label(RichText::new(title).size(16.0).bold());
}

/// Main action button. A disabled one stays readable instead of fading the accent.
#[cfg(target_os = "macos")]
/// Button content that stays centered when the button is wider than its text.
pub fn centered<'a>(text: impl Into<egui::Atom<'a>>) -> impl egui::IntoAtoms<'a> {
    (egui::Atom::grow(), text.into(), egui::Atom::grow())
}

pub fn primary_button(
    ui: &mut egui::Ui,
    enabled: bool,
    text: impl Into<String>,
    min_size: Vec2,
) -> egui::Response {
    let colors = palette(ui);
    let button = if enabled {
        egui::Button::new(centered(RichText::new(text).bold().color(colors.on_accent)))
            .fill(colors.accent)
    } else {
        egui::Button::new(centered(RichText::new(text).color(colors.muted)))
            .fill(colors.accent_soft)
            .stroke(Stroke::new(1.0, colors.accent.gamma_multiply(0.4)))
    };
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    ui.add(button.min_size(min_size).sense(sense))
}

/// Thin rule between the header and the content.
#[cfg(target_os = "macos")]
pub fn divider(ui: &mut egui::Ui) {
    let colors = palette(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, colors.border);
}

/// Outlined button for actions that delete data.
#[cfg(target_os = "macos")]
pub fn danger<'a>(ui: &egui::Ui, text: impl Into<String>) -> egui::Button<'a> {
    let colors = palette(ui);
    egui::Button::new(RichText::new(text).color(colors.critical))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, colors.critical))
}

/// One-line message slot that keeps its height when empty.
#[cfg(target_os = "macos")]
pub fn notice(ui: &mut egui::Ui, message: Option<(Tone, &str, &str)>) {
    let colors = palette(ui);
    let height = ui.text_style_height(&egui::TextStyle::Body);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            if let Some((tone, icon, text)) = message {
                ui.label(RichText::new(format!("{icon} {text}")).color(tone.color(colors)));
            }
        },
    );
}

/// Ranking row: a soft bar sized by share sits behind the name and numbers.
#[cfg(target_os = "macos")]
pub fn bar_row(ui: &mut egui::Ui, name: &str, value: &str, share: f32, percent: u64) {
    use egui::{text::LayoutJob, FontId};
    let colors = palette(ui);
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    let fill = egui::Rect::from_min_size(
        rect.min,
        Vec2::new(rect.width() * share.clamp(0.0, 1.0), rect.height()),
    );
    painter.rect_filled(fill, RADIUS_SMALL, colors.accent_soft);
    let font = FontId::proportional(14.0);
    let percent = painter.layout_no_wrap(format!("{percent}%"), font.clone(), colors.muted);
    let value = painter.layout_no_wrap(value.to_owned(), font.clone(), colors.text);
    let percent_x = rect.right() - GAP - 40.0;
    painter.galley(
        egui::pos2(
            rect.right() - GAP - percent.size().x,
            rect.center().y - percent.size().y / 2.0,
        ),
        percent,
        colors.muted,
    );
    let value_x = percent_x - GAP - value.size().x;
    painter.galley(
        egui::pos2(value_x, rect.center().y - value.size().y / 2.0),
        value,
        colors.text,
    );
    let mut job = LayoutJob::simple(
        name.to_owned(),
        font,
        colors.text,
        (value_x - rect.left() - GAP * 2.0).max(0.0),
    );
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let label = painter.layout_job(job);
    painter.galley(
        egui::pos2(rect.left() + GAP, rect.center().y - label.size().y / 2.0),
        label,
        colors.text,
    );
    response.on_hover_text(name);
}

/// Segmented control. Returns the newly chosen value, if any.
pub fn segmented<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    current: T,
    items: &[(T, &str)],
) -> Option<T> {
    segments(ui, current, items, None)
}

/// A segmented control as wide as the space it is in, with equal segments.
pub fn segmented_fill<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    current: T,
    items: &[(T, &str)],
) -> Option<T> {
    // The frame's margin and stroke, then 2 points between segments.
    let inner = ui.available_width() - 6.0 - 2.0 * (items.len().saturating_sub(1)) as f32;
    segments(ui, current, items, Some(inner / items.len().max(1) as f32))
}

fn segments<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    current: T,
    items: &[(T, &str)],
    width: Option<f32>,
) -> Option<T> {
    let colors = palette(ui);
    let mut chosen = None;
    egui::Frame::new()
        .fill(colors.tile)
        .stroke(Stroke::new(1.0, colors.border))
        .corner_radius(RADIUS_SMALL)
        .inner_margin(2)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                // Menus shrink button padding; segments keep room around their labels.
                ui.spacing_mut().button_padding = Vec2::new(10.0, 3.0);
                for (value, label) in items {
                    let selected = current == *value;
                    let button =
                        egui::Button::new(RichText::new(*label).small().color(if selected {
                            colors.text
                        } else {
                            colors.muted
                        }))
                        .fill(if selected {
                            colors.surface
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(Stroke::NONE)
                        .min_size(Vec2::new(width.unwrap_or(0.0), 24.0));
                    let response = ui.add(button);
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(egui::Role::RadioButton, true, selected, *label)
                    });
                    if response.clicked() {
                        chosen = Some(*value);
                    }
                }
            });
        });
    chosen
}

/// Color key for chart series. Names stay in text color.
pub fn legend(ui: &mut egui::Ui, items: &[(Color32, &str)]) {
    let colors = palette(ui);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = GAP_LARGE;
        for (color, name) in items {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = GAP - 2.0;
                swatch(ui, *color);
                ui.label(RichText::new(*name).small().color(colors.muted));
            });
        }
    });
}

/// Filled panel for one group of content.
pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let colors = palette(ui);
    egui::Frame::new()
        .fill(colors.tile)
        .stroke(Stroke::new(1.0, colors.border))
        .corner_radius(super::theme::RADIUS_CARD)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// Small labeled tag for a row. The text carries the meaning, color reinforces it.
/// Sized from its text so it stays centered in any row layout.
#[cfg(target_os = "macos")]
pub fn badge(ui: &mut egui::Ui, text: &str, tone: Tone) {
    let colors = palette(ui);
    let color = tone.color(colors);
    let galley =
        ui.painter()
            .layout_no_wrap(text.to_owned(), egui::FontId::proportional(12.0), color);
    let padding = Vec2::new(8.0, 3.0);
    let (rect, response) = ui.allocate_exact_size(galley.size() + padding * 2.0, Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text));
    ui.painter().rect_stroke(
        rect,
        RADIUS_SMALL,
        Stroke::new(1.0, color.gamma_multiply(0.5)),
        StrokeKind::Inside,
    );
    ui.painter().galley(rect.min + padding, galley, color);
}

/// Dialog with padding, a title, and a fixed width that shrinks in narrow windows.
#[cfg(target_os = "macos")]
pub fn dialog<R>(
    ctx: &egui::Context,
    key: &str,
    width: f32,
    title: &str,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::ModalResponse<R> {
    let colors = if ctx.global_style().visuals.dark_mode {
        &super::theme::DARK
    } else {
        &super::theme::LIGHT
    };
    egui::Modal::new(egui::Id::unique(key))
        .frame(
            egui::Frame::new()
                .fill(colors.tile)
                .stroke(Stroke::new(1.0, colors.border))
                .corner_radius(super::theme::RADIUS_CARD)
                .inner_margin(20),
        )
        .show(ctx, |ui| {
            ui.set_width(width.min((ctx.content_rect().width() - 80.0).max(240.0)));
            ui.label(RichText::new(title).size(18.0).bold());
            ui.add_space(GAP);
            content(ui)
        })
}

/// Right-aligned dialog buttons. Add the main action first: the row fills from the right.
#[cfg(target_os = "macos")]
pub fn dialog_buttons<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.add_space(GAP_LARGE);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add)
        .inner
}

/// Square icon-only button. The label serves as tooltip and screen reader name.
#[cfg(target_os = "macos")]
pub fn icon_button(ui: &mut egui::Ui, enabled: bool, icon: &str, label: &str) -> bool {
    let response = ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(icon).size(16.0)).min_size(Vec2::splat(30.0)),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    response
        .on_hover_text(label)
        .on_disabled_hover_text(label)
        .clicked()
}

/// A full-width menu row: icon in a fixed column, then the label.
pub fn menu_item(ui: &mut egui::Ui, enabled: bool, icon: &str, label: &str) -> egui::Response {
    let colors = palette(ui);
    let mut job = egui::text::LayoutJob::default();
    let body = egui::TextStyle::Body.resolve(ui.style());
    job.append(
        icon,
        0.0,
        egui::TextFormat::simple(egui::FontId::new(16.0, body.family.clone()), colors.muted),
    );
    job.append(label, GAP, egui::TextFormat::simple(body, colors.text));
    let button = egui::Button::new(job)
        .frame_when_inactive(false)
        .stroke(Stroke::NONE)
        .min_size(Vec2::new(ui.available_width(), 32.0));
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = Vec2::new(8.0, 4.0);
        ui.add_enabled(enabled, button)
    })
    .inner
}

/// Frameless toolbar button that shows a background on hover. With `selected`, it is a toggle
/// whose on state is shown by fill and reported to assistive technology.
pub fn tool_button(
    ui: &mut egui::Ui,
    enabled: bool,
    icon: &str,
    label: &str,
    selected: Option<bool>,
) -> egui::Response {
    let colors = palette(ui);
    let on = selected == Some(true);
    let glyph = RichText::new(icon)
        .size(15.0)
        .color(if on { colors.accent } else { colors.text });
    let button = match selected {
        Some(on) => egui::Button::selectable(on, glyph),
        None => egui::Button::new(glyph),
    }
    .frame_when_inactive(on)
    .fill(if on {
        colors.accent_soft
    } else {
        Color32::TRANSPARENT
    })
    .stroke(Stroke::NONE)
    .min_size(Vec2::splat(28.0));
    let response = ui.add_enabled(enabled, button);
    response.widget_info(|| match selected {
        Some(on) => egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, on, label),
        None => egui::WidgetInfo::labeled(egui::Role::Button, enabled, label),
    });
    response.on_hover_text(label).on_disabled_hover_text(label)
}

/// Thin vertical rule between toolbar groups.
pub fn tool_separator(ui: &mut egui::Ui) {
    let colors = palette(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(9.0, 18.0), egui::Sense::hover());
    ui.painter().vline(
        rect.center().x,
        rect.y_range(),
        Stroke::new(1.0, colors.border),
    );
}

/// Two columns when there is room, stacked otherwise.
#[cfg(target_os = "macos")]
pub fn two_columns(
    ui: &mut egui::Ui,
    left: impl FnOnce(&mut egui::Ui),
    right: impl FnOnce(&mut egui::Ui),
) {
    if ui.available_width() >= 820.0 {
        ui.columns(2, |columns| {
            left(&mut columns[0]);
            right(&mut columns[1]);
        });
    } else {
        left(ui);
        right(ui);
    }
}
