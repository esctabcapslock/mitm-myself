//! Design tokens: neutral black/white surfaces with one green accent.
//! Series and status colors were checked with the dataviz palette validator.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Shadow, Stroke, TextStyle, Theme,
    ThemePreference,
};
use std::path::PathBuf;

const fn hex(value: u32) -> Color32 {
    Color32::from_rgb((value >> 16) as u8, (value >> 8) as u8, value as u8)
}

/// Font family name for emphasized text.
pub const BOLD: &str = "bold";

/// Weight for `RichText`: egui has no bold flag, so a second font family carries it.
pub trait Weight {
    fn bold(self) -> egui::RichText;
}

impl Weight for egui::RichText {
    fn bold(self) -> egui::RichText {
        self.family(FontFamily::Name(BOLD.into()))
    }
}

pub const GAP: f32 = 8.0;
pub const GAP_LARGE: f32 = 16.0;
pub const GAP_PAGE: f32 = 24.0;
pub const RADIUS_SMALL: u8 = 4;
pub const RADIUS_CARD: u8 = 6;

/// Colors for one theme. Text never takes a series color.
pub struct Palette {
    pub bg: Color32,
    pub tile: Color32,
    pub surface: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
    pub accent_soft: Color32,
    pub good: Color32,
    pub warning: Color32,
    pub critical: Color32,
    /// Categorical chart colors in fixed order.
    pub series: [Color32; 4],
}

pub const DARK: Palette = Palette {
    bg: hex(0x0F1011),
    tile: hex(0x17191A),
    surface: hex(0x202325),
    border: hex(0x2E3235),
    text: hex(0xF1F3F2),
    muted: hex(0x9BA19E),
    accent: hex(0x0AAC23),
    on_accent: hex(0x04120A),
    accent_soft: Color32::from_rgba_premultiplied(2, 31, 6, 46),
    good: hex(0x0AAC23),
    warning: hex(0xFBB315),
    critical: hex(0xEB6263),
    series: [hex(0x0AAC23), hex(0x338CED), hex(0xE76624), hex(0x9887EF)],
};

pub const LIGHT: Palette = Palette {
    bg: hex(0xF1F3F2),
    tile: hex(0xFFFFFF),
    surface: hex(0xE6E9E7),
    border: hex(0xD0D5D2),
    text: hex(0x111312),
    muted: hex(0x586059),
    accent: hex(0x00780F),
    on_accent: hex(0xFFFFFF),
    accent_soft: Color32::from_rgba_premultiplied(0, 14, 2, 30),
    good: hex(0x006C10),
    warning: hex(0x8A5A00),
    critical: hex(0xB3262A),
    series: [hex(0x008A17), hex(0x257DE0), hex(0xF47230), hex(0x6A4CE2)],
};

pub fn palette(ui: &egui::Ui) -> &'static Palette {
    if ui.visuals().dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

fn visuals(base: egui::Visuals, colors: &Palette) -> egui::Visuals {
    let mut visuals = base;
    let radius = CornerRadius::same(RADIUS_SMALL);
    visuals.panel_fill = colors.bg;
    visuals.window_fill = colors.tile;
    visuals.extreme_bg_color = colors.bg;
    visuals.faint_bg_color = colors.tile;
    visuals.window_stroke = Stroke::new(1.0, colors.border);
    visuals.window_corner_radius = CornerRadius::same(RADIUS_CARD);
    visuals.menu_corner_radius = radius;
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;
    visuals.hyperlink_color = colors.accent;
    visuals.warn_fg_color = colors.warning;
    visuals.error_fg_color = colors.critical;
    visuals.selection.bg_fill = colors.accent_soft;
    visuals.selection.stroke = Stroke::new(1.5, colors.accent);
    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = colors.bg;
    widgets.noninteractive.weak_bg_fill = colors.bg;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, colors.border);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, colors.text);
    for (widget, fill) in [
        (&mut widgets.inactive, colors.surface),
        (&mut widgets.hovered, colors.border),
        (&mut widgets.active, colors.border),
        (&mut widgets.open, colors.surface),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0, colors.border);
        widget.fg_stroke = Stroke::new(1.0, colors.text);
    }
    widgets.hovered.bg_stroke = Stroke::new(1.0, colors.muted);
    for widget in [
        &mut widgets.noninteractive,
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
        &mut widgets.open,
    ] {
        widget.corner_radius = radius;
        widget.expansion = 0.0;
    }
    visuals
}

pub fn apply(context: &egui::Context) {
    context.set_visuals_of(Theme::Dark, visuals(egui::Visuals::dark(), &DARK));
    context.set_visuals_of(Theme::Light, visuals(egui::Visuals::light(), &LIGHT));
    context.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(GAP, GAP);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.window_margin = egui::Margin::same(GAP_LARGE as i8);
        style.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(20.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(14.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(12.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(13.0, FontFamily::Monospace),
            ),
        ]
        .into();
    });
}

fn setting_path(name: &str) -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let base = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from)
    };
    Some(base.join("mitm-myself").join(name))
}

pub fn read_setting(name: &str) -> Option<String> {
    let value = std::fs::read_to_string(setting_path(name)?).ok()?;
    Some(value.trim().to_owned())
}

pub fn write_setting(name: &str, value: &str) {
    if let Some(path) = setting_path(name) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, value);
    }
}

/// Applies the saved light/dark/system choice. Missing or unknown values mean system.
pub fn restore(context: &egui::Context) {
    context.set_theme(match read_setting("theme").as_deref() {
        Some("light") => ThemePreference::Light,
        Some("dark") => ThemePreference::Dark,
        _ => ThemePreference::System,
    });
}

pub fn choose(context: &egui::Context, preference: ThemePreference) {
    context.set_theme(preference);
    write_setting(
        "theme",
        match preference {
            ThemePreference::Light => "light",
            ThemePreference::Dark => "dark",
            ThemePreference::System => "system",
        },
    );
}
