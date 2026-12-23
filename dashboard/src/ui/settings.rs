use super::{components, theme};
use eframe::egui::{self, RichText, ThemePreference};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Language {
    System,
    English,
    Korean,
}

impl Language {
    pub fn load() -> Self {
        match theme::read_setting("language").as_deref() {
            Some("en") => Self::English,
            Some("ko") => Self::Korean,
            _ => Self::System,
        }
    }

    fn save(self) {
        theme::write_setting(
            "language",
            match self {
                Self::System => "system",
                Self::English => "en",
                Self::Korean => "ko",
            },
        );
    }

    pub fn korean(self) -> bool {
        match self {
            Self::Korean => true,
            Self::English => false,
            Self::System => sys_locale::get_locale()
                .is_some_and(|locale| locale.split(['-', '_']).next() == Some("ko")),
        }
    }
}

/// Settings menu with theme and language, then `extra` items. Returns true when the language changed.
pub fn menu(
    ui: &mut egui::Ui,
    language: &mut Language,
    extra: &mut dyn FnMut(&mut egui::Ui),
) -> bool {
    let korean = language.korean();
    let text = |english: &'static str| super::i18n::translate(korean, english);
    #[cfg(target_os = "macos")]
    let title = format!("{} {}", egui_phosphor::regular::GEAR, text("Settings"));
    #[cfg(not(target_os = "macos"))]
    let title = text("Settings").to_owned();
    let muted = theme::palette(ui).muted;
    let mut changed = false;
    ui.menu_button(title, |ui| {
        ui.set_min_width(260.0);
        ui.add_space(2.0);
        ui.label(RichText::new(text("Theme")).small().color(muted));
        ui.add_space(2.0);
        let current = ui.ctx().options(|options| options.theme_preference);
        if let Some(choice) = components::segmented_fill(
            ui,
            current,
            &[
                (ThemePreference::System, text("System")),
                (ThemePreference::Light, text("Light")),
                (ThemePreference::Dark, text("Dark")),
            ],
        ) {
            theme::choose(ui.ctx(), choice);
        }
        ui.add_space(theme::GAP);
        ui.label(RichText::new(text("Language")).small().color(muted));
        ui.add_space(2.0);
        if let Some(choice) = components::segmented_fill(
            ui,
            *language,
            &[
                (Language::System, text("System")),
                (Language::English, "English"),
                (Language::Korean, "한국어"),
            ],
        ) {
            *language = choice;
            choice.save();
            changed = true;
        }
        extra(ui);
    });
    changed
}
