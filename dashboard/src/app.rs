//! The window: navigation, page transitions, and language.
use crate::activity::Activity;
use crate::{fonts, ui};
use eframe::egui;

#[cfg(target_os = "macos")]
use crate::vault;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, PartialEq)]
enum Page {
    Activity,
    Vault(vault::Tab),
}

#[cfg(target_os = "macos")]
impl Page {
    /// Position in the tab strip; decides which way a page slides in.
    fn order(self) -> u8 {
        match self {
            Self::Activity => 0,
            Self::Vault(vault::Tab::Connections) => 1,
            Self::Vault(vault::Tab::Charts) => 2,
            Self::Vault(vault::Tab::Inspection) => 3,
            Self::Vault(vault::Tab::Lists) => 4,
        }
    }
}

/// The vault pages and the navigation around them.
#[cfg(target_os = "macos")]
struct Pages {
    vault: Result<vault::Vault, String>,
    page: Page,
    /// Page on screen, when it changed, and the slide direction (1 forward, -1 back).
    shown: Page,
    shown_at: Instant,
    slide: f32,
}

pub struct Dashboard {
    language: ui::settings::Language,
    /// The language in use, resolved when the setting changes.
    korean: bool,
    activity: Activity,
    #[cfg(target_os = "macos")]
    pages: Pages,
}

impl Dashboard {
    pub fn new(context: &egui::Context) -> Self {
        let language = ui::settings::Language::load();
        let korean = language.korean();
        fonts::install(context);
        ui::theme::apply(context);
        ui::theme::restore(context);
        Self {
            #[cfg(target_os = "macos")]
            pages: Pages {
                vault: vault::Vault::open(context, korean),
                page: Page::Vault(vault::Tab::Connections),
                shown: Page::Vault(vault::Tab::Connections),
                shown_at: Instant::now() - Duration::from_secs(5),
                slide: 1.0,
            },
            activity: Activity::new(context, korean),
            language,
            korean,
        }
    }

    /// Monitoring controls, tabs, and settings above the vault pages.
    #[cfg(target_os = "macos")]
    fn navigation_ui(&mut self, ui: &mut egui::Ui) {
        let Ok(vault) = &mut self.pages.vault else {
            return;
        };
        let page = &mut self.pages.page;
        let activity = self.activity.title();
        let korean = self.korean;
        let language = &mut self.language;
        let text = |english: &'static str| ui::i18n::translate(korean, english);
        let unlocked = vault.is_unlocked();
        let icon = |open: &'static str| {
            if unlocked {
                open
            } else {
                egui_phosphor::regular::LOCK_SIMPLE
            }
        };
        // The lock icon already marks a locked vault, so only tabs with a real state get a dot.
        let inspection = if unlocked {
            vault.inspection_status()
        } else {
            None
        };
        let mut language_changed = false;
        vault.monitoring_ui(
            ui,
            |ui| {
                use egui_phosphor::regular as icons;
                use ui::components::TabItem;
                ui::components::tabs(
                    ui,
                    page,
                    &[
                        TabItem {
                            value: Page::Activity,
                            icon: icons::PULSE,
                            label: activity,
                            status: None,
                        },
                        TabItem {
                            value: Page::Vault(vault::Tab::Connections),
                            icon: icon(icons::GLOBE),
                            label: text("Connections"),
                            status: None,
                        },
                        TabItem {
                            value: Page::Vault(vault::Tab::Charts),
                            icon: icon(icons::CHART_BAR),
                            label: text("Charts"),
                            status: None,
                        },
                        TabItem {
                            value: Page::Vault(vault::Tab::Inspection),
                            icon: icon(icons::SHIELD_CHECK),
                            label: text("HTTPS Inspection"),
                            status: inspection,
                        },
                        TabItem {
                            value: Page::Vault(vault::Tab::Lists),
                            icon: icon(icons::LIST_BULLETS),
                            label: text("Lists and Rules"),
                            status: None,
                        },
                    ],
                );
            },
            |ui, extra| language_changed = ui::settings::menu(ui, language, extra),
        );
        if language_changed {
            self.korean = self.language.korean();
            self.activity.set_korean(self.korean);
            vault.set_korean(self.korean);
        }
        ui::components::divider(ui);
        vault.monitoring_notice(ui);
    }

    /// The Network Activity page, also shown when there is no vault.
    fn activity_ui(&mut self, ui: &mut egui::Ui) {
        #[cfg(target_os = "macos")]
        if let Err(error) = &self.pages.vault {
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!(
                    "{} {} {error}",
                    egui_phosphor::regular::WARNING,
                    ui::i18n::translate(self.korean, "Vault unavailable:")
                ),
            );
        }
        ui.horizontal(|ui| {
            ui.heading(self.activity.title());
            // With a vault, the navigation holds the settings menu.
            #[cfg(target_os = "macos")]
            if self.pages.vault.is_ok() {
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui::settings::menu(ui, &mut self.language, &mut |_| {}) {
                    self.korean = self.language.korean();
                    self.activity.set_korean(self.korean);
                }
            });
        });
        ui.add_space(ui::theme::GAP_LARGE);
        self.activity.ui(ui);
    }
}

#[cfg(target_os = "macos")]
impl Pages {
    /// Offset and opacity of the page, which slides in from the side it sits on and fades in.
    fn transition(&mut self, ui: &egui::Ui) -> (f32, f32) {
        if self.page != self.shown {
            self.slide = if self.page.order() >= self.shown.order() {
                1.0
            } else {
                -1.0
            };
            self.shown = self.page;
            self.shown_at = Instant::now();
        }
        let progress = (self.shown_at.elapsed().as_secs_f32() / 0.22).clamp(0.0, 1.0);
        if progress < 1.0 {
            ui.ctx().request_repaint();
        }
        let eased = 1.0 - (1.0 - progress).powi(3);
        ((1.0 - eased) * 28.0 * self.slide, eased)
    }
}

impl eframe::App for Dashboard {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.activity.update();
        egui::Frame::new().inner_margin(24).show(ui, |ui| {
            #[cfg(target_os = "macos")]
            self.navigation_ui(ui);
            #[cfg(target_os = "macos")]
            let (offset, opacity) = self.pages.transition(ui);
            #[cfg(not(target_os = "macos"))]
            let (offset, opacity) = (0.0, 1.0);
            let area = ui
                .available_rect_before_wrap()
                .translate(egui::vec2(offset, 0.0));
            ui.scope_builder(egui::UiBuilder::new().max_rect(area), |ui| {
                ui.set_opacity(opacity);
                #[cfg(target_os = "macos")]
                if let (Page::Vault(tab), Ok(vault)) = (self.pages.page, &mut self.pages.vault) {
                    vault.ui(ui, tab);
                    return;
                }
                self.activity_ui(ui);
            });
        });
    }
}
