mod network;
#[cfg(target_os = "macos")]
mod request_preview;
mod ui;
#[cfg(target_os = "macos")]
mod vault;

use eframe::egui::{self, Vec2};
use network::{Rate, Sample};
use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use ui::theme::Weight as _;

const SAMPLES: usize = 60;

struct Labels {
    activity: &'static str,
    received: &'static str,
    sent: &'static str,
    recent: &'static str,
    waiting: &'static str,
    unavailable: &'static str,
    chart: &'static str,
    ago: &'static str,
    now: &'static str,
}

impl Labels {
    fn new(korean: bool) -> Self {
        if korean {
            Self {
                activity: "네트워크 활동",
                received: "받기",
                sent: "보내기",
                recent: "최근 인터페이스 처리량",
                waiting: "인터페이스 데이터 수집 중…",
                unavailable: "인터페이스 카운터를 읽을 수 없습니다. 다시 시도 중…",
                chart: "인터페이스 처리량 변화 그래프",
                ago: "1분 전",
                now: "지금",
            }
        } else {
            Self {
                activity: "Network Activity",
                received: "Received",
                sent: "Sent",
                recent: "Recent interface throughput",
                waiting: "Collecting interface data…",
                unavailable: "Could not read interface counters. Retrying…",
                chart: "Interface throughput over recent samples",
                ago: "1 min ago",
                now: "Now",
            }
        }
    }
}

fn configure(context: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "inter".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Inter-Regular.ttf")).into(),
    );
    fonts.font_data.insert(
        "inter-bold".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Inter-SemiBold.ttf")).into(),
    );
    // Order matters: the icon font also defines ASCII glyphs, so Inter must come first.
    // The bundled Inter files are subsets without private-use glyphs, which belong to icons.
    let mut regular = vec!["inter".to_owned()];
    let mut bold = vec!["inter-bold".to_owned()];
    #[cfg(target_os = "macos")]
    {
        egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
        regular.push("phosphor".into());
        bold.push("phosphor".into());
    }
    if let Some(bytes) = korean_font() {
        fonts
            .font_data
            .insert("korean".into(), egui::FontData::from_owned(bytes).into());
        regular.push("korean".into());
        bold.push("korean".into());
    }
    fonts
        .families
        .insert(egui::FontFamily::Proportional, regular);
    fonts
        .families
        .insert(egui::FontFamily::Name(ui::theme::BOLD.into()), bold);
    context.set_fonts(fonts);
    ui::theme::apply(context);
    ui::theme::restore(context);
}

#[cfg(target_os = "macos")]
fn korean_font() -> Option<Vec<u8>> {
    std::fs::read("/System/Library/Fonts/AppleSDGothicNeo.ttc").ok()
}

#[cfg(target_os = "linux")]
fn korean_font() -> Option<Vec<u8>> {
    let output = std::process::Command::new("fc-list")
        .args([":lang=ko", "-f", "%{file}\n"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|path| std::fs::read(path).ok())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn korean_font() -> Option<Vec<u8>> {
    None
}

/// One level of navigation: the activity page plus the vault pages.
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

struct Dashboard {
    labels: Labels,
    language: ui::settings::Language,
    korean: bool,
    receiver: Receiver<Option<Rate>>,
    history: VecDeque<Rate>,
    unavailable: bool,
    #[cfg(target_os = "macos")]
    vault: Option<vault::Vault>,
    #[cfg(target_os = "macos")]
    vault_error: Option<String>,
    /// Page on screen, when it changed, and the slide direction (1 forward, -1 back).
    #[cfg(target_os = "macos")]
    shown: Page,
    #[cfg(target_os = "macos")]
    shown_at: std::time::Instant,
    #[cfg(target_os = "macos")]
    slide: f32,
    #[cfg(target_os = "macos")]
    page: Page,
}

impl Dashboard {
    fn new(context: &egui::Context) -> Self {
        let language = ui::settings::Language::load();
        let korean = language.korean();
        configure(context);
        let labels = Labels::new(korean);
        #[cfg(target_os = "macos")]
        let vault = vault::Vault::open(context, korean);
        #[cfg(target_os = "macos")]
        let (vault, vault_error) = match vault {
            Ok(vault) => (Some(vault), None),
            Err(error) => (None, Some(error)),
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        let context = context.clone();
        std::thread::spawn(move || {
            let mut previous = None;
            loop {
                match Sample::read() {
                    Ok(sample) => {
                        let rate = previous.as_ref().map(|old| sample.rate_since(old));
                        previous = Some(sample);
                        if let Some(rate) = rate {
                            if sender.send(Some(rate)).is_err() {
                                return;
                            }
                            context.request_repaint();
                        }
                    }
                    Err(_) => {
                        previous = None;
                        if sender.send(None).is_err() {
                            return;
                        }
                        context.request_repaint();
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        Self {
            labels,
            language,
            korean,
            receiver,
            history: VecDeque::with_capacity(SAMPLES),
            unavailable: false,
            #[cfg(target_os = "macos")]
            vault,
            #[cfg(target_os = "macos")]
            vault_error,
            #[cfg(target_os = "macos")]
            page: Page::Vault(vault::Tab::Connections),
            #[cfg(target_os = "macos")]
            shown: Page::Vault(vault::Tab::Connections),
            #[cfg(target_os = "macos")]
            shown_at: std::time::Instant::now() - Duration::from_secs(5),
            #[cfg(target_os = "macos")]
            slide: 1.0,
        }
    }
}

impl eframe::App for Dashboard {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        for value in self.receiver.try_iter() {
            self.unavailable = value.is_none();
            if let Some(rate) = value {
                if self.history.len() == SAMPLES {
                    self.history.pop_front();
                }
                self.history.push_back(rate);
            } else {
                self.history.clear();
            }
        }

        egui::Frame::new().inner_margin(24).show(ui, |ui| {
            #[cfg(target_os = "macos")]
            if let Some(vault) = &mut self.vault {
                let page = &mut self.page;
                let activity = self.labels.activity;
                let language = &mut self.language;
                let korean = self.korean;
                let text = |english: &'static str, korean_text: &'static str| {
                    if korean {
                        korean_text
                    } else {
                        english
                    }
                };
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
                                    label: text("Connections", "연결"),
                                    status: None,
                                },
                                TabItem {
                                    value: Page::Vault(vault::Tab::Charts),
                                    icon: icon(icons::CHART_BAR),
                                    label: text("Charts", "차트"),
                                    status: None,
                                },
                                TabItem {
                                    value: Page::Vault(vault::Tab::Inspection),
                                    icon: icon(icons::SHIELD_CHECK),
                                    label: text("HTTPS Inspection", "HTTPS 검사"),
                                    status: inspection,
                                },
                                TabItem {
                                    value: Page::Vault(vault::Tab::Lists),
                                    icon: icon(icons::LIST_BULLETS),
                                    label: text("Lists and Rules", "목록과 규칙"),
                                    status: None,
                                },
                            ],
                        );
                    },
                    |ui, extra| language_changed = ui::settings::menu(ui, language, extra),
                );
                if language_changed {
                    self.korean = self.language.korean();
                    self.labels = Labels::new(self.korean);
                    vault.set_korean(self.korean);
                }
                ui::components::divider(ui);
                vault.monitoring_notice(ui);
            }
            // The page slides in from the side it sits on and fades in.
            #[cfg(target_os = "macos")]
            let (offset, opacity) = {
                if self.page != self.shown {
                    self.slide = if self.page.order() >= self.shown.order() {
                        1.0
                    } else {
                        -1.0
                    };
                    self.shown = self.page;
                    self.shown_at = std::time::Instant::now();
                }
                let progress = (self.shown_at.elapsed().as_secs_f32() / 0.22).clamp(0.0, 1.0);
                if progress < 1.0 {
                    ui.ctx().request_repaint();
                }
                let eased = 1.0 - (1.0 - progress).powi(3);
                ((1.0 - eased) * 28.0 * self.slide, eased)
            };
            #[cfg(not(target_os = "macos"))]
            let (offset, opacity) = (0.0, 1.0);
            let area = ui
                .available_rect_before_wrap()
                .translate(egui::vec2(offset, 0.0));
            ui.scope_builder(egui::UiBuilder::new().max_rect(area), |ui| {
                ui.set_opacity(opacity);
                #[cfg(target_os = "macos")]
                if let (Page::Vault(tab), Some(vault)) = (self.page, &mut self.vault) {
                    vault.ui(ui, tab);
                    return;
                }
                #[cfg(target_os = "macos")]
                if let Some(error) = &self.vault_error {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        format!(
                            "{} {} {error}",
                            egui_phosphor::regular::WARNING,
                            if self.korean {
                                "보관함을 사용할 수 없습니다:"
                            } else {
                                "Vault unavailable:"
                            }
                        ),
                    );
                }
                ui.horizontal(|ui| {
                    ui.heading(self.labels.activity);
                    #[cfg(target_os = "macos")]
                    if self.vault.is_some() {
                        return;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui::settings::menu(ui, &mut self.language, &mut |_| {}) {
                            self.korean = self.language.korean();
                            self.labels = Labels::new(self.korean);
                        }
                    });
                });
                ui.add_space(ui::theme::GAP_LARGE);
                let rate = self.history.back();
                let colors = ui::theme::palette(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = ui::theme::GAP_PAGE * 2.0;
                    ui::components::stat(
                        ui,
                        self.labels.received,
                        &format_rate(rate.map(|rate| rate.received)),
                        Some(colors.series[0]),
                    );
                    ui::components::stat(
                        ui,
                        self.labels.sent,
                        &format_rate(rate.map(|rate| rate.sent)),
                        Some(colors.series[1]),
                    );
                });
                ui.add_space(ui::theme::GAP_LARGE);
                let received: Vec<f64> = self.history.iter().map(|rate| rate.received).collect();
                let sent: Vec<f64> = self.history.iter().map(|rate| rate.sent).collect();
                let samples = received.len();
                ui::components::card(ui, |ui| {
                    ui.label(egui::RichText::new(self.labels.recent).size(16.0).bold());
                    ui.add_space(ui::theme::GAP);
                    ui::chart::area(
                        ui,
                        &[
                            ui::chart::Series {
                                color: colors.series[0],
                                name: self.labels.received,
                                values: &received,
                            },
                            ui::chart::Series {
                                color: colors.series[1],
                                name: self.labels.sent,
                                values: &sent,
                            },
                        ],
                        SAMPLES,
                        &|value| format_rate(Some(value)),
                        (self.labels.ago, self.labels.now),
                        self.labels.chart,
                        &|index| format!("-{}s", samples.saturating_sub(index + 1)),
                    );
                });
                let message = if self.unavailable {
                    self.labels.unavailable
                } else if rate.is_none() {
                    self.labels.waiting
                } else {
                    ""
                };
                ui.allocate_ui_with_layout(
                    Vec2::new(
                        ui.available_width(),
                        ui.text_style_height(&egui::TextStyle::Body) * 2.0,
                    ),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.label(message);
                    },
                );
            });
        });
    }
}

fn format_rate(value: Option<f64>) -> String {
    let Some(value) = value else {
        return "—".into();
    };
    let (divisor, unit) = if value >= 1024.0_f64.powi(3) {
        (1024.0_f64.powi(3), "GiB/s")
    } else if value >= 1024.0_f64.powi(2) {
        (1024.0_f64.powi(2), "MiB/s")
    } else if value >= 1024.0 {
        (1024.0, "KiB/s")
    } else {
        (1.0, "B/s")
    };
    format!("{:.1} {unit}", value / divisor)
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 720.0])
            .with_min_inner_size([560.0, 480.0]),
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    eframe::run_native(
        "mitm-myself",
        options,
        Box::new(|creation| Ok(Box::new(Dashboard::new(&creation.egui_ctx)))),
    )
}
