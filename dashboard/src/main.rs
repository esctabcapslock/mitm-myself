mod network;
#[cfg(target_os = "macos")]
mod vault;

use eframe::egui::{self, Color32, Pos2, Shape, Stroke, Vec2};
use network::{Rate, Sample};
use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

const SAMPLES: usize = 60;

struct Labels {
    activity: &'static str,
    received: &'static str,
    sent: &'static str,
    recent: &'static str,
    waiting: &'static str,
    unavailable: &'static str,
    chart: &'static str,
}

impl Labels {
    fn system(context: &egui::Context) -> Self {
        let locale = sys_locale::get_locale().unwrap_or_default();
        let korean = locale.split(['-', '_']).next() == Some("ko") && korean_font().is_some();
        configure(context, korean);
        if korean {
            Self {
                activity: "네트워크 활동",
                received: "받기",
                sent: "보내기",
                recent: "최근 인터페이스 처리량",
                waiting: "인터페이스 데이터 수집 중…",
                unavailable: "인터페이스 카운터를 읽을 수 없습니다. 다시 시도 중…",
                chart: "인터페이스 처리량 변화 그래프",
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
            }
        }
    }
}

type ChartSeries = (Color32, f32, fn(&Rate) -> f64);

fn configure(context: &egui::Context, korean: bool) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some(bytes) = korean.then(korean_font).flatten() {
        fonts
            .font_data
            .insert("korean".into(), egui::FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .push("korean".into());
    }
    #[cfg(target_os = "macos")]
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    context.set_fonts(fonts);
    context.all_styles_mut(|style| {
        let radius = egui::CornerRadius::same(2);
        let widgets = &mut style.visuals.widgets;
        for widget in [
            &mut widgets.noninteractive,
            &mut widgets.inactive,
            &mut widgets.hovered,
            &mut widgets.active,
            &mut widgets.open,
        ] {
            widget.corner_radius = radius;
        }
        style.visuals.window_corner_radius = radius;
        style.visuals.menu_corner_radius = radius;
    });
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

struct Dashboard {
    labels: Labels,
    receiver: Receiver<Option<Rate>>,
    history: VecDeque<Rate>,
    unavailable: bool,
    #[cfg(target_os = "macos")]
    vault: Option<vault::Vault>,
    #[cfg(target_os = "macos")]
    vault_error: Option<String>,
    #[cfg(target_os = "macos")]
    show_vault: bool,
}

impl Dashboard {
    fn new(context: &egui::Context) -> Self {
        let labels = Labels::system(context);
        #[cfg(target_os = "macos")]
        let vault = vault::Vault::open(context, labels.activity == "네트워크 활동");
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
            receiver,
            history: VecDeque::with_capacity(SAMPLES),
            unavailable: false,
            #[cfg(target_os = "macos")]
            vault,
            #[cfg(target_os = "macos")]
            vault_error,
            #[cfg(target_os = "macos")]
            show_vault: true,
        }
    }

    fn throughput(&self, ui: &mut egui::Ui) {
        let (response, painter) =
            ui.allocate_painter(Vec2::new(ui.available_width(), 230.0), egui::Sense::hover());
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, self.labels.chart));
        let rect = response.rect.shrink(2.0);
        painter.hline(
            rect.x_range(),
            rect.bottom(),
            Stroke::new(1.0, ui.visuals().weak_text_color()),
        );
        let max = self
            .history
            .iter()
            .fold(1.0_f64, |max, rate| max.max(rate.received).max(rate.sent));
        let series: [ChartSeries; 2] = [
            (ui.visuals().selection.stroke.color, 3.0, |rate| {
                rate.received
            }),
            (ui.visuals().text_color(), 1.0, |rate| rate.sent),
        ];
        for (color, width, value) in series {
            let offset = SAMPLES - self.history.len();
            let points: Vec<_> = self
                .history
                .iter()
                .enumerate()
                .map(|(index, rate)| {
                    Pos2::new(
                        rect.left() + (offset + index) as f32 * rect.width() / (SAMPLES - 1) as f32,
                        rect.bottom() - (value(rate) / max) as f32 * rect.height(),
                    )
                })
                .collect();
            if points.len() > 1 {
                painter.add(Shape::line(points, Stroke::new(width, color)));
            }
        }
    }
}

impl eframe::App for Dashboard {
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
                vault.monitoring_ui(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut self.show_vault, false, self.labels.activity);
                    let history = if self.labels.activity == "네트워크 활동" {
                        "보관함"
                    } else {
                        "Vault"
                    };
                    ui.selectable_value(&mut self.show_vault, true, history);
                });
                ui.separator();
                if self.show_vault {
                    vault.ui(ui);
                    return;
                }
            }
            #[cfg(target_os = "macos")]
            if let Some(error) = &self.vault_error {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    format!(
                        "{} {} {error}",
                        egui_phosphor::regular::WARNING,
                        if self.labels.activity == "네트워크 활동" {
                            "보관함을 사용할 수 없습니다:"
                        } else {
                            "Vault unavailable:"
                        }
                    ),
                );
            }
            ui.heading(self.labels.activity);
            ui.add_space(12.0);
            let rate = self.history.back();
            ui.horizontal_wrapped(|ui| {
                let received = rate.map(|rate| rate.received);
                let sent = rate.map(|rate| rate.sent);
                ui.label(
                    egui::RichText::new(format!(
                        "{}  {}",
                        self.labels.received,
                        format_rate(received)
                    ))
                    .strong()
                    .color(ui.visuals().selection.stroke.color),
                );
                ui.separator();
                ui.label(format!("{}  {}", self.labels.sent, format_rate(sent)));
            });
            ui.add_space(12.0);
            ui.strong(self.labels.recent);
            self.throughput(ui);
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
            .with_inner_size([800.0, 460.0])
            .with_min_inner_size([360.0, 360.0]),
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    eframe::run_native(
        "mitm-myself",
        options,
        Box::new(|creation| Ok(Box::new(Dashboard::new(&creation.egui_ctx)))),
    )
}
