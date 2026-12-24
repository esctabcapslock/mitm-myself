//! The Network Activity page: throughput sampled once a second.
use crate::network::{Rate, Sample};
use crate::ui;
use crate::ui::theme::Weight as _;
use eframe::egui::{self, Vec2};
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
    ago: &'static str,
    now: &'static str,
}

impl Labels {
    fn new(korean: bool) -> Self {
        let text = |english: &'static str| ui::i18n::translate(korean, english);
        Self {
            activity: text("Network Activity"),
            received: text("Received"),
            sent: text("Sent"),
            recent: text("Recent interface throughput"),
            waiting: text("Collecting interface data…"),
            unavailable: text("Could not read interface counters. Retrying…"),
            chart: text("Interface throughput over recent samples"),
            ago: text("1 min ago"),
            now: text("Now"),
        }
    }
}

pub struct Activity {
    labels: Labels,
    receiver: Receiver<Option<Rate>>,
    history: VecDeque<Rate>,
    unavailable: bool,
}

impl Activity {
    /// Starts sampling in the background until this is dropped.
    pub fn new(context: &egui::Context, korean: bool) -> Self {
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
            labels: Labels::new(korean),
            receiver,
            history: VecDeque::with_capacity(SAMPLES),
            unavailable: false,
        }
    }

    pub fn title(&self) -> &'static str {
        self.labels.activity
    }

    pub fn set_korean(&mut self, korean: bool) {
        self.labels = Labels::new(korean);
    }

    /// Takes in new samples. Runs every frame, whichever page is shown.
    pub fn update(&mut self) {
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
    }

    /// The figures and chart below the page title.
    pub fn ui(&self, ui: &mut egui::Ui) {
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
