//! The Charts tab.
use super::*;

impl Vault {
    pub(super) fn ranking_ui(&self, ui: &mut egui::Ui, title: &str, rows: &[(String, u64)]) {
        self.ranking_card(
            ui,
            title,
            rows,
            &|value| value.to_string(),
            self.text("No data yet"),
            |_| {},
        );
    }

    /// Ranking card; `extra` draws controls on the right of the title.
    pub(super) fn ranking_card(
        &self,
        ui: &mut egui::Ui,
        title: &str,
        rows: &[(String, u64)],
        format: &dyn Fn(u64) -> String,
        empty: &str,
        extra: impl FnOnce(&mut egui::Ui),
    ) {
        components::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(title).size(16.0).bold());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), extra);
            });
            ui.add_space(GAP);
            let top = rows.iter().map(|row| row.1).max().unwrap_or(0).max(1);
            let total = rows.iter().map(|row| row.1).sum::<u64>().max(1);
            if rows.is_empty() {
                ui.label(egui::RichText::new(empty).color(theme::palette(ui).muted));
            }
            for (name, value) in rows {
                components::bar_row(
                    ui,
                    name,
                    &format(*value),
                    *value as f32 / top as f32,
                    *value * 100 / total,
                );
            }
        });
        ui.add_space(GAP_LARGE);
    }

    pub(super) fn chart_card(
        &self,
        ui: &mut egui::Ui,
        title: &str,
        subtitle: &str,
        add: impl FnOnce(&mut egui::Ui),
    ) {
        let muted = theme::palette(ui).muted;
        components::card(ui, |ui| {
            ui.label(egui::RichText::new(title).size(15.0).bold());
            ui.label(egui::RichText::new(subtitle).small().color(muted));
            ui.add_space(GAP);
            add(ui);
        });
        ui.add_space(GAP);
    }

    pub(super) fn charts_ui(&mut self, ui: &mut egui::Ui) {
        let Some(history) = &self.history else { return };
        let Some(activity) = &history.activity else {
            ui.label(self.text("No activity recorded."));
            return;
        };
        let packets = self
            .monitoring
            .as_ref()
            .and_then(|state| state.packets.as_ref());
        self.summary_card(ui, activity, packets);
        self.rate_charts(ui, activity);
        let by_size = self.apps_by_size;
        self.apps_by_size = self.ranking_cards(ui, history, activity, by_size);
        self.packet_rankings(ui, packets);
    }

    fn summary_card(&self, ui: &mut egui::Ui, activity: &Activity, packets: Option<&Packets>) {
        let muted = theme::palette(ui).muted;
        let (total, inspected, blocked) = activity
            .totals
            .first()
            .map_or((0, 0, 0), |(a, b, c)| (count(a), count(b), count(c)));
        components::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = theme::GAP_PAGE * 1.5;
                components::stat(
                    ui,
                    self.text("Connections · 24 h"),
                    &total.to_string(),
                    None,
                );
                components::stat(ui, self.text("Inspected"), &inspected.to_string(), None);
                components::stat(ui, self.text("Blocked"), &blocked.to_string(), None);
                if let Some(totals) = packets {
                    components::stat(
                        ui,
                        self.text("Packets · session"),
                        &totals.packets.to_string(),
                        None,
                    );
                    components::stat(
                        ui,
                        self.text("IP bytes"),
                        &totals.ip_bytes.to_string(),
                        None,
                    );
                    if totals.packets > 0 {
                        components::stat(
                            ui,
                            self.text("Avg packet (bytes)"),
                            &format!("{:.0}", totals.ip_bytes as f64 / totals.packets as f64),
                            None,
                        );
                    }
                }
            });
            if packets.is_none() {
                ui.add_space(GAP);
                ui.label(
                    egui::RichText::new(format!(
                        "{} {}",
                        icons::INFO,
                        self.text("Packet totals appear while monitoring is on.")
                    ))
                    .small()
                    .color(muted),
                );
            }
        });
        ui.add_space(GAP);
    }

    fn rate_charts(&self, ui: &mut egui::Ui, activity: &Activity) {
        let live_start = activity.live_end.parse::<i64>().unwrap_or(0) - 300;
        let mut live = [0.0_f64; 60];
        for (time, value) in &activity.live {
            let slot = time
                .parse::<i64>()
                .map_or(-1, |time| (time - live_start) / 5);
            if let Some(entry) = usize::try_from(slot)
                .ok()
                .and_then(|slot| live.get_mut(slot))
            {
                *entry = count(value) as f64 / 5.0;
            }
        }
        let start = activity.hour_start.parse::<i64>().unwrap_or(0) - 23 * 3600;
        let mut hours = [0.0_f64; 24];
        for (time, value) in &activity.hourly {
            let slot = time.parse::<i64>().map_or(-1, |time| (time - start) / 3600);
            if let Some(hour) = usize::try_from(slot)
                .ok()
                .and_then(|slot| hours.get_mut(slot))
            {
                *hour = count(value) as f64;
            }
        }
        components::two_columns(
            ui,
            |ui| {
                self.chart_card(
                    ui,
                    &self.labeled(icons::PULSE, "Live connection rate"),
                    self.text("Per second · last 5 minutes"),
                    |ui| {
                        chart::bars(
                            ui,
                            &live,
                            &chart::plain_number,
                            (self.text("5 min ago"), self.text("Now")),
                            self.text("Connections per second, last 5 minutes"),
                            &|index| {
                                format!(
                                    "-{}s · {}/s",
                                    (59 - index) * 5,
                                    chart::plain_number(live[index])
                                )
                            },
                        );
                    },
                );
            },
            |ui| {
                self.chart_card(
                    ui,
                    &self.labeled(icons::CLOCK, "Connections per hour"),
                    self.text("Last 24 hours"),
                    |ui| {
                        chart::bars(
                            ui,
                            &hours,
                            &chart::plain_number,
                            (self.text("24 h ago"), self.text("Now")),
                            self.text("Connections per hour, last 24 hours"),
                            &|index| format!("-{}h · {}", 23 - index, hours[index]),
                        );
                    },
                );
            },
        );
    }

    /// The ranking cards. Returns whether apps are ranked by size.
    fn ranking_cards(
        &self,
        ui: &mut egui::Ui,
        history: &Snapshot,
        activity: &Activity,
        mut by_size: bool,
    ) -> bool {
        let rows = |rows: &[(String, String)], name: &dyn Fn(&str) -> String| {
            rows.iter()
                .map(|(k, v)| (name(k), count(v)))
                .collect::<Vec<_>>()
        };
        let same = |k: &str| k.to_owned();
        let app = |k: &str| history.app_name(k).to_owned();
        components::two_columns(
            ui,
            |ui| {
                let (source, format): (_, &dyn Fn(u64) -> String) = if by_size {
                    (&activity.app_bytes, &format_bytes)
                } else {
                    (&activity.apps, &|value| value.to_string())
                };
                self.ranking_card(
                    ui,
                    &self.labeled(icons::APP_WINDOW, "Top apps"),
                    &rows(source, &app),
                    format,
                    if by_size {
                        self.text("Sizes are counted from now on. Earlier history has none.")
                    } else {
                        self.text("No data yet")
                    },
                    |ui| {
                        let items = [(true, self.text("Size")), (false, self.text("Count"))];
                        if let Some(chosen) = components::segmented(ui, by_size, &items) {
                            by_size = chosen;
                        }
                    },
                );
            },
            |ui| {
                self.ranking_ui(
                    ui,
                    &self.labeled(icons::GLOBE, "Top destinations"),
                    &rows(&activity.destinations, &same),
                );
            },
        );
        components::two_columns(
            ui,
            |ui| {
                self.ranking_ui(
                    ui,
                    &self.labeled(icons::PLUGS_CONNECTED, "Protocols"),
                    &rows(&activity.protocols, &same),
                );
            },
            |ui| {
                self.ranking_ui(
                    ui,
                    &self.labeled(icons::NETWORK, "IP versions"),
                    &rows(&activity.ip_families, &same),
                );
            },
        );
        by_size
    }

    fn packet_rankings(&self, ui: &mut egui::Ui, packets: Option<&Packets>) {
        if let Some(totals) = packets.filter(|p| !p.ip_families.is_empty()) {
            let sorted = |groups: &HashMap<String, u64>, name: &dyn Fn(&str) -> String| {
                let mut rows: Vec<_> = groups.iter().map(|(k, v)| (name(k), *v)).collect();
                rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                rows
            };
            let versions = sorted(&totals.ip_families, &|k| format!("IPv{k}"));
            let protocols = sorted(&totals.ip_protocols, &|k| match k {
                "1" => "ICMP".to_owned(),
                "6" => "TCP".to_owned(),
                "17" => "UDP".to_owned(),
                "58" => "ICMPv6".to_owned(),
                other => format!("{} {other}", self.text("IP protocol")),
            });
            components::two_columns(
                ui,
                |ui| {
                    self.ranking_ui(ui, self.text("Packets by IP version"), &versions);
                },
                |ui| {
                    self.ranking_ui(ui, self.text("Packets by IP protocol"), &protocols);
                },
            );
        }
    }
}

fn count(value: &str) -> u64 {
    value.parse().unwrap_or(0)
}
