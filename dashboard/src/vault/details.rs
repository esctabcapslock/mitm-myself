//! The connection detail panel.
use super::*;

impl Vault {
    /// Opened connection: protocol, TLS session, and the request kept for ten minutes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn details_ui(
        &self,
        ui: &mut egui::Ui,
        history: &Snapshot,
        app: &str,
        endpoint: &str,
        ip: &str,
        protocol: &str,
        recorded_at: &str,
        state: &str,
        reason: &str,
        has_body: bool,
        process: &str,
        closed_early: bool,
        detail: &str,
    ) {
        let colors = theme::palette(ui);
        components::card(ui, |ui| {
            let failed = state == "inspectionFailed";
            let mut rows = vec![
                (self.text("Destination"), endpoint.to_owned()),
                (self.text("IP address"), ip.to_owned()),
                (self.text("App"), {
                    let name = history.app_name(app);
                    if name == app {
                        app.to_owned()
                    } else {
                        format!("{name} ({app})")
                    }
                }),
                (self.text("Protocol"), protocol.to_owned()),
                (self.text("Time"), recorded_at.to_owned()),
            ];
            if let Ok(process) = serde_json::from_str::<HashMap<String, String>>(process) {
                for (key, label) in [
                    ("pid", self.text("Process ID")),
                    ("executable", self.text("Executable")),
                    ("parent", self.text("Parent process")),
                    ("bundleId", self.text("Bundle ID")),
                    ("signingId", self.text("Signing ID")),
                ] {
                    if let Some(value) = process.get(key) {
                        rows.push((label, value.to_owned()));
                    }
                }
                if !process.contains_key("signingId") {
                    rows.push((
                        self.text("Identification"),
                        if process.contains_key("pid") {
                            self.text("Process found, signing ID unavailable")
                        } else if closed_early {
                            self.text("Closed before the app could be identified")
                        } else {
                            self.text("Socket owner unavailable")
                        }
                        .to_owned(),
                    ));
                }
            }
            if let Some((explanation, outer)) = self.ech_outcome(detail) {
                rows.push((self.text("ECH"), explanation.to_owned()));
                if let Some(outer) = outer {
                    rows.push((self.text("ECH outer name"), outer.to_owned()));
                }
            }
            if failed {
                rows.push((
                    self.text("Why it failed"),
                    if reason.is_empty() {
                        self.text("Not recorded").to_owned()
                    } else {
                        reason.to_owned()
                    },
                ));
            }
            ui.spacing_mut().interact_size.y = 22.0;
            // Rows are laid out one by one rather than in a grid, so a value that wraps onto
            // several lines makes its own row taller instead of overlapping the next one.
            let font = egui::TextStyle::Small.resolve(ui.style());
            let name_width = rows
                .iter()
                .map(|(name, _)| {
                    ui.fonts_mut(|fonts| {
                        fonts
                            .layout_no_wrap((*name).to_owned(), font.clone(), colors.muted)
                            .size()
                            .x
                    })
                })
                .fold(0.0, f32::max)
                + GAP_LARGE;
            let copy_width = ui.spacing().interact_size.y + ui.spacing().item_spacing.x;
            for (name, value) in &rows {
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(name_width, ui.spacing().interact_size.y),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(name_width);
                            ui.label(egui::RichText::new(*name).small().color(colors.muted));
                        },
                    );
                    let value_width = (ui.available_width() - copy_width).max(80.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(value_width, ui.spacing().interact_size.y),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_max_width(value_width);
                            // Centers a single line on the copy button; longer values start at the top.
                            ui.add_space(3.0);
                            ui.add(
                                egui::Label::new(egui::RichText::new(value).small())
                                    .selectable(true)
                                    .wrap(),
                            );
                        },
                    );
                    if ui
                        .add(
                            egui::Button::new(egui::RichText::new(icons::COPY).color(colors.muted))
                                .frame(false),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(self.text("Copy"))
                        .clicked()
                    {
                        ui.ctx().copy_text(value.clone());
                    }
                });
                ui.add_space(4.0);
            }
            if state == "inspected" || (failed && has_body) {
                ui.add_space(GAP);
                ui.label(
                    egui::RichText::new(
                        self.text("Request · 10 min retention · Includes credentials"),
                    )
                    .small()
                    .color(colors.muted),
                );
                match (&self.flow_body, has_body) {
                    (_, false) | (None, _) => {
                        ui.label(
                            self.text(
                                "The request was removed after 10 minutes or is not available.",
                            ),
                        );
                    }
                    (Some((_, None)), _) => {
                        ui.spinner();
                    }
                    (Some((_, Some(text))), _) if text.is_empty() => {
                        ui.label(self.text("No request text."));
                    }
                    (Some((id, Some(preview))), _) => {
                        preview.show(ui, *id, |english| self.text(english));
                    }
                }
            }
        });
        ui.add_space(GAP);
    }

    pub(super) fn close_connection(&mut self) {
        self.expanded = None;
        self.selected_connection = None;
        self.flow_body = None;
    }

    pub(super) fn connection_panel(&mut self, ui: &mut egui::Ui) {
        let (Some(history), Some(saved)) = (&self.history, &self.selected_connection) else {
            return;
        };
        let row = history
            .recent
            .iter()
            .find(|row| row.8 == saved.8)
            .unwrap_or(saved);
        let Connection(time, app, host, ip, transport, _, state, _, id, detail, has_body, process) =
            row;
        let current_time = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok();
        let expired = time
            .parse::<u64>()
            .ok()
            .zip(current_time)
            .is_some_and(|(recorded, now)| now.as_secs().saturating_sub(recorded) > 600);
        if expired {
            self.flow_body = None;
        }
        let (_, protocol) = self.protocol_label(
            state,
            &transport.to_ascii_uppercase(),
            !host.is_empty(),
            detail,
        );
        let wide = ui.available_width() >= 740.0;
        let axis = if wide {
            ui.available_width()
        } else {
            ui.available_height()
        };
        let id_salt = ("connection-split", wide, self.details_enlarged);
        let panel = if wide {
            egui::Panel::right(id_salt)
        } else {
            egui::Panel::bottom(id_salt)
        };
        let panel = if self.details_enlarged {
            panel.exact_size(axis * if wide { 0.60 } else { 0.55 })
        } else if wide {
            panel
                .default_size(axis * 0.46)
                .size_range(320.0..=(axis - 300.0).min(axis * 0.60))
        } else {
            panel
                .default_size(axis * 0.40)
                .size_range(axis * 0.3..=axis * 0.55)
        };
        let destination = if host.is_empty() { ip } else { host };
        let (close, resize) = panel
            .resizable(!self.details_enlarged)
            .show(ui, |ui| {
                let mut close = false;
                let mut resize = false;
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 30.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        close =
                            components::icon_button(ui, true, icons::X, self.text("Close details"));
                        let (icon, label) = if self.details_enlarged {
                            (icons::ARROWS_IN, self.text("Restore details size"))
                        } else {
                            (icons::ARROWS_OUT, self.text("Enlarge details"))
                        };
                        resize = components::icon_button(ui, true, icon, label);
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), 30.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                let heading =
                                    format!("{} · {destination}", self.text("Connection details"));
                                ui.add(
                                    egui::Label::new(egui::RichText::new(&heading).strong())
                                        .truncate(),
                                )
                                .on_hover_text(heading);
                            },
                        );
                    },
                );
                egui::ScrollArea::vertical()
                    .id_salt(("connection-details", id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.details_ui(
                            ui,
                            history,
                            app,
                            destination,
                            ip,
                            &protocol,
                            history.dates.get(time).unwrap_or(time),
                            state,
                            if state == "inspectionFailed" {
                                detail
                            } else {
                                ""
                            },
                            has_body == "1" && !expired,
                            process,
                            detail == history::CLOSED_BEFORE_DATA,
                            detail,
                        );
                    });
                (close, resize)
            })
            .inner;
        if resize {
            self.details_enlarged = !self.details_enlarged;
            ui.ctx().request_repaint();
        }
        if close {
            self.close_connection();
        } else if let Some(id) = self
            .expanded
            .filter(|_| has_body == "1" && !expired && self.flow_body.is_none())
        {
            self.flow_body = Some((id, None));
            self.send(Operation::FlowBody, id.to_string().as_bytes());
        }
    }
}

/// Markers the vault writes for ECH outcomes; see `ECH_*` in the engine's vault module.
const ECH_ACCEPTED: &str = "ECH accepted, outer name ";
const ECH_GREASE: &str = "GREASE ECH";
const ECH_RETRY_SENT: &str = "ECH retry sent";
const ECH_TO_SERVER: &str = "ECH to server";
const ECH_DECLINED: &str = "server declined ECH";
const ECH_BLOCKED: &str = "Blocked after ECH";

impl Vault {
    /// What happened to the app's ECH, and the outer name it showed, from a stored detail.
    fn ech_outcome<'a>(&self, detail: &'a str) -> Option<(&'static str, Option<&'a str>)> {
        if detail.starts_with(ECH_RETRY_SENT) {
            return Some((
                self.text("The app used an ECH key the proxy cannot read. It was sent the proxy's key and should reconnect; the next connection shows the result."),
                detail
                    .split_once("outer name ")
                    .and_then(|(_, rest)| rest.split(')').next()),
            ));
        }
        if detail.starts_with(ECH_BLOCKED) {
            return Some((
                self.text("Decrypted with the proxy's key, then blocked by your blocklist."),
                None,
            ));
        }
        let parts: Vec<&str> = detail.split(" · ").collect();
        let outer = parts
            .iter()
            .find_map(|part| part.strip_prefix(ECH_ACCEPTED));
        let grease = parts.contains(&ECH_GREASE);
        let to_server = parts.contains(&ECH_TO_SERVER);
        let declined = parts.contains(&ECH_DECLINED);
        let explanation = match (outer.is_some(), grease, to_server, declined) {
            (true, _, true, _) => "Decrypted with the proxy's key and inspected. The connection to the server also uses ECH.",
            (true, _, _, true) => "Decrypted with the proxy's key and inspected. The server declined ECH, so its name was sent unencrypted.",
            (true, ..) => "Decrypted with the proxy's key and inspected. The server publishes no ECH key, so its name was sent unencrypted.",
            (false, true, true, _) => "Placeholder ECH (GREASE) only; inspected under the server name the app sent. The connection to the server uses ECH.",
            (false, true, ..) => "Placeholder ECH (GREASE) only; inspected under the server name the app sent.",
            (false, false, true, _) => "The connection to the server uses ECH, so its name is encrypted on the network.",
            (false, false, false, true) => "The server declined ECH, so its name was sent unencrypted.",
            _ => return None,
        };
        Some((self.text(explanation), outer))
    }
}
