//! The Connections tab: history, details, and row actions.
use super::*;

impl Vault {
    pub(super) fn requests_ui(&self, ui: &mut egui::Ui, free: bool) {
        let Some(certificate) = self
            .inspection
            .as_ref()
            .and_then(|state| state.public_certificate.as_deref())
            .filter(|value| {
                !value.is_empty()
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
                    })
            })
        else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Python requests").strong());
            if ui
                .add_enabled(
                    free,
                    egui::Button::new(self.labeled(icons::COPY, "Copy setup command")),
                )
                .on_hover_text(self.text("Run in your script’s Python environment to create requests-ca.pem. After replacing the local CA, move the old file and export again."))
                .clicked()
            {
                ui.ctx().copy_text(format!(
                    r#"python3 -c 'import base64, os, pathlib, requests, ssl
source = os.getenv("REQUESTS_CA_BUNDLE") or os.getenv("CURL_CA_BUNDLE") or requests.certs.where()
bundle = pathlib.Path(source).read_bytes()
certificate = ssl.DER_cert_to_PEM_cert(base64.b64decode("{certificate}"))
with open("requests-ca.pem", "xb") as output:
    output.write(bundle.rstrip() + b"\n" + certificate.encode("ascii"))
print("Created requests-ca.pem")'"#,
                ));
            }
            if ui
                .button(self.labeled(icons::COPY, "Copy run command"))
                .on_hover_text(self.text("Replace your_script.py with your script path."))
                .clicked()
            {
                ui.ctx().copy_text(
                    r#"env REQUESTS_CA_BUNDLE="$PWD/requests-ca.pem" python3 your_script.py"#
                        .into(),
                );
            }
        });
    }

    /// Apps whose inspection failed in recent history, each with a one-click exclusion.
    pub(super) fn failed_apps_ui(
        &self,
        ui: &mut egui::Ui,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        let (Some(history), Some(state)) = (self.history.as_ref(), self.inspection.as_ref()) else {
            return;
        };
        let failed: BTreeSet<&str> = history
            .recent
            .iter()
            .filter(|row| row.6 == "inspectionFailed")
            .map(|row| row.1.as_str())
            .filter(|app| !state.apps.iter().any(|excluded| excluded.id == *app))
            .collect();
        if failed.is_empty() {
            return;
        }
        let colors = theme::palette(ui);
        ui.add_space(GAP_LARGE);
        components::card(ui, |ui| {
            ui.label(
                egui::RichText::new(self.text("Apps whose inspection failed"))
                    .size(16.0)
                    .bold(),
            );
            ui.label(
                egui::RichText::new(self.text("These apps may reject the local certificate. Exclude one to let its HTTPS pass untouched. Open a connection to see why it failed."))
                .small()
                .color(colors.muted),
            );
            ui.add_space(GAP);
            for app in failed.into_iter().take(6) {
                ui.horizontal(|ui| {
                    ui.label(history.app_name(app)).on_hover_text(app);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                free,
                                egui::Button::new(self.labeled(icons::SHIELD_SLASH, "Exclude")),
                            )
                            .clicked()
                        {
                            *next = Some((Operation::ExcludeApp, app.as_bytes().to_vec()));
                        }
                    });
                });
            }
        });
    }

    /// Short and full protocol text. The server's reply names the TLS session when it is known.
    pub(super) fn protocol_label(
        &self,
        state: &str,
        transport: &str,
        named: bool,
        detail: &str,
    ) -> (String, String) {
        let pretty = |text: &str| text.replace("TLSv", "TLS ");
        if !detail.is_empty() && state != "inspectionFailed" {
            let short = detail
                .split(" · ")
                .filter(|part| {
                    part.starts_with("HTTP") || part.starts_with("TLS") || *part == "QUIC"
                })
                .take(2)
                .map(pretty)
                .collect::<Vec<_>>()
                .join(" · ");
            return (format!("{short}/{transport}"), detail.to_owned());
        }
        let label = match state {
            "inspected" if transport == "UDP" => "HTTP/3/UDP".to_owned(),
            "inspected" => format!("HTTPS/{transport}"),
            "tls" | "inspectionFailed" => format!("TLS/{transport}"),
            _ if named => format!("TLS/{transport}"),
            _ if transport == "TCP" => self.text("TCP · Application protocol unknown").to_owned(),
            _ => transport.to_owned(),
        };
        (label.clone(), label)
    }

    /// Per-row menu: copy, block, exclude, and open details.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn row_menu(
        &self,
        ui: &mut egui::Ui,
        endpoint: &str,
        ip: &str,
        host: &str,
        app: &str,
        flow_id: Option<u64>,
        has_body: bool,
        action: &mut Option<RowAction>,
    ) {
        ui.menu_button(icons::DOTS_THREE, |ui| {
            ui.set_min_width(240.0);
            if ui
                .button(self.labeled(icons::COPY, "Copy name or address"))
                .clicked()
            {
                *action = Some(RowAction::Copy(endpoint.to_owned()));
                ui.close();
            }
            if !host.is_empty()
                && ui
                    .button(self.labeled(icons::COPY, "Copy IP address"))
                    .clicked()
            {
                *action = Some(RowAction::Copy(ip.to_owned()));
                ui.close();
            }
            ui.separator();
            let editing_blocklist = self.list_kind == 0
                && self.list_loaded
                && self.blocked_list.as_deref() != Some(self.list_draft.as_str());
            ui.add_enabled_ui(!self.list_pending && !editing_blocklist, |ui| {
                if !host.is_empty()
                    && ui
                        .button(self.labeled(icons::PROHIBIT, "Block this domain"))
                        .clicked()
                {
                    *action = Some(RowAction::Block(host.to_owned()));
                    ui.close();
                }
                if !ip.is_empty()
                    && ui
                        .button(self.labeled(icons::PROHIBIT, "Block this IP address"))
                        .clicked()
                {
                    *action = Some(RowAction::Block(ip.to_owned()));
                    ui.close();
                }
            })
            .response
            .on_disabled_hover_text(
                self.text("Save the blocked list before adding another entry."),
            );
            if ui
                .button(self.labeled(icons::SHIELD_SLASH, "Exclude this app from inspection"))
                .clicked()
            {
                *action = Some(RowAction::Exclude(app.to_owned()));
                ui.close();
            }
            if flow_id.is_some() {
                ui.separator();
                if ui
                    .button(self.labeled(icons::LIST_MAGNIFYING_GLASS, "Details"))
                    .clicked()
                {
                    *action = Some(RowAction::Toggle(flow_id, has_body));
                    ui.close();
                }
            }
        })
        .response
        .on_hover_text(self.text("Actions"));
    }

    pub(super) fn apply_row_action(&mut self, ui: &egui::Ui, action: RowAction) {
        match action {
            RowAction::Toggle(id, has_body) => {
                if self.expanded == id {
                    self.close_connection();
                } else if let Some(id) = id {
                    let wire_id = id.to_string();
                    self.selected_connection = self.history.as_ref().and_then(|history| {
                        history.recent.iter().find(|row| row.8 == wire_id).cloned()
                    });
                    self.expanded = Some(id);
                    self.flow_body = None;
                    if has_body {
                        self.flow_body = Some((id, None));
                        self.send(Operation::FlowBody, wire_id.as_bytes());
                    }
                }
            }
            RowAction::Copy(text) => {
                ui.ctx().copy_text(text);
                self.row_notice_at = Some(Instant::now());
                self.row_notice = Some((Tone::Good, self.text("Copied.").to_owned()));
            }
            RowAction::Block(domain) => self.send(Operation::BlockDomain, domain.as_bytes()),
            RowAction::Exclude(app) => {
                self.send(Operation::ExcludeApp, app.as_bytes());
                self.row_notice_at = Some(Instant::now());
                self.row_notice = Some((
                    Tone::Good,
                    self.text("App excluded. It is no longer inspected on new connections.")
                        .to_owned(),
                ));
            }
        }
    }

    pub(super) fn history_ui(&mut self, ui: &mut egui::Ui) {
        self.connection_panel(ui);
        let Some(history) = &self.history else { return };
        let all = self.text("All Apps");
        let selected = self
            .history_app
            .as_deref()
            .map_or(all, |app| history.app_name(app));
        let apps: BTreeSet<_> = history
            .recent
            .iter()
            .map(|row| (history.app_name(&row.1), row.1.as_str()))
            .collect();
        let mut selection = self.history_app.clone();
        let free = !self.busy;
        let has_history = !history.recent.is_empty();
        let (mut refresh, mut clear) = (false, false);
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("history-app")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut selection, None, all);
                    for (name, identifier) in apps {
                        ui.selectable_value(&mut selection, Some(identifier.to_owned()), name)
                            .on_hover_text(identifier);
                    }
                });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                clear = components::icon_button(
                    ui,
                    free && has_history,
                    icons::TRASH,
                    self.text("Clear History…"),
                );
                refresh = components::icon_button(
                    ui,
                    free,
                    icons::ARROWS_CLOCKWISE,
                    self.text("Refresh History"),
                );
            });
        });
        if selection != self.history_app {
            self.history_app = selection;
            self.history_limit = HISTORY_PAGE_SIZE;
        }
        if history.recent.len() >= 120 {
            ui.label(
                egui::RichText::new(self.text("Latest 120 connections"))
                    .small()
                    .color(theme::palette(ui).muted),
            );
        }
        ui.add_space(GAP);
        let rows = history
            .recent
            .iter()
            .filter(|row| self.history_app.as_ref().is_none_or(|app| *app == row.1));
        if rows.clone().next().is_none() {
            ui.label(self.text("No connections recorded."));
            if refresh {
                self.send(Operation::History, &[]);
            }
            if clear {
                self.confirm_clear = true;
            }
            return;
        }
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .map(|time| time.as_secs());
        if rows.clone().take(self.history_limit).any(|row| {
            row.0
                .parse::<u64>()
                .ok()
                .zip(now)
                .is_some_and(|(recorded, now)| now.saturating_sub(recorded) < 3600)
        }) {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        let mut action: Option<RowAction> = None;
        let more = egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.style_mut().interaction.selectable_labels = true;
                ui.set_max_width((ui.available_width() - 12.0).max(0.0));
                for Connection(
                    time,
                    app,
                    host,
                    ip,
                    transport,
                    tracker,
                    state,
                    matches,
                    id,
                    detail,
                    has_body,
                    _,
                ) in rows.clone().take(self.history_limit)
                {
                    let transport = transport.to_ascii_uppercase();
                    let (protocol, full_protocol) =
                        self.protocol_label(state, &transport, !host.is_empty(), detail);
                    let endpoint = if host.is_empty() { ip } else { host };
                    let colors = theme::palette(ui);
                    let sub = if host.is_empty() {
                        history.app_name(app).to_owned()
                    } else {
                        format!("{} · {ip}", history.app_name(app))
                    };
                    let date = history.dates.get(time).unwrap_or(time);
                    let timestamp = match time.parse::<u64>().ok().zip(now) {
                        Some((recorded, now)) if now.saturating_sub(recorded) < 3600 => {
                            let elapsed = now.saturating_sub(recorded);
                            let minutes = elapsed / 60;
                            let seconds = elapsed % 60;
                            let relative = if minutes > 0 {
                                format!(
                                    "{minutes}{}{seconds}{}",
                                    self.text("m "),
                                    self.text("s ago"),
                                )
                            } else if elapsed > 0 {
                                format!("{elapsed}{}", self.text("s ago"))
                            } else {
                                self.text("Just now").to_owned()
                            };
                            format!("{relative} · {date}")
                        }
                        _ => date.to_owned(),
                    };
                    let flow_id: Option<u64> = id.parse().ok();
                    let open = flow_id.is_some() && self.expanded == flow_id;
                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 72.0),
                        egui::Sense::click(),
                    );
                    if response.hovered() || open {
                        ui.painter()
                            .rect_filled(rect, theme::RADIUS_SMALL, colors.tile);
                    }
                    if response.clicked() && flow_id.is_some() {
                        action = Some(RowAction::Toggle(flow_id, has_body == "1"));
                    }
                    response.on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.painter().hline(
                        rect.x_range(),
                        rect.bottom(),
                        egui::Stroke::new(1.0, colors.border.gamma_multiply(0.6)),
                    );
                    let inner = rect.shrink2(egui::vec2(GAP, 6.0));
                    let compact = inner.width() < 680.0;
                    ui.push_id(id, |ui| {
                        ui.scope_builder(
                            egui::UiBuilder::new()
                                .max_rect(inner)
                                .layout(egui::Layout::left_to_right(egui::Align::Center)),
                            |ui| {
                                let right = if compact {
                                    (inner.width() * 0.48).min(152.0)
                                } else {
                                    (inner.width() * 0.62).min(460.0)
                                };
                                let left = (inner.width() - right - GAP).max(0.0);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(left, inner.height()),
                                    egui::Layout::top_down(egui::Align::Min)
                                        .with_main_align(egui::Align::Center),
                                    |ui| {
                                        ui.set_min_size(egui::vec2(left, inner.height()));
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.add(
                                            egui::Label::new(egui::RichText::new(endpoint).bold())
                                                .selectable(false)
                                                .truncate(),
                                        )
                                        .on_hover_text(endpoint);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(sub)
                                                    .small()
                                                    .color(colors.muted),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        )
                                        .on_hover_text(app);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&timestamp)
                                                    .small()
                                                    .color(colors.muted),
                                            )
                                            .selectable(false)
                                            .truncate(),
                                        )
                                        .on_hover_text(&timestamp);
                                    },
                                );
                                ui.allocate_ui_with_layout(
                                    egui::vec2(right, inner.height()),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.set_min_size(egui::vec2(right, inner.height()));
                                        ui.spacing_mut().item_spacing.x = GAP;
                                        self.row_menu(
                                            ui,
                                            endpoint,
                                            ip,
                                            host,
                                            app,
                                            flow_id,
                                            has_body == "1",
                                            &mut action,
                                        );
                                        if !compact {
                                            ui.label(
                                                egui::RichText::new(protocol)
                                                    .small()
                                                    .color(colors.muted),
                                            )
                                            .on_hover_text(&full_protocol);
                                        }
                                        match state.as_str() {
                                            "blocked" => components::badge(
                                                ui,
                                                &self.labeled(icons::PROHIBIT, "Blocked"),
                                                Tone::Critical,
                                            ),
                                            "inspected" => components::badge(
                                                ui,
                                                &self.labeled(icons::SHIELD_CHECK, "Inspected"),
                                                Tone::Good,
                                            ),
                                            "inspectionFailed" => components::badge(
                                                ui,
                                                &self.labeled(icons::WARNING, "Inspection failed"),
                                                Tone::Warning,
                                            ),
                                            _ => {}
                                        }
                                        if !compact && *tracker == "1" {
                                            components::badge(
                                                ui,
                                                &self.labeled(icons::EYE, "Tracker"),
                                                Tone::Warning,
                                            );
                                        }
                                        if !compact && state == "inspected" && matches != "0" {
                                            components::badge(
                                                ui,
                                                &format!("{} {matches}", self.text("Data rule")),
                                                Tone::Warning,
                                            );
                                        }
                                    },
                                );
                            },
                        );
                    });
                }
                if self.history_app.is_none() && !history.stats.is_empty() {
                    egui::CollapsingHeader::new(self.text("Connections by IP and Protocol")).show(
                        ui,
                        |ui| {
                            for (ip, transport, count) in &history.stats {
                                ui.label(format!("{ip} · {transport}: {count}"));
                            }
                        },
                    );
                }
                rows.count() > self.history_limit
                    && ui
                        .button(self.labeled(icons::CARET_DOWN, "Show More Connections"))
                        .clicked()
            })
            .inner;
        if more {
            self.history_limit += HISTORY_PAGE_SIZE;
        }
        if let Some(action) = action {
            self.apply_row_action(ui, action);
        }
        if refresh {
            self.send(Operation::History, &[]);
        }
        if clear {
            self.confirm_clear = true;
        }
    }
}
