//! The Connections tab: history, details, and row actions.
use super::*;

/// Helper detail for a flow the app closed before sending data, such as the losing attempt of a
/// parallel IPv4 and IPv6 connection. Its owner is usually gone before it can be found.
pub(super) const CLOSED_BEFORE_DATA: &str = "closed-before-data";

impl Vault {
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
        if detail == CLOSED_BEFORE_DATA {
            let label = self.text("TCP · Closed before sending data").to_owned();
            return (label.clone(), label);
        }
        let short = detail
            .split(" · ")
            .filter(|part| {
                part.starts_with("HTTP")
                    || part.starts_with("TLS")
                    || *part == "QUIC"
                    || *part == "WebSocket"
            })
            .take(2)
            .map(pretty)
            .collect::<Vec<_>>()
            .join(" · ");
        if !short.is_empty() && state != "inspectionFailed" {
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

    /// Filter field: a search icon, the text, a match count, and a clear button.
    fn history_filter_ui(
        &self,
        ui: &mut egui::Ui,
        filter: &mut String,
        width: f32,
        shown: usize,
        total: usize,
    ) {
        let colors = theme::palette(ui);
        egui::Frame::new()
            .fill(colors.tile)
            .stroke(egui::Stroke::new(1.0, colors.border))
            .corner_radius(theme::RADIUS_SMALL)
            .inner_margin(egui::Margin::symmetric(8, 0))
            .show(ui, |ui| {
                // The frame adds its margin and stroke around this.
                ui.set_width(width - 18.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    ui.label(egui::RichText::new(icons::FUNNEL).color(colors.muted));
                    ui.add_space(4.0);
                    // The count and clear button keep their space so the field never shifts.
                    let tail = 28.0 + 96.0;
                    let field = ui.add(
                        egui::TextEdit::singleline(filter)
                            .id_salt("history-filter")
                            .hint_text(self.text("Filter by app, domain, or IP"))
                            .frame(egui::Frame::NONE)
                            .min_size(egui::vec2(0.0, 28.0))
                            .align(egui::Align2::LEFT_CENTER)
                            .desired_width((ui.available_width() - tail).max(60.0)),
                    );
                    field.on_hover_text(self.text(
                        "Words must all match. app: or host: limits a word to apps or addresses; a leading - hides matches.",
                    ));
                    let active = !filter.trim().is_empty();
                    if active && ui.input(|input| input.key_pressed(egui::Key::Escape)) {
                        filter.clear();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if components::tool_button(
                            ui,
                            active,
                            icons::X,
                            self.text("Clear Filter"),
                            None,
                        )
                        .clicked()
                        {
                            filter.clear();
                        }
                        if active {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{shown}{}{total}",
                                    self.text(" of ")
                                ))
                                .small()
                                .color(colors.muted),
                            );
                        }
                    });
                });
            });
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
            ui.separator();
            if ui
                .button(self.labeled(icons::FUNNEL, "Show only this app"))
                .clicked()
            {
                *action = Some(RowAction::Filter(format!("app:{app}")));
                ui.close();
            }
            if !endpoint.is_empty()
                && ui
                    .button(self.labeled(icons::FUNNEL, "Show only this address"))
                    .clicked()
            {
                *action = Some(RowAction::Filter(format!("host:{endpoint}")));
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
            RowAction::Filter(filter) => {
                self.history_filter = filter;
                self.history_limit = HISTORY_PAGE_SIZE;
            }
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
        let free = !self.busy;
        let has_history = !history.recent.is_empty();
        let (mut refresh, mut clear) = (false, false);
        let mut filter = self.history_filter.clone();
        let total = history.recent.len();
        let shown = history
            .recent
            .iter()
            .filter(|row| row_matches(&filter, history, row))
            .count();
        ui.horizontal(|ui| {
            // Two buttons and their spacing sit at the right.
            let field_width = (ui.available_width() - 2.0 * 30.0 - 3.0 * GAP).max(160.0);
            self.history_filter_ui(ui, &mut filter, field_width, shown, total);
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
        if filter != self.history_filter {
            self.history_filter = filter;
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
            .filter(|row| row_matches(&self.history_filter, history, row));
        if rows.clone().next().is_none() {
            ui.label(if has_history {
                self.text("No connections match the filter.")
            } else {
                self.text("No connections recorded.")
            });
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
        let more =
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.style_mut().interaction.selectable_labels = true;
                    ui.set_max_width((ui.available_width() - 12.0).max(0.0));
                    for row in rows.clone().take(self.history_limit) {
                        self.connection_row_ui(ui, row, history, now, &mut action);
                    }
                    if self.history_filter.trim().is_empty() && !history.stats.is_empty() {
                        egui::CollapsingHeader::new(self.text("Connections by IP and Protocol"))
                            .show(ui, |ui| {
                                for (ip, transport, count) in &history.stats {
                                    ui.label(format!("{ip} · {transport}: {count}"));
                                }
                            });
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

    /// One row of the connection list.
    fn connection_row_ui(
        &self,
        ui: &mut egui::Ui,
        row: &Connection,
        history: &Snapshot,
        now: Option<u64>,
        action: &mut Option<RowAction>,
    ) {
        let Connection(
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
        ) = row;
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
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 72.0), egui::Sense::click());
        if response.hovered() || open {
            ui.painter()
                .rect_filled(rect, theme::RADIUS_SMALL, colors.tile);
        }
        if response.clicked() && flow_id.is_some() {
            *action = Some(RowAction::Toggle(flow_id, has_body == "1"));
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
                                    egui::RichText::new(sub).small().color(colors.muted),
                                )
                                .selectable(false)
                                .truncate(),
                            )
                            .on_hover_text(app);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&timestamp).small().color(colors.muted),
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
                                action,
                            );
                            if !compact {
                                ui.label(egui::RichText::new(protocol).small().color(colors.muted))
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
}

/// Whether a row passes the history filter.
fn row_matches(filter: &str, history: &Snapshot, row: &Connection) -> bool {
    filter_matches(filter, &row.1, history.app_name(&row.1), &row.2, &row.3)
}

/// Every word must match, ignoring case. `app:` and `host:` narrow a word to apps or
/// addresses, and a leading `-` turns a word into an exclusion.
fn filter_matches(filter: &str, app: &str, app_name: &str, host: &str, ip: &str) -> bool {
    filter.split_whitespace().all(|word| {
        let (exclude, word) = match word.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest),
            _ => (false, word),
        };
        let (fields, needle): (&[&str], &str) = if let Some(rest) = word.strip_prefix("app:") {
            (&[app, app_name], rest)
        } else if let Some(rest) = word.strip_prefix("host:") {
            (&[host, ip], rest)
        } else {
            (&[app, app_name, host, ip], word)
        };
        let needle = needle.to_lowercase();
        let found = fields
            .iter()
            .any(|field| field.to_lowercase().contains(&needle));
        found != exclude
    })
}

#[cfg(test)]
mod tests {
    use super::filter_matches;

    const APP: &str = "org.example.browser";
    const NAME: &str = "Example Browser";

    fn matches(filter: &str, host: &str) -> bool {
        filter_matches(filter, APP, NAME, host, "192.0.2.10")
    }

    #[test]
    fn words_search_apps_and_addresses_ignoring_case() {
        assert!(matches("", "api.example.com"));
        assert!(matches("browser", "api.example.com"));
        assert!(matches("EXAMPLE.COM", "api.example.com"));
        assert!(matches("192.0.2", ""));
        assert!(!matches("other", "api.example.com"));
    }

    #[test]
    fn every_word_must_match() {
        assert!(matches("browser api", "api.example.com"));
        assert!(!matches("browser cdn", "api.example.com"));
    }

    #[test]
    fn prefixes_narrow_a_word_to_one_field() {
        assert!(matches("app:org.example.browser", "api.example.com"));
        assert!(!matches("app:api", "api.example.com"));
        assert!(matches("host:api", "api.example.com"));
        assert!(!matches("host:browser", "api.example.com"));
        assert!(matches("host:192.0.2.10", ""));
    }

    #[test]
    fn a_leading_dash_excludes_matches() {
        assert!(!matches("-api", "api.example.com"));
        assert!(matches("-cdn", "api.example.com"));
        assert!(!matches("-app:browser", "api.example.com"));
        // A lone dash is an ordinary word.
        assert!(!matches("-", "api.example.com"));
    }
}
