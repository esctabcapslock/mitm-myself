//! Monitoring controls and helper updates.
use super::*;

impl Vault {
    pub fn monitoring_ui(
        &mut self,
        ui: &mut egui::Ui,
        tabs: impl FnOnce(&mut egui::Ui),
        trailing: impl FnOnce(&mut egui::Ui, &mut dyn FnMut(&mut egui::Ui)),
    ) {
        self.update();
        if !self.monitoring_pending && !self.monitoring_polling {
            if let Some(delay) = self
                .monitor_refresh_at
                .checked_duration_since(Instant::now())
            {
                ui.ctx().request_repaint_after(delay);
            } else {
                self.send(Operation::MonitoringStatus, &[]);
            }
        }

        if self.unlocked {
            self.poll_inspection(ui);
        }
        // Measured widths from the last frame decide whether the header fits on one row.
        let id = ui.scope_id();
        let (tabs_width, controls_width): (f32, f32) =
            ui.data(|data| data.get_temp(id)).unwrap_or((0.0, 0.0));
        let narrow = tabs_width + controls_width + GAP_LARGE > ui.available_width();
        let mut measured = (0.0, 0.0);
        let row = |ui: &mut egui::Ui| {
            measured.0 = ui.scope(tabs).response.rect.width();
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                measured.1 = ui
                    .scope(|ui| self.monitoring_controls(ui, trailing))
                    .response
                    .rect
                    .width();
            });
        };
        if narrow {
            row(ui);
        } else {
            ui.horizontal(row);
        }
        ui.data_mut(|data| data.insert_temp(id, measured));
        if self.confirm_helper_update {
            self.helper_update_ui(ui);
        }
    }

    pub fn monitoring_notice(&self, ui: &mut egui::Ui) {
        let message = if self.monitoring_failed {
            Some(self.text("Could not check monitoring status."))
        } else {
            self.monitoring
                .as_ref()
                .and_then(|state| state.error.as_deref())
        };
        components::notice(
            ui,
            message.map(|text| (Tone::Critical, icons::WARNING, text)),
        );
    }

    /// Status badge and actions, laid out for a right-to-left row.
    pub(super) fn monitoring_controls(
        &mut self,
        ui: &mut egui::Ui,
        trailing: impl FnOnce(&mut egui::Ui, &mut dyn FnMut(&mut egui::Ui)),
    ) {
        let state = self.monitoring.as_ref();
        let active = state.is_some_and(|state| state.active);
        let changing = state.is_some_and(|state| state.busy);
        let update = state.is_some_and(|state| state.update_available);
        let can_change = state.is_some() && !changing && !self.monitoring_pending;
        trailing(ui, &mut |ui| self.vault_menu_items(ui));
        if changing {
            ui.spinner();
        }
        if update
            && active
            && ui
                .add_enabled(can_change, egui::Button::new(self.text("Update Helper…")))
                .clicked()
        {
            self.confirm_helper_update = true;
        }
        let command = if active {
            format!("{} {}", icons::STOP_CIRCLE, self.text("Stop Monitoring"))
        } else {
            format!("{} {}", icons::PLAY, self.text("Start Monitoring"))
        };
        let clicked = if active {
            ui.add_enabled(can_change, egui::Button::new(command))
                .clicked()
        } else {
            components::primary_button(ui, can_change, command, egui::vec2(0.0, 30.0)).clicked()
        };
        if clicked {
            if active {
                self.send(Operation::StopMonitoring, &[]);
            } else if update {
                self.confirm_helper_update = true;
            } else {
                self.send(Operation::StartMonitoring, &[]);
            }
        }
    }

    /// Vault actions that live in the settings menu, shown only while unlocked.
    pub(super) fn vault_menu_items(&mut self, ui: &mut egui::Ui) {
        if !self.unlocked {
            return;
        }
        let free = !self.busy;
        ui.add_space(4.0);
        ui.separator();
        ui.add_space(2.0);
        if components::menu_item(ui, free, icons::LOCK_SIMPLE, self.text("Lock Vault")).clicked() {
            self.send(Operation::Lock, &[]);
            ui.close();
        }
        if self.touch_id_enabled {
            let label = self.text("Disable Touch ID");
            if components::menu_item(ui, free, icons::FINGERPRINT_SIMPLE, label).clicked() {
                self.send(Operation::DisableTouchId, &[]);
                ui.close();
            }
        }
    }

    pub(super) fn helper_update_ui(&mut self, ui: &mut egui::Ui) {
        let Some(state) = self.monitoring.as_ref() else {
            return;
        };
        let modal = components::dialog(
            ui.ctx(),
            "helper-update",
            520.0,
            self.text("Update Helper"),
            |ui| {
                let colors = theme::palette(ui);
                ui.label(
                    egui::RichText::new(self.text(
                        "The network helper has a newer build. Monitoring starts after the update.",
                    ))
                    .color(colors.muted),
                );
                ui.add_space(GAP);
                let unknown = self.text("Unknown");
                let installed = state.installed.as_ref();
                let bundled = Some(&state.bundled);
                egui::Grid::new("helper-builds")
                    .num_columns(3)
                    .spacing(egui::vec2(GAP_LARGE, 6.0))
                    .show(ui, |ui| {
                        ui.label("");
                        ui.label(egui::RichText::new(self.text("Installed")).bold());
                        ui.label(egui::RichText::new(self.text("New")).bold());
                        ui.end_row();
                        let labels = [self.text("Version"), self.text("Build"), self.text("Date")];
                        for (index, label) in labels.into_iter().enumerate() {
                            ui.label(egui::RichText::new(label).color(colors.muted));
                            for build in [installed, bundled] {
                                let value = build
                                    .and_then(|item| match index {
                                        0 => item.version.as_deref(),
                                        1 => item.identifier.as_deref(),
                                        _ => item.date.as_deref(),
                                    })
                                    .unwrap_or(unknown);
                                // Build identifiers are long hashes; the full value is on hover.
                                let shown: String = if index == 1 && value.chars().count() > 12 {
                                    format!("{}…", value.chars().take(12).collect::<String>())
                                } else {
                                    value.to_owned()
                                };
                                ui.label(shown).on_hover_text(value);
                            }
                            ui.end_row();
                        }
                    });
                components::dialog_buttons(ui, |ui| {
                    let update = components::primary_button(
                        ui,
                        !self.monitoring_pending && !state.busy,
                        self.text("Update and Start"),
                        egui::vec2(0.0, 30.0),
                    )
                    .clicked();
                    let cancel = ui.button(self.text("Cancel")).clicked();
                    (cancel, update)
                })
            },
        );
        let (cancel, update) = modal.inner;
        if cancel || update || modal.should_close() {
            self.confirm_helper_update = false;
        }
        if update {
            self.send(Operation::StartMonitoring, &[]);
        }
    }
}
