//! The locked vault: unlock, first password, and reset.
use super::*;

impl Vault {
    /// A warning on the lock screen after the vault process stopped, with the reason found.
    fn vault_exit_ui(&mut self, ui: &mut egui::Ui, width: f32) {
        let Some(exit) = &self.vault_exit else {
            return;
        };
        let colors = theme::palette(ui);
        let warning = Tone::Warning.color(colors);
        let mut reveal = None;
        egui::Frame::new()
            .stroke(egui::Stroke::new(1.0, warning))
            .corner_radius(theme::RADIUS_SMALL)
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_width(width - 22.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} {}",
                        icons::WARNING,
                        self.text("The vault stopped unexpectedly and was locked. Connections pass through uninspected until you unlock it.")
                    ))
                    .color(warning),
                );
                if !exit.reason.is_empty() {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(self.text("Reason")).small().strong());
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&exit.reason).small().monospace(),
                        )
                        .selectable(true),
                    );
                }
                if let Some(report) = &exit.report {
                    ui.add_space(4.0);
                    if ui
                        .button(self.labeled(icons::FILE_TEXT, "Show Crash Report"))
                        .clicked()
                    {
                        reveal = Some(report.clone());
                    }
                }
            });
        ui.add_space(GAP);
        if let Some(report) = reveal {
            self.send(Operation::RevealVaultReport, report.as_bytes());
        }
    }

    pub(super) fn lock_screen_ui(&mut self, ui: &mut egui::Ui) {
        let Some(access) = &self.access else {
            if !self.busy && ui.button(self.text("Check Vault")).clicked() {
                self.send(Operation::Status, &[]);
            }
            return;
        };
        let setup = access.password != 1;
        let resettable = access.password != 0;
        let touch_id = access.touch_id_enabled;
        let can_enroll = access.touch_id_available && !touch_id;
        if !self.busy
            && self
                .caps_at
                .checked_duration_since(Instant::now())
                .is_none()
        {
            self.send(Operation::CapsLock, &[]);
        }
        ui.ctx().request_repaint_after(Duration::from_millis(250));
        let caption = if setup {
            self.text("Set Vault Password")
        } else {
            self.text("Unlock Vault")
        };
        let hint = self.text("Vault Password");
        let hidden = !self.show_password;
        let outer = ui.available_width().min(408.0);
        let width = outer - 48.0;
        let colors = theme::palette(ui);
        let muted = colors.muted;
        // Center the card vertically using its height from the previous frame.
        let height_id = ui.scope_id().with("unlock-card-height");
        let card_height = ui
            .data(|data| data.get_temp::<f32>(height_id))
            .unwrap_or(0.0);
        ui.add_space(((ui.available_height() - card_height) / 2.0).max(GAP_LARGE));
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(outer, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        let card = egui::Frame::new()
                            .fill(colors.tile)
                            .stroke(egui::Stroke::new(1.0, colors.border))
                            .corner_radius(theme::RADIUS_CARD)
                            .inner_margin(24)
                            .show(ui, |ui| {
                                ui.set_width(width);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        egui::RichText::new(icons::LOCK_SIMPLE)
                                            .size(28.0)
                                            .color(colors.accent),
                                    );
                                    ui.heading(caption);
                                    let subtitle = if setup {
                                        self.text("Use at least 12 characters.")
                                    } else {
                                        self.text(
                                            "Enter the vault password to view history and rules.",
                                        )
                                    };
                                    ui.label(egui::RichText::new(subtitle).color(muted));
                                });
                                ui.add_space(GAP);
                                self.vault_exit_ui(ui, width);
                                if touch_id && !setup {
                                    if components::primary_button(
                                        ui,
                                        !self.busy,
                                        format!("{} Touch ID", icons::FINGERPRINT),
                                        egui::vec2(width, 38.0),
                                    )
                                    .clicked()
                                    {
                                        self.send(Operation::TouchId, &[]);
                                    }
                                    ui.add_space(GAP);
                                    ui.vertical_centered(|ui| {
                                        ui.label(
                                            egui::RichText::new(
                                                self.text("or use your vault password"),
                                            )
                                            .small()
                                            .color(muted),
                                        );
                                    });
                                }
                                let field = ui.add_enabled(
                                    !self.busy,
                                    egui::TextEdit::singleline(&mut *self.password)
                                        .hint_text(hint)
                                        .password(hidden)
                                        .desired_width(width)
                                        .margin(egui::Margin::symmetric(10, 8)),
                                );
                                let enter = field.lost_focus()
                                    && ui.input(|input| input.key_pressed(egui::Key::Enter));
                                if setup {
                                    let confirmation = self.text("Confirm Password");
                                    ui.add_enabled(
                                        !self.busy,
                                        egui::TextEdit::singleline(&mut *self.confirmation)
                                            .hint_text(confirmation)
                                            .password(hidden)
                                            .desired_width(width)
                                            .margin(egui::Margin::symmetric(10, 8)),
                                    );
                                }
                                let reveal = self.text("Show password");
                                ui.checkbox(&mut self.show_password, reveal);
                                if can_enroll {
                                    let label = self.text("Enable Touch ID on this Mac");
                                    ui.checkbox(&mut self.enroll_touch_id, label);
                                }
                                components::notice(
                                    ui,
                                    self.caps_lock.then(|| {
                                        (
                                            Tone::Warning,
                                            icons::WARNING,
                                            self.text("Caps Lock is on"),
                                        )
                                    }),
                                );
                                let enabled = !self.busy
                                    && !self.password.is_empty()
                                    && self.password.len() <= 1024
                                    && (!setup
                                        || (self.password.chars().count() >= 12
                                            && *self.password == *self.confirmation));
                                let submit = if touch_id && !setup {
                                    ui.add_enabled(
                                        enabled,
                                        egui::Button::new(components::centered(caption))
                                            .min_size(egui::vec2(width, 38.0)),
                                    )
                                    .clicked()
                                } else {
                                    components::primary_button(
                                        ui,
                                        enabled,
                                        caption,
                                        egui::vec2(width, 38.0),
                                    )
                                    .clicked()
                                };
                                if submit || (enabled && enter) {
                                    let mut password = std::mem::take(&mut self.password);
                                    let mut payload = vec![
                                        u8::from(setup),
                                        u8::from(can_enroll && self.enroll_touch_id),
                                    ];
                                    payload.extend_from_slice(password.as_bytes());
                                    self.send(Operation::UnlockEnroll, &payload);
                                    payload.zeroize();
                                    password.zeroize();
                                    self.confirmation.zeroize();
                                }
                                ui.label(
                                    egui::RichText::new(&self.touch_status).small().color(muted),
                                );
                                if resettable {
                                    ui.vertical_centered(|ui| {
                                        let reset = self.text("Reset Vault…");
                                        let critical = theme::palette(ui).critical;
                                        if ui
                                            .add_enabled(
                                                !self.busy,
                                                egui::Button::new(
                                                    egui::RichText::new(reset)
                                                        .small()
                                                        .color(critical),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            self.confirm_reset = true;
                                        }
                                    });
                                }
                            });
                        ui.data_mut(|data| {
                            data.insert_temp(height_id, card.response.rect.height());
                        });
                    },
                );
            });
        });
        self.reset_dialog(ui);
    }

    fn reset_dialog(&mut self, ui: &egui::Ui) {
        if !self.confirm_reset {
            return;
        }
        let modal = components::dialog(
            ui.ctx(),
            "reset-vault",
            440.0,
            self.text("Permanently reset the vault?"),
            |ui| {
                ui.label(self.text("This deletes your connection history, rules, and local CA private key. You'll need to create a new password. Any separately installed certificate trust must be removed in Keychain Access."));
                components::dialog_buttons(ui, |ui| {
                    let delete = ui
                        .add(components::danger(ui, self.text("Delete Vault Data")))
                        .clicked();
                    let cancel = ui.button(self.text("Cancel")).clicked();
                    (cancel, delete)
                })
            },
        );
        let (cancel, delete) = modal.inner;
        if cancel || delete || modal.should_close() {
            self.confirm_reset = false;
        }
        if delete {
            self.send(Operation::Reset, &[]);
        }
    }
}
