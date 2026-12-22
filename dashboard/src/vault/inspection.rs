//! The HTTPS Inspection tab.
use super::*;

impl Vault {
    /// Keeps the HTTPS inspection state fresh so its tab dot is accurate on any tab.
    pub(super) fn poll_inspection(&mut self, ui: &egui::Ui) {
        if !self.inspection_pending && !self.inspection_polling {
            if let Some(delay) = self
                .inspection_refresh_at
                .checked_duration_since(Instant::now())
            {
                ui.ctx().request_repaint_after(delay);
            } else {
                self.send(Operation::InspectionStatus, &[]);
            }
        }
    }

    /// One numbered-free setup step: state icon, title, detail, and its action.
    pub(super) fn step_ui(
        &self,
        ui: &mut egui::Ui,
        state: StepState,
        title: &str,
        detail: &str,
        action: impl FnOnce(&mut egui::Ui),
    ) {
        let colors = theme::palette(ui);
        let (icon, color, word) = match state {
            StepState::Done => (icons::CHECK_CIRCLE, colors.good, self.text("Done")),
            StepState::Current => (
                icons::ARROW_CIRCLE_RIGHT,
                colors.accent,
                self.text("Next step"),
            ),
            StepState::Waiting => (icons::CIRCLE_DASHED, colors.muted, self.text("Waiting")),
        };
        if state != StepState::Current {
            // Finished and waiting steps stay one slim row.
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(icon).size(16.0).color(color));
                ui.label(
                    egui::RichText::new(title).color(if state == StepState::Done {
                        colors.text
                    } else {
                        colors.muted
                    }),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(word).small().color(color));
                });
            });
            ui.add_space(GAP / 2.0);
            return;
        }
        components::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(icon).size(20.0).color(color));
                ui.label(egui::RichText::new(title).size(16.0).bold());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(word).small().color(color));
                });
            });
            ui.label(egui::RichText::new(detail).color(colors.muted));
            action(ui);
        });
        ui.add_space(GAP);
    }

    pub(super) fn inspection_ui(&mut self, ui: &mut egui::Ui) {
        let Some(state) = self.inspection.as_ref() else {
            ui.spinner();
            return;
        };
        let (has, trust, enabled, dirty) = (
            state.has_certificate,
            state.trust.clone(),
            state.enabled,
            state.dirty,
        );
        let free = !state.busy && !self.inspection_pending;
        let mut next = None;
        let trusted = has && trust == "trusted";
        self.setup_steps_ui(ui, has, &trust, free, &mut next);
        self.switch_ui(ui, trusted, enabled, free, &mut next);
        self.certificate_card_ui(ui, has, trusted, free, &mut next);
        self.command_line_ui(ui, has, free, &mut next);
        self.excluded_apps_ui(ui, free, dirty, &mut next);
        self.certificate_dialog_ui(ui, &mut next);
        if let Some((operation, payload)) = next {
            self.send(operation, &payload);
        }
    }

    fn setup_steps_ui(
        &self,
        ui: &mut egui::Ui,
        has: bool,
        trust: &str,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        if !(has && trust == "trusted") {
            // Step 1: create the certificate.
            self.step_ui(
                ui,
                if has { StepState::Done } else { StepState::Current },
                self.text("Create a local certificate"),
                self.text("A local certificate authority is created and kept in your vault. Its private key never leaves the vault."),
                |ui| {
                    if !has
                        && components::primary_button(
                            ui,
                            free,
                            self.labeled(icons::CERTIFICATE, "Set Up Certificate…"),
                            egui::vec2(0.0, 30.0),
                        )
                        .clicked()
                    {
                        *next = Some((Operation::SetUpCertificate, vec![]));
                    }
                },
            );
            // Step 2: trust it in macOS.
            let (state, detail) = match (has, trust) {
                (false, _) => (
                    StepState::Waiting,
                    self.text("Available after the certificate is created."),
                ),
                (true, "trusted") => (
                    StepState::Done,
                    self.text("macOS trusts this certificate."),
                ),
                (true, "missing") => (
                    StepState::Current,
                    self.text("Add the certificate to your keychain so macOS can verify it."),
                ),
                (true, "checking") => (
                    StepState::Current,
                    self.text("Checking certificate trust…"),
                ),
                (true, "untrusted") => (
                    StepState::Current,
                    self.text("Installed but not trusted yet. Click Trust Certificate and approve the macOS prompt. This page updates by itself afterwards."),
                ),
                (true, _) => (
                    StepState::Current,
                    self.text("Could not check certificate trust. Open Keychain Access to review it."),
                ),
            };
            self.step_ui(ui, state, self.text("Trust it in macOS"), detail, |ui| {
                if state != StepState::Current {
                    return;
                }
                if trust == "checking" {
                    ui.spinner();
                } else if trust == "missing" {
                    if components::primary_button(
                        ui,
                        free,
                        self.labeled(icons::DOWNLOAD_SIMPLE, "Install Certificate…"),
                        egui::vec2(0.0, 30.0),
                    )
                    .clicked()
                    {
                        *next = Some((Operation::SetUpCertificate, vec![]));
                    }
                } else if components::primary_button(
                    ui,
                    true,
                    self.labeled(icons::SEAL_CHECK, "Trust Certificate"),
                    egui::vec2(0.0, 30.0),
                )
                .clicked()
                {
                    *next = Some((Operation::TrustCertificate, vec![]));
                }
            });
        }
    }

    fn switch_ui(
        &self,
        ui: &mut egui::Ui,
        trusted: bool,
        enabled: bool,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        // Step 3: turn inspection on. Once trusted, a switch stays visible so it can be changed anytime.
        if trusted {
            let colors = theme::palette(ui);
            components::card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(self.text("HTTPS inspection"))
                            .size(16.0)
                            .strong(),
                    );
                    ui.add_enabled_ui(free, |ui| {
                        let items = [(true, self.text("On")), (false, self.text("Off"))];
                        if let Some(value) = components::segmented(ui, enabled, &items) {
                            *next = Some((Operation::SetInspection, vec![u8::from(value)]));
                        }
                    });
                });
                let monitoring = self.monitoring.as_ref().is_some_and(|state| state.active);
                ui.label(
                    egui::RichText::new(if enabled && !monitoring {
                        self.text("Monitoring is off, so nothing is inspected now. New HTTPS connections are inspected once monitoring starts.")
                    } else if enabled {
                        self.text("Inspects new HTTPS connections from identified apps, subject to your exclusions.")
                    } else {
                        self.text("New HTTPS connections skip inspection.")
                    })
                    .small()
                    .color(colors.muted),
                );
            });
            ui.add_space(GAP);
        } else {
            self.step_ui(
                ui,
                StepState::Waiting,
                self.text("Turn on HTTPS inspection"),
                self.text("Available after macOS trusts the certificate."),
                |_| {},
            );
        }
    }

    fn certificate_card_ui(
        &mut self,
        ui: &mut egui::Ui,
        has: bool,
        trusted: bool,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        let muted = theme::palette(ui).muted;
        if has {
            components::card(ui, |ui| {
                components::section(ui, self.text("Local certificate"));
                if trusted {
                    ui.label(
                        egui::RichText::new(self.text("Trusted by macOS"))
                            .small()
                            .color(muted),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            free,
                            egui::Button::new(self.labeled(icons::EXPORT, "Export…")),
                        )
                        .clicked()
                    {
                        *next = Some((Operation::ExportCertificate, vec![]));
                    }
                    if ui
                        .add_enabled(
                            free,
                            egui::Button::new(self.labeled(icons::ARROWS_CLOCKWISE, "Replace…")),
                        )
                        .clicked()
                    {
                        self.confirm_certificate = Some(Operation::RotateCertificate);
                    }
                    if ui
                        .add_enabled(
                            free,
                            egui::Button::new(self.labeled(icons::TRASH, "Remove…")),
                        )
                        .clicked()
                    {
                        self.confirm_certificate = Some(Operation::RemoveCertificate);
                    }
                });
            });
        }
    }

    fn command_line_ui(
        &self,
        ui: &mut egui::Ui,
        has: bool,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        if has {
            ui.add_space(GAP_LARGE);
            self.cli_certificates_ui(ui, free, next);
            self.failed_apps_ui(ui, free, next);
        }
    }

    fn excluded_apps_ui(
        &self,
        ui: &mut egui::Ui,
        free: bool,
        dirty: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        let muted = theme::palette(ui).muted;
        ui.add_space(GAP_LARGE);
        components::section(ui, self.text("Excluded Apps"));
        ui.label(
            egui::RichText::new(self.text("HTTPS from these apps is never inspected."))
                .small()
                .color(muted),
        );
        let state = self.inspection.as_ref();
        let apps = state.map_or(&[][..], |state| state.apps.as_slice());
        if apps.is_empty() {
            ui.label(self.text("No apps excluded"));
        }
        for app in apps {
            ui.horizontal(|ui| {
                ui.label(&app.name).on_hover_text(&app.id);
                let remove = self.text("Remove");
                if ui
                    .add_enabled(free, egui::Button::new(remove))
                    .on_hover_text(&app.name)
                    .clicked()
                {
                    *next = Some((Operation::RemoveApp, app.id.clone().into_bytes()));
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    free,
                    egui::Button::new(self.labeled(icons::PLUS, "Add Apps…")),
                )
                .clicked()
            {
                *next = Some((Operation::ChooseApps, vec![]));
            }
            if ui
                .add_enabled(
                    free && dirty,
                    egui::Button::new(self.labeled(icons::FLOPPY_DISK, "Save and Apply")),
                )
                .clicked()
            {
                *next = Some((Operation::SaveApps, vec![]));
            }
        });
        if let Some(state) = self.inspection.as_ref() {
            ui.horizontal(|ui| {
                ui.allocate_ui(egui::vec2(18.0, 18.0), |ui| {
                    if state.busy {
                        ui.spinner();
                    }
                });
                ui.label(&state.status);
            });
        }
    }

    fn certificate_dialog_ui(
        &mut self,
        ui: &mut egui::Ui,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        if let Some(operation) = self.confirm_certificate {
            let remove = matches!(operation, Operation::RemoveCertificate);
            let modal = components::dialog(
                ui.ctx(),
                "certificate-change",
                420.0,
                if remove {
                    self.text("Remove Certificate")
                } else {
                    self.text("Replace Certificate")
                },
                |ui| {
                    ui.label(self.text("This changes the vault. Remove any separately installed trust for the old certificate in Keychain Access."));
                    components::dialog_buttons(ui, |ui| {
                        let label = if remove {
                            self.text("Remove Certificate")
                        } else {
                            self.text("Replace Certificate")
                        };
                        let confirm = ui.add(components::danger(ui, label)).clicked();
                        let cancel = ui.button(self.text("Cancel")).clicked();
                        (cancel, confirm)
                    })
                },
            );
            let (cancel, confirm) = modal.inner;
            if cancel || confirm || modal.should_close() {
                self.confirm_certificate = None;
            }
            if confirm {
                *next = Some((operation, vec![]));
            }
        }
    }

    pub(super) fn cli_certificates_ui(
        &self,
        ui: &mut egui::Ui,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        let Some(state) = self.inspection.as_ref() else {
            return;
        };
        let colors = theme::palette(ui);
        components::card(ui, |ui| {
            ui.label(
                egui::RichText::new(self.text("Command-line certificates"))
                    .size(16.0)
                    .strong(),
            );
            for (operation, label, examples, mut enabled, status, target) in [
                (
                    Operation::SetNodeTrust,
                    self.text("Node.js · Trust local CA"),
                    self.text("e.g. npm, Node.js scripts"),
                    state.node_trust,
                    state.node_state.as_str(),
                    state.node_target.as_str(),
                ),
                (
                    Operation::SetUvTrust,
                    self.text("uv · Use macOS certificates"),
                    self.text("e.g. uv sync, uv pip install"),
                    state.uv_trust,
                    state.uv_state.as_str(),
                    state.uv_target.as_str(),
                ),
            ] {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(free, egui::Checkbox::new(&mut enabled, label))
                        .on_hover_text(target)
                        .changed()
                    {
                        *next = Some((operation, vec![u8::from(enabled)]));
                    }
                    ui.add(
                        egui::Label::new(egui::RichText::new(examples).small().color(colors.muted))
                            .selectable(false),
                    );
                    let (tone, message) = match status {
                        "conflict" => (Tone::Warning, self.text("Existing setting kept")),
                        "unsupported" => (Tone::Warning, self.text("Unsupported shell")),
                        "failed" => (Tone::Critical, self.text("Check shell file permissions")),
                        _ => (Tone::Neutral, ""),
                    };
                    if !message.is_empty() {
                        ui.label(
                            egui::RichText::new(message)
                                .small()
                                .color(tone.color(colors)),
                        )
                        .on_hover_text(target);
                    }
                });
            }
            ui.label(
                egui::RichText::new(
                    self.text("Open a new terminal after changing Node.js or uv settings."),
                )
                .small()
                .color(colors.muted),
            );
            ui.separator();
            self.requests_ui(ui, free);
        });
    }
}
