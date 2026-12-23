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
        let colors = theme::palette(ui);
        let muted = colors.muted;
        let outdated = self
            .inspection
            .as_ref()
            .is_some_and(|state| state.certificate_outdated);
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
                if outdated {
                    ui.label(
                        egui::RichText::new(format!(
                            "{} {}",
                            icons::WARNING,
                            self.text("This certificate was made by an older version without key identifiers. Python 3.13 and later reject it with “Missing Authority Key Identifier”. Replace it, then trust the new one.")
                        ))
                        .color(Tone::Warning.color(colors)),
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
        &mut self,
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
        &mut self,
        ui: &mut egui::Ui,
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        // Cloned, so the certifi section below can update the path field.
        let Some(state) = self.inspection.clone() else {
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
                    Operation::SetPythonTrust,
                    self.text("Python · Trust local CA"),
                    self.text("e.g. urllib, requests, httpx"),
                    state.python_trust,
                    state.python_state.as_str(),
                    state.python_target.as_str(),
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
                    self.text("Open a new terminal after changing these settings. The Python setting sets SSL_CERT_FILE, which other OpenSSL-based tools such as curl also read."),
                )
                .small()
                .color(colors.muted),
            );
            if state.python_trust {
                self.certifi_ui(ui, &state.certifi, free, next);
            }
        });
    }

    /// Python environments whose certifi bundle is linked to the Python bundle.
    fn certifi_ui(
        &mut self,
        ui: &mut egui::Ui,
        entries: &[CertifiEntry],
        free: bool,
        next: &mut Option<(Operation, Vec<u8>)>,
    ) {
        let colors = theme::palette(ui);
        ui.add_space(GAP);
        ui.separator();
        ui.add_space(GAP);
        ui.label(egui::RichText::new(self.text("Python environments using certifi")).strong());
        ui.label(
            egui::RichText::new(self.text("Some tools, such as yt-dlp, read only the certifi package’s bundle and ignore SSL_CERT_FILE. Linked environments use the Python bundle above. The original file comes back when you remove an environment or turn the Python setting off."))
                .small()
                .color(colors.muted),
        );
        ui.add_space(4.0);
        // Linked environments, in a bordered list.
        list_frame(colors).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if entries.is_empty() {
                ui.add_sized(
                    egui::vec2(ui.available_width(), ROW_HEIGHT),
                    egui::Label::new(
                        egui::RichText::new(self.text("No environments linked yet."))
                            .color(colors.muted),
                    ),
                );
            }
            for (index, entry) in entries.iter().enumerate() {
                if index > 0 {
                    row_rule(ui, colors);
                }
                let (tone, icon, word) = match entry.status.as_str() {
                    "linked" => (Tone::Good, icons::CHECK_CIRCLE, self.text("Linked")),
                    "failed" => (Tone::Critical, icons::WARNING, self.text("Could not link")),
                    "missing" => (
                        Tone::Warning,
                        icons::WARNING,
                        self.text("Environment not found"),
                    ),
                    _ => (Tone::Neutral, icons::CIRCLE_DASHED, self.text("Off")),
                };
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), ROW_HEIGHT),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        if components::tool_button(
                            ui,
                            free,
                            icons::TRASH,
                            self.text("Remove"),
                            None,
                        )
                        .clicked()
                        {
                            *next =
                                Some((Operation::RemoveCertifi, entry.path.as_bytes().to_vec()));
                        }
                        components::badge(ui, &format!("{icon} {word}"), tone);
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.label(egui::RichText::new(icons::FOLDER).color(colors.muted));
                            ui.add(egui::Label::new(entry.name.as_str()).truncate())
                                .on_hover_text(&entry.path);
                        });
                    },
                );
            }
        });
        // Paste a path, or pick a folder.
        ui.add_space(GAP);
        let mut add = false;
        ui.horizontal(|ui| {
            let browse = self.labeled(icons::FOLDER_OPEN, "Choose…");
            let browse_width = 96.0;
            let add_width = 64.0;
            let hint = self.text("Paste an environment path");
            let field = ui.add_enabled(
                free,
                egui::TextEdit::singleline(&mut self.certifi_path)
                    .hint_text(hint)
                    .align(egui::Align2::LEFT_CENTER)
                    .min_size(egui::vec2(0.0, CONTROL_HEIGHT))
                    .desired_width(
                        (ui.available_width()
                            - browse_width
                            - add_width
                            - 2.0 * ui.spacing().item_spacing.x)
                            .max(120.0),
                    ),
            );
            field.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::Role::TextInput,
                    free,
                    self.text("Environment path"),
                )
            });
            let entered =
                field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            let ready = free && !self.certifi_path.trim().is_empty();
            if ui
                .add_enabled(
                    ready,
                    egui::Button::new(self.text("Add"))
                        .min_size(egui::vec2(add_width, CONTROL_HEIGHT)),
                )
                .clicked()
                || (entered && ready)
            {
                add = true;
            }
            if ui
                .add_enabled(
                    free,
                    egui::Button::new(browse).min_size(egui::vec2(browse_width, CONTROL_HEIGHT)),
                )
                .clicked()
            {
                *next = Some((Operation::ChooseCertifi, vec![]));
            }
        });
        if add {
            *next = Some((
                Operation::AddCertifiPath,
                self.certifi_path.trim().as_bytes().to_vec(),
            ));
            self.certifi_path.clear();
        }
        ui.label(
            egui::RichText::new(self.text("Accepts an environment or project folder, its python executable, or the path printed by python -m certifi."))
                .small()
                .color(colors.muted),
        );
        // Commands that print the path to paste: label, command, copy button.
        ui.add_space(GAP);
        ui.label(egui::RichText::new(self.text("Find the path")).strong());
        ui.add_space(2.0);
        let copied = self
            .certifi_copied
            .filter(|(_, at)| at.elapsed() < std::time::Duration::from_millis(1500))
            .map(|(index, _)| index);
        if copied.is_some() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(300));
        }
        let commands = [
            (self.text("Active venv"), "python -m certifi"),
            (
                self.text("uv project (run in its folder)"),
                "uv run python -m certifi",
            ),
            (self.text("uv tools"), "uv tool dir"),
        ];
        let small = egui::TextStyle::Small.resolve(ui.style());
        let label_width = commands
            .iter()
            .map(|(situation, _)| {
                ui.painter()
                    .layout_no_wrap((*situation).to_owned(), small.clone(), colors.muted)
                    .size()
                    .x
            })
            .fold(0.0_f32, f32::max)
            .min(ui.available_width() * 0.4)
            + GAP_LARGE;
        list_frame(colors).show(ui, |ui| {
            ui.set_width(ui.available_width());
            for (index, (situation, command)) in commands.into_iter().enumerate() {
                if index > 0 {
                    row_rule(ui, colors);
                }
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), ROW_HEIGHT),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        let done = copied == Some(index);
                        let (icon, label) = if done {
                            (icons::CHECK, self.text("Copied"))
                        } else {
                            (icons::COPY, self.text("Copy command"))
                        };
                        if components::tool_button(ui, true, icon, label, None).clicked() {
                            ui.ctx().copy_text(command.to_owned());
                            self.certifi_copied = Some((index, Instant::now()));
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add_sized(
                                egui::vec2(label_width, ROW_HEIGHT),
                                egui::Label::new(
                                    egui::RichText::new(situation).small().color(colors.muted),
                                )
                                .halign(egui::Align::Min)
                                .truncate(),
                            );
                            ui.add(
                                egui::Label::new(egui::RichText::new(command).monospace())
                                    .truncate(),
                            );
                        });
                    },
                );
            }
        });
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(self.text("uv project folders use .venv; uv’s tools folder adds every uv tool. Environments uv makes for a single run, such as uv run --with, are not supported."))
                .small()
                .color(colors.muted),
        );
    }
}

/// Height of a row in the certifi lists, and of the path field and its buttons.
const ROW_HEIGHT: f32 = 32.0;
const CONTROL_HEIGHT: f32 = 30.0;

/// Bordered box around a list of rows.
fn list_frame(colors: &theme::Palette) -> egui::Frame {
    egui::Frame::new()
        .stroke(egui::Stroke::new(1.0, colors.border))
        .corner_radius(theme::RADIUS_SMALL)
        .inner_margin(egui::Margin::symmetric(10, 2))
}

/// Thin line between list rows.
fn row_rule(ui: &mut egui::Ui, colors: &theme::Palette) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 1.0), egui::Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        egui::Stroke::new(1.0, colors.border),
    );
}
