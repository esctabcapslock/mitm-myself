//! Certificate settings for command-line tools and Python environments.
use super::*;

impl Vault {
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
