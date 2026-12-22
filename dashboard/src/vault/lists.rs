//! The Lists and Rules tab.
use super::*;

impl Vault {
    pub(super) fn lists_ui(&mut self, ui: &mut egui::Ui) {
        let titles = [
            self.text("Blocked Domains"),
            self.text("Replacement Rules"),
            self.text("Inspection Rules"),
        ];
        let prompts = [
            self.text("Enter one domain or IP address per line. Subdomains are blocked too. Clear all lines to disable blocking."),
            self.text("Enter one rule per line as: pattern => replacement. Matches in text request bodies of inspected apps are replaced. Headers are not changed."),
            self.text("Enter one regular expression per line. Clear all lines to disable matching."),
        ];
        let mut selection = self.list_kind;
        let items: Vec<(usize, &str)> = titles.iter().copied().enumerate().collect();
        if let Some(chosen) = ui
            .add_enabled_ui(!self.list_pending, |ui| {
                components::segmented(ui, selection, &items)
            })
            .inner
        {
            selection = chosen;
        }
        ui.add_space(GAP);
        if selection != self.list_kind {
            self.list_kind = selection;
            let cached = self.blocked_list.as_ref().filter(|_| selection == 0);
            self.list_loaded = cached.is_some();
            self.list_draft = cached.cloned().unwrap_or_default();
            self.list_status.clear();
        }
        let (code, limit) = LIST_KINDS[self.list_kind];
        ui.label(egui::RichText::new(prompts[self.list_kind]).color(theme::palette(ui).muted));
        ui.add_space(GAP);
        let free = !self.list_pending;
        if self.list_loaded {
            egui::ScrollArea::vertical()
                .max_height(260.0)
                .show(ui, |ui| {
                    ui.add_enabled(
                        free,
                        egui::TextEdit::multiline(&mut self.list_draft)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(10),
                    );
                });
        }
        let too_long = self.list_draft.len() > limit;
        if too_long {
            ui.label(self.text("The list is too long."));
        }
        ui.horizontal_wrapped(|ui| {
            if self.list_loaded {
                let save = self.labeled(icons::FLOPPY_DISK, "Save and Apply");
                if components::primary_button(ui, free && !too_long, save, egui::vec2(0.0, 30.0))
                    .clicked()
                {
                    let mut payload = vec![code];
                    payload.extend_from_slice(self.list_draft.as_bytes());
                    self.send(Operation::SaveList, &payload);
                }
            } else {
                let unlock = self.labeled(icons::LOCK_SIMPLE_OPEN, "Unlock List");
                if components::primary_button(ui, free, unlock, egui::vec2(0.0, 30.0)).clicked() {
                    self.send(Operation::LoadList, &[code]);
                }
            }
            if self.list_kind == 0 {
                let update = self.labeled(icons::ARROWS_CLOCKWISE, "Update List-KR");
                if ui.add_enabled(free, egui::Button::new(update)).clicked() {
                    self.send(Operation::UpdateDomains, &[]);
                }
            }
            ui.allocate_ui(egui::vec2(18.0, 18.0), |ui| {
                if self.list_pending {
                    ui.spinner();
                }
            });
        });
        ui.label(&self.list_status);
    }
}
