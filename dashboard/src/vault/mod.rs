//! The vault pages of the macOS app.
//!
//! [`Vault`] holds the state and sends requests. `bridge` carries them to Swift, `wire` decodes
//! the replies, and `replies` applies them. The other files each draw one page or panel:
//! `lock_screen`, `monitoring`, `history` with `details`, `charts`, `inspection` with
//! `certificates`, and `lists`.
use crate::request_preview::Preview;
use crate::ui::chart;
use crate::ui::components::{self, Tone};
use crate::ui::i18n::translate;
use crate::ui::theme::{self, Weight as _, GAP, GAP_LARGE};
use eframe::egui;
use egui_phosphor::regular as icons;
use std::{
    collections::{BTreeSet, HashMap},
    sync::mpsc::{self, Receiver, Sender},
    time::{Duration, Instant, SystemTime},
};
use zeroize::{Zeroize, Zeroizing};

mod bridge;
mod certificates;
mod charts;
mod details;
mod history;
mod inspection;
mod lists;
mod lock_screen;
mod monitoring;
mod replies;
mod wire;

use bridge::{receive, Operation, Pending, Reply, Session};
use wire::*;

/// What a connection row asks for; applied after the list is drawn.
enum RowAction {
    Toggle(Option<u64>, bool),
    Copy(String),
    Block(String),
    Exclude(String),
    Filter(String),
}

#[derive(Clone, Copy, PartialEq)]
enum StepState {
    Done,
    Current,
    Waiting,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tab {
    Connections,
    Charts,
    Inspection,
    Lists,
}

const LIST_KINDS: [(u8, usize); 3] = [(0, 65536), (1, 65536), (2, 8192)];

const HISTORY_PAGE_SIZE: usize = 25;

pub struct Vault {
    session: Session,
    context: egui::Context,
    sender: Sender<Reply>,
    receiver: Receiver<Reply>,
    busy: bool,
    monitoring_pending: bool,
    /// Background polls never touch the flags that disable controls.
    monitoring_polling: bool,
    monitoring_misses: u8,
    inspection_polling: bool,
    history_polling: bool,
    monitoring: Option<MonitoringState>,
    monitoring_failed: bool,
    confirm_helper_update: bool,
    monitor_refresh_at: Instant,
    access: Option<Access>,
    unlocked: bool,
    history: Option<Snapshot>,
    refresh_at: Instant,
    history_filter: String,
    history_limit: usize,
    /// Connection whose details are open, and its loaded request text.
    expanded: Option<u64>,
    details_enlarged: bool,
    selected_connection: Option<Connection>,
    flow_body: Option<(u64, Option<Preview>)>,
    row_notice: Option<(Tone, String)>,
    row_notice_at: Option<Instant>,
    inspection: Option<InspectionState>,
    inspection_pending: bool,
    inspection_refresh_at: Instant,
    confirm_certificate: Option<Operation>,
    /// Set when the vault process stopped unexpectedly, until it is unlocked again.
    vault_exit: Option<VaultExit>,
    /// Path typed or pasted to add a certifi environment.
    certifi_path: String,
    /// The finder command copied last, shown as copied for a moment.
    certifi_copied: Option<(usize, Instant)>,
    show_password: bool,
    enroll_touch_id: bool,
    touch_id_enabled: bool,
    touch_status: String,
    confirm_reset: bool,
    caps_lock: bool,
    caps_at: Instant,
    list_kind: usize,
    apps_by_size: bool,
    list_loaded: bool,
    list_draft: String,
    blocked_list: Option<String>,
    list_status: String,
    list_pending: bool,
    confirm_clear: bool,
    password: Zeroizing<String>,
    confirmation: Zeroizing<String>,
    failed: bool,
    korean: bool,
}

impl Vault {
    pub fn open(context: &egui::Context, korean: bool) -> Result<Self, String> {
        let (sender, receiver) = mpsc::channel();
        let mut vault = Self {
            session: Session::open()?,
            context: context.clone(),
            sender,
            receiver,
            busy: false,
            monitoring_pending: false,
            monitoring_polling: false,
            monitoring_misses: 0,
            inspection_polling: false,
            history_polling: false,
            monitoring: None,
            monitoring_failed: false,
            confirm_helper_update: false,
            monitor_refresh_at: Instant::now(),
            access: None,
            unlocked: false,
            history: None,
            refresh_at: Instant::now(),
            history_filter: String::new(),
            history_limit: HISTORY_PAGE_SIZE,
            expanded: None,
            details_enlarged: false,
            selected_connection: None,
            flow_body: None,
            row_notice: None,
            row_notice_at: None,
            inspection: None,
            inspection_pending: false,
            inspection_refresh_at: Instant::now(),
            confirm_certificate: None,
            vault_exit: None,
            certifi_path: String::new(),
            certifi_copied: None,
            show_password: false,
            enroll_touch_id: false,
            touch_id_enabled: false,
            touch_status: String::new(),
            confirm_reset: false,
            caps_lock: false,
            caps_at: Instant::now(),
            list_kind: 0,
            apps_by_size: false,
            list_loaded: false,
            list_draft: String::new(),
            blocked_list: None,
            list_status: String::new(),
            list_pending: false,
            confirm_clear: false,
            password: Zeroizing::new(String::new()),
            confirmation: Zeroizing::new(String::new()),
            failed: false,
            korean,
        };
        vault.send(Operation::Status, &[]);
        Ok(vault)
    }

    fn send(&mut self, operation: Operation, payload: &[u8]) {
        if matches!(operation, Operation::CapsLock) {
            self.caps_at = Instant::now() + Duration::from_millis(250);
        } else if matches!(operation, Operation::MonitoringStatus) {
            self.monitoring_polling = true;
        } else if matches!(operation, Operation::InspectionStatus) {
            self.inspection_polling = true;
        } else if operation.is_monitoring() {
            self.monitoring_pending = true;
        } else if operation.is_inspection() {
            self.inspection_pending = true;
        } else if matches!(operation, Operation::FlowBody) {
            // Loads inside the open details; the toolbar stays enabled.
        } else if matches!(operation, Operation::History) && self.history_polling {
            // Quiet refresh: keep the toolbar enabled.
        } else if operation.is_list() || matches!(operation, Operation::BlockDomain) {
            self.list_pending = true;
        } else {
            self.busy = true;
            self.failed = false;
        }
        let pending = Box::new(Pending {
            sender: self.sender.clone(),
            operation,
            flow_id: self
                .expanded
                .filter(|_| matches!(operation, Operation::FlowBody)),
            context: self.context.clone(),
        });
        unsafe {
            (self.session.request)(
                self.session.handle,
                operation as u32,
                payload.as_ptr(),
                payload.len(),
                Box::into_raw(pending).cast(),
                receive,
            )
        };
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    fn labeled(&self, icon: &str, english: &'static str) -> String {
        format!("{icon} {}", self.text(english))
    }

    /// Status for the HTTPS Inspection tab, readable without opening it.
    pub fn inspection_status(&self) -> Option<(Tone, &'static str)> {
        let state = self.inspection.as_ref().filter(|_| self.unlocked)?;
        let monitoring = self.monitoring.as_ref().is_some_and(|state| state.active);
        Some(if state.enabled && state.trust == "trusted" && monitoring {
            (Tone::Good, self.text("HTTPS inspection is on"))
        } else if state.enabled && state.trust == "trusted" {
            // The setting is kept, but nothing reaches the relay until monitoring routes traffic.
            (Tone::Neutral, self.text("Applies when monitoring starts"))
        } else if !state.has_certificate || state.trust != "trusted" {
            (Tone::Warning, self.text("Setup is not finished"))
        } else {
            (Tone::Neutral, self.text("HTTPS inspection is off"))
        })
    }

    pub fn set_korean(&mut self, korean: bool) {
        self.korean = korean;
    }

    fn text(&self, english: &'static str) -> &'static str {
        translate(self.korean, english)
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, tab: Tab) {
        self.update();
        if self.unlocked {
            self.unlocked_ui(ui, tab);
        } else {
            self.lock_screen_ui(ui);
        }
        if self.failed {
            ui.label(self.text("The vault action failed. Try again."));
        }
    }

    fn unlocked_ui(&mut self, ui: &mut egui::Ui, tab: Tab) {
        if !self.busy && !self.confirm_clear {
            if let Some(delay) = self.refresh_at.checked_duration_since(Instant::now()) {
                ui.ctx().request_repaint_after(delay);
            } else if !self.history_polling {
                self.history_polling = true;
                self.send(Operation::History, &[]);
            }
        }
        self.clear_history_dialog(ui);
        // One reserved line for messages. Row messages fade out after a few seconds.
        if let Some(at) = self.row_notice_at {
            if at.elapsed() > Duration::from_secs(3) {
                self.row_notice = None;
                self.row_notice_at = None;
            } else {
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
        }
        let message = self
            .row_notice
            .as_ref()
            .map(|(tone, text)| (*tone, icons::INFO, text.as_str()))
            .or_else(|| {
                (!self.touch_status.is_empty()).then_some((
                    Tone::Neutral,
                    icons::INFO,
                    self.touch_status.as_str(),
                ))
            });
        components::notice(ui, message);
        ui.add_space(GAP);
        match tab {
            Tab::Connections => self.history_ui(ui),
            Tab::Charts => {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - 12.0);
                    self.charts_ui(ui);
                });
            }
            Tab::Inspection => {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - 12.0);
                    self.inspection_ui(ui);
                });
            }
            Tab::Lists => self.lists_ui(ui),
        }
    }

    fn clear_history_dialog(&mut self, ui: &egui::Ui) {
        if !self.confirm_clear {
            return;
        }
        let modal = components::dialog(
            ui.ctx(),
            "clear-history",
            380.0,
            self.text("Clear connection history?"),
            |ui| {
                ui.label(self.text("This removes the stored connections and usage totals from the vault. It cannot be undone."));
                components::dialog_buttons(ui, |ui| {
                    if ui
                        .add(components::danger(ui, self.text("Clear History")))
                        .clicked()
                    {
                        self.confirm_clear = false;
                        self.send(Operation::ClearHistory, &[]);
                    }
                    if ui.button(self.text("Cancel")).clicked() {
                        self.confirm_clear = false;
                    }
                });
            },
        );
        if modal.should_close() {
            self.confirm_clear = false;
        }
    }
}

/// Binary units, one decimal, for byte totals.
fn format_bytes(value: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut size = value as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn formats_byte_totals() {
        assert_eq!(super::format_bytes(512), "512 B");
        assert_eq!(super::format_bytes(1536), "1.5 KiB");
        assert_eq!(super::format_bytes(3 << 30), "3.0 GiB");
    }
}
