use crate::request_preview::Preview;
use crate::ui::chart;
use crate::ui::components::{self, Tone};
use crate::ui::i18n::translate;
use crate::ui::theme::{self, Weight as _, GAP, GAP_LARGE};
use eframe::egui;
use egui_phosphor::regular as icons;
use libloading::Library;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap},
    ffi::c_void,
    ptr::NonNull,
    sync::mpsc::{self, Receiver, Sender},
    time::{Duration, Instant, SystemTime},
};
use zeroize::{Zeroize, Zeroizing};

mod charts;
mod details;
mod history;
mod inspection;
mod lists;
mod monitoring;

type Callback = unsafe extern "C" fn(*const u8, usize, *mut c_void);
type Request = unsafe extern "C" fn(NonNull<c_void>, u32, *const u8, usize, *mut c_void, Callback);

#[derive(Clone, Copy)]
enum Operation {
    Status = 0,
    TouchId = 3,
    History = 4,
    Lock = 5,
    ClearHistory = 6,
    MonitoringStatus = 7,
    StartMonitoring = 8,
    StopMonitoring = 9,
    InspectionStatus = 10,
    SetUpCertificate = 11,
    ExportCertificate = 12,
    RotateCertificate = 13,
    RemoveCertificate = 14,
    SetInspection = 15,
    TrustCertificate = 16,
    ChooseApps = 17,
    RemoveApp = 18,
    SaveApps = 19,
    LoadList = 20,
    SaveList = 21,
    UpdateDomains = 22,
    UnlockEnroll = 23,
    DisableTouchId = 24,
    Reset = 25,
    CapsLock = 26,
    ExcludeApp = 27,
    BlockDomain = 28,
    FlowBody = 29,
    SetNodeTrust = 30,
    SetUvTrust = 31,
    SetPythonTrust = 32,
    ChooseCertifi = 33,
    RemoveCertifi = 34,
    AddCertifiPath = 35,
    RevealVaultReport = 36,
}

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

impl Operation {
    fn is_monitoring(self) -> bool {
        matches!(
            self,
            Self::MonitoringStatus | Self::StartMonitoring | Self::StopMonitoring
        )
    }

    fn is_inspection(self) -> bool {
        (Self::InspectionStatus as u32..Self::LoadList as u32).contains(&(self as u32))
            || matches!(
                self,
                Self::ExcludeApp
                    | Self::SetNodeTrust
                    | Self::SetUvTrust
                    | Self::SetPythonTrust
                    | Self::ChooseCertifi
                    | Self::RemoveCertifi
                    | Self::AddCertifiPath
            )
    }

    fn is_list(self) -> bool {
        (Self::LoadList as u32..=Self::UpdateDomains as u32).contains(&(self as u32))
    }
}

/// First line of the history reply when the vault process restarted, locked; JSON follows.
const VAULT_RESTARTED: &[u8] = b"vault-restarted\n";

/// Why the vault process stopped.
#[derive(Deserialize)]
struct VaultExit {
    reason: String,
    report: Option<String>,
}

/// A Python environment whose certifi bundle points at the Python CA bundle.
#[derive(Clone, Deserialize)]
struct CertifiEntry {
    path: String,
    name: String,
    status: String,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectionState {
    has_certificate: bool,
    #[serde(default)]
    certificate_outdated: bool,
    trust: String,
    enabled: bool,
    #[serde(default)]
    node_trust: bool,
    #[serde(default)]
    node_state: String,
    #[serde(default)]
    node_target: String,
    #[serde(default)]
    python_trust: bool,
    #[serde(default)]
    python_state: String,
    #[serde(default)]
    python_target: String,
    #[serde(default)]
    certifi: Vec<CertifiEntry>,
    #[serde(default)]
    uv_trust: bool,
    #[serde(default)]
    uv_state: String,
    #[serde(default)]
    uv_target: String,
    busy: bool,
    status: String,
    dirty: bool,
    apps: Vec<InspectionApp>,
}

#[derive(Deserialize)]
struct ListReply {
    ok: bool,
    text: Option<String>,
    status: String,
    #[serde(default)]
    pending: bool,
}

const LIST_KINDS: [(u8, usize); 3] = [(0, 65536), (1, 65536), (2, 8192)];

#[derive(Clone, Deserialize)]
struct InspectionApp {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MonitoringState {
    active: bool,
    busy: bool,
    update_available: bool,
    error: Option<String>,
    installed: Option<HelperBuild>,
    bundled: HelperBuild,
    packets: Option<Packets>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Packets {
    packets: u64,
    ip_bytes: u64,
    #[serde(default)]
    ip_families: HashMap<String, u64>,
    #[serde(default)]
    ip_protocols: HashMap<String, u64>,
}

#[derive(Deserialize)]
struct HelperBuild {
    version: Option<String>,
    identifier: Option<String>,
    date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Access {
    password: u32,
    #[serde(rename = "touchIDEnabled")]
    touch_id_enabled: bool,
    #[serde(rename = "touchIDAvailable", default)]
    touch_id_available: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Unlocked {
    #[serde(rename = "touchIDEnabled")]
    touch_id_enabled: bool,
    enrollment_failed: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    recent: Vec<Connection>,
    #[serde(default)]
    stats: Vec<(String, String, String)>,
    #[serde(default)]
    app_names: HashMap<String, String>,
    #[serde(default)]
    dates: HashMap<String, String>,
    activity: Option<Activity>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Activity {
    live_end: String,
    live: Vec<(String, String)>,
    hour_start: String,
    hourly: Vec<(String, String)>,
    totals: Vec<(String, String, String)>,
    protocols: Vec<(String, String)>,
    ip_families: Vec<(String, String)>,
    apps: Vec<(String, String)>,
    #[serde(default)]
    app_bytes: Vec<(String, String)>,
    destinations: Vec<(String, String)>,
}

impl Snapshot {
    fn app_name<'a>(&'a self, identifier: &'a str) -> &'a str {
        self.app_names
            .get(identifier)
            .map_or(identifier, String::as_str)
    }
}

const HISTORY_PAGE_SIZE: usize = 25;

#[derive(Clone, Deserialize)]
struct Connection(
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    // Protocol and TLS session, and whether a viewable request is kept.
    String,
    String,
    #[serde(default)] String,
);

struct Session {
    handle: NonNull<c_void>,
    request: Request,
    disconnect: unsafe extern "C" fn(NonNull<c_void>),
    // The bridge can call back after the UI is closed, so its executable code stays mapped.
    _library: &'static Library,
}

impl Session {
    fn open() -> Result<Self, String> {
        let path = std::env::current_exe()
            .ok()
            .and_then(|path| {
                Some(
                    path.parent()?
                        .parent()?
                        .join("Frameworks/libVaultBridge.dylib"),
                )
            })
            .ok_or("Bridge path unavailable")?;
        // This absolute path is inside the signed app bundle.
        let library =
            unsafe { Library::new(&path) }.map_err(|error| format!("Load failed: {error}"))?;
        let connect = *unsafe {
            library
                .get::<unsafe extern "C" fn() -> Option<NonNull<c_void>>>(b"mitm_vault_connect")
                .map_err(|error| error.to_string())?
        };
        let request = *unsafe {
            library
                .get(b"mitm_vault_request")
                .map_err(|error| error.to_string())?
        };
        let disconnect = *unsafe {
            library
                .get(b"mitm_vault_disconnect")
                .map_err(|error| error.to_string())?
        };
        let handle =
            unsafe { connect() }.ok_or("The signed vault service requirement is missing")?;
        Ok(Self {
            handle,
            request,
            disconnect,
            _library: Box::leak(Box::new(library)),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe { (self.disconnect)(self.handle) };
    }
}

type Reply = (Operation, Option<u64>, Option<Vec<u8>>);

struct Pending {
    sender: Sender<Reply>,
    flow_id: Option<u64>,
    operation: Operation,
    context: egui::Context,
}

unsafe extern "C" fn receive(bytes: *const u8, count: usize, pending: *mut c_void) {
    // The bridge invokes the callback once and keeps the reply bytes valid during this call.
    let pending = unsafe { Box::from_raw(pending.cast::<Pending>()) };
    let data =
        (!bytes.is_null()).then(|| unsafe { std::slice::from_raw_parts(bytes, count).to_vec() });
    let _ = pending
        .sender
        .send((pending.operation, pending.flow_id, data));
    pending.context.request_repaint();
}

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

    /// Applies the replies that arrived since the last frame.
    fn update(&mut self) {
        let mut recheck = false;
        let received: Vec<_> = self.receiver.try_iter().collect();
        for (operation, flow_id, data) in received {
            if operation.is_monitoring() {
                self.apply_monitoring(operation, data);
            } else if matches!(operation, Operation::CapsLock) {
                self.caps_lock = data.is_some_and(|value| value == [1]);
            } else if matches!(operation, Operation::BlockDomain) {
                self.apply_block_domain(data);
            } else if operation.is_list() {
                self.apply_list(operation, data);
            } else if operation.is_inspection() {
                self.apply_inspection(operation, data);
            } else if matches!(operation, Operation::FlowBody) {
                self.apply_flow_body(flow_id, data);
            } else {
                recheck |= self.apply_vault(operation, data);
            }
        }
        if recheck {
            self.send(Operation::Status, &[]);
        }
    }

    fn apply_monitoring(&mut self, operation: Operation, data: Option<Vec<u8>>) {
        if matches!(operation, Operation::MonitoringStatus) {
            self.monitoring_polling = false;
        } else {
            self.monitoring_pending = false;
        }
        self.monitor_refresh_at = Instant::now() + Duration::from_secs(1);
        let state: Option<MonitoringState> =
            data.and_then(|value| serde_json::from_slice(&value).ok());
        if state.is_some() {
            self.monitoring_misses = 0;
            self.monitoring = state;
        } else {
            // A single missed poll keeps the last state so controls do not flicker.
            let polled = matches!(operation, Operation::MonitoringStatus);
            self.monitoring_misses = if polled {
                self.monitoring_misses.saturating_add(1)
            } else {
                3
            };
            if self.monitoring_misses >= 3 {
                self.monitoring = None;
            }
        }
        self.monitoring_failed = self.monitoring.is_none();
    }

    fn apply_block_domain(&mut self, data: Option<Vec<u8>>) {
        self.list_pending = false;
        let reply: Option<ListReply> = data.and_then(|value| serde_json::from_slice(&value).ok());
        let (tone, status) = if let Some(reply) = reply {
            if let Some(text) = reply.text.filter(|_| reply.ok) {
                self.blocked_list = Some(text.clone());
                if self.list_kind == 0 {
                    self.list_draft = text;
                    self.list_loaded = true;
                }
            }
            let tone = if !reply.ok {
                Tone::Critical
            } else if reply.pending {
                Tone::Warning
            } else {
                Tone::Good
            };
            (tone, reply.status)
        } else {
            (Tone::Critical, self.text("Could not block it.").to_owned())
        };
        self.row_notice_at = Some(Instant::now());
        self.row_notice = Some((tone, status));
    }

    fn apply_list(&mut self, operation: Operation, data: Option<Vec<u8>>) {
        self.list_pending = false;
        let reply: Option<ListReply> = data.and_then(|value| serde_json::from_slice(&value).ok());
        match reply {
            Some(reply) => {
                if reply.ok && !matches!(operation, Operation::UpdateDomains) {
                    if let Some(text) = reply.text {
                        if self.list_kind == 0 {
                            self.blocked_list = Some(text.clone());
                        }
                        self.list_draft = text;
                    }
                    self.list_loaded = true;
                }
                self.list_status = reply.status;
            }
            None => {
                self.list_status = self.text("The vault is unavailable.").to_owned();
            }
        }
    }

    fn apply_inspection(&mut self, operation: Operation, data: Option<Vec<u8>>) {
        if matches!(operation, Operation::InspectionStatus) {
            self.inspection_polling = false;
        } else {
            self.inspection_pending = false;
        }
        self.inspection_refresh_at = Instant::now() + Duration::from_secs(1);
        if let Some(state) = data.and_then(|value| serde_json::from_slice(&value).ok()) {
            self.inspection = Some(state);
        }
    }

    fn apply_flow_body(&mut self, flow_id: Option<u64>, data: Option<Vec<u8>>) {
        if let Some((_, body)) = self
            .flow_body
            .as_mut()
            .filter(|(id, _)| Some(*id) == flow_id)
        {
            *body = data
                .and_then(|value| serde_json::from_slice::<Option<String>>(&value).ok())
                .flatten()
                .or_else(|| Some(String::new()))
                .map(Preview::new);
        }
    }

    /// Applies a reply about the vault itself. Returns true if access should be checked again.
    fn apply_vault(&mut self, operation: Operation, data: Option<Vec<u8>>) -> bool {
        let mut recheck = false;
        let quiet =
            matches!(operation, Operation::History) && std::mem::take(&mut self.history_polling);
        if !quiet {
            self.busy = false;
            self.failed = data.is_none();
        }
        match operation {
            Operation::Status => {
                self.access = data.and_then(|value| serde_json::from_slice(&value).ok());
                self.failed = self.access.is_none();
            }
            Operation::TouchId | Operation::UnlockEnroll => {
                self.unlocked = data.is_some();
                if self.unlocked {
                    self.vault_exit = None;
                }
                let result: Option<Unlocked> =
                    data.and_then(|value| serde_json::from_slice(&value).ok());
                if let Some(result) = result {
                    self.touch_id_enabled = result.touch_id_enabled;
                    self.touch_status = if result.enrollment_failed {
                        self.text(
                            "Touch ID setup did not complete. Your vault password still works.",
                        )
                    } else if self.enroll_touch_id && result.touch_id_enabled {
                        self.text("Touch ID is enabled for this vault.")
                    } else {
                        ""
                    }
                    .to_owned();
                }
                self.enroll_touch_id = false;
            }
            Operation::DisableTouchId => {
                if data.is_some() {
                    self.touch_id_enabled = false;
                }
                self.touch_status = if data.is_some() {
                    self.text("Touch ID is disabled for this vault.")
                } else {
                    self.text("Could not disable Touch ID.")
                }
                .to_owned();
            }
            Operation::Reset => {
                self.blocked_list = None;
                self.access = None;
                self.touch_id_enabled = false;
                self.touch_status = if data.is_some() {
                    self.text("Vault reset. Create a new password to get started.")
                } else {
                    self.text("Vault reset was not completed.")
                }
                .to_owned();
                recheck = true;
            }
            Operation::History
                if data
                    .as_deref()
                    .is_some_and(|data| data.starts_with(VAULT_RESTARTED)) =>
            {
                // The vault process ended and came back locked; the app already stopped
                // inspection, so connections pass through until it is unlocked again.
                self.reset_unlocked_state();
                let detail = data
                    .as_deref()
                    .map_or(&[][..], |data| &data[VAULT_RESTARTED.len()..]);
                self.vault_exit = Some(serde_json::from_slice(detail).unwrap_or(VaultExit {
                    reason: String::new(),
                    report: None,
                }));
                recheck = true;
            }
            Operation::History => {
                self.refresh_at = Instant::now() + Duration::from_secs(2);
                if let Some(data) = data {
                    let snapshot = serde_json::from_slice(&data).ok();
                    self.failed = snapshot.is_none();
                    if snapshot.is_some() {
                        self.history = snapshot;
                    }
                }
            }
            Operation::Lock if data.is_some() => self.reset_unlocked_state(),
            Operation::ClearHistory if data.is_some() => {
                self.history = Some(Snapshot::default());
                self.history_filter.clear();
                self.close_connection();
                self.history_limit = HISTORY_PAGE_SIZE;
                self.refresh_at = Instant::now();
            }
            _ => {}
        }
        recheck
    }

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

    /// Forgets everything that needs the vault unlocked.
    fn reset_unlocked_state(&mut self) {
        self.unlocked = false;
        self.history = None;
        self.history_filter.clear();
        self.close_connection();
        self.history_limit = HISTORY_PAGE_SIZE;
        self.access = None;
        self.inspection = None;
        self.list_loaded = false;
        self.list_draft.clear();
        self.blocked_list = None;
        self.list_status.clear();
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
            if !self.busy && !self.confirm_clear {
                if let Some(delay) = self.refresh_at.checked_duration_since(Instant::now()) {
                    ui.ctx().request_repaint_after(delay);
                } else if !self.history_polling {
                    self.history_polling = true;
                    self.send(Operation::History, &[]);
                }
            }
            if self.confirm_clear {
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
        } else if let Some(access) = &self.access {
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
                                            self.text("Enter the vault password to view history and rules.")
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
                                                egui::RichText::new(self.text("or use your vault password"))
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
                                        let confirmation =
                                            self.text("Confirm Password");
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
                                        egui::RichText::new(&self.touch_status)
                                            .small()
                                            .color(muted),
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
            if self.confirm_reset {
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
        } else if !self.busy && ui.button(self.text("Check Vault")).clicked() {
            self.send(Operation::Status, &[]);
        }
        if self.failed {
            ui.label(self.text("The vault action failed. Try again."));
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

    use super::*;

    #[test]
    fn decodes_list_reply() -> serde_json::Result<()> {
        let reply: ListReply =
            serde_json::from_str(r#"{"ok":true,"text":"a.test","status":"Saved"}"#)?;
        assert!(reply.ok);
        assert_eq!(reply.text.as_deref(), Some("a.test"));
        assert_eq!(reply.status, "Saved");
        let failed: ListReply = serde_json::from_str(r#"{"ok":false,"status":"No"}"#)?;
        assert!(!failed.ok && failed.text.is_none());
        Ok(())
    }

    #[test]
    fn decodes_inspection_state() -> serde_json::Result<()> {
        let state: InspectionState = serde_json::from_str(
            r#"{"unlocked":true,"hasCertificate":true,"trust":"trusted","enabled":false,"busy":false,"status":"","dirty":true,"apps":[{"id":"org.example.app","name":"Example"}]}"#,
        )?;
        assert!(state.has_certificate && state.dirty && !state.enabled && !state.busy);
        assert_eq!(state.trust, "trusted");
        assert!(state.status.is_empty());
        assert_eq!(state.apps[0].id, "org.example.app");
        assert_eq!(state.apps[0].name, "Example");
        Ok(())
    }

    #[test]
    fn decodes_helper_update_metadata() -> serde_json::Result<()> {
        let status: MonitoringState = serde_json::from_str(
            r#"{"active":false,"busy":false,"updateAvailable":true,"installed":{"version":"1","identifier":"old"},"packets":{"packets":4,"ipBytes":400,"ipFamilies":{"4":3},"ipProtocols":{"6":3}},"bundled":{"version":"2","identifier":"new","date":"Jan 1, 2026 at 12:00"}}"#,
        )?;
        assert!(status.update_available);
        assert_eq!(
            status.packets.map(|p| (p.packets, p.ip_bytes)),
            Some((4, 400))
        );
        assert!(!status.active);
        assert!(!status.busy);
        assert!(status.error.is_none());
        assert_eq!(
            status
                .installed
                .and_then(|build| build.identifier)
                .as_deref(),
            Some("old")
        );
        assert_eq!(status.bundled.identifier.as_deref(), Some("new"));
        Ok(())
    }

    #[test]
    fn decodes_vault_wire_payloads() -> serde_json::Result<()> {
        let access: Access = serde_json::from_str(
            r#"{"password":1,"touchIDEnabled":true,"touchIDAvailable":true}"#,
        )?;
        assert_eq!(access.password, 1);
        assert!(access.touch_id_enabled);
        let snapshot: Snapshot = serde_json::from_str(
            r#"{"recent":[["100","org.example.client","example.test","192.0.2.1","tcp","0","inspected","2","7","HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256","1"]],"stats":[["192.0.2.1","tcp","3"]],"activity":{"liveEnd":"305","live":[["300","10"]],"hourStart":"3600","hourly":[["3600","2"]],"totals":[["2","1","0"]],"protocols":[["TCP","2"]],"ipFamilies":[["IPv4","2"]],"apps":[["org.example.client","2"]],"destinations":[["example.test","2"]]},"appNames":{"org.example.client":"Example Client"},"dates":{"100":"Jan 1, 1970 at 00:01:40"}}"#,
        )?;
        let Connection(time, app, host, ip, transport, _, state, matches, _, detail, has_body, _) =
            &snapshot.recent[0];
        assert_eq!(detail, "HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256");
        assert_eq!(has_body, "1");
        assert_eq!(snapshot.stats.len(), 1);
        assert_eq!(snapshot.app_name(app), "Example Client");
        assert_eq!(snapshot.activity.as_ref().map(|a| a.hourly.len()), Some(1));
        assert_eq!(
            snapshot.app_name("org.example.unknown"),
            "org.example.unknown"
        );
        assert_eq!(
            snapshot.dates.get(time).map(String::as_str),
            Some("Jan 1, 1970 at 00:01:40")
        );
        assert_eq!(
            (
                app.as_str(),
                host.as_str(),
                ip.as_str(),
                transport.as_str(),
                state.as_str(),
                matches.as_str()
            ),
            (
                "org.example.client",
                "example.test",
                "192.0.2.1",
                "tcp",
                "inspected",
                "2"
            )
        );
        Ok(())
    }
}
