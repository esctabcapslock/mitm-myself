use crate::request_preview::Preview;
use crate::ui::chart;
use crate::ui::components::{self, Tone};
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
}

/// What a connection row asks for; applied after the list is drawn.
enum RowAction {
    Toggle(Option<u64>, bool),
    Copy(String),
    Block(String),
    Exclude(String),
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
                Self::ExcludeApp | Self::SetNodeTrust | Self::SetUvTrust
            )
    }

    fn is_list(self) -> bool {
        (Self::LoadList as u32..=Self::UpdateDomains as u32).contains(&(self as u32))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectionState {
    has_certificate: bool,
    public_certificate: Option<String>,
    trust: String,
    enabled: bool,
    #[serde(default)]
    node_trust: bool,
    #[serde(default)]
    node_state: String,
    #[serde(default)]
    node_target: String,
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

#[derive(Deserialize)]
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
    history_app: Option<String>,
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
            history_app: None,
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

    fn update(&mut self) {
        let mut recheck = false;
        let received: Vec<_> = self.receiver.try_iter().collect();
        for (operation, flow_id, data) in received {
            if operation.is_monitoring() {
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
                continue;
            }
            if matches!(operation, Operation::CapsLock) {
                self.caps_lock = data.is_some_and(|value| value == [1]);
                continue;
            }
            if matches!(operation, Operation::BlockDomain) {
                self.list_pending = false;
                let reply: Option<ListReply> =
                    data.and_then(|value| serde_json::from_slice(&value).ok());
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
                    (
                        Tone::Critical,
                        self.text("Could not block it.", "차단하지 못했습니다.")
                            .to_owned(),
                    )
                };
                self.row_notice_at = Some(Instant::now());
                self.row_notice = Some((tone, status));
                continue;
            }
            if operation.is_list() {
                self.list_pending = false;
                let reply: Option<ListReply> =
                    data.and_then(|value| serde_json::from_slice(&value).ok());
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
                        self.list_status = self
                            .text("The vault is unavailable.", "보관함을 사용할 수 없습니다.")
                            .to_owned();
                    }
                }
                continue;
            }
            if operation.is_inspection() {
                if matches!(operation, Operation::InspectionStatus) {
                    self.inspection_polling = false;
                } else {
                    self.inspection_pending = false;
                }
                self.inspection_refresh_at = Instant::now() + Duration::from_secs(1);
                if let Some(state) = data.and_then(|value| serde_json::from_slice(&value).ok()) {
                    self.inspection = Some(state);
                }
                continue;
            }
            if matches!(operation, Operation::FlowBody) {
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
                continue;
            }
            let quiet = matches!(operation, Operation::History)
                && std::mem::take(&mut self.history_polling);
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
                    let result: Option<Unlocked> =
                        data.and_then(|value| serde_json::from_slice(&value).ok());
                    if let Some(result) = result {
                        self.touch_id_enabled = result.touch_id_enabled;
                        self.touch_status = if result.enrollment_failed {
                            self.text(
                                "Touch ID setup did not complete. Your vault password still works.",
                                "Touch ID 설정을 완료하지 못했습니다. 보관함 암호는 계속 사용할 수 있습니다.",
                            )
                        } else if self.enroll_touch_id && result.touch_id_enabled {
                            self.text(
                                "Touch ID is enabled for this vault.",
                                "이 보관함에서 Touch ID를 사용합니다.",
                            )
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
                        self.text(
                            "Touch ID is disabled for this vault.",
                            "이 보관함에서 Touch ID를 끕니다.",
                        )
                    } else {
                        self.text("Could not disable Touch ID.", "Touch ID를 끌 수 없습니다.")
                    }
                    .to_owned();
                }
                Operation::Reset => {
                    self.blocked_list = None;
                    self.access = None;
                    self.touch_id_enabled = false;
                    self.touch_status = if data.is_some() {
                        self.text(
                            "Vault reset. Create a new password to get started.",
                            "보관함을 초기화했습니다. 새 암호를 만들어 시작하세요.",
                        )
                    } else {
                        self.text(
                            "Vault reset was not completed.",
                            "보관함 초기화를 완료하지 못했습니다.",
                        )
                    }
                    .to_owned();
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
                Operation::Lock if data.is_some() => {
                    self.unlocked = false;
                    self.history = None;
                    self.history_app = None;
                    self.close_connection();
                    self.history_limit = HISTORY_PAGE_SIZE;
                    self.access = None;
                    self.inspection = None;
                    self.list_loaded = false;
                    self.list_draft.clear();
                    self.blocked_list = None;
                    self.list_status.clear();
                }
                Operation::Lock => {}
                Operation::ClearHistory if data.is_some() => {
                    self.history = Some(Snapshot::default());
                    self.history_app = None;
                    self.close_connection();
                    self.history_limit = HISTORY_PAGE_SIZE;
                    self.refresh_at = Instant::now();
                }
                Operation::ClearHistory => {}
                Operation::MonitoringStatus
                | Operation::StartMonitoring
                | Operation::StopMonitoring => {}
                _ => {}
            }
        }
        if recheck {
            self.send(Operation::Status, &[]);
        }
    }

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
            Some(self.text(
                "Could not check monitoring status.",
                "모니터링 상태를 확인할 수 없습니다.",
            ))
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
    fn monitoring_controls(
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
                .add_enabled(
                    can_change,
                    egui::Button::new(self.text("Update Helper…", "모니터링 서비스 업데이트…")),
                )
                .clicked()
        {
            self.confirm_helper_update = true;
        }
        let command = if active {
            format!(
                "{} {}",
                icons::STOP,
                self.text("Stop Monitoring", "모니터링 중지")
            )
        } else {
            format!(
                "{} {}",
                icons::PLAY,
                self.text("Start Monitoring", "모니터링 시작")
            )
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
    fn vault_menu_items(&mut self, ui: &mut egui::Ui) {
        if !self.unlocked {
            return;
        }
        let free = !self.busy;
        ui.separator();
        let lock = self.labeled(icons::LOCK, "Lock Vault", "보관함 잠그기");
        if ui.add_enabled(free, egui::Button::new(lock)).clicked() {
            self.send(Operation::Lock, &[]);
            ui.close();
        }
        if self.touch_id_enabled {
            let label = self.labeled(icons::FINGERPRINT, "Disable Touch ID", "Touch ID 끄기");
            if ui.add_enabled(free, egui::Button::new(label)).clicked() {
                self.send(Operation::DisableTouchId, &[]);
                ui.close();
            }
        }
    }

    fn helper_update_ui(&mut self, ui: &mut egui::Ui) {
        let Some(state) = self.monitoring.as_ref() else {
            return;
        };
        let modal = components::dialog(
            ui.ctx(),
            "helper-update",
            520.0,
            self.text("Update Helper", "모니터링 서비스 업데이트"),
            |ui| {
                let colors = theme::palette(ui);
                ui.label(
                    egui::RichText::new(self.text(
                        "The network helper has a newer build. Monitoring starts after the update.",
                        "네트워크 도우미의 새 빌드가 있습니다. 업데이트 후 모니터링을 시작합니다.",
                    ))
                    .color(colors.muted),
                );
                ui.add_space(GAP);
                let unknown = self.text("Unknown", "알 수 없음");
                let installed = state.installed.as_ref();
                let bundled = Some(&state.bundled);
                egui::Grid::new("helper-builds")
                    .num_columns(3)
                    .spacing(egui::vec2(GAP_LARGE, 6.0))
                    .show(ui, |ui| {
                        ui.label("");
                        ui.label(egui::RichText::new(self.text("Installed", "설치됨")).bold());
                        ui.label(egui::RichText::new(self.text("New", "새 버전")).bold());
                        ui.end_row();
                        let labels = [
                            self.text("Version", "버전"),
                            self.text("Build", "빌드"),
                            self.text("Date", "시점"),
                        ];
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
                        self.text("Update and Start", "업데이트 및 시작"),
                        egui::vec2(0.0, 30.0),
                    )
                    .clicked();
                    let cancel = ui.button(self.text("Cancel", "취소")).clicked();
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

    fn ranking_ui(&self, ui: &mut egui::Ui, title: &str, rows: &[(String, u64)]) {
        self.ranking_card(
            ui,
            title,
            rows,
            &|value| value.to_string(),
            self.text("No data yet", "아직 데이터가 없습니다"),
            |_| {},
        );
    }

    /// Ranking card; `extra` draws controls on the right of the title.
    fn ranking_card(
        &self,
        ui: &mut egui::Ui,
        title: &str,
        rows: &[(String, u64)],
        format: &dyn Fn(u64) -> String,
        empty: &str,
        extra: impl FnOnce(&mut egui::Ui),
    ) {
        components::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(title).size(16.0).bold());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), extra);
            });
            ui.add_space(GAP);
            let top = rows.iter().map(|row| row.1).max().unwrap_or(0).max(1);
            let total = rows.iter().map(|row| row.1).sum::<u64>().max(1);
            if rows.is_empty() {
                ui.label(egui::RichText::new(empty).color(theme::palette(ui).muted));
            }
            for (name, value) in rows {
                components::bar_row(
                    ui,
                    name,
                    &format(*value),
                    *value as f32 / top as f32,
                    *value * 100 / total,
                );
            }
        });
        ui.add_space(GAP_LARGE);
    }

    fn chart_card(
        &self,
        ui: &mut egui::Ui,
        title: &str,
        subtitle: &str,
        add: impl FnOnce(&mut egui::Ui),
    ) {
        let muted = theme::palette(ui).muted;
        components::card(ui, |ui| {
            ui.label(egui::RichText::new(title).size(15.0).bold());
            ui.label(egui::RichText::new(subtitle).small().color(muted));
            ui.add_space(GAP);
            add(ui);
        });
        ui.add_space(GAP);
    }

    fn charts_ui(&mut self, ui: &mut egui::Ui) {
        let count = |value: &str| value.parse::<u64>().unwrap_or(0);
        let packets = self
            .monitoring
            .as_ref()
            .and_then(|state| state.packets.as_ref());
        let Some(history) = &self.history else { return };
        let Some(activity) = &history.activity else {
            ui.label(self.text("No activity recorded.", "기록된 활동이 없습니다."));
            return;
        };
        let muted = theme::palette(ui).muted;
        let (total, inspected, blocked) = activity
            .totals
            .first()
            .map_or((0, 0, 0), |(a, b, c)| (count(a), count(b), count(c)));
        components::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = theme::GAP_PAGE * 1.5;
                components::stat(
                    ui,
                    self.text("Connections · 24 h", "연결 · 24시간"),
                    &total.to_string(),
                    None,
                );
                components::stat(
                    ui,
                    self.text("Inspected", "검사됨"),
                    &inspected.to_string(),
                    None,
                );
                components::stat(
                    ui,
                    self.text("Blocked", "차단됨"),
                    &blocked.to_string(),
                    None,
                );
                if let Some(totals) = packets {
                    components::stat(
                        ui,
                        self.text("Packets · session", "패킷 · 세션"),
                        &totals.packets.to_string(),
                        None,
                    );
                    components::stat(
                        ui,
                        self.text("IP bytes", "IP 바이트"),
                        &totals.ip_bytes.to_string(),
                        None,
                    );
                    if totals.packets > 0 {
                        components::stat(
                            ui,
                            self.text("Avg packet (bytes)", "평균 패킷(바이트)"),
                            &format!("{:.0}", totals.ip_bytes as f64 / totals.packets as f64),
                            None,
                        );
                    }
                }
            });
            if packets.is_none() {
                ui.add_space(GAP);
                ui.label(
                    egui::RichText::new(format!(
                        "{} {}",
                        icons::INFO,
                        self.text(
                            "Packet totals appear while monitoring is on.",
                            "패킷 합계는 모니터링이 켜져 있는 동안 표시됩니다."
                        )
                    ))
                    .small()
                    .color(muted),
                );
            }
        });
        ui.add_space(GAP);

        let live_start = activity.live_end.parse::<i64>().unwrap_or(0) - 300;
        let mut live = [0.0_f64; 60];
        for (time, value) in &activity.live {
            let slot = time
                .parse::<i64>()
                .map_or(-1, |time| (time - live_start) / 5);
            if let Some(entry) = usize::try_from(slot)
                .ok()
                .and_then(|slot| live.get_mut(slot))
            {
                *entry = count(value) as f64 / 5.0;
            }
        }
        let start = activity.hour_start.parse::<i64>().unwrap_or(0) - 23 * 3600;
        let mut hours = [0.0_f64; 24];
        for (time, value) in &activity.hourly {
            let slot = time.parse::<i64>().map_or(-1, |time| (time - start) / 3600);
            if let Some(hour) = usize::try_from(slot)
                .ok()
                .and_then(|slot| hours.get_mut(slot))
            {
                *hour = count(value) as f64;
            }
        }
        components::two_columns(
            ui,
            |ui| {
                self.chart_card(
                    ui,
                    &self.labeled(icons::PULSE, "Live connection rate", "실시간 연결 속도"),
                    self.text("Per second · last 5 minutes", "초당 · 최근 5분"),
                    |ui| {
                        chart::bars(
                            ui,
                            &live,
                            &chart::plain_number,
                            (self.text("5 min ago", "5분 전"), self.text("Now", "지금")),
                            self.text(
                                "Connections per second, last 5 minutes",
                                "초당 연결 수, 최근 5분",
                            ),
                            &|index| {
                                format!(
                                    "-{}s · {}/s",
                                    (59 - index) * 5,
                                    chart::plain_number(live[index])
                                )
                            },
                        );
                    },
                );
            },
            |ui| {
                self.chart_card(
                    ui,
                    &self.labeled(icons::CLOCK, "Connections per hour", "시간대별 연결 수"),
                    self.text("Last 24 hours", "최근 24시간"),
                    |ui| {
                        chart::bars(
                            ui,
                            &hours,
                            &chart::plain_number,
                            (self.text("24 h ago", "24시간 전"), self.text("Now", "지금")),
                            self.text(
                                "Connections per hour, last 24 hours",
                                "시간대별 연결 수, 최근 24시간",
                            ),
                            &|index| format!("-{}h · {}", 23 - index, hours[index]),
                        );
                    },
                );
            },
        );

        let rows = |rows: &[(String, String)], name: &dyn Fn(&str) -> String| {
            rows.iter()
                .map(|(k, v)| (name(k), count(v)))
                .collect::<Vec<_>>()
        };
        let same = |k: &str| k.to_owned();
        let app = |k: &str| history.app_name(k).to_owned();
        let mut by_size = self.apps_by_size;
        components::two_columns(
            ui,
            |ui| {
                let (source, format): (_, &dyn Fn(u64) -> String) = if by_size {
                    (&activity.app_bytes, &format_bytes)
                } else {
                    (&activity.apps, &|value| value.to_string())
                };
                self.ranking_card(
                    ui,
                    &self.labeled(icons::APP_WINDOW, "Top apps", "상위 앱"),
                    &rows(source, &app),
                    format,
                    if by_size {
                        self.text(
                            "Sizes are counted from now on. Earlier history has none.",
                            "용량은 지금부터 집계합니다. 이전 기록에는 없습니다.",
                        )
                    } else {
                        self.text("No data yet", "아직 데이터가 없습니다")
                    },
                    |ui| {
                        let items = [
                            (true, self.text("Size", "용량")),
                            (false, self.text("Count", "횟수")),
                        ];
                        if let Some(chosen) = components::segmented(ui, by_size, &items) {
                            by_size = chosen;
                        }
                    },
                );
            },
            |ui| {
                self.ranking_ui(
                    ui,
                    &self.labeled(icons::GLOBE, "Top destinations", "상위 대상"),
                    &rows(&activity.destinations, &same),
                );
            },
        );
        self.apps_by_size = by_size;
        components::two_columns(
            ui,
            |ui| {
                self.ranking_ui(
                    ui,
                    &self.labeled(icons::PLUGS_CONNECTED, "Protocols", "프로토콜"),
                    &rows(&activity.protocols, &same),
                );
            },
            |ui| {
                self.ranking_ui(
                    ui,
                    &self.labeled(icons::NETWORK, "IP versions", "IP 버전"),
                    &rows(&activity.ip_families, &same),
                );
            },
        );
        if let Some(totals) = packets.filter(|p| !p.ip_families.is_empty()) {
            let sorted = |groups: &HashMap<String, u64>, name: &dyn Fn(&str) -> String| {
                let mut rows: Vec<_> = groups.iter().map(|(k, v)| (name(k), *v)).collect();
                rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                rows
            };
            let versions = sorted(&totals.ip_families, &|k| format!("IPv{k}"));
            let protocols = sorted(&totals.ip_protocols, &|k| match k {
                "1" => "ICMP".to_owned(),
                "6" => "TCP".to_owned(),
                "17" => "UDP".to_owned(),
                "58" => "ICMPv6".to_owned(),
                other => format!("{} {other}", self.text("IP protocol", "IP 프로토콜")),
            });
            components::two_columns(
                ui,
                |ui| {
                    self.ranking_ui(
                        ui,
                        self.text("Packets by IP version", "IP 버전별 패킷"),
                        &versions,
                    );
                },
                |ui| {
                    self.ranking_ui(
                        ui,
                        self.text("Packets by IP protocol", "IP 프로토콜별 패킷"),
                        &protocols,
                    );
                },
            );
        }
    }

    fn lists_ui(&mut self, ui: &mut egui::Ui) {
        let titles = [
            self.text("Blocked Domains", "차단 도메인"),
            self.text("Replacement Rules", "치환 규칙"),
            self.text("Inspection Rules", "검사 규칙"),
        ];
        let prompts = [
            self.text(
                "Enter one domain or IP address per line. Subdomains are blocked too. Clear all lines to disable blocking.",
                "한 줄에 도메인이나 IP 주소 하나를 입력하세요. 하위 도메인도 차단됩니다. 모든 줄을 지우면 차단이 꺼집니다.",
            ),
            self.text(
                "Enter one rule per line as: pattern => replacement. Matches in text request bodies of inspected apps are replaced. Headers are not changed.",
                "한 줄에 하나씩 '패턴 => 대체 텍스트' 형식으로 입력하세요. 검사 중인 앱의 텍스트 요청 본문에서 일치한 부분을 바꿉니다. 헤더는 바뀌지 않습니다.",
            ),
            self.text(
                "Enter one regular expression per line. Clear all lines to disable matching.",
                "한 줄에 정규식 하나를 입력하세요. 모든 줄을 지우면 일치 검사가 꺼집니다.",
            ),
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
            ui.label(self.text("The list is too long.", "목록이 너무 깁니다."));
        }
        ui.horizontal_wrapped(|ui| {
            if self.list_loaded {
                let save = self.labeled(icons::FLOPPY_DISK, "Save and Apply", "저장 및 적용");
                if components::primary_button(ui, free && !too_long, save, egui::vec2(0.0, 30.0))
                    .clicked()
                {
                    let mut payload = vec![code];
                    payload.extend_from_slice(self.list_draft.as_bytes());
                    self.send(Operation::SaveList, &payload);
                }
            } else {
                let unlock = self.labeled(icons::LOCK_SIMPLE_OPEN, "Unlock List", "목록 열기");
                if components::primary_button(ui, free, unlock, egui::vec2(0.0, 30.0)).clicked() {
                    self.send(Operation::LoadList, &[code]);
                }
            }
            if self.list_kind == 0 {
                let update = self.labeled(
                    icons::ARROWS_CLOCKWISE,
                    "Update List-KR",
                    "List-KR 업데이트",
                );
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

    /// Keeps the HTTPS inspection state fresh so its tab dot is accurate on any tab.
    fn poll_inspection(&mut self, ui: &egui::Ui) {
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
    fn step_ui(
        &self,
        ui: &mut egui::Ui,
        state: StepState,
        title: &str,
        detail: &str,
        action: impl FnOnce(&mut egui::Ui),
    ) {
        let colors = theme::palette(ui);
        let (icon, color, word) = match state {
            StepState::Done => (icons::CHECK_CIRCLE, colors.good, self.text("Done", "완료")),
            StepState::Current => (
                icons::ARROW_CIRCLE_RIGHT,
                colors.accent,
                self.text("Next step", "다음 단계"),
            ),
            StepState::Waiting => (
                icons::CIRCLE_DASHED,
                colors.muted,
                self.text("Waiting", "대기 중"),
            ),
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

    fn inspection_ui(&mut self, ui: &mut egui::Ui) {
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
        let muted = theme::palette(ui).muted;
        if !trusted {
            // Step 1: create the certificate.
            self.step_ui(
                ui,
                if has { StepState::Done } else { StepState::Current },
                self.text("Create a local certificate", "로컬 인증서 만들기"),
                self.text(
                    "A local certificate authority is created and kept in your vault. Its private key never leaves the vault.",
                    "로컬 인증 기관을 만들어 보관함에 저장합니다. 개인 키는 보관함 밖으로 나가지 않습니다.",
                ),
                |ui| {
                    if !has
                        && components::primary_button(
                            ui,
                            free,
                            self.labeled(icons::CERTIFICATE, "Set Up Certificate…", "인증서 설정…"),
                            egui::vec2(0.0, 30.0),
                        )
                        .clicked()
                    {
                        next = Some((Operation::SetUpCertificate, vec![]));
                    }
                },
            );
            // Step 2: trust it in macOS.
            let (state, detail) = match (has, trust.as_str()) {
                (false, _) => (
                    StepState::Waiting,
                    self.text(
                        "Available after the certificate is created.",
                        "인증서를 만든 뒤에 진행할 수 있습니다.",
                    ),
                ),
                (true, "trusted") => (
                    StepState::Done,
                    self.text("macOS trusts this certificate.", "macOS가 이 인증서를 신뢰합니다."),
                ),
                (true, "missing") => (
                    StepState::Current,
                    self.text(
                        "Add the certificate to your keychain so macOS can verify it.",
                        "macOS가 확인할 수 있도록 인증서를 키체인에 추가합니다.",
                    ),
                ),
                (true, "checking") => (
                    StepState::Current,
                    self.text(
                        "Checking certificate trust…",
                        "인증서 신뢰 상태를 확인하는 중…",
                    ),
                ),
                (true, "untrusted") => (
                    StepState::Current,
                    self.text(
                        "Installed but not trusted yet. Click Trust Certificate and approve the macOS prompt. This page updates by itself afterwards.",
                        "설치되었지만 아직 신뢰되지 않습니다. '인증서 신뢰하기'를 누르고 macOS 확인 창에서 승인하세요. 승인하면 이 화면이 자동으로 갱신됩니다.",
                    ),
                ),
                (true, _) => (
                    StepState::Current,
                    self.text(
                        "Could not check certificate trust. Open Keychain Access to review it.",
                        "인증서 신뢰 상태를 확인할 수 없습니다. 키체인 접근에서 확인하세요.",
                    ),
                ),
            };
            self.step_ui(
                ui,
                state,
                self.text("Trust it in macOS", "macOS에서 신뢰하기"),
                detail,
                |ui| {
                    if state != StepState::Current {
                        return;
                    }
                    if trust == "checking" {
                        ui.spinner();
                    } else if trust == "missing" {
                        if components::primary_button(
                            ui,
                            free,
                            self.labeled(
                                icons::DOWNLOAD_SIMPLE,
                                "Install Certificate…",
                                "인증서 설치…",
                            ),
                            egui::vec2(0.0, 30.0),
                        )
                        .clicked()
                        {
                            next = Some((Operation::SetUpCertificate, vec![]));
                        }
                    } else if components::primary_button(
                        ui,
                        true,
                        self.labeled(icons::SEAL_CHECK, "Trust Certificate", "인증서 신뢰하기"),
                        egui::vec2(0.0, 30.0),
                    )
                    .clicked()
                    {
                        next = Some((Operation::TrustCertificate, vec![]));
                    }
                },
            );
        }
        // Step 3: turn inspection on. Once trusted, a switch stays visible so it can be changed anytime.
        if trusted {
            let colors = theme::palette(ui);
            components::card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(self.text("HTTPS inspection", "HTTPS 검사"))
                            .size(16.0)
                            .strong(),
                    );
                    ui.add_enabled_ui(free, |ui| {
                        let items = [
                            (true, self.text("On", "켜짐")),
                            (false, self.text("Off", "꺼짐")),
                        ];
                        if let Some(value) = components::segmented(ui, enabled, &items) {
                            next = Some((Operation::SetInspection, vec![u8::from(value)]));
                        }
                    });
                });
                ui.label(
                    egui::RichText::new(if enabled {
                        self.text(
                            "Inspects new HTTPS connections from identified apps, subject to your exclusions.",
                            "식별된 앱의 새 HTTPS 연결에 검사를 적용합니다. 제외한 앱은 그대로 통과합니다.",
                        )
                    } else {
                        self.text(
                            "New HTTPS connections skip inspection.",
                            "새 HTTPS 연결은 검사를 건너뜁니다.",
                        )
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
                self.text("Turn on HTTPS inspection", "HTTPS 검사 켜기"),
                self.text(
                    "Available after macOS trusts the certificate.",
                    "macOS가 인증서를 신뢰한 뒤에 진행할 수 있습니다.",
                ),
                |_| {},
            );
        }
        if has {
            components::card(ui, |ui| {
                components::section(ui, self.text("Local certificate", "로컬 인증서"));
                if trusted {
                    ui.label(
                        egui::RichText::new(self.text("Trusted by macOS", "macOS에서 신뢰함"))
                            .small()
                            .color(muted),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            free,
                            egui::Button::new(self.labeled(icons::EXPORT, "Export…", "내보내기…")),
                        )
                        .clicked()
                    {
                        next = Some((Operation::ExportCertificate, vec![]));
                    }
                    if ui
                        .add_enabled(
                            free,
                            egui::Button::new(self.labeled(
                                icons::ARROWS_CLOCKWISE,
                                "Replace…",
                                "교체…",
                            )),
                        )
                        .clicked()
                    {
                        self.confirm_certificate = Some(Operation::RotateCertificate);
                    }
                    if ui
                        .add_enabled(
                            free,
                            egui::Button::new(self.labeled(icons::TRASH, "Remove…", "제거…")),
                        )
                        .clicked()
                    {
                        self.confirm_certificate = Some(Operation::RemoveCertificate);
                    }
                });
            });
        }
        if has {
            ui.add_space(GAP_LARGE);
            self.cli_certificates_ui(ui, free, &mut next);
            self.failed_apps_ui(ui, free, &mut next);
        }
        ui.add_space(GAP_LARGE);
        components::section(ui, self.text("Excluded Apps", "제외한 앱"));
        ui.label(
            egui::RichText::new(self.text(
                "HTTPS from these apps is never inspected.",
                "이 앱들의 HTTPS 트래픽은 검사하지 않습니다.",
            ))
            .small()
            .color(muted),
        );
        let state = self.inspection.as_ref();
        let apps = state.map_or(&[][..], |state| state.apps.as_slice());
        if apps.is_empty() {
            ui.label(self.text("No apps excluded", "제외한 앱 없음"));
        }
        for app in apps {
            ui.horizontal(|ui| {
                ui.label(&app.name).on_hover_text(&app.id);
                let remove = self.text("Remove", "제거");
                if ui
                    .add_enabled(free, egui::Button::new(remove))
                    .on_hover_text(&app.name)
                    .clicked()
                {
                    next = Some((Operation::RemoveApp, app.id.clone().into_bytes()));
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    free,
                    egui::Button::new(self.labeled(icons::PLUS, "Add Apps…", "앱 추가…")),
                )
                .clicked()
            {
                next = Some((Operation::ChooseApps, vec![]));
            }
            if ui
                .add_enabled(
                    free && dirty,
                    egui::Button::new(self.labeled(
                        icons::FLOPPY_DISK,
                        "Save and Apply",
                        "저장 및 적용",
                    )),
                )
                .clicked()
            {
                next = Some((Operation::SaveApps, vec![]));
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
        if let Some(operation) = self.confirm_certificate {
            let remove = matches!(operation, Operation::RemoveCertificate);
            let modal = components::dialog(
                ui.ctx(),
                "certificate-change",
                420.0,
                if remove {
                    self.text("Remove Certificate", "인증서 제거")
                } else {
                    self.text("Replace Certificate", "인증서 교체")
                },
                |ui| {
                    ui.label(self.text(
                        "This changes the vault. Remove any separately installed trust for the old certificate in Keychain Access.",
                        "보관함이 변경됩니다. 이전 인증서에 대해 따로 설치한 신뢰 설정은 키체인 접근에서 제거하세요.",
                    ));
                    components::dialog_buttons(ui, |ui| {
                        let label = if remove {
                            self.text("Remove Certificate", "인증서 제거")
                        } else {
                            self.text("Replace Certificate", "인증서 교체")
                        };
                        let confirm = ui.add(components::danger(ui, label)).clicked();
                        let cancel = ui.button(self.text("Cancel", "취소")).clicked();
                        (cancel, confirm)
                    })
                },
            );
            let (cancel, confirm) = modal.inner;
            if cancel || confirm || modal.should_close() {
                self.confirm_certificate = None;
            }
            if confirm {
                next = Some((operation, vec![]));
            }
        }
        if let Some((operation, payload)) = next {
            self.send(operation, &payload);
        }
    }

    fn cli_certificates_ui(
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
                egui::RichText::new(self.text("Command-line certificates", "명령줄 인증서"))
                    .size(16.0)
                    .strong(),
            );
            for (operation, label, examples, mut enabled, status, target) in [
                (
                    Operation::SetNodeTrust,
                    self.text("Node.js · Trust local CA", "Node.js · 로컬 CA 신뢰"),
                    self.text("e.g. npm, Node.js scripts", "예: npm, Node.js 스크립트"),
                    state.node_trust,
                    state.node_state.as_str(),
                    state.node_target.as_str(),
                ),
                (
                    Operation::SetUvTrust,
                    self.text("uv · Use macOS certificates", "uv · macOS 인증서 사용"),
                    self.text(
                        "e.g. uv sync, uv pip install",
                        "예: uv sync, uv pip install",
                    ),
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
                        "conflict" => (
                            Tone::Warning,
                            self.text("Existing setting kept", "기존 설정 유지"),
                        ),
                        "unsupported" => (
                            Tone::Warning,
                            self.text("Unsupported shell", "지원하지 않는 셸"),
                        ),
                        "failed" => (
                            Tone::Critical,
                            self.text("Check shell file permissions", "셸 파일 권한 확인"),
                        ),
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
                egui::RichText::new(self.text(
                    "Open a new terminal after changing Node.js or uv settings.",
                    "Node.js 또는 uv 설정을 변경한 뒤 새 터미널을 여세요.",
                ))
                .small()
                .color(colors.muted),
            );
            ui.separator();
            self.requests_ui(ui, free);
        });
    }

    fn requests_ui(&self, ui: &mut egui::Ui, free: bool) {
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
                    egui::Button::new(self.labeled(
                        icons::COPY,
                        "Copy setup command",
                        "설정 명령 복사",
                    )),
                )
                .on_hover_text(self.text(
                    "Run in your script’s Python environment to create requests-ca.pem. After replacing the local CA, move the old file and export again.",
                    "스크립트의 Python 환경에서 실행하면 requests-ca.pem을 만듭니다. 로컬 CA를 교체했다면 기존 파일을 옮기고 다시 내보내세요.",
                ))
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
                .button(self.labeled(
                    icons::COPY,
                    "Copy run command",
                    "실행 명령 복사",
                ))
                .on_hover_text(self.text(
                    "Replace your_script.py with your script path.",
                    "your_script.py를 실행할 스크립트 경로로 바꾸세요.",
                ))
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
    fn failed_apps_ui(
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
                egui::RichText::new(self.text("Apps whose inspection failed", "검사에 실패한 앱"))
                    .size(16.0)
                    .bold(),
            );
            ui.label(
                egui::RichText::new(self.text(
                    "These apps may reject the local certificate. Exclude one to let its HTTPS pass untouched. Open a connection to see why it failed.",
                    "이 앱들은 로컬 인증서를 거부했을 수 있습니다. 제외하면 HTTPS가 그대로 통과합니다. 연결을 열어 실패 이유를 볼 수 있습니다.",
                ))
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
                                egui::Button::new(self.labeled(
                                    icons::SHIELD_SLASH,
                                    "Exclude",
                                    "제외",
                                )),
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
    fn protocol_label(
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
            _ if transport == "TCP" => self
                .text(
                    "TCP · Application protocol unknown",
                    "TCP · 응용 프로토콜 알 수 없음",
                )
                .to_owned(),
            _ => transport.to_owned(),
        };
        (label.clone(), label)
    }

    /// Per-row menu: copy, block, exclude, and open details.
    #[allow(clippy::too_many_arguments)]
    fn row_menu(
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
                .button(self.labeled(icons::COPY, "Copy name or address", "이름·주소 복사"))
                .clicked()
            {
                *action = Some(RowAction::Copy(endpoint.to_owned()));
                ui.close();
            }
            if !host.is_empty()
                && ui
                    .button(self.labeled(icons::COPY, "Copy IP address", "IP 주소 복사"))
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
                        .button(self.labeled(
                            icons::PROHIBIT,
                            "Block this domain",
                            "이 도메인 차단",
                        ))
                        .clicked()
                {
                    *action = Some(RowAction::Block(host.to_owned()));
                    ui.close();
                }
                if !ip.is_empty()
                    && ui
                        .button(self.labeled(
                            icons::PROHIBIT,
                            "Block this IP address",
                            "이 IP 주소 차단",
                        ))
                        .clicked()
                {
                    *action = Some(RowAction::Block(ip.to_owned()));
                    ui.close();
                }
            })
            .response
            .on_disabled_hover_text(self.text(
                "Save the blocked list before adding another entry.",
                "항목을 추가하기 전에 차단 목록을 저장하세요.",
            ));
            if ui
                .button(self.labeled(
                    icons::SHIELD_SLASH,
                    "Exclude this app from inspection",
                    "이 앱은 검사에서 제외",
                ))
                .clicked()
            {
                *action = Some(RowAction::Exclude(app.to_owned()));
                ui.close();
            }
            if flow_id.is_some() {
                ui.separator();
                if ui
                    .button(self.labeled(icons::LIST_MAGNIFYING_GLASS, "Details", "자세히"))
                    .clicked()
                {
                    *action = Some(RowAction::Toggle(flow_id, has_body));
                    ui.close();
                }
            }
        })
        .response
        .on_hover_text(self.text("Actions", "작업"));
    }

    fn apply_row_action(&mut self, ui: &egui::Ui, action: RowAction) {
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
                self.row_notice =
                    Some((Tone::Good, self.text("Copied.", "복사했습니다.").to_owned()));
            }
            RowAction::Block(domain) => self.send(Operation::BlockDomain, domain.as_bytes()),
            RowAction::Exclude(app) => {
                self.send(Operation::ExcludeApp, app.as_bytes());
                self.row_notice_at = Some(Instant::now());
                self.row_notice = Some((
                    Tone::Good,
                    self.text(
                        "App excluded. It is no longer inspected on new connections.",
                        "앱을 제외했습니다. 새 연결부터 검사하지 않습니다.",
                    )
                    .to_owned(),
                ));
            }
        }
    }

    /// Opened connection: protocol, TLS session, and the request kept for ten minutes.
    #[allow(clippy::too_many_arguments)]
    fn details_ui(
        &self,
        ui: &mut egui::Ui,
        history: &Snapshot,
        app: &str,
        endpoint: &str,
        ip: &str,
        protocol: &str,
        recorded_at: &str,
        state: &str,
        reason: &str,
        has_body: bool,
        process: &str,
    ) {
        let colors = theme::palette(ui);
        components::card(ui, |ui| {
            let failed = state == "inspectionFailed";
            let mut rows = vec![
                (self.text("Destination", "대상"), endpoint.to_owned()),
                (self.text("IP address", "IP 주소"), ip.to_owned()),
                (self.text("App", "앱"), {
                    let name = history.app_name(app);
                    if name == app {
                        app.to_owned()
                    } else {
                        format!("{name} ({app})")
                    }
                }),
                (self.text("Protocol", "프로토콜"), protocol.to_owned()),
                (self.text("Time", "시간"), recorded_at.to_owned()),
            ];
            if let Ok(process) = serde_json::from_str::<HashMap<String, String>>(process) {
                for (key, label) in [
                    ("pid", self.text("Process ID", "프로세스 ID")),
                    ("executable", self.text("Executable", "실행 파일")),
                    ("parent", self.text("Parent process", "부모 프로세스")),
                    ("bundleId", self.text("Bundle ID", "번들 ID")),
                    ("signingId", self.text("Signing ID", "서명 ID")),
                ] {
                    if let Some(value) = process.get(key) {
                        rows.push((label, value.to_owned()));
                    }
                }
                if !process.contains_key("signingId") {
                    rows.push((
                        self.text("Identification", "식별 상태"),
                        if process.contains_key("pid") {
                            self.text(
                                "Process found, signing ID unavailable",
                                "프로세스 확인됨, 서명 ID 없음",
                            )
                        } else {
                            self.text("Socket owner unavailable", "소켓 소유자 확인 실패")
                        }
                        .to_owned(),
                    ));
                }
            }
            if failed {
                rows.push((
                    self.text("Why it failed", "실패 이유"),
                    if reason.is_empty() {
                        self.text("Not recorded", "기록되지 않음").to_owned()
                    } else {
                        reason.to_owned()
                    },
                ));
            }
            ui.spacing_mut().interact_size.y = 22.0;
            egui::Grid::new(("flow-details", endpoint, ip))
                .num_columns(2)
                .spacing(egui::vec2(GAP_LARGE, 6.0))
                .show(ui, |ui| {
                    for (name, value) in &rows {
                        ui.label(egui::RichText::new(*name).small().color(colors.muted));
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::Label::new(egui::RichText::new(value).small())
                                    .selectable(true)
                                    .wrap(),
                            );
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(icons::COPY).color(colors.muted),
                                    )
                                    .frame(false),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(self.text("Copy", "복사"))
                                .clicked()
                            {
                                ui.ctx().copy_text(value.clone());
                            }
                        });
                        ui.end_row();
                    }
                });
            if state == "inspected" || (failed && has_body) {
                ui.add_space(GAP);
                ui.label(
                    egui::RichText::new(self.text(
                        "Request · 10 min retention · Credentials hidden",
                        "요청 · 10분 보관 · 인증 정보 가림",
                    ))
                    .small()
                    .color(colors.muted),
                );
                match (&self.flow_body, has_body) {
                    (_, false) | (None, _) => {
                        ui.label(self.text(
                            "The request was removed after 10 minutes or is not available.",
                            "10분이 지나 삭제되었거나 보관되지 않았습니다.",
                        ));
                    }
                    (Some((_, None)), _) => {
                        ui.spinner();
                    }
                    (Some((_, Some(text))), _) if text.is_empty() => {
                        ui.label(self.text("No request text.", "요청 내용이 없습니다."));
                    }
                    (Some((id, Some(preview))), _) => {
                        preview.show(ui, *id, |english, korean| self.text(english, korean));
                    }
                }
            }
        });
        ui.add_space(GAP);
    }

    fn close_connection(&mut self) {
        self.expanded = None;
        self.selected_connection = None;
        self.flow_body = None;
    }

    fn connection_panel(&mut self, ui: &mut egui::Ui) {
        let (Some(history), Some(saved)) = (&self.history, &self.selected_connection) else {
            return;
        };
        let row = history
            .recent
            .iter()
            .find(|row| row.8 == saved.8)
            .unwrap_or(saved);
        let Connection(time, app, host, ip, transport, _, state, _, id, detail, has_body, process) =
            row;
        let current_time = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok();
        let expired = time
            .parse::<u64>()
            .ok()
            .zip(current_time)
            .is_some_and(|(recorded, now)| now.as_secs().saturating_sub(recorded) > 600);
        if expired {
            self.flow_body = None;
        }
        let (_, protocol) = self.protocol_label(
            state,
            &transport.to_ascii_uppercase(),
            !host.is_empty(),
            detail,
        );
        let wide = ui.available_width() >= 740.0;
        let axis = if wide {
            ui.available_width()
        } else {
            ui.available_height()
        };
        let id_salt = ("connection-split", wide, self.details_enlarged);
        let panel = if wide {
            egui::Panel::right(id_salt)
        } else {
            egui::Panel::bottom(id_salt)
        };
        let panel = if self.details_enlarged {
            panel.exact_size(axis * if wide { 0.60 } else { 0.55 })
        } else if wide {
            panel
                .default_size(axis * 0.46)
                .size_range(320.0..=(axis - 300.0).min(axis * 0.60))
        } else {
            panel
                .default_size(axis * 0.40)
                .size_range(axis * 0.3..=axis * 0.55)
        };
        let destination = if host.is_empty() { ip } else { host };
        let (close, resize) = panel
            .resizable(!self.details_enlarged)
            .show(ui, |ui| {
                let mut close = false;
                let mut resize = false;
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 30.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        close = components::icon_button(
                            ui,
                            true,
                            icons::X,
                            self.text("Close details", "상세 닫기"),
                        );
                        let (icon, label) = if self.details_enlarged {
                            (
                                icons::ARROWS_IN,
                                self.text("Restore details size", "상세 크기 복원"),
                            )
                        } else {
                            (icons::ARROWS_OUT, self.text("Enlarge details", "상세 확대"))
                        };
                        resize = components::icon_button(ui, true, icon, label);
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), 30.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                let heading = format!(
                                    "{} · {destination}",
                                    self.text("Connection details", "연결 상세")
                                );
                                ui.add(
                                    egui::Label::new(egui::RichText::new(&heading).strong())
                                        .truncate(),
                                )
                                .on_hover_text(heading);
                            },
                        );
                    },
                );
                egui::ScrollArea::vertical()
                    .id_salt(("connection-details", id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.details_ui(
                            ui,
                            history,
                            app,
                            destination,
                            ip,
                            &protocol,
                            history.dates.get(time).unwrap_or(time),
                            state,
                            if state == "inspectionFailed" {
                                detail
                            } else {
                                ""
                            },
                            has_body == "1" && !expired,
                            process,
                        );
                    });
                (close, resize)
            })
            .inner;
        if resize {
            self.details_enlarged = !self.details_enlarged;
            ui.ctx().request_repaint();
        }
        if close {
            self.close_connection();
        } else if let Some(id) = self
            .expanded
            .filter(|_| has_body == "1" && !expired && self.flow_body.is_none())
        {
            self.flow_body = Some((id, None));
            self.send(Operation::FlowBody, id.to_string().as_bytes());
        }
    }

    fn history_ui(&mut self, ui: &mut egui::Ui) {
        self.connection_panel(ui);
        let Some(history) = &self.history else { return };
        let all = self.text("All Apps", "모든 앱");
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
                    self.text("Clear History…", "기록 지우기…"),
                );
                refresh = components::icon_button(
                    ui,
                    free,
                    icons::ARROWS_CLOCKWISE,
                    self.text("Refresh History", "기록 새로 고침"),
                );
            });
        });
        if selection != self.history_app {
            self.history_app = selection;
            self.history_limit = HISTORY_PAGE_SIZE;
        }
        if history.recent.len() >= 120 {
            ui.label(
                egui::RichText::new(self.text("Latest 120 connections", "최근 연결 120개"))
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
            ui.label(self.text("No connections recorded.", "기록된 연결이 없습니다."));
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
                                    self.text("m ", "분 "),
                                    self.text("s ago", "초 전"),
                                )
                            } else if elapsed > 0 {
                                format!("{elapsed}{}", self.text("s ago", "초 전"))
                            } else {
                                self.text("Just now", "방금").to_owned()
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
                                                &self.labeled(icons::PROHIBIT, "Blocked", "차단됨"),
                                                Tone::Critical,
                                            ),
                                            "inspected" => components::badge(
                                                ui,
                                                &self.labeled(
                                                    icons::SHIELD_CHECK,
                                                    "Inspected",
                                                    "검사됨",
                                                ),
                                                Tone::Good,
                                            ),
                                            "inspectionFailed" => components::badge(
                                                ui,
                                                &self.labeled(
                                                    icons::WARNING,
                                                    "Inspection failed",
                                                    "검사 실패",
                                                ),
                                                Tone::Warning,
                                            ),
                                            _ => {}
                                        }
                                        if !compact && *tracker == "1" {
                                            components::badge(
                                                ui,
                                                &self.labeled(icons::EYE, "Tracker", "추적기"),
                                                Tone::Warning,
                                            );
                                        }
                                        if !compact && state == "inspected" && matches != "0" {
                                            components::badge(
                                                ui,
                                                &format!(
                                                    "{} {matches}",
                                                    self.text("Data rule", "개인정보 규칙")
                                                ),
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
                    egui::CollapsingHeader::new(
                        self.text("Connections by IP and Protocol", "IP와 프로토콜별 연결"),
                    )
                    .show(ui, |ui| {
                        for (ip, transport, count) in &history.stats {
                            ui.label(format!("{ip} · {transport}: {count}"));
                        }
                    });
                }
                rows.count() > self.history_limit
                    && ui
                        .button(self.labeled(
                            icons::CARET_DOWN,
                            "Show More Connections",
                            "연결 더 보기",
                        ))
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

    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    fn labeled(&self, icon: &str, english: &'static str, korean: &'static str) -> String {
        format!("{icon} {}", self.text(english, korean))
    }

    /// Status for the HTTPS Inspection tab, readable without opening it.
    pub fn inspection_status(&self) -> Option<(Tone, &'static str)> {
        let state = self.inspection.as_ref().filter(|_| self.unlocked)?;
        Some(if state.enabled && state.trust == "trusted" {
            (
                Tone::Good,
                self.text("HTTPS inspection is on", "HTTPS 검사 켜짐"),
            )
        } else if !state.has_certificate || state.trust != "trusted" {
            (
                Tone::Warning,
                self.text("Setup is not finished", "설정이 끝나지 않았습니다"),
            )
        } else {
            (
                Tone::Neutral,
                self.text("HTTPS inspection is off", "HTTPS 검사 꺼짐"),
            )
        })
    }

    pub fn set_korean(&mut self, korean: bool) {
        self.korean = korean;
    }

    fn text(&self, english: &'static str, korean: &'static str) -> &'static str {
        if self.korean {
            korean
        } else {
            english
        }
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
                    self.text("Clear connection history?", "연결 기록을 지울까요?"),
                    |ui| {
                        ui.label(self.text(
                            "This removes the stored connections and usage totals from the vault. It cannot be undone.",
                            "보관함에 저장된 연결 기록과 사용량 합계가 삭제됩니다. 되돌릴 수 없습니다.",
                        ));
                        components::dialog_buttons(ui, |ui| {
                            if ui
                                .add(components::danger(
                                    ui,
                                    self.text("Clear History", "기록 지우기"),
                                ))
                                .clicked()
                            {
                                self.confirm_clear = false;
                                self.send(Operation::ClearHistory, &[]);
                            }
                            if ui.button(self.text("Cancel", "취소")).clicked() {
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
                self.text("Set Vault Password", "보관함 암호 설정")
            } else {
                self.text("Unlock Vault", "보관함 잠금 해제")
            };
            let hint = self.text("Vault Password", "보관함 암호");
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
                                            self.text(
                                                "Use at least 12 characters.",
                                                "12자 이상을 사용하세요.",
                                            )
                                        } else {
                                            self.text(
                                            "Enter the vault password to view history and rules.",
                                            "기록과 규칙을 보려면 보관함 암호를 입력하세요.",
                                        )
                                        };
                                        ui.label(egui::RichText::new(subtitle).color(muted));
                                    });
                                    ui.add_space(GAP);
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
                                                egui::RichText::new(self.text(
                                                    "or use your vault password",
                                                    "또는 보관함 암호 사용",
                                                ))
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
                                            self.text("Confirm Password", "암호 확인");
                                        ui.add_enabled(
                                            !self.busy,
                                            egui::TextEdit::singleline(&mut *self.confirmation)
                                                .hint_text(confirmation)
                                                .password(hidden)
                                                .desired_width(width)
                                                .margin(egui::Margin::symmetric(10, 8)),
                                        );
                                    }
                                    let reveal = self.text("Show password", "암호 표시");
                                    ui.checkbox(&mut self.show_password, reveal);
                                    if can_enroll {
                                        let label = self.text(
                                            "Enable Touch ID on this Mac",
                                            "이 Mac에서 Touch ID 사용",
                                        );
                                        ui.checkbox(&mut self.enroll_touch_id, label);
                                    }
                                    components::notice(
                                        ui,
                                        self.caps_lock.then(|| {
                                            (
                                                Tone::Warning,
                                                icons::WARNING,
                                                self.text(
                                                    "Caps Lock is on",
                                                    "Caps Lock이 켜져 있습니다",
                                                ),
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
                                            let reset = self.text("Reset Vault…", "보관함 초기화…");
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
                    self.text(
                        "Permanently reset the vault?",
                        "보관함을 영구적으로 초기화할까요?",
                    ),
                    |ui| {
                        ui.label(self.text(
                            "This deletes your connection history, rules, and local CA private key. You'll need to create a new password. Any separately installed certificate trust must be removed in Keychain Access.",
                            "연결 기록, 규칙, 로컬 CA 개인 키가 삭제됩니다. 새 암호를 만들어야 합니다. 따로 설치한 인증서 신뢰 설정은 키체인 접근에서 제거해야 합니다.",
                        ));
                        components::dialog_buttons(ui, |ui| {
                            let delete = ui
                                .add(components::danger(
                                    ui,
                                    self.text("Delete Vault Data", "보관함 데이터 삭제"),
                                ))
                                .clicked();
                            let cancel = ui.button(self.text("Cancel", "취소")).clicked();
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
        } else if !self.busy && ui.button(self.text("Check Vault", "보관함 확인")).clicked() {
            self.send(Operation::Status, &[]);
        }
        if self.failed {
            ui.label(self.text(
                "The vault action failed. Try again.",
                "보관함 작업에 실패했습니다. 다시 시도하세요.",
            ));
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
