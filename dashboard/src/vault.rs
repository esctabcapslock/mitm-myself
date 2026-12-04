use eframe::egui;
use egui_phosphor::regular as icons;
use libloading::Library;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap},
    ffi::c_void,
    ptr::NonNull,
    sync::mpsc::{self, Receiver, Sender},
    time::{Duration, Instant},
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
    OpenKeychain = 16,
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
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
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
    }

    fn is_list(self) -> bool {
        (Self::LoadList as u32..=Self::UpdateDomains as u32).contains(&(self as u32))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectionState {
    has_certificate: bool,
    trust: String,
    enabled: bool,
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

#[derive(Deserialize)]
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

struct Pending {
    sender: Sender<(Operation, Option<Vec<u8>>)>,
    operation: Operation,
    context: egui::Context,
}

unsafe extern "C" fn receive(bytes: *const u8, count: usize, pending: *mut c_void) {
    // The bridge invokes the callback once and keeps the reply bytes valid during this call.
    let pending = unsafe { Box::from_raw(pending.cast::<Pending>()) };
    let data =
        (!bytes.is_null()).then(|| unsafe { std::slice::from_raw_parts(bytes, count).to_vec() });
    let _ = pending.sender.send((pending.operation, data));
    pending.context.request_repaint();
}

pub struct Vault {
    session: Session,
    context: egui::Context,
    sender: Sender<(Operation, Option<Vec<u8>>)>,
    receiver: Receiver<(Operation, Option<Vec<u8>>)>,
    busy: bool,
    monitoring_pending: bool,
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
    tab: Tab,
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
    list_loaded: bool,
    list_draft: String,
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
            tab: Tab::Connections,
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
            list_loaded: false,
            list_draft: String::new(),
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
        } else if operation.is_monitoring() {
            self.monitoring_pending = true;
        } else if operation.is_inspection() {
            self.inspection_pending = true;
        } else if operation.is_list() {
            self.list_pending = true;
        } else {
            self.busy = true;
            self.failed = false;
        }
        let pending = Box::new(Pending {
            sender: self.sender.clone(),
            operation,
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
        for (operation, data) in received {
            if operation.is_monitoring() {
                self.monitoring_pending = false;
                self.monitor_refresh_at = Instant::now() + Duration::from_secs(1);
                self.monitoring = data.and_then(|value| serde_json::from_slice(&value).ok());
                self.monitoring_failed = self.monitoring.is_none();
                continue;
            }
            if matches!(operation, Operation::CapsLock) {
                self.caps_lock = data.is_some_and(|value| value == [1]);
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
                self.inspection_pending = false;
                self.inspection_refresh_at = Instant::now() + Duration::from_secs(1);
                if let Some(state) = data.and_then(|value| serde_json::from_slice(&value).ok()) {
                    self.inspection = Some(state);
                }
                continue;
            }
            self.busy = false;
            self.failed = data.is_none();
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
                    self.history_limit = HISTORY_PAGE_SIZE;
                    self.access = None;
                    self.inspection = None;
                    self.list_loaded = false;
                    self.list_draft.clear();
                    self.list_status.clear();
                    self.tab = Tab::Connections;
                }
                Operation::Lock => {}
                Operation::ClearHistory if data.is_some() => {
                    self.history = Some(Snapshot::default());
                    self.history_app = None;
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

    pub fn monitoring_ui(&mut self, ui: &mut egui::Ui) {
        self.update();
        if !self.monitoring_pending {
            if let Some(delay) = self
                .monitor_refresh_at
                .checked_duration_since(Instant::now())
            {
                ui.ctx().request_repaint_after(delay);
            } else {
                self.send(Operation::MonitoringStatus, &[]);
            }
        }

        let state = self.monitoring.as_ref();
        let active = state.is_some_and(|state| state.active);
        let changing = state.is_some_and(|state| state.busy);
        let update = state.is_some_and(|state| state.update_available);
        let can_change = state.is_some() && !changing && !self.monitoring_pending;
        ui.horizontal_wrapped(|ui| {
            let color = if active {
                egui::Color32::from_rgb(46, 161, 73)
            } else {
                ui.visuals().weak_text_color()
            };
            let icon = if active {
                icons::CHECK_CIRCLE
            } else {
                icons::MINUS_CIRCLE
            };
            ui.colored_label(color, icon);
            let status = if active {
                self.text("Monitoring is on", "모니터링 켜짐")
            } else {
                self.text("Monitoring is off", "모니터링 꺼짐")
            };
            ui.label(status);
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
            if ui
                .add_enabled(can_change, egui::Button::new(command))
                .clicked()
            {
                if active {
                    self.send(Operation::StopMonitoring, &[]);
                } else if update {
                    self.confirm_helper_update = true;
                } else {
                    self.send(Operation::StartMonitoring, &[]);
                }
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
            ui.allocate_ui(egui::vec2(18.0, 18.0), |ui| {
                if changing {
                    ui.spinner();
                }
            });
        });
        if self.confirm_helper_update {
            self.helper_update_ui(ui);
        }
        if self.monitoring_failed {
            ui.label(self.text(
                "Could not check monitoring status.",
                "모니터링 상태를 확인할 수 없습니다.",
            ));
        } else if let Some(error) = self
            .monitoring
            .as_ref()
            .and_then(|state| state.error.as_ref())
        {
            ui.label(error);
        }
    }

    fn helper_update_ui(&mut self, ui: &mut egui::Ui) {
        let Some(state) = self.monitoring.as_ref() else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("helper-update")).show(ui.ctx(), |ui| {
            ui.heading(self.text("Update Helper", "모니터링 서비스 업데이트"));
            for (title, build) in [
                (self.text("Installed", "설치됨"), state.installed.as_ref()),
                (self.text("New", "새 버전"), Some(&state.bundled)),
            ] {
                ui.strong(title);
                let unknown = self.text("Unknown", "알 수 없음");
                for (label, value) in [
                    (
                        self.text("Version", "버전"),
                        build.and_then(|b| b.version.as_deref()),
                    ),
                    (
                        self.text("Build identifier", "빌드 식별자"),
                        build.and_then(|b| b.identifier.as_deref()),
                    ),
                    (
                        self.text("Date", "시점"),
                        build.and_then(|b| b.date.as_deref()),
                    ),
                ] {
                    ui.label(format!("{label} · {}", value.unwrap_or(unknown)));
                }
            }
            ui.horizontal(|ui| {
                let cancel = ui.button(self.text("Cancel", "취소")).clicked();
                let update = ui
                    .add_enabled(
                        !self.monitoring_pending && !state.busy,
                        egui::Button::new(self.text("Update and Start", "업데이트 및 시작")),
                    )
                    .clicked();
                (cancel, update)
            })
            .inner
        });
        let (cancel, update) = modal.inner;
        if cancel || update || modal.should_close() {
            self.confirm_helper_update = false;
        }
        if update {
            self.send(Operation::StartMonitoring, &[]);
        }
    }

    fn bars_ui(&self, ui: &mut egui::Ui, values: &[f64], tip: impl Fn(usize) -> String) -> f64 {
        let peak = values.iter().copied().fold(0.0, f64::max).max(1.0);
        let (rect, response) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(240.0), 96.0),
            egui::Sense::hover(),
        );
        let color = ui.visuals().selection.bg_fill;
        let slot = rect.width() / values.len() as f32;
        for (index, value) in values.iter().enumerate() {
            let height = rect.height() * (*value / peak) as f32;
            let x = rect.left() + slot * index as f32;
            let bar = egui::Rect::from_min_max(
                egui::pos2(x + 0.5, rect.bottom() - height.max(1.0)),
                egui::pos2(x + slot - 0.5, rect.bottom()),
            );
            ui.painter().rect_filled(bar, 0.0, color);
        }
        ui.painter().line_segment(
            [rect.left_bottom(), rect.right_bottom()],
            ui.visuals().widgets.noninteractive.fg_stroke,
        );
        if let Some(pointer) = response.hover_pos() {
            let index = (((pointer.x - rect.left()) / slot) as usize).min(values.len() - 1);
            response.on_hover_text(tip(index));
        }
        peak
    }

    fn ranking_ui(&self, ui: &mut egui::Ui, title: &str, rows: &[(String, u64)]) {
        ui.strong(title);
        let top = rows.iter().map(|row| row.1).max().unwrap_or(0).max(1);
        for (name, value) in rows {
            ui.horizontal(|ui| {
                ui.add_sized([180.0, 18.0], egui::Label::new(name.as_str()).truncate());
                ui.add(
                    egui::ProgressBar::new(*value as f32 / top as f32)
                        .text(value.to_string())
                        .desired_width(200.0),
                );
            });
        }
        ui.add_space(8.0);
    }

    fn charts_ui(&self, ui: &mut egui::Ui) {
        let count = |value: &str| value.parse::<u64>().unwrap_or(0);
        ui.strong(self.text(
            "System IP packets · current session",
            "시스템 IP 패킷 · 현재 세션",
        ));
        let packets = self
            .monitoring
            .as_ref()
            .and_then(|state| state.packets.as_ref());
        let unavailable = self.text("Unavailable", "사용할 수 없음");
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} {}",
                self.text("Packets", "패킷"),
                packets.map_or(unavailable.to_owned(), |p| p.packets.to_string())
            ));
            ui.label(format!(
                "{} {}",
                self.text("Total IP bytes", "총 IP 바이트"),
                packets.map_or(unavailable.to_owned(), |p| p.ip_bytes.to_string())
            ));
            ui.label(format!(
                "{} {}",
                self.text("Average packet size (bytes)", "평균 패킷 크기(바이트)"),
                packets
                    .filter(|p| p.packets > 0)
                    .map_or(unavailable.to_owned(), |p| format!(
                        "{:.1}",
                        p.ip_bytes as f64 / p.packets as f64
                    ))
            ));
        });
        ui.add_space(8.0);
        let sorted = |groups: &HashMap<String, u64>, name: &dyn Fn(&str) -> String| {
            let mut rows: Vec<_> = groups.iter().map(|(k, v)| (name(k), *v)).collect();
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            rows
        };
        if let Some(packets) = packets.filter(|p| !p.ip_families.is_empty()) {
            let versions = sorted(&packets.ip_families, &|k| format!("IPv{k}"));
            self.ranking_ui(
                ui,
                self.text("Packets by IP version", "IP 버전별 패킷"),
                &versions,
            );
            let protocols = sorted(&packets.ip_protocols, &|k| match k {
                "1" => "ICMP".to_owned(),
                "6" => "TCP".to_owned(),
                "17" => "UDP".to_owned(),
                "58" => "ICMPv6".to_owned(),
                other => format!("{} {other}", self.text("IP protocol", "IP 프로토콜")),
            });
            self.ranking_ui(
                ui,
                self.text("Packets by IP protocol", "IP 프로토콜별 패킷"),
                &protocols,
            );
        }
        let Some(history) = &self.history else { return };
        let Some(activity) = &history.activity else {
            ui.label(self.text("No activity recorded.", "기록된 활동이 없습니다."));
            return;
        };
        let (total, inspected, blocked) = activity
            .totals
            .first()
            .map_or((0, 0, 0), |(a, b, c)| (count(a), count(b), count(c)));
        ui.strong(self.text("Last 24 hours", "최근 24시간"));
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{} {total}", self.text("Connections:", "연결:")));
            ui.label(format!(
                "{} {inspected}",
                self.text("Inspected:", "검사됨:")
            ));
            ui.label(format!("{} {blocked}", self.text("Blocked:", "차단됨:")));
        });
        ui.add_space(8.0);
        ui.strong(self.text("Live connection rate", "실시간 연결 속도"));
        ui.label(self.text(
            "Connections per second · last 5 minutes",
            "초당 연결 수 · 최근 5분",
        ));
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
        let peak = self.bars_ui(ui, &live, |index| {
            format!("-{}s: {:.1}/s", (59 - index) * 5, live[index])
        });
        ui.horizontal(|ui| {
            ui.small(self.text("5 min ago", "5분 전"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.small(format!("{} {peak:.1}/s", self.text("Peak", "최대")));
            });
        });
        ui.add_space(8.0);
        ui.strong(self.text("Connections per hour", "시간대별 연결 수"));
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
        let peak = self.bars_ui(ui, &hours, |index| {
            format!("-{}h: {}", 23 - index, hours[index])
        });
        ui.horizontal(|ui| {
            ui.small(self.text("24h ago", "24시간 전"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.small(format!("{} {peak}", self.text("Peak", "최대")));
            });
        });
        ui.add_space(8.0);
        let rows = |rows: &[(String, String)], name: &dyn Fn(&str) -> String| {
            rows.iter()
                .map(|(k, v)| (name(k), count(v)))
                .collect::<Vec<_>>()
        };
        let same = |k: &str| k.to_owned();
        let app = |k: &str| history.app_name(k).to_owned();
        self.ranking_ui(
            ui,
            self.text("Protocols", "프로토콜"),
            &rows(&activity.protocols, &same),
        );
        self.ranking_ui(
            ui,
            self.text("IP versions", "IP 버전"),
            &rows(&activity.ip_families, &same),
        );
        self.ranking_ui(
            ui,
            self.text("Top apps", "상위 앱"),
            &rows(&activity.apps, &app),
        );
        self.ranking_ui(
            ui,
            self.text("Top destinations", "상위 대상"),
            &rows(&activity.destinations, &same),
        );
    }

    fn lists_ui(&mut self, ui: &mut egui::Ui) {
        let titles = [
            self.text("Blocked Domains", "차단 도메인"),
            self.text("Replacement Rules", "치환 규칙"),
            self.text("Inspection Rules", "검사 규칙"),
        ];
        let prompts = [
            self.text(
                "Enter one domain per line. Subdomains are blocked too. Clear all lines to disable blocking.",
                "한 줄에 도메인 하나를 입력하세요. 하위 도메인도 차단됩니다. 모든 줄을 지우면 차단이 꺼집니다.",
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
        ui.horizontal_wrapped(|ui| {
            for (index, title) in titles.iter().enumerate() {
                ui.selectable_value(&mut selection, index, *title);
            }
        });
        if selection != self.list_kind {
            self.list_kind = selection;
            self.list_loaded = false;
            self.list_draft.clear();
            self.list_status.clear();
        }
        let (code, limit) = LIST_KINDS[self.list_kind];
        ui.label(prompts[self.list_kind]);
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
                let save = self.text("Save and Apply", "저장 및 적용");
                if ui
                    .add_enabled(free && !too_long, egui::Button::new(save))
                    .clicked()
                {
                    let mut payload = vec![code];
                    payload.extend_from_slice(self.list_draft.as_bytes());
                    self.send(Operation::SaveList, &payload);
                }
            } else {
                let unlock = self.text("Unlock List", "목록 열기");
                if ui.add_enabled(free, egui::Button::new(unlock)).clicked() {
                    self.send(Operation::LoadList, &[code]);
                }
            }
            if self.list_kind == 0 {
                let update = self.text("Update List-KR", "List-KR 업데이트");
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

    fn inspection_ui(&mut self, ui: &mut egui::Ui) {
        if !self.inspection_pending {
            if let Some(delay) = self
                .inspection_refresh_at
                .checked_duration_since(Instant::now())
            {
                ui.ctx().request_repaint_after(delay);
            } else {
                self.send(Operation::InspectionStatus, &[]);
            }
        }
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
        match (has, trust.as_str()) {
            (false, _) => {
                if ui
                    .add_enabled(
                        free,
                        egui::Button::new(self.text("Set Up Certificate…", "인증서 설정…")),
                    )
                    .clicked()
                {
                    next = Some((Operation::SetUpCertificate, vec![]));
                }
            }
            (true, "missing") => {
                if ui
                    .add_enabled(
                        free,
                        egui::Button::new(self.text("Install Certificate…", "인증서 설치…")),
                    )
                    .clicked()
                {
                    next = Some((Operation::SetUpCertificate, vec![]));
                }
            }
            (true, "checking") => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(self.text(
                        "Checking certificate trust…",
                        "인증서 신뢰 상태를 확인하는 중…",
                    ));
                });
            }
            (true, "trusted") => {
                let mut value = enabled;
                if ui
                    .add_enabled(
                        free,
                        egui::Checkbox::new(
                            &mut value,
                            self.text("Enable HTTPS Inspection", "HTTPS 검사 켜기"),
                        ),
                    )
                    .changed()
                {
                    next = Some((Operation::SetInspection, vec![u8::from(value)]));
                }
            }
            (true, other) => {
                ui.label(if other == "untrusted" {
                    self.text(
                        "Certificate installed. Trust is off.",
                        "인증서가 설치되었지만 신뢰되지 않습니다.",
                    )
                } else {
                    self.text(
                        "Could not check certificate trust.",
                        "인증서 신뢰 상태를 확인할 수 없습니다.",
                    )
                });
                if ui
                    .button(self.text("Open Keychain Access", "키체인 접근 열기"))
                    .clicked()
                {
                    next = Some((Operation::OpenKeychain, vec![]));
                }
            }
        }
        if has {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        free,
                        egui::Button::new(self.text("Export Certificate…", "인증서 내보내기…")),
                    )
                    .clicked()
                {
                    next = Some((Operation::ExportCertificate, vec![]));
                }
                if ui
                    .add_enabled(
                        free,
                        egui::Button::new(self.text("Replace Certificate…", "인증서 교체…")),
                    )
                    .clicked()
                {
                    self.confirm_certificate = Some(Operation::RotateCertificate);
                }
                if ui
                    .add_enabled(
                        free,
                        egui::Button::new(self.text("Remove Certificate…", "인증서 제거…")),
                    )
                    .clicked()
                {
                    self.confirm_certificate = Some(Operation::RemoveCertificate);
                }
            });
        }
        ui.separator();
        ui.strong(self.text("Excluded Apps", "제외한 앱"));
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
                .add_enabled(free, egui::Button::new(self.text("Add Apps…", "앱 추가…")))
                .clicked()
            {
                next = Some((Operation::ChooseApps, vec![]));
            }
            if ui
                .add_enabled(
                    free && dirty,
                    egui::Button::new(self.text("Save and Apply", "저장 및 적용")),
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
            let modal =
                egui::Modal::new(egui::Id::unique("certificate-change")).show(ui.ctx(), |ui| {
                    ui.heading(if remove {
                        self.text("Remove Certificate", "인증서 제거")
                    } else {
                        self.text("Replace Certificate", "인증서 교체")
                    });
                    ui.label(self.text(
                        "This changes the vault. Remove any separately installed trust for the old certificate in Keychain Access.",
                        "보관함이 변경됩니다. 이전 인증서에 대해 따로 설치한 신뢰 설정은 키체인 접근에서 제거하세요.",
                    ));
                    ui.horizontal(|ui| {
                        let cancel = ui.button(self.text("Cancel", "취소")).clicked();
                        let confirm = ui.button(if remove {
                            self.text("Remove Certificate", "인증서 제거")
                        } else {
                            self.text("Replace Certificate", "인증서 교체")
                        });
                        (cancel, confirm.clicked())
                    })
                    .inner
                });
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

    fn history_ui(&mut self, ui: &mut egui::Ui) {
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
        egui::ComboBox::from_id_salt("history-app")
            .selected_text(selected)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut selection, None, all);
                for (name, identifier) in apps {
                    ui.selectable_value(&mut selection, Some(identifier.to_owned()), name)
                        .on_hover_text(identifier);
                }
            });
        if selection != self.history_app {
            self.history_app = selection;
            self.history_limit = HISTORY_PAGE_SIZE;
        }
        let rows = history
            .recent
            .iter()
            .filter(|row| self.history_app.as_ref().is_none_or(|app| *app == row.1));
        if rows.clone().next().is_none() {
            ui.label(self.text("No connections recorded.", "기록된 연결이 없습니다."));
            return;
        }
        let more = egui::ScrollArea::vertical()
            .show(ui, |ui| {
                ui.style_mut().interaction.selectable_labels = true;
                for Connection(time, app, host, ip, transport, tracker, state, matches, id) in
                    rows.clone().take(self.history_limit)
                {
                    let transport = transport.to_ascii_uppercase();
                    let protocol = match state.as_str() {
                        "inspected" if transport == "UDP" => "HTTP/3/UDP".to_owned(),
                        "inspected" => format!("HTTPS/{transport}"),
                        "tls" | "inspectionFailed" => format!("TLS/{transport}"),
                        _ if !host.is_empty() => format!("TLS/{transport}"),
                        _ if transport == "TCP" => self
                            .text(
                                "TCP · Application protocol unknown",
                                "TCP · 응용 프로토콜 알 수 없음",
                            )
                            .to_owned(),
                        _ => transport,
                    };
                    let endpoint = if host.is_empty() { ip } else { host };
                    ui.push_id(id, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(endpoint);
                            ui.label(protocol);
                            ui.label(history.dates.get(time).unwrap_or(time));
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(history.app_name(app)).on_hover_text(app);
                            if !host.is_empty() {
                                ui.label(ip);
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            if *tracker == "1" {
                                ui.label(self.text("Tracker", "추적기"));
                            }
                            match state.as_str() {
                                "blocked" => {
                                    ui.label(
                                        self.text(
                                            "Blocked by domain list",
                                            "도메인 목록으로 차단됨",
                                        ),
                                    );
                                }
                                "inspected" => {
                                    ui.label(self.text("Inspected", "검사됨"));
                                }
                                "inspectionFailed" => {
                                    ui.label(self.text("Inspection failed", "검사 실패"));
                                }
                                _ => {}
                            }
                            if state == "inspected" && matches != "0" {
                                ui.label(format!(
                                    "{} {matches}",
                                    self.text("Personal data rule matched:", "개인정보 규칙 일치:")
                                ));
                            }
                        });
                    });
                    ui.separator();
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
                        .button(self.text("Show More Connections", "연결 더 보기"))
                        .clicked()
            })
            .inner;
        if more {
            self.history_limit += HISTORY_PAGE_SIZE;
        }
    }

    fn text(&self, english: &'static str, korean: &'static str) -> &'static str {
        if self.korean {
            korean
        } else {
            english
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        self.update();
        if !self.unlocked {
            ui.heading(self.text("Vault", "보관함"));
        }
        if self.unlocked {
            if !self.busy && !self.confirm_clear {
                if let Some(delay) = self.refresh_at.checked_duration_since(Instant::now()) {
                    ui.ctx().request_repaint_after(delay);
                } else {
                    self.send(Operation::History, &[]);
                }
            }
            let has_history = self
                .history
                .as_ref()
                .is_some_and(|history| !history.recent.is_empty());
            ui.horizontal_wrapped(|ui| {
                let free = !self.busy;
                let refresh = format!(
                    "{} {}",
                    icons::ARROWS_CLOCKWISE,
                    self.text("Refresh History", "기록 새로 고침")
                );
                if ui.add_enabled(free, egui::Button::new(refresh)).clicked() {
                    self.send(Operation::History, &[]);
                }
                let clear = format!(
                    "{} {}",
                    icons::TRASH,
                    self.text("Clear History…", "기록 지우기…")
                );
                if ui
                    .add_enabled(free && has_history, egui::Button::new(clear))
                    .clicked()
                {
                    self.confirm_clear = true;
                }
                if self.touch_id_enabled {
                    let label = format!(
                        "{} {}",
                        icons::FINGERPRINT,
                        self.text("Disable Touch ID", "Touch ID 끄기")
                    );
                    if ui.add_enabled(free, egui::Button::new(label)).clicked() {
                        self.send(Operation::DisableTouchId, &[]);
                    }
                }
                let lock = format!(
                    "{} {}",
                    icons::LOCK,
                    self.text("Lock Vault", "보관함 잠그기")
                );
                if ui.add_enabled(free, egui::Button::new(lock)).clicked() {
                    self.send(Operation::Lock, &[]);
                }
            });
            ui.label(&self.touch_status);
            if self.confirm_clear {
                let modal =
                    egui::Modal::new(egui::Id::unique("clear_history")).show(ui.ctx(), |ui| {
                        ui.heading(self.text("Clear connection history?", "연결 기록을 지울까요?"));
                        ui.horizontal(|ui| {
                            if ui.button(self.text("Cancel", "취소")).clicked() {
                                self.confirm_clear = false;
                            }
                            if ui
                                .button(self.text("Clear History", "기록 지우기"))
                                .clicked()
                            {
                                self.confirm_clear = false;
                                self.send(Operation::ClearHistory, &[]);
                            }
                        });
                    });
                if modal.should_close() {
                    self.confirm_clear = false;
                }
            }
            let labels = [
                (Tab::Connections, self.text("Connections", "연결")),
                (Tab::Charts, self.text("Charts", "차트")),
                (Tab::Inspection, self.text("HTTPS Inspection", "HTTPS 검사")),
                (Tab::Lists, self.text("Lists and Rules", "목록과 규칙")),
            ];
            ui.horizontal_wrapped(|ui| {
                for (tab, label) in labels {
                    ui.selectable_value(&mut self.tab, tab, label);
                }
            });
            match self.tab {
                Tab::Connections => self.history_ui(ui),
                Tab::Charts => {
                    egui::ScrollArea::vertical().show(ui, |ui| self.charts_ui(ui));
                }
                Tab::Inspection => {
                    egui::ScrollArea::vertical().show(ui, |ui| self.inspection_ui(ui));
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
            let field = ui.add_enabled(
                !self.busy,
                egui::TextEdit::singleline(&mut *self.password)
                    .hint_text(hint)
                    .password(hidden),
            );
            let enter = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            if setup {
                let confirmation = self.text("Confirm Password", "암호 확인");
                ui.add_enabled(
                    !self.busy,
                    egui::TextEdit::singleline(&mut *self.confirmation)
                        .hint_text(confirmation)
                        .password(hidden),
                );
                ui.label(self.text("Use at least 12 characters.", "12자 이상을 사용하세요."));
            }
            let reveal = self.text("Show password", "암호 표시");
            ui.checkbox(&mut self.show_password, reveal);
            if can_enroll {
                let label = self.text("Enable Touch ID on this Mac", "이 Mac에서 Touch ID 사용");
                ui.checkbox(&mut self.enroll_touch_id, label);
            }
            ui.allocate_ui(egui::vec2(ui.available_width(), 18.0), |ui| {
                if self.caps_lock {
                    ui.label(format!(
                        "{} {}",
                        icons::WARNING,
                        self.text("Caps Lock is on", "Caps Lock이 켜져 있습니다")
                    ));
                }
            });
            let enabled = !self.busy
                && !self.password.is_empty()
                && self.password.len() <= 1024
                && (!setup
                    || (self.password.chars().count() >= 12
                        && *self.password == *self.confirmation));
            if ui
                .add_enabled(enabled, egui::Button::new(caption))
                .clicked()
                || (enabled && enter)
            {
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
            if touch_id
                && ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(format!("{} Touch ID", icons::FINGERPRINT)),
                    )
                    .clicked()
            {
                self.send(Operation::TouchId, &[]);
            }
            if resettable {
                let reset = self.text("Reset Vault…", "보관함 초기화…");
                if ui
                    .add_enabled(!self.busy, egui::Button::new(reset))
                    .clicked()
                {
                    self.confirm_reset = true;
                }
            }
            if self.confirm_reset {
                let modal = egui::Modal::new(egui::Id::unique("reset-vault")).show(ui.ctx(), |ui| {
                    ui.heading(self.text("Permanently reset the vault?", "보관함을 영구적으로 초기화할까요?"));
                    ui.label(self.text(
                        "This deletes your connection history, rules, and local CA private key. You'll need to create a new password. Any separately installed certificate trust must be removed in Keychain Access.",
                        "연결 기록, 규칙, 로컬 CA 개인 키가 삭제됩니다. 새 암호를 만들어야 합니다. 따로 설치한 인증서 신뢰 설정은 키체인 접근에서 제거해야 합니다.",
                    ));
                    ui.horizontal(|ui| {
                        let cancel = ui.button(self.text("Cancel", "취소")).clicked();
                        let delete = ui.button(self.text("Delete Vault Data", "보관함 데이터 삭제")).clicked();
                        (cancel, delete)
                    }).inner
                });
                let (cancel, delete) = modal.inner;
                if cancel || delete || modal.should_close() {
                    self.confirm_reset = false;
                }
                if delete {
                    self.send(Operation::Reset, &[]);
                }
            }
            ui.label(&self.touch_status);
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

#[cfg(test)]
mod tests {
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
            r#"{"recent":[["100","org.example.client","example.test","192.0.2.1","tcp","0","inspected","2","7"]],"stats":[["192.0.2.1","tcp","3"]],"activity":{"liveEnd":"305","live":[["300","10"]],"hourStart":"3600","hourly":[["3600","2"]],"totals":[["2","1","0"]],"protocols":[["TCP","2"]],"ipFamilies":[["IPv4","2"]],"apps":[["org.example.client","2"]],"destinations":[["example.test","2"]]},"appNames":{"org.example.client":"Example Client"},"dates":{"100":"Jan 1, 1970 at 00:01:40"}}"#,
        )?;
        let Connection(time, app, host, ip, transport, _, state, matches, _) = &snapshot.recent[0];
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
