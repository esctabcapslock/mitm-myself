//! Calls into the bundled Swift bridge (`macos/App/VaultBridge.swift`) and its replies.
use eframe::egui;
use libloading::Library;
use std::{ffi::c_void, ptr::NonNull, sync::mpsc::Sender};

type Callback = unsafe extern "C" fn(*const u8, usize, *mut c_void);
type Request = unsafe extern "C" fn(NonNull<c_void>, u32, *const u8, usize, *mut c_void, Callback);

/// Request codes. `VaultBridge.swift` uses the same numbers.
#[derive(Clone, Copy)]
pub(super) enum Operation {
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

impl Operation {
    pub(super) fn is_monitoring(self) -> bool {
        matches!(
            self,
            Self::MonitoringStatus | Self::StartMonitoring | Self::StopMonitoring
        )
    }

    pub(super) fn is_inspection(self) -> bool {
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

    pub(super) fn is_list(self) -> bool {
        (Self::LoadList as u32..=Self::UpdateDomains as u32).contains(&(self as u32))
    }
}

pub(super) struct Session {
    pub(super) handle: NonNull<c_void>,
    pub(super) request: Request,
    pub(super) disconnect: unsafe extern "C" fn(NonNull<c_void>),
    // The bridge can call back after the UI is closed, so its executable code stays mapped.
    pub(super) _library: &'static Library,
}

impl Session {
    pub(super) fn open() -> Result<Self, String> {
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

pub(super) type Reply = (Operation, Option<u64>, Option<Vec<u8>>);

pub(super) struct Pending {
    pub(super) sender: Sender<Reply>,
    pub(super) flow_id: Option<u64>,
    pub(super) operation: Operation,
    pub(super) context: egui::Context,
}

pub(super) unsafe extern "C" fn receive(bytes: *const u8, count: usize, pending: *mut c_void) {
    // The bridge invokes the callback once and keeps the reply bytes valid during this call.
    let pending = unsafe { Box::from_raw(pending.cast::<Pending>()) };
    let data =
        (!bytes.is_null()).then(|| unsafe { std::slice::from_raw_parts(bytes, count).to_vec() });
    let _ = pending
        .sender
        .send((pending.operation, pending.flow_id, data));
    pending.context.request_repaint();
}
