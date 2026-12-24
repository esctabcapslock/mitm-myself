//! C ABI for the vault. `native/Engine.h` declares these functions.
use super::{
    database::Database,
    detail::{clipped, stored_reason},
    exchange::{HttpsExchange, RequestSeen},
    Vault,
};
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    net::{TcpStream, UdpSocket},
    os::{fd::BorrowedFd, unix::net::UnixStream},
    path::Path,
    ptr, slice,
};

/// # Safety
/// Supply an exclusively borrowed vault and valid NUL-terminated app and host strings.
#[no_mangle]
pub unsafe extern "C" fn vault_prepare_https(
    vault: &mut Vault,
    app: *const c_char,
    host: *const c_char,
    port: u16,
    process: *const c_char,
) -> *mut HttpsExchange {
    if app.is_null() || host.is_null() {
        return ptr::null_mut();
    }
    let (Ok(app), Ok(host)) = (CStr::from_ptr(app).to_str(), CStr::from_ptr(host).to_str()) else {
        return ptr::null_mut();
    };
    vault
        .prepare_https(app.to_owned(), host.to_owned(), port)
        .map_or(ptr::null_mut(), |mut exchange| {
            if !process.is_null() {
                exchange.process = CStr::from_ptr(process)
                    .to_str()
                    .ok()
                    .filter(|text| text.len() <= 8192)
                    .unwrap_or("")
                    .to_owned();
            }
            Box::into_raw(Box::new(exchange))
        })
}

/// The message and place of a panic, which ends the process (`panic = "abort"`).
pub(super) fn panic_reason(info: &std::panic::PanicHookInfo<'_>) -> String {
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".to_owned());
    let place = info
        .location()
        .map(|location| format!(" at {}:{}", location.file(), location.line()))
        .unwrap_or_default();
    clipped(&format!("{message}{place}"), 500)
}

/// Writes the reason for a panic to `path` before the process ends, so the app can show why
/// the vault stopped.
///
/// # Safety
/// `path` must be null or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn vault_record_panics(path: *const c_char) {
    if path.is_null() {
        return;
    }
    let Ok(path) = CStr::from_ptr(path).to_str().map(std::path::PathBuf::from) else {
        return;
    };
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::fs::write(&path, panic_reason(info));
        previous(info);
    }));
}

/// # Safety
/// Pass an exclusive exchange and live connected TCP descriptors. A non-null CA bundle
/// path must be NUL-terminated and must exclude the inspection CA. A callback, if given,
/// must stay valid with its context until this call returns.
#[no_mangle]
pub unsafe extern "C" fn vault_relay_https(
    exchange: &mut HttpsExchange,
    client: c_int,
    origin: c_int,
    ca_bundle: *const c_char,
    seen: Option<RequestSeen>,
    context: *mut c_void,
) -> bool {
    if client < 0 || origin < 0 || client == origin {
        return false;
    }
    let duplicate = |fd| {
        BorrowedFd::borrow_raw(fd)
            .try_clone_to_owned()
            .map(TcpStream::from)
    };
    let (client, origin) = match (duplicate(client), duplicate(origin)) {
        (Ok(client), Ok(origin)) => (client, origin),
        (Err(error), _) | (_, Err(error)) => {
            // Usually the process ran out of file descriptors.
            exchange.failure = Some(stored_reason(&format!(
                "could not open the connection ({error})"
            )));
            return false;
        }
    };
    let bundle = (!ca_bundle.is_null()).then(|| CStr::from_ptr(ca_bundle));
    exchange.relay(
        client,
        origin,
        bundle,
        seen.map(|callback| (callback, context)),
    )
}

/// Adds the row for an inspected request as soon as it is captured. Returns its id, or -1.
///
/// # Safety
/// Supply an exclusively borrowed vault and valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn vault_record_early(
    vault: &mut Vault,
    app: *const c_char,
    host: *const c_char,
    ip: *const c_char,
    hits: i64,
    body: *const c_char,
    process: *const c_char,
) -> i64 {
    if app.is_null() || host.is_null() || ip.is_null() || body.is_null() {
        return -1;
    }
    let (Ok(app), Ok(host), Ok(ip), Ok(body)) = (
        CStr::from_ptr(app).to_str(),
        CStr::from_ptr(host).to_str(),
        CStr::from_ptr(ip).to_str(),
        CStr::from_ptr(body).to_str(),
    ) else {
        return -1;
    };
    if vault.expire().is_err() {
        return -1;
    }
    vault
        .record_flow(
            [app, host, ip, "TCP", "0"],
            u32::try_from(hits).ok(),
            "inspected",
            Some("HTTP/1.1"),
            Some(body),
            if process.is_null() {
                ""
            } else {
                CStr::from_ptr(process).to_str().unwrap_or("")
            },
        )
        .unwrap_or(-1)
}

/// # Safety
/// Pass an exclusive exchange, a live bound UDP socket, and valid NUL-terminated
/// IP and origin CA bundle strings. The bundle must exclude the inspection CA.
#[no_mangle]
pub unsafe extern "C" fn vault_relay_http3(
    exchange: &mut HttpsExchange,
    client: c_int,
    cancellation: c_int,
    bridge_port: u16,
    ip: *const c_char,
    ca_bundle: *const c_char,
) -> bool {
    if client < 0
        || cancellation < 0
        || client == cancellation
        || ip.is_null()
        || ca_bundle.is_null()
    {
        return false;
    }
    let Some(ip) = CStr::from_ptr(ip)
        .to_str()
        .ok()
        .and_then(|ip| ip.parse().ok())
    else {
        return false;
    };
    let Ok(bundle) = CStr::from_ptr(ca_bundle).to_str() else {
        return false;
    };
    let Ok(socket) = BorrowedFd::borrow_raw(client).try_clone_to_owned() else {
        return false;
    };
    let Ok(cancellation) = BorrowedFd::borrow_raw(cancellation).try_clone_to_owned() else {
        return false;
    };
    exchange.relay_http3(
        UdpSocket::from(socket),
        UnixStream::from(cancellation),
        bridge_port,
        ip,
        Path::new(bundle),
    )
}

/// # Safety
/// Exclusively borrow both handles. The exchange must have completed its relay attempt.
#[no_mangle]
pub unsafe extern "C" fn vault_save_https(
    vault: &mut Vault,
    exchange: &mut HttpsExchange,
    early_id: i64,
) -> bool {
    exchange.save(vault, early_id).is_ok()
}

/// # Safety
/// Pass null or an owned exchange handle exactly once, with no active users.
#[no_mangle]
pub unsafe extern "C" fn vault_free_https(exchange: *mut HttpsExchange) {
    if !exchange.is_null() {
        drop(Box::from_raw(exchange));
    }
}

/// # Safety
/// Pass null, or a NUL-terminated path and a key of 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn vault_open(path: *const c_char, key: *const u8) -> *mut Vault {
    if path.is_null() || key.is_null() {
        return ptr::null_mut();
    }
    Database::open(CStr::from_ptr(path), key)
        .and_then(|database| Vault::new(database).ok())
        .map_or(ptr::null_mut(), |vault| Box::into_raw(Box::new(vault)))
}

/// # Safety
/// Pass null or a live handle from `vault_open` exactly once, with no active users.
#[no_mangle]
pub unsafe extern "C" fn vault_free(p: *mut Vault) {
    if !p.is_null() {
        drop(Box::from_raw(p));
    }
}

/// Runs a JSON command. Returns its JSON reply, freed with `vault_release`, or null.
///
/// # Safety
/// Supply an exclusively borrowed vault, a NUL-terminated name, and `n` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn vault_command(
    p: &mut Vault,
    op: *const c_char,
    b: *const u8,
    n: usize,
) -> *mut c_char {
    if op.is_null() || b.is_null() || n > 4_300_000 {
        return ptr::null_mut();
    }
    let value = serde_json::from_slice(slice::from_raw_parts(b, n))
        .ok()
        .and_then(|v| p.command(CStr::from_ptr(op).to_str().ok()?, &v).ok());
    value
        .and_then(|v| CString::new(v.to_string()).ok())
        .map_or(ptr::null_mut(), CString::into_raw)
}

/// # Safety
/// Pass null or a string returned by `vault_command` exactly once.
#[no_mangle]
pub unsafe extern "C" fn vault_release(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}
