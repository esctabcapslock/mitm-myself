//! C ABI for [`Engine`]. `native/Engine.h` declares these functions.
//!
//! C callers serialize access and supply valid pointers for the duration of a call.
use crate::Engine;
use std::{
    ffi::{c_char, CStr},
    slice,
};

#[no_mangle]
pub extern "C" fn engine_new() -> *mut Engine {
    Box::into_raw(Box::default())
}
/// # Safety
/// Pass null or a live handle from `engine_new` exactly once, with no active users.
#[no_mangle]
pub unsafe extern "C" fn engine_free(p: *mut Engine) {
    if !p.is_null() {
        drop(Box::from_raw(p));
    }
}
/// # Safety
/// Provide exclusive engine access and a buffer readable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn engine_config(
    p: &mut Engine,
    b: *const u8,
    n: usize,
    domains: bool,
) -> bool {
    if n == 0 {
        return !domains && p.set_rules("");
    }
    if b.is_null() || n > 2097152 {
        return false;
    }
    let Ok(s) = std::str::from_utf8(slice::from_raw_parts(b, n)) else {
        return false;
    };
    if domains {
        p.load_domains(s)
    } else {
        p.set_rules(s)
    }
}
/// # Safety
/// Keep the engine readable and the host null or a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn engine_listed(p: &Engine, host: *const c_char) -> bool {
    !host.is_null() && CStr::from_ptr(host).to_str().is_ok_and(|s| p.listed(s))
}
/// # Safety
/// Keep the engine readable and provide a buffer readable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn engine_hits(p: &Engine, b: *const u8, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    if b.is_null() || n > 65536 {
        return -1;
    }
    p.hits(slice::from_raw_parts(b, n)).map_or(-1, |v| v as i32)
}
