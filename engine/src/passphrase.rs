use std::ffi::{c_char, c_int, c_uint, c_void};
use std::ptr;

#[repr(C)]
struct Param {
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
    return_size: usize,
}

#[link(name = "crypto")]
extern "C" {
    fn EVP_KDF_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut c_void;
    fn EVP_KDF_free(kdf: *mut c_void);
    fn EVP_KDF_CTX_new(kdf: *mut c_void) -> *mut c_void;
    fn EVP_KDF_CTX_free(ctx: *mut c_void);
    fn EVP_KDF_derive(ctx: *mut c_void, key: *mut u8, length: usize, params: *const Param)
        -> c_int;
    fn OSSL_PARAM_construct_octet_string(
        key: *const c_char,
        data: *mut c_void,
        len: usize,
    ) -> Param;
    fn OSSL_PARAM_construct_uint32(key: *const c_char, value: *mut u32) -> Param;
    fn OSSL_PARAM_construct_end() -> Param;
}

#[no_mangle]
pub unsafe extern "C" fn vault_derive_key(
    password: *const u8,
    length: usize,
    salt: *const u8,
    output: *mut u8,
) -> bool {
    if password.is_null() || !(1..=1024).contains(&length) || salt.is_null() || output.is_null() {
        return false;
    }
    let kdf = EVP_KDF_fetch(ptr::null_mut(), c"ARGON2ID".as_ptr(), ptr::null());
    if kdf.is_null() {
        return false;
    }
    let ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if ctx.is_null() {
        return false;
    }
    let (mut memory, mut iterations, mut lanes) = (65_536, 3, 4);
    let params = [
        OSSL_PARAM_construct_octet_string(c"pass".as_ptr(), password.cast_mut().cast(), length),
        OSSL_PARAM_construct_octet_string(c"salt".as_ptr(), salt.cast_mut().cast(), 16),
        OSSL_PARAM_construct_uint32(c"memcost".as_ptr(), &mut memory),
        OSSL_PARAM_construct_uint32(c"iter".as_ptr(), &mut iterations),
        OSSL_PARAM_construct_uint32(c"lanes".as_ptr(), &mut lanes),
        OSSL_PARAM_construct_end(),
    ];
    let derived = EVP_KDF_derive(ctx, output, 32, params.as_ptr()) == 1;
    EVP_KDF_CTX_free(ctx);
    derived
}
