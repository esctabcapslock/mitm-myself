//! OpenSSL declarations and small helpers around them.
use std::{
    ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr},
    io, ptr,
};

pub(super) type Handle = *mut c_void;

#[link(name = "ssl")]
extern "C" {
    pub(super) fn TLS_client_method() -> Handle;
    pub(super) fn TLS_server_method() -> Handle;
    pub(super) fn SSL_use_certificate_ASN1(tls: Handle, der: *const u8, length: c_int) -> c_int;
    pub(super) fn SSL_use_PrivateKey(tls: Handle, key: Handle) -> c_int;
    pub(super) fn SSL_check_private_key(tls: Handle) -> c_int;
    pub(super) fn SSL_shutdown(tls: Handle) -> c_int;
    pub(super) fn SSL_accept(tls: Handle) -> c_int;
    pub(super) fn SSL_CTX_new(method: Handle) -> Handle;
    pub(super) fn SSL_CTX_free(context: Handle);
    pub(super) fn SSL_CTX_set_verify(
        context: Handle,
        mode: c_int,
        callback: Option<extern "C" fn(c_int, Handle) -> c_int>,
    );
    pub(super) fn SSL_CTX_set_default_verify_paths(context: Handle) -> c_int;
    pub(super) fn SSL_CTX_load_verify_locations(
        context: Handle,
        file: *const c_char,
        directory: *const c_char,
    ) -> c_int;
    pub(super) fn SSL_CTX_set_alpn_protos(
        context: Handle,
        protos: *const u8,
        length: c_uint,
    ) -> c_int;
    pub(super) fn SSL_CTX_set_alpn_select_cb(
        context: Handle,
        callback: extern "C" fn(
            Handle,
            *mut *const u8,
            *mut u8,
            *const u8,
            c_uint,
            Handle,
        ) -> c_int,
        argument: Handle,
    );
    pub(super) fn SSL_select_next_proto(
        out: *mut *const u8,
        out_length: *mut u8,
        server: *const u8,
        server_length: c_uint,
        client: *const u8,
        client_length: c_uint,
    ) -> c_int;
    pub(super) fn SSL_CTX_ctrl(
        context: Handle,
        command: c_int,
        value: c_long,
        pointer: Handle,
    ) -> c_long;
    pub(super) fn SSL_new(context: Handle) -> Handle;
    pub(super) fn SSL_free(tls: Handle);
    pub(super) fn SSL_set_fd(tls: Handle, fd: c_int) -> c_int;
    pub(super) fn SSL_ctrl(tls: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    pub(super) fn SSL_get0_param(tls: Handle) -> Handle;
    pub(super) fn SSL_set1_host(tls: Handle, name: *const c_char) -> c_int;
    pub(super) fn SSL_connect(tls: Handle) -> c_int;
    pub(super) fn SSL_get_verify_result(tls: Handle) -> c_long;
    pub(super) fn SSL_get_error(tls: Handle, result: c_int) -> c_int;
    pub(super) fn SSL_get_version(tls: Handle) -> *const c_char;
    pub(super) fn SSL_get_current_cipher(tls: Handle) -> Handle;
    pub(super) fn SSL_CIPHER_get_name(cipher: Handle) -> *const c_char;
    pub(super) fn SSL_read(tls: Handle, output: Handle, size: c_int) -> c_int;
    pub(super) fn SSL_write(tls: Handle, input: *const c_void, size: c_int) -> c_int;
    pub(super) fn SSL_CTX_callback_ctrl(
        context: Handle,
        command: c_int,
        callback: Option<NameCallback>,
    ) -> c_long;
    pub(super) fn SSL_CTX_set_msg_callback(context: Handle, callback: MessageCallback);
    pub(super) fn SSL_set_msg_callback(tls: Handle, callback: Option<MessageCallback>);
    pub(super) fn SSL_get_servername(tls: Handle, kind: c_int) -> *const c_char;
    pub(super) fn SSL_get0_alpn_selected(tls: Handle, data: *mut *const u8, length: *mut c_uint);
    pub(super) fn SSL_set_options(tls: Handle, options: u64) -> u64;
    pub(super) fn OSSL_ECHSTORE_new(library: Handle, properties: *const c_char) -> Handle;
    pub(super) fn OSSL_ECHSTORE_free(store: Handle);
    pub(super) fn OSSL_ECHSTORE_new_config(
        store: Handle,
        version: u16,
        max_name_length: u8,
        public_name: *const c_char,
        suite: HpkeSuite,
    ) -> c_int;
    pub(super) fn OSSL_ECHSTORE_write_pem(store: Handle, index: c_int, output: Handle) -> c_int;
    pub(super) fn OSSL_ECHSTORE_read_pem(store: Handle, input: Handle, for_retry: c_int) -> c_int;
    pub(super) fn SSL_CTX_set1_echstore(context: Handle, store: Handle) -> c_int;
    pub(super) fn SSL_ech_get1_status(
        tls: Handle,
        inner: *mut *mut c_char,
        outer: *mut *mut c_char,
    ) -> c_int;
    pub(super) fn SSL_set1_ech_config_list(tls: Handle, list: *const u8, length: usize) -> c_int;
    pub(super) fn SSL_ech_get1_retry_config(
        tls: Handle,
        list: *mut *mut u8,
        length: *mut usize,
    ) -> c_int;
    pub(super) fn SSL_get0_peer_certificate(tls: Handle) -> Handle;
}

#[link(name = "crypto")]
extern "C" {
    pub(super) fn X509_VERIFY_PARAM_set_hostflags(param: Handle, flags: u32);
    pub(super) fn ERR_clear_error();
    pub(super) fn ERR_peek_error() -> c_ulong;
    pub(super) fn ERR_peek_last_error() -> c_ulong;
    pub(super) fn ERR_reason_error_string(error: c_ulong) -> *const c_char;
    pub(super) fn d2i_AutoPrivateKey(
        target: *mut Handle,
        input: *mut *const u8,
        length: c_long,
    ) -> Handle;
    pub(super) fn EVP_PKEY_free(key: Handle);
    pub(super) fn BIO_s_mem() -> Handle;
    pub(super) fn BIO_new(method: Handle) -> Handle;
    pub(super) fn BIO_new_mem_buf(data: *const u8, length: c_int) -> Handle;
    pub(super) fn BIO_free(bio: Handle) -> c_int;
    pub(super) fn BIO_ctrl(bio: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    pub(super) fn CRYPTO_free(pointer: Handle, file: *const c_char, line: c_int);
}

pub(super) type NameCallback = extern "C" fn(Handle, *mut c_int, Handle) -> c_int;
pub(super) type MessageCallback =
    extern "C" fn(c_int, c_int, c_int, *const c_void, usize, Handle, Handle);

pub(super) const MIN_TLS_1_2: c_long = 0x0303;
pub(super) const MIN_TLS_1_3: c_long = 0x0304;
/// `SSL_ctrl` command that sets the lowest protocol version.
pub(super) const SET_MIN_PROTOCOL_VERSION: c_int = 123;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct HpkeSuite {
    pub(super) kem: u16,
    pub(super) kdf: u16,
    pub(super) aead: u16,
}

/// X25519, HKDF-SHA256, AES-128-GCM: OpenSSL's default ECH suite.
pub(super) const ECH_SUITE: HpkeSuite = HpkeSuite {
    kem: 0x20,
    kdf: 1,
    aead: 1,
};
pub(super) const ECH_VERSION: u16 = 0xfe0d;
pub(super) const ECH_STATUS_SUCCESS: c_int = 1;
pub(super) const ECH_STATUS_FAILED: c_int = 0;
pub(super) const ECH_STATUS_GREASE: c_int = 2;

/// An OpenSSL object and the function that frees it.
pub(super) struct Owned(pub(super) Handle, pub(super) unsafe extern "C" fn(Handle));

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { self.1(self.0) }
        }
    }
}

pub(super) unsafe extern "C" fn free_bio(bio: Handle) {
    unsafe { BIO_free(bio) };
}

pub(super) fn reading_bio(data: &[u8]) -> io::Result<Owned> {
    let length = c_int::try_from(data.len()).map_err(io::Error::other)?;
    let bio = Owned(unsafe { BIO_new_mem_buf(data.as_ptr(), length) }, free_bio);
    if bio.0.is_null() {
        return Err(io::Error::other("Could not allocate a buffer"));
    }
    Ok(bio)
}

/// Copies and frees a string OpenSSL allocated.
pub(super) fn taken(pointer: *mut c_char) -> Option<String> {
    (!pointer.is_null()).then(|| {
        let text = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        unsafe { CRYPTO_free(pointer.cast(), ptr::null(), 0) };
        text
    })
}

/// Reads and frees the names and status of ECH: `(status, inner name, outer name)`.
pub(super) fn ech_status(tls: Handle) -> (c_int, Option<String>, Option<String>) {
    let (mut inner, mut outer) = (ptr::null_mut(), ptr::null_mut());
    let status = unsafe { SSL_ech_get1_status(tls, &mut inner, &mut outer) };
    (status, taken(inner), taken(outer))
}

/// Whether the handshake settled on HTTP/2.
pub(super) fn negotiated_h2(tls: Handle) -> bool {
    let (mut protocol, mut length) = (ptr::null(), 0);
    unsafe {
        SSL_get0_alpn_selected(tls, &mut protocol, &mut length);
        !protocol.is_null() && std::slice::from_raw_parts(protocol, length as usize) == b"h2"
    }
}

/// Alert reasons are offset by 1000; `ech_required` is alert 121.
const ECH_REQUIRED_ALERT: c_ulong = 1121;

/// Whether the most recent failure on this thread is the app's `ech_required` alert.
pub(super) fn ech_required() -> bool {
    unsafe { ERR_peek_last_error() & 0x7F_FFFF == ECH_REQUIRED_ALERT }
}

/// OpenSSL's reason for the most recent failure on this thread.
pub(super) fn last_error() -> String {
    let code = unsafe { ERR_peek_last_error() };
    let reason = unsafe { ERR_reason_error_string(code) };
    if reason.is_null() && ech_required() {
        super::ECH_REQUIRED.to_owned()
    } else if reason.is_null() {
        "no reason given".to_owned()
    } else {
        unsafe { CStr::from_ptr(reason) }
            .to_string_lossy()
            .into_owned()
    }
}
