//! TLS sessions for inspected connections.
use crate::certificate::Identity;
use std::{
    ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr, CString},
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::AsRawFd,
    ptr,
};

#[cfg(test)]
mod ech;

type Handle = *mut c_void;

/// ALPN wire format for HTTP/1.1 only; HTTP/2 is refused.
const HTTP_1_1: &[u8] = b"\x08http/1.1";

#[link(name = "ssl")]
extern "C" {
    fn TLS_client_method() -> Handle;
    fn TLS_server_method() -> Handle;
    fn SSL_use_certificate_ASN1(tls: Handle, der: *const u8, length: c_int) -> c_int;
    fn SSL_use_PrivateKey(tls: Handle, key: Handle) -> c_int;
    fn SSL_check_private_key(tls: Handle) -> c_int;
    fn SSL_shutdown(tls: Handle) -> c_int;
    fn SSL_accept(tls: Handle) -> c_int;
    fn SSL_CTX_new(method: Handle) -> Handle;
    fn SSL_CTX_free(context: Handle);
    fn SSL_CTX_set_verify(
        context: Handle,
        mode: c_int,
        callback: Option<extern "C" fn(c_int, Handle) -> c_int>,
    );
    fn SSL_CTX_set_default_verify_paths(context: Handle) -> c_int;
    fn SSL_CTX_load_verify_locations(
        context: Handle,
        file: *const c_char,
        directory: *const c_char,
    ) -> c_int;
    fn SSL_CTX_set_alpn_protos(context: Handle, protos: *const u8, length: c_uint) -> c_int;
    fn SSL_CTX_set_alpn_select_cb(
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
    fn SSL_select_next_proto(
        out: *mut *const u8,
        out_length: *mut u8,
        server: *const u8,
        server_length: c_uint,
        client: *const u8,
        client_length: c_uint,
    ) -> c_int;
    fn SSL_CTX_ctrl(context: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    fn SSL_new(context: Handle) -> Handle;
    fn SSL_free(tls: Handle);
    fn SSL_set_fd(tls: Handle, fd: c_int) -> c_int;
    fn SSL_ctrl(tls: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    fn SSL_get0_param(tls: Handle) -> Handle;
    fn SSL_set1_host(tls: Handle, name: *const c_char) -> c_int;
    fn SSL_connect(tls: Handle) -> c_int;
    fn SSL_get_verify_result(tls: Handle) -> c_long;
    fn SSL_get_error(tls: Handle, result: c_int) -> c_int;
    fn SSL_get_version(tls: Handle) -> *const c_char;
    fn SSL_get_current_cipher(tls: Handle) -> Handle;
    fn SSL_CIPHER_get_name(cipher: Handle) -> *const c_char;
    fn SSL_read(tls: Handle, output: Handle, size: c_int) -> c_int;
    fn SSL_write(tls: Handle, input: *const c_void, size: c_int) -> c_int;
    fn SSL_CTX_callback_ctrl(context: Handle, command: c_int, callback: NameCallback) -> c_long;
    fn SSL_get_servername(tls: Handle, kind: c_int) -> *const c_char;
    fn OSSL_ECHSTORE_new(library: Handle, properties: *const c_char) -> Handle;
    fn OSSL_ECHSTORE_free(store: Handle);
    fn OSSL_ECHSTORE_new_config(
        store: Handle,
        version: u16,
        max_name_length: u8,
        public_name: *const c_char,
        suite: HpkeSuite,
    ) -> c_int;
    fn OSSL_ECHSTORE_write_pem(store: Handle, index: c_int, output: Handle) -> c_int;
    fn OSSL_ECHSTORE_read_pem(store: Handle, input: Handle, for_retry: c_int) -> c_int;
    fn SSL_CTX_set1_echstore(context: Handle, store: Handle) -> c_int;
    fn SSL_ech_get1_status(tls: Handle, inner: *mut *mut c_char, outer: *mut *mut c_char) -> c_int;
}

#[link(name = "crypto")]
extern "C" {
    fn X509_VERIFY_PARAM_set_hostflags(param: Handle, flags: u32);
    fn ERR_clear_error();
    fn ERR_peek_last_error() -> c_ulong;
    fn ERR_reason_error_string(error: c_ulong) -> *const c_char;
    fn d2i_AutoPrivateKey(target: *mut Handle, input: *mut *const u8, length: c_long) -> Handle;
    fn EVP_PKEY_free(key: Handle);
    fn BIO_s_mem() -> Handle;
    fn BIO_new(method: Handle) -> Handle;
    fn BIO_new_mem_buf(data: *const u8, length: c_int) -> Handle;
    fn BIO_free(bio: Handle) -> c_int;
    fn BIO_ctrl(bio: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    fn CRYPTO_free(pointer: Handle, file: *const c_char, line: c_int);
}

type NameCallback = extern "C" fn(Handle, *mut c_int, Handle) -> c_int;

#[repr(C)]
#[derive(Clone, Copy)]
struct HpkeSuite {
    kem: u16,
    kdf: u16,
    aead: u16,
}

/// X25519, HKDF-SHA256, AES-128-GCM: OpenSSL's default ECH suite.
const ECH_SUITE: HpkeSuite = HpkeSuite {
    kem: 0x20,
    kdf: 1,
    aead: 1,
};
const ECH_VERSION: u16 = 0xfe0d;
const ECH_STATUS_SUCCESS: c_int = 1;
const ECH_STATUS_GREASE: c_int = 2;

unsafe extern "C" fn free_store(store: Handle) {
    unsafe { OSSL_ECHSTORE_free(store) }
}

unsafe extern "C" fn free_bio(bio: Handle) {
    unsafe { BIO_free(bio) };
}

fn reading_bio(data: &[u8]) -> io::Result<Owned> {
    let length = c_int::try_from(data.len()).map_err(io::Error::other)?;
    let bio = Owned(unsafe { BIO_new_mem_buf(data.as_ptr(), length) }, free_bio);
    if bio.0.is_null() {
        return Err(io::Error::other("Could not allocate a buffer"));
    }
    Ok(bio)
}

/// Copies and frees a string OpenSSL allocated.
fn taken(pointer: *mut c_char) -> Option<String> {
    (!pointer.is_null()).then(|| {
        let text = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        unsafe { CRYPTO_free(pointer.cast(), ptr::null(), 0) };
        text
    })
}

/// The proxy's own ECH key. Its config is published in rewritten DNS answers and sent as
/// retry configs to apps that hold a key the proxy cannot read.
pub struct EchKeys(Owned);

impl EchKeys {
    /// A new key pair as an ECH PEM file. It holds the private key.
    pub fn generate(public_name: &str) -> io::Result<String> {
        let name = origin_name(public_name)?;
        unsafe {
            let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
            let output = Owned(BIO_new(BIO_s_mem()), free_bio);
            if store.0.is_null()
                || output.0.is_null()
                || OSSL_ECHSTORE_new_config(store.0, ECH_VERSION, 0, name.as_ptr(), ECH_SUITE) != 1
                || OSSL_ECHSTORE_write_pem(store.0, 0, output.0) != 1
            {
                return Err(io::Error::other("Could not create an ECH key"));
            }
            const GET_MEMORY: c_int = 3;
            let mut data: *const u8 = ptr::null();
            let length = BIO_ctrl(output.0, GET_MEMORY, 0, (&raw mut data).cast());
            let length = usize::try_from(length).map_err(io::Error::other)?;
            String::from_utf8(std::slice::from_raw_parts(data, length).to_vec())
                .map_err(io::Error::other)
        }
    }

    /// Loads a key written by [`EchKeys::generate`], offered as retry configs as well.
    pub fn from_pem(pem: &str) -> io::Result<Self> {
        const FOR_RETRY: c_int = 1;
        let store = Owned(
            unsafe { OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()) },
            free_store,
        );
        if store.0.is_null()
            || unsafe { OSSL_ECHSTORE_read_pem(store.0, reading_bio(pem.as_bytes())?.0, FOR_RETRY) }
                != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid ECH key",
            ));
        }
        Ok(Self(store))
    }

    /// The base64 ECHConfigList for the `ech` parameter of a DNS HTTPS record.
    pub fn config_list(pem: &str) -> Option<String> {
        let start = pem.find("-----BEGIN ECHCONFIG-----")?;
        let list: String = pem[start..]
            .lines()
            .skip(1)
            .take_while(|line| !line.starts_with("-----END"))
            .collect();
        (!list.is_empty()).then_some(list)
    }
}

/// What happened to an ECH extension in the app's ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ech {
    NotOffered,
    /// Decrypted with the proxy's key; `outer` is the public name the app showed.
    Accepted {
        outer: String,
    },
    /// Not decryptable and the app went on without it: GREASE.
    Grease,
}

/// Picks the server identity once the handshake shows the name, or refuses it with a reason.
pub type Issuer<'a> = dyn FnMut(&str) -> Result<Identity, String> + 'a;

struct Naming<'a, 'b> {
    issue: &'a mut Issuer<'b>,
    refused: Option<String>,
}

/// Runs inside the handshake after ECH decryption, so the name is the inner one if any.
extern "C" fn issue_for_name(tls: Handle, _alert: *mut c_int, argument: Handle) -> c_int {
    const OK: c_int = 0;
    const FATAL: c_int = 2;
    // SAFETY: the argument is the Naming that outlives this handshake.
    let naming = unsafe { &mut *argument.cast::<Naming>() };
    let name = unsafe { SSL_get_servername(tls, 0) };
    if name.is_null() {
        naming.refused = Some("The app sent no server name".to_owned());
        return FATAL;
    }
    let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    match (naming.issue)(&name) {
        Ok(identity) => match install_identity(tls, &identity) {
            Ok(()) => OK,
            Err(error) => {
                naming.refused = Some(error.to_string());
                FATAL
            }
        },
        Err(reason) => {
            naming.refused = Some(reason);
            FATAL
        }
    }
}

/// A client session and the name it was accepted under.
pub struct Named {
    pub stream: TlsStream,
    pub name: String,
    pub ech: Ech,
}

/// Prefix of the error for an app whose ECH key the proxy cannot read.
pub const ECH_RETRY_SENT: &str = "ECH retry sent";

extern "C" fn select_http_1_1(
    _tls: Handle,
    out: *mut *const u8,
    out_length: *mut u8,
    client: *const u8,
    client_length: c_uint,
    _argument: Handle,
) -> c_int {
    const NEGOTIATED: c_int = 1;
    const OK: c_int = 0;
    const ALERT_FATAL: c_int = 2;
    let selected = unsafe {
        SSL_select_next_proto(
            out,
            out_length,
            HTTP_1_1.as_ptr(),
            HTTP_1_1.len() as c_uint,
            client,
            client_length,
        )
    };
    if selected == NEGOTIATED {
        OK
    } else {
        ALERT_FATAL
    }
}

/// OpenSSL's reason for the most recent failure on this thread.
fn last_error() -> String {
    let reason = unsafe { ERR_reason_error_string(ERR_peek_last_error()) };
    if reason.is_null() {
        "no reason given".to_owned()
    } else {
        unsafe { CStr::from_ptr(reason) }
            .to_string_lossy()
            .into_owned()
    }
}

struct Owned(Handle, unsafe extern "C" fn(Handle));

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { self.1(self.0) }
        }
    }
}

// Also applies to the TLS session inside a QUIC handshake.
fn install_identity(tls: Handle, identity: &Identity) -> io::Result<()> {
    let invalid_identity =
        || io::Error::new(io::ErrorKind::InvalidData, "Invalid TLS server identity");
    let certificate = identity.certificate_der().map_err(|_| invalid_identity())?;
    let certificate_len = certificate
        .len()
        .try_into()
        .map_err(|_| invalid_identity())?;
    let key = identity.key_der().map_err(|_| invalid_identity())?;
    let key_len = key.0.len().try_into().map_err(|_| invalid_identity())?;
    let mut key_bytes = key.0.as_ptr();
    unsafe {
        let key_handle = Owned(
            d2i_AutoPrivateKey(ptr::null_mut(), &mut key_bytes, key_len),
            EVP_PKEY_free,
        );
        if key_handle.0.is_null()
            || key_bytes != key.0.as_ptr().wrapping_add(key.0.len())
            || SSL_use_certificate_ASN1(tls, certificate.as_ptr(), certificate_len) != 1
            || SSL_use_PrivateKey(tls, key_handle.0) != 1
            || SSL_check_private_key(tls) != 1
        {
            return Err(invalid_identity());
        }
    }
    Ok(())
}

fn origin_name(host: &str) -> io::Result<CString> {
    if !crate::valid_host(host) || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a DNS hostname",
        ));
    }
    CString::new(host).map_err(io::Error::other)
}

fn configure_origin_trust(
    context: &Owned,
    ca_bundle: Option<&CStr>,
    alpn: &[u8],
) -> io::Result<()> {
    const VERIFY_PEER: c_int = 1;
    unsafe {
        SSL_CTX_set_verify(context.0, VERIFY_PEER, None);
        if SSL_CTX_set_alpn_protos(context.0, alpn.as_ptr(), alpn.len() as c_uint) != 0 {
            return Err(io::Error::other("Could not configure upstream ALPN"));
        }
        let trust_loaded = match ca_bundle {
            Some(file) => SSL_CTX_load_verify_locations(context.0, file.as_ptr(), ptr::null()),
            None => SSL_CTX_set_default_verify_paths(context.0),
        };
        if trust_loaded != 1 {
            return Err(io::Error::other("Could not configure upstream TLS trust"));
        }
    }
    Ok(())
}

fn configure_origin_name(tls: Handle, name: &CStr) -> io::Result<()> {
    const SET_SERVER_NAME: c_int = 55;
    const NEVER_CHECK_SUBJECT: u32 = 0x20;
    unsafe {
        X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(tls), NEVER_CHECK_SUBJECT);
        if SSL_ctrl(tls, SET_SERVER_NAME, 0, name.as_ptr().cast_mut().cast()) != 1
            || SSL_set1_host(tls, name.as_ptr()) != 1
        {
            return Err(io::Error::other("Could not configure upstream TLS session"));
        }
    }
    Ok(())
}

pub struct TlsStream {
    tls: Owned,
    _socket: TcpStream,
}

impl TlsStream {
    fn context(method: Handle) -> io::Result<Owned> {
        const SET_MIN_PROTOCOL_VERSION: c_int = 123;
        const TLS_1_2: c_long = 0x0303;
        let context = unsafe { Owned(SSL_CTX_new(method), SSL_CTX_free) };
        if context.0.is_null()
            || unsafe {
                SSL_CTX_ctrl(
                    context.0,
                    SET_MIN_PROTOCOL_VERSION,
                    TLS_1_2,
                    ptr::null_mut(),
                )
            } != 1
        {
            return Err(io::Error::other("Could not configure TLS context"));
        }
        Ok(context)
    }

    fn session(context: &Owned, socket: TcpStream) -> io::Result<Self> {
        let tls = unsafe { Owned(SSL_new(context.0), SSL_free) };
        if tls.0.is_null() || unsafe { SSL_set_fd(tls.0, socket.as_raw_fd()) } != 1 {
            return Err(io::Error::other("Could not configure TLS session"));
        }
        Ok(Self {
            tls,
            _socket: socket,
        })
    }

    /// Accepts a client handshake using an identity issued for the requested host.
    #[cfg(test)]
    pub fn accept(socket: TcpStream, identity: &Identity) -> io::Result<Self> {
        unsafe {
            ERR_clear_error();
            let context = Self::context(TLS_server_method())?;
            SSL_CTX_set_alpn_select_cb(context.0, select_http_1_1, ptr::null_mut());
            let stream = Self::session(&context, socket)?;
            let tls = stream.tls.0;
            install_identity(tls, identity)?;
            if SSL_accept(tls) != 1 {
                return Err(io::Error::other("Client TLS handshake failed"));
            }
            Ok(stream)
        }
    }

    /// Accepts a client handshake, issuing the certificate for the name it carries. With
    /// `keys`, an ECH ClientHello under the proxy's key is decrypted first, and one under any
    /// other key gets the proxy's config back as retry configs.
    pub fn accept_named(
        socket: TcpStream,
        keys: Option<&EchKeys>,
        issue: &mut Issuer<'_>,
    ) -> io::Result<Named> {
        const SET_NAME_CALLBACK: c_int = 53;
        const SET_NAME_ARGUMENT: c_int = 54;
        let mut naming = Naming {
            issue,
            refused: None,
        };
        unsafe {
            ERR_clear_error();
            let context = Self::context(TLS_server_method())?;
            SSL_CTX_set_alpn_select_cb(context.0, select_http_1_1, ptr::null_mut());
            if let Some(keys) = keys {
                if SSL_CTX_set1_echstore(context.0, keys.0 .0) != 1 {
                    return Err(io::Error::other("Could not enable ECH"));
                }
            }
            SSL_CTX_callback_ctrl(context.0, SET_NAME_CALLBACK, issue_for_name);
            SSL_CTX_ctrl(context.0, SET_NAME_ARGUMENT, 0, (&raw mut naming).cast());
            let stream = Self::session(&context, socket)?;
            let tls = stream.tls.0;
            let accepted = SSL_accept(tls) == 1;
            // Alert reasons are offset by 1000; `ech_required` is alert 121.
            const ECH_REQUIRED_ALERT: c_ulong = 1121;
            let retrying = ERR_peek_last_error() & 0x7F_FFFF == ECH_REQUIRED_ALERT;
            let (mut inner, mut outer) = (ptr::null_mut(), ptr::null_mut());
            let status = SSL_ech_get1_status(tls, &mut inner, &mut outer);
            let (inner, outer) = (taken(inner), taken(outer));
            let name = SSL_get_servername(tls, 0);
            let name =
                (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned());
            if let Some(reason) = naming.refused {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
            }
            if !accepted {
                let reason = last_error();
                // The app checked the certificate for the outer name and stopped to retry
                // with the proxy's key, as ECH prescribes.
                if keys.is_some() && status == ECH_STATUS_GREASE && retrying {
                    return Err(io::Error::other(format!(
                        "{ECH_RETRY_SENT}: the app used an ECH key the proxy cannot read (outer name {}); it was sent the proxy's key to reconnect",
                        name.as_deref().unwrap_or("unknown")
                    )));
                }
                return Err(io::Error::other(format!(
                    "Client TLS handshake failed ({reason})"
                )));
            }
            let ech = match status {
                ECH_STATUS_SUCCESS => Ech::Accepted {
                    outer: outer.unwrap_or_default(),
                },
                ECH_STATUS_GREASE => Ech::Grease,
                _ => Ech::NotOffered,
            };
            let name = match &ech {
                Ech::Accepted { .. } => inner.or(name),
                _ => name,
            }
            .ok_or_else(|| io::Error::other("The app sent no server name"))?;
            Ok(Named { stream, name, ech })
        }
    }

    /// Verifies the origin against OpenSSL's default trust paths or a supplied CA bundle.
    /// The inspection CA must be kept out of that trust store.
    pub fn connect(socket: TcpStream, host: &str, ca_bundle: Option<&CStr>) -> io::Result<Self> {
        Self::connect_offering(socket, host, ca_bundle, HTTP_1_1)
    }

    fn connect_offering(
        socket: TcpStream,
        host: &str,
        ca_bundle: Option<&CStr>,
        alpn: &[u8],
    ) -> io::Result<Self> {
        let name = origin_name(host)?;
        unsafe {
            ERR_clear_error();
            let context = Self::context(TLS_client_method())?;
            configure_origin_trust(&context, ca_bundle, alpn)?;
            let stream = Self::session(&context, socket)?;
            let tls = stream.tls.0;
            configure_origin_name(tls, &name)?;
            ERR_clear_error();
            let result = SSL_connect(tls);
            let error = (result != 1).then(|| SSL_get_error(tls, result));
            let verification = SSL_get_verify_result(tls);
            if verification != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Upstream certificate verification failed ({verification})"),
                ));
            }
            if let Some(error) = error {
                let reason = ERR_reason_error_string(ERR_peek_last_error());
                let detail = if reason.is_null() {
                    format!("SSL error {error}")
                } else {
                    CStr::from_ptr(reason).to_string_lossy().into_owned()
                };
                return Err(io::Error::other(format!(
                    "Upstream TLS handshake failed ({detail})"
                )));
            }
            Ok(stream)
        }
    }

    /// Negotiated protocol version and cipher suite, such as `TLSv1.3 · TLS_AES_128_GCM_SHA256`.
    pub fn description(&self) -> Option<String> {
        let text = |pointer: *const c_char| {
            (!pointer.is_null()).then(|| {
                unsafe { CStr::from_ptr(pointer) }
                    .to_string_lossy()
                    .into_owned()
            })
        };
        let version = text(unsafe { SSL_get_version(self.tls.0) })?;
        let cipher = unsafe { SSL_get_current_cipher(self.tls.0) };
        let cipher = if cipher.is_null() {
            None
        } else {
            text(unsafe { SSL_CIPHER_get_name(cipher) })
        };
        Some(match cipher {
            Some(cipher) => format!("{version} · {cipher}"),
            None => version,
        })
    }

    /// Sends a TLS close notification.
    pub fn finish(self) -> io::Result<()> {
        let result = unsafe {
            ERR_clear_error();
            SSL_shutdown(self.tls.0)
        };
        if result < 0 {
            return Err(io::Error::other("Could not close TLS session cleanly"));
        }
        Ok(())
    }

    fn transfer(&self, result: c_int, reading: bool) -> io::Result<usize> {
        if result > 0 {
            return Ok(result as usize);
        }
        match unsafe { SSL_get_error(self.tls.0, result) } {
            2 | 3 => Err(io::ErrorKind::WouldBlock.into()),
            6 if reading => Ok(0),
            _ => Err(io::Error::other("TLS transfer failed")),
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let limit = buffer.len().min(c_int::MAX as usize) as c_int;
        let result = unsafe {
            ERR_clear_error();
            SSL_read(self.tls.0, buffer.as_mut_ptr().cast(), limit)
        };
        self.transfer(result, true)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let limit = buffer.len().min(c_int::MAX as usize) as c_int;
        let result = unsafe {
            ERR_clear_error();
            SSL_write(self.tls.0, buffer.as_ptr().cast(), limit)
        };
        self.transfer(result, false)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
impl TlsStream {
    /// Test client that offers only the given ALPN list.
    pub(crate) fn connect_offering_only(
        socket: TcpStream,
        host: &str,
        ca_bundle: &CStr,
        alpn: &[u8],
    ) -> io::Result<Self> {
        Self::connect_offering(socket, host, Some(ca_bundle), alpn)
    }
}
