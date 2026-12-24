//! The app's side: accepts its handshake with a certificate issued for the name it asks for.
use super::{
    ech::{ech_retry_sent, Ech, EchKeys},
    openssl::*,
    TlsStream, H2_OR_HTTP_1_1,
};
use crate::certificate::Identity;
use std::{
    ffi::{c_int, c_uint, c_void, CStr},
    io,
    net::TcpStream,
    ptr,
};

/// Picks the server identity once the handshake shows the name, or refuses it with a reason.
pub type Issuer<'a> = dyn FnMut(&str) -> Result<Identity, String> + 'a;

struct Naming<'a, 'b> {
    issue: &'a mut Issuer<'b>,
    /// The name of the certificate already installed.
    installed: String,
    refused: Option<String>,
    /// The app's ClientHello as received, kept to explain a failed handshake.
    hello: Option<Vec<u8>>,
}

/// Copies the app's first ClientHello before OpenSSL parses it.
extern "C" fn keep_client_hello(
    sent: c_int,
    _version: c_int,
    content_type: c_int,
    message: *const c_void,
    length: usize,
    _tls: Handle,
    argument: Handle,
) {
    const HANDSHAKE: c_int = 22;
    const CLIENT_HELLO: u8 = 1;
    if sent != 0 || content_type != HANDSHAKE || message.is_null() || length == 0 {
        return;
    }
    // SAFETY: the argument is the Naming that outlives this handshake, and OpenSSL passes
    // `length` readable bytes.
    let naming = unsafe { &mut *argument.cast::<Naming>() };
    let message = unsafe { std::slice::from_raw_parts(message.cast::<u8>(), length) };
    if naming.hello.is_none() && message[0] == CLIENT_HELLO {
        naming.hello = Some(message.to_vec());
    }
}

/// Extension types of a ClientHello handshake message in hex, in order, for diagnosis.
/// Only type numbers are kept, not their contents.
fn extension_types(message: &[u8]) -> Option<String> {
    use crate::http3::initial::{length_prefixed, take};
    let mut message = message;
    take(&mut message, 1)?;
    let mut hello = length_prefixed(&mut message, 3)?;
    take(&mut hello, 34)?;
    length_prefixed(&mut hello, 1)?;
    length_prefixed(&mut hello, 2)?;
    length_prefixed(&mut hello, 1)?;
    let mut extensions = length_prefixed(&mut hello, 2)?;
    let mut types = Vec::new();
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        length_prefixed(&mut extensions, 2)?;
        types.push(format!("{:x}", u16::from_be_bytes([kind[0], kind[1]])));
    }
    Some(types.join(","))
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
    if name.eq_ignore_ascii_case(&naming.installed) {
        return OK;
    }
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
    /// The app negotiated HTTP/2.
    pub h2: bool,
}

/// A failed app handshake, with the ClientHello that caused it for diagnosis.
#[derive(Debug)]
pub struct HandshakeFailure {
    pub message: String,
    /// The ClientHello handshake message as received; empty if none arrived.
    pub hello: Vec<u8>,
}

impl std::fmt::Display for HandshakeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for HandshakeFailure {}

impl HandshakeFailure {
    /// The failure inside `error`, if it is one.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The ClientHello as hex, 32 bytes a line, for the request viewer.
    pub fn hello_hex(&self) -> Option<String> {
        if self.hello.is_empty() {
            return None;
        }
        let lines: Vec<String> = self
            .hello
            .chunks(32)
            .map(|line| line.iter().map(|byte| format!("{byte:02x}")).collect())
            .collect();
        Some(lines.join("\n"))
    }
}

#[cfg(test)]
extern "C" fn select_http_1_1(
    _tls: Handle,
    out: *mut *const u8,
    out_length: *mut u8,
    client: *const u8,
    client_length: c_uint,
    _argument: Handle,
) -> c_int {
    select(super::HTTP_1_1, out, out_length, client, client_length)
}

extern "C" fn select_h2_or_http_1_1(
    _tls: Handle,
    out: *mut *const u8,
    out_length: *mut u8,
    client: *const u8,
    client_length: c_uint,
    _argument: Handle,
) -> c_int {
    select(H2_OR_HTTP_1_1, out, out_length, client, client_length)
}

/// Picks the first of `ours` the app offers; anything else ends the handshake.
fn select(
    ours: &'static [u8],
    out: *mut *const u8,
    out_length: *mut u8,
    client: *const u8,
    client_length: c_uint,
) -> c_int {
    const NEGOTIATED: c_int = 1;
    const OK: c_int = 0;
    const ALERT_FATAL: c_int = 2;
    let selected = unsafe {
        SSL_select_next_proto(
            out,
            out_length,
            ours.as_ptr(),
            ours.len() as c_uint,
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

impl TlsStream {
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
    ///
    /// A certificate for `routed`, the name the connection was routed by, is installed before
    /// the handshake. OpenSSL reads a resumption ticket before the server name callback runs,
    /// and fails a ticket it cannot decrypt unless a certificate is already in place.
    pub fn accept_named(
        socket: TcpStream,
        keys: Option<&EchKeys>,
        routed: &str,
        issue: &mut Issuer<'_>,
    ) -> io::Result<Named> {
        const SET_NAME_CALLBACK: c_int = 53;
        const SET_NAME_ARGUMENT: c_int = 54;
        let first = issue(routed)
            .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
        let mut naming = Naming {
            issue,
            installed: routed.to_owned(),
            refused: None,
            hello: None,
        };
        unsafe {
            ERR_clear_error();
            let context = Self::context(TLS_server_method())?;
            SSL_CTX_set_alpn_select_cb(context.0, select_h2_or_http_1_1, ptr::null_mut());
            if let Some(keys) = keys {
                if SSL_CTX_set1_echstore(context.0, keys.0 .0) != 1 {
                    return Err(io::Error::other("Could not enable ECH"));
                }
            }
            SSL_CTX_callback_ctrl(context.0, SET_NAME_CALLBACK, Some(issue_for_name));
            SSL_CTX_ctrl(context.0, SET_NAME_ARGUMENT, 0, (&raw mut naming).cast());
            const SET_MESSAGE_ARGUMENT: c_int = 16;
            SSL_CTX_set_msg_callback(context.0, keep_client_hello);
            SSL_CTX_ctrl(context.0, SET_MESSAGE_ARGUMENT, 0, (&raw mut naming).cast());
            let stream = Self::session(&context, socket)?;
            let tls = stream.tls.0;
            install_identity(tls, &first)?;
            let accepted = SSL_accept(tls) == 1;
            // The session outlives `naming`, and later handshake messages, such as a key
            // update, would still call back with it.
            SSL_set_msg_callback(tls, None);
            SSL_CTX_callback_ctrl(context.0, SET_NAME_CALLBACK, None);
            let retrying = ech_required();
            let (status, inner, outer) = ech_status(tls);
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
                    return Err(ech_retry_sent(name.as_deref().unwrap_or("unknown")));
                }
                // An alert about the certificate means the app does not trust the inspection CA.
                let hint = if reason.contains("alert")
                    && (reason.contains("certificate") || reason.contains("unknown ca"))
                {
                    "; the app rejected the proxy certificate"
                } else {
                    ""
                };
                let extensions = naming
                    .hello
                    .as_deref()
                    .and_then(extension_types)
                    .map(|types| format!("; extensions {types}"))
                    .unwrap_or_default();
                return Err(io::Error::other(HandshakeFailure {
                    message: format!("Client TLS handshake failed ({reason}{hint}{extensions})"),
                    hello: naming.hello.unwrap_or_default(),
                }));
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
            Ok(Named {
                stream,
                name,
                ech,
                h2: negotiated_h2(tls),
            })
        }
    }
}
