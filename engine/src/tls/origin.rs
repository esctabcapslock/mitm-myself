//! The server's side: connects with certificate checks, and with ECH when the server offers it.
use super::{ech::OriginEch, openssl::*, TlsStream, H2_OR_HTTP_1_1, HTTP_1_1};
use crate::lists::valid_host;
use std::{
    ffi::{c_int, c_uint, CStr, CString},
    io,
    net::TcpStream,
    ptr,
};

pub(super) fn origin_name(host: &str) -> io::Result<CString> {
    if !valid_host(host) || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a DNS hostname",
        ));
    }
    CString::new(host).map_err(io::Error::other)
}

pub(super) fn configure_origin_trust(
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

pub(super) fn configure_origin_name(tls: Handle, name: &CStr) -> io::Result<()> {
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

/// A handshake that failed, with what it learned about the server's ECH.
struct Failed {
    error: io::Error,
    /// A newer key the server sent back.
    retry: Option<Vec<u8>>,
    /// The server proved its public name and turned ECH off.
    declined: bool,
    /// OpenSSL supports none of the ECH configs, so nothing was sent.
    unusable: bool,
}

impl TlsStream {
    /// Verifies the origin against OpenSSL's default trust paths or a supplied CA bundle.
    /// The inspection CA must be kept out of that trust store.
    #[cfg(test)]
    pub fn connect(socket: TcpStream, host: &str, ca_bundle: Option<&CStr>) -> io::Result<Self> {
        Self::connect_offering(socket, host, ca_bundle, HTTP_1_1)
    }

    #[cfg(test)]
    fn connect_offering(
        socket: TcpStream,
        host: &str,
        ca_bundle: Option<&CStr>,
        alpn: &[u8],
    ) -> io::Result<Self> {
        Self::handshake(socket, &origin_name(host)?, ca_bundle, alpn, None)
            .map_err(|failed| failed.error)
    }

    /// Connects to the server, offering HTTP/2 when `h2` is set. With `ech`, the server's
    /// published ECHConfigList, the server name travels encrypted. A server that answers with
    /// a newer key is tried once more with it; one that proves its public name and declines
    /// ECH is reached without it, as RFC 9849 allows. Other failures do not fall back.
    pub fn connect_origin(
        socket: TcpStream,
        host: &str,
        ca_bundle: Option<&CStr>,
        h2: bool,
        ech: Option<&[u8]>,
    ) -> io::Result<(Self, OriginEch)> {
        let name = origin_name(host)?;
        let alpn = if h2 { H2_OR_HTTP_1_1 } else { HTTP_1_1 };
        let Some(list) = ech.filter(|list| !list.is_empty()) else {
            return Self::handshake(socket, &name, ca_bundle, alpn, None)
                .map(|stream| (stream, OriginEch::Unavailable))
                .map_err(|failed| failed.error);
        };
        let peer = socket.peer_addr()?;
        let timeouts = (socket.read_timeout()?, socket.write_timeout()?);
        let reconnect = || -> io::Result<TcpStream> {
            let socket = TcpStream::connect_timeout(&peer, std::time::Duration::from_secs(15))?;
            socket.set_read_timeout(timeouts.0)?;
            socket.set_write_timeout(timeouts.1)?;
            Ok(socket)
        };
        let without_ech = |outcome| {
            Self::handshake(reconnect()?, &name, ca_bundle, alpn, None)
                .map(|stream| (stream, outcome))
                .map_err(|failed| failed.error)
        };
        match Self::handshake(socket, &name, ca_bundle, alpn, Some(list)) {
            Ok(stream) => Ok((stream, OriginEch::Accepted)),
            Err(Failed {
                retry: Some(retry), ..
            }) => match Self::handshake(reconnect()?, &name, ca_bundle, alpn, Some(&retry)) {
                Ok(stream) => Ok((stream, OriginEch::AcceptedOnRetry)),
                // Retry configs without a supported one mean the server turned ECH off.
                Err(Failed { unusable: true, .. }) => without_ech(OriginEch::Declined),
                Err(failed) => Err(failed.error),
            },
            Err(Failed { declined: true, .. }) => without_ech(OriginEch::Declined),
            // Clients ignore configs they do not support, as if none were published.
            Err(Failed { unusable: true, .. }) => without_ech(OriginEch::Unavailable),
            Err(failed) => Err(failed.error),
        }
    }

    fn handshake(
        socket: TcpStream,
        name: &CStr,
        ca_bundle: Option<&CStr>,
        alpn: &[u8],
        ech: Option<&[u8]>,
    ) -> Result<Self, Failed> {
        let plain = |error| Failed {
            error,
            retry: None,
            declined: false,
            unusable: false,
        };
        unsafe {
            ERR_clear_error();
            let context = Self::context(TLS_client_method()).map_err(plain)?;
            configure_origin_trust(&context, ca_bundle, alpn).map_err(plain)?;
            let stream = Self::session(&context, socket).map_err(plain)?;
            let tls = stream.tls.0;
            configure_origin_name(tls, name).map_err(plain)?;
            if let Some(list) = ech {
                // Every ECH server speaks TLS 1.3. Cloudflare rejects OpenSSL's ECH hello
                // with illegal_parameter while it also offers TLS 1.2.
                if SSL_ctrl(tls, SET_MIN_PROTOCOL_VERSION, MIN_TLS_1_3, ptr::null_mut()) != 1 {
                    return Err(plain(io::Error::other("Could not require TLS 1.3 for ECH")));
                }
                if SSL_set1_ech_config_list(tls, list.as_ptr(), list.len()) != 1 {
                    let mut failed = plain(io::Error::other(
                        "The server's published ECH config could not be used",
                    ));
                    failed.unusable = true;
                    return Err(failed);
                }
            }
            ERR_clear_error();
            let result = SSL_connect(tls);
            let error = (result != 1).then(|| SSL_get_error(tls, result));
            // Read the reason now: the ECH status query below can add its own error.
            let reason = error.map(|error| {
                let reason = ERR_reason_error_string(ERR_peek_error());
                if reason.is_null() {
                    format!("SSL error {error}")
                } else {
                    CStr::from_ptr(reason).to_string_lossy().into_owned()
                }
            });
            let verification = SSL_get_verify_result(tls);
            if verification != 0 {
                return Err(plain(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Upstream certificate verification failed ({verification})"),
                )));
            }
            let status = if ech.is_some() {
                Some(ech_status(tls).0)
            } else {
                None
            };
            if let Some(detail) = reason {
                let mut failed = plain(io::Error::other(format!(
                    "Upstream TLS handshake failed ({detail})"
                )));
                if status.is_some_and(|status| status != ECH_STATUS_SUCCESS) {
                    let (mut list, mut length) = (ptr::null_mut(), 0);
                    if SSL_ech_get1_retry_config(tls, &mut list, &mut length) == 1
                        && !list.is_null()
                    {
                        let retry = std::slice::from_raw_parts(list, length).to_vec();
                        CRYPTO_free(list.cast(), ptr::null(), 0);
                        failed.retry = (!retry.is_empty()).then_some(retry);
                    }
                    // Only a server that proved the public name can turn ECH off; a connection
                    // reset by the network cannot.
                    failed.declined = failed.retry.is_none()
                        && status == Some(ECH_STATUS_FAILED)
                        && !SSL_get0_peer_certificate(tls).is_null();
                }
                return Err(failed);
            }
            if status.is_some_and(|status| status != ECH_STATUS_SUCCESS) {
                return Err(plain(io::Error::other(
                    "Upstream TLS handshake ended without ECH",
                )));
            }
            Ok(stream)
        }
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
