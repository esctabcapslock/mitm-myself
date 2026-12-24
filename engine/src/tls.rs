//! TLS sessions for inspected connections, over OpenSSL.
//!
//! - `app`: accepts the app's handshake with an issued certificate.
//! - `origin`: connects to the server and verifies it.
//! - `ech`: Encrypted ClientHello keys and outcomes.
//! - `tokio_stream`: the async form of a session.
//! - `openssl`: declarations shared by the others.
mod app;
mod ech;
mod openssl;
mod origin;
#[cfg(test)]
mod tests;
mod tokio_stream;

pub use app::{HandshakeFailure, Issuer, Named};
pub use ech::{ech_retry_sent, Ech, EchKeys, OriginEch, ECH_REQUIRED, ECH_RETRY_SENT};
pub use tokio_stream::AsyncTls;

use openssl::*;
use std::{
    ffi::{c_char, c_int, CStr},
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::AsRawFd,
    ptr,
};

/// ALPN wire format for HTTP/1.1 only.
const HTTP_1_1: &[u8] = b"\x08http/1.1";
/// ALPN wire format offered to apps, HTTP/2 preferred.
const H2_OR_HTTP_1_1: &[u8] = b"\x02h2\x08http/1.1";

/// A blocking session. Both ends of a relay use this type.
pub struct TlsStream {
    tls: Owned,
    socket: TcpStream,
}

// SAFETY: an OpenSSL session may move between threads as long as one thread uses it at a time,
// which `&mut self` on every operation ensures.
unsafe impl Send for TlsStream {}

impl TlsStream {
    fn context(method: Handle) -> io::Result<Owned> {
        let context = unsafe { Owned(SSL_CTX_new(method), SSL_CTX_free) };
        if context.0.is_null()
            || unsafe {
                SSL_CTX_ctrl(
                    context.0,
                    SET_MIN_PROTOCOL_VERSION,
                    MIN_TLS_1_2,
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
        Ok(Self { tls, socket })
    }

    /// Sets how long one blocking read or write may take.
    pub fn set_timeouts(
        &self,
        read: std::time::Duration,
        write: std::time::Duration,
    ) -> io::Result<()> {
        self.socket.set_read_timeout(Some(read))?;
        self.socket.set_write_timeout(Some(write))
    }

    /// Whether the server chose HTTP/2.
    pub fn h2(&self) -> bool {
        negotiated_h2(self.tls.0)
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
            _ => Err(io::Error::other(format!(
                "TLS transfer failed ({})",
                last_error()
            ))),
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
