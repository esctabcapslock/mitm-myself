//! The same session driven by tokio, for HTTP/2 and WebSocket relays.
use super::{openssl::*, TlsStream};
use std::{
    ffi::{c_int, c_long},
    io,
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    ptr,
    task::{ready, Context, Poll},
};
use tokio::io::{unix::AsyncFd, AsyncRead, AsyncWrite, ReadBuf};

/// A session driven by tokio after its handshake, for the HTTP/2 server.
pub struct AsyncTls {
    // Declared first so it deregisters before the socket closes.
    readiness: AsyncFd<RawFd>,
    stream: TlsStream,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Read,
    Write,
}

impl TlsStream {
    /// Switches the socket to non-blocking I/O. Call inside a tokio runtime.
    pub fn into_async(self) -> io::Result<AsyncTls> {
        const SET_MODE: c_int = 33;
        // hyper may retry a write from a different buffer, or with less data.
        const PARTIAL_AND_MOVING: c_long = 0x1 | 0x2;
        // HTTP/2 frames carry their length, so an app that drops TCP without a close
        // notification cannot truncate a message unnoticed.
        const IGNORE_UNEXPECTED_EOF: u64 = 1 << 7;
        unsafe {
            SSL_ctrl(self.tls.0, SET_MODE, PARTIAL_AND_MOVING, ptr::null_mut());
            SSL_set_options(self.tls.0, IGNORE_UNEXPECTED_EOF);
        }
        self.socket.set_nonblocking(true)?;
        Ok(AsyncTls {
            // SAFETY: the descriptor belongs to `stream`, which is dropped after `readiness`.
            readiness: unsafe { AsyncFd::register(self.socket.as_raw_fd()) }?,
            stream: self,
        })
    }
}

impl AsyncTls {
    /// Retries `operation` until it moves data, waiting on whichever direction OpenSSL needs.
    /// TLS 1.3 can need to write while reading, for example to answer a key update.
    fn poll_operation(
        &mut self,
        context: &mut Context<'_>,
        first: Want,
        mut operation: impl FnMut(Handle) -> c_int,
    ) -> Poll<io::Result<Option<usize>>> {
        let tls = self.stream.tls.0;
        let mut want = first;
        loop {
            let mut guard = match want {
                Want::Read => ready!(self.readiness.poll_read_ready(context))?,
                Want::Write => ready!(self.readiness.poll_write_ready(context))?,
            };
            unsafe { ERR_clear_error() };
            let result = operation(tls);
            if result > 0 {
                return Poll::Ready(Ok(Some(result as usize)));
            }
            let needed = match unsafe { SSL_get_error(tls, result) } {
                2 => Want::Read,
                3 => Want::Write,
                // The app closed the session.
                6 => return Poll::Ready(Ok(None)),
                // A socket error, such as the app resetting the connection; its kind is kept so
                // callers can tell the app went away.
                5 => {
                    let error = io::Error::last_os_error();
                    return Poll::Ready(Err(
                        if error.raw_os_error().is_some_and(|code| code != 0) {
                            error
                        } else {
                            io::ErrorKind::UnexpectedEof.into()
                        },
                    ));
                }
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("TLS transfer failed ({})", last_error()),
                    )))
                }
            };
            if needed == want {
                guard.clear_ready();
            }
            want = needed;
        }
    }
}

impl AsyncRead for AsyncTls {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let space = buffer.initialize_unfilled();
        if space.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let limit = space.len().min(c_int::MAX as usize) as c_int;
        let target = space.as_mut_ptr();
        this.poll_operation(context, Want::Read, |tls| unsafe {
            SSL_read(tls, target.cast(), limit)
        })
        .map_ok(|read| buffer.advance(read.unwrap_or(0)))
    }
}

impl AsyncWrite for AsyncTls {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let limit = data.len().min(c_int::MAX as usize) as c_int;
        self.get_mut()
            .poll_operation(context, Want::Write, |tls| unsafe {
                SSL_write(tls, data.as_ptr().cast(), limit)
            })
            .map(|result| match result {
                Ok(Some(written)) => Ok(written),
                Ok(None) => Err(io::ErrorKind::BrokenPipe.into()),
                Err(error) => Err(error),
            })
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Records go straight to the socket.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A sent close notification counts as done; the app's own is not awaited.
        self.get_mut()
            .poll_operation(context, Want::Write, |tls| {
                match unsafe { SSL_shutdown(tls) } {
                    0 => 1,
                    result => result,
                }
            })
            .map_ok(|_| ())
    }
}
