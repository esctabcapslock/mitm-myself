//! HTTP/2 from the app, inspected stream by stream and relayed to the origin over HTTP/2 or
//! HTTP/1.1, whichever the origin negotiates.
//!
//! This file runs the connection; `stream` handles one request, `upstream` the origin, and
//! `body` the data that passes through.
mod body;
mod stream;
#[cfg(test)]
mod tests;
mod upstream;

pub(crate) use stream::{joined, view};

use crate::{
    https::Transfer,
    tls::{Ech, TlsStream},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    cell::{Cell, RefCell},
    ffi::CStr,
    future::Future,
    io,
    net::TcpStream,
    pin::pin,
    rc::Rc,
    time::{Duration, Instant},
};
use stream::{handle, Shared};
use tokio::sync::{mpsc, oneshot};
use upstream::{Dial, Upstream};

/// Request line and headers, as for HTTP/1.1.
const MAX_HEAD: u32 = 65_536;
const MAX_STREAMS: u32 = 100;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// A connection with no open stream for this long is closed, so idle connections the app keeps
/// do not hold relay threads.
const IDLE_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
const IDLE_CHECK: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 5_000 });

/// One stream's request, waiting for the inspector.
struct Job {
    view: Vec<u8>,
    partial: bool,
    reply: oneshot::Sender<io::Result<Option<Vec<u8>>>>,
}

struct Totals {
    sent: Cell<u64>,
    received: Cell<u64>,
    partial: Cell<bool>,
    refused: RefCell<Option<String>>,
    /// Streams being handled or whose response is still being relayed.
    active: Cell<usize>,
    idle_since: Cell<Instant>,
}

impl Default for Totals {
    fn default() -> Self {
        Self {
            sent: Cell::default(),
            received: Cell::default(),
            partial: Cell::default(),
            refused: RefCell::default(),
            active: Cell::default(),
            idle_since: Cell::new(Instant::now()),
        }
    }
}

/// Counts one stream as active until dropped.
struct Active(Rc<Totals>);

impl Active {
    fn new(totals: &Rc<Totals>) -> Self {
        totals.active.set(totals.active.get() + 1);
        Self(totals.clone())
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.set(self.0.active.get() - 1);
        self.0.idle_since.set(Instant::now());
    }
}

/// Relays one HTTP/2 connection whose app session already negotiated h2. `inspect` sees each
/// request as HTTP/1.1-style text and may return a replacement body; an error refuses that
/// stream only.
pub(crate) fn relay(
    downstream: TlsStream,
    origin: TcpStream,
    host: &str,
    port: u16,
    ca_bundle: Option<&CStr>,
    ech: Option<&[u8]>,
    mut inspect: impl FnMut(&[u8], bool) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<Transfer> {
    let bundle = ca_bundle.ok_or_else(|| io::Error::other("No origin trust roots"))?;
    let peer = origin.peer_addr()?;
    let (session, origin_ech) = TlsStream::connect_origin(origin, host, Some(bundle), true, ech)
        .map_err(stage("server TLS"))?;
    let tls = session.description().unwrap_or_default();
    let origin_h2 = session.h2();
    let dial = Dial {
        peer,
        name: host.to_owned(),
        bundle: bundle.to_owned(),
        ech: ech.map(<[u8]>::to_vec),
    };
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let downstream = downstream.into_async()?;
        let upstream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            Upstream::start(session, origin_h2, dial),
        )
        .await?
        .map_err(stage("server TLS"))?;

        let (jobs, mut pending) = mpsc::channel::<Job>(1);
        let totals = Rc::new(Totals::default());
        let shared = Rc::new(Shared {
            upstream,
            authority,
            jobs,
            totals: totals.clone(),
        });
        let service = hyper::service::service_fn(move |request| handle(shared.clone(), request));
        let mut builder = hyper::server::conn::http2::Builder::new(Local);
        builder
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_STREAMS)
            .max_header_list_size(MAX_HEAD)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20));
        let mut connection = pin!(builder.serve_connection(TokioIo::new(downstream), service));
        let mut tick = tokio::time::interval(IDLE_CHECK);
        let mut closing = false;
        // The inspector borrows its caller, so it runs here instead of in the stream tasks.
        loop {
            tokio::select! {
                result = &mut connection => {
                    match result {
                        Err(error) if !app_went_away(&error) => {
                            return Err(stage("relaying HTTP/2")(described(&error)));
                        }
                        _ => break,
                    }
                }
                Some(job) = pending.recv() => {
                    let _ = job.reply.send(inspect(&job.view, job.partial));
                }
                _ = tick.tick(), if !closing => {
                    if totals.active.get() == 0 && totals.idle_since.get().elapsed() >= IDLE_TIMEOUT {
                        // Sends GOAWAY; the app opens a new connection for its next request.
                        connection.as_mut().graceful_shutdown();
                        closing = true;
                    }
                }
            }
        }
        let refused = totals.refused.borrow_mut().take();
        Ok(Transfer {
            sent: totals.sent.get(),
            received: totals.received.get(),
            tls: Some(tls),
            partial: totals.partial.get(),
            protocol: "HTTP/2",
            refused,
            host: host.to_owned(),
            ech: Ech::NotOffered,
            origin_ech,
        })
    })
}

/// The app closed or reset its connection, which ends the relay rather than failing it.
fn app_went_away(error: &hyper::Error) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<io::Error>() {
            return matches!(
                io.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
            );
        }
        source = current.source();
    }
    false
}

/// hyper's own message is generic; its source says what went wrong.
fn described(error: &hyper::Error) -> io::Error {
    match std::error::Error::source(error) {
        Some(source) => io::Error::other(format!("{error}: {source}")),
        None => io::Error::other(error.to_string()),
    }
}

fn stage(step: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{step}: {error}"))
}

/// Runs hyper's connection tasks on the current `LocalSet`.
#[derive(Clone, Copy)]
pub(crate) struct Local;

impl<F: Future + 'static> hyper::rt::Executor<F> for Local {
    fn execute(&self, future: F) {
        tokio::task::spawn_local(future);
    }
}
