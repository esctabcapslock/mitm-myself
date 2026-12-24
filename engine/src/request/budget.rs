//! Memory shared by all request buffers.
use std::sync::atomic::{AtomicUsize, Ordering};

/// Bytes all connections may hold in request buffers together. A body that does not fit is
/// streamed without inspection instead of growing memory without bound.
const BUFFER_BUDGET: usize = 256 * 1024 * 1024;
static BUFFERED: AtomicUsize = AtomicUsize::new(0);

/// A share of the buffer budget, returned when dropped.
#[derive(Default)]
pub(crate) struct Budget(usize);

impl Budget {
    pub(crate) fn take(&mut self, bytes: usize) -> bool {
        let mut used = BUFFERED.load(Ordering::Relaxed);
        loop {
            if used.saturating_add(bytes) > BUFFER_BUDGET {
                return false;
            }
            match BUFFERED.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.0 += bytes;
                    return true;
                }
                Err(now) => used = now,
            }
        }
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        BUFFERED.fetch_sub(self.0, Ordering::Relaxed);
    }
}
