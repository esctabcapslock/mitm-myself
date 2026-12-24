//! Text stored with a connection: its session summary and the reasons for failures.
use crate::{
    https::Transfer,
    tls::{Ech, OriginEch},
};

/// Longest stored detail or failure reason, in bytes. Longer ones are refused when saved.
pub(super) const DETAIL_LIMIT: usize = 200;

/// First line of the preview that holds the ClientHello of a failed app handshake.
pub const HELLO_PREVIEW: &str = "TLS ClientHello from the app (hex)";

/// Detail markers for ECH outcomes; the dashboard looks for these to explain them.
pub const ECH_ACCEPTED: &str = "ECH accepted, outer name";
pub const ECH_GREASE: &str = "GREASE ECH";
/// The app used ECH, but the server publishes no ECH key, so its name went out unencrypted.
pub const ECH_PLAIN_ORIGIN: &str = "server leg without ECH";
/// The connection to the server used the server's ECH key.
pub const ECH_TO_SERVER: &str = "ECH to server";
/// The server proved its public name and declined ECH.
pub const ECH_DECLINED: &str = "server declined ECH";
/// Failure reason prefix for a name that only ECH decryption revealed and that is blocked.
pub const ECH_BLOCKED: &str = "Blocked after ECH";

/// At most `limit` bytes of `text`, cut at a character boundary: stored details are capped.
pub(super) fn clipped(text: &str, limit: usize) -> String {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// A failure reason that fits the stored detail.
pub(super) fn stored_reason(text: &str) -> String {
    clipped(text, DETAIL_LIMIT)
}

/// Protocol, TLS session, and ECH outcomes of a finished relay, as listed in the dashboard.
pub(super) fn session_detail(transfer: &Transfer) -> String {
    let mut detail = match &transfer.tls {
        Some(tls) => format!("{} · {tls}", transfer.protocol),
        None => transfer.protocol.to_owned(),
    };
    if transfer.partial {
        detail.push_str(" · body not fully inspected");
    }
    if transfer.refused.is_some() {
        detail.push_str(" · some requests refused");
    }
    match &transfer.ech {
        Ech::Accepted { outer } => detail.push_str(&format!(" · {ECH_ACCEPTED} {outer}")),
        Ech::Grease => detail.push_str(&format!(" · {ECH_GREASE}")),
        Ech::NotOffered => {}
    }
    let origin = match transfer.origin_ech {
        OriginEch::Accepted | OriginEch::AcceptedOnRetry => Some(ECH_TO_SERVER),
        OriginEch::Declined => Some(ECH_DECLINED),
        OriginEch::Unavailable if matches!(transfer.ech, Ech::Accepted { .. }) => {
            Some(ECH_PLAIN_ORIGIN)
        }
        OriginEch::Unavailable => None,
    };
    if let Some(origin) = origin {
        detail.push_str(&format!(" · {origin}"));
    }
    // A long outer name must not lose the row.
    clipped(&detail, DETAIL_LIMIT)
}
