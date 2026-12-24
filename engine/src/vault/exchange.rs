//! One inspected connection: runs its relay and saves what came of it.
use super::{
    detail::{session_detail, stored_reason, DETAIL_LIMIT, ECH_BLOCKED, HELLO_PREVIEW},
    Vault,
};
use crate::{
    certificate, http3, https,
    lists::blocklist_matches,
    preview::request_preview,
    tls::{EchKeys, HandshakeFailure},
    Engine,
};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    io,
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    os::unix::net::UnixStream,
    path::Path,
};

/// What an exchange needs before its relay starts.
pub(super) struct Ready {
    /// The inspection CA, which issues the certificate once the app's name is known.
    pub(super) root: certificate::Identity,
    pub(super) ech: Option<EchKeys>,
    pub(super) inspection: Engine,
    /// Normalized blocklist, applied to names that only ECH decryption reveals.
    pub(super) blocked: String,
}

impl Ready {
    fn issue(&self, host: &str) -> Result<certificate::Identity, String> {
        let unavailable = || format!("Could not issue a certificate for {host}");
        let certificate = self.root.certificate_der().map_err(|_| unavailable())?;
        let key = self.root.key_der().map_err(|_| unavailable())?;
        certificate::issue_server(host, &certificate, &key.0).map_err(|_| unavailable())
    }
}

pub struct HttpsExchange {
    pub(super) process: String,
    pub(super) app: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) ready: Option<Ready>,
    pub(super) observed: Option<(String, Option<u32>)>,
    /// The name ECH revealed is on the blocklist.
    pub(super) blocked: bool,
    pub(super) transport: &'static str,
    /// Bytes sent to and received from the origin (TCP only; the helper counts HTTP/3).
    pub(super) usage: (u64, u64),
    /// Protocol and TLS session, shown in the connection list.
    pub(super) detail: Option<String>,
    /// Request kept for ten minutes so it can be viewed.
    pub(super) body: Option<String>,
    /// Why a relay stopped early, and the origin address once known.
    pub(super) failure: Option<String>,
    pub(super) origin_ip: Option<String>,
}

/// Applies replacement rules to the body of one captured request.
pub(super) fn replace_body(inspection: &Engine, request: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let body = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(request.len(), |end| end + 4);
    inspection
        .replace(&request[body..])
        .map_err(|_| io::Error::other("Replacement exceeds the request limit"))
}

/// Called once the request is captured, so the connection shows up before its response ends.
/// Arguments: context, origin IP, host (the inner name under ECH), hits, request preview.
pub(super) type RequestSeen =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, i64, *const c_char);

impl HttpsExchange {
    pub(super) fn relay(
        &mut self,
        client: TcpStream,
        origin: TcpStream,
        ca_bundle: Option<&CStr>,
        seen: Option<(RequestSeen, *mut c_void)>,
    ) -> bool {
        let Some(ready) = self.ready.take() else {
            return false;
        };
        let inspection = &ready.inspection;
        let peer = match origin.peer_addr() {
            Ok(peer) => peer,
            Err(error) => {
                self.failure = Some(stored_reason(&format!(
                    "the server connection ended before the relay started ({error})"
                )));
                return false;
            }
        };
        let ip = peer.ip().to_string();
        self.origin_ip = Some(ip.clone());
        // An HTTP/2 connection carries several requests: one row, with hits added up and the
        // first request kept for viewing.
        let mut total_hits: Option<u32> = None;
        // The name the certificate was issued for, which ECH may have hidden from the helper.
        let named = std::cell::RefCell::new(self.host.clone());
        let blocked = std::cell::Cell::new(false);
        let mut issue = |name: &str| {
            if blocklist_matches(&ready.blocked, name) {
                blocked.set(true);
                *named.borrow_mut() = name.to_owned();
                return Err(format!("{name} is on your blocklist"));
            }
            let identity = ready.issue(name)?;
            *named.borrow_mut() = name.to_owned();
            Ok(identity)
        };
        let host = self.host.clone();
        let result = https::relay(
            client,
            origin,
            &host,
            self.port,
            https::Server {
                ech: ready.ech.as_ref(),
                issue: &mut issue,
                origin_ech: &crate::https_record::ech_config,
            },
            ca_bundle,
            |request, partial| {
                // Rules cannot be applied to what was not read, so the request is refused
                // rather than sent unchecked.
                if partial && inspection.has_rules() {
                    return Err(io::Error::other(
                        "Request too large or encoded to check against your rules",
                    ));
                }
                let hits = inspection.hits(request);
                total_hits = match (total_hits, hits) {
                    (Some(total), Some(hits)) => Some(total.saturating_add(hits)),
                    (total, hits) => total.or(hits),
                };
                if self.body.is_some() {
                    return replace_body(inspection, request);
                }
                let preview = request_preview(request);
                if let Some((callback, context)) = seen {
                    let text = |value: &str| CString::new(value.replace('\0', "\u{FFFD}")).ok();
                    if let (Some(address), Some(name), Some(body)) =
                        (text(&ip), text(&named.borrow()), text(&preview))
                    {
                        // SAFETY: the caller supplied a callback valid for this call.
                        unsafe {
                            callback(
                                context,
                                address.as_ptr(),
                                name.as_ptr(),
                                hits.map_or(-1, i64::from),
                                body.as_ptr(),
                            );
                        }
                    }
                }
                self.body = Some(preview);
                replace_body(inspection, request)
            },
        );
        if self.body.is_some() {
            self.observed = Some((ip, total_hits));
        }
        self.host = named.into_inner();
        if blocked.get() {
            self.blocked = true;
            self.failure = Some(stored_reason(&format!(
                "{ECH_BLOCKED}: {} is on your blocklist",
                self.host
            )));
            return false;
        }
        match result {
            Ok(transfer) => {
                self.usage = (transfer.sent, transfer.received);
                if let (Some(refused), None) = (&transfer.refused, &self.observed) {
                    self.failure = Some(stored_reason(refused));
                    return false;
                }
                self.detail = Some(session_detail(&transfer));
                true
            }
            Err(error) => {
                let stopped = stored_reason(&error.to_string());
                if let Some(hex) =
                    HandshakeFailure::of(&error).and_then(HandshakeFailure::hello_hex)
                {
                    // Viewable like a request preview, and kept as briefly.
                    self.body = Some(format!("{HELLO_PREVIEW}\n\n{hex}"));
                }
                if self.observed.is_some() {
                    // The request was inspected; the exchange stopped afterwards.
                    self.detail = Some(stored_reason(&format!("stopped: {stopped}")));
                }
                self.failure = Some(stopped);
                false
            }
        }
    }

    pub(super) fn relay_http3(
        &mut self,
        client: UdpSocket,
        cancellation: UnixStream,
        bridge_port: u16,
        ip: IpAddr,
        ca_bundle: &Path,
    ) -> bool {
        let Some(ready) = self.ready.take() else {
            return false;
        };
        let Ok(identity) = ready.issue(&self.host) else {
            return false;
        };
        let inspection = ready.inspection;
        self.transport = "UDP";
        let mut observed = false;
        let mut hits = 0u32;
        let mut first: Option<String> = None;
        let mut refused: Option<String> = None;
        let result = http3::relay_socket(
            client,
            (cancellation, bridge_port),
            SocketAddr::new(ip, self.port),
            &self.host,
            &identity,
            ca_bundle,
            |seen| match seen {
                http3::Seen::Request { text, partial } => {
                    // Rules cannot be applied to what could not be read.
                    if partial && inspection.has_rules() {
                        let unreadable = "Request encoded in a way rules cannot check";
                        refused.get_or_insert_with(|| unreadable.to_owned());
                        return Err(io::Error::other(unreadable));
                    }
                    observed = true;
                    hits = hits.saturating_add(inspection.hits(text).unwrap_or(0));
                    first.get_or_insert_with(|| request_preview(text));
                    replace_body(&inspection, text).inspect_err(|error| {
                        refused.get_or_insert_with(|| error.to_string());
                    })
                }
                http3::Seen::Response(response) => {
                    hits = hits.saturating_add(inspection.hits(response.body()).unwrap_or(0));
                    Ok(None)
                }
            },
        );
        self.origin_ip = Some(ip.to_string());
        if observed {
            self.observed = Some((ip.to_string(), Some(hits)));
            self.body = first;
            let mut detail = "HTTP/3 · QUIC · TLSv1.3".to_owned();
            if refused.is_some() {
                detail.push_str(" · some requests refused");
            }
            self.detail = Some(detail);
        } else if let (Ok(()), Some(refused)) = (&result, refused) {
            self.failure = Some(stored_reason(&format!("HTTP/3: {refused}")));
            return false;
        }
        if let Err(error) = &result {
            // Clipped with its prefix, since a longer text is refused when it is saved.
            if observed {
                self.detail = Some(stored_reason(&format!("HTTP/3 · stopped: {error}")));
            }
            self.failure = Some(stored_reason(&format!("HTTP/3: {error}")));
        }
        result.is_ok()
    }

    pub(super) fn save(&mut self, vault: &mut Vault, early_id: i64) -> Result<(), ()> {
        if early_id >= 0 {
            // The row was added when the request arrived; finish it with the outcome.
            if let Some(detail) = &self.detail {
                if detail.len() > DETAIL_LIMIT {
                    return Err(());
                }
                vault.query(
                    "UPDATE flows SET detail=nullif(?,'') WHERE id=?",
                    &[detail, &early_id.to_string()],
                )?;
            }
            // Later HTTP/2 requests can match after the row was added.
            if let Some((_, Some(hits))) = &self.observed {
                vault.query(
                    "UPDATE flows SET hits=? WHERE id=?",
                    &[&hits.to_string(), &early_id.to_string()],
                )?;
            }
            if self.usage != (0, 0) {
                vault.record_usage(&self.app, self.usage.0, self.usage.1)?;
                self.usage = (0, 0);
            }
            return Ok(());
        }
        if self.blocked {
            let (Some(reason), Some(ip)) = (&self.failure, &self.origin_ip) else {
                return Err(());
            };
            vault.expire()?;
            vault.record_flow(
                [&self.app, &self.host, ip, self.transport, "0"],
                None,
                "blocked",
                Some(reason),
                None,
                &self.process,
            )?;
            self.failure = None;
            return Ok(());
        }
        if self.observed.is_none() {
            // A failed inspection is kept with its reason, so the list can explain it. The
            // address is unknown when the relay could not start.
            let Some(reason) = &self.failure else {
                return Err(());
            };
            let ip = self.origin_ip.as_deref().unwrap_or("");
            vault.expire()?;
            vault.record_flow(
                [&self.app, &self.host, ip, self.transport, "0"],
                None,
                "inspectionFailed",
                Some(reason),
                self.body.as_deref(),
                &self.process,
            )?;
            self.failure = None;
            return Ok(());
        }
        let (ip, hits) = self.observed.as_ref().ok_or(())?;
        vault.expire()?;
        vault.record_flow(
            [&self.app, &self.host, ip, self.transport, "0"],
            *hits,
            "inspected",
            self.detail.as_deref(),
            self.body.as_deref(),
            &self.process,
        )?;
        if self.usage != (0, 0) {
            vault.record_usage(&self.app, self.usage.0, self.usage.1)?;
        }
        self.observed = None;
        Ok(())
    }
}
