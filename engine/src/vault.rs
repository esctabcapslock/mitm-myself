//! SQLCipher store. Only the adapter owns handles and supplies OS-protected keys.
use serde_json::{json, Value};
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    os::{fd::BorrowedFd, unix::net::UnixStream},
    path::Path,
    ptr, slice,
    time::{Duration, Instant},
};
type Db = *mut c_void;
extern "C" {
    fn sqlite3_open_v2(path: *const c_char, db: *mut Db, flags: c_int, vfs: *const c_char)
        -> c_int;
    fn sqlite3_key(db: Db, key: *const u8, n: c_int) -> c_int;
    fn sqlite3_close(db: Db) -> c_int;
    fn sqlite3_prepare_v2(
        db: Db,
        sql: *const c_char,
        n: c_int,
        stmt: *mut Db,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(s: Db) -> c_int;
    fn sqlite3_bind_text(
        s: Db,
        i: c_int,
        t: *const u8,
        n: c_int,
        destructor: Option<extern "C" fn(Db)>,
    ) -> c_int;
    fn sqlite3_step(s: Db) -> c_int;
    fn sqlite3_column_count(s: Db) -> c_int;
    fn sqlite3_column_text(s: Db, i: c_int) -> *const u8;
    fn sqlite3_column_bytes(s: Db, i: c_int) -> c_int;
}
pub struct Vault {
    domains: crate::Engine,
    inspection: crate::Engine,
    db: Db,
    next_expiry: Instant,
}
impl Drop for Vault {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.db);
        }
    }
}
struct Statement(Db);
impl Drop for Statement {
    fn drop(&mut self) {
        unsafe {
            sqlite3_finalize(self.0);
        }
    }
}

impl Vault {
    fn query(&self, sql: &str, args: &[&str]) -> Result<Vec<Vec<String>>, ()> {
        let mut stmt = ptr::null_mut();
        unsafe {
            if sqlite3_prepare_v2(
                self.db,
                sql.as_ptr().cast(),
                sql.len() as i32,
                &mut stmt,
                ptr::null_mut(),
            ) != 0
            {
                return Err(());
            }
            let s = Statement(stmt);
            for (i, arg) in args.iter().enumerate() {
                if sqlite3_bind_text(s.0, i as i32 + 1, arg.as_ptr(), arg.len() as i32, None) != 0 {
                    return Err(());
                }
            }
            let mut out = Vec::new();
            loop {
                match sqlite3_step(s.0) {
                    101 => return Ok(out),
                    100 => {
                        let mut row = Vec::new();
                        for i in 0..sqlite3_column_count(s.0) {
                            let data = sqlite3_column_text(s.0, i);
                            row.push(if data.is_null() {
                                String::new()
                            } else {
                                String::from_utf8_lossy(slice::from_raw_parts(
                                    data,
                                    sqlite3_column_bytes(s.0, i) as usize,
                                ))
                                .into_owned()
                            });
                        }
                        out.push(row);
                    }
                    _ => return Err(()),
                }
            }
        }
    }
    fn initialize(&mut self) -> Result<(), ()> {
        for sql in ["PRAGMA temp_store=MEMORY","PRAGMA journal_mode=DELETE","PRAGMA cache_size=-512","PRAGMA secure_delete=ON","PRAGMA max_page_count=12288",
          "CREATE TABLE IF NOT EXISTS prefs(k TEXT PRIMARY KEY,v TEXT NOT NULL)",
          "CREATE TABLE IF NOT EXISTS flows(id INTEGER PRIMARY KEY,at INTEGER NOT NULL, app TEXT NOT NULL,host TEXT,ip TEXT,proto TEXT,listed INTEGER,state TEXT,hits INTEGER,body TEXT)",
          "CREATE TRIGGER IF NOT EXISTS trim AFTER INSERT ON flows BEGIN DELETE FROM flows WHERE id<=NEW.id-4096; END"] { self.query(sql,&[])?; }
        if let Some(source) = self
            .query("SELECT v FROM prefs WHERE k='domains'", &[])?
            .first()
            .and_then(|row| row.first())
        {
            self.domains.load_domains(source);
        }
        if let Some(source) = self
            .query("SELECT v FROM prefs WHERE k='rules'", &[])?
            .first()
            .and_then(|row| row.first())
        {
            self.inspection.set_rules(source);
        }
        if let Some(source) = self
            .query("SELECT v FROM prefs WHERE k='replacements'", &[])?
            .first()
            .and_then(|row| row.first())
        {
            self.inspection.set_replacements(source);
        }
        Ok(())
    }
    fn expire(&mut self) -> Result<(), ()> {
        let now = Instant::now();
        if now >= self.next_expiry {
            self.query("DELETE FROM flows WHERE at < unixepoch()-604800", &[])?;
            self.query(
                "UPDATE flows SET body=NULL WHERE body IS NOT NULL AND at < unixepoch()-3600",
                &[],
            )?;
            self.next_expiry = now + Duration::from_secs(60);
        }
        Ok(())
    }

    fn record(&self, fields: [&str; 5], hits: Option<u32>) -> Result<(), ()> {
        let state = if hits.is_some() {
            "inspected"
        } else {
            "observed"
        };
        self.record_state(fields, hits, state)
    }

    fn record_state(&self, fields: [&str; 5], hits: Option<u32>, state: &str) -> Result<(), ()> {
        let [app, host, ip, proto, listed] = fields;
        if app.len() > 512
            || host.len() > 253
            || ip.len() > 80
            || !matches!(proto, "TCP" | "UDP")
            || !matches!(listed, "0" | "1")
        {
            return Err(());
        }
        let listed = if self.domains.listed(host) {
            "1"
        } else {
            listed
        };
        self.query(
            "INSERT INTO flows(at,app,host,ip,proto,listed,state,hits) VALUES(unixepoch(),?,?,?,?,?,?,?)",
            &[app, host, ip, proto, listed, state, &hits.unwrap_or(0).to_string()],
        )?;
        Ok(())
    }

    fn prepare_https(&self, app: String, host: String, port: u16) -> Result<HttpsExchange, ()> {
        if app.len() > 512 || port == 0 || !crate::valid_host(&host) {
            return Err(());
        }
        let mut rows = self.query(
            "SELECT v FROM prefs WHERE k IN ('local_certificate', 'local_certificate_key') ORDER BY k",
            &[],
        )?.into_iter().filter_map(|mut row| row.pop());
        let encoded = rows.next().ok_or(())?;
        let root = crate::certificate::Identity {
            key: rows.next().ok_or(())?,
            certificate: encoded.strip_prefix("der:").ok_or(())?.to_owned(),
        };
        let cert = root.certificate_der().map_err(|_| ())?;
        let key = root.key_der().map_err(|_| ())?;
        let identity = crate::certificate::issue_server(&host, &cert, &key.0).map_err(|_| ())?;
        let inspection = crate::Engine {
            patterns: self.inspection.patterns.clone(),
            replacements: self.inspection.replacements.clone(),
            ..crate::Engine::default()
        };
        Ok(HttpsExchange {
            app,
            host,
            port,
            ready: Some((identity, inspection)),
            observed: None,
            transport: "TCP",
        })
    }

    fn command(&mut self, name: &str, v: &Value) -> Result<Value, ()> {
        self.expire()?;
        let field = |k: &str| v.get(k).and_then(Value::as_str).ok_or(());
        match name {
            "certificate" => Ok(json!(self
                .query("SELECT v FROM prefs WHERE k='local_certificate'", &[])?
                .first()
                .and_then(|row| row.first()))),
            "removeCertificate" => {
                self.query(
                    "DELETE FROM prefs WHERE k IN ('local_certificate', 'local_certificate_key')",
                    &[],
                )?;
                Ok(json!(true))
            }
            "createCertificate" | "rotateCertificate" => {
                let root = crate::certificate::generate_root().map_err(|_| ())?;
                let certificate = format!("der:{}", root.certificate);
                let sql = if name == "createCertificate" {
                    "INSERT INTO prefs VALUES('local_certificate', ?), ('local_certificate_key', ?)"
                } else {
                    "UPDATE prefs SET v=CASE k WHEN 'local_certificate' THEN ? ELSE ? END
                     WHERE k IN ('local_certificate', 'local_certificate_key')
                     AND (SELECT count(*) FROM prefs WHERE k IN ('local_certificate', 'local_certificate_key'))=2
                     RETURNING k"
                };
                let updated = self.query(sql, &[&certificate, &root.key])?;
                if name == "rotateCertificate" && updated.len() != 2 {
                    return Err(());
                }
                Ok(json!(certificate))
            }
            "blockedDomains" => Ok(json!(self
                .query("SELECT v FROM prefs WHERE k='blocked_domains'", &[])?
                .first()
                .and_then(|row| row.first()))),
            "saveBlockedDomains" => {
                let list = crate::normalize_blocklist(field("domains")?).ok_or(())?;
                self.query(
                    "INSERT OR REPLACE INTO prefs VALUES('blocked_domains', ?)",
                    &[&list],
                )?;
                Ok(json!(list))
            }
            "replacements" => Ok(json!(self
                .query("SELECT v FROM prefs WHERE k='replacements'", &[])?
                .first()
                .and_then(|row| row.first()))),
            "saveReplacements" => {
                let rules = field("rules")?;
                if !crate::Engine::default().set_replacements(rules) {
                    return Err(());
                }
                self.query(
                    "INSERT OR REPLACE INTO prefs VALUES('replacements', ?)",
                    &[rules],
                )?;
                self.inspection.replacements.clear();
                self.inspection.set_replacements(rules);
                Ok(json!(rules))
            }
            "inspectionExceptions" => Ok(json!(self
                .query("SELECT v FROM prefs WHERE k='inspection_exceptions'", &[])?
                .first()
                .and_then(|row| row.first()))),
            "saveInspectionExceptions" => {
                let list = crate::normalize_apps(field("apps")?).ok_or(())?;
                self.query(
                    "INSERT OR REPLACE INTO prefs VALUES('inspection_exceptions', ?)",
                    &[&list],
                )?;
                Ok(json!(list))
            }
            "rules" => Ok(json!(self
                .query("SELECT v FROM prefs WHERE k='rules'", &[])?
                .first()
                .and_then(|r| r.first()))),
            "saveRules" => {
                let rules = field("rules")?;
                let mut inspection = crate::Engine::default();
                if !inspection.set_rules(rules) {
                    return Err(());
                }
                self.query("INSERT OR REPLACE INTO prefs VALUES('rules', ?)", &[rules])?;
                self.inspection = inspection;
                Ok(json!(true))
            }
            "updateDomains" => {
                let source = field("source")?;
                let mut domains = crate::Engine::default();
                if !domains.load_domains(source) {
                    return Err(());
                }
                self.query(
                    "INSERT OR REPLACE INTO prefs VALUES('domains', ?)",
                    &[source],
                )?;
                self.domains = domains;
                Ok(json!(true))
            }
            "record" | "recordInspected" | "recordInspectionFailed" => {
                let fields = [
                    field("app")?,
                    field("host")?,
                    field("ip")?,
                    field("proto")?,
                    field("listed")?,
                ];
                let hits = if name == "recordInspected" {
                    Some(
                        self.inspection
                            .hits(field("request")?.as_bytes())
                            .ok_or(())?,
                    )
                } else {
                    None
                };
                match name {
                    "recordInspectionFailed" => {
                        self.record_state(fields, None, "inspectionFailed")?
                    }
                    "record" if v.get("tls").and_then(|value| value.as_str()) == Some("1") => {
                        self.record_state(fields, None, "tls")?;
                    }
                    _ => self.record(fields, hits)?,
                }
                Ok(json!(true))
            }
            "recordBlocked" => {
                let fields = [
                    field("app")?,
                    field("host")?,
                    field("ip")?,
                    field("proto")?,
                    field("listed")?,
                ];
                self.record_state(fields, None, "blocked")?;
                Ok(json!(true))
            }
            "clearHistory" => {
                self.query("DELETE FROM flows", &[])?;
                Ok(json!(true))
            }
            "snapshot" => Ok(json!({
                "recent":self.query("SELECT at,app,host,ip,proto,listed,state,hits,id FROM flows ORDER BY id DESC LIMIT 120",&[])?,
                "stats":self.query("SELECT ip,proto,count(*) FROM flows GROUP BY ip,proto ORDER BY count(*) DESC LIMIT 120",&[])?,
                "activity":self.activity()?,
            })),
            _ => Err(()),
        }
    }

    fn activity(&self) -> Result<serde_json::Value, ()> {
        let now = self.query("SELECT unixepoch()", &[])?;
        let time: i64 = now[0][0].parse().map_err(|_| ())?;
        let hour = time / 3600 * 3600;
        let current = (time / 5 * 5).to_string();
        let live_start = (time / 5 * 5 - 300).to_string();
        let hourly_start = (hour - 23 * 3600).to_string();
        let day_start = (time - 86400).to_string();
        Ok(json!({
            "liveEnd": current,
            "hourStart": hour.to_string(),
            "live": self.query("SELECT at/5*5,count(*) FROM flows WHERE at>=? AND at<? GROUP BY 1", &[&live_start, &current])?,
            "hourly": self.query("SELECT at/3600*3600,count(*) FROM flows WHERE at>=? GROUP BY 1", &[&hourly_start])?,
            "totals": self.query("SELECT count(*),count(CASE WHEN state='inspected' THEN 1 END),count(CASE WHEN state='blocked' THEN 1 END) FROM flows WHERE at>=?", &[&day_start])?,
            "protocols": self.query("SELECT CASE
                WHEN state='inspected' AND proto='UDP' THEN 'HTTP/3/UDP'
                WHEN state='inspected' THEN 'HTTPS/' || proto
                WHEN state IN ('tls','inspectionFailed') OR host<>'' THEN 'TLS/' || proto
                ELSE proto END, count(*) FROM flows WHERE at>=? GROUP BY 1 ORDER BY 2 DESC,1", &[&day_start])?,
            "ipFamilies": self.query("SELECT CASE WHEN instr(ip,':')>0 THEN 'IPv6' ELSE 'IPv4' END, count(*)
                FROM flows WHERE at>=? AND (instr(ip,':')>0 OR instr(ip,'.')>0) GROUP BY 1", &[&day_start])?,
            "apps": self.query("SELECT app,count(*) FROM flows WHERE at>=? GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 6", &[&day_start])?,
            "destinations": self.query("SELECT coalesce(nullif(host,''),ip),count(*) FROM flows WHERE at>=? GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 6", &[&day_start])?,
        }))
    }
}

pub struct HttpsExchange {
    app: String,
    host: String,
    port: u16,
    ready: Option<(crate::certificate::Identity, crate::Engine)>,
    observed: Option<(String, Option<u32>)>,
    transport: &'static str,
}

impl HttpsExchange {
    fn relay(&mut self, client: TcpStream, origin: TcpStream, ca_bundle: Option<&CStr>) -> bool {
        let Some((identity, inspection)) = self.ready.take() else {
            return false;
        };
        let Ok(peer) = origin.peer_addr() else {
            return false;
        };
        let ip = peer.ip().to_string();
        crate::https::relay(
            client,
            origin,
            &self.host,
            self.port,
            &identity,
            ca_bundle,
            |request| {
                self.observed = Some((ip, inspection.hits(request)));
                let body = request
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map_or(request.len(), |end| end + 4);
                inspection
                    .replace(&request[body..])
                    .map_err(|_| std::io::Error::other("Replacement exceeds the request limit"))
            },
        )
        .is_ok()
    }

    fn relay_http3(
        &mut self,
        client: UdpSocket,
        cancellation: UnixStream,
        bridge_port: u16,
        ip: IpAddr,
        ca_bundle: &Path,
    ) -> bool {
        let Some((identity, inspection)) = self.ready.take() else {
            return false;
        };
        self.transport = "UDP";
        let mut observed = false;
        let mut hits = 0u32;
        let result = crate::http3::relay_socket(
            client,
            (cancellation, bridge_port),
            SocketAddr::new(ip, self.port),
            &self.host,
            &identity,
            ca_bundle,
            |request, response| {
                observed = true;
                for body in [request.body(), response.body()] {
                    hits = hits.saturating_add(inspection.hits(body).unwrap_or(0));
                }
            },
        );
        if observed {
            self.observed = Some((ip.to_string(), Some(hits)));
        }
        result.is_ok()
    }

    fn save(&mut self, vault: &mut Vault) -> Result<(), ()> {
        let (ip, hits) = self.observed.as_ref().ok_or(())?;
        vault.expire()?;
        vault.record_state(
            [&self.app, &self.host, ip, self.transport, "0"],
            *hits,
            "inspected",
        )?;
        self.observed = None;
        Ok(())
    }
}

/// # Safety
/// Supply an exclusively borrowed vault and valid NUL-terminated app and host strings.
#[no_mangle]
pub unsafe extern "C" fn vault_prepare_https(
    vault: &mut Vault,
    app: *const c_char,
    host: *const c_char,
    port: u16,
) -> *mut HttpsExchange {
    if app.is_null() || host.is_null() {
        return ptr::null_mut();
    }
    let (Ok(app), Ok(host)) = (CStr::from_ptr(app).to_str(), CStr::from_ptr(host).to_str()) else {
        return ptr::null_mut();
    };
    vault
        .prepare_https(app.to_owned(), host.to_owned(), port)
        .map_or(ptr::null_mut(), |exchange| {
            Box::into_raw(Box::new(exchange))
        })
}

/// # Safety
/// Pass an exclusive exchange and live connected TCP descriptors. A non-null CA bundle
/// path must be NUL-terminated and must exclude the inspection CA.
#[no_mangle]
pub unsafe extern "C" fn vault_relay_https(
    exchange: &mut HttpsExchange,
    client: c_int,
    origin: c_int,
    ca_bundle: *const c_char,
) -> bool {
    if client < 0 || origin < 0 || client == origin {
        return false;
    }
    let duplicate = |fd| {
        BorrowedFd::borrow_raw(fd)
            .try_clone_to_owned()
            .map(TcpStream::from)
    };
    let (Ok(client), Ok(origin)) = (duplicate(client), duplicate(origin)) else {
        return false;
    };
    let bundle = (!ca_bundle.is_null()).then(|| CStr::from_ptr(ca_bundle));
    exchange.relay(client, origin, bundle)
}

/// # Safety
/// Pass an exclusive exchange, a live bound UDP socket, and valid NUL-terminated
/// IP and origin CA bundle strings. The bundle must exclude the inspection CA.
#[no_mangle]
pub unsafe extern "C" fn vault_relay_http3(
    exchange: &mut HttpsExchange,
    client: c_int,
    cancellation: c_int,
    bridge_port: u16,
    ip: *const c_char,
    ca_bundle: *const c_char,
) -> bool {
    if client < 0
        || cancellation < 0
        || client == cancellation
        || ip.is_null()
        || ca_bundle.is_null()
    {
        return false;
    }
    let Some(ip) = CStr::from_ptr(ip)
        .to_str()
        .ok()
        .and_then(|ip| ip.parse().ok())
    else {
        return false;
    };
    let Ok(bundle) = CStr::from_ptr(ca_bundle).to_str() else {
        return false;
    };
    let Ok(socket) = BorrowedFd::borrow_raw(client).try_clone_to_owned() else {
        return false;
    };
    let Ok(cancellation) = BorrowedFd::borrow_raw(cancellation).try_clone_to_owned() else {
        return false;
    };
    exchange.relay_http3(
        UdpSocket::from(socket),
        UnixStream::from(cancellation),
        bridge_port,
        ip,
        Path::new(bundle),
    )
}

/// # Safety
/// Exclusively borrow both handles. The exchange must have completed its relay attempt.
#[no_mangle]
pub unsafe extern "C" fn vault_save_https(vault: &mut Vault, exchange: &mut HttpsExchange) -> bool {
    exchange.save(vault).is_ok()
}

/// # Safety
/// Pass null or an owned exchange handle exactly once, with no active users.
#[no_mangle]
pub unsafe extern "C" fn vault_free_https(exchange: *mut HttpsExchange) {
    if !exchange.is_null() {
        drop(Box::from_raw(exchange));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vault_open(path: *const c_char, key: *const u8) -> *mut Vault {
    if path.is_null() || key.is_null() {
        return ptr::null_mut();
    }
    let mut db = ptr::null_mut();
    let status = sqlite3_open_v2(path, &mut db, 6, ptr::null());
    if db.is_null() {
        return ptr::null_mut();
    }
    let mut store = Box::new(Vault {
        db,
        domains: crate::Engine::default(),
        inspection: crate::Engine::default(),
        next_expiry: Instant::now(),
    });
    if status != 0 || sqlite3_key(db, key, 32) != 0 || store.initialize().is_err() {
        return ptr::null_mut();
    }
    Box::into_raw(store)
}
#[no_mangle]
pub unsafe extern "C" fn vault_free(p: *mut Vault) {
    if !p.is_null() {
        drop(Box::from_raw(p));
    }
}
#[no_mangle]
pub unsafe extern "C" fn vault_command(
    p: &mut Vault,
    op: *const c_char,
    b: *const u8,
    n: usize,
) -> *mut c_char {
    if op.is_null() || b.is_null() || n > 4_300_000 {
        return ptr::null_mut();
    }
    let value = serde_json::from_slice(slice::from_raw_parts(b, n))
        .ok()
        .and_then(|v| p.command(CStr::from_ptr(op).to_str().ok()?, &v).ok());
    value
        .and_then(|v| CString::new(v.to_string()).ok())
        .map_or(ptr::null_mut(), CString::into_raw)
}
#[no_mangle]
pub unsafe extern "C" fn vault_release(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_lifecycle_preserves_the_root_until_explicit_change() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        assert_eq!(
            vault.command("certificate", &json!({})).unwrap(),
            Value::Null
        );
        let certificate = vault.command("createCertificate", &json!({})).unwrap();
        assert!(certificate.as_str().unwrap().starts_with("der:30"));
        assert!(vault.command("createCertificate", &json!({})).is_err());
        assert_eq!(
            vault.command("certificate", &json!({})).unwrap(),
            certificate
        );
        let rotated = vault.command("rotateCertificate", &json!({})).unwrap();
        assert_ne!(rotated, certificate);
        assert_eq!(vault.command("certificate", &json!({})).unwrap(), rotated);
        vault.command("removeCertificate", &json!({})).unwrap();
        assert_eq!(
            vault.command("certificate", &json!({})).unwrap(),
            Value::Null
        );
        assert!(vault.command("rotateCertificate", &json!({})).is_err());
        assert!(vault
            .query("SELECT k FROM prefs WHERE k LIKE 'local_certificate%'", &[])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn https_exchange_saves_only_its_metadata_and_match_count() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        let prepare = |vault: &Vault| {
            vault.prepare_https("org.example.App".into(), "example.org".into(), 443)
        };
        assert!(prepare(&vault).is_err());
        vault.command("createCertificate", &json!({})).unwrap();
        vault
            .command("saveRules", &json!({"rules": "synthetic-token=[0-9]+"}))
            .unwrap();
        let mut exchange = prepare(&vault).unwrap();
        assert!(exchange.save(&mut vault).is_err());

        let (_, inspection) = exchange.ready.take().unwrap();
        exchange.observed = Some(("192.0.2.1".into(), inspection.hits(b"synthetic-token=42")));
        exchange.save(&mut vault).unwrap();
        assert!(exchange.save(&mut vault).is_err());
        let rows = vault
            .query("SELECT host,ip,state,hits,body FROM flows", &[])
            .unwrap();
        assert_eq!(
            rows,
            vec![vec!["example.org", "192.0.2.1", "inspected", "1", ""]]
        );
    }

    #[test]
    fn http3_exchange_records_udp_and_no_plaintext() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        vault.command("createCertificate", &json!({})).unwrap();
        let mut exchange = vault
            .prepare_https("org.example.App".into(), "example.org".into(), 443)
            .unwrap();
        exchange.transport = "UDP";
        exchange.observed = Some(("2001:db8::1".into(), Some(2)));
        exchange.save(&mut vault).unwrap();
        let rows = vault
            .query("SELECT proto,state,hits,body FROM flows", &[])
            .unwrap();
        assert_eq!(rows, vec![vec!["UDP", "inspected", "2", ""]]);
        assert_eq!(
            vault.activity().unwrap()["protocols"],
            json!([["HTTP/3/UDP", "1"]])
        );
    }

    #[test]
    fn inspected_requests_store_only_the_match_count() {
        let path = c":memory:";
        let key = [7_u8; 32];
        let handle = unsafe { vault_open(path.as_ptr(), key.as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        vault
            .command("saveRules", &json!({"rules": "synthetic-token=[0-9]+"}))
            .unwrap();
        vault.inspection = crate::Engine::default();
        vault.initialize().unwrap();

        let mut fields = json!({
            "app": "org.example.App", "host": "example.org", "ip": "192.0.2.1",
            "proto": "TCP", "listed": "0", "request": "synthetic-token=42"
        });
        vault.command("recordInspected", &fields).unwrap();
        fields["request"] = json!("x".repeat(65_537));
        assert!(vault.command("recordInspected", &fields).is_err());
        let rows = vault
            .query("SELECT state,hits,body FROM flows", &[])
            .unwrap();
        assert_eq!(rows, vec![vec!["inspected", "1", ""]]);
    }

    #[test]
    fn blocklist_is_normalized_and_blocked_flows_are_marked() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        assert_eq!(
            vault.command("blockedDomains", &json!({})).unwrap(),
            Value::Null
        );
        let saved = vault
            .command(
                "saveBlockedDomains",
                &json!({"domains": "# note\nTracker.Example.org.\n\nads.example.net\ntracker.example.org"}),
            )
            .unwrap();
        assert_eq!(saved, json!("ads.example.net\ntracker.example.org"));
        assert_eq!(vault.command("blockedDomains", &json!({})).unwrap(), saved);
        for bad in [
            "localhost",
            "192.0.2.1",
            "bad_name.example.org",
            "-a.example.org",
        ] {
            assert!(vault
                .command("saveBlockedDomains", &json!({ "domains": bad }))
                .is_err());
        }
        assert_eq!(vault.command("blockedDomains", &json!({})).unwrap(), saved);

        vault
            .command(
                "recordBlocked",
                &json!({
                    "app": "org.example.App", "host": "tracker.example.org",
                    "ip": "", "proto": "TCP", "listed": "0"
                }),
            )
            .unwrap();
        let rows = vault
            .query("SELECT host,state,hits FROM flows", &[])
            .unwrap();
        assert_eq!(rows, vec![vec!["tracker.example.org", "blocked", "0"]]);
    }

    #[test]
    fn replacement_rules_are_validated_and_reach_new_exchanges() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        vault.command("createCertificate", &json!({})).unwrap();
        for bad in ["no separator", "(unclosed => x", ".* => x", "a* => x"] {
            assert!(vault
                .command("saveReplacements", &json!({ "rules": bad }))
                .is_err());
        }
        let rules = "token=[0-9]+ => token=REDACTED";
        vault
            .command("saveReplacements", &json!({ "rules": rules }))
            .unwrap();
        assert_eq!(
            vault.command("replacements", &json!({})).unwrap(),
            json!(rules)
        );
        let exchange = vault
            .prepare_https("org.example.App".into(), "example.org".into(), 443)
            .unwrap();
        let (_, engine) = exchange.ready.unwrap();
        assert_eq!(
            engine.replace(b"a token=42 b").unwrap().unwrap(),
            b"a token=REDACTED b"
        );
        vault
            .command("saveReplacements", &json!({ "rules": "" }))
            .unwrap();
        assert!(vault.inspection.replace(b"token=42").unwrap().is_none());
    }

    #[test]
    fn inspection_exceptions_are_normalized() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        let saved = vault
            .command(
                "saveInspectionExceptions",
                &json!({"apps": "# note\norg.example.B\n\norg.example.A\norg.example.B"}),
            )
            .unwrap();
        assert_eq!(saved, json!("org.example.A\norg.example.B"));
        assert_eq!(
            vault.command("inspectionExceptions", &json!({})).unwrap(),
            saved
        );
        for bad in ["org example", "org/example", "ünï.example"] {
            assert!(vault
                .command("saveInspectionExceptions", &json!({ "apps": bad }))
                .is_err());
        }
        assert_eq!(
            vault.command("inspectionExceptions", &json!({})).unwrap(),
            saved
        );
    }

    #[test]
    fn clear_history_removes_connections_and_preserves_preferences() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        let exceptions = json!({ "apps": "org.example.App" });
        vault
            .command("saveInspectionExceptions", &exceptions)
            .unwrap();
        let connection = json!({
            "app": "org.example.App",
            "host": "example.org",
            "ip": "192.0.2.1",
            "proto": "TCP",
            "listed": "0"
        });
        vault.command("record", &connection).unwrap();
        vault.command("clearHistory", &json!({})).unwrap();
        let snapshot = vault.command("snapshot", &json!({})).unwrap();
        assert_eq!(snapshot["recent"], json!([]));
        assert_eq!(snapshot["stats"], json!([]));
        assert_eq!(snapshot["activity"]["totals"], json!([["0", "0", "0"]]));
        assert_eq!(
            vault.command("inspectionExceptions", &json!({})).unwrap(),
            exceptions["apps"]
        );
        vault.command("record", &connection).unwrap();
        assert_eq!(
            vault.command("snapshot", &json!({})).unwrap()["recent"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn activity_counts_connections_outside_the_recent_list() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        vault.query(
            "WITH RECURSIVE sequence(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM sequence WHERE n<121)
             INSERT INTO flows(at,app,host,ip,proto,listed,state)
             SELECT unixepoch()-10,'org.example.App','example.org','192.0.2.1','TCP',0,'inspected' FROM sequence",
            &[],
        ).unwrap();
        let snapshot = vault.command("snapshot", &json!({})).unwrap();
        assert_eq!(snapshot["recent"].as_array().unwrap().len(), 120);
        let activity = &snapshot["activity"];
        assert_eq!(activity["totals"], json!([["121", "121", "0"]]));
        assert_eq!(activity["live"][0][1], "121");
        assert_eq!(activity["hourly"][0][1], "121");
        assert_eq!(activity["apps"], json!([["org.example.App", "121"]]));
        assert_eq!(activity["protocols"], json!([["HTTPS/TCP", "121"]]));
        assert_eq!(activity["ipFamilies"], json!([["IPv4", "121"]]));
    }

    #[test]
    fn cached_domains_classify_new_connections() {
        let path = c":memory:";
        let key = [7_u8; 32];
        let handle = unsafe { vault_open(path.as_ptr(), key.as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        let source = "||example.org^\n@@||allowed.example.org^";
        assert!(vault
            .command("updateDomains", &json!({ "source": source }))
            .is_ok());
        assert!(vault
            .command("updateDomains", &json!({ "source": "! empty" }))
            .is_err());

        vault.domains = crate::Engine::default();
        vault.initialize().unwrap();
        for host in ["tracker.example.org", "allowed.example.org"] {
            vault
                .command(
                    "record",
                    &json!({
                        "app": "org.example.App",
                        "host": host,
                        "ip": "192.0.2.1",
                        "proto": "TCP",
                        "listed": "0"
                    }),
                )
                .unwrap();
        }
        let snapshot = vault.command("snapshot", &json!({})).unwrap();
        assert_eq!(snapshot["recent"][0][5], "0");
        assert_eq!(snapshot["recent"][1][5], "1");
    }
}
