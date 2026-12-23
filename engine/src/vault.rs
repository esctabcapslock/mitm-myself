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
          "CREATE VIEW IF NOT EXISTS shown AS SELECT * FROM flows WHERE app<>'org.mitmmyself.Vault'",
          "CREATE TABLE IF NOT EXISTS usage(hour INTEGER NOT NULL,app TEXT NOT NULL,up INTEGER NOT NULL,down INTEGER NOT NULL,PRIMARY KEY(hour,app))",
          "CREATE TRIGGER IF NOT EXISTS trim AFTER INSERT ON flows BEGIN DELETE FROM flows WHERE id<=NEW.id-4096; END"] { self.query(sql,&[])?; }
        for column in ["detail", "process", "flow"] {
            if self
                .query(
                    "SELECT 1 FROM pragma_table_info('flows') WHERE name=?",
                    &[column],
                )?
                .is_empty()
            {
                self.query(&format!("ALTER TABLE flows ADD COLUMN {column} TEXT"), &[])?;
            }
        }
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
            self.query("DELETE FROM usage WHERE hour < unixepoch()-604800", &[])?;
            self.query(
                "UPDATE flows SET body=NULL WHERE body IS NOT NULL AND at < unixepoch()-600",
                &[],
            )?;
            self.next_expiry = now + Duration::from_secs(60);
        }
        Ok(())
    }

    /// Records one connection. `detail` names the protocol and TLS session; `body` is the
    /// request kept for ten minutes.
    fn record_flow(
        &self,
        fields: [&str; 5],
        hits: Option<u32>,
        state: &str,
        detail: Option<&str>,
        body: Option<&str>,
        process: &str,
    ) -> Result<i64, ()> {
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
        if detail.is_some_and(|text| text.len() > 200)
            || body.is_some_and(|text| text.len() > 70_000)
        {
            return Err(());
        }
        let hits = hits.unwrap_or(0).to_string();
        self.query(
            "INSERT INTO flows(at,app,host,ip,proto,listed,state,hits,detail,body,process) VALUES(unixepoch(),?,?,?,?,?,?,?,nullif(?,''),nullif(?,''),nullif(?,''))",
            &[app, host, ip, proto, listed, state, &hits, detail.unwrap_or(""), body.unwrap_or(""),
              if process.len() <= 8192 { process } else { "" }],
        )?;
        // Previews add up to far more than the database may hold, so only the newest are kept.
        if body.is_some() {
            self.query(
                "UPDATE flows SET body=NULL WHERE body IS NOT NULL AND id IN \
                 (SELECT id FROM flows WHERE body IS NOT NULL ORDER BY id DESC LIMIT -1 OFFSET 150)",
                &[],
            )?;
        }
        self.query("SELECT last_insert_rowid()", &[])?
            .first()
            .and_then(|row| row.first())
            .and_then(|id| id.parse().ok())
            .ok_or(())
    }

    /// Adds bytes to the app's total for the current hour. Each side is capped so a bad
    /// value cannot skew totals.
    fn record_usage(&self, app: &str, up: u64, down: u64) -> Result<(), ()> {
        if app.is_empty() || app.len() > 512 || up > 1 << 40 || down > 1 << 40 {
            return Err(());
        }
        self.query(
            "INSERT INTO usage VALUES(unixepoch()/3600*3600,?,?,?) \
             ON CONFLICT(hour,app) DO UPDATE SET up=up+excluded.up,down=down+excluded.down",
            &[app, &up.to_string(), &down.to_string()],
        )?;
        Ok(())
    }

    /// The proxy's ECH key, created on first use and kept with the inspection CA.
    fn ech_keys(&self) -> Result<crate::tls::EchKeys, ()> {
        let stored = self
            .query("SELECT v FROM prefs WHERE k='ech_key'", &[])?
            .into_iter()
            .next()
            .and_then(|mut row| row.pop());
        let pem = match stored {
            Some(pem) => pem,
            None => {
                let pem = crate::tls::EchKeys::generate(ECH_PUBLIC_NAME).map_err(|_| ())?;
                self.query("INSERT OR REPLACE INTO prefs VALUES('ech_key', ?)", &[&pem])?;
                pem
            }
        };
        crate::tls::EchKeys::from_pem(&pem).map_err(|_| ())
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
        // Checked now so a broken root fails before any connection is touched.
        root.certificate_der().map_err(|_| ())?;
        root.key_der().map_err(|_| ())?;
        let blocked = self
            .query("SELECT v FROM prefs WHERE k='blocked_domains'", &[])?
            .into_iter()
            .next()
            .and_then(|mut row| row.pop())
            .unwrap_or_default();
        let inspection = crate::Engine {
            patterns: self.inspection.patterns.clone(),
            replacements: self.inspection.replacements.clone(),
            ..crate::Engine::default()
        };
        Ok(HttpsExchange {
            process: String::new(),
            app,
            host,
            port,
            ready: Some(Ready {
                root,
                ech: self.ech_keys().ok(),
                inspection,
                blocked,
            }),
            observed: None,
            blocked: false,
            transport: "TCP",
            usage: (0, 0),
            detail: None,
            body: None,
            failure: None,
            origin_ip: None,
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
                    // The ECH key is retired with the CA; a new one is made on next use.
                    "DELETE FROM prefs WHERE k IN ('local_certificate', 'local_certificate_key', 'ech_key')",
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
                self.query("DELETE FROM prefs WHERE k='ech_key'", &[])?;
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
                let state = match name {
                    "recordInspectionFailed" => "inspectionFailed",
                    "recordInspected" => "inspected",
                    _ if v.get("tls").and_then(|value| value.as_str()) == Some("1") => "tls",
                    _ => "observed",
                };
                // A failure the engine could not record, such as an unreachable server.
                let reason = v
                    .get("reason")
                    .and_then(Value::as_str)
                    .filter(|reason| name == "recordInspectionFailed" && !reason.is_empty())
                    .map(|reason| clipped(reason, 200));
                let id = self.record_flow(
                    fields,
                    hits,
                    state,
                    reason.as_deref(),
                    None,
                    v.get("process").and_then(Value::as_str).unwrap_or(""),
                )?;
                // Later events about the same connection find the row by this number.
                if let Some(flow) = v
                    .get("flow")
                    .and_then(Value::as_str)
                    .filter(|flow| flow.parse::<u64>().is_ok_and(|flow| flow != 0))
                {
                    self.query(
                        "UPDATE flows SET flow=? WHERE id=?",
                        &[flow, &id.to_string()],
                    )?;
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
                self.record_flow(
                    fields,
                    None,
                    "blocked",
                    None,
                    None,
                    v.get("process").and_then(Value::as_str).unwrap_or(""),
                )?;
                Ok(json!(true))
            }
            "recordUsage" => {
                let count = |key: &str| field(key)?.parse::<u64>().map_err(|_| ());
                self.record_usage(field("app")?, count("up")?, count("down")?)?;
                Ok(json!(true))
            }
            "flowBody" => {
                let id: u64 = field("id")?.parse().map_err(|_| ())?;
                Ok(json!(self
                    .query(
                        "SELECT body FROM flows WHERE id=? AND body IS NOT NULL",
                        &[&id.to_string()]
                    )?
                    .first()
                    .and_then(|row| row.first())))
            }
            "blockDomain" => {
                let domain = field("domain")?;
                if domain.len() > 253 || domain.chars().any(char::is_whitespace) {
                    return Err(());
                }
                let current = self
                    .query("SELECT v FROM prefs WHERE k='blocked_domains'", &[])?
                    .first()
                    .and_then(|row| row.first().cloned())
                    .unwrap_or_default();
                let list = crate::normalize_blocklist(&format!("{current}\n{domain}")).ok_or(())?;
                self.query(
                    "INSERT OR REPLACE INTO prefs VALUES('blocked_domains', ?)",
                    &[&list],
                )?;
                Ok(json!(list))
            }
            "recordDetail" => {
                // Names the TLS session of the flow the helper numbered, once.
                let detail = field("detail")?;
                let flow: u64 = field("flow")?.parse().map_err(|_| ())?;
                if detail.len() > 200 || flow == 0 {
                    return Err(());
                }
                self.query(
                    "UPDATE flows SET detail=? WHERE flow=? AND detail IS NULL",
                    &[detail, &flow.to_string()],
                )?;
                Ok(json!(true))
            }
            "clearHistory" => {
                self.query("DELETE FROM flows", &[])?;
                self.query("DELETE FROM usage", &[])?;
                Ok(json!(true))
            }
            "snapshot" => Ok(json!({
                "recent":self.query("SELECT at,app,host,ip,proto,listed,state,hits,id,coalesce(detail,''),body IS NOT NULL,coalesce(process,'') FROM shown ORDER BY id DESC LIMIT 120",&[])?,
                "stats":self.query("SELECT ip,proto,count(*) FROM shown GROUP BY ip,proto ORDER BY count(*) DESC LIMIT 120",&[])?,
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
            "live": self.query("SELECT at/5*5,count(*) FROM shown WHERE at>=? AND at<? GROUP BY 1", &[&live_start, &current])?,
            "hourly": self.query("SELECT at/3600*3600,count(*) FROM shown WHERE at>=? GROUP BY 1", &[&hourly_start])?,
            "totals": self.query("SELECT count(*),count(CASE WHEN state='inspected' THEN 1 END),count(CASE WHEN state='blocked' THEN 1 END) FROM shown WHERE at>=?", &[&day_start])?,
            "protocols": self.query("SELECT CASE
                WHEN state='inspected' AND proto='UDP' THEN 'HTTP/3/UDP'
                WHEN state='inspected' THEN 'HTTPS/' || proto
                WHEN state IN ('tls','inspectionFailed') OR host<>'' THEN 'TLS/' || proto
                ELSE proto END, count(*) FROM shown WHERE at>=? GROUP BY 1 ORDER BY 2 DESC,1", &[&day_start])?,
            "ipFamilies": self.query("SELECT CASE WHEN instr(ip,':')>0 THEN 'IPv6' ELSE 'IPv4' END, count(*)
                FROM shown WHERE at>=? AND (instr(ip,':')>0 OR instr(ip,'.')>0) GROUP BY 1", &[&day_start])?,
            "apps": self.query("SELECT app,count(*) FROM shown WHERE at>=? GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 6", &[&day_start])?,
            "appBytes": self.query("SELECT app,sum(up+down) FROM usage WHERE hour>=? AND app<>'org.mitmmyself.Vault' GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 6", &[&hourly_start])?,
            "destinations": self.query("SELECT coalesce(nullif(host,''),ip),count(*) FROM shown WHERE at>=? GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 6", &[&day_start])?,
        }))
    }
}

/// Public name in the proxy's ECH config: the outer name apps show when they use its key.
pub const ECH_PUBLIC_NAME: &str = "ech.mitm-myself.invalid";

/// What an exchange needs before its relay starts.
struct Ready {
    /// The inspection CA, which issues the certificate once the app's name is known.
    root: crate::certificate::Identity,
    ech: Option<crate::tls::EchKeys>,
    inspection: crate::Engine,
    /// Normalized blocklist, applied to names that only ECH decryption reveals.
    blocked: String,
}

impl Ready {
    fn issue(&self, host: &str) -> Result<crate::certificate::Identity, String> {
        let unavailable = || format!("Could not issue a certificate for {host}");
        let certificate = self.root.certificate_der().map_err(|_| unavailable())?;
        let key = self.root.key_der().map_err(|_| unavailable())?;
        crate::certificate::issue_server(host, &certificate, &key.0).map_err(|_| unavailable())
    }
}

pub struct HttpsExchange {
    process: String,
    app: String,
    host: String,
    port: u16,
    ready: Option<Ready>,
    observed: Option<(String, Option<u32>)>,
    /// The name ECH revealed is on the blocklist.
    blocked: bool,
    transport: &'static str,
    /// Bytes sent to and received from the origin (TCP only; the helper counts HTTP/3).
    usage: (u64, u64),
    /// Protocol and TLS session, shown in the connection list.
    detail: Option<String>,
    /// Request kept for ten minutes so it can be viewed.
    body: Option<String>,
    /// Why a relay stopped early, and the origin address once known.
    failure: Option<String>,
    origin_ip: Option<String>,
}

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
fn clipped(text: &str, limit: usize) -> String {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Applies replacement rules to the body of one captured request.
fn replace_body(inspection: &crate::Engine, request: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
    let body = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(request.len(), |end| end + 4);
    inspection
        .replace(&request[body..])
        .map_err(|_| std::io::Error::other("Replacement exceeds the request limit"))
}

/// Called once the request is captured, so the connection shows up before its response ends.
/// Arguments: context, origin IP, host (the inner name under ECH), hits, request preview.
type RequestSeen =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, i64, *const c_char);

impl HttpsExchange {
    fn relay(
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
                self.failure = Some(clipped(
                    &format!("the server connection ended before the relay started ({error})"),
                    200,
                ));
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
            if crate::blocklist_matches(&ready.blocked, name) {
                blocked.set(true);
                *named.borrow_mut() = name.to_owned();
                return Err(format!("{name} is on your blocklist"));
            }
            let identity = ready.issue(name)?;
            *named.borrow_mut() = name.to_owned();
            Ok(identity)
        };
        let host = self.host.clone();
        let result = crate::https::relay(
            client,
            origin,
            &host,
            self.port,
            crate::https::Server {
                ech: ready.ech.as_ref(),
                issue: &mut issue,
                origin_ech: &crate::https_record::ech_config,
            },
            ca_bundle,
            |request, partial| {
                // Rules cannot be applied to what was not read, so the request is refused
                // rather than sent unchecked.
                if partial && inspection.has_rules() {
                    return Err(std::io::Error::other(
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
                let preview = crate::preview::request_preview(request);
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
            self.failure = Some(clipped(
                &format!("{ECH_BLOCKED}: {} is on your blocklist", self.host),
                200,
            ));
            return false;
        }
        match result {
            Ok(transfer) => {
                self.usage = (transfer.sent, transfer.received);
                if let (Some(reason), None) = (&transfer.refused, &self.observed) {
                    self.failure = Some(clipped(reason, 200));
                    return false;
                }
                let mut detail = match transfer.tls {
                    Some(tls) => format!("{} · {tls}", transfer.protocol),
                    None => transfer.protocol.to_owned(),
                };
                if transfer.partial {
                    detail.push_str(" · body not fully inspected");
                }
                if transfer.refused.is_some() {
                    detail.push_str(" · some requests refused");
                }
                let app_ech = matches!(transfer.ech, crate::tls::Ech::Accepted { .. });
                match transfer.ech {
                    crate::tls::Ech::Accepted { outer } => {
                        detail.push_str(&format!(" · {ECH_ACCEPTED} {outer}"));
                    }
                    crate::tls::Ech::Grease => detail.push_str(&format!(" · {ECH_GREASE}")),
                    crate::tls::Ech::NotOffered => {}
                }
                match transfer.origin_ech {
                    crate::tls::OriginEch::Accepted | crate::tls::OriginEch::AcceptedOnRetry => {
                        detail.push_str(&format!(" · {ECH_TO_SERVER}"));
                    }
                    crate::tls::OriginEch::Declined => {
                        detail.push_str(&format!(" · {ECH_DECLINED}"));
                    }
                    crate::tls::OriginEch::Unavailable if app_ech => {
                        detail.push_str(&format!(" · {ECH_PLAIN_ORIGIN}"));
                    }
                    crate::tls::OriginEch::Unavailable => {}
                }
                // The stored detail is bounded; a long outer name must not lose the row.
                self.detail = Some(clipped(&detail, 200));
                true
            }
            Err(error) => {
                let reason = clipped(&error.to_string(), 200);
                if let Some(hex) = crate::tls::HandshakeFailure::of(&error)
                    .and_then(crate::tls::HandshakeFailure::hello_hex)
                {
                    // Viewable like a request preview, and kept as briefly.
                    self.body = Some(format!("{HELLO_PREVIEW}\n\n{hex}"));
                }
                if self.observed.is_some() {
                    // The request was inspected; the exchange stopped afterwards.
                    self.detail = Some(clipped(&format!("stopped: {reason}"), 200));
                }
                self.failure = Some(reason);
                false
            }
        }
    }

    fn relay_http3(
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
        let result = crate::http3::relay_socket(
            client,
            (cancellation, bridge_port),
            SocketAddr::new(ip, self.port),
            &self.host,
            &identity,
            ca_bundle,
            |seen| match seen {
                crate::http3::Seen::Request { text, partial } => {
                    // Rules cannot be applied to what could not be read.
                    if partial && inspection.has_rules() {
                        let reason = "Request encoded in a way rules cannot check";
                        refused.get_or_insert_with(|| reason.to_owned());
                        return Err(std::io::Error::other(reason));
                    }
                    observed = true;
                    hits = hits.saturating_add(inspection.hits(text).unwrap_or(0));
                    first.get_or_insert_with(|| crate::preview::request_preview(text));
                    replace_body(&inspection, text).inspect_err(|error| {
                        refused.get_or_insert_with(|| error.to_string());
                    })
                }
                crate::http3::Seen::Response(response) => {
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
        } else if let (Ok(()), Some(reason)) = (&result, refused) {
            self.failure = Some(clipped(&format!("HTTP/3: {reason}"), 200));
            return false;
        }
        if let Err(error) = &result {
            // Clipped with its prefix, since a longer text is refused when it is saved.
            if observed {
                self.detail = Some(clipped(&format!("HTTP/3 · stopped: {error}"), 200));
            }
            self.failure = Some(clipped(&format!("HTTP/3: {error}"), 200));
        }
        result.is_ok()
    }

    fn save(&mut self, vault: &mut Vault, early_id: i64) -> Result<(), ()> {
        if early_id >= 0 {
            // The row was added when the request arrived; finish it with the outcome.
            if let Some(detail) = &self.detail {
                if detail.len() > 200 {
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

/// # Safety
/// Supply an exclusively borrowed vault and valid NUL-terminated app and host strings.
#[no_mangle]
pub unsafe extern "C" fn vault_prepare_https(
    vault: &mut Vault,
    app: *const c_char,
    host: *const c_char,
    port: u16,
    process: *const c_char,
) -> *mut HttpsExchange {
    if app.is_null() || host.is_null() {
        return ptr::null_mut();
    }
    let (Ok(app), Ok(host)) = (CStr::from_ptr(app).to_str(), CStr::from_ptr(host).to_str()) else {
        return ptr::null_mut();
    };
    vault
        .prepare_https(app.to_owned(), host.to_owned(), port)
        .map_or(ptr::null_mut(), |mut exchange| {
            if !process.is_null() {
                exchange.process = CStr::from_ptr(process)
                    .to_str()
                    .ok()
                    .filter(|text| text.len() <= 8192)
                    .unwrap_or("")
                    .to_owned();
            }
            Box::into_raw(Box::new(exchange))
        })
}

/// The message and place of a panic, which ends the process (`panic = "abort"`).
fn panic_reason(info: &std::panic::PanicHookInfo<'_>) -> String {
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".to_owned());
    let place = info
        .location()
        .map(|location| format!(" at {}:{}", location.file(), location.line()))
        .unwrap_or_default();
    clipped(&format!("{message}{place}"), 500)
}

/// Writes the reason for a panic to `path` before the process ends, so the app can show why
/// the vault stopped.
///
/// # Safety
/// `path` must be null or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn vault_record_panics(path: *const c_char) {
    if path.is_null() {
        return;
    }
    let Ok(path) = CStr::from_ptr(path).to_str().map(std::path::PathBuf::from) else {
        return;
    };
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::fs::write(&path, panic_reason(info));
        previous(info);
    }));
}

/// # Safety
/// Pass an exclusive exchange and live connected TCP descriptors. A non-null CA bundle
/// path must be NUL-terminated and must exclude the inspection CA. A callback, if given,
/// must stay valid with its context until this call returns.
#[no_mangle]
pub unsafe extern "C" fn vault_relay_https(
    exchange: &mut HttpsExchange,
    client: c_int,
    origin: c_int,
    ca_bundle: *const c_char,
    seen: Option<RequestSeen>,
    context: *mut c_void,
) -> bool {
    if client < 0 || origin < 0 || client == origin {
        return false;
    }
    let duplicate = |fd| {
        BorrowedFd::borrow_raw(fd)
            .try_clone_to_owned()
            .map(TcpStream::from)
    };
    let (client, origin) = match (duplicate(client), duplicate(origin)) {
        (Ok(client), Ok(origin)) => (client, origin),
        (Err(error), _) | (_, Err(error)) => {
            // Usually the process ran out of file descriptors.
            exchange.failure = Some(clipped(
                &format!("could not open the connection ({error})"),
                200,
            ));
            return false;
        }
    };
    let bundle = (!ca_bundle.is_null()).then(|| CStr::from_ptr(ca_bundle));
    exchange.relay(
        client,
        origin,
        bundle,
        seen.map(|callback| (callback, context)),
    )
}

/// Adds the row for an inspected request as soon as it is captured. Returns its id, or -1.
///
/// # Safety
/// Supply an exclusively borrowed vault and valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn vault_record_early(
    vault: &mut Vault,
    app: *const c_char,
    host: *const c_char,
    ip: *const c_char,
    hits: i64,
    body: *const c_char,
    process: *const c_char,
) -> i64 {
    if app.is_null() || host.is_null() || ip.is_null() || body.is_null() {
        return -1;
    }
    let (Ok(app), Ok(host), Ok(ip), Ok(body)) = (
        CStr::from_ptr(app).to_str(),
        CStr::from_ptr(host).to_str(),
        CStr::from_ptr(ip).to_str(),
        CStr::from_ptr(body).to_str(),
    ) else {
        return -1;
    };
    if vault.expire().is_err() {
        return -1;
    }
    vault
        .record_flow(
            [app, host, ip, "TCP", "0"],
            u32::try_from(hits).ok(),
            "inspected",
            Some("HTTP/1.1"),
            Some(body),
            if process.is_null() {
                ""
            } else {
                CStr::from_ptr(process).to_str().unwrap_or("")
            },
        )
        .unwrap_or(-1)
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
pub unsafe extern "C" fn vault_save_https(
    vault: &mut Vault,
    exchange: &mut HttpsExchange,
    early_id: i64,
) -> bool {
    exchange.save(vault, early_id).is_ok()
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
        assert!(exchange.save(&mut vault, -1).is_err());

        let inspection = exchange.ready.take().unwrap().inspection;
        exchange.observed = Some(("192.0.2.1".into(), inspection.hits(b"synthetic-token=42")));
        exchange.usage = (100, 900);
        exchange.save(&mut vault, -1).unwrap();
        assert_eq!(
            vault.query("SELECT app,up,down FROM usage", &[]).unwrap(),
            vec![vec!["org.example.App", "100", "900"]]
        );
        assert!(exchange.save(&mut vault, -1).is_err());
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
        exchange.save(&mut vault, -1).unwrap();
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
        fields["request"] = json!("x".repeat(crate::https::MAX_INSPECTED + 1));
        assert!(vault.command("recordInspected", &fields).is_err());
        let rows = vault
            .query("SELECT state,hits,body FROM flows", &[])
            .unwrap();
        assert_eq!(rows, vec![vec!["inspected", "1", ""]]);
    }

    #[test]
    fn clipped_reasons_fit_the_detail_limit() {
        assert_eq!(clipped("abc", 200), "abc");
        assert_eq!(clipped("가나다", 4), "가");
        assert_eq!(clipped(&"x".repeat(300), 200).len(), 200);
    }

    #[test]
    fn blocklist_matches_names_and_their_subdomains() {
        let list = crate::normalize_blocklist("tracker.example\n192.0.2.9").unwrap();
        assert!(crate::blocklist_matches(&list, "tracker.example"));
        assert!(crate::blocklist_matches(&list, "a.b.TRACKER.example."));
        assert!(!crate::blocklist_matches(&list, "nottracker.example"));
        assert!(!crate::blocklist_matches(&list, "example"));
        assert!(!crate::blocklist_matches("", "tracker.example"));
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
            "999.0.2.1",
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
    fn viewable_requests_and_blocking_and_details_work() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };

        let preview = crate::preview::request_preview(
            b"POST /a HTTP/1.1\r\nHost: example.org\r\nAuthorization: Bearer synthetic\r\nCookie: a=1\r\n\r\nname=ann",
        );
        assert!(preview.contains("Host: example.org"));
        assert!(preview.contains("Authorization: Bearer synthetic"));
        assert!(preview.ends_with("name=ann"));

        vault
            .record_flow(
                ["org.example.App", "example.org", "192.0.2.1", "TCP", "0"],
                Some(0),
                "inspected",
                Some("HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256"),
                Some(&preview),
                r#"{"pid":"42"}"#,
            )
            .unwrap();
        let snapshot = vault.command("snapshot", &json!({})).unwrap();
        let row = &snapshot["recent"][0];
        assert_eq!(row[9], "HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256");
        assert_eq!(row[10], "1");
        assert_eq!(row[11], r#"{"pid":"42"}"#);
        let id = row[8].as_str().unwrap().to_owned();
        let body = vault.command("flowBody", &json!({ "id": id })).unwrap();
        assert_eq!(body, json!(preview));
        assert_eq!(
            vault.command("flowBody", &json!({ "id": "999" })).unwrap(),
            json!(null)
        );
        assert!(vault.command("flowBody", &json!({ "id": "x" })).is_err());

        // Two flows to the same host get their own TLS session, whatever order they report in.
        for flow in ["1001", "1002"] {
            vault
                .command(
                    "record",
                    &json!({"app": "a", "host": "h.example.org", "ip": "192.0.2.2", "proto": "TCP", "listed": "0", "tls": "1", "flow": flow}),
                )
                .unwrap();
        }
        for (flow, detail) in [
            ("1002", "TLSv1.3 · TLS_AES_256_GCM_SHA384"),
            ("1001", "TLSv1.2 · ECDHE-RSA-AES128-GCM-SHA256"),
            ("1001", "other"),
        ] {
            vault
                .command("recordDetail", &json!({"flow": flow, "detail": detail}))
                .unwrap();
        }
        assert_eq!(
            vault
                .query(
                    "SELECT flow,detail FROM flows WHERE app='a' ORDER BY flow",
                    &[]
                )
                .unwrap(),
            vec![
                vec!["1001", "TLSv1.2 · ECDHE-RSA-AES128-GCM-SHA256"],
                vec!["1002", "TLSv1.3 · TLS_AES_256_GCM_SHA384"]
            ]
        );
        assert!(vault
            .command("recordDetail", &json!({"flow": "0", "detail": "x"}))
            .is_err());

        let list = vault
            .command("blockDomain", &json!({"domain": "Tracker.Example.org"}))
            .unwrap();
        assert_eq!(list, json!("tracker.example.org"));
        let list = vault
            .command("blockDomain", &json!({"domain": "ads.example.net"}))
            .unwrap();
        assert_eq!(list, json!("ads.example.net\ntracker.example.org"));
        let list = vault
            .command("blockDomain", &json!({"domain": "192.0.2.1"}))
            .unwrap();
        assert!(list.as_str().unwrap().contains("192.0.2.1"));
        for bad in ["bad domain", "localhost"] {
            assert!(vault
                .command("blockDomain", &json!({ "domain": bad }))
                .is_err());
        }
    }

    #[test]
    fn early_row_appears_before_the_response_and_is_finished_later() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        let id = unsafe {
            vault_record_early(
                &mut vault,
                c"org.example.App".as_ptr(),
                c"example.org".as_ptr(),
                c"192.0.2.1".as_ptr(),
                2,
                c"POST / HTTP/1.1".as_ptr(),
                c"{}".as_ptr(),
            )
        };
        assert!(id >= 0);
        let rows = vault
            .query("SELECT state,hits,detail,body FROM flows", &[])
            .unwrap();
        assert_eq!(
            rows,
            vec![vec!["inspected", "2", "HTTP/1.1", "POST / HTTP/1.1"]]
        );
        let mut exchange = HttpsExchange {
            process: String::new(),
            app: "org.example.App".into(),
            host: "example.org".into(),
            port: 443,
            ready: None,
            observed: Some(("192.0.2.1".into(), Some(3))),
            blocked: false,
            transport: "TCP",
            usage: (5, 9),
            detail: Some("HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256".into()),
            body: None,
            failure: None,
            origin_ip: None,
        };
        exchange.save(&mut vault, id).unwrap();
        // The same row is finished, not duplicated, and usage is counted once.
        let rows = vault.query("SELECT detail,hits FROM flows", &[]).unwrap();
        assert_eq!(
            rows,
            vec![vec!["HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256", "3"]]
        );
        assert_eq!(
            vault.query("SELECT app,up,down FROM usage", &[]).unwrap(),
            vec![vec!["org.example.App", "5", "9"]]
        );
    }

    #[test]
    fn usage_adds_up_per_app_and_rejects_bad_values() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        for (app, up, down) in [("org.example.A", "10", "90"), ("org.example.A", "5", "5")] {
            vault
                .command(
                    "recordUsage",
                    &json!({ "app": app, "up": up, "down": down }),
                )
                .unwrap();
        }
        vault
            .command(
                "recordUsage",
                &json!({ "app": "org.example.B", "up": "1", "down": "2" }),
            )
            .unwrap();
        for bad in [("", "1", "1"), ("a", "-1", "1"), ("a", "1", "x")] {
            assert!(vault
                .command(
                    "recordUsage",
                    &json!({ "app": bad.0, "up": bad.1, "down": bad.2 })
                )
                .is_err());
        }
        let rows = vault
            .query(
                "SELECT app,sum(up+down) FROM usage GROUP BY 1 ORDER BY 2 DESC",
                &[],
            )
            .unwrap();
        assert_eq!(
            rows,
            vec![vec!["org.example.A", "110"], vec!["org.example.B", "3"]]
        );
        let activity = vault.command("snapshot", &json!({})).unwrap();
        assert_eq!(activity["activity"]["appBytes"][0][1], "110");
        vault.command("clearHistory", &json!({})).unwrap();
        assert!(vault.query("SELECT 1 FROM usage", &[]).unwrap().is_empty());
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
        let engine = exchange.ready.unwrap().inspection;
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
    fn panic_reasons_name_the_message_and_place() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = sender.send(panic_reason(info));
        }));
        let _ = std::panic::catch_unwind(|| panic!("synthetic failure {}", 7));
        std::panic::set_hook(previous);
        let reason = receiver.recv().unwrap();
        assert!(
            reason.starts_with("synthetic failure 7 at ") && reason.contains("vault.rs:"),
            "{reason}"
        );
    }

    #[test]
    fn failures_recorded_outside_the_engine_keep_their_reason() {
        let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
        assert!(!handle.is_null());
        let mut vault = unsafe { Box::from_raw(handle) };
        let reason = "could not connect to the server (Operation timed out)";
        vault
            .command(
                "recordInspectionFailed",
                &json!({
                    "app": "org.example.App",
                    "host": "example.org",
                    "ip": "192.0.2.1",
                    "proto": "TCP",
                    "listed": "0",
                    "reason": reason
                }),
            )
            .unwrap();
        let recent = vault.command("snapshot", &json!({})).unwrap()["recent"].to_string();
        assert!(
            recent.contains("inspectionFailed") && recent.contains(reason),
            "{recent}"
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
