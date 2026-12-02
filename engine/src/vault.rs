//! SQLCipher store. Only the adapter owns handles and supplies OS-protected keys.
use serde_json::{json, Value};
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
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
    fn initialize(&self) -> Result<(), ()> {
        for sql in ["PRAGMA temp_store=MEMORY","PRAGMA journal_mode=DELETE","PRAGMA cache_size=-512","PRAGMA max_page_count=12288",
          "CREATE TABLE IF NOT EXISTS prefs(k TEXT PRIMARY KEY,v TEXT NOT NULL)",
          "CREATE TABLE IF NOT EXISTS flows(id INTEGER PRIMARY KEY,at INTEGER NOT NULL, app TEXT NOT NULL,host TEXT,ip TEXT,proto TEXT,listed INTEGER,state TEXT,hits INTEGER,body TEXT)",
          "CREATE TRIGGER IF NOT EXISTS trim AFTER INSERT ON flows BEGIN DELETE FROM flows WHERE id<=NEW.id-4096; END"] { self.query(sql,&[])?; }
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

    fn command(&mut self, name: &str, v: &Value) -> Result<Value, ()> {
        self.expire()?;
        let field = |k: &str| v.get(k).and_then(Value::as_str).ok_or(());
        match name {
            "rules" => Ok(json!(self
                .query("SELECT v FROM prefs WHERE k='rules'", &[])?
                .first()
                .and_then(|r| r.first()))),
            "saveRules" => {
                let rules = field("rules")?;
                if !crate::Engine::default().set_rules(rules) {
                    return Err(());
                }
                self.query("INSERT OR REPLACE INTO prefs VALUES('rules', ?)", &[rules])?;
                Ok(json!(true))
            }
            "record" => {
                let (app, host, ip, proto, listed) = (
                    field("app")?,
                    field("host")?,
                    field("ip")?,
                    field("proto")?,
                    field("listed")?,
                );
                if app.len() > 512
                    || host.len() > 253
                    || ip.len() > 80
                    || !matches!(proto, "TCP" | "UDP")
                    || !matches!(listed, "0" | "1")
                {
                    return Err(());
                }
                self.query("INSERT INTO flows(at,app,host,ip,proto,listed,state,hits) VALUES(unixepoch(),?,?,?,?,?,'observed',0)", &[app,host,ip,proto,listed])?;
                Ok(json!(true))
            }
            "snapshot" => Ok(json!({
                "recent":self.query("SELECT at,app,host,ip,proto,listed,state,hits FROM flows ORDER BY id DESC LIMIT 120",&[])?,
                "stats":self.query("SELECT ip,proto,count(*) FROM flows GROUP BY ip,proto ORDER BY count(*) DESC LIMIT 120",&[])?,
            })),
            _ => Err(()),
        }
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
    let store = Box::new(Vault {
        db,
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
