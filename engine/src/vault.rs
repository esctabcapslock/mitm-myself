//! Encrypted store for history, rules, and the inspection CA, and the inspected connections
//! that use them.
//!
//! - `database`: SQLCipher binding.
//! - `flows`: connection history, retention, and dashboard summaries.
//! - `commands`: JSON commands from the dashboard.
//! - `exchange`: one inspected connection, from relay to saved row.
//! - `detail`: text stored with a connection.
//! - `ffi`: C ABI. Only the Swift adapter owns handles and supplies OS-protected keys.
mod commands;
mod database;
mod detail;
mod exchange;
mod ffi;
mod flows;
#[cfg(test)]
mod tests;

use crate::{certificate::Identity, lists::valid_host, tls::EchKeys, Engine};
use database::Database;
use exchange::{HttpsExchange, Ready};
use std::time::Instant;

/// Public name in the proxy's ECH config: the outer name apps show when they use its key.
pub const ECH_PUBLIC_NAME: &str = "ech.mitm-myself.invalid";

pub struct Vault {
    /// Tracker domains.
    domains: Engine,
    /// Inspection and replacement rules.
    inspection: Engine,
    database: Database,
    next_expiry: Instant,
}

impl Vault {
    /// Prepares the schema and loads the saved rules.
    fn new(database: Database) -> Result<Self, ()> {
        let mut vault = Self {
            domains: Engine::default(),
            inspection: Engine::default(),
            database,
            next_expiry: Instant::now(),
        };
        vault.initialize()?;
        Ok(vault)
    }

    fn query(&self, sql: &str, args: &[&str]) -> Result<Vec<Vec<String>>, ()> {
        self.database.query(sql, args)
    }

    fn preference(&self, key: &str) -> Result<Option<String>, ()> {
        Ok(self
            .query("SELECT v FROM prefs WHERE k=?", &[key])?
            .into_iter()
            .next()
            .and_then(|mut row| row.pop()))
    }

    fn save_preference(&self, key: &str, value: &str) -> Result<(), ()> {
        self.query("INSERT OR REPLACE INTO prefs VALUES(?, ?)", &[key, value])?;
        Ok(())
    }

    fn initialize(&mut self) -> Result<(), ()> {
        for sql in [
            "PRAGMA temp_store=MEMORY",
            "PRAGMA journal_mode=DELETE",
            "PRAGMA cache_size=-512",
            "PRAGMA secure_delete=ON",
            "PRAGMA max_page_count=12288",
          "CREATE TABLE IF NOT EXISTS prefs(k TEXT PRIMARY KEY,v TEXT NOT NULL)",
          "CREATE TABLE IF NOT EXISTS flows(id INTEGER PRIMARY KEY,at INTEGER NOT NULL, app TEXT NOT NULL,host TEXT,ip TEXT,proto TEXT,listed INTEGER,state TEXT,hits INTEGER,body TEXT)",
          "CREATE VIEW IF NOT EXISTS shown AS SELECT * FROM flows WHERE app<>'org.mitmmyself.Vault'",
          "CREATE TABLE IF NOT EXISTS usage(hour INTEGER NOT NULL,app TEXT NOT NULL,up INTEGER NOT NULL,down INTEGER NOT NULL,PRIMARY KEY(hour,app))",
          "CREATE TRIGGER IF NOT EXISTS trim AFTER INSERT ON flows BEGIN DELETE FROM flows WHERE id<=NEW.id-4096; END",
        ] {
            self.query(sql, &[])?;
        }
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
        if let Some(source) = self.preference("domains")? {
            self.domains.load_domains(&source);
        }
        if let Some(source) = self.preference("rules")? {
            self.inspection.set_rules(&source);
        }
        if let Some(source) = self.preference("replacements")? {
            self.inspection.set_replacements(&source);
        }
        Ok(())
    }

    /// The proxy's ECH key, created on first use and kept with the inspection CA.
    fn ech_keys(&self) -> Result<EchKeys, ()> {
        let pem = match self.preference("ech_key")? {
            Some(pem) => pem,
            None => {
                let pem = EchKeys::generate(ECH_PUBLIC_NAME).map_err(|_| ())?;
                self.save_preference("ech_key", &pem)?;
                pem
            }
        };
        EchKeys::from_pem(&pem).map_err(|_| ())
    }

    /// Collects what inspecting a connection needs, so its relay runs without the vault.
    fn prepare_https(&self, app: String, host: String, port: u16) -> Result<HttpsExchange, ()> {
        if app.len() > 512 || port == 0 || !valid_host(&host) {
            return Err(());
        }
        let encoded = self.preference("local_certificate")?.ok_or(())?;
        let root = Identity {
            key: self.preference("local_certificate_key")?.ok_or(())?,
            certificate: encoded.strip_prefix("der:").ok_or(())?.to_owned(),
        };
        // Checked now so a broken root fails before any connection is touched.
        root.certificate_der().map_err(|_| ())?;
        root.key_der().map_err(|_| ())?;
        let blocked = self.preference("blocked_domains")?.unwrap_or_default();
        Ok(HttpsExchange {
            process: String::new(),
            app,
            host,
            port,
            ready: Some(Ready {
                root,
                ech: self.ech_keys().ok(),
                inspection: self.inspection.request_rules(),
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
}
