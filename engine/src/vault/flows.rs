//! Connection history: recording, retention, and the summaries the dashboard shows.
use super::{detail::DETAIL_LIMIT, Vault};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

impl Vault {
    /// Deletes week-old records and ten-minute-old requests, at most once a minute.
    pub(super) fn expire(&mut self) -> Result<(), ()> {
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
    pub(super) fn record_flow(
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
        if detail.is_some_and(|text| text.len() > DETAIL_LIMIT)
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
    pub(super) fn record_usage(&self, app: &str, up: u64, down: u64) -> Result<(), ()> {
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

    /// Recent connections, totals per address, and activity for the dashboard.
    pub(super) fn snapshot(&self) -> Result<Value, ()> {
        Ok(json!({
            "recent": self.query("SELECT at,app,host,ip,proto,listed,state,hits,id,coalesce(detail,''),body IS NOT NULL,coalesce(process,'') FROM shown ORDER BY id DESC LIMIT 120",&[])?,
            "stats": self.query("SELECT ip,proto,count(*) FROM shown GROUP BY ip,proto ORDER BY count(*) DESC LIMIT 120",&[])?,
            "activity": self.activity()?,
        }))
    }

    pub(super) fn activity(&self) -> Result<Value, ()> {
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
