//! JSON commands from the dashboard. Swift sends every value as a string.
use super::{
    detail::{stored_reason, DETAIL_LIMIT},
    Vault,
};
use crate::{
    certificate,
    lists::{normalize_apps, normalize_blocklist},
    Engine,
};
use serde_json::{json, Value};

/// The fields of one command.
struct Fields<'a>(&'a Value);

impl<'a> Fields<'a> {
    fn optional(&self, name: &str) -> Option<&'a str> {
        self.0.get(name).and_then(Value::as_str)
    }

    fn text(&self, name: &str) -> Result<&'a str, ()> {
        self.optional(name).ok_or(())
    }

    fn number(&self, name: &str) -> Result<u64, ()> {
        self.text(name)?.parse().map_err(|_| ())
    }

    /// App, host, IP, transport, and tracker flag, as `record_flow` takes them.
    fn endpoint(&self) -> Result<[&'a str; 5], ()> {
        Ok([
            self.text("app")?,
            self.text("host")?,
            self.text("ip")?,
            self.text("proto")?,
            self.text("listed")?,
        ])
    }

    fn process(&self) -> &'a str {
        self.optional("process").unwrap_or("")
    }
}

impl Vault {
    pub(super) fn command(&mut self, name: &str, value: &Value) -> Result<Value, ()> {
        self.expire()?;
        let fields = Fields(value);
        match name {
            "certificate" => Ok(json!(self.preference("local_certificate")?)),
            "createCertificate" => self.create_certificate(),
            "rotateCertificate" => self.rotate_certificate(),
            "removeCertificate" => self.remove_certificate(),

            "blockedDomains" => Ok(json!(self.preference("blocked_domains")?)),
            "saveBlockedDomains" => self.save_blocked_domains(fields.text("domains")?),
            "blockDomain" => self.block_domain(fields.text("domain")?),
            "replacements" => Ok(json!(self.preference("replacements")?)),
            "saveReplacements" => self.save_replacements(fields.text("rules")?),
            "inspectionExceptions" => Ok(json!(self.preference("inspection_exceptions")?)),
            "saveInspectionExceptions" => self.save_inspection_exceptions(fields.text("apps")?),
            "rules" => Ok(json!(self.preference("rules")?)),
            "saveRules" => self.save_rules(fields.text("rules")?),
            "updateDomains" => self.update_domains(fields.text("source")?),

            "record" => self.record_observed(&fields),
            "recordInspected" => self.record_inspected(&fields),
            "recordInspectionFailed" => self.record_inspection_failed(&fields),
            "recordBlocked" => self.record_blocked(&fields),
            "recordDetail" => self.record_detail(fields.text("detail")?, fields.number("flow")?),
            "recordUsage" => {
                let (up, down) = (fields.number("up")?, fields.number("down")?);
                self.record_usage(fields.text("app")?, up, down)?;
                Ok(json!(true))
            }

            "snapshot" => self.snapshot(),
            "flowBody" => self.flow_body(fields.number("id")?),
            "clearHistory" => self.clear_history(),
            _ => Err(()),
        }
    }

    fn create_certificate(&self) -> Result<Value, ()> {
        let root = certificate::generate_root().map_err(|_| ())?;
        let encoded = format!("der:{}", root.certificate);
        // Fails if a certificate exists, so it is never replaced by accident.
        self.query(
            "INSERT INTO prefs VALUES('local_certificate', ?), ('local_certificate_key', ?)",
            &[&encoded, &root.key],
        )?;
        self.retire_ech_key()?;
        Ok(json!(encoded))
    }

    fn rotate_certificate(&self) -> Result<Value, ()> {
        let root = certificate::generate_root().map_err(|_| ())?;
        let encoded = format!("der:{}", root.certificate);
        let updated = self.query(
            "UPDATE prefs SET v=CASE k WHEN 'local_certificate' THEN ? ELSE ? END
             WHERE k IN ('local_certificate', 'local_certificate_key')
             AND (SELECT count(*) FROM prefs WHERE k IN ('local_certificate', 'local_certificate_key'))=2
             RETURNING k",
            &[&encoded, &root.key],
        )?;
        if updated.len() != 2 {
            return Err(());
        }
        self.retire_ech_key()?;
        Ok(json!(encoded))
    }

    fn remove_certificate(&self) -> Result<Value, ()> {
        // One statement, so the CA and its ECH key go together.
        self.query(
            "DELETE FROM prefs WHERE k IN ('local_certificate', 'local_certificate_key', 'ech_key')",
            &[],
        )?;
        Ok(json!(true))
    }

    /// The ECH key is retired with the CA; a new one is made on next use.
    fn retire_ech_key(&self) -> Result<(), ()> {
        self.query("DELETE FROM prefs WHERE k='ech_key'", &[])?;
        Ok(())
    }

    fn save_blocked_domains(&self, domains: &str) -> Result<Value, ()> {
        let list = normalize_blocklist(domains).ok_or(())?;
        self.save_preference("blocked_domains", &list)?;
        Ok(json!(list))
    }

    /// Adds one domain to the saved blocklist.
    fn block_domain(&self, domain: &str) -> Result<Value, ()> {
        if domain.len() > 253 || domain.chars().any(char::is_whitespace) {
            return Err(());
        }
        let current = self.preference("blocked_domains")?.unwrap_or_default();
        self.save_blocked_domains(&format!("{current}\n{domain}"))
    }

    fn save_replacements(&mut self, rules: &str) -> Result<Value, ()> {
        if !Engine::default().set_replacements(rules) {
            return Err(());
        }
        self.save_preference("replacements", rules)?;
        self.inspection.set_replacements(rules);
        Ok(json!(rules))
    }

    fn save_inspection_exceptions(&self, apps: &str) -> Result<Value, ()> {
        let list = normalize_apps(apps).ok_or(())?;
        self.save_preference("inspection_exceptions", &list)?;
        Ok(json!(list))
    }

    fn save_rules(&mut self, rules: &str) -> Result<Value, ()> {
        let mut inspection = Engine::default();
        if !inspection.set_rules(rules) {
            return Err(());
        }
        self.save_preference("rules", rules)?;
        self.inspection = inspection;
        Ok(json!(true))
    }

    fn update_domains(&mut self, source: &str) -> Result<Value, ()> {
        let mut domains = Engine::default();
        if !domains.load_domains(source) {
            return Err(());
        }
        self.save_preference("domains", source)?;
        self.domains = domains;
        Ok(json!(true))
    }

    fn record_observed(&self, fields: &Fields) -> Result<Value, ()> {
        let state = if fields.optional("tls") == Some("1") {
            "tls"
        } else {
            "observed"
        };
        let id = self.record_flow(
            fields.endpoint()?,
            None,
            state,
            None,
            None,
            fields.process(),
        )?;
        self.number_flow(id, fields)
    }

    fn record_inspected(&self, fields: &Fields) -> Result<Value, ()> {
        let request = fields.text("request")?;
        let hits = self.inspection.hits(request.as_bytes()).ok_or(())?;
        let id = self.record_flow(
            fields.endpoint()?,
            Some(hits),
            "inspected",
            None,
            None,
            fields.process(),
        )?;
        self.number_flow(id, fields)
    }

    /// Records a failure the engine could not, such as an unreachable server.
    fn record_inspection_failed(&self, fields: &Fields) -> Result<Value, ()> {
        let reason = fields
            .optional("reason")
            .filter(|reason| !reason.is_empty())
            .map(stored_reason);
        let id = self.record_flow(
            fields.endpoint()?,
            None,
            "inspectionFailed",
            reason.as_deref(),
            None,
            fields.process(),
        )?;
        self.number_flow(id, fields)
    }

    fn record_blocked(&self, fields: &Fields) -> Result<Value, ()> {
        self.record_flow(
            fields.endpoint()?,
            None,
            "blocked",
            None,
            None,
            fields.process(),
        )?;
        Ok(json!(true))
    }

    /// Keeps the helper's number for a connection, so later events about it find the row.
    fn number_flow(&self, id: i64, fields: &Fields) -> Result<Value, ()> {
        if let Some(flow) = fields
            .optional("flow")
            .filter(|flow| flow.parse::<u64>().is_ok_and(|flow| flow != 0))
        {
            self.query(
                "UPDATE flows SET flow=? WHERE id=?",
                &[flow, &id.to_string()],
            )?;
        }
        Ok(json!(true))
    }

    /// Names the TLS session of the flow the helper numbered, once.
    fn record_detail(&self, detail: &str, flow: u64) -> Result<Value, ()> {
        if detail.len() > DETAIL_LIMIT || flow == 0 {
            return Err(());
        }
        self.query(
            "UPDATE flows SET detail=? WHERE flow=? AND detail IS NULL",
            &[detail, &flow.to_string()],
        )?;
        Ok(json!(true))
    }

    /// The request text kept with a connection, or null once it expired.
    fn flow_body(&self, id: u64) -> Result<Value, ()> {
        let rows = self.query(
            "SELECT body FROM flows WHERE id=? AND body IS NOT NULL",
            &[&id.to_string()],
        )?;
        Ok(json!(rows.first().and_then(|row| row.first())))
    }

    fn clear_history(&self) -> Result<Value, ()> {
        self.query("DELETE FROM flows", &[])?;
        self.query("DELETE FROM usage", &[])?;
        Ok(json!(true))
    }
}
