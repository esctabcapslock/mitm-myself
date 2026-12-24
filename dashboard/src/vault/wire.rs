//! JSON replies from the bridge.
use serde::Deserialize;
use std::collections::HashMap;

/// First line of the history reply when the vault process restarted, locked; JSON follows.
pub(super) const VAULT_RESTARTED: &[u8] = b"vault-restarted\n";

/// Why the vault process stopped.
#[derive(Deserialize)]
pub(super) struct VaultExit {
    pub(super) reason: String,
    pub(super) report: Option<String>,
}

/// A Python environment whose certifi bundle points at the Python CA bundle.
#[derive(Clone, Deserialize)]
pub(super) struct CertifiEntry {
    pub(super) path: String,
    pub(super) name: String,
    pub(super) status: String,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct InspectionState {
    pub(super) has_certificate: bool,
    #[serde(default)]
    pub(super) certificate_outdated: bool,
    pub(super) trust: String,
    pub(super) enabled: bool,
    #[serde(default)]
    pub(super) node_trust: bool,
    #[serde(default)]
    pub(super) node_state: String,
    #[serde(default)]
    pub(super) node_target: String,
    #[serde(default)]
    pub(super) python_trust: bool,
    #[serde(default)]
    pub(super) python_state: String,
    #[serde(default)]
    pub(super) python_target: String,
    #[serde(default)]
    pub(super) certifi: Vec<CertifiEntry>,
    #[serde(default)]
    pub(super) uv_trust: bool,
    #[serde(default)]
    pub(super) uv_state: String,
    #[serde(default)]
    pub(super) uv_target: String,
    pub(super) busy: bool,
    pub(super) status: String,
    pub(super) dirty: bool,
    pub(super) apps: Vec<InspectionApp>,
}

#[derive(Deserialize)]
pub(super) struct ListReply {
    pub(super) ok: bool,
    pub(super) text: Option<String>,
    pub(super) status: String,
    #[serde(default)]
    pub(super) pending: bool,
}

#[derive(Clone, Deserialize)]
pub(super) struct InspectionApp {
    pub(super) id: String,
    pub(super) name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MonitoringState {
    pub(super) active: bool,
    pub(super) busy: bool,
    pub(super) update_available: bool,
    pub(super) error: Option<String>,
    pub(super) installed: Option<HelperBuild>,
    pub(super) bundled: HelperBuild,
    pub(super) packets: Option<Packets>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Packets {
    pub(super) packets: u64,
    pub(super) ip_bytes: u64,
    #[serde(default)]
    pub(super) ip_families: HashMap<String, u64>,
    #[serde(default)]
    pub(super) ip_protocols: HashMap<String, u64>,
}

#[derive(Deserialize)]
pub(super) struct HelperBuild {
    pub(super) version: Option<String>,
    pub(super) identifier: Option<String>,
    pub(super) date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Access {
    pub(super) password: u32,
    #[serde(rename = "touchIDEnabled")]
    pub(super) touch_id_enabled: bool,
    #[serde(rename = "touchIDAvailable", default)]
    pub(super) touch_id_available: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Unlocked {
    #[serde(rename = "touchIDEnabled")]
    pub(super) touch_id_enabled: bool,
    pub(super) enrollment_failed: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Snapshot {
    pub(super) recent: Vec<Connection>,
    #[serde(default)]
    pub(super) stats: Vec<(String, String, String)>,
    #[serde(default)]
    pub(super) app_names: HashMap<String, String>,
    #[serde(default)]
    pub(super) dates: HashMap<String, String>,
    pub(super) activity: Option<Activity>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Activity {
    pub(super) live_end: String,
    pub(super) live: Vec<(String, String)>,
    pub(super) hour_start: String,
    pub(super) hourly: Vec<(String, String)>,
    pub(super) totals: Vec<(String, String, String)>,
    pub(super) protocols: Vec<(String, String)>,
    pub(super) ip_families: Vec<(String, String)>,
    pub(super) apps: Vec<(String, String)>,
    #[serde(default)]
    pub(super) app_bytes: Vec<(String, String)>,
    pub(super) destinations: Vec<(String, String)>,
}

impl Snapshot {
    pub(super) fn app_name<'a>(&'a self, identifier: &'a str) -> &'a str {
        self.app_names
            .get(identifier)
            .map_or(identifier, String::as_str)
    }
}

#[derive(Clone, Deserialize)]
pub(super) struct Connection(
    pub(super) String,
    pub(super) String,
    pub(super) String,
    pub(super) String,
    pub(super) String,
    pub(super) String,
    pub(super) String,
    pub(super) String,
    pub(super) String,
    // Protocol and TLS session, and whether a viewable request is kept.
    pub(super) String,
    pub(super) String,
    #[serde(default)] pub(super) String,
);

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn decodes_list_reply() -> serde_json::Result<()> {
        let reply: ListReply =
            serde_json::from_str(r#"{"ok":true,"text":"a.test","status":"Saved"}"#)?;
        assert!(reply.ok);
        assert_eq!(reply.text.as_deref(), Some("a.test"));
        assert_eq!(reply.status, "Saved");
        let failed: ListReply = serde_json::from_str(r#"{"ok":false,"status":"No"}"#)?;
        assert!(!failed.ok && failed.text.is_none());
        Ok(())
    }

    #[test]
    fn decodes_inspection_state() -> serde_json::Result<()> {
        let state: InspectionState = serde_json::from_str(
            r#"{"unlocked":true,"hasCertificate":true,"trust":"trusted","enabled":false,"busy":false,"status":"","dirty":true,"apps":[{"id":"org.example.app","name":"Example"}]}"#,
        )?;
        assert!(state.has_certificate && state.dirty && !state.enabled && !state.busy);
        assert_eq!(state.trust, "trusted");
        assert!(state.status.is_empty());
        assert_eq!(state.apps[0].id, "org.example.app");
        assert_eq!(state.apps[0].name, "Example");
        Ok(())
    }

    #[test]
    fn decodes_helper_update_metadata() -> serde_json::Result<()> {
        let status: MonitoringState = serde_json::from_str(
            r#"{"active":false,"busy":false,"updateAvailable":true,"installed":{"version":"1","identifier":"old"},"packets":{"packets":4,"ipBytes":400,"ipFamilies":{"4":3},"ipProtocols":{"6":3}},"bundled":{"version":"2","identifier":"new","date":"Jan 1, 2026 at 12:00"}}"#,
        )?;
        assert!(status.update_available);
        assert_eq!(
            status.packets.map(|p| (p.packets, p.ip_bytes)),
            Some((4, 400))
        );
        assert!(!status.active);
        assert!(!status.busy);
        assert!(status.error.is_none());
        assert_eq!(
            status
                .installed
                .and_then(|build| build.identifier)
                .as_deref(),
            Some("old")
        );
        assert_eq!(status.bundled.identifier.as_deref(), Some("new"));
        Ok(())
    }

    #[test]
    fn decodes_vault_wire_payloads() -> serde_json::Result<()> {
        let access: Access = serde_json::from_str(
            r#"{"password":1,"touchIDEnabled":true,"touchIDAvailable":true}"#,
        )?;
        assert_eq!(access.password, 1);
        assert!(access.touch_id_enabled);
        let snapshot: Snapshot = serde_json::from_str(
            r#"{"recent":[["100","org.example.client","example.test","192.0.2.1","tcp","0","inspected","2","7","HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256","1"]],"stats":[["192.0.2.1","tcp","3"]],"activity":{"liveEnd":"305","live":[["300","10"]],"hourStart":"3600","hourly":[["3600","2"]],"totals":[["2","1","0"]],"protocols":[["TCP","2"]],"ipFamilies":[["IPv4","2"]],"apps":[["org.example.client","2"]],"destinations":[["example.test","2"]]},"appNames":{"org.example.client":"Example Client"},"dates":{"100":"Jan 1, 1970 at 00:01:40"}}"#,
        )?;
        let Connection(time, app, host, ip, transport, _, state, matches, _, detail, has_body, _) =
            &snapshot.recent[0];
        assert_eq!(detail, "HTTP/1.1 · TLSv1.3 · TLS_AES_128_GCM_SHA256");
        assert_eq!(has_body, "1");
        assert_eq!(snapshot.stats.len(), 1);
        assert_eq!(snapshot.app_name(app), "Example Client");
        assert_eq!(snapshot.activity.as_ref().map(|a| a.hourly.len()), Some(1));
        assert_eq!(
            snapshot.app_name("org.example.unknown"),
            "org.example.unknown"
        );
        assert_eq!(
            snapshot.dates.get(time).map(String::as_str),
            Some("Jan 1, 1970 at 00:01:40")
        );
        assert_eq!(
            (
                app.as_str(),
                host.as_str(),
                ip.as_str(),
                transport.as_str(),
                state.as_str(),
                matches.as_str()
            ),
            (
                "org.example.client",
                "example.test",
                "192.0.2.1",
                "tcp",
                "inspected",
                "2"
            )
        );
        Ok(())
    }
}
