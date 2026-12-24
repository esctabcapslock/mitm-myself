use super::{
    detail::clipped,
    exchange::HttpsExchange,
    ffi::{panic_reason, vault_open, vault_record_early},
    Vault,
};
use crate::lists::{blocklist_matches, normalize_blocklist};
use serde_json::{json, Value};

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
    let prepare =
        |vault: &Vault| vault.prepare_https("org.example.App".into(), "example.org".into(), 443);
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
    let list = normalize_blocklist("tracker.example\n192.0.2.9").unwrap();
    assert!(blocklist_matches(&list, "tracker.example"));
    assert!(blocklist_matches(&list, "a.b.TRACKER.example."));
    assert!(!blocklist_matches(&list, "nottracker.example"));
    assert!(!blocklist_matches(&list, "example"));
    assert!(!blocklist_matches("", "tracker.example"));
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
        reason.starts_with("synthetic failure 7 at ") && reason.contains("tests.rs:"),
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

#[test]
fn saving_either_kind_of_rule_keeps_the_other() {
    let handle = unsafe { vault_open(c":memory:".as_ptr(), [7_u8; 32].as_ptr()) };
    assert!(!handle.is_null());
    let mut vault = unsafe { Box::from_raw(handle) };
    let replaced = |vault: &Vault| vault.inspection.replace(b"secret").unwrap();
    vault
        .command("saveReplacements", &json!({"rules": "secret => hidden"}))
        .unwrap();
    vault
        .command("saveRules", &json!({"rules": "token=[0-9]+"}))
        .unwrap();
    assert_eq!(replaced(&vault).as_deref(), Some(&b"hidden"[..]));
    assert_eq!(vault.inspection.hits(b"token=42"), Some(1));

    vault
        .command("saveReplacements", &json!({"rules": "secret => gone"}))
        .unwrap();
    assert_eq!(replaced(&vault).as_deref(), Some(&b"gone"[..]));
    assert_eq!(vault.inspection.hits(b"token=42"), Some(1));

    // A rejected rule changes neither.
    assert!(vault.command("saveRules", &json!({"rules": "("})).is_err());
    assert_eq!(replaced(&vault).as_deref(), Some(&b"gone"[..]));
    assert_eq!(vault.inspection.hits(b"token=42"), Some(1));
}
