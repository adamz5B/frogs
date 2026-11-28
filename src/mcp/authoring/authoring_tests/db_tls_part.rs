//! Database transport security through the authoring server: `project_describe`'s `tlsMode`, the connection gate (a
//! counting listener proves how many connections a `validate` call really opens), and the same settings findings
//! the CLI reports. No `examples/`; the listener is a plain `TcpListener` on `127.0.0.1:0`.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const UNSET_VARIABLE: &str = "FROGS_TEST_MCP_PW_NEVER_SET_8802";

#[tokio::test]
async fn project_describe_reports_a_tls_mode_label_per_network_connection_and_none_for_sqlite() {
    let root = project_with(
        SERVER_JSON,
        r#"{
            "pg":     { "driver": "postgres", "host": "pg.internal.example", "user": "svc-user", "database": "d", "passwordEnv": "SECRET_ENV_NAME" },
            "my":     { "driver": "mysql", "host": "my.internal.example", "database": "d", "tls": { "mode": "verify-full", "caPath": "/secret/path/ca.pem" } },
            "ms":     { "driver": "mssql", "host": "ms.internal.example" },
            "or":     { "driver": "oracle", "host": "or.internal.example", "user": "u", "serviceName": "s" },
            "lite":   { "driver": "sqlite", "database": ":memory:" },
            "broken": { "driver": "postgres", "host": "x.internal.example", "database": "d", "tls": { "mode": "verify-ca" } }
        }"#,
    );
    let s = server(&root, false);
    let response = one(&s, call(1, "project_describe", json!({}))).await;
    let text = response["result"]["content"][0]["text"].as_str().unwrap().to_string();
    let value = tool_text(&response);
    let by_name = |name: &str| {
        value["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name} in {value}"))
            .clone()
    };

    assert!(by_name("pg")["tlsMode"].as_str().unwrap().starts_with("prefer"), "{}", by_name("pg"));
    assert_eq!(by_name("my")["tlsMode"], "verify-full");
    assert_eq!(by_name("ms")["tlsMode"], "require");
    assert_eq!(by_name("or")["tlsMode"], "disable");
    assert_eq!(by_name("broken")["tlsMode"], "invalid");
    assert!(by_name("lite").get("tlsMode").is_none(), "sqlite has no transport mode: {}", by_name("lite"));
    for key in ["name", "driver"] {
        assert!(by_name("pg").get(key).is_some());
    }

    for secret in ["internal.example", "svc-user", "SECRET_ENV_NAME", "/secret/path", "ca.pem", "passwordEnv"] {
        assert!(!text.contains(secret), "{secret} leaked into project_describe: {text}");
    }
    cleanup(&root);
}

#[tokio::test]
async fn project_describe_never_reads_the_ca_file_to_report_the_mode() {
    let root = project_with(
        SERVER_JSON,
        r#"{ "db": { "driver": "postgres", "host": "h", "database": "d", "tls": { "mode": "verify-full", "caPath": "certs/does-not-exist.pem" } } }"#,
    );
    let s = server(&root, false);
    let value = tool_text(&one(&s, call(1, "project_describe", json!({}))).await);
    assert_eq!(value["connections"][0]["tlsMode"], "verify-full");
    cleanup(&root);
}

// ---------------------------------------------------------------- the connection gate

/// A listener that only counts accepts (and hangs up), standing in for a database.
async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = accepts.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, accepts)
}

fn pg_to(port: u16) -> String {
    format!(r#"{{ "db": {{ "driver": "postgres", "host": "127.0.0.1", "port": {port}, "database": "d", "user": "u" }} }}"#)
}

#[tokio::test]
async fn validate_without_allow_connections_opens_no_connection() {
    let (port, accepts) = counting_listener().await;
    let root = project_with(SERVER_JSON, &pg_to(port));
    let s = server(&root, false);
    let value = tool_text(&one(&s, call(1, "validate", json!({}))).await);
    assert_eq!(value["connections"], "skipped");
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0, "no flag, no argument: nothing may dial");
    cleanup(&root);
}

#[tokio::test]
async fn check_connections_true_without_the_server_flag_is_refused_and_opens_no_connection() {
    let (port, accepts) = counting_listener().await;
    let root = project_with(SERVER_JSON, &pg_to(port));
    let s = server(&root, false);
    let response = one(&s, call(1, "validate", json!({ "checkConnections": true }))).await;
    assert!(response.get("error").is_some(), "{response}");
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
    cleanup(&root);
}

#[tokio::test]
async fn the_server_flag_alone_without_the_per_call_argument_opens_no_connection() {
    let (port, accepts) = counting_listener().await;
    let root = project_with(SERVER_JSON, &pg_to(port));
    let s = server(&root, true);
    for (id, arguments) in [(1, json!({})), (2, json!({ "checkConnections": false }))] {
        let value = tool_text(&one(&s, call(id, "validate", arguments)).await);
        assert_eq!(value["connections"], "skipped");
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0, "the flag only permits; the call must also ask");
    cleanup(&root);
}

// Needs the Postgres driver compiled in: with no network driver there is nothing that could dial.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn both_the_server_flag_and_the_per_call_argument_open_at_least_one_connection() {
    let (port, accepts) = counting_listener().await;
    let root = project_with(SERVER_JSON, &pg_to(port));
    let s = server(&root, true);
    let value = tool_text(&one(&s, call(1, "validate", json!({ "checkConnections": true }))).await);
    assert_eq!(value["connections"], "checked");
    assert!(accepts.load(Ordering::SeqCst) >= 1, "with both, the connection check really dials");
    cleanup(&root);
}

// ---------------------------------------------------------------- the same findings as the CLI

#[tokio::test]
async fn validate_reports_the_weakness_warning_and_the_settings_failure_without_any_host_or_user() {
    let root = project_with(
        SERVER_JSON,
        &format!(
            r#"{{
                "weak": {{ "driver": "postgres", "host": "weak.internal.example", "user": "svc-user", "database": "d" }},
                "bad":  {{ "driver": "postgres", "host": "bad.internal.example", "database": "d", "passwordEnv": "{UNSET_VARIABLE}" }}
            }}"#
        ),
    );
    let s = server(&root, false);
    let response = one(&s, call(1, "validate", json!({}))).await;
    let text = response["result"]["content"][0]["text"].as_str().unwrap().to_string();
    let value = tool_text(&response);
    let findings = value["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["severity"] == "warning" && f["message"].as_str().unwrap().contains("connection 'weak'") && f["message"].as_str().unwrap().contains("v0.2.0")),
        "{value}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["problem"] == true && f["message"].as_str().unwrap().contains("connection 'bad'") && f["message"].as_str().unwrap().contains(UNSET_VARIABLE)),
        "{value}"
    );
    assert_eq!(value["ok"], false);
    for secret in ["weak.internal.example", "bad.internal.example", "svc-user"] {
        assert!(!text.contains(secret), "{secret} leaked into validate output: {text}");
    }
    cleanup(&root);
}
