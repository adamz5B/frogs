//! `frogs validate`'s `connections` section for database transport security: the per-connection tls line, the trust
//! wording, weakness warnings, every settings problem as a failure (checks on or off), the `exposeDetail` warning, and
//! the `--json` document carrying the same findings. Self-contained temp projects; no `examples/`.
//!
//! The process environment is never modified: tests use `passwordEnv` names that nothing sets, and loopback hosts where
//! a warning must not fire.

use super::*;
use crate::commands::report::Severity;
use std::fs;
use std::path::PathBuf;

const UNSET_VARIABLE: &str = "FROGS_TEST_VALIDATE_PW_NEVER_SET_4410";

fn project(connections_json: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-validate-dbtls-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let api = root.join("api");
    for dir in ["config/errors", "security", "datasources/endpoints"] {
        fs::create_dir_all(api.join(dir)).unwrap();
    }
    fs::write(root.join(MANIFEST_FILE), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    fs::write(api.join("config/server.json"), "{}").unwrap();
    fs::write(
        api.join("config/errors/core.json"),
        r#"{ "datasource.sql.connection_failed": { "httpStatus": 500, "exposeDetail": false } }"#,
    )
    .unwrap();
    fs::write(api.join("config/connections.json"), connections_json).unwrap();
    fs::write(api.join("security/schemes.json"), "{}").unwrap();
    root
}

async fn report_for(root: &std::path::Path, check_connections: bool) -> ValidateReport {
    validate_report(root, ValidateOptions { check_connections }).await
}

fn connections_lines(report: &ValidateReport) -> Vec<&ReportLine> {
    report.lines.iter().filter(|line| line.section == "connections").collect()
}

fn texts(report: &ValidateReport, severity: Severity) -> Vec<String> {
    connections_lines(report)
        .into_iter()
        .filter(|l| l.severity == severity)
        .map(|l| l.message.clone())
        .collect()
}

fn pg(extra: &str) -> String {
    format!(r#"{{ "main": {{ "driver": "postgres", "host": "db.internal.example", "user": "svc_user_x", "database": "d"{extra} }} }}"#)
}

fn any_line_contains(report: &ValidateReport, needle: &str) -> bool {
    connections_lines(report).iter().any(|l| l.message.contains(needle))
}

#[tokio::test]
async fn the_tls_line_names_the_connection_driver_mode_and_ca_path_as_written() {
    let root = project(&pg(r#", "tls": { "mode": "verify-full", "caPath": "certs/ca.pem" }"#));
    let report = report_for(&root, false).await;
    let infos = texts(&report, Severity::Info);
    assert!(
        infos.iter().any(|l| l == "connection 'main' (postgres): tls verify-full, caPath certs/ca.pem"),
        "{infos:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn the_trust_wording_says_adds_a_trusted_ca_and_never_uses_the_word_pinning() {
    let root = project(&pg(r#", "tls": { "mode": "verify-full", "caPath": "certs/ca.pem" }"#));
    let report = report_for(&root, false).await;
    assert!(any_line_contains(&report, "adds a trusted CA; it does not restrict trust"));
    for line in connections_lines(&report) {
        assert!(!line.message.to_lowercase().contains("pinn"), "{}", line.message);
    }
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn with_connection_checks_off_the_ca_file_is_not_read_and_a_note_says_so() {
    let root = project(&pg(r#", "tls": { "mode": "verify-full", "caPath": "certs/missing.pem" }"#));
    let report = report_for(&root, false).await;
    assert_eq!(
        report.problems(),
        0,
        "a missing caPath is not a problem when nothing is read: {:?}",
        connections_lines(&report)
    );
    assert!(texts(&report, Severity::Note).iter().any(|n| n.contains("caPath not checked")));
    assert!(
        texts(&report, Severity::Note).iter().any(|n| n.contains("were not opened")),
        "the existing 'not opened' note stays"
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn with_connection_checks_on_a_missing_ca_file_is_a_failure_naming_the_path_as_written() {
    let root = project(&pg(r#", "tls": { "mode": "verify-full", "caPath": "certs/missing.pem" }"#));
    let report = report_for(&root, true).await;
    let failures = texts(&report, Severity::Error);
    assert!(
        failures.iter().any(|m| m.contains("connection 'main'") && m.contains("certs/missing.pem")),
        "{failures:?}"
    );
    assert!(report.problems() >= 1);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_weak_remote_connection_is_a_warning_naming_the_default_change_and_not_a_problem() {
    let root = project(&pg(""));
    let report = report_for(&root, false).await;
    let warnings = texts(&report, Severity::Warning);
    let warning = warnings.iter().find(|w| w.contains("connection 'main'")).unwrap_or_else(|| panic!("{warnings:?}"));
    assert!(warning.contains("v0.2.0"), "{warning}");
    assert_eq!(report.problems(), 0, "weak transport warns, it never fails validation");
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn no_validate_line_ever_shows_the_host_or_the_user() {
    let root = project(&pg(r#", "tls": { "mode": "require" }"#));
    let report = report_for(&root, false).await;
    for line in &report.lines {
        assert!(!line.message.contains("db.internal.example"), "host leaked: {}", line.message);
        assert!(!line.message.contains("svc_user_x"), "user leaked: {}", line.message);
    }
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_loopback_connection_with_weak_transport_produces_no_warning_but_is_marked_loopback() {
    let root = project(r#"{ "main": { "driver": "postgres", "host": "127.0.0.1", "database": "d" } }"#);
    let report = report_for(&root, false).await;
    assert!(
        texts(&report, Severity::Warning).iter().all(|w| !w.contains("connection 'main'")),
        "{:?}",
        texts(&report, Severity::Warning)
    );
    assert!(
        texts(&report, Severity::Info)
            .iter()
            .any(|l| l.contains("connection 'main'") && l.contains("loopback"))
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn every_settings_problem_is_a_failure_even_with_connection_checks_off() {
    for extra in [
        format!(r#", "passwordEnv": "{UNSET_VARIABLE}""#),
        r#", "port": "5432""#.to_string(),
        r#", "tls": { "mode": "verify-ca" }"#.to_string(),
        r#", "tls": { "mode": "require", "caPath": "x.pem" }"#.to_string(),
    ] {
        let root = project(&pg(&extra));
        let report = report_for(&root, false).await;
        let failures = texts(&report, Severity::Error);
        assert!(failures.iter().any(|m| m.contains("connection 'main'")), "{extra}: {failures:?}");
        assert!(report.problems() >= 1, "{extra}");
        let _ = fs::remove_dir_all(&root);
    }
}

#[tokio::test]
async fn the_unset_password_variable_failure_names_the_variable_but_no_value() {
    let root = project(&pg(&format!(r#", "passwordEnv": "{UNSET_VARIABLE}""#)));
    let report = report_for(&root, false).await;
    assert!(any_line_contains(&report, UNSET_VARIABLE));
    assert!(any_line_contains(&report, "is not set"));
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn two_bad_connections_are_both_reported_in_one_run() {
    let root = project(&format!(
        r#"{{ "a": {{ "driver": "postgres", "database": "d", "port": 0 }}, "b": {{ "driver": "mysql", "database": "d", "passwordEnv": "{UNSET_VARIABLE}" }} }}"#
    ));
    let report = report_for(&root, false).await;
    let failures = texts(&report, Severity::Error);
    assert!(failures.iter().any(|m| m.contains("connection 'a'")), "{failures:?}");
    assert!(failures.iter().any(|m| m.contains("connection 'b'")), "{failures:?}");
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn oracle_prefer_and_require_are_failures_with_the_refusal_text() {
    let root = project(r#"{ "o": { "driver": "oracle", "host": "localhost", "user": "u", "serviceName": "s", "tls": { "mode": "require" } } }"#);
    let report = report_for(&root, false).await;
    assert!(
        texts(&report, Severity::Error).iter().any(|m| m.contains("cannot encrypt without verifying")),
        "{:?}",
        connections_lines(&report)
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn mssql_verify_full_carries_the_negative_only_ci_note() {
    let root = project(r#"{ "m": { "driver": "mssql", "host": "localhost", "tls": { "mode": "verify-full" } } }"#);
    let report = report_for(&root, false).await;
    assert!(
        texts(&report, Severity::Note).iter().any(|n| n.contains("verified in CI: negative only")),
        "{:?}",
        texts(&report, Severity::Note)
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn with_checks_on_a_connection_that_fails_settings_is_not_dialled_but_the_good_one_still_is() {
    let root = project(&format!(
        r#"{{ "bad": {{ "driver": "postgres", "database": "d", "passwordEnv": "{UNSET_VARIABLE}" }},
              "lite": {{ "driver": "sqlite", "database": ":memory:" }} }}"#
    ));
    let report = report_for(&root, true).await;
    assert!(
        texts(&report, Severity::Info).iter().any(|l| l == "connection 'lite': OK"),
        "{:?}",
        connections_lines(&report)
    );
    assert!(texts(&report, Severity::Error).iter().any(|m| m.contains("connection 'bad'")));
    assert!(
        !any_line_contains(&report, "connection 'bad': FAILED"),
        "a refused connection is reported once, as a settings failure, never as a dial failure"
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn with_checks_on_a_real_connection_failure_is_still_reported_as_a_failed_connection() {
    // An unopenable SQLite path fails the real connect quickly (a refused TCP port would sit in sqlx's 30s acquire retry).
    let root = project(r#"{ "main": { "driver": "sqlite", "database": "/definitely/not/a/real/dir/x.db" } }"#);
    let report = report_for(&root, true).await;
    assert!(
        texts(&report, Severity::Error).iter().any(|m| m.contains("connection 'main': FAILED")),
        "{:?}",
        connections_lines(&report)
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_sqlite_only_project_gets_no_tls_lines_so_existing_output_is_unchanged() {
    let root = project(r#"{ "lite": { "driver": "sqlite", "database": ":memory:" } }"#);
    let report = report_for(&root, false).await;
    assert!(
        !connections_lines(&report).iter().any(|l| l.message.contains("tls")),
        "{:?}",
        connections_lines(&report)
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_unknown_driver_is_left_alone_by_settings_preparation() {
    let root = project(r#"{ "odd": { "driver": "nosuchdriver", "port": "not a number" } }"#);
    let report = report_for(&root, false).await;
    assert!(texts(&report, Severity::Error).is_empty(), "{:?}", connections_lines(&report));
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_literal_password_key_is_a_warning_naming_the_key_but_never_showing_the_value() {
    let root = project(&pg(r#", "password": "hunter2-literal", "tls": { "mode": "verify-full" }"#));
    let report = report_for(&root, false).await;
    assert!(texts(&report, Severity::Warning).iter().any(|w| w.contains("'password'")));
    for line in &report.lines {
        assert!(!line.message.contains("hunter2-literal"), "{}", line.message);
    }
    let _ = fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------- the exposeDetail warning

#[tokio::test]
async fn expose_detail_true_on_connection_failed_is_a_warning_when_connections_exist() {
    let root = project(r#"{ "lite": { "driver": "sqlite", "database": ":memory:" } }"#);
    fs::write(
        root.join("api/config/errors/core.json"),
        r#"{ "datasource.sql.connection_failed": { "httpStatus": 500, "exposeDetail": true } }"#,
    )
    .unwrap();
    let report = report_for(&root, false).await;
    let warnings = texts(&report, Severity::Warning);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("datasource.sql.connection_failed") && w.contains("exposeDetail: true")),
        "{warnings:?}"
    );
    assert_eq!(report.problems(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn the_default_expose_detail_false_produces_no_such_warning() {
    let root = project(r#"{ "lite": { "driver": "sqlite", "database": ":memory:" } }"#);
    let report = report_for(&root, false).await;
    assert!(!texts(&report, Severity::Warning).iter().any(|w| w.contains("exposeDetail")));
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_registry_entry_that_lives_in_a_second_errors_file_is_judged_through_the_merged_registry() {
    let root = project(r#"{ "lite": { "driver": "sqlite", "database": ":memory:" } }"#);
    fs::write(root.join("api/config/errors/core.json"), "{}").unwrap();
    fs::write(
        root.join("api/config/errors/zz-extra.json"),
        r#"{ "datasource.sql.connection_failed": { "httpStatus": 503, "exposeDetail": true } }"#,
    )
    .unwrap();
    let report = report_for(&root, false).await;
    assert!(
        texts(&report, Severity::Warning).iter().any(|w| w.contains("exposeDetail: true")),
        "{:?}",
        connections_lines(&report)
    );
    let _ = fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------- --json

#[tokio::test]
async fn the_json_document_carries_the_weakness_warning_and_the_settings_failure_with_schema_version_1() {
    let root = project(&format!(
        r#"{{ "weak": {{ "driver": "postgres", "host": "db.internal.example", "database": "d" }},
              "bad": {{ "driver": "postgres", "database": "d", "passwordEnv": "{UNSET_VARIABLE}" }} }}"#
    ));
    let report = report_for(&root, false).await;
    let (document, exit_code) = json_document(&report);
    assert_eq!(document["schemaVersion"], 1);
    assert_eq!(document["ok"], false);
    assert_eq!(exit_code, 1);
    let findings = document["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["severity"] == "warning" && f["section"] == "connections" && f["message"].as_str().unwrap().contains("connection 'weak'")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["severity"] == "error" && f["problem"] == true && f["message"].as_str().unwrap().contains("connection 'bad'")),
        "{findings:?}"
    );
    let text = document.to_string();
    assert!(!text.contains("db.internal.example"), "no host in the JSON document");
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_clean_loopback_project_validates_ok_in_json() {
    let root = project(r#"{ "main": { "driver": "postgres", "host": "localhost", "database": "d", "tls": { "mode": "disable" } } }"#);
    let report = report_for(&root, false).await;
    let (document, exit_code) = json_document(&report);
    assert_eq!((document["ok"].clone(), exit_code), (serde_json::json!(true), 0), "{document}");
    let _ = fs::remove_dir_all(&root);
}
