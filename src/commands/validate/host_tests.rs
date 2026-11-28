//! `frogs validate` and the listen address (security fix plan 03): the refusals `frogs run` makes are counted
//! errors here, and the loopback-server-host note is information only.

use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::commands::report::Severity;

fn tempdir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "frogs-validate-host-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn api_project(server_json: &str) -> PathBuf {
    let root = tempdir();
    fs::write(root.join("openapi.yaml"), "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    fs::create_dir_all(root.join("api/config")).unwrap();
    fs::write(root.join("api/config/server.json"), server_json).unwrap();
    root
}

fn add_web(root: &Path, web_json: &str) {
    fs::write(root.join("webserve.json"), web_json).unwrap();
    fs::write(root.join("index.html"), "<html></html>").unwrap();
}

async fn report(root: &Path) -> ValidateReport {
    validate_report(root, ValidateOptions { check_connections: false }).await
}

fn host_lines(report: &ValidateReport) -> Vec<&ReportLine> {
    report.lines.iter().filter(|l| l.problem).collect()
}

#[tokio::test]
async fn an_unparseable_server_host_is_one_counted_config_error() {
    let root = api_project(r#"{ "host": "example.com" }"#);
    let report = report(&root).await;
    assert_eq!(report.problems(), 1, "{:#?}", report.lines.iter().map(|l| &l.message).collect::<Vec<_>>());
    let line = host_lines(&report)[0];
    assert!(line.problem && line.severity == Severity::Error && line.section == "config", "{line:?}");
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_web_host_next_to_a_server_json_without_a_host_is_one_counted_error() {
    let root = api_project("{}");
    add_web(&root, r#"{ "startPage": "index.html", "host": "127.0.0.1" }"#);
    let report = report(&root).await;
    assert_eq!(report.problems(), 1, "{:#?}", report.lines.iter().map(|l| &l.message).collect::<Vec<_>>());
    assert!(host_lines(&report).iter().any(|l| l.problem && l.message.contains("config/server.json")));
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_unparseable_web_host_next_to_a_valid_server_host_is_a_counted_error() {
    let root = api_project(r#"{ "host": "127.0.0.1" }"#);
    add_web(&root, r#"{ "startPage": "index.html", "host": "nonsense" }"#);
    let report = report(&root).await;
    assert!(report.problems() >= 1);
    assert!(host_lines(&report).iter().any(|l| l.problem && l.message.contains("webserve.json")));
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn differing_non_loopback_hosts_in_a_both_role_project_are_a_counted_error() {
    let root = api_project(r#"{ "host": "192.168.1.5" }"#);
    add_web(&root, r#"{ "startPage": "index.html", "host": "10.0.0.5" }"#);
    let report = report(&root).await;
    assert_eq!(report.problems(), 1, "{:#?}", report.lines.iter().map(|l| &l.message).collect::<Vec<_>>());
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_loopback_server_host_with_a_different_web_host_is_an_info_note_and_not_a_problem() {
    let root = api_project(r#"{ "host": "127.0.0.1" }"#);
    add_web(&root, r#"{ "startPage": "index.html", "host": "0.0.0.0" }"#);
    let report = report(&root).await;
    assert_eq!(report.problems(), 0, "{:#?}", report.lines.iter().map(|l| &l.message).collect::<Vec<_>>());
    let note = report.lines.iter().find(|l| l.message.contains("ignored")).expect("the note should be reported");
    assert!(note.severity == Severity::Info && !note.problem && note.section == "web", "{note:?}");
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_unparseable_host_in_a_web_only_project_is_a_counted_web_error() {
    let root = tempdir();
    add_web(&root, r#"{ "startPage": "index.html", "host": "example.com" }"#);
    let report = report(&root).await;
    assert_eq!(report.problems(), 1, "{:#?}", report.lines.iter().map(|l| &l.message).collect::<Vec<_>>());
    assert!(report.lines.iter().any(|l| l.problem && l.section == "web" && l.message.contains("webserve.json")));
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn valid_hosts_and_operational_access_print_no_new_problem_lines() {
    let root = api_project(r#"{ "host": "127.0.0.1", "operationalAccess": "localhost" }"#);
    add_web(&root, r#"{ "startPage": "index.html" }"#);
    let report = report(&root).await;
    assert_eq!(report.problems(), 0, "{:#?}", report.lines.iter().map(|l| &l.message).collect::<Vec<_>>());
    assert!(report.lines.iter().all(|l| !l.message.contains("ignored") && !l.message.contains("listen address")));
    let _ = fs::remove_dir_all(&root);
}
