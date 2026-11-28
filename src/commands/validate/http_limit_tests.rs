//! The `frogs validate` warning for an out-of-range `httpResponseMaxBytes`.

use super::*;
use crate::commands::report::Severity;
use std::fs;
use std::path::PathBuf;

fn project(server_json: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-validate-http-limit-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir_all(root.join("api/config")).unwrap();
    fs::write(root.join(MANIFEST_FILE), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    fs::write(root.join("api/config/server.json"), server_json).unwrap();
    root
}

async fn limit_warnings(server_json: &str) -> (Vec<ReportLine>, usize) {
    let root = project(server_json);
    let report = validate_report(&root, ValidateOptions { check_connections: false }).await;
    let _ = fs::remove_dir_all(&root);
    let problems = report.problems();
    (report.lines.into_iter().filter(|l| l.message.contains("httpResponseMaxBytes")).collect(), problems)
}

#[tokio::test]
async fn a_limit_below_the_floor_is_a_warning_naming_the_range_and_not_a_problem() {
    let (lines, problems) = limit_warnings(r#"{ "httpResponseMaxBytes": 10 }"#).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].severity, Severity::Warning);
    assert!(!lines[0].problem);
    assert!(lines[0].message.contains("10 is outside 1024..=268435456"), "{}", lines[0].message);
    assert_eq!(problems, 0, "a clamped limit warns, it never fails validation");
}

#[tokio::test]
async fn a_limit_above_the_ceiling_is_a_warning() {
    let (lines, problems) = limit_warnings(r#"{ "httpResponseMaxBytes": 999999999999 }"#).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].severity, Severity::Warning);
    assert_eq!(problems, 0);
}

#[tokio::test]
async fn a_zero_limit_is_a_warning() {
    let (lines, _) = limit_warnings(r#"{ "httpResponseMaxBytes": 0 }"#).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
}

#[tokio::test]
async fn in_range_limits_including_both_boundaries_and_an_absent_key_produce_no_warning() {
    for json in [
        r#"{}"#,
        r#"{ "httpResponseMaxBytes": 1024 }"#,
        r#"{ "httpResponseMaxBytes": 10485760 }"#,
        r#"{ "httpResponseMaxBytes": 268435456 }"#,
    ] {
        let (lines, problems) = limit_warnings(json).await;
        assert!(lines.is_empty(), "{json}: {lines:?}");
        assert_eq!(problems, 0, "{json}");
    }
}
