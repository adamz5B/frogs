//! `ProtectedPaths::add_db_tls`: a database `tls.caPath` is never servable, wherever it points.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::deny::*;
use crate::config::ConnectionConfig;

fn temp_root() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        ".frogs-dbtls-deny-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(root.join("api")).unwrap();
    std::fs::canonicalize(&root).unwrap()
}

fn connections(json: &str) -> HashMap<String, ConnectionConfig> {
    serde_json::from_str(json).unwrap()
}

fn list(root: &Path, protected: &ProtectedPaths) -> DenyList {
    DenyList::new(root, root, false, protected)
}

#[test]
fn a_relative_ca_path_is_protected_against_the_api_folder_it_resolves_in_even_when_it_points_outside_api() {
    let root = temp_root();
    let mut protected = ProtectedPaths::default();
    protected.add_db_tls(
        &connections(r#"{ "main": { "driver": "postgres", "database": "d", "tls": { "mode": "verify-full", "caPath": "../certs/db-ca.pem" } } }"#),
        &root.join("api"),
    );
    let deny = list(&root, &protected);
    for denied in ["certs/db-ca.pem", "CERTS/DB-CA.PEM"] {
        assert_eq!(deny.request_verdict(denied), Some(DenyReason::Protected), "{denied}");
    }
    assert_eq!(deny.request_verdict("certs/other.pem"), None, "only the declared file, not its folder");
    assert!(deny.problems().is_empty(), "{:?}", deny.problems());
}

#[test]
fn every_connections_ca_path_is_protected_and_connections_without_one_add_nothing() {
    let root = temp_root();
    let mut protected = ProtectedPaths::default();
    protected.add_db_tls(
        &connections(
            r#"{
                "a": { "driver": "postgres", "database": "d", "tls": { "mode": "verify-full", "caPath": "../one.pem" } },
                "b": { "driver": "mysql", "database": "d", "tls": { "mode": "verify-full", "caPath": "../two.pem" } },
                "c": { "driver": "postgres", "database": "d", "tls": { "mode": "require" } },
                "d": { "driver": "postgres", "database": "d" },
                "e": { "driver": "postgres", "database": "d", "tls": "not an object" },
                "f": { "driver": "sqlite", "database": ":memory:" }
            }"#,
        ),
        &root.join("api"),
    );
    let deny = list(&root, &protected);
    assert_eq!(deny.request_verdict("one.pem"), Some(DenyReason::Protected));
    assert_eq!(deny.request_verdict("two.pem"), Some(DenyReason::Protected));
    assert_eq!(deny.request_verdict("three.pem"), None);
}

#[test]
fn a_ca_path_that_is_not_a_string_is_ignored_here_and_left_to_settings_validation() {
    let root = temp_root();
    let mut protected = ProtectedPaths::default();
    protected.add_db_tls(
        &connections(r#"{ "a": { "driver": "postgres", "database": "d", "tls": { "mode": "verify-full", "caPath": 5 } } }"#),
        &root.join("api"),
    );
    assert!(list(&root, &protected).problems().is_empty());
}
