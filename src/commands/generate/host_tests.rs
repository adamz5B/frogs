//! What `frogs generate` scaffolds for `host` / `operationalAccess` (security fix plan 03): new projects start
//! loopback-only, and a role added later never produces a config the startup check would refuse.

use std::fs;
use std::path::PathBuf;

use super::*;

fn tempdir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "frogs-generate-host-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

const EMPTY_SPEC: &str = "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n";

fn json(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_new_api_project_gets_a_loopback_host_and_localhost_operational_access() {
    let root = tempdir();
    fs::write(root.join("openapi.yaml"), EMPTY_SPEC).unwrap();
    generate_report(&root, None).unwrap();

    let server = json(&root.join("api/config/server.json"));
    assert_eq!(server["host"], "127.0.0.1");
    assert_eq!(server["operationalAccess"], "localhost");
    let config = crate::config::Config::load(&root.join("api")).unwrap();
    assert_eq!(config.server.listen_ip().unwrap(), "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(config.server.operational_access(), crate::config::OperationalAccess::Localhost);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_new_web_only_project_gets_a_loopback_host_in_webserve_json() {
    let root = tempdir();
    fs::write(root.join("index.html"), "<html></html>").unwrap();
    generate_report(&root, None).unwrap();

    let web = json(&root.join("webserve.json"));
    assert_eq!(web["host"], "127.0.0.1");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_new_both_role_project_gets_host_in_server_json_only_and_the_pair_passes_the_startup_check() {
    let root = tempdir();
    fs::write(root.join("openapi.yaml"), EMPTY_SPEC).unwrap();
    fs::write(root.join("index.html"), "<html></html>").unwrap();
    generate_report(&root, None).unwrap();

    let web = json(&root.join("webserve.json"));
    assert!(web.get("host").is_none(), "webserve.json's host would be ignored next to server.json's: {web}");
    assert_eq!(json(&root.join("api/config/server.json"))["host"], "127.0.0.1");

    let server = crate::config::Config::load(&root.join("api")).unwrap().server;
    let web = crate::webserve::load(&root.join("webserve.json")).unwrap();
    let decision = crate::commands::run::listen_decision(Some(&server), Some(&web)).unwrap();
    assert!(decision.ip.is_loopback() && decision.notes.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_older_api_project_without_host_that_gains_a_web_role_still_passes_the_startup_check() {
    let root = tempdir();
    fs::write(root.join("openapi.yaml"), EMPTY_SPEC).unwrap();
    generate_report(&root, None).unwrap();
    // Simulate a server.json written by an older frogs: no host, no operationalAccess.
    fs::write(root.join("api/config/server.json"), r#"{ "port": 8080 }"#).unwrap();
    fs::write(root.join("index.html"), "<html></html>").unwrap();
    generate_report(&root, None).unwrap();

    let web = crate::webserve::load(&root.join("webserve.json")).unwrap();
    assert_eq!(web.host, None, "a web host next to a host-less server.json would be refused at startup");
    let server = crate::config::Config::load(&root.join("api")).unwrap().server;
    let decision = crate::commands::run::listen_decision(Some(&server), Some(&web)).expect("the combination generate produced must start");
    assert!(decision.ip.is_unspecified(), "an older project keeps its old every-interface behaviour");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_existing_server_json_is_left_byte_for_byte_untouched() {
    let root = tempdir();
    fs::write(root.join("openapi.yaml"), EMPTY_SPEC).unwrap();
    fs::create_dir_all(root.join("api/config")).unwrap();
    let original = r#"{ "port": 9999 }"#;
    fs::write(root.join("api/config/server.json"), original).unwrap();
    generate_report(&root, None).unwrap();
    assert_eq!(fs::read_to_string(root.join("api/config/server.json")).unwrap(), original);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_existing_webserve_json_keeps_its_host_setting_untouched() {
    let root = tempdir();
    fs::write(root.join("index.html"), "<html></html>").unwrap();
    let original = r#"{ "startPage": "index.html", "host": "0.0.0.0" }"#;
    fs::write(root.join("webserve.json"), original).unwrap();
    generate_report(&root, None).unwrap();
    assert_eq!(fs::read_to_string(root.join("webserve.json")).unwrap(), original);
    let _ = fs::remove_dir_all(&root);
}
