//! Startup refusals for a connection whose settings can never work (unset `passwordEnv`, bad port, refused `tls`
//! combination): `InvalidInput` from the same entry points `frogs run` and a registered service use, *before* any
//! connection, bind or pidfile. Self-contained temp projects only; nothing here touches `examples/`.
//!
//! The process environment can't be changed in-process (no `set_var`), so the `PG*` environment refusals are driven
//! through the real binary in `tests/config_refusal_exit.rs`, where the variable lives in the child's environment.

use std::path::PathBuf;

use super::*;

fn tempdir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "frogs-run-dbsettings-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A complete API-role project (so assembly gets as far as the connection step) with the given `connections.json`.
fn project(connections_json: &str) -> PathBuf {
    let root = tempdir();
    let api = root.join("api");
    for dir in ["config/errors", "security", "datasources/endpoints"] {
        std::fs::create_dir_all(api.join(dir)).unwrap();
    }
    std::fs::write(root.join("openapi.yaml"), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    std::fs::write(api.join("config/server.json"), r#"{ "features": { "requestValidation": false } }"#).unwrap();
    std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
    std::fs::write(api.join("config/connections.json"), connections_json).unwrap();
    std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
    root
}

const UNSET_VARIABLE: &str = "FROGS_TEST_PASSWORD_NEVER_SET_7731";

fn network_connection(extra: &str) -> String {
    format!(r#"{{ "driver": "postgres", "host": "frogs-test-db.invalid", "database": "d", "user": "u"{extra} }}"#)
}

#[tokio::test]
async fn an_unset_password_env_refuses_startup_as_invalid_input_naming_the_variable() {
    let root = project(&format!(
        r#"{{ "main": {} }}"#,
        network_connection(&format!(r#", "passwordEnv": "{UNSET_VARIABLE}""#))
    ));
    let err = build_api_router(&root, false).await.map(|_| ()).expect_err("an unset passwordEnv must refuse");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    assert!(
        crate::exit_codes::is_config_refusal(&err),
        "a service must treat this as a configuration refusal (exit 78)"
    );
    assert!(err.to_string().contains("refusing to start"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_refused_connection_leaves_no_pidfile_and_creates_no_sqlite_file() {
    let sqlite_path = tempdir().join("never-created.db");
    let connections = format!(
        r#"{{ "lite": {{ "driver": "sqlite", "database": "{}" }}, "main": {} }}"#,
        sqlite_path.to_string_lossy().replace('\\', "/"),
        network_connection(&format!(r#", "passwordEnv": "{UNSET_VARIABLE}""#))
    );
    let root = project(&connections);
    let err = run_direct_with_shutdown(&root, async {}).await.expect_err("refused");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    assert!(!root.join(".frogs/run.json").exists(), "refusal happens before the pidfile");
    assert!(!sqlite_path.exists(), "refusal happens before any connection is opened, SQLite included");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn every_bad_connection_is_counted_in_the_one_refusal() {
    let root = project(&format!(
        r#"{{ "a": {}, "b": {}, "c": {} }}"#,
        network_connection(r#", "port": "5432""#),
        network_connection(&format!(r#", "passwordEnv": "{UNSET_VARIABLE}""#)),
        network_connection(r#", "tls": { "mode": "verify-ca" }"#)
    ));
    let err = build_api_router(&root, false).await.map(|_| ()).expect_err("refused");
    assert!(err.to_string().starts_with("3 problem(s)"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn each_settings_refusal_is_invalid_input_before_connect() {
    for extra in [
        r#", "port": "5432""#,
        r#", "port": 70000"#,
        r#", "port": 0"#,
        r#", "host": 12"#,
        r#", "tls": { "mode": "verify-ca" }"#,
        r#", "tls": { "mode": "bogus" }"#,
        r#", "tls": "verify-full""#,
        r#", "tls": { "mode": "require", "caPath": "x.pem" }"#,
        r#", "tls": { "mode": "verify-full", "caPath": "missing/ca.pem" }"#,
        r#", "tls": { "mode": "verify-full", "extra": 1 }"#,
    ] {
        let root = project(&format!(r#"{{ "main": {} }}"#, network_connection(extra)));
        let err = build_api_router(&root, false).await.map(|_| ()).expect_err(extra);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{extra}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[tokio::test]
async fn an_oracle_prefer_or_require_refuses_startup() {
    for mode in ["prefer", "require"] {
        let root = project(&format!(
            r#"{{ "o": {{ "driver": "oracle", "host": "h", "user": "u", "serviceName": "s", "tls": {{ "mode": "{mode}" }} }} }}"#
        ));
        let err = build_api_router(&root, false).await.map(|_| ()).expect_err(mode);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{mode}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[tokio::test]
async fn a_project_with_only_sqlite_connections_and_a_stray_tls_key_still_builds() {
    let root = project(r#"{ "lite": { "driver": "sqlite", "database": ":memory:", "tls": { "mode": "verify-full" } } }"#);
    assert!(build_api_router(&root, false).await.is_ok(), "tls on sqlite is a warning, never a refusal");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_unknown_driver_keeps_todays_connect_time_behaviour_rather_than_a_settings_refusal() {
    // The old path ends in `process::exit(1)` inside build_api_router, so prove only that settings preparation lets it
    // through (`prepare_connections` is what we call here).
    let mut connections = HashMap::new();
    connections.insert("odd".to_string(), serde_json::from_str(r#"{ "driver": "nosuchdriver", "port": "x" }"#).unwrap());
    assert!(crate::sql::prepare_connections(&connections, Path::new(""), crate::sql::CheckScope::Full).is_ok());
}

// ---------------------------------------------------------------- the registered-service precheck

#[test]
fn the_service_precheck_refuses_the_environment_independent_problems() {
    for extra in [
        r#", "port": "5432""#,
        r#", "tls": { "mode": "verify-ca" }"#,
        r#", "tls": { "mode": "require", "caPath": "x.pem" }"#,
        r#", "host": """#,
    ] {
        let root = project(&format!(r#"{{ "main": {} }}"#, network_connection(extra)));
        let err = precheck_security_for_service(&root).expect_err(extra);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{extra}: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn the_service_precheck_does_not_judge_the_operators_environment_or_files() {
    // An unset passwordEnv and a caPath that does not exist are the *service's* environment and account to judge at
    // start, not the shell `frogs register` runs in.
    let root = project(&format!(
        r#"{{ "main": {} }}"#,
        network_connection(&format!(
            r#", "passwordEnv": "{UNSET_VARIABLE}", "tls": {{ "mode": "verify-full", "caPath": "missing/ca.pem" }}"#
        ))
    ));
    assert!(
        precheck_security_for_service(&root).is_ok(),
        "register must not refuse on environment-dependent checks"
    );
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------- caPath is never servable

#[tokio::test]
async fn a_ca_path_outside_api_but_inside_the_web_root_is_never_served_in_a_both_role_project() {
    let root = project("{}");
    let root = std::fs::canonicalize(&root).unwrap();
    std::fs::write(root.join("index.html"), "<html>public</html>").unwrap();
    std::fs::write(root.join("webserve.json"), r#"{ "startPage": "index.html" }"#).unwrap();
    std::fs::create_dir_all(root.join("certs")).unwrap();
    std::fs::write(root.join("certs/db-ca.pem"), "SECRET-DB-CA").unwrap();
    std::fs::write(root.join("certs/other.pem"), "public-other").unwrap();
    // The caPath is declared in connections.json relative to api/ (so `../certs/...` is the project's certs folder).
    // Collecting the protected paths is what the API side does; `connect_all` is not involved.
    std::fs::write(
        root.join("api/config/connections.json"),
        format!(
            r#"{{ "main": {} }}"#,
            network_connection(r#", "tls": { "mode": "verify-full", "caPath": "../certs/db-ca.pem" }"#)
        ),
    )
    .unwrap();
    let api_dir = crate::project::api_base(&root);
    let config = Config::load(&api_dir).unwrap();
    let mut protected = ProtectedPaths::default();
    protected.add_db_tls(&config.connections, &api_dir);
    let (web_router, _) = build_web_router(&root, true, protected).expect("the web side builds");
    let addr = crate::server::spawn_served(web_router, false).await;

    let client = reqwest::Client::new();
    for target in ["/certs/db-ca.pem", "/CERTS/DB-CA.PEM", "/certs/db-ca.pem?x=1", "/certs/%64b-ca.pem"] {
        let response = client.get(format!("http://{addr}{target}")).send().await.unwrap();
        assert_eq!(response.status(), 404, "{target}");
        assert!(!response.text().await.unwrap().contains("SECRET-DB-CA"), "{target} leaked the CA file");
    }
    let sibling = client.get(format!("http://{addr}/certs/other.pem")).send().await.unwrap();
    assert_eq!(sibling.status(), 200, "only the declared caPath is protected, not its folder");
    assert_eq!(sibling.text().await.unwrap(), "public-other");
}

// ---------------------------------------------------------------- startup warnings

#[tokio::test]
async fn startup_logs_the_preparation_warnings_through_tracing() {
    // `build_api_router_with_protected` is the one place both roles, a service-managed run and the Windows service host
    // pass through, so a `tracing::warn!` there reaches every startup path.
    let logs = crate::server::test_pki::LogBuffer::default();
    let _guard = logs.install(tracing::Level::WARN);
    let root = project(r#"{ "lite": { "driver": "sqlite", "database": ":memory:", "tls": { "mode": "require" } } }"#);
    let _ = build_api_router(&root, false).await.expect("builds");
    assert!(logs.text().contains("connection 'lite' (sqlite)"), "{}", logs.text());
    let _ = std::fs::remove_dir_all(&root);
}
