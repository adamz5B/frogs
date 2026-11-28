//! A configuration refusal must exit with a code a service supervisor can
//! tell apart from a crash. The process exits itself, so these run the real
//! binary against a scratch project that cannot start.

use std::path::PathBuf;
use std::process::Command;

fn project(server_json: &str, unroutable_folder: bool) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-config-refusal-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let api = root.join("api");
    for dir in ["config/errors", "security", "datasources/endpoints/things"] {
        std::fs::create_dir_all(api.join(dir)).unwrap();
    }
    std::fs::write(root.join("openapi.yaml"), "openapi: 3.1.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    std::fs::write(api.join("config/server.json"), server_json).unwrap();
    std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
    std::fs::write(api.join("config/connections.json"), "{}").unwrap();
    std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
    let endpoint = r#"{ "operationId": "x", "sources": {}, "response": {} }"#;
    std::fs::write(api.join("datasources/endpoints/things/endpoint.get.json"), endpoint).unwrap();
    if unroutable_folder {
        // '%' in a folder name is refused unconditionally by the route table.
        let dir = api.join("datasources/endpoints/a%41");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("endpoint.get.json"), endpoint).unwrap();
    }
    root
}

fn exit_code(root: &std::path::Path, args: &[&str]) -> i32 {
    Command::new(env!("CARGO_BIN_EXE_frogs"))
        .args(args)
        .current_dir(root)
        .output()
        .expect("the frogs binary should run")
        .status
        .code()
        .expect("the process should exit, not be killed by a signal")
}

#[test]
fn a_route_table_refusal_exits_78_when_service_managed_and_1_otherwise() {
    let root = project("{}", true);
    assert_eq!(exit_code(&root, &["run", "--service-managed"]), 78);
    assert_eq!(exit_code(&root, &["run"]), 1, "an interactive run keeps the plain failure code");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_malformed_server_json_exits_78_when_service_managed() {
    let root = project("{ not json", false);
    assert_eq!(exit_code(&root, &["run", "--service-managed"]), 78);
    assert_eq!(exit_code(&root, &["run"]), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_hidden_config_refusal_exit_flag_overrides_the_code() {
    let root = project("{}", true);
    assert_eq!(exit_code(&root, &["run", "--service-managed", "--config-refusal-exit", "0"]), 0);
    assert_eq!(exit_code(&root, &["run", "--service-managed", "--config-refusal-exit", "3"]), 3);
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------------------------------------------
// database connection settings: every config-class problem is a refusal (exit 78 under a service) before bind/pidfile
// ---------------------------------------------------------------------------------------------------------------

const UNSET_PASSWORD_VARIABLE: &str = "FROGS_TEST_REFUSAL_PW_NEVER_SET_2297";

/// A project whose only problem is its network connection. `port` is a free port number so the test can prove nothing
/// ever listened on it.
fn project_with_connection(connection: &str) -> (PathBuf, u16) {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let root = project(&format!(r#"{{ "port": {port} }}"#), false);
    std::fs::write(root.join("api/config/connections.json"), format!(r#"{{ "main": {connection} }}"#)).unwrap();
    (root, port)
}

fn pg_connection(extra: &str) -> String {
    format!(r#"{{ "driver": "postgres", "host": "frogs-test-db.invalid", "database": "d", "user": "u"{extra} }}"#)
}

fn exit_code_with_env(root: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> i32 {
    let mut command = Command::new(env!("CARGO_BIN_EXE_frogs"));
    command.args(args).current_dir(root).env_remove(UNSET_PASSWORD_VARIABLE);
    // The child must not inherit the developer's own Postgres environment.
    for name in [
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGOPTIONS",
        "PGPASSWORD",
        "PGHOST",
        "PGPORT",
        "PGUSER",
        "PGDATABASE",
    ] {
        command.env_remove(name);
    }
    for (name, value) in env {
        command.env(name, value);
    }
    command
        .output()
        .expect("the frogs binary should run")
        .status
        .code()
        .expect("the process should exit, not be killed by a signal")
}

fn assert_refused_before_bind_and_pidfile(root: &std::path::Path, port: u16) {
    assert!(!root.join(".frogs/run.json").exists(), "a refusal happens before the pidfile is written");
    assert!(
        std::net::TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().unwrap(), std::time::Duration::from_millis(300)).is_err(),
        "a refusal happens before the port is bound"
    );
}

#[test]
fn an_unset_password_env_exits_78_when_service_managed_and_1_otherwise() {
    let (root, port) = project_with_connection(&pg_connection(&format!(r#", "passwordEnv": "{UNSET_PASSWORD_VARIABLE}""#)));
    assert_eq!(exit_code_with_env(&root, &["run", "--service-managed"], &[]), 78);
    assert_eq!(exit_code_with_env(&root, &["run"], &[]), 1, "an interactive run keeps the plain failure code");
    assert_refused_before_bind_and_pidfile(&root, port);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_string_port_exits_78_when_service_managed() {
    let (root, port) = project_with_connection(&pg_connection(r#", "port": "5432""#));
    assert_eq!(exit_code_with_env(&root, &["run", "--service-managed"], &[]), 78);
    assert_refused_before_bind_and_pidfile(&root, port);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_refused_tls_combination_exits_78_when_service_managed() {
    for extra in [
        r#", "tls": { "mode": "verify-ca" }"#,
        r#", "tls": { "mode": "require", "caPath": "x.pem" }"#,
        r#", "tls": { "mode": "verify-full", "caPath": "missing/ca.pem" }"#,
        r#", "tls": { "mode": "bogus" }"#,
    ] {
        let (root, port) = project_with_connection(&pg_connection(extra));
        assert_eq!(exit_code_with_env(&root, &["run", "--service-managed"], &[]), 78, "{extra}");
        assert_refused_before_bind_and_pidfile(&root, port);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn the_postgres_environment_refusals_exit_78_with_the_variable_set_in_the_child_process() {
    // An explicit tls block is not influenced by the environment: a root cert without caPath, or a client cert/key, refuse.
    for (variable, tls) in [
        ("PGSSLROOTCERT", r#", "tls": { "mode": "verify-full" }"#),
        ("PGSSLROOTCERT", r#", "tls": { "mode": "require" }"#),
        ("PGSSLCERT", r#", "tls": { "mode": "require" }"#),
        ("PGSSLKEY", r#", "tls": { "mode": "require" }"#),
        // With tls absent, an unparseable PGSSLMODE would silently become prefer in sqlx: refused instead.
        ("PGSSLMODE", ""),
    ] {
        let (root, port) = project_with_connection(&pg_connection(tls));
        let value = if variable == "PGSSLMODE" {
            "definitely-not-a-mode"
        } else {
            "/nonexistent/file.pem"
        };
        assert_eq!(
            exit_code_with_env(&root, &["run", "--service-managed"], &[(variable, value)]),
            78,
            "{variable} with {tls}"
        );
        assert_eq!(exit_code_with_env(&root, &["run"], &[(variable, value)]), 1, "{variable} interactive");
        assert_refused_before_bind_and_pidfile(&root, port);
        let _ = std::fs::remove_dir_all(&root);
    }
}
