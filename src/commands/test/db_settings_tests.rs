//! Mock `frogs test` never prepares or opens a database connection (design decision D15): a `connections.json` entry
//! that could never connect (unset `passwordEnv`, bad port, refused `tls`) must not stop the mock router from building.
//! `frogs test record`, which does connect for real, runs the full preparation (see `tests/record_refusal.rs`).

use super::*;

fn project(connections_json: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-test-dbsettings-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let api = root.join("api");
    for dir in ["config/errors", "security", "datasources/endpoints/things"] {
        std::fs::create_dir_all(api.join(dir)).unwrap();
    }
    std::fs::write(root.join("openapi.yaml"), "openapi: 3.1.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    std::fs::write(api.join("config/server.json"), r#"{ "features": { "requestValidation": false } }"#).unwrap();
    std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
    std::fs::write(api.join("config/connections.json"), connections_json).unwrap();
    std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
    std::fs::write(
        api.join("datasources/endpoints/things/endpoint.get.json"),
        r#"{ "operationId": "x", "sources": {}, "response": {} }"#,
    )
    .unwrap();
    root
}

fn options() -> TestServerOptions {
    TestServerOptions {
        port: None,
        bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        scenario: None,
        report: ReportFormat::Text,
        report_file: None,
    }
}

#[tokio::test]
async fn the_mock_router_builds_with_connections_that_could_never_pass_settings_preparation() {
    let root = project(
        r#"{
            "unset": { "driver": "postgres", "host": "frogs-test-db.invalid", "database": "d", "passwordEnv": "FROGS_TEST_MOCK_PW_NEVER_SET_5521" },
            "badport": { "driver": "mysql", "host": "frogs-test-db.invalid", "database": "d", "port": "not-a-port" },
            "refused": { "driver": "postgres", "host": "frogs-test-db.invalid", "database": "d", "tls": { "mode": "verify-ca" } },
            "oracle": { "driver": "oracle", "host": "h", "user": "u", "serviceName": "s", "tls": { "mode": "require" } }
        }"#,
    );
    // Prove the fixture really would be refused by the preparation step the mock path must not run.
    let config = Config::load_or_exit(&crate::project::api_base(&root));
    let refused = crate::sql::prepare_connections(&config.connections, &crate::project::api_base(&root), crate::sql::CheckScope::Full)
        .expect_err("the fixture is refused by preparation");
    assert_eq!(refused.len(), 4, "{refused:?}");

    let built = build_mock_router(&root, &options()).await;
    assert!(built.is_ok(), "frogs test must not prepare or connect: {:?}", built.err());
    let _ = std::fs::remove_dir_all(&root);
}
