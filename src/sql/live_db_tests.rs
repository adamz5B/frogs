//! Live-database transport tests (`#[ignore]`d; CI's per-driver integration jobs run them with `-- --ignored`). Every
//! test goes through the driver's own `connect` path with settings resolved from an *injected* environment lookup, so
//! the real `NetworkSettings` -> options -> library chain is what is exercised (the older live tests connect a bare pool
//! from a URL and never touch it).
//!
//! The tests that need a TLS-enabled server (the second Postgres container started by the CI job) read
//! `FROGS_PG_TLS_PORT`, `FROGS_PG_TLS_CA` and `FROGS_PG_TLS_WRONG_CA`. Locally, with `FROGS_LIVE_TLS_REQUIRED` unset they
//! skip with a message; in CI the job sets `FROGS_LIVE_TLS_REQUIRED=1`, which turns a missing harness into a panic so a
//! broken harness can never pass silently as "skipped".
//!
//! Not runnable on the machine these were written on (no database servers there): the CI jobs, or the `frogs-test` VM,
//! are the first real run. Anything unverified is called out beside the test.

#![allow(dead_code, unused_imports)]

use std::collections::HashMap;

use serde_json::{Value, json};

use super::settings::{NetworkSettings, network_settings_for_test};
use super::{SqlDriver, SqlError};
use crate::config::ConnectionConfig;

fn settings_from(object: Value, password: &str) -> NetworkSettings {
    let conn: ConnectionConfig = serde_json::from_value(object).unwrap();
    let password = password.to_string();
    let lookup = move |name: &str| -> Result<String, std::env::VarError> {
        if name == "DB_PW" {
            Ok(password.clone())
        } else {
            Err(std::env::VarError::NotPresent)
        }
    };
    network_settings_for_test(&conn, &lookup)
}

fn tls_required_in_ci() -> bool {
    std::env::var("FROGS_LIVE_TLS_REQUIRED").is_ok_and(|v| v == "1")
}

/// `None` (with a message) when a gated harness variable is missing locally; a panic when CI demands the harness.
fn gated(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Some(value),
        _ if tls_required_in_ci() => panic!("FROGS_LIVE_TLS_REQUIRED=1 but {name} is not set: the TLS test harness is broken"),
        _ => {
            eprintln!("skipping: {name} is not set (set FROGS_LIVE_TLS_REQUIRED=1 to make this a failure)");
            None
        }
    }
}

fn opt_in(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

/// Host, port, user, password and database out of a `scheme://user:pass@host:port/db` test URL. The URL is only read
/// here, never handed to a driver.
struct UrlParts {
    host: String,
    port: u16,
    user: String,
    password: String,
    database: String,
}

fn parts_of(variable: &str, default_port: u16) -> UrlParts {
    let raw = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} must be set to run this live test"));
    let url = reqwest::Url::parse(&raw).unwrap_or_else(|e| panic!("{variable} is not a URL: {e}"));
    UrlParts {
        host: url.host_str().expect("a host").to_string(),
        port: url.port().unwrap_or(default_port),
        user: percent_encoding::percent_decode_str(url.username()).decode_utf8_lossy().into_owned(),
        password: percent_encoding::percent_decode_str(url.password().unwrap_or("")).decode_utf8_lossy().into_owned(),
        database: url.path().trim_start_matches('/').to_string(),
    }
}

async fn assert_select_one(driver: &dyn SqlDriver) {
    let rows = driver.query("SELECT 1 AS one", &HashMap::new()).await.expect("SELECT 1");
    assert_eq!(rows.len(), 1);
}

// =================================================================================================================
// Postgres
// =================================================================================================================

#[cfg(feature = "postgres")]
mod postgres_live {
    use super::*;
    use crate::sql::postgres::PostgresDriver;

    fn settings(parts: &UrlParts, host: &str, port: u16, tls: Option<Value>) -> NetworkSettings {
        let mut object = json!({ "driver": "postgres", "host": host, "port": port, "user": parts.user, "database": parts.database, "passwordEnv": "DB_PW" });
        if let Some(tls) = tls {
            object["tls"] = tls;
        }
        settings_from(object, &parts.password)
    }

    fn stock(tls: Option<Value>) -> NetworkSettings {
        let parts = parts_of("DATABASE_URL_TEST", 5432);
        settings(&parts, &parts.host.clone(), parts.port, tls)
    }

    fn tls_target(tls: Value) -> Option<NetworkSettings> {
        let port: u16 = gated("FROGS_PG_TLS_PORT")?.parse().expect("FROGS_PG_TLS_PORT is a port number");
        let parts = parts_of("DATABASE_URL_TEST", 5432);
        // The harness certificate carries SAN DNS:localhost and IP:127.0.0.1.
        Some(settings(&parts, "127.0.0.1", port, Some(tls)))
    }

    #[tokio::test]
    #[ignore]
    async fn absent_tls_connects_exactly_as_before() {
        let driver = PostgresDriver::connect(&stock(None))
            .await
            .expect("the regression case: no tls object still connects");
        assert_select_one(&driver).await;
    }

    #[tokio::test]
    #[ignore]
    async fn disable_connects() {
        let driver = PostgresDriver::connect(&stock(Some(json!({ "mode": "disable" })))).await.expect("plaintext connects");
        assert_select_one(&driver).await;
    }

    #[tokio::test]
    #[ignore]
    async fn require_against_the_stock_service_without_ssl_fails_clearly() {
        let error = PostgresDriver::connect(&stock(Some(json!({ "mode": "require" }))))
            .await
            .expect_err("the stock service has SSL off")
            .to_string();
        assert!(error.to_lowercase().contains("tls"), "{error}");
        assert!(!error.contains("postgres:postgres@"), "no URL in errors: {error}");
    }

    #[tokio::test]
    #[ignore]
    async fn verify_full_against_the_stock_service_without_ssl_fails() {
        let error = PostgresDriver::connect(&stock(Some(json!({ "mode": "verify-full" }))))
            .await
            .expect_err("verify-full needs TLS")
            .to_string();
        assert!(error.to_lowercase().contains("tls"), "{error}");
    }

    #[tokio::test]
    #[ignore]
    async fn a_role_whose_password_holds_every_url_special_character_connects_and_selects() {
        let admin = parts_of("DATABASE_URL_TEST", 5432);
        let special_password = "p@ss:w/rd#1% ?&=";
        let escaped = special_password.replace('\'', "''");
        let admin_pool = sqlx::PgPool::connect(&std::env::var("DATABASE_URL_TEST").unwrap()).await.expect("admin connection");
        let _ = sqlx::query("DROP ROLE IF EXISTS frogs_pw_special").execute(&admin_pool).await;
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE frogs_pw_special LOGIN PASSWORD '{escaped}'")))
            .execute(&admin_pool)
            .await
            .expect("create role");

        let outcome = async {
            let object =
                json!({ "driver": "postgres", "host": admin.host, "port": admin.port, "user": "frogs_pw_special", "database": admin.database, "passwordEnv": "DB_PW" });
            let driver = PostgresDriver::connect(&settings_from(object, special_password))
                .await
                .expect("the special-character password connects");
            assert_select_one(&driver).await;
        }
        .await;

        let _ = sqlx::query("DROP ROLE IF EXISTS frogs_pw_special").execute(&admin_pool).await;
        outcome
    }

    #[tokio::test]
    #[ignore]
    async fn tls_container_verify_full_with_the_right_ca_connects() {
        let Some(ca) = gated("FROGS_PG_TLS_CA") else { return };
        let Some(settings) = tls_target(json!({ "mode": "verify-full", "caPath": ca })) else {
            return;
        };
        let driver = PostgresDriver::connect(&settings).await.expect("verify-full with the issuing CA connects");
        assert_select_one(&driver).await;
    }

    #[tokio::test]
    #[ignore]
    async fn tls_container_verify_full_with_the_wrong_ca_fails() {
        let Some(wrong) = gated("FROGS_PG_TLS_WRONG_CA") else { return };
        let Some(settings) = tls_target(json!({ "mode": "verify-full", "caPath": wrong })) else {
            return;
        };
        let error = PostgresDriver::connect(&settings)
            .await
            .expect_err("an unrelated CA must not verify the server")
            .to_string();
        assert!(!error.is_empty());
    }

    #[tokio::test]
    #[ignore]
    async fn tls_container_verify_full_without_a_ca_path_fails_because_the_harness_ca_is_private() {
        let Some(settings) = tls_target(json!({ "mode": "verify-full" })) else { return };
        assert!(PostgresDriver::connect(&settings).await.is_err());
    }

    #[tokio::test]
    #[ignore]
    async fn tls_container_require_connects_without_verifying() {
        let Some(settings) = tls_target(json!({ "mode": "require" })) else { return };
        let driver = PostgresDriver::connect(&settings).await.expect("require encrypts and does not verify");
        assert_select_one(&driver).await;
    }
}

// =================================================================================================================
// MySQL (mysql:8.4 with its auto-generated self-signed certificates)
// =================================================================================================================

#[cfg(feature = "mysql")]
mod mysql_live {
    use super::*;
    use crate::sql::mysql::MySqlDriver;

    fn settings(user: &str, password: &str, tls: Option<Value>) -> NetworkSettings {
        let parts = parts_of("DATABASE_URL_TEST_MYSQL", 3306);
        let mut object = json!({ "driver": "mysql", "host": parts.host, "port": parts.port, "user": user, "database": parts.database, "passwordEnv": "DB_PW" });
        if let Some(tls) = tls {
            object["tls"] = tls;
        }
        settings_from(object, password)
    }

    fn admin() -> UrlParts {
        parts_of("DATABASE_URL_TEST_MYSQL", 3306)
    }

    #[tokio::test]
    #[ignore]
    async fn absent_tls_connects_using_the_servers_tls_when_offered() {
        let a = admin();
        let driver = MySqlDriver::connect(&settings(&a.user, &a.password, None)).await.expect("absent tls connects");
        assert_select_one(&driver).await;
    }

    #[tokio::test]
    #[ignore]
    async fn require_connects_to_a_self_signed_server() {
        let a = admin();
        let driver = MySqlDriver::connect(&settings(&a.user, &a.password, Some(json!({ "mode": "require" }))))
            .await
            .expect("require does not verify");
        assert_select_one(&driver).await;
    }

    #[tokio::test]
    #[ignore]
    async fn verify_full_fails_against_the_self_signed_server() {
        let a = admin();
        let error = MySqlDriver::connect(&settings(&a.user, &a.password, Some(json!({ "mode": "verify-full" }))))
            .await
            .expect_err("self-signed must not verify")
            .to_string();
        assert!(!error.contains(&a.password) || a.password.len() < 4, "{error}");
    }

    #[tokio::test]
    #[ignore]
    async fn a_user_whose_password_holds_every_url_special_character_connects_and_selects() {
        let a = admin();
        let special_password = "p@ss:w/rd#1% ?&=";
        let escaped = special_password.replace('\\', "\\\\").replace('\'', "''");
        let pool = sqlx::MySqlPool::connect_with(
            sqlx::mysql::MySqlConnectOptions::new()
                .host(&a.host)
                .port(a.port)
                .username(&a.user)
                .password(&a.password)
                .database(&a.database),
        )
        .await
        .expect("admin connection");
        let _ = sqlx::query("DROP USER IF EXISTS 'frogs_pw_special'@'%'").execute(&pool).await;
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE USER 'frogs_pw_special'@'%' IDENTIFIED BY '{escaped}'")))
            .execute(&pool)
            .await
            .expect("create user");
        sqlx::query(sqlx::AssertSqlSafe(format!("GRANT ALL ON `{}`.* TO 'frogs_pw_special'@'%'", a.database)))
            .execute(&pool)
            .await
            .expect("grant");

        let outcome = async {
            let driver = MySqlDriver::connect(&settings("frogs_pw_special", special_password, Some(json!({ "mode": "require" }))))
                .await
                .expect("the special-character password connects");
            assert_select_one(&driver).await;
        }
        .await;

        let _ = sqlx::query("DROP USER IF EXISTS 'frogs_pw_special'@'%'").execute(&pool).await;
        outcome
    }

    /// UNVERIFIED: whether mysql:8.4's caching_sha2_password accepts a plaintext login depends on the account's cached
    /// auth state, so this only runs when `FROGS_LIVE_MYSQL_DISABLE=1` is set (run it on the frogs-test VM first; if it
    /// passes there, the CI job can set the variable). Kept rather than dropped so the intent stays on record.
    #[tokio::test]
    #[ignore]
    async fn disable_connects_without_tls_when_opted_in() {
        if !opt_in("FROGS_LIVE_MYSQL_DISABLE") {
            eprintln!("skipping: FROGS_LIVE_MYSQL_DISABLE=1 not set (unverified against mysql:8.4)");
            return;
        }
        let a = admin();
        let driver = MySqlDriver::connect(&settings(&a.user, &a.password, Some(json!({ "mode": "disable" }))))
            .await
            .expect("plaintext connects");
        assert_select_one(&driver).await;
    }
}

// =================================================================================================================
// MSSQL (mcr.microsoft.com/mssql/server:2022, self-signed certificate)
// =================================================================================================================

#[cfg(feature = "mssql")]
mod mssql_live {
    use super::*;
    use crate::sql::mssql::MssqlDriver;

    fn settings(tls: Option<Value>) -> NetworkSettings {
        let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_string());
        let password = std::env::var("MSSQL_TEST_PASSWORD").expect("MSSQL_TEST_PASSWORD must be set to run the live MSSQL tests");
        let mut object = json!({
            "driver": "mssql",
            "host": var("MSSQL_TEST_HOST", "localhost"),
            "port": var("MSSQL_TEST_PORT", "1433").parse::<u16>().unwrap(),
            "database": var("MSSQL_TEST_DATABASE", "master"),
            "user": var("MSSQL_TEST_USER", "sa"),
            "passwordEnv": "DB_PW",
        });
        if let Some(tls) = tls {
            object["tls"] = tls;
        }
        settings_from(object, &password)
    }

    #[tokio::test]
    #[ignore]
    async fn absent_tls_connects_via_probe_with_the_historical_require_and_trust_cert() {
        let driver = MssqlDriver::connect(&settings(None)).await.expect("builds");
        driver.probe().await.expect("absent tls still connects");
    }

    #[tokio::test]
    #[ignore]
    async fn require_connects_via_probe() {
        let driver = MssqlDriver::connect(&settings(Some(json!({ "mode": "require" })))).await.expect("builds");
        driver.probe().await.expect("require encrypts and trusts the dev certificate");
    }

    /// The negative case only (the self-signed test server is rejected). There is no positive verify-full test for MSSQL:
    /// that needs a server certificate this job does not provision, and `frogs validate` says so.
    #[tokio::test]
    #[ignore]
    async fn verify_full_rejects_the_self_signed_server_with_a_tls_error() {
        let driver = MssqlDriver::connect(&settings(Some(json!({ "mode": "verify-full" })))).await.expect("builds lazily");
        let error = driver.probe().await.expect_err("the self-signed certificate must not verify").to_string();
        assert!(error.to_lowercase().contains("tls") || error.to_lowercase().contains("cert"), "{error}");
        assert!(
            !error.contains(&std::env::var("MSSQL_TEST_PASSWORD").unwrap()),
            "the SA password never appears in an error"
        );
    }

    /// UNVERIFIED against the 2022 image (it may force encryption); opt-in via `FROGS_LIVE_MSSQL_DISABLE=1` until run on
    /// the frogs-test VM.
    #[tokio::test]
    #[ignore]
    async fn disable_connects_via_probe_when_opted_in() {
        if !opt_in("FROGS_LIVE_MSSQL_DISABLE") {
            eprintln!("skipping: FROGS_LIVE_MSSQL_DISABLE=1 not set (unverified against the container)");
            return;
        }
        let driver = MssqlDriver::connect(&settings(Some(json!({ "mode": "disable" })))).await.expect("builds");
        driver.probe().await.expect("login-only encryption connects");
    }
}

// =================================================================================================================
// Oracle (gvenzl/oracle-free, plain 1521 listener)
// =================================================================================================================

#[cfg(feature = "oracle")]
mod oracle_live {
    use super::*;
    use crate::sql::oracle::OracleDriver;

    fn settings(tls: Option<Value>) -> NetworkSettings {
        let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_string());
        let password = std::env::var("ORACLE_TEST_PASSWORD").expect("ORACLE_TEST_PASSWORD must be set to run the live Oracle tests");
        let mut object = json!({
            "driver": "oracle",
            "host": var("ORACLE_TEST_HOST", "localhost"),
            "port": var("ORACLE_TEST_PORT", "1521").parse::<u16>().unwrap(),
            "serviceName": var("ORACLE_TEST_SERVICE_NAME", "FREEPDB1"),
            "user": var("ORACLE_TEST_USER", "system"),
            "passwordEnv": "DB_PW",
        });
        if let Some(tls) = tls {
            object["tls"] = tls;
        }
        settings_from(object, &password)
    }

    #[tokio::test]
    #[ignore]
    async fn absent_tls_connects_in_plaintext_via_probe() {
        let driver = OracleDriver::connect(&settings(None)).await.expect("builds");
        driver.probe().await.expect("absent tls is plaintext, as before");
    }

    #[tokio::test]
    #[ignore]
    async fn disable_connects_in_plaintext_via_probe() {
        let driver = OracleDriver::connect(&settings(Some(json!({ "mode": "disable" })))).await.expect("builds");
        driver.probe().await.expect("disable is plaintext");
    }

    /// The test container's listener on 1521 speaks plain TNS, so a TLS ClientHello goes unanswered or is reset: either way
    /// the probe must come back as an error inside its own acquire timeout, never hang the job.
    #[tokio::test]
    #[ignore]
    async fn verify_full_against_the_plain_1521_listener_fails_within_the_probe_timeout() {
        // oracle-rs builds its rustls config from the process-level provider, which `main()` installs and `cargo test` never runs.
        crate::server::test_pki::ensure_crypto_provider();
        let driver = OracleDriver::connect(&settings(Some(json!({ "mode": "verify-full" })))).await.expect("builds");
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(super::super::DEFAULT_POOL_ACQUIRE_TIMEOUT_SECS + 15), driver.probe())
            .await
            .expect("the probe has its own timeout and must not hang");
        let error = outcome.expect_err("TLS against a plain listener cannot connect").to_string();
        assert!(
            !error.contains(&std::env::var("ORACLE_TEST_PASSWORD").unwrap()),
            "the password never appears in an error"
        );
    }
}
