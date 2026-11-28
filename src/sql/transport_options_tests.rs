//! What each driver's typed options (or TLS plan) says after settings resolution: the explicit `tls.mode` must
//! land on the library's own mode, and host, port, user and database must arrive as separate fields, never through a
//! URL. The wire-level proof is in `tls_stub_tests.rs`.

#![allow(dead_code, unused_imports)]

use serde_json::json;

use super::settings::{NetworkSettings, network_settings_for_test};
use crate::config::ConnectionConfig;
use crate::server::test_pki::{Ca, temp_dir};

fn no_env(_: &str) -> Result<String, std::env::VarError> {
    Err(std::env::VarError::NotPresent)
}

fn settings(driver: &str, tls: Option<serde_json::Value>) -> NetworkSettings {
    settings_in(driver, tls, &no_env)
}

fn settings_in(driver: &str, tls: Option<serde_json::Value>, lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>) -> NetworkSettings {
    let mut object = json!({ "driver": driver, "host": "db.example.com", "port": 6543, "user": "u@x:y/z", "database": "d/b#1" });
    if driver == "oracle" {
        object["serviceName"] = json!("svc");
    }
    if let Some(tls) = tls {
        object["tls"] = tls;
    }
    let conn: ConnectionConfig = serde_json::from_value(object).unwrap();
    network_settings_for_test(&conn, lookup)
}

fn ca_file() -> (std::path::PathBuf, String) {
    let pem = Ca::root("options test").pem();
    let path = temp_dir("db-options").join("ca.pem");
    std::fs::write(&path, &pem).unwrap();
    (path, pem)
}

fn pg_env(mode: &'static str) -> impl Fn(&str) -> Result<String, std::env::VarError> {
    move |name| {
        if name == "PGSSLMODE" {
            Ok(mode.to_string())
        } else {
            Err(std::env::VarError::NotPresent)
        }
    }
}

#[cfg(feature = "postgres")]
mod postgres_options {
    use sqlx::postgres::PgSslMode;

    use super::super::postgres::{connection_options, pg_ssl_mode_name};
    use super::*;

    #[test]
    fn host_port_user_and_database_arrive_as_separate_fields_unencoded() {
        let options = connection_options(&settings("postgres", Some(json!({ "mode": "require" }))));
        assert_eq!(options.get_host(), "db.example.com");
        assert_eq!(options.get_port(), 6543);
        assert_eq!(options.get_username(), "u@x:y/z");
        assert_eq!(options.get_database(), Some("d/b#1"));
    }

    #[test]
    fn an_explicit_tls_mode_is_exactly_what_the_options_use() {
        for (mode, expected) in [
            ("disable", PgSslMode::Disable),
            ("prefer", PgSslMode::Prefer),
            ("require", PgSslMode::Require),
            ("verify-full", PgSslMode::VerifyFull),
        ] {
            let options = connection_options(&settings("postgres", Some(json!({ "mode": mode }))));
            assert_eq!(format!("{:?}", options.get_ssl_mode()), format!("{expected:?}"), "{mode}");
        }
    }

    #[test]
    fn an_explicit_mode_beats_a_conflicting_pgsslmode_in_the_environment_view() {
        let options = connection_options(&settings_in("postgres", Some(json!({ "mode": "verify-full" })), &pg_env("disable")));
        assert_eq!(format!("{:?}", options.get_ssl_mode()), format!("{:?}", PgSslMode::VerifyFull));
    }

    #[test]
    fn a_ca_path_verify_full_builds_options_with_the_ca_loaded_without_panicking() {
        let (path, _) = ca_file();
        let options = connection_options(&settings("postgres", Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() }))));
        assert_eq!(format!("{:?}", options.get_ssl_mode()), format!("{:?}", PgSslMode::VerifyFull));
    }

    #[test]
    fn with_no_tls_object_the_options_use_the_process_environments_mode_which_defaults_to_prefer() {
        if std::env::var("PGSSLMODE").is_ok() {
            return; // this machine sets it; the guard test below covers the mismatch case
        }
        let options = connection_options(&settings("postgres", None));
        assert_eq!(pg_ssl_mode_name(options.get_ssl_mode()), "prefer");
    }

    #[tokio::test]
    async fn the_consistency_guard_refuses_when_the_real_environment_disagrees_with_the_resolved_mode() {
        if std::env::var("PGSSLMODE").is_ok() {
            return;
        }
        // The injected view says PGSSLMODE=require, but the real process environment (which sqlx reads) has none.
        let settings = settings_in("postgres", None, &pg_env("require"));
        let error = super::super::postgres::PostgresDriver::connect(&settings)
            .await
            .expect_err("a mismatch must refuse before dialling");
        let text = error.to_string();
        assert!(matches!(error, super::super::SqlError::Misconfigured(_)), "{text}");
        assert!(text.contains("prefer") && text.contains("require"), "{text}");
    }

    #[tokio::test]
    async fn a_ca_path_that_was_not_read_is_refused_instead_of_silently_using_public_roots() {
        let (path, _) = ca_file();
        let mut settings = settings("postgres", Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })));
        settings.tls.ca_pem = None;
        let error = super::super::postgres::PostgresDriver::connect(&settings).await.expect_err("must refuse");
        assert!(matches!(error, super::super::SqlError::Misconfigured(_)), "{error}");
    }
}

#[cfg(feature = "mysql")]
mod mysql_options {
    use sqlx::mysql::MySqlSslMode;

    use super::super::mysql::connection_options;
    use super::*;

    #[test]
    fn host_port_user_and_database_arrive_as_separate_fields_unencoded() {
        let options = connection_options(&settings("mysql", Some(json!({ "mode": "require" }))));
        assert_eq!(options.get_host(), "db.example.com");
        assert_eq!(options.get_port(), 6543);
        assert_eq!(options.get_username(), "u@x:y/z");
        assert_eq!(options.get_database(), Some("d/b#1"));
    }

    #[test]
    fn an_explicit_tls_mode_is_exactly_what_the_options_use() {
        for (mode, expected) in [
            ("disable", MySqlSslMode::Disabled),
            ("prefer", MySqlSslMode::Preferred),
            ("require", MySqlSslMode::Required),
            ("verify-full", MySqlSslMode::VerifyIdentity),
        ] {
            let options = connection_options(&settings("mysql", Some(json!({ "mode": mode }))));
            assert_eq!(format!("{:?}", options.get_ssl_mode()), format!("{expected:?}"), "{mode}");
        }
    }

    #[test]
    fn with_no_tls_object_the_options_keep_sqlxs_own_preferred_default() {
        assert_eq!(
            format!("{:?}", connection_options(&settings("mysql", None)).get_ssl_mode()),
            format!("{:?}", MySqlSslMode::Preferred)
        );
    }

    #[test]
    fn mysql_reads_no_driver_environment_variables_so_a_conflicting_postgres_one_changes_nothing() {
        let options = connection_options(&settings_in("mysql", Some(json!({ "mode": "verify-full" })), &pg_env("disable")));
        assert_eq!(format!("{:?}", options.get_ssl_mode()), format!("{:?}", MySqlSslMode::VerifyIdentity));
    }

    #[tokio::test]
    async fn a_ca_path_that_was_not_read_is_refused_instead_of_silently_using_public_roots() {
        let (path, _) = ca_file();
        let mut settings = settings("mysql", Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })));
        settings.tls.ca_pem = None;
        let error = super::super::mysql::MySqlDriver::connect(&settings).await.expect_err("must refuse");
        assert!(matches!(error, super::super::SqlError::Misconfigured(_)), "{error}");
    }
}

#[cfg(feature = "mssql")]
mod mssql_plan {
    use super::super::mssql::{MssqlDriver, PlanEncryption, PlanTrust, tls_plan};
    use super::*;

    fn plan_for(tls: Option<serde_json::Value>) -> super::super::mssql::MssqlTlsPlan {
        tls_plan(&settings("mssql", tls).tls)
    }

    #[test]
    fn disable_is_plain_tds_with_nothing_to_trust() {
        let plan = plan_for(Some(json!({ "mode": "disable" })));
        assert_eq!(plan.encryption, PlanEncryption::NotSupported);
        assert_eq!(plan.trust, PlanTrust::NotApplicable);
    }

    #[test]
    fn prefer_and_require_both_require_encryption_and_bypass_validation() {
        for mode in ["prefer", "require"] {
            let plan = plan_for(Some(json!({ "mode": mode })));
            assert_eq!(plan.encryption, PlanEncryption::Required, "{mode}");
            assert_eq!(plan.trust, PlanTrust::BypassValidation, "{mode}");
        }
    }

    #[test]
    fn the_default_with_no_tls_object_is_required_with_the_bypass_like_before() {
        let plan = plan_for(None);
        assert_eq!(plan.encryption, PlanEncryption::Required);
        assert_eq!(plan.trust, PlanTrust::BypassValidation);
    }

    #[test]
    fn verify_full_validates_and_carries_the_ca_bundle_only_when_one_was_configured() {
        let none = plan_for(Some(json!({ "mode": "verify-full" })));
        assert_eq!(none.encryption, PlanEncryption::Required);
        assert_eq!(none.trust, PlanTrust::Verify { ca_bundle: None });

        let (path, pem) = ca_file();
        let with = plan_for(Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })));
        assert_eq!(
            with.trust,
            PlanTrust::Verify {
                ca_bundle: Some(pem.into_bytes())
            }
        );
    }

    #[test]
    fn no_plan_ever_combines_a_validation_bypass_with_a_ca_bundle() {
        let (path, _) = ca_file();
        let ca = json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() });
        for tls in [
            None,
            Some(json!({ "mode": "disable" })),
            Some(json!({ "mode": "prefer" })),
            Some(json!({ "mode": "require" })),
            Some(json!({ "mode": "verify-full" })),
            Some(ca),
        ] {
            let plan = plan_for(tls.clone());
            match plan.trust {
                PlanTrust::BypassValidation => assert!(settings("mssql", tls).tls.ca_pem.is_none(), "a bypass plan must not coexist with a CA"),
                PlanTrust::Verify { .. } | PlanTrust::NotApplicable => {}
            }
        }
    }

    /// tiberius panics when both `trust_cert()` and a CA bundle are applied; building the driver for every mode
    /// (with and without a CA) proves `apply_tls` never does. The pool is lazy, so nothing is dialled.
    #[tokio::test]
    async fn building_the_driver_for_every_mode_never_trips_tiberiuss_trust_panic() {
        let (path, _) = ca_file();
        for tls in [
            None,
            Some(json!({ "mode": "disable" })),
            Some(json!({ "mode": "prefer" })),
            Some(json!({ "mode": "require" })),
            Some(json!({ "mode": "verify-full" })),
            Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })),
        ] {
            MssqlDriver::connect(&settings("mssql", tls.clone())).await.unwrap_or_else(|e| panic!("{tls:?}: {e}"));
        }
    }

    #[tokio::test]
    async fn a_ca_path_that_was_not_read_is_refused_instead_of_silently_using_the_os_store() {
        let (path, _) = ca_file();
        let mut settings = settings("mssql", Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })));
        settings.tls.ca_pem = None;
        let error = MssqlDriver::connect(&settings).await.expect_err("must refuse");
        assert!(matches!(error, super::super::SqlError::Misconfigured(_)), "{error}");
    }
}

#[cfg(feature = "oracle")]
mod oracle_options {
    use super::super::oracle::OracleDriver;
    use super::*;

    #[tokio::test]
    async fn a_ca_path_that_was_not_read_is_refused_instead_of_silently_using_public_roots() {
        let (path, _) = ca_file();
        let mut settings = settings("oracle", Some(json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })));
        settings.tls.ca_pem = None;
        let error = OracleDriver::connect(&settings).await.expect_err("must refuse");
        assert!(matches!(error, super::super::SqlError::Misconfigured(_)), "{error}");
    }

    #[tokio::test]
    async fn a_missing_service_name_in_the_prepared_settings_is_refused() {
        let mut settings = settings("oracle", None);
        settings.service_name = None;
        let error = OracleDriver::connect(&settings).await.expect_err("must refuse");
        assert!(matches!(error, super::super::SqlError::Misconfigured(_)), "{error}");
    }
}

// ---------------------------------------------------------------------
// connect_all / try_connect_each only ever connect what was prepared
// ---------------------------------------------------------------------

#[cfg(feature = "postgres")]
#[tokio::test]
async fn connect_all_refuses_a_network_connection_that_was_never_prepared_instead_of_guessing_settings() {
    let mut connections = std::collections::HashMap::new();
    connections.insert(
        "db".to_string(),
        serde_json::from_value::<ConnectionConfig>(json!({ "driver": "postgres", "host": "127.0.0.1", "port": 1, "database": "d" })).unwrap(),
    );
    let error = super::connect_all(&connections, &super::PreparedConnections::default())
        .await
        .expect_err("an unprepared connection must not connect");
    assert!(matches!(error, super::SqlError::Misconfigured(_)), "{error}");
    assert!(error.to_string().contains("was not prepared"), "{error}");
}

#[tokio::test]
async fn try_connect_each_reports_an_unprepared_network_connection_per_connection_and_still_checks_the_rest() {
    let mut connections = std::collections::HashMap::new();
    connections.insert(
        "lite".to_string(),
        serde_json::from_value::<ConnectionConfig>(json!({ "driver": "sqlite", "database": ":memory:" })).unwrap(),
    );
    connections.insert(
        "net".to_string(),
        serde_json::from_value::<ConnectionConfig>(json!({ "driver": "postgres", "host": "127.0.0.1", "port": 1, "database": "d" })).unwrap(),
    );
    let results = super::try_connect_each(&connections, &super::PreparedConnections::default()).await;
    let outcome = |name: &str| results.iter().find(|(n, _)| n == name).map(|(_, r)| r.is_ok());
    assert_eq!(outcome("lite"), Some(true));
    assert_eq!(outcome("net"), Some(false));
}

#[tokio::test]
async fn an_unknown_driver_still_fails_at_connect_with_its_existing_message_after_preparation_skipped_it() {
    let mut connections = std::collections::HashMap::new();
    connections.insert(
        "odd".to_string(),
        serde_json::from_value::<ConnectionConfig>(json!({ "driver": "nosuchdriver" })).unwrap(),
    );
    let prepared = super::prepare_connections(&connections, std::path::Path::new(""), super::CheckScope::Full).expect("skipped, not refused");
    let error = super::connect_all(&connections, &prepared).await.expect_err("fails at connect");
    assert!(error.to_string().contains("isn't compiled into this binary"), "{error}");
}
