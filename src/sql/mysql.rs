use std::collections::HashMap;

use async_trait::async_trait;
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlRow, MySqlSslMode};
use sqlx::{Column, Row, TypeInfo};

use super::scan::Piece;
use super::settings::{DbTlsMode, NetworkSettings, Redactor};
use super::{SqlDriver, SqlError, SqlRow, SqlValue, sql_value_to_json};

#[derive(Debug)]
pub struct MySqlDriver {
    pool: sqlx::MySqlPool,
    redactor: Redactor,
}

impl MySqlDriver {
    pub(crate) async fn connect(settings: &NetworkSettings) -> Result<Self, SqlError> {
        let redactor = Redactor::new(&settings.password);
        if settings.tls.ca_path_as_written.is_some() && settings.tls.ca_pem.is_none() {
            return Err(SqlError::Misconfigured("tls.caPath was not read (internal error)".to_string()));
        }
        let pool = MySqlPoolOptions::new()
            .max_connections(super::DEFAULT_POOL_MAX_CONNECTIONS)
            .acquire_timeout(std::time::Duration::from_secs(super::DEFAULT_POOL_ACQUIRE_TIMEOUT_SECS))
            .connect_with(connection_options(settings))
            .await
            .map_err(|e| SqlError::ConnectionFailed(redactor.text(&e)))?;
        Ok(Self { pool, redactor })
    }
}

/// Never goes through a URL string, so any byte sequence in the user, password or database name arrives unchanged.
/// With no `tls` object `ssl_mode` isn't called, which leaves sqlx's own default (`Preferred`).
pub(crate) fn connection_options(settings: &NetworkSettings) -> MySqlConnectOptions {
    let mut options = MySqlConnectOptions::new()
        .host(&settings.host)
        .port(settings.port)
        .username(&settings.user)
        .password(&settings.password);
    if let Some(database) = &settings.database {
        options = options.database(database);
    }
    if settings.tls.explicit {
        options = options.ssl_mode(match settings.tls.mode {
            DbTlsMode::Disable => MySqlSslMode::Disabled,
            DbTlsMode::Prefer => MySqlSslMode::Preferred,
            DbTlsMode::Require => MySqlSslMode::Required,
            DbTlsMode::VerifyFull => MySqlSslMode::VerifyIdentity,
        });
        if let Some(pem) = &settings.tls.ca_pem {
            options = options.ssl_ca_from_pem(pem.clone());
        }
    }
    options
}

#[async_trait]
impl SqlDriver for MySqlDriver {
    fn dialect(&self) -> &'static super::Dialect {
        &super::Dialect::MYSQL
    }

    async fn query(&self, script: &str, params: &HashMap<String, SqlValue>) -> Result<Vec<SqlRow>, SqlError> {
        let (translated, order) = translate_named_params(script);

        // `translated` is the project's own script file with placeholders rewritten; request values are only ever bound.
        let mut query = sqlx::query(sqlx::AssertSqlSafe(translated));
        for name in &order {
            let value = params.get(name).cloned().unwrap_or(SqlValue::Null);
            query = match value {
                SqlValue::Null => query.bind(Option::<String>::None),
                SqlValue::Bool(b) => query.bind(b),
                SqlValue::Int(n) => query.bind(n),
                SqlValue::Float(f) => query.bind(f),
                SqlValue::Text(s) => query.bind(s),
                SqlValue::Timestamp(ts) => query.bind(ts),
                // MySQL/MariaDB has no array column/parameter type at all
                // (unlike Postgres — see `postgres::bind_array`) — this
                // mirrors sqlite.rs's own JSON-encoded-text fallback exactly,
                // not postgres.rs's native-array path.
                SqlValue::Array(items) => query.bind(serde_json::Value::Array(items.iter().map(sql_value_to_json).collect()).to_string()),
            };
        }

        let rows = query.fetch_all(&self.pool).await.map_err(|e| classify_query_error(e, &self.redactor))?;

        rows.iter().map(convert_row).collect()
    }
}

/// Classifies a real query failure by sqlx's own portable `ErrorKind` —
/// not by hand-parsing MySQL's own error code — so a unique/foreign-key/
/// not-null/check constraint violation becomes `SqlError::ConstraintViolation`
/// (classifies to `datasource.sql.constraint_violation`) instead of the
/// generic `QueryFailed` every other query error still falls back to.
fn classify_query_error(e: sqlx::Error, redactor: &Redactor) -> SqlError {
    use sqlx::error::ErrorKind;
    match e.as_database_error().map(|db| db.kind()) {
        Some(ErrorKind::UniqueViolation | ErrorKind::ForeignKeyViolation | ErrorKind::NotNullViolation | ErrorKind::CheckViolation) => {
            SqlError::ConstraintViolation(redactor.text(&e))
        }
        _ => SqlError::QueryFailed(redactor.text(&e)),
    }
}

/// Rewrites `:name` placeholders into MySQL's positional `?` syntax,
/// returning the rewritten SQL plus which parameter name each `?` binds, in
/// order. Adapted from `sqlite.rs`'s own version: like SQLite (and unlike
/// Postgres's `$N`), a plain `?` can't be reused by number, so every `?`
/// needs its own bind call — a repeated `:name` becomes a separate `?` bound
/// to the same value again, rather than one shared slot. `::` is still
/// recognized (a type-cast operator in Postgres, not in MySQL) purely so a
/// script copy-pasted from a Postgres connection behaves the same either way.
fn translate_named_params(script: &str) -> (String, Vec<String>) {
    let mut output = String::with_capacity(script.len());
    let mut order: Vec<String> = Vec::new();

    for piece in super::scan::scan(script, &super::Dialect::MYSQL) {
        match piece {
            Piece::Verbatim(text) => output.push_str(text),
            Piece::Param(name) => {
                output.push('?');
                order.push(name.to_string());
            }
        }
    }

    (output, order)
}

/// Column type names are taken from sqlx-mysql 0.8's own source
/// (`protocol::text::column::ColumnType::name`), not guessed or observed
/// against a live server — this dev environment has no MySQL instance
/// available. Two things confirmed directly from that source rather than
/// assumed: `TINYINT(1)` really is reported as a distinct type name,
/// `"BOOLEAN"`, separate from plain `"TINYINT"` (which stays `SqlValue::Int`
/// here) — so the width-1 boolean convention doesn't need guessing at either.
/// `"INT"` is what a real `INT`/`INTEGER` column reports (MySQL has no
/// separate "INTEGER" name at the wire level), but `"INTEGER"` is matched
/// too in case a future sqlx version or a MariaDB-specific path ever reports
/// it that way.
fn convert_row(row: &MySqlRow) -> Result<SqlRow, SqlError> {
    let mut out = SqlRow::new();
    for (i, column) in row.columns().iter().enumerate() {
        let type_name = column.type_info().name();
        let value = match type_name {
            "BOOLEAN" => row.try_get::<Option<bool>, _>(i).map(|v| v.map(SqlValue::Bool)),
            "TINYINT" => row.try_get::<Option<i8>, _>(i).map(|v| v.map(|n| SqlValue::Int(n as i64))),
            "SMALLINT" => row.try_get::<Option<i16>, _>(i).map(|v| v.map(|n| SqlValue::Int(n as i64))),
            "INT" | "INTEGER" => row.try_get::<Option<i32>, _>(i).map(|v| v.map(|n| SqlValue::Int(n as i64))),
            "BIGINT" => row.try_get::<Option<i64>, _>(i).map(|v| v.map(SqlValue::Int)),
            "FLOAT" => row.try_get::<Option<f32>, _>(i).map(|v| v.map(|n| SqlValue::Float(n as f64))),
            "DOUBLE" => row.try_get::<Option<f64>, _>(i).map(|v| v.map(SqlValue::Float)),
            "VARCHAR" | "CHAR" | "TEXT" => row.try_get::<Option<String>, _>(i).map(|v| v.map(SqlValue::Text)),
            "DATETIME" | "TIMESTAMP" => row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>(i).map(|v| v.map(SqlValue::Timestamp)),
            other => {
                return Err(SqlError::QueryFailed(format!("column '{}' has unsupported MySQL type '{other}'", column.name())));
            }
        };
        let value = value.map_err(|e| SqlError::QueryFailed(format!("column '{}': {e}", column.name())))?;
        out.insert(column.name().to_string(), value.unwrap_or(SqlValue::Null));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_a_single_named_param() {
        let (sql, order) = translate_named_params("SELECT * FROM cars WHERE vin = :vin");
        assert_eq!(sql, "SELECT * FROM cars WHERE vin = ?");
        assert_eq!(order, vec!["vin"]);
    }

    /// Unlike Postgres's `$N` (which reuses one positional slot for a
    /// repeated `:name`), MySQL's plain `?` can't be reused by number — a
    /// repeated `:name` must become a *separate* `?` bound to the same value
    /// again, exactly like `sqlite.rs`'s
    /// `a_repeated_param_becomes_a_separate_placeholder_per_occurrence`.
    /// Deliberately not asserting the postgres.rs shape (one `$1` reused,
    /// `order == ["maker"]`) — that would be the wrong behavior here.
    #[test]
    fn a_repeated_param_becomes_a_separate_placeholder_per_occurrence() {
        let (sql, order) = translate_named_params("WHERE maker = :maker AND (:maker IS NOT NULL)");
        assert_eq!(sql, "WHERE maker = ? AND (? IS NOT NULL)");
        assert_eq!(order, vec!["maker", "maker"]);
    }

    #[test]
    fn assigns_distinct_positions_in_order_of_first_appearance() {
        let (sql, order) = translate_named_params("WHERE maker = :maker AND model = :model");
        assert_eq!(sql, "WHERE maker = ? AND model = ?");
        assert_eq!(order, vec!["maker", "model"]);
    }

    #[test]
    fn does_not_mistake_a_postgres_type_cast_for_a_param() {
        let (sql, order) = translate_named_params("SELECT amount::numeric FROM pricing WHERE id = :id");
        assert_eq!(sql, "SELECT amount::numeric FROM pricing WHERE id = ?");
        assert_eq!(order, vec!["id"]);
    }

    /// Runs a synchronous, potentially-hanging call on its own thread with a
    /// hard deadline — a infinite-loop regression in `translate_named_params`
    /// (the single worst-case outcome called out for this fix) must fail
    /// this test loudly rather than hang the whole `cargo test` run forever.
    fn run_with_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .expect("translate_named_params did not return within 2s — likely an infinite-loop regression in the char-advance logic")
    }

    /// Previously panicked: a byte-wise scan that reinterpreted the lead
    /// byte of 'é' as alphabetic could stop mid-character and slice at a
    /// non-char-boundary.
    #[test]
    fn a_colon_immediately_followed_by_a_multibyte_character_does_not_panic_or_hang() {
        let (sql, order) = run_with_timeout(|| translate_named_params("SELECT 1 -- :é"));
        assert_eq!(
            sql, "SELECT 1 -- :é",
            "no identifier starts right after the colon, so the text passes through unchanged"
        );
        assert!(order.is_empty());
    }

    /// Previously panicked for the same reason — the "real placeholder
    /// immediately followed by non-ASCII" shape (`:idé`).
    #[test]
    fn a_placeholder_name_truncated_by_a_trailing_non_ascii_character_binds_only_its_ascii_prefix() {
        let (sql, order) = run_with_timeout(|| translate_named_params("SELECT :idé FROM t"));
        assert_eq!(sql, "SELECT ?é FROM t");
        assert_eq!(order, vec!["id"]);
    }

    /// Previously corrupted: non-ASCII passthrough text was being
    /// re-encoded as Latin-1 (`'José'` became `'JosÃ©'` in the SQL actually
    /// sent). Run under the same watchdog as the "doesn't hang" case above —
    /// this is the "ordinary passthrough text, must return promptly" case.
    #[test]
    fn non_ascii_passthrough_text_round_trips_byte_identically_not_latin1_corrupted() {
        let (sql, order) = run_with_timeout(|| translate_named_params("SELECT 'José' AS n WHERE x = :x"));
        assert_eq!(sql, "SELECT 'José' AS n WHERE x = ?");
        assert_eq!(order, vec!["x"]);
    }

    /// Pins the `::`-is-a-cast-operator direction explicitly: a `::name`
    /// with nothing before the first colon is still read as a cast marker
    /// followed by literal text, not a placeholder named `name`.
    #[test]
    fn a_double_colon_prefix_is_a_cast_marker_not_a_placeholder() {
        let (sql, order) = translate_named_params("::name");
        assert_eq!(sql, "::name");
        assert!(order.is_empty());
    }

    fn settings_with(overrides: &[(&str, serde_json::Value)], lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>) -> Result<NetworkSettings, Vec<String>> {
        let conn = crate::config::ConnectionConfig {
            driver: "mysql".to_string(),
            settings: overrides.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        };
        super::super::settings::resolve_network_settings("t", &conn, std::path::Path::new(""), super::super::settings::CheckScope::Full, lookup).map(|r| r.settings)
    }

    fn no_env(_: &str) -> Result<String, std::env::VarError> {
        Err(std::env::VarError::NotPresent)
    }

    #[test]
    fn missing_database_is_a_clear_misconfiguration() {
        let problems = settings_with(&[], &no_env).expect_err("missing 'database' must be refused");
        assert!(problems.iter().any(|p| p.contains("database")));
    }

    #[test]
    fn defaults_host_port_and_user_when_not_configured() {
        let settings = settings_with(&[("database", serde_json::json!("vehicles"))], &no_env).unwrap();
        let options = connection_options(&settings);
        assert_eq!(options.get_host(), "localhost");
        assert_eq!(options.get_port(), 3306);
        assert_eq!(options.get_username(), "root");
        assert_eq!(options.get_database(), Some("vehicles"));
    }

    #[test]
    fn uses_explicit_host_port_user_and_database() {
        let settings = settings_with(
            &[
                ("host", serde_json::json!("db.internal")),
                ("port", serde_json::json!(3307)),
                ("user", serde_json::json!("app")),
                ("database", serde_json::json!("vehicles")),
            ],
            &no_env,
        )
        .unwrap();
        let options = connection_options(&settings);
        assert_eq!(options.get_host(), "db.internal");
        assert_eq!(options.get_port(), 3307);
        assert_eq!(options.get_username(), "app");
        assert_eq!(options.get_database(), Some("vehicles"));
    }

    #[test]
    fn resolves_the_password_from_the_named_env_var() {
        let lookup = |name: &str| {
            if name == "FROGS_TEST_MYSQL_PASSWORD" {
                Ok("s3cret".to_string())
            } else {
                Err(std::env::VarError::NotPresent)
            }
        };
        let settings = settings_with(
            &[
                ("database", serde_json::json!("vehicles")),
                ("passwordEnv", serde_json::json!("FROGS_TEST_MYSQL_PASSWORD")),
            ],
            &lookup,
        )
        .unwrap();
        assert_eq!(settings.password, "s3cret");
    }

    #[test]
    fn an_unset_password_env_var_is_a_misconfiguration_naming_the_variable() {
        let problems = settings_with(
            &[
                ("database", serde_json::json!("vehicles")),
                ("passwordEnv", serde_json::json!("FROGS_TEST_MYSQL_PASSWORD_DEFINITELY_UNSET")),
            ],
            &no_env,
        )
        .expect_err("an unset passwordEnv must be refused");
        assert!(problems.iter().any(|p| p.contains("FROGS_TEST_MYSQL_PASSWORD_DEFINITELY_UNSET")));
    }

    /// Only `:a` is code: the server must see every other `:b` untouched, and ask for no value for it.
    #[tokio::test]
    #[ignore]
    async fn a_live_query_ignores_colon_names_in_literals_and_comments() {
        let url = std::env::var("DATABASE_URL_TEST_MYSQL").expect("set DATABASE_URL_TEST_MYSQL to a reachable MySQL/MariaDB connection string to run this test");
        let pool = sqlx::MySqlPool::connect(&url).await.expect("failed to connect");
        let driver = MySqlDriver {
            pool,
            redactor: Redactor::none(),
        };
        let params = HashMap::from([("a".to_string(), SqlValue::Text("first".to_string()))]);

        let rows = driver
            .query(
                "-- :b\n# :b\nSELECT /* :b */ 'x:b' AS lit, 1 AS `weird:b` FROM DUAL WHERE :a = 'first' AND 'it\\'s :b' <> ''",
                &params,
            )
            .await
            .expect("only `:a` is a placeholder");

        assert_eq!(rows[0].get("lit"), Some(&SqlValue::Text("x:b".to_string())));
    }

    /// Real round-trip test against a live MySQL/MariaDB instance — not run
    /// by default since this dev environment has neither Docker nor a local
    /// MySQL server. To run it: start a MySQL/MariaDB instance, then
    /// `DATABASE_URL_TEST_MYSQL=mysql://user:pass@localhost:3306/db cargo test --features mysql -- --ignored`.
    /// A distinct env var from Postgres's `DATABASE_URL_TEST` so both live
    /// suites can be configured to coexist in the same CI run.
    ///
    /// Deliberately *not* a temporary table: `driver.pool` is a connection
    /// *pool* (`MySqlDriver::connect`, `max_connections(5)`), and MySQL's
    /// own `CREATE TEMPORARY TABLE` is scoped to the single session that
    /// created it — the follow-up `INSERT`/`SELECT` can easily land on a
    /// different physical connection than the one that ran the `CREATE`,
    /// where the temporary table simply doesn't exist. A real table, dropped
    /// both before (in case a previous run panicked before cleanup) and
    /// after, avoids that trap — same reasoning as postgres.rs's own
    /// `queries_a_real_postgres_instance`.
    #[tokio::test]
    #[ignore]
    async fn queries_a_real_mysql_instance() {
        let url = std::env::var("DATABASE_URL_TEST_MYSQL").expect("set DATABASE_URL_TEST_MYSQL to a reachable MySQL/MariaDB connection string to run this test");
        let pool = sqlx::MySqlPool::connect(&url).await.expect("failed to connect");
        let driver = MySqlDriver {
            pool,
            redactor: Redactor::none(),
        };

        sqlx::query("DROP TABLE IF EXISTS frogs_smoke_test").execute(&driver.pool).await.unwrap();
        sqlx::query("CREATE TABLE frogs_smoke_test (vin TEXT, year INT)").execute(&driver.pool).await.unwrap();
        sqlx::query("INSERT INTO frogs_smoke_test (vin, year) VALUES ('1HGCM82633A004352', 2003)")
            .execute(&driver.pool)
            .await
            .unwrap();

        let mut params = HashMap::new();
        params.insert("vin".to_string(), SqlValue::Text("1HGCM82633A004352".to_string()));
        let rows = driver
            .query("SELECT vin, year FROM frogs_smoke_test WHERE vin = :vin", &params)
            .await
            .expect("query should succeed");

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("vin"), Some(&SqlValue::Text("1HGCM82633A004352".to_string())));
        assert_eq!(rows[0].get("year"), Some(&SqlValue::Int(2003)));

        sqlx::query("DROP TABLE frogs_smoke_test").execute(&driver.pool).await.unwrap();
    }

    /// MySQL/MariaDB has no native array column/parameter type at all (see
    /// `query`'s own `SqlValue::Array` arm) — a JSON array parameter always
    /// binds as JSON-encoded text instead, proven genuinely queryable via
    /// MySQL's own `JSON_LENGTH`, not just that it doesn't error. Mirrors
    /// sqlite.rs's `an_array_parameter_binds_as_json_text_and_is_queryable_via_json_each`,
    /// substituting `JSON_LENGTH` for `json_each` since MySQL has no
    /// equivalent table-valued JSON-array-expansion function built the same
    /// way SQLite's does.
    #[tokio::test]
    #[ignore]
    async fn an_array_parameter_binds_as_json_text_and_is_queryable_via_json_length() {
        let url = std::env::var("DATABASE_URL_TEST_MYSQL").expect("set DATABASE_URL_TEST_MYSQL to a reachable MySQL/MariaDB connection string to run this test");
        let pool = sqlx::MySqlPool::connect(&url).await.expect("failed to connect");
        let driver = MySqlDriver {
            pool,
            redactor: Redactor::none(),
        };

        let mut params = HashMap::new();
        params.insert("ids".to_string(), SqlValue::Array(vec![SqlValue::Int(1), SqlValue::Int(2), SqlValue::Int(3)]));
        let rows = driver
            .query("SELECT JSON_LENGTH(:ids) AS n", &params)
            .await
            .expect("a JSON-array-typed parameter should be queryable via JSON_LENGTH");

        assert_eq!(rows[0].get("n"), Some(&SqlValue::Int(3)));
    }

    /// The point of `classify_query_error` existing at all: a real unique-
    /// constraint violation against a real MySQL/MariaDB instance classifies
    /// as `ConstraintViolation`, not the generic `QueryFailed` every other
    /// query error still falls back to. Proves the claimed copy-paste
    /// correctness against `postgres.rs`'s/`sqlite.rs`'s own versions
    /// against a real MySQL error, rather than just trusting it.
    #[tokio::test]
    #[ignore]
    async fn a_unique_constraint_violation_classifies_distinctly() {
        let url = std::env::var("DATABASE_URL_TEST_MYSQL").expect("set DATABASE_URL_TEST_MYSQL to a reachable MySQL/MariaDB connection string to run this test");
        let pool = sqlx::MySqlPool::connect(&url).await.expect("failed to connect");
        let driver = MySqlDriver {
            pool,
            redactor: Redactor::none(),
        };

        sqlx::query("DROP TABLE IF EXISTS frogs_constraint_test").execute(&driver.pool).await.unwrap();
        sqlx::query("CREATE TABLE frogs_constraint_test (vin VARCHAR(64) UNIQUE)")
            .execute(&driver.pool)
            .await
            .unwrap();

        let mut params = HashMap::new();
        params.insert("vin".to_string(), SqlValue::Text("1HGCM82633A004352".to_string()));
        driver
            .query("INSERT INTO frogs_constraint_test (vin) VALUES (:vin)", &params)
            .await
            .expect("the first insert should succeed");

        let err = driver
            .query("INSERT INTO frogs_constraint_test (vin) VALUES (:vin)", &params)
            .await
            .expect_err("a duplicate value against a UNIQUE column must fail");

        assert!(matches!(err, SqlError::ConstraintViolation(_)), "expected ConstraintViolation, got {err:?}");

        sqlx::query("DROP TABLE frogs_constraint_test").execute(&driver.pool).await.unwrap();
    }
}
