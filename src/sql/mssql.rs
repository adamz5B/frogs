use std::collections::HashMap;

use async_trait::async_trait;
use deadpool::managed;
use tiberius::ColumnType;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use super::scan::Piece;
use super::settings::{DbTls, DbTlsMode, NetworkSettings, Redactor};
use super::{SqlDriver, SqlError, SqlRow, SqlValue, sql_value_to_json};

type MssqlClient = tiberius::Client<Compat<tokio::net::TcpStream>>;

pub struct MssqlDriver {
    pool: managed::Pool<MssqlManager>,
    redactor: Redactor,
}

/// Hand-written rather than `#[derive(Debug)]`: the pool's `MssqlManager`
/// holds a `tiberius::Config`, which carries the login password, so the pool
/// is kept out of `Debug` output entirely — and a `Debug` impl is required
/// regardless, since `SqlDriver: Debug`.
impl std::fmt::Debug for MssqlDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MssqlDriver").finish_non_exhaustive()
    }
}

/// `deadpool` manager for raw `tiberius` clients. This used to come from the
/// `deadpool-tiberius` crate, but its latest release (0.1.9) still pins
/// `tiberius 0.12` -> `rustls 0.21` -> `rustls-webpki 0.101.x`, which has no
/// patched release for GHSA-82j2-j2ch-gfr8/GHSA-xgp8-3hg3-c2mh/
/// GHSA-965h-392x-2mh5. The same small amount of glue lives here instead:
/// dial TCP, hand the stream to tiberius, and follow one `Routing` redirect
/// (Azure SQL's gateway redirect) if the server sends one.
struct MssqlManager {
    config: tiberius::Config,
}

impl MssqlManager {
    async fn dial(config: tiberius::Config) -> Result<MssqlClient, tiberius::error::Error> {
        let tcp = tokio::net::TcpStream::connect(config.get_addr()).await?;
        tcp.set_nodelay(true)?;
        MssqlClient::connect(config, tcp.compat_write()).await
    }
}

impl managed::Manager for MssqlManager {
    type Type = MssqlClient;
    type Error = tiberius::error::Error;

    async fn create(&self) -> Result<MssqlClient, Self::Error> {
        match Self::dial(self.config.clone()).await {
            Err(tiberius::error::Error::Routing { host, port }) => {
                let mut config = self.config.clone();
                config.host(host);
                config.port(port);
                Self::dial(config).await
            }
            other => other,
        }
    }

    async fn recycle(&self, client: &mut MssqlClient, _metrics: &managed::Metrics) -> managed::RecycleResult<Self::Error> {
        client.simple_query("").await.map(|_| ()).map_err(managed::RecycleError::Backend)
    }
}

impl MssqlDriver {
    /// Transport security comes from `tls_plan`: with no `tls` object the connection is encrypted but the server
    /// certificate is not validated (most dev and self-signed instances have no chain a client could check), exactly
    /// as before. Only `verify-full` validates the certificate, against the operating system's trust store plus the
    /// optional `caPath`.
    pub(crate) async fn connect(settings: &NetworkSettings) -> Result<Self, SqlError> {
        let redactor = Redactor::new(&settings.password);
        if settings.tls.ca_path_as_written.is_some() && settings.tls.ca_pem.is_none() {
            return Err(SqlError::Misconfigured("tls.caPath was not read (internal error)".to_string()));
        }
        let mut config = tiberius::Config::new();
        config.host(&settings.host);
        config.port(settings.port);
        if let Some(database) = &settings.database {
            config.database(database);
        }
        config.authentication(tiberius::AuthMethod::sql_server(&settings.user, &settings.password));
        apply_tls(&mut config, &tls_plan(&settings.tls));
        let pool = managed::Pool::builder(MssqlManager { config })
            .max_size(super::DEFAULT_POOL_MAX_CONNECTIONS as usize)
            .build()
            .map_err(|e| SqlError::ConnectionFailed(redactor.text(&e)))?;
        Ok(Self { pool, redactor })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlanEncryption {
    NotSupported,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlanTrust {
    /// Plain TCP: nothing to trust.
    NotApplicable,
    /// Encrypted, certificate not validated.
    BypassValidation,
    /// Validated against the OS store, plus this bundle when given.
    Verify { ca_bundle: Option<Vec<u8>> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MssqlTlsPlan {
    pub encryption: PlanEncryption,
    pub trust: PlanTrust,
}

/// Pure, so `trust_cert` and a CA bundle can never both be applied: tiberius panics if they are. `prefer` is the
/// same as `require` (SQL Server has no opportunistic mode here).
pub(crate) fn tls_plan(tls: &DbTls) -> MssqlTlsPlan {
    match tls.mode {
        DbTlsMode::Disable => MssqlTlsPlan {
            encryption: PlanEncryption::NotSupported,
            trust: PlanTrust::NotApplicable,
        },
        DbTlsMode::Prefer | DbTlsMode::Require => MssqlTlsPlan {
            encryption: PlanEncryption::Required,
            trust: PlanTrust::BypassValidation,
        },
        DbTlsMode::VerifyFull => MssqlTlsPlan {
            encryption: PlanEncryption::Required,
            trust: PlanTrust::Verify { ca_bundle: tls.ca_pem.clone() },
        },
    }
}

fn apply_tls(config: &mut tiberius::Config, plan: &MssqlTlsPlan) {
    config.encryption(match plan.encryption {
        PlanEncryption::NotSupported => tiberius::EncryptionLevel::NotSupported,
        PlanEncryption::Required => tiberius::EncryptionLevel::Required,
    });
    match &plan.trust {
        PlanTrust::NotApplicable => {}
        PlanTrust::BypassValidation => config.trust_cert(),
        PlanTrust::Verify { ca_bundle } => {
            if let Some(bundle) = ca_bundle {
                config.trust_cert_ca_bundle(bundle.clone());
            }
        }
    }
}

#[async_trait]
impl SqlDriver for MssqlDriver {
    fn dialect(&self) -> &'static super::Dialect {
        &super::Dialect::MSSQL
    }

    async fn query(&self, script: &str, params: &HashMap<String, SqlValue>) -> Result<Vec<SqlRow>, SqlError> {
        let (translated, param_order) = translate_named_params(script);

        let mut client = self.pool.get().await.map_err(|e| SqlError::ConnectionFailed(self.redactor.text(&e)))?;

        let mut query = tiberius::Query::new(translated);
        for name in &param_order {
            let value = params.get(name).cloned().unwrap_or(SqlValue::Null);
            match value {
                SqlValue::Null => query.bind(Option::<String>::None),
                SqlValue::Bool(b) => query.bind(b),
                SqlValue::Int(n) => query.bind(n),
                SqlValue::Float(f) => query.bind(f),
                SqlValue::Text(s) => query.bind(s),
                SqlValue::Timestamp(ts) => query.bind(ts),
                // T-SQL has no native array parameter type at all (unlike
                // Postgres — see `postgres::bind_array`) — same JSON-encoded-
                // text fallback `mysql.rs`/`sqlite.rs` already use.
                SqlValue::Array(items) => query.bind(serde_json::Value::Array(items.iter().map(sql_value_to_json).collect()).to_string()),
            };
        }

        let rows = query
            .query(&mut client)
            .await
            .map_err(|e| classify_query_error(e, &self.redactor))?
            .into_first_result()
            .await
            .map_err(|e| classify_query_error(e, &self.redactor))?;

        rows.iter().map(convert_row).collect()
    }

    async fn probe(&self) -> Result<(), SqlError> {
        match tokio::time::timeout(std::time::Duration::from_secs(super::DEFAULT_POOL_ACQUIRE_TIMEOUT_SECS), self.pool.get()).await {
            Ok(Ok(_client)) => Ok(()),
            Ok(Err(e)) => Err(SqlError::ConnectionFailed(self.redactor.text(&e))),
            Err(_) => Err(SqlError::ConnectionFailed(format!(
                "no connection within {} seconds",
                super::DEFAULT_POOL_ACQUIRE_TIMEOUT_SECS
            ))),
        }
    }
}

/// Hand-rolled, unlike `postgres.rs`/`mysql.rs`'s own `classify_query_error`
/// — there's no shared `sqlx::error::ErrorKind` to lean on here, since this
/// driver doesn't go through sqlx at all. `tiberius::error::Error::code()`
/// returns the server's own numeric error code when the error actually
/// originated from the server (`None` for a purely local/transport failure).
/// `2627`/`2601` are SQL Server's own codes for a unique-constraint/unique-
/// index violation, `547` for a foreign-key-or-check-constraint violation,
/// `515` for a NOT NULL violation — the closest MSSQL equivalent to sqlx's
/// portable `ErrorKind::{UniqueViolation, ForeignKeyViolation, NotNullViolation, CheckViolation}`.
fn classify_query_error(e: tiberius::error::Error, redactor: &Redactor) -> SqlError {
    match e.code() {
        Some(2627) | Some(2601) | Some(547) | Some(515) => SqlError::ConstraintViolation(redactor.text(&e)),
        _ => SqlError::QueryFailed(redactor.text(&e)),
    }
}

/// Rewrites `:name` placeholders into T-SQL's positional `@P1, @P2, ...`
/// syntax, returning the rewritten SQL plus which parameter name each `@PN`
/// binds — a repeated `:name` reuses the same `@PN`, since T-SQL parameters
/// (like Postgres's `$N`) are reusable by position. Adapted from
/// `postgres::translate_named_params`, but with the `::`-cast lookahead
/// branch dropped entirely: T-SQL has no such operator (casts go through
/// `CAST`/`CONVERT`), so there's nothing here for it to misread.
fn translate_named_params(script: &str) -> (String, Vec<String>) {
    let mut output = String::with_capacity(script.len());
    let mut order: Vec<String> = Vec::new();

    for piece in super::scan::scan(script, &super::Dialect::MSSQL) {
        match piece {
            Piece::Verbatim(text) => output.push_str(text),
            Piece::Param(name) => {
                let position = match order.iter().position(|n| n == name) {
                    Some(pos) => pos + 1,
                    None => {
                        order.push(name.to_string());
                        order.len()
                    }
                };
                output.push_str("@P");
                output.push_str(&position.to_string());
            }
        }
    }

    (output, order)
}

/// `ColumnType` is a real enum (`tiberius::ColumnType`), not a string like
/// Postgres's/MySQL's own `TypeInfo::name()` — matched directly rather than
/// via a name lookup. `Bit`/`Bitn` both decode to the same `ColumnData::Bit`
/// at runtime (the `n` suffix only distinguishes a nullable wire encoding
/// from a fixed one — real, nullable columns report the `n`-suffixed variant
/// almost universally), so both map to `Bool`; same reasoning covers
/// `Datetime`/`Datetime4`/`Datetimen`/`Datetime2` all mapping to `Timestamp`
/// via `NaiveDateTime` — read as `chrono::DateTime<Utc>` directly would
/// reject the two legacy `datetime`/`smalldatetime` shapes, since tiberius's
/// own `FromSql` impl for `DateTime<Utc>` only accepts `DateTime2`/
/// `DateTimeOffset` data, not the older `datetime`/`smalldatetime` wire
/// format — so this reads as timezone-naive first and assumes UTC, the same
/// convention `postgres.rs`'s/`sqlite.rs`'s own `convert_row` already uses
/// for a timestamp column with no real timezone attached.
fn convert_row(row: &tiberius::Row) -> Result<SqlRow, SqlError> {
    let mut out = SqlRow::new();
    for column in row.columns() {
        let name = column.name();
        let value = match column.column_type() {
            ColumnType::Bit | ColumnType::Bitn => row.try_get::<bool, _>(name).map(|v| v.map(SqlValue::Bool)),
            ColumnType::Int1 => row.try_get::<u8, _>(name).map(|v| v.map(|n| SqlValue::Int(n as i64))),
            ColumnType::Int2 => row.try_get::<i16, _>(name).map(|v| v.map(|n| SqlValue::Int(n as i64))),
            ColumnType::Int4 => row.try_get::<i32, _>(name).map(|v| v.map(|n| SqlValue::Int(n as i64))),
            ColumnType::Int8 => row.try_get::<i64, _>(name).map(|v| v.map(SqlValue::Int)),
            ColumnType::Float4 => row.try_get::<f32, _>(name).map(|v| v.map(|n| SqlValue::Float(n as f64))),
            ColumnType::Float8 => row.try_get::<f64, _>(name).map(|v| v.map(SqlValue::Float)),
            ColumnType::BigVarChar | ColumnType::BigChar | ColumnType::NVarchar | ColumnType::NChar | ColumnType::Text | ColumnType::NText => {
                row.try_get::<&str, _>(name).map(|v| v.map(|s| SqlValue::Text(s.to_string())))
            }
            ColumnType::Datetime4 | ColumnType::Datetime | ColumnType::Datetimen | ColumnType::Datetime2 => row
                .try_get::<chrono::NaiveDateTime, _>(name)
                .map(|v| v.map(|naive| SqlValue::Timestamp(chrono::DateTime::from_naive_utc_and_offset(naive, chrono::Utc)))),
            other => {
                return Err(SqlError::QueryFailed(format!("column '{name}' has unsupported MSSQL type '{other:?}'")));
            }
        };
        let value = value.map_err(|e| SqlError::QueryFailed(format!("column '{name}': {e}")))?;
        out.insert(name.to_string(), value.unwrap_or(SqlValue::Null));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConnectionConfig;

    #[test]
    fn translates_a_single_named_param() {
        let (sql, order) = translate_named_params("SELECT * FROM cars WHERE vin = :vin");
        assert_eq!(sql, "SELECT * FROM cars WHERE vin = @P1");
        assert_eq!(order, vec!["vin"]);
    }

    #[test]
    fn reuses_position_for_a_repeated_param() {
        let (sql, order) = translate_named_params("WHERE maker = :maker AND (:maker IS NOT NULL)");
        assert_eq!(sql, "WHERE maker = @P1 AND (@P1 IS NOT NULL)");
        assert_eq!(order, vec!["maker"]);
    }

    #[test]
    fn assigns_distinct_positions_in_order_of_first_appearance() {
        let (sql, order) = translate_named_params("WHERE maker = :maker AND model = :model");
        assert_eq!(sql, "WHERE maker = @P1 AND model = @P2");
        assert_eq!(order, vec!["maker", "model"]);
    }

    /// `postgres.rs`'s/`mysql.rs`'s own translators special-case a `::` pair
    /// so a real Postgres type cast (`amount::numeric`) is never misread as
    /// a param named `numeric` — a branch this driver's own doc comment
    /// says was dropped entirely, since T-SQL has no cast operator to
    /// protect. This pins down that the drop is actually safe for realistic
    /// T-SQL input rather than just "the branch happens to not exist": a
    /// bare `::` pair that isn't immediately followed by an identifier
    /// character (here, an IPv6 literal — the one place a real script is
    /// likely to contain a literal `::`) passes straight through unchanged,
    /// because this scanner (like Postgres's and MySQL's own) only ever
    /// starts a param match right after a `:` when the very next character
    /// is a letter or underscore — a digit or quote right after doesn't
    /// qualify, so nothing here mistakes it for the start of a param name.
    #[test]
    fn a_bare_double_colon_not_followed_by_an_identifier_passes_through_unchanged() {
        let (sql, order) = translate_named_params("SELECT * FROM hosts WHERE ip = '::1' AND id = :id");
        assert_eq!(sql, "SELECT * FROM hosts WHERE ip = '::1' AND id = @P1");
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
        assert_eq!(sql, "SELECT @P1é FROM t");
        assert_eq!(order, vec!["id"]);
    }

    /// Previously corrupted: non-ASCII passthrough text was being
    /// re-encoded as Latin-1 (`'José'` became `'JosÃ©'` in the SQL actually
    /// sent). Run under the same watchdog as the "doesn't hang" case above —
    /// this is the "ordinary passthrough text, must return promptly" case.
    #[test]
    fn non_ascii_passthrough_text_round_trips_byte_identically_not_latin1_corrupted() {
        let (sql, order) = run_with_timeout(|| translate_named_params("SELECT 'José' AS n WHERE x = :x"));
        assert_eq!(sql, "SELECT 'José' AS n WHERE x = @P1");
        assert_eq!(order, vec!["x"]);
    }

    /// Pins the mssql-specific `::` direction explicitly, the opposite of
    /// every other driver: T-SQL has no `::` cast operator, so the *second*
    /// colon in `"::name"` genuinely starts a real placeholder — the first
    /// colon has no identifier right after it (another colon isn't
    /// ASCII-alphabetic/`_`) and passes through literally.
    #[test]
    fn a_double_colon_prefix_is_a_real_placeholder_here_not_a_cast_marker() {
        let (sql, order) = translate_named_params("::name");
        assert_eq!(
            sql, ":@P1",
            "the first colon passes through literally; the second one starts the real `name` placeholder"
        );
        assert_eq!(order, vec!["name"]);
    }

    /// Same point as above, in a more realistic shape: `id::text` isn't a
    /// cast in T-SQL at all, so `:text` right after the first colon is read
    /// as a genuine second placeholder, distinct from `:a`.
    #[test]
    fn a_postgres_style_cast_looking_expression_is_actually_two_real_placeholders_on_mssql() {
        let (sql, order) = translate_named_params("SELECT id::text FROM t WHERE a = :a");
        assert_eq!(sql, "SELECT id:@P1 FROM t WHERE a = @P2");
        assert_eq!(order, vec!["text", "a"]);
    }

    fn settings_with(overrides: &[(&str, serde_json::Value)], lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>) -> Result<NetworkSettings, Vec<String>> {
        let conn = ConnectionConfig {
            driver: "mssql".to_string(),
            settings: overrides.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        };
        super::super::settings::resolve_network_settings("t", &conn, std::path::Path::new(""), super::super::settings::CheckScope::Full, lookup).map(|r| r.settings)
    }

    fn no_env(_: &str) -> Result<String, std::env::VarError> {
        Err(std::env::VarError::NotPresent)
    }

    #[test]
    fn a_missing_database_defaults_to_master_rather_than_erroring() {
        let settings = settings_with(&[], &no_env).expect("a missing database must not be a hard error, unlike postgres/mysql");
        assert_eq!(settings.database.as_deref(), Some("master"));
    }

    #[test]
    fn defaults_host_port_and_user_when_not_configured() {
        let settings = settings_with(&[], &no_env).unwrap();
        assert_eq!(settings.host, "localhost");
        assert_eq!(settings.port, 1433);
        assert_eq!(settings.user, "sa");
        assert_eq!(settings.password, "");
    }

    #[test]
    fn uses_explicit_host_port_user_and_database() {
        let settings = settings_with(
            &[
                ("host", serde_json::json!("db.internal")),
                ("port", serde_json::json!(1434)),
                ("user", serde_json::json!("app")),
                ("database", serde_json::json!("vehicles")),
            ],
            &no_env,
        )
        .unwrap();
        assert_eq!(settings.host, "db.internal");
        assert_eq!(settings.port, 1434);
        assert_eq!(settings.user, "app");
        assert_eq!(settings.database.as_deref(), Some("vehicles"));
    }

    #[test]
    fn resolves_the_password_from_the_named_env_var() {
        let lookup = |name: &str| {
            if name == "FROGS_TEST_MSSQL_PASSWORD" {
                Ok("s3cret".to_string())
            } else {
                Err(std::env::VarError::NotPresent)
            }
        };
        let settings = settings_with(&[("passwordEnv", serde_json::json!("FROGS_TEST_MSSQL_PASSWORD"))], &lookup).unwrap();
        assert_eq!(settings.password, "s3cret");
    }

    #[test]
    fn an_unset_password_env_var_is_a_misconfiguration_naming_the_variable() {
        let problems = settings_with(&[("passwordEnv", serde_json::json!("FROGS_TEST_MSSQL_PASSWORD_DEFINITELY_UNSET"))], &no_env)
            .expect_err("an unset passwordEnv must be refused");
        assert!(problems.iter().any(|p| p.contains("FROGS_TEST_MSSQL_PASSWORD_DEFINITELY_UNSET")));
    }

    /// Builds the driver's settings from discrete `MSSQL_TEST_*` env vars
    /// rather than one connection-string env var (unlike Postgres's/MySQL's
    /// own `DATABASE_URL_TEST`/`DATABASE_URL_TEST_MYSQL`) — `tiberius::Config`
    /// is field-based, not URL-based, so there's no single
    /// connection-string shape to hand it in the first place. Only the
    /// password is required to be set explicitly; every other field defaults
    /// the same way a real `connections.json` entry would, so a bare `MSSQL_TEST_PASSWORD=...`
    /// against a local default-instance SQL Server is enough to run these.
    fn config_from_env() -> NetworkSettings {
        const PASSWORD_ENV: &str = "MSSQL_TEST_PASSWORD";
        std::env::var(PASSWORD_ENV)
            .expect("set MSSQL_TEST_PASSWORD (and optionally MSSQL_TEST_HOST/MSSQL_TEST_PORT/MSSQL_TEST_DATABASE/MSSQL_TEST_USER) to a reachable SQL Server instance to run this test");
        let host = std::env::var("MSSQL_TEST_HOST").unwrap_or_else(|_| "localhost".to_string());
        let port = std::env::var("MSSQL_TEST_PORT").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(1433);
        let database = std::env::var("MSSQL_TEST_DATABASE").unwrap_or_else(|_| "master".to_string());
        let user = std::env::var("MSSQL_TEST_USER").unwrap_or_else(|_| "sa".to_string());

        let conn = ConnectionConfig {
            driver: "mssql".to_string(),
            settings: [
                ("host", serde_json::json!(host)),
                ("port", serde_json::json!(port)),
                ("database", serde_json::json!(database)),
                ("user", serde_json::json!(user)),
                ("passwordEnv", serde_json::json!(PASSWORD_ENV)),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        };
        super::super::settings::network_settings_for_test(&conn, &super::super::settings::process_env)
    }

    /// Only `:a` is code: the server must see every other `:b` untouched, and ask for no value for it.
    #[tokio::test]
    #[ignore]
    async fn a_live_query_ignores_colon_names_in_literals_and_comments() {
        let driver = MssqlDriver::connect(&config_from_env()).await.expect("failed to connect");
        let params = HashMap::from([("a".to_string(), SqlValue::Text("first".to_string()))]);

        let rows = driver
            .query("-- :b\nSELECT /* :b /* :b */ :b */ 'x:b' AS lit, 1 AS [weird:b] WHERE :a = 'first'", &params)
            .await
            .expect("only `:a` is a placeholder");

        assert_eq!(rows[0].get("lit"), Some(&SqlValue::Text("x:b".to_string())));
    }

    /// Real round-trip test against a live SQL Server instance — not run by
    /// default since this dev environment has no MSSQL server available. To
    /// run it: start a SQL Server instance, then
    /// `MSSQL_TEST_PASSWORD=<sa password> cargo test --locked --features mssql -- --ignored`
    /// (add `MSSQL_TEST_HOST`/`MSSQL_TEST_PORT`/`MSSQL_TEST_DATABASE`/`MSSQL_TEST_USER`
    /// to point anywhere other than a default local instance's `master` DB).
    ///
    /// Deliberately not a temporary table (`#temp`), for the same reason
    /// `postgres.rs`'s/`mysql.rs`'s own live tests use a real one: SQL
    /// Server's local `#temp` tables are scoped to the single session that
    /// created them, but `driver.pool` is a connection pool — the follow-up
    /// `INSERT`/`SELECT` can easily land on a different physical connection
    /// than the one that ran the `CREATE`, where the temp table simply
    /// doesn't exist.
    #[tokio::test]
    #[ignore]
    async fn queries_a_real_mssql_instance() {
        let settings = config_from_env();
        let driver = MssqlDriver::connect(&settings).await.expect("failed to connect");

        driver.query("DROP TABLE IF EXISTS frogs_mssql_smoke_test", &HashMap::new()).await.unwrap();
        driver
            .query("CREATE TABLE frogs_mssql_smoke_test (vin VARCHAR(64), year INT)", &HashMap::new())
            .await
            .unwrap();
        driver
            .query("INSERT INTO frogs_mssql_smoke_test (vin, year) VALUES ('1HGCM82633A004352', 2003)", &HashMap::new())
            .await
            .unwrap();

        let mut params = HashMap::new();
        params.insert("vin".to_string(), SqlValue::Text("1HGCM82633A004352".to_string()));
        let rows = driver
            .query("SELECT vin, year FROM frogs_mssql_smoke_test WHERE vin = :vin", &params)
            .await
            .expect("query should succeed");

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("vin"), Some(&SqlValue::Text("1HGCM82633A004352".to_string())));
        assert_eq!(rows[0].get("year"), Some(&SqlValue::Int(2003)));

        driver.query("DROP TABLE frogs_mssql_smoke_test", &HashMap::new()).await.unwrap();
    }

    /// The point of `classify_query_error` existing at all: a real unique-
    /// constraint violation against a real SQL Server instance classifies
    /// as `ConstraintViolation` (via its hand-rolled 2627/2601/547/515
    /// error-code mapping — there's no shared `sqlx::ErrorKind` free ride
    /// here, unlike `postgres.rs`'s/`mysql.rs`'s own version of this same
    /// test), not the generic `QueryFailed` every other query error still
    /// falls back to. Same env-var gating as `queries_a_real_mssql_instance`.
    #[tokio::test]
    #[ignore]
    async fn a_unique_constraint_violation_classifies_distinctly() {
        let settings = config_from_env();
        let driver = MssqlDriver::connect(&settings).await.expect("failed to connect");

        driver.query("DROP TABLE IF EXISTS frogs_mssql_constraint_test", &HashMap::new()).await.unwrap();
        driver
            .query("CREATE TABLE frogs_mssql_constraint_test (vin VARCHAR(64) UNIQUE)", &HashMap::new())
            .await
            .unwrap();

        let mut params = HashMap::new();
        params.insert("vin".to_string(), SqlValue::Text("1HGCM82633A004352".to_string()));
        driver
            .query("INSERT INTO frogs_mssql_constraint_test (vin) VALUES (:vin)", &params)
            .await
            .expect("the first insert should succeed");

        let err = driver
            .query("INSERT INTO frogs_mssql_constraint_test (vin) VALUES (:vin)", &params)
            .await
            .expect_err("a duplicate value against a UNIQUE column must fail");

        assert!(matches!(err, SqlError::ConstraintViolation(_)), "expected ConstraintViolation, got {err:?}");

        driver.query("DROP TABLE frogs_mssql_constraint_test", &HashMap::new()).await.unwrap();
    }
}
