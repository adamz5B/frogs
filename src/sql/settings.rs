//! Connection settings for the network drivers (`postgres`, `mysql`, `mssql`,
//! `oracle`), resolved and validated once at startup, before any driver is
//! asked to connect. Always compiled, whichever drivers the binary carries, so
//! `frogs validate`/`frogs register` can judge a `connections.json` for a
//! driver this build can't open.
//!
//! No connection URL is ever built: every value stays a separate field and is
//! handed to the driver's own typed options, so no byte sequence in a user,
//! password or database name needs escaping.

// With no network driver compiled in (`--no-default-features`) only the validation half of this module has a caller.
#![cfg_attr(not(any(feature = "postgres", feature = "mysql", feature = "mssql", feature = "oracle")), allow(dead_code))]

use std::collections::HashMap;
use std::env::VarError;
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::Value;

use super::SqlError;
use crate::config::ConnectionConfig;

pub(crate) type EnvLookup<'a> = &'a dyn Fn(&str) -> Result<String, VarError>;

pub(crate) fn process_env(name: &str) -> Result<String, VarError> {
    std::env::var(name)
}

/// What `prepare_connections` may look at. `Full` is `frogs run`: environment variables and the `caPath` file.
/// `NoIo` is a validate run with connection checks off: environment variables, but no file reads. `EnvIndependent`
/// is `frogs register`: neither, because the operator's shell is not the service's environment or account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckScope {
    Full,
    EnvIndependent,
    NoIo,
}

pub(crate) const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DbTlsMode {
    Disable,
    Prefer,
    Require,
    VerifyFull,
}

impl DbTlsMode {
    pub(crate) const ALL: [DbTlsMode; 4] = [DbTlsMode::Disable, DbTlsMode::Prefer, DbTlsMode::Require, DbTlsMode::VerifyFull];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            DbTlsMode::Disable => "disable",
            DbTlsMode::Prefer => "prefer",
            DbTlsMode::Require => "require",
            DbTlsMode::VerifyFull => "verify-full",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.as_str() == s)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DbTls {
    pub mode: DbTlsMode,
    /// A `tls` object was written in `connections.json`; otherwise `mode` is the driver's default.
    pub explicit: bool,
    pub ca_pem: Option<Vec<u8>>,
    pub ca_path_as_written: Option<String>,
    /// Only ever shown to tests: no message or report prints a resolved path.
    #[allow(dead_code)]
    pub ca_path_resolved: Option<PathBuf>,
}

/// What `PgConnectOptions` will pick up from the process environment (it always reads it, and the values can't be
/// cleared). Only `PGSSLMODE` is read by value; everything else is presence only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PgEnvView {
    pub ssl_mode: Option<&'static str>,
    pub ssl_mode_invalid: bool,
    pub root_cert: bool,
    pub client_cert: bool,
    pub client_key: bool,
    pub options: bool,
    pub app_name: bool,
    pub password: bool,
    /// `PGHOSTADDR` holds an IP address, which sqlx dials in place of the configured `host`.
    pub host_addr: bool,
}

impl PgEnvView {
    /// The mode sqlx will actually use when `tls` is absent.
    pub(crate) fn reported_mode(&self) -> &'static str {
        self.ssl_mode.unwrap_or("prefer")
    }
}

pub(crate) fn pg_env_view(lookup: EnvLookup) -> PgEnvView {
    let present = |name: &str| !matches!(lookup(name), Err(VarError::NotPresent));
    let mut view = PgEnvView {
        root_cert: present("PGSSLROOTCERT"),
        client_cert: present("PGSSLCERT"),
        client_key: present("PGSSLKEY"),
        options: present("PGOPTIONS"),
        app_name: present("PGAPPNAME"),
        password: present("PGPASSWORD"),
        host_addr: lookup("PGHOSTADDR").is_ok_and(|raw| raw.parse::<std::net::IpAddr>().is_ok()),
        ..PgEnvView::default()
    };
    match lookup("PGSSLMODE") {
        Ok(raw) if raw.is_empty() => {}
        Ok(raw) => match pg_ssl_mode_name(&raw) {
            Some(name) => view.ssl_mode = Some(name),
            None => view.ssl_mode_invalid = true,
        },
        Err(VarError::NotPresent) => {}
        Err(VarError::NotUnicode(_)) => view.ssl_mode_invalid = true,
    }
    view
}

fn pg_ssl_mode_name(raw: &str) -> Option<&'static str> {
    ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]
        .into_iter()
        .find(|name| raw.eq_ignore_ascii_case(name))
}

#[derive(Clone)]
pub(crate) struct NetworkSettings {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub password_explicit: bool,
    pub database: Option<String>,
    pub service_name: Option<String>,
    pub tls: DbTls,
    pub pg_env: Option<PgEnvView>,
}

impl fmt::Debug for NetworkSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("password_explicit", &self.password_explicit)
            .field("database", &self.database)
            .field("service_name", &self.service_name)
            .field("tls", &self.tls)
            .field("pg_env", &self.pg_env)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatabaseRule {
    Required,
    Default(&'static str),
    NotUsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DriverDefaults {
    pub port: u16,
    pub user: Option<&'static str>,
    pub database: DatabaseRule,
    pub requires_service_name: bool,
    pub default_mode: DbTlsMode,
}

pub(crate) fn defaults_for(driver: &str) -> Option<DriverDefaults> {
    match driver {
        "postgres" => Some(DriverDefaults {
            port: 5432,
            user: Some("postgres"),
            database: DatabaseRule::Required,
            requires_service_name: false,
            default_mode: DbTlsMode::Prefer,
        }),
        "mysql" => Some(DriverDefaults {
            port: 3306,
            user: Some("root"),
            database: DatabaseRule::Required,
            requires_service_name: false,
            default_mode: DbTlsMode::Prefer,
        }),
        "mssql" => Some(DriverDefaults {
            port: 1433,
            user: Some("sa"),
            database: DatabaseRule::Default("master"),
            requires_service_name: false,
            default_mode: DbTlsMode::Require,
        }),
        "oracle" => Some(DriverDefaults {
            port: 1521,
            user: None,
            database: DatabaseRule::NotUsed,
            requires_service_name: true,
            default_mode: DbTlsMode::Disable,
        }),
        _ => None,
    }
}

pub(crate) fn is_network_driver(driver: &str) -> bool {
    defaults_for(driver).is_some()
}

const NONE_AT_ALL: &str = "sends everything, including the login, without transport encryption";
const OPPORTUNISTIC: &str = "encrypts only when the server offers it, and never verifies the server";
const UNVERIFIED: &str = "encrypts but does not verify the server certificate";
const NO_HOSTNAME: &str = "does not verify the server host name";

pub(crate) struct TransportRow {
    pub driver: &'static str,
    /// `None` is the row for an absent `tls` object.
    pub mode: Option<DbTlsMode>,
    pub weakness: Option<&'static str>,
}

const fn row(driver: &'static str, mode: Option<DbTlsMode>, weakness: Option<&'static str>) -> TransportRow {
    TransportRow { driver, mode, weakness }
}

/// The one place "weak" is decided, so a driver default can't drift silently. Postgres' absent row is the
/// no-environment default; `PGSSLMODE` is judged separately (`pg_env_weakness`).
pub(crate) const TRANSPORT_TABLE: &[TransportRow] = &[
    row("postgres", None, Some(OPPORTUNISTIC)),
    row("postgres", Some(DbTlsMode::Disable), Some(NONE_AT_ALL)),
    row("postgres", Some(DbTlsMode::Prefer), Some(OPPORTUNISTIC)),
    row("postgres", Some(DbTlsMode::Require), Some(UNVERIFIED)),
    row("postgres", Some(DbTlsMode::VerifyFull), None),
    row("mysql", None, Some(OPPORTUNISTIC)),
    row("mysql", Some(DbTlsMode::Disable), Some(NONE_AT_ALL)),
    row("mysql", Some(DbTlsMode::Prefer), Some(OPPORTUNISTIC)),
    row("mysql", Some(DbTlsMode::Require), Some(UNVERIFIED)),
    row("mysql", Some(DbTlsMode::VerifyFull), None),
    row("mssql", None, Some(UNVERIFIED)),
    row("mssql", Some(DbTlsMode::Disable), Some(NONE_AT_ALL)),
    row("mssql", Some(DbTlsMode::Prefer), Some(UNVERIFIED)),
    row("mssql", Some(DbTlsMode::Require), Some(UNVERIFIED)),
    row("mssql", Some(DbTlsMode::VerifyFull), None),
    row("oracle", None, Some(NONE_AT_ALL)),
    row("oracle", Some(DbTlsMode::Disable), Some(NONE_AT_ALL)),
    row("oracle", Some(DbTlsMode::Prefer), Some(UNVERIFIED)),
    row("oracle", Some(DbTlsMode::Require), Some(UNVERIFIED)),
    row("oracle", Some(DbTlsMode::VerifyFull), None),
];

/// `mode` is `None` for an absent `tls` object.
pub(crate) fn weakness(driver: &str, mode: Option<DbTlsMode>) -> Option<&'static str> {
    TRANSPORT_TABLE
        .iter()
        .find(|row| row.driver == driver && row.mode == mode)
        .and_then(|row| row.weakness)
}

pub(crate) fn is_weak(driver: &str, mode: Option<DbTlsMode>) -> bool {
    weakness(driver, mode).is_some()
}

fn pg_env_weakness(mode: &str) -> Option<&'static str> {
    match mode {
        "disable" => Some(NONE_AT_ALL),
        "allow" | "prefer" => Some(OPPORTUNISTIC),
        "require" => Some(UNVERIFIED),
        "verify-ca" => Some(NO_HOSTNAME),
        _ => None,
    }
}

/// `localhost` (ASCII case-insensitive, optional trailing dot) or an IP literal that is a loopback address.
/// Never resolves a name.
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let bare = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(host);
    let name = bare.strip_suffix('.').unwrap_or(bare);
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

const REDACTED: &str = "[redacted]";
const MIN_REDACTED_SECRET_BYTES: usize = 4;

/// Replaces the literal secret in `text`. Only secrets of at least 4 bytes are replaced (a shorter one would mangle
/// ordinary words), and only the literal form: an encoded or transformed copy isn't caught.
pub(crate) fn redact_secret(text: &str, secret: &str) -> String {
    if secret.len() < MIN_REDACTED_SECRET_BYTES {
        return text.to_string();
    }
    text.replace(secret, REDACTED)
}

/// Every driver error becomes a `SqlError` through one of these, so a library that echoes the password into its
/// error text can't carry it to a client, a log or a report.
#[derive(Clone, Default)]
pub(crate) struct Redactor {
    secret: Option<String>,
}

impl Redactor {
    pub(crate) fn new(secret: &str) -> Self {
        Self {
            secret: (secret.len() >= MIN_REDACTED_SECRET_BYTES).then(|| secret.to_string()),
        }
    }

    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::default()
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        match &self.secret {
            Some(secret) => redact_secret(text, secret),
            None => text.to_string(),
        }
    }

    pub(crate) fn text(&self, error: &dyn fmt::Display) -> String {
        self.redact(&error.to_string())
    }
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Redactor")
    }
}

/// `passwordEnv`: no key means an empty password (`explicit` false); a set variable is used as-is, empty included.
/// An unset or non-Unicode variable is an error, and the value is never part of any message.
pub(crate) fn resolve_password(conn: &ConnectionConfig, lookup: EnvLookup) -> Result<(String, bool), String> {
    let Some(raw) = conn.settings.get("passwordEnv") else {
        return Ok((String::new(), false));
    };
    let var = match raw.as_str() {
        Some(var) if !var.is_empty() => var,
        _ => return Err("'passwordEnv' must be a non-empty string naming an environment variable".to_string()),
    };
    match lookup(var) {
        Ok(value) => Ok((value, true)),
        Err(VarError::NotPresent) => Err(format!("environment variable '{var}' (passwordEnv) is not set")),
        Err(VarError::NotUnicode(_)) => Err(format!("environment variable '{var}' (passwordEnv) is not valid Unicode")),
    }
}

fn string_field(conn: &ConnectionConfig, key: &str) -> Result<Option<String>, String> {
    match conn.settings.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(format!("'{key}' must be a non-empty string")),
    }
}

fn port_field(conn: &ConnectionConfig, default: u16) -> Result<u16, String> {
    match conn.settings.get("port") {
        None => Ok(default),
        Some(value) => match value.as_u64() {
            Some(n) if (1..=65535).contains(&n) => Ok(n as u16),
            _ => Err("'port' must be an integer from 1 to 65535".to_string()),
        },
    }
}

fn normalise_host(host: &str) -> Result<String, String> {
    if let Some(inner) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return match inner.parse::<Ipv6Addr>() {
            Ok(_) => Ok(inner.to_string()),
            Err(_) => Err("'host' has square brackets but is not an IPv6 address".to_string()),
        };
    }
    if host.contains(':') {
        return match host.parse::<Ipv6Addr>() {
            Ok(_) => Ok(host.to_string()),
            Err(_) => Err("'host' must be a host name or an IP address without a port — put the port in 'port'".to_string()),
        };
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#' | '%' | '[' | ']'))
    {
        return Err("'host' must be a DNS name or an IP address (no whitespace, '/', '@' or other URL syntax)".to_string());
    }
    Ok(host.to_string())
}

fn looks_absolute(raw: &str) -> bool {
    Path::new(raw).is_absolute() || raw.starts_with("\\\\") || raw.starts_with("//")
}

/// Relative paths resolve against `base` (the `api/` folder, like `tls.manual.certPath`); absolute and UNC-style
/// paths are used as given. Never canonicalised, so no `\\?\` form ever reaches a library.
pub(crate) fn resolve_ca_path(raw: &str, base: &Path) -> PathBuf {
    if looks_absolute(raw) { PathBuf::from(raw) } else { base.join(raw) }
}

/// Reads a CA bundle: a regular file (checked before opening so a FIFO can't block startup and again on the open
/// handle), at most 1 MiB (refused, never truncated), with at least one PEM certificate. Messages name the path as
/// written, not the resolved one.
pub(crate) fn read_ca_file(path: &Path, as_written: &str) -> Result<Vec<u8>, String> {
    let describe = |what: &str| format!("tls.caPath '{as_written}': {what}");
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(describe("is not a regular file")),
        Err(e) => return Err(describe(&format!("cannot be read ({e})"))),
    }
    let file = std::fs::File::open(path).map_err(|e| describe(&format!("cannot be opened ({e})")))?;
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(describe("is not a regular file")),
        Err(e) => return Err(describe(&format!("cannot be read ({e})"))),
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| describe(&format!("cannot be read ({e})")))?;
    if bytes.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(describe("is larger than 1 MiB"));
    }
    let mut certificates = 0usize;
    for item in CertificateDer::pem_slice_iter(&bytes) {
        match item {
            Ok(_) => certificates += 1,
            Err(e) => return Err(describe(&format!("is not valid PEM ({e})"))),
        }
    }
    if certificates == 0 {
        return Err(describe("contains no PEM certificate"));
    }
    Ok(bytes)
}

const ORACLE_CANNOT_ENCRYPT_WITHOUT_VERIFYING: &str = "the oracle driver in this build cannot encrypt without verifying the server certificate; \
     use tls.mode verify-full with caPath, a TLS-terminating proxy such as stunnel, or tls.mode disable to accept plaintext";

/// The strict `tls` object. `raw` is `None` for an absent key; scope decides whether `caPath` is read.
pub(crate) fn parse_tls(driver: &str, raw: Option<&Value>, base: &Path, scope: CheckScope) -> Result<DbTls, String> {
    let default_mode = defaults_for(driver).map(|d| d.default_mode).unwrap_or(DbTlsMode::Prefer);
    let Some(raw) = raw else {
        return Ok(DbTls {
            mode: default_mode,
            explicit: false,
            ca_pem: None,
            ca_path_as_written: None,
            ca_path_resolved: None,
        });
    };
    let Some(object) = raw.as_object() else {
        return Err("'tls' must be an object such as {\"mode\": \"verify-full\", \"caPath\": \"certs/ca.pem\"}".to_string());
    };
    if let Some(unknown) = object.keys().find(|key| !matches!(key.as_str(), "mode" | "caPath")) {
        return Err(format!("'tls' has an unknown key '{unknown}' (allowed keys: mode, caPath)"));
    }
    let mode_text = match object.get("mode") {
        None => return Err("'tls.mode' is required (one of: disable, prefer, require, verify-full)".to_string()),
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("'tls.mode' must be a string (one of: disable, prefer, require, verify-full)".to_string()),
    };
    let mode = match DbTlsMode::parse(mode_text) {
        Some(mode) => mode,
        None if mode_text == "verify-ca" => {
            return Err(
                "tls.mode 'verify-ca' is not supported: it would trust any publicly issued certificate for any host name; \
                 use 'verify-full' and put the database host in the certificate's subject alternative names"
                    .to_string(),
            );
        }
        None => {
            return Err(format!(
                "tls.mode '{mode_text}' is not valid (expected one of: disable, prefer, require, verify-full)"
            ));
        }
    };
    if driver == "oracle" && matches!(mode, DbTlsMode::Prefer | DbTlsMode::Require) {
        return Err(format!("tls.mode '{}' is not supported: {ORACLE_CANNOT_ENCRYPT_WITHOUT_VERIFYING}", mode.as_str()));
    }
    let ca_written = match object.get("caPath") {
        None => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => return Err("'tls.caPath' must be a non-empty string".to_string()),
    };
    if ca_written.is_some() && mode != DbTlsMode::VerifyFull {
        return Err("tls.caPath has no effect unless tls.mode is verify-full".to_string());
    }
    let ca_path_resolved = ca_written.as_deref().map(|written| resolve_ca_path(written, base));
    let ca_pem = match (&ca_written, &ca_path_resolved, scope) {
        (Some(written), Some(resolved), CheckScope::Full) => Some(read_ca_file(resolved, written)?),
        _ => None,
    };
    Ok(DbTls {
        mode,
        explicit: true,
        ca_pem,
        ca_path_as_written: ca_written,
        ca_path_resolved,
    })
}

pub(crate) fn tls_label(driver: &str, tls: &DbTls, pg_env: Option<&PgEnvView>) -> String {
    if tls.explicit {
        return tls.mode.as_str().to_string();
    }
    if driver == "postgres" {
        return match pg_env.and_then(|view| view.ssl_mode) {
            Some(mode) => format!("{mode} (from PGSSLMODE)"),
            None => "prefer (default; overridable by PGSSLMODE)".to_string(),
        };
    }
    tls.mode.as_str().to_string()
}

const V0_2_0_NOTICE: &str = "the default for an absent tls object becomes verify-full in v0.2.0; set tls.mode explicitly to keep today's behaviour";

/// One warning per weak, non-loopback connection (a `PGSSLMODE` one for a Postgres connection whose mode comes from
/// the environment). Names the connection, driver and mode; never the host, user, path or any value.
pub(crate) fn weakness_messages(name: &str, driver: &str, tls: &DbTls, pg_env: Option<&PgEnvView>, host: &str) -> Vec<String> {
    if is_loopback_host(host) {
        return Vec::new();
    }
    if driver == "postgres"
        && !tls.explicit
        && let Some(mode) = pg_env.and_then(|view| view.ssl_mode)
    {
        return pg_env_weakness(mode)
            .map(|why| {
                vec![format!(
                    "connection '{name}' (postgres): PGSSLMODE in the environment selects '{mode}', which {why}; {V0_2_0_NOTICE}"
                )]
            })
            .unwrap_or_default();
    }
    let mode = tls.explicit.then_some(tls.mode);
    if !is_weak(driver, mode) {
        return Vec::new();
    }
    match weakness(driver, mode) {
        Some(why) => {
            let label = tls_label(driver, tls, pg_env);
            let advice = if tls.explicit {
                "set tls.mode to verify-full (with caPath for a private CA) to authenticate the server"
            } else {
                "set tls.mode explicitly"
            };
            vec![format!("connection '{name}' ({driver}): tls {label} {why}; {advice}. Note: {V0_2_0_NOTICE}")]
        }
        None => Vec::new(),
    }
}

pub(crate) struct Resolved {
    pub settings: NetworkSettings,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

/// Validates one network connection. Every problem found is returned (already prefixed with the connection name).
pub(crate) fn resolve_network_settings(name: &str, conn: &ConnectionConfig, base: &Path, scope: CheckScope, lookup: EnvLookup) -> Result<Resolved, Vec<String>> {
    let driver = conn.driver.as_str();
    let Some(defaults) = defaults_for(driver) else {
        return Err(vec![format!("connection '{name}': '{driver}' is not a network driver")]);
    };
    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut problem = |message: String| problems.push(format!("connection '{name}': {message}"));

    let host = match string_field(conn, "host") {
        Ok(Some(raw)) => normalise_host(&raw).unwrap_or_else(|m| {
            problem(m);
            String::new()
        }),
        Ok(None) => "localhost".to_string(),
        Err(m) => {
            problem(m);
            String::new()
        }
    };
    let port = port_field(conn, defaults.port).unwrap_or_else(|m| {
        problem(m);
        defaults.port
    });
    let user = match string_field(conn, "user") {
        Ok(Some(user)) => user,
        Ok(None) => match defaults.user {
            Some(user) => user.to_string(),
            None => {
                problem("missing required 'user' setting (no default is safe to assume)".to_string());
                String::new()
            }
        },
        Err(m) => {
            problem(m);
            String::new()
        }
    };
    let database = match (defaults.database, string_field(conn, "database")) {
        (DatabaseRule::NotUsed, _) => None,
        (_, Err(m)) => {
            problem(m);
            None
        }
        (_, Ok(Some(db))) => Some(db),
        (DatabaseRule::Default(db), Ok(None)) => Some(db.to_string()),
        (DatabaseRule::Required, Ok(None)) => {
            problem("missing 'database' in connection settings".to_string());
            None
        }
    };
    let service_name = if defaults.requires_service_name {
        match string_field(conn, "serviceName") {
            Ok(Some(service)) => Some(service),
            Ok(None) => {
                problem("missing required 'serviceName' setting (no default is safe to assume)".to_string());
                None
            }
            Err(m) => {
                problem(m);
                None
            }
        }
    } else {
        None
    };

    let (password, password_explicit) = if scope == CheckScope::EnvIndependent {
        match conn.settings.get("passwordEnv") {
            None => (String::new(), false),
            Some(Value::String(s)) if !s.is_empty() => (String::new(), true),
            Some(_) => {
                problem("'passwordEnv' must be a non-empty string naming an environment variable".to_string());
                (String::new(), false)
            }
        }
    } else {
        resolve_password(conn, lookup).unwrap_or_else(|m| {
            problem(m);
            (String::new(), false)
        })
    };
    if conn.settings.contains_key("password") {
        warnings.push(format!(
            "connection '{name}' ({driver}): a literal 'password' key is ignored (only passwordEnv is read) and a secret should not sit in connections.json"
        ));
    }

    let tls = parse_tls(driver, conn.settings.get("tls"), base, scope).unwrap_or_else(|m| {
        problem(m);
        DbTls {
            mode: defaults.default_mode,
            explicit: false,
            ca_pem: None,
            ca_path_as_written: None,
            ca_path_resolved: None,
        }
    });
    if scope == CheckScope::NoIo && tls.ca_path_as_written.is_some() {
        notes.push(format!("connection '{name}': caPath not checked (connection checks are off)"));
    }

    let mut pg_env = None;
    if driver == "postgres" && scope != CheckScope::EnvIndependent {
        let view = pg_env_view(lookup);
        if view.host_addr {
            problem("PGHOSTADDR is set in the environment and would connect to that address instead of the configured host; unset it".to_string());
        }
        if tls.explicit {
            if view.ssl_mode.is_some() || view.ssl_mode_invalid {
                notes.push(format!("connection '{name}': PGSSLMODE is set but ignored because the connection has a tls block"));
            }
            if view.root_cert {
                if tls.ca_path_as_written.is_some() {
                    notes.push(format!("connection '{name}': PGSSLROOTCERT is set but replaced by tls.caPath"));
                } else {
                    problem("PGSSLROOTCERT is set in the environment and would silently add a trusted CA to this connection's tls block; unset it or declare the CA with tls.caPath".to_string());
                }
            }
            if view.client_cert {
                problem("PGSSLCERT is set in the environment and would present a client certificate that the tls block cannot override; unset it".to_string());
            }
            if view.client_key {
                problem("PGSSLKEY is set in the environment and would present a client key that the tls block cannot override; unset it".to_string());
            }
        } else {
            if view.ssl_mode_invalid {
                problem("PGSSLMODE in the environment is not a valid sslmode (sqlx would silently use prefer)".to_string());
            }
            if view.root_cert {
                notes.push(format!("connection '{name}': PGSSLROOTCERT is set: adds trusted CA(s) at connect time"));
            }
            if view.client_cert || view.client_key {
                notes.push(format!("connection '{name}': PGSSLCERT/PGSSLKEY is set: a client certificate is presented"));
            }
        }
        if view.options {
            notes.push(format!("connection '{name}': PGOPTIONS is set in the environment and is passed to the server"));
        }
        if view.password && !password_explicit {
            notes.push(format!("connection '{name}': password: from PGPASSWORD (environment)"));
        }
        pg_env = Some(view);
    }

    if problems.is_empty() {
        warnings.extend(weakness_messages(name, driver, &tls, pg_env.as_ref(), &host));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(Resolved {
        settings: NetworkSettings {
            host,
            port,
            user,
            password,
            password_explicit,
            database,
            service_name,
            tls,
            pg_env,
        },
        warnings,
        notes,
    })
}

#[derive(Debug, Default)]
pub(crate) struct PreparedConnections {
    pub settings: HashMap<String, NetworkSettings>,
    pub warnings: Vec<String>,
    /// `(connection name, note)`.
    pub notes: Vec<(String, String)>,
}

/// Validates every connection's settings before anything connects. Reports every bad connection, not just the
/// first. Unknown and uncompiled drivers are skipped here (they fail at connect with their own message).
pub(crate) fn prepare_connections_with(
    connections: &HashMap<String, ConnectionConfig>,
    base: &Path,
    scope: CheckScope,
    lookup: EnvLookup,
) -> Result<PreparedConnections, Vec<(String, SqlError)>> {
    let (prepared, failures) = prepare_connections_partial(connections, base, scope, lookup);
    if failures.is_empty() { Ok(prepared) } else { Err(failures) }
}

/// Everything that prepared cleanly plus every failure, for `frogs validate`, which still probes the good ones.
pub(crate) fn prepare_connections_partial(
    connections: &HashMap<String, ConnectionConfig>,
    base: &Path,
    scope: CheckScope,
    lookup: EnvLookup,
) -> (PreparedConnections, Vec<(String, SqlError)>) {
    let mut prepared = PreparedConnections::default();
    let mut failures: Vec<(String, SqlError)> = Vec::new();
    let mut names: Vec<&String> = connections.keys().collect();
    names.sort();
    for name in names {
        let conn = &connections[name];
        if conn.driver == "sqlite" {
            if conn.settings.contains_key("tls") {
                prepared
                    .warnings
                    .push(format!("connection '{name}' (sqlite): 'tls' has no effect on a sqlite connection"));
            }
            continue;
        }
        if !is_network_driver(&conn.driver) {
            continue;
        }
        match resolve_network_settings(name, conn, base, scope, lookup) {
            Ok(resolved) => {
                prepared.warnings.extend(resolved.warnings);
                prepared.notes.extend(resolved.notes.into_iter().map(|note| (name.clone(), note)));
                prepared.settings.insert(name.clone(), resolved.settings);
            }
            Err(messages) => failures.extend(messages.into_iter().map(|message| (name.clone(), SqlError::Misconfigured(message)))),
        }
    }
    (prepared, failures)
}

pub(crate) fn prepare_connections(
    connections: &HashMap<String, ConnectionConfig>,
    base: &Path,
    scope: CheckScope,
) -> Result<PreparedConnections, Vec<(String, SqlError)>> {
    prepare_connections_with(connections, base, scope, &process_env)
}

/// Prints one `error:` line per problem and turns the set into the `InvalidInput` refusal every startup path uses.
pub(crate) fn refusal_error(failures: &[(String, SqlError)]) -> std::io::Error {
    for (_, failure) in failures {
        match failure {
            SqlError::Misconfigured(message) => eprintln!("error: {message}"),
            other => eprintln!("error: {other}"),
        }
    }
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "{} problem(s) in the connection settings in connections.json — refusing to start; run frogs validate",
            failures.len()
        ),
    )
}

/// The `validate` view of one resolved connection: info lines, then notes.
pub(crate) fn validate_lines(name: &str, driver: &str, settings: &NetworkSettings) -> (Vec<String>, Vec<String>) {
    let mut infos = Vec::new();
    let mut notes = Vec::new();
    let mut head = format!("connection '{name}' ({driver}): tls {}", tls_label(driver, &settings.tls, settings.pg_env.as_ref()));
    if let Some(written) = &settings.tls.ca_path_as_written {
        head.push_str(&format!(", caPath {written}"));
    }
    if is_loopback_host(&settings.host) {
        head.push_str(", loopback");
    }
    infos.push(head);
    if settings.tls.ca_path_as_written.is_some() {
        infos.push(match driver {
            "oracle" => format!("connection '{name}': caPath replaces the trust roots (only this CA is trusted)"),
            "mssql" => format!("connection '{name}': caPath adds a trusted CA; it does not restrict trust (the operating system's trust store stays trusted)"),
            _ => format!("connection '{name}': caPath adds a trusted CA; it does not restrict trust (the bundled public roots stay trusted)"),
        });
    }
    if driver == "mssql" && settings.tls.explicit && settings.tls.mode == DbTlsMode::VerifyFull {
        notes.push(format!(
            "connection '{name}': mssql verify-full is verified in CI: negative only (a self-signed server is rejected); there is no automated positive verify-full test"
        ));
    }
    (infos, notes)
}

/// The mode a connection reports to `project_describe`, with no I/O. `None` for a driver without a transport mode.
pub(crate) fn describe_tls_mode(conn: &ConnectionConfig, lookup: EnvLookup) -> Option<String> {
    if !is_network_driver(&conn.driver) {
        return None;
    }
    match parse_tls(&conn.driver, conn.settings.get("tls"), Path::new(""), CheckScope::NoIo) {
        Err(_) => Some("invalid".to_string()),
        Ok(tls) => {
            if conn.driver == "postgres" && !tls.explicit {
                let view = pg_env_view(lookup);
                if view.ssl_mode_invalid {
                    return Some("invalid".to_string());
                }
                return Some(tls_label("postgres", &tls, Some(&view)));
            }
            Some(tls_label(&conn.driver, &tls, None))
        }
    }
}

/// Test seam for the live driver tests: settings for one connection with an injected environment.
#[cfg(test)]
pub(crate) fn network_settings_for_test(conn: &ConnectionConfig, lookup: EnvLookup) -> NetworkSettings {
    resolve_network_settings("test", conn, Path::new(""), CheckScope::Full, lookup)
        .unwrap_or_else(|problems| panic!("test connection settings are invalid: {problems:?}"))
        .settings
}

#[cfg(test)]
mod tests;
