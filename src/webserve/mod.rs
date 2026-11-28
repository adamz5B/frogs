mod deny;
mod serve;

#[cfg(test)]
mod deny_tests;

#[cfg(test)]
mod db_tls_deny_tests;

use std::path::Path;

use serde::{Deserialize, Serialize};

pub(crate) use deny::{ProtectedPaths, lexically_denied, page_problems, site_identity_warnings};
pub(crate) use serve::{WEB_ROUTES, router};

use crate::config::TlsConfig;

fn default_port() -> u16 {
    8080
}

/// `<project root>/webserve.json` — a static-content project's own config,
/// created once by `frogs generate --role web` and never overwritten
/// afterward (same permanence rule as `connections.json` or a hand-edited
/// endpoint stub). Its presence at the project root is what `frogs run`
/// uses to decide a project serves static content — see `commands::run`.
/// A project can also have an API role alongside it (see
/// `commands::generate`'s `--role` handling).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebServeConfig {
    #[serde(rename = "startPage")]
    pub start_page: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// The interface to listen on, same meaning as `config/server.json`'s `host`. Only used by a
    /// standalone web-only `frogs run`; with both roles `config/server.json` decides. Never read
    /// directly: go through `listen_ip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// A file, relative to the project root, to serve instead of a plain
    /// built-in 404 when a request doesn't resolve to a real file. `None`
    /// (the field omitted) falls back to that generic 404 — see
    /// `webserve::serve::not_found_response`.
    #[serde(rename = "notFoundPage", default, skip_serializing_if = "Option::is_none")]
    pub not_found_page: Option<String>,
    /// Only meaningful for a standalone web-only `frogs run` — a project
    /// serving both roles gets its TLS settings from `config/server.json`
    /// instead (see `commands::run::run_both`), same authority split its
    /// `port` field already has. `certPath`/`keyPath` resolve relative to
    /// the project root here (there's no `api/` subfolder in a web-only
    /// project to nest them under).
    #[serde(default)]
    pub tls: TlsConfig,
    /// Root-relative paths under `.well-known/` that are served despite the
    /// rule that denies every dot-prefixed path, e.g. `.well-known/acme-challenge`
    /// (ACME http-01) or `.well-known/security.txt`. Only `.well-known` entries
    /// are accepted (anything else is reported and ignored), and an entry exempts
    /// just its own segments: its children must still pass every other rule.
    #[serde(rename = "allowDotPaths", default, skip_serializing_if = "Vec::is_empty")]
    pub allow_dot_paths: Vec<String>,
}

impl WebServeConfig {
    /// The address to bind: `host` parsed, or `0.0.0.0` when it is missing.
    pub fn listen_ip(&self) -> Result<std::net::IpAddr, String> {
        match &self.host {
            Some(host) => crate::config::parse_listen_host(host, "webserve.json: \"host\""),
            None => Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        }
    }
}

#[derive(Debug)]
pub enum WebServeLoadError {
    Io(std::io::Error),
    Parse(serde_json::Error),
}

impl std::fmt::Display for WebServeLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebServeLoadError::Io(e) => write!(f, "failed to read webserve.json: {e}"),
            WebServeLoadError::Parse(e) => write!(f, "failed to parse webserve.json: {e}"),
        }
    }
}

impl std::error::Error for WebServeLoadError {}

pub fn load(path: &Path) -> Result<WebServeConfig, WebServeLoadError> {
    let contents = std::fs::read_to_string(path).map_err(WebServeLoadError::Io)?;
    serde_json::from_str(&contents).map_err(WebServeLoadError::Parse)
}

/// `frogs generate --role web`'s writer — called only when `webserve.json`
/// doesn't already exist (see `commands::generate`), so this never
/// overwrites a hand-edited config.
#[cfg(test)]
pub fn save_to(path: &Path, config: &WebServeConfig) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(config).expect("WebServeConfig always serializes");
    std::fs::write(path, json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_minimal_config_with_defaults() {
        let json = r#"{ "startPage": "index.html" }"#;
        let config: WebServeConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.start_page, "index.html");
        assert_eq!(config.port, 8080);
        assert_eq!(config.not_found_page, None);
    }

    #[test]
    fn parses_a_full_config() {
        let json = r#"{ "startPage": "index.html", "port": 9090, "notFoundPage": "404.html" }"#;
        let config: WebServeConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.port, 9090);
        assert_eq!(config.not_found_page, Some("404.html".to_string()));
    }

    #[test]
    fn a_missing_not_found_page_is_omitted_from_the_written_file() {
        let config = WebServeConfig {
            allow_dot_paths: Vec::new(),
            start_page: "index.html".to_string(),
            port: 8080,
            host: None,
            not_found_page: None,
            tls: Default::default(),
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(!json.contains("notFoundPage"));
    }

    #[test]
    fn round_trips_through_save_to() {
        let config = WebServeConfig {
            allow_dot_paths: Vec::new(),
            start_page: "index.html".to_string(),
            port: 8081,
            host: None,
            not_found_page: Some("404.html".to_string()),
            tls: TlsConfig::default(),
        };
        let dir = std::env::temp_dir().join(format!(
            "frogs-webserve-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("webserve.json");

        save_to(&path, &config).unwrap();
        let reloaded = load(&path).expect("freshly written file should parse cleanly");
        assert_eq!(reloaded, config);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_json_is_a_clear_parse_error() {
        let dir = std::env::temp_dir().join(format!(
            "frogs-webserve-test-malformed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("webserve.json");
        std::fs::write(&path, "{ not valid json").unwrap();

        let err = load(&path).expect_err("malformed JSON must fail to load");
        assert!(matches!(err, WebServeLoadError::Parse(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_file_is_a_clear_io_error() {
        let path = std::env::temp_dir().join("frogs-webserve-definitely-does-not-exist.json");
        let err = load(&path).expect_err("a missing file must fail to load");
        assert!(matches!(err, WebServeLoadError::Io(_)));
    }
}
