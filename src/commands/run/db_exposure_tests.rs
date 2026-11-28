//! What a client can learn from a failing database driver: with the default registry (`core.json` from
//! `frogs generate`, `exposeDetail: false` on `datasource.sql.connection_failed`) and `debugMode: false`, neither an HTTP
//! response nor an MCP `tools/call` result carries the password, user or host the driver text named. A companion test
//! documents the stated limit: `debugMode: true` shows the (already password-redacted) driver text, host and user
//! included. The fake driver applies the same `Redactor` every real driver does.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::*;
use crate::sql::settings::Redactor;
use crate::sql::{SqlError, SqlRow, SqlValue};

const SENTINEL: &str = "Sentinel-Pw-5c1e9b-xyz";
const USER: &str = "frogs_u";
const HOST: &str = "db.x";

/// Fails the way a real network driver does: text naming the host and user, and the password, run through the driver's
/// own `Redactor`.
#[derive(Debug)]
struct FailingDriver {
    redactor: Redactor,
}

impl FailingDriver {
    fn boxed() -> Box<dyn SqlDriver> {
        Box::new(FailingDriver {
            redactor: Redactor::new(SENTINEL),
        })
    }
}

#[async_trait]
impl SqlDriver for FailingDriver {
    async fn query(&self, _script: &str, _params: &HashMap<String, SqlValue>) -> Result<Vec<SqlRow>, SqlError> {
        let raw = format!("error connecting to {HOST}:5432 as user {USER} (password {SENTINEL})");
        Err(SqlError::ConnectionFailed(self.redactor.redact(&raw)))
    }
}

/// The registry exactly as `frogs generate` writes it for the codes this test touches.
const DEFAULT_CORE: &str = r#"{
    "datasource.sql.connection_failed": { "httpStatus": 500, "exposeDetail": false },
    "unexpected.error": { "httpStatus": 500, "exposeDetail": false }
}"#;

const SPEC: &str = "openapi: 3.2.0
info: { title: t, version: '1' }
paths:
  /cars/{vin}:
    get:
      operationId: getCar
      parameters:
        - { name: vin, in: path, required: true, schema: { type: string } }
      responses: { '200': { description: ok } }
";

fn project(server_json: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-run-dbexposure-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let api = root.join("api");
    for dir in ["config/errors", "security", "datasources/sql/db", "datasources/endpoints/cars/{vin}"] {
        std::fs::create_dir_all(api.join(dir)).unwrap();
    }
    std::fs::write(root.join("openapi.yaml"), SPEC).unwrap();
    std::fs::write(api.join("config/server.json"), server_json).unwrap();
    std::fs::write(api.join("config/errors/core.json"), DEFAULT_CORE).unwrap();
    std::fs::write(api.join("config/connections.json"), "{}").unwrap();
    std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
    std::fs::write(api.join("datasources/sql/db/car.sql"), "SELECT 1 AS one;").unwrap();
    std::fs::write(
        api.join("datasources/endpoints/cars/{vin}/endpoint.get.json"),
        r#"{ "operationId": "getCar", "mcp": { "expose": true },
             "sources": { "car": { "type": "sql", "connection": "db", "script": "car.sql", "cardinality": "one" } },
             "response": { "one": "sources.car.one" } }"#,
    )
    .unwrap();
    root
}

fn server_json(debug_mode: bool) -> String {
    format!(
        r#"{{ "debugMode": {debug_mode}, "features": {{ "mcp": true, "requestValidation": false, "metrics": false, "readyzCheck": false,
            "requestCorrelation": false, "rateLimiting": false, "cors": false }} }}"#
    )
}

async fn serve(root: &std::path::Path) -> std::net::SocketAddr {
    let config = Config::load(&root.join("api")).unwrap();
    let mut drivers: HashMap<String, Box<dyn SqlDriver>> = HashMap::new();
    drivers.insert("db".to_string(), FailingDriver::boxed());
    let document = crate::openapi::load(&root.join("openapi.yaml"), crate::openapi::LoadOptions { case_sensitive_methods: false }).unwrap();
    let (router, server_config) = assemble_api_router(root, config, Arc::new(drivers), None, Some(Arc::new(document)), Arc::new(tree_of(root)))
        .await
        .expect("the project assembles");
    crate::server::spawn_served(router, server_config.case_sensitive_methods()).await
}

async fn http_failure_body(addr: std::net::SocketAddr) -> (u16, String) {
    let response = reqwest::Client::new()
        .get(format!("http://{addr}/cars/M-1"))
        .header("Host", "localhost")
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.text().await.unwrap())
}

async fn mcp_call_result(addr: std::net::SocketAddr) -> (u16, String) {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "getCar", "arguments": { "vin": "M-1" } } }).to_string();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status_line, _headers, raw, _) = crate::server::raw_request(addr, request.as_bytes()).await;
    let status = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    // Tolerant of any chunk framing the loopback path may leave around the JSON object.
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (open, close) = (text.find('{').expect("a JSON body"), text.rfind('}').unwrap());
    (status, text[open..=close].to_string())
}

fn assert_nothing_identifying(label: &str, text: &str) {
    for secret in [SENTINEL, USER, HOST] {
        assert!(!text.contains(secret), "{label} leaked {secret:?}: {text}");
    }
}

#[tokio::test]
async fn the_default_registry_keeps_driver_text_out_of_the_http_response() {
    let root = project(&server_json(false));
    let addr = serve(&root).await;
    let (status, body) = http_failure_body(addr).await;
    assert_eq!(status, 500, "{body}");
    assert!(body.contains("datasource.sql.connection_failed"), "the stable error code is still reported: {body}");
    assert_nothing_identifying("the HTTP body", &body);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn the_default_registry_keeps_driver_text_out_of_an_mcp_tools_call_result() {
    let root = project(&server_json(false));
    let addr = serve(&root).await;
    let (status, body) = mcp_call_result(addr).await;
    assert_eq!(status, 200, "{body}");
    let value: Value = serde_json::from_str(&body).unwrap_or_else(|e| panic!("{e}: {body}"));
    assert_eq!(value["result"]["isError"], true, "a failing source is a tool error: {body}");
    assert!(body.contains("datasource.sql.connection_failed"), "{body}");
    assert_nothing_identifying("the MCP result", &body);
    let _ = std::fs::remove_dir_all(&root);
}

/// The documented limit: `debugMode: true` (or an `exposeDetail: true` override) shows driver text. The password is
/// still gone because every driver redacts it before the text becomes a `SqlError`; the host and user are not, which
/// is exactly why `exposeDetail: false` is the control.
#[tokio::test]
async fn debug_mode_shows_the_driver_text_but_only_the_redacted_form_of_the_password() {
    let root = project(&server_json(true));
    let addr = serve(&root).await;
    let (status, body) = http_failure_body(addr).await;
    assert_eq!(status, 500, "{body}");
    assert!(body.contains(HOST), "debugMode exposes the driver text, host included: {body}");
    assert!(body.contains("[redacted]"), "{body}");
    assert!(!body.contains(SENTINEL), "the password never reaches a client, even in debugMode: {body}");

    let (_, mcp) = mcp_call_result(addr).await;
    assert!(!mcp.contains(SENTINEL), "{mcp}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn an_exposedetail_true_override_in_the_registry_shows_driver_text_but_never_the_password() {
    let root = project(&server_json(false));
    std::fs::write(
        root.join("api/config/errors/core.json"),
        r#"{ "datasource.sql.connection_failed": { "httpStatus": 500, "exposeDetail": true }, "unexpected.error": { "httpStatus": 500, "exposeDetail": false } }"#,
    )
    .unwrap();
    let addr = serve(&root).await;
    let (_, body) = http_failure_body(addr).await;
    assert!(body.contains(HOST), "{body}");
    assert!(!body.contains(SENTINEL), "{body}");
    let _ = std::fs::remove_dir_all(&root);
}
