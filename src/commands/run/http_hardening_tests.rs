//! HTTP-source hardening end to end through a router built by `assemble_api_router`: the runtime-default
//! `datasource.http.response_too_large` registry entry, a project entry winning over it, and what a caller
//! sees for an oversized or redirecting upstream.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn tempdir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "frogs-run-http-hardening-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const SERVER_1KIB: &str = r#"{ "features": { "requestValidation": false, "metrics": false, "readyzCheck": false }, "httpResponseMaxBytes": 1024 }"#;
const CORE_ERRORS: &str = r#"{ "datasource.http.upstream_error": { "httpStatus": 502, "exposeDetail": false } }"#;

struct Fx {
    root: PathBuf,
}

impl Fx {
    /// A project whose only endpoint, `GET /things`, has one HTTP source pointing at `upstream_url`.
    fn new(server_json: &str, upstream_url: &str, endpoint_debug_mode: bool) -> Fx {
        let root = tempdir();
        let api = root.join("api");
        for dir in ["config/errors", "security", "datasources/endpoints/things", "datasources/http"] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api.join("config/server.json"), server_json).unwrap();
        std::fs::write(api.join("config/errors/core.json"), CORE_ERRORS).unwrap();
        std::fs::write(api.join("config/connections.json"), "{}").unwrap();
        std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
        std::fs::write(api.join("datasources/http/up.json"), format!(r#"{{ "method": "GET", "url": "{upstream_url}" }}"#)).unwrap();
        let debug = if endpoint_debug_mode { r#""debugMode": true,"# } else { "" };
        std::fs::write(
            api.join("datasources/endpoints/things/endpoint.get.json"),
            format!(
                r#"{{ "operationId": "things", {debug} "sources": {{ "up": {{ "type": "http", "request": "up.json", "optional": false }} }}, "response": {{ "v": "sources.up.amount" }} }}"#
            ),
        )
        .unwrap();
        Fx { root }
    }

    fn project_errors(&self, file: &str, json: &str) {
        std::fs::write(self.root.join("api/config/errors").join(file), json).unwrap();
    }

    async fn get(&self) -> (u16, serde_json::Value, String) {
        let config = Config::load(&self.root.join("api")).unwrap();
        let tree = startup_endpoint_tree(&self.root, &config.server).unwrap();
        let (router, _server) = assemble_api_router(&self.root, config, Arc::new(HashMap::new()), None, None, tree).await.unwrap();
        let addr = crate::server::spawn_served(router, false).await;
        let response = reqwest::Client::new().get(format!("http://{addr}/things")).send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(serde_json::Value::Null), text)
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn spawn(app: Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn oversized_upstream() -> std::net::SocketAddr {
    spawn(Router::new().fallback(|| async {
        let mut body = br#"{"amount":1}"#.to_vec();
        body.resize(2000, b' ');
        ([("content-type", "application/json")], body)
    }))
    .await
}

async fn redirecting_upstream() -> (std::net::SocketAddr, std::net::SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let target = spawn(Router::new().fallback(move || {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            axum::Json(serde_json::json!({ "amount": 1 }))
        }
    }))
    .await;
    let location = format!("http://{target}/landed?next=NEXTSECRET");
    let upstream = spawn(Router::new().fallback(move || {
        let location = location.clone();
        async move { (axum::http::StatusCode::FOUND, [("location", location)]) }
    }))
    .await;
    (upstream, target, hits)
}

#[tokio::test]
async fn an_oversized_upstream_through_a_real_route_is_a_502_response_too_large_with_no_detail_by_default() {
    let upstream = oversized_upstream().await;
    let fx = Fx::new(SERVER_1KIB, &format!("http://{upstream}/price"), false);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 502, "{text}");
    assert_eq!(body["name"], "datasource.http.response_too_large", "{text}");
    assert!(body.get("detail").is_none(), "exposeDetail is false by default: {text}");
    assert!(
        !text.contains("httpResponseMaxBytes") && !text.contains("1024") && !text.contains(&upstream.to_string()),
        "{text}"
    );
}

#[tokio::test]
async fn with_the_endpoints_debug_mode_on_the_detail_of_an_oversized_upstream_is_present() {
    let upstream = oversized_upstream().await;
    let fx = Fx::new(SERVER_1KIB, &format!("http://{upstream}/price"), true);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 502, "{text}");
    assert_eq!(body["name"], "datasource.http.response_too_large");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("1024"), "{text}");
}

#[tokio::test]
async fn a_project_registry_entry_for_response_too_large_wins_over_the_runtime_default() {
    let upstream = oversized_upstream().await;
    let fx = Fx::new(SERVER_1KIB, &format!("http://{upstream}/price"), false);
    fx.project_errors("x.json", r#"{ "datasource.http.response_too_large": { "httpStatus": 503, "exposeDetail": true } }"#);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 503, "{text}");
    assert_eq!(body["name"], "datasource.http.response_too_large");
    assert!(body.get("detail").is_some(), "the project's exposeDetail: true wins: {text}");
}

#[tokio::test]
async fn the_default_server_json_limit_lets_a_two_kilobyte_upstream_through() {
    let upstream = oversized_upstream().await;
    let server = r#"{ "features": { "requestValidation": false, "metrics": false, "readyzCheck": false } }"#;
    let fx = Fx::new(server, &format!("http://{upstream}/price"), false);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(body["v"], 1);
}

#[tokio::test]
async fn an_out_of_range_limit_in_server_json_is_clamped_to_the_floor_not_refused() {
    let upstream = oversized_upstream().await;
    let server = r#"{ "features": { "requestValidation": false, "metrics": false, "readyzCheck": false }, "httpResponseMaxBytes": 0 }"#;
    let fx = Fx::new(server, &format!("http://{upstream}/price"), false);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 502, "a limit of 0 becomes the 1 KiB floor and the 2000-byte body exceeds it: {text}");
    assert_eq!(body["name"], "datasource.http.response_too_large");
}

#[tokio::test]
async fn a_redirecting_upstream_through_a_real_route_is_a_502_upstream_error_with_no_origin_in_the_body_and_no_follow() {
    let (upstream, target, hits) = redirecting_upstream().await;
    let fx = Fx::new(SERVER_1KIB, &format!("http://{upstream}/price"), false);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 502, "{text}");
    assert_eq!(body["name"], "datasource.http.upstream_error", "{text}");
    assert!(body.get("detail").is_none(), "{text}");
    for forbidden in [target.to_string(), upstream.to_string(), "NEXTSECRET".to_string(), "landed".to_string()] {
        assert!(!text.contains(&forbidden), "{forbidden} leaked into the caller-visible body: {text}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the redirect target must never be contacted");
}

#[tokio::test]
async fn with_debug_mode_on_a_redirect_detail_names_only_the_target_origin() {
    let (upstream, target, hits) = redirecting_upstream().await;
    let fx = Fx::new(SERVER_1KIB, &format!("http://{upstream}/price"), true);
    let (status, body, text) = fx.get().await;
    assert_eq!(status, 502, "{text}");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(detail.contains(&format!("http://{target}")), "{text}");
    assert!(!detail.contains("NEXTSECRET") && !detail.contains("landed"), "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}
