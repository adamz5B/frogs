//! The batch runner's request building against the request-body Content-Type gate: a case's own
//! Content-Type is sent as given (never duplicated), and a gate refusal is "answered early".

use super::*;

fn temp_project() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-commands-test-body-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

const ENDPOINT: &str = r#"{
    "operationId": "makeCar",
    "sources": { "car": { "type": "sql", "connection": "db", "script": "car.sql", "cardinality": "one" } },
    "response": { "maker": "sources.car.maker" }
}"#;

fn project(test_file: &str) -> PathBuf {
    let root = temp_project();
    let api = root.join("api");
    for dir in ["config/errors", "security", "datasources/sql/db", "datasources/endpoints/cars"] {
        std::fs::create_dir_all(api.join(dir)).unwrap();
    }
    std::fs::write(root.join("openapi.yaml"), "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
    std::fs::write(api.join("config/server.json"), r#"{ "features": { "requestValidation": false } }"#).unwrap();
    std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
    std::fs::write(
        api.join("config/connections.json"),
        r#"{ "db": { "driver": "sqlite", "database": "/does/not/exist/db.sqlite" } }"#,
    )
    .unwrap();
    std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
    std::fs::write(api.join("datasources/sql/db/car.sql"), "SELECT 'REAL' AS maker;").unwrap();
    std::fs::write(api.join("datasources/endpoints/cars/endpoint.post.json"), ENDPOINT).unwrap();
    std::fs::write(api.join("datasources/endpoints/cars/endpoint.post.test.json"), test_file).unwrap();
    root
}

async fn session_for(root: &Path) -> Arc<MockSession> {
    let mut notes = Lines::default();
    prepare_mock_router(
        root,
        &TestServerOptions {
            port: None,
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            scenario: None,
            report: ReportFormat::Text,
            report_file: None,
        },
        PrepareMode::Batch,
        &mut notes,
    )
    .await
    .map_err(|e| e.message)
    .expect("prepare")
    .session
}

fn case(request: serde_json::Value) -> crate::testing::TestCase {
    serde_json::from_value(serde_json::json!({ "name": "c", "request": request, "expect": {} })).unwrap()
}

fn content_types(request: &axum::http::Request<axum::body::Body>) -> Vec<String> {
    request.headers().get_all("content-type").iter().map(|v| v.to_str().unwrap().to_string()).collect()
}

async fn built(case_headers: serde_json::Value, body: Option<serde_json::Value>) -> Vec<String> {
    let root = project(r#"{ "cases": [] }"#);
    let session = session_for(&root).await;
    let mut request = serde_json::json!({ "headers": case_headers });
    if let Some(body) = body {
        request["body"] = body;
    }
    let route = RouteKey {
        method: "post".to_string(),
        path: "/cars".to_string(),
    };
    let built = build_batch_request(&session, &route, &case(request), "", false).expect("request builds");
    let _ = std::fs::remove_dir_all(&root);
    content_types(&built)
}

#[tokio::test]
async fn build_batch_request_adds_exactly_one_application_json_when_the_case_has_a_body_and_no_content_type() {
    assert_eq!(built(serde_json::json!({}), Some(serde_json::json!({ "q": 1 }))).await, vec!["application/json"]);
}

#[tokio::test]
async fn build_batch_request_sends_a_case_content_type_as_the_only_value() {
    assert_eq!(
        built(
            serde_json::json!({ "Content-Type": "application/merge-patch+json" }),
            Some(serde_json::json!({ "q": 1 }))
        )
        .await,
        vec!["application/merge-patch+json"]
    );
}

#[tokio::test]
async fn build_batch_request_recognises_a_case_content_type_in_any_header_name_case() {
    for name in ["content-type", "Content-type", "CONTENT-TYPE"] {
        assert_eq!(
            built(serde_json::json!({ name: "text/plain" }), Some(serde_json::json!({ "q": 1 }))).await,
            vec!["text/plain"],
            "{name}"
        );
    }
}

#[tokio::test]
async fn build_batch_request_adds_no_content_type_when_the_case_has_no_body() {
    assert!(built(serde_json::json!({}), None).await.is_empty());
}

const CASES: &str = r#"{ "cases": [
    { "name": "json body", "request": { "body": { "q": 1 } }, "mocks": { "car": { "maker": "Honda" } }, "expect": { "status": 200, "body": { "maker": "Honda" } } },
    { "name": "text body", "request": { "headers": { "Content-Type": "text/plain" }, "body": { "q": 1 } }, "mocks": { "car": { "maker": "Honda" } }, "expect": { "status": 415 } }
] }"#;

#[tokio::test]
async fn run_batch_passes_a_json_case_and_counts_a_text_plain_body_case_as_answered_early_with_415() {
    let root = project(CASES);
    let outcome = run_batch(&root, &BatchOptions::default()).await.map_err(|e| e.message).expect("batch runs");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(outcome.summary.passed, 1, "{:?}", outcome.entries);
    assert_eq!(outcome.answered_early, 1, "{:?}", outcome.entries);
    let early: Vec<&Value> = outcome
        .entries
        .iter()
        .filter(|e| e["note"] == "answered before the mock provider was reached")
        .collect();
    assert_eq!(early.len(), 1);
    assert_eq!(early[0]["status"], 415);
    assert_eq!(early[0]["case"], "text body");
    assert_eq!(early[0]["body"]["name"], "request.unsupported_media_type");
    assert!(
        outcome.discovered_codes.is_empty(),
        "built-in body codes are never recorded as discovered: {:?}",
        outcome.discovered_codes
    );
}
