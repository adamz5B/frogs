//! Request-body Content-Type and malformed-JSON gate (`request_body`, `RouteState::refuse`, `handle_request`):
//! the pure helpers in `endpoint`, then real routes served on a loopback port with a counting SQL driver.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use super::*;
use crate::server::spawn_served;
use crate::sql::{SqlError, SqlValue};

const UNSUPPORTED_DETAIL: &str = "the request body must be sent with a JSON Content-Type (application/json or application/*+json)";
const MALFORMED_DETAIL: &str = "the request body is not valid JSON";

// ---------------------------------------------------------------- pure helpers

#[test]
fn envelope_from_uses_the_tiered_status_and_hides_the_detail_when_not_exposed_and_not_debugging() {
    let (status, body) = envelope_from(415, false, None, &HashMap::new(), false, "x.y", "secret detail");
    assert_eq!(status, 415);
    assert_eq!(body, json!({ "code": 415, "name": "x.y" }));
}

#[test]
fn envelope_from_shows_the_detail_when_exposed_or_in_debug_mode() {
    let (_, exposed) = envelope_from(400, true, None, &HashMap::new(), false, "x.y", "d");
    assert_eq!(exposed["detail"], "d");
    let (_, debug) = envelope_from(400, false, None, &HashMap::new(), true, "x.y", "d");
    assert_eq!(debug["detail"], "d");
}

#[test]
fn envelope_from_applies_the_endpoint_override_for_status_and_expose_detail() {
    let overrides = HashMap::from([(
        "x.y".to_string(),
        ErrorOverride {
            http_status: Some(422),
            expose_detail: Some(false),
        },
    )]);
    let (status, body) = envelope_from(400, true, None, &overrides, false, "x.y", "d");
    assert_eq!(status, 422);
    assert_eq!(body, json!({ "code": 422, "name": "x.y" }));
    let (other, _) = envelope_from(400, true, None, &overrides, false, "other", "d");
    assert_eq!(other, 400, "an override for one code never leaks onto another");
}

#[test]
fn envelope_from_lets_an_on_error_status_win_over_an_override() {
    let overrides = HashMap::from([(
        "x.y".to_string(),
        ErrorOverride {
            http_status: Some(422),
            expose_detail: None,
        },
    )]);
    let (status, _) = envelope_from(400, true, Some(503), &overrides, false, "x.y", "d");
    assert_eq!(status, 503);
}

#[test]
fn envelope_from_turns_an_invalid_status_into_a_500() {
    let (status, body) = envelope_from(99, true, None, &HashMap::new(), false, "x.y", "d");
    assert_eq!(status, 500);
    assert_eq!(body["code"], 500);
}

#[test]
fn a_certificate_route_without_a_body_parameter_warns_for_every_non_safe_method_only() {
    for method in ["POST", "PUT", "PATCH", "DELETE", "QUERY", "post", "Query", "delete"] {
        assert!(warn_cert_route_without_body(method, true, false), "{method}");
    }
    for method in ["GET", "HEAD", "OPTIONS", "get", "Head", "options"] {
        assert!(!warn_cert_route_without_body(method, true, false), "{method}");
    }
}

#[test]
fn the_certificate_body_warning_needs_both_cert_dependence_and_no_body_parameter() {
    assert!(!warn_cert_route_without_body("POST", false, false), "not cert-dependent");
    assert!(!warn_cert_route_without_body("POST", true, true), "reads a body, so the Content-Type gate covers it");
    assert!(!warn_cert_route_without_body("POST", false, true));
}

fn endpoint(json: &str) -> EndpointFile {
    serde_json::from_str(json).unwrap()
}

#[test]
fn endpoint_reads_body_is_true_for_a_body_or_body_dot_parameter_on_sql_and_http_sources() {
    let sql_dotted = endpoint(
        r#"{ "operationId": "x", "sources": { "s": { "type": "sql", "connection": "db", "script": "q.sql", "parameters": [{ "name": "n", "from": "body.name" }] } }, "response": {} }"#,
    );
    let sql_whole = endpoint(
        r#"{ "operationId": "x", "sources": { "s": { "type": "sql", "connection": "db", "script": "q.sql", "parameters": [{ "name": "n", "from": "body" }] } }, "response": {} }"#,
    );
    let http = endpoint(
        r#"{ "operationId": "x", "sources": { "s": { "type": "http", "request": "r.json", "parameters": [{ "name": "n", "from": "body.a.b" }] } }, "response": {} }"#,
    );
    assert!(endpoint_reads_body(&sql_dotted));
    assert!(endpoint_reads_body(&sql_whole));
    assert!(endpoint_reads_body(&http));
}

#[test]
fn endpoint_reads_body_is_false_without_sources_or_with_only_other_parameter_origins() {
    let none = endpoint(r#"{ "operationId": "x", "sources": {}, "response": {} }"#);
    let others = endpoint(
        r#"{ "operationId": "x", "sources": { "s": { "type": "sql", "connection": "db", "script": "q.sql",
            "parameters": [{ "name": "a", "from": "query.q" }, { "name": "b", "from": "header.X" }, { "name": "c", "from": "bodyguard" }, { "name": "d", "from": "path.id" }] } }, "response": {} }"#,
    );
    assert!(!endpoint_reads_body(&none));
    assert!(!endpoint_reads_body(&others), "'bodyguard' is not 'body' nor 'body.*'");
}

// ---------------------------------------------------------------- router harness

fn temp_root() -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "frogs-endpoint-body-test-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn write_endpoint(root: &Path, dir: &str, token: &str, json: &str) {
    let d = root.join("datasources/endpoints").join(dir);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(format!("endpoint.{token}.json")), json).unwrap();
}

/// The verifier answers `active = (key == "good")`; any other call is a source call and
/// echoes the bound `name` parameter. Every call is recorded.
#[derive(Debug, Default)]
struct Recorder {
    verifier_calls: AtomicUsize,
    source_calls: AtomicUsize,
    source_params: Mutex<Vec<HashMap<String, SqlValue>>>,
}

#[derive(Debug)]
struct RecordingDriver(Arc<Recorder>);

#[async_trait::async_trait]
impl SqlDriver for RecordingDriver {
    async fn query(&self, _script: &str, params: &HashMap<String, SqlValue>) -> Result<Vec<HashMap<String, SqlValue>>, SqlError> {
        if let Some(key) = params.get("key") {
            self.0.verifier_calls.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![HashMap::from([(
                "active".to_string(),
                SqlValue::Bool(*key == SqlValue::Text("good".to_string())),
            )])]);
        }
        self.0.source_calls.fetch_add(1, Ordering::SeqCst);
        self.0.source_params.lock().unwrap().push(params.clone());
        let name = params.get("name").cloned().unwrap_or(SqlValue::Null);
        Ok(vec![HashMap::from([("name".to_string(), name)])])
    }
}

const OPEN: &str = r#"{ "operationId": "x", "sources": { "s": { "type": "sql", "connection": "db", "script": "q.sql", "cardinality": "one",
    "parameters": [{ "name": "name", "from": "body.name" }] } }, "response": { "name": "sources.s.name" } }"#;

const SECURED: &str = r#"{ "operationId": "x", "security": "keyAuth", "sources": { "s": { "type": "sql", "connection": "db", "script": "q.sql", "cardinality": "one",
    "parameters": [{ "name": "name", "from": "body.name" }] } }, "response": { "name": "sources.s.name" } }"#;

struct Harness {
    base: String,
    recorder: Arc<Recorder>,
    discovered: Arc<Mutex<DiscoveredErrors>>,
    root: PathBuf,
}

impl Harness {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// `registry_json`: contents of `core.json` in the registry dir (never includes the body codes unless a test says so).
async fn serve(root: PathBuf, debug_mode: bool, registry_json: &str, provider: Option<Arc<dyn MockProvider>>) -> Harness {
    std::fs::create_dir_all(root.join("datasources/sql/db")).unwrap();
    std::fs::write(root.join("datasources/sql/db/q.sql"), "SELECT 1").unwrap();
    std::fs::write(root.join("datasources/sql/db/verify.sql"), "SELECT 1").unwrap();
    let sec = root.join("sec");
    std::fs::create_dir_all(sec.join("verifiers")).unwrap();
    std::fs::write(sec.join("schemes.json"), r#"{ "keyAuth": { "verifier": "key.json" } }"#).unwrap();
    std::fs::write(
        sec.join("verifiers/key.json"),
        r#"{ "type": "sql", "connection": "db", "script": "verify.sql", "parameters": [{ "name": "key", "from": "header.X-Api-Key" }], "validIf": "row.active = true" }"#,
    )
    .unwrap();
    let errs = root.join("errs");
    std::fs::create_dir_all(&errs).unwrap();
    std::fs::write(errs.join("core.json"), registry_json).unwrap();

    let recorder = Arc::new(Recorder::default());
    let mut drivers: HashMap<String, Box<dyn SqlDriver>> = HashMap::new();
    drivers.insert("db".to_string(), Box::new(RecordingDriver(recorder.clone())));
    let discovered = Arc::new(Mutex::new(DiscoveredErrors::default()));
    let router = build_router(
        &root,
        &tree_for_tests(&root.join("datasources/endpoints")),
        Arc::new(drivers),
        &HashMap::new(),
        Arc::new(ErrorRegistry::load(&errs).unwrap()),
        Arc::new(SecurityConfig::load(&sec).unwrap()),
        Arc::new(HashMap::new()),
        discovered.clone(),
        debug_mode,
        None,
        provider,
        NonZeroU64::new(5_000).unwrap(),
        false,
        MethodCase::Default,
    );
    let addr = spawn_served(router, false).await;
    Harness {
        base: format!("http://{addr}"),
        recorder,
        discovered,
        root,
    }
}

const AUTH_REGISTRY: &str = r#"{ "auth.invalid_credentials": { "httpStatus": 401, "exposeDetail": true } }"#;

async fn open_server() -> Harness {
    let root = temp_root();
    write_endpoint(&root, "things", "post", OPEN);
    serve(root, false, AUTH_REGISTRY, None).await
}

async fn secured_server() -> Harness {
    let root = temp_root();
    write_endpoint(&root, "things", "post", SECURED);
    serve(root, false, AUTH_REGISTRY, None).await
}

fn query_method() -> reqwest::Method {
    reqwest::Method::from_bytes(b"QUERY").unwrap()
}

fn total_calls(server: &Harness) -> usize {
    server.recorder.source_calls.load(Ordering::SeqCst) + server.recorder.verifier_calls.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------- router scenarios

#[tokio::test]
async fn an_open_route_refuses_a_text_plain_json_body_with_415_the_fixed_detail_and_no_source_call() {
    let server = open_server().await;
    let resp = reqwest::Client::new()
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 415);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["name"], "request.unsupported_media_type");
    assert_eq!(body["detail"], UNSUPPORTED_DETAIL);
    assert_eq!(total_calls(&server), 0);
}

#[tokio::test]
async fn a_non_empty_body_with_no_content_type_at_all_is_415() {
    let server = open_server().await;
    let resp = reqwest::Client::new().post(server.url("/things")).body(r#"{"name":"x"}"#).send().await.unwrap();
    assert_eq!(resp.status(), 415);
    assert_eq!(total_calls(&server), 0);
}

#[tokio::test]
async fn a_secured_route_answers_415_not_401_and_never_runs_the_verifier_or_source_for_a_bad_content_type() {
    let server = secured_server().await;
    let client = reqwest::Client::new();
    let with_key = client
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .header("x-api-key", "good")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(with_key.status(), 415);
    let without_key = client
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(without_key.status(), 415, "the body gate runs before authorization");
    assert_eq!(total_calls(&server), 0);
}

#[tokio::test]
async fn the_secured_route_is_still_secured_for_a_well_formed_request() {
    let server = secured_server().await;
    let client = reqwest::Client::new();
    let denied = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    let allowed = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .header("x-api-key", "good")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), 200);
}

#[tokio::test]
async fn malformed_json_with_a_json_content_type_is_400_on_open_and_secured_routes_with_nothing_called() {
    for server in [open_server().await, secured_server().await] {
        let resp = reqwest::Client::new()
            .post(server.url("/things"))
            .header("content-type", "application/json")
            .body(r#"{"a":"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["name"], "request.malformed_body");
        assert_eq!(body["detail"], MALFORMED_DETAIL);
        assert_eq!(total_calls(&server), 0);
    }
}

#[tokio::test]
async fn json_content_types_with_parameters_case_changes_and_suffixes_reach_the_source_with_the_body_value() {
    for content_type in ["application/json; charset=utf-8", "APPLICATION/JSON", "application/merge-patch+json"] {
        let server = open_server().await;
        let resp = reqwest::Client::new()
            .post(server.url("/things"))
            .header("content-type", content_type)
            .body(r#"{"name":"frog"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{content_type}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["name"], "frog", "{content_type}");
    }
}

#[tokio::test]
async fn an_empty_body_is_served_whatever_the_method_and_content_type() {
    let root = temp_root();
    write_endpoint(&root, "things", "post", OPEN);
    write_endpoint(&root, "things", "get", OPEN);
    let server = serve(root, false, AUTH_REGISTRY, None).await;
    let client = reqwest::Client::new();
    assert_eq!(client.post(server.url("/things")).send().await.unwrap().status(), 200, "POST, no Content-Type");
    assert_eq!(
        client
            .post(server.url("/things"))
            .header("content-type", "text/plain")
            .body("")
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "POST, text/plain, empty"
    );
    assert_eq!(client.get(server.url("/things")).send().await.unwrap().status(), 200, "GET, no body");
    assert_eq!(
        client
            .get(server.url("/things"))
            .header("content-type", "text/plain")
            .body("")
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "GET, text/plain, empty"
    );
}

#[tokio::test]
async fn two_content_type_headers_on_a_non_empty_body_are_415_even_when_both_say_json() {
    let server = open_server().await;
    let resp = reqwest::Client::new()
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .header("content-type", "application/json")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 415);
    assert_eq!(total_calls(&server), 0);
}

#[tokio::test]
async fn a_query_method_route_applies_the_same_content_type_gate() {
    let root = temp_root();
    write_endpoint(&root, "things", "query", OPEN);
    let server = serve(root, false, AUTH_REGISTRY, None).await;
    let client = reqwest::Client::new();
    let refused = client
        .request(query_method(), server.url("/things"))
        .header("content-type", "text/plain")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 415);
    assert_eq!(total_calls(&server), 0);
    let accepted = client
        .request(query_method(), server.url("/things"))
        .header("content-type", "application/json")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), 200);
}

fn overridden(debug: bool) -> String {
    format!(
        r#"{{ "operationId": "x", "sources": {{}}, "response": {{ "ok": "literal" }}{},
            "errorOverrides": {{ "request.unsupported_media_type": {{ "httpStatus": 400 }}, "request.malformed_body": {{ "httpStatus": 422, "exposeDetail": false }} }} }}"#,
        if debug { r#", "debugMode": true"# } else { "" }
    )
}

#[tokio::test]
async fn error_overrides_on_the_endpoint_change_the_status_and_can_hide_the_detail() {
    let root = temp_root();
    write_endpoint(&root, "things", "post", &overridden(false));
    let server = serve(root, false, AUTH_REGISTRY, None).await;
    let client = reqwest::Client::new();
    let unsupported = client
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(unsupported.status(), 400);
    let malformed = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 422);
    let body: Value = malformed.json().await.unwrap();
    assert_eq!(body["name"], "request.malformed_body");
    assert!(body.get("detail").is_none(), "exposeDetail:false hides it: {body}");
}

#[tokio::test]
async fn endpoint_debug_mode_brings_a_hidden_detail_back() {
    let root = temp_root();
    write_endpoint(&root, "things", "post", &overridden(true));
    let server = serve(root, false, AUTH_REGISTRY, None).await;
    let resp = reqwest::Client::new()
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 422);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["detail"], MALFORMED_DETAIL);
}

#[tokio::test]
async fn neither_the_body_nor_the_content_type_nor_the_parser_error_is_echoed() {
    let server = open_server().await;
    let client = reqwest::Client::new();
    let unsupported = client
        .post(server.url("/things"))
        .header("content-type", "text/x-zzmarker2")
        .body(r#"{"name":"ZZ-MARKER-1"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(unsupported.status(), 415);
    let text = unsupported.text().await.unwrap();
    assert!(!text.contains("ZZ-MARKER-1") && !text.contains("zzmarker2"), "{text}");

    let malformed = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body(r#"{"name":"ZZ-MARKER-1" ZZ-MARKER-3"#)
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 400);
    let text = malformed.text().await.unwrap();
    assert!(!text.contains("ZZ-MARKER"), "{text}");
    assert!(!text.contains("expected") && !text.contains("line "), "no serde error text: {text}");
}

#[tokio::test]
async fn codes_missing_from_the_registry_fall_back_to_the_defaults_even_in_debug_mode_and_are_never_discovered() {
    let root = temp_root();
    write_endpoint(&root, "things", "post", OPEN);
    let server = serve(root, true, "{}", None).await;
    let client = reqwest::Client::new();
    let unsupported = client
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unsupported.status(), 415);
    let malformed = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 400);
    let body: Value = malformed.json().await.unwrap();
    assert_eq!(body["name"], "request.malformed_body", "never unexpected.error");
    assert!(server.discovered.lock().unwrap().is_empty(), "built-in body codes are never recorded as discovered");
}

#[tokio::test]
async fn a_malformed_body_never_binds_null_and_a_valid_one_binds_the_value() {
    let server = open_server().await;
    let client = reqwest::Client::new();
    let bad = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body(r#"{"name":"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    assert_eq!(server.recorder.source_calls.load(Ordering::SeqCst), 0, "no NULL write on a malformed body");
    let good = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(good.status(), 200);
    let params = server.recorder.source_params.lock().unwrap();
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].get("name"), Some(&SqlValue::Text("x".to_string())));
}

struct CountingProvider {
    selects: AtomicUsize,
    observes: AtomicUsize,
}

impl MockProvider for CountingProvider {
    fn select(&self, _route: &RouteKey, _request: &InboundRequest<'_>) -> MockSelection {
        self.selects.fetch_add(1, Ordering::SeqCst);
        MockSelection::Case {
            case: None,
            mocks: HashMap::from([("s".to_string(), MockOutcome::Success(json!({ "name": "mocked" })))]),
            scenario: mock::ScenarioChoice {
                name: None,
                source: mock::ScenarioSource::Baseline,
            },
            client_cert: None,
        }
    }

    fn observe(&self, _route: &RouteKey, _selection: &MockSelection, _served: &mock::Served<'_>) {
        self.observes.fetch_add(1, Ordering::SeqCst);
    }

    fn gate_verifier_mock(&self) -> Option<MockOutcome> {
        None
    }
}

#[tokio::test]
async fn the_mock_provider_is_never_consulted_for_a_refused_body() {
    let provider = Arc::new(CountingProvider {
        selects: AtomicUsize::new(0),
        observes: AtomicUsize::new(0),
    });
    let root = temp_root();
    write_endpoint(&root, "things", "post", OPEN);
    let server = serve(root, false, AUTH_REGISTRY, Some(provider.clone())).await;
    let client = reqwest::Client::new();
    let refused = client
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 415);
    assert_eq!((provider.selects.load(Ordering::SeqCst), provider.observes.load(Ordering::SeqCst)), (0, 0));
    let malformed = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 400);
    assert_eq!((provider.selects.load(Ordering::SeqCst), provider.observes.load(Ordering::SeqCst)), (0, 0));

    // Control: a valid body does reach the provider.
    let ok = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body(r#"{"name":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!((provider.selects.load(Ordering::SeqCst), provider.observes.load(Ordering::SeqCst)), (1, 1));
}

#[tokio::test]
async fn a_generated_stub_with_a_bad_body_is_415_or_400_while_a_good_body_still_gets_501() {
    let root = temp_root();
    write_endpoint(
        &root,
        "things",
        "post",
        r#"{ "operationId": "x", "_generated": true, "_todo": "fill me in", "sources": {}, "response": { "id": null } }"#,
    );
    let server = serve(root, false, AUTH_REGISTRY, None).await;
    let client = reqwest::Client::new();
    let unsupported = client
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unsupported.status(), 415);
    let malformed = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 400);
    let good = client
        .post(server.url("/things"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(good.status(), 501);
}

#[tokio::test]
async fn an_oversized_body_is_still_413_before_the_content_type_is_looked_at() {
    let server = open_server().await;
    let big = vec![b'a'; 2 * 1024 * 1024 + 1024];
    let resp = reqwest::Client::new()
        .post(server.url("/things"))
        .header("content-type", "text/plain")
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
}
