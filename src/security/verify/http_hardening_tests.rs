//! HTTP verifiers against a hardened client: an oversized or redirecting introspection endpoint is
//! `Unavailable` (fail closed), never cached, and never leaks its target origin on the redacted path.

use super::*;
use crate::security::ValidIf;
use crate::server::test_pki::*;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

fn timeout() -> NonZeroU64 {
    NonZeroU64::new(5_000).unwrap()
}

fn http_verifier(parameters: &str, url_query: &str, ttl: Option<u64>) -> (LoadedVerifier, String) {
    let ttl = ttl.map(|t| format!(r#", "cacheTtlSeconds": {t}"#)).unwrap_or_default();
    let def: VerifierDef = serde_json::from_str(&format!(
        r#"{{ "type": "http", "request": "introspect.json", "parameters": {parameters}, "validIf": "response.active = true"{ttl} }}"#
    ))
    .unwrap();
    let loaded = LoadedVerifier {
        valid_if: ValidIf::parse(def.valid_if()).unwrap(),
        def,
        mtls: None,
        scopes_path: None,
    };
    (loaded, url_query.to_string())
}

fn project(addr: SocketAddr, query: &str) -> PathBuf {
    let root = temp_dir("verify-http-hardening");
    std::fs::create_dir_all(root.join("sql/db")).unwrap();
    std::fs::create_dir_all(root.join("http")).unwrap();
    std::fs::write(
        root.join("http/introspect.json"),
        format!(r#"{{ "method": "GET", "url": "http://{addr}/introspect{query}" }}"#),
    )
    .unwrap();
    root
}

async fn spawn(app: axum::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn counting(hits: Arc<AtomicUsize>, make: impl Fn() -> axum::response::Response + Clone + Send + Sync + 'static) -> axum::Router {
    axum::Router::new().fallback(move || {
        let hits = hits.clone();
        let make = make.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            make()
        }
    })
}

fn oversized_active_json() -> axum::response::Response {
    use axum::response::IntoResponse;
    let mut body = br#"{"active":true}"#.to_vec();
    body.resize(2000, b' ');
    ([(axum::http::header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn small_active_json() -> axum::response::Response {
    use axum::response::IntoResponse;
    axum::Json(serde_json::json!({ "active": true })).into_response()
}

fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", token.parse().unwrap());
    headers
}

async fn run(
    verifier: &LoadedVerifier,
    root: &Path,
    client: &crate::http::HttpClient,
    headers: &HeaderMap,
    cert: Option<&ClientCertIdentity>,
    cache: &VerifierCache,
) -> Result<Granted, VerifyErrorCause> {
    verify(
        "introspection",
        verifier,
        &HashMap::new(),
        &root.join("sql"),
        &root.join("http"),
        client,
        headers,
        cert,
        cache,
        timeout(),
    )
    .await
}

const TOKEN_PARAM: &str = r#"[{ "name": "token", "from": "header.Authorization" }]"#;

#[tokio::test]
async fn an_oversized_introspection_response_is_unavailable_and_is_never_cached() {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = spawn(counting(hits.clone(), oversized_active_json)).await;
    let root = project(addr, "?token={{token}}");
    let (verifier, _) = http_verifier(TOKEN_PARAM, "", Some(60));
    let client = crate::http::HttpClient::for_tests_with_limit(1024);
    let cache = VerifierCache::new();
    let headers = bearer("tok-1");

    for expected_hits in [1, 2] {
        let err = run(&verifier, &root, &client, &headers, None, &cache)
            .await
            .expect_err("an oversized answer must fail closed");
        assert!(matches!(err, VerifyErrorCause::Unavailable(_)), "{err:?}");
        assert_eq!(err.code(), "auth.verifier_unavailable");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            expected_hits,
            "the failure must not be cached, so the upstream is asked again"
        );
    }
}

#[tokio::test]
async fn the_same_verifier_with_a_response_inside_the_cap_is_authorised_and_cached_proving_the_fixture_caches() {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = spawn(counting(hits.clone(), small_active_json)).await;
    let root = project(addr, "?token={{token}}");
    let (verifier, _) = http_verifier(TOKEN_PARAM, "", Some(60));
    let client = crate::http::HttpClient::for_tests_with_limit(1024);
    let cache = VerifierCache::new();
    let headers = bearer("tok-1");

    run(&verifier, &root, &client, &headers, None, &cache).await.expect("small answers pass");
    run(&verifier, &root, &client, &headers, None, &cache).await.expect("and are served from the cache");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_redirecting_introspection_endpoint_is_unavailable_never_followed_and_never_cached() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target = spawn(counting(target_hits.clone(), small_active_json)).await;
    let start_hits = Arc::new(AtomicUsize::new(0));
    let location = format!("http://{target}/landed");
    let addr = spawn(counting(start_hits.clone(), move || {
        use axum::response::IntoResponse;
        (axum::http::StatusCode::FOUND, [(axum::http::header::LOCATION, location.clone())]).into_response()
    }))
    .await;
    let root = project(addr, "?token={{token}}");
    let (verifier, _) = http_verifier(TOKEN_PARAM, "", Some(60));
    let client = crate::http::HttpClient::for_tests();
    let cache = VerifierCache::new();
    let headers = bearer("tok-1");

    for expected in [1, 2] {
        let err = run(&verifier, &root, &client, &headers, None, &cache).await.expect_err("a redirect must fail closed");
        assert!(matches!(err, VerifyErrorCause::Unavailable(_)), "{err:?}");
        assert_eq!(start_hits.load(Ordering::SeqCst), expected, "not cached");
    }
    assert_eq!(target_hits.load(Ordering::SeqCst), 0, "the redirect target must never be contacted");
}

#[tokio::test]
async fn a_redirect_is_never_a_valid_credential_even_when_the_target_would_have_said_active() {
    let target = spawn(counting(Arc::new(AtomicUsize::new(0)), small_active_json)).await;
    let location = format!("http://{target}/landed");
    let addr = spawn(counting(Arc::new(AtomicUsize::new(0)), move || {
        use axum::response::IntoResponse;
        (axum::http::StatusCode::TEMPORARY_REDIRECT, [(axum::http::header::LOCATION, location.clone())]).into_response()
    }))
    .await;
    let root = project(addr, "?token={{token}}");
    let (verifier, _) = http_verifier(TOKEN_PARAM, "", None);
    let result = run(&verifier, &root, &crate::http::HttpClient::for_tests(), &bearer("tok"), None, &VerifierCache::new()).await;
    assert!(result.is_err(), "following the redirect would have authorised this caller");
    assert_eq!(result.unwrap_err().code(), "auth.verifier_unavailable");
}

fn cert_identity() -> ClientCertIdentity {
    let ca = Ca::root("verify http hardening ca");
    ClientCertIdentity::from_der(&build_leaf(&ca, &LeafSpec::valid()).der()).unwrap()
}

#[tokio::test]
async fn a_cert_dependent_verifiers_redirect_error_is_the_fixed_message_without_origin_url_or_fingerprint() {
    let target = spawn(counting(Arc::new(AtomicUsize::new(0)), small_active_json)).await;
    let location = format!("http://{target}/landed");
    let addr = spawn(counting(Arc::new(AtomicUsize::new(0)), move || {
        use axum::response::IntoResponse;
        (axum::http::StatusCode::FOUND, [(axum::http::header::LOCATION, location.clone())]).into_response()
    }))
    .await;
    let root = project(addr, "?fp={{fp}}");
    let (verifier, _) = http_verifier(r#"[{ "name": "fp", "from": "cert.fingerprint" }]"#, "", None);
    let identity = cert_identity();
    let err = run(
        &verifier,
        &root,
        &crate::http::HttpClient::for_tests(),
        &HeaderMap::new(),
        Some(&identity),
        &VerifierCache::new(),
    )
    .await
    .unwrap_err();
    let message = err.message();
    assert_eq!(message, "verifier request failed ('introspect.json')");
    for forbidden in [
        target.to_string(),
        addr.to_string(),
        "127.0.0.1".to_string(),
        identity.fingerprint().to_string(),
        "redirect".to_string(),
    ] {
        assert!(!message.contains(&forbidden), "{forbidden} leaked: {message}");
    }
}

#[tokio::test]
async fn a_cert_dependent_verifiers_oversize_error_is_also_the_fixed_message() {
    let addr = spawn(counting(Arc::new(AtomicUsize::new(0)), oversized_active_json)).await;
    let root = project(addr, "?fp={{fp}}");
    let (verifier, _) = http_verifier(r#"[{ "name": "fp", "from": "cert.fingerprint" }]"#, "", None);
    let identity = cert_identity();
    let err = run(
        &verifier,
        &root,
        &crate::http::HttpClient::for_tests_with_limit(1024),
        &HeaderMap::new(),
        Some(&identity),
        &VerifierCache::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.message(), "verifier request failed ('introspect.json')");
}

#[tokio::test]
async fn a_header_bound_verifiers_error_may_name_the_origin_but_never_the_url_path_query_or_credential() {
    let target = spawn(counting(Arc::new(AtomicUsize::new(0)), small_active_json)).await;
    let location = format!("http://{target}/landed?next=NEXTSECRET");
    let addr = spawn(counting(Arc::new(AtomicUsize::new(0)), move || {
        use axum::response::IntoResponse;
        (axum::http::StatusCode::FOUND, [(axum::http::header::LOCATION, location.clone())]).into_response()
    }))
    .await;
    let root = project(addr, "?token={{token}}");
    let (verifier, _) = http_verifier(TOKEN_PARAM, "", None);
    let err = run(
        &verifier,
        &root,
        &crate::http::HttpClient::for_tests(),
        &bearer("CREDENTIAL-VALUE"),
        None,
        &VerifierCache::new(),
    )
    .await
    .unwrap_err();
    let message = err.message();
    assert!(message.contains(&format!("http://{target}")), "{message}");
    for forbidden in ["/landed", "NEXTSECRET", "CREDENTIAL-VALUE", "/introspect"] {
        assert!(!message.contains(forbidden), "{forbidden} leaked: {message}");
    }
}
