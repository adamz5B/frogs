use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::Value;
use tokio::net::TcpListener;

use super::*;

const ORIGINAL_QUERY_SECRET: &str = "ORIGINAL-QUERY-SECRET";

#[derive(Default)]
struct Capture {
    hits: AtomicUsize,
    headers: Mutex<Vec<(String, String)>>,
}

fn set_env_once() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        // SAFETY: set exactly once, before any test in this module reads
        // these uniquely-named variables; nothing else touches them.
        unsafe {
            std::env::set_var("FROGS_TEST_REDIRECT_APIKEY", "apikey-secret-value");
            std::env::set_var("FROGS_TEST_REDIRECT_BEARER", "bearer-secret-value");
            std::env::set_var("FROGS_TEST_REDIRECT_BASIC_USER", "basic-user");
            std::env::set_var("FROGS_TEST_REDIRECT_BASIC_PASS", "basic-pass-secret");
        }
    });
}

async fn spawn(app: Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn capture_handler(State(capture): State<Arc<Capture>>, headers: HeaderMap) -> impl IntoResponse {
    capture.hits.fetch_add(1, Ordering::SeqCst);
    let mut recorded = capture.headers.lock().unwrap();
    for (name, value) in &headers {
        recorded.push((name.as_str().to_string(), value.to_str().unwrap_or("").to_string()));
    }
    (StatusCode::OK, axum::Json(serde_json::json!({ "ok": true })))
}

fn test_client() -> HttpClient {
    HttpClient::for_tests()
}

struct Outcome {
    result: Result<Value, HttpError>,
    capture: Arc<Capture>,
    b: SocketAddr,
}

/// Sends one request through server A's redirect to server B and returns both the result and B's capture.
async fn run_case(auth: HttpAuth, caller_headers: HeaderMap) -> Outcome {
    set_env_once();
    let capture = Arc::new(Capture::default());
    let b = spawn(Router::new().route("/capture", get(capture_handler)).with_state(capture.clone())).await;
    let location = format!("http://{b}/capture?token=SECRET-QUERY-VALUE");
    let a = spawn(Router::new().route(
        "/start",
        get(move || {
            let location = location.clone();
            async move { (StatusCode::FOUND, [(header::LOCATION, location)]) }
        }),
    ))
    .await;

    let request = HttpRequestFile {
        method: "GET".to_string(),
        url: format!("http://{a}/start?token={ORIGINAL_QUERY_SECRET}"),
        body: None,
        auth: Some(auth),
        timeout_ms: 3000,
        response_path: None,
    };
    let result = execute(&test_client(), &request, &HashMap::new(), &HashSet::new(), &caller_headers).await;
    Outcome { result, capture, b }
}

/// The final contract: the redirect is refused, B never sees a request, and the error names only B's origin.
fn assert_refused(outcome: Outcome, credential_header: &str, secrets: &[&str]) {
    let Outcome { result, capture, b } = outcome;
    let err = result.expect_err("a 302 must be refused, not followed");
    assert!(matches!(err, HttpError::Redirected { status: 302, .. }), "{err:?}");
    assert_eq!(capture.hits.load(Ordering::SeqCst), 0, "B must never be contacted");
    assert_no_leak(&capture, credential_header);
    let text = err.to_string();
    let debug = format!("{err:?}");
    assert!(text.contains(&format!("http://{b}")), "Display must name B's origin: {text}");
    for forbidden in ["/capture", "SECRET-QUERY-VALUE", ORIGINAL_QUERY_SECRET].into_iter().chain(secrets.iter().copied()) {
        assert!(!text.contains(forbidden), "Display leaks {forbidden}: {text}");
        assert!(!debug.contains(forbidden), "Debug leaks {forbidden}: {debug}");
    }
}

fn assert_no_leak(capture: &Capture, credential_header: &str) {
    let headers = capture.headers.lock().unwrap();
    assert!(
        !headers.iter().any(|(n, _)| n == credential_header),
        "credential header {credential_header} reached B: {headers:?}"
    );
    assert!(!headers.iter().any(|(n, _)| n == "authorization"), "authorization reached B: {headers:?}");
    assert!(
        !headers.iter().any(|(n, v)| n == "referer" && v.contains(ORIGINAL_QUERY_SECRET)),
        "referer with the original query reached B: {headers:?}"
    );
}

#[tokio::test]
async fn redirect_a_api_key_header_does_not_reach_the_redirect_target() {
    let outcome = run_case(
        HttpAuth::ApiKey {
            header_name: "X-Api-Key".to_string(),
            value_env: "FROGS_TEST_REDIRECT_APIKEY".to_string(),
        },
        HeaderMap::new(),
    )
    .await;
    assert_refused(outcome, "x-api-key", &["apikey-secret-value"]);
}

#[tokio::test]
async fn redirect_b_forwarded_custom_header_does_not_reach_the_redirect_target() {
    let mut caller = HeaderMap::new();
    caller.insert("x-session-token", "session-secret".parse().unwrap());
    let outcome = run_case(
        HttpAuth::Forward {
            header: "X-Session-Token".to_string(),
        },
        caller,
    )
    .await;
    assert_refused(outcome, "x-session-token", &["session-secret"]);
}

#[tokio::test]
async fn redirect_c_forwarded_authorization_does_not_reach_the_redirect_target() {
    let mut caller = HeaderMap::new();
    caller.insert("authorization", "Bearer caller-secret".parse().unwrap());
    let outcome = run_case(
        HttpAuth::Forward {
            header: "Authorization".to_string(),
        },
        caller,
    )
    .await;
    assert_refused(outcome, "authorization", &["caller-secret"]);
}

#[tokio::test]
async fn redirect_d_bearer_does_not_reach_the_redirect_target() {
    let outcome = run_case(
        HttpAuth::Bearer {
            token_env: "FROGS_TEST_REDIRECT_BEARER".to_string(),
        },
        HeaderMap::new(),
    )
    .await;
    assert_refused(outcome, "authorization", &["bearer-secret-value"]);
}

#[tokio::test]
async fn redirect_e_basic_does_not_reach_the_redirect_target() {
    let outcome = run_case(
        HttpAuth::Basic {
            user_env: "FROGS_TEST_REDIRECT_BASIC_USER".to_string(),
            password_env: "FROGS_TEST_REDIRECT_BASIC_PASS".to_string(),
        },
        HeaderMap::new(),
    )
    .await;
    assert_refused(outcome, "authorization", &["basic-pass-secret"]);
}

// ---------------------------------------------------------------------------------------------
// shared helpers for the tests below
// ---------------------------------------------------------------------------------------------

fn get_request(url: String) -> HttpRequestFile {
    HttpRequestFile {
        method: "GET".to_string(),
        url,
        body: None,
        auth: None,
        timeout_ms: 3000,
        response_path: None,
    }
}

async fn call(client: &HttpClient, url: String) -> Result<Value, HttpError> {
    execute(client, &get_request(url), &HashMap::new(), &HashSet::new(), &HeaderMap::new()).await
}

/// A server whose every path answers with `make()`.
async fn spawn_fixed(make: impl Fn() -> Response + Clone + Send + Sync + 'static) -> SocketAddr {
    spawn(Router::new().fallback(move || {
        let make = make.clone();
        async move { make() }
    }))
    .await
}

fn status_with_location(status: u16, location: Option<HeaderValue>) -> Response {
    let mut response = StatusCode::from_u16(status).unwrap().into_response();
    if let Some(location) = location {
        response.headers_mut().insert(header::LOCATION, location);
    }
    response
}

async fn redirect_result(status: u16, location: Option<HeaderValue>) -> Result<Value, HttpError> {
    let a = spawn_fixed(move || status_with_location(status, location.clone())).await;
    call(&test_client(), format!("http://{a}/start")).await
}

fn endless_chunks() -> Body {
    Body::from_stream(futures_util::stream::repeat_with(|| Ok::<Bytes, Infallible>(Bytes::from(vec![b' '; 64 * 1024]))))
}

fn padded_json(total: usize) -> Vec<u8> {
    let mut bytes = br#"{"a":1}"#.to_vec();
    bytes.resize(total, b' ');
    bytes
}

fn chunked(chunks: Vec<Vec<u8>>) -> Body {
    Body::from_stream(futures_util::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, Infallible>(Bytes::from(c)))))
}

enum RawEnd {
    /// Keep the socket open (no FIN/RST) so the client cannot learn anything from the connection ending.
    HoldOpen,
    Close,
}

/// A raw TCP "server" that reads one request head, writes `response` verbatim, then holds or closes the socket.
async fn spawn_raw(response: Vec<u8>, end: RawEnd) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = matches!(end, RawEnd::HoldOpen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let response = response.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(&response).await;
                let _ = stream.flush().await;
                if hold {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                } else {
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------------------------
// redirects
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_same_origin_redirect_is_refused_too_and_the_origin_is_hit_exactly_once() {
    let start_hits = Arc::new(AtomicUsize::new(0));
    let other_hits = Arc::new(AtomicUsize::new(0));
    let (s, o) = (start_hits.clone(), other_hits.clone());
    let app = Router::new()
        .route(
            "/start",
            get(move |headers: HeaderMap| {
                let s = s.clone();
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    let host = headers.get("host").unwrap().to_str().unwrap().to_string();
                    (StatusCode::FOUND, [(header::LOCATION, format!("http://{host}/other"))])
                }
            }),
        )
        .route(
            "/other",
            get(move || {
                let o = o.clone();
                async move {
                    o.fetch_add(1, Ordering::SeqCst);
                    "{}"
                }
            }),
        );
    let a = spawn(app).await;
    let err = call(&test_client(), format!("http://{a}/start"))
        .await
        .expect_err("same-origin redirects are refused as well");
    assert!(
        matches!(&err, HttpError::Redirected { status: 302, target_origin: Some(o) } if *o == format!("http://{a}")),
        "{err:?}"
    );
    assert_eq!(start_hits.load(Ordering::SeqCst), 1);
    assert_eq!(other_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_relative_location_is_resolved_against_the_request_url_so_its_origin_is_the_requested_server() {
    let a = spawn_fixed(|| status_with_location(302, Some(HeaderValue::from_static("/other?q=REL-SECRET")))).await;
    let err = call(&test_client(), format!("http://{a}/start?token={ORIGINAL_QUERY_SECRET}")).await.unwrap_err();
    let HttpError::Redirected { target_origin: Some(origin), .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(*origin, format!("http://{a}"));
    let text = err.to_string();
    assert!(
        !text.contains("REL-SECRET") && !text.contains("/other") && !text.contains(ORIGINAL_QUERY_SECRET),
        "{text}"
    );
}

#[tokio::test]
async fn a_scheme_relative_location_takes_the_request_scheme_and_the_new_host() {
    let err = redirect_result(302, Some(HeaderValue::from_static("//elsewhere.invalid/x"))).await.unwrap_err();
    assert!(
        matches!(&err, HttpError::Redirected { target_origin: Some(o), .. } if o == "http://elsewhere.invalid"),
        "{err:?}"
    );
}

#[tokio::test]
async fn every_3xx_status_is_redirected_including_300_304_and_the_307_308_pair() {
    for status in [300u16, 301, 302, 303, 304, 305, 307, 308, 399] {
        let err = redirect_result(status, Some(HeaderValue::from_static("http://elsewhere.invalid/x")))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, HttpError::Redirected { status: s, target_origin: Some(_) } if *s == status),
            "{status}: {err:?}"
        );
    }
}

#[tokio::test]
async fn a_304_with_no_location_is_still_redirected_not_an_empty_success() {
    let err = redirect_result(304, None).await.unwrap_err();
    assert!(
        matches!(
            err,
            HttpError::Redirected {
                status: 304,
                target_origin: None
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_3xx_without_a_location_header_has_no_target_origin_and_says_it_could_not_read_one() {
    let err = redirect_result(302, None).await.unwrap_err();
    assert!(
        matches!(
            &err,
            HttpError::Redirected {
                status: 302,
                target_origin: None
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("could not read"), "{err}");
}

#[tokio::test]
async fn an_unparseable_or_non_text_location_has_no_target_origin() {
    for raw in [&b"http://[::1"[..], &b"http://exa mple.invalid:notaport/"[..], &[0xff, 0xfe, b'x'][..]] {
        let err = redirect_result(302, Some(HeaderValue::from_bytes(raw).unwrap())).await.unwrap_err();
        assert!(matches!(&err, HttpError::Redirected { target_origin: None, .. }), "{raw:?}: {err:?}");
        assert!(err.to_string().contains("could not read"), "{err}");
    }
}

#[tokio::test]
async fn a_location_with_userinfo_path_query_and_fragment_yields_only_scheme_host_and_port() {
    let err = redirect_result(
        302,
        Some(HeaderValue::from_static("http://alice:hunter2@host.invalid:8080/p/a/t/h?k=QSECRET#FRAGSECRET")),
    )
    .await
    .unwrap_err();
    let HttpError::Redirected { target_origin: Some(origin), .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(origin, "http://host.invalid:8080");
    let text = format!("{err} {err:?}");
    for forbidden in ["alice", "hunter2", "/p/a/t/h", "QSECRET", "FRAGSECRET", "@"] {
        assert!(!text.contains(forbidden), "{forbidden} leaked: {text}");
    }
}

#[tokio::test]
async fn default_ports_and_ipv6_literals_serialise_as_a_url_origin_does() {
    let cases = [
        ("https://host.invalid:443/x", "https://host.invalid"),
        ("http://host.invalid:80/x", "http://host.invalid"),
        ("http://[::1]:9/x", "http://[::1]:9"),
        ("HTTPS://HOST.INVALID/x", "https://host.invalid"),
    ];
    for (location, expected) in cases {
        let err = redirect_result(302, Some(HeaderValue::from_str(location).unwrap())).await.unwrap_err();
        assert!(
            matches!(&err, HttpError::Redirected { target_origin: Some(o), .. } if o == expected),
            "{location}: {err:?}"
        );
    }
}

#[tokio::test]
async fn a_non_http_scheme_location_gives_no_target_origin() {
    for location in [
        "ftp://host.invalid/x",
        "javascript:alert(1)",
        "data:text/plain,SECRET",
        "file:///etc/passwd",
        "ws://host.invalid/",
    ] {
        let err = redirect_result(302, Some(HeaderValue::from_str(location).unwrap())).await.unwrap_err();
        assert!(matches!(&err, HttpError::Redirected { target_origin: None, .. }), "{location}: {err:?}");
        assert!(!err.to_string().contains("SECRET"));
    }
}

#[tokio::test]
async fn a_very_long_location_host_is_capped_at_two_hundred_characters() {
    let host = (0..8).map(|_| "a".repeat(50)).collect::<Vec<_>>().join(".");
    let err = redirect_result(302, Some(HeaderValue::from_str(&format!("http://{host}.invalid/x")).unwrap()))
        .await
        .unwrap_err();
    let HttpError::Redirected { target_origin: Some(origin), .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(origin.chars().count(), 200);
    assert!(origin.starts_with("http://aaaa"), "{origin}");
}

#[tokio::test]
async fn a_404_is_still_an_upstream_status_even_when_it_carries_a_location_header() {
    let a = spawn_fixed(|| status_with_location(404, Some(HeaderValue::from_static("http://elsewhere.invalid/")))).await;
    let err = call(&test_client(), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::UpstreamStatus(404)), "{err:?}");
}

#[tokio::test]
async fn a_redirects_body_is_never_read_even_if_it_never_ends() {
    let a = spawn_fixed(|| {
        Response::builder()
            .status(302)
            .header(header::LOCATION, "http://elsewhere.invalid/x")
            .body(endless_chunks())
            .unwrap()
    })
    .await;
    let started = Instant::now();
    let err = call(&test_client(), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::Redirected { status: 302, .. }), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

// ---------------------------------------------------------------------------------------------
// size cap
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_declared_content_length_far_above_the_limit_fails_before_any_body_bytes_arrive() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1073741824\r\n\r\n".to_vec();
    let a = spawn_raw(head, RawEnd::HoldOpen).await;
    let started = Instant::now();
    let err = call(&HttpClient::for_tests_with_limit(1024 * 1024), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::ResponseTooLarge { limit } if limit == 1024 * 1024), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "must not wait for the (never-sent) body: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn an_endless_chunked_body_is_cut_off_once_it_passes_the_limit() {
    let a = spawn_fixed(|| Response::builder().header(header::CONTENT_TYPE, "application/json").body(endless_chunks()).unwrap()).await;
    let started = Instant::now();
    let err = call(&HttpClient::for_tests_with_limit(1024 * 1024), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::ResponseTooLarge { limit } if limit == 1024 * 1024), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_body_of_exactly_the_limit_succeeds_with_or_without_a_content_length() {
    let limit = 2048usize;
    let client = HttpClient::for_tests_with_limit(limit as u64);
    let with_length = spawn_fixed(move || Response::new(Body::from(padded_json(limit)))).await;
    assert_eq!(call(&client, format!("http://{with_length}/x")).await.unwrap(), serde_json::json!({ "a": 1 }));

    let no_length = spawn_fixed(move || Response::new(chunked(vec![padded_json(limit)]))).await;
    assert_eq!(call(&client, format!("http://{no_length}/x")).await.unwrap(), serde_json::json!({ "a": 1 }));

    let split = spawn_fixed(move || {
        let whole = padded_json(limit);
        Response::new(chunked(vec![whole[..1000].to_vec(), whole[1000..].to_vec()]))
    })
    .await;
    assert_eq!(call(&client, format!("http://{split}/x")).await.unwrap(), serde_json::json!({ "a": 1 }));
}

#[tokio::test]
async fn one_byte_over_the_limit_fails_with_a_content_length_and_without_one() {
    let limit = 2048usize;
    let client = HttpClient::for_tests_with_limit(limit as u64);
    let with_length = spawn_fixed(move || Response::new(Body::from(padded_json(limit + 1)))).await;
    let err = call(&client, format!("http://{with_length}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::ResponseTooLarge { limit: 2048 }), "{err:?}");

    let no_length = spawn_fixed(move || Response::new(chunked(vec![padded_json(limit + 1)]))).await;
    let err = call(&client, format!("http://{no_length}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::ResponseTooLarge { limit: 2048 }), "{err:?}");

    let split = spawn_fixed(move || {
        let whole = padded_json(limit + 1);
        Response::new(chunked(vec![whole[..1024].to_vec(), whole[1024..].to_vec()]))
    })
    .await;
    let err = call(&client, format!("http://{split}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::ResponseTooLarge { limit: 2048 }), "{err:?}");
}

#[tokio::test]
async fn a_content_length_that_lies_low_is_bounded_by_the_declared_length_and_never_panics() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{\"a\":1}".to_vec();
    let a = spawn_raw(head, RawEnd::HoldOpen).await;
    let err = call(&test_client(), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::InvalidJson(_)), "only the 3 declared bytes are the body: {err:?}");
}

#[tokio::test]
async fn a_content_length_that_lies_high_ends_in_a_body_read_error_not_a_hang_or_a_panic() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"a\":1}".to_vec();
    let a = spawn_raw(head, RawEnd::Close).await;
    let started = Instant::now();
    let err = call(&HttpClient::for_tests_with_limit(1024 * 1024), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::BodyRead(_)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_body_read_error_message_carries_no_url() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{".to_vec();
    let a = spawn_raw(head, RawEnd::Close).await;
    let err = call(&test_client(), format!("http://{a}/x?token=BODYSECRET")).await.unwrap_err();
    let text = err.to_string();
    assert!(matches!(err, HttpError::BodyRead(_)), "{text}");
    assert!(!text.contains("BODYSECRET") && !text.contains("token="), "{text}");
}

#[tokio::test]
async fn the_body_of_an_error_status_is_never_read_so_an_endless_500_still_answers_promptly() {
    let a = spawn_fixed(|| Response::builder().status(500).body(endless_chunks()).unwrap()).await;
    let started = Instant::now();
    let err = call(&HttpClient::for_tests_with_limit(1024), format!("http://{a}/x")).await.unwrap_err();
    assert!(matches!(err, HttpError::UpstreamStatus(500)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_204_and_an_empty_200_are_still_invalid_json_as_before() {
    let a = spawn_fixed(|| StatusCode::NO_CONTENT.into_response()).await;
    assert!(matches!(call(&test_client(), format!("http://{a}/x")).await, Err(HttpError::InvalidJson(_))));
    let b = spawn_fixed(|| Response::new(Body::empty())).await;
    assert!(matches!(call(&test_client(), format!("http://{b}/x")).await, Err(HttpError::InvalidJson(_))));
}

#[tokio::test]
async fn a_small_response_under_the_limit_is_unaffected() {
    let a = spawn_fixed(|| axum::Json(serde_json::json!({ "data": { "n": 5 } })).into_response()).await;
    let mut request = get_request(format!("http://{a}/x"));
    request.response_path = Some("data".to_string());
    let value = execute(&HttpClient::for_tests_with_limit(1024), &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new())
        .await
        .unwrap();
    assert_eq!(value, serde_json::json!({ "n": 5 }));
}

// ---------------------------------------------------------------------------------------------
// no compression negotiation
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn no_accept_encoding_header_is_ever_sent() {
    let capture = Arc::new(Capture::default());
    let a = spawn(Router::new().fallback(capture_handler).with_state(capture.clone())).await;
    call(&test_client(), format!("http://{a}/x")).await.unwrap();
    let headers = capture.headers.lock().unwrap();
    assert!(
        headers.iter().any(|(n, _)| n == "host"),
        "sanity: the capture must have seen the request: {headers:?}"
    );
    assert!(!headers.iter().any(|(n, _)| n == "accept-encoding"), "{headers:?}");
}

#[tokio::test]
async fn a_response_claiming_a_content_encoding_is_not_decoded_by_the_client() {
    let a = spawn_fixed(|| {
        Response::builder()
            .header(header::CONTENT_ENCODING, "gzip")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"plain":true}"#))
            .unwrap()
    })
    .await;
    // A client with a gzip decoder compiled in would try to inflate this plain text and fail.
    assert_eq!(call(&test_client(), format!("http://{a}/x")).await.unwrap(), serde_json::json!({ "plain": true }));
}

// ---------------------------------------------------------------------------------------------
// credential redaction in transport errors
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_refused_connection_error_never_contains_the_url_or_its_query_string() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let err = call(&test_client(), format!("http://127.0.0.1:{port}/x?token=SECRET")).await.unwrap_err();
    let HttpError::Request(message) = &err else { panic!("{err:?}") };
    assert!(!message.contains("SECRET") && !message.contains("token="), "{message}");
    assert!(!message.contains(&format!("127.0.0.1:{port}/x")), "{message}");
    let text = format!("{err} {err:?}");
    assert!(!text.contains("SECRET"), "{text}");
}

#[tokio::test]
async fn a_substituted_credential_in_the_url_never_appears_in_a_connection_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let request = get_request(format!("http://127.0.0.1:{port}/introspect?token={{{{token}}}}"));
    let params = HashMap::from([("token".to_string(), SqlValue::Text("TOPSECRET-CRED".to_string()))]);
    let err = execute(&test_client(), &request, &params, &HashSet::new(), &HeaderMap::new()).await.unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(!text.contains("TOPSECRET-CRED"), "{text}");
}

#[tokio::test]
async fn a_request_timeout_error_never_contains_the_url_either() {
    let a = spawn(Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        "{}"
    }))
    .await;
    let mut request = get_request(format!("http://{a}/slow?token=TIMEOUTSECRET"));
    request.timeout_ms = 100;
    let err = execute(&test_client(), &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new())
        .await
        .unwrap_err();
    let HttpError::Request(message) = &err else { panic!("{err:?}") };
    assert!(!message.contains("TIMEOUTSECRET") && !message.contains("/slow"), "{message}");
}

/// A `reqwest::Error` whose source chain carries a very long multi-byte message: a decode error naming an unknown field.
#[tokio::test]
async fn a_long_multi_byte_error_chain_is_truncated_to_512_bytes_on_a_char_boundary() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}

    let key = "é".repeat(1000);
    let body = serde_json::json!({ key: 1 }).to_string();
    let a = spawn_fixed(move || Response::new(Body::from(body.clone()))).await;
    let response = reqwest::Client::new().get(format!("http://{a}/x?token=DECODESECRET")).send().await.unwrap();
    let error = response.json::<Empty>().await.err().expect("an unknown field must fail to decode");

    let described = describe_reqwest_error(error);
    assert!(described.len() <= REQUEST_ERROR_MAX_BYTES, "{}", described.len());
    assert!(
        described.len() >= REQUEST_ERROR_MAX_BYTES - 1,
        "a 2-byte char boundary can cost at most one byte: {}",
        described.len()
    );
    assert!(described.contains("é"));
    assert!(!described.contains("DECODESECRET"));
}

#[test]
fn a_short_error_message_is_returned_whole() {
    let error = reqwest::Client::new().get("http://[::1").build().unwrap_err();
    let described = describe_reqwest_error(error);
    assert!(!described.is_empty() && described.len() < REQUEST_ERROR_MAX_BYTES, "{described}");
}

// ---------------------------------------------------------------------------------------------
// the dot-segment refusal precedes any network activity
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_dot_dot_template_value_is_refused_and_the_server_is_never_contacted() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let a = spawn(Router::new().fallback(move || {
        let h = h.clone();
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            "{}"
        }
    }))
    .await;
    for value in ["..", ".", "..."] {
        let request = get_request(format!("http://{a}/items/{{{{id}}}}/x"));
        let params = HashMap::from([("id".to_string(), SqlValue::Text(value.to_string()))]);
        let err = execute(&test_client(), &request, &params, &HashSet::new(), &HeaderMap::new()).await.unwrap_err();
        assert!(matches!(err, HttpError::Request(_)), "{value}: {err:?}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------------------------
// responsePath (take_path) behaviour
// ---------------------------------------------------------------------------------------------

#[test]
fn take_path_walks_several_levels_and_moves_the_subtree_out() {
    let mut body = serde_json::json!({ "a": { "b": { "c": [1, 2, 3] } }, "other": 1 });
    assert_eq!(take_path(&mut body, "a.b.c"), Some(serde_json::json!([1, 2, 3])));
    assert_eq!(body["other"], 1, "the rest of the document is untouched");
}

#[test]
fn take_path_reports_a_missing_segment_at_any_depth_as_none() {
    let mut body = serde_json::json!({ "a": { "b": 1 } });
    assert_eq!(take_path(&mut body, "missing"), None);
    assert_eq!(take_path(&mut body, "a.missing"), None);
    assert_eq!(take_path(&mut body, "a.b.deeper"), None, "descending into a scalar finds nothing");
    assert_eq!(body, serde_json::json!({ "a": { "b": 1 } }), "a failed lookup leaves the document intact");
}

#[test]
fn take_path_does_not_index_arrays_by_position_exactly_as_the_previous_navigate_did() {
    let mut body = serde_json::json!({ "items": [{ "v": 1 }, { "v": 2 }] });
    assert_eq!(take_path(&mut body, "items.0"), None);
    assert_eq!(take_path(&mut body, "items.0.v"), None);
    assert_eq!(take_path(&mut body, "items"), Some(serde_json::json!([{ "v": 1 }, { "v": 2 }])));
}

#[test]
fn take_path_returns_a_json_null_value_as_some_null_not_as_missing() {
    let mut body = serde_json::json!({ "a": null });
    assert_eq!(take_path(&mut body, "a"), Some(Value::Null));
}

#[test]
fn take_path_treats_an_empty_path_as_the_empty_key_lookup() {
    let mut body = serde_json::json!({ "a": 1 });
    assert_eq!(take_path(&mut body, ""), None);
    let mut with_empty_key = serde_json::json!({ "": 7 });
    assert_eq!(take_path(&mut with_empty_key, ""), Some(serde_json::json!(7)));
}

#[tokio::test]
async fn a_nested_response_path_a_missing_one_and_a_null_one_through_a_real_server() {
    let a = spawn_fixed(|| axum::Json(serde_json::json!({ "data": { "price": { "amount": 5 }, "nothing": null } })).into_response()).await;
    let run = |path: &str| {
        let mut request = get_request(format!("http://{a}/x"));
        request.response_path = Some(path.to_string());
        async move { execute(&test_client(), &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new()).await }
    };
    assert_eq!(run("data.price").await.unwrap(), serde_json::json!({ "amount": 5 }));
    assert!(matches!(run("data.nope").await, Err(HttpError::ResponsePathNotFound(p)) if p == "data.nope"));
    assert_eq!(run("data.nothing").await.unwrap(), Value::Null);
}

// ---------------------------------------------------------------------------------------------
// the client type
// ---------------------------------------------------------------------------------------------

#[test]
fn the_default_settings_build_a_client_with_the_ten_mebibyte_limit_and_it_is_clone() {
    fn assert_clone<T: Clone>() {}
    assert_clone::<HttpClient>();
    let client = build_http_client(&HttpClientSettings::default()).expect("default settings must build");
    assert_eq!(client.max_response_bytes, 10 * 1024 * 1024);
    assert_eq!(client.clone().max_response_bytes, 10 * 1024 * 1024);
    assert_eq!(HttpClient::for_tests_with_limit(4096).max_response_bytes, 4096);
    assert_eq!(HTTP_CONNECT_TIMEOUT, Duration::from_secs(5));
}
