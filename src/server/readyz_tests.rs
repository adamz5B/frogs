//! `/readyz` hardening (fixed body, single-flight cache, bounded pings) and the shared `localhost_gate`
//! (security fix plan 03, parts B and C). A child module of `server`, so it can reach the private gate helpers.

use super::*;
use axum::extract::ConnectInfo;
use std::sync::atomic::AtomicUsize;

/// Counts every ping; optionally fails, hangs forever, or sleeps first.
#[derive(Debug)]
struct ProbeDriver {
    calls: Arc<AtomicUsize>,
    mode: Mode,
}

#[derive(Debug, Clone, Copy)]
enum Mode {
    Ok,
    OkAfter(Duration),
    Fail,
    Hang,
}

#[async_trait::async_trait]
impl SqlDriver for ProbeDriver {
    async fn query(&self, _script: &str, _params: &HashMap<String, crate::sql::SqlValue>) -> Result<Vec<crate::sql::SqlRow>, crate::sql::SqlError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            Mode::Ok => Ok(vec![]),
            Mode::OkAfter(delay) => {
                tokio::time::sleep(delay).await;
                Ok(vec![])
            }
            Mode::Fail => Err(crate::sql::SqlError::ConnectionFailed(
                "dial tcp db.internal.corp:5432 user=svc_admin database=payroll refused".to_string(),
            )),
            Mode::Hang => std::future::pending().await,
        }
    }
}

type Drivers = Arc<HashMap<String, Box<dyn SqlDriver>>>;

fn drivers(entries: &[(&str, Mode)]) -> (Drivers, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut map: HashMap<String, Box<dyn SqlDriver>> = HashMap::new();
    for (name, mode) in entries {
        map.insert(
            name.to_string(),
            Box::new(ProbeDriver {
                calls: calls.clone(),
                mode: *mode,
            }),
        );
    }
    (Arc::new(map), calls)
}

async fn spawn(router: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    addr
}

async fn spawn_with_connect_info(router: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    addr
}

/// One in-process request with an injected peer address (or none).
async fn call(router: &Router, path: &str, peer: Option<&str>) -> (StatusCode, String) {
    let mut req = Request::builder().uri(path).body(axum::body::Body::empty()).unwrap();
    if let Some(peer) = peer {
        req.extensions_mut().insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    }
    let mut service = router.clone();
    let response = tower_service::Service::call(&mut service, req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

// ---- body ----

#[tokio::test]
async fn a_failing_connection_gives_exactly_not_ready_with_neither_the_connection_name_nor_the_driver_text() {
    let (map, _) = drivers(&[("payroll-primary", Mode::Fail)]);
    let addr = spawn(readyz_router(map, Duration::from_secs(5), false)).await;
    let response = reqwest::get(format!("http://{addr}/readyz")).await.unwrap();
    assert_eq!(response.status(), 503);
    let body = response.text().await.unwrap();
    assert_eq!(body, "not ready");
    for leak in ["payroll", "db.internal", "svc_admin", "5432", "refused"] {
        assert!(!body.contains(leak), "{leak} leaked into {body}");
    }
}

#[tokio::test]
async fn a_healthy_set_of_connections_gives_exactly_ready() {
    let (map, calls) = drivers(&[("a", Mode::Ok), ("b", Mode::Ok)]);
    let addr = spawn(readyz_router(map, Duration::from_secs(5), false)).await;
    let response = reqwest::get(format!("http://{addr}/readyz")).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ready");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "every connection is pinged once per round");
}

// ---- cache / single-flight ----

#[tokio::test]
async fn one_hundred_concurrent_requests_ping_the_driver_at_most_twice() {
    let (map, calls) = drivers(&[("db", Mode::OkAfter(Duration::from_millis(30)))]);
    let addr = spawn(readyz_router(map, Duration::from_secs(5), false)).await;
    let client = reqwest::Client::new();
    let mut tasks = Vec::new();
    for _ in 0..100 {
        let client = client.clone();
        tasks.push(tokio::spawn(
            async move { client.get(format!("http://{addr}/readyz")).send().await.unwrap().status() },
        ));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), 200);
    }
    let pings = calls.load(Ordering::SeqCst);
    assert!((1..=2).contains(&pings), "expected at most 2 pings, saw {pings}");
}

#[tokio::test]
async fn two_checks_inside_the_ttl_ping_once_and_a_check_after_it_pings_again() {
    let (map, calls) = drivers(&[("db", Mode::Ok)]);
    let state = ReadyzState::new(map, Duration::from_secs(5), Duration::from_millis(50));
    assert!(state.check().await);
    assert!(state.check().await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(state.check().await);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_cached_failure_is_also_reused_within_the_ttl() {
    let (map, calls) = drivers(&[("db", Mode::Fail)]);
    let state = ReadyzState::new(map, Duration::from_secs(5), Duration::from_secs(30));
    assert!(!state.check().await);
    assert!(!state.check().await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

// ---- timeouts ----

#[tokio::test]
async fn a_driver_that_never_returns_gives_503_within_the_ping_timeout() {
    let (map, _) = drivers(&[("hung", Mode::Hang)]);
    let addr = spawn(readyz_router(map, Duration::from_millis(200), false)).await;
    let started = Instant::now();
    let response = reqwest::get(format!("http://{addr}/readyz")).await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.text().await.unwrap(), "not ready");
    assert!(started.elapsed() < Duration::from_secs(1), "took {:?}", started.elapsed());
}

#[tokio::test]
async fn fifty_concurrent_requests_against_a_hanging_driver_all_answer_503_not_ready_quickly() {
    let (map, _) = drivers(&[("hung", Mode::Hang)]);
    let addr = spawn(readyz_router(map, Duration::from_millis(200), false)).await;
    let client = reqwest::Client::new();
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let response = client.get(format!("http://{addr}/readyz")).send().await.unwrap();
            (response.status(), response.text().await.unwrap())
        }));
    }
    for task in tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(status, 503);
        assert_eq!(body, "not ready");
    }
    assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
}

#[tokio::test]
async fn a_hanging_and_a_failing_connection_together_cost_about_one_timeout_not_two() {
    let (map, _) = drivers(&[("hung", Mode::Hang), ("bad", Mode::Fail), ("hung2", Mode::Hang)]);
    let state = ReadyzState::new(map, Duration::from_millis(500), Duration::from_secs(1));
    let started = Instant::now();
    assert!(!state.check().await);
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(450), "returned before the timeout: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(900), "pings were not concurrent: {elapsed:?}");
}

#[tokio::test]
async fn a_probe_whose_lock_wait_elapses_answers_not_ready_and_does_not_poison_the_cache() {
    let (map, calls) = drivers(&[("db", Mode::Ok)]);
    let state = ReadyzState::new(map, Duration::from_millis(100), Duration::from_secs(30));
    {
        let held = state.last.lock().await;
        assert!(!state.check().await, "a probe that cannot get the lock must answer not ready");
        assert!(held.is_none(), "nothing may have been stored");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the timed-out probe never reached the driver");
    assert!(state.check().await, "the next probe, with the lock free, sees a healthy database");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn the_readyz_ping_timeout_ceiling_is_five_seconds() {
    assert_eq!(READYZ_MAX_PING_TIMEOUT_MS, 5000);
}

// ---- gate ----

fn gated_router() -> Router {
    let (map, _) = drivers(&[("db", Mode::Ok)]);
    let metrics = Arc::new(Metrics::new());
    router().merge(readyz_router(map, Duration::from_secs(5), true)).merge(metrics_router(metrics, true))
}

#[tokio::test]
async fn gated_readyz_and_metrics_admit_a_real_loopback_peer() {
    let addr = spawn_with_connect_info(gated_router()).await;
    for path in ["/readyz", "/metrics"] {
        let response = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
        assert_eq!(response.status(), 200, "{path}");
    }
}

#[tokio::test]
async fn gated_readyz_and_metrics_fail_closed_without_connect_info_but_healthz_stays_open() {
    let addr = spawn(gated_router()).await;
    for path in ["/readyz", "/metrics"] {
        let response = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
        assert_eq!(response.status(), 403, "{path}");
        assert!(response.text().await.unwrap().contains("operationalAccess"));
    }
    let healthz = reqwest::get(format!("http://{addr}/healthz")).await.unwrap();
    assert_eq!(healthz.status(), 200);
    assert_eq!(healthz.text().await.unwrap(), "ok");
}

#[tokio::test]
async fn ungated_readyz_and_metrics_answer_without_connect_info() {
    let (map, _) = drivers(&[("db", Mode::Ok)]);
    let metrics = Arc::new(Metrics::new());
    let addr = spawn(
        router()
            .merge(readyz_router(map, Duration::from_secs(5), false))
            .merge(metrics_router(metrics, false)),
    )
    .await;
    for path in ["/readyz", "/metrics", "/healthz"] {
        assert_eq!(reqwest::get(format!("http://{addr}{path}")).await.unwrap().status(), 200, "{path}");
    }
}

#[tokio::test]
async fn the_gate_classifies_injected_peers_including_ipv4_mapped_ipv6() {
    let app = gated_router();
    for (peer, expected) in [
        ("[::ffff:127.0.0.1]:1", StatusCode::OK),
        ("[::ffff:10.0.0.1]:1", StatusCode::FORBIDDEN),
        ("[::1]:1", StatusCode::OK),
        ("127.0.0.1:1", StatusCode::OK),
        ("10.0.0.1:1", StatusCode::FORBIDDEN),
        ("[fe80::1]:1", StatusCode::FORBIDDEN),
        ("[::ffff:0.0.0.0]:1", StatusCode::FORBIDDEN),
    ] {
        for path in ["/readyz", "/metrics"] {
            let (status, body) = call(&app, path, Some(peer)).await;
            assert_eq!(status, expected, "{path} from {peer}");
            if expected == StatusCode::FORBIDDEN {
                assert!(body.contains("operationalAccess"), "the 403 should name the setting: {body}");
            }
        }
    }
    let (status, _) = call(&app, "/healthz", Some("10.0.0.1:1")).await;
    assert_eq!(status, StatusCode::OK, "/healthz is never gated");
}

#[test]
fn is_loopback_peer_canonicalises_only_the_ipv4_mapped_form() {
    let peer = |s: &str| is_loopback_peer(s.parse::<SocketAddr>().unwrap());
    assert!(peer("127.0.0.1:1"));
    assert!(peer("127.5.5.5:1"));
    assert!(peer("[::1]:1"));
    assert!(peer("[::ffff:127.0.0.1]:1"));
    assert!(!peer("[::ffff:10.0.0.1]:1"));
    assert!(!peer("10.0.0.1:1"));
    assert!(!peer("[2001:db8::1]:1"));
    // Not the mapped form: the deprecated IPv4-compatible ::127.0.0.1 is left alone.
    assert!(!peer("[::7f00:1]:1"));
}

#[tokio::test]
async fn the_docs_ui_gate_still_works_and_names_its_own_setting() {
    let doc_router = docs_ui_router(
        crate::config::DocsUiMode::Localhost,
        "docs",
        None,
        Arc::new(crate::security::SecurityConfig::default()),
        vec![],
    );
    let (status, body) = call(&doc_router, "/docs", Some("10.0.0.1:1")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("docsUi.mode"), "{body}");
    let (status, _) = call(&doc_router, "/docs", Some("127.0.0.1:1")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&doc_router, "/docs", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
