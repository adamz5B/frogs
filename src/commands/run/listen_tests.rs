//! The listen address (`host`) and operational-route restriction (`operationalAccess`) at startup
//! (security fix plan 03): the pure decision table, refusals that leave no side effects, a real bind, and the banner.

use super::*;
use std::net::{Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

fn tempdir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "frogs-run-listen-{}-{}-{n}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn server_with_host(host: Option<&str>) -> ServerConfig {
    ServerConfig {
        host: host.map(str::to_string),
        ..ServerConfig::default()
    }
}

fn web_with_host(host: Option<&str>) -> WebServeConfig {
    let json = match host {
        Some(host) => format!(r#"{{ "startPage": "index.html", "host": "{host}" }}"#),
        None => r#"{ "startPage": "index.html" }"#.to_string(),
    };
    serde_json::from_str(&json).unwrap()
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

// ------------------------------------------------------------------- listen_decision table

#[test]
fn a_single_role_or_no_config_at_all_binds_every_ipv4_interface_when_host_is_missing() {
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    assert_eq!(listen_decision(Some(&server_with_host(None)), None).unwrap().ip, any);
    assert_eq!(listen_decision(None, Some(&web_with_host(None))).unwrap().ip, any);
    assert_eq!(listen_decision(None, None).unwrap().ip, any);
}

#[test]
fn a_single_role_uses_its_own_host_and_refuses_an_unparseable_one() {
    assert_eq!(
        listen_decision(Some(&server_with_host(Some("::1"))), None).unwrap().ip,
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    assert_eq!(listen_decision(None, Some(&web_with_host(Some("localhost")))).unwrap().ip, v4(127, 0, 0, 1));
    assert!(listen_decision(Some(&server_with_host(Some("example.com"))), None).is_err());
    let message = listen_decision(None, Some(&web_with_host(Some("example.com")))).unwrap_err();
    assert!(message.contains("webserve.json"), "{message}");
}

#[test]
fn both_roles_with_a_web_host_but_no_server_host_is_refused_with_a_message_about_setting_host_in_server_json() {
    let message = listen_decision(Some(&server_with_host(None)), Some(&web_with_host(Some("127.0.0.1")))).unwrap_err();
    assert!(message.contains("config/server.json") && message.contains("host"), "{message}");
}

#[test]
fn both_roles_with_an_unparseable_web_host_is_refused() {
    let message = listen_decision(Some(&server_with_host(Some("127.0.0.1"))), Some(&web_with_host(Some("not-an-ip")))).unwrap_err();
    assert!(message.contains("webserve.json"), "{message}");
}

#[test]
fn both_roles_with_differing_hosts_is_refused_when_the_server_host_is_not_loopback() {
    let message = listen_decision(Some(&server_with_host(Some("192.168.1.5"))), Some(&web_with_host(Some("10.0.0.5")))).unwrap_err();
    assert!(message.contains("192.168.1.5") && message.contains("10.0.0.5"), "{message}");
    // Even a web host that is narrower than the server's is refused: the two files disagree and neither is loopback-safe.
    assert!(listen_decision(Some(&server_with_host(Some("0.0.0.0"))), Some(&web_with_host(Some("127.0.0.1")))).is_err());
}

#[test]
fn both_roles_with_a_loopback_server_host_and_a_wider_web_host_start_loopback_with_exactly_one_note() {
    let decision = listen_decision(Some(&server_with_host(Some("127.0.0.1"))), Some(&web_with_host(Some("0.0.0.0")))).unwrap();
    assert_eq!(decision.ip, v4(127, 0, 0, 1));
    assert_eq!(decision.notes.len(), 1, "{:?}", decision.notes);
    assert!(decision.notes[0].contains("0.0.0.0") && decision.notes[0].contains("ignored"), "{:?}", decision.notes);
}

#[test]
fn both_roles_with_server_ipv6_loopback_and_web_ipv4_loopback_is_a_note_not_a_refusal() {
    let decision = listen_decision(Some(&server_with_host(Some("::1"))), Some(&web_with_host(Some("127.0.0.1")))).unwrap();
    assert_eq!(decision.ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(decision.notes.len(), 1);
}

#[test]
fn both_roles_with_no_web_host_use_the_server_host_silently() {
    let decision = listen_decision(Some(&server_with_host(Some("192.168.1.5"))), Some(&web_with_host(None))).unwrap();
    assert_eq!(decision.ip, v4(192, 168, 1, 5));
    assert!(decision.notes.is_empty());
    let decision = listen_decision(Some(&server_with_host(None)), Some(&web_with_host(None))).unwrap();
    assert_eq!(decision.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert!(decision.notes.is_empty());
}

#[test]
fn both_roles_with_equal_hosts_spelled_differently_give_no_note() {
    let decision = listen_decision(Some(&server_with_host(Some("127.0.0.1"))), Some(&web_with_host(Some(" LOCALHOST ")))).unwrap();
    assert_eq!(decision.ip, v4(127, 0, 0, 1));
    assert!(decision.notes.is_empty(), "{:?}", decision.notes);
    let decision = listen_decision(Some(&server_with_host(Some("10.1.2.3"))), Some(&web_with_host(Some("10.1.2.3")))).unwrap();
    assert!(decision.notes.is_empty());
}

#[test]
fn resolve_listen_turns_a_refusal_into_invalid_input_and_passes_a_good_decision_through() {
    let error = resolve_listen(Some(&server_with_host(Some("example.com"))), None).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(resolve_listen(Some(&server_with_host(Some("127.0.0.1"))), None).unwrap().ip, v4(127, 0, 0, 1));
}

// ------------------------------------------------------------------- refusals have no side effects

/// A project whose `connections.json` would create `<root>/should-not-exist.sqlite` if anything connected.
struct Fx {
    root: PathBuf,
}

impl Fx {
    fn new(server_json: &str, web_json: Option<&str>) -> Fx {
        let root = tempdir();
        let api = root.join("api");
        for dir in ["config/errors", "security", "datasources/endpoints"] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api.join("config/server.json"), server_json).unwrap();
        std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
        std::fs::write(
            api.join("config/connections.json"),
            format!(
                r#"{{ "main": {{ "driver": "sqlite", "database": "{}" }} }}"#,
                root.join("should-not-exist.sqlite").display().to_string().replace('\\', "/")
            ),
        )
        .unwrap();
        std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
        if let Some(web_json) = web_json {
            std::fs::write(root.join("webserve.json"), web_json).unwrap();
            std::fs::write(root.join("index.html"), "<html></html>").unwrap();
        }
        Fx { root }
    }

    fn assert_nothing_happened(&self) {
        assert!(!pidfile::path(&self.root).exists(), "a refused start must not write .frogs/run.json");
        assert!(
            !self.root.join("should-not-exist.sqlite").exists(),
            "a refused start must not have connected to anything"
        );
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn a_bad_host_refuses_router_assembly_with_invalid_input_and_touches_nothing() {
    let fx = Fx::new(r#"{ "host": "example.com" }"#, None);
    let error = build_api_router(&fx.root, false).await.map(|_| ()).expect_err("a bad host must refuse");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    fx.assert_nothing_happened();
}

#[tokio::test]
async fn a_web_host_without_a_server_host_refuses_router_assembly_before_connecting() {
    let fx = Fx::new("{}", Some(r#"{ "startPage": "index.html", "host": "127.0.0.1" }"#));
    let error = build_api_router(&fx.root, true).await.map(|_| ()).expect_err("must refuse");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("config/server.json"), "{error}");
    fx.assert_nothing_happened();
}

#[test]
fn precheck_security_for_service_refuses_a_bad_host_with_invalid_input_before_anything_else() {
    let fx = Fx::new(r#"{ "host": "example.com" }"#, None);
    let error = precheck_security_for_service(&fx.root).expect_err("must refuse");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    fx.assert_nothing_happened();
}

#[test]
fn precheck_security_for_service_refuses_a_web_host_next_to_a_server_json_without_one() {
    let fx = Fx::new("{}", Some(r#"{ "startPage": "index.html", "host": "127.0.0.1" }"#));
    let error = precheck_security_for_service(&fx.root).expect_err("must refuse");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    fx.assert_nothing_happened();
}

#[test]
fn precheck_security_for_service_refuses_a_bad_host_in_a_web_only_project() {
    let root = tempdir();
    std::fs::write(root.join("webserve.json"), r#"{ "startPage": "index.html", "host": "example.com" }"#).unwrap();
    std::fs::write(root.join("index.html"), "<html></html>").unwrap();
    let error = precheck_security_for_service(&root).expect_err("must refuse");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn run_direct_refuses_a_bad_host_before_the_pidfile_or_any_connection() {
    let fx = Fx::new(r#"{ "host": "example.com" }"#, None);
    let error = run_direct_with_shutdown(&fx.root, async {}).await.expect_err("must refuse");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    fx.assert_nothing_happened();
}

#[tokio::test]
async fn a_valid_both_role_host_pair_builds_the_router_and_reports_the_server_host() {
    let fx = Fx::new(r#"{ "host": "127.0.0.1" }"#, Some(r#"{ "startPage": "index.html", "host": "localhost" }"#));
    let (_, _, _, listen) = build_api_router_with_protected(&fx.root, true).await.expect("equal hosts are fine");
    assert_eq!(listen.ip, v4(127, 0, 0, 1));
    assert!(listen.notes.is_empty());
    // Control for `assert_nothing_happened`: a start that is not refused really does create the database file.
    assert!(
        fx.root.join("should-not-exist.sqlite").exists(),
        "the fixture's connection must be one that a real start creates"
    );
}

// ------------------------------------------------------------------- bind

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn serve_on(root: &Path, ip: IpAddr, port: u16) -> tokio::task::JoinHandle<io::Result<()>> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    // Leak the sender into the task so the server runs until the test process ends the runtime.
    let root = root.to_path_buf();
    let router = Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    tokio::spawn(async move {
        let _keep = tx;
        serve(&root, router, ip, port, &TlsConfig::default(), &root, false, async {
            let _ = rx.await;
        })
        .await
    })
}

async fn wait_until_listening(port: u16) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server never started listening on {port}");
}

#[tokio::test]
async fn serving_on_loopback_accepts_a_loopback_connection_and_refuses_the_machines_other_address() {
    let root = tempdir();
    let port = free_port();
    let task = serve_on(&root, v4(127, 0, 0, 1), port).await;
    wait_until_listening(port).await;

    let body = reqwest::get(format!("http://127.0.0.1:{port}/ping")).await.unwrap().text().await.unwrap();
    assert_eq!(body, "pong");

    // Opportunistic: find an address of this machine that is not loopback by asking the OS which source it would use.
    let outbound = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and_then(|_| s.local_addr()));
    match outbound {
        Ok(local) if !local.ip().is_loopback() && !local.ip().is_unspecified() => {
            let target = SocketAddr::new(local.ip(), port);
            let result = tokio::task::spawn_blocking(move || TcpStream::connect_timeout(&target, Duration::from_millis(1500)))
                .await
                .unwrap();
            assert!(result.is_err(), "a loopback-bound listener must not accept connections on {target}");
        }
        other => eprintln!("skipping the non-loopback half: no usable outbound address ({other:?})"),
    }

    task.abort();
    let _ = std::fs::remove_dir_all(&root);
}

// ------------------------------------------------------------------- banner

#[test]
fn operational_routes_display_marks_readyz_and_metrics_as_localhost_only_when_gated_and_never_healthz() {
    let gated: ServerConfig = serde_json::from_str(r#"{ "operationalAccess": "localhost" }"#).unwrap();
    let shown = operational_routes_display(&gated);
    assert!(shown.contains(&"/healthz".to_string()), "{shown:?}");
    assert!(shown.contains(&"/readyz (localhost only)".to_string()), "{shown:?}");
    assert!(shown.contains(&"/metrics (localhost only)".to_string()), "{shown:?}");

    let open = operational_routes_display(&ServerConfig::default());
    assert!(open.iter().all(|r| !r.contains("localhost only")), "{open:?}");
}
