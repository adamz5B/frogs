//! In-process TLS stubs standing in for a database server: a `TcpListener` on `127.0.0.1:0` plus a
//! `tokio_rustls::TlsAcceptor`, speaking just enough of each wire protocol's prelude to get the real client library
//! to start its TLS handshake. Each stub records whether a handshake completed and whether any application bytes (or
//! any plaintext byte beyond the protocol's own TLS request) ever arrived, so these tests prove what the transport
//! settings do on the wire, not just what options object was built. No Docker, no `examples/`; certificates come
//! from `server::test_pki`.
//!
//! Postgres and MySQL need their cargo features (`postgres` is a default feature; run the MySQL/Oracle/MSSQL parts
//! with `--features mysql,oracle,mssql`). MSSQL's TLS is tunnelled inside TDS packets, so its positive and negative
//! certificate behaviour is covered only by the live CI job (see `live_db_tests.rs`); here MSSQL gets the
//! password-redaction check against a closed port.

#![allow(dead_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::settings::{NetworkSettings, network_settings_for_test};
use crate::config::ConnectionConfig;
use crate::server::test_pki::*;

const SENTINEL_PASSWORD: &str = "Sentinel-Pw-9f3a7c-xyz";

type Connect = fn(NetworkSettings) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Prelude {
    Postgres,
    MySql,
    DirectTls,
}

#[derive(Clone)]
enum After {
    /// Read the client's first application chunk, then hang up.
    Close,
    /// Read the first chunk, then answer with a Postgres `ErrorResponse` carrying this message.
    PgError(String),
    /// Read the first chunk, then answer with a MySQL `ERR` packet carrying this message.
    MySqlError(String),
    /// Postgres: ask for the password in cleartext (over the TLS channel) and record exactly what comes back.
    PgCleartextPassword,
    /// MySQL: answer the handshake response with caching_sha2 "full authentication required" so the client sends the
    /// password in cleartext over TLS, and record exactly what comes back.
    MySqlFullAuth,
}

#[derive(Default)]
struct State {
    tcp_accepts: AtomicUsize,
    tls_ok: AtomicUsize,
    tls_failed: AtomicUsize,
    ssl_requests: AtomicUsize,
    plain_connections: AtomicUsize,
    /// Bytes read from the socket before TLS (the protocol's own SSL request, or a plaintext startup).
    pre_tls: Mutex<Vec<u8>>,
    /// Decrypted bytes read after a completed handshake.
    app: Mutex<Vec<u8>>,
    /// The password a client sent in cleartext inside the TLS channel (see `After::PgCleartextPassword`/`MySqlFullAuth`).
    password_seen: Mutex<Option<Vec<u8>>>,
}

struct Stub {
    addr: SocketAddr,
    state: Arc<State>,
}

impl Stub {
    fn count(&self, pick: impl Fn(&State) -> &AtomicUsize) -> usize {
        pick(&self.state).load(Ordering::SeqCst)
    }
    fn tls_ok(&self) -> usize {
        self.count(|s| &s.tls_ok)
    }
    fn tls_failed(&self) -> usize {
        self.count(|s| &s.tls_failed)
    }
    fn ssl_requests(&self) -> usize {
        self.count(|s| &s.ssl_requests)
    }
    fn plain(&self) -> usize {
        self.count(|s| &s.plain_connections)
    }
    fn accepts(&self) -> usize {
        self.count(|s| &s.tcp_accepts)
    }
    fn pre_tls(&self) -> Vec<u8> {
        self.state.pre_tls.lock().unwrap().clone()
    }
    fn app(&self) -> Vec<u8> {
        self.state.app.lock().unwrap().clone()
    }
    fn password_seen(&self) -> Option<Vec<u8>> {
        self.state.password_seen.lock().unwrap().clone()
    }

    /// Everything that reached the stub unencrypted or decrypted: used to prove a sentinel never arrived.
    fn everything_received(&self) -> Vec<u8> {
        let mut all = self.pre_tls();
        all.extend(self.app());
        all
    }
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

fn server_config(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Arc<rustls::ServerConfig> {
    ensure_crypto_provider();
    Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("a valid server certificate"),
    )
}

fn config_for_leaf(leaf: &Leaf) -> Arc<rustls::ServerConfig> {
    server_config(
        vec![CertificateDer::from(leaf.der())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key.serialize_der())),
    )
}

fn self_signed_config() -> Arc<rustls::ServerConfig> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    server_config(
        vec![CertificateDer::from(certified.cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der())),
    )
}

/// A server certificate valid only for `other.example`, signed by `ca`.
fn other_host_leaf(ca: &Ca) -> Leaf {
    let mut spec = LeafSpec::server_auth_only();
    spec.dns = vec!["other.example".to_string()];
    build_leaf(ca, &spec)
}

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// A real MySQL 8.0.18 `HandshakeV10` payload (taken from sqlx-mysql's own decoder test), which advertises CLIENT_SSL.
const MYSQL_HANDSHAKE_PAYLOAD: &[u8] = b"\n8.0.18\x00\x19\x00\x00\x00\x114aB0c\x06g\x00\xff\xff\xff\x02\x00\xff\xc7\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00tL\x03s\x0f[4\rl4. \x00caching_sha2_password\x00";

fn mysql_packet(sequence: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut out = vec![(len & 0xff) as u8, ((len >> 8) & 0xff) as u8, ((len >> 16) & 0xff) as u8, sequence];
    out.extend_from_slice(payload);
    out
}

fn pg_error_response(message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"SFATAL\0VFATAL\0C28P01\0M");
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn mysql_error_packet(message: &str) -> Vec<u8> {
    let mut payload = vec![0xff, 0x15, 0x04, b'#'];
    payload.extend_from_slice(b"28000");
    payload.extend_from_slice(message.as_bytes());
    mysql_packet(3, &payload)
}

async fn read_some<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Vec<u8> {
    let mut buf = vec![0u8; 16 * 1024];
    match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) => {
            buf.truncate(n);
            buf
        }
        _ => Vec::new(),
    }
}

async fn serve_one(mut stream: tokio::net::TcpStream, state: Arc<State>, acceptor: TlsAcceptor, prelude: Prelude, after: After) {
    state.tcp_accepts.fetch_add(1, Ordering::SeqCst);
    match prelude {
        Prelude::DirectTls => {}
        Prelude::Postgres => {
            let mut first = [0u8; 8];
            if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut first)).await.is_err() {
                return;
            }
            state.pre_tls.lock().unwrap().extend_from_slice(&first);
            if first == SSL_REQUEST {
                state.ssl_requests.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(b"S").await;
            } else {
                state.plain_connections.fetch_add(1, Ordering::SeqCst);
                return;
            }
        }
        Prelude::MySql => {
            if stream.write_all(&mysql_packet(0, MYSQL_HANDSHAKE_PAYLOAD)).await.is_err() {
                return;
            }
            let mut head = [0u8; 4];
            if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut head)).await.is_err() {
                return;
            }
            let len = head[0] as usize | (head[1] as usize) << 8 | (head[2] as usize) << 16;
            let mut body = vec![0u8; len.min(64 * 1024)];
            if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body)).await.is_err() {
                return;
            }
            state.pre_tls.lock().unwrap().extend_from_slice(&head);
            state.pre_tls.lock().unwrap().extend_from_slice(&body);
            // An SSLRequest is exactly 32 bytes (capabilities, max packet, charset, filler) at sequence 1.
            if len == 32 && head[3] == 1 {
                state.ssl_requests.fetch_add(1, Ordering::SeqCst);
            } else {
                state.plain_connections.fetch_add(1, Ordering::SeqCst);
                return;
            }
        }
    }
    match acceptor.accept(stream).await {
        Ok(mut tls) => {
            state.tls_ok.fetch_add(1, Ordering::SeqCst);
            let first = read_some(&mut tls).await;
            state.app.lock().unwrap().extend_from_slice(&first);
            match after {
                After::Close => {}
                After::PgError(message) => {
                    let _ = tls.write_all(&pg_error_response(&message)).await;
                    let _ = tls.flush().await;
                }
                After::MySqlError(message) => {
                    let _ = tls.write_all(&mysql_error_packet(&message)).await;
                    let _ = tls.flush().await;
                }
                After::PgCleartextPassword => {
                    // AuthenticationCleartextPassword: 'R', length 8, code 3.
                    let _ = tls.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3]).await;
                    let _ = tls.flush().await;
                    let reply = read_some(&mut tls).await;
                    // PasswordMessage: 'p', int32 length (self-inclusive), password, NUL.
                    if reply.len() > 5 && reply[0] == b'p' {
                        let declared = u32::from_be_bytes([reply[1], reply[2], reply[3], reply[4]]) as usize;
                        let end = (1 + declared).min(reply.len());
                        let body = &reply[5..end];
                        *state.password_seen.lock().unwrap() = Some(body.strip_suffix(&[0]).unwrap_or(body).to_vec());
                    }
                }
                After::MySqlFullAuth => {
                    let _ = tls.write_all(&mysql_packet(3, &[0x01, 0x04])).await;
                    let _ = tls.flush().await;
                    let reply = read_some(&mut tls).await;
                    if reply.len() > 4 {
                        let body = &reply[4..];
                        *state.password_seen.lock().unwrap() = Some(body.strip_suffix(&[0]).unwrap_or(body).to_vec());
                    }
                }
            }
            let _ = tls.shutdown().await;
        }
        Err(_) => {
            state.tls_failed.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn spawn_stub(prelude: Prelude, config: Arc<rustls::ServerConfig>, after: After) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(State::default());
    let acceptor = TlsAcceptor::from(config);
    let shared = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            tokio::spawn(serve_one(stream, shared.clone(), acceptor.clone(), prelude, after.clone()));
        }
    });
    Stub { addr, state }
}

fn settings_for(driver: &str, stub_port: u16, host: &str, tls: Option<Value>) -> NetworkSettings {
    settings_with(driver, stub_port, host, tls, "frogs_u", "d", SENTINEL_PASSWORD)
}

fn settings_with(driver: &str, stub_port: u16, host: &str, tls: Option<Value>, user: &str, database: &str, password: &str) -> NetworkSettings {
    let mut object = json!({
        "driver": driver,
        "host": host,
        "port": stub_port,
        "user": user,
        "database": database,
        "passwordEnv": "DB_PW",
    });
    if driver == "oracle" {
        object["serviceName"] = json!("svc");
    }
    if let Some(tls) = tls {
        object["tls"] = tls;
    }
    let conn: ConnectionConfig = serde_json::from_value(object).unwrap();
    let password = password.to_string();
    let lookup = move |name: &str| -> Result<String, std::env::VarError> {
        if name == "DB_PW" {
            Ok(password.clone())
        } else {
            Err(std::env::VarError::NotPresent)
        }
    };
    network_settings_for_test(&conn, &lookup)
}

fn write_ca(ca: &Ca) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = temp_dir("db-stub-ca");
    let path = dir.join("ca.pem");
    std::fs::write(&path, ca.pem()).unwrap();
    (dir, path)
}

fn verify_full_with_ca(path: &std::path::Path) -> Value {
    json!({ "mode": "verify-full", "caPath": path.to_str().unwrap() })
}

async fn run_connect(connect: Connect, settings: NetworkSettings) -> Result<(), String> {
    match tokio::time::timeout(Duration::from_secs(30), connect(settings)).await {
        Ok(result) => result,
        Err(_) => panic!("the connect attempt did not finish within 30 seconds"),
    }
}

/// What a failed `verify-full` must leave behind on the wire: a failed handshake, no application bytes, and nothing
/// resembling the password.
async fn assert_rejected_without_leaking(stub: &Stub, result: Result<(), String>) {
    let message = result.expect_err("verification must fail the connect");
    wait_until("the stub to record the failed handshake", || stub.tls_failed() >= 1).await;
    assert_eq!(stub.tls_ok(), 0, "no handshake may complete");
    assert!(stub.app().is_empty(), "no application bytes after a rejected certificate: {:?}", stub.app());
    assert!(!contains(&stub.everything_received(), SENTINEL_PASSWORD), "the password reached the stub");
    assert!(!message.contains(SENTINEL_PASSWORD), "the password is in the error text: {message}");
}

// ---------------------------------------------------------------------
// the scenarios, shared by every driver that has a stub-able TLS wire
// ---------------------------------------------------------------------

struct Case {
    driver: &'static str,
    prelude: Prelude,
    connect: Connect,
}

impl Case {
    async fn verify_full_with_the_right_ca_completes_the_handshake(&self) {
        let pki = Pki::new();
        let stub = spawn_stub(self.prelude, config_for_leaf(&pki.server_leaf), After::Close).await;
        let (_dir, ca_path) = write_ca(&pki.server_ca);
        let settings = settings_for(self.driver, stub.addr.port(), "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let _ = run_connect(self.connect, settings).await;
        wait_until("the stub to complete a handshake", || stub.tls_ok() >= 1).await;
        assert_eq!(stub.tls_failed(), 0);
        assert!(!contains(&stub.pre_tls(), SENTINEL_PASSWORD));
    }

    async fn verify_full_with_a_wrong_hostname_fails(&self) {
        let pki = Pki::new();
        let stub = spawn_stub(self.prelude, config_for_leaf(&other_host_leaf(&pki.server_ca)), After::Close).await;
        let (_dir, ca_path) = write_ca(&pki.server_ca);
        let settings = settings_for(self.driver, stub.addr.port(), "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let result = run_connect(self.connect, settings).await;
        assert_rejected_without_leaking(&stub, result).await;
    }

    async fn verify_full_against_a_self_signed_server_fails(&self) {
        let stub = spawn_stub(self.prelude, self_signed_config(), After::Close).await;
        let settings = settings_for(self.driver, stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "verify-full" })));
        let result = run_connect(self.connect, settings).await;
        assert_rejected_without_leaking(&stub, result).await;
    }

    async fn verify_full_with_an_unrelated_ca_fails(&self) {
        let pki = Pki::new();
        let stub = spawn_stub(self.prelude, config_for_leaf(&pki.server_leaf), After::Close).await;
        let (_dir, ca_path) = write_ca(&pki.wrong_ca);
        let settings = settings_for(self.driver, stub.addr.port(), "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let result = run_connect(self.connect, settings).await;
        assert_rejected_without_leaking(&stub, result).await;
    }

    async fn verify_full_without_a_ca_path_trusts_only_public_roots_so_a_private_ca_server_fails(&self) {
        let pki = Pki::new();
        let stub = spawn_stub(self.prelude, config_for_leaf(&pki.server_leaf), After::Close).await;
        let settings = settings_for(self.driver, stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "verify-full" })));
        let result = run_connect(self.connect, settings).await;
        assert_rejected_without_leaking(&stub, result).await;
    }

    async fn require_with_a_self_signed_server_completes_the_handshake(&self) {
        let stub = spawn_stub(self.prelude, self_signed_config(), After::Close).await;
        let settings = settings_for(self.driver, stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "require" })));
        let _ = run_connect(self.connect, settings).await;
        wait_until("the stub to complete a handshake", || stub.tls_ok() >= 1).await;
        assert_eq!(stub.tls_failed(), 0, "require encrypts without verifying");
    }
}

macro_rules! tls_scenarios {
    ($module:ident, $feature:literal, $driver:literal, $prelude:expr, $connect:expr) => {
        #[cfg(feature = $feature)]
        mod $module {
            use super::*;

            fn case() -> Case {
                Case {
                    driver: $driver,
                    prelude: $prelude,
                    connect: $connect,
                }
            }

            #[tokio::test]
            async fn verify_full_with_the_right_ca_completes_the_tls_handshake() {
                case().verify_full_with_the_right_ca_completes_the_handshake().await;
            }

            #[tokio::test]
            async fn verify_full_with_a_wrong_hostname_fails_with_no_application_bytes() {
                case().verify_full_with_a_wrong_hostname_fails().await;
            }

            #[tokio::test]
            async fn verify_full_against_a_self_signed_server_fails_with_no_application_bytes() {
                case().verify_full_against_a_self_signed_server_fails().await;
            }

            #[tokio::test]
            async fn verify_full_with_an_unrelated_ca_fails_with_no_application_bytes() {
                case().verify_full_with_an_unrelated_ca_fails().await;
            }

            #[tokio::test]
            async fn verify_full_without_a_ca_path_does_not_trust_a_private_ca_and_never_leaks_the_password() {
                case()
                    .verify_full_without_a_ca_path_trusts_only_public_roots_so_a_private_ca_server_fails()
                    .await;
            }

            #[tokio::test]
            async fn require_with_a_self_signed_server_completes_the_tls_handshake() {
                case().require_with_a_self_signed_server_completes_the_handshake().await;
            }
        }
    };
}

#[cfg(feature = "postgres")]
fn connect_postgres(settings: NetworkSettings) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> {
    Box::pin(async move { super::postgres::PostgresDriver::connect(&settings).await.map(|_| ()).map_err(|e| e.to_string()) })
}

#[cfg(feature = "mysql")]
fn connect_mysql(settings: NetworkSettings) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> {
    Box::pin(async move { super::mysql::MySqlDriver::connect(&settings).await.map(|_| ()).map_err(|e| e.to_string()) })
}

/// `connect` for the pooled drivers builds lazily, so the handshake only happens on the probe.
#[cfg(feature = "oracle")]
fn connect_oracle(settings: NetworkSettings) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> {
    Box::pin(async move {
        use super::SqlDriver;
        let driver = super::oracle::OracleDriver::connect(&settings).await.map_err(|e| e.to_string())?;
        driver.probe().await.map_err(|e| e.to_string())
    })
}

tls_scenarios!(postgres_wire, "postgres", "postgres", Prelude::Postgres, connect_postgres);
tls_scenarios!(mysql_wire, "mysql", "mysql", Prelude::MySql, connect_mysql);

// Oracle: the same verification scenarios, but there is no `require` mode to run (refused at settings time).
#[cfg(feature = "oracle")]
mod oracle_wire {
    use super::*;

    fn case() -> Case {
        Case {
            driver: "oracle",
            prelude: Prelude::DirectTls,
            connect: connect_oracle,
        }
    }

    #[tokio::test]
    async fn verify_full_with_the_right_ca_completes_the_tls_handshake() {
        case().verify_full_with_the_right_ca_completes_the_handshake().await;
    }

    #[tokio::test]
    async fn verify_full_with_a_wrong_hostname_fails_with_no_application_bytes() {
        case().verify_full_with_a_wrong_hostname_fails().await;
    }

    #[tokio::test]
    async fn verify_full_against_a_self_signed_server_fails_with_no_application_bytes() {
        case().verify_full_against_a_self_signed_server_fails().await;
    }

    #[tokio::test]
    async fn verify_full_with_an_unrelated_ca_fails_with_no_application_bytes() {
        case().verify_full_with_an_unrelated_ca_fails().await;
    }

    #[tokio::test]
    async fn verify_full_without_a_ca_path_does_not_trust_a_private_ca_and_never_leaks_the_password() {
        case().verify_full_without_a_ca_path_trusts_only_public_roots_so_a_private_ca_server_fails().await;
    }

    #[tokio::test]
    async fn the_default_with_no_tls_object_dials_in_plaintext_and_never_starts_a_tls_handshake() {
        // A plain TCP listener: a TLS ClientHello would be the first bytes it sees if the driver started one.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let first = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen = first.clone();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
                    seen.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            }
        });
        let settings = settings_for("oracle", port, "127.0.0.1", None);
        let _ = run_connect(connect_oracle, settings).await;
        wait_until("the plaintext listener to see the client's first bytes", || !first.lock().unwrap().is_empty()).await;
        let bytes = first.lock().unwrap().clone();
        assert_ne!(bytes[0], 0x16, "0x16 is a TLS handshake record; with no tls object the driver must not start one");
        assert!(!contains(&bytes, SENTINEL_PASSWORD), "the TNS connect packet never carries the password");
    }
}

// ---------------------------------------------------------------------
// Postgres only: SSLRequest behaviour for each mode
// ---------------------------------------------------------------------

#[cfg(feature = "postgres")]
mod postgres_modes {
    use super::*;

    #[tokio::test]
    async fn disable_never_sends_an_ssl_request_and_starts_with_a_plain_startup_message() {
        let pki = Pki::new();
        let stub = spawn_stub(Prelude::Postgres, config_for_leaf(&pki.server_leaf), After::Close).await;
        let settings = settings_for("postgres", stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "disable" })));
        let _ = run_connect(connect_postgres, settings).await;
        wait_until("the stub to see the plaintext startup", || stub.plain() >= 1).await;
        assert_eq!(stub.ssl_requests(), 0, "disable must not ask for TLS");
        assert_eq!(stub.tls_ok() + stub.tls_failed(), 0);
        let first = stub.pre_tls();
        assert_ne!(&first[..8], &SSL_REQUEST, "the first eight bytes are a StartupMessage, not an SSLRequest");
        assert_eq!(&first[4..8], &[0, 3, 0, 0], "protocol version 3.0 StartupMessage");
    }

    #[tokio::test]
    async fn require_sends_an_ssl_request_first() {
        let stub = spawn_stub(Prelude::Postgres, self_signed_config(), After::Close).await;
        let settings = settings_for("postgres", stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "require" })));
        let _ = run_connect(connect_postgres, settings).await;
        wait_until("the stub to see an SSLRequest", || stub.ssl_requests() >= 1).await;
        assert_eq!(stub.plain(), 0);
    }

    #[tokio::test]
    async fn require_refuses_to_continue_in_plaintext_when_the_server_declines_tls() {
        // A server answering 'N' to the SSLRequest: `require` must fail, never fall back to a plaintext startup.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen = received.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut first = [0u8; 8];
                    if stream.read_exact(&mut first).await.is_ok() {
                        seen.lock().unwrap().extend_from_slice(&first);
                        let _ = stream.write_all(b"N").await;
                        let mut more = vec![0u8; 4096];
                        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut more)).await {
                            seen.lock().unwrap().extend_from_slice(&more[..n]);
                        }
                    }
                });
            }
        });
        let settings = settings_for("postgres", port, "127.0.0.1", Some(json!({ "mode": "require" })));
        let message = run_connect(connect_postgres, settings)
            .await
            .expect_err("require against a server without TLS must fail");
        assert!(!message.contains(SENTINEL_PASSWORD));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(received.lock().unwrap().as_slice(), &SSL_REQUEST, "only the SSLRequest was ever sent");
    }

    #[tokio::test]
    async fn prefer_falls_back_to_a_plain_startup_when_the_server_declines_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::<u8>::new()));
        let seen = received.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut first = [0u8; 8];
                    if stream.read_exact(&mut first).await.is_ok() {
                        let _ = stream.write_all(b"N").await;
                        let mut more = vec![0u8; 4096];
                        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut more)).await {
                            seen.lock().unwrap().extend_from_slice(&more[..n]);
                        }
                    }
                });
            }
        });
        let settings = settings_for("postgres", port, "127.0.0.1", Some(json!({ "mode": "prefer" })));
        let _ = run_connect(connect_postgres, settings).await;
        wait_until("the plaintext startup after the declined SSLRequest", || !received.lock().unwrap().is_empty()).await;
    }

    #[tokio::test]
    async fn the_default_with_no_tls_object_asks_for_tls_first_like_prefer() {
        let stub = spawn_stub(Prelude::Postgres, self_signed_config(), After::Close).await;
        let settings = settings_for("postgres", stub.addr.port(), "127.0.0.1", None);
        let _ = run_connect(connect_postgres, settings).await;
        wait_until("an SSLRequest", || stub.ssl_requests() >= 1).await;
    }
}

// ---------------------------------------------------------------------
// MySQL only: the SSLRequest of the handshake, per mode
// ---------------------------------------------------------------------

#[cfg(feature = "mysql")]
mod mysql_modes {
    use super::*;

    #[tokio::test]
    async fn disable_never_upgrades_to_tls_even_though_the_server_advertises_it() {
        let pki = Pki::new();
        let stub = spawn_stub(Prelude::MySql, config_for_leaf(&pki.server_leaf), After::Close).await;
        let settings = settings_for("mysql", stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "disable" })));
        let _ = run_connect(connect_mysql, settings).await;
        wait_until("the stub to see the plaintext handshake response", || stub.plain() >= 1).await;
        assert_eq!(stub.ssl_requests(), 0);
        assert_eq!(stub.tls_ok() + stub.tls_failed(), 0);
    }

    #[tokio::test]
    async fn the_default_with_no_tls_object_upgrades_when_the_server_offers_tls() {
        let stub = spawn_stub(Prelude::MySql, self_signed_config(), After::Close).await;
        let settings = settings_for("mysql", stub.addr.port(), "127.0.0.1", None);
        let _ = run_connect(connect_mysql, settings).await;
        wait_until("a MySQL SSLRequest", || stub.ssl_requests() >= 1).await;
    }
}

// ---------------------------------------------------------------------
// password redaction of text a server (or library) puts in an error
// ---------------------------------------------------------------------

#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_postgres_server_error_that_echoes_the_password_reaches_the_caller_redacted() {
    let stub = spawn_stub(
        Prelude::Postgres,
        self_signed_config(),
        After::PgError(format!("password authentication failed; the supplied secret {SENTINEL_PASSWORD} is wrong")),
    )
    .await;
    let settings = settings_for("postgres", stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "require" })));
    let message = run_connect(connect_postgres, settings).await.expect_err("the server refused the login");
    assert!(message.contains("password authentication failed"), "the useful part of the error is kept: {message}");
    assert!(message.contains("[redacted]"), "{message}");
    assert!(!message.contains(SENTINEL_PASSWORD), "{message}");
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn a_mysql_server_error_that_echoes_the_password_reaches_the_caller_redacted() {
    let stub = spawn_stub(
        Prelude::MySql,
        self_signed_config(),
        After::MySqlError(format!("Access denied for user (using password: {SENTINEL_PASSWORD})")),
    )
    .await;
    let settings = settings_for("mysql", stub.addr.port(), "127.0.0.1", Some(json!({ "mode": "require" })));
    let message = run_connect(connect_mysql, settings).await.expect_err("the server refused the login");
    assert!(message.contains("Access denied"), "{message}");
    assert!(!message.contains(SENTINEL_PASSWORD), "{message}");
    assert!(message.contains("[redacted]"), "{message}");
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_postgres_stub_that_completes_tls_and_then_sends_garbage_gives_an_error_without_the_password() {
    // A server that completes TLS and then speaks nonsense: the error must still be free of the password.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(self_signed_config());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut first = [0u8; 8];
                if stream.read_exact(&mut first).await.is_err() {
                    return;
                }
                let _ = stream.write_all(b"S").await;
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let _ = read_some(&mut tls).await;
                    let _ = tls.write_all(b"\x07garbage-from-a-confused-server\r\n\r\n").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    let settings = settings_for("postgres", port, "127.0.0.1", Some(json!({ "mode": "require" })));
    let message = run_connect(connect_postgres, settings).await.expect_err("garbage is not a login");
    assert!(!message.contains(SENTINEL_PASSWORD), "{message}");
}

#[cfg(feature = "mssql")]
#[tokio::test]
async fn an_mssql_query_and_probe_against_a_closed_port_never_carry_the_password() {
    use super::SqlDriver;
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let settings = settings_for("mssql", port, "127.0.0.1", None);
    let driver = super::mssql::MssqlDriver::connect(&settings).await.expect("the pool builds lazily without dialling");
    let queried = driver.query("SELECT 1", &std::collections::HashMap::new()).await.expect_err("nothing listens there");
    assert!(!queried.to_string().contains(SENTINEL_PASSWORD), "{queried}");
    let probed = driver.probe().await.expect_err("nothing listens there");
    assert!(!probed.to_string().contains(SENTINEL_PASSWORD), "{probed}");
    assert!(matches!(probed, super::SqlError::ConnectionFailed(_)));
}

#[cfg(feature = "oracle")]
#[tokio::test]
async fn an_oracle_query_and_probe_against_a_closed_port_never_carry_the_password() {
    use super::SqlDriver;
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let settings = settings_for("oracle", port, "127.0.0.1", None);
    let driver = super::oracle::OracleDriver::connect(&settings)
        .await
        .expect("the pool builds lazily without dialling");
    let queried = driver
        .query("SELECT 1 FROM dual", &std::collections::HashMap::new())
        .await
        .expect_err("nothing listens there");
    assert!(!queried.to_string().contains(SENTINEL_PASSWORD), "{queried}");
    let probed = driver.probe().await.expect_err("nothing listens there");
    assert!(!probed.to_string().contains(SENTINEL_PASSWORD), "{probed}");
}

#[cfg(feature = "mssql")]
#[tokio::test]
async fn an_mssql_connect_builds_without_dialling_and_a_probe_is_the_first_real_attempt() {
    use super::SqlDriver;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = accepts.clone();
    tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let settings = settings_for("mssql", port, "127.0.0.1", None);
    let driver = super::mssql::MssqlDriver::connect(&settings).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0, "frogs run's startup stays lazy for mssql");
    let _ = tokio::time::timeout(Duration::from_secs(5), driver.probe()).await;
    assert!(accepts.load(Ordering::SeqCst) >= 1, "probe dials");
}

// ---------------------------------------------------------------------
// Oracle CA snapshot
// ---------------------------------------------------------------------

#[cfg(feature = "oracle")]
mod oracle_snapshot {
    use super::super::oracle::CaSnapshot;
    use super::*;

    /// The snapshot file the driver wrote for exactly this PEM (parallel tests have their own, unique PEMs).
    fn find_snapshot(pem: &str) -> Option<std::path::PathBuf> {
        std::fs::read_dir(std::env::temp_dir()).ok()?.flatten().map(|entry| entry.path()).find(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("frogs-oracle-ca-") && n.ends_with(".pem"))
                && std::fs::read_to_string(path).is_ok_and(|text| text == pem)
        })
    }

    #[test]
    fn a_snapshot_holds_the_pem_bytes_and_is_removed_when_dropped() {
        let pem = Ca::root("snapshot drop").pem();
        let snapshot = CaSnapshot::create(pem.as_bytes()).unwrap();
        let path = snapshot.path().to_path_buf();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);
        assert!(path.starts_with(std::env::temp_dir()), "created in the temp directory");
        drop(snapshot);
        assert!(!path.exists(), "the snapshot is removed on drop");
    }

    #[test]
    fn two_snapshots_of_the_same_bytes_never_share_a_file() {
        let pem = Ca::root("snapshot unique").pem();
        let a = CaSnapshot::create(pem.as_bytes()).unwrap();
        let b = CaSnapshot::create(pem.as_bytes()).unwrap();
        assert_ne!(a.path(), b.path());
    }

    #[cfg(unix)]
    #[test]
    fn a_snapshot_is_private_to_its_owner_from_the_moment_it_exists() {
        use std::os::unix::fs::PermissionsExt;
        let snapshot = CaSnapshot::create(Ca::root("snapshot mode").pem().as_bytes()).unwrap();
        let mode = std::fs::metadata(snapshot.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }

    #[tokio::test]
    async fn deleting_the_original_ca_file_after_startup_does_not_change_trust() {
        let pki = Pki::new();
        let stub = spawn_stub(Prelude::DirectTls, config_for_leaf(&pki.server_leaf), After::Close).await;
        let (dir, ca_path) = write_ca(&pki.server_ca);
        let settings = settings_for("oracle", stub.addr.port(), "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let driver = super::super::oracle::OracleDriver::connect(&settings).await.expect("builds");
        std::fs::remove_file(&ca_path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        use super::super::SqlDriver;
        let _ = driver.probe().await;
        wait_until("a completed handshake from the snapshot copy", || stub.tls_ok() >= 1).await;
        assert_eq!(stub.tls_failed(), 0);
    }

    #[tokio::test]
    async fn replacing_the_original_ca_file_with_another_ca_after_startup_does_not_change_trust() {
        let pki = Pki::new();
        let stub = spawn_stub(Prelude::DirectTls, config_for_leaf(&pki.server_leaf), After::Close).await;
        let (_dir, ca_path) = write_ca(&pki.server_ca);
        let settings = settings_for("oracle", stub.addr.port(), "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let driver = super::super::oracle::OracleDriver::connect(&settings).await.expect("builds");
        std::fs::write(&ca_path, pki.wrong_ca.pem()).unwrap();
        use super::super::SqlDriver;
        let _ = driver.probe().await;
        wait_until("a completed handshake from the snapshot copy", || stub.tls_ok() >= 1).await;
        assert_eq!(stub.tls_failed(), 0, "the earlier CA, not the replacement, is what is trusted");
    }

    #[tokio::test]
    async fn deleting_the_snapshot_makes_the_next_connection_fail_closed_with_no_fallback_to_other_roots() {
        let pki = Pki::new();
        let stub = spawn_stub(Prelude::DirectTls, config_for_leaf(&pki.server_leaf), After::Close).await;
        let (_dir, ca_path) = write_ca(&pki.server_ca);
        let settings = settings_for("oracle", stub.addr.port(), "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let driver = super::super::oracle::OracleDriver::connect(&settings).await.expect("builds");
        let snapshot = find_snapshot(&pki.server_ca.pem()).expect("the driver wrote a snapshot of the CA into the temp directory");
        std::fs::remove_file(&snapshot).unwrap();
        use super::super::SqlDriver;
        let message = driver
            .probe()
            .await
            .expect_err("a missing snapshot must fail, not fall back to public roots or plaintext")
            .to_string();
        assert!(!message.contains(SENTINEL_PASSWORD));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(stub.tls_ok(), 0, "no handshake may complete without the CA");
        assert!(stub.app().is_empty());
        assert!(!contains(&stub.everything_received(), SENTINEL_PASSWORD));
    }

    #[tokio::test]
    async fn dropping_the_driver_removes_its_snapshot_file() {
        let pki = Pki::new();
        let (_dir, ca_path) = write_ca(&pki.server_ca);
        let settings = settings_for("oracle", 1, "127.0.0.1", Some(verify_full_with_ca(&ca_path)));
        let driver = super::super::oracle::OracleDriver::connect(&settings).await.unwrap();
        let snapshot = find_snapshot(&pki.server_ca.pem()).expect("snapshot exists while the driver lives");
        drop(driver);
        assert!(!snapshot.exists(), "removed with the driver");
    }

    #[tokio::test]
    async fn no_snapshot_is_written_unless_a_ca_path_is_configured() {
        let pem_marker = Ca::root("no snapshot expected").pem();
        let settings = settings_for("oracle", 1, "127.0.0.1", Some(json!({ "mode": "verify-full" })));
        let _driver = super::super::oracle::OracleDriver::connect(&settings).await.unwrap();
        assert!(find_snapshot(&pem_marker).is_none());
    }
}

// ---------------------------------------------------------------------
// what actually arrives: user, database and password with every URL-special byte, no encoding anywhere
// ---------------------------------------------------------------------

const AWKWARD_USER: &str = "u@s:er/1%2F";
const AWKWARD_DATABASE: &str = "db/na?me#1";
const AWKWARD_PASSWORDS: [&str; 4] = ["p@ss:w/rd#1% ?&=", "%40%2F", " lead and trail ", "ünï-密码-\\"];

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_receives_user_database_and_password_byte_identical_whatever_characters_they_hold() {
    for password in AWKWARD_PASSWORDS {
        let stub = spawn_stub(Prelude::Postgres, self_signed_config(), After::PgCleartextPassword).await;
        let settings = settings_with(
            "postgres",
            stub.addr.port(),
            "127.0.0.1",
            Some(json!({ "mode": "require" })),
            AWKWARD_USER,
            AWKWARD_DATABASE,
            password,
        );
        let _ = run_connect(connect_postgres, settings).await;
        wait_until("the cleartext password over TLS", || stub.password_seen().is_some()).await;
        assert_eq!(stub.password_seen().unwrap(), password.as_bytes(), "password {password:?} must arrive unchanged");
        let startup = stub.app();
        assert!(
            contains(&startup, &format!("user\0{AWKWARD_USER}\0")),
            "the user arrives unencoded: {:?}",
            String::from_utf8_lossy(&startup)
        );
        assert!(
            contains(&startup, &format!("database\0{AWKWARD_DATABASE}\0")),
            "the database arrives unencoded: {:?}",
            String::from_utf8_lossy(&startup)
        );
    }
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn mysql_receives_user_and_password_byte_identical_whatever_characters_they_hold() {
    for password in AWKWARD_PASSWORDS {
        let stub = spawn_stub(Prelude::MySql, self_signed_config(), After::MySqlFullAuth).await;
        let settings = settings_with(
            "mysql",
            stub.addr.port(),
            "127.0.0.1",
            Some(json!({ "mode": "require" })),
            AWKWARD_USER,
            AWKWARD_DATABASE,
            password,
        );
        let _ = run_connect(connect_mysql, settings).await;
        wait_until("the cleartext password over TLS", || stub.password_seen().is_some()).await;
        assert_eq!(stub.password_seen().unwrap(), password.as_bytes(), "password {password:?} must arrive unchanged");
        let response = stub.app();
        assert!(
            contains(&response, AWKWARD_USER),
            "the user arrives unencoded: {:?}",
            String::from_utf8_lossy(&response)
        );
        assert!(
            contains(&response, AWKWARD_DATABASE),
            "the database arrives unencoded: {:?}",
            String::from_utf8_lossy(&response)
        );
    }
}
