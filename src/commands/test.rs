use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use serde_json::Value;

use crate::commands::report::{CommandError, ErrorKind, Lines, ReportLine};
use crate::config::{Config, ServerConfig};
use crate::endpoint::mock::{NO_MATCHING_CASE, RouteKey, SOURCE_NOT_MOCKED, UNKNOWN_SCENARIO};
use crate::endpoint::{EndpointFile, MockOutcome, SourceDef, nested_many_parent};
use crate::errors::ErrorDefinition;
use crate::openapi::dir_index::{EndpointFsError, FileState, check_file, create_new_file, write_existing_file};
#[cfg(test)]
use crate::openapi::endpoint_tree::tree_for_tests;
use crate::openapi::endpoint_tree::{EndpointTree, LeafRule};
use crate::openapi::method_token::{self, CliMethodError, MethodCase, MethodToken, TokenStatus};
use crate::project::{MANIFEST_FILE, require_project_root};
use crate::server::service;
use crate::testing::{LoadedTestFile, MockSession, ReportConfig, ReportFormat};

/// The bare `frogs test` command line, already parsed by clap.
#[derive(Debug, Clone)]
pub struct TestServerOptions {
    /// Overrides `config/server.json`'s `port` for this process only.
    pub port: Option<u16>,
    pub bind: IpAddr,
    pub scenario: Option<String>,
    pub report: ReportFormat,
    pub report_file: Option<PathBuf>,
}

/// `frogs test` — boots the project's API as a mock server and serves
/// until stopped: every route `build_router` registers resolves its
/// sources from the sibling `*.test.json` files' `mocks` (matched back to
/// a case per request, see `testing::select`), never from a real database
/// or upstream HTTP service. `sql::connect_all` is never called. Writes
/// nothing into the project except `.frogs/run.json` (so `frogs stop`
/// works and `frogs run` can't double-bind) and the `--report-file` the
/// user chose. Exits 1 after shutdown if any request failed its `expect`,
/// matched no case, or hit an unmocked required source.
pub async fn run(cwd: &Path, opts: TestServerOptions) -> io::Result<()> {
    let root = require_project_root(cwd);
    if !root.join(MANIFEST_FILE).is_file() {
        eprintln!("error: no {MANIFEST_FILE} at {} — frogs test serves the API role only", root.display());
        std::process::exit(1);
    }

    // Never dispatches through `service::read_record`/`run_registered` the
    // way `frogs run` does — a mock server always serves in-process. A
    // registered service that's actually up would fight this process over
    // the pidfile, so that one case is refused outright.
    if let Some(record) = service::read_record(&root)? {
        match service::is_running(&record) {
            Ok(true) => {
                eprintln!(
                    "error: this project is registered as service {} and it is currently running — run `frogs stop` first, \
                     or unregister it, before serving mocks from the same project",
                    record.name
                );
                std::process::exit(1);
            }
            Ok(false) => println!(
                "note: this project is registered as service {} — `frogs stop` targets that service, so stop this mock server with Ctrl+C",
                record.name
            ),
            Err(e) => println!(
                "note: this project is registered as service {} (could not check whether it's running: {e}) — `frogs stop` targets \
                 that service, so stop this mock server with Ctrl+C",
                record.name
            ),
        }
    }

    let (router, session, server_config) = build_mock_router(&root, &opts).await?;

    if root.join("webserve.json").is_file() {
        println!("note: webserve.json found — frogs test serves the API role only, static content is not served");
    }
    if !opts.bind.is_loopback() {
        println!(
            "warning: binding {} — /_frogs/scenario is unauthenticated and will be reachable from the network",
            opts.bind
        );
    }

    crate::commands::run::refuse_if_already_running(&root)?;

    let port = opts.port.unwrap_or(server_config.port);
    tracing::info!(port, tls_mode = ?server_config.tls.mode, scenario = ?opts.scenario, "frogs test starting");
    let api_dir = crate::project::api_base(&root);
    let result = crate::commands::run::serve(
        &root,
        router,
        opts.bind,
        port,
        &server_config.tls,
        &api_dir,
        crate::server::ServeShape::of(&server_config),
        shutdown_signal(),
    )
    .await;

    let summary = session.finish();
    println!("{}", crate::testing::report::render_summary_line(&summary));
    if let Some(path) = &opts.report_file {
        println!("report written to {}", path.display());
    }
    result?;
    if summary.has_problems() {
        std::process::exit(1);
    }
    Ok(())
}

/// Ctrl+C everywhere, plus SIGTERM on Unix — the signal a supervisor or
/// CI runner actually sends, so the report still gets finalized then.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("registering a SIGTERM handler should succeed");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Everything `run` does before binding a port, returned rather than
/// served so a test can drive the router itself: loads config, every
/// `*.test.json` file (a malformed one is exit 1), prints corpus warnings,
/// resolves `--scenario`, and assembles the real API router with the
/// session installed as every route's `MockProvider` plus the
/// `/_frogs/scenario` control plane merged at the absolute root.
pub(crate) async fn build_mock_router(root: &Path, opts: &TestServerOptions) -> io::Result<(Router, Arc<MockSession>, ServerConfig)> {
    let mut notes = Lines::live();
    match prepare_mock_router(root, opts, PrepareMode::Serve, &mut notes).await {
        Ok(prepared) => Ok((prepared.router, prepared.session, prepared.server_config)),
        Err(error) if matches!(error.kind, ErrorKind::Refusal | ErrorKind::Io) => Err(error.into_io()),
        Err(error) => {
            eprintln!("error: {}", error.message);
            std::process::exit(error.exit_code);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrepareMode {
    /// The server `frogs test` serves: the report streams to stdout and the control plane is mounted.
    Serve,
    /// An in-process batch run: no stdout, no control plane, discovered codes kept in memory only.
    Batch,
}

pub(crate) struct Prepared {
    pub router: Router,
    pub session: Arc<MockSession>,
    pub server_config: ServerConfig,
    /// The in-memory sink of a `Batch` run (`None` when `Serve` wrote to the scratch file).
    pub discovered: Option<Arc<std::sync::Mutex<crate::errors::DiscoveredErrors>>>,
}

/// `build_mock_router` as data: never prints and never exits; what it would have printed is appended to `notes`
/// (warnings and errors on the stderr lines, everything else on the stdout ones), in order, even when it fails.
pub(crate) async fn prepare_mock_router(root: &Path, opts: &TestServerOptions, mode: PrepareMode, notes: &mut Lines) -> Result<Prepared, CommandError> {
    let api_root = crate::project::api_base(root);
    let mut config = Config::load(&api_root).map_err(|err| CommandError::config_load(&api_root, err))?;
    let strict = config.server.strict_open_api();
    notes.plain(
        "test",
        format!(
            "strictOpenApi={strict}, caseSensitiveMethods={}, endpointSymlinks={}",
            config.server.case_sensitive_methods(),
            config.server.endpoint_symlinks().as_str()
        ),
    );
    if let Some(message) = crate::commands::run::log_method_case_notice(&config.server) {
        notes.plain("test", message);
    }
    // Link findings are reported (and refused under strict) with the test-file findings just below.
    let endpoint_tree = Arc::new(crate::commands::run::scan_endpoint_tree(root, &config.server));
    let extras = crate::endpoint::route_plan::RootExtras {
        web: false,
        control_plane: mode == PrepareMode::Serve,
    };
    crate::commands::run::check_route_table(&config.server, &endpoint_tree, extras, "")?;
    let openapi_document = crate::commands::run::load_openapi_for_startup_with_security(root, &config.server, &endpoint_tree, extras, &config.security)?;
    // `frogs test` always has a certificate identity to offer (a case's own `clientCert`), so cert-dependent tools are servable.
    let mcp_tools = crate::mcp::check(
        &crate::mcp::StartupInputs {
            server: &config.server,
            security: &config.security,
            connections: &config.connections,
            tree: &endpoint_tree,
            doc: openapi_document.as_deref(),
            client_identity_available: true,
            web_role: false,
            web_allow_dot_paths: &[],
        },
        "",
    )?;
    let method_mode = MethodCase::from_case_sensitive(config.server.case_sensitive_methods());

    // Harness-owned codes classify like any other — a project that
    // deliberately defines one of them in `config/errors/` keeps its own.
    for (code, http_status) in [(SOURCE_NOT_MOCKED, 501), (NO_MATCHING_CASE, 404), (UNKNOWN_SCENARIO, 400)] {
        config.errors.insert_if_absent(
            code,
            ErrorDefinition {
                http_status,
                expose_detail: true,
            },
        );
    }

    let (discovered, findings) = discover_test_files(&endpoint_tree, method_mode);
    let strict_findings = findings.iter().filter(|f| f.strict_error).count();
    for finding in &findings {
        if strict && finding.strict_error {
            notes.top_error("test", finding.message.as_str());
        } else {
            notes.top_warning("test", finding.message.as_str());
        }
    }
    if strict && strict_findings > 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{strict_findings} problem(s) found in the test files and \"strictOpenApi\" is true — refusing to start"),
        )
        .into());
    }

    let mut files = Vec::new();
    for (display_path, method, test_file_path, endpoint_file_path) in discovered {
        let loaded = if endpoint_tree.is_via_link(&test_file_path) {
            crate::testing::load_redacted(&test_file_path)
        } else {
            crate::testing::load(&test_file_path)
        };
        let file = match loaded {
            Ok(file) => file,
            Err(e) => {
                return Err(CommandError::fatal(format!("{}: {e}", test_file_path.display())));
            }
        };
        let endpoint = endpoint_file_path.and_then(
            |endpoint_file_path| match read_endpoint_file(&endpoint_file_path, endpoint_tree.is_via_link(&endpoint_file_path)) {
                Ok(endpoint) => Some(endpoint),
                Err(message) => {
                    if endpoint_file_path.is_file() {
                        notes.top_warning("test", message);
                    }
                    None
                }
            },
        );
        files.push(LoadedTestFile {
            route: RouteKey { method, path: display_path },
            path: test_file_path,
            file,
            endpoint,
        });
    }

    let mut routable = HashMap::new();
    for (url_path, method, file_path) in crate::endpoint::discover_endpoint_files(&endpoint_tree, method_mode) {
        if let Ok(endpoint) = read_endpoint_file(&file_path, endpoint_tree.is_via_link(&file_path)) {
            routable.insert(
                RouteKey {
                    method,
                    path: crate::endpoint::mock::openapi_style_path(&url_path),
                },
                endpoint,
            );
        }
    }
    for loaded in &files {
        tracing::info!(
            "{} {} <- {} ({} case(s))",
            crate::openapi::method_token::display_token(&loaded.route.method),
            loaded.route.path,
            loaded.path.display(),
            loaded.file.cases.len()
        );
    }
    for warning in crate::testing::validate::validate_corpus(&files, &routable) {
        notes.top_warning("test", warning);
    }
    notes.plain(
        "test",
        format!(
            "loaded {} test file(s) with {} case(s) — {} route(s) discovered",
            files.len(),
            files.iter().map(|f| f.file.cases.len()).sum::<usize>(),
            routable.len()
        ),
    );

    let session = MockSession::new(
        files,
        opts.scenario.clone(),
        ReportConfig {
            format: opts.report,
            file: opts.report_file.clone(),
        },
    )
    .map_err(CommandError::fatal)?;
    if mode == PrepareMode::Batch {
        session.set_quiet();
    }
    if !session.known_scenarios().is_empty() {
        notes.plain("test", format!("scenarios: {}", session.known_scenarios().join(", ")));
    }
    if let Some(flag) = session.scenario_flag() {
        notes.plain("test", format!("active scenario (--scenario): {flag}"));
    }

    let gate_note = install_gate_mock_checked(&api_root, &config, &session, notes).map_err(CommandError::fatal)?;
    let provider: Arc<dyn crate::endpoint::mock::MockProvider> = session.clone();
    let (sink, discovered_handle) = match mode {
        PrepareMode::Serve => (crate::commands::run::DiscoveredSink::File, None),
        PrepareMode::Batch => {
            let handle = Arc::new(std::sync::Mutex::new(std::mem::take(&mut config.discovered_errors)));
            (crate::commands::run::DiscoveredSink::MemoryOnly(handle.clone()), Some(handle))
        }
    };
    let (router, server_config) =
        crate::commands::run::assemble_api_router_with(root, config, Arc::new(HashMap::new()), Some(provider), openapi_document, endpoint_tree, sink).await?;
    // Merged last, at the absolute root: outside `apiRoot`, outside every
    // optional middleware layer (correlation, metrics, rate limiting, CORS)
    // — merging never retroactively shares layers, which is exactly what
    // keeps this route un-CORS'd.
    let router = if mode == PrepareMode::Serve {
        router.merge(crate::testing::control_plane::router(session.clone()))
    } else {
        router
    };
    if server_config.features.mcp {
        notes.plain(
            "test",
            format!(
                "MCP: POST {}{} ({mcp_tools} tool(s))",
                crate::server::normalize_api_root(&server_config.api_root).unwrap_or_default(),
                crate::mcp::MCP_PATH
            ),
        );
    }
    if let Some(note) = gate_note {
        notes.plain("test", note);
    }
    notes.plain("test", "scenario control plane: GET/POST/DELETE /_frogs/scenario");

    Ok(Prepared {
        router,
        session,
        server_config,
        discovered: discovered_handle,
    })
}

/// Reads `api/datasources/mcp-gate.test.json` (`{"verifier": <mock value>}`) for an MCP `accessScheme`
/// that has a datasource to mock, and hands it to the session. Only this `frogs test` path ever
/// opens the file. A link, a differently-cased twin, a non-regular file or a malformed body is exit 1.
#[cfg(test)]
fn install_gate_mock(api_dir: &Path, config: &Config, session: &MockSession) -> Option<String> {
    let mut notes = Lines::default();
    let result = install_gate_mock_checked(api_dir, config, session, &mut notes);
    for line in &notes.0 {
        eprintln!("{}", line.render());
    }
    result.unwrap_or_else(|message| {
        eprintln!("error: {message}");
        std::process::exit(1);
    })
}

fn install_gate_mock_checked(api_dir: &Path, config: &Config, session: &MockSession, notes: &mut Lines) -> Result<Option<String>, String> {
    let Some(scheme) = config
        .server
        .mcp_settings()
        .access_scheme
        .as_ref()
        .and_then(|value| value.as_str().map(str::to_string))
    else {
        return Ok(None);
    };
    if !config.server.features.mcp {
        return Ok(None);
    }
    let Some(verifier) = config.security.verifiers.get(&scheme) else {
        return Ok(None);
    };
    let datasources = api_dir.join("datasources");
    let state = match crate::openapi::dir_index::DirIndex::read(api_dir) {
        Ok(index) => index.lookup("datasources"),
        Err(e) => return Err(format!("cannot read {}: {e}", api_dir.display())),
    };
    let file = match state {
        crate::openapi::dir_index::Lookup::Exact(crate::openapi::dir_index::EntryKind::Dir) => match check_file(&datasources, "mcp-gate.test.json") {
            Ok(FileState::Present(path)) | Ok(FileState::PresentViaLink(path)) => Some(path),
            Ok(FileState::Absent) => None,
            Err(e) => return Err(format!("mcp-gate.test.json: {e}")),
        },
        crate::openapi::dir_index::Lookup::Absent => None,
        _ => {
            return Err(format!(
                "{} is not a plain directory (a link or another kind of entry) — refusing to read mcp-gate.test.json from it",
                datasources.display()
            ));
        }
    };
    if verifier.mtls.is_some() {
        if file.is_some() {
            notes.top_warning(
                "test",
                format!("mcp-gate.test.json is ignored: accessScheme '{scheme}' is an mtls verifier, which runs for real against the connection certificate"),
            );
        }
        return Ok(Some(format!("MCP: accessScheme '{scheme}' gate mock: none (mtls gate runs for real)")));
    }
    let Some(path) = file else {
        return Ok(Some(format!("MCP: accessScheme '{scheme}' gate mock: none (gate fails closed)")));
    };
    let parsed = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).map_err(|e| format!("invalid JSON: {e}")))
        .and_then(|value| match value {
            serde_json::Value::Object(mut map) if map.len() == 1 && map.contains_key("verifier") => {
                serde_json::from_value::<crate::endpoint::MockOutcome>(map.remove("verifier").unwrap_or_default()).map_err(|e| e.to_string())
            }
            _ => Err("must be a JSON object with exactly one key, \"verifier\"".to_string()),
        });
    match parsed {
        Ok(outcome) => session.set_gate_mock(outcome),
        Err(message) => return Err(format!("{}: {message}", path.display())),
    }
    Ok(Some(format!("MCP: accessScheme '{scheme}' gate mock: {}", path.display())))
}

/// What an in-process batch run is asked to drive. Every filter is exact equality; `None` selects everything.
#[derive(Debug, Default, Clone)]
pub(crate) struct BatchOptions {
    pub path: Option<String>,
    pub method: Option<String>,
    pub scenario: Option<String>,
}

pub(crate) struct BatchOutcome {
    pub summary: crate::testing::report::Summary,
    pub entries: Vec<Value>,
    pub undrivable: Vec<Value>,
    pub selected_other: Vec<Value>,
    pub timeouts: usize,
    /// Answered before the mock provider was reached (a rate limiter, a validation layer): reported as served, status and all.
    pub answered_early: usize,
    pub discovered_codes: Vec<String>,
    pub notes: Vec<String>,
}

impl BatchOutcome {
    pub(crate) fn problems(&self) -> usize {
        self.summary.failed + self.summary.unmatched + self.summary.not_mocked + self.undrivable.len() + self.selected_other.len() + self.timeouts
    }
}

const BATCH_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const BATCH_BODY_LIMIT: usize = 1024 * 1024;

/// Runs every selected `*.test.json` case exactly once through the same mock router `frogs test` serves, in process:
/// no port, no pidfile, nothing written under the project. Cases run one at a time in a fixed order (route path, then
/// method, then file order) so a `save` feeds the later cases that read it.
pub(crate) async fn run_batch(root: &Path, opts: &BatchOptions) -> Result<BatchOutcome, CommandError> {
    let mut notes = Lines::default();
    let prepared = prepare_mock_router(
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
    .await?;
    let Prepared {
        router,
        session,
        server_config,
        discovered,
    } = prepared;
    if let Some(scenario) = &opts.scenario
        && !session.known_scenarios().contains(scenario)
    {
        return Err(CommandError::fatal(format!(
            "unknown scenario '{}' — {}",
            crate::openapi::untrusted(scenario),
            if session.known_scenarios().is_empty() {
                "no case in this project declares a scenario".to_string()
            } else {
                format!("known scenarios: {}", session.known_scenarios().join(", "))
            }
        )));
    }

    let case_sensitive = server_config.case_sensitive_methods();
    let prefix = crate::server::normalize_api_root(&server_config.api_root).unwrap_or_default();
    let service = crate::server::driven_service(router, crate::server::ServeShape::of(&server_config));
    let discovered_before: HashMap<String, u64> = discovered
        .as_ref()
        .map(|handle| {
            handle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entries()
                .into_iter()
                .map(|(code, entry)| (code.clone(), entry.occurrences))
                .collect()
        })
        .unwrap_or_default();

    let mut outcome = BatchOutcome {
        summary: Default::default(),
        entries: Vec::new(),
        undrivable: Vec::new(),
        selected_other: Vec::new(),
        timeouts: 0,
        answered_early: 0,
        discovered_codes: Vec::new(),
        notes: Vec::new(),
    };

    for loaded in session.files_sorted() {
        let route = &loaded.route;
        if let Some(path) = &opts.path
            && *path != route.path
        {
            continue;
        }
        if let Some(method) = &opts.method {
            let wire = crate::openapi::method_token::display_token(&route.method);
            let same = if case_sensitive { *method == wire } else { method.eq_ignore_ascii_case(&wire) };
            if !same {
                continue;
            }
        }
        for (index, case) in loaded.file.cases.iter().enumerate() {
            if let Some(scenario) = &opts.scenario
                && case.scenario.as_deref() != Some(scenario.as_str())
            {
                continue;
            }
            let file_display = crate::testing::session::test_file_display(route);
            let undrivable = |reason: String| {
                serde_json::json!({
                    "method": crate::openapi::method_token::display_token(&route.method),
                    "path": route.path,
                    "case": case.name,
                    "file": file_display,
                    "reason": reason,
                })
            };
            let request = match build_batch_request(&session, route, case, &prefix, case_sensitive) {
                Ok(request) => request,
                Err(reason) => {
                    outcome.undrivable.push(undrivable(reason));
                    continue;
                }
            };
            let before = session.report_len();
            let mut svc = service.clone();
            let call = async {
                futures_util::future::poll_fn(|cx| tower_service::Service::<axum::http::Request<axum::body::Body>>::poll_ready(&mut svc, cx))
                    .await
                    .ok();
                tower_service::Service::call(&mut svc, request).await
            };
            let response = match tokio::time::timeout(BATCH_REQUEST_TIMEOUT, call).await {
                Ok(Ok(response)) => response,
                Ok(Err(never)) => match never {},
                Err(_) => {
                    outcome.timeouts += 1;
                    outcome.entries.push(serde_json::json!({
                        "method": crate::openapi::method_token::display_token(&route.method),
                        "path": route.path,
                        "case": case.name,
                        "file": file_display,
                        "verdict": "timeout",
                        "timeoutSeconds": BATCH_REQUEST_TIMEOUT.as_secs(),
                    }));
                    continue;
                }
            };
            let status = response.status().as_u16();
            if session.report_len() > before
                && let Some((entry, served_index)) = session.last_entry()
            {
                if entry.case_name.is_some() && served_index != Some(index) {
                    outcome.selected_other.push(serde_json::json!({
                        "method": crate::openapi::method_token::display_token(&route.method),
                        "path": route.path,
                        "case": case.name,
                        "file": file_display,
                        "selectedOther": { "name": entry.case_name, "file": entry.case_file },
                    }));
                }
                outcome.entries.push(crate::testing::report::entry_json(&entry));
            } else {
                let bytes = axum::body::to_bytes(response.into_body(), BATCH_BODY_LIMIT).await.unwrap_or_default();
                let body = serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
                outcome.answered_early += 1;
                outcome.entries.push(serde_json::json!({
                    "method": crate::openapi::method_token::display_token(&route.method),
                    "path": route.path,
                    "case": case.name,
                    "file": file_display,
                    "status": status,
                    "body": crate::testing::report::cap_body(&body),
                    "verdict": "served",
                    "note": "answered before the mock provider was reached",
                }));
            }
        }
    }

    outcome.summary = session.summary();
    if let Some(handle) = &discovered {
        let guard = handle.lock().unwrap_or_else(|p| p.into_inner());
        outcome.discovered_codes = guard
            .entries()
            .into_iter()
            .filter(|(code, entry)| discovered_before.get(*code).is_none_or(|before| entry.occurrences > *before))
            .map(|(code, _)| code.clone())
            .collect();
    }
    outcome.notes = notes.0.iter().map(ReportLine::render).collect();
    Ok(outcome)
}

/// A case's `request` block as a real HTTP request, `{{memory.*}}` substituted. `Err` is why it can't be built.
fn build_batch_request(
    session: &MockSession,
    route: &RouteKey,
    case: &crate::testing::TestCase,
    api_prefix: &str,
    case_sensitive: bool,
) -> Result<axum::http::Request<axum::body::Body>, String> {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

    let path_values = session.substitute_map(&case.request.path);
    let mut used = std::collections::HashSet::new();
    let mut path = String::new();
    for segment in route.path.split('/').filter(|s| !s.is_empty()) {
        path.push('/');
        match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(name) => {
                let Some(value) = path_values.get(name) else {
                    return Err(format!("the case gives no value for path parameter '{name}'"));
                };
                used.insert(name);
                path.push_str(&utf8_percent_encode(value, NON_ALPHANUMERIC).to_string());
            }
            None => path.push_str(&crate::openapi::path_encoding::encode_literal_segment(segment)),
        }
    }
    if path.is_empty() {
        path.push('/');
    }
    if let Some(extra) = path_values.keys().find(|key| !used.contains(key.as_str())) {
        return Err(format!("the case's request.path names '{extra}', which is not a parameter of {}", route.path));
    }

    let mut uri = format!("{api_prefix}{path}");
    let query = session.substitute_map(&case.request.query);
    let mut pairs: Vec<(&String, &String)> = query.iter().collect();
    pairs.sort();
    for (index, (key, value)) in pairs.into_iter().enumerate() {
        uri.push(if index == 0 { '?' } else { '&' });
        uri.push_str(&utf8_percent_encode(key, NON_ALPHANUMERIC).to_string());
        uri.push('=');
        uri.push_str(&utf8_percent_encode(value, NON_ALPHANUMERIC).to_string());
    }

    let wire = crate::openapi::method_token::display_token(&route.method);
    let wire_text = if case_sensitive { wire.clone() } else { wire.to_ascii_uppercase() };
    let method = axum::http::Method::from_bytes(wire_text.as_bytes()).map_err(|_| format!("'{}' is not a usable HTTP method", crate::openapi::untrusted(&wire)))?;
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    for (name, value) in session.substitute_map(&case.request.headers) {
        let name = axum::http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("'{}' is not a valid header name", crate::openapi::untrusted(&name)))?;
        let value = axum::http::HeaderValue::from_str(&value).map_err(|_| format!("the value of header '{name}' is not a valid header value"))?;
        builder = builder.header(name, value);
    }
    if let Some(scenario) = &case.scenario {
        builder = builder.header(crate::testing::session::SCENARIO_HEADER, scenario.as_str());
    }
    let body = match &case.request.body {
        Some(body) => {
            // The case's own Content-Type (e.g. a deliberate `text/plain`) is sent as given, never duplicated.
            if !case.request.headers.keys().any(|name| name.eq_ignore_ascii_case("content-type")) {
                builder = builder.header("content-type", "application/json");
            }
            axum::body::Body::from(serde_json::to_vec(&session.substitute(body)).map_err(|e| e.to_string())?)
        }
        None => axum::body::Body::empty(),
    };
    builder.body(body).map_err(|e| format!("the request could not be built: {e}"))
}

/// `frogs test record <path> <method>` — runs one real request against
/// real infrastructure (no mocks, no security check either — see
/// `endpoint::record_sources`) and appends what actually happened as a new
/// case in the sibling `.test.json` file, creating it if it doesn't exist
/// yet. Per the design doc: this generates the `mocks` (and a starting
/// `expect`, computed from the real response), not the assertions — a
/// human still needs to review the recorded case, trim its `expect` down
/// to what actually matters, and give it a meaningful name.
pub async fn record(cwd: &Path, path: &str, method: &str) -> io::Result<()> {
    // Validated as a method token before any file name is built from it, so an
    // argument like `get.reference` can never match a sibling `.reference.json`.
    if !method_token::is_method_token(method) {
        eprintln!("error: '{}' is not a valid method token", method_token::untrusted_short(method));
        std::process::exit(1);
    }

    let root = require_project_root(cwd);
    let api_root = crate::project::api_base(&root);
    let config = Config::load_or_exit(&api_root);
    let mode = MethodCase::from_case_sensitive(config.server.case_sensitive_methods());

    if let Err(e) = method_token::normalize_cli_method(method, mode) {
        eprintln!("error: '{}' is {e}", method_token::untrusted_short(method));
        std::process::exit(1);
    }

    // Everything below up to `connect_all` is pure filesystem work, done
    // first so a strict refusal, a write target outside the project or a
    // case-variant test file never costs a real connection.
    let boundary = crate::commands::run::link_context(&root, &config.server).boundary;
    let endpoints_root = api_root.join("datasources/endpoints");
    if let Err(e) = boundary.check_write_target(&endpoints_root, LeafRule::Dir) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    let endpoint_tree = crate::commands::run::startup_endpoint_tree(&root, &config.server)?;
    crate::commands::run::load_openapi_for_startup_with_security(
        &root,
        &config.server,
        &endpoint_tree,
        crate::endpoint::route_plan::RootExtras::default(),
        &config.security,
    )?;

    let sql_root = api_root.join("datasources/sql");
    let http_root = api_root.join("datasources/http");
    let http_client = match crate::http::build_http_client(&crate::http::HttpClientSettings {
        max_response_bytes: config.server.effective_http_response_max_bytes(),
    }) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("error: could not build the HTTP client: {e}");
            std::process::exit(1);
        }
    };

    let (request_path, query_params) = split_path_and_query(path);

    let (token, endpoint_file_path, path_params) = match resolve_record_target(&endpoint_tree, &request_path, method, mode) {
        Ok(target) => target,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let endpoint = match read_endpoint_file(&endpoint_file_path, endpoint_tree.is_via_link(&endpoint_file_path)) {
        Ok(endpoint) => endpoint,
        Err(message) => {
            eprintln!("error: {message}");
            std::process::exit(1);
        }
    };

    let test_file_dir = endpoint_file_path.parent().expect("a file always has a parent").to_path_buf();
    let test_file_name = format!("endpoint.{}.test.json", token.file_token());
    let test_file_state = match check_file(&test_file_dir, &test_file_name) {
        Ok(state) => state,
        Err(e) => {
            eprintln!("error: {test_file_name}: {e}");
            std::process::exit(1);
        }
    };

    // The recorded case lands in this folder; refuse before any real call if
    // it resolves outside the project (re-checked again at the write itself).
    if let Err(e) = boundary.check_write_target(&test_file_dir.join(&test_file_name), LeafRule::NoLink) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }

    let prepared = match crate::sql::prepare_connections(&config.connections, &api_root, crate::sql::CheckScope::Full) {
        Ok(prepared) => prepared,
        Err(failures) => {
            let _ = crate::sql::settings::refusal_error(&failures);
            std::process::exit(1);
        }
    };
    for warning in &prepared.warnings {
        tracing::warn!("{warning}");
    }

    let drivers = match crate::sql::connect_all(&config.connections, &prepared).await {
        Ok(drivers) => drivers,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    };

    let (status, response_body, resolved) = match crate::endpoint::record_sources(
        &endpoint,
        &config.services,
        &drivers,
        &sql_root,
        &http_root,
        &http_client,
        &path_params,
        &query_params,
        &Value::Null,
        "frogs-test-record",
        config.server.effective_source_call_timeout_ms(),
    )
    .await
    {
        Ok(result) => result,
        Err((source_name, code, message)) => {
            eprintln!("error: recording failed: source '{source_name}' failed ({code}): {message}");
            eprintln!("nothing was recorded — a non-optional source failing means there's no real response to capture");
            std::process::exit(1);
        }
    };

    let mut mocks = HashMap::new();
    for (name, value) in &resolved {
        match value {
            Some(v) => {
                mocks.insert(name.clone(), MockOutcome::Success(v.clone()));
            }
            None => {
                eprintln!(
                    "warning: source '{name}' failed during recording — it's optional, so the request itself still \
                     succeeded, but no mock was captured for it; add one by hand (e.g. \"{name}\": {{\"fail\": \
                     \"<code>\"}}) if this case should exercise that path"
                );
            }
        }
    }

    // A nested-many source never gets a top-level `resolved` entry of its
    // own (see `endpoint::resolve::resolve_nested_many`), so the loop above
    // never produces a mock for one — its recorded value instead lives
    // embedded in its bracket parent's own first row, already merged there
    // by the real, unmocked recording run just above.
    for (name, source) in &endpoint.sources {
        let (allow_nested_many, parameters) = match source {
            SourceDef::Sql {
                allow_nested_many, parameters, ..
            } => (*allow_nested_many, parameters),
            SourceDef::Http {
                allow_nested_many, parameters, ..
            } => (*allow_nested_many, parameters),
        };
        if !allow_nested_many {
            continue;
        }
        let Ok(parent_name) = nested_many_parent(parameters) else {
            continue;
        };
        let Some(Some(Value::Array(rows))) = resolved.get(parent_name) else {
            continue;
        };
        if let Some(value) = rows.first().and_then(|row| row.get(name)) {
            mocks.insert(name.clone(), MockOutcome::Success(value.clone()));
        }
    }

    let test_file_path = test_file_dir.join(&test_file_name);
    let mut test_file = match &test_file_state {
        FileState::Absent => crate::testing::TestFile { cases: Vec::new() },
        FileState::Present(existing) | FileState::PresentViaLink(existing) => match crate::testing::load(existing) {
            Ok(file) => file,
            Err(e) => {
                eprintln!("error: {}: {e}", test_file_path.display());
                std::process::exit(1);
            }
        },
    };

    test_file.cases.push(crate::testing::TestCase {
        name: format!("recorded {}", chrono::Utc::now().to_rfc3339()),
        scenario: None,
        request: crate::testing::TestRequest {
            path: path_params,
            query: query_params,
            headers: HashMap::new(),
            body: None,
        },
        mocks,
        expect: crate::testing::Expectation {
            status: Some(status),
            body: Some(response_body),
        },
        save: HashMap::new(),
        client_cert: None,
    });

    let json = serde_json::to_string_pretty(&test_file).expect("TestFile always serializes");
    let written: Result<(), EndpointFsError> = match test_file_state {
        FileState::Present(_) | FileState::PresentViaLink(_) => write_existing_file(&boundary, &test_file_dir, &test_file_name, json.as_bytes()),
        FileState::Absent => create_new_file(&boundary, &test_file_dir, &test_file_name, json.as_bytes()),
    };
    if let Err(e) = written {
        eprintln!("error: failed to write {}: {e}", test_file_path.display());
        std::process::exit(1);
    }

    println!("recorded 1 new case into {}", test_file_path.display());
    println!("review its name and expect block (and add any mocks noted above) before relying on it");
    Ok(())
}

#[derive(Debug)]
pub(crate) enum RecordTargetError {
    InvalidToken(String),
    NotServable(String),
    NoEndpointFile { token: String, request_path: String, hint: Option<String> },
}

impl std::fmt::Display for RecordTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::openapi::untrusted;
        match self {
            RecordTargetError::InvalidToken(arg) => write!(f, "'{}' is not a valid method token", method_token::untrusted_short(arg)),
            RecordTargetError::NotServable(arg) => write!(f, "'{}' is a method frogs never serves", method_token::untrusted_short(arg)),
            RecordTargetError::NoEndpointFile { token, request_path, hint } => {
                write!(f, "no endpoint.{}.json found matching {}", untrusted(token), untrusted(request_path))?;
                if let Some(suggestion) = hint {
                    write!(
                        f,
                        " \u{2014} did you mean '{}'? (caseSensitiveMethods is true, so method case matters)",
                        method_token::untrusted_short(suggestion)
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// Everything `record` needs to locate its target before it opens any
/// connection: the method token the argument means under `mode`, the exact
/// `endpoint.<token>.json` that serves `request_path`, and the extracted path
/// parameters. The file name is built only from the token's canonical file
/// form, never from the raw argument.
pub(crate) fn resolve_record_target(
    tree: &EndpointTree,
    request_path: &str,
    arg: &str,
    mode: MethodCase,
) -> Result<(MethodToken, PathBuf, HashMap<String, String>), RecordTargetError> {
    if !method_token::is_method_token(arg) {
        return Err(RecordTargetError::InvalidToken(arg.to_string()));
    }
    let token = method_token::normalize_cli_method(arg, mode).map_err(|e| match e {
        CliMethodError::InvalidToken => RecordTargetError::InvalidToken(arg.to_string()),
        CliMethodError::NotServable => RecordTargetError::NotServable(arg.to_string()),
    })?;
    let file_token = token.file_token().into_owned();
    if let Some((file, params)) = find_endpoint_file(tree, request_path, &file_token) {
        return Ok((token, file, params));
    }
    let upper = arg.to_ascii_uppercase();
    let hint = (mode == MethodCase::Exact && arg != upper)
        .then(|| method_token::normalize_cli_method(&upper, mode).ok())
        .flatten()
        .filter(|candidate| find_endpoint_file(tree, request_path, &candidate.file_token()).is_some())
        .map(|_| upper);
    Err(RecordTargetError::NoEndpointFile {
        token: file_token,
        request_path: request_path.to_string(),
        hint,
    })
}

/// Splits a CLI-supplied path into its path and query parts, e.g.
/// `/cars?maker=Honda` -> (`/cars`, {"maker": "Honda"}). Plain splitting; the
/// query is taken as typed (a CLI argument is already in its literal form),
/// while the path is percent-decoded segment by segment later, in
/// `find_endpoint_file`, because a literal folder is matched on the server
/// by its decoded spelling.
fn split_path_and_query(path: &str) -> (String, HashMap<String, String>) {
    let Some((request_path, query_string)) = path.split_once('?') else {
        return (path.to_string(), HashMap::new());
    };
    let query_params = query_string
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    (request_path.to_string(), query_params)
}

/// Finds the `endpoint.<method>.json` file whose route template (e.g.
/// `/cars/{vin}`) matches `concrete_path` (e.g. `/cars/1HGCM82633A004352`),
/// returning it alongside the path parameters the match extracted. Doesn't
/// reuse `endpoint::build_router`'s axum-facing route matching — nothing
/// here ever registers a real route, so a plain segment-by-segment compare
/// against the same `{name}`-braced folder names `display_path` already
/// reads is simpler than pulling axum's matcher in for this one purpose.
fn find_endpoint_file(tree: &EndpointTree, concrete_path: &str, method: &str) -> Option<(PathBuf, HashMap<String, String>)> {
    let target_name = format!("endpoint.{method}.json");
    let routes: Vec<(String, PathBuf)> = tree
        .files()
        .iter()
        .filter(|file| file.name == target_name)
        .map(|file| (display_path(tree.endpoints_root(), &file.logical), file.logical.clone()))
        .collect();

    // Same reading of the argument as the server's of a request path: a literal
    // segment matches after percent-decoding and NFC (so `caf%C3%A9`, `café`
    // and a decomposed `café` all name one folder), and a parameter receives
    // the decoded text exactly as spelled, never NFC-rewritten.
    let decoded_segments: Vec<String> = concrete_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned())
        .collect();
    let concrete_segments: Vec<&str> = decoded_segments.iter().map(String::as_str).collect();
    for (template, endpoint_file) in &routes {
        let template_segments: Vec<&str> = template.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        if template_segments.len() != concrete_segments.len() {
            continue;
        }

        let mut params = HashMap::new();
        let mut matched = true;
        for (t, c) in template_segments.iter().zip(concrete_segments.iter()) {
            match t.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(name) => {
                    params.insert(name.to_string(), c.to_string());
                }
                None if t == c || crate::openapi::path_encoding::encode_literal_segment(t) == crate::openapi::path_encoding::encode_literal_segment(c) => {}
                None => {
                    matched = false;
                    break;
                }
            }
        }

        if matched {
            return Some((endpoint_file.clone(), params));
        }
    }
    None
}

fn read_endpoint_file(path: &Path, via_link: bool) -> Result<EndpointFile, String> {
    let contents = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    crate::endpoint::parse_endpoint_json(&contents, via_link).map_err(|message| format!("{}: {message}", path.display()))
}

/// A problem with the test-file tree itself (as opposed to one file's
/// contents). `strict_error` ones refuse to start under `strictOpenApi`;
/// otherwise they're printed as warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TestFileFinding {
    pub strict_error: bool,
    pub message: String,
}

/// Every `endpoint.<method>.test.json` in `tree`, paired with the sibling
/// endpoint file it tests (`None` when that sibling can't safely be used) —
/// plus findings about anything odd in the tree, including every link the
/// scan declined to follow.
pub(crate) type DiscoveredTestFile = (String, String, PathBuf, Option<PathBuf>);

pub(crate) fn discover_test_files(tree: &EndpointTree, mode: MethodCase) -> (Vec<DiscoveredTestFile>, Vec<TestFileFinding>) {
    let mut out = Vec::new();
    let mut findings: Vec<TestFileFinding> = tree
        .findings()
        .iter()
        .map(|finding| TestFileFinding {
            strict_error: finding.strict,
            message: finding.message(tree.policy()),
        })
        .collect();
    let root = tree.endpoints_root();
    for file in tree.files() {
        let path = &file.logical;
        let Some(parsed) = method_token::parse_test_file_token(&file.name, mode) else {
            continue;
        };
        let method = match parsed {
            (_, TokenStatus::Valid(token)) => token.file_token().into_owned(),
            (_, TokenStatus::WrongMode { wire }) => {
                findings.push(TestFileFinding {
                    strict_error: true,
                    message: format!(
                        "skipping {}: method '{}' is case-distinct, but caseSensitiveMethods is {} — this file was generated under the other setting",
                        path.display(),
                        method_token::untrusted_short(&wire),
                        mode.case_sensitive()
                    ),
                });
                continue;
            }
            (raw, TokenStatus::Invalid) => {
                let hint = match method_token::canonical_hint(&raw, mode) {
                    Some(canonical) => format!(" — rename it to endpoint.{canonical}.test.json"),
                    None => String::new(),
                };
                findings.push(TestFileFinding {
                    strict_error: true,
                    message: format!(
                        "{}: '{}' is not one of the lowercase HTTP method names (get, post, put, patch, delete, query, ...) the file name must use{hint}; the file is ignored",
                        path.display(),
                        crate::openapi::untrusted(&raw)
                    ),
                });
                continue;
            }
        };
        let display_path = display_path(root, path);
        // Sibling to the test file, same folder — the file the design
        // doc's "config lives next to what it configures" pattern says
        // this test file is testing.
        let parent = path.parent().expect("a file always has a parent");
        let sibling_name = format!("endpoint.{method}.json");
        let sibling_path = parent.join(&sibling_name);
        let endpoint_file = if tree.file_in(parent, &sibling_name).is_some() {
            Some(sibling_path)
        } else if let Some(variant) = tree.case_variant_in(parent, &sibling_name) {
            let e = EndpointFsError::CaseConflict {
                wanted: sibling_name,
                found: variant.name.clone(),
                at: parent.to_path_buf(),
            };
            findings.push(TestFileFinding {
                strict_error: true,
                message: format!("{}: {e}", path.display()),
            });
            None
        } else if std::fs::symlink_metadata(&sibling_path).is_ok() {
            // Present but not in the tree: a link the policy declined, or not a regular file.
            None
        } else {
            Some(sibling_path)
        };
        out.push((display_path, method.to_string(), path.clone(), endpoint_file));
    }
    (out, findings)
}

/// The HTTP method an `endpoint.<method>.test.json` file tests, or `None`
/// for anything else in the tree (the stub/reference files themselves,
/// `_backups/` contents, non-endpoint files).
#[cfg(test)]
fn test_file_method(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let method = name.strip_prefix("endpoint.")?.strip_suffix(".test.json")?;
    Some(method.to_string())
}

/// Converts a folder path under `datasources/endpoints/` into a readable
/// display path, e.g. `.../cars/{vin}/endpoint.get.test.json` ->
/// `/cars/{vin}` — deliberately keeping OpenAPI's own `{name}` braces
/// (unlike `endpoint::url_path_for`'s axum `:name` translation); this is
/// the form `RouteKey::path` carries and the report names routes by.
pub(crate) fn display_path(root: &Path, file_path: &Path) -> String {
    let dir = file_path.parent().expect("a file always has a parent");
    let relative = dir.strip_prefix(root).unwrap_or(dir);
    let segments: Vec<String> = relative.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same `endpoints/` shape `examples/cars-demo` has (`/cars` GET+POST,
    /// `/cars/{vin}` GET with its one `.test.json` sibling) — built fresh
    /// per test rather than read from `examples/`, since `discover_test_files`
    /// and `find_endpoint_file` are purely filename/path-driven and never
    /// parse a file's contents.
    struct EndpointsFixture {
        root: PathBuf,
    }

    impl EndpointsFixture {
        fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for EndpointsFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn sample_endpoints_root() -> EndpointsFixture {
        let root = std::env::temp_dir().join(format!(
            "frogs-commands-test-endpoints-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(root.join("cars/{vin}")).unwrap();
        std::fs::write(root.join("cars/endpoint.get.json"), "{}").unwrap();
        std::fs::write(root.join("cars/endpoint.post.json"), "{}").unwrap();
        std::fs::write(root.join("cars/{vin}/endpoint.get.json"), "{}").unwrap();
        std::fs::write(root.join("cars/{vin}/endpoint.get.test.json"), "{}").unwrap();
        EndpointsFixture { root }
    }

    #[test]
    fn test_file_method_recognizes_a_test_file() {
        let path = Path::new("/proj/datasources/endpoints/cars/endpoint.get.test.json");
        assert_eq!(test_file_method(path), Some("get".to_string()));
    }

    #[test]
    fn test_file_method_ignores_the_stub_and_reference_siblings() {
        assert_eq!(test_file_method(Path::new("/proj/datasources/endpoints/cars/endpoint.get.json")), None);
        assert_eq!(test_file_method(Path::new("/proj/datasources/endpoints/cars/endpoint.get.reference.json")), None);
    }

    #[test]
    fn display_path_keeps_openapi_style_braces() {
        let root = Path::new("/proj/datasources/endpoints");
        let file = root.join("cars").join("{vin}").join("endpoint.get.test.json");
        assert_eq!(display_path(root, &file), "/cars/{vin}");
    }

    #[test]
    fn display_path_maps_the_root_to_a_single_slash() {
        let root = Path::new("/proj/datasources/endpoints");
        let file = root.join("endpoint.get.test.json");
        assert_eq!(display_path(root, &file), "/");
    }

    #[test]
    fn discovers_test_files_and_their_sibling_endpoint_file() {
        let fixture = sample_endpoints_root();
        let (found, findings) = discover_test_files(&tree_for_tests(fixture.path()), MethodCase::Default);
        assert!(findings.is_empty());
        assert_eq!(found.len(), 1, "the fixture has exactly one .test.json file");
        let (display_path, method, test_file_path, endpoint_file_path) = &found[0];
        let endpoint_file_path = endpoint_file_path.as_ref().unwrap();
        assert_eq!(display_path, "/cars/{vin}");
        assert_eq!(method, "get");
        assert!(test_file_path.ends_with("endpoint.get.test.json"));
        assert!(endpoint_file_path.ends_with("endpoint.get.json"));
    }

    #[test]
    fn split_path_and_query_with_no_query_string() {
        let (path, query) = split_path_and_query("/cars/1HGCM82633A004352");
        assert_eq!(path, "/cars/1HGCM82633A004352");
        assert!(query.is_empty());
    }

    #[test]
    fn split_path_and_query_parses_multiple_params() {
        let (path, query) = split_path_and_query("/cars?maker=Honda&model=Accord");
        assert_eq!(path, "/cars");
        assert_eq!(query.get("maker"), Some(&"Honda".to_string()));
        assert_eq!(query.get("model"), Some(&"Accord".to_string()));
    }

    #[test]
    fn find_endpoint_file_matches_a_concrete_path_against_a_braced_template() {
        let fixture = sample_endpoints_root();
        let (file, params) = find_endpoint_file(&tree_for_tests(fixture.path()), "/cars/1HGCM82633A004352", "get").expect("should match the /cars/{vin} template");
        assert!(file.ends_with("endpoint.get.json"));
        assert_eq!(params.get("vin"), Some(&"1HGCM82633A004352".to_string()));
    }

    #[test]
    fn find_endpoint_file_matches_a_flat_path_with_no_params() {
        let fixture = sample_endpoints_root();
        let (file, params) = find_endpoint_file(&tree_for_tests(fixture.path()), "/cars", "get").expect("should match the /cars template");
        assert!(file.ends_with("cars/endpoint.get.json"));
        assert!(params.is_empty());
    }

    #[test]
    fn find_endpoint_file_returns_none_for_an_unknown_path() {
        let fixture = sample_endpoints_root();
        assert!(find_endpoint_file(&tree_for_tests(fixture.path()), "/does/not/exist", "get").is_none());
    }

    #[test]
    fn find_endpoint_file_returns_none_for_the_wrong_segment_count() {
        let fixture = sample_endpoints_root();
        assert!(find_endpoint_file(&tree_for_tests(fixture.path()), "/cars/extra/segment", "get").is_none());
    }

    #[test]
    fn find_endpoint_file_respects_the_method() {
        let fixture = sample_endpoints_root();
        // The fixture has no DELETE endpoint at all.
        assert!(find_endpoint_file(&tree_for_tests(fixture.path()), "/cars/1HGCM82633A004352", "delete").is_none());
    }

    /// A minimal but complete scratch project (`frogs run`'s own
    /// `scratch_api_project` precedent, `src/commands/run.rs`) — everything
    /// `Config::load_or_exit`/`connect_all`/`record` need present, so
    /// `record` runs its real assembly path end to end rather than hitting
    /// `process::exit` on a config problem this test doesn't care about.
    struct RecordFixture {
        root: PathBuf,
    }

    impl Drop for RecordFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// `cars` is a `cardinality: "many"` HTTP source with two rows
    /// (`vin: "AAA"`/`"BBB"`), and `pricing` is its nested-many dependent —
    /// each row's own `vin` becomes the `?vin=` query the fake pricing
    /// server distinguishes on, so row 0 (`AAA`) and row 1 (`BBB`) get
    /// distinguishably different recorded amounts.
    async fn record_fixture() -> RecordFixture {
        use axum::extract::Query;
        use axum::routing::get;
        use axum::{Json, Router};

        let app = Router::new()
            .route("/cars", get(|| async { Json(serde_json::json!([{ "vin": "AAA" }, { "vin": "BBB" }])) }))
            .route(
                "/pricing",
                get(|Query(params): Query<HashMap<String, String>>| async move {
                    let amount = if params.get("vin").map(String::as_str) == Some("AAA") { 111 } else { 222 };
                    Json(serde_json::json!({ "amount": amount }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let root = std::env::temp_dir().join(format!(
            "frogs-commands-test-record-nested-many-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let api_dir = root.join("api");
        std::fs::create_dir_all(api_dir.join("config/errors")).unwrap();
        std::fs::create_dir_all(api_dir.join("security")).unwrap();
        std::fs::create_dir_all(api_dir.join("datasources/http")).unwrap();
        std::fs::create_dir_all(api_dir.join("datasources/endpoints/cars")).unwrap();
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api_dir.join("config/server.json"), r#"{ "features": { "requestValidation": false } }"#).unwrap();
        std::fs::write(api_dir.join("config/errors/core.json"), "{}").unwrap();
        std::fs::write(api_dir.join("config/connections.json"), "{}").unwrap();
        std::fs::write(api_dir.join("security/schemes.json"), "{}").unwrap();
        std::fs::write(
            api_dir.join("datasources/http/cars.json"),
            format!(r#"{{ "method": "GET", "url": "http://{addr}/cars" }}"#),
        )
        .unwrap();
        std::fs::write(
            api_dir.join("datasources/http/pricing.json"),
            format!(r#"{{ "method": "GET", "url": "http://{addr}/pricing?vin={{{{vin}}}}" }}"#),
        )
        .unwrap();
        std::fs::write(
            api_dir.join("datasources/endpoints/cars/endpoint.get.json"),
            r#"{
                "operationId": "listCars",
                "sources": {
                    "cars": { "type": "http", "request": "cars.json", "cardinality": "many" },
                    "pricing": {
                        "type": "http", "request": "pricing.json",
                        "allowNestedMany": true, "maxConcurrency": 2, "maxRows": 10,
                        "parameters": [{ "name": "vin", "from": "sources.cars[].vin" }]
                    }
                },
                "response": { "type": "array", "source": "sources.cars", "items": { "vin": "vin" } }
            }"#,
        )
        .unwrap();

        RecordFixture { root }
    }

    /// `frogs test record`'s new post-loop pass (Point 6's nested-many
    /// extension): a nested-many source never gets its own top-level
    /// `resolved` entry (see `endpoint::resolve::resolve_nested_many`), so
    /// without this pass its recorded mocks would simply never mention it.
    /// This proves the captured mock is exactly the *first* row's own
    /// merged value, not the whole array or some other row's.
    #[tokio::test]
    async fn record_captures_a_nested_many_sources_own_first_row_result_as_its_mock() {
        let fixture = record_fixture().await;

        record(&fixture.root, "/cars", "get")
            .await
            .expect("record should succeed against the real fake infrastructure");

        let test_file_path = fixture.root.join("api/datasources/endpoints/cars/endpoint.get.test.json");
        let test_file = crate::testing::load(&test_file_path).expect("record should have written a loadable test file");
        assert_eq!(test_file.cases.len(), 1);
        let case = &test_file.cases[0];

        assert_eq!(
            case.mocks.get("pricing"),
            Some(&MockOutcome::Success(serde_json::json!({ "amount": 111 }))),
            "the recorded mock for the nested-many source must be exactly row 0's (vin AAA's) own merged result, not row 1's or the whole array"
        );

        // Sanity check: `cars` itself *did* get an ordinary top-level mock
        // (it's a real, resolved source, just not a nested-many one), and
        // its own recorded array still has the merge embedded per row —
        // proving this is reading the same real resolution the nested-many
        // pass also reads from, not a separately mocked value.
        let Some(MockOutcome::Success(cars_mock)) = case.mocks.get("cars") else {
            panic!("expected an ordinary Success mock for 'cars'");
        };
        assert_eq!(cars_mock[0]["pricing"]["amount"], 111);
        assert_eq!(cars_mock[1]["pricing"]["amount"], 222);
    }

    /// `frogs test record` must keep writing exactly the file shape it did
    /// before scenarios existed — a freshly recorded (untagged) case must
    /// not gain a `scenario` key, or every recorded corpus would churn.
    #[tokio::test]
    async fn record_writes_no_scenario_key_for_a_freshly_recorded_case() {
        let fixture = record_fixture().await;
        record(&fixture.root, "/cars", "get").await.expect("record should succeed");
        let raw = std::fs::read_to_string(fixture.root.join("api/datasources/endpoints/cars/endpoint.get.test.json")).unwrap();
        assert!(!raw.contains("scenario"), "an untagged recorded case must serialize without any scenario key:\n{raw}");
    }

    // ----------------------------------------------------------------------
    // `frogs test` as a mock server, driven through `build_mock_router`
    // (everything `run` does short of binding the configured port).
    // ----------------------------------------------------------------------

    /// A real HTTP server every "real infrastructure" reference in the
    /// fixture points at — every hit is counted, and the whole point of the
    /// tests below is that the count stays at zero.
    struct FakeUpstream {
        addr: std::net::SocketAddr,
        hits: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FakeUpstream {
        fn hits(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    async fn fake_upstream() -> FakeUpstream {
        use axum::extract::State;
        use axum::{Json, Router};

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = Router::new()
            .fallback(|State(hits): State<Arc<std::sync::atomic::AtomicUsize>>| async move {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Json(serde_json::json!({ "maker": "REAL-UPSTREAM", "active": true, "vin": "REAL" }))
            })
            .with_state(hits.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        FakeUpstream { addr, hits }
    }

    struct MockProject {
        root: PathBuf,
        upstream: FakeUpstream,
    }

    impl Drop for MockProject {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// A complete scratch API project whose every source and verifier
    /// points at real-but-must-never-be-touched infrastructure: HTTP
    /// sources and the verifier at `fake_upstream`, and a sqlite connection
    /// at a path that cannot be opened.
    ///
    /// Routes:
    /// - `GET /cars/{vin}` — `car` (required HTTP) + `pricing` (optional
    ///   HTTP), with a test file covering happy/unmocked/scenario cases.
    /// - `POST /cars` — `create` (HTTP), one case that `save`s the vin.
    /// - `GET /secret` — `security: apiKeyAuth` (HTTP verifier), no sources.
    /// - `GET /untested` — an HTTP source, no test file.
    /// - `GET /sqlcar` — a SQL source on the unreachable connection, no test file.
    /// - `GET /ping` — no sources, no security, no test file.
    async fn mock_project() -> MockProject {
        let upstream = fake_upstream().await;
        let addr = upstream.addr;
        let root = std::env::temp_dir().join(format!(
            "frogs-commands-test-mock-server-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let api = root.join("api");
        for dir in [
            "config/errors",
            "security/verifiers",
            "datasources/http",
            "datasources/sql/db",
            "datasources/endpoints/cars/{vin}",
            "datasources/endpoints/secret",
            "datasources/endpoints/untested",
            "datasources/endpoints/sqlcar",
            "datasources/endpoints/ping",
        ] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api.join("config/server.json"), r#"{ "features": { "requestValidation": false } }"#).unwrap();
        std::fs::write(
            api.join("config/errors/core.json"),
            r#"{
                "auth.invalid_credentials": { "httpStatus": 401, "exposeDetail": true },
                "auth.verifier_unavailable": { "httpStatus": 500, "exposeDetail": false }
            }"#,
        )
        .unwrap();
        let unreachable_db = root.join("does-not-exist").join("db.sqlite").display().to_string().replace('\\', "/");
        std::fs::write(
            api.join("config/connections.json"),
            format!(r#"{{ "db": {{ "driver": "sqlite", "database": "{unreachable_db}" }} }}"#),
        )
        .unwrap();
        std::fs::write(api.join("security/schemes.json"), r#"{ "apiKeyAuth": { "verifier": "apiKeyVerifier.json" } }"#).unwrap();
        std::fs::write(
            api.join("security/verifiers/apiKeyVerifier.json"),
            r#"{ "type": "http", "request": "verify.json", "parameters": [{ "name": "key", "from": "header.X-Api-Key" }], "validIf": "response.active = true" }"#,
        )
        .unwrap();
        std::fs::write(
            api.join("datasources/http/upstream.json"),
            format!(r#"{{ "method": "GET", "url": "http://{addr}/car" }}"#),
        )
        .unwrap();
        std::fs::write(
            api.join("datasources/http/verify.json"),
            format!(r#"{{ "method": "GET", "url": "http://{addr}/verify?key={{{{key}}}}" }}"#),
        )
        .unwrap();
        std::fs::write(api.join("datasources/sql/db/car.sql"), "SELECT 'REAL' AS maker;").unwrap();

        let endpoints = api.join("datasources/endpoints");
        std::fs::write(
            endpoints.join("cars/{vin}/endpoint.get.json"),
            r#"{
                "operationId": "getCar",
                "sources": {
                    "car": { "type": "http", "request": "upstream.json" },
                    "pricing": { "type": "http", "request": "upstream.json", "optional": true }
                },
                "response": { "maker": "sources.car.maker", "price": "sources.pricing.amount" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("cars/{vin}/endpoint.get.test.json"),
            r#"{ "cases": [
                {
                    "name": "happy path",
                    "request": { "path": { "vin": "AAA" } },
                    "mocks": { "car": { "maker": "Honda" }, "pricing": { "amount": 1 } },
                    "expect": { "status": 200, "body": { "maker": "Honda", "price": 1 } }
                },
                {
                    "name": "pricing unmocked",
                    "request": { "path": { "vin": "BBB" } },
                    "mocks": { "car": { "maker": "Honda" } },
                    "expect": { "status": 200, "body": { "maker": "Honda" } }
                },
                {
                    "name": "car unmocked",
                    "request": { "path": { "vin": "CCC" } },
                    "mocks": { "pricing": { "amount": 1 } },
                    "expect": { "status": 200 }
                },
                {
                    "name": "pricing down",
                    "scenario": "pricing-down",
                    "request": { "path": { "vin": "AAA" } },
                    "mocks": { "car": { "maker": "Scenario" }, "pricing": { "fail": "datasource.http.timeout" } },
                    "expect": { "status": 200, "body": { "maker": "Scenario", "price": null } }
                },
                {
                    "name": "db down",
                    "scenario": "db-down",
                    "request": { "path": { "vin": "AAA" } },
                    "mocks": { "car": { "fail": "datasource.sql.connection_failed" } },
                    "expect": { "status": 500 }
                },
                {
                    "name": "read back created",
                    "request": { "path": { "vin": "{{memory.vin}}" } },
                    "mocks": { "car": { "maker": "FromMemory" }, "pricing": { "amount": 2 } },
                    "expect": { "status": 200, "body": { "maker": "FromMemory" } }
                }
            ] }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("cars/endpoint.post.json"),
            r#"{
                "operationId": "createCar",
                "successStatus": 201,
                "sources": { "create": { "type": "http", "request": "upstream.json" } },
                "response": { "vin": "sources.create.vin" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("cars/endpoint.post.test.json"),
            r#"{ "cases": [
                {
                    "name": "create",
                    "request": { "body": { "maker": "Honda" } },
                    "mocks": { "create": { "vin": "NEW123" } },
                    "expect": { "status": 201 },
                    "save": { "vin": "response.body.vin" }
                }
            ] }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("secret/endpoint.get.json"),
            r#"{ "operationId": "getSecret", "security": "apiKeyAuth", "sources": {}, "response": {} }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("secret/endpoint.get.test.json"),
            r#"{ "cases": [
                { "name": "verifier not mocked", "request": { "headers": { "X-Api-Key": "unmocked" } }, "expect": { "status": 200 } },
                { "name": "verifier mocked", "request": { "headers": { "X-Api-Key": "mocked" } }, "mocks": { "verifier": { "active": true } }, "expect": { "status": 200 } }
            ] }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("untested/endpoint.get.json"),
            r#"{ "operationId": "untested", "sources": { "car": { "type": "http", "request": "upstream.json" } }, "response": { "maker": "sources.car.maker" } }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("sqlcar/endpoint.get.json"),
            r#"{ "operationId": "sqlcar", "sources": { "car": { "type": "sql", "connection": "db", "script": "car.sql" } }, "response": { "maker": "sources.car.maker" } }"#,
        )
        .unwrap();
        std::fs::write(
            endpoints.join("ping/endpoint.get.json"),
            r#"{ "operationId": "ping", "sources": {}, "response": {} }"#,
        )
        .unwrap();

        MockProject { root, upstream }
    }

    fn default_opts() -> TestServerOptions {
        TestServerOptions {
            port: None,
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            scenario: None,
            report: ReportFormat::Text,
            report_file: None,
        }
    }

    /// Boots the mock router on an ephemeral loopback port and hands back
    /// the base URL plus the session, so a test can both hit routes and
    /// read the verdicts the session recorded.
    async fn serve_mock(project: &MockProject, opts: TestServerOptions) -> (String, Arc<MockSession>) {
        let (router, session, server_config) = build_mock_router(&project.root, &opts)
            .await
            .expect("the mock router must build without touching any infrastructure");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let case_sensitive = server_config.case_sensitive_methods();
        tokio::spawn(async move {
            axum::serve(listener, crate::server::served_service(router, case_sensitive)).await.unwrap();
        });
        (format!("http://{addr}"), session)
    }

    async fn get_json(client: &reqwest::Client, url: &str) -> (u16, Value) {
        let response = client.get(url).send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn the_mock_router_builds_without_connecting_even_though_the_configured_connection_is_unreachable() {
        let project = mock_project().await;

        // First prove the fixture's connection genuinely can't be opened —
        // otherwise "built without connecting" would be a hollow claim.
        let config = Config::load_or_exit(&crate::project::api_base(&project.root));
        assert!(
            crate::sql::connect_all(&config.connections, &crate::sql::PreparedConnections::default())
                .await
                .is_err(),
            "the fixture's sqlite path is inside a nonexistent directory and must be unopenable"
        );

        let (router, session, _) = build_mock_router(&project.root, &default_opts())
            .await
            .expect("frogs test must never call connect_all, so an unreachable connection can't stop it");
        drop(router);
        assert_eq!(session.known_scenarios(), ["db-down", "pricing-down"]);
        assert_eq!(project.upstream.hits(), 0);
    }

    #[tokio::test]
    async fn an_unmocked_required_source_returns_501_source_not_mocked_and_never_contacts_the_upstream() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/cars/CCC")).await;

        assert_eq!(status, 501, "{body}");
        assert_eq!(body["name"], SOURCE_NOT_MOCKED);
        let detail = body["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("source(s) not mocked: car"), "{detail}");
        assert!(detail.contains("matched case \"car unmocked\" in /cars/{vin}/endpoint.get.test.json"), "{detail}");
        assert!(
            !detail.contains(&project.root.display().to_string()),
            "a served detail must never leak an absolute path: {detail}"
        );
        assert_eq!(project.upstream.hits(), 0, "the real upstream must never be dialed for an unmocked source");
        assert_eq!(session.summary().not_mocked, 1);
    }

    #[tokio::test]
    async fn a_route_with_sources_but_no_test_file_returns_501_without_dialing_out() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/untested")).await;
        assert_eq!(status, 501, "{body}");
        assert_eq!(body["name"], SOURCE_NOT_MOCKED);
        assert!(
            body["detail"].as_str().unwrap_or_default().contains("no .test.json file exists for this route"),
            "{body}"
        );

        let (status, body) = get_json(&client, &format!("{base}/sqlcar")).await;
        assert_eq!(
            status, 501,
            "a SQL source on the unreachable connection must fail the same way, never try the driver: {body}"
        );
        assert_eq!(body["name"], SOURCE_NOT_MOCKED);

        assert_eq!(project.upstream.hits(), 0);
        assert_eq!(session.summary().not_mocked, 2);
    }

    #[tokio::test]
    async fn a_route_with_no_sources_no_security_and_no_test_file_serves_normally() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/ping")).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, serde_json::json!({}));
        let summary = session.summary();
        assert_eq!(summary.served, 1);
        assert!(!summary.has_problems());
    }

    #[tokio::test]
    async fn a_fully_mocked_case_is_served_through_the_real_response_mapping_and_passes_its_expect() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, serde_json::json!({ "maker": "Honda", "price": 1 }));
        assert_eq!(project.upstream.hits(), 0);
        let summary = session.summary();
        assert_eq!(summary.passed, 1);
        assert!(!summary.has_problems());
    }

    #[tokio::test]
    async fn an_unmocked_verifier_on_a_secured_route_returns_501_and_never_reaches_the_real_verifier() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let response = client.get(format!("{base}/secret")).header("X-Api-Key", "unmocked").send().await.unwrap();
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, 501, "{body}");
        assert_eq!(body["name"], SOURCE_NOT_MOCKED);
        assert!(body["detail"].as_str().unwrap_or_default().contains("source(s) not mocked: verifier"), "{body}");
        assert_eq!(project.upstream.hits(), 0, "security::verify must never run its real HTTP verifier under frogs test");

        let response = client.get(format!("{base}/secret")).header("X-Api-Key", "mocked").send().await.unwrap();
        assert_eq!(response.status(), 200, "a mocked verifier satisfying validIf authorizes the request");
        assert_eq!(project.upstream.hits(), 0);

        let summary = session.summary();
        assert_eq!((summary.not_mocked, summary.passed), (1, 1));
    }

    #[tokio::test]
    async fn an_unmocked_optional_source_degrades_to_null_and_the_case_still_passes() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/cars/BBB")).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, serde_json::json!({ "maker": "Honda", "price": null }));
        assert_eq!(project.upstream.hits(), 0, "an optional source is degraded, never actually attempted");
        let summary = session.summary();
        assert_eq!(summary.passed, 1);
        assert!(!summary.has_problems(), "an optional unmocked source is reported but is not a problem");
    }

    #[tokio::test]
    async fn a_request_no_case_matches_returns_404_no_matching_case() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/cars/ZZZ")).await;
        assert_eq!(status, 404, "{body}");
        assert_eq!(body["name"], NO_MATCHING_CASE);
        assert!(body["detail"].as_str().unwrap_or_default().contains("GET /cars/{vin}"), "{body}");
        assert_eq!(project.upstream.hits(), 0);
        assert_eq!(session.summary().unmatched, 1);
    }

    #[tokio::test]
    async fn the_scenario_header_selects_a_tagged_case_for_that_one_request_only() {
        let project = mock_project().await;
        let (base, _) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let response = client
            .get(format!("{base}/cars/AAA"))
            .header("X-Frogs-Scenario", "pricing-down")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "maker": "Scenario", "price": null }),
            "the tagged case's mocks, with the mocked pricing failure degraded"
        );

        let (_, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(body["maker"], "Honda", "the header is per-request — the next request is back on the baseline");
        assert_eq!(project.upstream.hits(), 0);
    }

    #[tokio::test]
    async fn an_unknown_scenario_header_is_a_400_unknown_scenario() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let response = client.get(format!("{base}/cars/AAA")).header("X-Frogs-Scenario", "made-up").send().await.unwrap();
        assert_eq!(response.status(), 400);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["name"], UNKNOWN_SCENARIO);
        assert!(
            body["detail"].as_str().unwrap_or_default().contains("known scenarios: db-down, pricing-down"),
            "{body}"
        );
        assert_eq!(session.summary().unmatched, 1);
    }

    #[tokio::test]
    async fn the_control_plane_reports_sets_and_clears_the_process_wide_scenario() {
        let project = mock_project().await;
        let (base, _) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();
        let control = format!("{base}/_frogs/scenario");

        let (status, body) = get_json(&client, &control).await;
        assert_eq!(status, 200);
        assert_eq!(
            body,
            serde_json::json!({ "scenario": null, "source": "baseline", "known": ["db-down", "pricing-down"] })
        );

        let response = client.post(&control).json(&serde_json::json!({ "name": "pricing-down" })).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["scenario"], "pricing-down");
        assert_eq!(body["source"], "control-plane");

        let (_, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(body["maker"], "Scenario", "every subsequent request sees the override without any per-request change");

        let response = client.post(&control).json(&serde_json::json!({ "name": null })).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["source"], "baseline", "{{\"name\": null}} clears the override");
        let (_, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(body["maker"], "Honda");

        client.post(&control).json(&serde_json::json!({ "name": "pricing-down" })).send().await.unwrap();
        let response = client.delete(&control).send().await.unwrap();
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["source"], "baseline", "DELETE clears the override too");
        let (_, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(body["maker"], "Honda");
    }

    #[tokio::test]
    async fn the_control_plane_refuses_an_unknown_name_and_a_non_json_body() {
        let project = mock_project().await;
        let (base, _) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();
        let control = format!("{base}/_frogs/scenario");

        let response = client.post(&control).json(&serde_json::json!({ "name": "made-up" })).send().await.unwrap();
        assert_eq!(response.status(), 400);
        let body: Value = response.json().await.unwrap();
        assert!(body["error"].as_str().unwrap_or_default().contains("unknown scenario 'made-up'"), "{body}");
        let (_, body) = get_json(&client, &control).await;
        assert_eq!(body["source"], "baseline", "a refused name must not have changed anything");

        let response = client
            .post(&control)
            .header("content-type", "text/plain")
            .body(r#"{ "name": "pricing-down" }"#)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            415,
            "a non-JSON content type is refused outright — this is what keeps a cross-origin form post from flipping the scenario"
        );
        let (_, body) = get_json(&client, &control).await;
        assert_eq!(body["source"], "baseline");
    }

    #[tokio::test]
    async fn scenario_precedence_is_header_over_control_plane_over_flag_over_baseline() {
        let project = mock_project().await;
        let opts = TestServerOptions {
            scenario: Some("pricing-down".to_string()),
            ..default_opts()
        };
        let (base, _) = serve_mock(&project, opts).await;
        let client = reqwest::Client::new();
        let control = format!("{base}/_frogs/scenario");

        let (_, body) = get_json(&client, &control).await;
        assert_eq!(body["scenario"], "pricing-down");
        assert_eq!(body["source"], "flag");
        let (_, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(body["maker"], "Scenario", "the --scenario flag is the default for every request");

        client.post(&control).json(&serde_json::json!({ "name": "db-down" })).send().await.unwrap();
        let (status, body) = get_json(&client, &format!("{base}/cars/AAA")).await;
        assert_eq!(status, 500, "the control plane beats the flag — db-down's mocked failure now serves: {body}");
        assert_eq!(body["name"], "datasource.sql.connection_failed");

        let response = client
            .get(format!("{base}/cars/AAA"))
            .header("X-Frogs-Scenario", "pricing-down")
            .send()
            .await
            .unwrap();
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["maker"], "Scenario", "the header beats the control plane");

        client.delete(&control).send().await.unwrap();
        let (_, body) = get_json(&client, &control).await;
        assert_eq!(body["source"], "flag", "clearing the override falls back to the flag, not the baseline");
    }

    #[tokio::test]
    async fn a_value_saved_by_a_post_case_matches_a_later_get_through_a_memory_placeholder() {
        let project = mock_project().await;
        let (base, session) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, _) = get_json(&client, &format!("{base}/cars/NEW123")).await;
        assert_eq!(status, 404, "before anything is saved the {{{{memory.vin}}}} case can't match");

        let response = client
            .post(format!("{base}/cars"))
            .json(&serde_json::json!({ "maker": "Honda" }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body, serde_json::json!({ "vin": "NEW123" }));

        let (status, body) = get_json(&client, &format!("{base}/cars/NEW123")).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["maker"], "FromMemory", "the GET on another route matched via the vin the POST case saved");

        assert_eq!(project.upstream.hits(), 0);
        let summary = session.summary();
        assert_eq!((summary.unmatched, summary.passed), (1, 2));
    }

    #[tokio::test]
    async fn a_json_report_file_records_every_request_with_its_scenario_once_the_session_finishes() {
        let project = mock_project().await;
        let report_path = project.root.join("report.json");
        let opts = TestServerOptions {
            report: ReportFormat::Json,
            report_file: Some(report_path.clone()),
            ..default_opts()
        };
        let (base, session) = serve_mock(&project, opts).await;
        let client = reqwest::Client::new();

        get_json(&client, &format!("{base}/cars/AAA")).await;
        client
            .get(format!("{base}/cars/AAA"))
            .header("X-Frogs-Scenario", "pricing-down")
            .send()
            .await
            .unwrap();
        get_json(&client, &format!("{base}/cars/CCC")).await;

        let summary = session.finish();
        assert_eq!(summary.requests, 3);
        assert!(summary.has_problems(), "the unmocked required source must flip the exit-code rule");

        let report: Value = serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).expect("the report file must be valid JSON");
        assert_eq!(report["summary"]["requests"], 3);
        assert_eq!(report["summary"]["passed"], 2);
        assert_eq!(report["summary"]["notMocked"], 1);
        assert_eq!(report["entries"][0]["scenario"], Value::Null);
        assert_eq!(report["entries"][1]["scenario"], "pricing-down");
        assert_eq!(report["entries"][1]["scenarioSource"], "header");
        assert_eq!(report["entries"][1]["case"], "pricing down");
        assert_eq!(report["entries"][2]["verdict"], "notMocked");
        assert_eq!(report["entries"][2]["unmocked"][0]["name"], "car");

        let leftovers: Vec<String> = std::fs::read_dir(&project.root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// The harness codes are inserted into the loaded registry at startup
    /// specifically so they classify like any other code — under
    /// `debugMode` (the only mode that writes the discovery scratch file)
    /// a 501/404/400 from the harness must not create
    /// `config/errors.discovered.json`.
    #[tokio::test]
    async fn harness_error_codes_never_land_in_the_discovered_errors_scratch_file_even_under_debug_mode() {
        let project = mock_project().await;
        let api = crate::project::api_base(&project.root);
        std::fs::write(api.join("config/server.json"), r#"{ "debugMode": true, "features": { "requestValidation": false } }"#).unwrap();
        let (base, _) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, _) = get_json(&client, &format!("{base}/cars/CCC")).await;
        assert_eq!(status, 501);
        let (status, _) = get_json(&client, &format!("{base}/cars/ZZZ")).await;
        assert_eq!(status, 404);
        let response = client.get(format!("{base}/cars/AAA")).header("X-Frogs-Scenario", "made-up").send().await.unwrap();
        assert_eq!(response.status(), 400);

        assert!(
            !api.join("config/errors.discovered.json").is_file(),
            "test.source_not_mocked / test.no_matching_case / test.unknown_scenario are registry entries, not discoveries"
        );
    }

    /// A project that classifies a harness code itself keeps its own
    /// definition end to end — the served status is the project's, not the
    /// harness default.
    #[tokio::test]
    async fn a_project_defined_harness_code_wins_over_the_harness_default_when_served() {
        let project = mock_project().await;
        let api = crate::project::api_base(&project.root);
        std::fs::write(
            api.join("config/errors/harness.json"),
            r#"{ "test.no_matching_case": { "httpStatus": 422, "exposeDetail": false } }"#,
        )
        .unwrap();
        let (base, _) = serve_mock(&project, default_opts()).await;
        let client = reqwest::Client::new();

        let (status, body) = get_json(&client, &format!("{base}/cars/ZZZ")).await;
        assert_eq!(status, 422, "{body}");
        assert_eq!(body["name"], NO_MATCHING_CASE);
        assert!(body.get("detail").is_none(), "the project said exposeDetail: false, so no detail: {body}");
    }
}

#[cfg(test)]
mod test_file_findings_tests {
    use super::*;

    fn temp_project() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frogs-test-cmd-m1-{}-{}-{n}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn case_insensitive_fs(dir: &Path) -> bool {
        std::fs::write(dir.join("probe_a"), b"").unwrap();
        let insensitive = dir.join("PROBE_A").exists();
        std::fs::remove_file(dir.join("probe_a")).unwrap();
        eprintln!("case-insensitive filesystem: {insensitive}");
        insensitive
    }

    const TEST_FILE: &str = r#"{ "cases": [ { "name": "c", "request": {}, "mocks": {}, "expect": { "status": 200 } } ] }"#;
    const STUB: &str = r#"{ "operationId": "x", "sources": {}, "response": {} }"#;

    /// A complete scratch API project with one route `/things`.
    fn project(server_json: &str) -> PathBuf {
        let root = temp_project();
        let api = root.join("api");
        for dir in ["config/errors", "security", "datasources/endpoints/things"] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.1.0\ninfo: { title: t, version: '1' }\npaths:\n  /things:\n    get:\n      operationId: getThings\n      responses: { '200': { description: ok } }\n").unwrap();
        std::fs::write(api.join("config/server.json"), server_json).unwrap();
        std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
        std::fs::write(api.join("config/connections.json"), "{}").unwrap();
        std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
        std::fs::write(api.join("datasources/endpoints/things/endpoint.get.json"), STUB).unwrap();
        root
    }

    fn opts() -> TestServerOptions {
        TestServerOptions {
            port: None,
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            scenario: None,
            report: ReportFormat::Text,
            report_file: None,
        }
    }

    #[test]
    fn a_test_file_with_an_uppercase_method_beside_a_lowercase_stub_yields_a_bad_token_and_a_case_conflict_finding() {
        let root = temp_project();
        case_insensitive_fs(&root);
        std::fs::write(root.join("endpoint.get.json"), STUB).unwrap();
        std::fs::write(root.join("endpoint.GET.test.json"), TEST_FILE).unwrap();

        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(files.is_empty(), "a non-canonical test file is excluded from the corpus");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings.iter().all(|f| f.strict_error));
        assert!(findings.iter().any(|f| f.message.contains("lowercase HTTP method")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_test_file_with_a_made_up_method_token_is_a_bad_token_finding_and_is_excluded() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.foo.json"), STUB).unwrap();
        std::fs::write(root.join("endpoint.foo.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(files.is_empty(), "a non-canonical test file is excluded from the corpus");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].strict_error);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_clean_tree_with_a_lowercase_pair_has_no_findings() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.post.json"), STUB).unwrap();
        std::fs::write(root.join("endpoint.post.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert_eq!(files.len(), 1);
        assert!(findings.is_empty(), "{findings:?}");
        assert!(files[0].3.as_ref().unwrap().ends_with("endpoint.post.json"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_test_file_with_no_sibling_stub_still_carries_the_would_be_sibling_path() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.get.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(findings.is_empty());
        assert!(files[0].3.as_ref().unwrap().ends_with("endpoint.get.json"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn backups_folders_are_never_walked_for_test_files() {
        let root = temp_project();
        std::fs::create_dir_all(root.join("_backups")).unwrap();
        std::fs::write(root.join("_backups/endpoint.get.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(files.is_empty());
        assert!(findings.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_linked_folder_is_reported_as_a_strict_finding_and_never_descended_into() {
        let root = temp_project();
        let outside = temp_project();
        std::fs::write(outside.join("endpoint.get.test.json"), TEST_FILE).unwrap();
        let link = root.join("linked");
        let linked = crate::openapi::fs_os_tests::link_dir(&outside, &link);
        if !linked {
            eprintln!("skipping: cannot create a link here");
        } else {
            let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
            assert!(files.is_empty(), "must not follow the link: {files:?}");
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(findings[0].strict_error);
            let _ = std::fs::remove_dir(&link);
        }
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[tokio::test]
    async fn a_bad_token_test_file_only_warns_when_not_strict() {
        let root = project(r#"{ "features": { "requestValidation": false } }"#);
        let dir = root.join("api/datasources/endpoints/things");
        std::fs::write(dir.join("endpoint.foo.test.json"), TEST_FILE).unwrap();
        let built = build_mock_router(&root, &opts()).await;
        assert!(built.is_ok(), "{:?}", built.err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_bad_token_test_file_refuses_the_mock_server_under_strict() {
        let root = project(r#"{ "strictOpenApi": true, "features": { "requestValidation": false } }"#);
        let dir = root.join("api/datasources/endpoints/things");
        std::fs::write(dir.join("endpoint.foo.test.json"), TEST_FILE).unwrap();
        let err = build_mock_router(&root, &opts()).await.err().expect("strict + finding must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("1 problem(s)"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_case_variant_sibling_refuses_the_mock_server_under_strict_on_every_filesystem() {
        let root = project(r#"{ "strictOpenApi": true, "features": { "requestValidation": false } }"#);
        case_insensitive_fs(&root);
        let dir = root.join("api/datasources/endpoints/things");
        std::fs::write(dir.join("endpoint.GET.test.json"), TEST_FILE).unwrap();
        assert!(build_mock_router(&root, &opts()).await.is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn strict_refuses_the_mock_server_over_an_unsafe_spec_path_before_assembling_anything() {
        let root = project(r#"{ "strictOpenApi": true, "features": { "requestValidation": false } }"#);
        std::fs::write(
            root.join("openapi.yaml"),
            "openapi: 3.1.0\ninfo: { title: t, version: '1' }\npaths:\n  /a/..:\n    get:\n      operationId: x\n      responses: { '200': { description: ok } }\n",
        )
        .unwrap();
        assert!(build_mock_router(&root, &opts()).await.is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn secured_spec(path: &str) -> String {
        format!(
            "openapi: 3.2.0\ninfo: {{ title: t, version: '1' }}\ncomponents:\n  securitySchemes:\n    a: {{ type: apiKey, in: header, name: ka }}\npaths:\n  /things:\n    get:\n      operationId: getThings\n      responses: {{ '200': {{ description: ok }} }}\n  {path}:\n    get:\n      operationId: shadowed\n      security: [ {{ a: [] }} ]\n      responses: {{ '200': {{ description: ok }} }}\n"
        )
    }

    #[tokio::test]
    async fn a_secured_operation_at_the_control_plane_path_refuses_the_mock_server_when_api_root_puts_it_there() {
        let at_root = project(r#"{ "features": { "requestValidation": false } }"#);
        std::fs::write(at_root.join("openapi.yaml"), secured_spec("/_frogs/scenario")).unwrap();
        let err = build_mock_router(&at_root, &opts())
            .await
            .err()
            .expect("must refuse: the control plane would answer it unauthenticated");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("would be answered by a route that does not enforce their security"), "{err}");

        let nested = project(r#"{ "features": { "requestValidation": false }, "apiRoot": "/_frogs" }"#);
        std::fs::write(nested.join("openapi.yaml"), secured_spec("/scenario")).unwrap();
        assert!(
            build_mock_router(&nested, &opts()).await.is_err(),
            "apiRoot /_frogs places /scenario on the control plane"
        );

        let apart = project(r#"{ "features": { "requestValidation": false }, "apiRoot": "/api" }"#);
        std::fs::write(apart.join("openapi.yaml"), secured_spec("/_frogs/scenario")).unwrap();
        let built = build_mock_router(&apart, &opts()).await;
        assert!(built.is_ok(), "under /api the same path is not the control plane: {:?}", built.err());
        for root in [at_root, nested, apart] {
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[tokio::test]
    async fn a_clean_strict_project_builds_the_mock_router() {
        let root = project(r#"{ "strictOpenApi": true, "features": { "requestValidation": false } }"#);
        let dir = root.join("api/datasources/endpoints/things");
        std::fs::write(dir.join("endpoint.get.test.json"), TEST_FILE).unwrap();
        let built = build_mock_router(&root, &opts()).await;
        assert!(built.is_ok(), "{:?}", built.err());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod m3_tests {
    use super::*;

    fn temp_project() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frogs-commands-test-m3-{}-{}-{n}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn opts() -> TestServerOptions {
        TestServerOptions {
            port: None,
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            scenario: None,
            report: ReportFormat::Text,
            report_file: None,
        }
    }

    const ENDPOINT: &str = r#"{
        "operationId": "findCar",
        "sources": { "car": { "type": "sql", "connection": "db", "script": "car.sql", "cardinality": "one" } },
        "response": { "maker": "sources.car.maker" }
    }"#;
    const TEST_FILE: &str = r#"{ "cases": [ { "name": "happy", "request": { "body": { "q": 1 } }, "mocks": { "car": { "maker": "Honda" } }, "expect": { "status": 200, "body": { "maker": "Honda" } } } ] }"#;

    /// An API project with one route `/cars` whose endpoint/test file names carry `token`.
    fn project(server_json: &str, token: &str) -> PathBuf {
        let root = temp_project();
        let api = root.join("api");
        for dir in ["config/errors", "security", "datasources/sql/db", "datasources/endpoints/cars"] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api.join("config/server.json"), server_json).unwrap();
        std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
        std::fs::write(
            api.join("config/connections.json"),
            r#"{ "db": { "driver": "sqlite", "database": "/does/not/exist/db.sqlite" } }"#,
        )
        .unwrap();
        std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
        std::fs::write(api.join("datasources/sql/db/car.sql"), "SELECT 'REAL' AS maker;").unwrap();
        std::fs::write(api.join(format!("datasources/endpoints/cars/endpoint.{token}.json")), ENDPOINT).unwrap();
        std::fs::write(api.join(format!("datasources/endpoints/cars/endpoint.{token}.test.json")), TEST_FILE).unwrap();
        root
    }

    async fn serve_mock(root: &Path) -> std::net::SocketAddr {
        let (router, _session, server_config) = build_mock_router(root, &opts()).await.expect("mock router builds");
        crate::server::spawn_served(router, server_config.case_sensitive_methods()).await
    }

    #[tokio::test]
    async fn the_mock_server_serves_a_query_endpoint_with_its_mocked_source() {
        let root = project(r#"{ "features": { "requestValidation": false } }"#, "query");
        let addr = serve_mock(&root).await;
        let response = reqwest::Client::new()
            .request(reqwest::Method::from_bytes(b"QUERY").unwrap(), format!("http://{addr}/cars"))
            .json(&serde_json::json!({ "q": 1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.json::<serde_json::Value>().await.unwrap()["maker"], "Honda");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_mock_server_serves_a_lowercase_get_as_get_unless_methods_are_case_sensitive() {
        for (flag, expected) in [("false", 200), ("true", 405)] {
            let root = project(
                &format!(r#"{{ "features": {{ "requestValidation": false }}, "caseSensitiveMethods": {flag} }}"#),
                "get",
            );
            std::fs::write(
                root.join("api/datasources/endpoints/cars/endpoint.get.test.json"),
                TEST_FILE.replace(r#""request": { "body": { "q": 1 } }"#, r#""request": {}"#),
            )
            .unwrap();
            let addr = serve_mock(&root).await;
            let (line, _, _, _) = crate::server::raw_request(addr, b"get /cars HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
            assert!(line.contains(&format!(" {expected} ")), "caseSensitiveMethods={flag}: {line}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn a_non_canonical_test_file_name_names_the_canonical_spelling_and_mentions_query() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.Query.test.json"), TEST_FILE).unwrap();
        std::fs::write(root.join("endpoint.get.json"), ENDPOINT).unwrap();
        std::fs::write(root.join("endpoint.get.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert_eq!(files.len(), 1, "only the canonical file stays in the corpus");
        assert_eq!(files[0].1, "get");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].strict_error);
        assert!(findings[0].message.contains("rename it to endpoint.query.test.json"), "{}", findings[0].message);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_canonical_query_test_file_is_discovered_with_the_query_token_and_no_finding() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.query.json"), ENDPOINT).unwrap();
        std::fs::write(root.join("endpoint.query.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].1, "query");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_non_canonical_test_file_is_a_warning_normally_and_a_refusal_under_strict() {
        let root = project(r#"{ "features": { "requestValidation": false } }"#, "get");
        std::fs::write(root.join("api/datasources/endpoints/cars/endpoint.Post.test.json"), TEST_FILE).unwrap();
        assert!(build_mock_router(&root, &opts()).await.is_ok(), "warned, excluded, still starts");
        std::fs::write(
            root.join("api/config/server.json"),
            r#"{ "strictOpenApi": true, "features": { "requestValidation": false } }"#,
        )
        .unwrap();
        let err = build_mock_router(&root, &opts()).await.err().expect("strict refuses");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn record_with_an_uppercase_query_argument_writes_endpoint_query_test_json() {
        let root = temp_project();
        let api = root.join("api");
        for dir in ["config/errors", "security", "datasources/sql/db", "datasources/endpoints/things"] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api.join("config/server.json"), r#"{ "features": { "requestValidation": false } }"#).unwrap();
        std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
        std::fs::write(api.join("config/connections.json"), r#"{ "db": { "driver": "sqlite", "database": ":memory:" } }"#).unwrap();
        std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
        std::fs::write(api.join("datasources/sql/db/q.sql"), "SELECT 'Honda' AS maker").unwrap();
        std::fs::write(
            api.join("datasources/endpoints/things/endpoint.query.json"),
            r#"{ "operationId": "q", "sources": { "car": { "type": "sql", "connection": "db", "script": "q.sql", "cardinality": "one" } }, "response": { "maker": "sources.car.maker" } }"#,
        )
        .unwrap();
        record(&root, "/things", "QUERY").await.expect("record succeeds");
        let written = api.join("datasources/endpoints/things/endpoint.query.test.json");
        assert!(written.is_file(), "endpoint.query.test.json must be written");
        let contents = std::fs::read_to_string(&written).unwrap();
        assert!(contents.contains("Honda"), "{contents}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod m4_tests {
    use super::*;

    fn temp_project() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frogs-commands-test-m4-{}-{}-{n}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn opts() -> TestServerOptions {
        TestServerOptions {
            port: None,
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            scenario: None,
            report: ReportFormat::Text,
            report_file: None,
        }
    }

    const ENDPOINT: &str = r#"{
        "operationId": "findCar",
        "sources": { "car": { "type": "sql", "connection": "db", "script": "car.sql", "cardinality": "one" } },
        "response": { "maker": "sources.car.maker" }
    }"#;
    const TEST_FILE: &str =
        r#"{ "cases": [ { "name": "happy", "request": {}, "mocks": { "car": { "maker": "Honda" } }, "expect": { "status": 200, "body": { "maker": "Honda" } } } ] }"#;

    /// An API project with one route `/cars`; each `(endpoint token, test-file token)` pair gets both files.
    fn project(server_json: &str, files: &[(&str, &str)]) -> PathBuf {
        let root = temp_project();
        let api = root.join("api");
        for dir in ["config/errors", "security", "datasources/sql/db", "datasources/endpoints/cars"] {
            std::fs::create_dir_all(api.join(dir)).unwrap();
        }
        std::fs::write(root.join("openapi.yaml"), "openapi: 3.2.0\ninfo: { title: t, version: '1' }\npaths: {}\n").unwrap();
        std::fs::write(api.join("config/server.json"), server_json).unwrap();
        std::fs::write(api.join("config/errors/core.json"), "{}").unwrap();
        std::fs::write(
            api.join("config/connections.json"),
            r#"{ "db": { "driver": "sqlite", "database": "/does/not/exist/db.sqlite" } }"#,
        )
        .unwrap();
        std::fs::write(api.join("security/schemes.json"), "{}").unwrap();
        std::fs::write(api.join("datasources/sql/db/car.sql"), "SELECT 'REAL' AS maker;").unwrap();
        for (endpoint_token, test_token) in files {
            std::fs::write(api.join(format!("datasources/endpoints/cars/endpoint.{endpoint_token}.json")), ENDPOINT).unwrap();
            std::fs::write(api.join(format!("datasources/endpoints/cars/endpoint.{test_token}.test.json")), TEST_FILE).unwrap();
        }
        root
    }

    async fn serve_mock(root: &Path) -> std::net::SocketAddr {
        let (router, _session, server_config) = build_mock_router(root, &opts()).await.expect("mock router builds");
        crate::server::spawn_served(router, server_config.case_sensitive_methods()).await
    }

    async fn status_of(addr: std::net::SocketAddr, method: &str) -> u16 {
        reqwest::Client::new()
            .request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("http://{addr}/cars"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    #[tokio::test]
    async fn the_mock_server_serves_an_upper_purge_route_in_default_mode_under_any_request_spelling() {
        let root = project(r#"{ "features": { "requestValidation": false } }"#, &[("PURGE", "PURGE")]);
        let addr = serve_mock(&root).await;
        for method in ["PURGE", "purge", "Purge"] {
            assert_eq!(status_of(addr, method).await, 200, "{method}");
        }
        assert_eq!(status_of(addr, "GET").await, 405);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_mock_server_in_exact_mode_serves_tilde_purge_for_purge_lowercase_only() {
        let root = project(
            r#"{ "caseSensitiveMethods": true, "features": { "requestValidation": false } }"#,
            &[("~purge", "~purge")],
        );
        let addr = serve_mock(&root).await;
        assert_eq!(status_of(addr, "purge").await, 200);
        assert_eq!(status_of(addr, "PURGE").await, 405);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_mock_server_never_serves_an_endpoint_file_generated_under_the_other_mode() {
        let root = project(r#"{ "features": { "requestValidation": false } }"#, &[("~purge", "~purge")]);
        let addr = serve_mock(&root).await;
        assert_eq!(status_of(addr, "PURGE").await, 404);
        assert_eq!(status_of(addr, "purge").await, 404);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_wrong_mode_test_file_is_a_strict_error_finding_and_leaves_the_corpus() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.~purge.json"), ENDPOINT).unwrap();
        std::fs::write(root.join("endpoint.~purge.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(files.is_empty(), "{files:?}");
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].strict_error);
        assert!(
            findings[0].message.contains("method 'purge' is case-distinct, but caseSensitiveMethods is false"),
            "{}",
            findings[0].message
        );
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Exact);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].1, "~purge", "the corpus keeps the file token, not the wire method");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bare_lowercase_purge_test_file_is_invalid_with_a_rename_hint_to_the_canonical_name() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.purge.test.json"), TEST_FILE).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(files.is_empty());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].strict_error);
        assert!(findings[0].message.contains("rename it to endpoint.PURGE.test.json"), "{}", findings[0].message);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn extension_test_files_for_link_are_discovered_with_their_file_token_and_sibling_stub() {
        let root = temp_project();
        std::fs::write(root.join("endpoint.LINK.test.json"), TEST_FILE).unwrap();
        std::fs::write(root.join("endpoint.LINK.json"), ENDPOINT).unwrap();
        let (files, findings) = discover_test_files(&tree_for_tests(&root), MethodCase::Default);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].1, "LINK");
        assert!(files[0].3.as_ref().unwrap().ends_with("endpoint.LINK.json"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_wrong_mode_test_file_refuses_the_mock_server_under_strict_and_only_warns_otherwise() {
        let strict = project(r#"{ "strictOpenApi": true, "features": { "requestValidation": false } }"#, &[("get", "get")]);
        std::fs::write(strict.join("api/datasources/endpoints/cars/endpoint.~purge.test.json"), TEST_FILE).unwrap();
        assert!(
            build_mock_router(&strict, &opts()).await.is_err(),
            "a strict-error finding must refuse under strictOpenApi"
        );

        let lenient = project(r#"{ "features": { "requestValidation": false } }"#, &[("get", "get")]);
        std::fs::write(lenient.join("api/datasources/endpoints/cars/endpoint.~purge.test.json"), TEST_FILE).unwrap();
        assert!(build_mock_router(&lenient, &opts()).await.is_ok());
        let _ = std::fs::remove_dir_all(&strict);
        let _ = std::fs::remove_dir_all(&lenient);
    }

    // --------------------------------------------------- resolve_record_target

    fn endpoints_with(files: &[(&str, &str)]) -> PathBuf {
        let root = temp_project();
        for (dir, name) in files {
            let d = root.join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(name), ENDPOINT).unwrap();
        }
        root
    }

    #[test]
    fn record_in_default_mode_resolves_lowercase_link_to_the_upper_link_file() {
        let root = endpoints_with(&[("things", "endpoint.LINK.json")]);
        let (token, file, params) = resolve_record_target(&tree_for_tests(&root), "/things", "link", MethodCase::Default).unwrap();
        assert_eq!(token.file_token(), "LINK");
        assert!(file.ends_with("endpoint.LINK.json"));
        assert!(params.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_in_default_mode_maps_get_and_query_in_any_case_to_the_fixed_files() {
        let root = endpoints_with(&[("things", "endpoint.get.json"), ("things", "endpoint.query.json")]);
        for arg in ["get", "GET", "Get"] {
            let (_, file, _) = resolve_record_target(&tree_for_tests(&root), "/things", arg, MethodCase::Default).unwrap();
            assert!(file.ends_with("endpoint.get.json"), "{arg}");
        }
        let (_, file, _) = resolve_record_target(&tree_for_tests(&root), "/things", "query", MethodCase::Default).unwrap();
        assert!(file.ends_with("endpoint.query.json"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_in_exact_mode_lowercase_get_with_only_a_get_file_fails_with_the_did_you_mean_hint() {
        let root = endpoints_with(&[("things", "endpoint.get.json")]);
        let err = resolve_record_target(&tree_for_tests(&root), "/things", "get", MethodCase::Exact).unwrap_err();
        match &err {
            RecordTargetError::NoEndpointFile { token, hint, .. } => {
                assert_eq!(token, "~get");
                assert_eq!(hint.as_deref(), Some("GET"));
            }
            other => panic!("{other:?}"),
        }
        let text = err.to_string();
        assert!(text.contains("no endpoint.~get.json found matching /things"), "{text}");
        assert!(text.contains("did you mean 'GET'? (caseSensitiveMethods is true, so method case matters)"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_in_exact_mode_uses_the_tilde_file_for_lowercase_and_the_plain_file_for_upper() {
        let root = endpoints_with(&[("things", "endpoint.~purge.json"), ("things", "endpoint.PURGE.json"), ("things", "endpoint.get.json")]);
        let (token, file, _) = resolve_record_target(&tree_for_tests(&root), "/things", "purge", MethodCase::Exact).unwrap();
        assert_eq!(token.file_token(), "~purge");
        assert!(file.ends_with("endpoint.~purge.json"));
        let (token, file, _) = resolve_record_target(&tree_for_tests(&root), "/things", "PURGE", MethodCase::Exact).unwrap();
        assert_eq!(token.file_token(), "PURGE");
        assert!(file.ends_with("endpoint.PURGE.json"));
        let (_, file, _) = resolve_record_target(&tree_for_tests(&root), "/things", "GET", MethodCase::Exact).unwrap();
        assert!(file.ends_with("endpoint.get.json"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_in_exact_mode_gives_no_hint_when_the_uppercase_spelling_has_no_file_either() {
        let root = endpoints_with(&[("things", "endpoint.LINK.json")]);
        match resolve_record_target(&tree_for_tests(&root), "/things", "purge", MethodCase::Exact).unwrap_err() {
            RecordTargetError::NoEndpointFile { hint, .. } => assert_eq!(hint, None),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_never_hints_in_default_mode() {
        let root = endpoints_with(&[("things", "endpoint.LINK.json")]);
        match resolve_record_target(&tree_for_tests(&root), "/things", "purge", MethodCase::Default).unwrap_err() {
            RecordTargetError::NoEndpointFile { hint, token, .. } => {
                assert_eq!(hint, None);
                assert_eq!(token, "PURGE");
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_rejects_non_token_arguments_and_never_served_methods() {
        let root = endpoints_with(&[("things", "endpoint.get.json")]);
        for mode in [MethodCase::Default, MethodCase::Exact] {
            for bad in ["A B", "", "A/B", "get\n", &"A".repeat(65)] {
                assert!(
                    matches!(
                        resolve_record_target(&tree_for_tests(&root), "/things", bad, mode),
                        Err(RecordTargetError::InvalidToken(_))
                    ),
                    "{bad:?} {mode:?}"
                );
            }
            for never in ["connect", "CONNECT"] {
                assert!(
                    matches!(
                        resolve_record_target(&tree_for_tests(&root), "/things", never, mode),
                        Err(RecordTargetError::NotServable(_))
                    ),
                    "{never} {mode:?}"
                );
            }
        }
        let message = resolve_record_target(&tree_for_tests(&root), "/things", "A B", MethodCase::Default)
            .unwrap_err()
            .to_string();
        assert_eq!(message, "'A B' is not a valid method token");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_with_a_dotted_argument_can_never_resolve_to_a_sibling_reference_or_test_file() {
        let root = endpoints_with(&[
            ("things", "endpoint.get.json"),
            ("things", "endpoint.get.reference.json"),
            ("things", "endpoint.get.test.json"),
        ]);
        for mode in [MethodCase::Default, MethodCase::Exact] {
            let result = resolve_record_target(&tree_for_tests(&root), "/things", "get.reference", mode);
            assert!(matches!(result, Err(RecordTargetError::NoEndpointFile { .. })), "{mode:?}: {result:?}");
            let result = resolve_record_target(&tree_for_tests(&root), "/things", "get.test", mode);
            assert!(matches!(result, Err(RecordTargetError::NoEndpointFile { .. })), "{mode:?}: {result:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_extracts_path_parameters_for_an_extension_route() {
        let root = endpoints_with(&[("cars/{vin}", "endpoint.LINK.json")]);
        let (_, _, params) = resolve_record_target(&tree_for_tests(&root), "/cars/ABC123", "link", MethodCase::Default).unwrap();
        assert_eq!(params.get("vin").map(String::as_str), Some("ABC123"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_percent_decodes_the_path_and_matches_literal_folders_up_to_nfc() {
        let root = endpoints_with(&[("caf\u{e9}/{id}", "endpoint.get.json")]);
        for spelling in ["/caf%C3%A9/a%20b", "/caf\u{e9}/a%20b", "/cafe\u{301}/a%20b", "/cafe%CC%81/a%20b"] {
            let (_, _, params) = resolve_record_target(&tree_for_tests(&root), spelling, "get", MethodCase::Default).unwrap();
            assert_eq!(params.get("id").map(String::as_str), Some("a b"), "{spelling}");
        }
        // A parameter keeps the spelling it was given.
        let (_, _, params) = resolve_record_target(&tree_for_tests(&root), "/caf%C3%A9/cafe%CC%81", "get", MethodCase::Default).unwrap();
        assert_eq!(params.get("id").map(String::as_str), Some("cafe\u{301}"));
        // A malformed escape stays literal, as on the server.
        let (_, _, params) = resolve_record_target(&tree_for_tests(&root), "/caf%C3%A9/100%", "get", MethodCase::Default).unwrap();
        assert_eq!(params.get("id").map(String::as_str), Some("100%"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_star_method_is_a_valid_token_so_record_reports_a_missing_file_with_the_escaped_name() {
        let root = endpoints_with(&[("things", "endpoint.get.json")]);
        match resolve_record_target(&tree_for_tests(&root), "/things", "A*B", MethodCase::Default).unwrap_err() {
            RecordTargetError::NoEndpointFile { token, .. } => assert_eq!(token, "~_41_2a_42"),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod symlink_tests;

#[cfg(test)]
mod route_tests;

#[cfg(test)]
mod mcp_tests;

#[cfg(test)]
mod body_tests;

#[cfg(test)]
mod db_settings_tests;
