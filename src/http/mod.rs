use std::collections::{HashMap, HashSet};
use std::time::Duration;

use axum::http::HeaderMap;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::Value;

use crate::sql::{SqlValue, sql_value_to_json};

/// RFC 3986 "unreserved" characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
/// are the only bytes left unescaped when substituting a value into a URL
/// template — every other byte, including URL metacharacters like `&`, `=`,
/// `#`, `?`, `/`, is percent-encoded. This is what makes it safe to splice a
/// caller-controlled value (a request header, an API key) into a URL: the
/// value can never be interpreted as introducing a new query parameter,
/// path segment, or fragment.
const URL_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

/// One `datasources/http/<file>.json` file, deserialized straight from
/// disk — mirrors the shape from docs/datasource-schema-design.md's HTTP
/// datasource section.
#[derive(Debug, Deserialize)]
pub struct HttpRequestFile {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub body: Option<Value>,
    #[serde(default)]
    pub auth: Option<HttpAuth>,
    #[serde(rename = "timeoutMs", default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(rename = "responsePath", default)]
    pub response_path: Option<String>,
}

fn default_timeout_ms() -> u64 {
    5000
}

/// Every way executing an HTTP source can fail, kept as a structured type
/// (rather than a flattened `String`) specifically so the caller can
/// classify a failure into one of the design doc's canonical error codes
/// without pattern-matching message text.
#[derive(Debug)]
pub enum HttpError {
    InvalidMethod(String),
    /// The request itself couldn't complete — network/DNS/timeout, as
    /// opposed to completing with a non-2xx status.
    Request(String),
    UpstreamStatus(u16),
    InvalidJson(String),
    ResponsePathNotFound(String),
    Auth(String),
    /// `cardinality: "many"` (`resolve::run_http_source`) expects the
    /// (already `responsePath`-unwrapped) response body to be a JSON array
    /// — this is what it gets instead, e.g. `"an object"`. A shape mismatch
    /// between the endpoint's own declaration and what the upstream
    /// actually sent, the same "upstream didn't hold up its end" category
    /// as `ResponsePathNotFound`/`InvalidJson`, not a config typo.
    NotAnArray(String),
    /// A 3xx answer; redirects are never followed (a followed redirect would
    /// replay credential headers and a query-bearing Referer cross-origin).
    Redirected {
        status: u16,
        target_origin: Option<String>,
    },
    ResponseTooLarge {
        limit: u64,
    },
    BodyRead(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::InvalidMethod(m) => write!(f, "invalid HTTP method '{m}'"),
            HttpError::Request(m) => write!(f, "request failed: {m}"),
            HttpError::UpstreamStatus(status) => write!(f, "upstream returned {status}"),
            HttpError::InvalidJson(m) => write!(f, "invalid JSON response: {m}"),
            HttpError::ResponsePathNotFound(path) => write!(f, "responsePath '{path}' not found in response"),
            HttpError::Auth(m) => write!(f, "{m}"),
            HttpError::NotAnArray(shape) => write!(f, "cardinality 'many' expects a JSON array response, got {shape}"),
            HttpError::Redirected {
                status,
                target_origin: Some(origin),
            } => write!(
                f,
                "upstream answered {status} redirecting to {origin}; redirects are not followed — update the request file's url"
            ),
            HttpError::Redirected { status, target_origin: None } => write!(
                f,
                "upstream answered {status} with a redirect frogs could not read; redirects are not followed — update the request file's url"
            ),
            HttpError::ResponseTooLarge { limit } => write!(f, "upstream response exceeded the {limit}-byte limit (config/server.json httpResponseMaxBytes)"),
            HttpError::BodyRead(m) => write!(f, "could not read the upstream response body: {m}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// A structured block instead of a raw header, since these are the common,
/// nameable cases — secrets are always referenced via `*Env`, never
/// inlined, so datasource files stay safe to commit.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum HttpAuth {
    Bearer {
        #[serde(rename = "tokenEnv")]
        token_env: String,
    },
    ApiKey {
        #[serde(rename = "headerName")]
        header_name: String,
        #[serde(rename = "valueEnv")]
        value_env: String,
    },
    Basic {
        #[serde(rename = "userEnv")]
        user_env: String,
        #[serde(rename = "passwordEnv")]
        password_env: String,
    },
    /// Passes the *caller's own* auth header through unchanged — the one
    /// case a raw env-based secret can't cover. `header` names the inbound
    /// header to read (e.g. `"Authorization"`); it's sent to the upstream
    /// under that exact same name.
    Forward { header: String },
}

/// Wall-clock cap on the TCP/TLS connect phase, independent of the
/// per-request `timeoutMs` (which bounds the whole call).
pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

const DEFAULT_MAX_RESPONSE_BYTES: u64 = 10 * 1024 * 1024;
const BODY_PREALLOC_CAP: u64 = 64 * 1024;
const REDIRECT_ORIGIN_MAX_CHARS: usize = 200;
const REQUEST_ERROR_MAX_BYTES: usize = 512;

#[derive(Clone, Copy, Debug)]
pub struct HttpClientSettings {
    pub max_response_bytes: u64,
}

impl Default for HttpClientSettings {
    fn default() -> Self {
        Self {
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

/// The one HTTP client type `execute` accepts. Fields are private and there
/// is deliberately no conversion from a bare `reqwest::Client`, so the only
/// way to get one is `build_http_client`, which applies the no-redirect and
/// connect-timeout policy.
#[derive(Clone, Debug)]
pub struct HttpClient {
    inner: reqwest::Client,
    max_response_bytes: u64,
}

pub fn build_http_client(settings: &HttpClientSettings) -> Result<HttpClient, String> {
    let inner = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(HttpClient {
        inner,
        max_response_bytes: settings.max_response_bytes,
    })
}

#[cfg(test)]
impl HttpClient {
    pub fn for_tests() -> Self {
        build_http_client(&HttpClientSettings::default()).expect("test HTTP client must build")
    }

    pub fn for_tests_with_limit(bytes: u64) -> Self {
        build_http_client(&HttpClientSettings { max_response_bytes: bytes }).expect("test HTTP client must build")
    }
}

/// reqwest's `Display` and `Debug` both print the full request URL, query
/// string included (which can carry a substituted credential), so every
/// `reqwest::Error` must be rendered through here and nowhere else.
fn describe_reqwest_error(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut out = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    if out.len() > REQUEST_ERROR_MAX_BYTES {
        let mut cut = REQUEST_ERROR_MAX_BYTES;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// Scheme, host and port of the redirect target only: never userinfo, path,
/// query, fragment, or the raw `Location` value, any of which can carry a
/// secret.
fn redirect_target_origin(response: &reqwest::Response) -> Option<String> {
    let location = response.headers().get(reqwest::header::LOCATION)?.to_str().ok()?;
    let url = response.url().join(location).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let mut origin = url.origin().ascii_serialization();
    if origin.chars().count() > REDIRECT_ORIGIN_MAX_CHARS {
        origin = origin.chars().take(REDIRECT_ORIGIN_MAX_CHARS).collect();
    }
    Some(origin)
}

async fn read_capped_body(mut response: reqwest::Response, limit: u64) -> Result<Vec<u8>, HttpError> {
    let declared = response.content_length();
    if declared.is_some_and(|n| n > limit) {
        return Err(HttpError::ResponseTooLarge { limit });
    }
    let capacity = declared.unwrap_or(0).min(limit).min(BODY_PREALLOC_CAP);
    let mut body: Vec<u8> = Vec::with_capacity(capacity as usize);
    while let Some(chunk) = response.chunk().await.map_err(|e| HttpError::BodyRead(describe_reqwest_error(e)))? {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > limit {
            return Err(HttpError::ResponseTooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Takes the `responsePath` subtree out of the parsed document by move, so
/// the rest of the document is dropped instead of living alongside a clone.
fn take_path(value: &mut Value, path: &str) -> Option<Value> {
    let mut current = value;
    for part in path.split('.') {
        current = current.get_mut(part)?;
    }
    Some(current.take())
}

/// Executes one HTTP source: substitutes `{{param}}` templates into the
/// URL and body, applies auth, sends the request, and unwraps `responsePath`
/// if present. Returns the (already-unwrapped) JSON body on success.
///
/// `array_params` names every bound parameter the *endpoint file* declared
/// `"type": "array"` — used only to decide whether a bare `"body":
/// "{{name}}"` template should reconstitute `name`'s real JSON shape (see
/// `whole_value_passthrough`) rather than substitute it as a string like
/// every other template position does.
///
/// Invariant: the body of a non-success or redirect response is never read.
/// Any future error-body excerpt must go through `read_capped_body` with a
/// 4 KiB cap.
pub async fn execute(
    client: &HttpClient,
    request: &HttpRequestFile,
    params: &HashMap<String, SqlValue>,
    array_params: &HashSet<String>,
    caller_headers: &HeaderMap,
) -> Result<Value, HttpError> {
    if substitutes_a_dot_segment(&request.url, params) {
        return Err(HttpError::Request(
            "a URL parameter value is a dot segment ('.' or '..'), which would rewrite the request path".to_string(),
        ));
    }
    let url = substitute_string(&request.url, params);
    let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| HttpError::InvalidMethod(format!("{}: {e}", request.method)))?;

    let mut builder = client.inner.request(method, &url).timeout(Duration::from_millis(request.timeout_ms));

    if let Some(body) = &request.body {
        let substituted = whole_value_passthrough(body, params, array_params).unwrap_or_else(|| substitute_value(body, params));
        builder = builder.json(&substituted);
    }

    if let Some(auth) = &request.auth {
        builder = apply_auth(builder, auth, caller_headers)?;
    }

    let response = builder.send().await.map_err(|e| HttpError::Request(describe_reqwest_error(e)))?;
    let status = response.status();
    if status.is_redirection() {
        return Err(HttpError::Redirected {
            status: status.as_u16(),
            target_origin: redirect_target_origin(&response),
        });
    }
    if !status.is_success() {
        return Err(HttpError::UpstreamStatus(status.as_u16()));
    }

    let bytes = read_capped_body(response, client.max_response_bytes).await?;
    let mut body: Value = serde_json::from_slice(&bytes).map_err(|e| HttpError::InvalidJson(e.to_string()))?;
    drop(bytes);

    match &request.response_path {
        Some(path) => take_path(&mut body, path).ok_or_else(|| HttpError::ResponsePathNotFound(path.clone())),
        None => Ok(body),
    }
}

fn apply_auth(builder: reqwest::RequestBuilder, auth: &HttpAuth, caller_headers: &HeaderMap) -> Result<reqwest::RequestBuilder, HttpError> {
    match auth {
        HttpAuth::Bearer { token_env } => {
            let token = std::env::var(token_env).map_err(|_| HttpError::Auth(format!("env var '{token_env}' not set for bearer auth")))?;
            Ok(builder.bearer_auth(token))
        }
        HttpAuth::ApiKey { header_name, value_env } => {
            let value = std::env::var(value_env).map_err(|_| HttpError::Auth(format!("env var '{value_env}' not set for apiKey auth")))?;
            Ok(builder.header(header_name, value))
        }
        HttpAuth::Basic { user_env, password_env } => {
            let user = std::env::var(user_env).map_err(|_| HttpError::Auth(format!("env var '{user_env}' not set for basic auth")))?;
            let password = std::env::var(password_env).map_err(|_| HttpError::Auth(format!("env var '{password_env}' not set for basic auth")))?;
            Ok(builder.basic_auth(user, Some(password)))
        }
        // Same "fail the source clearly" posture a missing env var already
        // gets for the other three auth types — a caller who didn't send
        // the header being forwarded gets a clear auth error, not a request
        // silently sent with no auth at all.
        HttpAuth::Forward { header } => {
            let value = caller_headers
                .get(header.as_str())
                .ok_or_else(|| HttpError::Auth(format!("caller sent no '{header}' header to forward")))?;
            Ok(builder.header(header.as_str(), value.clone()))
        }
    }
}

fn sql_value_to_string(value: &SqlValue) -> String {
    match value {
        SqlValue::Null => String::new(),
        SqlValue::Bool(b) => b.to_string(),
        SqlValue::Int(n) => n.to_string(),
        SqlValue::Float(f) => f.to_string(),
        SqlValue::Text(s) => s.clone(),
        SqlValue::Timestamp(ts) => ts.to_rfc3339(),
        // Ordinary (non-`"type": "array"`) templating always stringifies —
        // `whole_value_passthrough` is the separate path that reconstitutes
        // a real array/object shape for an array-typed parameter.
        SqlValue::Array(_) => sql_value_to_json(value).to_string(),
    }
}

/// Walks `template`, replacing every `{{name}}` with `encode`'s transform
/// of the matching parameter's string form (an unresolvable name
/// substitutes an empty string either way — the same "say so via a failed
/// request, don't crash" posture used elsewhere). `encode` sees the
/// placeholder's own name alongside its value, so a caller can vary the
/// transform per-placeholder (see `substitute_string`'s `services.`
/// carve-out) rather than only per-template. Static template text outside
/// `{{...}}` is never touched, only the substituted values are — shared by
/// `substitute_string` (URL context, percent-encoded) and
/// `substitute_literal` (JSON body context, verbatim) below.
fn substitute_template(template: &str, params: &HashMap<String, SqlValue>, encode: impl Fn(&str, &str) -> String) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        match rest.find("}}") {
            Some(end) => {
                let name = rest[..end].trim();
                let raw = sql_value_to_string(params.get(name).unwrap_or(&SqlValue::Null));
                out.push_str(&encode(name, &raw));
                rest = &rest[end + 2..];
            }
            None => {
                out.push_str("{{");
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The reserved namespace `run_http_source` (`endpoint::resolve`) seeds
/// `bound` with for the service registry (`config/services.json`) — a
/// server-operator-authored base URL, not caller input, so (unlike every
/// other substituted value) it must reach the URL verbatim: percent-encoding
/// it would mangle its own `://` and `:<port>` into something reqwest can't
/// parse at all.
const SERVICE_REGISTRY_PREFIX: &str = "services.";

/// Substitutes `{{param}}` into a URL template, percent-encoding each
/// substituted value (see `URL_COMPONENT`) — critical when the value came
/// from a caller-controlled source, like a security verifier binding a
/// request header directly into a token-introspection URL. Without this, a
/// crafted header value could inject its own `&extra=param` and change
/// which query parameters the receiving server sees. The one exception is a
/// `services.<name>` placeholder (see `SERVICE_REGISTRY_PREFIX`), passed
/// through unencoded since it's a trusted base URL, not a value a caller
/// could have influenced.
fn substitute_string(template: &str, params: &HashMap<String, SqlValue>) -> String {
    substitute_template(template, params, |name, v| {
        if name.starts_with(SERVICE_REGISTRY_PREFIX) {
            v.to_string()
        } else {
            utf8_percent_encode(v, URL_COMPONENT).to_string()
        }
    })
}

/// Whether a substituted value is exactly `.` or `..` (or any run of dots). Even percent-encoded, the URL
/// parser treats that as a dot segment and resolves it, climbing out of the template's path prefix, so
/// such a request is refused rather than sent.
fn substitutes_a_dot_segment(template: &str, params: &HashMap<String, SqlValue>) -> bool {
    let found = std::cell::Cell::new(false);
    substitute_template(template, params, |name, v| {
        if !name.starts_with(SERVICE_REGISTRY_PREFIX) && !v.is_empty() && v.bytes().all(|b| b == b'.') {
            found.set(true);
        }
        String::new()
    });
    found.get()
}

/// Substitutes `{{param}}` verbatim — no percent-encoding — for JSON body
/// templates, where a substituted value is a body *value*, not a URL
/// component, so encoding it would corrupt rather than protect it.
fn substitute_literal(template: &str, params: &HashMap<String, SqlValue>) -> String {
    substitute_template(template, params, |_name, v| v.to_string())
}

/// Walks a JSON body template, substituting `{{param}}` into every string
/// leaf — this is what makes `"body": { "vin": "{{vin}}" }` work the same
/// way as the bare `url` template. Uses `substitute_literal`, not
/// `substitute_string`: these values are going into a JSON body, not a URL,
/// so percent-encoding them would corrupt the value instead of protecting
/// anything.
fn substitute_value(value: &Value, params: &HashMap<String, SqlValue>) -> Value {
    match value {
        Value::String(s) => Value::String(substitute_literal(s, params)),
        Value::Array(items) => Value::Array(items.iter().map(|v| substitute_value(v, params)).collect()),
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), substitute_value(v, params))).collect()),
        other => other.clone(),
    }
}

/// The design doc's array-passthrough form: `"body": "{{items}}"`, the
/// *whole* body being exactly one array-typed parameter's value, preserving
/// its real JSON shape — the target API receives the array (or object) as
/// itself, not as a quoted string containing array-looking text the way
/// `substitute_value`'s normal templating would produce. `None` whenever
/// this form doesn't apply (not a bare `"{{name}}"` string, or `name` isn't
/// one of `array_params`) — the caller falls back to normal templating.
///
/// Gated on `array_params` rather than just trying to parse every bound
/// `SqlValue::Text` as JSON: an ordinary scalar parameter can coincidentally
/// hold a string that *looks* like JSON array/object syntax (e.g. a body
/// field whose value is literally the text `"[1,2,3]"`), and reparsing that
/// unconditionally would silently reinterpret it as a real array. Only a
/// parameter the endpoint file actually declared `"type": "array"` gets
/// that treatment.
fn whole_value_passthrough(body: &Value, params: &HashMap<String, SqlValue>, array_params: &HashSet<String>) -> Option<Value> {
    let Value::String(s) = body else { return None };
    let name = s.strip_prefix("{{")?.strip_suffix("}}")?.trim();
    if name.is_empty() || name.contains("{{") || name.contains("}}") || !array_params.contains(name) {
        return None;
    }

    let value = params.get(name)?;
    Some(match value {
        // Array/object values always travel through `SqlValue` as
        // JSON-encoded text (see `sql::json_value_to_sql_value`) — this is
        // the one place that's deliberately reconstituted into real JSON,
        // rather than left as a stringified blob. A parse failure (the
        // declared `"type": "array"` didn't actually match what `from`
        // resolved to) falls back to a plain string rather than erroring.
        SqlValue::Text(text) => serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone())),
        other => sql_value_to_json(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::routing::get;
    use axum::{Json, Router};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn substitutes_a_single_placeholder() {
        let mut params = HashMap::new();
        params.insert("vin".to_string(), SqlValue::Text("1HGCM82633A004352".to_string()));
        assert_eq!(
            substitute_string("https://example.com/vehicles/{{vin}}/price", &params),
            "https://example.com/vehicles/1HGCM82633A004352/price"
        );
    }

    #[test]
    fn unresolvable_placeholder_becomes_empty_string() {
        let params = HashMap::new();
        assert_eq!(substitute_string("https://example.com/{{missing}}", &params), "https://example.com/");
    }

    #[test]
    fn take_path_unwraps_a_nested_envelope() {
        let mut body = serde_json::json!({ "data": { "amount": 100 } });
        assert_eq!(take_path(&mut body, "data").unwrap(), serde_json::json!({ "amount": 100 }));
    }

    /// A real end-to-end test against a real local HTTP server (spun up on
    /// an ephemeral port for the duration of the test) rather than a mocked
    /// transport — same "verify against the real thing" approach used for
    /// SQLite's `:memory:` tests.
    #[tokio::test]
    async fn executes_a_real_request_with_auth_templating_and_response_unwrapping() {
        async fn pricing_handler(State(expected_token): State<Arc<String>>, headers: HeaderMap) -> Json<Value> {
            let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
            assert_eq!(auth, format!("Bearer {expected_token}"));
            Json(serde_json::json!({ "data": { "amount": 24500, "currency": "USD" } }))
        }

        // SAFETY: this test doesn't run concurrently with anything else
        // that reads/writes this specific env var.
        unsafe {
            std::env::set_var("FROGS_TEST_PRICING_TOKEN", "test-token-123");
        }
        let app = Router::new()
            .route("/vehicles/:vin/price", get(pricing_handler))
            .with_state(Arc::new("test-token-123".to_string()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let request_file = HttpRequestFile {
            method: "GET".to_string(),
            url: format!("http://{addr}/vehicles/{{{{vin}}}}/price"),
            body: None,
            auth: Some(HttpAuth::Bearer {
                token_env: "FROGS_TEST_PRICING_TOKEN".to_string(),
            }),
            timeout_ms: 3000,
            response_path: Some("data".to_string()),
        };

        let mut params = HashMap::new();
        params.insert("vin".to_string(), SqlValue::Text("1HGCM82633A004352".to_string()));

        let client = HttpClient::for_tests();
        let result = execute(&client, &request_file, &params, &HashSet::new(), &HeaderMap::new())
            .await
            .expect("request should succeed");

        assert_eq!(result, serde_json::json!({ "amount": 24500, "currency": "USD" }));
    }

    fn request_file(url: String) -> HttpRequestFile {
        HttpRequestFile {
            method: "GET".to_string(),
            url,
            body: None,
            auth: None,
            timeout_ms: 3000,
            response_path: None,
        }
    }

    #[tokio::test]
    async fn a_non_2xx_status_becomes_upstream_status() {
        let app = Router::new().route("/broken", get(|| async { (axum::http::StatusCode::NOT_FOUND, "nope") }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = HttpClient::for_tests();
        let err = execute(
            &client,
            &request_file(format!("http://{addr}/broken")),
            &HashMap::new(),
            &HashSet::new(),
            &HeaderMap::new(),
        )
        .await
        .expect_err("a 404 upstream response must not be treated as success");

        assert!(matches!(err, HttpError::UpstreamStatus(404)));
    }

    #[tokio::test]
    async fn a_non_json_body_becomes_invalid_json() {
        let app = Router::new().route("/text", get(|| async { "not json at all" }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = HttpClient::for_tests();
        let err = execute(
            &client,
            &request_file(format!("http://{addr}/text")),
            &HashMap::new(),
            &HashSet::new(),
            &HeaderMap::new(),
        )
        .await
        .expect_err("a non-JSON body must not parse as a JSON response");

        assert!(matches!(err, HttpError::InvalidJson(_)));
    }

    #[tokio::test]
    async fn a_response_path_missing_from_the_body_is_reported_not_defaulted() {
        let app = Router::new().route("/price", get(|| async { Json(serde_json::json!({ "amount": 100 })) }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut request = request_file(format!("http://{addr}/price"));
        request.response_path = Some("data".to_string());

        let client = HttpClient::for_tests();
        let err = execute(&client, &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new())
            .await
            .expect_err("a responsePath absent from the body must be an error, not null");

        assert!(matches!(err, HttpError::ResponsePathNotFound(path) if path == "data"));
    }

    #[tokio::test]
    async fn a_connection_that_cannot_be_reached_becomes_a_request_error() {
        // Bind then immediately drop the listener: the port is guaranteed
        // free but nothing is listening on it, so the connection is refused
        // deterministically instead of relying on a hardcoded, possibly-in-use port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let client = HttpClient::for_tests();
        let err = execute(
            &client,
            &request_file(format!("http://{addr}/anything")),
            &HashMap::new(),
            &HashSet::new(),
            &HeaderMap::new(),
        )
        .await
        .expect_err("nothing listening on this port must fail the request, not hang or panic");

        assert!(matches!(err, HttpError::Request(_)));
    }

    #[tokio::test]
    async fn an_invalid_http_method_is_reported_before_any_request_is_sent() {
        let mut request = request_file("http://127.0.0.1:1/unreachable".to_string());
        request.method = "IN VALID".to_string();

        let err = execute(&HttpClient::for_tests(), &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new())
            .await
            .expect_err("a method containing a space isn't a valid HTTP token");

        assert!(matches!(err, HttpError::InvalidMethod(_)));
    }

    #[tokio::test]
    async fn bearer_auth_with_an_unset_env_var_fails_before_sending() {
        let mut request = request_file("http://127.0.0.1:1/unreachable".to_string());
        request.auth = Some(HttpAuth::Bearer {
            token_env: "FROGS_TEST_DEFINITELY_UNSET_TOKEN_VAR".to_string(),
        });

        let err = execute(&HttpClient::for_tests(), &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new())
            .await
            .expect_err("a missing env var for bearer auth must fail, not send an empty token");

        assert!(matches!(err, HttpError::Auth(_)));
    }

    #[tokio::test]
    async fn forward_auth_passes_the_callers_own_header_through_unchanged() {
        async fn echo_auth(headers: HeaderMap) -> Json<Value> {
            let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            Json(serde_json::json!({ "sawAuth": auth }))
        }

        let app = Router::new().route("/whoami", get(echo_auth));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut request = request_file(format!("http://{addr}/whoami"));
        request.auth = Some(HttpAuth::Forward {
            header: "Authorization".to_string(),
        });

        let mut caller_headers = HeaderMap::new();
        caller_headers.insert("authorization", "Bearer caller-own-token".parse().unwrap());

        let result = execute(&HttpClient::for_tests(), &request, &HashMap::new(), &HashSet::new(), &caller_headers)
            .await
            .expect("forward auth should pass the caller's own header through to the upstream");

        assert_eq!(result["sawAuth"], "Bearer caller-own-token");
    }

    #[tokio::test]
    async fn forward_auth_fails_clearly_when_the_caller_never_sent_the_header() {
        let mut request = request_file("http://127.0.0.1:1/unreachable".to_string());
        request.auth = Some(HttpAuth::Forward {
            header: "Authorization".to_string(),
        });

        // No `Authorization` header on this HeaderMap at all — the caller
        // simply didn't send one.
        let err = execute(&HttpClient::for_tests(), &request, &HashMap::new(), &HashSet::new(), &HeaderMap::new())
            .await
            .expect_err("forwarding a header the caller never sent must fail clearly, not send the request with no auth");

        assert!(matches!(err, HttpError::Auth(_)));
    }

    /// A parameter value containing URL metacharacters (`&`, `#`, `=`) is
    /// percent-encoded before it's spliced into a URL, so it can't inject
    /// additional query parameters. See the matching end-to-end test in
    /// `security::verify` for why this matters most in the HTTP-verifier
    /// path, where the substituted value *is* the credential being checked.
    #[test]
    fn a_parameter_value_with_url_metacharacters_is_percent_encoded() {
        let mut params = HashMap::new();
        params.insert("token".to_string(), SqlValue::Text("good-token&admin=true".to_string()));

        let url = substitute_string("https://auth.example.com/introspect?token={{token}}", &params);

        assert_eq!(url, "https://auth.example.com/introspect?token=good-token%26admin%3Dtrue");
    }

    #[test]
    fn whole_value_passthrough_reconstitutes_a_json_encoded_array() {
        let mut params = HashMap::new();
        params.insert("items".to_string(), SqlValue::Text("[1,2,3]".to_string()));
        let array_params = HashSet::from(["items".to_string()]);

        let body = Value::String("{{items}}".to_string());
        assert_eq!(whole_value_passthrough(&body, &params, &array_params), Some(serde_json::json!([1, 2, 3])));
    }

    #[test]
    fn whole_value_passthrough_ignores_a_parameter_not_declared_array_typed() {
        // Same coincidentally-array-looking text, but `items` was never
        // declared `"type": "array"` — must not be reinterpreted as JSON.
        let mut params = HashMap::new();
        params.insert("items".to_string(), SqlValue::Text("[1,2,3]".to_string()));

        let body = Value::String("{{items}}".to_string());
        assert_eq!(whole_value_passthrough(&body, &params, &HashSet::new()), None);
    }

    #[test]
    fn whole_value_passthrough_ignores_a_template_with_surrounding_text() {
        let mut params = HashMap::new();
        params.insert("items".to_string(), SqlValue::Text("[1,2,3]".to_string()));
        let array_params = HashSet::from(["items".to_string()]);

        let body = Value::String("prefix {{items}}".to_string());
        assert_eq!(whole_value_passthrough(&body, &params, &array_params), None);
    }

    #[test]
    fn whole_value_passthrough_ignores_a_non_string_body() {
        let array_params = HashSet::from(["items".to_string()]);
        let body = serde_json::json!({ "items": "{{items}}" });
        assert_eq!(whole_value_passthrough(&body, &HashMap::new(), &array_params), None);
    }

    #[test]
    fn whole_value_passthrough_falls_back_to_a_plain_string_when_the_value_is_not_actually_json() {
        // Declared array-typed, but whatever `from` resolved to wasn't
        // valid JSON — falls back gracefully instead of erroring.
        let mut params = HashMap::new();
        params.insert("items".to_string(), SqlValue::Text("not json".to_string()));
        let array_params = HashSet::from(["items".to_string()]);

        let body = Value::String("{{items}}".to_string());
        assert_eq!(whole_value_passthrough(&body, &params, &array_params), Some(Value::String("not json".to_string())));
    }

    /// The design doc's own array-passthrough example, proven against a
    /// real local server: the target API receives the array as itself
    /// (real JSON structure), not a JSON string containing array-looking
    /// text — the gap `substitute_value`'s normal per-leaf templating would
    /// otherwise leave.
    #[tokio::test]
    async fn a_real_request_passes_an_array_typed_parameter_through_as_the_whole_body() {
        async fn echo(Json(body): Json<Value>) -> Json<Value> {
            Json(body)
        }

        let app = Router::new().route("/items", axum::routing::post(echo));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let request = HttpRequestFile {
            method: "POST".to_string(),
            url: format!("http://{addr}/items"),
            body: Some(Value::String("{{items}}".to_string())),
            auth: None,
            timeout_ms: 3000,
            response_path: None,
        };

        let mut params = HashMap::new();
        params.insert("items".to_string(), SqlValue::Text(r#"[{"maker":"Honda"},{"maker":"Ford"}]"#.to_string()));
        let array_params = HashSet::from(["items".to_string()]);

        let client = HttpClient::for_tests();
        let result = execute(&client, &request, &params, &array_params, &HeaderMap::new())
            .await
            .expect("request should succeed");

        assert_eq!(result, serde_json::json!([{ "maker": "Honda" }, { "maker": "Ford" }]));
    }
}

#[cfg(test)]
mod client_tests;

#[cfg(test)]
mod dot_segment_tests {
    use super::*;

    fn params(value: &str) -> HashMap<String, SqlValue> {
        HashMap::from([
            ("id".to_string(), SqlValue::Text(value.to_string())),
            ("services.base".to_string(), SqlValue::Text("..".to_string())),
        ])
    }

    #[test]
    fn a_value_of_only_dots_is_a_dot_segment() {
        for value in [".", "..", "..."] {
            assert!(substitutes_a_dot_segment("http://h/items/{{id}}/x", &params(value)), "{value}");
        }
    }

    #[test]
    fn values_that_merely_contain_dots_or_are_empty_are_not_refused() {
        for value in ["a.b", "..a", "a..", "v1.2", "", "a/../b"] {
            assert!(!substitutes_a_dot_segment("http://h/items/{{id}}/x", &params(value)), "{value}");
        }
    }

    #[test]
    fn service_registry_placeholders_are_exempt_and_unused_params_do_not_count() {
        assert!(!substitutes_a_dot_segment("{{services.base}}/x", &params("ok")));
        assert!(!substitutes_a_dot_segment("http://h/static", &params("..")));
    }
}
