use crate::http::HttpError;
use crate::sql::SqlError;

/// Every way resolving one source can fail, kept structured (rather than a
/// flattened `String`) so it can be classified into one of the design
/// doc's canonical `config/errors/*.json` codes without pattern-matching
/// message text. `Config`/`NotFound` aren't driver-level failures — they're
/// resolve.rs's own interpretation of "no connection by that name", "the
/// script/request file doesn't exist", or "cardinality one, zero rows".
#[derive(Debug)]
pub enum SourceErrorCause {
    Sql(SqlError),
    Http(HttpError),
    NotFound,
    Config(String),
    /// A `"fail": "<code>"` mock (the testing framework's Point 2) injected
    /// this code directly, bypassing real SQL/HTTP execution entirely —
    /// `code` is already the final registry code, not something to further
    /// classify. This is what lets a test case exercise `onError`/
    /// `exposeDetail`/`optional` degradation/`debugMode` against the real
    /// error-handling logic instead of a re-implementation of it in the
    /// test runner.
    Mocked(String),
    /// A nested-many source's fan-out parent resolved more rows than its own
    /// `maxRows` allows — checked before any per-row future is built (see
    /// `resolve::resolve_nested_many`), never a truncate-and-continue.
    NestedManyRowLimitExceeded {
        resolved: usize,
        max: usize,
    },
    /// One row of a nested-many fan-out didn't complete within its own
    /// `rowTimeoutMs` — goes through the same per-row `optional`/`onError`
    /// handling any other per-row failure gets.
    NestedManyRowTimedOut {
        after_ms: u64,
    },
    /// An ordinary source's real SQL `query()` call didn't complete within
    /// its resolved `callTimeoutMs`/`sourceCallTimeoutMs` bound — see
    /// `docs/frogs-source-call-timeout.md`.
    SqlCallTimedOut {
        after_ms: u64,
    },
    /// An ordinary source's real HTTP `execute()` call didn't complete
    /// within its resolved `callTimeoutMs`/`sourceCallTimeoutMs` bound.
    HttpCallTimedOut {
        after_ms: u64,
    },
}

impl SourceErrorCause {
    /// The stable string code this failure classifies to — looked up in
    /// the `ErrorRegistry` for `httpStatus`/`exposeDetail`. `Config`
    /// failures (missing files, unimplemented features) aren't one of a
    /// datasource's own known failure modes, so they fall back to
    /// `unexpected.error` rather than inventing a code for them.
    pub fn code(&self) -> &str {
        match self {
            SourceErrorCause::Sql(SqlError::ConnectionFailed(_) | SqlError::Misconfigured(_)) => "datasource.sql.connection_failed",
            SourceErrorCause::Sql(SqlError::QueryFailed(_)) => "datasource.sql.query_failed",
            SourceErrorCause::Sql(SqlError::ConstraintViolation(_)) => "datasource.sql.constraint_violation",
            SourceErrorCause::NotFound => "datasource.sql.not_found",
            SourceErrorCause::Http(HttpError::Request(_)) => "datasource.http.timeout",
            SourceErrorCause::Http(HttpError::UpstreamStatus(404)) => "datasource.http.not_found",
            SourceErrorCause::Http(HttpError::ResponseTooLarge { .. }) => "datasource.http.response_too_large",
            SourceErrorCause::Http(_) => "datasource.http.upstream_error",
            SourceErrorCause::Config(_) => "unexpected.error",
            SourceErrorCause::Mocked(code) => code,
            SourceErrorCause::NestedManyRowLimitExceeded { .. } => "datasource.nested_many.row_limit_exceeded",
            SourceErrorCause::NestedManyRowTimedOut { .. } => "datasource.nested_many.row_timed_out",
            SourceErrorCause::SqlCallTimedOut { .. } => "datasource.sql.timeout",
            // Deliberately *not* the existing `datasource.http.timeout`,
            // which stays reserved for `HttpError::Request(_)`'s "upstream
            // was slow or unreachable" family — keeping "the upstream was
            // slow" separately triageable from "our own configured bound
            // elapsed".
            SourceErrorCause::HttpCallTimedOut { .. } => "datasource.http.call_timeout",
        }
    }

    /// The underlying human-readable message — only ever shown to a
    /// caller when the classified code's `exposeDetail` is true, or in
    /// `debugMode`.
    pub fn message(&self) -> String {
        match self {
            SourceErrorCause::Sql(e) => e.to_string(),
            SourceErrorCause::Http(e) => e.to_string(),
            SourceErrorCause::NotFound => "query returned no rows".to_string(),
            SourceErrorCause::Config(m) => m.clone(),
            SourceErrorCause::Mocked(code) => format!("mocked failure: {code}"),
            SourceErrorCause::NestedManyRowLimitExceeded { resolved, max } => {
                format!("nested fan-out parent resolved {resolved} rows, exceeding maxRows {max}")
            }
            SourceErrorCause::NestedManyRowTimedOut { after_ms } => {
                format!("nested fan-out row call did not complete within {after_ms}ms")
            }
            SourceErrorCause::SqlCallTimedOut { after_ms } => format!("SQL query did not complete within {after_ms}ms"),
            SourceErrorCause::HttpCallTimedOut { after_ms } => format!("HTTP request did not complete within {after_ms}ms"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sql_connection_vs_query_failures_differently() {
        assert_eq!(
            SourceErrorCause::Sql(SqlError::ConnectionFailed("x".into())).code(),
            "datasource.sql.connection_failed"
        );
        assert_eq!(SourceErrorCause::Sql(SqlError::QueryFailed("x".into())).code(), "datasource.sql.query_failed");
        assert_eq!(
            SourceErrorCause::Sql(SqlError::ConstraintViolation("x".into())).code(),
            "datasource.sql.constraint_violation"
        );
    }

    #[test]
    fn classifies_not_found() {
        assert_eq!(SourceErrorCause::NotFound.code(), "datasource.sql.not_found");
        assert_eq!(SourceErrorCause::NotFound.message(), "query returned no rows");
    }

    #[test]
    fn classifies_http_request_failure_as_timeout() {
        assert_eq!(SourceErrorCause::Http(HttpError::Request("x".into())).code(), "datasource.http.timeout");
    }

    #[test]
    fn classifies_http_404_specifically() {
        assert_eq!(SourceErrorCause::Http(HttpError::UpstreamStatus(404)).code(), "datasource.http.not_found");
    }

    #[test]
    fn classifies_other_http_upstream_statuses_generically() {
        assert_eq!(SourceErrorCause::Http(HttpError::UpstreamStatus(500)).code(), "datasource.http.upstream_error");
    }

    #[test]
    fn classifies_an_oversized_upstream_response_as_response_too_large() {
        let cause = SourceErrorCause::Http(HttpError::ResponseTooLarge { limit: 1024 });
        assert_eq!(cause.code(), "datasource.http.response_too_large");
        assert!(cause.message().contains("1024"), "{}", cause.message());
    }

    #[test]
    fn classifies_a_refused_redirect_and_an_unreadable_body_as_a_generic_upstream_error() {
        let with_target = HttpError::Redirected {
            status: 302,
            target_origin: Some("http://elsewhere.invalid".to_string()),
        };
        let without_target = HttpError::Redirected {
            status: 307,
            target_origin: None,
        };
        assert_eq!(SourceErrorCause::Http(with_target).code(), "datasource.http.upstream_error");
        assert_eq!(SourceErrorCause::Http(without_target).code(), "datasource.http.upstream_error");
        assert_eq!(SourceErrorCause::Http(HttpError::BodyRead("reset".into())).code(), "datasource.http.upstream_error");
    }

    #[test]
    fn the_other_http_errors_keep_their_existing_codes() {
        assert_eq!(SourceErrorCause::Http(HttpError::Request("x".into())).code(), "datasource.http.timeout");
        assert_eq!(SourceErrorCause::Http(HttpError::UpstreamStatus(404)).code(), "datasource.http.not_found");
        assert_eq!(SourceErrorCause::Http(HttpError::UpstreamStatus(503)).code(), "datasource.http.upstream_error");
        assert_eq!(SourceErrorCause::Http(HttpError::InvalidJson("x".into())).code(), "datasource.http.upstream_error");
        assert_eq!(
            SourceErrorCause::Http(HttpError::NotAnArray("an object".into())).code(),
            "datasource.http.upstream_error"
        );
        assert_eq!(
            SourceErrorCause::Http(HttpError::ResponsePathNotFound("p".into())).code(),
            "datasource.http.upstream_error"
        );
    }

    #[test]
    fn a_redirect_message_names_the_target_origin_but_the_classification_does_not() {
        let cause = SourceErrorCause::Http(HttpError::Redirected {
            status: 301,
            target_origin: Some("http://elsewhere.invalid".to_string()),
        });
        assert!(cause.message().contains("http://elsewhere.invalid"));
        assert!(!cause.code().contains("elsewhere"));
    }

    #[test]
    fn config_problems_fall_back_to_unexpected_error() {
        assert_eq!(SourceErrorCause::Config("missing file".into()).code(), "unexpected.error");
    }

    #[test]
    fn a_mocked_failure_uses_its_injected_code_directly() {
        let cause = SourceErrorCause::Mocked("datasource.http.timeout".to_string());
        assert_eq!(cause.code(), "datasource.http.timeout");
        assert!(cause.message().contains("datasource.http.timeout"));
    }

    #[test]
    fn classifies_a_nested_many_row_limit_exceeded_failure() {
        let cause = SourceErrorCause::NestedManyRowLimitExceeded { resolved: 42, max: 10 };
        assert_eq!(cause.code(), "datasource.nested_many.row_limit_exceeded");
        let message = cause.message();
        assert!(message.contains("42"), "message should mention the resolved row count: {message}");
        assert!(message.contains("10"), "message should mention the configured maxRows: {message}");
    }

    #[test]
    fn classifies_a_nested_many_row_timed_out_failure() {
        let cause = SourceErrorCause::NestedManyRowTimedOut { after_ms: 5000 };
        assert_eq!(cause.code(), "datasource.nested_many.row_timed_out");
        let message = cause.message();
        assert!(message.contains("5000"), "message should mention the configured rowTimeoutMs: {message}");
    }
}
