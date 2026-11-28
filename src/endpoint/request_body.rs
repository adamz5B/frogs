//! Request-body gate for `handle_request`: a non-empty body is accepted only
//! with a JSON `Content-Type` and valid JSON, and both refusals happen before
//! authentication or any data source runs.
//!
//! The Content-Type rule is also a CSRF defence. The three media types a
//! browser may send cross-origin without a CORS preflight
//! (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`)
//! are all refused here, so a cross-origin request carrying a body must be
//! JSON and is therefore always preflighted. An empty body is exempt, which
//! is why a body-less state-changing route is not covered by this rule.
//!
//! Neither refusal ever echoes the body, the header value or the parser's
//! error text back to the caller.

use axum::http::{HeaderMap, header};
use serde_json::Value;

use crate::errors::ErrorDefinition;

pub(crate) const UNSUPPORTED_MEDIA_TYPE: &str = "request.unsupported_media_type";
pub(crate) const MALFORMED_BODY: &str = "request.malformed_body";

pub(crate) const BODY_REFUSAL_DEFAULTS: [(&str, u16); 2] = [(UNSUPPORTED_MEDIA_TYPE, 415), (MALFORMED_BODY, 400)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyRefusal {
    UnsupportedMediaType,
    Malformed,
}

impl BodyRefusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            BodyRefusal::UnsupportedMediaType => UNSUPPORTED_MEDIA_TYPE,
            BodyRefusal::Malformed => MALFORMED_BODY,
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            BodyRefusal::UnsupportedMediaType => "the request body must be sent with a JSON Content-Type (application/json or application/*+json)",
            BodyRefusal::Malformed => "the request body is not valid JSON",
        }
    }

    pub(crate) fn default_definition(self) -> ErrorDefinition {
        let http_status = match self {
            BodyRefusal::UnsupportedMediaType => 415,
            BodyRefusal::Malformed => 400,
        };
        ErrorDefinition {
            http_status,
            expose_detail: true,
        }
    }
}

fn is_tchar_without_star(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

pub(crate) fn is_json_media_type(value: &str) -> bool {
    let essence = value.split(';').next().unwrap_or("").trim_matches([' ', '\t']);
    let Some((main, subtype)) = essence.split_once('/') else {
        return false;
    };
    if !main.eq_ignore_ascii_case("application") || subtype.is_empty() || !subtype.bytes().all(is_tchar_without_star) {
        return false;
    }
    let subtype = subtype.to_ascii_lowercase();
    subtype == "json" || (subtype.ends_with("+json") && subtype.len() > "+json".len())
}

pub(crate) fn parse_request_body(headers: &HeaderMap, raw: &[u8]) -> Result<Value, BodyRefusal> {
    if raw.is_empty() {
        return Ok(Value::Null);
    }
    let mut content_types = headers.get_all(header::CONTENT_TYPE).iter();
    let json_declared = match (content_types.next(), content_types.next()) {
        (Some(value), None) => value.to_str().is_ok_and(is_json_media_type),
        _ => false,
    };
    if !json_declared {
        return Err(BodyRefusal::UnsupportedMediaType);
    }
    serde_json::from_slice::<Value>(raw).map_err(|_| BodyRefusal::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers_with(content_type: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
        headers
    }

    fn parse(content_type: Option<&str>, body: &[u8]) -> Result<Value, BodyRefusal> {
        parse_request_body(&content_type.map(headers_with).unwrap_or_default(), body)
    }

    #[test]
    fn json_and_structured_syntax_suffix_json_media_types_are_accepted() {
        for accepted in [
            "application/json",
            "APPLICATION/JSON",
            "application/json; charset=utf-8",
            "application/json;",
            "application/merge-patch+json",
            "application/problem+json",
            "application/vnd.api+json",
        ] {
            assert!(is_json_media_type(accepted), "{accepted} must be accepted");
        }
    }

    #[test]
    fn every_non_json_or_ambiguous_media_type_is_rejected() {
        for rejected in [
            "text/plain",
            "text/json",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "application/jsonp",
            "application/json-seq",
            "application/x-ndjson",
            "application/+json",
            "application/*+json",
            "application /json",
            "application/json/x",
            "application/json, text/plain",
            "application/x, application/y+json",
            "text/plain; x=application/json",
            "",
        ] {
            assert!(!is_json_media_type(rejected), "'{rejected}' must be rejected");
        }
    }

    #[test]
    fn a_non_visible_ascii_content_type_value_is_unsupported_for_a_non_empty_body() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_bytes(b"application/json\xff").unwrap());
        assert_eq!(parse_request_body(&headers, b"{}"), Err(BodyRefusal::UnsupportedMediaType));
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_bytes("application/jsön".as_bytes()).unwrap());
        assert_eq!(parse_request_body(&headers, b"{}"), Err(BodyRefusal::UnsupportedMediaType));
    }

    #[test]
    fn duplicate_content_type_headers_are_unsupported_even_when_both_are_json() {
        let mut headers = HeaderMap::new();
        headers.append(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.append(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert_eq!(parse_request_body(&headers, b"{}"), Err(BodyRefusal::UnsupportedMediaType));
    }

    #[test]
    fn an_empty_body_is_null_whatever_the_content_type_says() {
        assert_eq!(parse(None, b""), Ok(Value::Null));
        assert_eq!(parse(Some("text/plain"), b""), Ok(Value::Null));
        let mut headers = HeaderMap::new();
        headers.append(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.append(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(parse_request_body(&headers, b""), Ok(Value::Null));
    }

    #[test]
    fn a_valid_json_body_with_a_non_json_content_type_is_unsupported_media_type() {
        assert_eq!(parse(Some("text/plain"), br#"{"a":1}"#), Err(BodyRefusal::UnsupportedMediaType));
        assert_eq!(parse(None, br#"{"a":1}"#), Err(BodyRefusal::UnsupportedMediaType));
    }

    #[test]
    fn the_media_type_check_comes_before_the_json_parse() {
        assert_eq!(parse(Some("text/plain"), br#"{"a":"#), Err(BodyRefusal::UnsupportedMediaType));
        assert_eq!(parse(Some("application/json"), br#"{"a":"#), Err(BodyRefusal::Malformed));
    }

    #[test]
    fn a_whitespace_only_body_is_malformed_with_a_json_type_and_unsupported_without_one() {
        assert_eq!(parse(Some("application/json"), b"  \n"), Err(BodyRefusal::Malformed));
        assert_eq!(parse(None, b"  \n"), Err(BodyRefusal::UnsupportedMediaType));
    }

    #[test]
    fn a_byte_order_mark_trailing_data_and_invalid_utf8_are_all_malformed() {
        assert_eq!(parse(Some("application/json"), b"\xEF\xBB\xBF{}"), Err(BodyRefusal::Malformed));
        assert_eq!(parse(Some("application/json"), br#"{"a":1} x"#), Err(BodyRefusal::Malformed));
        assert_eq!(parse(Some("application/json"), b"\"\xff\""), Err(BodyRefusal::Malformed));
    }

    #[test]
    fn valid_json_of_every_shape_parses_and_literal_null_is_null() {
        let json = Some("application/json");
        assert_eq!(parse(json, b"null"), Ok(Value::Null));
        assert_eq!(parse(json, b"[1]"), Ok(serde_json::json!([1])));
        assert_eq!(parse(json, b"\"s\""), Ok(serde_json::json!("s")));
        assert_eq!(parse(json, b"42"), Ok(serde_json::json!(42)));
        assert_eq!(parse(json, br#"{"a":1}"#), Ok(serde_json::json!({ "a": 1 })));
        assert_eq!(parse(Some("application/merge-patch+json"), br#"{"a":1}"#), Ok(serde_json::json!({ "a": 1 })));
    }

    #[test]
    fn refusal_codes_messages_and_default_definitions_are_the_documented_ones() {
        assert_eq!(BodyRefusal::UnsupportedMediaType.code(), "request.unsupported_media_type");
        assert_eq!(BodyRefusal::Malformed.code(), "request.malformed_body");
        assert_eq!(
            BodyRefusal::UnsupportedMediaType.message(),
            "the request body must be sent with a JSON Content-Type (application/json or application/*+json)"
        );
        assert_eq!(BodyRefusal::Malformed.message(), "the request body is not valid JSON");
        let unsupported = BodyRefusal::UnsupportedMediaType.default_definition();
        let malformed = BodyRefusal::Malformed.default_definition();
        assert_eq!((unsupported.http_status, unsupported.expose_detail), (415, true));
        assert_eq!((malformed.http_status, malformed.expose_detail), (400, true));
        assert_eq!(BODY_REFUSAL_DEFAULTS, [("request.unsupported_media_type", 415), ("request.malformed_body", 400)]);
    }
}
