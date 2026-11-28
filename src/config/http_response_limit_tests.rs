//! `httpResponseMaxBytes` parsing and clamping.

use super::*;

fn parse(json: &str) -> ServerConfig {
    serde_json::from_str(json).unwrap()
}

fn effective(json: &str) -> u64 {
    parse(json).effective_http_response_max_bytes()
}

#[test]
fn an_absent_limit_is_ten_mebibytes() {
    assert_eq!(effective("{}"), 10 * 1024 * 1024);
    assert_eq!(ServerConfig::default().effective_http_response_max_bytes(), server::DEFAULT_HTTP_RESPONSE_MAX_BYTES);
}

#[test]
fn the_limit_is_read_from_the_camel_case_key() {
    assert_eq!(parse(r#"{ "httpResponseMaxBytes": 5000 }"#).http_response_max_bytes, Some(5000));
}

#[test]
fn a_zero_limit_is_clamped_to_the_floor() {
    assert_eq!(effective(r#"{ "httpResponseMaxBytes": 0 }"#), MIN_HTTP_RESPONSE_MAX_BYTES);
    assert_eq!(MIN_HTTP_RESPONSE_MAX_BYTES, 1024);
}

#[test]
fn a_limit_above_the_ceiling_is_clamped_to_the_ceiling() {
    let over = MAX_HTTP_RESPONSE_MAX_BYTES + 1;
    assert_eq!(effective(&format!(r#"{{ "httpResponseMaxBytes": {over} }}"#)), MAX_HTTP_RESPONSE_MAX_BYTES);
    assert_eq!(MAX_HTTP_RESPONSE_MAX_BYTES, 256 * 1024 * 1024);
}

#[test]
fn in_range_values_pass_through() {
    for value in [MIN_HTTP_RESPONSE_MAX_BYTES, 4096, 1_000_000, MAX_HTTP_RESPONSE_MAX_BYTES] {
        assert_eq!(effective(&format!(r#"{{ "httpResponseMaxBytes": {value} }}"#)), value);
    }
}

#[test]
fn a_default_or_unset_server_config_never_serialises_the_http_response_key() {
    let default = serde_json::to_string(&ServerConfig::default()).unwrap();
    assert!(!default.contains("httpResponseMaxBytes"), "{default}");
    // A config parsed from `{}` adds nothing for the new field, and setting it adds exactly one key.
    let baseline = serde_json::to_string(&parse("{}")).unwrap();
    assert!(!baseline.contains("httpResponseMaxBytes"), "{baseline}");
    let set = serde_json::to_string(&parse(r#"{ "httpResponseMaxBytes": 5000 }"#)).unwrap();
    assert!(set.contains("\"httpResponseMaxBytes\":5000"), "{set}");
    // Removing the one new key from a set config gives back the unset text byte for byte.
    assert_eq!(set.replace(",\"httpResponseMaxBytes\":5000", ""), baseline);
}

#[test]
fn the_limit_survives_a_serialise_parse_round_trip() {
    let text = serde_json::to_string(&parse(r#"{ "httpResponseMaxBytes": 123456 }"#)).unwrap();
    assert_eq!(parse(&text).http_response_max_bytes, Some(123456));
}

#[test]
fn a_negative_or_non_numeric_limit_is_a_parse_error_not_a_silent_default() {
    assert!(serde_json::from_str::<ServerConfig>(r#"{ "httpResponseMaxBytes": -1 }"#).is_err());
    assert!(serde_json::from_str::<ServerConfig>(r#"{ "httpResponseMaxBytes": "big" }"#).is_err());
}
