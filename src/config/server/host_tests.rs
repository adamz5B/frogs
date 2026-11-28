//! `host` / `operationalAccess` parsing (security fix plan 03, parts A and C).

use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn parse(raw: &str) -> Result<IpAddr, String> {
    parse_listen_host(raw, "config/server.json: \"host\"")
}

#[test]
fn parse_listen_host_accepts_ip_literals_and_the_localhost_alias_in_any_case_with_padding() {
    assert_eq!(parse("127.0.0.1"), Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(parse("0.0.0.0"), Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert_eq!(parse("::1"), Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert_eq!(parse("::"), Ok(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert_eq!(parse("localhost"), Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(parse("LOCALHOST"), Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(parse("  127.0.0.1\t"), Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(parse(" LocalHost "), Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)));
}

#[test]
fn parse_listen_host_rejects_host_names_blanks_ports_brackets_and_zone_ids() {
    for bad in ["example.com", "", "   ", "garbage", "127.0.0.1:80", "[::1]", "fe80::1%eth0", "localhost.", "1.2.3"] {
        let error = parse(bad).expect_err(bad);
        assert!(error.contains("config/server.json"), "the error should name where the bad value came from: {error}");
    }
}

#[test]
fn an_absent_host_means_every_ipv4_interface() {
    let config: ServerConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(config.host, None);
    assert_eq!(config.listen_ip(), Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
}

#[test]
fn a_configured_host_is_what_listen_ip_returns_and_a_bad_one_is_an_error() {
    let config: ServerConfig = serde_json::from_str(r#"{ "host": "::1" }"#).unwrap();
    assert_eq!(config.listen_ip(), Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    let config: ServerConfig = serde_json::from_str(r#"{ "host": "example.com" }"#).unwrap();
    assert!(config.listen_ip().is_err());
}

#[test]
fn an_absent_operational_access_is_public() {
    let config: ServerConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(config.operational_access, None);
    assert_eq!(config.operational_access(), OperationalAccess::Public);
}

#[test]
fn operational_access_parses_both_lowercase_values() {
    let config: ServerConfig = serde_json::from_str(r#"{ "operationalAccess": "localhost" }"#).unwrap();
    assert_eq!(config.operational_access(), OperationalAccess::Localhost);
    let config: ServerConfig = serde_json::from_str(r#"{ "operationalAccess": "public" }"#).unwrap();
    assert_eq!(config.operational_access(), OperationalAccess::Public);
}

#[test]
fn an_unknown_operational_access_value_fails_to_parse_rather_than_falling_back_to_public() {
    assert!(serde_json::from_str::<ServerConfig>(r#"{ "operationalAccess": "nope" }"#).is_err());
    assert!(serde_json::from_str::<ServerConfig>(r#"{ "operationalAccess": "Localhost" }"#).is_err());
}

#[test]
fn the_default_server_config_serialises_without_host_or_operational_access_keys() {
    let value = serde_json::to_value(ServerConfig::default()).unwrap();
    assert!(value.get("host").is_none());
    assert!(value.get("operationalAccess").is_none());
}

#[test]
fn scaffold_default_is_loopback_and_localhost_only_and_round_trips() {
    let scaffold = ServerConfig::scaffold_default();
    let json = serde_json::to_string_pretty(&scaffold).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["host"], "127.0.0.1");
    assert_eq!(value["operationalAccess"], "localhost");
    let back: ServerConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back.host.as_deref(), Some("127.0.0.1"));
    assert_eq!(back.operational_access(), OperationalAccess::Localhost);
    assert_eq!(back.listen_ip(), Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)));
}
