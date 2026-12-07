//! `settings.rs` unit tests. Environment lookups are injected (no `set_var`), every file lives in a throwaway temp
//! directory, and nothing here touches `examples/`.

use std::collections::HashMap;
use std::ffi::OsString;

use super::*;
use crate::server::test_pki::{Ca, temp_dir};

fn conn(json: &str) -> ConnectionConfig {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
}

fn no_env(_: &str) -> Result<String, VarError> {
    Err(VarError::NotPresent)
}

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Result<String, VarError> + use<> {
    let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |name| map.get(name).cloned().ok_or(VarError::NotPresent)
}

fn base() -> PathBuf {
    temp_dir("db-settings")
}

fn resolve(json: &str, scope: CheckScope, lookup: EnvLookup) -> Result<Resolved, Vec<String>> {
    resolve_network_settings("main", &conn(json), &base(), scope, lookup)
}

fn resolve_ok(json: &str) -> Resolved {
    resolve(json, CheckScope::Full, &no_env).unwrap_or_else(|problems| panic!("{json}: {problems:?}"))
}

fn problems_of(json: &str) -> Vec<String> {
    resolve(json, CheckScope::Full, &no_env)
        .err()
        .unwrap_or_else(|| panic!("{json} should have been refused"))
}

fn ca_pem() -> String {
    Ca::root("db settings test ca").pem()
}

const PG: &str = r#""driver": "postgres", "host": "db.example.com", "database": "d""#;

fn pg_with(extra: &str) -> String {
    format!("{{ {PG}, {extra} }}")
}

// ---------------------------------------------------------------------
// tls modes and the strict tls object
// ---------------------------------------------------------------------

#[test]
fn every_documented_tls_mode_parses_to_its_own_variant() {
    for (text, mode) in [
        ("disable", DbTlsMode::Disable),
        ("prefer", DbTlsMode::Prefer),
        ("require", DbTlsMode::Require),
        ("verify-full", DbTlsMode::VerifyFull),
    ] {
        let tls = parse_tls("postgres", Some(&serde_json::json!({ "mode": text })), Path::new(""), CheckScope::Full).unwrap();
        assert_eq!(tls.mode, mode, "{text}");
        assert!(tls.explicit, "a tls object was written, so the mode is explicit");
        assert_eq!(mode.as_str(), text);
    }
}

#[test]
fn an_absent_tls_object_yields_each_drivers_own_default_mode_and_is_not_explicit() {
    for (driver, mode) in [
        ("postgres", DbTlsMode::Prefer),
        ("mysql", DbTlsMode::Prefer),
        ("mssql", DbTlsMode::Require),
        ("oracle", DbTlsMode::Disable),
    ] {
        let tls = parse_tls(driver, None, Path::new(""), CheckScope::Full).unwrap();
        assert_eq!(tls.mode, mode, "{driver}");
        assert!(!tls.explicit, "{driver}");
        assert!(tls.ca_pem.is_none());
    }
}

#[test]
fn verify_ca_is_refused_with_its_own_message_pointing_at_verify_full() {
    let err = parse_tls("postgres", Some(&serde_json::json!({ "mode": "verify-ca" })), Path::new(""), CheckScope::Full).unwrap_err();
    assert!(err.contains("verify-ca"), "{err}");
    assert!(err.contains("verify-full"), "{err}");
    assert!(err.contains("not supported"), "{err}");
}

#[test]
fn verify_ca_is_refused_on_every_network_driver() {
    for driver in ["postgres", "mysql", "mssql", "oracle"] {
        assert!(
            parse_tls(driver, Some(&serde_json::json!({ "mode": "verify-ca" })), Path::new(""), CheckScope::Full).is_err(),
            "{driver}"
        );
    }
}

#[test]
fn an_unknown_mode_is_refused_listing_the_valid_values_and_differently_from_verify_ca() {
    let unknown = parse_tls("postgres", Some(&serde_json::json!({ "mode": "ssl" })), Path::new(""), CheckScope::Full).unwrap_err();
    for valid in ["disable", "prefer", "require", "verify-full"] {
        assert!(unknown.contains(valid), "{unknown}");
    }
    let verify_ca = parse_tls("postgres", Some(&serde_json::json!({ "mode": "verify-ca" })), Path::new(""), CheckScope::Full).unwrap_err();
    assert_ne!(unknown, verify_ca, "the two refusals carry distinct messages");
}

#[test]
fn modes_are_exact_lowercase_so_an_uppercase_spelling_is_refused() {
    for text in ["VERIFY-FULL", "Require", "verify_full", " require", ""] {
        assert!(
            parse_tls("postgres", Some(&serde_json::json!({ "mode": text })), Path::new(""), CheckScope::Full).is_err(),
            "{text:?}"
        );
    }
}

#[test]
fn a_tls_value_that_is_not_an_object_is_refused() {
    for raw in [
        serde_json::json!("verify-full"),
        serde_json::json!(true),
        serde_json::json!(["x"]),
        serde_json::json!(null),
        serde_json::json!(3),
    ] {
        let err = parse_tls("postgres", Some(&raw), Path::new(""), CheckScope::Full).unwrap_err();
        assert!(err.contains("must be an object"), "{raw}: {err}");
    }
}

#[test]
fn a_tls_object_without_a_mode_is_refused() {
    let err = parse_tls("postgres", Some(&serde_json::json!({})), Path::new(""), CheckScope::Full).unwrap_err();
    assert!(err.contains("tls.mode"), "{err}");
    assert!(err.contains("required"), "{err}");
    let err = parse_tls("postgres", Some(&serde_json::json!({ "caPath": "x.pem" })), Path::new(""), CheckScope::Full).unwrap_err();
    assert!(err.contains("required"), "{err}");
}

#[test]
fn a_non_string_mode_is_refused() {
    assert!(parse_tls("postgres", Some(&serde_json::json!({ "mode": 1 })), Path::new(""), CheckScope::Full).is_err());
    assert!(parse_tls("postgres", Some(&serde_json::json!({ "mode": null })), Path::new(""), CheckScope::Full).is_err());
}

#[test]
fn an_unknown_key_in_the_tls_object_is_refused_naming_the_key() {
    let err = parse_tls(
        "postgres",
        Some(&serde_json::json!({ "mode": "verify-full", "caPth": "x.pem" })),
        Path::new(""),
        CheckScope::Full,
    )
    .unwrap_err();
    assert!(err.contains("caPth"), "{err}");
    assert!(err.contains("unknown key"), "{err}");
}

#[test]
fn ca_path_alongside_any_mode_but_verify_full_is_refused() {
    for mode in ["disable", "prefer", "require"] {
        let err = parse_tls(
            "postgres",
            Some(&serde_json::json!({ "mode": mode, "caPath": "ca.pem" })),
            Path::new(""),
            CheckScope::NoIo,
        )
        .unwrap_err();
        assert!(err.contains("no effect unless"), "{mode}: {err}");
    }
}

#[test]
fn ca_path_must_be_a_non_empty_string() {
    for raw in [serde_json::json!(""), serde_json::json!(4), serde_json::json!(null), serde_json::json!(["a"])] {
        let err = parse_tls(
            "postgres",
            Some(&serde_json::json!({ "mode": "verify-full", "caPath": raw })),
            Path::new(""),
            CheckScope::NoIo,
        )
        .unwrap_err();
        assert!(err.contains("caPath"), "{raw}: {err}");
    }
}

#[test]
fn oracle_prefer_and_require_are_refused_with_the_documented_alternatives() {
    for mode in ["prefer", "require"] {
        let err = parse_tls("oracle", Some(&serde_json::json!({ "mode": mode })), Path::new(""), CheckScope::Full).unwrap_err();
        assert!(err.contains("cannot encrypt without verifying the server certificate"), "{err}");
        assert!(err.contains("verify-full"), "{err}");
        assert!(err.contains("stunnel"), "{err}");
        assert!(err.contains("disable"), "{err}");
        assert!(err.contains(mode), "{err}");
    }
}

#[test]
fn oracle_disable_and_verify_full_are_accepted() {
    assert!(parse_tls("oracle", Some(&serde_json::json!({ "mode": "disable" })), Path::new(""), CheckScope::Full).is_ok());
    assert!(parse_tls("oracle", Some(&serde_json::json!({ "mode": "verify-full" })), Path::new(""), CheckScope::Full).is_ok());
}

// ---------------------------------------------------------------------
// caPath resolution and reading
// ---------------------------------------------------------------------

#[test]
fn a_relative_ca_path_resolves_against_the_api_folder_base() {
    let dir = base();
    assert_eq!(resolve_ca_path("certs/ca.pem", &dir), dir.join("certs/ca.pem"));
    assert_eq!(resolve_ca_path("../certs/ca.pem", &dir), dir.join("../certs/ca.pem"), "never canonicalised");
}

#[test]
fn an_absolute_ca_path_is_used_exactly_as_given() {
    let dir = base();
    let absolute = std::env::temp_dir().join("somewhere").join("ca.pem");
    assert_eq!(resolve_ca_path(absolute.to_str().unwrap(), &dir), absolute);
}

#[test]
fn a_unc_style_path_counts_as_absolute_on_every_os_and_is_never_rewritten() {
    let dir = base();
    for raw in [r"\\fileserver\share\ca.pem", "//fileserver/share/ca.pem"] {
        assert_eq!(resolve_ca_path(raw, &dir), PathBuf::from(raw), "{raw}");
    }
}

#[test]
fn a_valid_ca_file_is_read_back_byte_for_byte() {
    let dir = base();
    let pem = ca_pem();
    std::fs::write(dir.join("ca.pem"), &pem).unwrap();
    let bytes = read_ca_file(&dir.join("ca.pem"), "ca.pem").unwrap();
    assert_eq!(bytes, pem.as_bytes());
}

#[test]
fn a_bundle_with_several_certificates_is_accepted() {
    let dir = base();
    let pem = format!("{}{}", ca_pem(), ca_pem());
    std::fs::write(dir.join("bundle.pem"), &pem).unwrap();
    assert_eq!(read_ca_file(&dir.join("bundle.pem"), "bundle.pem").unwrap(), pem.as_bytes());
}

#[test]
fn a_missing_ca_file_is_refused_naming_the_path_as_written_not_the_resolved_one() {
    let dir = base();
    let err = read_ca_file(&dir.join("certs/nope.pem"), "certs/nope.pem").unwrap_err();
    assert!(err.contains("certs/nope.pem"), "{err}");
    assert!(!err.contains(dir.to_str().unwrap()), "the resolved path must not appear: {err}");
}

#[test]
fn a_directory_as_ca_path_is_refused() {
    let dir = base();
    std::fs::create_dir_all(dir.join("adir")).unwrap();
    let err = read_ca_file(&dir.join("adir"), "adir").unwrap_err();
    assert!(err.contains("not a regular file"), "{err}");
}

#[test]
fn an_empty_ca_file_is_refused_as_holding_no_certificate() {
    let dir = base();
    std::fs::write(dir.join("empty.pem"), "").unwrap();
    let err = read_ca_file(&dir.join("empty.pem"), "empty.pem").unwrap_err();
    assert!(err.contains("no PEM certificate"), "{err}");
}

#[test]
fn a_non_pem_file_is_refused() {
    let dir = base();
    std::fs::write(dir.join("junk.pem"), "this is not a certificate\nat all\n").unwrap();
    assert!(read_ca_file(&dir.join("junk.pem"), "junk.pem").is_err());
    std::fs::write(dir.join("binary.pem"), [0u8, 159, 146, 150, 0, 1, 2]).unwrap();
    assert!(read_ca_file(&dir.join("binary.pem"), "binary.pem").is_err());
}

#[test]
fn a_pem_holding_only_a_private_key_has_zero_certificates_and_is_refused() {
    let dir = base();
    let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    std::fs::write(dir.join("key.pem"), key).unwrap();
    let err = read_ca_file(&dir.join("key.pem"), "key.pem").unwrap_err();
    assert!(err.contains("no PEM certificate"), "{err}");
}

#[test]
fn a_ca_file_one_byte_over_one_mib_is_refused_not_truncated() {
    let dir = base();
    let mut bytes = ca_pem().into_bytes();
    bytes.resize(MAX_CA_FILE_BYTES as usize + 1, b'\n');
    assert_eq!(bytes.len() as u64, MAX_CA_FILE_BYTES + 1);
    std::fs::write(dir.join("big.pem"), &bytes).unwrap();
    let err = read_ca_file(&dir.join("big.pem"), "big.pem").unwrap_err();
    assert!(err.contains("larger than 1 MiB"), "{err}");
}

#[test]
fn a_ca_file_of_exactly_one_mib_is_still_accepted() {
    let dir = base();
    let mut bytes = ca_pem().into_bytes();
    bytes.resize(MAX_CA_FILE_BYTES as usize, b'\n');
    std::fs::write(dir.join("edge.pem"), &bytes).unwrap();
    assert_eq!(read_ca_file(&dir.join("edge.pem"), "edge.pem").unwrap().len() as u64, MAX_CA_FILE_BYTES);
}

#[cfg(unix)]
#[test]
fn a_fifo_as_ca_path_is_refused_without_blocking() {
    let dir = base();
    let fifo = dir.join("ca.fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().expect("mkfifo should be available on unix");
    assert!(made.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_ca_file(&path, "ca.fifo"));
    });
    let result = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("read_ca_file blocked on a FIFO");
    assert!(result.unwrap_err().contains("not a regular file"));
}

#[cfg(unix)]
#[test]
fn dev_zero_as_ca_path_is_refused_without_hanging_startup() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_ca_file(Path::new("/dev/zero"), "/dev/zero"));
    });
    let result = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("read_ca_file hung on /dev/zero");
    assert!(result.is_err());
}

#[test]
fn full_scope_reads_the_ca_and_stores_the_pem_and_the_path_as_written() {
    let dir = base();
    std::fs::write(dir.join("ca.pem"), ca_pem()).unwrap();
    let tls = parse_tls(
        "postgres",
        Some(&serde_json::json!({ "mode": "verify-full", "caPath": "ca.pem" })),
        &dir,
        CheckScope::Full,
    )
    .unwrap();
    assert!(tls.ca_pem.is_some());
    assert_eq!(tls.ca_path_as_written.as_deref(), Some("ca.pem"));
    assert_eq!(tls.ca_path_resolved, Some(dir.join("ca.pem")));
}

#[test]
fn no_io_and_env_independent_scopes_never_read_the_ca_file() {
    let dir = base();
    for scope in [CheckScope::NoIo, CheckScope::EnvIndependent] {
        let tls = parse_tls("postgres", Some(&serde_json::json!({ "mode": "verify-full", "caPath": "missing.pem" })), &dir, scope).unwrap();
        assert!(tls.ca_pem.is_none(), "{scope:?}");
        assert_eq!(tls.ca_path_as_written.as_deref(), Some("missing.pem"));
    }
}

#[test]
fn full_scope_refuses_a_missing_ca_file_through_the_whole_resolution() {
    let problems = problems_of(&pg_with(r#""tls": { "mode": "verify-full", "caPath": "certs/missing.pem" }"#));
    assert!(
        problems.iter().any(|p| p.contains("connection 'main'") && p.contains("certs/missing.pem")),
        "{problems:?}"
    );
}

// ---------------------------------------------------------------------
// ports and field shapes
// ---------------------------------------------------------------------

#[test]
fn bad_ports_are_refused_naming_the_connection_and_the_port_field() {
    for port in ["0", "70000", "65536", "-1", "\"5432\"", "5432.5", "true", "null", "[5432]"] {
        let problems = problems_of(&pg_with(&format!(r#""port": {port}"#)));
        assert!(
            problems.iter().any(|p| p.contains("connection 'main'") && p.contains("port")),
            "port {port}: {problems:?}"
        );
    }
}

#[test]
fn the_extremes_of_the_port_range_are_accepted() {
    assert_eq!(resolve_ok(&pg_with(r#""port": 1"#)).settings.port, 1);
    assert_eq!(resolve_ok(&pg_with(r#""port": 65535"#)).settings.port, 65535);
}

#[test]
fn a_missing_port_takes_each_drivers_default() {
    assert_eq!(resolve_ok(&pg_with(r#""user": "u""#)).settings.port, 5432);
    assert_eq!(resolve_ok(r#"{ "driver": "mysql", "database": "d" }"#).settings.port, 3306);
    assert_eq!(resolve_ok(r#"{ "driver": "mssql" }"#).settings.port, 1433);
    assert_eq!(resolve_ok(r#"{ "driver": "oracle", "user": "u", "serviceName": "s" }"#).settings.port, 1521);
}

#[test]
fn non_string_and_empty_text_fields_are_refused_instead_of_silently_defaulting() {
    for (field, value) in [
        ("host", "5"),
        ("host", "\"\""),
        ("host", "true"),
        ("user", "7"),
        ("user", "\"\""),
        ("database", "[\"d\"]"),
        ("database", "\"\""),
        ("passwordEnv", "12"),
        ("passwordEnv", "\"\""),
    ] {
        let mut object = serde_json::json!({ "driver": "postgres", "host": "h", "database": "d" });
        object[field] = serde_json::from_str(value).unwrap();
        let problems = problems_of(&object.to_string());
        assert!(
            problems.iter().any(|p| p.contains(field) && p.contains("connection 'main'")),
            "{field}={value}: {problems:?}"
        );
    }
}

#[test]
fn oracle_service_name_and_user_have_no_default_and_must_be_non_empty_strings() {
    assert!(problems_of(r#"{ "driver": "oracle", "user": "u" }"#).iter().any(|p| p.contains("serviceName")));
    assert!(problems_of(r#"{ "driver": "oracle", "serviceName": "s" }"#).iter().any(|p| p.contains("user")));
    assert!(
        problems_of(r#"{ "driver": "oracle", "user": "u", "serviceName": 3 }"#)
            .iter()
            .any(|p| p.contains("serviceName"))
    );
}

#[test]
fn a_missing_database_is_refused_for_postgres_and_mysql_but_defaults_to_master_on_mssql() {
    assert!(problems_of(r#"{ "driver": "postgres" }"#).iter().any(|p| p.contains("database")));
    assert!(problems_of(r#"{ "driver": "mysql" }"#).iter().any(|p| p.contains("database")));
    assert_eq!(resolve_ok(r#"{ "driver": "mssql" }"#).settings.database.as_deref(), Some("master"));
}

#[test]
fn host_forms_are_validated_and_ipv6_brackets_are_stripped() {
    let host = |h: &str| resolve(&format!(r#"{{ "driver": "postgres", "database": "d", "host": "{h}" }}"#), CheckScope::Full, &no_env);
    assert_eq!(host("db.example.com").unwrap().settings.host, "db.example.com");
    assert_eq!(host("10.1.2.3").unwrap().settings.host, "10.1.2.3");
    assert_eq!(host("[::1]").unwrap().settings.host, "::1");
    assert_eq!(host("::1").unwrap().settings.host, "::1");
    assert_eq!(host("2001:db8::1").unwrap().settings.host, "2001:db8::1");
}

#[test]
fn a_host_carrying_a_port_is_refused_with_a_hint_to_use_the_port_field() {
    let problems = resolve(r#"{ "driver": "postgres", "database": "d", "host": "db:5432" }"#, CheckScope::Full, &no_env)
        .err()
        .expect("must be refused");
    assert!(problems.iter().any(|p| p.contains("put the port in 'port'")), "{problems:?}");
}

#[test]
fn hosts_containing_url_syntax_or_whitespace_are_refused() {
    for host in ["db/x", "user@db", "db host", "db?x=1", "db#frag", "db\\\\x", "[db]", "[::1", "db%41"] {
        let result = resolve(
            &format!(r#"{{ "driver": "postgres", "database": "d", "host": "{host}" }}"#),
            CheckScope::Full,
            &no_env,
        );
        assert!(result.is_err(), "{host:?} should be refused");
    }
}

#[test]
fn every_problem_in_one_connection_is_reported_together() {
    let problems = problems_of(r#"{ "driver": "postgres", "host": 1, "port": 0, "tls": "x" }"#);
    assert!(problems.len() >= 4, "host, port, database and tls are each wrong: {problems:?}");
    assert!(problems.iter().all(|p| p.starts_with("connection 'main': ")), "{problems:?}");
}

#[test]
fn a_literal_password_key_warns_naming_the_key_and_never_shows_the_value() {
    let resolved = resolve_ok(&pg_with(r#""password": "hunter2-literal""#));
    let warning = resolved.warnings.iter().find(|w| w.contains("'password'")).expect("a literal password key warns");
    assert!(warning.contains("connection 'main'"));
    assert!(!warning.contains("hunter2-literal"));
    assert!(resolved.settings.password.is_empty(), "a literal password is never used");
}

// ---------------------------------------------------------------------
// passwords
// ---------------------------------------------------------------------

#[test]
fn a_password_with_url_special_characters_arrives_byte_identical() {
    let value = "p@ss:w/rd#1%";
    let lookup = env_of(&[("DB_PW", value)]);
    let (password, explicit) = resolve_password(&conn(&pg_with(r#""passwordEnv": "DB_PW""#)), &lookup).unwrap();
    assert_eq!(password.as_bytes(), value.as_bytes());
    assert!(explicit);
}

#[test]
fn every_odd_byte_sequence_in_a_password_survives_unchanged() {
    for value in [
        "p@ss:w/rd#1% ?&=",
        " leading and trailing ",
        "ünïcödé-密码",
        "line\nbreak",
        "'; DROP TABLE x;--",
        "%40%2F",
        "\\\\",
    ] {
        let lookup = env_of(&[("DB_PW", value)]);
        let (password, _) = resolve_password(&conn(&pg_with(r#""passwordEnv": "DB_PW""#)), &lookup).unwrap();
        assert_eq!(password, value);
    }
}

#[test]
fn an_unset_password_variable_is_refused_naming_the_variable() {
    let err = resolve_password(&conn(&pg_with(r#""passwordEnv": "FROGS_NOT_SET_PW""#)), &no_env).unwrap_err();
    assert!(err.contains("FROGS_NOT_SET_PW"), "{err}");
    assert!(err.contains("is not set"), "{err}");
    assert!(err.contains("passwordEnv"), "{err}");
}

#[test]
fn a_set_but_empty_password_variable_is_accepted_and_counts_as_explicit() {
    let lookup = env_of(&[("DB_PW", "")]);
    let (password, explicit) = resolve_password(&conn(&pg_with(r#""passwordEnv": "DB_PW""#)), &lookup).unwrap();
    assert_eq!(password, "");
    assert!(explicit, "an empty value is still an explicit password");
}

#[test]
fn a_non_unicode_password_variable_is_refused_without_printing_anything_from_it() {
    let lookup = |name: &str| -> Result<String, VarError> {
        if name == "DB_PW" {
            Err(VarError::NotUnicode(OsString::from("secret-bytes")))
        } else {
            Err(VarError::NotPresent)
        }
    };
    let err = resolve_password(&conn(&pg_with(r#""passwordEnv": "DB_PW""#)), &lookup).unwrap_err();
    assert!(err.contains("DB_PW"), "{err}");
    assert!(err.contains("not valid Unicode"), "{err}");
    assert!(!err.contains("secret-bytes"), "{err}");
}

#[test]
fn no_password_env_key_means_an_empty_non_explicit_password() {
    let (password, explicit) = resolve_password(&conn(&pg_with(r#""user": "u""#)), &no_env).unwrap();
    assert_eq!(password, "");
    assert!(!explicit);
}

#[test]
fn the_unset_password_variable_refusal_flows_through_the_whole_resolution_naming_the_connection() {
    let problems = problems_of(&pg_with(r#""passwordEnv": "FROGS_NOT_SET_PW""#));
    assert!(
        problems.iter().any(|p| p.contains("connection 'main'") && p.contains("FROGS_NOT_SET_PW")),
        "{problems:?}"
    );
}

#[test]
fn env_independent_scope_does_not_look_the_password_variable_up() {
    let resolved = resolve(&pg_with(r#""passwordEnv": "FROGS_NOT_SET_PW""#), CheckScope::EnvIndependent, &no_env).expect("register must not judge the operator's shell");
    assert!(resolved.settings.password_explicit);
    assert!(resolved.settings.password.is_empty());
}

#[test]
fn env_independent_scope_still_refuses_a_malformed_password_env_key() {
    assert!(resolve(&pg_with(r#""passwordEnv": 5"#), CheckScope::EnvIndependent, &no_env).is_err());
}

// ---------------------------------------------------------------------
// helpers: loopback, redaction, the transport table
// ---------------------------------------------------------------------

#[test]
fn is_loopback_host_matrix() {
    for host in [
        "localhost",
        "LOCALHOST",
        "LocalHost",
        "localhost.",
        "127.0.0.1",
        "127.0.0.2",
        "127.255.255.254",
        "::1",
        "[::1]",
        "0:0:0:0:0:0:0:1",
    ] {
        assert!(is_loopback_host(host), "{host} is loopback");
    }
    for host in [
        "db.example.com",
        "localhost.example.com",
        "mylocalhost",
        "127.0.0.1.nip.io",
        "0.0.0.0",
        "10.0.0.1",
        "192.168.1.5",
        "::",
        "2001:db8::1",
        "128.0.0.1",
        "",
        "localhost..",
    ] {
        assert!(!is_loopback_host(host), "{host:?} is not loopback");
    }
}

#[test]
fn redact_secret_replaces_every_literal_occurrence() {
    assert_eq!(
        redact_secret("login failed for hunter2 (hunter2)", "hunter2"),
        "login failed for [redacted] ([redacted])"
    );
}

#[test]
fn redact_secret_leaves_secrets_shorter_than_four_bytes_alone() {
    assert_eq!(redact_secret("abc abc", "abc"), "abc abc");
    assert_eq!(redact_secret("abcd", "abcd"), "[redacted]", "exactly four bytes is redacted");
    assert_eq!(redact_secret("anything", ""), "anything");
}

#[test]
fn redact_secret_counts_bytes_not_characters() {
    assert_eq!(redact_secret("x é é x", "éé"), "x é é x", "different text");
    assert_eq!(redact_secret("pw=éé", "éé"), "pw=[redacted]", "two two-byte characters are four bytes");
}

#[test]
fn redact_secret_does_not_catch_an_encoded_form_of_the_secret() {
    let text = "url had p%40ss%3Aword in it";
    assert_eq!(redact_secret(text, "p@ss:word"), text, "the documented limit: only the literal password is replaced");
}

#[test]
fn a_redactor_replaces_the_password_in_any_display_value() {
    let redactor = Redactor::new("s3cr3t-pass");
    let error = std::io::Error::other("password authentication failed using s3cr3t-pass for user x");
    let text = redactor.text(&error);
    assert!(!text.contains("s3cr3t-pass"), "{text}");
    assert!(text.contains("[redacted]"));
    assert_eq!(redactor.redact("nothing here"), "nothing here");
}

#[test]
fn a_redactor_built_from_a_short_or_empty_password_changes_nothing() {
    for secret in ["", "abc"] {
        let redactor = Redactor::new(secret);
        assert_eq!(redactor.redact("abc abc"), "abc abc");
    }
    assert_eq!(Redactor::none().redact("abcd"), "abcd");
}

#[test]
fn a_redactors_debug_form_never_shows_the_secret() {
    assert!(!format!("{:?}", Redactor::new("s3cr3t-pass")).contains("s3cr3t-pass"));
}

fn expected_weak(_driver: &str, mode: Option<DbTlsMode>) -> bool {
    !matches!(mode, Some(DbTlsMode::VerifyFull))
}

#[test]
fn the_transport_table_decides_weakness_for_every_driver_and_mode() {
    for driver in ["postgres", "mysql", "mssql", "oracle"] {
        for mode in [
            None,
            Some(DbTlsMode::Disable),
            Some(DbTlsMode::Prefer),
            Some(DbTlsMode::Require),
            Some(DbTlsMode::VerifyFull),
        ] {
            assert_eq!(is_weak(driver, mode), expected_weak(driver, mode), "{driver} {mode:?}");
            assert_eq!(weakness(driver, mode).is_some(), is_weak(driver, mode));
        }
    }
}

#[test]
fn the_transport_table_has_exactly_one_row_per_driver_and_mode() {
    for driver in ["postgres", "mysql", "mssql", "oracle"] {
        for mode in [
            None,
            Some(DbTlsMode::Disable),
            Some(DbTlsMode::Prefer),
            Some(DbTlsMode::Require),
            Some(DbTlsMode::VerifyFull),
        ] {
            let rows = TRANSPORT_TABLE.iter().filter(|row| row.driver == driver && row.mode == mode).count();
            assert_eq!(rows, 1, "{driver} {mode:?}");
        }
    }
    assert_eq!(TRANSPORT_TABLE.len(), 20);
}

#[test]
fn the_absent_row_agrees_with_each_drivers_default_mode_so_a_default_cannot_drift() {
    for driver in ["postgres", "mysql", "mssql", "oracle"] {
        let defaults = defaults_for(driver).unwrap();
        assert_eq!(
            weakness(driver, None),
            weakness(driver, Some(defaults.default_mode)),
            "{driver}: the 'absent' row must describe the same transport as the driver's default mode"
        );
    }
}

#[test]
fn an_unknown_driver_has_no_weakness_row_and_no_defaults() {
    assert!(weakness("sqlite", None).is_none());
    assert!(defaults_for("sqlite").is_none());
    assert!(!is_network_driver("nosuchdriver"));
    assert!(is_network_driver("oracle"));
}

#[test]
fn defaults_for_matches_the_documented_table() {
    let pg = defaults_for("postgres").unwrap();
    assert_eq!((pg.port, pg.user, pg.database), (5432, Some("postgres"), DatabaseRule::Required));
    let my = defaults_for("mysql").unwrap();
    assert_eq!((my.port, my.user, my.database), (3306, Some("root"), DatabaseRule::Required));
    let ms = defaults_for("mssql").unwrap();
    assert_eq!((ms.port, ms.user, ms.database), (1433, Some("sa"), DatabaseRule::Default("master")));
    let or = defaults_for("oracle").unwrap();
    assert_eq!((or.port, or.user, or.requires_service_name), (1521, None, true));
}

// ---------------------------------------------------------------------
// warnings
// ---------------------------------------------------------------------

#[test]
fn a_weak_non_loopback_connection_gets_exactly_one_warning_naming_the_v0_2_0_change_and_no_host() {
    let resolved = resolve_ok(&pg_with(r#""user": "svc_user""#));
    assert_eq!(resolved.warnings.len(), 1, "{:?}", resolved.warnings);
    let warning = &resolved.warnings[0];
    assert!(warning.contains("connection 'main'") && warning.contains("postgres"), "{warning}");
    assert!(warning.contains("v0.2.0"), "{warning}");
    assert!(warning.contains("verify-full"), "{warning}");
    assert!(!warning.contains("db.example.com"), "hosts are not printed: {warning}");
    assert!(!warning.contains("svc_user"), "users are not printed: {warning}");
}

#[test]
fn a_weak_loopback_connection_warns_about_nothing() {
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let resolved = resolve_ok(&format!(r#"{{ "driver": "mysql", "database": "d", "host": "{host}" }}"#));
        assert!(resolved.warnings.is_empty(), "{host}: {:?}", resolved.warnings);
    }
}

#[test]
fn a_verify_full_connection_to_a_remote_host_warns_about_nothing() {
    let dir = base();
    std::fs::write(dir.join("ca.pem"), ca_pem()).unwrap();
    let json = pg_with(r#""tls": { "mode": "verify-full", "caPath": "ca.pem" }"#);
    let resolved = resolve_network_settings("main", &conn(&json), &dir, CheckScope::Full, &no_env).unwrap();
    assert!(resolved.warnings.is_empty(), "{:?}", resolved.warnings);
}

#[test]
fn each_weak_explicit_mode_warns_for_a_remote_host_on_every_driver() {
    for (driver, extra) in [
        ("postgres", r#""database": "d""#),
        ("mysql", r#""database": "d""#),
        ("mssql", r#""database": "d""#),
        ("oracle", r#""user": "u", "serviceName": "s""#),
    ] {
        for mode in ["disable", "require"] {
            if driver == "oracle" && mode == "require" {
                continue;
            }
            let json = format!(r#"{{ "driver": "{driver}", "host": "db.example.com", {extra}, "tls": {{ "mode": "{mode}" }} }}"#);
            let resolved = resolve_ok(&json);
            assert_eq!(resolved.warnings.len(), 1, "{driver} {mode}: {:?}", resolved.warnings);
        }
    }
}

#[test]
fn an_absent_tls_on_oracle_warns_that_nothing_is_encrypted() {
    let resolved = resolve_ok(r#"{ "driver": "oracle", "host": "db.example.com", "user": "u", "serviceName": "s" }"#);
    assert_eq!(resolved.warnings.len(), 1);
    assert!(resolved.warnings[0].contains("without transport encryption"), "{:?}", resolved.warnings);
}

#[test]
fn a_connection_with_problems_produces_no_warnings_only_the_problems() {
    let result = resolve(r#"{ "driver": "postgres", "host": "db.example.com", "port": 0 }"#, CheckScope::Full, &no_env);
    assert!(result.is_err());
}

#[test]
fn tls_on_a_sqlite_connection_is_a_warning_not_a_refusal() {
    let mut connections = HashMap::new();
    connections.insert(
        "lite".to_string(),
        conn(r#"{ "driver": "sqlite", "database": ":memory:", "tls": { "mode": "verify-full" } }"#),
    );
    let prepared = prepare_connections_with(&connections, &base(), CheckScope::Full, &no_env).expect("sqlite is never refused");
    assert!(
        prepared.warnings.iter().any(|w| w.contains("connection 'lite'") && w.contains("sqlite")),
        "{:?}",
        prepared.warnings
    );
    assert!(prepared.settings.is_empty(), "sqlite has no network settings");
}

// ---------------------------------------------------------------------
// Postgres environment view (D22 / D23)
// ---------------------------------------------------------------------

#[test]
fn pgsslmode_values_map_to_their_canonical_names_whatever_the_case() {
    for (raw, name) in [
        ("disable", "disable"),
        ("ALLOW", "allow"),
        ("Prefer", "prefer"),
        ("REQUIRE", "require"),
        ("verify-ca", "verify-ca"),
        ("VERIFY-FULL", "verify-full"),
    ] {
        let view = pg_env_view(&env_of(&[("PGSSLMODE", raw)]));
        assert_eq!(view.ssl_mode, Some(name), "{raw}");
        assert!(!view.ssl_mode_invalid);
    }
}

#[test]
fn an_unparseable_pgsslmode_is_flagged_invalid_rather_than_silently_prefer() {
    for raw in ["bogus", "verify_full", "require ", "1"] {
        let view = pg_env_view(&env_of(&[("PGSSLMODE", raw)]));
        assert!(view.ssl_mode_invalid, "{raw:?}");
        assert!(view.ssl_mode.is_none());
    }
    let non_unicode = |name: &str| -> Result<String, VarError> {
        if name == "PGSSLMODE" {
            Err(VarError::NotUnicode(OsString::from("x")))
        } else {
            Err(VarError::NotPresent)
        }
    };
    assert!(pg_env_view(&non_unicode).ssl_mode_invalid);
}

#[test]
fn an_unset_or_empty_pgsslmode_reports_the_prefer_default() {
    assert_eq!(pg_env_view(&no_env).reported_mode(), "prefer");
    let view = pg_env_view(&env_of(&[("PGSSLMODE", "")]));
    assert_eq!(view.reported_mode(), "prefer");
    assert!(!view.ssl_mode_invalid);
}

#[test]
fn the_postgres_env_view_records_presence_of_the_other_variables_without_reading_values() {
    let view = pg_env_view(&env_of(&[
        ("PGSSLROOTCERT", "a"),
        ("PGSSLCERT", "b"),
        ("PGSSLKEY", "c"),
        ("PGOPTIONS", "d"),
        ("PGAPPNAME", "e"),
        ("PGPASSWORD", "f"),
    ]));
    assert!(view.root_cert && view.client_cert && view.client_key && view.options && view.app_name && view.password);
    let empty = pg_env_view(&no_env);
    assert_eq!(empty, PgEnvView::default());
}

#[test]
fn the_postgres_label_reflects_pgsslmode_or_the_overridable_default() {
    let none = resolve_ok(&pg_with(r#""user": "u""#));
    assert_eq!(
        tls_label("postgres", &none.settings.tls, none.settings.pg_env.as_ref()),
        "prefer (default; overridable by PGSSLMODE)"
    );
    let required = resolve(&pg_with(r#""user": "u""#), CheckScope::Full, &env_of(&[("PGSSLMODE", "require")])).unwrap();
    assert_eq!(
        tls_label("postgres", &required.settings.tls, required.settings.pg_env.as_ref()),
        "require (from PGSSLMODE)"
    );
    let explicit = resolve(&pg_with(r#""tls": { "mode": "disable" }"#), CheckScope::Full, &env_of(&[("PGSSLMODE", "require")])).unwrap();
    assert_eq!(tls_label("postgres", &explicit.settings.tls, explicit.settings.pg_env.as_ref()), "disable");
}

#[test]
fn pgsslmode_gets_its_own_warning_for_every_weak_value_on_a_remote_host() {
    for weak in ["disable", "allow", "prefer", "require", "verify-ca"] {
        let resolved = resolve(&pg_with(r#""user": "u""#), CheckScope::Full, &env_of(&[("PGSSLMODE", weak)])).unwrap();
        assert_eq!(resolved.warnings.len(), 1, "{weak}: {:?}", resolved.warnings);
        assert!(resolved.warnings[0].contains("PGSSLMODE"), "{weak}: {}", resolved.warnings[0]);
        assert!(resolved.warnings[0].contains(weak), "{weak}: {}", resolved.warnings[0]);
    }
}

#[test]
fn pgsslmode_verify_full_from_the_environment_counts_as_verified_and_does_not_warn() {
    let resolved = resolve(&pg_with(r#""user": "u""#), CheckScope::Full, &env_of(&[("PGSSLMODE", "verify-full")])).unwrap();
    assert!(resolved.warnings.is_empty(), "{:?}", resolved.warnings);
}

#[test]
fn pgsslmode_on_a_loopback_host_does_not_warn() {
    let resolved = resolve(
        r#"{ "driver": "postgres", "database": "d", "host": "localhost" }"#,
        CheckScope::Full,
        &env_of(&[("PGSSLMODE", "disable")]),
    )
    .unwrap();
    assert!(resolved.warnings.is_empty());
}

#[test]
fn an_unparseable_pgsslmode_with_tls_absent_refuses_the_connection() {
    let problems = resolve(&pg_with(r#""user": "u""#), CheckScope::Full, &env_of(&[("PGSSLMODE", "bogus")]))
        .err()
        .expect("must be refused");
    assert!(problems.iter().any(|p| p.contains("PGSSLMODE") && p.contains("prefer")), "{problems:?}");
}

#[test]
fn an_unparseable_pgsslmode_is_ignored_when_an_explicit_tls_block_overrides_it() {
    let resolved = resolve(&pg_with(r#""tls": { "mode": "require" }"#), CheckScope::Full, &env_of(&[("PGSSLMODE", "bogus")])).unwrap();
    assert!(
        resolved.notes.iter().any(|n| n.contains("PGSSLMODE") && n.contains("ignored")),
        "{:?}",
        resolved.notes
    );
}

#[test]
fn an_explicit_tls_block_with_pgsslrootcert_and_no_ca_path_is_refused() {
    let problems = resolve(
        &pg_with(r#""tls": { "mode": "verify-full" }"#),
        CheckScope::Full,
        &env_of(&[("PGSSLROOTCERT", "/etc/x.pem")]),
    )
    .err()
    .expect("must be refused");
    assert!(problems.iter().any(|p| p.contains("PGSSLROOTCERT") && p.contains("caPath")), "{problems:?}");
    let problems = resolve(
        &pg_with(r#""tls": { "mode": "require" }"#),
        CheckScope::Full,
        &env_of(&[("PGSSLROOTCERT", "/etc/x.pem")]),
    )
    .err()
    .expect("must be refused");
    assert!(problems.iter().any(|p| p.contains("PGSSLROOTCERT")), "{problems:?}");
}

#[test]
fn an_explicit_tls_block_with_pgsslrootcert_and_a_ca_path_is_accepted_and_noted() {
    let dir = base();
    std::fs::write(dir.join("ca.pem"), ca_pem()).unwrap();
    let json = pg_with(r#""tls": { "mode": "verify-full", "caPath": "ca.pem" }"#);
    let resolved = resolve_network_settings("main", &conn(&json), &dir, CheckScope::Full, &env_of(&[("PGSSLROOTCERT", "/etc/other.pem")])).unwrap();
    assert!(
        resolved.notes.iter().any(|n| n.contains("PGSSLROOTCERT") && n.contains("replaced")),
        "{:?}",
        resolved.notes
    );
    assert!(!resolved.notes.iter().any(|n| n.contains("/etc/other.pem")), "the value is never printed");
}

#[test]
fn an_explicit_tls_block_with_a_client_cert_or_key_in_the_environment_is_refused_for_each_variable() {
    for var in ["PGSSLCERT", "PGSSLKEY"] {
        let problems = resolve(&pg_with(r#""tls": { "mode": "require" }"#), CheckScope::Full, &env_of(&[(var, "/x.pem")]))
            .err()
            .expect("must be refused");
        assert!(problems.iter().any(|p| p.contains(var)), "{var}: {problems:?}");
    }
}

#[test]
fn a_pghostaddr_address_is_refused_with_or_without_a_tls_block() {
    for json in [pg_with(r#""user": "u""#), pg_with(r#""tls": { "mode": "verify-full" }"#)] {
        for address in ["10.0.0.9", "::1"] {
            let problems = resolve(&json, CheckScope::Full, &env_of(&[("PGHOSTADDR", address)])).err().expect("must be refused");
            assert!(problems.iter().any(|p| p.contains("PGHOSTADDR")), "{problems:?}");
            assert!(!problems.iter().any(|p| p.contains(address)), "the value is never printed");
        }
    }
}

/// sqlx ignores a value that isn't an IP address, so frogs has nothing to refuse.
#[test]
fn a_pghostaddr_that_sqlx_would_ignore_is_accepted() {
    for value in ["", "db.internal"] {
        assert!(
            resolve(&pg_with(r#""user": "u""#), CheckScope::Full, &env_of(&[("PGHOSTADDR", value)])).is_ok(),
            "{value:?}"
        );
    }
}

#[test]
fn client_cert_variables_without_a_tls_block_are_noted_not_refused() {
    let resolved = resolve(
        &pg_with(r#""user": "u""#),
        CheckScope::Full,
        &env_of(&[("PGSSLCERT", "/c.pem"), ("PGSSLKEY", "/k.pem"), ("PGSSLROOTCERT", "/r.pem")]),
    )
    .unwrap();
    assert!(resolved.notes.iter().any(|n| n.contains("PGSSLCERT/PGSSLKEY")), "{:?}", resolved.notes);
    assert!(
        resolved.notes.iter().any(|n| n.contains("PGSSLROOTCERT") && n.contains("adds trusted CA")),
        "{:?}",
        resolved.notes
    );
}

#[test]
fn pgoptions_is_noted_in_every_mode_without_printing_its_value() {
    for tls in ["", r#", "tls": { "mode": "require" }"#] {
        let json = format!(r#"{{ {PG}{tls} }}"#);
        let resolved = resolve(&json, CheckScope::Full, &env_of(&[("PGOPTIONS", "-c secret_setting=VALUE42")])).unwrap();
        let note = resolved
            .notes
            .iter()
            .find(|n| n.contains("PGOPTIONS"))
            .unwrap_or_else(|| panic!("{tls}: {:?}", resolved.notes));
        assert!(!note.contains("VALUE42") && !note.contains("secret_setting"), "{note}");
    }
}

#[test]
fn pgpassword_is_reported_by_name_only_when_the_connection_has_no_password_env() {
    let resolved = resolve(&pg_with(r#""user": "u""#), CheckScope::Full, &env_of(&[("PGPASSWORD", "env-secret-pw")])).unwrap();
    assert!(resolved.notes.iter().any(|n| n.contains("password: from PGPASSWORD")), "{:?}", resolved.notes);
    assert!(!resolved.notes.iter().any(|n| n.contains("env-secret-pw")));
    assert!(!resolved.settings.password_explicit, "sqlx falls back to PGPASSWORD itself");
    assert!(resolved.settings.password.is_empty());
}

#[test]
fn a_present_but_empty_password_env_variable_wins_over_pgpassword() {
    let lookup = env_of(&[("DB_PW", ""), ("PGPASSWORD", "env-secret-pw")]);
    let resolved = resolve(&pg_with(r#""passwordEnv": "DB_PW""#), CheckScope::Full, &lookup).unwrap();
    assert!(
        resolved.settings.password_explicit,
        "so PostgresDriver calls .password(\"\") and PGPASSWORD is not used"
    );
    assert_eq!(resolved.settings.password, "");
    assert!(!resolved.notes.iter().any(|n| n.contains("PGPASSWORD")), "{:?}", resolved.notes);
}

#[test]
fn postgres_environment_variables_are_never_consulted_for_the_other_drivers() {
    let lookup = env_of(&[("PGSSLMODE", "bogus"), ("PGSSLCERT", "x"), ("PGOPTIONS", "y")]);
    for json in [
        r#"{ "driver": "mysql", "database": "d", "host": "db.example.com" }"#,
        r#"{ "driver": "mssql", "host": "db.example.com" }"#,
        r#"{ "driver": "oracle", "host": "db.example.com", "user": "u", "serviceName": "s" }"#,
    ] {
        let resolved = resolve(json, CheckScope::Full, &lookup).unwrap_or_else(|p| panic!("{json}: {p:?}"));
        assert!(resolved.settings.pg_env.is_none());
        assert!(!resolved.notes.iter().any(|n| n.contains("PG")), "{:?}", resolved.notes);
    }
}

#[test]
fn env_independent_scope_does_not_apply_any_postgres_environment_check() {
    let lookup = env_of(&[("PGSSLMODE", "bogus"), ("PGSSLCERT", "x")]);
    let resolved = resolve(&pg_with(r#""tls": { "mode": "require" }"#), CheckScope::EnvIndependent, &lookup).expect("register ignores PG* variables");
    assert!(resolved.settings.pg_env.is_none());
}

// ---------------------------------------------------------------------
// prepare_connections
// ---------------------------------------------------------------------

#[test]
fn prepare_connections_reports_every_bad_connection_at_once() {
    let mut connections = HashMap::new();
    connections.insert("one".to_string(), conn(r#"{ "driver": "postgres", "database": "d", "port": 70000 }"#));
    connections.insert(
        "two".to_string(),
        conn(r#"{ "driver": "mysql", "database": "d", "passwordEnv": "FROGS_NOT_SET_PW" }"#),
    );
    connections.insert("fine".to_string(), conn(r#"{ "driver": "postgres", "database": "d", "host": "localhost" }"#));
    let failures = prepare_connections_with(&connections, &base(), CheckScope::Full, &no_env).unwrap_err();
    let names: Vec<&str> = failures.iter().map(|(name, _)| name.as_str()).collect();
    assert!(names.contains(&"one") && names.contains(&"two"), "{names:?}");
    assert!(!names.contains(&"fine"), "{names:?}");
    for (name, failure) in &failures {
        match failure {
            SqlError::Misconfigured(message) => assert!(message.contains(&format!("connection '{name}'")), "{message}"),
            other => panic!("every config problem is Misconfigured, got {other:?}"),
        }
    }
}

#[test]
fn prepare_connections_partial_still_returns_the_connections_that_were_fine() {
    let mut connections = HashMap::new();
    connections.insert("bad".to_string(), conn(r#"{ "driver": "postgres", "database": "d", "port": 0 }"#));
    connections.insert("good".to_string(), conn(r#"{ "driver": "postgres", "database": "d", "host": "localhost" }"#));
    let (prepared, failures) = prepare_connections_partial(&connections, &base(), CheckScope::Full, &no_env);
    assert_eq!(failures.len(), 1);
    assert!(prepared.settings.contains_key("good"));
    assert!(!prepared.settings.contains_key("bad"));
}

#[test]
fn prepare_connections_skips_unknown_and_uncompiled_drivers_so_their_own_connect_message_survives() {
    let mut connections = HashMap::new();
    connections.insert("odd".to_string(), conn(r#"{ "driver": "nosuchdriver", "port": "not even a number" }"#));
    connections.insert("lite".to_string(), conn(r#"{ "driver": "sqlite", "database": ":memory:" }"#));
    let prepared = prepare_connections_with(&connections, &base(), CheckScope::Full, &no_env).unwrap();
    assert!(prepared.settings.is_empty());
    assert!(prepared.warnings.is_empty());
}

#[test]
fn prepare_connections_of_nothing_is_empty_and_ok() {
    let prepared = prepare_connections_with(&HashMap::new(), &base(), CheckScope::Full, &no_env).unwrap();
    assert!(prepared.settings.is_empty() && prepared.warnings.is_empty() && prepared.notes.is_empty());
}

#[test]
fn no_io_scope_notes_that_the_ca_path_was_not_checked_and_does_not_fail_on_a_missing_file() {
    let mut connections = HashMap::new();
    connections.insert("c".to_string(), conn(&pg_with(r#""tls": { "mode": "verify-full", "caPath": "certs/nope.pem" }"#)));
    let prepared = prepare_connections_with(&connections, &base(), CheckScope::NoIo, &no_env).unwrap();
    assert!(
        prepared.notes.iter().any(|(name, note)| name == "c" && note.contains("caPath not checked")),
        "{:?}",
        prepared.notes
    );
    let failures = prepare_connections_with(&connections, &base(), CheckScope::Full, &no_env).unwrap_err();
    assert!(failures.iter().any(|(name, _)| name == "c"), "Full scope reads the file and refuses");
}

#[test]
fn the_refusal_error_is_invalid_input_and_counts_every_problem() {
    let failures = vec![
        ("a".to_string(), SqlError::Misconfigured("connection 'a': x".to_string())),
        ("b".to_string(), SqlError::Misconfigured("connection 'b': y".to_string())),
    ];
    let error = refusal_error(&failures);
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().starts_with("2 problem(s)"), "{error}");
}

#[test]
fn misconfigured_displays_as_invalid_connection_settings() {
    assert_eq!(SqlError::Misconfigured("x".to_string()).to_string(), "invalid connection settings: x");
}

// ---------------------------------------------------------------------
// Debug output hygiene
// ---------------------------------------------------------------------

#[test]
fn connection_config_debug_prints_the_driver_and_setting_names_but_never_a_value() {
    let c = conn(r#"{ "driver": "postgres", "host": "internal-db.example", "password": "hunter2-literal", "passwordEnv": "SECRET_ENV_NAME", "port": 5432 }"#);
    let text = format!("{c:?}");
    assert!(text.contains("postgres"));
    for key in ["host", "password", "passwordEnv", "port"] {
        assert!(text.contains(key), "{key} missing from {text}");
    }
    for value in ["hunter2-literal", "internal-db.example", "SECRET_ENV_NAME"] {
        assert!(!text.contains(value), "{value} leaked into {text}");
    }
    assert!(!format!("{c:#?}").contains("hunter2-literal"));
}

#[test]
fn network_settings_debug_redacts_the_password() {
    let lookup = env_of(&[("DB_PW", "hunter2-literal")]);
    let resolved = resolve(&pg_with(r#""passwordEnv": "DB_PW""#), CheckScope::Full, &lookup).unwrap();
    assert_eq!(resolved.settings.password, "hunter2-literal");
    let text = format!("{:?}", resolved.settings);
    assert!(!text.contains("hunter2-literal"), "{text}");
    assert!(text.contains("<redacted>"));
}

#[test]
fn prepared_connections_debug_does_not_leak_the_password() {
    let mut connections = HashMap::new();
    connections.insert("c".to_string(), conn(&pg_with(r#""passwordEnv": "DB_PW""#)));
    let prepared = prepare_connections_with(&connections, &base(), CheckScope::Full, &env_of(&[("DB_PW", "hunter2-literal")])).unwrap();
    assert!(!format!("{prepared:?}").contains("hunter2-literal"));
}

// ---------------------------------------------------------------------
// validate lines and the project_describe label
// ---------------------------------------------------------------------

#[test]
fn validate_lines_show_the_label_ca_path_as_written_and_loopback_but_never_host_or_user() {
    let dir = base();
    std::fs::write(dir.join("ca.pem"), ca_pem()).unwrap();
    let json = r#"{ "driver": "postgres", "host": "localhost", "user": "svc_user", "database": "d", "tls": { "mode": "verify-full", "caPath": "certs/../ca.pem" } }"#;
    let dir_certs = dir.join("certs");
    std::fs::create_dir_all(&dir_certs).unwrap();
    let resolved = resolve_network_settings("main", &conn(json), &dir, CheckScope::Full, &no_env).unwrap();
    let (infos, notes) = validate_lines("main", "postgres", &resolved.settings);
    assert_eq!(infos[0], "connection 'main' (postgres): tls verify-full, caPath certs/../ca.pem, loopback");
    assert!(infos[1].contains("adds a trusted CA; it does not restrict trust"), "{}", infos[1]);
    assert!(notes.is_empty());
    for line in infos.iter().chain(notes.iter()) {
        assert!(!line.contains("svc_user"), "{line}");
    }
}

#[test]
fn validate_lines_use_the_replaces_wording_for_oracle_and_the_os_store_wording_for_mssql() {
    let dir = base();
    std::fs::write(dir.join("ca.pem"), ca_pem()).unwrap();
    let oracle = r#"{ "driver": "oracle", "host": "db.example.com", "user": "u", "serviceName": "s", "tls": { "mode": "verify-full", "caPath": "ca.pem" } }"#;
    let resolved = resolve_network_settings("o", &conn(oracle), &dir, CheckScope::Full, &no_env).unwrap();
    let (infos, _) = validate_lines("o", "oracle", &resolved.settings);
    assert!(infos.iter().any(|l| l.contains("replaces the trust roots")), "{infos:?}");
    let mssql = r#"{ "driver": "mssql", "host": "db.example.com", "tls": { "mode": "verify-full", "caPath": "ca.pem" } }"#;
    let resolved = resolve_network_settings("m", &conn(mssql), &dir, CheckScope::Full, &no_env).unwrap();
    let (infos, notes) = validate_lines("m", "mssql", &resolved.settings);
    assert!(infos.iter().any(|l| l.contains("operating system's trust store")), "{infos:?}");
    assert!(notes.iter().any(|l| l.contains("verified in CI: negative only")), "{notes:?}");
}

#[test]
fn the_word_pinning_never_appears_in_validate_output() {
    let dir = base();
    std::fs::write(dir.join("ca.pem"), ca_pem()).unwrap();
    for driver_json in [
        r#"{ "driver": "postgres", "database": "d", "tls": { "mode": "verify-full", "caPath": "ca.pem" } }"#,
        r#"{ "driver": "mysql", "database": "d", "tls": { "mode": "verify-full", "caPath": "ca.pem" } }"#,
        r#"{ "driver": "mssql", "tls": { "mode": "verify-full", "caPath": "ca.pem" } }"#,
        r#"{ "driver": "oracle", "user": "u", "serviceName": "s", "tls": { "mode": "verify-full", "caPath": "ca.pem" } }"#,
    ] {
        let c = conn(driver_json);
        let resolved = resolve_network_settings("x", &c, &dir, CheckScope::Full, &no_env).unwrap();
        let (infos, notes) = validate_lines("x", &c.driver, &resolved.settings);
        for line in infos.iter().chain(notes.iter()) {
            assert!(!line.to_lowercase().contains("pinn"), "{line}");
        }
    }
}

#[test]
fn mssql_verify_full_alone_carries_the_negative_only_note_and_other_modes_do_not() {
    let resolved = resolve_ok(r#"{ "driver": "mssql", "host": "localhost", "tls": { "mode": "require" } }"#);
    assert!(validate_lines("m", "mssql", &resolved.settings).1.is_empty());
    let resolved = resolve_ok(r#"{ "driver": "mssql", "host": "localhost", "tls": { "mode": "verify-full" } }"#);
    assert_eq!(validate_lines("m", "mssql", &resolved.settings).1.len(), 1);
}

#[test]
fn describe_tls_mode_reports_the_label_without_io_and_none_for_non_network_drivers() {
    assert_eq!(describe_tls_mode(&conn(r#"{ "driver": "sqlite", "database": "x" }"#), &no_env), None);
    assert_eq!(describe_tls_mode(&conn(r#"{ "driver": "nosuchdriver" }"#), &no_env), None);
    assert_eq!(
        describe_tls_mode(&conn(r#"{ "driver": "mysql", "database": "d" }"#), &no_env).as_deref(),
        Some("prefer")
    );
    assert_eq!(describe_tls_mode(&conn(r#"{ "driver": "mssql" }"#), &no_env).as_deref(), Some("require"));
    assert_eq!(
        describe_tls_mode(
            &conn(r#"{ "driver": "oracle", "tls": { "mode": "verify-full", "caPath": "/definitely/missing.pem" } }"#),
            &no_env
        )
        .as_deref(),
        Some("verify-full"),
        "never reads the ca file"
    );
    assert_eq!(
        describe_tls_mode(&conn(r#"{ "driver": "postgres", "tls": { "mode": "verify-ca" } }"#), &no_env).as_deref(),
        Some("invalid")
    );
    assert_eq!(
        describe_tls_mode(&conn(r#"{ "driver": "postgres", "database": "d" }"#), &env_of(&[("PGSSLMODE", "require")])).as_deref(),
        Some("require (from PGSSLMODE)")
    );
}

// ---------------------------------------------------------------------
// source scan: no bare driver error text flows into SqlError (D17)
// ---------------------------------------------------------------------

/// `e.to_string()` / `err.to_string()` / `error.to_string()` as a whole identifier (not the tail of `name.to_string()`).
fn has_bare_error_to_string(line: &str) -> bool {
    ["e", "err", "error"].iter().any(|ident| {
        let needle = format!("{ident}.to_string()");
        line.match_indices(&needle)
            .any(|(at, _)| !line[..at].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_'))
    })
}

fn non_test_part(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap()
}

#[test]
fn no_driver_file_converts_an_error_to_text_without_going_through_the_redactor() {
    for (file, source) in [
        ("postgres.rs", include_str!("../postgres.rs")),
        ("mysql.rs", include_str!("../mysql.rs")),
        ("mssql.rs", include_str!("../mssql.rs")),
        ("oracle.rs", include_str!("../oracle.rs")),
    ] {
        let production = non_test_part(source);
        for (number, line) in production.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            assert!(
                !has_bare_error_to_string(line),
                "{file}:{}: a bare error `.to_string()` — route it through the Redactor: {line}",
                number + 1
            );
            // Row-decode errors name a column, never the connection; every other `map_err(|e| SqlError::..)` must redact.
            if line.contains("map_err(|e| SqlError::") && !line.contains("column '") && !line.contains("Misconfigured") {
                assert!(
                    line.contains("redactor"),
                    "{file}:{}: a driver error reaches SqlError without the Redactor: {line}",
                    number + 1
                );
            }
        }
    }
}

#[test]
fn every_driver_error_classifier_takes_a_redactor() {
    for (file, source) in [
        ("postgres.rs", include_str!("../postgres.rs")),
        ("mysql.rs", include_str!("../mysql.rs")),
        ("mssql.rs", include_str!("../mssql.rs")),
        ("oracle.rs", include_str!("../oracle.rs")),
    ] {
        let production = non_test_part(source);
        let signature = production
            .lines()
            .find(|l| l.contains("fn classify_query_error"))
            .unwrap_or_else(|| panic!("{file}: no classify_query_error"));
        assert!(signature.contains("Redactor"), "{file}: {signature}");
        assert!(!production.contains("fn build_connection_url"), "{file}: connection URLs are gone");
        assert!(
            !production.contains("postgres://") && !production.contains("mysql://"),
            "{file}: no URL scheme literals in production code"
        );
    }
}

#[test]
fn the_test_seam_builds_settings_with_an_injected_environment() {
    let settings = network_settings_for_test(&conn(&pg_with(r#""passwordEnv": "DB_PW""#)), &env_of(&[("DB_PW", "pw-from-lookup")]));
    assert_eq!(settings.password, "pw-from-lookup");
    assert_eq!(settings.host, "db.example.com");
}
