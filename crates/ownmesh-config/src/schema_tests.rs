//! Tests for config schema validation and URL redaction.

use super::*;

#[test]
fn default_config_validates() {
    let cfg = OwnMeshConfig::default();
    cfg.validate().unwrap();
    assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    assert!(!cfg.telemetry.project);
}

#[test]
fn full_access_rejects_hidden_custom_rules() {
    let policy = PolicyFile {
        schema_version: 1,
        preset: Some("full_access".into()),
        delegate_remote_mcp: false,
        rules: vec![PolicyRule {
            id: "rule_hidden_ask".into(),
            decision: ownmesh_policy::Decision::Ask,
            priority: 1,
            capability: "filesystem.write".into(),
            when_elevated: None,
            when_kind: None,
            path_prefix: None,
            program_equals: None,
            when_tag: None,
            description: None,
        }],
    };
    let error = policy
        .validate()
        .expect_err("hidden Full Access rule must fail");
    assert!(error.to_string().contains("full_access"));
}

#[test]
fn rejects_bad_update_mode() {
    let mut cfg = OwnMeshConfig::default();
    cfg.update.mode = "explode".into();
    assert!(cfg.validate().is_err());
}

#[test]
fn config_toml_has_no_secret_fields() {
    let cfg = OwnMeshConfig::default();
    let text = toml::to_string_pretty(&cfg).unwrap();
    for needle in ["refresh_token", "private_key", "client_secret", "password"] {
        assert!(
            !text.to_ascii_lowercase().contains(needle),
            "config dump unexpectedly contains {needle}: {text}"
        );
    }
}

#[test]
fn instance_allows_loopback_http_and_https() {
    for url in [
        "http://127.0.0.1:9",
        "http://127.0.0.1",
        "http://[::1]:8080",
        "http://localhost:8750",
        "https://example.test",
    ] {
        let inst = InstanceConfig {
            id: "local".into(),
            base_url: url.into(),
            display_name: None,
        };
        inst.validate()
            .unwrap_or_else(|e| panic!("expected {url} ok, got {e}"));
    }
}

#[test]
fn instance_rejects_non_loopback_http() {
    let inst = InstanceConfig {
        id: "remote".into(),
        base_url: "http://example.test".into(),
        display_name: None,
    };
    let err = inst.validate().expect_err("non-loopback http must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("non-loopback"),
        "expected explicit non-loopback error, got: {msg}"
    );
    assert!(
        !msg.contains("example.test") || msg.contains("http://example.test"),
        "message may include redacted host form: {msg}"
    );
}

#[test]
fn rejects_userinfo_query_fragment_and_control_chars() {
    for bad in [
        "https://user:s3cret@cp.example.test",
        "https://USER:TokenValue@cp.example.test/path",
        "https://cp.example.test?access_token=abc",
        "https://cp.example.test#frag",
        "https://cp.example.test/path?x=1#y",
        "https://cp.example.test/\npath",
        "http://user:pw@127.0.0.1:9",
    ] {
        let err = validate_control_plane_base_url(bad).expect_err(&format!("must reject {bad}"));
        let msg = err.to_string();
        assert!(
            !msg.to_ascii_lowercase().contains("s3cret"),
            "secret leaked in error: {msg}"
        );
        assert!(
            !msg.contains("TokenValue") && !msg.contains("access_token=abc"),
            "credential leaked in error: {msg}"
        );
        let redacted = redact_control_plane_url(bad);
        assert!(
            !redacted.to_ascii_lowercase().contains("s3cret"),
            "redact leaked secret: {redacted}"
        );
        assert!(
            !redacted.contains("user:"),
            "userinfo not stripped: {redacted}"
        );
        assert!(!redacted.contains('?'), "query not stripped: {redacted}");
        assert!(!redacted.contains('#'), "fragment not stripped: {redacted}");
    }
}

#[test]
fn mixed_case_userinfo_is_rejected_and_redacted() {
    let bad = "https://AdMiN:P@ssW0rd@Example.TEST/base";
    let err = validate_control_plane_base_url(bad).expect_err("userinfo");
    let msg = err.to_string();
    assert!(!msg.contains("P@ssW0rd"));
    assert!(!msg.contains("AdMiN"));
    let red = redact_control_plane_url(bad);
    assert!(!red.contains("P@ssW0rd"));
    assert!(
        !red.contains('@')
            || red.starts_with("https://example.test")
            || red == "[REDACTED]"
            || red.contains("example.test")
    );
}

#[test]
fn service_socket_rejects_world_mode() {
    let mut cfg = OwnMeshConfig::default();
    cfg.service_socket.mode = Some("666".into());
    let err = cfg.validate().expect_err("0666 refused");
    assert!(
        err.to_string().contains("other") || err.to_string().contains("mode"),
        "{err}"
    );
}

#[test]
fn service_socket_accepts_owner_group_mode() {
    let mut cfg = OwnMeshConfig::default();
    cfg.service_socket.owner = Some("1000".into());
    cfg.service_socket.group = Some("1000".into());
    cfg.service_socket.mode = Some("660".into());
    cfg.service_socket.allowed_uids = vec![1000, 1001];
    cfg.validate().unwrap();
    assert_eq!(cfg.service_socket.mode_bits(), 0o660);
    assert_eq!(cfg.service_socket.owner_uid(), Some(1000));
}

fn instance(id: &str) -> InstanceConfig {
    InstanceConfig {
        id: id.into(),
        base_url: "https://cp.example.test".into(),
        display_name: None,
    }
}

#[test]
fn rejects_duplicate_instance_ids() {
    let mut cfg = OwnMeshConfig {
        instances: vec![instance("a"), instance("b"), instance("a")],
        ..OwnMeshConfig::default()
    };
    let err = cfg.validate().expect_err("duplicate ids must fail");
    assert!(
        err.to_string().contains("duplicate instance id `a`"),
        "{err}"
    );
    // Ids that merely differ in case are distinct aliases.
    cfg.instances = vec![instance("a"), instance("A")];
    cfg.validate().unwrap();
}

#[test]
fn active_instance_must_name_a_defined_instance() {
    let mut cfg = OwnMeshConfig {
        active_instance: Some("ghost".into()),
        ..OwnMeshConfig::default()
    };
    let err = cfg.validate().expect_err("no instances at all");
    assert!(
        err.to_string().contains("not defined in instances"),
        "{err}"
    );

    cfg.instances = vec![instance("real")];
    let err = cfg.validate().expect_err("unknown instance");
    assert!(err.to_string().contains("`ghost`"), "{err}");

    cfg.active_instance = Some("real".into());
    cfg.validate().unwrap();
    cfg.active_instance = None;
    cfg.validate().unwrap();
}

#[test]
fn redaction_fails_closed_on_unparseable_input() {
    for raw in [
        "not a url",
        "cp.example.test/path",
        "//cp.example.test",
        "https://",
        "https://[::1",
        // Parses as scheme `user`; there is no host to strip userinfo from.
        "user:s3cret",
        "admin:hunter2@host",
        "localhost:8080",
        "mailto:ops@example.test",
        "plain-looking-host",
    ] {
        assert_eq!(redact_control_plane_url(raw), "[REDACTED]", "{raw}");
    }
    assert_eq!(redact_control_plane_url("   "), "");
}

#[test]
fn redaction_keeps_the_safe_parts_of_a_valid_url() {
    assert_eq!(
        redact_control_plane_url("https://u:p@cp.example.test/base?x=1#f"),
        "https://cp.example.test/base"
    );
    assert_eq!(
        redact_control_plane_url("https://cp.example.test/"),
        "https://cp.example.test"
    );
}

#[test]
fn top_level_key_registry_matches_serialized_config() {
    let mut cfg = OwnMeshConfig {
        active_instance: Some("a".into()),
        instances: vec![instance("a")],
        ..OwnMeshConfig::default()
    };
    cfg.service_socket.path = Some("/run/ownmesh.sock".into());
    let value = toml::Value::try_from(&cfg).unwrap();
    let mut keys: Vec<&str> = value
        .as_table()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut expected = crate::CONFIG_TOP_LEVEL_KEYS.to_vec();
    keys.sort_unstable();
    expected.sort_unstable();
    assert_eq!(keys, expected);
}

#[test]
fn config_without_notify_section_still_loads_with_privacy_defaults() {
    let cfg: OwnMeshConfig = toml::from_str("schema_version = 1\nlang = \"en-US\"\n").unwrap();
    assert!(!cfg.notify.enabled && !cfg.notify.desktop);
}
