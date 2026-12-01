use super::*;

fn check(input: &str, want: &str) {
    assert_eq!(sanitize_log_text(input), want, "input: {input:?}");
}

#[test]
fn strips_ansi_and_osc_sequences() {
    check("\x1b[1;31mERROR\x1b[0m done", "ERROR done");
    check("a\x1b]0;evil title\x07b", "ab");
    check("a\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\b", "alinkb");
    check("a\x1b(Bb", "ab");
    check("a\u{9b}2Jb", "ab");
    check("trailing escape\x1b", "trailing escape");
}

#[test]
fn replaces_other_controls_but_keeps_tab_and_newline() {
    check("a\rb\x08c\x7fd", "a\u{FFFD}b\u{FFFD}c\u{FFFD}d");
    check("col1\tcol2\nline2", "col1\tcol2\nline2");
    check("safe\u{202e}txt.exe", "safe\u{FFFD}txt.exe");
}

#[test]
fn redacts_key_value_pairs() {
    check("login password=hunter2 ok", "login password=[REDACTED] ok");
    check("--api-key=abc123 x", "--api-key=[REDACTED] x");
    check(
        "AWS_SECRET_ACCESS_KEY=wJal",
        "AWS_SECRET_ACCESS_KEY=[REDACTED]",
    );
    check("user=bob count=3", "user=bob count=3");
}

#[test]
fn redacts_json_pairs_spaced_and_compact() {
    check(
        r#"{"user": "bob", "password": "hunter2", "n": 1}"#,
        r#"{"user": "bob", "password": "[REDACTED]", "n": 1}"#,
    );
    check(
        r#"{"user":"bob","client_secret":"s3cr3t"}"#,
        r#"{"user":"bob","client_secret":"[REDACTED]"}"#,
    );
    check(r#""token": """#, r#""token": """#);
}

#[test]
fn redacts_authorization_and_bearer() {
    check(
        "Authorization: Bearer eyabc.def",
        "Authorization: Bearer [REDACTED]",
    );
    check(
        "authorization=Basic dXNlcjpwYXNz",
        "authorization=Basic [REDACTED]",
    );
    check(
        "sent bearer abc123 upstream",
        "sent bearer [REDACTED] upstream",
    );
    check(
        r#"{"Authorization":"Bearer xyz"}"#,
        r#"{"Authorization":"Bearer [REDACTED]"}"#,
    );
}

#[test]
fn redacts_url_userinfo_and_query_tokens() {
    check(
        "fetch https://alice:pa55@example.com/repo.git",
        "fetch https://alice:[REDACTED]@example.com/repo.git",
    );
    check(
        "GET /cb?code=1&access_token=zzz&x=2",
        "GET /cb?code=1&access_token=[REDACTED]&x=2",
    );
    check(
        "https://example.com:8443/path",
        "https://example.com:8443/path",
    );
}

#[test]
fn redacts_well_known_token_shapes() {
    check(
        "using ghp_0123456789abcdefABCDEF0123456789abcd now",
        "using [REDACTED] now",
    );
    check("key AKIAIOSFODNN7EXAMPLE.", "key [REDACTED].");
    check(
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
        "jwt [REDACTED]",
    );
    check("xoxb-1234567890-abcdefghij", "[REDACTED]");
}

#[test]
fn leaves_ordinary_text_alone() {
    for text in [
        "service started in 12ms",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sk-learn is a library",
        "2026-11-30T12:00:00Z host sshd[42]: Accepted publickey for bob",
        "",
        "   ",
    ] {
        check(text, text);
    }
}

#[test]
fn escape_sequences_cannot_hide_a_secret_from_redaction() {
    check("pass\x1b[0mword=hunter2", "password=[REDACTED]");
}

#[test]
fn quoted_multi_word_values_are_fully_masked() {
    check(
        r#"{"passphrase": "correct horse battery", "n": 1}"#,
        r#"{"passphrase": "[REDACTED]", "n": 1}"#,
    );
    check(
        r#"password="my secret" next"#,
        r#"password="[REDACTED]" next"#,
    );
    check(
        r#"{"token":"a \" b","x":2}"#,
        r#"{"token":"[REDACTED]","x":2}"#,
    );
    // An unterminated quoted secret masks the rest of the text (fail-safe).
    check(r#"secret="never closed and more"#, r#"secret="[REDACTED]"#);
}

#[test]
fn unquoted_values_with_delimiters_are_fully_masked() {
    check("password=a,b;c&d end", "password=[REDACTED] end");
    check(
        "user=bob,password=x,role=admin",
        "user=bob,password=[REDACTED],role=admin",
    );
    check("password: p&ss,w0rd!", "password: [REDACTED]");
}

#[test]
fn redacts_ownmesh_token_families() {
    for prefix in [
        "atk_", "rtk_", "dcred_", "clm_", "ac_", "dcode_", "cap_", "cap2_", "whsec_",
    ] {
        let token = format!("{prefix}AbCdEf0123456789xyz");
        check(&format!("issued {token} ok"), "issued [REDACTED] ok");
    }
    check("prefix atk_short stays", "prefix atk_short stays");
}

#[test]
fn redacts_pem_private_key_blocks() {
    let fence = "-----";
    let rsa_begin = format!("{fence}BEGIN RSA PRIVATE KEY{fence}");
    let rsa_end = format!("{fence}END RSA PRIVATE KEY{fence}");
    let pem = format!("key {rsa_begin}\nMIIEow+AbC/xyz=\nQUJD\n{rsa_end} done");
    check(&pem, &format!("key {rsa_begin}[REDACTED]{rsa_end} done"));
    let pkcs8_begin = format!("{fence}BEGIN PRIVATE KEY{fence}");
    check(
        &format!("{pkcs8_begin}\nMIIEvQ cut off"),
        &format!("{pkcs8_begin}[REDACTED]"),
    );
    let cert = format!("{fence}BEGIN CERTIFICATE{fence}\nMIIB\n{fence}END CERTIFICATE{fence}");
    check(&cert, &cert);
}

#[test]
fn redacts_bare_basic_credentials_only_when_they_decode_to_user_pass() {
    check("-H Basic dXNlcjpwYXNz sent", "-H Basic [REDACTED] sent");
    check("basic configuration done", "basic configuration done");
    check("basic settings", "basic settings");
}

#[test]
fn redacts_token_userinfo_and_late_sensitive_keys() {
    check(
        "clone https://ghx0123456789abcdefgh@github.com/o/r.git",
        "clone https://[REDACTED]@github.com/o/r.git",
    );
    check("ssh://git@github.com/o/r", "ssh://git@github.com/o/r");
    check("app:password=hunter2 ok", "app:password=[REDACTED] ok");
    check("db:user:token=abc next", "db:user:token=[REDACTED] next");
    check("time=12:34:56", "time=12:34:56");
}
