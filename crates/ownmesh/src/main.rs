//! `OwnMesh` CLI entrypoint.

#![forbid(unsafe_code)]
#![allow(
    clippy::assigning_clones,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::doc_markdown,
    clippy::format_push_string,
    clippy::implicit_clone,
    clippy::items_after_statements,
    clippy::manual_let_else,
    clippy::map_unwrap_or,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::needless_pass_by_value,
    clippy::single_char_pattern,
    clippy::similar_names,
    clippy::single_match_else,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::uninlined_format_args,
    clippy::unnecessary_wraps,
    clippy::unnested_or_patterns,
    clippy::unused_async,
    clippy::unwrap_or_default,
    clippy::useless_format
)]

mod auth;
mod cli;
mod cli_policy;
mod cli_v2;
mod commands;
mod output;

use clap::Parser;
use cli::Cli;
use std::process::ExitCode as StdExitCode;

fn main() -> StdExitCode {
    init_tracing();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = commands::report_parse_error(&err);
            return StdExitCode::from(u8::try_from(code).unwrap_or(u8::MAX));
        }
    };
    match commands::dispatch(&cli) {
        Ok(()) => StdExitCode::SUCCESS,
        Err(code) => {
            // Guarantees the `--json` failure contract even for error paths
            // that returned an exit code without emitting their own envelope.
            commands::emit_fallback_envelope(&cli, code);
            let code = u8::try_from(code.code()).unwrap_or(u8::MAX);
            StdExitCode::from(code)
        }
    }
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};
    use ownmesh_domain::ExitCode;

    #[test]
    fn help_renders() {
        let mut cmd = Cli::command();
        let help = cmd.render_long_help().to_string().to_ascii_lowercase();
        for needle in [
            "login",
            "device",
            "session",
            "doctor",
            "transfer",
            "status",
            "policy",
            "grants",
            "privileged",
            "completion",
            "approval",
            "lockdown",
            "unlock",
            "tokens",
            "sandbox",
            "notify",
            "passkey",
            "transfers",
            "audit",
            "tui",
        ] {
            assert!(
                help.contains(needle),
                "missing {needle} in help/registration"
            );
        }
        let approval_help = cmd
            .find_subcommand_mut("approval")
            .expect("approval")
            .render_long_help()
            .to_string()
            .to_ascii_lowercase();
        assert!(approval_help.contains("approve"));
        assert!(approval_help.contains("deny"));
    }

    #[test]
    fn all_top_level_commands_parse() {
        let samples = [
            vec!["ownmesh", "status"],
            vec!["ownmesh", "login"],
            vec!["ownmesh", "login", "--device"],
            vec!["ownmesh", "logout"],
            vec!["ownmesh", "doctor"],
            vec!["ownmesh", "doctor", "--check-network"],
            vec![
                "ownmesh",
                "doctor",
                "--repair-journal",
                "--i-understand-replay-risk",
            ],
            vec!["ownmesh", "lockdown"],
            vec!["ownmesh", "unlock"],
            vec![
                "ownmesh",
                "tokens",
                "revoke",
                "--principal",
                "user:1000:exe:/usr/bin/ownmesh",
            ],
            vec!["ownmesh", "setup"],
            vec![
                "ownmesh",
                "setup",
                "--control-plane-url",
                "https://example.test",
                "--policy-preset",
                "recommended",
                "--force",
                "--non-interactive",
            ],
            vec!["ownmesh", "config", "validate"],
            vec!["ownmesh", "config", "get", "lang"],
            vec!["ownmesh", "config", "set", "lang", "ja-JP"],
            vec!["ownmesh", "config", "edit"],
            vec!["ownmesh", "instance", "list"],
            vec!["ownmesh", "instance", "add", "home", "https://example.test"],
            vec!["ownmesh", "instance", "use", "home"],
            vec!["ownmesh", "instance", "remove", "home"],
            vec!["ownmesh", "device", "enroll"],
            vec!["ownmesh", "device", "list"],
            vec!["ownmesh", "device", "show", "dev_x"],
            vec!["ownmesh", "device", "rename", "dev_x", "laptop"],
            vec!["ownmesh", "device", "labels", "dev_x", "a=b"],
            vec!["ownmesh", "device", "rotate-key"],
            vec!["ownmesh", "device", "revoke", "dev_x"],
            vec!["ownmesh", "workspace", "list"],
            vec!["ownmesh", "workspace", "add", "/tmp/ws"],
            vec!["ownmesh", "workspace", "show", "ws_x"],
            vec!["ownmesh", "workspace", "update", "ws_x"],
            vec!["ownmesh", "workspace", "remove", "ws_x"],
            vec!["ownmesh", "exec", "--", "echo", "hi"],
            vec!["ownmesh", "process", "start", "sleep", "1"],
            vec!["ownmesh", "process", "status", "op_x"],
            vec!["ownmesh", "process", "logs", "op_x"],
            vec!["ownmesh", "process", "stop", "op_x"],
            vec!["ownmesh", "session", "list"],
            vec!["ownmesh", "session", "open"],
            vec!["ownmesh", "session", "show", "sess_x"],
            vec!["ownmesh", "session", "attach", "sess_x", "--read-only"],
            vec!["ownmesh", "session", "claim", "sess_x"],
            vec!["ownmesh", "session", "release", "sess_x"],
            vec!["ownmesh", "session", "give", "sess_x", "--to", "prin_x"],
            vec!["ownmesh", "session", "close", "sess_x"],
            vec!["ownmesh", "session", "terminate", "--all"],
            vec!["ownmesh", "approval", "list"],
            vec!["ownmesh", "approval", "show", "apr_x"],
            vec!["ownmesh", "approval", "approve", "apr_x"],
            vec!["ownmesh", "approval", "approve", "apr_x", "--grant"],
            vec!["ownmesh", "approval", "deny", "apr_x"],
            vec!["ownmesh", "approval", "watch"],
            vec!["ownmesh", "policy", "show"],
            vec!["ownmesh", "policy", "preset", "recommended"],
            vec![
                "ownmesh",
                "policy",
                "rule",
                "add",
                "rule_allow_read",
                "--decision",
                "allow",
                "--capability",
                "filesystem.read",
            ],
            vec!["ownmesh", "policy", "rule", "remove", "rule_allow_read"],
            vec!["ownmesh", "policy", "validate"],
            vec!["ownmesh", "policy", "explain", "exec"],
            vec!["ownmesh", "grants", "list"],
            vec!["ownmesh", "grants", "show", "grant_1"],
            vec!["ownmesh", "grants", "revoke", "grant_1"],
            vec![
                "ownmesh",
                "grants",
                "mint",
                "--tool",
                "fs_write",
                "--ttl-seconds",
                "1800",
            ],
            vec![
                "ownmesh",
                "transfer",
                "plan",
                "a",
                "b",
                "--source-device",
                "dev_source",
                "--destination-device",
                "dev_destination",
                "--source-workspace",
                "ws_source",
                "--destination-workspace",
                "ws_destination",
                "--idempotency-key",
                "plan-1",
            ],
            vec![
                "ownmesh",
                "transfer",
                "send",
                "tr_x",
                "--idempotency-key",
                "send-1",
            ],
            vec!["ownmesh", "transfer", "list", "--limit", "50"],
            vec!["ownmesh", "transfer", "status", "tr_x"],
            vec![
                "ownmesh",
                "transfer",
                "cancel",
                "tr_x",
                "--idempotency-key",
                "cancel-1",
            ],
            vec!["ownmesh", "service", "install"],
            vec!["ownmesh", "service", "install", "--dry-run"],
            vec!["ownmesh", "service", "start"],
            vec!["ownmesh", "service", "stop", "--dry-run"],
            vec!["ownmesh", "service", "restart"],
            vec!["ownmesh", "service", "status"],
            vec!["ownmesh", "service", "uninstall"],
            vec!["ownmesh", "privileged", "install"],
            vec!["ownmesh", "privileged", "status"],
            vec!["ownmesh", "privileged", "uninstall"],
            vec!["ownmesh", "update", "check"],
            vec!["ownmesh", "update", "download"],
            vec!["ownmesh", "update", "apply"],
            vec!["ownmesh", "update", "channel"],
            vec!["ownmesh", "mcp", "serve", "--stdio"],
            vec!["ownmesh", "completion", "bash"],
            vec!["ownmesh", "sandbox", "doctor"],
            vec![
                "ownmesh",
                "sandbox",
                "doctor",
                "--test-workspace",
                "ws_default",
                "--strict",
            ],
            vec!["ownmesh", "notify", "add", "desktop"],
            vec![
                "ownmesh",
                "notify",
                "add",
                "webhook",
                "--id",
                "ops",
                "--url",
                "https://hooks.example.test/x",
            ],
            vec!["ownmesh", "notify", "list"],
            vec!["ownmesh", "notify", "test"],
            vec!["ownmesh", "notify", "pause"],
            vec!["ownmesh", "notify", "resume"],
            vec!["ownmesh", "notify", "remove", "ops"],
            vec!["ownmesh", "passkey", "add"],
            vec!["ownmesh", "passkey", "manage"],
            vec!["ownmesh", "cp", "dev_a:a.txt", "dev_b:ws_x/b.txt"],
            vec![
                "ownmesh",
                "cp",
                "dev_a:a.txt",
                "dev_b:b.txt",
                "--on-conflict",
                "rename",
                "--wait",
                "--timeout",
                "5m",
            ],
            vec!["ownmesh", "transfers"],
            vec!["ownmesh", "transfers", "ls"],
            vec!["ownmesh", "transfers", "cancel", "tr_x"],
            vec!["ownmesh", "up", "--domain", "mesh.example.com"],
            vec![
                "ownmesh",
                "up",
                "--domain",
                "mesh.example.com",
                "--name",
                "laptop",
                "--preset",
                "developer",
                "--non-interactive",
            ],
            vec!["ownmesh", "audit", "verify"],
            vec!["ownmesh", "audit", "verify", "--path", "/tmp/logs"],
            vec!["ownmesh", "tui"],
            vec!["ownmesh", "device", "enroll", "--name", "laptop"],
            vec![
                "ownmesh", "grants", "mint", "--tool", "fs_write", "--ttl", "30m",
            ],
            vec!["ownmesh", "exec", "--timeout", "30s", "--", "ls"],
            vec![
                "ownmesh",
                "approval",
                "approve",
                "apr_x",
                "--grant",
                "--grant-ttl",
                "15m",
            ],
            vec!["ownmesh", "policy", "preset", "workspace_only"],
            vec!["ownmesh", "policy", "preset", "full-access"],
            vec!["ownmesh", "update", "channel", "beta"],
        ];

        for args in samples {
            Cli::try_parse_from(&args).unwrap_or_else(|err| {
                panic!("failed to parse {args:?}: {err}");
            });
        }
    }

    #[test]
    fn strict_value_enums_reject_unknown_values_at_parse_time() {
        for args in [
            vec!["ownmesh", "policy", "preset", "bogus"],
            vec!["ownmesh", "setup", "--policy-preset", "custom"],
            vec!["ownmesh", "update", "channel", "canary"],
            vec!["ownmesh", "up", "--preset", "everything"],
            vec![
                "ownmesh",
                "policy",
                "rule",
                "add",
                "rule_x",
                "--decision",
                "maybe",
                "--capability",
                "filesystem.read",
            ],
            vec!["ownmesh", "grants", "mint", "--tool", "t", "--ttl", "5h"],
            vec!["ownmesh", "exec", "--timeout", "2h", "--", "ls"],
            vec![
                "ownmesh",
                "exec",
                "--timeout",
                "1s",
                "--timeout-ms",
                "5",
                "--",
                "ls",
            ],
            vec!["ownmesh", "cp", "a:x", "b:y", "--on-conflict", "clobber"],
            // No bearer passkey API exists; management is browser-only.
            vec!["ownmesh", "passkey", "list"],
            vec!["ownmesh", "passkey", "revoke", "cred_1"],
        ] {
            let err = Cli::try_parse_from(&args).expect_err(&format!("{args:?} must fail"));
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
        let cli = Cli::try_parse_from(["ownmesh", "policy", "preset", "workspace-only"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(cli::Commands::Policy(cli::PolicyCmd::Preset {
                name: cli::PolicyPresetArg::WorkspaceOnly,
                ..
            }))
        ));
    }

    #[test]
    fn token_revoke_help_requires_server_assigned_principal() {
        let mut cmd = Cli::command();
        let tokens = cmd.find_subcommand_mut("tokens").expect("tokens");
        let revoke = tokens.find_subcommand_mut("revoke").expect("revoke");
        let help = revoke.render_long_help().to_string().to_ascii_lowercase();
        assert!(help.contains("--principal"), "{help}");
        assert!(help.contains("server-assigned"), "{help}");
        assert!(!help.contains("--client"), "{help}");
        assert!(!help.contains("e.g. chatgpt"), "{help}");
    }

    #[test]
    fn token_revoke_rejects_noncanonical_alias_before_ipc() {
        let cli = Cli {
            json: false,
            lang: None,
            command: Some(cli::Commands::Tokens(cli::TokensCmd::Revoke {
                principal: " ChatGPT ".into(),
                idempotency_key: Some("revoke-test".into()),
            })),
        };
        assert_eq!(commands::dispatch(&cli), Err(ExitCode::UsageConfig));
    }

    #[test]
    fn approval_approve_registered_in_help() {
        let mut cmd = Cli::command();
        let approval = cmd
            .find_subcommand_mut("approval")
            .expect("approval command");
        let help = approval.render_help().to_string();
        assert!(help.contains("approve"));
        assert!(help.contains("deny"));
    }

    #[test]
    fn forward_http_deps_link() {
        // Ensure forward-declared auth/HTTP crates remain linked for om-04+.
        let _ = reqwest::Client::builder();
        let _ = url::Url::parse("https://example.test/").expect("url");
        let _ = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"x");
        let _ = uuid::Uuid::new_v4();
        let _ = webbrowser::Browser::Default;
        let _ = std::any::type_name::<oauth2::ClientId>();
        let _ = std::any::type_name::<sha2::Sha256>();
    }
}
