//! `ownmesh up`: one-command onboarding.
//!
//! 1. Preflight: directory custody checks (same as `setup`).
//! 2. Live OS sandbox probe, shown as a badge.
//! 3. Control-plane URL from `--domain` (any custom domain; `https://` is
//!    implied, plain `http://` only for loopback) through the shared strict
//!    validator. No hosting provider is assumed.
//! 4. Atomic, transactional `config.toml` + `policy.toml` write.
//! 5. Notifications stay off unless `--notify-desktop` opts in.
//! 6. Hand-off to `login` and `device enroll` (skipped with `--non-interactive`).

use crate::cli::{Cli, PolicyPresetArg, UpArgs};
use crate::commands::fail::code_for;
use crate::commands::sandbox_cmd::sandbox_badge;
use crate::commands::setup::{apply_setup, ApplySetupError, SetupRequest};
use crate::commands::setup_chain::{emit_with_steps, Step};
use crate::output::{finish, Card, CliError, Style};
use ownmesh_config::{load_config, save_config, validate_control_plane_base_url, OwnMeshPaths};
use ownmesh_domain::ExitCode;
use ownmesh_exec::sandbox::probe_host_sandbox;
use serde_json::{json, Value};
use std::io::{self, BufRead, IsTerminal, Write};

const MAX_DOMAIN_BYTES: usize = 253 + 64;

pub fn run_up(cli: &Cli, args: &UpArgs) -> Result<(), ExitCode> {
    let interactive = !args.non_interactive
        && !cli.json
        && io::stdin().is_terminal()
        && io::stdout().is_terminal();
    match prepare(cli, args, interactive) {
        Ok((payload, human, steps)) => {
            emit_with_steps(cli, payload, || println!("{human}"), &steps)
        }
        Err(error) => finish(cli, Err(error)),
    }
}

/// `example.com` → `https://example.com`, then strict validation.
fn control_plane_url(domain: &str) -> Result<String, CliError> {
    let domain = domain.trim().trim_end_matches('/');
    if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
        return Err(CliError::usage("control-plane domain is empty or too long"));
    }
    let candidate = if domain.contains("://") {
        domain.to_owned()
    } else {
        format!("https://{domain}")
    };
    validate_control_plane_base_url(&candidate).map_err(|err| {
        CliError::usage(format!("invalid control-plane domain: {err}"))
            .hint("use your control plane's host, e.g. `--domain mesh.example.com`")
    })
}

fn prompt_domain() -> Result<String, CliError> {
    print!("Control-plane domain (e.g. mesh.example.com): ");
    io::stdout()
        .flush()
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    Ok(line)
}

fn prepare(
    cli: &Cli,
    args: &UpArgs,
    interactive: bool,
) -> Result<(Value, String, Vec<Step>), CliError> {
    let paths = OwnMeshPaths::discover()
        .map_err(|err| CliError::usage(format!("config path error: {err}")))?;
    super::doctor::preflight_layout_custody(&paths)
        .map_err(|err| CliError::usage(format!("preflight failed: {err}")))?;
    let sandbox = probe_host_sandbox();
    let domain = match (&args.domain, interactive) {
        (Some(domain), _) => domain.clone(),
        (None, true) => prompt_domain()?,
        (None, false) => {
            return Err(CliError::usage("--domain is required when not interactive"));
        }
    };
    let url = control_plane_url(&domain)?;
    let preset = args.preset.unwrap_or(PolicyPresetArg::Recommended);
    let request = SetupRequest {
        control_plane_url: Some(url.clone()),
        instance_id: Some("default".into()),
        policy_preset: Some(preset.wire_name().to_owned()),
        lang: Some(cli.lang.clone().unwrap_or_else(|| "en-US".into())),
        force: args.force,
    };
    let result =
        apply_setup(&paths, &request, false, &mut io::sink(), &mut io::empty()).map_err(|err| {
            let exit = err.exit_code();
            let error = CliError::new(code_for(exit), err.to_string(), exit);
            // Only an existing configuration is something `--force` fixes.
            if matches!(err, ApplySetupError::Exists(_)) {
                error.hint("pass --force to replace an existing configuration")
            } else {
                error
            }
        })?;
    if args.notify_desktop {
        let mut cfg = load_config(&paths)
            .map_err(|err| CliError::usage(format!("config load error: {err}")))?;
        cfg.notify.enabled = true;
        cfg.notify.desktop = true;
        save_config(&paths, &cfg).map_err(|err| {
            CliError::exit(ExitCode::Internal, format!("config save failed: {err}"))
        })?;
    }
    let (steps, next_steps) = follow_up(interactive, args.name.as_deref());
    let badge = sandbox_badge(&sandbox);
    let payload = json!({
        "config_file": result.config_file,
        "policy_file": result.policy_file,
        "control_plane_url": url,
        "policy_preset": preset.wire_name(),
        "sandbox": sandbox,
        "sandbox_badge": badge,
        "notify_desktop": args.notify_desktop,
        "next_steps": next_steps,
    });
    let style = Style::detect();
    let sandbox_text = if sandbox.can_enforce() {
        style.ok(&badge)
    } else {
        style.warn(&badge)
    };
    let card = Card::new("OwnMesh is configured")
        .field("control plane", &url)
        .field("policy", preset.wire_name())
        .field("config", &result.config_file)
        .field(
            "notifications",
            if args.notify_desktop {
                "desktop on"
            } else {
                "off (enable: ownmesh notify add desktop)"
            },
        )
        .render(style);
    let human = format!(
        "{card}\n  sandbox: {sandbox_text}\nNext: {}",
        next_steps.join(", then ")
    );
    Ok((payload, human, steps))
}

/// Chained `login` / `device enroll` only when a human is at the terminal;
/// `--json` and `--non-interactive` runs list them as next steps (#404 P1).
fn follow_up(interactive: bool, name: Option<&str>) -> (Vec<Step>, &'static [&'static str]) {
    if !interactive {
        return (
            Vec::new(),
            &[
                "ownmesh login",
                "ownmesh device enroll",
                "ownmesh service install",
            ],
        );
    }
    let enroll = Step::new("device_enroll", &["device", "enroll"]);
    // One `--name=` token: a name starting with `-` cannot become a flag.
    let enroll = match name {
        Some(name) => enroll.with_args(&[&format!("--name={name}")]),
        None => enroll,
    };
    (
        vec![Step::new("login", &["login"]), enroll],
        &["ownmesh service install"],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_interactive_runs_never_chain_prompting_steps() {
        let (steps, next) = follow_up(false, Some("laptop"));
        assert!(steps.is_empty());
        assert_eq!(next.len(), 3);
        let (steps, next) = follow_up(true, Some("-rf"));
        assert_eq!(
            steps[1],
            Step::new("device_enroll", &["device", "enroll", "--name=-rf"])
        );
        assert_eq!(next, ["ownmesh service install"]);
    }

    #[test]
    fn bare_custom_domains_become_https_urls() {
        assert_eq!(
            control_plane_url("mesh.example.com").unwrap(),
            "https://mesh.example.com"
        );
        assert_eq!(
            control_plane_url("https://cp.corp.example/").unwrap(),
            "https://cp.corp.example"
        );
        assert!(control_plane_url("http://127.0.0.1:8787").is_ok());
    }

    #[test]
    fn unsafe_domains_fail_closed() {
        for bad in [
            "",
            "http://mesh.example.com",
            "https://user:pw@mesh.example.com",
            "mesh.example.com?x=1",
            "mesh.example.com#f",
            "mesh example.com",
            "javascript:alert(1)",
        ] {
            assert!(control_plane_url(bad).is_err(), "{bad:?}");
        }
    }
}
