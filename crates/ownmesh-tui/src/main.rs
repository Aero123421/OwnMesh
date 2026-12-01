//! `OwnMesh` terminal UI: Elm-style state, pure reducer, async runtime.
//!
//! ```text
//! terminal / timers / signals / worker results
//!        │ Action
//!        ▼
//!   reducer::reduce(&mut AppState, Action) -> Vec<Effect>   (pure)
//!        │ Effect                         │ state
//!        ▼                                ▼
//!   worker (IPC, disk, HTTP)        ui::draw(frame, &AppState)
//! ```

#![forbid(unsafe_code)]

mod action;
mod effect;
mod i18n;
mod input;
mod logging;
mod model;
mod palette;
mod reducer;
mod runtime;
mod sanitize;
mod signals;
mod state;
mod terminal;
mod theme;
mod ui;
mod widgets;
mod width;
mod worker;

use clap::Parser;
use crossterm::tty::IsTty;
use ownmesh_config::OwnMeshPaths;
use ownmesh_domain::ExitCode;
use state::{AppState, FaultKind, StartOptions};
use std::process::ExitCode as StdExitCode;

/// `OwnMesh` terminal UI.
#[derive(Debug, Parser)]
#[command(
    name = "ownmesh-tui",
    version,
    about = "OwnMesh TUI: approvals, sessions, setup wizard, and status"
)]
struct Cli {
    /// Fetch status via IPC and print once (no interactive UI).
    #[arg(long, visible_alias = "once")]
    status: bool,

    /// Force language (`en-US`, `ja-JP`, `zh-Hans`, `ru-RU`).
    ///
    /// Resolution order is `--lang`, then `OWNMESH_LANG`, then `config.lang`.
    #[arg(long, env = "OWNMESH_LANG")]
    lang: Option<String>,

    /// Open the setup wizard immediately.
    #[arg(long)]
    wizard: bool,

    /// Run the translation completeness check and exit (CI helper).
    #[arg(long)]
    check_i18n: bool,
}

fn exit(code: ExitCode) -> StdExitCode {
    StdExitCode::from(u8::try_from(code.code()).unwrap_or(u8::MAX))
}

#[tokio::main]
async fn main() -> StdExitCode {
    let cli = Cli::parse();
    if cli.check_i18n {
        logging::init_stderr();
        return exit(check_i18n());
    }
    if cli.status {
        logging::init_stderr();
        return exit(print_status().await);
    }
    exit(interactive(&cli).await)
}

fn check_i18n() -> ExitCode {
    let issues = i18n::completeness_report();
    if issues.is_empty() {
        println!(
            "i18n completeness: OK ({} keys × {} locales)",
            i18n::Msg::ALL.len(),
            i18n::Lang::ALL.len()
        );
        return ExitCode::Success;
    }
    eprintln!("i18n completeness FAILED:");
    for issue in issues {
        eprintln!("  - {issue}");
    }
    ExitCode::UsageConfig
}

/// One-shot status. Daemon-supplied strings are sanitized before printing.
async fn print_status() -> ExitCode {
    let paths = match OwnMeshPaths::discover() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("paths: {error}");
            return ExitCode::UsageConfig;
        }
    };
    match worker::ipc::status(&paths).await {
        Ok(info) => {
            println!(
                "ownmeshd {} state={} pid={} endpoint={}",
                info.version, info.state, info.pid, info.endpoint
            );
            ExitCode::Success
        }
        Err(fault) if fault.kind == FaultKind::AgentRefused => {
            eprintln!("authentication failed: {}", fault.detail);
            ExitCode::Authentication
        }
        Err(fault) => {
            eprintln!("TUI failed to reach daemon: {}", fault.detail);
            ExitCode::DeviceOffline
        }
    }
}

async fn interactive(cli: &Cli) -> ExitCode {
    // Refuse non-interactive runs before touching config/state paths so a
    // piped invocation creates nothing and fails closed (#137).
    if !std::io::stdin().is_tty() || !std::io::stdout().is_tty() {
        eprintln!(
            "ownmesh-tui requires an interactive terminal; stdin/stdout are not TTYs. \
             Use `ownmesh-tui --status` (or `ownmesh status`) for non-interactive output."
        );
        return ExitCode::UsageConfig;
    }
    let paths = match OwnMeshPaths::discover() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("paths: {error}");
            return ExitCode::UsageConfig;
        }
    };
    let _ = paths.ensure_layout();
    logging::init_file(&paths.runtime_dir);
    let state = AppState::new(StartOptions {
        lang: cli.lang.as_deref().map(i18n::Lang::parse),
        env: theme::UiEnv::detect(),
        open_wizard: cli.wizard,
    });
    let sibling = std::env::current_exe()
        .ok()
        .map(|exe| worker::doctor::sibling_cli(&exe));
    runtime::run(state, paths, sibling).await
}
