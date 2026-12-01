//! `TestBackend` rendering across sizes, locales, and display modes.

use super::draw;
use crate::i18n::{t, Lang, Msg};
use crate::model::{
    ApprovalRow, ApprovalStatus, CheckLevel, CheckRow, CustodyFinding, CustodyPrompt, DaemonInfo,
    DeviceMeta, DeviceRow, DoctorVerdict, LocalSnapshot, SessionRow, SettingsBaseline, TransferRow,
    WorkspaceMeta, WorkspaceRow,
};
use crate::sanitize::SafeText;
use crate::state::wizard::{ConfigWrite, Identity};
use crate::state::{
    AppState, ConfirmDecision, CustodyState, Decision, Fault, FaultKind, Overlay, PaletteState,
    Pane, ReqId, SetupOutcome, SetupRequest, StartOptions, ToastTone, View, WizardState,
    WizardStep,
};
use crate::theme::{ColorMode, Glyphs, UiEnv};
use crate::width::display_width;
use ownmesh_policy::AccessPreset;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;
use ratatui::Terminal;

pub(super) const SIZES: [(u16, u16); 2] = [(80, 24), (120, 40)];

pub(super) fn render(state: &AppState, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test backend");
    terminal.draw(|frame| draw(frame, state)).expect("draw");
    terminal.backend().buffer().clone()
}

/// Rows as text, skipping the cells hidden behind wide graphemes. Panics if
/// any grapheme would extend past the right edge.
pub(super) fn rows(buf: &Buffer) -> Vec<String> {
    let area = buf.area;
    (0..area.height)
        .map(|y| {
            let mut row = String::new();
            let mut x = 0;
            while x < area.width {
                let symbol = buf[(x, y)].symbol();
                let width = u16::try_from(display_width(symbol).max(1)).unwrap();
                assert!(
                    x + width <= area.width,
                    "row {y} overflows at column {x}: {symbol:?}"
                );
                row.push_str(symbol);
                x += width;
            }
            row
        })
        .collect()
}

pub(super) fn screen(buf: &Buffer) -> String {
    rows(buf).join("\n")
}

/// First `n` characters of a message: wrapping never splits this prefix
/// across lines for the short probes used below.
fn probe(lang: Lang, msg: Msg, n: usize) -> String {
    t(lang, msg).chars().take(n).collect()
}

fn safe(text: &str) -> SafeText {
    SafeText::new(text)
}

pub(super) fn approval(id: &str, status: ApprovalStatus, reason: &str) -> ApprovalRow {
    ApprovalRow {
        id: safe(id),
        exact_id: Some(id.to_owned()),
        capability: safe("filesystem.write"),
        status,
        state: safe("pending"),
        reason: safe(reason),
        created_at: Some(1_786_665_600),
        decided_at: None,
        expires_at: Some(1_786_669_200),
        requester: safe("client:chatgpt-connector"),
        rule: Some(safe("rule_default_ask")),
    }
}

pub(super) fn local(lang: Lang) -> LocalSnapshot {
    LocalSnapshot {
        server_url: Some("https://mesh.example.test".into()),
        account_present: true,
        device_id: Some(safe("dev_0123456789abcdef0123456789")),
        service_installed: true,
        settings: Ok(SettingsBaseline {
            lang,
            preset: AccessPreset::Developer,
            custom_rules: 3,
            delegate_remote_mcp: true,
        }),
    }
}

/// A connected state with every list loaded.
pub(super) fn populated(lang: Lang, env: UiEnv) -> AppState {
    let mut state = AppState::new(StartOptions {
        lang: Some(lang),
        env,
        open_wizard: false,
    });
    state.local.begin(ReqId(1));
    state.local.resolve(ReqId(1), Ok(local(lang)));
    state.agent.begin(ReqId(2));
    let info = DaemonInfo {
        version: safe("2.0.0"),
        pid: 4242,
        state: safe("running"),
        endpoint: safe("/run/user/1000/ownmesh/daemon.sock"),
        uptime_secs: 7_384,
    };
    state.agent.resolve(ReqId(2), Ok(info));
    let long_reason =
        "Write to ~/projects/ownmesh/crates/ownmesh-tui/src/main.rs requested by an MCP client";
    let approvals = vec![
        approval("apr_01", ApprovalStatus::Pending, long_reason),
        approval("apr_02", ApprovalStatus::Approved, "read"),
        approval("apr_03", ApprovalStatus::Denied, "exec"),
    ];
    state.approvals.slot.begin(ReqId(3));
    state.approvals.resolve(ReqId(3), Ok((approvals, ())));
    let session = SessionRow {
        id: safe("ses_7f3a"),
        kind: safe("pty"),
        state: safe("running"),
        title: safe("cargo test -p ownmesh-tui"),
        size: Some((120, 40)),
        cwd: Some(safe("/home/user/projects/ownmesh")),
        workspace: Some(safe("ws_default")),
        host_pid: Some(31_337),
    };
    state.sessions.slot.begin(ReqId(4));
    state.sessions.resolve(ReqId(4), Ok((vec![session], ())));
    let workspace = WorkspaceRow {
        id: safe("ws_default"),
        label: Some(safe("プロジェクト")),
        root: safe("/home/user/projects"),
        generation: Some(3),
    };
    let meta = WorkspaceMeta {
        enforced: Some(true),
    };
    state.workspaces.slot.begin(ReqId(5));
    state
        .workspaces
        .resolve(ReqId(5), Ok((vec![workspace], meta)));
    let transfer = TransferRow {
        plan_id: safe("tp_91c2"),
        source: safe("ws_default"),
        destination: safe("ws_backup"),
        size_bytes: Some(5_242_880),
        sha256: Some(safe(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )),
        state: Some(safe("receiving")),
        received: 1_048_576,
    };
    state.transfers.slot.begin(ReqId(6));
    state.transfers.resolve(ReqId(6), Ok((vec![transfer], ())));
    let device = DeviceRow {
        id: safe("dev_0123456789abcdef0123456789"),
        name: Some(safe("Ноутбук 仕事用")),
        enrollment: Some(safe("active")),
        connection: Some(safe("online")),
        version: Some(safe("2.0.0")),
        last_seen: Some(safe("2026-08-14T00:00:00Z")),
    };
    state.devices.slot.begin(ReqId(7));
    let device_meta = DeviceMeta {
        truncated: true,
        token_not_saved: true,
    };
    state
        .devices
        .resolve(ReqId(7), Ok((vec![device], device_meta)));
    let checks = vec![
        CheckRow {
            id: safe("binary.version"),
            level: CheckLevel::Pass,
            message: safe("ownmesh 2.0.0"),
            detail: None,
        },
        CheckRow {
            id: safe("config.permissions"),
            level: CheckLevel::Fail,
            message: safe("config.toml is group-writable"),
            detail: Some(safe("chmod 600 ~/.config/ownmesh/config.toml")),
        },
    ];
    state.diagnostics.slot.begin(ReqId(8));
    state
        .diagnostics
        .resolve(ReqId(8), Ok((checks, DoctorVerdict::Errors)));
    state
}

fn request() -> SetupRequest {
    SetupRequest {
        control_plane_url: "https://mesh.example.test".into(),
        lang: Lang::EnUs,
        preset: AccessPreset::Recommended,
        config: ConfigWrite::Keep,
        identity: Identity::Keep,
        install_agent: true,
    }
}

pub(super) fn overlays(lang: Lang) -> Vec<Overlay> {
    let mut wizard = WizardState::new(
        lang,
        AccessPreset::Custom,
        Some("https://mesh.example.test"),
    );
    let mut list = vec![
        Overlay::Help,
        Overlay::Connector,
        Overlay::Palette(PaletteState::default()),
        Overlay::Palette(PaletteState {
            query: "zzzz".into(),
            cursor: 0,
        }),
        Overlay::Confirm(ConfirmDecision {
            decision: Decision::Approve,
            exact_id: "apr_01".into(),
            capability: safe("filesystem.write"),
        }),
        Overlay::Custody(CustodyState {
            findings: vec![CustodyFinding {
                layout: safe("state"),
                path: safe("/home/user/a/very/long/path/that/keeps/going/and/going/ownmesh"),
                mode: 0o775,
                uid: 1000,
                owned_replaceable: true,
                remediation: safe(
                    "chmod g-w,o-w /home/user/a/very/long/path  # 0775 -> 0755; not recursive",
                ),
            }],
            prompt: CustodyPrompt::OwnedOnly,
            error: Some(safe("listed directories still block Agent start")),
            then: request(),
            repairing: None,
        }),
    ];
    for step in [
        WizardStep::Welcome,
        WizardStep::Server,
        WizardStep::Language,
        WizardStep::Preset,
        WizardStep::Confirm,
        WizardStep::Preparing,
    ] {
        wizard.step = step;
        list.push(Overlay::Wizard(wizard.clone()));
    }
    for outcome in [
        SetupOutcome::Complete,
        SetupOutcome::AgentUnavailable(safe("ownmesh service start: launchctl bootstrap failed")),
        SetupOutcome::Failed(safe("ownmesh login failed")),
        SetupOutcome::Cancelled,
    ] {
        list.push(Overlay::Wizard(WizardState::finished(lang, outcome)));
    }
    list
}

/// Agent down after a successful local read, as `reducer::data` leaves it.
pub(super) fn agent_down(lang: Lang, env: UiEnv, detail: &str) -> AppState {
    let mut state = AppState::new(StartOptions {
        lang: Some(lang),
        env,
        open_wizard: false,
    });
    state.local.begin(ReqId(1));
    state.local.resolve(ReqId(1), Ok(local(lang)));
    state.agent.begin(ReqId(2));
    let fault = Fault::new(FaultKind::AgentOffline, detail);
    state.agent.resolve(ReqId(2), Err(fault.clone()));
    state.approvals.slot.fail_now(fault.clone());
    state.sessions.slot.fail_now(fault.clone());
    state.workspaces.slot.fail_now(fault.clone());
    state.transfers.slot.fail_now(fault);
    state
}

/// Every view, overlay, and a toast, connected and disconnected.
pub(super) fn scenes(lang: Lang, env: UiEnv) -> Vec<AppState> {
    let mut out = Vec::new();
    for base in [populated(lang, env), agent_down(lang, env, "socket gone")] {
        for view in View::ALL {
            let mut state = base.clone();
            state.view = view;
            out.push(state);
        }
        for overlay in overlays(lang) {
            let mut state = base.clone();
            state.overlay = Some(overlay);
            out.push(state);
        }
        let mut state = base.clone();
        state.notify(Msg::ApprovalsTimedOut, ToastTone::Error, Some(safe("x")));
        out.push(state);
    }
    out
}

fn envs() -> [UiEnv; 3] {
    [
        UiEnv::default(),
        UiEnv {
            ascii: true,
            ..UiEnv::default()
        },
        UiEnv {
            color: ColorMode::NoColor,
            ..UiEnv::default()
        },
    ]
}

#[test]
fn every_view_and_overlay_fits_in_every_locale_size_and_mode() {
    for lang in Lang::ALL {
        for env in envs() {
            for (width, height) in SIZES {
                let mut state = populated(lang, env);
                for view in View::ALL {
                    state.view = view;
                    rows(&render(&state, width, height));
                }
                state.view = View::Approvals;
                state.approvals.focus = Pane::Detail;
                rows(&render(&state, width, height));
                for overlay in overlays(lang) {
                    state.overlay = Some(overlay);
                    rows(&render(&state, width, height));
                }
            }
        }
    }
}

#[test]
fn layout_is_two_panes_at_120_and_one_pane_with_drill_down_at_80() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Approvals;
    let wide = screen(&render(&state, 120, 40));
    assert!(
        wide.contains("Approvals") && wide.contains("Requested by"),
        "{wide}"
    );
    let narrow = screen(&render(&state, 80, 24));
    assert!(
        narrow.contains("apr_01") && !narrow.contains("Requested by"),
        "{narrow}"
    );
    state.approvals.focus = Pane::Detail;
    let detail = screen(&render(&state, 80, 24));
    assert!(detail.contains("Requested by"), "{detail}");
}

#[test]
fn chrome_has_header_tabs_and_hints_on_three_lines() {
    for lang in Lang::ALL {
        let state = populated(lang, UiEnv::default());
        let lines = rows(&render(&state, 80, 24));
        assert!(
            lines[0].contains("OwnMesh") && lines[0].contains(env!("CARGO_PKG_VERSION")),
            "{}",
            lines[0]
        );
        let pending = t(lang, Msg::HeaderPending).replace("{n}", "1");
        assert!(lines[0].contains(&pending), "{lang:?}: {}", lines[0]);
        assert!(
            lines[1].contains(t(lang, Msg::NavOverview)),
            "{lang:?}: {}",
            lines[1]
        );
        let quit = format!("q {}", t(lang, Msg::HintQuit));
        assert!(lines[23].contains(&quit), "{lang:?}: {}", lines[23]);
    }
}

/// Every symbol the Unicode glyph set can draw, plus the ones catalog copy
/// carries (`…`, `·`, arrows), which ASCII mode folds.
fn unicode_symbols() -> Vec<char> {
    let mut chars: Vec<char> = Glyphs::unicode_symbols()
        .into_iter()
        .flat_map(str::chars)
        .chain([
            '…', '·', '→', '↑', '↓', '×', '—', '╭', '╮', '╰', '╯', '█', '░',
        ])
        .filter(|c| !c.is_ascii())
        .collect();
    chars.sort_unstable();
    chars.dedup();
    chars
}

/// Whole symbol blocks, so a literal glyph written outside `Glyphs` is
/// caught too: arrows, box drawing through dingbats, and braille.
fn is_symbol(ch: char) -> bool {
    matches!(ch, '\u{2190}'..='\u{21ff}' | '\u{2500}'..='\u{27bf}' | '\u{2800}'..='\u{28ff}')
}

#[test]
fn ascii_mode_draws_no_box_or_unicode_glyphs() {
    let env = UiEnv {
        ascii: true,
        ..UiEnv::default()
    };
    let banned = unicode_symbols();
    for lang in Lang::ALL {
        for state in scenes(lang, env) {
            for (width, height) in SIZES {
                let text = screen(&render(&state, width, height));
                let drawn = text
                    .chars()
                    .find(|ch| banned.contains(ch) || is_symbol(*ch));
                assert!(
                    drawn.is_none(),
                    "{lang:?} {:?} {:?} {width}x{height} drew {drawn:?}\n{text}",
                    state.view,
                    state.overlay
                );
            }
        }
    }
}

#[test]
fn no_color_mode_sets_no_foreground_or_background() {
    let env = UiEnv {
        color: ColorMode::NoColor,
        ..UiEnv::default()
    };
    for lang in Lang::ALL {
        for state in scenes(lang, env) {
            for (width, height) in [(80, 24), (120, 40), (200, 50)] {
                let buf = render(&state, width, height);
                for cell in buf.content() {
                    assert_eq!(
                        (cell.fg, cell.bg),
                        (Color::Reset, Color::Reset),
                        "{lang:?} {:?} {:?} {width}x{height}",
                        state.view,
                        state.overlay
                    );
                }
            }
        }
    }
}

#[test]
fn disconnected_agent_never_renders_as_empty_or_zero() {
    for lang in Lang::ALL {
        let mut state = AppState::new(StartOptions {
            lang: Some(lang),
            ..StartOptions::default()
        });
        state.agent.begin(ReqId(1));
        state.agent.resolve(
            ReqId(1),
            Err(Fault::new(FaultKind::AgentOffline, "connect refused")),
        );
        state
            .approvals
            .slot
            .fail_now(Fault::bare(FaultKind::AgentOffline));
        state.view = View::Approvals;
        let text = screen(&render(&state, 120, 40));
        assert!(
            text.contains("ownmeshd"),
            "{lang:?}: offline reason missing\n{text}"
        );
        assert!(
            !text.contains(&probe(lang, Msg::ApprovalsEmpty, 8)),
            "{lang:?}: fake empty list"
        );
        let pending_word = t(lang, Msg::HeaderPending).replace("{n}", "");
        assert!(
            !rows(&render(&state, 120, 40))[0].contains(pending_word.trim()),
            "{lang:?}"
        );
        state.view = View::Overview;
        let overview = screen(&render(&state, 120, 40));
        assert!(
            overview.contains(t(lang, Msg::Unknown)),
            "{lang:?}: counts must say unknown"
        );
    }
}

#[test]
fn failed_wizard_never_shows_the_success_message() {
    for lang in Lang::ALL {
        for outcome in [
            SetupOutcome::Failed(safe("x")),
            SetupOutcome::Cancelled,
            SetupOutcome::AgentUnavailable(safe(
                "ownmesh service start: launchctl bootstrap failed",
            )),
        ] {
            let mut state = AppState::new(StartOptions {
                lang: Some(lang),
                ..StartOptions::default()
            });
            state.overlay = Some(Overlay::Wizard(WizardState::finished(
                lang,
                outcome.clone(),
            )));
            let text = screen(&render(&state, 120, 40));
            assert!(
                !text.contains(t(lang, Msg::WizardSaveOk)),
                "{lang:?} {outcome:?}\n{text}"
            );
        }
        let mut state = populated(lang, UiEnv::default());
        state.overlay = Some(Overlay::Wizard(WizardState::finished(
            lang,
            SetupOutcome::Complete,
        )));
        let text = screen(&render(&state, 120, 40));
        assert!(
            text.contains(t(lang, Msg::WizardSaveOk)),
            "{lang:?}\n{text}"
        );
    }
}

#[test]
fn activity_and_passkeys_explain_why_there_is_no_list() {
    for lang in Lang::ALL {
        let mut state = populated(lang, UiEnv::default());
        state.view = View::Activity;
        assert!(screen(&render(&state, 120, 40)).contains(&probe(lang, Msg::ActivityNoSource, 6)));
        state.view = View::Passkeys;
        assert!(screen(&render(&state, 120, 40)).contains(&probe(lang, Msg::PasskeysUse, 6)));
    }
}

#[test]
fn too_small_terminal_says_so_instead_of_overflowing() {
    let state = populated(Lang::RuRu, UiEnv::default());
    let text = screen(&render(&state, 60, 20));
    assert!(text.contains("80×24"), "{text}");
}

#[test]
fn long_lists_keep_the_selection_visible() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    let many: Vec<ApprovalRow> = (0..60)
        .map(|i| approval(&format!("apr_{i:02}"), ApprovalStatus::Pending, "r"))
        .collect();
    state.approvals.slot.begin(ReqId(50));
    state.approvals.resolve(ReqId(50), Ok((many, ())));
    state.view = View::Approvals;
    state.approvals.move_cursor(55);
    let text = screen(&render(&state, 80, 24));
    assert!(text.contains("apr_55"), "{text}");
}

#[test]
fn a_failed_agent_hides_its_old_endpoint_and_never_confirms_setup() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    let live = screen(&render(&state, 120, 40));
    assert!(live.contains(t(Lang::EnUs, Msg::FieldUptime)), "{live}");
    state.agent.begin(ReqId(90));
    let fault = Fault::new(FaultKind::AgentOffline, "socket gone");
    state.agent.resolve(ReqId(90), Err(fault));
    state.agent.begin(ReqId(91));
    let text = screen(&render(&state, 120, 40));
    // Only the live runtime card draws the Agent's uptime.
    assert!(!text.contains(t(Lang::EnUs, Msg::FieldUptime)), "{text}");
    assert!(
        !text.contains("daemon.sock"),
        "a dead Agent's endpoint must not show\n{text}"
    );
    assert!(text.contains("socket gone"), "{text}");
    state.overlay = Some(Overlay::Wizard(WizardState::finished(
        Lang::EnUs,
        SetupOutcome::Complete,
    )));
    let text = screen(&render(&state, 120, 40));
    assert!(!text.contains(t(Lang::EnUs, Msg::WizardSaveOk)), "{text}");
}
