//! Terminal-injection tests: hostile remote text goes through the real
//! boundary parsers, then every rendered cell is scanned.

use super::render_tests::{overlays, populated, render, screen, SIZES};
use crate::i18n::Lang;
use crate::sanitize::{is_invisible, SafeText};
use crate::state::{Fault, FaultKind, Overlay, Pane, ReqId, View, WizardState, WizardStep};
use crate::theme::UiEnv;
use crate::worker::parse;
use ownmesh_policy::AccessPreset;
use ratatui::buffer::Buffer;
use serde_json::{json, Value};

/// Every attack in one string, including payloads placed after a base
/// character so they would land inside a grapheme cluster.
const HOSTILE: &str = concat!(
    "ok\u{1b}]52;c;ZWNobyBwd25lZA==\u{07}",
    "\u{1b}]8;;https://evil.example/\u{1b}\\link\u{1b}]8;;\u{1b}\\",
    "\u{1b}[31mred\u{1b}[0m\u{9b}2J\u{9d}0;PWNTITLE\u{9c}",
    "\u{202e}gnp.exe\u{2066}iso\u{2069}",
    "a\u{200d}b\u{200b}c\u{feff}d\u{e0041}\u{e0042}e\u{fe0f}\u{fe0f}\u{fe0f}",
    "\u{1b}P1;1|DCSPAYLOAD\u{1b}\\\u{1b}_APCPAYLOAD\u{1b}\\",
    "\r\nend\u{7}\u{7f}\u{0}"
);

const LEAKS: [&str; 8] = [
    "52;",
    "ZWNobyBwd25lZA",
    "evil.example",
    "]8;",
    "PWNTITLE",
    "DCSPAYLOAD",
    "APCPAYLOAD",
    "[31m",
];

fn assert_clean(buf: &Buffer, context: &str) {
    for (index, cell) in buf.content().iter().enumerate() {
        for ch in cell.symbol().chars() {
            assert!(
                !ch.is_control() && !is_invisible(ch),
                "{context}: cell {index} carries {ch:?} in {:?}",
                cell.symbol()
            );
        }
        let selectors = cell
            .symbol()
            .chars()
            .filter(|c| matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}'))
            .count();
        assert!(
            selectors <= 1,
            "{context}: selector run in {:?}",
            cell.symbol()
        );
    }
    let text = screen(buf);
    for leak in LEAKS {
        assert!(!text.contains(leak), "{context}: leaked {leak:?}\n{text}");
    }
}

fn hostile_rows() -> Value {
    json!({ "id": HOSTILE, "state": "pending", "capability": HOSTILE, "reason": HOSTILE,
            "requester_principal": HOSTILE, "matched_rule_id": HOSTILE, "kind": HOSTILE,
            "title": HOSTILE, "cwd": HOSTILE, "workspace_id": HOSTILE, "label": HOSTILE,
            "root": HOSTILE, "plan_id": HOSTILE, "source_workspace_id": HOSTILE,
            "destination_workspace_id": HOSTILE, "sha256": HOSTILE, "name": HOSTILE,
            "enrollment_status": HOSTILE, "connection_status": HOSTILE,
            "agent_version": HOSTILE, "last_seen_at": HOSTILE })
}

/// A connected state whose every remote field came through `worker::parse`.
fn poisoned(lang: Lang) -> crate::state::AppState {
    let mut state = populated(lang, UiEnv::default());
    let row = hostile_rows();
    let approvals = parse::approvals(&json!({ "approvals": [row.clone(), row.clone()] })).unwrap();
    assert!(
        approvals.iter().all(|a| a.exact_id.is_none()),
        "hostile ids are display-only"
    );
    state.approvals.slot.begin(ReqId(100));
    state.approvals.resolve(ReqId(100), Ok((approvals, ())));
    let sessions = parse::sessions(&json!({ "sessions": [row.clone()] })).unwrap();
    state.sessions.slot.begin(ReqId(101));
    state.sessions.resolve(ReqId(101), Ok((sessions, ())));
    let workspaces = parse::workspaces(&json!({ "workspaces": [row.clone()] })).unwrap();
    state.workspaces.slot.begin(ReqId(102));
    state.workspaces.resolve(ReqId(102), Ok(workspaces));
    let transfers = parse::transfers(&json!({ "transfers": [row.clone()] })).unwrap();
    state.transfers.slot.begin(ReqId(103));
    state.transfers.resolve(ReqId(103), Ok((transfers, ())));
    let devices = parse::devices(&json!({ "devices": [row] })).unwrap();
    state.devices.slot.begin(ReqId(104));
    state.devices.resolve(ReqId(104), Ok(devices));
    let report = json!({ "schema_version": 1, "version": HOSTILE, "outcome": "error", "ok": false,
        "checks": [{ "id": HOSTILE, "status": "fail", "message": HOSTILE, "detail": HOSTILE }] });
    let doctor = parse::doctor(report.to_string().as_bytes()).unwrap();
    state.diagnostics.slot.begin(ReqId(105));
    state.diagnostics.resolve(ReqId(105), Ok(doctor));
    if let Some(local) = state.local.data_mut() {
        local.device_id = Some(SafeText::new(HOSTILE));
    }
    state
}

#[test]
fn hostile_remote_text_never_reaches_a_cell() {
    for lang in Lang::ALL {
        let mut state = poisoned(lang);
        for (width, height) in SIZES {
            for view in View::ALL {
                state.view = view;
                for focus in [Pane::Master, Pane::Detail] {
                    state.approvals.focus = focus;
                    state.sessions.focus = focus;
                    state.workspaces.focus = focus;
                    state.transfers.focus = focus;
                    state.devices.focus = focus;
                    state.diagnostics.focus = focus;
                    let context = format!("{lang:?} {view:?} {focus:?} {width}x{height}");
                    assert_clean(&render(&state, width, height), &context);
                }
            }
        }
    }
}

#[test]
fn hostile_error_details_and_overlays_are_sanitized() {
    let mut state = poisoned(Lang::EnUs);
    for kind in [
        FaultKind::AgentOffline,
        FaultKind::AgentRefused,
        FaultKind::Other,
    ] {
        state.approvals.slot.fail_now(Fault::new(kind, HOSTILE));
        state.agent.begin(ReqId(200));
        state
            .agent
            .resolve(ReqId(200), Err(Fault::new(kind, HOSTILE)));
        for view in [View::Approvals, View::Overview] {
            state.view = view;
            assert_clean(&render(&state, 120, 40), &format!("{kind:?} {view:?}"));
        }
    }
    for overlay in overlays(Lang::EnUs) {
        state.overlay = Some(overlay);
        assert_clean(&render(&state, 120, 40), "overlay");
    }
}

#[test]
fn typed_or_pasted_input_is_sanitized_before_display() {
    let mut state = poisoned(Lang::JaJp);
    let mut wizard = WizardState::new(Lang::JaJp, AccessPreset::Recommended, None);
    wizard.step = WizardStep::Server;
    wizard.push_url_text(HOSTILE);
    state.overlay = Some(Overlay::Wizard(wizard));
    assert_clean(&render(&state, 80, 24), "wizard url");
    let query = crate::state::PaletteState {
        query: HOSTILE.into(),
        cursor: 0,
    };
    state.overlay = Some(Overlay::Palette(query));
    assert_clean(&render(&state, 80, 24), "palette query");
}

#[test]
fn printable_parts_of_hostile_text_still_show() {
    let mut state = poisoned(Lang::EnUs);
    state.view = View::Sessions;
    state.sessions.focus = Pane::Detail;
    let text = screen(&render(&state, 120, 40));
    assert!(text.contains("gnp.exe"), "{text}");
}
