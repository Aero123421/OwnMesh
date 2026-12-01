//! Contracts for live context, cues, palette grouping, and list chrome.

use super::overview::action_copy;
use super::render_tests::{approval, populated, render, rows, screen};
use crate::i18n::{t, Lang, Msg};
use crate::model::ApprovalStatus;
use crate::palette;
use crate::state::{AppState, Fault, FaultKind, Overlay, PaletteState, ReqId, View};
use crate::theme::{Theme, UiEnv};
use crate::width::display_width;
use ratatui::buffer::Buffer;

/// Text of columns `xs` in rows `ys`, skipping cells behind wide graphemes.
fn region(buf: &Buffer, xs: std::ops::Range<u16>, ys: std::ops::Range<u16>) -> String {
    let row = |y: u16| {
        let mut text = String::new();
        let mut x = xs.start;
        while x < xs.end {
            let symbol = buf[(x, y)].symbol();
            text.push_str(symbol);
            x += u16::try_from(display_width(symbol).max(1)).unwrap_or(1);
        }
        text
    };
    ys.map(row).collect::<Vec<_>>().join("\n")
}

/// The right-hand pane of a 120-column screen.
fn right_pane(buf: &Buffer) -> String {
    region(buf, 50..120, 0..buf.area.height)
}

fn kill_agent(state: &mut AppState, kind: FaultKind, detail: &str) {
    state.agent.begin(ReqId(90));
    state
        .agent
        .resolve(ReqId(90), Err(Fault::new(kind, detail)));
}

#[test]
fn overview_previews_the_waiting_request_only_while_the_agent_answers() {
    for lang in Lang::ALL {
        let mut state = populated(lang, UiEnv::default());
        let side = right_pane(&render(&state, 120, 40));
        assert!(
            side.contains(t(lang, Msg::DashWaiting))
                && side.contains("client:chatgpt-connector")
                && side.contains(t(lang, Msg::AgentLive)),
            "{lang:?}\n{side}"
        );
        // The approvals snapshot is still Ready, but the Agent is gone.
        kill_agent(&mut state, FaultKind::AgentOffline, "socket gone");
        let side = right_pane(&render(&state, 120, 40));
        assert!(
            !side.contains(t(lang, Msg::DashWaiting))
                && !side.contains(t(lang, Msg::FieldVersion))
                && side.contains("socket gone"),
            "{lang:?}\n{side}"
        );
    }
}

#[test]
fn the_enter_cue_appears_only_while_review_approvals_is_selected() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    let enter = state.theme.glyphs.enter;
    let cue_row = |state: &AppState| {
        right_pane(&render(state, 120, 40))
            .lines()
            .find(|row| row.contains(t(Lang::EnUs, Msg::DashWaiting)))
            .map(str::to_owned)
            .expect("waiting section")
    };
    let selected = cue_row(&state);
    assert!(
        selected.contains(" 2 ") && selected.contains(enter),
        "{selected}"
    );
    state.dashboard.cursor = 1;
    let elsewhere = cue_row(&state);
    assert!(
        elsewhere.contains(" 2 ") && !elsewhere.contains(enter),
        "{elsewhere}"
    );
}

#[test]
fn approve_and_deny_pills_show_only_for_actionable_requests() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Approvals;
    let detail = |state: &AppState| region(&render(state, 120, 40), 50..120, 3..12);
    let approve = t(Lang::EnUs, Msg::HintApprove);
    assert!(detail(&state).contains(approve), "{}", detail(&state));
    state.approvals.move_cursor(1);
    assert!(
        !detail(&state).contains(approve),
        "decided requests offer no action"
    );
    state.approvals.move_cursor(-1);
    // Connected Agent, stale approvals snapshot -> no actions in detail or footer.
    state
        .approvals
        .slot
        .fail_now(Fault::new(FaultKind::Other, "timeout"));
    let stale_screen = screen(&render(&state, 120, 40));
    assert!(
        !detail(&state).contains(approve) && !stale_screen.contains(approve),
        "stale requests offer no action in detail or footer"
    );
    // Offline Agent with fresh approvals snapshot -> no actions in detail or footer.
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Approvals;
    kill_agent(&mut state, FaultKind::AgentOffline, "socket gone");
    let offline_screen = screen(&render(&state, 120, 40));
    assert!(
        !detail(&state).contains(approve) && !offline_screen.contains(approve),
        "offline agent offers no approval action in detail or footer"
    );
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Approvals;
    let mut unsafe_id = approval("apr_09", ApprovalStatus::Pending, "r");
    unsafe_id.exact_id = None;
    state.approvals.slot.begin(ReqId(60));
    state
        .approvals
        .resolve(ReqId(60), Ok((vec![unsafe_id], ())));
    assert!(
        !detail(&state).contains(approve),
        "an unusable id offers no action"
    );
}

#[test]
fn unsaved_settings_preset_never_overrides_header_or_overview() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    // Saved preset is Developer; unsaved Settings choice is Full Access.
    state.settings.preset = Some(ownmesh_policy::AccessPreset::FullAccess);
    let text = screen(&render(&state, 120, 40));
    assert!(
        text.contains(t(Lang::EnUs, Msg::PresetDeveloper))
            && !text.contains(t(Lang::EnUs, Msg::PresetFullAccess)),
        "unsaved preset leaked onto header/overview\n{text}"
    );
}

#[test]
fn wizard_done_shows_close_hint_and_backdrop_clears_highlights() {
    use crate::state::{SetupOutcome, WizardState};
    use crate::theme::ColorMode;
    use ratatui::style::Modifier;

    let mut state = populated(
        Lang::EnUs,
        UiEnv {
            color: ColorMode::NoColor,
            ..UiEnv::default()
        },
    );
    state.overlay = Some(Overlay::Wizard(WizardState::finished(
        Lang::EnUs,
        SetupOutcome::Complete,
    )));
    let buf = render(&state, 120, 40);
    let text = screen(&buf);
    assert!(
        text.contains(t(Lang::EnUs, Msg::HintClose))
            && !text.contains(t(Lang::EnUs, Msg::HintNext)),
        "{text}"
    );
    // Top row is behind the modal backdrop: must not stay reversed/bold.
    for x in 0..120 {
        let m = buf[(x, 0)].modifier;
        assert!(
            !m.contains(Modifier::REVERSED) && !m.contains(Modifier::BOLD),
            "backdrop left highlight at col {x}: {m:?}"
        );
    }
}

#[test]
fn long_palette_query_keeps_cursor_visible() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.overlay = Some(Overlay::Palette(PaletteState {
        query: "a".repeat(60) + "XYZ",
        cursor: 0,
    }));
    let buf = render(&state, 120, 40);
    let cursor_bg = Theme::new(UiEnv::default()).cursor.bg;
    let has_cursor = buf
        .content()
        .iter()
        .any(|cell| cell.bg == cursor_bg.unwrap());
    assert!(has_cursor, "palette cursor dropped on long query");
    assert!(screen(&buf).contains("XYZ"), "typed tail hidden");
}

#[test]
fn one_pane_settings_shows_save_error_once() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Settings;
    state.settings.error = Some(crate::sanitize::SafeText::new("disk full"));
    let text = screen(&render(&state, 80, 34));
    let count = text.matches(t(Lang::EnUs, Msg::SettingsNotSaved)).count();
    assert_eq!(count, 1, "save error should appear once\n{text}");
}

#[test]
fn recovery_names_only_an_action_the_overview_offers() {
    for (kind, next) in [
        (FaultKind::AgentOffline, Msg::ActRepairAgent),
        (FaultKind::AgentRefused, Msg::ActDiagnostics),
    ] {
        let mut state = populated(Lang::EnUs, UiEnv::default());
        kill_agent(&mut state, kind, "x");
        let side = right_pane(&render(&state, 120, 40));
        let row = side
            .lines()
            .find(|row| row.contains(t(Lang::EnUs, Msg::DashNextStep)))
            .unwrap_or_default();
        assert!(row.contains(t(Lang::EnUs, next)), "{kind:?}: {row}");
        let offered = state.overview_actions();
        assert!(
            offered.iter().any(|action| action_copy(*action).0 == next),
            "{kind:?}: {next:?} is not on the Overview"
        );
    }
}

#[test]
fn palette_groups_commands_and_counts_matches() {
    let total = palette::all().len();
    let mut state = populated(Lang::JaJp, UiEnv::default());
    state.overlay = Some(Overlay::Palette(PaletteState::default()));
    let text = screen(&render(&state, 120, 40));
    for msg in [Msg::PaletteNav, Msg::PaletteActions, Msg::PaletteSearch] {
        assert!(text.contains(t(Lang::JaJp, msg)), "{msg:?}\n{text}");
    }
    assert!(text.contains(&format!("{total} / {total}")), "{text}");
    assert!(!text.contains(t(Lang::JaJp, Msg::CmdGoto)), "{text}");
    state.overlay = Some(Overlay::Palette(PaletteState {
        query: "devi".into(),
        cursor: 0,
    }));
    let text = screen(&render(&state, 120, 40));
    assert!(text.contains(&format!("1 / {total}")), "{text}");
    assert!(!text.contains(t(Lang::JaJp, Msg::PaletteActions)), "{text}");
}

#[test]
fn quick_secondary_tabs_need_room_but_the_active_one_always_shows() {
    let lang = Lang::EnUs;
    let mut state = populated(lang, UiEnv::default());
    let tabs = |state: &AppState, width, height| rows(&render(state, width, height))[1].clone();
    let settings = format!("9 {}", t(lang, Msg::NavSettings));
    assert!(tabs(&state, 120, 40).contains(&settings));
    assert!(!tabs(&state, 80, 24).contains(t(lang, Msg::NavSettings)));
    for view in [View::Passkeys, View::Activity, View::Settings] {
        state.view = view;
        let strip = tabs(&state, 80, 24);
        assert!(strip.contains(t(lang, view.title())), "{view:?}: {strip}");
    }
}

#[test]
fn long_lists_draw_a_scrollbar_and_short_ones_do_not() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Approvals;
    let thumb = Theme::new(UiEnv::default()).glyphs.thumb;
    assert!(!screen(&render(&state, 80, 24)).contains(thumb));
    let many = (0..60)
        .map(|i| approval(&format!("apr_{i:02}"), ApprovalStatus::Pending, "r"))
        .collect();
    state.approvals.slot.begin(ReqId(50));
    state.approvals.resolve(ReqId(50), Ok((many, ())));
    assert!(screen(&render(&state, 80, 24)).contains(thumb));
}
