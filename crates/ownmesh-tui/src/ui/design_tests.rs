//! Layout contracts: boundary and wide sizes, centering, compact dialogs.

use super::render_tests::{agent_down, populated, render, rows, scenes, screen};
use crate::i18n::{t, Lang, Msg};
use crate::model::{LocalSnapshot, SettingsBaseline};
use crate::sanitize::SafeText;
use crate::state::{
    AppState, Fault, FaultKind, Overlay, ReqId, SetupOutcome, StartOptions, View, WizardState,
};
use crate::theme::{ColorMode, Theme, UiEnv};
use ownmesh_policy::AccessPreset;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};

const SIZES: [(u16, u16); 9] = [
    (80, 24),
    (107, 30),
    (108, 30),
    (120, 40),
    (144, 40),
    (145, 40),
    (146, 40),
    (160, 44),
    (200, 50),
];

#[test]
fn every_scene_fits_at_boundary_and_wide_sizes() {
    for lang in Lang::ALL {
        for state in scenes(lang, UiEnv::default()) {
            for (width, height) in SIZES {
                rows(&render(&state, width, height));
            }
        }
    }
}

#[test]
fn no_glyph_is_drawn_in_its_own_background_color() {
    for color in ColorMode::ALL {
        let env = UiEnv {
            color,
            ..UiEnv::default()
        };
        for lang in [Lang::EnUs, Lang::JaJp] {
            for state in scenes(lang, env) {
                for (width, height) in [(80, 24), (120, 40)] {
                    let buf = render(&state, width, height);
                    for (index, cell) in buf.content().iter().enumerate() {
                        let (mut fg, mut bg) = (cell.fg, cell.bg);
                        if cell.modifier.contains(Modifier::REVERSED) {
                            (fg, bg) = (bg, fg);
                        }
                        assert!(
                            cell.symbol().trim().is_empty() || fg != bg || fg == Color::Reset,
                            "{color:?} {lang:?} {:?} {:?}: cell {index} {:?} is invisible",
                            state.view,
                            state.overlay,
                            cell.symbol()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn wide_terminals_center_a_144_column_content_column() {
    let state = populated(Lang::EnUs, UiEnv::default());
    let buf = render(&state, 200, 50);
    let (left, right) = (28, 172);
    for y in 0..50 {
        for x in (0..left).chain(right..200) {
            assert_eq!(
                buf[(x, y)].symbol(),
                " ",
                "drawn outside the column at {x},{y}"
            );
        }
    }
    let lines = rows(&buf);
    assert!(lines[0].contains("OwnMesh") && lines[0].contains(env!("CARGO_PKG_VERSION")));
    assert!(lines[49].contains(&format!("q {}", t(Lang::EnUs, Msg::HintQuit))));
}

/// Rows the dialog spans, from its top border to its bottom border. The
/// left border column is followed down from the first top-left corner, so
/// frames drawn inside the dialog (inputs) never end the count early.
fn dialog_rows(buf: &Buffer) -> usize {
    let [top_left, _, bottom_left, _] = Theme::new(UiEnv::default()).glyphs.corners;
    let area = buf.area;
    let corner = (0..area.height)
        .flat_map(|y| (0..area.width).map(move |x| (x, y)))
        .find(|pos| buf[*pos].symbol() == top_left);
    let Some((x, top)) = corner else {
        return 0;
    };
    (top..area.height)
        .find(|y| buf[(x, *y)].symbol() == bottom_left)
        .map_or(0, |bottom| usize::from(bottom - top + 1))
}

#[test]
fn setup_results_are_compact_cards_sized_to_their_content() {
    let detail = "ipc disconnected: failed to connect to unix socket \
                  /Users/me/Library/Application Support/ownmesh/run/daemon.sock: \
                  No such file or directory (os error 2)";
    for lang in Lang::ALL {
        let mut state = agent_down(lang, UiEnv::default(), detail);
        for (outcome, shows_detail) in [
            (SetupOutcome::AgentUnavailable(SafeText::new(detail)), true),
            (SetupOutcome::Cancelled, false),
        ] {
            state.overlay = Some(Overlay::Wizard(WizardState::finished(lang, outcome)));
            let buf = render(&state, 120, 40);
            let height = dialog_rows(&buf);
            assert!((6..=16).contains(&height), "{lang:?}: {height} rows");
            if shows_detail {
                let text = screen(&buf);
                assert!(text.contains("os error 2"), "{lang:?}: detail kept\n{text}");
            }
        }
    }
}

#[test]
fn transfer_detail_draws_a_progress_meter() {
    let mut state = populated(Lang::EnUs, UiEnv::default());
    state.view = View::Transfers;
    let text = screen(&render(&state, 120, 40));
    let meter = Theme::new(UiEnv::default()).glyphs.fill;
    assert!(text.contains("20%  1.0 MiB / 5.0 MiB"), "{text}");
    assert!(text.contains(&meter.repeat(4)), "{text}");
}

/// The PTY smoke test's fixture: empty config, so onboarding opens the
/// wizard over the Overview while the Agent is unreachable.
#[test]
fn first_run_overview_keeps_the_pending_label_beside_the_wizard() {
    let mut state = AppState::new(StartOptions {
        lang: Some(Lang::EnUs),
        ..StartOptions::default()
    });
    state.local.begin(ReqId(1));
    let empty = LocalSnapshot {
        server_url: None,
        account_present: false,
        device_id: None,
        service_installed: false,
        settings: Ok(SettingsBaseline {
            lang: Lang::EnUs,
            preset: AccessPreset::Recommended,
            custom_rules: 0,
            delegate_remote_mcp: false,
        }),
    };
    state.local.resolve(ReqId(1), Ok(empty));
    state.agent.begin(ReqId(2));
    let fault = Fault::new(
        FaultKind::AgentOffline,
        "connect: No such file or directory",
    );
    state.agent.resolve(ReqId(2), Err(fault));
    state.overlay = Some(Overlay::Wizard(WizardState::new(
        Lang::EnUs,
        AccessPreset::Recommended,
        None,
    )));
    let text = screen(&render(&state, 120, 40));
    assert!(
        text.contains(t(Lang::EnUs, Msg::SumPending)),
        "the PTY smoke test waits for this label\n{text}"
    );
}
