# ownmesh-tui

OwnMesh terminal UI (Ratatui + Crossterm) in an Elm-style architecture:
pure state, a pure reducer, and an async runtime. Ships en-US / ja-JP /
zh-Hans / ru-RU.

```bash
ownmesh-tui                 # interactive UI
ownmesh-tui --status        # one-shot daemon status over IPC (alias: --once)
ownmesh-tui --wizard        # open the setup wizard
ownmesh-tui --lang ja-JP    # force language (else OWNMESH_LANG, else config.lang)
ownmesh-tui --check-i18n    # translation completeness (CI)
```

## Architecture

```text
input thread / timers / signals / worker results ──Action──▶ reducer::reduce
                                                              │        │
                                            Effect (I/O) ◀────┘        ▼
                                            worker::*            ui::draw(&AppState)
```

- `state/`: `AppState` split by view, `AsyncSlot<T>` (drops stale responses by
  `latest_req_id`, keeps the last snapshot on error), `SelectableList<T>`,
  and one exclusive `Option<Overlay>`.
- `reducer/`: `reduce(&mut AppState, Action) -> Vec<Effect>`. No I/O, no
  clock, no environment.
- `worker/`: IPC, config/policy files, control-plane HTTP, `ownmesh doctor`,
  and the jobs that borrow the terminal (setup, re-authentication, approvals).
- `runtime.rs`: one `tokio::select!` loop. It draws only when something
  changed and ticks only while a spinner or toast is visible. SIGINT,
  SIGTERM, and SIGHUP restore raw mode and the alternate screen before exit.
- `ui/`, `widgets/`: rendering. Remote text arrives as `SafeText` only.

## Views

`1` Overview · `2` Approvals · `3` Devices · `4` Workspaces · `5` Sessions ·
`6` Transfers. `7`–`0` open the remaining views (Activity, Diagnostics,
Settings, Passkeys), and `Tab` / `Shift+Tab` (or `]` / `[`) cycle through
all of them. When the tab strip has room it also lists Diagnostics and
Settings on the right.

From 110 terminal columns (108-column body), list views show master (42 %)
and detail (58 %) side by side. Between 80 and 109 columns there is one pane:
`Enter` opens the detail, `Esc` goes back. Past 144 columns the content stays
144 columns wide and is centered.

## Keys

| Key | Action |
|-----|--------|
| `q` / `Ctrl+C` | Quit (`Ctrl+C` works in every view and overlay) |
| `Ctrl+K`, `:`, `/` | Command palette |
| `?` / `F1` | Keys |
| `1`–`0`, `Tab` / `Shift+Tab`, `[` `]` | Switch views |
| `↑↓` / `j k`, `Enter` / `l`, `Esc` / `h` | Move, open detail, back |
| `r` | Refresh the current view |
| `a` / `d` | Approve / deny (confirmation, then a browser passkey check) |
| `w` | Setup wizard |
| Settings: `←→` / `Enter`, `s` | Change value, save |

## Honest state

- IPC uses `OWNMESH_CLIENT_CREDENTIAL` or the daemon's
  `management-client.credential`, like the CLI.
- An unreachable Agent shows "unknown", never an empty list or zero pending.
- Devices are fetched only on `r`. A rotated refresh token is saved before
  it is used. If saving fails, the UI says so.
- Diagnostics run `ownmesh doctor --offline --json` on request.
- Activity and Passkeys have no local data source, and say so.
- Settings change only the language and preset. `policy.rules` and
  `delegate_remote_mcp` are kept. Full Access with custom rules is refused.
- The wizard reports success only when setup completed and the Agent answers.

## Display

| Variable | Effect |
|----------|--------|
| `NO_COLOR` (non-empty) | Attributes only, no colors |
| `OWNMESH_COLOR` | `truecolor`, `256`, `16`, `none`, or `high` (high contrast) |
| `OWNMESH_ASCII=1` | ASCII glyphs only; symbols in copy and remote text are folded to ASCII |
| `OWNMESH_REDUCED_MOTION=1` | No spinner animation |

Truecolor and 256-color terminals get painted surfaces (canvas, panels,
cards, framed dialogs, tinted status chips). 16-color, high-contrast, and
`NO_COLOR` modes paint no background and use rules, frames, and bars for
structure instead.

While the UI is open, logs go to `$OWNMESH_RUNTIME_DIR/tui.log` (mode 0600),
never to the terminal.

## Tests

```bash
cargo test -p ownmesh-tui
```

- Reducer transitions, including stale drops, error fallback, and `Esc` cancel.
- `TestBackend` renders at 80×24 and 120×40 in all four locales, plus ASCII
  and `NO_COLOR` over every view and overlay, and boundary and wide sizes up
  to 200×50.
- Injection tests: ANSI, OSC 8/52, C1, bidi, zero-width, and TAG payloads
  never reach a cell.
- PTY smoke tests: `Ctrl+C`, signals, resize, and the non-TTY refusal.
