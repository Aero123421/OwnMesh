//! Layout and rendering contracts for the row model.

use super::*;
use crate::theme::UiEnv;

#[test]
fn fields_align_and_wrap_under_their_value() {
    let theme = Theme::new(UiEnv::default());
    let rows = layout(
        &theme,
        &[
            Block::Field("ID".into(), Line::raw("apr_01")),
            Block::Field(
                "Requested by".into(),
                Line::raw("client one two three four five"),
            ),
        ],
        40,
    );
    let text: Vec<String> = rows.iter().map(|r| r.line.to_string()).collect();
    assert_eq!(text[0], "ID            apr_01");
    assert_eq!(text[1], "Requested by  client one two three four");
    assert_eq!(text[2], "              five");
}

#[test]
fn meter_fills_proportionally_and_survives_zero_totals() {
    let theme = Theme::new(UiEnv::default());
    let half = meter(&theme, 5, 10, None, 10).to_string();
    assert_eq!(half, "━━━━━─────");
    let empty = meter(&theme, 5, 0, Some("?"), 10).to_string();
    assert!(empty.ends_with("  ?") && !empty.contains('━'), "{empty}");
}

#[test]
fn window_keeps_the_cursor_visible() {
    assert_eq!(window(60, 55, 10), 46..56);
    assert_eq!(window(3, 0, 10), 0..3);
    assert_eq!(window(60, 59, 10), 50..60);
}

#[test]
fn bars_of_every_kind_share_the_gutter_column() {
    let theme = Theme::new(UiEnv::default());
    let rows = layout(
        &theme,
        &[
            Block::Headline(Tone::Ok, "Ready".into()),
            Block::Choice {
                line: Line::raw("Repair"),
                selected: true,
                hint: None,
            },
        ],
        20,
    );
    let area = Rect::new(0, 0, 24, 2);
    let mut buf = Buffer::empty(area);
    render_rows(&mut buf, area, 2, &rows, &theme);
    for y in 0..2 {
        assert_eq!(buf[(0, y)].symbol(), theme.glyphs.bar, "row {y}");
        assert_eq!(buf[(1, y)].symbol(), " ", "row {y}");
    }
    assert_eq!(buf[(2, 0)].symbol(), "R");
    assert_eq!(buf[(2, 1)].symbol(), "R");
}

#[test]
fn sections_and_splits_keep_their_right_edge() {
    let theme = Theme::new(UiEnv::default());
    let rows = layout(
        &theme,
        &[
            Block::Section("Status".into(), Some(Line::raw("2 open"))),
            Block::Split(Line::raw("a very long left side here"), Line::raw("ok")),
        ],
        20,
    );
    let area = Rect::new(0, 0, 24, 2);
    let mut buf = Buffer::empty(area);
    render_rows(&mut buf, area, 2, &rows, &theme);
    let row = |y| (0..24).map(|x| buf[(x, y)].symbol()).collect::<String>();
    assert!(
        row(0).starts_with("  Status ─") && row(0).ends_with("2 open  "),
        "{}",
        row(0)
    );
    assert!(
        row(1).ends_with("…  ok  ") && !row(1).contains("here"),
        "{}",
        row(1)
    );
}

#[test]
fn line_styles_survive_splitting_into_spans() {
    let theme = Theme::new(UiEnv::default());
    let rows = layout(
        &theme,
        &[
            Block::Split(
                Line::styled("cap", theme.title),
                Line::styled("id", theme.muted),
            ),
            Block::Field("Label".into(), Line::raw("value")),
        ],
        30,
    );
    let input = layout(
        &theme,
        &[Block::Input(
            Line::raw("q"),
            Some(Line::styled("1 / 9", theme.muted)),
        )],
        30,
    );
    let counter = input[1].line.spans.iter().find(|s| s.content == "1 / 9");
    assert_eq!(
        counter.map(|s| s.style),
        Some(theme.well.patch(theme.muted))
    );
    assert_eq!(rows[0].line.spans[0].style, theme.title);
    assert_eq!(
        rows[0].hint.as_ref().map(|h| h.spans[0].style),
        Some(theme.muted)
    );
    assert_eq!(rows[1].line.spans[0].style, theme.muted);
}

#[test]
fn inputs_are_framed_and_fit_their_width() {
    let theme = Theme::new(UiEnv::default());
    let rows = layout(
        &theme,
        &[Block::Input(
            Line::raw("https://mesh.example.test/a/very/long/path"),
            Some(Line::raw("3 / 9")),
        )],
        24,
    );
    let text: Vec<String> = rows.iter().map(|r| r.line.to_string()).collect();
    assert_eq!(text.len(), 3);
    assert!(
        text[0].starts_with('╭') && text[2].ends_with('╯'),
        "{text:?}"
    );
    assert!(text.iter().all(|row| display_width(row) == 24), "{text:?}");
    assert!(
        text[1].contains("3 / 9") && text[1].ends_with('│'),
        "{text:?}"
    );
}

#[test]
fn narrow_inputs_keep_exact_frame_width_for_all_meta_sizes() {
    let theme = Theme::new(UiEnv::default());
    for width in 2..=15 {
        let rows = layout(
            &theme,
            &[Block::Input(Line::raw("hello"), Some(Line::raw("18 / 18")))],
            width,
        );
        let text: Vec<String> = rows.iter().map(|r| r.line.to_string()).collect();
        assert_eq!(text.len(), 3, "width={width}");
        for row in &text {
            assert_eq!(display_width(row), width, "width={width}: {text:?}");
        }
        assert!(
            text[1].starts_with('│') && text[1].ends_with('│'),
            "width={width}: {text:?}"
        );
    }
}

#[test]
fn fit_appends_ellipsis_when_trailing_spans_are_cut() {
    let line = Line::from(vec![Span::raw("12345"), Span::raw("67890")]);
    let cut = fit(line, 5, "…");
    assert_eq!(cut.to_string(), "1234…");
}
