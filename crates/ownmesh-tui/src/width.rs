//! Display-width helpers that agree with what ratatui actually renders.
//!
//! Widths are measured per grapheme cluster with ratatui's own segmentation
//! and [`CellWidth`] rules, so CJK, combining marks, halfwidth sound marks and
//! multi-codepoint emoji are counted exactly as the buffer will place them.
//! Clusters ratatui drops (control-bearing or zero-width) are dropped here too.

use ratatui::buffer::CellWidth;
use ratatui::style::Style;
use ratatui::text::{Line, Span};

/// Visit each rendered grapheme with its cell width until `visit` says stop.
fn for_each_cell(text: &str, mut visit: impl FnMut(&str, usize) -> bool) {
    let span = Span::raw(text);
    for grapheme in span.styled_graphemes(Style::default()) {
        let width = usize::from(grapheme.symbol.cell_width());
        if width == 0 {
            continue;
        }
        if !visit(grapheme.symbol, width) {
            break;
        }
    }
}

/// Terminal columns occupied by `text`.
#[must_use]
pub fn display_width(text: &str) -> usize {
    let mut total = 0usize;
    for_each_cell(text, |_, width| {
        total += width;
        true
    });
    total
}

/// Terminal columns occupied by a styled line, measured like [`display_width`].
#[must_use]
pub fn line_width(line: &Line<'_>) -> usize {
    line.spans
        .iter()
        .map(|span| display_width(&span.content))
        .sum()
}

/// Cut `text` to at most `max_cols` columns, ending with `ellipsis` when cut.
///
/// A wide grapheme that would straddle the limit is dropped rather than split,
/// and the ellipsis is itself dropped when even it does not fit.
#[must_use]
pub fn truncate(text: &str, max_cols: usize, ellipsis: &str) -> String {
    if display_width(text) <= max_cols {
        return rendered(text);
    }
    let ellipsis_cols = display_width(ellipsis);
    if ellipsis_cols > max_cols {
        return String::new();
    }
    let budget = max_cols - ellipsis_cols;
    let mut out = String::new();
    let mut used = 0usize;
    for_each_cell(text, |symbol, width| {
        if used + width > budget {
            return false;
        }
        out.push_str(symbol);
        used += width;
        true
    });
    out.push_str(ellipsis);
    out
}

/// Keep the trailing columns of `text` up to `max_cols`, prefixing `ellipsis`
/// when cut so the active typing end stays visible.
#[must_use]
pub fn truncate_tail(text: &str, max_cols: usize, ellipsis: &str) -> String {
    if display_width(text) <= max_cols {
        return rendered(text);
    }
    let ellipsis_cols = display_width(ellipsis);
    if ellipsis_cols > max_cols {
        return String::new();
    }
    let budget = max_cols - ellipsis_cols;
    let mut cells = Vec::new();
    for_each_cell(text, |symbol, width| {
        cells.push((symbol.to_owned(), width));
        true
    });
    let mut used = 0usize;
    let mut keep = Vec::new();
    for (symbol, width) in cells.into_iter().rev() {
        if used + width > budget {
            break;
        }
        used += width;
        keep.push(symbol);
    }
    keep.reverse();
    let mut out = String::from(ellipsis);
    for symbol in keep {
        out.push_str(&symbol);
    }
    out
}

/// Truncate or right-pad with spaces to exactly `cols` columns.
#[must_use]
pub fn pad_to_width(text: &str, cols: usize, ellipsis: &str) -> String {
    let mut out = truncate(text, cols, ellipsis);
    let width = display_width(&out);
    out.extend(std::iter::repeat_n(' ', cols.saturating_sub(width)));
    out
}

/// The graphemes ratatui would place in cells, concatenated.
fn rendered(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for_each_cell(text, |symbol, _| {
        out.push_str(symbol);
        true
    });
    out
}

/// One placed grapheme: text, columns, style.
type Cell = (String, usize, Style);

fn is_space(cells: &[Cell]) -> bool {
    cells.iter().all(|(symbol, _, _)| symbol.trim().is_empty())
}

/// CJK closing punctuation never starts a wrapped row.
fn closes(symbol: &str) -> bool {
    matches!(
        symbol,
        "、" | "。"
            | "，"
            | "．"
            | "）"
            | "」"
            | "』"
            | "】"
            | "〉"
            | "》"
            | "！"
            | "？"
            | "："
            | "；"
            | "ー"
            | "…"
    )
}

/// Split a line into unbreakable tokens: a run of narrow non-space graphemes
/// (a Latin word) stays whole, every wide (CJK) grapheme stands alone with
/// any closing punctuation after it, and each space is its own token.
fn tokens(line: &Line<'_>) -> Vec<Vec<Cell>> {
    let mut out: Vec<Vec<Cell>> = Vec::new();
    let mut in_word = false;
    for grapheme in line.styled_graphemes(Style::default()) {
        let width = usize::from(grapheme.symbol.cell_width());
        if width == 0 {
            continue;
        }
        let space = grapheme.symbol.trim().is_empty();
        let narrow = width == 1 && !space;
        let cell = (grapheme.symbol.to_owned(), width, grapheme.style);
        match out.last_mut() {
            Some(last)
                if !space
                    && !is_space(last)
                    && (closes(grapheme.symbol) || (in_word && narrow)) =>
            {
                last.push(cell);
            }
            _ => out.push(vec![cell]),
        }
        in_word = narrow;
    }
    out
}

/// Word-wrap `line` into rows of at most `width` columns.
///
/// Latin words move whole to the next row (they are cut only when longer
/// than a row), CJK text breaks between any two characters, spaces at a
/// break are dropped, and continuation rows start with `hang` spaces.
#[must_use]
pub fn wrap(line: &Line<'_>, width: usize, hang: usize) -> Vec<Line<'static>> {
    let width = width.max(1);
    let hang = hang.min(width / 2);
    let room = width - hang;
    let mut rows: Vec<Vec<Cell>> = vec![Vec::new()];
    let (mut used, mut base) = (0, 0);
    let break_row = |rows: &mut Vec<Vec<Cell>>, used: &mut usize| {
        if let Some(row) = rows.last_mut() {
            while row.last().is_some_and(|(s, _, _)| s.trim().is_empty()) {
                row.pop();
            }
        }
        rows.push(vec![(" ".repeat(hang), hang, Style::default())]);
        *used = hang;
    };
    for token in tokens(line) {
        let token_width: usize = token.iter().map(|(_, w, _)| w).sum();
        if is_space(&token) && ((used == base && rows.len() > 1) || used + token_width > width) {
            continue;
        }
        if used + token_width > width && token_width <= room && used > base {
            break_row(&mut rows, &mut used);
            base = hang;
        }
        for cell in token {
            if cell.1 > room {
                continue;
            }
            if used + cell.1 > width {
                break_row(&mut rows, &mut used);
                base = hang;
            }
            used += cell.1;
            if let Some(row) = rows.last_mut() {
                row.push(cell);
            }
        }
    }
    rows.into_iter().map(join).collect()
}

/// Merge adjacent cells that share a style into spans.
fn join(row: Vec<Cell>) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    for (symbol, _, style) in row {
        match spans.last_mut() {
            Some(last) if last.style == style => last.content.to_mut().push_str(&symbol),
            _ => spans.push(Span::styled(symbol, style)),
        }
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_cjk_widths() {
        assert_eq!(display_width("Dashboard"), 9);
        assert_eq!(display_width("ダッシュボード"), 14);
        assert_eq!(display_width("仪表盘"), 6);
        assert_eq!(display_width("Панель"), 6);
    }

    #[test]
    fn combining_marks_and_emoji_clusters_count_once() {
        assert_eq!(display_width("e\u{301}"), 1);
        assert_eq!(display_width("👨\u{200D}👩\u{200D}👧"), 2);
        assert_eq!(display_width("🇯🇵"), 2);
        assert_eq!(display_width("👍🏽"), 2);
        // ratatui renders halfwidth (han)dakuten as their own cell.
        assert_eq!(display_width("ｶﾞ"), 2);
    }

    #[test]
    fn controls_and_zero_width_clusters_take_no_columns() {
        assert_eq!(display_width("a\u{200B}b"), 2);
        assert_eq!(display_width("tab\there"), 7);
        assert_eq!(display_width(""), 0);
    }

    #[test]
    fn truncation_never_splits_wide_graphemes() {
        let cut = truncate("ダッシュボード画面", 8, "…");
        assert!(display_width(&cut) <= 8, "{cut}");
        assert!(cut.ends_with('…'));
        let emoji = truncate("ab👨\u{200D}👩\u{200D}👧cd", 3, "…");
        assert_eq!(emoji, "ab…");
        assert_eq!(truncate("abc", 0, "…"), "");
        assert_eq!(truncate("abcdef", 2, "..."), "");
        assert_eq!(truncate("abc", 3, "…"), "abc");
    }

    #[test]
    fn pad_hits_exact_width_for_every_script() {
        for (text, cols) in [
            ("あ", 4),
            ("e\u{301}x", 5),
            ("🇯🇵🇯🇵🇯🇵", 5),
            ("Устройства", 6),
        ] {
            let padded = pad_to_width(text, cols, "…");
            assert_eq!(display_width(&padded), cols, "{padded:?}");
        }
    }

    fn texts(rows: &[Line<'_>]) -> Vec<String> {
        rows.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn wrap_keeps_latin_words_and_breaks_cjk_anywhere() {
        let latin = wrap(&Line::raw("hello world foo"), 11, 0);
        assert_eq!(texts(&latin), ["hello world", "foo"]);
        assert_eq!(
            texts(&wrap(&Line::raw("あいうえお"), 4, 0)),
            ["あい", "うえ", "お"]
        );
        let mixed = wrap(
            &Line::raw("ローカルのAgent（ownmeshd）に接続できない"),
            12,
            0,
        );
        assert!(
            texts(&mixed).iter().any(|row| row.contains("ownmeshd")),
            "{mixed:?}"
        );
        assert_eq!(
            texts(&wrap(&Line::raw("abcdefghij"), 4, 0)),
            ["abcd", "efgh", "ij"]
        );
    }

    #[test]
    fn wrap_never_starts_a_row_with_closing_punctuation() {
        let rows = texts(&wrap(&Line::raw("あいう。えお"), 6, 0));
        assert!(rows.iter().all(|row| !row.starts_with('。')), "{rows:?}");
    }

    #[test]
    fn wrap_hangs_continuations_and_keeps_styles() {
        use ratatui::style::Color;
        let line = Line::from(vec![
            Span::styled("aaa ", Style::default().fg(Color::Red)),
            Span::raw("bbb ccc"),
        ]);
        let rows = wrap(&line, 7, 2);
        assert_eq!(texts(&rows), ["aaa bbb", "  ccc"]);
        assert_eq!(rows[0].spans[0].style.fg, Some(Color::Red));
    }

    #[test]
    fn wrapped_rows_never_exceed_the_width() {
        let samples = [
            "Write to ~/projects/ownmesh/crates/ownmesh-tui/src/main.rs requested by an MCP client",
            "アカウントとPC登録は完了しましたが、Agentを開始できません。権限を確認後「Agentを修復」を実行してください。",
            "Ожидают одобрения 👨\u{200D}👩\u{200D}👧 Агент не отвечает",
            "",
        ];
        for text in samples {
            for width in 1..40 {
                for row in wrap(&Line::raw(text), width, 2) {
                    assert!(row.width() <= width, "{width}: {row:?}");
                }
            }
        }
    }

    #[test]
    fn huge_inputs_do_not_panic_or_overflow() {
        let long = "界".repeat(10_000);
        assert!(display_width(&truncate(&long, 79, "…")) <= 79);
        assert_eq!(display_width(&pad_to_width(&long, 1, "…")), 1);
    }
}
