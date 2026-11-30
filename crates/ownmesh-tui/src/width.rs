//! Display-width helpers that agree with what ratatui actually renders.
//!
//! Widths are measured per grapheme cluster with ratatui's own segmentation
//! and [`CellWidth`] rules, so CJK, combining marks, halfwidth sound marks and
//! multi-codepoint emoji are counted exactly as the buffer will place them.
//! Clusters ratatui drops (control-bearing or zero-width) are dropped here too.

use ratatui::buffer::CellWidth;
use ratatui::style::Style;
use ratatui::text::Span;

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

    #[test]
    fn huge_inputs_do_not_panic_or_overflow() {
        let long = "界".repeat(10_000);
        assert!(display_width(&truncate(&long, 79, "…")) <= 79);
        assert_eq!(display_width(&pad_to_width(&long, 1, "…")), 1);
    }
}
