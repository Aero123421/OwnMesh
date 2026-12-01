//! Glyph sets and the ASCII fold. Every symbol the UI draws comes from here.

/// Glyph set: Unicode symbols or plain ASCII. All drawn symbols live here.
#[derive(Debug, Clone, Copy)]
pub struct Glyphs {
    /// Accent bar for headlines, selected rows, and inset details.
    pub bar: &'static str,
    /// Hairline rule and the empty part of a progress bar.
    pub rule: &'static str,
    /// Vertical divider between flat panes.
    pub vline: &'static str,
    /// Filled part of a progress bar.
    pub fill: &'static str,
    /// Agent reachable / checking, shown next to `OwnMesh`.
    pub online: &'static str,
    pub offline: &'static str,
    /// Checklist marks: done, needs attention, failed, not yet known.
    pub done: &'static str,
    pub attention: &'static str,
    pub failed: &'static str,
    pub pending: &'static str,
    pub ellipsis: &'static str,
    pub separator: &'static str,
    pub pointer: &'static str,
    pub times: &'static str,
    pub spinner: &'static [&'static str],
    pub still: &'static str,
    pub up_down: &'static str,
    /// Dialog and input frame corners: top-left, top-right, bottom-left,
    /// bottom-right. Edges reuse `rule` and `vline`.
    pub corners: [&'static str; 4],
    /// Scrollbar thumb; the track reuses `vline`.
    pub thumb: &'static str,
    /// "Enter runs this" cue on the selected row.
    pub enter: &'static str,
}

impl Glyphs {
    pub(super) const UNICODE: Self = Self {
        bar: "▎",
        rule: "─",
        vline: "│",
        fill: "━",
        online: "●",
        offline: "○",
        done: "✓",
        attention: "!",
        failed: "✗",
        pending: "○",
        ellipsis: "…",
        separator: " · ",
        pointer: "›",
        times: "×",
        spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
        still: "…",
        up_down: "↑↓",
        corners: ["╭", "╮", "╰", "╯"],
        thumb: "┃",
        enter: "↵",
    };
    pub(super) const ASCII: Self = Self {
        bar: "|",
        rule: "-",
        vline: "|",
        fill: "#",
        online: "*",
        offline: "o",
        done: "+",
        attention: "!",
        failed: "x",
        pending: "-",
        ellipsis: "~",
        separator: " | ",
        pointer: ">",
        times: "x",
        spinner: &["|", "/", "-", "\\"],
        still: "*",
        up_down: "j/k",
        corners: ["+", "+", "+", "+"],
        thumb: "#",
        enter: ">",
    };

    /// Every symbol of the Unicode set. The exhaustive destructuring makes a
    /// new glyph field a compile error here until it is listed.
    #[cfg(test)]
    #[must_use]
    pub fn unicode_symbols() -> Vec<&'static str> {
        let Self {
            bar,
            rule,
            vline,
            fill,
            online,
            offline,
            done,
            attention,
            failed,
            pending,
            ellipsis,
            separator,
            pointer,
            times,
            spinner,
            still,
            up_down,
            corners,
            thumb,
            enter,
        } = Self::UNICODE;
        let mut out = vec![
            bar, rule, vline, fill, online, offline, done, attention, failed, pending, ellipsis,
            separator, pointer, times, still, up_down, thumb, enter,
        ];
        out.extend_from_slice(spinner);
        out.extend_from_slice(&corners);
        out
    }

    /// Every symbol of the ASCII set (same exhaustive destructuring).
    #[cfg(test)]
    #[must_use]
    pub fn ascii_symbols() -> Vec<&'static str> {
        let Self {
            bar,
            rule,
            vline,
            fill,
            online,
            offline,
            done,
            attention,
            failed,
            pending,
            ellipsis,
            separator,
            pointer,
            times,
            spinner,
            still,
            up_down,
            corners,
            thumb,
            enter,
        } = Self::ASCII;
        let mut out = vec![
            bar, rule, vline, fill, online, offline, done, attention, failed, pending, ellipsis,
            separator, pointer, times, still, up_down, thumb, enter,
        ];
        out.extend_from_slice(spinner);
        out.extend_from_slice(&corners);
        out
    }
}

/// ASCII stand-in for a one-column symbol that catalog copy or remote text
/// may carry (`…`, `·`, arrows, box drawing). `None` keeps the character.
#[must_use]
pub fn ascii_fold(ch: char) -> Option<char> {
    Some(match ch {
        '…' | '·' | '•' | '░' | '▒' => '.',
        '—' | '–' | '─' | '━' | '┄' | '╌' => '-',
        '→' | '›' | '»' | '▸' | '▶' | '↵' => '>',
        '←' | '‹' | '«' | '◂' | '◀' => '<',
        '↑' => '^',
        '↓' => 'v',
        '×' | '✗' | '✕' => 'x',
        '✓' | '✔' => '+',
        '●' | '◆' | '★' | '█' | '▓' | '■' => '*',
        '○' | '◇' | '☆' | '□' => 'o',
        '│' | '┃' | '▎' | '▏' | '▌' | '▐' => '|',
        '“' | '”' | '„' => '"',
        '‘' | '’' => '\'',
        c if ('\u{2500}'..='\u{257f}').contains(&c) => '+',
        c if ('\u{2800}'..='\u{28ff}').contains(&c) => '*',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_glyphs_are_ascii_and_every_unicode_glyph_folds() {
        for glyph in Glyphs::ascii_symbols() {
            assert!(glyph.is_ascii(), "{glyph:?} is not ASCII");
        }
        for glyph in Glyphs::unicode_symbols() {
            for ch in glyph.chars().filter(|c| !c.is_ascii()) {
                assert!(ascii_fold(ch).is_some(), "{ch:?} has no ASCII fold");
            }
        }
        assert_eq!(ascii_fold('あ'), None);
    }
}
