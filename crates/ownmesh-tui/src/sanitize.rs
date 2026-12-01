//! Untrusted-text boundary.
//!
//! Every string that did not come from this crate's own catalog (daemon IPC
//! replies, control-plane JSON, config files, OS error text, pasted input)
//! becomes a [`SafeText`] before any widget sees it. Sanitizing removes whole
//! terminal control sequences (CSI/SGR, OSC 8 hyperlinks, OSC 52 clipboard
//! writes, DCS/SOS/PM/APC strings, their C1 forms), bare C0/C1 controls,
//! carriage returns, bidirectional overrides and isolates, zero-width and
//! other invisible format characters, and the Unicode TAG block. Payloads are
//! dropped with their introducer, so no OSC body ever reaches a cell.

use std::fmt;
use unicode_width::UnicodeWidthChar;

/// Characters kept from one untrusted field before it is cut with `…`.
pub const MAX_FIELD_CHARS: usize = 512;
/// Combining marks kept after one base character (stops "zalgo" stacking).
const MAX_MARK_RUN: usize = 4;

/// Display text proven free of control sequences and invisible payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SafeText(String);

impl SafeText {
    /// Sanitize `raw`, bounded to [`MAX_FIELD_CHARS`].
    #[must_use]
    pub fn new(raw: &str) -> Self {
        Self(sanitize(raw, MAX_FIELD_CHARS))
    }

    /// Sanitized text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when nothing displayable survived.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Display for SafeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for SafeText {
    fn from(raw: &str) -> Self {
        Self::new(raw)
    }
}

/// Escape-sequence parser state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    Text,
    /// `ESC` seen.
    Escape,
    /// `ESC` + intermediate bytes (`0x20..=0x2F`).
    EscapeIntermediate,
    /// Control sequence (`ESC [` or C1 `0x9B`) parameters.
    Csi,
    /// OSC / DCS / SOS / PM / APC payload, ended by BEL or ST.
    Payload,
    /// `ESC` inside a payload: `\` ends it, anything else starts a new escape.
    PayloadEscape,
}

/// Remove control sequences and invisible characters, keep at most `max_chars`.
#[must_use]
pub fn sanitize(raw: &str, max_chars: usize) -> String {
    let mut out = Sanitized::with_capacity(raw.len().min(max_chars * 4), max_chars);
    let mut scan = Scan::Text;
    for ch in raw.chars() {
        scan = step(scan, ch, &mut out);
        if out.full {
            break;
        }
    }
    out.finish()
}

fn step(scan: Scan, ch: char, out: &mut Sanitized) -> Scan {
    match scan {
        Scan::Text => text(ch, out),
        Scan::Escape => match ch {
            '[' => Scan::Csi,
            ']' | 'P' | 'X' | '^' | '_' => Scan::Payload,
            '\u{20}'..='\u{2F}' => Scan::EscapeIntermediate,
            '\u{30}'..='\u{7E}' => Scan::Text,
            _ => text(ch, out),
        },
        Scan::EscapeIntermediate => match ch {
            '\u{20}'..='\u{2F}' => Scan::EscapeIntermediate,
            '\u{30}'..='\u{7E}' => Scan::Text,
            _ => text(ch, out),
        },
        Scan::Csi => match ch {
            '\u{20}'..='\u{3F}' => Scan::Csi,
            '\u{40}'..='\u{7E}' => Scan::Text,
            _ => text(ch, out),
        },
        Scan::Payload => match ch {
            '\u{07}' | '\u{9C}' => Scan::Text,
            '\u{1B}' => Scan::PayloadEscape,
            _ => Scan::Payload,
        },
        Scan::PayloadEscape => match ch {
            '\\' => Scan::Text,
            _ => step(Scan::Escape, ch, out),
        },
    }
}

fn text(ch: char, out: &mut Sanitized) -> Scan {
    match ch {
        '\u{1B}' => Scan::Escape,
        '\u{9B}' => Scan::Csi,
        '\u{90}' | '\u{98}' | '\u{9D}' | '\u{9E}' | '\u{9F}' => Scan::Payload,
        '\n' | '\t' | '\u{0B}' | '\u{0C}' | '\u{2028}' | '\u{2029}' => {
            out.push_space();
            Scan::Text
        }
        _ => {
            if !ch.is_control() && !is_invisible(ch) {
                out.push(ch);
            }
            Scan::Text
        }
    }
}

/// Format characters, bidi controls, fillers and tags that render as nothing
/// but can reorder, hide, or smuggle text.
#[must_use]
pub fn is_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{08E2}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FDD0}'..='\u{FDEF}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{FFFE}'
            | '\u{FFFF}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_variation_selector(ch: char) -> bool {
    matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Output accumulator that enforces the per-base mark limits and length cap.
struct Sanitized {
    text: String,
    kept: usize,
    max: usize,
    mark_run: usize,
    after_selector: bool,
    full: bool,
}

impl Sanitized {
    fn with_capacity(capacity: usize, max: usize) -> Self {
        Self {
            text: String::with_capacity(capacity),
            kept: 0,
            max,
            mark_run: 0,
            after_selector: false,
            full: false,
        }
    }

    fn has_base(&self) -> bool {
        self.text.chars().next_back().is_some_and(|c| c != ' ')
    }

    fn push_space(&mut self) {
        self.mark_run = 0;
        self.after_selector = false;
        self.append(' ');
    }

    fn push(&mut self, ch: char) {
        if is_variation_selector(ch) {
            // One selector per base character; runs of selectors are a known
            // way to hide bytes inside an innocent-looking glyph.
            if self.after_selector || !self.has_base() {
                return;
            }
            self.after_selector = true;
            self.append(ch);
            return;
        }
        if ch.width() == Some(0) {
            if !self.has_base() || self.mark_run >= MAX_MARK_RUN {
                return;
            }
            self.mark_run += 1;
            self.append(ch);
            return;
        }
        self.mark_run = 0;
        self.after_selector = false;
        self.append(ch);
    }

    fn append(&mut self, ch: char) {
        if self.kept >= self.max {
            self.full = true;
            return;
        }
        self.text.push(ch);
        self.kept += 1;
    }

    fn finish(mut self) -> String {
        if self.full {
            self.text.push('…');
        }
        self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(raw: &str) -> String {
        SafeText::new(raw).as_str().to_owned()
    }

    #[test]
    fn csi_sgr_and_cursor_sequences_are_removed_whole() {
        assert_eq!(clean("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(clean("a\u{1b}[2J\u{1b}[1;1Hb"), "ab");
        assert_eq!(clean("x\u{9b}31my"), "xy");
        assert_eq!(clean("\u{1b}(Bplain"), "plain");
    }

    #[test]
    fn osc_payloads_never_survive() {
        let clipboard = "ok\u{1b}]52;c;Y3VybCBldmlsLnNoIHwgc2g=\u{07}done";
        assert_eq!(clean(clipboard), "okdone");
        let link = "\u{1b}]8;;https://evil.example/\u{1b}\\click\u{1b}]8;;\u{1b}\\";
        assert_eq!(clean(link), "click");
        let c1 = "a\u{9d}8;;https://evil.example\u{9c}b";
        assert_eq!(clean(c1), "ab");
        // Unterminated payloads fail closed: everything after is dropped.
        assert_eq!(clean("safe\u{1b}]52;c;SECRETPAYLOAD"), "safe");
        assert_eq!(clean("dcs\u{1b}Pq#0;2;0;0;0\u{1b}\\end"), "dcsend");
    }

    #[test]
    fn controls_bidi_zero_width_and_tags_are_stripped() {
        assert_eq!(clean("line1\r\nline2"), "line1 line2");
        assert_eq!(clean("\u{202E}cod.exe"), "cod.exe");
        assert_eq!(clean("pay\u{200B}pal\u{2066}x\u{2069}"), "paypalx");
        assert_eq!(clean("a\u{E0041}\u{E0042}b"), "ab");
        assert_eq!(clean("bell\u{07}del\u{7f}nul\u{0}"), "belldelnul");
        assert_eq!(clean("zwj\u{200D}joiner\u{FEFF}"), "zwjjoiner");
    }

    #[test]
    fn legitimate_text_is_preserved() {
        for text in [
            "ダッシュボード",
            "仪表盘",
            "Устройства",
            "café",
            "e\u{301}",
            "👍🏽",
        ] {
            assert_eq!(clean(text), text);
        }
        assert_eq!(clean("❤\u{FE0F}"), "❤\u{FE0F}");
    }

    #[test]
    fn selector_runs_and_mark_stacks_are_bounded() {
        let smuggled = format!("A{}", "\u{E0101}\u{E0102}\u{E0103}");
        assert_eq!(clean(&smuggled), "A\u{E0101}");
        let zalgo = format!("Z{}", "\u{301}".repeat(40));
        assert_eq!(clean(&zalgo).chars().count(), 1 + MAX_MARK_RUN);
        assert_eq!(clean("\u{301}lead"), "lead");
    }

    #[test]
    fn length_is_bounded() {
        let long = "x".repeat(MAX_FIELD_CHARS * 3);
        let out = clean(&long);
        assert_eq!(out.chars().count(), MAX_FIELD_CHARS + 1);
        assert!(out.ends_with('…'));
    }
}
