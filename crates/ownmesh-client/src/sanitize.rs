//! Terminal-safe rendering of untrusted text.
//!
//! Remote strings (device names, server error bodies, labels) reach a user's
//! terminal. A hostile value can carry escape sequences that rewrite the
//! screen, set the clipboard (OSC 52), forge hyperlinks (OSC 8), hide text
//! with carriage returns, or reorder it with bidirectional overrides. Every string from
//! outside the process passes through [`SanitizedLine`] or [`SanitizedBlock`]
//! before it is printed.
//!
//! Removed: ANSI CSI/SGR, OSC, DCS/SOS/PM/APC strings (7-bit `ESC` and 8-bit
//! C1 introducers), every other C0/C1 control and DEL, `\r`, bidirectional embedding,
//! override, isolate, and mark characters, zero-width characters, and the
//! Unicode TAG block. Output is clipped to a byte budget on a UTF-8 boundary.

use std::fmt;

const ESC: char = '\u{1b}';
const BEL: char = '\u{07}';
const C1_CSI: char = '\u{9b}';
const C1_OSC: char = '\u{9d}';
const C1_ST: char = '\u{9c}';
const ELLIPSIS: &str = "\u{2026}";

/// One sanitized line: no line breaks, tabs folded to spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedLine(String);

impl SanitizedLine {
    /// Sanitize `raw` into a single line of at most `max_bytes` UTF-8 bytes.
    #[must_use]
    pub fn new(raw: &str, max_bytes: usize) -> Self {
        Self(clip_utf8(&strip(raw, false), max_bytes))
    }

    /// The sanitized text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume into the sanitized `String`.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for SanitizedLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Sanitized multi-line text: keeps `\n` and `\t`, drops everything else unsafe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedBlock(String);

impl SanitizedBlock {
    /// Sanitize `raw` into a block of at most `max_bytes` UTF-8 bytes.
    #[must_use]
    pub fn new(raw: &str, max_bytes: usize) -> Self {
        Self(clip_utf8(&strip(raw, true), max_bytes))
    }

    /// The sanitized text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SanitizedBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Clip `text` to at most `max_bytes` bytes on a character boundary.
///
/// A clipped value ends with `…` (inside the budget) so truncation is visible.
#[must_use]
pub fn clip_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let budget = max_bytes.saturating_sub(ELLIPSIS.len());
    let mut end = budget;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    if max_bytes >= ELLIPSIS.len() {
        out.push_str(ELLIPSIS);
    }
    out
}

/// True for characters that reorder or hide text without being visible.
fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'..='\u{200F}'
            | '\u{061C}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{180E}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// What the scanner is skipping, if anything.
#[derive(Clone, Copy)]
enum Skip {
    None,
    /// After `ESC`: intermediates, then one final byte.
    Escape,
    /// CSI parameters/intermediates until a final byte `0x40..=0x7E`.
    Csi,
    /// OSC payload until BEL or ST.
    Osc,
    /// DCS/SOS/PM/APC payload until ST.
    String,
}

fn strip(raw: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut skip = Skip::None;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match skip {
            Skip::Escape => {
                skip = match ch {
                    '[' => Skip::Csi,
                    ']' => Skip::Osc,
                    'P' | 'X' | '^' | '_' => Skip::String,
                    '\u{20}'..='\u{2f}' => Skip::Escape,
                    _ => Skip::None,
                };
                continue;
            }
            Skip::Csi => {
                if ('\u{40}'..='\u{7e}').contains(&ch) || ch == ESC {
                    skip = if ch == ESC { Skip::Escape } else { Skip::None };
                }
                continue;
            }
            Skip::Osc | Skip::String => {
                let osc = matches!(skip, Skip::Osc);
                if (osc && ch == BEL) || ch == C1_ST {
                    skip = Skip::None;
                } else if ch == ESC {
                    // `ESC \` is ST; any other `ESC` starts a new sequence
                    // that interrupts the string and must be swallowed too.
                    skip = if chars.peek() == Some(&'\\') {
                        chars.next();
                        Skip::None
                    } else {
                        Skip::Escape
                    };
                }
                continue;
            }
            Skip::None => {}
        }
        match ch {
            ESC => skip = Skip::Escape,
            C1_CSI => skip = Skip::Csi,
            C1_OSC => skip = Skip::Osc,
            '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => skip = Skip::String,
            '\n' | '\u{2028}' | '\u{2029}' => out.push(if keep_newlines { '\n' } else { ' ' }),
            '\t' => out.push(if keep_newlines { '\t' } else { ' ' }),
            c if c.is_control() => {}
            c if is_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(raw: &str) -> String {
        SanitizedLine::new(raw, 4096).into_string()
    }

    #[test]
    fn strips_csi_and_sgr() {
        assert_eq!(line("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(line("a\u{1b}[2J\u{1b}[Hb"), "ab");
        assert_eq!(line("\u{1b}[?1049hx"), "x");
    }

    #[test]
    fn strips_osc_52_clipboard_and_osc_8_hyperlinks() {
        assert_eq!(line("ok\u{1b}]52;c;ZXZpbA==\u{07}done"), "okdone");
        assert_eq!(
            line("\u{1b}]8;;https://evil.test\u{1b}\\click\u{1b}]8;;\u{1b}\\"),
            "click"
        );
    }

    #[test]
    fn strips_dcs_and_eight_bit_c1_introducers() {
        assert_eq!(line("a\u{1b}Pq#0;2;0;0;0\u{1b}\\b"), "ab");
        assert_eq!(line("x\u{9b}31my"), "xy");
        assert_eq!(line("x\u{9d}52;c;AA\u{9c}y"), "xy");
        assert_eq!(line("x\u{85}\u{8d}y"), "xy");
    }

    #[test]
    fn strips_carriage_return_overwrite() {
        assert_eq!(line("safe\rEVIL"), "safeEVIL");
        assert_eq!(line("a\u{08}\u{7f}b\u{00}c"), "abc");
    }

    #[test]
    fn strips_bidi_overrides_and_zero_width() {
        assert_eq!(line("file\u{202E}txt.exe"), "filetxt.exe");
        assert_eq!(line("\u{2066}a\u{2069}\u{200E}\u{200F}\u{061C}"), "a");
        assert_eq!(line("pay\u{200B}pal\u{200D}\u{FEFF}"), "paypal");
    }

    #[test]
    fn strips_unicode_tag_block() {
        assert_eq!(line("hi\u{E0041}\u{E0042}\u{E007F}"), "hi");
    }

    #[test]
    fn line_folds_newlines_block_keeps_them() {
        assert_eq!(line("a\nb\tc"), "a b c");
        assert_eq!(SanitizedBlock::new("a\r\nb\tc", 64).as_str(), "a\nb\tc");
    }

    #[test]
    fn keeps_ordinary_unicode() {
        assert_eq!(line("日本語 ✓ café"), "日本語 ✓ café");
    }

    #[test]
    fn clips_on_utf8_boundary_with_visible_marker() {
        let clipped = SanitizedLine::new("ああああ", 8).into_string();
        assert!(clipped.len() <= 8, "{clipped}");
        assert!(clipped.ends_with('…'));
        assert_eq!(clipped, "あ…");
        assert_eq!(clip_utf8("abc", 2), "");
        assert_eq!(clip_utf8("abc", 3), "abc");
    }

    #[test]
    fn escape_interrupting_a_string_starts_a_new_sequence() {
        assert_eq!(line("a\u{1b}]0;x\u{1b}[31mb"), "ab");
        assert_eq!(line("a\u{1b}Pq\u{1b}]52;c;AA\u{07}b"), "ab");
        assert_eq!(line("a\u{1b}]0;x\u{1b}cb"), "ab");
        assert_eq!(line("a\u{1b}]0;x\u{1b}\\b"), "ab");
    }

    #[test]
    fn unterminated_sequences_consume_the_rest() {
        assert_eq!(line("ok\u{1b}]52;c;never-terminated"), "ok");
        assert_eq!(line("ok\u{1b}[31"), "ok");
    }
}
