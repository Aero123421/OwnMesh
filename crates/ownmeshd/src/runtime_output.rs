//! UTF-8-safe splitting of drained PTY output into replay-ring chunks.

/// End index of the next chunk that starts at `offset` (a char boundary) and
/// holds at most `max` bytes. The end is always a char boundary past
/// `offset`; a single char wider than `max` is kept whole rather than split.
pub(super) fn utf8_chunk_end(text: &str, offset: usize, max: usize) -> usize {
    let limit = offset.saturating_add(max).min(text.len());
    let end = text.floor_char_boundary(limit);
    if end > offset {
        end
    } else {
        text.ceil_char_boundary(offset + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::utf8_chunk_end;

    fn split(text: &str, max: usize) -> Vec<&str> {
        let mut pieces = Vec::new();
        let mut offset = 0;
        while offset < text.len() {
            let end = utf8_chunk_end(text, offset, max);
            pieces.push(&text[offset..end]);
            offset = end;
        }
        pieces
    }

    #[test]
    fn japanese_and_emoji_split_on_char_boundaries_for_every_width() {
        let text = "日本語のテキスト😀🇯🇵 mixed ascii ✓ 終わり";
        for max in 1..=text.len() + 1 {
            let pieces = split(text, max);
            assert_eq!(pieces.concat(), text, "max={max}");
            for piece in &pieces {
                let widest_char = piece.chars().map(char::len_utf8).max().unwrap_or(0);
                assert!(
                    piece.len() <= max.max(widest_char),
                    "max={max} piece={piece:?}"
                );
            }
        }
    }

    #[test]
    fn limit_inside_a_multibyte_char_backs_off_to_its_start() {
        // "あ" is 3 bytes; a 4-byte budget from 0 must stop after the first char.
        assert_eq!(utf8_chunk_end("あい", 0, 4), 3);
        assert_eq!(utf8_chunk_end("あい", 3, 4), 6);
        // A 4-byte emoji with a 2-byte budget is kept whole, never split.
        assert_eq!(utf8_chunk_end("😀x", 0, 2), 4);
    }
}
