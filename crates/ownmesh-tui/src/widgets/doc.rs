//! Vertical content model: [`Block`]s are laid out into exact [`Row`]s, so a
//! container knows its height before drawing and measurement can never
//! disagree with what is drawn.

use super::Tone;
use crate::theme::Theme;
use crate::width::{display_width, pad_to_width, truncate, wrap};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use std::ops::Range;

/// One piece of vertical content.
#[derive(Debug, Clone)]
pub enum Block {
    /// Word-wrapped text.
    Text(Line<'static>),
    /// Tone bar and bold text: the state of something at a glance.
    Headline(Tone, String),
    /// Tone bar and regular text: an explanation that should stay calm.
    Note(Tone, String),
    /// `label  value`, labels aligned across the document; the value wraps
    /// under itself.
    Field(String, Line<'static>),
    /// Technical detail kept readable but calm, behind a muted bar.
    Inset(String),
    /// A bar filled `done / total`, with an optional caption after it.
    Meter {
        done: u64,
        total: u64,
        caption: Option<String>,
    },
    /// A selectable row; the selection tint spans the whole band.
    Choice {
        line: Line<'static>,
        selected: bool,
        hint: Option<Span<'static>>,
    },
    /// A text-input row drawn as a field.
    Input(Line<'static>),
    /// Hairline across the content width.
    Rule,
    Gap,
}

/// How a laid-out row is painted across its band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paint {
    Plain,
    Selected,
    Field,
}

/// One laid-out row: content plus an optional right-aligned hint.
#[derive(Debug, Clone)]
pub struct Row {
    pub line: Line<'static>,
    pub hint: Option<Span<'static>>,
    pub paint: Paint,
}

impl Row {
    fn plain(line: Line<'static>) -> Self {
        Self {
            line,
            hint: None,
            paint: Paint::Plain,
        }
    }
}

/// Lay `blocks` out at `width` content columns.
#[must_use]
pub fn layout(theme: &Theme, blocks: &[Block], width: usize) -> Vec<Row> {
    let label_cols = blocks
        .iter()
        .filter_map(|block| match block {
            Block::Field(label, _) => Some(display_width(label)),
            _ => None,
        })
        .max()
        .map_or(0, |cols| (cols + 2).min(width / 2));
    let mut rows = Vec::new();
    for block in blocks {
        match block {
            Block::Text(line) => rows.extend(wrap(line, width, 0).into_iter().map(Row::plain)),
            Block::Headline(tone, text) => {
                rows.extend(barred(theme, tone.style(theme), text, theme.title, width));
            }
            Block::Note(tone, text) => {
                rows.extend(barred(theme, tone.style(theme), text, theme.subtle, width));
            }
            Block::Field(label, value) => {
                rows.extend(field(theme, label, value, label_cols, width));
            }
            Block::Inset(text) => {
                rows.extend(barred(theme, theme.rule, text, theme.muted, width));
            }
            Block::Meter {
                done,
                total,
                caption,
            } => rows.push(Row::plain(meter(
                theme,
                *done,
                *total,
                caption.as_deref(),
                width,
            ))),
            Block::Choice {
                line,
                selected,
                hint,
            } => {
                let room = width
                    .saturating_sub(hint.as_ref().map_or(0, |h| display_width(&h.content) + 2));
                rows.push(Row {
                    line: fit(line.clone(), room, theme.glyphs.ellipsis),
                    hint: hint.clone(),
                    paint: if *selected {
                        Paint::Selected
                    } else {
                        Paint::Plain
                    },
                });
            }
            Block::Input(line) => rows.push(Row {
                line: fit(line.clone(), width, theme.glyphs.ellipsis),
                hint: None,
                paint: Paint::Field,
            }),
            Block::Rule => rows.push(Row::plain(Line::styled(
                theme.glyphs.rule.repeat(width),
                theme.rule,
            ))),
            Block::Gap => rows.push(Row::plain(Line::default())),
        }
    }
    rows
}

/// Wrap `text` two columns in, with a bar in `bar_style` before every row.
fn barred(theme: &Theme, bar_style: Style, text: &str, style: Style, width: usize) -> Vec<Row> {
    let line = Line::styled(text.to_owned(), style);
    wrap(&line, width.saturating_sub(2), 0)
        .into_iter()
        .map(|row| {
            let mut spans = vec![Span::styled(theme.glyphs.bar, bar_style), Span::raw(" ")];
            spans.extend(row.spans);
            Row::plain(Line::from(spans))
        })
        .collect()
}

fn field(theme: &Theme, label: &str, value: &Line<'static>, cols: usize, width: usize) -> Vec<Row> {
    let room = width.saturating_sub(cols).max(1);
    wrap(value, room, 0)
        .into_iter()
        .enumerate()
        .map(|(index, row)| {
            let head = if index == 0 {
                pad_to_width(label, cols.saturating_sub(2), theme.glyphs.ellipsis) + "  "
            } else {
                " ".repeat(cols)
            };
            let mut spans = vec![Span::styled(head, theme.muted)];
            spans.extend(row.spans);
            Row::plain(Line::from(spans))
        })
        .collect()
}

fn meter(
    theme: &Theme,
    done: u64,
    total: u64,
    caption: Option<&str>,
    width: usize,
) -> Line<'static> {
    let caption = caption.map(|c| format!("  {c}")).unwrap_or_default();
    let caption_cols = display_width(&caption);
    let bar_cols = width.saturating_sub(caption_cols).max(1);
    let filled = if total == 0 {
        0
    } else {
        let ratio = u128::from(done.min(total)) * u128::try_from(bar_cols).unwrap_or(0);
        usize::try_from(ratio / u128::from(total)).unwrap_or(bar_cols)
    };
    Line::from(vec![
        Span::styled(theme.glyphs.fill.repeat(filled), theme.accent),
        Span::styled(theme.glyphs.rule.repeat(bar_cols - filled), theme.rule),
        Span::styled(caption, theme.subtle),
    ])
}

/// Cut a styled line to `width` columns, keeping span styles.
#[must_use]
pub fn fit(line: Line<'static>, width: usize, ellipsis: &str) -> Line<'static> {
    let mut used = 0;
    let mut spans = Vec::with_capacity(line.spans.len());
    for span in line.spans {
        let span_width = display_width(&span.content);
        if used + span_width <= width {
            used += span_width;
            spans.push(span);
            continue;
        }
        let cut = truncate(&span.content, width.saturating_sub(used), ellipsis);
        spans.push(Span::styled(cut, span.style));
        break;
    }
    Line::from(spans)
}

/// Indices of the `height` rows to show so `cursor` stays visible.
#[must_use]
pub fn window(len: usize, cursor: usize, height: usize) -> Range<usize> {
    let height = height.max(1);
    let first = (cursor + 1)
        .saturating_sub(height)
        .min(len.saturating_sub(height));
    first..len.min(first + height)
}

/// Draw `rows` into `band`, content `gutter` columns in from each side. The
/// selection tint and the field fill span the whole band; the selection bar
/// sits in the left gutter.
pub fn render_rows(buf: &mut Buffer, band: Rect, gutter: u16, rows: &[Row], theme: &Theme) {
    if band.width == 0 || band.height == 0 {
        return;
    }
    let x = band.x + gutter.min(band.width);
    let width = band.width.saturating_sub(gutter.saturating_mul(2));
    for (row, y) in rows.iter().zip(band.y..band.bottom()) {
        let line_area = Rect::new(band.x, y, band.width, 1);
        let line = match row.paint {
            Paint::Plain => row.line.clone(),
            Paint::Selected => {
                buf.set_style(line_area, theme.selection);
                if gutter > 0 {
                    buf.set_string(band.x, y, theme.glyphs.bar, theme.selection_bar);
                }
                restyle(&row.line, theme.selection)
            }
            Paint::Field => {
                buf.set_style(Rect::new(x, y, width, 1), theme.field);
                row.line.clone()
            }
        };
        buf.set_line(x, y, &line, width);
        if let Some(hint) = &row.hint {
            let cols = u16::try_from(display_width(&hint.content))
                .unwrap_or(width)
                .min(width);
            buf.set_span(x + width - cols, y, hint, cols);
        }
    }
}

fn restyle(line: &Line<'static>, patch: Style) -> Line<'static> {
    let spans = line
        .spans
        .iter()
        .map(|span| Span::styled(span.content.clone(), span.style.patch(patch)))
        .collect::<Vec<_>>();
    Line::from(spans)
}

#[cfg(test)]
mod tests {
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
}
