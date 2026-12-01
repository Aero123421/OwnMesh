//! Vertical content model: [`Block`]s are laid out into exact [`Row`]s, so a
//! container knows its height before drawing and measurement can never
//! disagree with what is drawn.
//!
//! Every container draws rows on one grid: a two-column gutter that holds
//! tone and selection bars, then the content column. Bars therefore line up
//! whatever block they belong to.

use super::{keycaps, Tone};
use crate::theme::Theme;
use crate::width::{display_width, line_width, pad_to_width, truncate, wrap};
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
    /// Bold text behind a tone bar: the state of something at a glance.
    Headline(Tone, String),
    /// Calm text behind a tone bar: an explanation or a subtitle.
    Note(Tone, String),
    /// `label  value`, labels aligned across the document; the value wraps
    /// under itself.
    Field(String, Line<'static>),
    /// Technical detail in a sunken well.
    Inset(String),
    /// A section title, a hairline to the edge, and optional right-aligned
    /// meta.
    Section(String, Option<Line<'static>>),
    /// One row: content on the left, content flush right.
    Split(Line<'static>, Line<'static>),
    /// Blocks on a raised card behind a tone bar.
    Card(Tone, Vec<Block>),
    /// Key caps in a column aligned across the document, then what they do.
    Keys(Vec<&'static str>, String),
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
        hint: Option<Line<'static>>,
    },
    /// A framed text input with optional right-aligned meta.
    Input(Line<'static>, Option<Line<'static>>),
    /// Hairline across the content width.
    Rule,
    Gap,
}

/// How a laid-out row is painted across its band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paint {
    Plain,
    /// Selection tint across the band, selection bar in the gutter.
    Selected,
    /// Raised card fill across the content column.
    Card,
    /// Sunken fill across the content column.
    Well,
}

/// One laid-out row: content, an optional right-aligned hint, a gutter bar.
#[derive(Debug, Clone)]
pub struct Row {
    pub line: Line<'static>,
    pub hint: Option<Line<'static>>,
    pub paint: Paint,
    pub bar: Option<Style>,
}

impl Row {
    fn plain(line: Line<'static>) -> Self {
        Self {
            line,
            hint: None,
            paint: Paint::Plain,
            bar: None,
        }
    }
}

/// Lay `blocks` out at `width` content columns.
#[must_use]
pub fn layout(theme: &Theme, blocks: &[Block], width: usize) -> Vec<Row> {
    let label_cols = column_width(blocks, width, |block| match block {
        Block::Field(label, _) => Some(display_width(label)),
        _ => None,
    });
    let key_cols = column_width(blocks, width, |block| match block {
        Block::Keys(keys, _) => Some(line_width(&keycaps(theme, keys))),
        _ => None,
    });
    let mut rows = Vec::new();
    for block in blocks {
        match block {
            Block::Text(line) => rows.extend(wrap(line, width, 0).into_iter().map(Row::plain)),
            Block::Headline(tone, text) => {
                rows.extend(barred(tone.style(theme), text, theme.title, width));
            }
            Block::Note(tone, text) => {
                rows.extend(barred(tone.style(theme), text, theme.subtle, width));
            }
            Block::Field(label, value) => {
                rows.extend(column(theme, label, label_cols, value, width));
            }
            Block::Keys(keys, text) => {
                let line = Line::styled(text.clone(), theme.text);
                rows.extend(column_line(keycaps(theme, keys), key_cols, &line, width));
            }
            Block::Inset(text) => rows.extend(inset(theme, text, width)),
            Block::Section(title, meta) => rows.push(section(theme, title, meta.as_ref(), width)),
            Block::Split(left, right) => rows.push(split(theme, left, right, width)),
            Block::Card(tone, body) => rows.extend(card(theme, *tone, body, width)),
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
                let mut row = split(
                    theme,
                    line,
                    hint.as_ref().unwrap_or(&Line::default()),
                    width,
                );
                if *selected {
                    row.paint = Paint::Selected;
                }
                rows.push(row);
            }
            Block::Input(line, meta) => rows.extend(input(theme, line, meta.as_ref(), width)),
            Block::Rule => rows.push(Row::plain(Line::styled(
                theme.glyphs.rule.repeat(width),
                theme.rule,
            ))),
            Block::Gap => rows.push(Row::plain(Line::default())),
        }
    }
    rows
}

/// Widest of the measured blocks plus a two-column gap, capped at half the
/// width; `0` when no block is measured.
fn column_width(
    blocks: &[Block],
    width: usize,
    measure: impl Fn(&Block) -> Option<usize>,
) -> usize {
    blocks
        .iter()
        .filter_map(measure)
        .max()
        .map_or(0, |cols| (cols + 2).min(width / 2))
}

/// Wrap `text`, with a gutter bar in `bar_style` beside every row.
fn barred(bar_style: Style, text: &str, style: Style, width: usize) -> Vec<Row> {
    let line = Line::styled(text.to_owned(), style);
    wrap(&line, width, 0)
        .into_iter()
        .map(|line| Row {
            bar: Some(bar_style),
            ..Row::plain(line)
        })
        .collect()
}

/// `label` padded to `cols`, then `value` wrapping under itself.
fn column(
    theme: &Theme,
    label: &str,
    cols: usize,
    value: &Line<'static>,
    width: usize,
) -> Vec<Row> {
    let text = pad_to_width(label, cols.saturating_sub(2), theme.glyphs.ellipsis) + "  ";
    column_line(Line::styled(text, theme.muted), cols, value, width)
}

/// `head` cut or padded to exactly `cols` columns, then `value` wrapping
/// under itself.
fn column_line(head: Line<'static>, cols: usize, value: &Line<'static>, width: usize) -> Vec<Row> {
    let room = width.saturating_sub(cols).max(1);
    let head = fit(head, cols, "");
    let pad = cols.saturating_sub(line_width(&head));
    wrap(value, room, 0)
        .into_iter()
        .enumerate()
        .map(|(index, row)| {
            let mut spans = if index == 0 {
                let mut spans = head.spans.clone();
                spans.push(Span::raw(" ".repeat(pad)));
                spans
            } else {
                vec![Span::raw(" ".repeat(cols))]
            };
            spans.extend(row.spans);
            Row::plain(Line::from(spans))
        })
        .collect()
}

/// Detail in a sunken well (tonal) or behind a quiet rule (flat modes).
fn inset(theme: &Theme, text: &str, width: usize) -> Vec<Row> {
    let lead = if theme.is_tonal() {
        Span::raw(" ")
    } else {
        Span::styled(theme.glyphs.vline, theme.rule)
    };
    let line = Line::styled(text.to_owned(), theme.muted);
    wrap(&line, width.saturating_sub(3), 0)
        .into_iter()
        .map(|row| {
            let mut spans = vec![lead.clone(), Span::raw(" ")];
            spans.extend(row.spans);
            Row {
                paint: Paint::Well,
                ..Row::plain(Line::from(spans))
            }
        })
        .collect()
}

fn section(theme: &Theme, title: &str, meta: Option<&Line<'static>>, width: usize) -> Row {
    let meta_cols = meta.map_or(0, |m| line_width(m) + 1);
    let room = width.saturating_sub(meta_cols);
    let title = truncate(title, room, theme.glyphs.ellipsis);
    let rule_cols = room.saturating_sub(display_width(&title) + 1);
    let mut spans = vec![Span::styled(title, theme.subtle)];
    if rule_cols > 0 {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            theme.glyphs.rule.repeat(rule_cols),
            theme.rule,
        ));
    }
    Row {
        hint: meta.map(|m| fit(m.clone(), width, theme.glyphs.ellipsis)),
        ..Row::plain(Line::from(spans))
    }
}

/// `left` cut to leave room for `right`, which sits flush right.
fn split(theme: &Theme, left: &Line<'static>, right: &Line<'static>, width: usize) -> Row {
    let right_cols = line_width(right);
    let room = if right_cols == 0 {
        width
    } else {
        width.saturating_sub(right_cols + 2)
    };
    Row {
        hint: (right_cols > 0).then(|| fit(right.clone(), width, theme.glyphs.ellipsis)),
        ..Row::plain(fit(left.clone(), room, theme.glyphs.ellipsis))
    }
}

/// A raised card: a tone bar, a column of padding, the body, and one
/// column of padding on the right.
fn card(theme: &Theme, tone: Tone, body: &[Block], width: usize) -> Vec<Row> {
    let bar = Span::styled(theme.glyphs.bar, tone.style(theme));
    layout(theme, body, width.saturating_sub(3))
        .into_iter()
        .map(|row| {
            let mut spans = vec![bar.clone(), Span::raw(" ")];
            spans.extend(flatten(row.line));
            let hint = row.hint.map(|mut hint| {
                hint.spans.push(Span::raw(" "));
                hint
            });
            Row {
                line: Line::from(spans),
                hint,
                paint: Paint::Card,
                bar: None,
            }
        })
        .collect()
}

/// A text input in a frame: `╭──╮`, `│ text  meta │`, `╰──╯`.
fn input(
    theme: &Theme,
    line: &Line<'static>,
    meta: Option<&Line<'static>>,
    width: usize,
) -> Vec<Row> {
    let [top_left, top_right, bottom_left, bottom_right] = theme.glyphs.corners;
    let inner = width.saturating_sub(2);
    let edge = |left: &'static str, right: &'static str| {
        Row::plain(Line::styled(
            format!("{left}{}{right}", theme.glyphs.rule.repeat(inner)),
            theme.frame,
        ))
    };
    let shown_meta = meta.filter(|m| line_width(m) + 2 <= inner);
    let meta_cols = shown_meta.map_or(0, |m| line_width(m) + 1);
    let room = inner.saturating_sub(meta_cols + 2);
    let text = fit(line.clone(), room, theme.glyphs.ellipsis);
    let mut field = Vec::new();
    if inner > 0 {
        let gap = inner.saturating_sub(line_width(&text) + meta_cols + 1);
        field.push(Span::raw(" "));
        field.extend(text.spans);
        field.push(Span::raw(" ".repeat(gap)));
        if let Some(meta) = shown_meta {
            field.extend(flatten(meta.clone()));
            field.push(Span::raw(" "));
        }
    }
    // The sunken fill stays inside the frame; spans with a fill keep it.
    let mut spans = vec![Span::styled(theme.glyphs.vline, theme.frame)];
    spans.extend(
        field
            .into_iter()
            .map(|span| Span::styled(span.content, theme.well.patch(span.style))),
    );
    spans.push(Span::styled(theme.glyphs.vline, theme.frame));
    vec![
        edge(top_left, top_right),
        Row::plain(Line::from(spans)),
        edge(bottom_left, bottom_right),
    ]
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

/// Cut a styled line to `width` columns. The line's own style is folded
/// into every span, so the result survives being split into spans.
#[must_use]
pub fn fit(line: Line<'static>, width: usize, ellipsis: &str) -> Line<'static> {
    let total = line_width(&line);
    if total <= width {
        let spans: Vec<_> = line
            .spans
            .into_iter()
            .map(|span| Span::styled(span.content, line.style.patch(span.style)))
            .collect();
        return Line::from(spans);
    }
    let ellipsis_cols = display_width(ellipsis);
    if ellipsis_cols > width {
        return Line::default();
    }
    let budget = width - ellipsis_cols;
    let mut used = 0;
    let mut spans = Vec::with_capacity(line.spans.len() + 1);
    let mut tail_style = line.style;
    for span in line.spans {
        let style = line.style.patch(span.style);
        tail_style = style;
        let span_width = display_width(&span.content);
        if used + span_width <= budget {
            used += span_width;
            spans.push(Span::styled(span.content, style));
            continue;
        }
        let cut = truncate(&span.content, budget.saturating_sub(used), "");
        if !cut.is_empty() {
            spans.push(Span::styled(cut, style));
        }
        break;
    }
    if !ellipsis.is_empty() {
        spans.push(Span::styled(ellipsis.to_owned(), tail_style));
    }
    Line::from(spans)
}

/// The spans of `line` with the line's own style folded into each.
fn flatten(line: Line<'static>) -> Vec<Span<'static>> {
    fit(line, usize::MAX, "").spans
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

/// Draw `rows` into `band`, content `gutter` columns in from each side.
/// Bars sit in the left gutter; the selection tint spans the whole band;
/// card and well fills span the content column.
pub fn render_rows(buf: &mut Buffer, band: Rect, gutter: u16, rows: &[Row], theme: &Theme) {
    if band.width == 0 || band.height == 0 {
        return;
    }
    let x = band.x + gutter.min(band.width);
    let width = band.width.saturating_sub(gutter.saturating_mul(2));
    for (row, y) in rows.iter().zip(band.y..band.bottom()) {
        let content = Rect::new(x, y, width, 1);
        let selected = row.paint == Paint::Selected;
        match row.paint {
            Paint::Plain => {}
            Paint::Selected => buf.set_style(Rect::new(band.x, y, band.width, 1), theme.selection),
            Paint::Card => buf.set_style(content, theme.elevated),
            Paint::Well => buf.set_style(content, theme.well),
        }
        let bar = if selected {
            Some(theme.selection_bar)
        } else {
            row.bar
        };
        if let Some(style) = bar.filter(|_| gutter > 0) {
            buf.set_string(band.x, y, theme.glyphs.bar, style);
        }
        let pick = |line: &Line<'static>| {
            if selected {
                restyle(line, theme.selection)
            } else {
                line.clone()
            }
        };
        buf.set_line(x, y, &pick(&row.line), width);
        if let Some(hint) = &row.hint {
            let cols = u16::try_from(line_width(hint)).unwrap_or(width).min(width);
            buf.set_line(x + width - cols, y, &pick(hint), cols);
        }
    }
}

/// Patch every span with the selection style; chips keep their own tint
/// where the selection only tints the background.
fn restyle(line: &Line<'static>, patch: Style) -> Line<'static> {
    let spans = line
        .spans
        .iter()
        .map(|span| {
            let mut style = span.style.patch(patch);
            if patch.fg.is_none() && span.style.bg.is_some() {
                style.bg = span.style.bg;
            }
            Span::styled(span.content.clone(), style)
        })
        .collect::<Vec<_>>();
    Line::from(spans)
}

#[cfg(test)]
mod tests;
