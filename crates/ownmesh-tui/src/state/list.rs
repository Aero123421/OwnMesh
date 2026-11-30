//! Cursor-bearing list and the per-view list state built on [`AsyncSlot`].

use super::slot::{AsyncSlot, Fault, ReqId};

/// Items with a cursor that always stays in range (`0` when empty).
#[derive(Debug, Clone, PartialEq)]
pub struct SelectableList<T> {
    items: Vec<T>,
    cursor: usize,
}

impl<T> Default for SelectableList<T> {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl<T> SelectableList<T> {
    #[must_use]
    pub fn new(items: Vec<T>) -> Self {
        Self::with_cursor(items, 0)
    }

    /// Keep `cursor` when possible; clamp when the list shrank.
    #[must_use]
    pub fn with_cursor(items: Vec<T>, cursor: usize) -> Self {
        let cursor = cursor.min(items.len().saturating_sub(1));
        Self { items, cursor }
    }

    #[must_use]
    pub fn items(&self) -> &[T] {
        &self.items
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    #[must_use]
    pub fn selected(&self) -> Option<&T> {
        self.items.get(self.cursor)
    }

    /// Move by `delta`, clamped to the existing rows (no wrap).
    pub fn move_by(&mut self, delta: isize) {
        let last = self.items.len().saturating_sub(1);
        let step = delta.unsigned_abs();
        self.cursor = if delta < 0 {
            self.cursor.saturating_sub(step)
        } else {
            self.cursor.saturating_add(step).min(last)
        };
    }
}

/// One loaded snapshot: rows plus snapshot-level facts.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Listing<R, M = ()> {
    pub list: SelectableList<R>,
    pub meta: M,
}

/// Which pane has focus (1-pane layouts show only the focused one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pane {
    #[default]
    Master,
    Detail,
}

/// A list view: async snapshot plus master/detail focus.
#[derive(Debug, Clone, PartialEq)]
pub struct ListView<R, M = ()> {
    pub slot: AsyncSlot<Listing<R, M>>,
    pub focus: Pane,
}

impl<R, M> Default for ListView<R, M> {
    fn default() -> Self {
        Self {
            slot: AsyncSlot::default(),
            focus: Pane::Master,
        }
    }
}

impl<R, M> ListView<R, M> {
    /// Resolve `req`, carrying the cursor over from the previous snapshot.
    pub fn resolve(&mut self, req: ReqId, result: Result<(Vec<R>, M), Fault>) -> bool {
        let cursor = self.slot.data().map_or(0, |listing| listing.list.cursor());
        let accepted = self.slot.resolve(
            req,
            result.map(|(rows, meta)| Listing {
                list: SelectableList::with_cursor(rows, cursor),
                meta,
            }),
        );
        if accepted && self.slot.data().is_none_or(|l| l.list.is_empty()) {
            self.focus = Pane::Master;
        }
        accepted
    }

    #[must_use]
    pub fn selected(&self) -> Option<&R> {
        self.slot.data().and_then(|listing| listing.list.selected())
    }

    pub fn move_cursor(&mut self, delta: isize) {
        if let Some(listing) = self.slot.data_mut() {
            listing.list.move_by(delta);
        }
    }

    /// Known row count; `None` means unknown (never rendered as zero).
    #[must_use]
    pub fn known_len(&self) -> Option<usize> {
        self.slot.current().map(|listing| listing.list.len())
    }
}

/// Cursor and focus control shared by every list view.
pub trait Navigable {
    fn move_cursor(&mut self, delta: isize);
    fn focus_mut(&mut self) -> &mut Pane;
    fn has_selection(&self) -> bool;
}

impl<R, M> Navigable for ListView<R, M> {
    fn move_cursor(&mut self, delta: isize) {
        ListView::move_cursor(self, delta);
    }

    fn focus_mut(&mut self) -> &mut Pane {
        &mut self.focus
    }

    fn has_selection(&self) -> bool {
        self.selected().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_clamps_at_both_ends_and_on_shrink() {
        let mut list = SelectableList::new(vec![1, 2, 3]);
        list.move_by(10);
        assert_eq!(list.cursor(), 2);
        list.move_by(-10);
        assert_eq!(list.cursor(), 0);
        let shrunk = SelectableList::with_cursor(vec![1], 2);
        assert_eq!(shrunk.cursor(), 0);
        let mut empty: SelectableList<u8> = SelectableList::default();
        empty.move_by(3);
        assert_eq!(empty.cursor(), 0);
        assert!(empty.selected().is_none());
    }

    #[test]
    fn refresh_keeps_cursor_and_resets_focus_when_emptied() {
        let mut view: ListView<u8> = ListView::default();
        view.slot.begin(ReqId(1));
        view.resolve(ReqId(1), Ok((vec![1, 2, 3, 4], ())));
        view.move_cursor(2);
        view.focus = Pane::Detail;
        view.slot.begin(ReqId(2));
        view.resolve(ReqId(2), Ok((vec![1, 2, 3], ())));
        assert_eq!(view.selected(), Some(&3));
        assert_eq!(view.focus, Pane::Detail);
        view.slot.begin(ReqId(3));
        view.resolve(ReqId(3), Ok((Vec::new(), ())));
        assert_eq!(view.focus, Pane::Master);
        assert_eq!(view.known_len(), Some(0));
    }
}
