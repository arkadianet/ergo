//! Address, template and token pages have the same global ordering.
//! Unspent pages operate on the live lists, so a long history of spent
//! boxes does not consume a request's unspent scan budget.
use super::{history::Bounds, invalid, rows, Id, View};
use ergo_indexer_types::{BoxOwner, Page, SortDir};
use std::io::Result;

#[derive(Debug, Clone, Copy)]
pub enum List {
    Boxes(BoxOwner),
    Transactions(Id),
}

#[derive(Debug, Clone, Copy)]
pub struct Selection {
    pub page: Page,
    pub dir: SortDir,
    pub after: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Numbers {
    pub rows: Vec<u64>,
    pub more: bool,
}

impl List {
    fn key(&self, live: bool) -> Vec<u8> {
        let owner = match self {
            Self::Transactions(id) => return rows::key(rows::ACTIVITY, id),
            Self::Boxes(owner) => owner,
        };
        let (tag, live_tag, id) = match owner {
            BoxOwner::Address(id) => (rows::ADDRESS, rows::LIVE_ADDRESS, id),
            BoxOwner::Template(id) => (rows::TEMPLATE, rows::LIVE_TEMPLATE, id),
            BoxOwner::Token(id) => (rows::TOKEN, rows::LIVE_TOKEN, id),
        };
        rows::key(if live { live_tag } else { tag }, id.as_bytes())
    }
}

impl Selection {
    fn bounds(self, key: Vec<u8>) -> Bounds {
        let mut range = Bounds::prefix(key);
        if let Some(after) = self.after {
            match self.dir {
                SortDir::Asc => match after.checked_add(1) {
                    Some(first) => range.lo.extend_from_slice(&first.to_be_bytes()),
                    None => range.lo.clone_from(&range.hi),
                },
                SortDir::Desc => {
                    range.hi.clone_from(&range.lo);
                    range.hi.extend_from_slice(&after.to_be_bytes());
                }
            }
        }
        range
    }
}

impl View {
    pub fn count(&self, list: List) -> Result<u64> {
        self.history_rows(
            &Bounds::prefix(list.key(false)),
            SortDir::Asc,
            u64::MAX,
            |_, _| Err(invalid("history count overflow")),
        )
    }

    pub fn numbers(&self, list: List, selection: Selection) -> Result<Numbers> {
        Ok(self
            .page(list, selection, None, true, selection.after.is_some())?
            .expect("unbounded history"))
    }

    /// A cursor is a global box number. Its first page also needs to
    /// collapse repeated token entries, before any cursor was supplied.
    pub fn cursor_numbers(&self, list: List, selection: Selection) -> Result<Numbers> {
        Ok(self
            .page(list, selection, None, true, true)?
            .expect("unbounded cursor"))
    }

    pub fn unspent(&self, owner: BoxOwner, selection: Selection) -> Result<Numbers> {
        Ok(self
            .page(List::Boxes(owner), selection, Some(u64::MAX), true, true)?
            .expect("unbounded live list"))
    }

    /// The scan budget applies to eligible entries in the live list.
    /// Cursor pages need a lookahead to decide whether to return a key.
    pub(super) fn page(
        &self,
        list: List,
        selection: Selection,
        budget: Option<u64>,
        lookahead: bool,
        distinct: bool,
    ) -> Result<Option<Numbers>> {
        let live = budget.is_some();
        let mut scanned = 0u64;
        if selection.page.limit == 0 {
            return Ok(Some(Numbers::default()));
        }
        let bounds = selection.bounds(list.key(live));
        let mut page = Numbers::default();
        let tokens = !live && matches!(list, List::Boxes(BoxOwner::Token(_)));
        let skip_rows = live || (tokens && distinct);
        let mut remaining = if skip_rows { selection.page.offset } else { 0 };
        let mut previous = None;
        let end = match list {
            List::Transactions(_) => self.tip().next_tx,
            List::Boxes(_) => self.tip().next_box,
        };
        let mut add = |key: &[u8], value: &[u8]| -> Result<bool> {
            scanned += 1;
            if budget.is_some_and(|b| scanned > b) {
                return Ok(false);
            }
            if key.len() != 41 + usize::from(tokens)
                || !value.is_empty()
                || (tokens && key[41] == u8::MAX)
            {
                return Err(invalid("invalid numbered list entry"));
            }
            let n = u64::from_be_bytes(key[33..41].try_into().expect("checked key size"));
            let last = previous.replace(n);
            if n >= end
                || last.is_some_and(|p| !(tokens && p == n || selection.dir.follows(&n, &p)))
            {
                return Err(invalid("list entry outside order or view"));
            }
            if distinct && last == Some(n) {
                return Ok(true);
            }
            if remaining > 0 {
                remaining -= 1;
            } else if page.rows.len() == selection.page.limit as usize {
                page.more = true;
                return Ok(false);
            } else {
                page.rows.push(n);
                if !lookahead && page.rows.len() == selection.page.limit as usize {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        if live {
            self.live_rows(&bounds, selection.dir, &mut add)?;
        } else {
            self.history_rows(
                &bounds,
                selection.dir,
                if skip_rows {
                    0
                } else {
                    selection.page.offset.into()
                },
                &mut add,
            )?;
        }
        Ok(budget.is_none_or(|b| scanned <= b).then_some(page))
    }
}
