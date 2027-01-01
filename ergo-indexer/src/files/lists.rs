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
        self.page(list, selection, false)
    }

    pub fn unspent(&self, owner: BoxOwner, selection: Selection) -> Result<Numbers> {
        self.page(List::Boxes(owner), selection, true)
    }

    fn page(&self, list: List, selection: Selection, live: bool) -> Result<Numbers> {
        if selection.page.limit == 0 {
            return Ok(Numbers::default());
        }
        let bounds = selection.bounds(list.key(live));
        let mut page = Numbers::default();
        let mut remaining = if live { selection.page.offset } else { 0 };
        let end = match list {
            List::Transactions(_) => self.tip().next_tx,
            List::Boxes(_) => self.tip().next_box,
        };
        let mut add = |key: &[u8], value: &[u8]| -> Result<bool> {
            if key.len() != 41 || !value.is_empty() {
                return Err(invalid("invalid numbered list entry"));
            }
            let n = u64::from_be_bytes(key[33..].try_into().expect("checked key size"));
            if n >= end
                || page
                    .rows
                    .last()
                    .is_some_and(|last| !selection.dir.follows(&n, last))
            {
                return Err(invalid("list entry outside order or view"));
            }
            if remaining > 0 {
                remaining -= 1;
            } else if page.rows.len() == selection.page.limit as usize {
                page.more = true;
                return Ok(false);
            } else {
                page.rows.push(n);
            }
            Ok(true)
        };
        if live {
            self.live_rows(&bounds, selection.dir, &mut add)?;
        } else {
            self.history_rows(
                &bounds,
                selection.dir,
                selection.page.offset.into(),
                &mut add,
            )?;
        }
        Ok(page)
    }
}
