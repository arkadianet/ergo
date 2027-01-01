//! Immutable keys belong to one block. For a list, all numbers in an
//! older run precede every number in a newer run. Skip whole runs by
//! rank, then read only the requested part of the first matching run.
use super::{invalid, rows, Id, View};
use ergo_indexer_types::SortDir;
use ergo_storage::{index::run::Run, wire::Cursor};
use std::io::Result;
use std::ops::{Bound, Range};

pub(super) struct Bounds {
    pub lo: Vec<u8>,
    pub hi: Vec<u8>,
}

impl Bounds {
    /// Every prefix starts with an index tag below 0xff.
    pub fn prefix(lo: Vec<u8>) -> Self {
        let mut hi = lo.clone();
        while hi.last() == Some(&255) {
            hi.pop();
        }
        *hi.last_mut().expect("index tag") += 1;
        Self { lo, hi }
    }

    pub fn keys(&self) -> (Bound<&[u8]>, Bound<&[u8]>) {
        (Bound::Included(&self.lo), Bound::Excluded(&self.hi))
    }

    pub fn ranks(&self, run: &Run) -> Result<Range<u64>> {
        let range = run.before(&self.lo)?..run.before(&self.hi)?;
        if range.end < range.start {
            return Err(invalid("inverted history bounds"));
        }
        Ok(range)
    }

    pub fn check(&self, key: &[u8]) -> Result<()> {
        if key < self.lo.as_slice() || key >= self.hi.as_slice() {
            return Err(invalid("row outside requested index range"));
        }
        Ok(())
    }
}

impl View {
    /// Return the number skipped. With an offset of u64::MAX this is
    /// the total. The callback stops a page without reading the rest.
    pub(super) fn history_rows(
        &self,
        bounds: &Bounds,
        direction: SortDir,
        offset: u64,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<u64> {
        if bounds.lo >= bounds.hi {
            return Ok(0);
        }
        let desc = direction == SortDir::Desc;
        let mut skip = offset;
        let runs = &self.prefix().runs;
        let resident = runs.len() + usize::from(self.spill.is_some());
        let n = resident + self.layers.len();
        for index in 0..n {
            let i = if desc { n - 1 - index } else { index };
            if let Some(run) = runs.get(i) {
                let mut ranks = bounds.ranks(run)?;
                let count = ranks.end - ranks.start;
                if skip >= count {
                    skip -= count;
                    continue;
                }
                if desc {
                    ranks.end -= skip;
                } else {
                    ranks.start += skip;
                }
                skip = 0;
                for row in run.ranks(ranks, desc)? {
                    let row = row?;
                    bounds.check(&row.key)?;
                    let value = row
                        .value
                        .ok_or_else(|| invalid("removal in history list"))?;
                    if !visit(&row.key, &value)? {
                        return Ok(offset);
                    }
                }
            } else if i < resident {
                let spill = self.spill.as_ref().expect("private history source");
                for row in spill.range(bounds, desc)? {
                    let row = row?;
                    bounds.check(&row.key)?;
                    let v = row
                        .value
                        .ok_or_else(|| invalid("removal in private history list"))?;
                    if skip != 0 {
                        skip -= 1;
                    } else if !visit(&row.key, &v)? {
                        return Ok(offset);
                    }
                }
            } else {
                let layer = &self.layers[i - resident];
                let mut iter = layer.history.range::<[u8], _>(bounds.keys());
                while let Some((k, v)) = if desc { iter.next_back() } else { iter.next() } {
                    if skip != 0 {
                        skip -= 1;
                    } else if !visit(k, v)? {
                        return Ok(offset);
                    }
                }
            }
        }
        Ok(offset - skip)
    }

    /// The prefix only narrows the search. Each candidate still has to
    /// establish its full identity from the directory or the actual box.
    pub(super) fn candidate<T>(
        &self,
        tag: u8,
        id: &Id,
        mut resolve: impl FnMut(u64) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let bounds = Bounds::prefix(rows::key(tag, &id[..8]));
        let mut found = None;
        self.history_rows(&bounds, SortDir::Asc, 0, |key, value| {
            if !value.is_empty() {
                return Err(invalid("unexpected ID lookup value"));
            }
            let n = rows::read_amount(&key[9..])?;
            found = resolve(n)?;
            Ok(found.is_none())
        })?;
        Ok(found)
    }

    /// A numbered output can be spent only once, in its own block or
    /// later. Unlike live bindings, spend rows are immutable. Start in
    /// the run that created the box so a historical spend usually needs
    /// one seek and no walk through the unsealed layers.
    pub(super) fn spent(&self, number: u64) -> Result<Option<(u64, u16)>> {
        let key = rows::list(rows::SPENT, &[], number);
        for run in &self.prefix().runs {
            if number >= run.header().span.next_box()? {
                continue;
            }
            if let Some(row) = run.get(&key)? {
                let value = row.value.ok_or_else(|| invalid("removal in history"))?;
                return spend(&value).map(Some);
            }
        }
        if let Some(spill) = self.spill.as_ref().filter(|s| number < s.tip().next_box) {
            if let Some(row) = spill.latest(&key)? {
                let value = row.ok_or_else(|| invalid("removal in private history"))?;
                return spend(&value).map(Some);
            }
        }
        let layers = self.layers();
        let start = layers.partition_point(|layer| layer.tip.next_box <= number);
        for layer in &layers[start..] {
            if let Some(value) = layer.history.get(&key) {
                return spend(value).map(Some);
            }
        }
        Ok(None)
    }
}

fn spend(value: &[u8]) -> Result<(u64, u16)> {
    let mut c = Cursor::new(value);
    let tx = c.var()?;
    let input = c
        .var()?
        .try_into()
        .map_err(|_| invalid("spending ordinal overflow"))?;
    c.end()?;
    Ok((tx, input))
}
