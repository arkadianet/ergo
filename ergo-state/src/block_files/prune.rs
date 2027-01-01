//! Retain the exact union requested by the state engine. Its interval
//! starting at 1 is the contiguous removal floor. An archive that later
//! switches to a suffix can have a gap before the first removed height.
use super::*;
use redb::{TableDefinition, WriteTransaction};
use std::ops::{Bound, Range};

const REMOVED: TableDefinition<u32, u32> = TableDefinition::new("block_removed_v1");

pub(super) fn intervals(tx: &impl Tables) -> Result<Vec<Range<u32>>> {
    let mut result = Vec::new();
    if let Some(table) = tx.table(REMOVED)? {
        let mut last = 0;
        for row in table.iter()? {
            let (a, b) = row?;
            let range = a.value()..b.value();
            if range.is_empty() || range.start <= last {
                return Err(bad("invalid block removal interval"));
            }
            last = range.end;
            result.push(range);
        }
    }
    Ok(result)
}

fn record(tx: &WriteTransaction, mut range: Range<u32>) -> Result<()> {
    let current = intervals(tx)?;
    let mut table = tx.open_table(REMOVED)?;
    for r in current {
        if r.end < range.start || range.end < r.start {
            continue;
        }
        range.start = range.start.min(r.start);
        range.end = range.end.max(r.end);
        table.remove(r.start)?;
    }
    table.insert(range.start, range.end)?;
    Ok(())
}

/// Drop only the part of each interval in the selected range. A single
/// physical frame may still have a left and a right interval. Its bytes
/// and offset never change.
fn clip(tx: &WriteTransaction, stream: Stream, range: &Range<u32>) -> Result<()> {
    let seek = Applied::seek(stream, range.start);
    loop {
        let mut rows = vec![];
        {
            let frames = tx.open_table(catalog::FRAMES)?;
            for pair in frames.range(seek.as_slice()..)?.take(256) {
                let (k, v) = pair?;
                let row = decode(Applied::decode(k.value(), v.value()))?;
                if row.stream != stream || row.first >= range.end {
                    break;
                }
                rows.push(row);
            }
        }
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            catalog::erase_applied(tx, row)?;
            if row.first < range.start {
                catalog::put_applied(
                    tx,
                    Applied {
                        last: range.start - 1,
                        ..row
                    },
                )?;
            }
            if row.last >= range.end {
                catalog::put_applied(
                    tx,
                    Applied {
                        first: range.end,
                        ..row
                    },
                )?;
            }
        }
    }
}

fn side(tx: &WriteTransaction, range: &Range<u32>, proof_only: bool) -> Result<()> {
    let mut first = Bound::Included(references::height_key(range.start, &[0; 32]));
    let end = references::height_key(range.end, &[0; 32]);
    loop {
        let mut keys = Vec::new();
        {
            let heights = tx.open_table(references::HEIGHTS)?;
            let bounds = (
                first.as_ref().map(|a| a.as_slice()),
                Bound::Excluded(end.as_slice()),
            );
            for pair in heights.range::<&[u8]>(bounds)?.take(256) {
                let (k, _) = pair?;
                let key: [u8; 36] = k
                    .value()
                    .try_into()
                    .map_err(|_| bad("invalid height key"))?;
                keys.push(key);
            }
        }
        if keys.is_empty() {
            return Ok(());
        }
        for key in keys {
            first = Bound::Excluded(key);
            let id = key[4..].try_into().expect("fixed ID width");
            let Some(ById::Present { section, .. }) = catalog::by_id(tx, &id)? else {
                return Err(bad("missing by-ID row in removal interval"));
            };
            if !range.contains(&section.height)
                || references::height_key(section.height, &id) != key
            {
                return Err(bad("incorrect by-ID removal height"));
            }
            if !proof_only || decode(Stream::for_kind(section.kind))? == Stream::Proof {
                crate::store::sections::remove_legacy(tx, &id)?;
                catalog::erase_id(tx, &id)?;
            }
        }
    }
}

impl BlockFiles {
    /// The caller has already removed legacy bytes for every known
    /// header. Retire overrides for side branches as well, even if a
    /// header has since disappeared from the height listing.
    pub(crate) fn trim(tx: &WriteTransaction, range: Range<u32>, proof_only: bool) -> Result<()> {
        if range.is_empty() {
            return Ok(());
        }
        if range.start == 0 {
            return Err(bad("cannot remove unknown block heights"));
        }
        if !proof_only {
            record(tx, range.clone())?;
            clip(tx, Stream::Body, &range)?;
        }
        clip(tx, Stream::Proof, &range)?;
        side(tx, &range, proof_only)
    }

    /// The physical overrides and intervals of this same height are
    /// removed together. The height index remains a guard on later writes.
    pub(crate) fn remove_known(
        &self,
        tx: &WriteTransaction,
        height: u32,
        ids: &[Id],
    ) -> Result<u32> {
        let mut count = 0;
        let present = self.presence(tx, ids)?;
        for (id, file) in ids.iter().zip(present) {
            let previous_source = self.previously_present(id)?;
            let legacy = crate::store::sections::remove_legacy(tx, id)? || previous_source;
            count += u32::from(file.unwrap_or(legacy));
            let previous = tx
                .open_table(crate::store::SECTION_HEIGHT_INDEX)?
                .insert(id.as_slice(), height)?
                .map(|v| v.value());
            if previous.is_some_and(|h| h != 0 && h != height) {
                return Err(bad("pruned section belongs to another height"));
            }
            if previous_source {
                catalog::put_id(tx, id, &ById::Deleted)?;
            } else {
                catalog::erase_id(tx, id)?;
            }
        }
        Ok(count)
    }
}

impl BlockFiles {
    /// Called only after removing both legacy rows and matching applied
    /// intervals. A missing height is never enough to drop a tombstone.
    pub(crate) fn forget_markers(
        &self,
        tx: &WriteTransaction,
        ids: &[Id],
        range: Range<u32>,
        proof_only: bool,
    ) -> Result<()> {
        let heights = tx.open_table(crate::store::SECTION_HEIGHT_INDEX)?;
        let mut check = Vec::new();
        for id in ids {
            let Some(h) = heights.get(id.as_slice())? else {
                continue;
            };
            if !range.contains(&h.value()) {
                continue;
            }
            if !self.previously_present(id)?
                && matches!(catalog::by_id(tx, id)?, Some(ById::Deleted))
            {
                catalog::erase_id(tx, id)?;
                if proof_only {
                    check.push(*id);
                }
            }
        }
        drop(heights);
        // The type tag has just been deleted. Check actual IDs in
        // surviving body frames once per frame, and keep any marker
        // whose removal would expose a previously hidden section.
        if !check.is_empty() {
            let visible = self.presence(tx, &check)?;
            for (id, present) in check.into_iter().zip(visible) {
                if present == Some(true) {
                    catalog::put_id(tx, &id, &ById::Deleted)?;
                }
            }
        }
        Ok(())
    }
}
