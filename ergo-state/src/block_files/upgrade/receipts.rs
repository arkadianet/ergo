//! Remember exactly which IDs have passed a byte-for-byte read through
//! the new catalog. Group by the high nibble so the final ordered walk
//! can find every other row with bounded memory, including unknown IDs.
use super::*;
use redb::WriteTransaction;

pub(super) const RECEIPTS: TableDefinition<u64, &[u8]> = TableDefinition::new("block_checked_v1");
pub(super) const MAX_IDS: usize = (16 << 20) / 32;
pub(super) const GROUPS: u8 = 16;

pub(super) fn group(id: &Id) -> u8 {
    id[0] >> 4
}

fn first(n: u8) -> u64 {
    u64::from(n) << 32
}

fn checksum(origin: Origin, key: u64, bytes: &[u8]) -> Id {
    hash(&[origin.nonce.as_slice(), &key.to_be_bytes(), bytes].concat())
}

pub(super) fn record(
    tx: &WriteTransaction,
    origin: Origin,
    start: u32,
    rows: impl Iterator<Item = Id>,
) -> Result<()> {
    let mut groups: [Vec<u8>; GROUPS as usize] = Default::default();
    for id in rows {
        groups[group(&id) as usize].extend_from_slice(&id);
    }
    let mut table = tx.open_table(RECEIPTS)?;
    for (n, mut bytes) in groups.into_iter().enumerate() {
        if bytes.is_empty() {
            continue;
        }
        let key = first(n as u8) | u64::from(start);
        bytes.extend_from_slice(&checksum(origin, key, &bytes));
        if table.insert(key, bytes.as_slice())?.is_some() {
            return Err(bad("duplicate conversion receipt"));
        }
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Checked {
    group: Option<u8>,
    ids: Vec<Id>,
    /// Inclusive end of a partial group. The saved by-ID cursor also
    /// identifies the next page after an interruption.
    pub through: Option<Id>,
    recheck: bool,
}

impl Checked {
    /// Keep exact membership even when a group exceeds the memory budget.
    /// Split at a receipt ID, retaining the lower half. Later receipts can
    /// shrink this page further, but cannot introduce a hole in it.
    pub fn load(
        &mut self,
        tx: &ReadTransaction,
        origin: Origin,
        n: u8,
        after: Option<Id>,
        limit: usize,
    ) -> Result<()> {
        if limit < 2 {
            return Err(bad("conversion receipt limit is too small"));
        }
        if self.group == Some(n) && self.through.is_none_or(|end| after < Some(end)) {
            return Ok(());
        }
        self.group = None;
        self.ids.clear();
        self.through = None;
        let mut count = 0usize;
        if let Some(table) = tx.table(RECEIPTS)? {
            for row in table.range(first(n)..first(n + 1))? {
                let (key, value) = row?;
                let (bytes, expected) = value
                    .value()
                    .split_last_chunk::<32>()
                    .ok_or_else(|| bad("short conversion receipt"))?;
                if checksum(origin, key.value(), bytes) != *expected
                    || bytes.is_empty()
                    || !bytes.len().is_multiple_of(32)
                {
                    return Err(bad("invalid conversion receipt"));
                }
                let (ids, _) = bytes.as_chunks::<32>();
                count = count.saturating_add(ids.len());
                for &id in ids {
                    if group(&id) != n {
                        return Err(bad("conversion receipt in wrong group"));
                    }
                    if after.is_some_and(|a| id <= a) || self.through.is_some_and(|end| id > end) {
                        continue;
                    }
                    if self.ids.len() == limit {
                        let keep = limit / 2;
                        let (_, last, right) = self.ids.select_nth_unstable(keep - 1);
                        if right.contains(last) {
                            return Err(bad("repeated original section during conversion"));
                        }
                        let end = *last;
                        self.through = Some(end);
                        self.ids.truncate(keep);
                        if id > end {
                            continue;
                        }
                    }
                    self.ids.push(id);
                }
            }
        }
        self.ids.sort_unstable();
        if self.ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(bad("repeated original section during conversion"));
        }
        self.group = Some(n);
        self.recheck = count > limit;
        Ok(())
    }

    /// Preserve the extra byte comparisons for oversized groups. Their
    /// records are still receipts for accounting purposes.
    pub fn can_skip(&self, id: &Id) -> bool {
        !self.recheck && self.contains(id)
    }

    pub fn contains(&self, id: &Id) -> bool {
        self.group == Some(group(id)) && self.ids.binary_search(id).is_ok()
    }
}

pub(super) fn discard(tx: &WriteTransaction, n: u8) -> Result<()> {
    tx.open_table(RECEIPTS)?
        .retain_in(first(n)..first(n + 1), |_, _| false)?;
    Ok(())
}
