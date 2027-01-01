//! Counts belong to the same transaction as the references. A single
//! frame can have both an applied interval and several displaced IDs.
use super::*;
use redb::{ReadableTableMetadata, TableDefinition, WriteTransaction};

pub(super) const COUNTS: TableDefinition<u64, u64> = TableDefinition::new("block_links_v1");
pub(super) const HEIGHTS: TableDefinition<&[u8], ()> = TableDefinition::new("block_side_height_v1");

pub(super) fn link(tx: &WriteTransaction, n: u64, add: bool) -> Result<()> {
    let mut counts = tx.open_table(COUNTS)?;
    let old = counts.get(n)?.map_or(0, |v| v.value());
    let new = if add {
        old.checked_add(1)
    } else {
        old.checked_sub(1)
    }
    .ok_or_else(|| bad("invalid block file reference count"))?;
    counts.insert(n, new)?;
    Ok(())
}

pub(super) fn height_key(height: u32, id: &Id) -> [u8; 36] {
    let mut key = [0; 36];
    key[..4].copy_from_slice(&height.to_be_bytes());
    key[4..].copy_from_slice(id);
    key
}

pub(super) fn by_id(tx: &WriteTransaction, entry: &ById, add: bool) -> Result<()> {
    if let ById::Present { section, frames } = entry {
        if section.height != 0 {
            let key = height_key(section.height, &section.id);
            let mut table = tx.open_table(HEIGHTS)?;
            let changed = if add {
                table.insert(key.as_slice(), ())?.is_none()
            } else {
                table.remove(key.as_slice())?.is_some()
            };
            if !changed {
                return Err(bad("by-ID height index disagrees with catalog"));
            }
        }
        for at in frames {
            link(tx, at.number, add)?;
        }
    }
    Ok(())
}

/// A provisional database can predate the derived counters. Recreate
/// them only when the whole table is absent. Partial tracking is damage.
pub(super) fn initialize(db: &Database, infos: &BTreeMap<u64, FileInfo>) -> Result<()> {
    if infos.is_empty() {
        return Ok(());
    }
    let read = db.begin_read()?;
    if let Some(table) = read.table(COUNTS)? {
        if table.len()? != infos.len() as u64 {
            return Err(bad("partial block file reference counts"));
        }
        for &n in infos.keys() {
            if table.get(n)?.is_none() {
                return Err(bad("missing block file count"));
            }
        }
        return Ok(());
    }
    let tx = crate::begin_write_qr(db)?;
    {
        let mut counts = tx.open_table(COUNTS)?;
        for &n in infos.keys() {
            counts.insert(n, 0)?;
        }
    }
    if let Some(rows) = read.table(catalog::FRAMES)? {
        for row in rows.iter()? {
            let (k, v) = row?;
            let a = decode(Applied::decode(k.value(), v.value()))?;
            if !infos.contains_key(&a.at.number) {
                return Err(bad("applied file is missing"));
            }
            link(&tx, a.at.number, true)?;
        }
    }
    if let Some(rows) = read.table(catalog::BY_ID)? {
        for row in rows.iter()? {
            let (k, v) = row?;
            let id = k.value().try_into().map_err(|_| bad("invalid by-ID key"))?;
            let entry = decode(ById::decode(id, v.value()))?;
            if let ById::Present { frames, .. } = &entry {
                if frames.iter().any(|at| !infos.contains_key(&at.number)) {
                    return Err(bad("by-ID file is missing"));
                }
            }
            by_id(&tx, &entry, true)?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn ensure_unlinked(
    tx: &WriteTransaction,
    numbers: &std::collections::BTreeSet<u64>,
) -> Result<()> {
    if numbers.is_empty() {
        return Ok(());
    }
    if let Some(rows) = tx.table(catalog::FRAMES)? {
        for row in rows.iter()? {
            let (k, v) = row?;
            let applied = decode(Applied::decode(k.value(), v.value()))?;
            if numbers.contains(&applied.at.number) {
                return Err(bad("retired block file still has an applied interval"));
            }
        }
    }
    if let Some(rows) = tx.table(catalog::BY_ID)? {
        for row in rows.iter()? {
            let (k, v) = row?;
            let id = k.value().try_into().map_err(|_| bad("invalid by-ID key"))?;
            if let ById::Present { frames, .. } = decode(ById::decode(id, v.value()))? {
                if frames.iter().any(|at| numbers.contains(&at.number)) {
                    return Err(bad("retired block file still has a by-ID reference"));
                }
            }
        }
    }
    Ok(())
}
