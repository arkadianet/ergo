//! Inspect table counts and a bounded sample without a scan or a write.
//! These estimates decide whether to start a copy. The caller still
//! rechecks free space during the copy and between conversion batches.
use super::*;
use crate::store::{AVL_NODES, HEADERS};

const ALLOCATION: u64 = 64 << 20;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Inventory {
    pub height: u32,
    pub head: Id,
    pub converted: u32,
    pub sections: u64,
    pub tree_bytes: u64,
    pub copy_bytes: u64,
    pub block_bytes: u64,
    pub pending: bool,
    pub verified: bool,
}

impl Inventory {
    pub fn total(self, reserve: u64) -> u64 {
        reserve
            .saturating_add(self.tree_bytes)
            .saturating_add(self.copy_bytes)
            .saturating_add(self.block_bytes)
    }

    pub fn needs_swap(self) -> bool {
        self.sections != 0 && !self.pending
    }

    pub fn upgrading(self) -> bool {
        self.pending || self.needs_swap() || self.tree_bytes != 0
    }
}

/// Section IDs are distributed over the entire key space. Probe at
/// most 512 lower bounds and stop when the sampled values reach 16 MiB.
/// Allow at least 3,300 bytes per section (framing, catalog and growth
/// included) or 60% of wire bytes for a proof-heavy archive.
fn estimate_blocks(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    count: u64,
) -> Result<u64> {
    if count == 0 {
        return Ok(0);
    }
    let mut n = 0u64;
    let mut bytes = 0u64;
    let samples = count.min(512);
    for i in 0..samples {
        let mut probe = [0u8; 32];
        probe[..4].copy_from_slice(&(((i << 32) / samples) as u32).to_be_bytes());
        let Some((_, v)) = table.range(probe.as_slice()..)?.next().transpose()? else {
            break;
        };
        n += 1;
        bytes = bytes.saturating_add(v.value().len() as u64);
        if bytes >= 16 << 20 {
            break;
        }
    }
    let average = bytes.saturating_mul(3) / n.max(1) / 5;
    Ok(count
        .saturating_mul(average.max(3_300))
        .saturating_add(ALLOCATION))
}

fn inspect(tx: &ReadTransaction) -> Result<Inventory> {
    let (height, head) = crate::reader::committed_tip_in(tx)?.unwrap_or_default();
    let mut plan = Inventory {
        height,
        head,
        ..Inventory::default()
    };
    if crate::tree_files::TreeRow::read(tx)?.is_none()
        && crate::tree_files::expected_state(tx)?.is_some()
    {
        // The base holds a dense stream of nodes plus the lookup table.
        // Count the old rows only while there is no installed tree.
        let nodes = tx.open_table(AVL_NODES)?.len()?;
        plan.tree_bytes = nodes.saturating_mul(224).saturating_add(ALLOCATION);
    }
    if let Some((origin, cursor, verified)) = convert::state(tx)? {
        plan.pending = true;
        plan.verified = verified;
        plan.converted = cursor.ordered;
        plan.sections = origin.sections;
        if !verified {
            plan.block_bytes = origin
                .sections
                .saturating_sub(cursor.written)
                .saturating_sub(cursor.skipped)
                .saturating_mul(3_300);
        }
        return Ok(plan);
    }
    let Some(table) = tx.table(BLOCK_SECTIONS)? else {
        return Ok(plan);
    };
    plan.sections = table.len()?;
    if plan.needs_swap() {
        let headers = tx
            .table(HEADERS)?
            .map(|t| t.len())
            .transpose()?
            .unwrap_or_default();
        // Header, metadata, both height orders, modifier tags and redb
        // allocation headroom. Include side rows on short or pruned chains.
        plan.copy_bytes = headers
            .saturating_mul(1_024)
            .saturating_add(plan.sections.saturating_mul(64))
            .saturating_add(ALLOCATION);
        plan.block_bytes = estimate_blocks(&table, plan.sections)?;
    }
    Ok(plan)
}

/// A dirty database needs normal redb recovery before its inventory can
/// be read. Return None in that case, so the caller can check the live
/// write reserve before recovery and repeat the inspection afterwards.
pub fn inventory(path: &Path) -> Result<Option<Inventory>> {
    if !swap::regular(path)? || std::fs::metadata(path).at(path, "read state size")?.len() == 0 {
        return Ok(Some(Inventory::default()));
    }
    let db = match Database::builder()
        .set_cache_size(CACHE)
        .open_read_only(path)
    {
        Ok(db) => db,
        Err(redb::DatabaseError::RepairAborted) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    inspect(&db.begin_read()?).map(Some)
}
