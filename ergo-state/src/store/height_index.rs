//! [`super::HEADERS_BY_HEIGHT`] / `HEADER_CHAIN_INDEX` height-index
//! rewrite helpers.
//!
//! Sibling of `mod.rs`; pure impl relocation. Free functions operating
//! on borrowed redb tables inside a caller-owned write transaction, so
//! the index rewrites commit atomically with the chain-state advance
//! that triggered them.

use redb::ReadableTable;

use super::{StateError, HEADERS_BY_HEIGHT, HEADER_CHAIN_INDEX};

/// Parse a raw `HEADERS_BY_HEIGHT` row payload (concatenated 32-byte header
/// ids) into a `Vec<[u8; 32]>`.
pub(crate) fn parse_height_index_bytes(
    height: u32,
    bytes: &[u8],
) -> Result<Vec<[u8; 32]>, StateError> {
    if !bytes.len().is_multiple_of(32) {
        return Err(StateError::DbCorruption {
            table: "headers_by_height",
            key: hex::encode((height as u64).to_be_bytes()),
            reason: format!("row has len {} (must be a multiple of 32)", bytes.len()),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 32);
    for chunk in bytes.as_chunks::<32>().0 {
        let mut id = [0u8; 32];
        id.copy_from_slice(chunk);
        out.push(id);
    }
    Ok(out)
}

/// Read every header id stored at `height` in
/// [`HEADERS_BY_HEIGHT`]. Returns `Ok(vec![])` when the row is
/// absent. First entry is the best-chain id by invariant; subsequent
/// entries are orphans (validated headers at this height that aren't
/// on the current best chain).
///
/// Generic over the redb table type so both read-only and write
/// paths can share the parsing logic — `ReadableTable` covers
/// `redb::Table<'txn, ...>` AND `redb::ReadOnlyTable<...>`.
pub(crate) fn read_height_index_ids<T>(idx: &T, height: u32) -> Result<Vec<[u8; 32]>, StateError>
where
    T: redb::ReadableTable<u64, &'static [u8]>,
{
    match idx.get(height as u64)? {
        Some(guard) => parse_height_index_bytes(height, guard.value()),
        None => Ok(Vec::new()),
    }
}

/// Every header id stored at `height`, the one on the best header chain first.
///
/// Rows written by versions up to 0.17 can name a header of another branch
/// first, so a row with several ids is ordered by `HEADER_CHAIN_INDEX`. A
/// height that index does not cover, as before the dense part of a store that
/// began with a proof, keeps the stored order.
pub(crate) fn header_ids_best_first(
    txn: &redb::ReadTransaction,
    height: u32,
) -> Result<Vec<[u8; 32]>, StateError> {
    let table = match txn.open_table(HEADERS_BY_HEIGHT) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut ids = read_height_index_ids(&table, height)?;
    if ids.len() > 1 {
        let chain = match txn.open_table(HEADER_CHAIN_INDEX) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(ids),
            Err(e) => return Err(e.into()),
        };
        if let Some(best) = chain.get(u64::from(height))? {
            if let Some(place) = ids.iter().position(|id| id.as_slice() == best.value()) {
                ids[..=place].rotate_right(1);
            }
        }
    }
    Ok(ids)
}

/// Append `header_id` to [`HEADERS_BY_HEIGHT`] at `height` if not
/// already present. Mirrors Scala's `orphanedBlockHeaderIdsRow`
/// behaviour at `HeadersProcessor.scala:203-206`: existing ids stay
/// in place, the new id lands at the end of the row. Idempotent —
/// re-calling with the same `(height, header_id)` is a no-op.
///
/// Caller path: `store_validated_header` when `new_best.is_none()`
/// (an orphan/fork header that didn't beat the current best score).
pub(crate) fn append_orphan_to_height_index<'txn>(
    idx: &mut redb::Table<'txn, u64, &'static [u8]>,
    height: u32,
    header_id: &[u8; 32],
) -> Result<(), StateError> {
    let existing = read_height_index_ids(idx, height)?;
    if existing.iter().any(|id| id == header_id) {
        return Ok(());
    }
    let mut payload = Vec::with_capacity(existing.len() * 32 + 32);
    for id in &existing {
        payload.extend_from_slice(id);
    }
    payload.extend_from_slice(header_id);
    idx.insert(height as u64, payload.as_slice())?;
    Ok(())
}

/// Promote `header_id` to slot 0 of [`HEADERS_BY_HEIGHT`] at
/// `height`. If the row already starts with `header_id`, returns
/// without writing. Otherwise rewrites the row with `header_id` at
/// slot 0 and any other ids (including a possibly-different prior
/// slot 0) demoted to later slots — preserving their relative
/// order.
///
/// One height at a time: [`put_first_in_height_index`] calls it for each
/// height of a new best chain, and the NiPoPoW proof apply for each of its
/// headers, which skip heights.
pub(crate) fn promote_to_height_index_slot_0<'txn>(
    idx: &mut redb::Table<'txn, u64, &'static [u8]>,
    height: u32,
    header_id: &[u8; 32],
) -> Result<(), StateError> {
    let existing = read_height_index_ids(idx, height)?;
    if existing.first() == Some(header_id) {
        return Ok(());
    }
    let mut payload = Vec::with_capacity((existing.len() + 1) * 32);
    payload.extend_from_slice(header_id);
    for id in &existing {
        if id != header_id {
            payload.extend_from_slice(id);
        }
    }
    idx.insert(height as u64, payload.as_slice())?;
    Ok(())
}

/// Put the ids of a new best chain, as [`rewrite_best_chain_into_index`]
/// returns them, first in their [`HEADERS_BY_HEIGHT`] rows. The other ids of a
/// row stay behind them. Mirrors Scala's `bestBlockHeaderIdsRow` and its
/// rewrite of the fork chain at `HeadersProcessor.scala:212-226`.
pub(crate) fn put_first_in_height_index<'txn>(
    idx: &mut redb::Table<'txn, u64, &'static [u8]>,
    new_chain: &[(u32, [u8; 32])],
) -> Result<(), StateError> {
    for (height, id) in new_chain {
        promote_to_height_index_slot_0(idx, *height, id)?;
    }
    Ok(())
}

/// Rewrite HEADER_CHAIN_INDEX to reflect a new best-header chain tip.
///
/// Walks backward from (new_best_id, new_best_height) through HEADER_META.
/// Stops at the fork point: the highest height where the existing index
/// entry already matches the walked id. Deletes stale entries above it
/// (up to max(old_best_height, new_best_height)), then inserts the
/// new-chain entries. Returns those, highest first.
///
/// For a strict extension (new id's parent == previous best id, height +1),
/// the walk is length 1 with no deletions. For a fork flip, the walk
/// unwinds to the shared ancestor and the old tail is deleted.
///
/// HEADER_META must already contain the meta for new_best_id AND all
/// ancestors up to the fork point — this is the caller's responsibility.
pub(crate) fn rewrite_best_chain_into_index<'txn>(
    idx: &mut redb::Table<'txn, u64, &'static [u8]>,
    meta: &redb::Table<'txn, &'static [u8], &'static [u8]>,
    new_best_id: [u8; 32],
    new_best_height: u32,
    old_best_height: u32,
) -> Result<Vec<(u32, [u8; 32])>, StateError> {
    use crate::chain::HeaderMeta;

    let mut walked: Vec<(u32, [u8; 32])> = Vec::new();
    let mut cur_id = new_best_id;
    let mut cur_height = new_best_height;
    let fork_point: u32;

    loop {
        // Validate HEADER_META for the current walked id FIRST, before any
        // fork-point decision. This makes "every walked height validated
        // against HEADER_META" a true invariant — including the fork-point
        // height itself and the genesis boundary (cur_height == 1). The
        // cost is one extra meta read per call on the fork-point row,
        // which is fine for a storage-boundary guard.
        let current_guard = meta.get(cur_id.as_slice())?.ok_or_else(|| {
            // Storage-boundary guard: the chain-walk pointer arrived
            // at an id that HEADER_META doesn't know about. Caller
            // contract (this fn's docstring) says HEADER_META must
            // contain new_best_id + every ancestor to the fork point;
            // a miss here is cross-table inconsistency.
            StateError::DbCorruption {
                table: "header_meta",
                key: hex::encode(cur_id),
                reason: "rewrite_best_chain_into_index: row missing during walk".to_string(),
            }
        })?;
        let current_meta = HeaderMeta::deserialize(current_guard.value()).map_err(|e| {
            StateError::DbCorruption {
                table: "header_meta",
                key: hex::encode(cur_id),
                reason: e.to_string(),
            }
        })?;
        drop(current_guard);
        if current_meta.height != cur_height {
            // HEADER_META.height disagrees with the height the walk
            // arrived at — writer wrote an inconsistent row.
            return Err(StateError::DbCorruption {
                table: "header_meta",
                key: hex::encode(cur_id),
                reason: format!(
                    "rewrite_best_chain_into_index: height mismatch (expected {cur_height}, \
                     HEADER_META says {})",
                    current_meta.height,
                ),
            });
        }

        let existing_guard = idx.get(cur_height as u64)?;
        let already_matches = existing_guard
            .as_ref()
            .map(|g| g.value() == cur_id.as_slice())
            .unwrap_or(false);
        drop(existing_guard);

        if already_matches {
            fork_point = cur_height;
            break;
        }

        walked.push((cur_height, cur_id));
        if cur_height == 1 {
            fork_point = 0;
            break;
        }

        cur_id = current_meta.parent_id;
        cur_height -= 1;
    }

    let upper = old_best_height.max(new_best_height);
    for h in (fork_point + 1)..=upper {
        idx.remove(h as u64)?;
    }
    for &(h, id) in walked.iter().rev() {
        idx.insert(h as u64, id.as_slice())?;
    }
    Ok(walked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::HeaderMeta;
    use crate::store::StateStore;
    use redb::ReadableDatabase;

    const GENESIS: [u8; 32] = [0xA1; 32];
    const OLD_2: [u8; 32] = [0xA2; 32];
    const OLD_3: [u8; 32] = [0xA3; 32];
    const NEW_2: [u8; 32] = [0xB2; 32];
    const NEW_3: [u8; 32] = [0xB3; 32];
    const NEW_4: [u8; 32] = [0xB4; 32];

    fn fresh_store() -> (StateStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(&dir.path().join("state.redb")).unwrap();
        (store, dir)
    }

    fn put(store: &mut StateStore, id: [u8; 32], parent_id: [u8; 32], height: u32, best: bool) {
        let score = vec![height as u8 + 1];
        let meta = HeaderMeta {
            parent_id,
            height,
            cumulative_score: score.clone(),
            pow_validity: 1,
            timestamp: 0,
        };
        store
            .store_validated_header(&id, &[id[0]; 80], &meta, best.then_some((height, score)))
            .unwrap();
    }

    fn stored_row(store: &StateStore, height: u32) -> Vec<[u8; 32]> {
        let txn = store.db_arc().begin_read().unwrap();
        read_height_index_ids(&txn.open_table(HEADERS_BY_HEIGHT).unwrap(), height).unwrap()
    }

    fn store_row(store: &StateStore, height: u32, ids: &[[u8; 32]]) {
        let txn = crate::begin_write_qr(&store.db_arc()).unwrap();
        txn.open_table(HEADERS_BY_HEIGHT)
            .unwrap()
            .insert(u64::from(height), ids.concat().as_slice())
            .unwrap();
        txn.commit().unwrap();
    }

    /// A chain of three headers and another branch from its first one that
    /// becomes the best chain with its last header, at a height without a row.
    fn switch_to_a_longer_branch(store: &mut StateStore, batch: bool) {
        put(store, GENESIS, [0; 32], 1, true);
        put(store, OLD_2, GENESIS, 2, true);
        put(store, OLD_3, OLD_2, 3, true);
        if batch {
            store.begin_header_batch();
        }
        put(store, NEW_2, GENESIS, 2, false);
        put(store, NEW_3, NEW_2, 3, false);
        put(store, NEW_4, NEW_3, 4, true);
        if batch {
            store.flush_header_batch().unwrap();
        }
    }

    #[test]
    fn a_longer_branch_is_first_in_every_row_of_the_switch() {
        for batch in [false, true] {
            let (mut store, _dir) = fresh_store();
            switch_to_a_longer_branch(&mut store, batch);
            assert_eq!(stored_row(&store, 1), [GENESIS]);
            assert_eq!(stored_row(&store, 2), [NEW_2, OLD_2], "batch: {batch}");
            assert_eq!(stored_row(&store, 3), [NEW_3, OLD_3], "batch: {batch}");
            assert_eq!(stored_row(&store, 4), [NEW_4]);
        }
    }

    /// Rows of an earlier version can name another branch first.
    #[test]
    fn readers_name_the_best_chain_first_whatever_the_stored_order() {
        let (mut store, _dir) = fresh_store();
        switch_to_a_longer_branch(&mut store, false);
        let sibling = [0xC2; 32];
        store_row(&store, 2, &[OLD_2, sibling, NEW_2]);
        store_row(&store, 3, &[OLD_3, NEW_3]);
        // A height the best chain has no entry for keeps the stored order.
        store_row(&store, 9, &[OLD_3, NEW_3]);

        for (height, expected) in [
            (1, vec![GENESIS]),
            (2, vec![NEW_2, OLD_2, sibling]),
            (3, vec![NEW_3, OLD_3]),
            (4, vec![NEW_4]),
            (5, vec![]),
            (9, vec![OLD_3, NEW_3]),
        ] {
            assert_eq!(store.header_ids_at_height_all(height).unwrap(), expected);
            assert_eq!(
                store
                    .reader_handle()
                    .header_ids_at_height_all(height)
                    .unwrap(),
                expected
            );
        }
    }
}
