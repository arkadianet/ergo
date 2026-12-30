//! Header and block-section tables, factored out of `StateStore` so a
//! second persistence backend can embed the same redb-backed header
//! index without duplicating the batch overlay and the
//! `HEADERS_BY_HEIGHT` / `HEADER_CHAIN_INDEX` rewrite logic.
//!
//! Owns the four header tables (`HEADERS`, `HEADER_META`,
//! `HEADERS_BY_HEIGHT`, `SECTION_HEIGHT_INDEX`), the block-section
//! tables (`BLOCK_SECTIONS`, `MODIFIER_TYPE_INDEX`), and the in-memory
//! batch overlay that buffers header writes for a single flushing
//! commit. Reads consult the overlay before redb.
//!
//! Chain-state is NOT owned here. `store_validated_header` and
//! `flush_header_batch` take the `ChainStateMeta` by reference so the
//! embedding store stays the single source of truth for the
//! best-header pointers; this component only persists the rows and the
//! derived indexes.

use num_bigint::BigUint;
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

mod preflight;
pub(crate) mod reconsider;
pub(crate) mod repair;

use crate::chain::{ChainStateMeta, HeaderAvailability, HeaderMeta};
use crate::store::{
    append_orphan_to_height_index, header_ids_best_first, parse_height_index_bytes,
    promote_to_height_index_slot_0, put_first_in_height_index, read_height_index_ids,
    rewrite_best_chain_into_index, StateError, BLOCK_SECTIONS, CHAIN_STATE_META, HEADERS,
    HEADERS_BY_HEIGHT, HEADER_CHAIN_INDEX, HEADER_META, MINIMAL_FULL_BLOCK_HEIGHT_KEY,
    MODIFIER_TYPE_INDEX, POPOW_CHAIN_KEY, SECTION_HEIGHT_INDEX, STATE_META,
};

/// Header writers own only the header fields. The foreground full-block
/// pointer may already include queued AVL deltas, so always retain the
/// transaction's committed full-block pointer when publishing a header tip.
fn persist_header_chain_state(
    table: &mut redb::Table<'_, &str, &[u8]>,
    proposed: &ChainStateMeta,
) -> Result<(), StateError> {
    let committed = table
        .get("chain_state")?
        .map(|row| ChainStateMeta::deserialize(row.value()))
        .transpose()
        .map_err(|error| StateError::DbCorruption {
            table: "chain_state_meta",
            key: "chain_state".into(),
            reason: error.to_string(),
        })?;
    let mut merged = proposed.clone();
    merged.best_full_block_id = committed.as_ref().map_or([0; 32], |c| c.best_full_block_id);
    merged.best_full_block_height = committed.as_ref().map_or(0, |c| c.best_full_block_height);
    table.insert("chain_state", merged.serialize().as_slice())?;
    Ok(())
}

/// Header + block-section tables with the buffered-write overlay.
///
/// `db` is shared with the embedding store: both hold an `Arc` to the
/// same `redb::Database`, so writes here are visible to the store's
/// own tables and vice versa within the same file.
#[derive(Debug)]
pub(crate) struct HeaderSectionTables {
    db: Arc<Database>,
    /// Buffered header writes for batch persistence.
    pub(crate) batch_headers: HashMap<[u8; 32], Vec<u8>>,
    pub(crate) batch_meta: HashMap<[u8; 32], HeaderMeta>,
    /// Arrival order of buffered headers — used by
    /// `flush_header_batch` to append into `HEADERS_BY_HEIGHT` in
    /// the order `store_validated_header` was called, so the orphan
    /// slots inside that index keep insertion order (Scala parity,
    /// `HeadersProcessor.scala:203-206`). Diverged from
    /// `batch_meta`'s HashMap iteration order, which is randomized.
    /// Same-id pushes are skipped so a re-call of
    /// `store_validated_header` on a buffered header doesn't bloat
    /// this list.
    pub(crate) batch_insert_order: Vec<[u8; 32]>,
    /// How many buffered headers each height has.
    batch_heights: HashMap<u32, usize>,
    pub(crate) batching: bool,
    /// Set once a background writer makes deferred commits durable. Until
    /// then every header commit is durable by itself.
    pub(crate) deferred: Option<Arc<crate::persist::DeferredCommits>>,
}

const POPOW_CHAIN_RECORD: usize = 36;

/// The `POPOW_CHAIN_KEY` id at `height` as `txn` sees it.
pub(crate) fn popow_chain_id_in_txn(
    txn: &redb::ReadTransaction,
    height: u32,
) -> Result<Option<[u8; 32]>, StateError> {
    let table = match txn.open_table(STATE_META) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let Some(row) = table.get(POPOW_CHAIN_KEY)? else {
        return Ok(None);
    };
    let (records, rest) = row.value().as_chunks::<POPOW_CHAIN_RECORD>();
    if !rest.is_empty() {
        return Err(StateError::DbCorruption {
            table: "state_meta",
            key: hex::encode(POPOW_CHAIN_KEY),
            reason: format!("length {} is not a multiple of 36", row.value().len()),
        });
    }
    let key = height.to_be_bytes();
    Ok(records
        .binary_search_by(|record| record[..4].cmp(&key))
        .ok()
        .map(|at| {
            let mut id = [0u8; 32];
            id.copy_from_slice(&records[at][4..]);
            id
        }))
}

/// Encode ascending `(height, id)` pairs as the `POPOW_CHAIN_KEY` row.
pub(crate) fn encode_popow_chain(chain: &[(u32, [u8; 32])]) -> Vec<u8> {
    let mut row = Vec::with_capacity(chain.len() * POPOW_CHAIN_RECORD);
    for (height, id) in chain {
        row.extend_from_slice(&height.to_be_bytes());
        row.extend_from_slice(id);
    }
    row
}

/// A header's id, height and cumulative score.
pub type BestHeader = ([u8; 32], u32, Vec<u8>);

/// Which stored branches the store may choose a new best header from.
pub(crate) struct BranchLimits<'a> {
    /// Lowest height the applied chain can be rolled back to.
    pub(crate) reorg_floor: u32,
    /// Blocks passed over for this session.
    pub(crate) session_invalids: &'a HashSet<[u8; 32]>,
}

impl HeaderSectionTables {
    pub(crate) fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            batch_headers: HashMap::new(),
            batch_meta: HashMap::new(),
            batch_insert_order: Vec::new(),
            batch_heights: HashMap::new(),
            batching: false,
            deferred: None,
        }
    }

    /// Number of headers buffered in the batch_headers map awaiting persist.
    /// Normally drained per-batch; sustained growth signals commit-pipeline
    /// stall.
    pub(crate) fn batch_headers_len(&self) -> usize {
        self.batch_headers.len()
    }

    /// Sum of buffered header bytes in `batch_headers`. Linear in the
    /// number of buffered headers; cheap because batch_headers is small in
    /// the steady state.
    pub(crate) fn batch_headers_bytes(&self) -> usize {
        self.batch_headers.values().map(|v| v.len()).sum()
    }

    /// Number of header_meta entries buffered awaiting persist.
    pub(crate) fn batch_meta_len(&self) -> usize {
        self.batch_meta.len()
    }

    pub(crate) fn store_header(
        &self,
        header_id: &[u8; 32],
        header_bytes: &[u8],
    ) -> Result<(), StateError> {
        use ergo_ser::modifier_id::{
            compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION,
        };
        let parsed = ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(
            header_bytes,
        ))
        .ok();
        let write_txn = crate::begin_write_qr(&self.db)?;
        {
            let mut table = write_txn.open_table(HEADERS)?;
            table.insert(header_id.as_slice(), header_bytes)?;
        }
        {
            let mut idx = write_txn.open_table(MODIFIER_TYPE_INDEX)?;
            idx.insert(header_id.as_slice(), 101u8)?;
        }
        if let Some(header) = parsed.as_ref() {
            let height = header.height;
            let mut sh_idx = write_txn.open_table(SECTION_HEIGHT_INDEX)?;
            for (type_byte, root) in [
                (TYPE_AD_PROOFS, header.ad_proofs_root.as_bytes()),
                (TYPE_BLOCK_TRANSACTIONS, header.transactions_root.as_bytes()),
                (TYPE_EXTENSION, header.extension_root.as_bytes()),
            ] {
                let section_id = compute_section_id(type_byte, header_id, root);
                sh_idx.insert(section_id.as_slice(), height)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Mode 3 — look up a section's parent-header height via the
    /// `SECTION_HEIGHT_INDEX`. Returns `None` for sections with no
    /// row (not-yet-indexed legacy + never-seen ids alike — the
    /// serve gate treats both as fail-closed deny).
    ///
    /// The embedding store drains the persist pipeline before
    /// delegating here so async commit failures surface as
    /// `PersistFailed` rather than silently classifying the section
    /// as "unknown".
    pub(crate) fn get_section_height(
        &self,
        section_id: &[u8; 32],
    ) -> Result<Option<u32>, StateError> {
        let r = self.db.begin_read()?;
        match r.open_table(SECTION_HEIGHT_INDEX) {
            Ok(t) => Ok(t.get(section_id.as_slice())?.map(|g| g.value())),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Retrieve a header by its ID. Checks the batch buffer first.
    pub(crate) fn get_header(&self, header_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(bytes) = self.batch_headers.get(header_id) {
            return Ok(Some(bytes.clone()));
        }
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(HEADERS) {
            Ok(table) => match table.get(header_id.as_slice())? {
                Some(guard) => Ok(Some(guard.value().to_vec())),
                None => Ok(None),
            },
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Store a block section by its computed modifier ID.
    ///
    /// Uses `Durability::None`: the section bytes land in the redb file
    /// (and pagecache) but the commit marker is not durably written until
    /// the next higher-durability commit — which the batched persist
    /// pipeline produces every `ibd_flush_interval` blocks. This avoids
    /// the 44 fsync/sec stall the main thread was incurring at sustained
    /// 22 b/s (2 sections × ~15ms fsync each).
    ///
    /// Crash recovery: lost-but-not-yet-durable sections re-download
    /// from peers, same path as the rest of in-flight IBD state. The
    /// per-block AVL state-root verification at apply time catches any
    /// drift, so there's no path for stale section data to silently
    /// corrupt downstream state.
    ///
    /// Mode 3 gating: this entry point bypasses the prune-sentinel
    /// resurrection guard that lives on `store_block_section_typed`.
    /// Production callers (sync, coordinator, mining) MUST use
    /// `store_block_section_typed`; this variant is gated behind
    /// `test-helpers` so it is unreachable from the production build
    /// and cannot become an escape hatch around the storage
    /// invariant once pruning is live.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) fn store_block_section(
        &self,
        modifier_id: &[u8; 32],
        section_bytes: &[u8],
    ) -> Result<(), StateError> {
        let mut write_txn = crate::begin_write_qr(&self.db)?;
        write_txn.set_durability(redb::Durability::None)?;
        {
            let mut table = write_txn.open_table(BLOCK_SECTIONS)?;
            table.insert(modifier_id.as_slice(), section_bytes)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Store a block section AND tag its modifier type in
    /// `MODIFIER_TYPE_INDEX`. Same durability semantics as
    /// `store_block_section`. Callers that know the section type
    /// (sync / coordinator) should prefer this variant so
    /// `/blocks/modifier/{id}` can dispatch immediately on the next
    /// read without waiting for a startup back-fill pass.
    ///
    /// Mode 3 defense-in-depth: rejects writes whose
    /// parent header is below the current prune sentinel. The
    /// receive-side gating in `ergo-sync::executor` silently
    /// drops these before they reach the store; the storage-side
    /// guard catches the case where the executor missed
    /// (resurrection attempt via a delayed peer delivery, a
    /// rogue peer pushing directly, or an executor bug that
    /// bypassed receive gating). `SECTION_HEIGHT_INDEX` provides
    /// the height lookup that was stamped at header-store time.
    /// While the sentinel is above one, a section with no
    /// `SECTION_HEIGHT_INDEX` row (its header is not stored) is
    /// refused too.
    pub(crate) fn store_block_section_typed(
        &self,
        modifier_id: &[u8; 32],
        section_bytes: &[u8],
        section_type: u8,
    ) -> Result<(), StateError> {
        let mut write_txn = crate::begin_write_qr(&self.db)?;
        write_txn.set_durability(redb::Durability::None)?;
        insert_block_section_in_txn(&write_txn, modifier_id, section_bytes, section_type)?;
        write_txn.commit()?;
        Ok(())
    }

    /// Store several typed block sections in one transaction that
    /// commits with the default `Durability::Immediate`: when this
    /// returns `Ok`, every section is on disk, and when it returns
    /// `Err`, none was written. Each section passes the same prune
    /// guard as [`Self::store_block_section_typed`].
    ///
    /// For the sections of a block this node mined or was handed
    /// whole (`POST /blocks`): no peer holds them yet, so the
    /// redownload that recovers a lost `Durability::None` section
    /// cannot recover these. Their header is stored first, durably,
    /// and without them it can stand as the best header with a body
    /// no node can serve.
    pub(crate) fn store_block_sections_durable(
        &self,
        sections: &[(&[u8; 32], &[u8], u8)],
    ) -> Result<(), StateError> {
        let write_txn = crate::begin_write_qr(&self.db)?;
        for &(modifier_id, section_bytes, section_type) in sections {
            insert_block_section_in_txn(&write_txn, modifier_id, section_bytes, section_type)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Remove one stored block section (bytes and type-index row) so it
    /// can be downloaded again. Returns whether a section was stored.
    pub(crate) fn delete_block_section(&self, modifier_id: &[u8; 32]) -> Result<bool, StateError> {
        let write_txn = crate::begin_write_qr(&self.db)?;
        let removed = {
            let mut table = write_txn.open_table(BLOCK_SECTIONS)?;
            let removed = table.remove(modifier_id.as_slice())?.is_some();
            removed
        };
        {
            let mut idx = write_txn.open_table(MODIFIER_TYPE_INDEX)?;
            idx.remove(modifier_id.as_slice())?;
        }
        write_txn.commit()?;
        Ok(removed)
    }

    /// Retrieve a block section by its computed modifier ID.
    ///
    /// The embedding store drains the persist pipeline before
    /// delegating here so async commit failures surface rather than
    /// reading stale section state.
    pub(crate) fn get_block_section(
        &self,
        modifier_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, StateError> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(BLOCK_SECTIONS) {
            Ok(table) => match table.get(modifier_id.as_slice())? {
                Some(guard) => Ok(Some(guard.value().to_vec())),
                None => Ok(None),
            },
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Retrieve header metadata by header ID. Checks the batch buffer first.
    pub(crate) fn get_header_meta(
        &self,
        header_id: &[u8; 32],
    ) -> Result<Option<HeaderMeta>, StateError> {
        if let Some(meta) = self.batch_meta.get(header_id) {
            return Ok(Some(meta.clone()));
        }
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(HEADER_META) {
            Ok(table) => match table.get(header_id.as_slice())? {
                Some(guard) => HeaderMeta::deserialize(guard.value())
                    .map(Some)
                    .map_err(|e| StateError::DbCorruption {
                        table: "header_meta",
                        key: hex::encode(header_id),
                        reason: e.to_string(),
                    }),
                None => Ok(None),
            },
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the NiPoPoW proof chain row exists.
    pub(crate) fn has_popow_chain(&self) -> Result<bool, StateError> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(STATE_META) {
            Ok(table) => Ok(table.get(POPOW_CHAIN_KEY)?.is_some()),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Id of the header the applied NiPoPoW proof carries at `height`, or
    /// `None` when the store has no proof or the proof skips that height.
    pub(crate) fn popow_chain_id_at_height(
        &self,
        height: u32,
    ) -> Result<Option<[u8; 32]>, StateError> {
        popow_chain_id_in_txn(&self.db.begin_read()?, height)
    }

    /// Every header id known at `height`, canonical first, then fork orphans
    /// (`HEADERS_BY_HEIGHT`). Scala `headerIdsAtHeight`.
    pub(crate) fn header_ids_at_height_all(
        &self,
        height: u32,
    ) -> Result<Vec<[u8; 32]>, StateError> {
        header_ids_best_first(&self.db.begin_read()?, height)
    }

    /// How many headers are stored or buffered at `height`, on any branch.
    pub(crate) fn headers_at_height(&self, height: u32) -> Result<usize, StateError> {
        let buffered = self.batch_heights.get(&height).copied().unwrap_or(0);
        let read_txn = self.db.begin_read()?;
        let stored = match read_txn.open_table(HEADERS_BY_HEIGHT) {
            Ok(table) => table
                .get(u64::from(height))?
                .map_or(0, |row| row.value().len() / 32),
            Err(redb::TableError::TableDoesNotExist(_)) => 0,
            Err(e) => return Err(e.into()),
        };
        Ok(stored + buffered)
    }

    /// The unmarked stored header with the most total work on any branch that
    /// leaves the applied chain at or above `limits.reorg_floor`, as
    /// `(id, height, cumulative_score)`. The applied tip wins a tie, then the
    /// lowest height and the first id stored at it.
    ///
    /// Walks upward from the floor and keeps one height's branches at a time,
    /// so the cost follows the reorg window and the length of the branches
    /// that remain, not the height of the chain. `None` when no stored
    /// ancestry connects to the applied chain, as on a store that holds no
    /// applied block and only the end of the header chain.
    pub(crate) fn best_valid_header(
        &self,
        chain: &ChainStateMeta,
        limits: &BranchLimits<'_>,
        invalid: &HashSet<[u8; 32]>,
    ) -> Result<Option<BestHeader>, StateError> {
        self.best_header_among(chain, limits, |id, meta| {
            meta.pow_validity == 1 && !invalid.contains(id)
        })
    }

    /// [`Self::best_valid_header`] over the headers `allowed` admits. Session
    /// marks exclude a header whatever it says.
    fn best_header_among(
        &self,
        chain: &ChainStateMeta,
        limits: &BranchLimits<'_>,
        allowed: impl Fn(&[u8; 32], &HeaderMeta) -> bool,
    ) -> Result<Option<BestHeader>, StateError> {
        let read_txn = self.db.begin_read()?;
        let meta_table = match read_txn.open_table(HEADER_META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let height_idx = read_txn.open_table(HEADERS_BY_HEIGHT)?;
        let headers = read_txn.open_table(HEADERS)?;
        let usable = |id: &[u8; 32], meta: &HeaderMeta| {
            allowed(id, meta) && !limits.session_invalids.contains(id)
        };

        // The applied chain's block at the floor, or its lowest stored one.
        let tip = chain.best_full_block_id;
        let mut anchor = (tip, chain.best_full_block_height);
        let mut anchor_meta = get_meta_from_table(&meta_table, &tip)?;
        while anchor.1 > limits.reorg_floor {
            let Some(parent) = anchor_meta.as_ref().map(|m| m.parent_id) else {
                break;
            };
            let parent_meta = get_meta_from_table(&meta_table, &parent)?;
            if parent_meta.is_none() && anchor.1 > 1 {
                break;
            }
            anchor = (parent, anchor.1 - 1);
            anchor_meta = parent_meta;
        }

        let mut best: Option<(BigUint, BestHeader)> = None;
        if let Some(meta) = anchor_meta {
            if !usable(&anchor.0, &meta) {
                return Ok(None);
            }
            best = Some((
                BigUint::from_bytes_be(&meta.cumulative_score),
                (anchor.0, anchor.1, meta.cumulative_score),
            ));
        }
        let mut parents = HashSet::from([anchor.0]);
        let mut height = anchor.1;
        while let Some(next) = height.checked_add(1) {
            height = next;
            let mut children = HashSet::new();
            for id in read_height_index_ids(&height_idx, height)? {
                let Some(meta) = get_meta_from_table(&meta_table, &id)? else {
                    continue;
                };
                if !parents.contains(&meta.parent_id)
                    || !usable(&id, &meta)
                    || headers.get(id.as_slice())?.is_none()
                {
                    continue;
                }
                children.insert(id);
                let score = BigUint::from_bytes_be(&meta.cumulative_score);
                let better = best
                    .as_ref()
                    .is_none_or(|(most, _)| score > *most || (score == *most && id == tip));
                if better {
                    best = Some((score, (id, height, meta.cumulative_score)));
                }
            }
            if children.is_empty() {
                break;
            }
            parents = children;
        }
        Ok(best.map(|(_, header)| header))
    }

    /// Durably invalidate `header_id` and every stored descendant, then move
    /// the best header, if it was one of them, to the remaining header with
    /// the most total work ([`Self::best_valid_header`]). Returns
    /// the invalidated ids (inclusive) and the updated chain state, which the
    /// caller mirrors onto its own in-memory copy.
    ///
    /// Scala parity: `ErgoHistory.reportModifierIsInvalid`
    /// (ErgoHistory.scala:122). Scala computes
    /// `continuationHeaderChains(invalidatedHeader, _ => true).flatten.distinct`
    /// — the invalidated header plus every header reachable forward from it —
    /// writes `validityKey(id) -> 0` for each (durable), and re-points
    /// `BestHeaderKey` to a header outside that set. The marks are the same
    /// here; the new best header is chosen by total work, not by height.
    /// A single rejection on live testnet invalidated ~3,100 descendant
    /// headers ("Going to invalidate <id> and Array(...)").
    ///
    /// Header tables are the whole substrate here — no box arena, no digest
    /// ledger — so both backends share this body. Only `best_header_*` moves;
    /// committed state already sits at the failing block's parent on this
    /// path, so `best_full_*` is left untouched.
    ///
    /// Reserved for definitive validation verdicts. Callers must NOT route
    /// transient/IO failures here.
    pub(crate) fn invalidate_validation_branch(
        &self,
        header_id: [u8; 32],
        reason: crate::RejectionReason,
        cs_before: &ChainStateMeta,
        limits: &BranchLimits<'_>,
    ) -> Result<(Vec<[u8; 32]>, ChainStateMeta), StateError> {
        let start_meta = self.get_header_meta(&header_id)?.ok_or(
            // The header meta must exist before we can flag it. A missing row
            // is caller misuse, not corruption.
            StateError::InvalidPrecondition {
                what: "invalidate_validation_branch: caller must store header_meta first",
            },
        )?;

        // Phase 1: collect the invalidated set = start header + every stored
        // descendant, walking height by height and following parent links.
        // `header_ids_at_height_all` returns canonical + orphan ids at each
        // height, so fork descendants are captured too (Scala's
        // continuationHeaderChains explores all forward branches).
        let mut invalid_set: HashSet<[u8; 32]> = HashSet::new();
        invalid_set.insert(header_id);
        let mut invalidated: Vec<[u8; 32]> = vec![header_id];
        let top = cs_before.best_header_height;
        let mut h = start_meta.height + 1;
        // Walk until a height yields no further descendants — NOT bounded by
        // `best_header_height`. A stored competing branch can extend above the
        // current best tip (more blocks, less work), and every stored
        // descendant of the failing header must be flagged or it could re-grow
        // best_header on restart. The `added_any` gap check is the terminator;
        // `header_ids_at_height_all` returns empty once heights run out, so the
        // loop always ends. `top` is retained only for `loop_best_header_down`.
        loop {
            let mut added_any = false;
            for id in self.header_ids_at_height_all(h)? {
                if invalid_set.contains(&id) {
                    continue;
                }
                if let Some(meta) = self.get_header_meta(&id)? {
                    if invalid_set.contains(&meta.parent_id) {
                        invalid_set.insert(id);
                        invalidated.push(id);
                        added_any = true;
                    }
                }
            }
            if !added_any {
                break;
            }
            h += 1;
        }

        // Phase 2: durably flag every invalidated header (pow_validity = 3),
        // then re-anchor best_header — both in one write transaction so a
        // crash mid-invalidation cannot leave a re-anchored pointer above a
        // header that was never flagged (which would re-wedge on restart).
        let mut cs_after = cs_before.clone();
        if invalid_set.contains(&cs_before.best_header_id) {
            let new_best = match self.best_valid_header(cs_before, limits, &invalid_set)? {
                Some(best) => best,
                None => self.loop_best_header_down(&invalid_set, top)?,
            };
            cs_after.best_header_id = new_best.0;
            cs_after.best_header_height = new_best.1;
            cs_after.best_header_score = new_best.2;
        }
        let write_txn = crate::begin_write_qr(&self.db)?;
        {
            let mut meta_table = write_txn.open_table(HEADER_META)?;
            for id in &invalidated {
                // Read the row from the already-open write-txn table rather
                // than `get_header_meta` (which opens a fresh read txn per id —
                // an N+1 pattern while this write txn is live). Only
                // pow_validity changes; the rest of the row is immutable once
                // stored. Copy the value out and drop the borrow before insert.
                let existing = match meta_table.get(id.as_slice())? {
                    Some(guard) => Some(HeaderMeta::deserialize(guard.value()).map_err(|e| {
                        StateError::DbCorruption {
                            table: "header_meta",
                            key: hex::encode(id),
                            reason: e.to_string(),
                        }
                    })?),
                    None => None,
                };
                if let Some(mut meta) = existing {
                    // A PoW-invalid mark (2) is stronger: keep it, so lifting
                    // the validation marks later cannot make it valid.
                    if meta.pow_validity == 2 {
                        continue;
                    }
                    // Only the failed block gets a new record. Inherited marks
                    // cannot overwrite an independent rejection of a descendant.
                    if *id == header_id {
                        crate::rejections::record(&write_txn, id, meta.height, reason)?;
                    }
                    meta.pow_validity = 3;
                    meta_table.insert(id.as_slice(), meta.serialize().as_slice())?;
                }
            }
            let mut cs_table = write_txn.open_table(CHAIN_STATE_META)?;
            persist_header_chain_state(&mut cs_table, &cs_after)?;

            // A best header on another branch needs that branch in the
            // indexes. One on the indexed chain leaves the rows above it, which
            // name the invalidated blocks.
            let mut idx_table = write_txn.open_table(HEADER_CHAIN_INDEX)?;
            let best_height = cs_after.best_header_height;
            let indexed = best_height == 0
                || idx_table
                    .get(u64::from(best_height))?
                    .is_some_and(|row| row.value() == cs_after.best_header_id.as_slice());
            if !indexed {
                remove_index_rows_above(&mut idx_table, best_height)?;
                let mut height_idx = write_txn.open_table(HEADERS_BY_HEIGHT)?;
                repoint_best_header_indexes(
                    &mut idx_table,
                    &mut height_idx,
                    &meta_table,
                    cs_after.best_header_id,
                    best_height,
                    top,
                    dense_floor(cs_before),
                )?;
            }
        }
        write_txn.commit()?;

        Ok((invalidated, cs_after))
    }

    /// Walk the canonical best-header index down from `top`, returning the
    /// `(id, height, cumulative_score)` of the highest height whose canonical
    /// header id is NOT in `invalid_set`. Scala `loopHeightDown`. Falls back
    /// to the zeroed pre-genesis anchor if every height is invalidated.
    fn loop_best_header_down(
        &self,
        invalid_set: &HashSet<[u8; 32]>,
        top: u32,
    ) -> Result<([u8; 32], u32, Vec<u8>), StateError> {
        let mut h = top;
        loop {
            if let Some(id) = self.get_header_id_at_height(h)? {
                if !invalid_set.contains(&id) {
                    let score = self
                        .get_header_meta(&id)?
                        .map(|m| m.cumulative_score)
                        .unwrap_or_else(|| vec![0]);
                    return Ok((id, h, score));
                }
            }
            if h == 0 {
                // Entire chain invalidated — pre-genesis anchor.
                return Ok(([0u8; 32], 0, vec![0]));
            }
            h -= 1;
        }
    }

    /// Clear durable full-block-validation invalidity (`pow_validity == 3` ->
    /// `1`) on `header_id` and every stored descendant marked `3`, recomputing
    /// `best_header` upward in the same write transaction without touching the
    /// full-block tip.
    pub(crate) fn clear_invalid_branch(
        &self,
        header_id: [u8; 32],
        dry_run: bool,
        window: u32,
    ) -> Result<ClearInvalidOutcome, StateError> {
        // The plan reads redb only; headers buffered in an open batch would be
        // invisible to it, and the batch flush would then persist a stale best
        // header over the one chosen here.
        if self.batching {
            return Err(StateError::ClearInvalidRefused {
                reason: "a header batch is active; flush it and retry".into(),
            });
        }
        clear_invalid_in_db(&self.db, header_id, dry_run, Some(window))
    }

    /// Look up the header_id on the best-header chain at a given height.
    pub(crate) fn get_header_id_at_height(
        &self,
        height: u32,
    ) -> Result<Option<[u8; 32]>, StateError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(HEADER_CHAIN_INDEX) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match table.get(height as u64)? {
            Some(guard) => {
                let bytes = guard.value();
                if bytes.len() != 32 {
                    return Err(StateError::DbCorruption {
                        table: "header_chain_index",
                        key: hex::encode((height as u64).to_be_bytes()),
                        reason: format!("row has len {} (expected 32)", bytes.len()),
                    });
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(bytes);
                Ok(Some(id))
            }
            None => Ok(None),
        }
    }

    /// Range-scan the best-header chain index over [lo, hi] inclusive.
    /// Returns (height, header_id) pairs in ascending height order.
    pub(crate) fn scan_header_chain_range(
        &self,
        lo: u32,
        hi: u32,
    ) -> Result<Vec<(u32, [u8; 32])>, StateError> {
        if hi < lo {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(HEADER_CHAIN_INDEX) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::with_capacity((hi - lo + 1) as usize);
        for entry in table.range(lo as u64..=hi as u64)? {
            let (k, v) = entry?;
            let bytes = v.value();
            if bytes.len() != 32 {
                return Err(StateError::DbCorruption {
                    table: "header_chain_index",
                    key: hex::encode(k.value().to_be_bytes()),
                    reason: format!("row has len {} (expected 32)", bytes.len()),
                });
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(bytes);
            out.push((k.value() as u32, id));
        }
        Ok(out)
    }

    /// Begin buffering header writes. Subsequent store_validated_header calls
    /// write to an in-memory overlay instead of redb. Call flush_header_batch
    /// to commit all buffered headers in a single write transaction.
    pub(crate) fn begin_header_batch(&mut self) {
        debug_assert!(
            !self.batching,
            "begin_header_batch called while already batching"
        );
        self.batching = true;
        self.batch_headers.clear();
        self.batch_meta.clear();
        self.batch_insert_order.clear();
        self.batch_heights.clear();
    }

    /// Flush all buffered header writes to redb in a single transaction.
    /// The in-memory chain_state was already updated during the batch;
    /// `cs_after` carries its projected persisted form.
    pub(crate) fn flush_header_batch(
        &mut self,
        cs_after: &ChainStateMeta,
    ) -> Result<(), StateError> {
        self.batching = false;
        if self.batch_headers.is_empty() {
            return Ok(());
        }
        let result = self.flush_header_batch_inner(cs_after);
        // Unconditional clear: on success we drop the redundant
        // in-memory mirror; on error we drop phantom uncommitted
        // state so it's not visible via `get_header` /
        // `get_header_meta` (both consult `batch_*` before redb).
        // `chain_state.best_header_*` stale-on-error is a
        // pre-existing batch concern outside Mode 3 scope.
        self.batch_headers.clear();
        self.batch_meta.clear();
        self.batch_insert_order.clear();
        self.batch_heights.clear();
        result
    }

    /// A transaction for validated headers. Its commit does not wait for the
    /// disk if a background writer will: one of the next blocks makes it
    /// durable, or the writer does after a while. A crash before that loses the newest
    /// headers and all that was committed after them, and they are downloaded
    /// again.
    fn begin_header_write(&self) -> Result<redb::WriteTransaction, StateError> {
        let mut write_txn = crate::begin_write_qr(&self.db)?;
        if let Some(deferred) = &self.deferred {
            write_txn.set_durability(redb::Durability::None)?;
            deferred.mark();
        }
        Ok(write_txn)
    }

    fn flush_header_batch_inner(&mut self, cs_after: &ChainStateMeta) -> Result<(), StateError> {
        // Snapshot the PERSISTED best-header (id, height) before the batch.
        // chain_state was advanced in-memory during buffered writes, but the
        // DB doesn't reflect those updates yet — so the persisted value is the
        // true "before" state. We compare the full (id, height) tuple below so
        // same-height heavier-sibling flips are not missed.
        let (old_best_id, old_best_height) = {
            let read_txn = self.db.begin_read()?;
            let cs_table = match read_txn.open_table(CHAIN_STATE_META) {
                Ok(t) => Some(t),
                Err(redb::TableError::TableDoesNotExist(_)) => None,
                Err(e) => return Err(e.into()),
            };
            match cs_table {
                Some(t) => match t.get("chain_state")? {
                    Some(guard) => {
                        let bytes = guard.value();
                        let m = crate::chain::ChainStateMeta::deserialize(bytes).map_err(|e| {
                            StateError::DbCorruption {
                                table: "chain_state_meta",
                                key: hex::encode(b"chain_state"),
                                reason: format!("decode: {e}"),
                            }
                        })?;
                        (m.best_header_id, m.best_header_height)
                    }
                    None => ([0u8; 32], 0),
                },
                None => ([0u8; 32], 0),
            }
        };

        let new_best_id = cs_after.best_header_id;
        let new_best_height = cs_after.best_header_height;

        let write_txn = self.begin_header_write()?;
        {
            let mut h_table = write_txn.open_table(HEADERS)?;
            let mut m_table = write_txn.open_table(HEADER_META)?;
            for (id, bytes) in &self.batch_headers {
                h_table.insert(id.as_slice(), bytes.as_slice())?;
            }
            for (id, meta) in &self.batch_meta {
                m_table.insert(id.as_slice(), meta.serialize().as_slice())?;
            }

            // Mode 3 — populate SECTION_HEIGHT_INDEX inside the
            // same atomic write_txn as the header insert. The
            // section payloads may not have arrived yet; the row
            // is keyed on `compute_section_id(type, header_id,
            // root)` which is recoverable from the header alone.
            //
            // Invariant: parsed-bytes height MUST equal the
            // batched HeaderMeta.height. A mismatch fails the
            // whole flush — the atomic commit means HEADER_META
            // and SECTION_HEIGHT_INDEX cannot disagree on
            // height. Parse failures are silently skipped: the
            // next boot's `back_fill_section_height_index` walk
            // retries; the serve gate is fail-closed for missing
            // rows.
            use ergo_ser::modifier_id::{
                compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION,
            };
            let mut sh_idx = write_txn.open_table(SECTION_HEIGHT_INDEX)?;
            for (id, bytes) in &self.batch_headers {
                if let Ok(header) = ergo_ser::header::read_header(
                    &mut ergo_primitives::reader::VlqReader::new(bytes),
                ) {
                    if let Some(meta) = self.batch_meta.get(id) {
                        if header.height != meta.height {
                            return Err(StateError::HeaderHeightMismatch {
                                parsed: header.height,
                                meta: meta.height,
                                header_id: hex::encode(id),
                            });
                        }
                    }
                    let height = header.height;
                    for (type_byte, root) in [
                        (TYPE_AD_PROOFS, header.ad_proofs_root.as_bytes()),
                        (TYPE_BLOCK_TRANSACTIONS, header.transactions_root.as_bytes()),
                        (TYPE_EXTENSION, header.extension_root.as_bytes()),
                    ] {
                        let section_id = compute_section_id(type_byte, id, root);
                        sh_idx.insert(section_id.as_slice(), height)?;
                    }
                }
            }

            let mut cs_table = write_txn.open_table(CHAIN_STATE_META)?;
            persist_header_chain_state(&mut cs_table, cs_after)?;

            // HEADERS_BY_HEIGHT — every batched header gets appended at
            // its height (idempotent). Orphans land here too so
            // `/blocks/at/{h}` returns fork ids after IBD. The best-chain
            // rewrite below then promotes the new-best id to slot 0 for
            // each height back to the fork point.
            //
            // Iterate `batch_insert_order` (Vec) rather than `batch_meta`
            // (HashMap) so the orphan slots reflect first-arrival order
            // — matches Scala's `orphanedBlockHeaderIdsRow` semantics
            // at `HeadersProcessor.scala:203-206`. HashMap iteration
            // would be randomized and break wire-shape parity for
            // multi-orphan heights.
            let mut height_idx = write_txn.open_table(HEADERS_BY_HEIGHT)?;
            for id in &self.batch_insert_order {
                if let Some(meta) = self.batch_meta.get(id) {
                    append_orphan_to_height_index(&mut height_idx, meta.height, id)?;
                }
            }

            // Rewrite HEADER_CHAIN_INDEX by walking backward from the final
            // best-header tip. HEADER_META now contains all buffered meta
            // (inserted just above in this same txn), so the walk can read
            // parents normally. Trigger the rewrite whenever the (id, height)
            // tuple changed — this covers height-advancing extensions AND
            // same-height heavier-sibling flips uniformly.
            let best_changed = new_best_height > 0
                && (new_best_id != old_best_id || new_best_height != old_best_height);
            if best_changed {
                let mut idx_table = write_txn.open_table(HEADER_CHAIN_INDEX)?;
                let new_chain = rewrite_best_chain_into_index(
                    &mut idx_table,
                    &m_table,
                    new_best_id,
                    new_best_height,
                    old_best_height,
                )?;
                put_first_in_height_index(&mut height_idx, &new_chain)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Atomically persist header bytes + header_meta + optional best-header
    /// update. When batching is active, writes to in-memory buffer instead
    /// of redb (flushed by flush_header_batch). Otherwise writes directly.
    ///
    /// `cs_meta` is the embedding store's projected chain-state. The
    /// best-header pointers it carries are read on the non-batching
    /// path and mutated in place when `new_best` is `Some` so the
    /// caller can mirror the update back onto its own `ChainState`.
    pub(crate) fn store_validated_header(
        &mut self,
        header_id: &[u8; 32],
        header_bytes: &[u8],
        meta: &HeaderMeta,
        new_best: Option<(u32, Vec<u8>)>, // (height, cumulative_score) if new best
        cs_meta: &mut ChainStateMeta,
    ) -> Result<(), StateError> {
        if self.batching {
            // Track first-arrival order for the orphan slots inside
            // `HEADERS_BY_HEIGHT` at flush time. HashMap iteration is
            // randomized; re-calls on the same id are skipped so the
            // list doesn't bloat (the same-id case overwrites in
            // `batch_meta` via `insert` — that's fine).
            if !self.batch_headers.contains_key(header_id) {
                self.batch_insert_order.push(*header_id);
                *self.batch_heights.entry(meta.height).or_default() += 1;
            }
            self.batch_headers.insert(*header_id, header_bytes.to_vec());
            self.batch_meta.insert(*header_id, meta.clone());
            if let Some((height, score)) = new_best {
                cs_meta.best_header_id = *header_id;
                cs_meta.best_header_height = height;
                cs_meta.best_header_score = score;
            }
            return Ok(());
        }

        let write_txn = self.begin_header_write()?;
        {
            let mut headers = write_txn.open_table(HEADERS)?;
            headers.insert(header_id.as_slice(), header_bytes)?;

            let mut header_meta_table = write_txn.open_table(HEADER_META)?;
            header_meta_table.insert(header_id.as_slice(), meta.serialize().as_slice())?;

            let mut height_idx = write_txn.open_table(HEADERS_BY_HEIGHT)?;
            // Append-if-absent before any best-chain rewrite — the
            // rewrite below will promote `header_id` to slot 0 if
            // this header is the new best. For an orphan
            // (`new_best.is_none()`), the append leaves it at the
            // tail of the row. Scala parity at
            // `HeadersProcessor.scala:203-226`.
            append_orphan_to_height_index(&mut height_idx, meta.height, header_id)?;

            // Mode 3 — populate SECTION_HEIGHT_INDEX inside the
            // same atomic write_txn as the header insert. Section
            // payloads may not have arrived yet; the row is keyed
            // on `compute_section_id(type, header_id, root)` so
            // the index entry only depends on the header.
            //
            // Invariant: parsed-bytes height MUST equal the
            // caller-supplied `meta.height`. A mismatch means
            // upstream HeaderMeta construction disagrees with
            // the bytes the chain validated; committing
            // inconsistent metadata would let HEADER_META and
            // SECTION_HEIGHT_INDEX carry different heights for
            // the same header (split-brain). Parse failures are
            // silently skipped (the next boot's
            // `back_fill_section_height_index` walk retries; the
            // serve gate is fail-closed for missing rows).
            if let Ok(header) = ergo_ser::header::read_header(
                &mut ergo_primitives::reader::VlqReader::new(header_bytes),
            ) {
                if header.height != meta.height {
                    return Err(StateError::HeaderHeightMismatch {
                        parsed: header.height,
                        meta: meta.height,
                        header_id: hex::encode(header_id),
                    });
                }
                use ergo_ser::modifier_id::{
                    compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION,
                };
                let mut sh_idx = write_txn.open_table(SECTION_HEIGHT_INDEX)?;
                let height = header.height;
                for (type_byte, root) in [
                    (TYPE_AD_PROOFS, header.ad_proofs_root.as_bytes()),
                    (TYPE_BLOCK_TRANSACTIONS, header.transactions_root.as_bytes()),
                    (TYPE_EXTENSION, header.extension_root.as_bytes()),
                ] {
                    let section_id = compute_section_id(type_byte, header_id, root);
                    sh_idx.insert(section_id.as_slice(), height)?;
                }
            }

            if let Some((height, ref score)) = new_best {
                let old_best_height = cs_meta.best_header_height;

                let mut cs = cs_meta.clone();
                cs.best_header_id = *header_id;
                cs.best_header_height = height;
                cs.best_header_score = score.clone();
                let mut chain_meta = write_txn.open_table(CHAIN_STATE_META)?;
                persist_header_chain_state(&mut chain_meta, &cs)?;

                let mut idx_table = write_txn.open_table(HEADER_CHAIN_INDEX)?;
                let new_chain = rewrite_best_chain_into_index(
                    &mut idx_table,
                    &header_meta_table,
                    *header_id,
                    height,
                    old_best_height,
                )?;
                put_first_in_height_index(&mut height_idx, &new_chain)?;
            }
        }
        write_txn.commit()?;

        if let Some((height, score)) = new_best {
            cs_meta.best_header_id = *header_id;
            cs_meta.best_header_height = height;
            cs_meta.best_header_score = score;
        }
        Ok(())
    }
}

/// The prune-guarded insert behind every typed section write: the section
/// bytes into `BLOCK_SECTIONS` and its type into `MODIFIER_TYPE_INDEX`,
/// unless the sentinel is above one and the section's
/// `SECTION_HEIGHT_INDEX` height is missing or below it
/// ([`StateError::PrunedSection`]).
fn insert_block_section_in_txn(
    write_txn: &redb::WriteTransaction,
    modifier_id: &[u8; 32],
    section_bytes: &[u8],
    section_type: u8,
) -> Result<(), StateError> {
    // Sentinel guard — read sentinel + section-height INSIDE
    // the write_txn so a concurrent persist worker that's
    // advancing the sentinel can't race the check-then-write.
    // Gate fires whenever `sentinel > 1` (sentinel-based, not
    // `blocks_to_keep > 0`): the sentinel is also written by
    // `install_snapshot_state` and `apply_popow_proof`, so a
    // Mode 2 / NiPoPoW-bootstrapped archive node also needs
    // the resurrection guard. A fresh archive-from-genesis
    // store reads sentinel = 1 (default) and the gate is
    // inert.
    let sentinel: u32 = {
        let meta = write_txn.open_table(STATE_META)?;
        let bytes_opt = meta
            .get(MINIMAL_FULL_BLOCK_HEIGHT_KEY)?
            .map(|g| g.value().to_vec());
        drop(meta);
        match bytes_opt {
            Some(bytes) => {
                if bytes.len() != 4 {
                    return Err(StateError::DbCorruption {
                        table: "state_meta",
                        key: hex::encode(MINIMAL_FULL_BLOCK_HEIGHT_KEY.as_bytes()),
                        reason: format!(
                            "minimal_full_block_height payload has unexpected length: {}",
                            bytes.len()
                        ),
                    });
                }
                let mut buf = [0u8; 4];
                buf.copy_from_slice(&bytes);
                u32::from_le_bytes(buf)
            }
            None => 1,
        }
    };
    if sentinel > 1 {
        // Section height — tombstone-retained by eviction so
        // sub-sentinel resurrection attempts are detected
        // post-eviction (see delete_block_sections_at_height_in_txn).
        // Fail-CLOSED on Ok(None): the boot backfill gate
        // makes SECTION_HEIGHT_INDEX complete
        // when sentinel > 1, so an unindexed section is
        // either an orphan or an attacker direct-write
        // attempt — either way, reject.
        let section_height: Option<u32> = match write_txn.open_table(SECTION_HEIGHT_INDEX) {
            Ok(t) => t.get(modifier_id.as_slice())?.map(|g| g.value()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.into()),
        };
        match section_height {
            Some(height) if height >= sentinel => {}
            Some(height) => {
                return Err(StateError::PrunedSection {
                    section_id: hex::encode(modifier_id),
                    section_height: height,
                    sentinel,
                });
            }
            None => {
                return Err(StateError::PrunedSection {
                    section_id: hex::encode(modifier_id),
                    section_height: 0,
                    sentinel,
                });
            }
        }
    }
    {
        let mut table = write_txn.open_table(BLOCK_SECTIONS)?;
        table.insert(modifier_id.as_slice(), section_bytes)?;
    }
    {
        let mut idx = write_txn.open_table(MODIFIER_TYPE_INDEX)?;
        idx.insert(modifier_id.as_slice(), section_type)?;
    }
    Ok(())
}

/// Write the AD proof of a block in the transaction that applies the block.
/// A proof the prune guard refuses is left out: the block does not need it.
pub(crate) fn insert_ad_proofs_in_txn(
    write_txn: &redb::WriteTransaction,
    section_id: &[u8; 32],
    section_bytes: &[u8],
) -> Result<(), StateError> {
    match insert_block_section_in_txn(
        write_txn,
        section_id,
        section_bytes,
        ergo_ser::modifier_id::TYPE_AD_PROOFS,
    ) {
        Err(error @ StateError::PrunedSection { .. }) => {
            tracing::debug!(%error, "left out the AD proof of an applied block");
            Ok(())
        }
        result => result,
    }
}

/// One header entry in a [`ClearInvalidReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearedHeaderEntry {
    pub id: String,
    pub height: u32,
}

/// Best-header pointer summary before or after clearing invalid marks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BestHeaderEntry {
    pub id: String,
    pub height: u32,
    /// Cumulative difficulty score formatted as a decimal string.
    pub score: String,
}

/// JSON report produced by clearing durable full-block-validation marks
/// (`pow_validity == 3` -> `1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearInvalidReport {
    pub header_id: String,
    pub dry_run: bool,
    pub report_only: Option<String>,
    pub cleared: Vec<ClearedHeaderEntry>,
    pub skipped_pow_invalid: Vec<ClearedHeaderEntry>,
    pub old_best_header: BestHeaderEntry,
    pub new_best_header: BestHeaderEntry,
}

struct ClearInvalidPlan {
    // Highest-work header in the affected branch, even if it loses to the incumbent.
    branch_tip: ([u8; 32], u32, Vec<u8>),
    fork_height: Option<u32>,
    report_only: Option<String>,
    cs_before: ChainStateMeta,
    cleared: Vec<([u8; 32], u32)>,
    skipped_pow_invalid: Vec<([u8; 32], u32)>,
    new_best: ([u8; 32], u32, Vec<u8>),
}

impl ClearInvalidPlan {
    fn into_report(self, header_id: [u8; 32], dry_run: bool) -> ClearInvalidReport {
        let old_best_header = BestHeaderEntry {
            id: hex::encode(self.cs_before.best_header_id),
            height: self.cs_before.best_header_height,
            score: BigUint::from_bytes_be(&self.cs_before.best_header_score).to_string(),
        };
        let new_best_header = BestHeaderEntry {
            id: hex::encode(self.new_best.0),
            height: self.new_best.1,
            score: BigUint::from_bytes_be(&self.new_best.2).to_string(),
        };
        ClearInvalidReport {
            header_id: hex::encode(header_id),
            dry_run,
            report_only: self.report_only,
            cleared: self
                .cleared
                .into_iter()
                .map(|(id, height)| ClearedHeaderEntry {
                    id: hex::encode(id),
                    height,
                })
                .collect(),
            skipped_pow_invalid: self
                .skipped_pow_invalid
                .into_iter()
                .map(|(id, height)| ClearedHeaderEntry {
                    id: hex::encode(id),
                    height,
                })
                .collect(),
            old_best_header,
            new_best_header,
        }
    }
}

fn get_meta_from_table<T>(table: &T, id: &[u8; 32]) -> Result<Option<HeaderMeta>, StateError>
where
    T: ReadableTable<&'static [u8], &'static [u8]>,
{
    match table.get(id.as_slice())? {
        Some(guard) => HeaderMeta::deserialize(guard.value())
            .map(Some)
            .map_err(|e| StateError::DbCorruption {
                table: "header_meta",
                key: hex::encode(id),
                reason: e.to_string(),
            }),
        None => Ok(None),
    }
}

/// Upward mirror of `loop_best_header_down`: pick the highest-score valid
/// header after `cleared_set` transitions from `pow_validity = 3` to `1`.
///
/// Considers:
/// 1. The current `best_header` in `cs_before`,
/// 2. Every header in `cleared` (regardless of height, covering shorter
///    higher-work branches), and
/// 3. Any header in `HEADERS_BY_HEIGHT` above `cs_before.best_header_height`
///    whose effective validity is `1` and whose ancestry chains back to valid
///    headers without crossing any invalid (`2` or `3`) header.
fn select_best_header_up<M, H>(
    meta_table: &M,
    height_idx: Option<&H>,
    cs_before: &ChainStateMeta,
    cleared_set: &HashSet<[u8; 32]>,
    cleared: &[([u8; 32], u32, Vec<u8>)],
) -> Result<([u8; 32], u32, Vec<u8>), StateError>
where
    M: ReadableTable<&'static [u8], &'static [u8]>,
    H: ReadableTable<u64, &'static [u8]>,
{
    let mut best_id = cs_before.best_header_id;
    let mut best_height = cs_before.best_header_height;
    let mut best_score_bytes = if cs_before.best_header_score.is_empty() {
        vec![0]
    } else {
        cs_before.best_header_score.clone()
    };
    let mut best_score = BigUint::from_bytes_be(&best_score_bytes);

    for (id, height, score_bytes) in cleared {
        let score = BigUint::from_bytes_be(score_bytes);
        if score > best_score || (best_height == 0 && best_id == [0u8; 32]) {
            best_id = *id;
            best_height = *height;
            best_score = score;
            best_score_bytes = if score_bytes.is_empty() {
                vec![0]
            } else {
                score_bytes.clone()
            };
        }
    }

    let base_height = cs_before.best_header_height;
    if let Some(h_idx) = height_idx {
        let mut prev_height: Option<u32> = None;
        let mut valid_prev: HashSet<[u8; 32]> = HashSet::new();
        for entry in h_idx.range((u64::from(base_height) + 1)..)? {
            let (k, v) = entry?;
            let h = u32::try_from(k.value()).map_err(|_| StateError::DbCorruption {
                table: "headers_by_height",
                key: hex::encode(k.value().to_be_bytes()),
                reason: format!("height key {} overflows u32", k.value()),
            })?;
            let ids = parse_height_index_bytes(h, v.value())?;
            let mut valid_cur: HashSet<[u8; 32]> = HashSet::new();
            for id in ids {
                let Some(meta) = get_meta_from_table(meta_table, &id)? else {
                    continue;
                };
                let is_cleared = cleared_set.contains(&id);
                if !is_cleared && meta.pow_validity != 1 {
                    continue;
                }
                let parent_ok = if is_cleared || (meta.parent_id == [0u8; 32] && h == 1) {
                    true
                } else if h == base_height + 1 {
                    cleared_set.contains(&meta.parent_id)
                        || get_meta_from_table(meta_table, &meta.parent_id)?
                            .is_some_and(|p| p.pow_validity == 1)
                } else {
                    prev_height == Some(h - 1) && valid_prev.contains(&meta.parent_id)
                };
                if !parent_ok {
                    continue;
                }
                valid_cur.insert(id);
                let score = BigUint::from_bytes_be(&meta.cumulative_score);
                if score > best_score || (best_height == 0 && best_id == [0u8; 32]) {
                    best_id = id;
                    best_height = h;
                    best_score = score;
                    best_score_bytes = if meta.cumulative_score.is_empty() {
                        vec![0]
                    } else {
                        meta.cumulative_score
                    };
                }
            }
            prev_height = Some(h);
            valid_prev = valid_cur;
        }
    }

    Ok((best_id, best_height, best_score_bytes))
}

/// Plan a clear-invalid operation over a single read transaction without
/// writing anything.
fn plan_clear_invalid_in_read_txn(
    read_txn: &ReadTransaction,
    header_id: [u8; 32],
) -> Result<ClearInvalidPlan, StateError> {
    let meta_table = match read_txn.open_table(HEADER_META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => {
            return Err(StateError::ClearInvalidRefused {
                reason: format!("header {} is not stored", hex::encode(header_id)),
            });
        }
        Err(e) => return Err(e.into()),
    };

    let start_meta = get_meta_from_table(&meta_table, &header_id)?.ok_or_else(|| {
        StateError::ClearInvalidRefused {
            reason: format!("header {} is not stored", hex::encode(header_id)),
        }
    })?;

    let cs_before = preflight::chain_state(read_txn)?;

    match start_meta.pow_validity {
        1 => {
            // Already valid — idempotent no-op, nothing to clear and nothing written.
            let best = (
                cs_before.best_header_id,
                cs_before.best_header_height,
                cs_before.best_header_score.clone(),
            );
            return Ok(ClearInvalidPlan {
                fork_height: None,
                report_only: None,
                cs_before,
                cleared: Vec::new(),
                skipped_pow_invalid: Vec::new(),
                branch_tip: best.clone(),
                new_best: best,
            });
        }
        2 => {
            return Err(StateError::ClearInvalidRefused {
                reason: format!(
                    "header {} at height {} is marked PoW-invalid (pow_validity=2) and cannot be cleared",
                    hex::encode(header_id),
                    start_meta.height,
                ),
            });
        }
        3 => {}
        other => {
            return Err(StateError::ClearInvalidRefused {
                reason: format!(
                    "header {} at height {} is not marked full-block invalid (pow_validity={other})",
                    hex::encode(header_id),
                    start_meta.height,
                ),
            });
        }
    }

    let height_idx = read_txn.open_table(HEADERS_BY_HEIGHT)?;
    if !read_height_index_ids(&height_idx, start_meta.height)?.contains(&header_id) {
        return Err(preflight::refused("missing start header in height index"));
    }

    // Walk forward from `header_id` height by height. Clear descendants marked
    // 3; skip descendants marked 2 (and stop descending into their subtrees so
    // their own descendants remain marked).
    let mut cleared_set: HashSet<[u8; 32]> = HashSet::from([header_id]);
    let mut cleared_with_scores: Vec<([u8; 32], u32, Vec<u8>)> = vec![(
        header_id,
        start_meta.height,
        start_meta.cumulative_score.clone(),
    )];
    let mut skipped_set: HashSet<[u8; 32]> = HashSet::new();
    let mut skipped_pow_invalid: Vec<([u8; 32], u32)> = Vec::new();

    {
        let mut parents = cleared_set.clone();
        let mut h = start_meta.height.checked_add(1);
        while let Some(height) = h {
            let mut children = HashSet::new();
            for id in read_height_index_ids(&height_idx, height)? {
                if cleared_set.contains(&id) || skipped_set.contains(&id) {
                    continue;
                }
                let Some(meta) = get_meta_from_table(&meta_table, &id)? else {
                    continue;
                };
                if !parents.contains(&meta.parent_id) {
                    continue;
                }
                if meta.height != height {
                    return Err(preflight::refused("inconsistent descendant height"));
                }
                match meta.pow_validity {
                    3 => {
                        cleared_set.insert(id);
                        cleared_with_scores.push((id, meta.height, meta.cumulative_score));
                        children.insert(id);
                    }
                    2 => {
                        skipped_set.insert(id);
                        skipped_pow_invalid.push((id, meta.height));
                    }
                    _ => {}
                }
            }
            if children.is_empty() {
                break;
            }
            parents = children;
            h = height.checked_add(1);
        }
    }

    let new_best = select_best_header_up(
        &meta_table,
        Some(&height_idx),
        &cs_before,
        &cleared_set,
        &cleared_with_scores,
    )?;

    // Iterate in reverse so equal scores retain the first candidate, just
    // as in the upward selection above. The start header is always present.
    let branch_tip = cleared_with_scores
        .iter()
        .rev()
        .max_by_key(|(_, _, bytes)| BigUint::from_bytes_be(bytes))
        .expect("nonempty clear includes start header")
        .clone();
    let cleared = cleared_with_scores
        .into_iter()
        .map(|(id, height, _)| (id, height))
        .collect();

    Ok(ClearInvalidPlan {
        branch_tip,
        fork_height: None,
        report_only: None,
        cs_before,
        cleared,
        skipped_pow_invalid,
        new_best,
    })
}

/// Remove the `HEADER_CHAIN_INDEX` rows above `height`.
fn remove_index_rows_above(
    idx: &mut redb::Table<'_, u64, &'static [u8]>,
    height: u32,
) -> Result<(), StateError> {
    let stale: Vec<u64> = idx
        .range((u64::from(height) + 1)..)?
        .map(|entry| entry.map(|(k, _)| k.value()))
        .collect::<Result<_, _>>()?;
    for h in stale {
        idx.remove(h)?;
    }
    Ok(())
}

/// Lowest height from which every header is stored.
fn dense_floor(chain: &ChainStateMeta) -> u32 {
    match chain.header_availability {
        HeaderAvailability::Dense => 1,
        HeaderAvailability::PoPowSparse {
            dense_from_height, ..
        } => dense_from_height.max(1),
    }
}

/// Update `HEADER_CHAIN_INDEX` and `HEADERS_BY_HEIGHT` to point to the new
/// best-header tip after a branch was invalidated or cleared.
///
/// Unlike `rewrite_best_chain_into_index` alone, callers first prune any stale
/// `HEADER_CHAIN_INDEX` rows above `old_best_height` (left behind by
/// `invalidate_validation_branch`) and promote every walked height in
/// `HEADERS_BY_HEIGHT` so an intervening fork cannot trap the backward walk on
/// a stale row above `old_best_height`.
fn repoint_best_header_indexes<'txn>(
    idx: &mut redb::Table<'txn, u64, &'static [u8]>,
    height_idx: &mut redb::Table<'txn, u64, &'static [u8]>,
    meta: &redb::Table<'txn, &'static [u8], &'static [u8]>,
    new_best_id: [u8; 32],
    new_best_height: u32,
    old_best_height: u32,
    dense_floor: u32,
) -> Result<(), StateError> {
    let mut walked: Vec<(u32, [u8; 32])> = Vec::new();
    let mut cur_id = new_best_id;
    let mut cur_height = new_best_height;
    let fork_point: u32;

    loop {
        let current_meta =
            get_meta_from_table(meta, &cur_id)?.ok_or_else(|| StateError::DbCorruption {
                table: "header_meta",
                key: hex::encode(cur_id),
                reason: "repoint_best_header_indexes: row missing during walk".into(),
            })?;
        if current_meta.height != cur_height {
            return Err(StateError::DbCorruption {
                table: "header_meta",
                key: hex::encode(cur_id),
                reason: format!(
                    "repoint_best_header_indexes: height mismatch (expected {cur_height}, \
                     HEADER_META says {})",
                    current_meta.height,
                ),
            });
        }

        let existing_matches = idx
            .get(u64::from(cur_height))?
            .is_some_and(|g| g.value() == cur_id.as_slice());
        if existing_matches {
            fork_point = cur_height;
            break;
        }

        walked.push((cur_height, cur_id));
        if cur_height <= dense_floor {
            fork_point = dense_floor.saturating_sub(1);
            break;
        }

        cur_id = current_meta.parent_id;
        cur_height -= 1;
    }

    let upper = old_best_height.max(new_best_height);
    for h in (fork_point + 1)..=upper {
        idx.remove(u64::from(h))?;
    }
    for &(h, id) in walked.iter().rev() {
        idx.insert(u64::from(h), id.as_slice())?;
        promote_to_height_index_slot_0(height_idx, h, &id)?;
    }
    Ok(())
}

fn checked_plan(
    tx: &ReadTransaction,
    id: [u8; 32],
    keep_versions: Option<u32>,
    dry_run: bool,
) -> Result<ClearInvalidPlan, StateError> {
    let mut plan = plan_clear_invalid_in_read_txn(tx, id)?;
    if !plan.cleared.is_empty() {
        preflight::check(tx, &mut plan, keep_versions)?;
        if !dry_run {
            if let Some(reason) = plan.report_only {
                return Err(preflight::refused(reason));
            }
        }
    }
    Ok(plan)
}

/// Preview clearing durable full-block-validation marks over a read-only
/// transaction. Writes nothing.
pub(crate) fn preview_clear_invalid_in_read_txn(
    read_txn: &ReadTransaction,
    header_id: [u8; 32],
    keep_versions: Option<u32>,
) -> Result<ClearInvalidReport, StateError> {
    let plan = checked_plan(read_txn, header_id, keep_versions, true)?;
    Ok(plan.into_report(header_id, true))
}

/// Internal outcome of [`clear_invalid_in_db`] so `StateStore` can mirror a
/// committed `best_header` update and drop cleared ids from `session_invalids`.
pub(crate) struct ClearInvalidOutcome {
    pub(crate) report: ClearInvalidReport,
    pub(crate) committed_chain_state: Option<ChainStateMeta>,
    pub(crate) cleared_ids: Vec<[u8; 32]>,
}

/// Clear durable full-block-validation marks (`pow_validity == 3` -> `1`) on
/// `header_id` and its `3`-marked descendants, recomputing `best_header` in
/// the same redb write transaction. Never touches `best_full_block_*`, UTXO
/// state, or applied blocks.
pub(crate) fn clear_invalid_in_db(
    db: &Database,
    header_id: [u8; 32],
    dry_run: bool,
    keep_versions: Option<u32>,
) -> Result<ClearInvalidOutcome, StateError> {
    let plan = {
        let read_txn = db.begin_read()?;
        checked_plan(&read_txn, header_id, keep_versions, dry_run)?
    };

    if dry_run || plan.cleared.is_empty() {
        return Ok(ClearInvalidOutcome {
            report: plan.into_report(header_id, dry_run),
            committed_chain_state: None,
            cleared_ids: Vec::new(),
        });
    }

    // Plan again from a snapshot taken while holding the write transaction:
    // redb admits one writer at a time, so no other commit can land between
    // this plan and the write below.
    let write_txn = crate::begin_write_qr(db)?;
    let plan = {
        let read_txn = db.begin_read()?;
        checked_plan(&read_txn, header_id, keep_versions, dry_run)?
    };
    commit_clear(write_txn, header_id, plan)
}

fn commit_clear(
    write_txn: redb::WriteTransaction,
    header_id: [u8; 32],
    plan: ClearInvalidPlan,
) -> Result<ClearInvalidOutcome, StateError> {
    if plan.cleared.is_empty() {
        write_txn.abort()?;
        return Ok(ClearInvalidOutcome {
            report: plan.into_report(header_id, false),
            committed_chain_state: None,
            cleared_ids: Vec::new(),
        });
    }

    let cleared_ids: Vec<[u8; 32]> = plan.cleared.iter().map(|&(id, _)| id).collect();
    let (new_best_id, new_best_height, ref new_best_score) = plan.new_best;
    let best_changed = new_best_id != plan.cs_before.best_header_id
        || new_best_height != plan.cs_before.best_header_height
        || *new_best_score != plan.cs_before.best_header_score;

    let mut committed_cs = None;
    {
        let mut meta_table = write_txn.open_table(HEADER_META)?;
        for &(id, _) in &plan.cleared {
            let mut meta =
                get_meta_from_table(&meta_table, &id)?.ok_or_else(|| StateError::DbCorruption {
                    table: "header_meta",
                    key: hex::encode(id),
                    reason: "clear_invalid_branch: header disappeared inside transaction".into(),
                })?;
            meta.pow_validity = 1;
            meta_table.insert(id.as_slice(), meta.serialize().as_slice())?;
        }

        if best_changed {
            let mut cs_after = plan.cs_before.clone();
            cs_after.best_header_id = new_best_id;
            cs_after.best_header_height = new_best_height;
            cs_after.best_header_score = new_best_score.clone();

            let mut cs_table = write_txn.open_table(CHAIN_STATE_META)?;
            persist_header_chain_state(&mut cs_table, &cs_after)?;

            if new_best_height > 0 {
                let mut idx_table = write_txn.open_table(HEADER_CHAIN_INDEX)?;
                let mut height_idx = write_txn.open_table(HEADERS_BY_HEIGHT)?;
                remove_index_rows_above(&mut idx_table, plan.cs_before.best_header_height)?;
                repoint_best_header_indexes(
                    &mut idx_table,
                    &mut height_idx,
                    &meta_table,
                    new_best_id,
                    new_best_height,
                    plan.cs_before.best_header_height,
                    dense_floor(&plan.cs_before),
                )?;
            }
            committed_cs = Some(cs_after);
        } else {
            // Best header unchanged: rows above it in the canonical index are
            // left over from the invalidation and name no best-chain header.
            // Orphan records in HEADERS_BY_HEIGHT stay.
            let mut idx_table = write_txn.open_table(HEADER_CHAIN_INDEX)?;
            remove_index_rows_above(&mut idx_table, new_best_height)?;
        }
    }
    write_txn.commit()?;

    Ok(ClearInvalidOutcome {
        report: plan.into_report(header_id, false),
        committed_chain_state: committed_cs,
        cleared_ids,
    })
}

#[cfg(test)]
mod metadata_ownership_tests {
    use super::*;

    // ----- error paths -----

    #[test]
    fn header_publication_preserves_only_committed_full_block_tip() {
        let directory = tempfile::tempdir().unwrap();
        let db = Database::create(directory.path().join("ownership.redb")).unwrap();
        let mut committed = crate::chain::ChainState::empty().to_persisted();
        committed.best_full_block_height = 7;
        committed.best_full_block_id = [7; 32];
        let initial = db.begin_write().unwrap();
        initial
            .open_table(CHAIN_STATE_META)
            .unwrap()
            .insert("chain_state", committed.serialize().as_slice())
            .unwrap();
        initial.commit().unwrap();
        // Foreground state leads the queued AVL commit by one block.
        let mut proposed = committed.clone();
        proposed.best_full_block_height = 8;
        proposed.best_full_block_id = [8; 32];
        proposed.best_header_height = 100;
        proposed.best_header_id = [100; 32];
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(CHAIN_STATE_META).unwrap();
            persist_header_chain_state(&mut table, &proposed).unwrap();
        }
        write.commit().unwrap();
        let read = db.begin_read().unwrap();
        let table = read.open_table(CHAIN_STATE_META).unwrap();
        let result =
            ChainStateMeta::deserialize(table.get("chain_state").unwrap().unwrap().value())
                .unwrap();
        assert_eq!(result.best_full_block_height, 7);
        assert_eq!(result.best_full_block_id, [7; 32]);
        assert_eq!(result.best_header_height, 100);
    }
}
