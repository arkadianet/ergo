//! Shared read handle to chain state for concurrent readers.
//!
//! Cloning a `ChainStoreReader` is cheap — it shares the same redb
//! `Database` via `Arc`. Each method opens a fresh read transaction, so
//! holders can read in parallel without coordination.
//!
//! Trade-off vs. `StateStore`'s read methods: this handle does **not**
//! see writes that are buffered in `batch_headers` / `batch_meta` and
//! not yet committed. Readers may briefly miss the very-tip header
//! during the window between batch buffering and commit. For id-keyed
//! lookups against historical heights this is irrelevant; for tip-only
//! reads, prefer the snapshot path. Only the explicit serving methods
//! consult the bounded queue of verified downloads before reading redb.

use redb::ReadableDatabase;
use std::sync::Arc;

use redb::Database;

use crate::avl::node::NULL_NODE;
use crate::chain::{ChainStateMeta, HeaderMeta};
use crate::store::{
    difficulty_headers_needed, header_ids_best_first, sections, CommittedSnapshot, PopowByIdLookup,
    PopowMissingAt, StateError, CHAIN_INDEX, CHAIN_STATE_META, HEADERS, HEADER_CHAIN_INDEX,
    HEADER_META, STATE_META,
};
use crate::tree_files::{NodeReader, TreeFiles};

pub(crate) fn applied_header_id_in_txn(
    txn: &redb::ReadTransaction,
    height: u32,
) -> Result<Option<[u8; 32]>, StateError> {
    let table = match txn.open_table(CHAIN_INDEX) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    applied_header_id_in_table(&table, height)
}

pub(crate) fn applied_header_id_in_table(
    table: &redb::ReadOnlyTable<u64, &'static [u8]>,
    height: u32,
) -> Result<Option<[u8; 32]>, StateError> {
    match table.get(u64::from(height))? {
        Some(row) => row
            .value()
            .try_into()
            .map(Some)
            .map_err(|_| StateError::DbCorruption {
                table: "chain_index",
                key: hex::encode(u64::from(height).to_be_bytes()),
                reason: format!("row has len {} (expected 32)", row.value().len()),
            }),
        None => Ok(None),
    }
}

/// Shared read handle over the chain state. Cloning is cheap — the
/// underlying redb [`Database`] is shared via `Arc`, and every method
/// opens its own read transaction so concurrent readers are
/// independent.
#[derive(Clone)]
pub struct ChainStoreReader {
    db: Arc<Database>,
    /// The state tree of `db`; not there if only the database was opened.
    tree_files: Option<Arc<TreeFiles>>,
    block_files: Option<Arc<crate::block_files::BlockFiles>>,
    offline_path: Option<std::path::PathBuf>,
}

/// Committed best-full-block tip `(height, id)` decoded from `chain_state_meta`,
/// read from a caller-supplied snapshot. Returns `None` when no chain has been
/// written (fresh DB or unmaterialized table).
///
/// Lets a caller read the tip from the SAME redb read transaction as other
/// tables (e.g. wallet/scan boxes), so a value computed against the tip —
/// confirmations = tip − inclusion_height — uses a consistent snapshot and
/// can't go negative because a block committed between two separate reads.
pub fn committed_tip_in(
    read_txn: &redb::ReadTransaction,
) -> Result<Option<(u32, [u8; 32])>, StateError> {
    let table = match read_txn.open_table(CHAIN_STATE_META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let bytes = match table.get("chain_state")? {
        Some(g) => g.value().to_vec(),
        None => return Ok(None),
    };
    let meta = ChainStateMeta::deserialize(&bytes).map_err(|e| StateError::DbCorruption {
        table: "chain_state_meta",
        key: hex::encode(b"chain_state"),
        reason: format!("decode: {e}"),
    })?;
    Ok(Some((meta.best_full_block_height, meta.best_full_block_id)))
}

/// Applied-chain IDs and full-block tip from one committed read transaction.
/// Used to recheck a bounded local mining ledger after reorgs.
#[derive(Debug, Clone)]
pub struct AppliedChainLookup {
    pub tip_height: u32,
    pub tip_id: [u8; 32],
    pub blocks: Vec<(u32, Option<[u8; 32]>)>,
}

impl ChainStoreReader {
    /// Resolve at most 128 applied-chain heights and the committed full tip
    /// atomically. The header-chain index is deliberately not used: a known
    /// header or fork is not evidence that its block is applied.
    pub fn applied_chain_at_heights(
        &self,
        heights: &[u32],
    ) -> Result<Option<AppliedChainLookup>, StateError> {
        if heights.len() > 128 {
            return Err(StateError::InvalidPrecondition {
                what: "at most 128 mining ledger heights may be queried",
            });
        }
        let read = self.db.begin_read()?;
        let Some((tip_height, tip_id)) = committed_tip_in(&read)? else {
            return Ok(None);
        };
        let table = match read.open_table(CHAIN_INDEX) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut blocks = Vec::with_capacity(heights.len());
        for &height in heights {
            let id = if height > tip_height {
                None
            } else {
                match table.get(height as u64)? {
                    Some(value) => {
                        let bytes = value.value();
                        let id: [u8; 32] =
                            bytes.try_into().map_err(|_| StateError::DbCorruption {
                                table: "chain_index",
                                key: hex::encode((height as u64).to_be_bytes()),
                                reason: format!("row has len {} (expected 32)", bytes.len()),
                            })?;
                        Some(id)
                    }
                    None => None,
                }
            };
            blocks.push((height, id));
        }
        Ok(Some(AppliedChainLookup {
            tip_height,
            tip_id,
            blocks,
        }))
    }

    /// The sync executor can also use verified deliveries. Check them
    /// first so that a concurrent publish cannot leave a gap between
    /// retirement in memory and the read snapshot below.
    pub fn sections_available_for_apply(&self, ids: &[[u8; 32]]) -> Result<bool, StateError> {
        if let Some(files) = &self.block_files {
            let missing = files.missing_downloads(ids);
            return if missing.is_empty() {
                Ok(true)
            } else {
                self.block_sections_exist(&missing)
            };
        }
        self.block_sections_exist(ids)
    }

    /// Check full-block availability in one committed snapshot.
    pub fn block_sections_exist(&self, ids: &[[u8; 32]]) -> Result<bool, StateError> {
        let _pin = self.block_files.as_ref().map(|f| f.pin());
        let txn = self.db.begin_read()?;
        let table = match sections::open_with(&txn, self.block_files.as_deref()) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        table.contains_all(ids)
    }
    /// Construct from an `Arc<Database>` shared with the owning
    /// [`crate::store::StateStore`]. Crate-private so external callers
    /// always go through `StateStore::reader()`.
    pub(crate) fn new(db: Arc<Database>) -> Self {
        Self::new_from_db(db)
    }

    /// Read the committed [`ChainStateMeta`] row — `None` before the
    /// first chain-state commit (fresh store). One consistent read:
    /// callers that need both the best-header height and the
    /// [`crate::chain::HeaderAvailability`] mode (e.g. the NiPoPoW REST
    /// serve path) should take both from a single call rather than
    /// mixing sources read at different times.
    pub fn chain_state_meta(&self) -> Result<Option<ChainStateMeta>, StateError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(CHAIN_STATE_META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let bytes = match table.get("chain_state")? {
            Some(g) => g.value().to_vec(),
            None => return Ok(None),
        };
        let meta = ChainStateMeta::deserialize(&bytes).map_err(|e| StateError::DbCorruption {
            table: "chain_state_meta",
            key: hex::encode(b"chain_state"),
            reason: format!("decode: {e}"),
        })?;
        Ok(Some(meta))
    }

    /// Public constructor for callers that already hold an `Arc<Database>`
    /// (e.g. the wallet writer task's `ChainStateAccessorImpl`, which holds
    /// `Arc<redb::Database>` from `StateStore::db_arc()`).
    pub fn new_from_db(db: Arc<Database>) -> Self {
        let tree_files = crate::redb_util::tree_files_of(&db);
        let block_files = crate::block_files::of(&db);
        Self {
            db,
            tree_files,
            block_files,
            offline_path: None,
        }
    }

    /// Open the section files of an exclusively locked offline database.
    /// This path only inspects the published prefix. It does not run
    /// block writer recovery.
    pub fn offline(db: Arc<Database>, path: &std::path::Path) -> Result<Self, StateError> {
        let mut reader = Self::new_from_db(db);
        if reader.block_files.is_none() {
            reader.block_files =
                crate::block_files::BlockFiles::offline(&reader.db.begin_read()?, path)?;
        }
        reader.offline_path = Some(path.to_owned());
        Ok(reader)
    }

    /// Conservative anchor for publishing derived files without forcing
    /// a state flush. It can trail a visible light commit. Check the ID
    /// against the same applied-chain snapshot used for publication.
    pub fn durable_applied_tip(&self) -> Option<(u32, [u8; 32])> {
        let block = self.tree_files.as_ref()?.durable_block()?;
        Some((block.height, block.header_id))
    }

    /// Open a [`CommittedSnapshot`] over the committed state — the
    /// single-read-transaction view the off-loop mining-candidate engine
    /// builds from. Returns `Ok(None)` for a store with no committed state.
    ///
    /// This is the off-loop opener (the `StateStore::committed_snapshot`
    /// twin) usable from any holder of this cheap `Clone + Send + Sync`
    /// handle. The snapshot reflects the last redb commit, which can trail
    /// the in-memory applied tip by the persist-pipeline depth; callers
    /// compare `best_full_block_id()` to their expected parent and retry.
    pub fn committed_snapshot(&self) -> Result<Option<CommittedSnapshot>, StateError> {
        CommittedSnapshot::open_with_blocks(
            &self.db,
            self.block_files.clone(),
            self.offline_path.as_deref(),
        )
    }

    /// Committed best-full-block tip, read directly from `chain_state_meta`.
    ///
    /// Returns `None` when no chain has been written yet (fresh DB pre-genesis,
    /// or the table hasn't been materialized). The reader path opens its own
    /// fresh redb txn — matching the rest of this struct's snapshot caveat.
    /// Used by the indexer's chain-source adapter to drive its tip-poll.
    pub fn committed_tip(&self) -> Result<Option<(u32, [u8; 32])>, StateError> {
        let read_txn = self.db.begin_read()?;
        committed_tip_in(&read_txn)
    }

    pub fn committed_block_id_at_height(
        &self,
        height: u32,
    ) -> Result<Option<[u8; 32]>, StateError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(crate::store::CHAIN_INDEX) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let Some(value) = table.get(height as u64)? else {
            return Ok(None);
        };
        let bytes = value.value();
        if bytes.len() != 32 {
            return Err(StateError::DbCorruption {
                table: "chain_index",
                key: height.to_string(),
                reason: format!("row has len {} (expected 32)", bytes.len()),
            });
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(bytes);
        Ok(Some(id))
    }

    pub fn minimal_full_block_height(&self) -> Result<u32, StateError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(STATE_META) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(1),
            Err(error) => return Err(error.into()),
        };
        let Some(value) = table.get("minimal_full_block_height_v1")? else {
            return Ok(1);
        };
        let bytes = value.value();
        if bytes.len() != 4 {
            return Err(StateError::DbCorruption {
                table: "state_meta",
                key: "minimal_full_block_height_v1".to_string(),
                reason: format!("row has len {} (expected 4)", bytes.len()),
            });
        }
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    /// Reads the wallet rescan block at `height` from one committed snapshot.
    #[allow(clippy::type_complexity)]
    pub fn wallet_block_txs_at_height(
        &self,
        height: u32,
    ) -> Result<
        Option<([u8; 32], Vec<crate::wallet::OwnedBlockTxData>)>,
        crate::wallet::scan::RescanReadError,
    > {
        let _pin = self.block_files.as_ref().map(|f| f.pin());
        let read_txn = self.db.begin_read().map_err(|error| {
            crate::wallet::scan::RescanReadError::storage(
                height,
                crate::wallet::WalletStoreError::from(error),
            )
        })?;
        crate::store::block_txs_for_wallet_at_height_in_read_txn(
            &read_txn,
            self.block_files.as_deref(),
            height,
        )
    }

    /// Every header id known at a given height — best chain plus any
    /// validated orphans. Backs the Scala-compat `/blocks/at/{h}`
    /// route. First entry (when non-empty) is always the best-chain
    /// header id at `height`; subsequent entries are orphans.
    /// Mirrors Scala's `headerIdsAtHeight` in
    /// `HeadersProcessor.scala:274` and the `HEADERS_BY_HEIGHT`
    /// invariant documented on the table definition.
    pub fn header_ids_at_height_all(&self, height: u32) -> Result<Vec<[u8; 32]>, StateError> {
        header_ids_best_first(&self.db.begin_read()?, height)
    }

    /// Header identity on the applied full-block chain (independent of header run-ahead).
    pub fn applied_header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        let txn = self.db.begin_read()?;
        let table = match txn.open_table(CHAIN_INDEX) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let value = table.get(u64::from(height))?;
        value
            .map(|value| {
                value
                    .value()
                    .try_into()
                    .map_err(|_| StateError::DbCorruption {
                        table: "chain_index",
                        key: height.to_string(),
                        reason: "applied header id must be 32 bytes".into(),
                    })
            })
            .transpose()
    }

    /// Header ID on the canonical best-header chain at `height`. Returns
    /// `None` if the height is past the tip or no chain has been written.
    pub fn get_header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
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

    /// Header ID on the fully applied block chain. Header-only fork choice
    /// cannot replace this index; each call reads committed `CHAIN_INDEX`.
    pub fn get_applied_header_id_at_height(
        &self,
        height: u32,
    ) -> Result<Option<[u8; 32]>, StateError> {
        applied_header_id_in_txn(&self.db.begin_read()?, height)
    }

    /// Active voted-protocol parameters at `height` — the latest row in
    /// `voted_params` with key `≤ height`. `Ok(None)` when the table is
    /// empty (boot before genesis); after init the genesis row at key 0
    /// is always present, so post-init callers can treat `None` as a
    /// bug. Mirrors `StateStore::active_params_at` for read-only callers
    /// (`ergo-api` bridge) that hold a `ChainStoreReader`, not a
    /// `StateStore`.
    pub fn active_params_at(
        &self,
        height: u32,
    ) -> Result<Option<ergo_validation::ActiveProtocolParameters>, StateError> {
        let r = self.db.begin_read()?;
        Ok(crate::active_params::read_latest_at(&r, height)?)
    }

    /// Every `voted_params` row (one per epoch boundary, plus the genesis
    /// row at height 0), ascending by epoch-start height. The operator
    /// votes-history endpoint diffs consecutive rows to reconstruct the
    /// parameter-change timeline. Reads under a single read txn; the table
    /// is sparse (≤ one row per voting epoch), so the scan is cheap.
    pub fn voted_params_history(
        &self,
    ) -> Result<Vec<ergo_validation::ActiveProtocolParameters>, StateError> {
        let r = self.db.begin_read()?;
        Ok(crate::active_params::read_all(&r)?)
    }

    /// Serialized header bytes by header_id. Returns `None` if not present.
    /// Does not see headers that are still in `batch_headers` and not yet
    /// committed — sufficient for id-keyed historical lookups.
    pub fn get_header(&self, header_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(HEADERS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match table.get(header_id.as_slice())? {
            Some(guard) => Ok(Some(guard.value().to_vec())),
            None => Ok(None),
        }
    }

    /// Look up the modifier-type byte for a given id. Returns one of
    /// 101 (Header), 102 (BlockTransactions), 104 (ADProofs), 108
    /// (Extension), or `None` for unknown / pre-back-fill ids. Headers from
    /// peers are not tagged either: look for one with [`Self::get_header`].
    pub fn get_modifier_type(&self, id: &[u8; 32]) -> Result<Option<u8>, StateError> {
        let read_txn = self.db.begin_read()?;
        sections::modifier_type(&read_txn, id)
    }

    /// Serialized block-section bytes by modifier_id (NOT header_id).
    /// Section IDs come from `ergo_ser::modifier_id::ExpectedSections`.
    pub fn get_block_section(&self, modifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        let _pin = self.block_files.as_ref().map(|f| f.pin());
        let read_txn = self.db.begin_read()?;
        sections::read_with(&read_txn, self.block_files.as_deref(), modifier_id)
    }

    // Read the queue first. The writer releases its downloads after the
    // commit, so a miss must open a fresh snapshot. Check the prune floor
    // after copying a hit, outside the queue lock.
    fn for_serving<T>(
        &self,
        id: &[u8; 32],
        pending: impl FnOnce(&crate::block_files::Download) -> T,
        committed: impl FnOnce(&Self, &[u8; 32]) -> Result<Option<T>, StateError>,
    ) -> Result<Option<T>, StateError> {
        if let Some((height, value)) = self
            .block_files
            .as_ref()
            .and_then(|f| f.pending_value(id, pending))
        {
            let floor = self.minimal_full_block_height()?;
            return Ok((floor <= 1 || height >= floor).then_some(value));
        }
        committed(self, id)
    }

    /// Section bytes for public requests, including a tip that has been
    /// applied while its transaction waits to commit. Use
    /// [`Self::get_block_section`] for committed data only.
    pub fn section_for_serving(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        self.for_serving(id, |d| d.bytes.to_vec(), Self::get_block_section)
    }

    /// Modifier type with the same visibility as [`Self::section_for_serving`].
    pub fn modifier_type_for_serving(&self, id: &[u8; 32]) -> Result<Option<u8>, StateError> {
        self.for_serving(id, |d| d.kind, Self::get_modifier_type)
    }

    /// Scan a contiguous slice of `(height, header_id)` from the canonical
    /// best-header chain. Inclusive of both `lo` and `hi`; returns an empty
    /// vec if `hi < lo` or the range falls past the tip. Same caveat as
    /// `get_header_id_at_height`: does not see in-flight `batch_headers` writes.
    pub fn scan_header_chain_range(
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

    /// Header metadata by header_id (parent, height, score, validity).
    pub fn get_header_meta(&self, header_id: &[u8; 32]) -> Result<Option<HeaderMeta>, StateError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(HEADER_META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match table.get(header_id.as_slice())? {
            Some(guard) => HeaderMeta::deserialize(guard.value())
                .map(Some)
                .map_err(|e| StateError::DbCorruption {
                    table: "header_meta",
                    key: hex::encode(header_id),
                    reason: e.to_string(),
                }),
            None => Ok(None),
        }
    }

    // ---- NiPoPoW serve helpers ----

    /// Build a [`ergo_ser::popow_header::PoPowHeader`] for the given
    /// `header_id` — inner result type mirrors
    /// [`crate::store::PopowByIdLookup`] so the caller can distinguish
    /// not-found from corrupt-store.
    ///
    /// Mirrors `StateStore::popow_header_by_id_strict`. All reads go
    /// through `get_header` / `get_block_section` on `&self`; no write
    /// access is needed.
    fn popow_header_by_id_inner(
        &self,
        header_id: &[u8; 32],
    ) -> Result<PopowByIdLookup, StateError> {
        use ergo_primitives::reader::VlqReader;
        use ergo_ser::extension::read_extension;
        use ergo_ser::header::read_header;
        use ergo_validation::popow::algos::{build_popow_header, unpack_interlinks};

        let header_bytes = match self.get_header(header_id)? {
            Some(b) => b,
            None => return Ok(PopowByIdLookup::HeaderMissing),
        };
        let header = {
            let mut r = VlqReader::new(&header_bytes);
            read_header(&mut r).map_err(|e| StateError::DbCorruption {
                table: "headers",
                key: hex::encode(header_id),
                reason: format!("popow_header_by_id_inner: header decode: {e}"),
            })?
        };
        let extension_id = ergo_ser::modifier_id::compute_section_id(
            ergo_ser::modifier_id::TYPE_EXTENSION,
            header_id,
            header.extension_root.as_bytes(),
        );
        let ext_bytes = match self.get_block_section(&extension_id)? {
            Some(b) => b,
            None => return Ok(PopowByIdLookup::ExtensionMissing),
        };
        let extension = {
            let mut r = VlqReader::new(&ext_bytes);
            read_extension(&mut r).map_err(|e| StateError::DbCorruption {
                table: "block_sections",
                key: hex::encode(extension_id),
                reason: format!("popow_header_by_id_inner: extension decode: {e}"),
            })?
        };
        let extension_fields: Vec<(Vec<u8>, Vec<u8>)> = extension
            .fields
            .iter()
            .map(|f| (f.key.to_vec(), f.value.clone()))
            .collect();
        let interlinks =
            unpack_interlinks(&extension_fields).map_err(|e| StateError::DbCorruption {
                table: "block_sections",
                key: hex::encode(extension_id),
                reason: format!("popow_header_by_id_inner: unpack_interlinks: {e}"),
            })?;
        let popow = build_popow_header(header, interlinks, &extension_fields).map_err(|e| {
            StateError::DbCorruption {
                table: "block_sections",
                key: hex::encode(extension_id),
                reason: format!("popow_header_by_id_inner: build_popow_header: {e}"),
            }
        })?;
        Ok(PopowByIdLookup::Found(Box::new(popow)))
    }

    /// Assemble a `PoPowHeader` for `header_id`. Returns `Ok(None)` when
    /// the header or its extension is absent locally.
    pub fn popow_header_by_id(
        &self,
        header_id: &[u8; 32],
    ) -> Result<Option<ergo_ser::popow_header::PoPowHeader>, StateError> {
        match self.popow_header_by_id_inner(header_id)? {
            PopowByIdLookup::Found(p) => Ok(Some(*p)),
            PopowByIdLookup::HeaderMissing | PopowByIdLookup::ExtensionMissing => Ok(None),
        }
    }

    /// Assemble a `PoPowHeader` at canonical chain height `h`. Returns
    /// `Ok(None)` when no header exists at that height or its extension
    /// is missing.
    pub fn popow_header_at_height(
        &self,
        h: u32,
    ) -> Result<Option<ergo_ser::popow_header::PoPowHeader>, StateError> {
        let header_id = match self.get_header_id_at_height(h)? {
            Some(id) => id,
            None => return Ok(None),
        };
        self.popow_header_by_id(&header_id)
    }

    /// Walk backwards through interlinks at `level` collecting headers
    /// until height < `anchoring_height`. Mirrors
    /// `StateStore::collect_level`.
    fn collect_level_reader(
        &self,
        start_prev_header_id: &ergo_primitives::digest::ModifierId,
        level: usize,
        anchoring_height: u32,
    ) -> Result<Vec<ergo_ser::popow_header::PoPowHeader>, StateError> {
        let mut acc: Vec<ergo_ser::popow_header::PoPowHeader> = Vec::new();
        let mut current_id = *start_prev_header_id.as_bytes();
        // Interlinks strictly decrease in height by construction. A walk
        // that does not is DB corruption (a self-referential or
        // non-older interlink target) that would otherwise spin this
        // serve loop forever; fail closed instead.
        let mut last_height = u32::MAX;
        loop {
            let prev = match self.popow_header_by_id_inner(&current_id)? {
                PopowByIdLookup::Found(p) => *p,
                PopowByIdLookup::HeaderMissing => {
                    return Err(StateError::DbCorruption {
                        table: "headers",
                        key: hex::encode(current_id),
                        reason: "collect_level_reader: interlink target header missing".to_string(),
                    });
                }
                PopowByIdLookup::ExtensionMissing => {
                    return Err(StateError::PopowDataMissing {
                        what: "collect_level_reader: interlink target extension absent",
                        at: PopowMissingAt::HeaderId(current_id),
                    });
                }
            };
            if prev.header.height >= last_height {
                return Err(StateError::DbCorruption {
                    table: "headers",
                    key: hex::encode(current_id),
                    reason: "collect_level_reader: interlink walk did not \
                             strictly decrease in height"
                        .to_string(),
                });
            }
            last_height = prev.header.height;
            if prev.header.height < anchoring_height {
                break;
            }
            let prev_links = &prev.interlinks;
            let next_prev_id_opt: Option<[u8; 32]> = if prev_links.len() > 1 {
                let tail = &prev_links[1..];
                if level < tail.len() {
                    let idx = tail.len() - 1 - level;
                    Some(*tail[idx].as_bytes())
                } else {
                    None
                }
            } else {
                None
            };
            acc.insert(0, prev);
            match next_prev_id_opt {
                Some(id) => current_id = id,
                None => break,
            }
        }
        Ok(acc)
    }

    /// Walk interlinks to build the proof prefix. Mirrors
    /// `StateStore::prove_prefix_via_interlinks_walk`.
    fn prove_prefix_reader(
        &self,
        suffix_head: &ergo_ser::popow_header::PoPowHeader,
        m: u32,
        collected: &mut std::collections::BTreeMap<u32, ergo_ser::popow_header::PoPowHeader>,
    ) -> Result<(), StateError> {
        let links: Vec<(ergo_primitives::digest::ModifierId, usize)> =
            if suffix_head.interlinks.len() > 1 {
                suffix_head
                    .interlinks
                    .iter()
                    .skip(1)
                    .rev()
                    .cloned()
                    .enumerate()
                    .map(|(idx, link)| (link, idx))
                    .collect()
            } else {
                Vec::new()
            };

        let mut anchoring_height: u32 = 1;
        for (prev_id, level) in links.iter().rev() {
            let level_headers = self.collect_level_reader(prev_id, *level, anchoring_height)?;
            for ph in &level_headers {
                collected.insert(ph.header.height, ph.clone());
            }
            if (m as usize) < level_headers.len() {
                anchoring_height = level_headers[level_headers.len() - m as usize]
                    .header
                    .height;
            }
        }
        Ok(())
    }

    /// Construct a NiPoPoW proof from the store via the interlinks-walk
    /// strategy. Mirrors `StateStore::prove_with_db`.
    ///
    /// `best_header_height` and `is_dense` come from the node snapshot
    /// (the caller holds these from the last published tip state). This
    /// avoids needing a direct reference to `StateStore`.
    ///
    /// - `is_dense = false` → returns `StateError::InvalidPrecondition`.
    /// - Caller-supplied `header_id_opt` not found in HEADERS →
    ///   returns `StateError::ProveWithDbAnchorNotFound` (no expensive
    ///   chain-index scan on the error path, unlike `StateStore`'s full
    ///   disambiguation).
    pub fn prove_nipopow(
        &self,
        m: u32,
        k: u32,
        header_id_opt: Option<[u8; 32]>,
        best_header_height: u32,
        is_dense: bool,
        params: &ergo_chain_spec::DifficultyParams,
    ) -> Result<ergo_ser::popow_proof::NipopowProof, StateError> {
        use ergo_primitives::reader::VlqReader;
        use ergo_ser::header::read_header;
        use ergo_validation::popow::algos::PoPowParams;

        if !is_dense {
            return Err(StateError::InvalidPrecondition {
                what: "prove_nipopow: store is not in Dense mode",
            });
        }
        if k < 1 {
            return Err(StateError::InvalidPrecondition {
                what: "prove_nipopow: k must be >= 1",
            });
        }
        // `m` is request-controlled on the REST path. The handler guards
        // `m < 1`, but `prove_nipopow` is a `pub` API: enforce m >= 1 here
        // too, else `prove_prefix_reader` indexes
        // `level_headers[level_headers.len() - m as usize]` with m == 0 →
        // out-of-bounds panic. Interlinks strictly decrease in height, so
        // a non-positive m can never select a valid anchor.
        if m < 1 {
            return Err(StateError::InvalidPrecondition {
                what: "prove_nipopow: m must be >= 1",
            });
        }
        // `m`/`k` are attacker-controlled on the REST path: checked add,
        // or a wrapped sum bypasses this guard (and the `- k + 1` anchor
        // arithmetic below it) in release builds.
        let needed_min = k.checked_add(m).ok_or(StateError::InvalidPrecondition {
            what: "prove_nipopow: k + m overflows u32",
        })?;
        if best_header_height < needed_min {
            return Err(StateError::EarlyIBD {
                needed_min,
                observed: best_header_height,
            });
        }

        let (suffix_head_id, caller_supplied) = match header_id_opt {
            Some(id) => (id, true),
            None => (
                self.get_header_id_at_height(best_header_height - k + 1)?
                    .ok_or(StateError::InternalInvariantAt {
                        what: "prove_nipopow: suffix-head missing from HEADER_CHAIN_INDEX",
                        height: best_header_height - k + 1,
                    })?,
                false,
            ),
        };

        let suffix_head = match self.popow_header_by_id_inner(&suffix_head_id)? {
            PopowByIdLookup::Found(p) => *p,
            PopowByIdLookup::HeaderMissing => {
                if caller_supplied {
                    return Err(StateError::ProveWithDbAnchorNotFound {
                        header_id: hex::encode(suffix_head_id),
                    });
                }
                return Err(StateError::DbCorruption {
                    table: "headers",
                    key: hex::encode(suffix_head_id),
                    reason: "prove_nipopow: suffix_head id from HEADER_CHAIN_INDEX \
                             but missing from HEADERS"
                        .to_string(),
                });
            }
            PopowByIdLookup::ExtensionMissing => {
                return Err(StateError::PopowDataMissing {
                    what: "prove_nipopow: suffix_head extension absent",
                    at: PopowMissingAt::HeaderId(suffix_head_id),
                });
            }
        };

        let suffix_head_height = suffix_head.header.height;
        let mut suffix_tail: Vec<ergo_ser::header::Header> = Vec::with_capacity((k - 1) as usize);
        for h in (suffix_head_height + 1)..(suffix_head_height + k) {
            let header_id =
                self.get_header_id_at_height(h)?
                    .ok_or(StateError::InternalInvariantAt {
                        what: "prove_nipopow: suffix_tail missing from HEADER_CHAIN_INDEX",
                        height: h,
                    })?;
            let header_bytes =
                self.get_header(&header_id)?
                    .ok_or_else(|| StateError::DbCorruption {
                        table: "headers",
                        key: hex::encode(header_id),
                        reason: format!("prove_nipopow: suffix_tail header missing at h={h}"),
                    })?;
            let mut r = VlqReader::new(&header_bytes);
            let header = read_header(&mut r).map_err(|e| StateError::DbCorruption {
                table: "headers",
                key: hex::encode(header_id),
                reason: format!("prove_nipopow: suffix_tail header decode at h={h}: {e}"),
            })?;
            suffix_tail.push(header);
        }

        let mut collected: std::collections::BTreeMap<u32, ergo_ser::popow_header::PoPowHeader> =
            std::collections::BTreeMap::new();

        let genesis_id =
            self.get_header_id_at_height(1)?
                .ok_or(StateError::InternalInvariantAt {
                    what: "prove_nipopow: HEADER_CHAIN_INDEX has no row at h=1",
                    height: 1,
                })?;
        let genesis_popow = match self.popow_header_by_id_inner(&genesis_id)? {
            PopowByIdLookup::Found(p) => *p,
            PopowByIdLookup::HeaderMissing => {
                return Err(StateError::DbCorruption {
                    table: "headers",
                    key: hex::encode(genesis_id),
                    reason: "prove_nipopow: genesis id in HEADER_CHAIN_INDEX but missing HEADERS"
                        .to_string(),
                });
            }
            PopowByIdLookup::ExtensionMissing => {
                return Err(StateError::PopowDataMissing {
                    what: "prove_nipopow: genesis extension absent",
                    at: PopowMissingAt::Height(1),
                });
            }
        };
        collected.insert(1, genesis_popow);

        // Difficulty headers for continuous-mode validation (continuous=true always).
        let chain_config = params;
        // Scala parity (NipopowProverWithDbAlgs.scala:95): the
        // difficulty-header schedule uses eip37EpochLength
        // UNCONDITIONALLY (`getOrElse`, no activation-height gate) —
        // even for pre-EIP-37 anchors. A height-gated selection here
        // omitted the 128-multiple headers Scala's verifier requires
        // for old anchors (T4 live differential, anchor h=1000).
        let epoch_length = chain_config
            .eip37_epoch_length
            .unwrap_or(chain_config.epoch_length);
        for h in difficulty_headers_needed(
            suffix_head_height,
            epoch_length,
            chain_config.use_last_epochs,
        ) {
            if h < suffix_head_height && h > 0 {
                let id =
                    self.get_header_id_at_height(h)?
                        .ok_or(StateError::InternalInvariantAt {
                            what: "prove_nipopow: difficulty-header HEADER_CHAIN_INDEX miss",
                            height: h,
                        })?;
                let ph = match self.popow_header_by_id_inner(&id)? {
                    PopowByIdLookup::Found(p) => *p,
                    PopowByIdLookup::HeaderMissing => {
                        return Err(StateError::DbCorruption {
                            table: "headers",
                            key: hex::encode(id),
                            reason: format!(
                                "prove_nipopow: difficulty-header missing from HEADERS (h={h})"
                            ),
                        });
                    }
                    PopowByIdLookup::ExtensionMissing => {
                        return Err(StateError::PopowDataMissing {
                            what: "prove_nipopow: difficulty-header extension absent",
                            at: PopowMissingAt::Height(h),
                        });
                    }
                };
                collected.insert(h, ph);
            }
        }

        self.prove_prefix_reader(&suffix_head, m, &mut collected)?;

        let prefix: Vec<ergo_ser::popow_header::PoPowHeader> = collected.into_values().collect();
        let _params = PoPowParams {
            m,
            k,
            continuous: true,
        };
        Ok(ergo_ser::popow_proof::NipopowProof {
            m,
            k,
            prefix,
            suffix_head,
            suffix_tail,
            continuous: true,
        })
    }

    /// Lookup a box by box_id from the committed UTXO set, walking the
    /// AVL+ tree directly. Returns the canonical serialized box
    /// bytes (no reserialization) or `None` if the box isn't committed.
    ///
    /// Reads `STATE_META` and the tree at the same block, so that the walk is
    /// snapshot-consistent: mixing a newer
    /// tree's meta with an older snapshot's nodes (or vice versa) could
    /// otherwise produce false hits or false misses across a commit
    /// boundary.
    ///
    /// Returns `Ok(None)` when there is no committed state, the tree
    /// root is `NULL_NODE`, or the key is absent. Returns `Err` only on
    /// physical corruption: malformed `StateMeta` row, malformed AVL
    /// node bytes, unknown node tag, or an internal node referencing a
    /// missing or null child.
    ///
    /// Does NOT consult the mempool — that overlay belongs to a
    /// higher-level seam.
    pub fn lookup_box(&self, box_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        let (read_txn, nodes) = NodeReader::begin_at(
            &self.db,
            self.tree_files.as_deref(),
            self.offline_path.as_deref(),
        )?;

        let meta_table = match read_txn.open_table(STATE_META) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta_bytes = match meta_table.get("root")? {
            Some(g) => g.value().to_vec(),
            None => return Ok(None),
        };
        if meta_bytes.len() != 46 {
            return Err(StateError::DbCorruption {
                table: "state_meta",
                key: hex::encode(b"root"),
                reason: format!("row has len {} (expected 46)", meta_bytes.len()),
            });
        }
        let root_node_id = u64::from_be_bytes(meta_bytes[38..46].try_into().unwrap());
        lookup_box_at(&nodes, root_node_id, box_id)
    }
}

/// Single-box descent over the committed AVL+ at ONE block.
///
/// Shared by [`ChainStoreReader::lookup_box`] (fresh per-call txn) and
/// `CommittedSnapshot::lookup_box` (the snapshot's one held txn) so both
/// resolve a box id **byte-identically** — same `parse_walk_node` descent,
/// which deliberately ignores the balance / child-label bytes that are
/// irrelevant to a key-ordered descent (a stricter parser like
/// `node_from_bytes` would reject a malformed-but-descendable node that this
/// path still walks). `root_node_id` is the committed AVL root for the view.
/// `Ok(None)` for an empty tree or absent key; `Err(DbCorruption)` for a
/// missing/malformed node or a null internal child.
pub(crate) fn lookup_box_at(
    nodes: &NodeReader,
    root_node_id: u64,
    box_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, StateError> {
    if root_node_id == NULL_NODE {
        return Ok(None);
    }
    let mut id = root_node_id;
    loop {
        let node = nodes.get(id)?.ok_or_else(|| StateError::DbCorruption {
            table: "avl_nodes",
            key: hex::encode(id.to_be_bytes()),
            reason: format!("missing node id {id} during walk"),
        })?;
        let node = parse_walk_node(&node)?;
        match node {
            WalkNode::Leaf {
                key: leaf_key,
                value,
            } => {
                return Ok(if &leaf_key == box_id {
                    Some(value)
                } else {
                    None
                });
            }
            WalkNode::Internal {
                sep_key,
                left,
                right,
            } => {
                let next = if box_id < &sep_key { left } else { right };
                if next == NULL_NODE {
                    return Err(StateError::DbCorruption {
                        table: "avl_nodes",
                        key: hex::encode(id.to_be_bytes()),
                        reason: format!("internal node id {id} has null child"),
                    });
                }
                id = next;
            }
        }
    }
}

/// Minimal AVL-node view for the read-only lookup walk: only the fields
/// needed to descend or terminate. Decouples the reader from `AvlNode`
/// and avoids hydrating labels we never consult.
enum WalkNode {
    Leaf {
        key: [u8; 32],
        value: Vec<u8>,
    },
    Internal {
        sep_key: [u8; 32],
        left: u64,
        right: u64,
    },
}

/// Defensive parser mirroring `crate::store::node_from_bytes` but
/// returning `Err` on malformed input instead of panicking. The reader
/// path must surface corruption as an error, never silently as a miss.
fn parse_walk_node(data: &[u8]) -> Result<WalkNode, StateError> {
    let bad = |msg: String| StateError::Serialization(msg);
    let tag = *data
        .first()
        .ok_or_else(|| bad("avl node: empty bytes".to_string()))?;
    match tag {
        0x00 => {
            if data.len() < 37 {
                return Err(bad(format!(
                    "avl node leaf: header truncated ({} bytes, need >=37)",
                    data.len()
                )));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&data[1..33]);
            let value_len = u32::from_be_bytes(data[33..37].try_into().unwrap()) as usize;
            let value_end = 37usize
                .checked_add(value_len)
                .ok_or_else(|| bad(format!("avl node leaf: value_len overflow ({value_len})")))?;
            let next_key_end = value_end
                .checked_add(32)
                .ok_or_else(|| bad("avl node leaf: next_key offset overflow".to_string()))?;
            if data.len() < next_key_end {
                return Err(bad(format!(
                    "avl node leaf: body truncated (have {}, need >={} for value_len={})",
                    data.len(),
                    next_key_end,
                    value_len
                )));
            }
            let value = data[37..value_end].to_vec();
            Ok(WalkNode::Leaf { key, value })
        }
        0x01 => {
            if data.len() < 50 {
                return Err(bad(format!(
                    "avl node v1 internal: truncated ({} bytes, need >=50)",
                    data.len()
                )));
            }
            let mut sep_key = [0u8; 32];
            sep_key.copy_from_slice(&data[1..33]);
            let left = u64::from_be_bytes(data[33..41].try_into().unwrap());
            let right = u64::from_be_bytes(data[41..49].try_into().unwrap());
            Ok(WalkNode::Internal {
                sep_key,
                left,
                right,
            })
        }
        0x02 => {
            if data.len() < 114 {
                return Err(bad(format!(
                    "avl node v2 internal: truncated ({} bytes, need >=114)",
                    data.len()
                )));
            }
            let mut sep_key = [0u8; 32];
            sep_key.copy_from_slice(&data[1..33]);
            let left = u64::from_be_bytes(data[33..41].try_into().unwrap());
            let right = u64::from_be_bytes(data[41..49].try_into().unwrap());
            Ok(WalkNode::Internal {
                sep_key,
                left,
                right,
            })
        }
        other => Err(bad(format!("avl node: unknown tag 0x{other:02x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree_files::testing;
    use redb::Database;
    use tempfile::TempDir;

    // ----- helpers -----

    fn fresh_db() -> (TempDir, Arc<Database>) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        (dir, db)
    }

    fn write_state_meta(db: &Arc<Database>, root_node_id: u64) {
        let mut meta = vec![0u8; 46];
        meta[38..46].copy_from_slice(&root_node_id.to_be_bytes());
        let txn = crate::begin_write_qr(db).unwrap();
        {
            let mut t = txn.open_table(STATE_META).unwrap();
            t.insert("root", meta.as_slice()).unwrap();
        }
        txn.commit().unwrap();
    }

    fn write_state_meta_raw(db: &Arc<Database>, raw: &[u8]) {
        let txn = crate::begin_write_qr(db).unwrap();
        {
            let mut t = txn.open_table(STATE_META).unwrap();
            t.insert("root", raw).unwrap();
        }
        txn.commit().unwrap();
    }

    fn write_chain_state_meta_raw(db: &Arc<Database>, raw: &[u8]) {
        let txn = crate::begin_write_qr(db).unwrap();
        {
            let mut t = txn.open_table(CHAIN_STATE_META).unwrap();
            t.insert("chain_state", raw).unwrap();
        }
        txn.commit().unwrap();
    }

    fn write_header_chain_index_raw(db: &Arc<Database>, height: u32, raw: &[u8]) {
        let txn = crate::begin_write_qr(db).unwrap();
        {
            let mut t = txn.open_table(HEADER_CHAIN_INDEX).unwrap();
            t.insert(height as u64, raw).unwrap();
        }
        txn.commit().unwrap();
    }

    fn write_node(db: &Arc<Database>, id: u64, bytes: &[u8]) {
        testing::change(db, &[(id, Some(bytes.to_vec()))]);
    }

    fn leaf_bytes(key: &[u8; 32], value: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1 + 32 + 4 + value.len() + 32);
        buf.push(0x00);
        buf.extend_from_slice(key);
        buf.extend_from_slice(&(value.len() as u32).to_be_bytes());
        buf.extend_from_slice(value);
        buf.extend_from_slice(&[0u8; 32]); // next_key (unused by lookup)
        buf
    }

    fn internal_v2_bytes(sep_key: &[u8; 32], left: u64, right: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(114);
        buf.push(0x02);
        buf.extend_from_slice(sep_key);
        buf.extend_from_slice(&left.to_be_bytes());
        buf.extend_from_slice(&right.to_be_bytes());
        buf.push(0); // balance
        buf.extend_from_slice(&[0u8; 32]); // left_label (unused by lookup)
        buf.extend_from_slice(&[0u8; 32]); // right_label
        buf
    }

    fn assert_serialization_err(r: Result<Option<Vec<u8>>, StateError>, needle: &str) {
        match r {
            Err(StateError::Serialization(msg)) => assert!(
                msg.contains(needle),
                "expected message containing {needle:?}, got: {msg}"
            ),
            other => panic!("expected Serialization Err with {needle:?}, got {other:?}"),
        }
    }

    fn assert_db_corruption<T>(
        r: Result<T, StateError>,
        expected_table: &'static str,
        expected_key: String,
        reason_needle: &str,
    ) {
        match r {
            Err(StateError::DbCorruption { table, key, reason }) => {
                assert_eq!(table, expected_table);
                assert_eq!(key, expected_key);
                assert!(
                    reason.contains(reason_needle),
                    "expected reason containing {reason_needle:?}, got: {reason}"
                );
            }
            Err(other) => panic!("expected DbCorruption Err with {reason_needle:?}, got {other:?}"),
            Ok(_) => panic!("expected DbCorruption Err with {reason_needle:?}, got Ok(_)"),
        }
    }

    // ----- happy path -----

    #[test]
    fn empty_db_lookup_returns_none() {
        let (_dir, db) = fresh_db();
        let reader = ChainStoreReader::new(db);
        assert_eq!(reader.lookup_box(&[0xAA; 32]).unwrap(), None);
    }

    #[test]
    fn empty_state_meta_table_returns_none() {
        let (_dir, db) = fresh_db();
        // Materialize the table without writing "root".
        let txn = crate::begin_write_qr(&db).unwrap();
        {
            let _ = txn.open_table(STATE_META).unwrap();
        }
        txn.commit().unwrap();
        let reader = ChainStoreReader::new(db);
        assert_eq!(reader.lookup_box(&[0xAA; 32]).unwrap(), None);
    }

    #[test]
    fn null_root_node_id_returns_none() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, NULL_NODE);
        let reader = ChainStoreReader::new(db);
        assert_eq!(reader.lookup_box(&[0xAA; 32]).unwrap(), None);
    }

    #[test]
    fn happy_path_single_leaf_hit_and_miss() {
        let (_dir, db) = fresh_db();
        let key = [0xABu8; 32];
        let value = b"box-bytes".to_vec();
        write_state_meta(&db, 1);
        write_node(&db, 1, &leaf_bytes(&key, &value));

        let reader = ChainStoreReader::new(db);
        assert_eq!(reader.lookup_box(&key).unwrap(), Some(value));
        let miss = [0xCDu8; 32];
        assert_eq!(reader.lookup_box(&miss).unwrap(), None);
    }

    #[test]
    fn happy_path_internal_steers_correctly() {
        let (_dir, db) = fresh_db();
        // Tree:
        //   root id=1: Internal sep=K_HI, left=2, right=3
        //   id=2: Leaf K_LO -> v_lo
        //   id=3: Leaf K_HI -> v_hi
        // For lookup(K_LO): K_LO < K_HI -> left -> leaf 2.
        // For lookup(K_HI): K_HI >= K_HI -> right -> leaf 3.
        let k_lo = [0x10u8; 32];
        let k_hi = [0xF0u8; 32];
        let v_lo = b"low".to_vec();
        let v_hi = b"high".to_vec();

        write_state_meta(&db, 1);
        let nodes = [
            (1, Some(internal_v2_bytes(&k_hi, 2, 3))),
            (2, Some(leaf_bytes(&k_lo, &v_lo))),
            (3, Some(leaf_bytes(&k_hi, &v_hi))),
        ];
        testing::change(&db, &nodes);

        let reader = ChainStoreReader::new(db);
        assert_eq!(reader.lookup_box(&k_lo).unwrap(), Some(v_lo));
        assert_eq!(reader.lookup_box(&k_hi).unwrap(), Some(v_hi));
        let mut miss = [0u8; 32];
        miss[0] = 0x05; // < k_hi -> left -> leaf 2 (k_lo) -> mismatch -> None
        assert_eq!(reader.lookup_box(&miss).unwrap(), None);
    }

    // ----- round-trips -----

    // ----- error paths -----

    #[test]
    fn committed_tip_malformed_chain_state_meta_returns_db_corruption() {
        let (_dir, db) = fresh_db();
        write_chain_state_meta_raw(&db, &[0u8; 10]);
        let reader = ChainStoreReader::new(db);
        // 10 bytes is short of the 32-byte best_header_id; the typed
        // truncation error surfaces that field name + the total length
        // through the DbCorruption envelope.
        assert_db_corruption(
            reader.committed_tip(),
            "chain_state_meta",
            hex::encode(b"chain_state"),
            "truncated at field `best_header_id`",
        );
    }

    #[test]
    fn committed_tip_in_reads_height_from_supplied_snapshot() {
        let (_dir, db) = fresh_db();
        let meta = crate::chain::ChainStateMeta {
            best_header_id: [0x01; 32],
            best_header_height: 130,
            best_header_score: vec![0x01],
            best_full_block_id: [0x07; 32],
            best_full_block_height: 110,
            header_availability: crate::chain::HeaderAvailability::Dense,
        };
        write_chain_state_meta_raw(&db, &meta.serialize());

        // The free fn reads the committed tip from a caller-supplied snapshot,
        // so a caller can share ONE read-txn across chain meta + other tables.
        let read = db.begin_read().unwrap();
        assert_eq!(committed_tip_in(&read).unwrap(), Some((110, [0x07; 32])));
        drop(read);

        // The method delegates to the same decode.
        let reader = ChainStoreReader::new(db);
        assert_eq!(reader.committed_tip().unwrap(), Some((110, [0x07; 32])));
    }

    #[test]
    fn committed_tip_in_returns_none_when_unwritten() {
        let (_dir, db) = fresh_db();
        let read = db.begin_read().unwrap();
        assert_eq!(committed_tip_in(&read).unwrap(), None);
    }

    #[test]
    fn get_header_id_at_height_malformed_row_returns_db_corruption() {
        let (_dir, db) = fresh_db();
        write_header_chain_index_raw(&db, 7, &[0xAA; 31]);
        let reader = ChainStoreReader::new(db);
        assert_db_corruption(
            reader.get_header_id_at_height(7),
            "header_chain_index",
            hex::encode(7u64.to_be_bytes()),
            "expected 32",
        );
    }

    #[test]
    fn scan_header_chain_range_malformed_row_returns_db_corruption() {
        let (_dir, db) = fresh_db();
        write_header_chain_index_raw(&db, 8, &[0xBB; 31]);
        let reader = ChainStoreReader::new(db);
        assert_db_corruption(
            reader.scan_header_chain_range(7, 9),
            "header_chain_index",
            hex::encode(8u64.to_be_bytes()),
            "expected 32",
        );
    }

    #[test]
    fn malformed_state_meta_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta_raw(&db, &[0u8; 10]);
        let reader = ChainStoreReader::new(db);
        assert_db_corruption(
            reader.lookup_box(&[0xAA; 32]),
            "state_meta",
            hex::encode(b"root"),
            "expected 46",
        );
    }

    #[test]
    fn missing_tree_with_root_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, 7);
        let reader = ChainStoreReader::new(db);
        assert_db_corruption(
            reader.lookup_box(&[0xAA; 32]),
            "avl_nodes",
            hex::encode(7u64.to_be_bytes()),
            "missing node id 7",
        );
    }

    #[test]
    fn missing_avl_node_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, 42);
        // There is a tree, but id=42 is absent.
        testing::change(&db, &[]);
        let reader = ChainStoreReader::new(db);
        assert_db_corruption(
            reader.lookup_box(&[0xAA; 32]),
            "avl_nodes",
            hex::encode(42u64.to_be_bytes()),
            "missing node id 42",
        );
    }

    #[test]
    fn unknown_node_tag_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, 1);
        write_node(&db, 1, &[0xFF]);
        let reader = ChainStoreReader::new(db);
        assert_serialization_err(reader.lookup_box(&[0xAA; 32]), "unknown tag");
    }

    #[test]
    fn truncated_leaf_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, 1);
        write_node(&db, 1, &[0x00]); // tag 0x00 only
        let reader = ChainStoreReader::new(db);
        assert_serialization_err(reader.lookup_box(&[0xAA; 32]), "truncated");
    }

    #[test]
    fn truncated_internal_v2_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, 1);
        write_node(&db, 1, &[0x02; 50]); // v2 needs 114 bytes
        let reader = ChainStoreReader::new(db);
        assert_serialization_err(reader.lookup_box(&[0xAA; 32]), "v2 internal");
    }

    #[test]
    fn internal_pointing_to_null_child_returns_err() {
        let (_dir, db) = fresh_db();
        write_state_meta(&db, 1);
        let sep = [0x80u8; 32];
        // Internal with right=NULL_NODE; lookup of key >= sep descends to NULL.
        write_node(&db, 1, &internal_v2_bytes(&sep, 2, NULL_NODE));
        // Provide a left leaf so the left-side path doesn't error first.
        write_node(&db, 2, &leaf_bytes(&[0u8; 32], b"x"));

        let reader = ChainStoreReader::new(db);
        let high_key = [0xFFu8; 32]; // >= sep -> right -> NULL_NODE
        assert_db_corruption(
            reader.lookup_box(&high_key),
            "avl_nodes",
            hex::encode(1u64.to_be_bytes()),
            "null child",
        );
    }

    // ----- oracle parity -----
    #[test]
    fn applied_chain_lookup_uses_full_chain_and_tracks_reorgs() {
        let (_directory, db) = fresh_db();
        let meta = ChainStateMeta {
            best_header_id: [9; 32],
            best_header_height: 12,
            best_header_score: vec![1],
            best_full_block_id: [3; 32],
            best_full_block_height: 10,
            header_availability: crate::chain::HeaderAvailability::Dense,
        };
        write_chain_state_meta_raw(&db, &meta.serialize());
        write_header_chain_index_raw(&db, 10, &[9; 32]);
        let transaction = crate::begin_write_qr(&db).unwrap();
        {
            let mut table = transaction.open_table(CHAIN_INDEX).unwrap();
            table.insert(10, [3u8; 32].as_slice()).unwrap();
        }
        transaction.commit().unwrap();
        let reader = ChainStoreReader::new(db.clone());
        let first = reader.applied_chain_at_heights(&[10, 11]).unwrap().unwrap();
        assert_eq!(first.tip_id, [3; 32]);
        assert_eq!(first.blocks, vec![(10, Some([3; 32])), (11, None)]);
        let transaction = crate::begin_write_qr(&db).unwrap();
        {
            let mut table = transaction.open_table(CHAIN_INDEX).unwrap();
            table.insert(10, [4u8; 32].as_slice()).unwrap();
            let mut meta_table = transaction.open_table(CHAIN_STATE_META).unwrap();
            let mut meta = meta.clone();
            meta.best_full_block_id = [4; 32];
            meta_table
                .insert("chain_state", meta.serialize().as_slice())
                .unwrap();
        }
        transaction.commit().unwrap();
        let changed = reader.applied_chain_at_heights(&[10]).unwrap().unwrap();
        assert_eq!(changed.tip_id, [4; 32]);
        assert_eq!(changed.blocks, vec![(10, Some([4; 32]))]);
        assert_eq!(first.blocks[0].1, Some([3; 32]));
        assert!(reader.applied_chain_at_heights(&[10; 129]).is_err());
    }
}
