//! `IndexerStore` owns the redb database file holding all indexer
//! state. The file is separate from the chain store so an indexer-DB
//! wipe never touches consensus data.

pub(crate) mod address;
pub(crate) mod boxes;
pub(crate) mod meta;
mod migration;
mod migration_registry;
mod migration_v4;
pub(crate) mod numeric;
pub(crate) mod paging;
pub(crate) mod segment;
pub(crate) mod storage_rent;
pub(crate) mod tables;
pub(crate) mod template;
pub(crate) mod token;
pub(crate) mod txs;
pub(crate) mod undo;

pub use meta::{IndexerMeta, INDEXER_SCHEMA_VERSION};
pub use migration_registry::has_migration_path;
pub use undo::{UndoEntry, ROLLBACK_WINDOW};

use ergo_indexer_types::{IndexedErgoBox, IndexedErgoTransaction};
use ergo_primitives::digest::Digest32;
use redb::ReadableDatabase;

use crate::address::IndexedAddress;
use crate::segment::Segment;
use crate::template::IndexedTemplate;
use crate::token::IndexedToken;
use crate::{BoxId, TokenId, TxId};

use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use redb::Database;

type SchemaMigration = fn(&Database) -> Result<(), IndexerError>;

use crate::error::{IndexerError, SpillParentKind};
use ergo_indexer_types::IndexerHaltReason;

/// Outcome of running the wipe/resume table on `IndexerStore::open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenOutcome {
    /// File did not exist — DB created fresh, meta empty.
    CreatedFresh,
    /// File present and `schema_version` matched — resumed from
    /// persisted meta.
    Resumed,
    /// Registered schema steps await conversion on the dedicated indexer worker.
    MigrationPending,
    /// Registered schema steps committed, preserving the checkpoint.
    Migrated { previous_version: u32 },
    /// File present but `schema_version` mismatched — file deleted and
    /// recreated, meta empty.
    WipedAndRecreated { previous_version: u32 },
}

/// Owning handle around `redb::Database` plus the path it lives at.
/// Clones share the database and repair ownership. Read methods hold their own
/// snapshots; block transitions compare the complete persisted checkpoint inside
/// their writer. Checkpoint-only maintenance helpers are separate low-level APIs.
#[derive(Clone)]
pub struct IndexerStore {
    db: Arc<Database>,
    /// Shared across clones; only one multi-transaction repair may run.
    repair_running: Arc<AtomicBool>,
    path: PathBuf,
    redb_cache_bytes: usize,
    /// Undo-retention window (max serviceable rollback depth). Defaults to
    /// [`ROLLBACK_WINDOW`] at `open`; node boot overrides it with the SAME
    /// `[node] keep_versions` value wired into the state store, so the
    /// indexer can always follow any reorg the state layer performs.
    rollback_window: u64,
}

/// Mutually-consistent health read (see [`IndexerStore::health_snapshot`]):
/// the meta block and all three durable repair markers, captured under one
/// redb read transaction.
#[derive(Debug, Clone)]
pub struct StoreHealthSnapshot {
    pub meta: IndexerMeta,
    pub repair_pending: bool,
    pub repair_next_gi: Option<u64>,
    pub repair_skipped: u64,
}

#[cfg(test)]
pub(crate) struct TestRawRow<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestRawRows<'a> {
    pub indexed_template: Option<TestRawRow<'a>>,
    pub numeric_box: Option<TestRawRow<'a>>,
    pub indexed_box: Option<TestRawRow<'a>>,
    pub indexed_token: Option<TestRawRow<'a>>,
}

pub(crate) struct RepairGuard<'a>(&'a AtomicBool);

impl Drop for RepairGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl IndexerStore {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn test_snapshot(&self) -> redb::ReadTransaction {
        self.db.begin_read().unwrap()
    }

    pub(crate) fn acquire_repair(&self) -> Result<RepairGuard<'_>, IndexerError> {
        self.repair_running
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| IndexerError::RepairInProgress)?;
        Ok(RepairGuard(&self.repair_running))
    }

    /// On-disk path of the indexer redb file. Used for storage-error
    /// observability (issue #281) so a halt's diagnostics carry the same
    /// `database_path` shape as the state store's.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Open the indexer DB at `path`, applying the wipe/resume
    /// table:
    ///
    /// | DB state | Action |
    /// |---|---|
    /// | File absent | Create fresh, `schema_version = INDEXER_SCHEMA_VERSION`. |
    /// | File present, `schema_version` matches | Resume. |
    /// | File present, registered migration path | Migrate each step atomically; on failure return `MigrationFailed` (halt reason `migration-failed`), file left at its last committed schema. |
    /// | File present, `schema_version` newer than this build | Return `SchemaNewer` (halt reason `schema-newer`), file untouched. |
    /// | File present, other (older) `schema_version` mismatches | Delete, recreate fresh. |
    /// | File present, `schema_version` key missing | Halt `SchemaCorruption`. |
    /// | File present, redb open / table / decode failure | Halt `DbCorruption`. |
    pub fn open(path: &Path) -> Result<(Self, OpenOutcome), IndexerError> {
        Self::open_with_cache(path, ergo_state::DEFAULT_INDEXER_REDB_CACHE_BYTES)
    }

    /// Open, resume or rebuild using the same explicit redb page-cache budget.
    pub fn open_with_cache(
        path: &Path,
        cache_bytes: usize,
    ) -> Result<(Self, OpenOutcome), IndexerError> {
        Self::open_inner(path, cache_bytes, Some(migration_registry::run_uncancelled))
    }

    #[cfg(test)]
    fn open_with_migration(
        path: &Path,
        cache_bytes: usize,
        migrate: SchemaMigration,
    ) -> Result<(Self, OpenOutcome), IndexerError> {
        Self::open_inner(path, cache_bytes, Some(migrate))
    }

    /// Open an existing index for a tool that reads only boxes, transactions
    /// and the checkpoint (as `ergo-node revalidate` does). Never migrates,
    /// wipes or creates the file. Accepts the current schema and any schema
    /// with a registered migration path: the steps change only list tables,
    /// so their box and transaction tables have the current layout. A newer
    /// schema is `SchemaNewer`; an older one without a path is
    /// `SchemaMismatch`.
    pub fn open_existing_unmigrated(path: &Path, cache_bytes: usize) -> Result<Self, IndexerError> {
        if !path.exists() {
            return Err(IndexerError::BootStoreMissing);
        }
        let db = ergo_state::open_with_repair_logging_and_cache(path, "indexer", cache_bytes)?;
        let version =
            meta::read_schema_version(&db.begin_read()?)?.ok_or(IndexerError::SchemaCorruption)?;
        if version > INDEXER_SCHEMA_VERSION {
            return Err(IndexerError::SchemaNewer {
                persisted: version,
                code: INDEXER_SCHEMA_VERSION,
            });
        }
        if version != INDEXER_SCHEMA_VERSION
            && migration_registry::path_from(migration_registry::MIGRATIONS, version).is_none()
        {
            return Err(IndexerError::SchemaMismatch {
                persisted: version,
                code: INDEXER_SCHEMA_VERSION,
            });
        }
        Ok(Self {
            db: Arc::new(db),
            repair_running: Arc::new(AtomicBool::new(false)),
            path: path.to_path_buf(),
            redb_cache_bytes: cache_bytes,
            rollback_window: ROLLBACK_WINDOW,
        })
    }

    /// Whether this handle is the only user of the database: no other clone
    /// and no [`paging::PageReader`].
    pub(crate) fn is_sole_user(&mut self) -> bool {
        Arc::get_mut(&mut self.db).is_some()
    }

    /// Close the database and open it with another page cache. The caller has
    /// checked [`Self::is_sole_user`].
    pub(crate) fn reopen(self, cache_bytes: usize) -> Result<Self, IndexerError> {
        let db = Arc::into_inner(self.db).ok_or(redb::DatabaseError::DatabaseAlreadyOpen)?;
        db.close()?;
        let db =
            ergo_state::open_with_repair_logging_and_cache(&self.path, "indexer", cache_bytes)?;
        Ok(Self {
            db: Arc::new(db),
            redb_cache_bytes: cache_bytes,
            ..self
        })
    }

    pub(crate) fn open_for_boot(
        path: &Path,
        cache_bytes: usize,
    ) -> Result<(Self, OpenOutcome), IndexerError> {
        Self::open_inner(path, cache_bytes, None)
    }

    fn open_inner(
        path: &Path,
        cache_bytes: usize,
        migrate: Option<SchemaMigration>,
    ) -> Result<(Self, OpenOutcome), IndexerError> {
        Self::open_with_registry(path, cache_bytes, migrate, migration_registry::MIGRATIONS)
    }

    fn open_with_registry(
        path: &Path,
        cache_bytes: usize,
        migrate: Option<SchemaMigration>,
        registry: &[migration_registry::MigrationStep],
    ) -> Result<(Self, OpenOutcome), IndexerError> {
        if !path.exists() {
            return Self::create_fresh(path, cache_bytes).map(|s| (s, OpenOutcome::CreatedFresh));
        }

        // Use `open_with_repair_logging` so an unclean shutdown that
        // needs a full repair walk surfaces as structured journal
        // events (`redb_repair_started` / `_progress` / `_complete`)
        // rather than a silent multi-minute hang. The helper goes
        // through `Database::builder().create(path)`, which is
        // create-or-open semantically — equivalent to `Database::open`
        // here since `path.exists()` is already checked above.
        let db = ergo_state::open_with_repair_logging_and_cache(path, "indexer", cache_bytes)?;
        let read_txn = db.begin_read()?;

        // Propagate the original typed error — `read_schema_version`
        // already returns the precise variant (`SchemaTableMissing`,
        // `Db`, or `DbRowLength`) for each failure shape, so swallowing
        // them into a single category here would discard the diagnosis
        // operators need.
        let persisted = match meta::read_schema_version(&read_txn) {
            Ok(v) => v,
            Err(e) => {
                drop(read_txn);
                drop(db);
                return Err(e);
            }
        };

        match persisted {
            None => {
                // File present but no schema_version key → corruption.
                Err(IndexerError::SchemaCorruption)
            }
            Some(v) if v == INDEXER_SCHEMA_VERSION => {
                meta::read_meta(&read_txn)?;
                drop(read_txn);
                Ok((
                    Self {
                        db: Arc::new(db),
                        repair_running: Arc::new(AtomicBool::new(false)),
                        path: path.to_path_buf(),
                        redb_cache_bytes: cache_bytes,
                        rollback_window: ROLLBACK_WINDOW,
                    },
                    OpenOutcome::Resumed,
                ))
            }
            Some(previous_version) if previous_version > INDEXER_SCHEMA_VERSION => {
                // Written by a newer build. Deleting it would throw away an
                // index that build can still use.
                Err(IndexerError::SchemaNewer {
                    persisted: previous_version,
                    code: INDEXER_SCHEMA_VERSION,
                })
            }
            Some(previous_version) => {
                drop(read_txn);
                if migration_registry::path_from(registry, previous_version).is_some() {
                    let Some(migrate) = migrate else {
                        return Ok((
                            Self {
                                db: Arc::new(db),
                                repair_running: Arc::new(AtomicBool::new(false)),
                                path: path.to_path_buf(),
                                redb_cache_bytes: cache_bytes,
                                rollback_window: ROLLBACK_WINDOW,
                            },
                            OpenOutcome::MigrationPending,
                        ));
                    };
                    match migrate(&db) {
                        Ok(()) => {
                            return Ok((
                                Self {
                                    db: Arc::new(db),
                                    repair_running: Arc::new(AtomicBool::new(false)),
                                    path: path.to_path_buf(),
                                    redb_cache_bytes: cache_bytes,
                                    rollback_window: ROLLBACK_WINDOW,
                                },
                                OpenOutcome::Migrated { previous_version },
                            ));
                        }
                        Err(error) => {
                            tracing::error!(
                                event = "indexer_schema_migration_failed",
                                %error,
                                "schema migration aborted; database left at its last committed schema version",
                            );
                            return Err(IndexerError::MigrationFailed {
                                source: Box::new(error),
                            });
                        }
                    }
                }
                drop(db);
                tracing::info!(
                    previous_version,
                    new_version = INDEXER_SCHEMA_VERSION,
                    "schema bump detected, full resync required",
                );
                std::fs::remove_file(path).map_err(|e| IndexerError::FsIo {
                    context: "remove_file schema-wipe",
                    source: e,
                })?;
                let store = Self::create_fresh(path, cache_bytes)?;
                Ok((store, OpenOutcome::WipedAndRecreated { previous_version }))
            }
        }
    }

    pub(crate) fn finish_migration(self, cancel: &AtomicBool) -> Result<Self, IndexerError> {
        self.finish_migration_with(cancel, |db| {
            migration_registry::run(db, cancel, migration_registry::MIGRATIONS)
        })
    }

    pub(crate) fn finish_migration_with(
        self,
        cancel: &AtomicBool,
        migrate: impl FnOnce(&Database) -> Result<(), IndexerError>,
    ) -> Result<Self, IndexerError> {
        match migrate(&self.db) {
            Ok(()) => Ok(self),
            Err(error) if cancel.load(Ordering::Acquire) => Err(error),
            Err(error) => {
                tracing::error!(event = "indexer_schema_migration_failed", %error,
                    "schema migration aborted; database left at its last committed schema version");
                Err(IndexerError::MigrationFailed {
                    source: Box::new(error),
                })
            }
        }
    }

    fn create_fresh(path: &Path, cache_bytes: usize) -> Result<Self, IndexerError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| IndexerError::FsIo {
                    context: "create_dir_all",
                    source: e,
                })?;
            }
        }
        let db = ergo_state::open_with_repair_logging_and_cache(path, "indexer", cache_bytes)?;
        let write_txn = ergo_state::begin_write_qr(&db)?;
        tables::create_all(&write_txn)?;
        meta::write_schema_version(&write_txn, INDEXER_SCHEMA_VERSION)?;
        meta::write_meta(&write_txn, &IndexerMeta::empty())?;
        write_txn.commit()?;
        Ok(Self {
            db: Arc::new(db),
            repair_running: Arc::new(AtomicBool::new(false)),
            path: path.to_path_buf(),
            redb_cache_bytes: cache_bytes,
            rollback_window: ROLLBACK_WINDOW,
        })
    }

    /// Override the undo-retention window captured at `open`
    /// ([`ROLLBACK_WINDOW`]). Node boot wires this with the same
    /// `[node] keep_versions` value as the state store; keeping the two
    /// windows equal guarantees the indexer can follow any reorg the
    /// state layer performs. Prospective only.
    pub fn set_rollback_window(&mut self, window: u64) {
        self.rollback_window = window;
    }

    /// The undo-retention window (max serviceable rollback depth).
    pub fn rollback_window(&self) -> u64 {
        self.rollback_window
    }

    #[cfg(test)]
    pub(crate) fn write_test_raw_rows(&self, rows: TestRawRows<'_>) -> Result<(), IndexerError> {
        use crate::store::tables::{INDEXED_BOX, INDEXED_TEMPLATE, INDEXED_TOKEN, NUMERIC_BOX};

        let write_txn = self.db.begin_write()?;
        if let Some(row) = rows.indexed_template {
            let mut table = write_txn.open_table(INDEXED_TEMPLATE)?;
            table.insert(row.key, row.value)?;
        }
        if let Some(row) = rows.numeric_box {
            let mut table = write_txn.open_table(NUMERIC_BOX)?;
            table.insert(row.key, row.value)?;
        }
        if let Some(row) = rows.indexed_box {
            let mut table = write_txn.open_table(INDEXED_BOX)?;
            table.insert(row.key, row.value)?;
        }
        if let Some(row) = rows.indexed_token {
            let mut table = write_txn.open_table(INDEXED_TOKEN)?;
            table.insert(row.key, row.value)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Configured redb page-cache budget, rather than measured resident bytes.
    pub fn redb_cache_capacity_bytes(&self) -> usize {
        self.redb_cache_bytes
    }

    /// Cumulative count of redb cache evictions for the indexer DB.
    /// Only non-zero when the `cache_metrics` feature is enabled on the
    /// redb crate (otherwise stays at 0). A persistently rising value
    /// indicates redb's internal page cache is under pressure for the
    /// indexer's tables.
    pub fn redb_cache_evictions(&self) -> u64 {
        self.db.cache_stats().evictions()
    }

    /// Snapshot the current meta block. Cheap — one redb read txn.
    pub fn read_meta(&self) -> Result<IndexerMeta, IndexerError> {
        let read_txn = self.db.begin_read()?;
        meta::read_meta(&read_txn)
    }

    /// Whether the derived template/token segments are flagged as degraded and
    /// need a chain-free rebuild (set when a secondary flip was skipped).
    pub fn secondary_repair_pending(&self) -> Result<bool, IndexerError> {
        let read_txn = self.db.begin_read()?;
        meta::read_secondary_repair_pending(&read_txn)
    }

    /// Rebuild checkpoint: `None` = not started (Phase 0 wipe due), `Some(gi)` =
    /// resume Phase 1 from `gi`.
    pub fn secondary_repair_next_gi(&self) -> Result<Option<u64>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        meta::read_secondary_repair_next_gi_opt(&read_txn)
    }

    /// Count of boxes the last/current rebuild skipped because their primary row
    /// could not be decoded (genuine corruption). `0` normally; a non-zero value
    /// that persists after `secondary_repair_pending()` is false means the
    /// repaired template/token index is knowingly incomplete for that many boxes.
    pub fn secondary_repair_skipped(&self) -> Result<u64, IndexerError> {
        let read_txn = self.db.begin_read()?;
        meta::read_secondary_repair_skipped(&read_txn)
    }

    /// One-read-txn snapshot of everything the operator health surface needs:
    /// the meta block plus all three repair markers. Exists so the polled
    /// `/api/v1/indexer/status` endpoint costs a single redb read txn per
    /// poll instead of four — and so the markers are mutually consistent
    /// (a commit can't land between the reads).
    pub fn health_snapshot(&self) -> Result<StoreHealthSnapshot, IndexerError> {
        let read_txn = self.db.begin_read()?;
        Ok(StoreHealthSnapshot {
            meta: meta::read_meta(&read_txn)?,
            repair_pending: meta::read_secondary_repair_pending(&read_txn)?,
            repair_next_gi: meta::read_secondary_repair_next_gi_opt(&read_txn)?,
            repair_skipped: meta::read_secondary_repair_skipped(&read_txn)?,
        })
    }

    /// Look up the undo entry recorded for `height`. `None` means "no
    /// entry" — caller must classify that as `IndexerError::UndoMissing`
    /// when in rollback context.
    pub fn read_undo(&self, height: u64) -> Result<Option<UndoEntry>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        undo::read_undo(&read_txn, height)
    }

    /// Fetch the `IndexedErgoBox` row keyed by `box_id`. Returns `None`
    /// when the box has never been indexed (i.e. created above
    /// `indexed_height` or not present on this chain).
    pub fn read_box(&self, box_id: &BoxId) -> Result<Option<IndexedErgoBox>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        boxes::read_box_in(&read_txn, box_id)
    }

    /// Fetch the `IndexedErgoTransaction` row keyed by `tx_id`.
    pub fn read_tx(&self, tx_id: &TxId) -> Result<Option<IndexedErgoTransaction>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        txs::read_tx_in(&read_txn, tx_id)
    }

    /// Resolve a global box index `n` (always non-negative on the box
    /// record — the spent flag lives on segment entries) to its `BoxId`.
    pub fn read_numeric_box(&self, n: u64) -> Result<Option<BoxId>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        numeric::read_numeric_box_in(&read_txn, n)
    }

    /// Resolve a global tx index `n` to its `TxId`.
    pub fn read_numeric_tx(&self, n: u64) -> Result<Option<TxId>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        numeric::read_numeric_tx_in(&read_txn, n)
    }

    /// Fetch the `IndexedAddress` parent record keyed by `tree_hash`.
    /// `None` means the address has never been touched on this chain
    /// (no inputs spent, no outputs created).
    pub fn read_address(
        &self,
        tree_hash: &Digest32,
    ) -> Result<Option<IndexedAddress>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        address::read_address_in(&read_txn, tree_hash)
    }

    /// Concatenate all box-segment entries under `tree_hash` in
    /// oldest-first order (spill_0 ++ ... ++ spill_(N-1) ++ head). The
    /// list mixes signed entries: positive entries are unspent boxes,
    /// negative entries are spent boxes (sign-flipped).
    /// Callers filter by sign for `unspent/byAddress` and dereference
    /// each entry via `read_box / read_numeric_box(abs(entry))`.
    pub fn read_address_box_entries(
        &self,
        tree_hash: &Digest32,
    ) -> Result<Option<Vec<i64>>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        address::read_address_box_entries_in(&read_txn, tree_hash)
    }

    /// Concatenate all tx-segment entries under `tree_hash` in
    /// oldest-first order. All entries are positive (tx segments have
    /// no spent flag.
    pub fn read_address_tx_entries(
        &self,
        tree_hash: &Digest32,
    ) -> Result<Option<Vec<i64>>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        address::read_address_tx_entries_in(&read_txn, tree_hash)
    }

    /// Fetch the `IndexedTemplate` parent record keyed by `template_hash`.
    /// `None` means no output was ever indexed under that template on
    /// this chain.
    pub fn read_template(
        &self,
        template_hash: &Digest32,
    ) -> Result<Option<IndexedTemplate>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        template::read_template_in(&read_txn, template_hash)
    }

    /// Concatenate all box-segment entries under `template_hash` in
    /// oldest-first order. Same sign-encoding as
    /// `read_address_box_entries` — positive entries are unspent boxes,
    /// negative entries are spent boxes (sign-flipped).
    pub fn read_template_box_entries(
        &self,
        template_hash: &Digest32,
    ) -> Result<Option<Vec<i64>>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        template::read_template_box_entries_in(&read_txn, template_hash)
    }

    /// Fetch the `IndexedToken` parent record keyed by `token_id`. The
    /// redb key is `token_unique_id(token_id)` — callers pass the raw
    /// token id and the store derives the unique id internally. `None`
    /// means no EIP-4 mint has ever recorded this token on this chain.
    pub fn read_token(&self, token_id: &TokenId) -> Result<Option<IndexedToken>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        token::read_token_in(&read_txn, token_id)
    }

    /// Concatenate all box-segment entries under `token_id` in
    /// oldest-first order. Same sign-encoding as
    /// `read_address_box_entries` — positive entries are unspent boxes
    /// holding this token, negative entries are spent boxes (sign-flipped
    /// (sign-flipped).
    pub fn read_token_box_entries(
        &self,
        token_id: &TokenId,
    ) -> Result<Option<Vec<i64>>, IndexerError> {
        let read_txn = self.db.begin_read()?;
        token::read_token_box_entries_in(&read_txn, token_id)
    }

    /// Snapshot every `unspent_by_creation_height` row in ascending
    /// `(creation_height, global_box_index)` order. The table is
    /// lazy-created on first apply, so on a fresh store with no
    /// blocks applied the call returns an empty Vec.
    pub fn read_storage_rent_entries(
        &self,
    ) -> Result<Vec<storage_rent::StorageRentRow>, IndexerError> {
        use redb::ReadableTable;
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        let iter = table.iter()?;
        for entry in iter {
            let (k, v) = entry?;
            let (creation_height, global_index) = k.value();
            let (box_id, box_value, box_bytes_len) = storage_rent::decode_value(v.value())?;
            out.push((
                creation_height,
                global_index,
                box_id,
                box_value,
                box_bytes_len,
            ));
        }
        Ok(out)
    }

    /// Oldest-first keyset page of `unspent_by_creation_height`: up to
    /// `limit` rows with `creationHeight ≤ height_cutoff` whose key
    /// `(creation_height, global_box_index)` is strictly after `after`
    /// (`None` starts at the oldest row). The next page continues from the
    /// last returned row's key, so rows added or removed between reads
    /// never shift later rows past the cursor, and the read starts at the
    /// cursor instead of stepping over earlier rows.
    pub fn read_storage_rent_eligible_after(
        &self,
        height_cutoff: u32,
        after: Option<(u32, i64)>,
        limit: u32,
    ) -> Result<Vec<ergo_indexer_types::StorageRentEligibleDto>, IndexerError> {
        use std::ops::Bound;
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let lo = match after {
            Some(key) => Bound::Excluded(key),
            None => Bound::Included((0u32, i64::MIN)),
        };
        let hi = Bound::Included((height_cutoff, i64::MAX));
        if let (Bound::Excluded(start), Bound::Included(end)) = (&lo, &hi) {
            if start >= end {
                return Ok(Vec::new());
            }
        }
        let mut out = Vec::with_capacity(limit.min(1024) as usize);
        for entry in table.range::<(u32, i64)>((lo, hi))? {
            if out.len() >= limit as usize {
                break;
            }
            let (k, v) = entry?;
            let (creation_height, global_box_index) = k.value();
            let (box_id, box_value, box_bytes_len) = storage_rent::decode_value(v.value())?;
            out.push(ergo_indexer_types::StorageRentEligibleDto {
                creation_height,
                global_box_index,
                box_id,
                box_value,
                box_bytes_len,
            });
        }
        Ok(out)
    }

    /// Paged scan of `unspent_by_creation_height` for boxes with
    /// `creationHeight ≤ height_cutoff`. Sort direction picks the scan
    /// side; both directions decode the same value bytes, just
    /// traversed in opposite order.
    pub fn read_storage_rent_eligible_paged(
        &self,
        height_cutoff: u32,
        offset: u32,
        limit: u32,
        dir: ergo_indexer_types::SortDir,
    ) -> Result<Vec<ergo_indexer_types::StorageRentEligibleDto>, IndexerError> {
        use ergo_indexer_types::{SortDir, StorageRentEligibleDto};
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };

        // Range: (0, MIN) ..= (height_cutoff, MAX). redb tuple keys
        // sort lexicographically by component, so this captures every
        // row with creation_height ≤ cutoff regardless of global_index.
        let lo = (0u32, i64::MIN);
        let hi = (height_cutoff, i64::MAX);
        let range = table.range(lo..=hi)?;

        let mut out = Vec::with_capacity(limit.min(1024) as usize);
        let mut skipped = 0u32;
        let need = limit as usize;

        // `.rev()` flips the iteration without re-querying. redb's
        // range iterator is double-ended.
        let take_one = |entry: redb::Result<_>,
                        out: &mut Vec<StorageRentEligibleDto>|
         -> Result<(), IndexerError> {
            let (k, v): (
                redb::AccessGuard<'_, (u32, i64)>,
                redb::AccessGuard<'_, &[u8]>,
            ) = entry?;
            let (creation_height, global_box_index) = k.value();
            let (box_id, box_value, box_bytes_len) = storage_rent::decode_value(v.value())?;
            out.push(StorageRentEligibleDto {
                creation_height,
                global_box_index,
                box_id,
                box_value,
                box_bytes_len,
            });
            Ok(())
        };

        match dir {
            SortDir::Asc => {
                for entry in range {
                    if skipped < offset {
                        skipped += 1;
                        continue;
                    }
                    if out.len() >= need {
                        break;
                    }
                    take_one(entry, &mut out)?;
                }
            }
            SortDir::Desc => {
                for entry in range.rev() {
                    if skipped < offset {
                        skipped += 1;
                        continue;
                    }
                    if out.len() >= need {
                        break;
                    }
                    take_one(entry, &mut out)?;
                }
            }
        }
        Ok(out)
    }

    /// Total count of rows with `creationHeight ≤ height_cutoff`. Used
    /// to populate the paged response envelope's `total` field. Walks
    /// the keyspace without decoding values.
    pub fn read_storage_rent_eligible_total(
        &self,
        height_cutoff: u32,
    ) -> Result<u64, IndexerError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let lo = (0u32, i64::MIN);
        let hi = (height_cutoff, i64::MAX);
        let range = table.range(lo..=hi)?;
        let mut total = 0u64;
        for entry in range {
            entry?;
            total += 1;
        }
        Ok(total)
    }

    /// Paged scan of `unspent_by_creation_height` over a closed
    /// creation-height range `[height_lo, height_hi]`. Backs the
    /// `maturesAt(H)` (single-height slice when `lo == hi`) and
    /// `maturesInRange(lo, hi)` API endpoints.
    pub fn read_storage_rent_in_creation_range_paged(
        &self,
        height_lo: u32,
        height_hi: u32,
        offset: u32,
        limit: u32,
        dir: ergo_indexer_types::SortDir,
    ) -> Result<Vec<ergo_indexer_types::StorageRentEligibleDto>, IndexerError> {
        use ergo_indexer_types::{SortDir, StorageRentEligibleDto};
        if height_lo > height_hi {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };

        let lo = (height_lo, i64::MIN);
        let hi = (height_hi, i64::MAX);
        let range = table.range(lo..=hi)?;

        let mut out = Vec::with_capacity(limit.min(1024) as usize);
        let mut skipped = 0u32;
        let need = limit as usize;

        let take_one = |entry: redb::Result<_>,
                        out: &mut Vec<StorageRentEligibleDto>|
         -> Result<(), IndexerError> {
            let (k, v): (
                redb::AccessGuard<'_, (u32, i64)>,
                redb::AccessGuard<'_, &[u8]>,
            ) = entry?;
            let (creation_height, global_box_index) = k.value();
            let (box_id, box_value, box_bytes_len) = storage_rent::decode_value(v.value())?;
            out.push(StorageRentEligibleDto {
                creation_height,
                global_box_index,
                box_id,
                box_value,
                box_bytes_len,
            });
            Ok(())
        };

        match dir {
            SortDir::Asc => {
                for entry in range {
                    if skipped < offset {
                        skipped += 1;
                        continue;
                    }
                    if out.len() >= need {
                        break;
                    }
                    take_one(entry, &mut out)?;
                }
            }
            SortDir::Desc => {
                for entry in range.rev() {
                    if skipped < offset {
                        skipped += 1;
                        continue;
                    }
                    if out.len() >= need {
                        break;
                    }
                    take_one(entry, &mut out)?;
                }
            }
        }
        Ok(out)
    }

    /// One page of the rows with `creationHeight ∈ [height_lo, height_hi]` and
    /// their total count, from a single walk over the range. A range with more
    /// than `max_rows` rows is [`IndexerError::ScanLimitExceeded`]; an offset
    /// past the end is an empty page.
    pub fn read_storage_rent_page(
        &self,
        height_lo: u32,
        height_hi: u32,
        page: ergo_indexer_types::Page,
        dir: ergo_indexer_types::SortDir,
        max_rows: u32,
    ) -> Result<(Vec<ergo_indexer_types::StorageRentEligibleDto>, u64), IndexerError> {
        self.read_storage_rent_after(height_lo, height_hi, None, page, dir, max_rows)
    }

    /// As [`Self::read_storage_rent_page`], with the page counted from the row
    /// `after` (creation height, global index). The total is that of the range.
    pub fn read_storage_rent_after(
        &self,
        height_lo: u32,
        height_hi: u32,
        after: Option<(u32, i64)>,
        page: ergo_indexer_types::Page,
        dir: ergo_indexer_types::SortDir,
        max_rows: u32,
    ) -> Result<(Vec<ergo_indexer_types::StorageRentEligibleDto>, u64), IndexerError> {
        use ergo_indexer_types::{SortDir, StorageRentEligibleDto};
        if height_lo > height_hi {
            return Ok((Vec::new(), 0));
        }
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok((Vec::new(), 0)),
            Err(e) => return Err(e.into()),
        };
        let mut range = table.range((height_lo, i64::MIN)..=(height_hi, i64::MAX))?;
        let wanted = u64::from(page.offset)..u64::from(page.offset) + u64::from(page.limit);
        let mut rows = Vec::new();
        let mut total = 0u64;
        let mut following = 0u64;
        while let Some(entry) = match dir {
            SortDir::Asc => range.next(),
            SortDir::Desc => range.next_back(),
        } {
            if total == u64::from(max_rows) {
                return Err(IndexerError::ScanLimitExceeded);
            }
            let (key, value) = entry?;
            total += 1;
            let key = key.value();
            if after.is_some_and(|after| !dir.follows(&key, &after)) {
                continue;
            }
            if wanted.contains(&following) {
                let (creation_height, global_box_index) = key;
                let (box_id, box_value, box_bytes_len) = storage_rent::decode_value(value.value())?;
                rows.push(StorageRentEligibleDto {
                    creation_height,
                    global_box_index,
                    box_id,
                    box_value,
                    box_bytes_len,
                });
            }
            following += 1;
        }
        Ok((rows, total))
    }

    /// Total count of rows with `creationHeight ∈ [height_lo, height_hi]`.
    /// Drives the `maturesAt` / `maturesInRange` page envelope `total`.
    pub fn read_storage_rent_total_in_creation_range(
        &self,
        height_lo: u32,
        height_hi: u32,
    ) -> Result<u64, IndexerError> {
        if height_lo > height_hi {
            return Ok(0);
        }
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(storage_rent::UNSPENT_BY_CREATION_HEIGHT) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let lo = (height_lo, i64::MIN);
        let hi = (height_hi, i64::MAX);
        let range = table.range(lo..=hi)?;
        let mut total = 0u64;
        for entry in range {
            entry?;
            total += 1;
        }
        Ok(total)
    }

    #[cfg(test)]
    pub(crate) fn db(&self) -> &Database {
        &self.db
    }

    /// Fetch box spill page `n` of a parent: the tree hash of an address,
    /// the template hash of a template, or the token id of a token. `None`
    /// means that page has not been spilled.
    pub fn read_box_spill(
        &self,
        kind: SpillParentKind,
        parent: &Digest32,
        n: i32,
    ) -> Result<Option<Segment>, IndexerError> {
        use crate::spill::{AddressSpills, SpillKind, TemplateSpills, TokenSpills};
        if n < 0 {
            return Ok(None);
        }
        let read_txn = self.db.begin_read()?;
        match kind {
            SpillParentKind::Address => segment::read_spill_in::<AddressSpills>(
                &read_txn,
                &AddressSpills::box_key(parent, n),
            ),
            SpillParentKind::Template => segment::read_spill_in::<TemplateSpills>(
                &read_txn,
                &TemplateSpills::box_key(parent, n),
            ),
            SpillParentKind::Token => {
                segment::read_spill_in::<TokenSpills>(&read_txn, &TokenSpills::box_key(parent, n))
            }
        }
    }

    /// Fetch tx spill page `n` of the address with tree hash `tree_hash`.
    pub fn read_tx_spill(
        &self,
        tree_hash: &Digest32,
        n: i32,
    ) -> Result<Option<Segment>, IndexerError> {
        if n < 0 {
            return Ok(None);
        }
        let read_txn = self.db.begin_read()?;
        segment::read_spill_in::<crate::spill::AddressSpills>(
            &read_txn,
            &crate::segment_id::tx_segment_id(tree_hash, n),
        )
    }

    /// Begin a write transaction for a block, bounded batch or repair chunk.
    ///
    /// Delegates to [`ergo_state::begin_write_qr`] so every indexer
    /// write commit carries quick-repair; see that helper's module
    /// docs for the non-monotonicity contract.
    pub(crate) fn begin_write(&self) -> Result<redb::WriteTransaction, IndexerError> {
        Ok(ergo_state::begin_write_qr(&self.db)?)
    }

    /// Convenience: write `meta`, write `undo` for `height`, prune the
    /// rollback window, and commit — all in a single redb txn. Used by
    /// the apply path; rollback uses the symmetric `commit_rollback_txn`
    /// helper below.
    pub fn commit_apply_meta_only(
        &self,
        meta: &IndexerMeta,
        undo_height: u64,
        undo: &UndoEntry,
    ) -> Result<(), IndexerError> {
        let write_txn = self.begin_write()?;
        meta::check_no_repair(&write_txn)?;
        meta::write_meta(&write_txn, meta)?;
        undo::write_undo(&write_txn, undo_height, undo)?;
        undo::prune_below_window(&write_txn, undo_height, self.rollback_window)?;
        write_txn.commit()?;
        Ok(())
    }

    /// Convenience: write `meta` (rolled-back snapshot) and remove the
    /// undo entry at `height` in a single txn.
    pub fn commit_rollback_meta_only(
        &self,
        meta: &IndexerMeta,
        height_removed: u64,
    ) -> Result<(), IndexerError> {
        let write_txn = self.begin_write()?;
        meta::check_no_repair(&write_txn)?;
        meta::write_meta(&write_txn, meta)?;
        {
            let mut table = write_txn.open_table(tables::INDEXER_UNDO)?;
            table.remove(height_removed)?;
        }
        write_txn.commit()?;
        Ok(())
    }
}

impl std::fmt::Debug for IndexerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexerStore")
            .field("path", &self.path)
            .finish()
    }
}

impl From<IndexerError> for IndexerHaltReason {
    fn from(e: IndexerError) -> Self {
        e.halt_reason()
    }
}

#[cfg(test)]
mod cache_budget_tests {
    use super::*;
    #[test]
    fn cache_budget_preserved_on_create_resume_migration_and_schema_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("indexer.redb");
        {
            let (store, outcome) = IndexerStore::open_with_cache(&path, 65536).unwrap();
            assert!(matches!(outcome, OpenOutcome::CreatedFresh));
            assert_eq!(store.redb_cache_capacity_bytes(), 65536);
        }
        {
            let (store, outcome) = IndexerStore::open_with_cache(&path, 32768).unwrap();
            assert!(matches!(outcome, OpenOutcome::Resumed));
            assert_eq!(store.redb_cache_capacity_bytes(), 32768);
            let tx = ergo_state::begin_write_qr(&store.db).unwrap();
            meta::write_schema_version(&tx, INDEXER_SCHEMA_VERSION - 1).unwrap();
            tx.commit().unwrap();
        }
        {
            let (store, outcome) = IndexerStore::open_with_cache(&path, 16384).unwrap();
            assert!(matches!(
                outcome,
                OpenOutcome::Migrated {
                    previous_version
                } if previous_version == INDEXER_SCHEMA_VERSION - 1
            ));
            assert_eq!(store.redb_cache_capacity_bytes(), 16384);
            let tx = ergo_state::begin_write_qr(&store.db).unwrap();
            meta::write_schema_version(&tx, 1).unwrap();
            tx.commit().unwrap();
        }
        let (store, outcome) = IndexerStore::open_with_cache(&path, 8192).unwrap();
        assert!(matches!(
            outcome,
            OpenOutcome::WipedAndRecreated {
                previous_version: 1
            }
        ));
        assert_eq!(store.redb_cache_capacity_bytes(), 8192);
        assert_eq!(store.read_meta().unwrap().indexed_height, 0);
    }
}

#[cfg(test)]
mod repair_exclusion_tests {
    use super::*;

    // ----- error paths -----
    #[test]
    fn repair_ownership_is_shared_by_clones_and_released_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = IndexerStore::open(&dir.path().join("indexer.redb")).unwrap();
        let clone = store.clone();
        let guard = store.acquire_repair().unwrap();
        assert!(matches!(
            clone.acquire_repair(),
            Err(IndexerError::RepairInProgress)
        ));
        drop(guard);
        let guard = clone.acquire_repair().unwrap();
        assert!(matches!(
            store.acquire_repair(),
            Err(IndexerError::RepairInProgress)
        ));
        drop(guard);
        assert!(store.acquire_repair().is_ok());
    }
}

#[cfg(test)]
mod spill_topology_tests {
    use super::*;
    use crate::address::write_indexed_address;
    use crate::segment::{write_segment, Segment, SEGMENT_THRESHOLD};
    use crate::segment_id::{box_segment_id, token_unique_id, tx_segment_id};
    use crate::template::write_indexed_template;
    use crate::token::write_indexed_token;
    use ergo_primitives::reader::ReadError;
    use ergo_primitives::writer::VlqWriter;

    fn write_parents(
        store: &IndexerStore,
        id: Digest32,
        address: &IndexedAddress,
        template: &IndexedTemplate,
        token: &IndexedToken,
    ) {
        let write = store.begin_write().unwrap();
        let mut writer = VlqWriter::new();
        write_indexed_address(&mut writer, address);
        write
            .open_table(tables::INDEXED_ADDRESS)
            .unwrap()
            .insert(id.as_bytes().as_slice(), writer.as_slice())
            .unwrap();
        writer.clear();
        write_indexed_template(&mut writer, template);
        write
            .open_table(tables::INDEXED_TEMPLATE)
            .unwrap()
            .insert(id.as_bytes().as_slice(), writer.as_slice())
            .unwrap();
        writer.clear();
        write_indexed_token(&mut writer, token);
        let token_key = token_unique_id(&id);
        write
            .open_table(tables::INDEXED_TOKEN)
            .unwrap()
            .insert(token_key.as_bytes().as_slice(), writer.as_slice())
            .unwrap();
        write.commit().unwrap();
    }

    /// The persisted-row bound, not another decode failure, refused the row.
    fn refused_over_threshold<T: std::fmt::Debug>(result: Result<T, IndexerError>) {
        match result {
            Err(IndexerError::DbDecode {
                source: ReadError::InvalidData(message),
                ..
            }) if message.contains("exceeds 512") => {}
            other => panic!("expected the 512-entry stored-row bound, got {other:?}"),
        }
    }

    // ----- error paths -----

    /// Apply spills before it persists a row, so a stored parent head over
    /// 512 entries is corruption. The parent decoders, shared with the apply
    /// and rollback loaders, refuse it rather than load and rewrite it.
    #[test]
    fn stored_parent_heads_over_the_threshold_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = IndexerStore::open(&dir.path().join("indexer.redb")).unwrap();
        let id = Digest32::from_bytes([8; 32]);
        let over: Vec<i64> = (0..=SEGMENT_THRESHOLD as i64).collect();
        let mut address = IndexedAddress::empty(id);
        address.segment.boxes = over.clone();
        let mut template = IndexedTemplate::empty(id);
        template.segment.boxes = over.clone();
        let mut token = IndexedToken::empty(id);
        token.segment.boxes = over;
        write_parents(&store, id, &address, &template, &token);
        refused_over_threshold(store.read_address(&id));
        refused_over_threshold(store.read_template(&id));
        refused_over_threshold(store.read_token(&id));
    }

    /// Every stored spill row holds exactly 512 entries; a larger one is
    /// corruption the spill readers must refuse.
    #[test]
    fn stored_spill_rows_over_the_threshold_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = IndexerStore::open(&dir.path().join("indexer.redb")).unwrap();
        let id = Digest32::from_bytes([9; 32]);
        let mut address = IndexedAddress::empty(id);
        address.segment.box_segment_count = 1;
        address.segment.tx_segment_count = 1;
        let mut template = IndexedTemplate::empty(id);
        template.segment.box_segment_count = 1;
        let mut token = IndexedToken::empty(id);
        token.segment.box_segment_count = 1;
        write_parents(&store, id, &address, &template, &token);
        let over: Vec<i64> = (0..=SEGMENT_THRESHOLD as i64).collect();
        let boxes = Segment {
            txs: vec![],
            boxes: over.clone(),
            box_segment_count: 0,
            tx_segment_count: 0,
        };
        let txs = Segment {
            txs: over,
            boxes: vec![],
            box_segment_count: 0,
            tx_segment_count: 0,
        };
        let write = store.begin_write().unwrap();
        {
            // Each kind's first spill row, in its own table.
            let raw = crate::spill::RawSpillKey::new(&id, 0);
            for (table, key, spill) in [
                (
                    tables::ADDRESS_SEGMENTS,
                    box_segment_id(&id, 0).as_bytes().to_vec(),
                    &boxes,
                ),
                (
                    tables::ADDRESS_SEGMENTS,
                    tx_segment_id(&id, 0).as_bytes().to_vec(),
                    &txs,
                ),
                (tables::TEMPLATE_SEGMENTS, raw.as_bytes().to_vec(), &boxes),
                (tables::TOKEN_SEGMENTS, raw.as_bytes().to_vec(), &boxes),
            ] {
                let mut writer = VlqWriter::new();
                write_segment(&mut writer, spill);
                write
                    .open_table(table)
                    .unwrap()
                    .insert(key.as_slice(), writer.as_slice())
                    .unwrap();
            }
        }
        write.commit().unwrap();
        refused_over_threshold(store.read_address_box_entries(&id));
        refused_over_threshold(store.read_address_tx_entries(&id));
        refused_over_threshold(store.read_template_box_entries(&id));
        refused_over_threshold(store.read_token_box_entries(&id));
    }

    #[test]
    fn huge_parent_spill_counts_report_missing_first_spill_for_every_list() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = IndexerStore::open(&dir.path().join("indexer.redb")).unwrap();
        let id = Digest32::from_bytes([7; 32]);
        // A corrupt counter claims the most spills a row can encode, behind an
        // empty head. Reserving entries from it (about 8.8 TB) fails
        // allocation and aborts; readers grow only after a decoded spill.
        let mut address = IndexedAddress::empty(id);
        address.segment.box_segment_count = i32::MAX;
        address.segment.tx_segment_count = i32::MAX;
        let mut template = IndexedTemplate::empty(id);
        template.segment.box_segment_count = i32::MAX;
        let mut token = IndexedToken::empty(id);
        token.segment.box_segment_count = i32::MAX;
        write_parents(&store, id, &address, &template, &token);
        for result in [
            store.read_address_box_entries(&id),
            store.read_address_tx_entries(&id),
            store.read_template_box_entries(&id),
            store.read_token_box_entries(&id),
        ] {
            assert!(matches!(
                result,
                Err(IndexerError::SpillMissingFromParent { seg_num: 0, .. })
            ));
        }
    }
}
