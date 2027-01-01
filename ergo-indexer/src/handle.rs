use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::config::IndexerConfig;
use crate::error::IndexerError;
use crate::segment::SEGMENT_THRESHOLD;
use crate::store::paging::{PageOwner, PageReader};
use crate::store::{IndexerStore, OpenOutcome};
use crate::{BoxId, TemplateHash, TokenId, TreeHash, TxId};
use ergo_indexer_types::{
    BalanceDto, BoxOwner, IndexedBoxDto, IndexedTokenDto, IndexedTxDto, IndexerHaltReason,
    IndexerHealthDto, IndexerQuery, IndexerReadError, IndexerStatus, Page, Slice, SortDir,
    StorageRentEligibleDto,
};
use ergo_state::CacheBudget;

/// An index at most this many blocks behind is indexed as at the tip.
const AT_TIP_BLOCKS: u64 = 1_000;

/// Longest time [`IndexerHandle::use_at_tip_cache`] waits for running queries,
/// and with it all new ones.
const QUERY_WAIT: Duration = Duration::from_millis(100);

/// Feed a genuine redb persist failure into the shared storage-error
/// observability module (issue #281) — `ergo_node_storage_errors_indexer_total`
/// plus `last_storage_error` and the `storage_error` ERROR event. Callers
/// are expected to gate on `IndexerError::is_storage_error` first; this
/// helper only formats the context, it does not classify.
pub(crate) fn report_indexer_storage_failure(
    database_path: Option<&Path>,
    operation: &'static str,
    attempted_height: Option<u64>,
    error: &IndexerError,
) {
    ergo_state::storage_observability::report_storage_failure(
        &ergo_state::storage_observability::StorageFailureContext {
            subsystem: "indexer",
            component: "indexer_store",
            database_path,
            operation,
            best_full_block_height: None,
            best_header_height: None,
            attempted_height: attempted_height.and_then(|h| u32::try_from(h).ok()),
        },
        error,
    );
}

/// Public read-side handle wired into `ergo-api`. Holds the in-memory
/// `IndexerStatus` (never persisted), the cached `indexed_height`
/// mirror so `/blockchain/indexedHeight` answers without a redb read
/// txn, and the `Arc<IndexerStore>` that the per-type read methods
/// drive.
///
/// Construction policy:
/// - `IndexerHandle::boot(config, datadir)` returns `None` only when
///   `config.enabled = false`. Otherwise it always returns `Some` —
///   a `Migrating` handle awaiting background conversion, a `Syncing`
///   handle backed by an open `IndexerStore`, or a
///   `Halted(reason)` handle with no store attached.
/// - A halted handle cannot serve reads (`IndexerStore` is `None`) and
///   the polling task is not spawned.
#[derive(Debug, Clone)]
pub struct IndexerHandle {
    inner: Arc<HandleInner>,
    /// Only request handles pin a transaction. Constructing the handle does
    /// no I/O. The first database read opens the transaction.
    request: Option<OnceLock<RequestView>>,
}

#[derive(Clone, Debug)]
struct RequestView {
    reader: Arc<PageReader>,
    height: u64,
}

#[derive(Debug)]
struct HandleInner {
    status: RwLock<IndexerStatus>,
    indexed_height: RwLock<u64>,
    /// Published only after open and any schema conversion complete.
    store: RwLock<Option<Arc<IndexerStore>>>,
    pending_migration: RwLock<Option<IndexerStore>>,
    /// Retain observed read corruption until the handle is reopened. An
    /// unrelated successful query cannot establish that the index is healthy.
    read_error: RwLock<Option<IndexerReadError>>,
    /// Page cache for a node at the tip, see [`IndexerHandle::use_at_tip_cache`].
    at_tip_cache: OnceLock<usize>,
}

impl IndexerHandle {
    fn reader(&self) -> Result<Arc<PageReader>, IndexerReadError> {
        let open = || {
            self.store()
                .ok_or_else(IndexerReadError::store_unavailable)?
                .page_reader()
                .map(Arc::new)
                .map_err(read_error)
        };
        let Some(request) = &self.request else {
            return open();
        };
        if let Some(view) = request.get() {
            return Ok(view.reader.clone());
        }
        // Migration can finish between the confirmed and pool lookups.
        // Pin the first successful open, leaving failures retryable.
        let reader = open()?;
        let height = reader.read_meta().map_err(read_error)?.indexed_height;
        let view = request.get_or_init(|| RequestView { reader, height });
        Ok(view.reader.clone())
    }

    fn read<T>(
        &self,
        query: impl FnOnce() -> Result<T, IndexerReadError>,
    ) -> Result<T, IndexerReadError> {
        query().inspect_err(|error| {
            // None of these is evidence of corruption, which is what `health`
            // keeps reporting: a migrating store opens later, and an
            // unreadable box is intact.
            if !error.is_scan_limit() && !error.is_store_unavailable() && !error.is_unreadable_box()
            {
                tracing::warn!(%error, "indexer read failed");
                *self
                    .inner
                    .read_error
                    .write()
                    .unwrap_or_else(|p| p.into_inner()) = Some(error.clone());
            }
        })
    }

    fn box_page(
        &self,
        owner: PageOwner,
        page: Page,
        dir: SortDir,
        unspent: bool,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page_with_budget(owner, page, dir, unspent, u32::MAX)
    }

    fn box_page_with_budget(
        &self,
        owner: PageOwner,
        page: Page,
        dir: SortDir,
        unspent: bool,
        max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let entries = reader
                .entries_with_budget(owner, page, dir, unspent, max_scan_rows)
                .map_err(read_error)?
                .unwrap_or_default();
            list_boxes(&reader, entries.into_iter().map(i64::unsigned_abs))
        })
    }

    fn owner(owner: BoxOwner) -> PageOwner {
        match owner {
            BoxOwner::Address(id) => PageOwner::AddressBoxes(id),
            BoxOwner::Template(id) => PageOwner::Template(id),
            BoxOwner::Token(id) => PageOwner::Token(id),
        }
    }

    /// Apply the boot contract:
    /// - `config.enabled = false` → `None`. (No `/blockchain/*` router
    ///   mounts; `ergo-api` returns 404 on any indexed path.)
    /// - `config.enabled = true` and `IndexerStore::open` succeeds →
    ///   `Some(syncing_handle)` with `indexed_height` seeded from the
    ///   persisted meta and the store wired in.
    /// - Schema 2 → `Some(migrating_handle)`; the worker converts the private
    ///   store before publishing it for queries.
    /// - Boot-time `IndexerError::SchemaCorruption` → `Some(halted)`
    ///   with `IndexerHaltReason::SchemaCorruption`. No store wired.
    /// - Any other boot-time `IndexerError` → `Some(halted)` with
    ///   `IndexerHaltReason::DbCorruption`. No store wired.
    ///
    /// The polling task is *not* spawned here — the handle is returned
    /// to the caller (the node-startup wiring) which then spawns the
    /// task against the same store.
    pub fn boot(config: &IndexerConfig, datadir: &Path) -> Option<Self> {
        Self::boot_with_cache(config, datadir, CacheBudget::INDEXER, None)
    }

    /// Boot the optional indexer with a separate redb page-cache budget.
    /// `tip` is the height of the applied chain if the node starts at the
    /// tip. The index then gets the budget for it unless it is behind.
    pub fn boot_with_cache(
        config: &IndexerConfig,
        datadir: &Path,
        cache: CacheBudget,
        tip: Option<u32>,
    ) -> Option<Self> {
        if !config.enabled {
            return None;
        }

        let path = datadir.join(&config.db_filename);
        let mut opened = IndexerStore::open_for_boot(&path, cache.bytes(tip.is_some()));
        let behind = match (&opened, tip) {
            (Ok((store, outcome)), Some(tip)) => {
                *outcome == OpenOutcome::MigrationPending
                    || store
                        .read_meta()
                        .is_ok_and(|meta| meta.indexed_height + AT_TIP_BLOCKS < u64::from(tip))
            }
            _ => false,
        };
        if behind && cache.syncing != cache.at_tip {
            drop(opened);
            opened = IndexerStore::open_for_boot(&path, cache.syncing);
        }
        match opened {
            Ok((mut store, outcome)) => {
                store.set_rollback_window(config.rollback_window);
                let meta = match store.read_meta() {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            reason = ?e.halt_reason(),
                            "indexer halted: read_meta failed on boot",
                        );
                        if e.is_storage_error() {
                            report_indexer_storage_failure(
                                Some(&path),
                                "indexer_read_meta",
                                None,
                                &e,
                            );
                        }
                        return Some(Self::halted(e.halt_reason()));
                    }
                };
                let handle = if outcome == OpenOutcome::MigrationPending {
                    let handle = Self::syncing(meta.indexed_height);
                    handle.set_status(IndexerStatus::Migrating);
                    *handle
                        .inner
                        .pending_migration
                        .write()
                        .unwrap_or_else(|p| p.into_inner()) = Some(store);
                    handle
                } else {
                    Self::with_store(store, meta.indexed_height)
                };
                let _ = handle.inner.at_tip_cache.set(cache.at_tip);
                Some(handle)
            }
            Err(IndexerError::SchemaCorruption) => {
                tracing::error!(
                    reason = ?IndexerHaltReason::SchemaCorruption,
                    "indexer halted: schema_version key missing",
                );
                Some(Self::halted(IndexerHaltReason::SchemaCorruption))
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    reason = ?e.halt_reason(),
                    "indexer halted: store open failed",
                );
                if e.is_storage_error() {
                    report_indexer_storage_failure(Some(&path), "indexer_store_open", None, &e);
                }
                Some(Self::halted(e.halt_reason()))
            }
        }
    }

    /// Construct a handle pre-set to `Halted(reason)`. Used by the
    /// boot-time halt path when the indexer is enabled but the DB is
    /// unopenable / schema is corrupt.
    pub fn halted(reason: IndexerHaltReason) -> Self {
        Self {
            request: None,
            inner: Arc::new(HandleInner {
                status: RwLock::new(IndexerStatus::Halted(reason)),
                indexed_height: RwLock::new(0),
                store: RwLock::new(None),
                pending_migration: RwLock::new(None),
                read_error: RwLock::new(None),
                at_tip_cache: OnceLock::new(),
            }),
        }
    }

    /// Construct a fresh handle in the `Syncing` state with
    /// `indexed_height = 0` and no store attached. Useful for tests
    /// that don't need a real backing DB.
    pub fn syncing(indexed_height: u64) -> Self {
        Self {
            request: None,
            inner: Arc::new(HandleInner {
                status: RwLock::new(IndexerStatus::Syncing),
                indexed_height: RwLock::new(indexed_height),
                store: RwLock::new(None),
                pending_migration: RwLock::new(None),
                read_error: RwLock::new(None),
                at_tip_cache: OnceLock::new(),
            }),
        }
    }

    /// Successful-boot constructor: `Syncing` status, store wired in,
    /// `indexed_height` mirror seeded from persisted meta.
    pub fn with_store(store: IndexerStore, indexed_height: u64) -> Self {
        Self {
            request: None,
            inner: Arc::new(HandleInner {
                status: RwLock::new(IndexerStatus::Syncing),
                indexed_height: RwLock::new(indexed_height),
                store: RwLock::new(Some(Arc::new(store))),
                pending_migration: RwLock::new(None),
                read_error: RwLock::new(None),
                at_tip_cache: OnceLock::new(),
            }),
        }
    }

    /// Read-only access to the backing store (used by the polling
    /// task and the per-type read methods). `None` while migrating or halted.
    pub fn store(&self) -> Option<Arc<IndexerStore>> {
        self.inner
            .store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Give the database the page cache for a node at the tip, if it has
    /// another one. redb cannot change it while the database is open, so this
    /// closes and opens it; queries wait meanwhile. `Ok(false)`: a query still
    /// reads, nothing was done. After an error there is no store.
    pub(crate) fn use_at_tip_cache(&self) -> Result<bool, IndexerError> {
        let Some(&bytes) = self.inner.at_tip_cache.get() else {
            return Ok(true);
        };
        // No new query gets the store while this is held.
        let mut slot = self.inner.store.write().unwrap_or_else(|p| p.into_inner());
        let Some(shared) = slot.as_mut() else {
            return Ok(true);
        };
        let before = shared.redb_cache_capacity_bytes();
        if before == bytes {
            return Ok(true);
        }
        let started = Instant::now();
        while !Arc::get_mut(shared).is_some_and(IndexerStore::is_sole_user) {
            if started.elapsed() >= QUERY_WAIT {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let Some(store) = slot.take().and_then(Arc::into_inner) else {
            return Err(redb::DatabaseError::DatabaseAlreadyOpen.into());
        };
        *slot = Some(Arc::new(store.reopen(bytes)?));
        tracing::info!(
            cache_bytes_before = before,
            cache_bytes = bytes,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "index at the tip: database opened again with a smaller page cache",
        );
        Ok(true)
    }

    pub(crate) fn finish_boot(
        &self,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<(), IndexerError> {
        self.finish_boot_with(cancel, |store| store.finish_migration(cancel))
    }

    pub(crate) fn finish_boot_with(
        &self,
        cancel: &std::sync::atomic::AtomicBool,
        migrate: impl FnOnce(IndexerStore) -> Result<IndexerStore, IndexerError>,
    ) -> Result<(), IndexerError> {
        let pending = self
            .inner
            .pending_migration
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(store) = pending {
            let store = migrate(store)?;
            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                return Err(IndexerError::MigrationCancelled);
            }
            self.set_indexed_height(store.read_meta()?.indexed_height);
            *self.inner.store.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(store));
            self.set_status(IndexerStatus::Syncing);
        }
        Ok(())
    }

    /// Update the in-memory status. Called by the polling task on
    /// transition.
    pub fn set_status(&self, next: IndexerStatus) {
        *self.inner.status.write().unwrap_or_else(|p| p.into_inner()) = next;
    }

    /// Update the cached `indexed_height` after a successful per-block
    /// commit. The in-loop halt contract relies on this mirroring the
    /// last successful redb commit.
    pub fn set_indexed_height(&self, height: u64) {
        *self
            .inner
            .indexed_height
            .write()
            .unwrap_or_else(|p| p.into_inner()) = height;
    }
}

impl IndexerQuery for IndexerHandle {
    fn request_view(&self) -> Option<Arc<dyn IndexerQuery>> {
        Some(Arc::new(Self {
            inner: self.inner.clone(),
            request: Some(OnceLock::new()),
        }))
    }

    fn indexed_height(&self) -> u64 {
        if let Some(view) = self.request.as_ref().and_then(OnceLock::get) {
            return view.height;
        }
        // Recover from a poisoned lock rather than propagating the
        // poison panic — a poisoned status lock means a prior writer
        // panicked, but `IndexedHeight: u64` is atomic-write at the
        // bit level so the data behind the guard is always a valid
        // height. Letting `/blockchain/indexedHeight` continue to
        // serve reads after an indexer fault is the explicit
        // recovery posture: degrade, don't halt.
        *self
            .inner
            .indexed_height
            .read()
            .unwrap_or_else(|p| p.into_inner())
    }

    fn status(&self) -> IndexerStatus {
        // Same recovery posture as `indexed_height`: `IndexerStatus`
        // is a small enum, always in some valid variant, so a
        // poisoned read guard still wraps a meaningful status — and
        // serving it lets the API surface report Halted (or whatever
        // the last writer set) instead of taking down the API task.
        self.inner
            .status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn health(&self) -> Result<IndexerHealthDto, IndexerReadError> {
        if let Some(error) = self
            .inner
            .read_error
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Err(error);
        }
        // Offline handles explicitly report Syncing/Halted through status;
        // their absent counters are not a successful database read.
        if !self.is_caught_up()
            && self.request.as_ref().and_then(OnceLock::get).is_none()
            && self.store().is_none()
        {
            return Ok(IndexerHealthDto {
                drift_skips: crate::segment_buffer::secondary_index_drift_skips(),
                ..IndexerHealthDto::default()
            });
        }
        self.read(|| {
            let snapshot = self.reader()?.health_snapshot().map_err(read_error)?;
            Ok(IndexerHealthDto {
                repair_pending: snapshot.repair_pending,
                repair_next_gi: snapshot.repair_next_gi,
                repair_skipped: snapshot.repair_skipped,
                drift_skips: crate::segment_buffer::secondary_index_drift_skips(),
                global_boxes: snapshot.meta.global_box_index,
                global_txs: snapshot.meta.global_tx_index,
            })
        })
    }

    fn indexed_tip(&self) -> Result<Option<(u64, crate::HeaderId)>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let meta = reader.read_meta().map_err(read_error)?;
            Ok(meta.indexed_header_id.map(|id| (meta.indexed_height, id)))
        })
    }

    fn box_by_id(&self, id: &BoxId) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
        self.read(|| self.reader()?.read_box(id).map_err(read_error))
    }

    fn box_by_global_index(&self, n: u64) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
        self.read(|| {
            let store = self.reader()?;
            let Some(id) = store.read_numeric_box(n).map_err(read_error)? else {
                return Ok(None);
            };
            store
                .read_box(&id)
                .map_err(read_error)?
                .map(Some)
                .ok_or_else(|| {
                    IndexerReadError::new(format!(
                        "indexed box row {} is missing",
                        hex::encode(id.as_bytes())
                    ))
                })
        })
    }

    fn boxes_by_global_range(
        &self,
        lo: u64,
        hi: u64,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let end = hi.min(reader.read_meta().map_err(read_error)?.global_box_index);
            list_boxes(&reader, lo..end)
        })
    }

    fn tx_by_id(&self, id: &TxId) -> Result<Option<IndexedTxDto>, IndexerReadError> {
        self.read(|| self.reader()?.read_tx(id).map_err(read_error))
    }

    fn boxes_latest_paged(&self, page: Page) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let count = reader.read_meta().map_err(read_error)?.global_box_index;
            let end = count.saturating_sub(u64::from(page.offset));
            let start = end.saturating_sub(u64::from(page.limit));
            list_boxes(&reader, (start..end).rev())
        })
    }

    fn tx_by_global_index(&self, n: u64) -> Result<Option<IndexedTxDto>, IndexerReadError> {
        self.read(|| {
            let store = self.reader()?;
            let Some(id) = store.read_numeric_tx(n).map_err(read_error)? else {
                return Ok(None);
            };
            store
                .read_tx(&id)
                .map_err(read_error)?
                .map(Some)
                .ok_or_else(|| {
                    IndexerReadError::new(format!(
                        "indexed transaction row {} is missing",
                        hex::encode(id.as_bytes())
                    ))
                })
        })
    }

    fn txs_by_global_range(&self, lo: u64, hi: u64) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let end = hi.min(reader.read_meta().map_err(read_error)?.global_tx_index);
            (lo..end).map(|n| try_global_tx(&reader, n)).collect()
        })
    }

    fn address_balance(&self, hash: &TreeHash) -> Result<Option<BalanceDto>, IndexerReadError> {
        self.read(|| {
            let address = self.reader()?.read_address(hash).map_err(read_error)?;
            Ok(address.and_then(|a| a.balance).map(|balance| BalanceDto {
                nano_ergs: balance.nano_ergs,
                tokens: balance.tokens,
            }))
        })
    }

    fn txs_latest_paged(&self, page: Page) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let count = reader.read_meta().map_err(read_error)?.global_tx_index;
            let end = count.saturating_sub(u64::from(page.offset));
            let start = end.saturating_sub(u64::from(page.limit));
            (start..end)
                .rev()
                .map(|n| try_global_tx(&reader, n))
                .collect()
        })
    }

    fn address_txs_paged(
        &self,
        hash: &TreeHash,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let entries = reader
                .entries(PageOwner::AddressTxs(*hash), page, dir, false)
                .map_err(read_error)?
                .unwrap_or_default();
            entries
                .into_iter()
                .map(|entry| try_dereference_tx(&reader, entry))
                .collect()
        })
    }

    fn address_boxes_paged(
        &self,
        hash: &TreeHash,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page(PageOwner::AddressBoxes(*hash), page, dir, false)
    }

    fn address_unspent_paged(
        &self,
        hash: &TreeHash,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page(PageOwner::AddressBoxes(*hash), page, dir, true)
    }

    fn address_unspent_paged_with_budget(
        &self,
        hash: &TreeHash,
        page: Page,
        dir: SortDir,
        max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page_with_budget(
            PageOwner::AddressBoxes(*hash),
            page,
            dir,
            true,
            max_scan_rows,
        )
    }

    fn address_total_txs(&self, hash: &TreeHash) -> Result<u64, IndexerReadError> {
        self.read(|| {
            Ok(self
                .reader()?
                .read_address(hash)
                .map_err(read_error)?
                .map(|a| total_count(a.segment.tx_segment_count, a.segment.txs.len()))
                .unwrap_or(0))
        })
    }

    fn address_total_boxes(&self, hash: &TreeHash) -> Result<u64, IndexerReadError> {
        self.read(|| {
            Ok(self
                .reader()?
                .read_address(hash)
                .map_err(read_error)?
                .map(|a| total_count(a.segment.box_segment_count, a.segment.boxes.len()))
                .unwrap_or(0))
        })
    }

    fn template_boxes_paged(
        &self,
        hash: &TemplateHash,
        page: Page,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page(PageOwner::Template(*hash), page, SortDir::Desc, false)
    }

    fn template_unspent_paged(
        &self,
        hash: &TemplateHash,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page(PageOwner::Template(*hash), page, dir, true)
    }

    fn template_unspent_paged_with_budget(
        &self,
        hash: &TemplateHash,
        page: Page,
        dir: SortDir,
        max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page_with_budget(PageOwner::Template(*hash), page, dir, true, max_scan_rows)
    }

    fn template_total_boxes(&self, hash: &TemplateHash) -> Result<u64, IndexerReadError> {
        self.read(|| {
            Ok(self
                .reader()?
                .read_template(hash)
                .map_err(read_error)?
                .map(|t| total_count(t.segment.box_segment_count, t.segment.boxes.len()))
                .unwrap_or(0))
        })
    }

    fn token_by_id(&self, id: &TokenId) -> Result<Option<IndexedTokenDto>, IndexerReadError> {
        self.read(|| {
            Ok(self
                .reader()?
                .read_token(id)
                .map_err(read_error)?
                .as_ref()
                .map(token_to_dto))
        })
    }

    fn tokens_by_ids(&self, ids: &[TokenId]) -> Result<Vec<IndexedTokenDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let mut tokens = Vec::new();
            for id in ids {
                if let Some(token) = reader.read_token(id).map_err(read_error)? {
                    tokens.push(token_to_dto(&token));
                }
            }
            Ok(tokens)
        })
    }

    fn token_boxes_paged(
        &self,
        id: &TokenId,
        page: Page,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page(PageOwner::Token(*id), page, SortDir::Desc, false)
    }

    fn token_unspent_paged(
        &self,
        id: &TokenId,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page(PageOwner::Token(*id), page, dir, true)
    }

    fn token_unspent_paged_with_budget(
        &self,
        id: &TokenId,
        page: Page,
        dir: SortDir,
        max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.box_page_with_budget(PageOwner::Token(*id), page, dir, true, max_scan_rows)
    }

    fn token_total_boxes(&self, id: &TokenId) -> Result<u64, IndexerReadError> {
        self.read(|| {
            Ok(self
                .reader()?
                .read_token(id)
                .map_err(read_error)?
                .map(|t| total_count(t.segment.box_segment_count, t.segment.boxes.len()))
                .unwrap_or(0))
        })
    }

    fn boxes_after(
        &self,
        owner: BoxOwner,
        unspent: bool,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
        max_scan_rows: u32,
    ) -> Result<Slice<IndexedBoxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let found = reader
                .entries_after(
                    Self::owner(owner),
                    after,
                    limit,
                    dir,
                    unspent,
                    max_scan_rows,
                )
                .map_err(read_error)?;
            Ok(Slice {
                next: found.entries.last().copied().filter(|_| found.more),
                rows: list_boxes(&reader, found.entries.into_iter())?,
                scanned: found.scanned,
            })
        })
    }

    fn address_txs_after(
        &self,
        hash: &TreeHash,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
    ) -> Result<Slice<IndexedTxDto>, IndexerReadError> {
        self.read(|| {
            let reader = self.reader()?;
            let owner = PageOwner::AddressTxs(*hash);
            let found = reader
                .entries_after(owner, after, limit, dir, false, u32::MAX)
                .map_err(read_error)?;
            Ok(Slice {
                next: found.entries.last().copied().filter(|_| found.more),
                rows: found
                    .entries
                    .into_iter()
                    .map(|n| try_global_tx(&reader, n))
                    .collect::<Result<_, _>>()?,
                scanned: found.scanned,
            })
        })
    }

    fn rent_candidates(
        &self,
        cutoff: u32,
        after: Option<(u32, i64)>,
        limit: u32,
    ) -> Result<Vec<StorageRentEligibleDto>, IndexerReadError> {
        self.read(|| {
            self.reader()?
                .read_storage_rent_eligible_after(cutoff, after, limit)
                .map_err(read_error)
        })
    }

    fn storage_rent_after(
        &self,
        lo: u32,
        hi: u32,
        after: Option<(u32, i64)>,
        limit: u32,
        dir: SortDir,
        max_rows: u32,
    ) -> Result<(Vec<StorageRentEligibleDto>, u64), IndexerReadError> {
        let page = Page { offset: 0, limit };
        self.read(|| {
            self.reader()?
                .read_storage_rent_after(lo, hi, after, page, dir, max_rows)
                .map_err(read_error)
        })
    }

    fn storage_rent_eligible_paged(
        &self,
        cutoff: u32,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<StorageRentEligibleDto>, IndexerReadError> {
        self.read(|| {
            self.reader()?
                .read_storage_rent_in_creation_range_paged(0, cutoff, page.offset, page.limit, dir)
                .map_err(read_error)
        })
    }

    fn storage_rent_eligible_total(&self, cutoff: u32) -> Result<u64, IndexerReadError> {
        self.read(|| {
            self.reader()?
                .read_storage_rent_total_in_creation_range(0, cutoff)
                .map_err(read_error)
        })
    }

    fn storage_rent_in_creation_range(
        &self,
        lo: u32,
        hi: u32,
        page: Page,
        dir: SortDir,
    ) -> Result<Vec<StorageRentEligibleDto>, IndexerReadError> {
        self.read(|| {
            self.reader()?
                .read_storage_rent_in_creation_range_paged(lo, hi, page.offset, page.limit, dir)
                .map_err(read_error)
        })
    }

    fn storage_rent_page_with_budget(
        &self,
        lo: u32,
        hi: u32,
        page: Page,
        dir: SortDir,
        max_rows: u32,
    ) -> Result<(Vec<StorageRentEligibleDto>, u64), IndexerReadError> {
        self.read(|| {
            self.reader()?
                .read_storage_rent_after(lo, hi, None, page, dir, max_rows)
                .map_err(read_error)
        })
    }

    fn storage_rent_total_in_creation_range(
        &self,
        lo: u32,
        hi: u32,
    ) -> Result<u64, IndexerReadError> {
        self.read(|| {
            self.reader()?
                .read_storage_rent_total_in_creation_range(lo, hi)
                .map_err(read_error)
        })
    }
}

/// `box_segment_count * SEGMENT_THRESHOLD + head_len` — exact total
/// because each spill is exactly 512 entries (`segment_buffer.rs`
/// drains in fixed-size chunks).
fn total_count(segment_count: i32, head_len: usize) -> u64 {
    let segments = segment_count.max(0) as u64;
    segments * SEGMENT_THRESHOLD as u64 + head_len as u64
}

/// Apply `(offset, limit)` after sort direction. Returns a slice of the
/// caller's `entries` buffer; ASC keeps oldest-first order, DESC reverses.
#[cfg(test)]
fn slice_paged(entries: &[i64], page: Page, dir: SortDir) -> Vec<i64> {
    let len = entries.len();
    let offset = (page.offset as usize).min(len);
    let end = offset.saturating_add(page.limit as usize).min(len);
    match dir {
        SortDir::Asc => entries[offset..end].to_vec(),
        // Reverse-then-slice avoids materializing the full reversed list:
        // newest is at index `len - 1`, so window [len - end, len - offset]
        // contains the page when reversed.
        SortDir::Desc => {
            let lo = len.saturating_sub(end);
            let hi = len.saturating_sub(offset);
            entries[lo..hi].iter().rev().copied().collect()
        }
    }
}

fn read_error(error: IndexerError) -> IndexerReadError {
    match error {
        IndexerError::ScanLimitExceeded => IndexerReadError::scan_limit_exceeded(),
        IndexerError::BoxUnreadable { .. } => IndexerReadError::unreadable_box(error.to_string()),
        _ => IndexerReadError::new(error.to_string()),
    }
}

/// Resolve every referenced row. Missing rows inside a page are inconsistent
/// storage, unlike an absent page owner; return an error rather than a partial page.
fn try_dereference_tx(store: &PageReader, entry: i64) -> Result<IndexedTxDto, IndexerReadError> {
    let n = u64::try_from(entry)
        .map_err(|_| IndexerReadError::new(format!("negative tx-segment entry {entry}")))?;
    try_global_tx(store, n)
}

fn try_global_tx(store: &PageReader, n: u64) -> Result<IndexedTxDto, IndexerReadError> {
    let id = store
        .read_numeric_tx(n)
        .map_err(read_error)?
        .ok_or_else(|| IndexerReadError::new(format!("numeric transaction row {n} is missing")))?;
    store.read_tx(&id).map_err(read_error)?.ok_or_else(|| {
        IndexerReadError::new(format!(
            "indexed transaction row {} is missing",
            hex::encode(id.as_bytes())
        ))
    })
}

/// The boxes with these global indexes. One that is intact but does not read is
/// left out, so that it does not fail its page.
fn list_boxes(
    store: &PageReader,
    numbers: impl Iterator<Item = u64>,
) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
    numbers
        .filter_map(|n| match try_global_box(store, n) {
            Err(error) if error.is_unreadable_box() => {
                tracing::warn!(global_index = n, %error, "box left out of a page");
                None
            }
            read => Some(read),
        })
        .collect()
}

fn try_global_box(store: &PageReader, n: u64) -> Result<IndexedBoxDto, IndexerReadError> {
    let id = store
        .read_numeric_box(n)
        .map_err(|error| IndexerReadError::new(error.to_string()))?
        .ok_or_else(|| IndexerReadError::new(format!("numeric box row {n} is missing")))?;
    store.read_box(&id).map_err(read_error)?.ok_or_else(|| {
        IndexerReadError::new(format!(
            "indexed box row {} is missing",
            hex::encode(id.as_bytes())
        ))
    })
}

/// Project a persisted `IndexedToken` to the wire DTO. Per
/// `IndexedToken::from_box` (token.rs:75-112), all five `Option` fields
/// are pinned to `Some(_)` for well-formed records; missing R4/R5/R6
/// registers are stored as `Some("")` / `Some("")` / `Some(0)` so the
/// `unwrap_or_default()` paths below are vacuous on the apply path
/// they only fire if a record is truncated or constructed via
/// `IndexedToken::empty` (which apply paths never persist).
///
/// `emission_amount` is u64 in storage but `i64` on the wire to match
/// Scala's `Long` JSON shape (openapi `format: int64, minimum: 1`).
/// The cast is loss-free for any realistic emission value.
fn token_to_dto(t: &crate::token::IndexedToken) -> IndexedTokenDto {
    IndexedTokenDto {
        token_id: t.token_id,
        creating_box_id: t
            .creating_box_id
            .unwrap_or_else(|| BoxId::from_bytes([0u8; 32])),
        emission_amount: t.emission_amount.unwrap_or(0) as i64,
        name: t.name.clone().unwrap_or_default(),
        description: t.description.clone().unwrap_or_default(),
        decimals: t.decimals.unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- happy path -----

    #[test]
    fn a_request_retries_a_transaction_after_the_store_opens() {
        use crate::{apply::TemplateKey, test_fixtures as fixtures};
        let dir = tempfile::tempdir().unwrap();
        let txs = fixtures::blocks(false);
        let tx = ergo_ser::transaction::transaction_id(&txs[0][0]).unwrap();
        let store = fixtures::build(&dir.path().join("pending.redb"), &txs, TemplateKey::Current);
        let handle = IndexerHandle::syncing(0);
        handle.set_status(IndexerStatus::Migrating);
        *handle.inner.pending_migration.write().unwrap() = Some(store);
        let request = handle.request_view().unwrap();
        assert!(request
            .tx_by_id(tx.as_digest())
            .unwrap_err()
            .is_store_unavailable());
        handle
            .finish_boot_with(&std::sync::atomic::AtomicBool::new(false), Ok)
            .unwrap();
        handle.set_status(IndexerStatus::CaughtUp);
        let record = request.tx_by_id(tx.as_digest()).unwrap().unwrap();
        assert_eq!(&record.id, tx.as_digest());
        assert_eq!(request.indexed_height(), txs.len() as u64);
    }

    #[test]
    fn syncing_handle_reports_syncing() {
        let h = IndexerHandle::syncing(0);
        assert_eq!(h.status(), IndexerStatus::Syncing);
        assert!(!h.is_caught_up());
        assert_eq!(h.indexed_height(), 0);
        assert!(h.store().is_none());
    }

    #[test]
    fn halted_handle_reports_halt_reason() {
        let h = IndexerHandle::halted(IndexerHaltReason::DbCorruption);
        assert_eq!(
            h.status(),
            IndexerStatus::Halted(IndexerHaltReason::DbCorruption)
        );
        assert!(!h.is_caught_up());
        assert!(h.store().is_none());
    }

    #[test]
    fn caught_up_transition_flips_is_caught_up() {
        let h = IndexerHandle::syncing(0);
        h.set_status(IndexerStatus::CaughtUp);
        h.set_indexed_height(1234);
        assert!(h.is_caught_up());
        assert_eq!(h.indexed_height(), 1234);
    }

    mod fallible_reads {
        use super::*;
        use crate::segment::Segment;
        use crate::segment_id::token_unique_id;
        use crate::store::{TestRawRow, TestRawRows};
        use crate::template::{write_indexed_template, IndexedTemplate};
        use ergo_primitives::digest::Digest32;
        use ergo_primitives::writer::VlqWriter;
        use tempfile::TempDir;

        // ----- helpers -----

        fn d(seed: u8) -> Digest32 {
            Digest32::from_bytes([seed; 32])
        }

        fn handle_with_store() -> (IndexerHandle, TempDir) {
            let tmp = TempDir::new().unwrap();
            let path = tmp.path().join("indexer.redb");
            let (store, _) = crate::store::IndexerStore::open(&path).unwrap();
            (IndexerHandle::with_store(store, 0), tmp)
        }

        fn template_row(template_hash: TemplateHash, boxes: Vec<i64>) -> Vec<u8> {
            let mut writer = VlqWriter::new();
            write_indexed_template(
                &mut writer,
                &IndexedTemplate {
                    template_hash,
                    segment: Segment {
                        boxes,
                        ..Segment::empty()
                    },
                },
            );
            writer.result()
        }

        fn page() -> Page {
            Page {
                offset: 0,
                limit: 100,
            }
        }

        // ----- happy path -----

        #[test]
        fn token_batch_and_template_total_share_the_request_snapshot() {
            use crate::token::{write_indexed_token, IndexedToken};

            let (handle, _tmp) = handle_with_store();
            let token = d(0x31);
            let template = d(0x32);
            let ids = [token, d(0x33), token];
            let old = handle.request_view().unwrap();
            assert_eq!(old.template_total_boxes(&template).unwrap(), 0);
            let mut writer = VlqWriter::new();
            write_indexed_token(&mut writer, &IndexedToken::empty(token));
            handle
                .store()
                .unwrap()
                .write_test_raw_rows(TestRawRows {
                    indexed_token: Some(TestRawRow {
                        key: token_unique_id(&token).as_bytes(),
                        value: &writer.result(),
                    }),
                    indexed_template: Some(TestRawRow {
                        key: template.as_bytes(),
                        value: &template_row(template, vec![1]),
                    }),
                    ..Default::default()
                })
                .unwrap();
            assert!(old.tokens_by_ids(&ids).unwrap().is_empty());
            assert_eq!(old.template_total_boxes(&template).unwrap(), 0);
            let new = handle.request_view().unwrap();
            let row = new.token_by_id(&token).unwrap().unwrap();
            assert_eq!(new.tokens_by_ids(&ids).unwrap(), vec![row.clone(), row]);
            assert_eq!(new.template_total_boxes(&template).unwrap(), 1);
        }

        #[test]
        fn fallible_template_read_returns_empty_for_unknown_template() {
            let (handle, _tmp) = handle_with_store();

            assert_eq!(
                handle
                    .try_template_unspent_paged(&d(0x11), page(), SortDir::Asc)
                    .unwrap(),
                Vec::new()
            );
        }

        // ----- error paths -----

        #[test]
        fn halted_handle_fallible_reads_report_unavailable() {
            let handle = IndexerHandle::halted(IndexerHaltReason::DbCorruption);

            assert_eq!(
                handle.try_box_by_id(&d(0x21)).unwrap_err().to_string(),
                "indexer store is unavailable"
            );
            assert_eq!(
                handle
                    .try_template_unspent_paged(&d(0x22), page(), SortDir::Asc)
                    .unwrap_err()
                    .to_string(),
                "indexer store is unavailable"
            );
            assert_eq!(
                handle.try_token_by_id(&d(0x23)).unwrap_err().to_string(),
                "indexer store is unavailable"
            );
        }

        #[test]
        fn fallible_template_read_errors_when_numeric_box_row_is_missing() {
            let (handle, _tmp) = handle_with_store();
            let template_hash = d(0x31);
            let template_bytes = template_row(template_hash, vec![7]);
            handle
                .store()
                .unwrap()
                .write_test_raw_rows(TestRawRows {
                    indexed_template: Some(TestRawRow {
                        key: template_hash.as_bytes(),
                        value: &template_bytes,
                    }),
                    ..TestRawRows::default()
                })
                .unwrap();

            assert_eq!(
                handle
                    .try_template_unspent_paged(&template_hash, page(), SortDir::Asc)
                    .unwrap_err()
                    .to_string(),
                "numeric box row 7 is missing"
            );
            assert!(handle
                .template_unspent_paged(&template_hash, page(), SortDir::Asc)
                .is_err());
        }

        #[test]
        fn fallible_template_read_errors_when_indexed_box_row_is_missing() {
            let (handle, _tmp) = handle_with_store();
            let template_hash = d(0x41);
            let box_id = d(0x42);
            let template_bytes = template_row(template_hash, vec![7]);
            let numeric_key = 7u64.to_be_bytes();
            handle
                .store()
                .unwrap()
                .write_test_raw_rows(TestRawRows {
                    indexed_template: Some(TestRawRow {
                        key: template_hash.as_bytes(),
                        value: &template_bytes,
                    }),
                    numeric_box: Some(TestRawRow {
                        key: &numeric_key,
                        value: box_id.as_bytes(),
                    }),
                    ..TestRawRows::default()
                })
                .unwrap();

            assert_eq!(
                handle
                    .try_template_unspent_paged(&template_hash, page(), SortDir::Asc)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "indexed box row {} is missing",
                    hex::encode(box_id.as_bytes())
                )
            );
            assert!(handle
                .template_unspent_paged(&template_hash, page(), SortDir::Asc)
                .is_err());
        }

        #[test]
        fn fallible_box_read_preserves_storage_failure() {
            let (handle, _tmp) = handle_with_store();
            let box_id = d(0x51);
            handle
                .store()
                .unwrap()
                .write_test_raw_rows(TestRawRows {
                    indexed_box: Some(TestRawRow {
                        key: box_id.as_bytes(),
                        value: &[0xFF],
                    }),
                    ..TestRawRows::default()
                })
                .unwrap();

            assert!(handle.try_box_by_id(&box_id).is_err());
            assert!(handle.box_by_id(&box_id).is_err());
        }

        #[test]
        fn fallible_token_read_preserves_storage_failure() {
            let (handle, _tmp) = handle_with_store();
            let token_id = d(0x61);
            let token_key = token_unique_id(&token_id);
            handle
                .store()
                .unwrap()
                .write_test_raw_rows(TestRawRows {
                    indexed_token: Some(TestRawRow {
                        key: token_key.as_bytes(),
                        value: &[0xFF],
                    }),
                    ..TestRawRows::default()
                })
                .unwrap();

            assert!(handle.try_token_by_id(&token_id).is_err());
            assert!(handle.token_by_id(&token_id).is_err());
        }
    }

    mod address_balance {
        use super::*;
        use crate::address::{BalanceInfo, IndexedAddress};
        use crate::segment::Segment;
        use crate::store::address::write_address;
        use ergo_primitives::digest::Digest32;
        use tempfile::TempDir;

        fn d(seed: u8) -> Digest32 {
            Digest32::from_bytes([seed; 32])
        }

        fn handle_with_store() -> (IndexerHandle, TempDir) {
            let tmp = TempDir::new().unwrap();
            let path = tmp.path().join("indexer.redb");
            let (store, _) = crate::store::IndexerStore::open(&path).unwrap();
            (IndexerHandle::with_store(store, 0), tmp)
        }

        #[test]
        fn halted_handle_without_store_reports_unavailable() {
            let h = IndexerHandle::halted(IndexerHaltReason::DbCorruption);
            assert!(h.address_balance(&d(0xAA)).is_err());
        }

        #[test]
        fn returns_none_when_address_not_indexed() {
            let (h, _tmp) = handle_with_store();
            assert!(h.address_balance(&d(0xAA)).unwrap().is_none());
        }

        #[test]
        fn projects_persisted_balance_to_dto() {
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();

            let tree_hash = d(0xAA);
            let token_a = d(0xB1);
            let token_b = d(0xB2);
            let rec = IndexedAddress {
                tree_hash,
                balance: Some(BalanceInfo {
                    nano_ergs: 1_000_000_000,
                    tokens: vec![(token_a, 5), (token_b, 7)],
                }),
                segment: Segment::empty(),
            };

            let write_txn = store.begin_write().unwrap();
            write_address(&write_txn, &tree_hash, &rec).unwrap();
            write_txn.commit().unwrap();

            let dto = h
                .address_balance(&tree_hash)
                .unwrap()
                .expect("address present");
            assert_eq!(dto.nano_ergs, 1_000_000_000);
            assert_eq!(dto.tokens, vec![(token_a, 5), (token_b, 7)]);
        }

        #[test]
        fn preserves_token_insertion_order() {
            // Order parity with Scala BalanceInfo.tokens ArrayBuffer:
            // first-touch order is the on-wire order.
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();

            let tree_hash = d(0xCC);
            let id_first = d(0x10);
            let id_second = d(0x20);
            let id_third = d(0x30);
            let rec = IndexedAddress {
                tree_hash,
                balance: Some(BalanceInfo {
                    nano_ergs: 0,
                    tokens: vec![(id_first, 1), (id_second, 2), (id_third, 3)],
                }),
                segment: Segment::empty(),
            };

            let write_txn = store.begin_write().unwrap();
            write_address(&write_txn, &tree_hash, &rec).unwrap();
            write_txn.commit().unwrap();

            let dto = h
                .address_balance(&tree_hash)
                .unwrap()
                .expect("address present");
            assert_eq!(
                dto.tokens,
                vec![(id_first, 1), (id_second, 2), (id_third, 3)]
            );
        }

        #[test]
        fn returns_none_for_record_without_balance() {
            // Spill-style records carry `balance: None` per address.rs:138.
            // Surfacing them as `None` keeps the reader contract clean
            // (the API layer can fall back to zero-balance).
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();

            let tree_hash = d(0xDD);
            let rec = IndexedAddress {
                tree_hash,
                balance: None,
                segment: Segment::empty(),
            };
            let write_txn = store.begin_write().unwrap();
            write_address(&write_txn, &tree_hash, &rec).unwrap();
            write_txn.commit().unwrap();

            assert!(h.address_balance(&tree_hash).unwrap().is_none());
        }
    }

    mod paged_helpers {
        use super::*;

        #[test]
        fn total_count_zero_segments_zero_head_is_zero() {
            assert_eq!(total_count(0, 0), 0);
        }

        #[test]
        fn total_count_head_only() {
            assert_eq!(total_count(0, 5), 5);
            assert_eq!(total_count(0, 512), 512);
        }

        #[test]
        fn total_count_with_one_spill() {
            // 1 spill of 512 + head of 100 → 612.
            assert_eq!(total_count(1, 100), 512 + 100);
        }

        #[test]
        fn total_count_with_multiple_spills() {
            assert_eq!(total_count(3, 7), 3 * 512 + 7);
        }

        #[test]
        fn total_count_clamps_negative_segment_count_to_zero() {
            // Defense-in-depth: corrupt segment_count must not panic.
            assert_eq!(total_count(-1, 10), 10);
        }

        fn page(offset: u32, limit: u32) -> Page {
            Page { offset, limit }
        }

        #[test]
        fn slice_paged_asc_empty_returns_empty() {
            assert!(slice_paged(&[], page(0, 5), SortDir::Asc).is_empty());
        }

        #[test]
        fn slice_paged_asc_first_page() {
            let entries = vec![1, 2, 3, 4, 5];
            assert_eq!(
                slice_paged(&entries, page(0, 3), SortDir::Asc),
                vec![1, 2, 3]
            );
        }

        #[test]
        fn slice_paged_asc_offset_partway() {
            let entries = vec![1, 2, 3, 4, 5];
            assert_eq!(slice_paged(&entries, page(2, 2), SortDir::Asc), vec![3, 4]);
        }

        #[test]
        fn slice_paged_asc_offset_past_end_returns_empty() {
            let entries = vec![1, 2, 3];
            assert!(slice_paged(&entries, page(10, 5), SortDir::Asc).is_empty());
        }

        #[test]
        fn slice_paged_asc_limit_overshoots_clamps() {
            let entries = vec![1, 2, 3];
            assert_eq!(
                slice_paged(&entries, page(0, 10), SortDir::Asc),
                vec![1, 2, 3]
            );
        }

        #[test]
        fn slice_paged_desc_first_page_is_newest() {
            let entries = vec![1, 2, 3, 4, 5];
            // DESC: newest-first → reverse of [..5] gives [5, 4, 3].
            assert_eq!(
                slice_paged(&entries, page(0, 3), SortDir::Desc),
                vec![5, 4, 3]
            );
        }

        #[test]
        fn slice_paged_desc_offset_skips_newest() {
            let entries = vec![10, 20, 30, 40, 50];
            // DESC offset=2, limit=2 → skip 50, 40 → return [30, 20].
            assert_eq!(
                slice_paged(&entries, page(2, 2), SortDir::Desc),
                vec![30, 20]
            );
        }

        #[test]
        fn slice_paged_desc_full_reverse_when_limit_covers_all() {
            let entries = vec![1, 2, 3, 4];
            assert_eq!(
                slice_paged(&entries, page(0, 100), SortDir::Desc),
                vec![4, 3, 2, 1]
            );
        }

        #[test]
        fn slice_paged_desc_offset_past_end_returns_empty() {
            let entries = vec![1, 2, 3];
            assert!(slice_paged(&entries, page(10, 5), SortDir::Desc).is_empty());
        }

        #[test]
        fn slice_paged_zero_limit_returns_empty() {
            let entries = vec![1, 2, 3, 4, 5];
            assert!(slice_paged(&entries, page(0, 0), SortDir::Asc).is_empty());
            assert!(slice_paged(&entries, page(0, 0), SortDir::Desc).is_empty());
        }
    }

    mod paged_readers_with_synthetic_segment {
        //! Exercises the paged readers against an `IndexedAddress` whose
        //! segment is hand-built without going through the apply path.
        //! Box/tx records are NOT written, so the dereference returns
        //! `None` — these tests only verify the entry enumeration +
        //! `slice_paged` integration. End-to-end coverage with real
        //! box/tx records lives in `tests/paged_readers.rs`.
        use super::*;
        use crate::address::IndexedAddress;
        use crate::segment::Segment;
        use crate::segment_id::{box_segment_id, tx_segment_id};
        use crate::store::address::write_address;
        use crate::store::segment::write_spill;
        use ergo_primitives::digest::Digest32;
        use tempfile::TempDir;

        fn d(seed: u8) -> Digest32 {
            Digest32::from_bytes([seed; 32])
        }

        fn handle_with_store() -> (IndexerHandle, TempDir) {
            let tmp = TempDir::new().unwrap();
            let path = tmp.path().join("indexer.redb");
            let (store, _) = crate::store::IndexerStore::open(&path).unwrap();
            (IndexerHandle::with_store(store, 0), tmp)
        }

        fn write_synthetic_address(
            store: &crate::store::IndexerStore,
            tree_hash: Digest32,
            head_boxes: Vec<i64>,
            head_txs: Vec<i64>,
            box_spills: Vec<Vec<i64>>,
            tx_spills: Vec<Vec<i64>>,
        ) {
            let segment = Segment {
                txs: head_txs,
                boxes: head_boxes,
                box_segment_count: box_spills.len() as i32,
                tx_segment_count: tx_spills.len() as i32,
            };
            let rec = IndexedAddress {
                tree_hash,
                balance: None,
                segment,
            };
            let write_txn = store.begin_write().unwrap();
            write_address(&write_txn, &tree_hash, &rec).unwrap();
            for (i, boxes) in box_spills.iter().enumerate() {
                let seg_id = box_segment_id(&tree_hash, i as i32);
                let spill = Segment {
                    txs: Vec::new(),
                    boxes: boxes.clone(),
                    box_segment_count: 0,
                    tx_segment_count: 0,
                };
                write_spill::<crate::spill::AddressSpills>(&write_txn, &seg_id, &spill).unwrap();
            }
            for (i, txs) in tx_spills.iter().enumerate() {
                let seg_id = tx_segment_id(&tree_hash, i as i32);
                let spill = Segment {
                    txs: txs.clone(),
                    boxes: Vec::new(),
                    box_segment_count: 0,
                    tx_segment_count: 0,
                };
                write_spill::<crate::spill::AddressSpills>(&write_txn, &seg_id, &spill).unwrap();
            }
            write_txn.commit().unwrap();
        }

        #[test]
        fn total_boxes_with_no_spills_is_head_len() {
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();
            let tree_hash = d(0x01);
            write_synthetic_address(
                &store,
                tree_hash,
                vec![1, 2, 3, 4, 5],
                vec![10, 20],
                Vec::new(),
                Vec::new(),
            );
            assert_eq!(h.address_total_boxes(&tree_hash).unwrap(), 5);
            assert_eq!(h.address_total_txs(&tree_hash).unwrap(), 2);
        }

        #[test]
        fn total_boxes_with_two_spills() {
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();
            let tree_hash = d(0x02);
            let spill_0: Vec<i64> = (0..512).collect();
            let spill_1: Vec<i64> = (512..1024).collect();
            write_synthetic_address(
                &store,
                tree_hash,
                vec![1024, 1025, 1026],
                Vec::new(),
                vec![spill_0, spill_1],
                Vec::new(),
            );
            assert_eq!(h.address_total_boxes(&tree_hash).unwrap(), 1027);
        }

        #[test]
        fn total_returns_zero_for_unindexed_address() {
            let (h, _tmp) = handle_with_store();
            assert_eq!(h.address_total_boxes(&d(0xFF)).unwrap(), 0);
            assert_eq!(h.address_total_txs(&d(0xFF)).unwrap(), 0);
        }

        #[test]
        fn read_address_box_entries_returns_oldest_first_concatenation() {
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();
            let tree_hash = d(0x03);
            let spill_0: Vec<i64> = (100..612).collect();
            let spill_1: Vec<i64> = (700..1212).collect();
            let head: Vec<i64> = vec![2000, 2001];
            write_synthetic_address(
                &store,
                tree_hash,
                head.clone(),
                Vec::new(),
                vec![spill_0.clone(), spill_1.clone()],
                Vec::new(),
            );
            let entries = store.read_address_box_entries(&tree_hash).unwrap().unwrap();
            // Concatenation order: spill_0 ++ spill_1 ++ head.
            let mut expected: Vec<i64> = Vec::new();
            expected.extend(&spill_0);
            expected.extend(&spill_1);
            expected.extend(&head);
            assert_eq!(entries, expected);
        }

        #[test]
        fn read_address_box_entries_for_unindexed_returns_none() {
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();
            assert!(store.read_address_box_entries(&d(0x99)).unwrap().is_none());
        }

        #[test]
        fn read_address_box_entries_errors_on_missing_spill_row() {
            // Defense-in-depth: a parent that claims spill_0 but no spill
            // row exists is a consistency bug — surface as an error.
            let (h, _tmp) = handle_with_store();
            let store = h.store().unwrap();
            let tree_hash = d(0x04);
            let segment = Segment {
                txs: Vec::new(),
                boxes: Vec::new(),
                box_segment_count: 1,
                tx_segment_count: 0,
            };
            let rec = IndexedAddress {
                tree_hash,
                balance: None,
                segment,
            };
            let write_txn = store.begin_write().unwrap();
            write_address(&write_txn, &tree_hash, &rec).unwrap();
            write_txn.commit().unwrap();
            // Parent claims a spill but none was written → error.
            assert!(store.read_address_box_entries(&tree_hash).is_err());
        }
    }
}
