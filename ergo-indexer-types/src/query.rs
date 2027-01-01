use crate::status::IndexerStatus;
use crate::types::{IndexedErgoBox, IndexedErgoTransaction};
use crate::{BoxId, HeaderId, TemplateHash, TokenId, TreeHash, TxId};

/// Page descriptor matching Scala's `(offset, limit)` paging
/// (`BlockchainApiRoute.scala:41`). `MaxItems = 16384` per route is
/// enforced at the API layer — the trait does not validate.
#[derive(Debug, Clone, Copy)]
pub struct Page {
    pub offset: u32,
    pub limit: u32,
}

/// Sort direction for paged surfaces. Default `Desc` per Scala
/// (`BlockchainApiRoute.scala:50, 52, 57`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    Desc,
}

impl SortDir {
    /// Whether `key` comes after `other` in this direction.
    pub fn follows<K: Ord>(self, key: &K, other: &K) -> bool {
        match self {
            SortDir::Asc => key > other,
            SortDir::Desc => key < other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerReadError {
    message: String,
    kind: ReadErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadErrorKind {
    Storage,
    ScanLimit,
    Unavailable,
    Temporary,
    UnreadableBox,
}

impl IndexerReadError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: ReadErrorKind::Storage,
        }
    }

    /// No store is open to read: it is migrating, or the indexer is halted.
    /// Says nothing about the stored data.
    pub fn store_unavailable() -> Self {
        Self {
            message: "indexer store is unavailable".to_string(),
            kind: ReadErrorKind::Unavailable,
        }
    }

    /// An open index cannot serve a complete answer until its files or
    /// the underlying block data become readable again.
    pub fn temporary(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: ReadErrorKind::Temporary,
        }
    }

    pub fn is_temporary(&self) -> bool {
        matches!(
            self.kind,
            ReadErrorKind::Unavailable | ReadErrorKind::Temporary
        )
    }

    /// A bounded paged read reached its configured scan-work budget.
    pub fn scan_limit_exceeded() -> Self {
        Self {
            message: "indexer pagination scan budget exceeded".to_string(),
            kind: ReadErrorKind::ScanLimit,
        }
    }

    /// A box row is intact, but the box does not read.
    pub fn unreadable_box(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: ReadErrorKind::UnreadableBox,
        }
    }

    /// Whether this read stopped at such a box; the index itself is healthy.
    pub fn is_unreadable_box(&self) -> bool {
        self.kind == ReadErrorKind::UnreadableBox
    }

    /// Whether this read stopped at a scan-work budget rather than a storage failure.
    pub fn is_scan_limit(&self) -> bool {
        self.kind == ReadErrorKind::ScanLimit
    }

    /// Whether there was no open store to read.
    pub fn is_store_unavailable(&self) -> bool {
        self.kind == ReadErrorKind::Unavailable
    }
}

impl std::fmt::Display for IndexerReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IndexerReadError {}

/// Confirmed-only indexer reader surface. Mempool overlay is layered
/// at the API handler. Database queries return `Err` for unavailable or
/// inconsistent storage. `Ok(None)`, `Ok(Vec::new())`, and `Ok(0)` describe
/// successfully queried missing data, never a read failure. Cached status
/// and height remain available independently of database reads.
///
/// Production `IndexerHandle` implements the mounted reader surfaces.
/// Optional methods explicitly document their default behavior so other
/// implementations cannot silently claim support for a missing query.
pub trait IndexerQuery: Send + Sync + 'static {
    /// A reader for the lifetime of one request. A changing index must
    /// keep all reads from this reader on the same commit, including
    /// lookups made through clones of its Arc. Opening the snapshot may
    /// wait until the first database read. Readers that are already fixed
    /// (for example fixtures) can return `None` to keep using themselves.
    fn request_view(&self) -> Option<std::sync::Arc<dyn IndexerQuery>> {
        None
    }

    fn indexed_height(&self) -> u64;
    fn status(&self) -> IndexerStatus;

    /// Live health snapshot for the operator surface (`/api/v1/indexer/status`):
    /// the durable self-repair markers plus running totals. Deliberately
    /// separate from `status()` — a `CaughtUp` index can still be degraded
    /// (repair pending / completed-with-skips), and the operator UI must be
    /// able to say so.
    ///
    /// Default impl returns a successful empty snapshot so fixture / stub
    /// implementations stay terse; production `IndexerHandle` overrides with
    /// the real meta reads.
    fn health(&self) -> Result<IndexerHealthDto, IndexerReadError> {
        Ok(IndexerHealthDto::default())
    }

    /// The block the index stands at: height and header id. `None` before the
    /// first one, and where it is not known (default impl, for fixtures).
    fn indexed_tip(&self) -> Result<Option<(u64, HeaderId)>, IndexerReadError> {
        Ok(None)
    }

    /// The applied header on this request's branch. Readers without an
    /// attached chain supply no override to the API's chain reader.
    fn indexed_header(&self, _height: u32) -> Result<Option<HeaderId>, IndexerReadError> {
        Ok(None)
    }

    /// Convenience wrapper for non-router callers (metrics, logs,
    /// tests). The normative API gate primitive is `status()` — the
    /// axum middleware needs the full enum to select between the
    /// `503 indexer-syncing` and `503 indexer-halted` envelopes,
    /// which a bare boolean cannot express.
    fn is_caught_up(&self) -> bool {
        matches!(self.status(), IndexerStatus::CaughtUp)
    }

    fn box_by_id(&self, box_id: &BoxId) -> Result<Option<IndexedBoxDto>, IndexerReadError>;

    fn try_box_by_id(&self, box_id: &BoxId) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
        self.box_by_id(box_id)
    }

    fn box_by_global_index(&self, n: u64) -> Result<Option<IndexedBoxDto>, IndexerReadError>;

    /// Resolve transaction references in caller order, including duplicates.
    /// Only an intact legacy row with undecodable bytes permits the caller
    /// to reconstruct a box from the enclosing block (`None`).
    fn transaction_boxes(
        &self,
        numbers: &[u64],
    ) -> Result<Vec<Option<IndexedBoxDto>>, IndexerReadError> {
        numbers
            .iter()
            .map(|&n| match self.box_by_global_index(n) {
                Ok(Some(b)) => Ok(Some(b)),
                Ok(None) => Err(IndexerReadError::new(format!(
                    "missing box at global index {n}"
                ))),
                Err(e) if e.is_unreadable_box() => Ok(None),
                Err(e) => Err(e),
            })
            .collect()
    }
    fn boxes_by_global_range(
        &self,
        lo: u64,
        hi: u64,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;

    /// Latest-first global box page. Offset counts backwards from the durable
    /// global counter. Counter and records must come from one read snapshot.
    /// Pages past the beginning are empty; a partial final page is truncated.
    fn boxes_latest_paged(&self, _p: Page) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        Err(IndexerReadError::new("latest box paging is unsupported"))
    }

    fn tx_by_id(&self, tx_id: &TxId) -> Result<Option<IndexedTxDto>, IndexerReadError>;

    /// Resolve all IDs in chain order, including repeats. Stop at the
    /// first error or missing transaction, just like repeated `tx_by_id`.
    fn txs_by_ids(&self, ids: &[TxId]) -> Result<Option<Vec<IndexedTxDto>>, IndexerReadError> {
        ids.iter().map(|id| self.tx_by_id(id)).collect()
    }

    fn tx_by_global_index(&self, n: u64) -> Result<Option<IndexedTxDto>, IndexerReadError>;
    fn txs_by_global_range(&self, lo: u64, hi: u64) -> Result<Vec<IndexedTxDto>, IndexerReadError>;

    /// Latest-first global transaction page, with the same snapshot and
    /// out-of-range contract as [`Self::boxes_latest_paged`].
    fn txs_latest_paged(&self, _p: Page) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
        Err(IndexerReadError::new(
            "latest transaction paging is unsupported",
        ))
    }

    fn address_balance(&self, tree_hash: &TreeHash)
        -> Result<Option<BalanceDto>, IndexerReadError>;
    fn address_txs_paged(
        &self,
        tree_hash: &TreeHash,
        p: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedTxDto>, IndexerReadError>;
    fn address_boxes_paged(
        &self,
        tree_hash: &TreeHash,
        p: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;
    fn address_unspent_paged(
        &self,
        tree_hash: &TreeHash,
        p: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;

    /// Unspent page with a hard bound on history rows inspected. Implementations
    /// that cannot enforce the bound retain the legacy paging behavior.
    fn address_unspent_paged_with_budget(
        &self,
        tree_hash: &TreeHash,
        p: Page,
        dir: SortDir,
        _max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.address_unspent_paged(tree_hash, p, dir)
    }
    fn address_total_txs(&self, tree_hash: &TreeHash) -> Result<u64, IndexerReadError>;
    fn address_total_boxes(&self, tree_hash: &TreeHash) -> Result<u64, IndexerReadError>;

    fn template_boxes_paged(
        &self,
        template_hash: &TemplateHash,
        p: Page,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;
    fn template_unspent_paged(
        &self,
        template_hash: &TemplateHash,
        p: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;

    fn template_unspent_paged_with_budget(
        &self,
        template_hash: &TemplateHash,
        p: Page,
        dir: SortDir,
        _max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.try_template_unspent_paged(template_hash, p, dir)
    }

    fn try_template_unspent_paged(
        &self,
        template_hash: &TemplateHash,
        p: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.template_unspent_paged(template_hash, p, dir)
    }

    fn template_total_boxes(&self, template_hash: &TemplateHash) -> Result<u64, IndexerReadError>;

    fn token_by_id(&self, token_id: &TokenId) -> Result<Option<IndexedTokenDto>, IndexerReadError>;

    fn try_token_by_id(
        &self,
        token_id: &TokenId,
    ) -> Result<Option<IndexedTokenDto>, IndexerReadError> {
        self.token_by_id(token_id)
    }

    fn tokens_by_ids(&self, ids: &[TokenId]) -> Result<Vec<IndexedTokenDto>, IndexerReadError>;
    fn token_boxes_paged(
        &self,
        token_id: &TokenId,
        p: Page,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;
    fn token_unspent_paged(
        &self,
        token_id: &TokenId,
        p: Page,
        dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError>;

    fn token_unspent_paged_with_budget(
        &self,
        token_id: &TokenId,
        p: Page,
        dir: SortDir,
        _max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.token_unspent_paged(token_id, p, dir)
    }
    fn token_total_boxes(&self, token_id: &TokenId) -> Result<u64, IndexerReadError>;

    /// Up to `limit` boxes of `owner` that follow the box with global index
    /// `after`, or the first ones. A box is listed once, also if it lists a
    /// token twice. At most `max_scan_rows` entries are inspected for a list of
    /// unspent boxes.
    ///
    /// Default impl reads the whole list and cuts it, for fixtures.
    fn boxes_after(
        &self,
        owner: BoxOwner,
        unspent: bool,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
        max_scan_rows: u32,
    ) -> Result<Slice<IndexedBoxDto>, IndexerReadError> {
        let all = Page {
            offset: 0,
            limit: u32::MAX,
        };
        let rows = match (owner, unspent) {
            (BoxOwner::Address(id), false) => self.address_boxes_paged(&id, all, dir),
            (BoxOwner::Address(id), true) => {
                self.address_unspent_paged_with_budget(&id, all, dir, max_scan_rows)
            }
            (BoxOwner::Template(id), false) => self.template_boxes_paged(&id, all),
            (BoxOwner::Template(id), true) => {
                self.template_unspent_paged_with_budget(&id, all, dir, max_scan_rows)
            }
            (BoxOwner::Token(id), false) => self.token_boxes_paged(&id, all),
            (BoxOwner::Token(id), true) => {
                self.token_unspent_paged_with_budget(&id, all, dir, max_scan_rows)
            }
        }?;
        Ok(Slice::cut(rows, after, limit, dir, |row| {
            row.global_index.unsigned_abs()
        }))
    }

    /// Up to `limit` transactions of an address that follow the one with
    /// global index `after`, or the first ones.
    ///
    /// Default impl reads the whole list and cuts it, for fixtures.
    fn address_txs_after(
        &self,
        tree_hash: &TreeHash,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
    ) -> Result<Slice<IndexedTxDto>, IndexerReadError> {
        let all = Page {
            offset: 0,
            limit: u32::MAX,
        };
        let rows = self.address_txs_paged(tree_hash, all, dir)?;
        Ok(Slice::cut(rows, after, limit, dir, |row| {
            row.global_index.unsigned_abs()
        }))
    }

    /// Paged scan of `unspent_by_creation_height` for boxes whose
    /// `creationHeight ≤ height_cutoff`. Sort direction picks the
    /// scan side: `Asc` returns oldest-first, `Desc` returns
    /// newest-first. Caller handles `(offset, limit)` paging plus the
    /// `H_cutoff = query_height - StoragePeriod` derivation; the
    /// trait method takes the resolved cutoff directly so it stays
    /// uncoupled from voted-parameter lookups.
    ///
    /// Default impl returns an empty Vec — fixture / stub
    /// implementations that don't model the storage-rent table
    /// inherit this. Production `IndexerHandle` overrides with the
    /// real redb scan.
    fn storage_rent_eligible_paged(
        &self,
        _height_cutoff: u32,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<StorageRentEligibleDto>, IndexerReadError> {
        Ok(Vec::new())
    }

    /// Total count of boxes with `creationHeight ≤ height_cutoff` in
    /// `unspent_by_creation_height`. Walks the same range the paged
    /// scan does, but counts only — no value decode. Used to populate
    /// the page envelope's `total` field.
    ///
    /// Default impl returns 0; production overrides.
    fn storage_rent_eligible_total(&self, _height_cutoff: u32) -> Result<u64, IndexerReadError> {
        Ok(0)
    }

    /// Paged scan of `unspent_by_creation_height` over a closed
    /// creation-height range `[height_lo, height_hi]`. Inclusive on
    /// both ends; `height_lo == height_hi` returns the single-height
    /// slice (the `maturesAt` use case); a wider range returns every
    /// row whose creation_height falls in the interval (the
    /// `maturesInRange` use case).
    ///
    /// `eligibleAt(H)` is expressible here as `(0, H − StoragePeriod)`,
    /// but the dedicated `storage_rent_eligible_paged` retains its
    /// explicit cutoff for handlers that already speak in cutoff terms.
    ///
    /// Default impl returns empty Vec.
    fn storage_rent_in_creation_range(
        &self,
        _height_lo: u32,
        _height_hi: u32,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<StorageRentEligibleDto>, IndexerReadError> {
        Ok(Vec::new())
    }

    /// One page of the boxes with `creationHeight ∈ [height_lo, height_hi]` and
    /// how many there are, as [`IndexerReadError::scan_limit_exceeded`] when
    /// more than `max_rows` rows are in the range.
    ///
    /// Default impl reads the page and the total separately and does not
    /// bound the work; production overrides with one bounded walk.
    fn storage_rent_page_with_budget(
        &self,
        height_lo: u32,
        height_hi: u32,
        p: Page,
        dir: SortDir,
        _max_rows: u32,
    ) -> Result<(Vec<StorageRentEligibleDto>, u64), IndexerReadError> {
        if height_lo == 0 {
            return Ok((
                self.storage_rent_eligible_paged(height_hi, p, dir)?,
                self.storage_rent_eligible_total(height_hi)?,
            ));
        }
        Ok((
            self.storage_rent_in_creation_range(height_lo, height_hi, p, dir)?,
            self.storage_rent_total_in_creation_range(height_lo, height_hi)?,
        ))
    }

    /// Oldest eligible boxes after a mining cursor. Production readers
    /// seek directly to the cursor and stop without counting the range.
    fn rent_candidates(
        &self,
        cutoff: u32,
        after: Option<(u32, i64)>,
        limit: u32,
    ) -> Result<Vec<StorageRentEligibleDto>, IndexerReadError> {
        self.storage_rent_after(0, cutoff, after, limit, SortDir::Asc, u32::MAX)
            .map(|(rows, _)| rows)
    }

    /// Up to `limit` boxes with `creationHeight ∈ [height_lo, height_hi]` that
    /// follow the row `after` (creation height, global index), and how many
    /// boxes the whole range holds. Bounded like
    /// [`Self::storage_rent_page_with_budget`].
    ///
    /// Default impl reads the whole range and cuts it, for fixtures.
    fn storage_rent_after(
        &self,
        height_lo: u32,
        height_hi: u32,
        after: Option<(u32, i64)>,
        limit: u32,
        dir: SortDir,
        max_rows: u32,
    ) -> Result<(Vec<StorageRentEligibleDto>, u64), IndexerReadError> {
        let all = Page {
            offset: 0,
            limit: u32::MAX,
        };
        let (mut rows, total) =
            self.storage_rent_page_with_budget(height_lo, height_hi, all, dir, max_rows)?;
        rows.retain(|row| {
            let key = (row.creation_height, row.global_box_index);
            after.is_none_or(|after| dir.follows(&key, &after))
        });
        rows.truncate(limit as usize);
        Ok((rows, total))
    }

    /// Total count of rows whose `creationHeight ∈ [height_lo, height_hi]`.
    /// Drives the page envelope's `total` for `maturesAt` /
    /// `maturesInRange`.
    ///
    /// Default impl returns 0.
    fn storage_rent_total_in_creation_range(
        &self,
        _height_lo: u32,
        _height_hi: u32,
    ) -> Result<u64, IndexerReadError> {
        Ok(0)
    }
}

/// Whose boxes a list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxOwner {
    Address(TreeHash),
    Template(TemplateHash),
    Token(TokenId),
}

/// A part of a list in chain order. The next part starts after a row, not at a
/// count of rows, so rows that come or go meanwhile neither repeat nor hide
/// others.
#[derive(Debug, Clone)]
pub struct Slice<T> {
    /// May be fewer than asked for although more follow: a box that does not
    /// read is left out.
    pub rows: Vec<T>,
    /// Global index of the last entry looked at, when more entries follow.
    pub next: Option<u64>,
    /// Entries inspected.
    pub scanned: u32,
}

impl<T> Slice<T> {
    fn cut(
        mut rows: Vec<T>,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
        index: impl Fn(&T) -> u64,
    ) -> Self {
        let scanned = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        rows.retain(|row| after.is_none_or(|after| dir.follows(&index(row), &after)));
        let more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        let next = rows.last().map(index).filter(|_| more);
        Self {
            rows,
            next,
            scanned,
        }
    }
}

// DTO surface — what the trait methods return to the API layer.
//
// For boxes/txs the DTO is a transparent alias to the persisted in-memory
// type — the API layer enriches with derived fields (`address` from the
// `ErgoTree`, `blockId` / `timestamp` from the chain header, and
// `numConfirmations` from `indexer.indexed_height()`) at response time.
// Keeping the indexer surface confined to persisted data avoids
// cross-crate dependencies (chain reader, address encoder) inside the
// reader trait.
//
// Address / token / block DTOs that aren't fully wired yet remain
// placeholders — they fill in alongside their respective segment apply
// paths.

/// Live indexer-health snapshot (see [`IndexerQuery::health`]).
///
/// Field semantics mirror the durable `INDEXER_META` repair markers:
/// - `repair_pending` — the derived template/token segments are degraded and a
///   chain-free rebuild is owed or in progress.
/// - `repair_next_gi` — rebuild phase-1 cursor (boxes re-derived so far);
///   `None` when no rebuild is running (or phase 0 hasn't finished). Progress
///   percentage = `repair_next_gi / global_boxes`.
/// - `repair_skipped` — undecodable boxes a rebuild had to omit. A non-zero
///   value with `repair_pending == false` means the index completed its repair
///   knowingly incomplete (the honest marker) — surface it, never hide it.
/// - `drift_skips` — CUMULATIVE process-lifetime count of live secondary
///   sign-flips skipped on topology drift. Diagnostic only: resets on restart
///   and is NOT cleared by a successful rebuild.
/// - `global_boxes` / `global_txs` — running totals from the meta counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexerHealthDto {
    pub repair_pending: bool,
    pub repair_next_gi: Option<u64>,
    pub repair_skipped: u64,
    pub drift_skips: u64,
    pub global_boxes: u64,
    pub global_txs: u64,
}

/// Confirmed indexed-box record.
pub type IndexedBoxDto = IndexedErgoBox;

/// Confirmed indexed-tx record.
pub type IndexedTxDto = IndexedErgoTransaction;

/// One row of `unspent_by_creation_height`. Carries the immutable
/// fields rent computation needs without re-fetching `INDEXED_BOX`.
/// `box_bytes_len` is the canonical serialized `ErgoBox` length stored
/// as `i32` so the rent helper consumes it without re-cast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRentEligibleDto {
    pub creation_height: u32,
    pub global_box_index: i64,
    pub box_id: BoxId,
    pub box_value: u64,
    pub box_bytes_len: i32,
}

/// Address balance bundle (ERG nanos + tokens).
///
/// Mirrors Scala `BalanceInfo` (`BalanceInfo.scala:18-23`) on the
/// reader surface. `tokens` is order-preserving — the underlying
/// `BalanceInfo.tokens` `ArrayBuffer` records first-touch insertion
/// order, and external callers diff against Scala byte-for-byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BalanceDto {
    pub nano_ergs: i64,
    pub tokens: Vec<(TokenId, i64)>,
}

/// Indexed token record (mint metadata).
///
/// Mirrors the openapi `IndexedToken` schema (`openapi.yaml:378-412`):
/// `id`, `boxId`, `emissionAmount`, `name`, `description`, `decimals`.
/// All six fields are required JSON properties — well-formed records
/// constructed via `IndexedToken::from_box` always populate them, even
/// when the source registers are absent (defaults: `""`, `""`, `0`).
///
/// `emission_amount` is `i64` to match Scala's signed `Long` JSON shape
/// (`emissionAmount: int64, minimum: 1`). The persisted record stores
/// `u64` to keep the wire format unsigned (avoids round-trip wrap), and
/// the projection from `IndexedToken` to this DTO casts via `as i64`.
/// Realistic token emissions never approach `u64::MAX` so the cast is
/// loss-free in practice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedTokenDto {
    pub token_id: TokenId,
    pub creating_box_id: BoxId,
    pub emission_amount: i64,
    pub name: String,
    pub description: String,
    pub decimals: i32,
}

/// Indexed block (header + transactions reassembly).
#[derive(Debug, Clone)]
pub struct IndexedBlockDto;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[derive(Default)]
    struct DefaultAdapterStub {
        box_reads: AtomicUsize,
        template_reads: AtomicUsize,
        token_reads: AtomicUsize,
    }

    impl IndexerQuery for DefaultAdapterStub {
        fn indexed_height(&self) -> u64 {
            0
        }

        fn status(&self) -> IndexerStatus {
            IndexerStatus::CaughtUp
        }

        fn box_by_id(&self, _box_id: &BoxId) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
            Ok({
                self.box_reads.fetch_add(1, Ordering::Relaxed);
                None
            })
        }

        fn box_by_global_index(&self, _n: u64) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
            Ok(None)
        }

        fn boxes_by_global_range(
            &self,
            _lo: u64,
            _hi: u64,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn tx_by_id(&self, _tx_id: &TxId) -> Result<Option<IndexedTxDto>, IndexerReadError> {
            Ok(None)
        }

        fn tx_by_global_index(&self, _n: u64) -> Result<Option<IndexedTxDto>, IndexerReadError> {
            Ok(None)
        }

        fn txs_by_global_range(
            &self,
            _lo: u64,
            _hi: u64,
        ) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn address_balance(
            &self,
            _tree_hash: &TreeHash,
        ) -> Result<Option<BalanceDto>, IndexerReadError> {
            Ok(None)
        }

        fn address_txs_paged(
            &self,
            _tree_hash: &TreeHash,
            _p: Page,
            _dir: SortDir,
        ) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn address_boxes_paged(
            &self,
            _tree_hash: &TreeHash,
            _p: Page,
            _dir: SortDir,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn address_unspent_paged(
            &self,
            _tree_hash: &TreeHash,
            _p: Page,
            _dir: SortDir,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn address_total_txs(&self, _tree_hash: &TreeHash) -> Result<u64, IndexerReadError> {
            Ok(0)
        }

        fn address_total_boxes(&self, _tree_hash: &TreeHash) -> Result<u64, IndexerReadError> {
            Ok(0)
        }

        fn template_boxes_paged(
            &self,
            _template_hash: &TemplateHash,
            _p: Page,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn template_unspent_paged(
            &self,
            _template_hash: &TemplateHash,
            _p: Page,
            _dir: SortDir,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok({
                self.template_reads.fetch_add(1, Ordering::Relaxed);
                Vec::new()
            })
        }

        fn template_total_boxes(
            &self,
            _template_hash: &TemplateHash,
        ) -> Result<u64, IndexerReadError> {
            Ok(0)
        }

        fn token_by_id(
            &self,
            _token_id: &TokenId,
        ) -> Result<Option<IndexedTokenDto>, IndexerReadError> {
            Ok({
                self.token_reads.fetch_add(1, Ordering::Relaxed);
                None
            })
        }

        fn tokens_by_ids(
            &self,
            _ids: &[TokenId],
        ) -> Result<Vec<IndexedTokenDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn token_boxes_paged(
            &self,
            _token_id: &TokenId,
            _p: Page,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn token_unspent_paged(
            &self,
            _token_id: &TokenId,
            _p: Page,
            _dir: SortDir,
        ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
            Ok(Vec::new())
        }

        fn token_total_boxes(&self, _token_id: &TokenId) -> Result<u64, IndexerReadError> {
            Ok(0)
        }
    }

    // ----- happy path -----

    #[test]
    fn scan_limit_is_distinct_from_storage_read_errors() {
        assert!(!IndexerReadError::new("store unavailable").is_scan_limit());
        assert!(IndexerReadError::scan_limit_exceeded().is_scan_limit());
        assert!(IndexerReadError::store_unavailable().is_store_unavailable());
        assert!(!IndexerReadError::scan_limit_exceeded().is_store_unavailable());
    }

    #[test]
    fn fallible_aliases_delegate_to_query_methods() {
        let stub = DefaultAdapterStub::default();
        let box_id = BoxId::from_bytes([0x11; 32]);
        let template_hash = TemplateHash::from_bytes([0x22; 32]);
        let token_id = TokenId::from_bytes([0x33; 32]);

        assert_eq!(stub.try_box_by_id(&box_id), Ok(None));
        assert_eq!(
            stub.try_template_unspent_paged(
                &template_hash,
                Page {
                    offset: 4,
                    limit: 10,
                },
                SortDir::Asc,
            ),
            Ok(Vec::new())
        );
        assert_eq!(stub.try_token_by_id(&token_id), Ok(None));
        assert_eq!(stub.box_reads.load(Ordering::Relaxed), 1);
        assert_eq!(stub.template_reads.load(Ordering::Relaxed), 1);
        assert_eq!(stub.token_reads.load(Ordering::Relaxed), 1);
    }
}
