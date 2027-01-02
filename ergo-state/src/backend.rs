//! The storage-side abstraction that Mode 1 (`store::StateStore`) and
//! Mode 5 (`digest_store::DigestStateStore`) share, so the action loop
//! can dispatch on `state_type` without baking in the concrete type.
//!
//! Split into three traits because the surfaces differ in nature:
//! - `ChainStateRead` — committed chain pointers + active params.
//! - `HeaderSectionStore` — the header/section table surface (the
//!   table-backed methods are identical between backends and delegate
//!   to a shared `header_store::HeaderSectionTables` component;
//!   session-invalidity, the reader handle, and lifecycle stay on the
//!   concrete backend).
//! - `BlockApply` — the write seam that DIFFERS: the UTXO backend
//!   takes a `CheckedBlock` and derives the root from box mutations;
//!   the digest backend verifies ADProofs to derive the root. Because
//!   the two derive the same `apply_full_block(&CheckedBlock)` answer
//!   by different internal means, this seam is the reason the executor
//!   binds `B: StateBackend` GENERICALLY rather than `dyn` — unifying
//!   the differing internals behind a `dyn` method would force
//!   associated types and break object-safety. The action loop is
//!   single-writer, so monomorphization is free.
//!
//! `NodeState` holds a `StateBackendKind` enum (Utxo/Digest) that
//! forwards to the concrete backend via one internal match, keeping
//! the type parameter out of `NodeState`'s ~40 methods.
//!
//! `#![allow(dead_code)]`: the traits are defined and implemented for
//! `StateStore` here; `DigestStateStore` implements them and the
//! executor binds against them in later phases. No in-crate caller
//! reaches the trait surface yet.
#![allow(dead_code)]

use std::path::Path;

use crate::chain::{ChainStateMeta, HeaderMeta};
use crate::store::StateError;
use crate::RejectionReason;

/// Committed chain-state reads. `chain_state_meta` returns an OWNED
/// snapshot, not a borrow: neither backend keeps a mirrored
/// `ChainStateMeta` in sync with its authoritative state — the UTXO
/// backend projects its in-memory `ChainState` via `to_persisted()`,
/// the digest backend clones its persisted `ChainStateMeta`.
pub trait ChainStateRead {
    /// Local history horizon for Scala's fatal `hdrTooOld` rule (209).
    fn keep_versions(&self) -> u32 {
        crate::store::ROLLBACK_WINDOW
    }
    /// Best fully-applied block height.
    fn height(&self) -> u32;
    /// Owned snapshot of the committed chain pointers.
    fn chain_state_meta(&self) -> ChainStateMeta;
    /// Active protocol parameters at the current tip. Borrowed — both
    /// backends cache this with a single controlled refresh path (at
    /// epoch boundaries), unlike `chain_state` which has many write
    /// paths, so a borrow is safe here.
    fn active_params(&self) -> &ergo_validation::ActiveProtocolParameters;
    /// Cumulative validation settings at the current tip.
    fn validation_settings(&self) -> &ergo_validation::ErgoValidationSettings;
    /// Lowest height whose full block is retained (Mode-3 pruning
    /// sentinel; inert / returns the floor when not pruning).
    fn read_minimal_full_block_height(&self) -> Result<u32, StateError>;
}

/// Header + block-section persistence. The table-backed methods are
/// identical across backends; `session_invalids`, `reader_handle`, and
/// `shutdown_cleanly` are NOT pure table state and are supplied by the
/// concrete backend (session invalidity is session-scoped in-memory
/// state; the reader handle and lifecycle are backend concerns).
pub trait HeaderSectionStore {
    /// Selection prefilter: O(number of marks) metadata lookups on real stores.
    /// Unknown mark IDs do not block a height.
    /// Stores without an enumerable mark set conservatively permit the check.
    fn has_session_mark_at_height(&self, _height: u32) -> Result<bool, StateError> {
        Ok(true)
    }

    fn get_header(&self, header_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError>;
    fn get_header_meta(&self, header_id: &[u8; 32]) -> Result<Option<HeaderMeta>, StateError>;
    fn get_header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError>;
    /// How many headers are stored or buffered at `height`, on any branch.
    fn headers_at_height(&self, _height: u32) -> Result<usize, StateError> {
        Ok(0)
    }
    /// Id of the header the applied NiPoPoW proof carries at `height`.
    /// `None` when the store holds no proof or the proof skips that height.
    fn popow_chain_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError>;
    fn get_block_section(&self, modifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError>;
    fn get_section_height(&self, section_id: &[u8; 32]) -> Result<Option<u32>, StateError>;
    fn scan_header_chain_range(&self, lo: u32, hi: u32)
        -> Result<Vec<(u32, [u8; 32])>, StateError>;
    fn store_header(&self, header_id: &[u8; 32], header_bytes: &[u8]) -> Result<(), StateError>;
    fn store_validated_header(
        &mut self,
        header_id: &[u8; 32],
        header_bytes: &[u8],
        meta: &HeaderMeta,
        new_best: Option<(u32, Vec<u8>)>,
    ) -> Result<(), StateError>;
    fn store_block_section_typed(
        &self,
        modifier_id: &[u8; 32],
        section_bytes: &[u8],
        section_type: u8,
    ) -> Result<(), StateError>;
    /// Store `(modifier id, bytes, modifier type)` sections in one durable
    /// transaction: all of them or none. For the sections of a block this
    /// node mined or was handed whole, which no peer holds yet. The block
    /// itself, `header_id`, is on disk at once when it is applied.
    fn store_block_sections_durable(
        &self,
        header_id: &[u8; 32],
        sections: &[(&[u8; 32], &[u8], u8)],
    ) -> Result<(), StateError>;
    fn begin_header_batch(&mut self);
    fn flush_header_batch(&mut self) -> Result<(), StateError>;
    fn mark_session_invalid(&mut self, header_id: [u8; 32]);
    /// Lift a session mark set by [`Self::mark_session_invalid`], so the block
    /// can be judged again. Durable marks are not touched.
    fn clear_session_invalid(&mut self, header_id: &[u8; 32]);
    /// Durably invalidate a full-block-validation-rejected header and all its
    /// stored descendants, re-anchoring best_header to the surviving tip.
    /// Returns the invalidated ids (inclusive). Scala
    /// `ErgoHistory.reportModifierIsInvalid`.
    ///
    /// BOTH backends persist. The substrate is the header tables, which every
    /// backend keeps, and the verdict classes the executor routes here
    /// (`Validation`, `HeaderMeta`, `EpochExtension`, `AdProofsHashMismatch`)
    /// are mode-independent consensus rejections. The stale-root-ambiguous
    /// digest apply failure is not one of them — it takes
    /// [`Self::mark_session_invalid`].
    fn invalidate_validation_branch(
        &mut self,
        header_id: [u8; 32],
    ) -> Result<Vec<[u8; 32]>, StateError> {
        self.invalidate_validation_branch_with_reason(header_id, RejectionReason::BlockValidation)
    }
    /// Record the failure category in the same transaction as the durable mark.
    fn invalidate_validation_branch_with_reason(
        &mut self,
        header_id: [u8; 32],
        reason: RejectionReason,
    ) -> Result<Vec<[u8; 32]>, StateError>;
    /// The stored header with the most total work, among branches this
    /// backend can switch to that carry neither a durable nor a session mark.
    /// `None` when there is none to choose from.
    fn best_valid_header(&self) -> Result<Option<crate::BestHeader>, StateError> {
        Ok(None)
    }
    /// Lift the validation marks an earlier version stored, so their blocks are
    /// judged by the rules of this one, at most once per rules epoch. Returns
    /// the `(id, height)` of each lifted block. Called once at startup.
    fn lift_outdated_rejections(&mut self) -> Result<Vec<([u8; 32], u32)>, StateError> {
        Ok(Vec::new())
    }
    fn is_invalid(&self, header_id: &[u8; 32]) -> Result<bool, StateError>;
    /// Durable-only invalidity: the persisted PoW (`pow_validity == 2`) or
    /// full-block-validation (`== 3`) flag, EXCLUDING the session-scoped set.
    /// The hereditary parent-invalid guard in header processing tests this,
    /// not [`Self::is_invalid`] — a session mark is a transient verdict and
    /// must not permanently block a descendant subtree. Scala's parent check
    /// reads the durable `isSemanticallyValid == Invalid` row.
    ///
    /// The default body derives it from the stored header meta, which is
    /// correct for any backend that persists validity in `HeaderMeta`.
    fn is_durably_invalid(&self, header_id: &[u8; 32]) -> Result<bool, StateError> {
        Ok(self
            .get_header_meta(header_id)?
            .is_some_and(|meta| meta.pow_validity == 2 || meta.pow_validity == 3))
    }
    fn reader_handle(&self) -> crate::reader::ChainStoreReader;
    fn shutdown_cleanly(&mut self) -> Result<(), StateError>;
}

/// The block-apply write seam — the only surface that differs between
/// backends, and the reason the executor is generic, not `dyn`.
pub trait BlockApply {
    /// Apply a fully-validated block, advancing committed state. The
    /// UTXO backend mutates the AVL+ arena and derives the root; the
    /// digest backend verifies the block's ADProofs to derive the root
    /// (see `digest_store`), then persists it. Both present the same
    /// `&CheckedBlock` interface; the differing internals are hidden.
    fn apply_full_block(
        &mut self,
        block: &ergo_validation::block::CheckedBlock,
        voted_params_row: Option<ergo_validation::ActiveProtocolParameters>,
    ) -> Result<(), StateError>;

    /// Roll committed state back to `target_height`.
    fn rollback_to(&mut self, target_height: u32) -> Result<(), StateError>;
}

/// Umbrella bound the executor binds against.
pub trait StateBackend: ChainStateRead + HeaderSectionStore + BlockApply {}
impl<T: ChainStateRead + HeaderSectionStore + BlockApply> StateBackend for T {}

// ----- StateStore (Mode 1/2/3/6) impls -----
//
// Phase A: delegate to the existing inherent methods, no bodies move.
// (Phase B factors the header/section tables into a shared component;
// these delegations stay valid because the inherent methods keep their
// signatures.)

use crate::store::StateStore;

impl ChainStateRead for StateStore {
    fn keep_versions(&self) -> u32 {
        self.rollback_window()
    }
    fn height(&self) -> u32 {
        StateStore::height(self)
    }
    fn chain_state_meta(&self) -> ChainStateMeta {
        // Project the in-memory ChainState to its persisted form —
        // owned, computed on read, no stored mirror.
        self.chain_state().to_persisted()
    }
    fn active_params(&self) -> &ergo_validation::ActiveProtocolParameters {
        StateStore::active_params(self)
    }
    fn validation_settings(&self) -> &ergo_validation::ErgoValidationSettings {
        StateStore::validation_settings(self)
    }
    fn read_minimal_full_block_height(&self) -> Result<u32, StateError> {
        StateStore::read_minimal_full_block_height(self)
    }
}

impl HeaderSectionStore for StateStore {
    fn has_session_mark_at_height(&self, height: u32) -> Result<bool, StateError> {
        for id in &self.chain_state().session_invalids {
            if self
                .get_header_meta(id)?
                .is_some_and(|meta| meta.height == height)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn get_header(&self, header_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        StateStore::get_header(self, header_id)
    }
    fn get_header_meta(&self, header_id: &[u8; 32]) -> Result<Option<HeaderMeta>, StateError> {
        StateStore::get_header_meta(self, header_id)
    }
    fn get_header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        StateStore::get_header_id_at_height(self, height)
    }
    fn headers_at_height(&self, height: u32) -> Result<usize, StateError> {
        StateStore::headers_at_height(self, height)
    }
    fn popow_chain_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        StateStore::popow_chain_id_at_height(self, height)
    }
    fn get_block_section(&self, modifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        StateStore::get_block_section(self, modifier_id)
    }
    fn get_section_height(&self, section_id: &[u8; 32]) -> Result<Option<u32>, StateError> {
        StateStore::get_section_height(self, section_id)
    }
    fn scan_header_chain_range(
        &self,
        lo: u32,
        hi: u32,
    ) -> Result<Vec<(u32, [u8; 32])>, StateError> {
        StateStore::scan_header_chain_range(self, lo, hi)
    }
    fn store_header(&self, header_id: &[u8; 32], header_bytes: &[u8]) -> Result<(), StateError> {
        StateStore::store_header(self, header_id, header_bytes)
    }
    fn store_validated_header(
        &mut self,
        header_id: &[u8; 32],
        header_bytes: &[u8],
        meta: &HeaderMeta,
        new_best: Option<(u32, Vec<u8>)>,
    ) -> Result<(), StateError> {
        StateStore::store_validated_header(self, header_id, header_bytes, meta, new_best)
    }
    fn store_block_section_typed(
        &self,
        modifier_id: &[u8; 32],
        section_bytes: &[u8],
        section_type: u8,
    ) -> Result<(), StateError> {
        StateStore::store_block_section_typed(self, modifier_id, section_bytes, section_type)
    }
    fn store_block_sections_durable(
        &self,
        header_id: &[u8; 32],
        sections: &[(&[u8; 32], &[u8], u8)],
    ) -> Result<(), StateError> {
        StateStore::store_block_sections_durable(self, header_id, sections)
    }
    fn begin_header_batch(&mut self) {
        StateStore::begin_header_batch(self)
    }
    fn flush_header_batch(&mut self) -> Result<(), StateError> {
        StateStore::flush_header_batch(self)
    }
    fn mark_session_invalid(&mut self, header_id: [u8; 32]) {
        StateStore::mark_session_invalid(self, header_id)
    }
    fn clear_session_invalid(&mut self, header_id: &[u8; 32]) {
        StateStore::clear_session_invalid(self, header_id)
    }
    fn invalidate_validation_branch_with_reason(
        &mut self,
        header_id: [u8; 32],
        reason: RejectionReason,
    ) -> Result<Vec<[u8; 32]>, StateError> {
        StateStore::invalidate_validation_branch_with_reason(self, header_id, reason)
    }
    fn best_valid_header(&self) -> Result<Option<crate::BestHeader>, StateError> {
        StateStore::best_valid_header(self)
    }
    fn lift_outdated_rejections(&mut self) -> Result<Vec<([u8; 32], u32)>, StateError> {
        StateStore::lift_outdated_rejections(self)
    }
    fn is_invalid(&self, header_id: &[u8; 32]) -> Result<bool, StateError> {
        StateStore::is_invalid(self, header_id)
    }
    fn is_durably_invalid(&self, header_id: &[u8; 32]) -> Result<bool, StateError> {
        StateStore::is_durably_invalid(self, header_id)
    }
    fn reader_handle(&self) -> crate::reader::ChainStoreReader {
        StateStore::reader_handle(self)
    }
    fn shutdown_cleanly(&mut self) -> Result<(), StateError> {
        StateStore::shutdown_cleanly(self)
    }
}

impl BlockApply for StateStore {
    fn apply_full_block(
        &mut self,
        block: &ergo_validation::block::CheckedBlock,
        voted_params_row: Option<ergo_validation::ActiveProtocolParameters>,
    ) -> Result<(), StateError> {
        StateStore::apply_block(self, block, voted_params_row)
    }
    fn rollback_to(&mut self, target_height: u32) -> Result<(), StateError> {
        StateStore::rollback_to(self, target_height)
    }
}

/// The state backend `NodeState` holds: the UTXO arena store (Modes
/// 1/2/3/6) or the Mode 5 digest verifier. Implements the
/// `StateBackend` traits by forwarding to the inner backend via one
/// match, so the executor dispatches on the runtime backend without a
/// type parameter or `dyn`.
///
/// `large_enum_variant`: there is exactly one of these per node, held
/// by `NodeState` for the process lifetime — not a collection where a
/// size delta multiplies. Boxing the larger `Utxo` arm would add an
/// indirection to the hottest read/apply path to save a few hundred
/// bytes on a singleton, a net loss.
#[allow(clippy::large_enum_variant)]
pub enum StateBackendKind {
    Utxo(StateStore),
    Digest(crate::digest_store::DigestStateStore),
}

/// A section verified against the header of a local submission.
pub type SectionRef<'a> = (&'a [u8; 32], &'a [u8], u8);

/// Result of the existing serving checks. Only an indexed section known
/// to be below the serving floor can be classified as pruned.
#[derive(Debug, PartialEq, Eq)]
pub enum SectionLookup {
    Found(Vec<u8>),
    NotFound,
    Pruned,
}

impl SectionLookup {
    pub(crate) fn read(
        sentinel: u32,
        height: impl FnOnce() -> Result<Option<u32>, StateError>,
        bytes: impl FnOnce() -> Result<Option<Vec<u8>>, StateError>,
    ) -> Result<Self, StateError> {
        if sentinel > 1 {
            match height()? {
                None => return Ok(Self::NotFound),
                Some(h) if h < sentinel => return Ok(Self::Pruned),
                _ => {}
            }
        }
        Ok(bytes()?.map_or(Self::NotFound, Self::Found))
    }

    pub(crate) fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            Self::Found(bytes) => Some(bytes),
            Self::NotFound | Self::Pruned => None,
        }
    }
}

impl StateBackendKind {
    fn block_files(&self) -> &crate::block_files::BlockFiles {
        match self {
            Self::Utxo(s) => &s.block_files,
            Self::Digest(d) => &d.block_files,
        }
    }

    /// Recheck the failed read, try parity, or return a bounded list
    /// of missing sections to recover a still-referenced active frame.
    pub fn repair_block_files(
        &mut self,
        now: std::time::Instant,
    ) -> Result<Vec<(u8, [u8; 32])>, StateError> {
        self.block_files().repair_tick(&self.db_arc(), now)
    }

    /// Offer an admitted reply to an outstanding repair. The inbox
    /// cannot add a reference or expose data below the pruning floor.
    pub fn accept_block_repair(&self, kind: u8, id: [u8; 32], bytes: &[u8]) -> bool {
        self.block_files().repair_delivery(kind, id, bytes)
    }

    /// Retire block files whose last reference has been removed. This
    /// also runs during catch-up, when the optional expiry scans are off.
    pub fn collect_block_files(&mut self, now: std::time::Instant) -> Result<usize, StateError> {
        self.block_files().collect_due(&self.db_arc(), now)
    }

    pub fn database_path(&self) -> &Path {
        match self {
            Self::Utxo(store) => store.database_path(),
            Self::Digest(store) => store.database_path(),
        }
    }

    /// Borrow the UTXO backend, or `None` for a digest backend.
    /// UTXO-only subsystems (mempool, wallet, indexer, snapshot,
    /// mining, popow) call this behind their mode gates.
    pub fn as_utxo(&self) -> Option<&StateStore> {
        match self {
            Self::Utxo(s) => Some(s),
            Self::Digest(_) => None,
        }
    }

    /// Mutable counterpart to [`Self::as_utxo`].
    pub fn as_utxo_mut(&mut self) -> Option<&mut StateStore> {
        match self {
            Self::Utxo(s) => Some(s),
            Self::Digest(_) => None,
        }
    }

    /// Publish a verified local header and its sections atomically. New
    /// best-header pointers become visible only after the durable commit.
    pub fn store_submitted_block(
        &mut self,
        header_id: &[u8; 32],
        header_bytes: &[u8],
        meta: &HeaderMeta,
        new_best: Option<(u32, Vec<u8>)>,
        sections: &[SectionRef<'_>],
    ) -> Result<(), StateError> {
        match self {
            Self::Utxo(s) => {
                s.store_submitted_block(header_id, header_bytes, meta, new_best, sections)
            }
            Self::Digest(d) => {
                d.store_submitted_block(header_id, header_bytes, meta, new_best, sections)
            }
        }
    }

    /// Accept a verified network delivery. The caller must release each
    /// returned section from both delivery tracking and block assembly.
    pub fn receive_block_section(
        &self,
        id: [u8; 32],
        bytes: Vec<u8>,
        kind: u8,
    ) -> Result<Vec<(u8, [u8; 32])>, StateError> {
        match self {
            Self::Utxo(s) => s.receive_block_section(id, bytes, kind),
            Self::Digest(d) => d.receive_block_section(id, bytes, kind),
        }
    }

    /// Keep an assembled losing candidate available for a later rollback.
    pub fn preserve_side_block(&self, header: &[u8; 32]) -> Result<(), StateError> {
        match self {
            Self::Utxo(s) => s.preserve_side_block(header),
            Self::Digest(d) => d.preserve_side_block(header),
        }
    }

    /// Remove one stored block section so it can be downloaded again.
    /// Returns whether a section was stored.
    pub fn delete_block_section(&self, id: &[u8; 32]) -> Result<bool, StateError> {
        match self {
            Self::Utxo(s) => s.delete_block_section(id),
            Self::Digest(d) => d.delete_block_section(id),
        }
    }

    /// Serve queued or committed sections without consuming apply's
    /// persist-result channel. Availability is not a durability claim.
    pub fn read_section_for_serving(
        &self,
        id: &[u8; 32],
        sentinel: u32,
    ) -> Result<Option<Vec<u8>>, StateError> {
        self.lookup_section_for_serving(id, sentinel)
            .map(SectionLookup::into_bytes)
    }

    /// Like [`Self::read_section_for_serving`], preserving a known
    /// pruning decision without an extra lookup on a miss.
    pub fn lookup_section_for_serving(
        &self,
        id: &[u8; 32],
        sentinel: u32,
    ) -> Result<SectionLookup, StateError> {
        match self {
            Self::Utxo(s) => s.lookup_section_for_serving(id, sentinel),
            Self::Digest(d) => SectionLookup::read(
                sentinel,
                || d.get_section_height(id),
                || d.get_block_section(id),
            ),
        }
    }

    /// The deepest reorg this backend can roll back, or `None` if unbounded.
    ///
    /// The UTXO store prunes `UNDO_LOG` below `tip - ROLLBACK_WINDOW` on every
    /// forward apply, so a rollback deeper than [`crate::store::ROLLBACK_WINDOW`]
    /// is unserviceable (`rollback_to` returns `StateError::ReorgTooDeep`). The
    /// digest store retains a history row for every applied height — no bounded
    /// prune, so its deepest reachable rollback is genesis. Callers that decide
    /// whether to attempt a reorg (the executor fork-walk) must gate on this so
    /// a digest node still follows a legitimately deep better branch.
    pub fn max_rollback_depth(&self) -> Option<u32> {
        match self {
            Self::Utxo(s) => Some(s.rollback_window()),
            Self::Digest(_) => None,
        }
    }

    /// Lowest height a full-chain switch may leave the applied chain at. The
    /// UTXO store answers what it can really undo; the digest store keeps all
    /// history and answers the ordinary rollback window.
    pub fn reorg_floor(&self) -> Result<u32, StateError> {
        match self {
            Self::Utxo(s) => s.reorg_floor(),
            Self::Digest(d) => Ok(d.reorg_floor()),
        }
    }

    /// A cloned `Arc` handle to the underlying redb `Database`, regardless
    /// of backend. The wallet writer task opens its own read txns against
    /// this without a backend-typed branch (both backends share one redb
    /// file per data dir).
    pub fn db_arc(&self) -> std::sync::Arc<redb::Database> {
        match self {
            Self::Utxo(s) => s.db_arc(),
            Self::Digest(d) => d.db_arc(),
        }
    }

    /// Why this store cannot persist anything any more, if that is so: a
    /// background write failed, or the database reported an I/O error (redb
    /// then refuses every later write). Only opening the store again helps.
    pub fn storage_failure(&self) -> Option<String> {
        self.as_utxo()
            .and_then(StateStore::persist_failure)
            .or_else(|| crate::storage_observability::failed_database(self.database_path()))
    }

    /// [`Self::storage_failure`], and also whether the database still starts a
    /// write. That finds a failure nobody reported, for a few microseconds of
    /// work; meant to be asked about once a second.
    pub fn probe_storage(&self) -> Option<String> {
        self.storage_failure()
            .or_else(|| crate::redb_util::write_refusal(&self.db_arc()))
    }

    /// The 33-byte authenticated state-root digest at the node's CURRENT tip,
    /// regardless of backend: the UTXO arena's AVL+ root, or the digest
    /// verifier's ADProof-derived root. Both equal the tip header's
    /// `state_root` for their mode, so this is the real value the operator
    /// dashboard reports as the tip state digest — not synthetic data.
    ///
    /// Observability read, NOT a durability claim: on the UTXO pipeline path
    /// the in-memory root can lead the durable commit, so do not consume this
    /// in persistence- or reorg-sensitive code (use the committed
    /// `chain_state_meta` for that). `&mut self` because the UTXO
    /// [`StateStore::root_digest`] accessor takes `&mut self`.
    pub fn state_root_digest(&mut self) -> [u8; 33] {
        match self {
            Self::Utxo(s) => *s.root_digest().as_bytes(),
            Self::Digest(d) => d.root_digest(),
        }
    }
}

impl ChainStateRead for StateBackendKind {
    fn keep_versions(&self) -> u32 {
        match self {
            Self::Utxo(s) => s.keep_versions(),
            Self::Digest(d) => d.keep_versions(),
        }
    }
    fn height(&self) -> u32 {
        match self {
            StateBackendKind::Utxo(s) => s.height(),
            StateBackendKind::Digest(d) => d.height(),
        }
    }
    fn chain_state_meta(&self) -> ChainStateMeta {
        match self {
            StateBackendKind::Utxo(s) => s.chain_state_meta(),
            StateBackendKind::Digest(d) => d.chain_state_meta(),
        }
    }
    fn active_params(&self) -> &ergo_validation::ActiveProtocolParameters {
        match self {
            StateBackendKind::Utxo(s) => s.active_params(),
            StateBackendKind::Digest(d) => d.active_params(),
        }
    }
    fn validation_settings(&self) -> &ergo_validation::ErgoValidationSettings {
        match self {
            StateBackendKind::Utxo(s) => s.validation_settings(),
            StateBackendKind::Digest(d) => d.validation_settings(),
        }
    }
    fn read_minimal_full_block_height(&self) -> Result<u32, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.read_minimal_full_block_height(),
            StateBackendKind::Digest(d) => d.read_minimal_full_block_height(),
        }
    }
}

impl HeaderSectionStore for StateBackendKind {
    fn has_session_mark_at_height(&self, height: u32) -> Result<bool, StateError> {
        match self {
            Self::Utxo(store) => store.has_session_mark_at_height(height),
            Self::Digest(store) => store.has_session_mark_at_height(height),
        }
    }

    fn get_header(&self, header_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.get_header(header_id),
            StateBackendKind::Digest(d) => d.get_header(header_id),
        }
    }
    fn get_header_meta(&self, header_id: &[u8; 32]) -> Result<Option<HeaderMeta>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.get_header_meta(header_id),
            StateBackendKind::Digest(d) => d.get_header_meta(header_id),
        }
    }
    fn get_header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.get_header_id_at_height(height),
            StateBackendKind::Digest(d) => d.get_header_id_at_height(height),
        }
    }
    fn headers_at_height(&self, height: u32) -> Result<usize, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.headers_at_height(height),
            StateBackendKind::Digest(d) => HeaderSectionStore::headers_at_height(d, height),
        }
    }
    fn popow_chain_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.popow_chain_id_at_height(height),
            StateBackendKind::Digest(d) => d.popow_chain_id_at_height(height),
        }
    }
    fn get_block_section(&self, modifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.get_block_section(modifier_id),
            StateBackendKind::Digest(d) => d.get_block_section(modifier_id),
        }
    }
    fn get_section_height(&self, section_id: &[u8; 32]) -> Result<Option<u32>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.get_section_height(section_id),
            StateBackendKind::Digest(d) => d.get_section_height(section_id),
        }
    }
    fn scan_header_chain_range(
        &self,
        lo: u32,
        hi: u32,
    ) -> Result<Vec<(u32, [u8; 32])>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.scan_header_chain_range(lo, hi),
            StateBackendKind::Digest(d) => d.scan_header_chain_range(lo, hi),
        }
    }
    fn store_header(&self, header_id: &[u8; 32], header_bytes: &[u8]) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.store_header(header_id, header_bytes),
            StateBackendKind::Digest(d) => d.store_header(header_id, header_bytes),
        }
    }
    fn store_validated_header(
        &mut self,
        header_id: &[u8; 32],
        header_bytes: &[u8],
        meta: &HeaderMeta,
        new_best: Option<(u32, Vec<u8>)>,
    ) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => {
                s.store_validated_header(header_id, header_bytes, meta, new_best)
            }
            StateBackendKind::Digest(d) => {
                d.store_validated_header(header_id, header_bytes, meta, new_best)
            }
        }
    }
    fn store_block_section_typed(
        &self,
        modifier_id: &[u8; 32],
        section_bytes: &[u8],
        section_type: u8,
    ) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => {
                s.store_block_section_typed(modifier_id, section_bytes, section_type)
            }
            StateBackendKind::Digest(d) => {
                d.store_block_section_typed(modifier_id, section_bytes, section_type)
            }
        }
    }
    fn store_block_sections_durable(
        &self,
        header_id: &[u8; 32],
        sections: &[(&[u8; 32], &[u8], u8)],
    ) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.store_block_sections_durable(header_id, sections),
            StateBackendKind::Digest(d) => d.store_block_sections_durable(header_id, sections),
        }
    }
    fn begin_header_batch(&mut self) {
        match self {
            StateBackendKind::Utxo(s) => s.begin_header_batch(),
            StateBackendKind::Digest(d) => d.begin_header_batch(),
        }
    }
    fn flush_header_batch(&mut self) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.flush_header_batch(),
            StateBackendKind::Digest(d) => d.flush_header_batch(),
        }
    }
    fn mark_session_invalid(&mut self, header_id: [u8; 32]) {
        match self {
            StateBackendKind::Utxo(s) => s.mark_session_invalid(header_id),
            StateBackendKind::Digest(d) => d.mark_session_invalid(header_id),
        }
    }
    fn clear_session_invalid(&mut self, header_id: &[u8; 32]) {
        match self {
            StateBackendKind::Utxo(s) => s.clear_session_invalid(header_id),
            StateBackendKind::Digest(d) => d.clear_session_invalid(header_id),
        }
    }
    fn invalidate_validation_branch_with_reason(
        &mut self,
        header_id: [u8; 32],
        reason: RejectionReason,
    ) -> Result<Vec<[u8; 32]>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => {
                s.invalidate_validation_branch_with_reason(header_id, reason)
            }
            StateBackendKind::Digest(d) => {
                d.invalidate_validation_branch_with_reason(header_id, reason)
            }
        }
    }
    fn best_valid_header(&self) -> Result<Option<crate::BestHeader>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.best_valid_header(),
            StateBackendKind::Digest(d) => HeaderSectionStore::best_valid_header(d),
        }
    }
    fn lift_outdated_rejections(&mut self) -> Result<Vec<([u8; 32], u32)>, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.lift_outdated_rejections(),
            StateBackendKind::Digest(d) => HeaderSectionStore::lift_outdated_rejections(d),
        }
    }
    fn is_invalid(&self, header_id: &[u8; 32]) -> Result<bool, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.is_invalid(header_id),
            StateBackendKind::Digest(d) => d.is_invalid(header_id),
        }
    }
    fn is_durably_invalid(&self, header_id: &[u8; 32]) -> Result<bool, StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.is_durably_invalid(header_id),
            StateBackendKind::Digest(d) => d.is_durably_invalid(header_id),
        }
    }
    fn reader_handle(&self) -> crate::reader::ChainStoreReader {
        match self {
            StateBackendKind::Utxo(s) => s.reader_handle(),
            StateBackendKind::Digest(d) => d.reader_handle(),
        }
    }
    fn shutdown_cleanly(&mut self) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.shutdown_cleanly(),
            StateBackendKind::Digest(d) => d.shutdown_cleanly(),
        }
    }
}

impl BlockApply for StateBackendKind {
    fn apply_full_block(
        &mut self,
        block: &ergo_validation::block::CheckedBlock,
        voted_params_row: Option<ergo_validation::ActiveProtocolParameters>,
    ) -> Result<(), StateError> {
        match self {
            StateBackendKind::Utxo(s) => s.apply_full_block(block, voted_params_row),
            StateBackendKind::Digest(d) => d.apply_full_block(block, voted_params_row),
        }
    }
    fn rollback_to(&mut self, target_height: u32) -> Result<(), StateError> {
        match self {
            // `DigestStateStore` has an inherent `rollback_to(height)`
            // that shadows the trait method on a plain `d.rollback_to`
            // call, so name the trait explicitly here.
            StateBackendKind::Utxo(s) => StateStore::rollback_to(s, target_height),
            StateBackendKind::Digest(d) => BlockApply::rollback_to(d, target_height),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest_store::DigestStateStore;

    // ----- helpers -----

    fn utxo_backend() -> (StateBackendKind, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.redb");
        let store = StateStore::open(&path).expect("open utxo store");
        (StateBackendKind::Utxo(store), dir)
    }

    fn digest_backend() -> (StateBackendKind, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("digest_state.redb");
        let store = DigestStateStore::open(
            &path,
            ergo_validation::scala_launch(),
            ergo_chain_spec::VotingParams::mainnet(),
            ergo_chain_spec::GenesisParams::mainnet().state_digest,
        )
        .expect("open digest store");
        (StateBackendKind::Digest(store), dir)
    }

    // ----- happy path -----

    #[test]
    fn a_decline_never_needs_a_second_probe() {
        assert_eq!(
            SectionLookup::read(1, || panic!("archive height probe"), || Ok(None)).unwrap(),
            SectionLookup::NotFound
        );
        for (height, expected) in [
            (None, SectionLookup::NotFound),
            (Some(9), SectionLookup::Pruned),
        ] {
            let result =
                SectionLookup::read(10, || Ok(height), || panic!("ineligible section read"));
            assert_eq!(result.unwrap(), expected);
        }
    }

    #[test]
    fn session_marks_both_backends_dispatch_height_filter() {
        for (mut backend, _dir) in [utxo_backend(), digest_backend()] {
            assert!(!backend.has_session_mark_at_height(1).unwrap());
            backend.mark_session_invalid([1; 32]);
            assert!(!backend.has_session_mark_at_height(1).unwrap());
            backend
                .store_validated_header(
                    &[1; 32],
                    &[1; 8],
                    &HeaderMeta {
                        parent_id: [0; 32],
                        height: 1,
                        cumulative_score: vec![1],
                        pow_validity: 1,
                        timestamp: 1,
                    },
                    None,
                )
                .unwrap();
            assert!(backend.has_session_mark_at_height(1).unwrap());
            assert!(!backend.has_session_mark_at_height(2).unwrap());
        }
    }

    #[test]
    fn both_variants_dispatch_chain_state_read_through_enum() {
        let (utxo, _u) = utxo_backend();
        let (digest, _d) = digest_backend();

        // Fresh stores: both backends boot at the genesis tip.
        assert_eq!(ChainStateRead::height(&utxo), 0);
        assert_eq!(ChainStateRead::height(&digest), 0);

        // `chain_state_meta` forwards to each inner backend's owned
        // snapshot; a fresh tip is height 0 with the all-zero header id.
        assert_eq!(utxo.chain_state_meta().best_full_block_height, 0);
        assert_eq!(digest.chain_state_meta().best_full_block_height, 0);
        assert_eq!(utxo.chain_state_meta().best_header_id, [0u8; 32]);
        assert_eq!(digest.chain_state_meta().best_header_id, [0u8; 32]);
    }

    #[test]
    fn as_utxo_is_some_for_utxo_and_none_for_digest() {
        let (utxo, _u) = utxo_backend();
        let (digest, _d) = digest_backend();

        assert!(utxo.as_utxo().is_some());
        assert!(digest.as_utxo().is_none());
    }

    #[test]
    fn as_utxo_mut_is_some_for_utxo_and_none_for_digest() {
        let (mut utxo, _u) = utxo_backend();
        let (mut digest, _d) = digest_backend();

        assert!(utxo.as_utxo_mut().is_some());
        assert!(digest.as_utxo_mut().is_none());
    }

    #[test]
    fn max_rollback_depth_bounds_utxo_and_is_unbounded_for_digest() {
        let (utxo, _u) = utxo_backend();
        let (digest, _d) = digest_backend();

        // UTXO prunes UNDO_LOG past ROLLBACK_WINDOW, so its deepest serviceable
        // rollback is bounded; the digest store retains full history → genesis.
        assert_eq!(
            utxo.max_rollback_depth(),
            Some(crate::store::ROLLBACK_WINDOW)
        );
        assert_eq!(digest.max_rollback_depth(), None);
    }

    #[test]
    fn state_root_digest_matches_each_backend_root() {
        let (mut utxo, _u) = utxo_backend();
        let (mut digest, _d) = digest_backend();

        // UTXO: the backend-agnostic accessor returns the same AVL+ root
        // as reading it directly through the concrete store.
        let direct = *utxo.as_utxo_mut().expect("utxo").root_digest().as_bytes();
        assert_eq!(utxo.state_root_digest(), direct);

        // Digest: a fresh store's verified root is the network genesis
        // digest the backend was seeded with (NOT a UTXO assumption / panic).
        let genesis = ergo_chain_spec::GenesisParams::mainnet().state_digest;
        assert_eq!(digest.state_root_digest(), genesis);
    }
}
