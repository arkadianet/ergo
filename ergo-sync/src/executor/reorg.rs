//! Full-chain reorg handling for [`SyncExecutor`].
//!
//! One load-bearing state machine kept together as a unit: fork
//! detection ([`SyncExecutor::full_chain_fork_point`]) → wedge
//! classification ([`ForkPoint::TooDeep`] / [`DeepForkWedge`]) →
//! rollback ([`SyncExecutor::rollback_full_chain_to_best_header`]) →
//! sequential re-apply ([`SyncExecutor::try_apply_next_blocks`]).
//! Also carries the block-apply rejection bookkeeping surfaced via
//! /health and /status.

use std::time::Instant;

use ergo_ser::modifier_id::ExpectedSections;
use ergo_state::{BlockApply, ChainStateRead, HeaderSectionStore};
use tracing::{info, warn};

use crate::block_proc;
use crate::coordinator::SyncCoordinator;

use super::section_copy::FailedCopy;
use super::{is_validation_verdict, StorageResult, SyncExecutor, DEEP_FORK_REWARN};

/// A block this node rejected during apply. `at` is an `Instant` so callers
/// compute `age_ms` at read time (matching the snapshot-age pattern) rather
/// than storing a wall-clock.
#[derive(Clone, Debug)]
pub struct LastBlockApplyError {
    pub header_id: [u8; 32],
    pub height: u32,
    pub reason: String,
    pub at: Instant,
}

/// Terminal deep-fork wedge descriptor (see the field on [`SyncExecutor`]).
/// `since` is an `Instant` so callers compute `age_ms` at read time.
#[derive(Clone, Debug)]
pub struct DeepForkWedge {
    /// The stuck full-block tip (on the abandoned branch).
    pub best_full_id: [u8; 32],
    pub best_full_height: u32,
    /// Lowest height the fork-point walk examined before hitting the
    /// horizon — the best-header chain still disagreed there.
    pub scanned_to_height: u32,
    /// The deepest rollback the backend could serve, which the fork exceeded.
    pub max_rollback_depth: u32,
    pub since: Instant,
}

/// Outcome of [`SyncExecutor::full_chain_fork_point`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForkPoint {
    /// The best-header chain leaves the applied full chain at this
    /// `(height, header_id)` — roll back to it and re-apply.
    Found(u32, [u8; 32]),
    /// The applied full chain lies on the best-header chain (or there is
    /// nothing to compare yet) — no reorg needed.
    NotForked,
    /// The best-header chain forks deeper below the full tip than the state
    /// backend can roll back (undo log pruned): the reorg is impossible and
    /// the node is wedged until a resync.
    TooDeep {
        /// Lowest height examined; the chains still disagreed there.
        scanned_to: u32,
        max_depth: u32,
    },
}

/// Outcome of [`SyncExecutor::rollback_full_chain_to_best_header`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReorgOutcome {
    /// A rollback to the fork point was performed — re-drive block apply.
    Performed,
    /// The full chain already lies on the best-header chain.
    NotNeeded,
    /// Declined: the fork is below the rollback horizon (wedge recorded).
    TooDeep,
}

/// Asks the next full-chain selection to look at every stored branch, at
/// whatever height it ends.
pub(super) const ANY_HEIGHT: u32 = u32::MAX;

struct AvailableChain {
    fork_height: u32,
    fork_id: [u8; 32],
    blocks: std::collections::VecDeque<[u8; 32]>,
}

impl SyncExecutor {
    /// Whether the next [`Self::try_apply_next_blocks`] looks at every stored
    /// chain, even if the applied one ends in the best header.
    pub fn chain_check_pending(&self) -> bool {
        self.full_candidate_height.is_some()
    }

    /// The most recent block-apply rejection, if any (see
    /// [`LastBlockApplyError`]).
    pub fn last_block_apply_error(&self) -> Option<&LastBlockApplyError> {
        self.last_block_apply_error.as_ref()
    }

    /// Monotonic count of block-apply rejections since start.
    pub fn block_apply_error_count(&self) -> u64 {
        self.block_apply_error_count
    }

    /// Record a block-apply REJECTION for observability. Called only from the
    /// two genuine invalid-block sinks — NOT the data-wait (SectionNotFound /
    /// AdProofsUnavailable) or reorg (ParentNotBestFull / Digest*) arms, which
    /// are benign during normal IBD and would otherwise pin a red health state.
    ///
    /// Deduplicated against the SAME header: `mark_session_invalid` does not
    /// remove the header from `HEADER_CHAIN_INDEX`, so the executor re-selects
    /// and re-rejects the same `best_chain` block every sync tick. Without the
    /// guard the counter would count retries (not distinct rejections) and
    /// `at` would never age. Only a DISTINCT rejected header is a new event;
    /// repeats keep the original timestamp and counter.
    pub(super) fn record_block_apply_error(
        &mut self,
        header_id: [u8; 32],
        height: u32,
        reason: String,
    ) {
        if self
            .last_block_apply_error
            .as_ref()
            .is_some_and(|e| e.header_id == header_id)
        {
            return;
        }
        self.last_block_apply_error = Some(LastBlockApplyError {
            header_id,
            height,
            reason,
            at: Instant::now(),
        });
        self.block_apply_error_count += 1;
    }

    /// The active deep-fork wedge, if any (see [`DeepForkWedge`]).
    pub fn deep_fork_wedge(&self) -> Option<&DeepForkWedge> {
        self.deep_fork_wedge.as_ref()
    }

    /// Record (or refresh) the deep-fork wedge and emit the operator
    /// warning, rate-limited to once per [`DEEP_FORK_REWARN`] — the wedge is
    /// re-detected every tick, and a per-tick warn would bury the one line
    /// that explains the stall. A wedge on a NEW stuck tip warns
    /// immediately and restarts the `since` clock; the same stuck tip keeps
    /// its original `since` so `age_ms` ages honestly.
    fn note_deep_fork_wedge(
        &mut self,
        store: &ergo_state::StateBackendKind,
        scanned_to: u32,
        max_depth: u32,
    ) {
        let cs = store.chain_state_meta();
        let same_tip = self
            .deep_fork_wedge
            .as_ref()
            .is_some_and(|w| w.best_full_id == cs.best_full_block_id);
        if !same_tip {
            self.deep_fork_wedge = Some(DeepForkWedge {
                best_full_id: cs.best_full_block_id,
                best_full_height: cs.best_full_block_height,
                scanned_to_height: scanned_to,
                max_rollback_depth: max_depth,
                since: Instant::now(),
            });
            self.deep_fork_wedge_last_warn = None;
        }
        let due = self
            .deep_fork_wedge_last_warn
            .is_none_or(|at| at.elapsed() >= DEEP_FORK_REWARN);
        if due {
            warn!(
                event = "full_chain_fork_too_deep",
                best_full_height = cs.best_full_block_height,
                best_full_id = %hex::encode(cs.best_full_block_id),
                scanned_to,
                max_rollback_depth = max_depth,
                "best-header chain forks deeper than the rollback window: this \
                 node cannot reorg onto it and will not apply further blocks — \
                 recovery requires a resync (wipe the data dir and sync fresh)",
            );
            self.deep_fork_wedge_last_warn = Some(Instant::now());
        }
    }

    /// Clear the deep-fork wedge (the chains agree again, or a reorg
    /// performed). Logs the recovery transition once.
    fn clear_deep_fork_wedge(&mut self) {
        if let Some(w) = self.deep_fork_wedge.take() {
            info!(
                event = "full_chain_fork_wedge_cleared",
                best_full_height = w.best_full_height,
                best_full_id = %hex::encode(w.best_full_id),
                "deep-fork wedge cleared — the best-header chain is reachable again",
            );
            self.deep_fork_wedge_last_warn = None;
        }
    }

    /// Shared apply-failure handler for a block `process_block` rejected.
    ///
    /// A definitive validation verdict ([`is_validation_verdict`]) means the
    /// Scala reference node also rejects the block, so it can never apply:
    /// durably invalidate it and every stored descendant, move best_header to
    /// the remaining header with the most total work,
    /// evict the dead branch from the download queue, and drop stale
    /// `header_index` rows above the re-anchored tip. Persisting this across
    /// restart is what stops an invalid block being retried forever. Any other
    /// error (transient / IO / digest-ambiguous) gets a session-scoped
    /// mark and may promote an eligible stored branch, without lowering the
    /// selected score. Marks are cleared on restart: a local bug or stale root
    /// must not persistently poison a branch. A durable-walk IO failure also
    /// falls back to a session mark and promotion. Later drains retry selection
    /// if a promotion write fails.
    ///
    /// Shared by [`Self::try_apply_next_blocks`] and `handle_assemble_block`
    /// so both apply-failure paths classify a failure identically.
    pub(super) fn invalidate_or_session_mark(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_id: [u8; 32],
        height: u32,
        err: &block_proc::BlockProcessError,
    ) {
        if !is_validation_verdict(err) {
            // Transient / IO / digest-ambiguous failure: never poison the
            // branch persistently. Session-scoped only, cleared on restart.
            self.session_mark_and_reselect(store, coordinator, header_id, height);
            return;
        }
        // Diagnostic category only. The existing verdict gate above owns
        // the decision to persist a mark.
        use block_proc::BlockProcessError;
        use ergo_state::RejectionReason;
        let reason = match err {
            BlockProcessError::TransactionValidation { .. }
            | BlockProcessError::Validation(
                ergo_validation::block::BlockValidationError::Transaction { .. },
            ) => RejectionReason::TransactionValidation,
            BlockProcessError::EpochExtension(_) => RejectionReason::EpochExtension,
            BlockProcessError::AdProofsHashMismatch { .. } => RejectionReason::AdProofsHashMismatch,
            _ => RejectionReason::BlockValidation,
        };
        let best_before = store.chain_state_meta().best_header_id;
        match store.invalidate_validation_branch_with_reason(header_id, reason) {
            Ok(invalidated) => {
                let invalid_ids: std::collections::HashSet<[u8; 32]> =
                    invalidated.iter().copied().collect();
                // Evict the dead branch from the download queue so the
                // coordinator stops targeting it.
                coordinator.drop_pending(|id| invalid_ids.contains(id));
                if store.chain_state_meta().best_header_id != best_before {
                    self.follow_new_best_header(store, coordinator);
                }
                if let Err(error) =
                    self.promote_session_sibling(store, coordinator, header_id, height)
                {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "promote_verdict_sibling",
                        &error,
                    );
                }
                let cs = store.chain_state_meta();
                // Drop stale header_index entries above the new best header so
                // a later recover_coordinator can't re-seed the dead branch.
                self.header_index.retain(|&h, _| h <= cs.best_header_height);
                warn!(
                    height,
                    header_id = %hex::encode(header_id),
                    invalidated = invalidated.len(),
                    selected_best_header_height = cs.best_header_height,
                    "invalidated block and descendants; best_header selection updated",
                );
            }
            Err(inv_err) => {
                // Persisting the invalidation itself failed (IO). Fall back to
                // a session mark so we stop re-applying this session.
                warn!(
                    height,
                    error = %inv_err,
                    "branch invalidation failed; session-marking",
                );
                self.session_mark_and_reselect(store, coordinator, header_id, height);
            }
        }
    }

    /// Pass over `header_id` for this session. If it is next on the
    /// best-header chain, move the best header to an unmarked branch with at
    /// least as much total work; a lighter one never replaces it, because the
    /// mark can come from a local fault and ends with the session. The applied
    /// chain is chosen separately, by the next full-chain selection.
    pub(super) fn session_mark_and_reselect(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_id: [u8; 32],
        height: u32,
    ) {
        store.mark_session_invalid(header_id);
        self.full_candidate_height = Some(ANY_HEIGHT);
        let result = (|| {
            let chain = store.chain_state_meta();
            if height != chain.best_full_block_height + 1
                || store.get_header_id_at_height(height)? != Some(header_id)
            {
                return Ok(());
            }
            let Some((id, _, score)) = store.best_valid_header()? else {
                return Ok(());
            };
            if num_bigint::BigUint::from_bytes_be(&score)
                < num_bigint::BigUint::from_bytes_be(&chain.best_header_score)
            {
                return Ok(());
            }
            self.adopt_best_header(store, coordinator, id)
        })();
        if let Err(error) = result {
            super::report_sync_storage_failure(
                store,
                "block_apply",
                "select_after_session_mark",
                &error,
            );
        }
    }

    /// Make a stored, validated header the best header.
    fn adopt_best_header(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        id: [u8; 32],
    ) -> StorageResult<()> {
        let missing = |table| ergo_state::store::StateError::DbCorruption {
            table,
            key: hex::encode(id),
            reason: "validated candidate has no row".to_owned(),
        };
        let meta = store
            .get_header_meta(&id)?
            .ok_or_else(|| missing("header_meta"))?;
        let bytes = store.get_header(&id)?.ok_or_else(|| missing("headers"))?;
        let new_best = Some((meta.height, meta.cumulative_score.clone()));
        store.store_validated_header(&id, &bytes, &meta, new_best)?;
        self.follow_new_best_header(store, coordinator);
        Ok(())
    }

    /// Point downloads and the header caches at a best header that did not
    /// come from the header pipeline.
    fn follow_new_best_header(
        &mut self,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
    ) {
        let chain = store.chain_state_meta();
        let (id, height) = (chain.best_header_id, chain.best_header_height);
        if let Err(error) = self.rebuild_header_caches(store, id, height) {
            warn!(%error, "could not reload the recent headers of the new best header chain");
        }
        coordinator.prune_pending_to_best_chain(store);
        coordinator.sync_state_mut().set_best_known_header(height);
        self.register_download_window(store, coordinator);
    }

    /// Promote a validated, unmarked branch anchored at the applied tip when
    /// the first unapplied block is rejected. Search is bounded by
    /// `SESSION_PROMOTION_SEARCH_DEPTH`,
    /// require score >= current best, and preserve slot order on equal scores.
    pub(super) fn promote_session_sibling(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        rejected: [u8; 32],
        height: u32,
    ) -> StorageResult<()> {
        let chain = store.chain_state_meta();
        if height != chain.best_full_block_height + 1
            || store.get_header_id_at_height(height)? != Some(rejected)
        {
            return Ok(());
        }
        let mut best_score = num_bigint::BigUint::from_bytes_be(&chain.best_header_score);
        let mut candidate = None;
        let upper = chain
            .best_full_block_height
            .saturating_add(crate::header_proc::SESSION_PROMOTION_SEARCH_DEPTH);
        for h in height..=upper {
            for id in store.reader_handle().header_ids_at_height_all(h)? {
                let Some(meta) = store.get_header_meta(&id)? else {
                    continue;
                };
                if meta.pow_validity != 1 || store.is_invalid(&id)? {
                    continue;
                }
                let eligible = if h == height {
                    meta.parent_id == chain.best_full_block_id
                } else {
                    crate::header_proc::branch_session_eligible(store, meta.parent_id, &chain)?
                };
                if !eligible {
                    continue;
                }
                let score = num_bigint::BigUint::from_bytes_be(&meta.cumulative_score);
                if score > best_score || (candidate.is_none() && score == best_score) {
                    best_score = score;
                    candidate = Some(id);
                }
            }
        }
        if let Some(id) = candidate {
            self.adopt_best_header(store, coordinator, id)?;
        }
        Ok(())
    }

    /// Apply consecutive stored blocks until no progress can be made.
    /// Records successful ids in height order for `take_applied_blocks`;
    /// rollback itself records nothing. Callers drain feedback after the batch.
    pub fn try_apply_next_blocks(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) {
        // Mode 6 (headers-only) AND Mode 2 (mid-bootstrap)
        // defense-in-depth: even if a block section somehow landed
        // in the store (in-flight at restart, partial wipe, future
        // bug), refuse to apply. The suppression covers both
        // permanent headers-only and transient bootstrap-in-progress.
        if coordinator.should_skip_block_sections() {
            return;
        }
        if self.turn_over {
            return;
        }
        self.apply_paused = false;
        self.service_section_copies(store, coordinator, now);
        let drain_start = Instant::now();
        let blocks_before = store.chain_state_meta().best_full_block_height;
        let mut hit_section_wait = false;
        let mut progressed = false;
        loop {
            match self.rollback_full_chain_to_best_header(store, coordinator) {
                Ok(ReorgOutcome::Performed) => {
                    progressed = true;
                    continue;
                }
                Ok(ReorgOutcome::NotNeeded) => {}
                // Terminal wedge: the rate-limited `full_chain_fork_too_deep`
                // warn already explains the stall — bail before the selection
                // below re-derives it as a per-tick parent-mismatch warn.
                Ok(ReorgOutcome::TooDeep) => break,
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "full_block_reorg",
                        &e,
                    );
                    break;
                }
            }

            let next = store.chain_state_meta().best_full_block_height + 1;

            let header_id = match self.next_available_block(store, next) {
                Ok(Some(id)) => id,
                Ok(None) => break,
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "best_chain_header_lookup",
                        &e,
                    );
                    break;
                }
            };

            // Refuse to (re-)apply a block already reported invalid. After a
            // validation-verdict rejection the failing header (and every
            // descendant) is durably flagged and best_header re-anchored below
            // it, but its id may still sit in the stale canonical height index
            // above the re-anchor. Without this guard the loop would re-select
            // and re-reject the same block every tick — and re-wedge after a
            // restart. Scala refuses re-application via the `validityKey -> 0`
            // row (`ErgoHistoryReader.isSemanticallyValid`).
            match HeaderSectionStore::is_invalid(store, &header_id) {
                Ok(true) => {
                    // Retry selection after a transient promotion write failure;
                    // the marked block itself must never be applied again.
                    if let Err(error) =
                        self.promote_session_sibling(store, coordinator, header_id, next)
                    {
                        super::report_sync_storage_failure(
                            store,
                            "block_apply",
                            "retry_session_promotion",
                            &error,
                        );
                    }
                    // Go on with another stored child of the tip, such as the
                    // branch a failed reorg started from.
                    let parent = store.chain_state_meta().best_full_block_id;
                    match self.available_child(store, next, parent) {
                        Ok(Some(id)) => {
                            self.reorg_blocks = [id].into();
                            continue;
                        }
                        Ok(None) => {}
                        Err(e) => super::report_sync_storage_failure(
                            store,
                            "block_apply",
                            "available_sibling_lookup",
                            &e,
                        ),
                    }
                    break;
                }
                Ok(false) => {}
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "invalidity_lookup",
                        &e,
                    );
                    break;
                }
            }

            let parent_id = match store.get_header_meta(&header_id) {
                Ok(Some(meta)) => meta.parent_id,
                Ok(None) => break,
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "header_metadata_lookup",
                        &e,
                    );
                    break;
                }
            };
            if parent_id != store.chain_state_meta().best_full_block_id {
                match self.rollback_full_chain_to_best_header(store, coordinator) {
                    Ok(ReorgOutcome::Performed) => {
                        progressed = true;
                        continue;
                    }
                    Ok(ReorgOutcome::NotNeeded) => {
                        warn!(
                            height = next,
                            parent_id = %hex::encode(parent_id),
                            best_full = %hex::encode(store.chain_state_meta().best_full_block_id),
                            "cannot apply block: parent is not best_full",
                        );
                        break;
                    }
                    // Terminal wedge: explained by the rate-limited
                    // `full_chain_fork_too_deep` warn, not a per-tick line.
                    Ok(ReorgOutcome::TooDeep) => break,
                    Err(e) => {
                        super::report_sync_storage_failure(
                            store,
                            "block_apply",
                            "full_block_reorg",
                            &e,
                        );
                        break;
                    }
                }
            }

            match self.drop_repeated_copy(store, coordinator, header_id, next, now) {
                Ok(false) => {}
                Ok(true) => {
                    self.reorg_blocks.clear();
                    self.full_candidate_height = Some(ANY_HEIGHT);
                    continue;
                }
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "drop_repeated_block_transactions",
                        &e,
                    );
                    break;
                }
            }

            let cache = if self.block_context_headers.is_empty() {
                None
            } else {
                Some(self.block_context_headers.as_slice())
            };
            let guard = self.apply_phase.begin();
            let apply_result = block_proc::process_block(
                store,
                &header_id,
                &self.params,
                cache,
                self.script_validation_checkpoint,
                self.reemission.as_ref(),
                Some(&self.block_perf),
            );
            match apply_result {
                Ok(processed) => {
                    if self.reorg_blocks.front() == Some(&processed.header_id) {
                        self.reorg_blocks.pop_front();
                    }
                    guard.success(processed.height);
                    self.update_block_context_cache(&processed);
                    coordinator.on_block_applied(processed.header_id, processed.height);
                    coordinator
                        .section_copies_mut()
                        .forget_header(&processed.header_id);
                    self.record_applied_block(processed.header_id);
                    if let (Some(feed), Some(block)) = (&self.index_feed, processed.source) {
                        feed(block);
                    }
                    progressed = true;
                    if processed.height % 100 == 0 {
                        info!(height = processed.height, "block applied");
                    }
                    if processed.height >= self.switched_from
                        && self.apply_until.is_some_and(|at| Instant::now() >= at)
                    {
                        self.apply_paused = true;
                        self.turn_over = true;
                        break;
                    }
                }
                Err(
                    block_proc::BlockProcessError::SectionNotFound { .. }
                    // Digest data-availability: ADProofs not stored yet.
                    // Same wait-for-section semantics; never poison.
                    | block_proc::BlockProcessError::AdProofsUnavailable { .. },
                ) => {
                    guard.failure();
                    hit_section_wait = true;
                    if !coordinator
                        .sync_state()
                        .pending_blocks_iter()
                        .any(|b| b.header_id == header_id)
                    {
                        self.register_download_window(store, coordinator);
                    }
                    break;
                }
                Err(
                    block_proc::BlockProcessError::ParentNotBestFull { .. }
                    // Digest fork / out-of-order: not invalid — reorg.
                    | block_proc::BlockProcessError::DigestNonLinearParent { .. }
                    | block_proc::BlockProcessError::DigestOutOfOrder { .. },
                ) => {
                    guard.failure();
                    match self.rollback_full_chain_to_best_header(store, coordinator) {
                        Ok(ReorgOutcome::Performed) => {
                            progressed = true;
                            continue;
                        }
                        Ok(ReorgOutcome::NotNeeded | ReorgOutcome::TooDeep) => break,
                        Err(e) => {
                            super::report_sync_storage_failure(
                                store,
                                "block_apply",
                                "full_block_reorg",
                                &e,
                            );
                            break;
                        }
                    }
                }
                Err(e) => {
                    self.reorg_blocks.clear();
                    guard.failure();
                    super::block_apply::report_block_process_failure(store, &header_id, &e);
                    // Record the rejection unless the section is fetched again
                    // or storage failed.
                    match self.drop_failed_copy(store, coordinator, header_id, next, &e, now) {
                        FailedCopy::NotTheCopy => {
                            coordinator.section_copies_mut().forget_header(&header_id);
                            self.record_failed_transaction(&e);
                            self.record_block_apply_error(header_id, next, e.to_string());
                            self.invalidate_or_session_mark(
                                store,
                                coordinator,
                                header_id,
                                next,
                                &e,
                            );
                        }
                        FailedCopy::Dropped => {}
                        FailedCopy::StorageFailed => break,
                    }
                    // What is left of this branch can have less work than a
                    // complete chain on disk, such as the one it replaced.
                    // Every pass marks a block or drops a section, so this
                    // ends.
                    self.full_candidate_height = Some(ANY_HEIGHT);
                    continue;
                }
            }
        }

        self.switched_from = 0;

        // After applying blocks or rolling back across a fork, register the
        // download window from the authoritative best-header chain.
        if progressed {
            self.register_download_window(store, coordinator);
        }
        if !self.apply_paused {
            if let Err(e) = self.try_other_branch(store, coordinator, now) {
                super::report_sync_storage_failure(store, "block_apply", "other_branch_lookup", &e);
            }
        }

        let blocks_after = store.chain_state_meta().best_full_block_height;
        let blocks_applied = blocks_after.saturating_sub(blocks_before) as u64;
        self.block_perf.add_drain(
            drain_start.elapsed().as_nanos() as u64,
            blocks_applied,
            hit_section_wait,
        );
    }

    pub(super) fn best_chain_header_id_at(
        &mut self,
        store: &ergo_state::StateBackendKind,
        height: u32,
    ) -> StorageResult<Option<[u8; 32]>> {
        let id = store.get_header_id_at_height(height)?;
        if let Some(id) = id {
            self.header_index.insert(height, id);
        }
        Ok(id)
    }

    /// Continue the applied chain while another branch has only headers.
    fn next_available_block(
        &mut self,
        store: &ergo_state::StateBackendKind,
        height: u32,
    ) -> StorageResult<Option<[u8; 32]>> {
        if let Some(id) = self.reorg_blocks.front() {
            return Ok(Some(*id));
        }
        let parent = store.chain_state_meta().best_full_block_id;
        let mut preferred = None;
        if let Some(id) = self.best_chain_header_id_at(store, height)? {
            if store
                .get_header_meta(&id)?
                .is_some_and(|m| m.parent_id == parent)
            {
                preferred = Some(id);
                if store.is_invalid(&id)? {
                    return Ok(Some(id));
                }
                if self.block_sections_available(store, id)? {
                    return Ok(Some(id));
                }
            }
        }
        Ok(self.available_child(store, height, parent)?.or(preferred))
    }

    /// The stored, unmarked child of `parent` with the most work whose
    /// sections are all available.
    fn available_child(
        &self,
        store: &ergo_state::StateBackendKind,
        height: u32,
        parent: [u8; 32],
    ) -> StorageResult<Option<[u8; 32]>> {
        let mut best = None;
        let mut score = num_bigint::BigUint::default();
        for id in store.reader_handle().header_ids_at_height_all(height)? {
            if let Some(meta) = store.get_header_meta(&id)? {
                let candidate_score = num_bigint::BigUint::from_bytes_be(&meta.cumulative_score);
                if meta.parent_id == parent
                    && meta.pow_validity == 1
                    && !store.is_invalid(&id)?
                    && self.block_sections_available(store, id)?
                    && (best.is_none() || candidate_score > score)
                {
                    best = Some(id);
                    score = candidate_score;
                }
            }
        }
        Ok(best)
    }

    /// The section ids of a stored header.
    pub(super) fn expected_sections(
        &self,
        store: &ergo_state::StateBackendKind,
        id: [u8; 32],
    ) -> StorageResult<Option<ExpectedSections>> {
        let Some(raw) = store.get_header(&id)? else {
            return Ok(None);
        };
        let header =
            ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&raw))
                .map_err(|e| {
                    ergo_state::store::StateError::Serialization(format!("header: {e:?}"))
                })?;
        Ok(Some(ExpectedSections::from_header(
            &id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        )))
    }

    pub(super) fn block_sections_available(
        &self,
        store: &ergo_state::StateBackendKind,
        id: [u8; 32],
    ) -> StorageResult<bool> {
        let Some(expected) = self.expected_sections(store, id)? else {
            return Ok(false);
        };
        let needs_proofs = match store {
            ergo_state::StateBackendKind::Digest(_) => true,
            ergo_state::StateBackendKind::Utxo(s) => {
                s.ad_proofs_apply_policy() == ergo_state::store::AdProofsApplyPolicy::VerifyShipped
            }
        };
        let ids = [
            expected.transactions_id,
            expected.extension_id,
            expected.ad_proofs_id,
        ];
        store
            .reader_handle()
            .sections_available_for_apply(&ids[..if needs_proofs { 3 } else { 2 }])
    }

    /// The complete stored chain with the most total work, if it has more
    /// than the applied one. Traverses available full chains, not just the
    /// selected header branch, and keeps one height's branches at a time;
    /// stops when no available chain extends them.
    fn available_full_chain(
        &self,
        store: &ergo_state::StateBackendKind,
        fork_height: u32,
        candidate_height: Option<u32>,
    ) -> StorageResult<Option<AvailableChain>> {
        use std::collections::HashMap;
        let chain = store.chain_state_meta();
        let mut best_score = if chain.best_full_block_height == 0 {
            num_bigint::BigUint::default()
        } else {
            let full_meta = store
                .get_header_meta(&chain.best_full_block_id)?
                .ok_or_else(|| ergo_state::store::StateError::DbCorruption {
                    table: "header_meta",
                    key: hex::encode(chain.best_full_block_id),
                    reason: "missing metadata for the applied full tip".to_owned(),
                })?;
            num_bigint::BigUint::from_bytes_be(&full_meta.cumulative_score)
        };
        // A UTXO store cannot leave the applied chain below its floor; the
        // digest store can follow a deeper header fork.
        let floor = store.reorg_floor()?;
        let floor = match store {
            ergo_state::StateBackendKind::Utxo(_) => floor,
            ergo_state::StateBackendKind::Digest(_) => floor.min(fork_height),
        };
        let mut applied = HashMap::from([(chain.best_full_block_height, chain.best_full_block_id)]);
        let mut base = chain.best_full_block_height;
        let mut id = chain.best_full_block_id;
        while base > floor {
            let meta = store.get_header_meta(&id)?.ok_or_else(|| {
                ergo_state::store::StateError::DbCorruption {
                    table: "header_meta",
                    key: hex::encode(id),
                    reason: "missing applied-chain ancestor".to_owned(),
                }
            })?;
            if base > 1
                && store.get_header_meta(&meta.parent_id)?.is_none()
                && super::startup::is_sparse_prefix_gap(store, base - 1)
            {
                break;
            }
            id = meta.parent_id;
            base -= 1;
            applied.insert(base, id);
        }
        // Each branch in the frontier with the applied block it leaves from,
        // and the parent of every branch block for reading a path back.
        let mut frontier = HashMap::from([(id, (base, id))]);
        let mut parents = HashMap::new();
        let mut selected = None;
        let upper = chain
            .best_header_height
            .max(chain.best_full_block_height.saturating_add(1))
            .max(candidate_height.unwrap_or(0));
        let mut height = base;
        while height < upper {
            height += 1;
            let mut next = HashMap::new();
            if let Some(id) = applied.get(&height) {
                next.insert(*id, (height, *id));
            }
            for id in store.reader_handle().header_ids_at_height_all(height)? {
                if applied.get(&height) == Some(&id) {
                    continue;
                }
                let Some(meta) = store.get_header_meta(&id)? else {
                    continue;
                };
                let Some(fork) = frontier.get(&meta.parent_id) else {
                    continue;
                };
                if meta.pow_validity != 1 || store.is_invalid(&id)? {
                    continue;
                }
                let available = match self.block_sections_available(store, id) {
                    // A header that does not read cannot lead to a better
                    // chain, and must not keep the node from applying others.
                    Err(ergo_state::store::StateError::Serialization(error)) => {
                        tracing::debug!(height, header_id = %hex::encode(id), %error, "skipping a stored branch");
                        false
                    }
                    other => other?,
                };
                if !available {
                    continue;
                }
                let score = num_bigint::BigUint::from_bytes_be(&meta.cumulative_score);
                if score > best_score {
                    best_score = score;
                    selected = Some((id, *fork));
                }
                next.insert(id, *fork);
                parents.insert(id, meta.parent_id);
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        Ok(selected.map(|(tip, (fork_height, fork_id))| {
            let mut blocks = std::collections::VecDeque::from([tip]);
            let mut id = parents[&tip];
            while id != fork_id {
                blocks.push_front(id);
                id = parents[&id];
            }
            AvailableChain {
                fork_height,
                fork_id,
                blocks,
            }
        }))
    }

    pub(super) fn register_download_window(
        &mut self,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
    ) {
        let cs = store.chain_state_meta();
        let base = match self.full_chain_fork_point(store) {
            Ok(ForkPoint::Found(height, _)) => height + 1,
            _ => cs.best_full_block_height + 1,
        };
        // Include the replacement suffix below the applied height and up to
        // `download_window` blocks above it, matching
        // on_header_validated's request gate `height <= best_full + window`.
        // A zero window yields an empty range (base > upper) so nothing is
        // registered, mirroring recover_coordinator. Capped at the best
        // header height so we never register beyond the header chain.
        let window = coordinator.sync_state().download_window() as u32;
        if window == 0 {
            return;
        }
        let upper = cs
            .best_full_block_height
            .saturating_add(window)
            .min(cs.best_header_height);
        for h in base..=upper {
            let hid = match store.get_header_id_at_height(h) {
                Ok(Some(id)) => id,
                Ok(None) => continue,
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "block_apply",
                        "download_window_header_lookup",
                        &e,
                    );
                    continue;
                }
            };
            self.header_index.insert(h, hid);
            coordinator.sync_state_mut().add_fork_pending_block(h, hid);
            // Register with assembly tracker so request_missing_sections
            // knows which section IDs to request.
            match store.get_header(&hid) {
                Ok(Some(header_bytes)) => {
                    let mut r = ergo_primitives::reader::VlqReader::new(&header_bytes);
                    if let Ok(header) = ergo_ser::header::read_header(&mut r) {
                        let expected = ExpectedSections::from_header(
                            &hid,
                            header.transactions_root.as_bytes(),
                            header.extension_root.as_bytes(),
                            header.ad_proofs_root.as_bytes(),
                        );
                        let requires_proofs = coordinator.requires_proofs();
                        coordinator
                            .assembly_mut()
                            .register_header(expected, requires_proofs);
                    }
                }
                Ok(None) => {}
                Err(e) => super::report_sync_storage_failure(
                    store,
                    "block_apply",
                    "download_window_header_read",
                    &e,
                ),
            }
        }
    }

    pub(super) fn rollback_full_chain_to_best_header(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
    ) -> StorageResult<ReorgOutcome> {
        if !self.reorg_blocks.is_empty() {
            return Ok(ReorgOutcome::NotNeeded);
        }
        let candidate_height = self.full_candidate_height.take();
        let fork_height = match self.full_chain_fork_point(store)? {
            ForkPoint::Found(h, _) => h,
            ForkPoint::NotForked => {
                self.clear_deep_fork_wedge();
                if candidate_height.is_none() {
                    return Ok(ReorgOutcome::NotNeeded);
                }
                store.chain_state_meta().best_full_block_height
            }
            ForkPoint::TooDeep {
                scanned_to,
                max_depth,
            } => {
                // Terminal: the undo log below the fork is pruned, so this
                // reorg can never succeed — record the wedge and warn
                // (rate-limited) so the stall is explained, not just visible.
                self.note_deep_fork_wedge(store, scanned_to, max_depth);
                return Ok(ReorgOutcome::TooDeep);
            }
        };
        // A reachable fork point means the wedge condition no longer holds —
        // clear it HERE, not only after a successful rollback, so a prior
        // TooDeep wedge can't persist through a transient `rollback_to`
        // failure below (the Err return would otherwise keep /health wedged
        // while the chain is in fact recoverable again).
        self.clear_deep_fork_wedge();
        // Select by full-chain work and complete availability. A ready branch
        // need not coincide with the best (possibly header-only) branch.
        let Some(replacement) = self.available_full_chain(store, fork_height, candidate_height)?
        else {
            self.register_download_window(store, coordinator);
            return Ok(ReorgOutcome::NotNeeded);
        };
        let fork_height = replacement.fork_height;
        let fork_id = replacement.fork_id;
        let suffix = replacement.blocks;
        // Capture identity fields before any mutation so the `_failed`
        // event below carries pre-attempt values, not rebuilt-state
        // values. `fork_id` is the common-ancestor header at
        // `fork_height`, not the new tip.
        let old_height = store.chain_state_meta().best_full_block_height;
        let old_id = store.chain_state_meta().best_full_block_id;
        if fork_height == old_height {
            self.reorg_blocks = suffix;
            return Ok(ReorgOutcome::NotNeeded);
        }
        let depth = old_height.saturating_sub(fork_height);
        let old_id_hex = hex::encode(old_id);
        let fork_id_hex = hex::encode(fork_id);

        info!(
            event = "full_block_reorg_started",
            old_height,
            old_id = %old_id_hex,
            fork_height,
            fork_id = %fork_id_hex,
            depth,
            "full-block reorg: rolling back",
        );
        // Reorg success here means rollback + rebuild + coordinator
        // update + prune + window refresh all complete; emitting
        // `_completed` immediately after `store.rollback_to` would lie
        // about the operation. Failures of `store.rollback_to` itself
        // are already double-tracked by the state-layer
        // `state_rollback_failed` event but reporting them here too
        // gives operators the reorg-level context (old_id, fork_id,
        // depth) the state event doesn't carry.
        if let Err(e) = store.rollback_to(fork_height) {
            warn!(
                event = "full_block_reorg_failed",
                old_height,
                old_id = %old_id_hex,
                fork_height,
                fork_id = %fork_id_hex,
                depth,
                phase = "rollback_to",
                error = %e,
                "full-block reorg failed",
            );
            return Err(e);
        }
        // Persistent header table is the source of truth for the rebuilt
        // cache after rollback. If hydration trips on integrity failure
        // here, we cannot proceed: the same corrupt row will fail any
        // subsequent block-validation read. Panic with the structured
        // error so the operator sees the affected id.
        self.rebuild_block_context(store).expect(
            "rebuild_block_context after rollback: persistent header table integrity failure",
        );
        self.switched_from = old_height;
        coordinator.on_block_applied(fork_id, fork_height);
        coordinator.prune_pending_to_best_chain(store);
        self.register_download_window(store, coordinator);
        info!(
            event = "full_block_reorg_completed",
            old_height,
            old_id = %old_id_hex,
            fork_height,
            fork_id = %fork_id_hex,
            depth,
            "full-block reorg completed",
        );
        self.reorg_blocks = suffix;
        Ok(ReorgOutcome::Performed)
    }

    pub(super) fn full_chain_fork_point(
        &self,
        store: &ergo_state::StateBackendKind,
    ) -> StorageResult<ForkPoint> {
        let cs = store.chain_state_meta();
        let original_height = cs.best_full_block_height;
        if original_height == 0 {
            return Ok(ForkPoint::NotForked);
        }

        // RD-02 — the deepest reorg the active backend can serve. The UTXO
        // store prunes its undo log past ROLLBACK_WINDOW; the digest store
        // retains full history (unbounded → `None`), so a digest node must
        // still be allowed to follow a legitimately deep better branch.
        let max_rollback_depth = store.max_rollback_depth();

        // A pruning or snapshot boundary, or a window that was raised lately,
        // can leave fewer undo entries than the window names. Checked once the
        // fork is known, which is never on an ordinary chain extension.
        let reachable = |height: u32, id: [u8; 32]| -> StorageResult<ForkPoint> {
            if max_rollback_depth.is_some() {
                let floor = store.reorg_floor()?;
                if height < floor {
                    return Ok(ForkPoint::TooDeep {
                        scanned_to: height + 1,
                        max_depth: original_height - floor,
                    });
                }
            }
            Ok(ForkPoint::Found(height, id))
        };

        let mut height = original_height;
        let mut full_id = cs.best_full_block_id;
        loop {
            // Never propose a fork point the state layer cannot roll back to.
            // Beyond the backend's rollback depth the resulting `target_height`
            // would make `rollback_to` doomed (`StateError::ReorgTooDeep`), so
            // stop the descent and decline the reorg (`TooDeep`) instead of
            // walking to genesis and handing the executor an unrollbackable
            // target it would re-attempt — and re-fail — every tick. Scala
            // parity: `FullBlockProcessor` never caches a non-best block deeper
            // than `keepVersions = 200`, so it never attempts such a reorg. A
            // UTXO node this far behind must resync (snapshot / NiPoPoW), which
            // it cannot do by rolling its pruned undo log back. The caller
            // records the wedge and owns the operator-facing warn
            // (`note_deep_fork_wedge`); this `&self` walk stays silent.
            if let Some(max_depth) = max_rollback_depth {
                if original_height - height > max_depth {
                    return Ok(ForkPoint::TooDeep {
                        scanned_to: height,
                        max_depth,
                    });
                }
            }
            if height == 0 {
                return reachable(0, [0u8; 32]);
            }

            match store.get_header_id_at_height(height)? {
                Some(best_id) if best_id == full_id => {
                    if height == original_height {
                        return Ok(ForkPoint::NotForked);
                    }
                    return reachable(height, full_id);
                }
                Some(_) => {}
                // A shorter, heavier header chain has no row at the applied
                // tip's height. Keep descending the applied chain to its fork.
                None if height > cs.best_header_height => {}
                None => return Ok(ForkPoint::NotForked),
            }

            let meta = store.get_header_meta(&full_id)?.ok_or_else(|| {
                ergo_state::store::StateError::Serialization(format!(
                    "missing header_meta for full-chain block {} at height {}",
                    hex::encode(full_id),
                    height
                ))
            })?;
            full_id = meta.parent_id;
            height -= 1;
        }
    }
}
