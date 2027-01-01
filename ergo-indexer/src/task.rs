//! `IndexerTask` — periodic poll loop with reorg detection.
//!
//! The chain doesn't expose a commit broadcast today (verified — no
//! `BlockApplied` channel), so the indexer mirrors the mempool
//! notifier's pattern: tip-poll, atomic `(height, header_id)` reads,
//! re-verify canonical after block load.
//!
//! The implementation is generic over an [`IndexerChainSource`] trait
//! so tests can script tip / header / block responses without a real
//! chain store. The production adapter wires this against
//! `ChainStoreReader`.
//!
//! Single-step semantics. `step` is the unit of forward progress: it
//! either applies one block, rolls one block back, returns idle when caught
//! up, or surfaces a halt/race condition. The blocking [`IndexerTask::run`]
//! driver loop turns those outcomes into a long-running task — backing
//! off on missing sections or applied heights (5 × 1 s), continuing after
//! committed progress, and waiting at least 50 ms after `Idle` or `Race`.
//! Waits observe cancellation.
//! Production uses [`IndexerTask::spawn`] to run this synchronous I/O and
//! compute work on a dedicated thread, outside the node's async worker pool.
//!
//! Header lookups must follow the committed fully applied block chain.
//! Header-only fork choice cannot establish validated bodies. Tip/height reads
//! may straddle State commits, so both forward progress and rollback verify
//! the captured applied tip's branch before mutating the index. An indexed
//! height merely absent from the applied chain, as after State restarts below
//! the index from its last durable commit, is no reorg: rollback also needs
//! the best-header chain to select another block there.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ergo_ser::transaction::Transaction;
use ergo_state::persist::{MAX_DEFERRED_AT_TIP, TIP_BLOCKS_PER_DURABLE_COMMIT};

use crate::apply::{apply_block_in_transaction, record_received_scripts, IndexerBlock};
use crate::error::{HeightOverflowContext, IndexerError};
use crate::events::{BlockChanges, IndexerObserver};
use crate::handle::IndexerHandle;
use crate::rollback::{ids_in_index, roll_back, rollback_one_block_with_changes};
use crate::scratch::BlockApplyScratch;
use crate::store::{IndexerMeta, IndexerStore};
use crate::HeaderId;
use ergo_indexer_types::{IndexerHaltReason, IndexerQuery, IndexerStatus};

/// Atomic `(height, header_id)` snapshot of the chain's committed tip,
/// shaped to match `ergo_state::diff::TipPointer` so the production
/// adapter can pass through without a struct copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainTip {
    pub height: u32,
    pub header_id: HeaderId,
}

/// Block payload the indexer polls from the chain. Carries the parsed
/// transaction list because both `apply_block` and `rollback_one_block`
/// need typed `Transaction`s, not raw bytes.
#[derive(Debug, Clone)]
pub struct IndexerFullBlock {
    pub height: i32,
    pub header_id: HeaderId,
    pub transactions: Vec<Transaction>,
}

/// Read surface the polling task depends on. Production wires this
/// against `ChainStoreReader`; tests use a scripted impl.
///
/// `Ok(None)` means absent data. Storage and decode failures must return
/// `Err`, preserving their cause where available; the task halts and abandons
/// any uncommitted batch. Each call may use a different chain snapshot, so
/// the task rechecks canonicality before committing forward progress.
pub trait IndexerChainSource: Send + Sync {
    /// Committed tip as `(height, header_id)`. Must be a single atomic
    /// snapshot — two reads from the same poll may otherwise see
    /// different values (the chain reader opens a fresh redb txn per
    /// call, so callers cannot count on snapshot stability).
    /// Pre-genesis is height zero with [`HeaderId::ZERO`], including after
    /// State rolls all applied blocks back. It has no height-zero header.
    fn committed_tip(&self) -> Result<ChainTip, IndexerError>;

    /// Read the applied tip and best header height together. Only observers
    /// use the latter. Sources without a separate header chain use the former.
    fn committed_tip_and_header_height(&self) -> Result<(ChainTip, u32), IndexerError> {
        self.committed_tip().map(|tip| (tip, tip.height))
    }

    /// Header ID on the committed fully applied block chain at `height`, or
    /// `None` if past that tip, unwritten, or pruned. A best-header-only index
    /// is insufficient: section presence does not establish block validation.
    fn header_id_at(&self, height: u32) -> Result<Option<HeaderId>, IndexerError>;

    /// Header ID on the best-header chain at `height`, or `None` if absent.
    /// Never selects bodies to index: the task reads it only as reorg evidence
    /// when the applied chain has no block at the indexed height.
    fn best_header_id_at(&self, height: u32) -> Result<Option<HeaderId>, IndexerError>;

    /// Block (height + header_id + parsed transactions) by header_id.
    /// `None` when the chain has the header but section bytes haven't
    /// landed yet — driver retries with bounded backoff.
    /// [`IndexerError::BlockUnread`] when the transactions are stored but
    /// cannot be read — driver waits until the chain has another block there.
    fn full_block(&self, header_id: &HeaderId) -> Result<Option<IndexerFullBlock>, IndexerError>;

    /// Put the blocks read so far on disk where the chain is stored. Called
    /// before the index keeps blocks near the tip durably: only a chain that
    /// still has a replaced block can roll the index back.
    fn make_durable(&self) -> Result<(), IndexerError> {
        Ok(())
    }
}

/// Outcome of one `step` iteration. The blocking [`IndexerTask::run`]
/// driver maps each variant to a sleep / retry / halt decision.
#[derive(Debug)]
pub enum IndexerPoll {
    /// Nothing to do. Status is `CaughtUp`, or `Syncing` while the index is above both chains.
    Idle,
    /// Committed forward progress through this height.
    Applied(u64),
    /// Rolled back the tip; the height in the variant is the height
    /// that was rolled back (post-rollback tip is `height - 1`).
    RolledBack(u64),
    /// Header is canonical but section bytes are missing — chain crash
    /// window. Driver retries with bounded backoff.
    SectionRetry { header_id: HeaderId, height: u64 },
    /// An applied block's stored transactions cannot be read. The index waits
    /// below it, without a limit, until the chain leaves that block.
    BlockUnread { header_id: HeaderId, height: u64 },
    /// Mid-load fork flip, absent canonical height, or a script recorded for a
    /// box from an earlier version. Retry after a cancellation-aware delay so
    /// persistent races cannot spin.
    Race,
    /// The applied chain has no block at `height` although the captured tip
    /// above it stayed anchored: missing chain data, not a fork flip. Driver
    /// retries with the section-missing backoff, then halts `SectionMissing`.
    AppliedGap { height: u64 },
    /// Indexer halted with this error. Terminal — driver exits.
    Halted(IndexerError),
}

// Missing data retains the ordinary retry contract; read failures halt and
// abandon any uncommitted batch instead of becoming a genesis or race value.
macro_rules! chain_read {
    ($read:expr) => {
        match $read {
            Ok(value) => value,
            Err(error) => return IndexerPoll::Halted(error),
        }
    };
}

/// [`IndexerChainSource::full_block`], or a return that waits for the block.
macro_rules! read_block {
    ($task:expr, $id:expr, $height:expr) => {
        match $task.chain.full_block($id) {
            Err(IndexerError::BlockUnread { source }) => {
                return $task.wait_for_another_block($id, u64::from($height), &*source)
            }
            read => chain_read!(read),
        }
    };
}

/// Polling task. Holds the indexer handle (status + height mirror), an
/// `Arc` to a chain source, and a long-lived `BlockApplyScratch` reused
/// across every block apply so per-block / per-tx
/// allocations amortize over the run.
pub struct IndexerTask<C: IndexerChainSource> {
    #[cfg(test)]
    profile: CatchupProfile,
    observer: Option<Arc<dyn IndexerObserver>>,
    handle: IndexerHandle,
    chain: Arc<C>,
    scratch: BlockApplyScratch,
    /// Shutdown flag, shared with [`IndexerTask::run`]'s driver loop. Threaded
    /// into the secondary-index rebuild so a multi-hour rebuild drains promptly
    /// on shutdown instead of ignoring SIGTERM until it finishes. Defaults to a
    /// never-set flag (e.g. for `step`-only tests); `run` overwrites it with the
    /// real cancel handle before the first poll.
    cancel: Arc<AtomicBool>,
    /// Warn-once latch for the deferred-rollback hold (see the gate in
    /// [`IndexerTask::step`]): the hold re-evaluates every poll, so an
    /// unlatched warn would fire once per second for the (potentially
    /// unbounded) life of a deep-fork wedge.
    hold_logged: bool,
    /// The last block whose transactions could not be read, to name it in the
    /// log only once.
    unread: std::cell::Cell<Option<HeaderId>>,
    /// Since when the node and its index are at the tip. `None` once the
    /// database has the page cache for it.
    at_tip: Option<AtTip>,
    at_tip_cache_after: Duration,
    on_database_lost: Option<Box<dyn FnOnce() + Send>>,
    /// Commits since the last one that waited for the disk, and since when.
    not_durable: u32,
    not_durable_since: Option<Instant>,
    durable_after: Duration,
}

#[derive(Default)]
struct AtTip {
    since: Option<Instant>,
}

#[cfg(test)]
#[derive(Default)]
struct CatchupProfile {
    apply: Duration,
    commit: Duration,
}

/// Owned dedicated indexer thread. Dropping requests cancellation; use
/// [`Self::join`] to wait for the current atomic step and release worker-owned
/// database references. Drop alone cannot synchronously drain a blocking step.
pub struct IndexerWorker {
    cancel: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl IndexerWorker {
    pub(crate) fn spawn(
        cancel: Arc<AtomicBool>,
        run: impl FnOnce(Arc<AtomicBool>) + Send + 'static,
    ) -> std::io::Result<Self> {
        let worker_cancel = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("extra-indexer".into())
            .stack_size(ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES)
            .spawn(move || run(worker_cancel))?;
        Ok(Self {
            cancel,
            thread: Some(thread),
        })
    }

    /// Request cancellation and wait for the worker. This blocks, so async
    /// callers must join through `spawn_blocking`, not on a runtime worker.
    pub fn join(mut self) -> std::thread::Result<()> {
        self.cancel.store(true, Ordering::Release);
        let thread = self.thread.take().expect("owned indexer thread");
        thread.thread().unpark();
        thread.join()
    }
}

impl Drop for IndexerWorker {
    fn drop(&mut self) {
        // Also covers partial node boot failure before RunHandle is created.
        self.cancel.store(true, Ordering::Release);
    }
}

impl<C: IndexerChainSource> IndexerTask<C> {
    pub fn new(handle: IndexerHandle, chain: Arc<C>) -> Self {
        Self {
            #[cfg(test)]
            profile: CatchupProfile::default(),
            observer: None,
            handle,
            chain,
            scratch: BlockApplyScratch::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            hold_logged: false,
            unread: std::cell::Cell::new(None),
            at_tip: Some(AtTip::default()),
            at_tip_cache_after: AT_TIP_CACHE_AFTER,
            on_database_lost: None,
            not_durable: 0,
            not_durable_since: None,
            durable_after: MAX_DEFERRED_AT_TIP,
        }
    }

    /// Called if the database, closed to change its page cache, does not open
    /// again.
    pub fn on_database_lost(mut self, call: impl FnOnce() + Send + 'static) -> Self {
        self.on_database_lost = Some(Box::new(call));
        self
    }

    /// Install a post-commit observer. Capturing box data is opt-in and does
    /// not change indexer writes or chain validation.
    pub fn with_observer(mut self, observer: Arc<dyn IndexerObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Start a dedicated worker for the node's lifetime. All step/rebuild work
    /// and idle waits stay on this OS thread; no nested runtime is needed.
    /// Neither the node's async nor blocking pools are occupied
    /// by the persistent catch-up loop. Spawn failure propagates to node boot.
    pub fn spawn(
        self,
        cancel: Arc<AtomicBool>,
        poll_idle: Duration,
    ) -> std::io::Result<IndexerWorker>
    where
        C: 'static,
    {
        IndexerWorker::spawn(cancel, move |stop| self.run(stop, poll_idle))
    }

    /// One poll iteration. Synchronous — does no sleeping itself.
    ///
    /// Order: reorg check → caught-up check → forward
    /// load+verify+apply.
    pub fn step(&mut self) -> IndexerPoll {
        let poll = self.step_with_budget(1, Duration::ZERO, 0);
        self.finish_poll(poll)
    }

    /// Catch up in a bounded atomic batch. Limits are checked between blocks;
    /// one slow/large block still finishes atomically. Rollback remains per block.
    /// The driver uses this method while `step()` retains single-block semantics.
    pub fn step_batch(&mut self) -> IndexerPoll {
        let poll = self.step_with_policy(
            CATCHUP_MAX_BLOCKS,
            CATCHUP_TIME_BUDGET,
            CATCHUP_BYTE_BUDGET,
            true,
        );
        self.finish_poll(poll)
    }

    fn finish_poll(&self, poll: IndexerPoll) -> IndexerPoll {
        if let IndexerPoll::Halted(error) = &poll {
            self.handle
                .set_status(IndexerStatus::Halted(error.halt_reason()));
        }
        poll
    }

    fn step_with_budget(
        &mut self,
        max_blocks: usize,
        time_budget: Duration,
        byte_budget: u64,
    ) -> IndexerPoll {
        self.step_with_policy(max_blocks, time_budget, byte_budget, false)
    }

    fn step_with_policy(
        &mut self,
        max_blocks: usize,
        time_budget: Duration,
        byte_budget: u64,
        adaptive: bool,
    ) -> IndexerPoll {
        // `run` finishes a pending schema migration before its first poll; a
        // caller stepping the task directly must not see a missing store.
        if matches!(self.handle.status(), IndexerStatus::Migrating) {
            if let Err(error) = self.handle.finish_boot(&self.cancel) {
                return IndexerPoll::Halted(error);
            }
        }
        let store = match self.handle.store() {
            Some(s) => s,
            None => {
                return IndexerPoll::Halted(IndexerError::BootStoreMissing);
            }
        };

        let meta = match store.read_meta() {
            Ok(m) => m,
            Err(e) => return IndexerPoll::Halted(e),
        };

        let (tip, header_height) = chain_read!(self.chain.committed_tip_and_header_height());
        let observation_tip = header_height.max(tip.height);

        // Self-repair gate — MUST run before the reorg + forward-apply paths.
        // If a tolerated drift flagged the derived template/token index degraded
        // (sticky marker), run/resume the chain-free rebuild to completion now,
        // with status held at `Syncing` (the gated read API only serves at
        // `CaughtUp`, so a half-rebuilt index is never exposed). Placement is
        // load-bearing: the rebuild checkpoints by global box index, so applying
        // a new block (extending `global_box_index`) or rolling back BEFORE the
        // rebuild finishes would double-append those entries or operate on
        // half-wiped segments. The marker is sticky until the rebuild clears it,
        // so an interrupted rebuild resumes here on the next poll — always ahead
        // of any apply/rollback. No overhead on a healthy node (one bool read).
        match store.secondary_repair_pending() {
            Ok(true) => {
                self.handle.set_status(IndexerStatus::Syncing);
                if let Err(e) =
                    crate::rebuild::rebuild_secondary_indexes_until(&store, &self.cancel)
                {
                    return IndexerPoll::Halted(e);
                }
                // The rebuild returns early on shutdown WITHOUT finishing (marker
                // still pending, index half-rebuilt). Do NOT fall through to the
                // reorg / forward-apply paths — that would extend or roll back the
                // box index under a half-rebuilt secondary index. The driver loop
                // sees the cancel flag next and exits; the rebuild resumes on the
                // next start (its per-chunk checkpoint persists).
                if self.cancel.load(Ordering::Acquire) {
                    return IndexerPoll::Idle;
                }
            }
            Ok(false) => {}
            Err(e) => return IndexerPoll::Halted(e),
        }

        // Neither chain has a block at the indexed height: a new branch with
        // fewer blocks is not there yet, or the headers are read afresh.
        let mut above_both_chains = false;
        if let Some(prev_id) = meta.indexed_header_id {
            let our_h = match u32::try_from(meta.indexed_height) {
                Ok(h) => h,
                Err(_) => {
                    return IndexerPoll::Halted(IndexerError::HeightOverflowsU32 {
                        height: meta.indexed_height,
                        context: HeightOverflowContext::Indexed,
                    });
                }
            };
            let diverged = match chain_read!(self.chain.header_id_at(our_h)) {
                Some(id) => id != prev_id,
                // IBD commits State without durability, so after a hard crash
                // the applied chain can restart below blocks this index kept.
                // Absence alone is not a reorg: unwind only once the
                // best-header chain selects another block here, and otherwise
                // wait for State to re-apply ours.
                None => {
                    let selected = chain_read!(self.chain.best_header_id_at(our_h));
                    above_both_chains = selected.is_none();
                    selected.is_some_and(|id| id != prev_id)
                }
            };
            if diverged {
                // Separate source calls can observe a rollback between the
                // tip and height lookups. Only unwind when the captured State
                // tip belongs to the same applied chain we now observe.
                let state_reorged = if tip.height == 0 {
                    // There is no applied header at height zero to anchor a
                    // complete rollback. Require the legitimate pre-genesis
                    // sentinel and a second coherent atomic tip observation.
                    tip.header_id == HeaderId::ZERO
                        && chain_read!(self.chain.committed_tip()) == tip
                } else {
                    chain_read!(self.chain.header_id_at(tip.height)) == Some(tip.header_id)
                };
                if !state_reorged {
                    if !self.hold_logged {
                        tracing::warn!(
                            indexed_height = meta.indexed_height,
                            state_tip_height = tip.height,
                            "indexer rollback deferred: applied-chain reads changed and \
                             the captured chain-state tip no longer matches (reorg \
                             in progress) — holding the index \
                             instead of unwinding it",
                        );
                        self.hold_logged = true;
                    }
                    return IndexerPoll::Idle;
                }
                self.hold_logged = false;
                return self.do_rollback(&store, &meta, prev_id, observation_tip);
            }
            self.hold_logged = false;
        }

        // Separate source reads can straddle a State rollback. The captured
        // applied tip must still anchor the chain before forward catch-up;
        // its height alone cannot validate bodies from another applied branch.
        if tip.height > 0 && chain_read!(self.chain.header_id_at(tip.height)) != Some(tip.header_id)
        {
            self.handle.set_status(IndexerStatus::Syncing);
            return IndexerPoll::Race;
        }

        let next_height = meta.indexed_height + 1;
        if next_height > tip.height as u64 {
            // The index then still answers from the replaced branch.
            self.handle.set_status(if above_both_chains {
                IndexerStatus::Syncing
            } else {
                IndexerStatus::CaughtUp
            });
            return IndexerPoll::Idle;
        }

        self.handle.set_status(IndexerStatus::Syncing);

        // Polls near the applied tip publish each block promptly. Far behind,
        // amortize quick-repair's allocator writes and synchronous flushes.
        // Only one decoded block and one block's scratch are retained; redb's
        // transaction growth and optional observer backlog have the same budgets.
        // A single large block can exceed the byte or time budget.
        let near_tip =
            adaptive && u64::from(tip.height) - meta.indexed_height <= CATCHUP_TIP_MARGIN;
        let max_blocks = if near_tip { 1 } else { max_blocks };

        let next_h32 = match u32::try_from(next_height) {
            Ok(h) => h,
            Err(_) => {
                return IndexerPoll::Halted(IndexerError::HeightOverflowsU32 {
                    height: next_height,
                    context: HeightOverflowContext::Next,
                });
            }
        };

        let header_id = match chain_read!(self.chain.header_id_at(next_h32)) {
            Some(id) => id,
            // A State rollback below this height also removes the captured
            // tip. A tip that still anchors the applied chain leaves a
            // permanent gap below it, such as `CHAIN_INDEX` coverage that
            // starts at a UTXO-snapshot anchor: bound it like missing
            // sections instead of racing forever.
            None if chain_read!(self.chain.header_id_at(tip.height)) == Some(tip.header_id) => {
                return IndexerPoll::AppliedGap {
                    height: next_height,
                };
            }
            None => return IndexerPoll::Race,
        };

        let mut block = match read_block!(self, &header_id, next_h32) {
            Some(b) => b,
            None => {
                return IndexerPoll::SectionRetry {
                    header_id,
                    height: next_height,
                };
            }
        };

        if chain_read!(self.chain.header_id_at(next_h32)) != Some(header_id)
            || block.header_id != header_id
        {
            return IndexerPoll::Race;
        }
        if self.cancel.load(Ordering::Acquire) {
            return IndexerPoll::Idle;
        }

        let mut write = match store.begin_write() {
            Ok(write) => write,
            Err(error) => return IndexerPoll::Halted(error),
        };
        // A crash exposes the last durable commit, and the blocks above it are
        // indexed again. Each durable commit writes redb's whole page allocator,
        // whose size follows the file, so a single block does not get its own.
        let durable = !near_tip || self.not_durable + 1 >= TIP_BLOCKS_PER_DURABLE_COMMIT;
        let durability = if durable {
            redb::Durability::Immediate
        } else {
            redb::Durability::None
        };
        if let Err(error) = write.set_durability(durability) {
            return IndexerPoll::Halted(error.into());
        }
        let start = Instant::now();
        let mut next = meta;
        let mut bytes = 0_u64;
        let mut observations = Vec::new();
        for applied_count in 1..=max_blocks {
            // A single commit can cross the observer's catch-up boundary.
            self.scratch.capture_changes = self.observer.as_ref().is_some_and(|observer| {
                observer.observes(block.height as u32, observation_tip, None)
            });
            #[cfg(test)]
            let apply_started = Instant::now();
            let indexed = IndexerBlock {
                height: block.height,
                header_id: block.header_id,
                transactions: &block.transactions,
            };
            let applied = match apply_block_in_transaction(
                &write,
                store.rollback_window(),
                &next,
                &indexed,
                &mut self.scratch,
            ) {
                Ok(applied) => applied,
                Err(error) => {
                    drop(write); // abort all uncommitted rows
                    return self.after_failed_apply(&store, error);
                }
            };
            #[cfg(test)]
            {
                self.profile.apply += apply_started.elapsed();
            }
            next = applied.meta;
            if self.scratch.capture_changes {
                observations.push(BlockChanges {
                    header_id: block.header_id,
                    height: block.height as u32,
                    boxes: applied.changes,
                });
            }
            bytes += applied.serialized_bytes;
            if applied.secondary_repair_pending
                || applied_count == max_blocks
                || next.indexed_height >= u64::from(tip.height)
                || (adaptive && u64::from(tip.height) - next.indexed_height <= CATCHUP_TIP_MARGIN)
                || start.elapsed() >= time_budget
                || bytes >= byte_budget
                || self.cancel.load(Ordering::Acquire)
            {
                break;
            }
            let height = (next.indexed_height + 1) as u32; // bounded by the captured u32 tip
            let Some(id) = chain_read!(self.chain.header_id_at(height)) else {
                break;
            };
            // The next poll meets a block that cannot be read again.
            let loaded = match self.chain.full_block(&id) {
                Ok(Some(loaded)) => loaded,
                Ok(None) | Err(IndexerError::BlockUnread { .. }) => break,
                Err(error) => return IndexerPoll::Halted(error),
            };
            if chain_read!(self.chain.header_id_at(height)) != Some(id)
                || loaded.header_id != id
                || chain_read!(self.chain.header_id_at(next.indexed_height as u32))
                    != next.indexed_header_id
            {
                return IndexerPoll::Race; // discard the entire batch on a fork flip
            }
            if self.cancel.load(Ordering::Acquire) || start.elapsed() >= time_budget {
                break;
            }
            block = loaded;
        }
        // The captured applied tip anchors this entire batch to validated
        // State, including when State rolls back during loading.
        if chain_read!(self.chain.header_id_at(next.indexed_height as u32))
            != next.indexed_header_id
            || chain_read!(self.chain.header_id_at(tip.height)) != Some(tip.header_id)
        {
            return IndexerPoll::Race;
        }
        #[cfg(test)]
        let commit_started = Instant::now();
        if near_tip && durable {
            chain_read!(self.chain.make_durable());
        }
        if let Err(error) = write.commit() {
            return IndexerPoll::Halted(error.into());
        }
        if durable {
            self.not_durable = 0;
            self.not_durable_since = None;
        } else {
            self.not_durable += 1;
            self.not_durable_since.get_or_insert_with(Instant::now);
        }
        #[cfg(test)]
        {
            self.profile.commit += commit_started.elapsed();
        }
        self.handle.set_indexed_height(next.indexed_height);
        if let Some(observer) = &self.observer {
            for changes in observations {
                observer.on_committed(changes);
            }
        }
        IndexerPoll::Applied(next.indexed_height)
    }

    /// As the Scala node's index does, stay below a block that cannot be read
    /// and look again later: the chain may leave it for another branch.
    fn wait_for_another_block(
        &self,
        header_id: &HeaderId,
        height: u64,
        error: &(dyn std::error::Error + Send + Sync),
    ) -> IndexerPoll {
        if self.unread.replace(Some(*header_id)) != Some(*header_id) {
            tracing::warn!(
                height,
                header_id = %hex::encode(header_id.as_bytes()),
                %error,
                "cannot read the stored transactions of a block; the index waits below it until \
                 the chain has another block at this height",
            );
        }
        IndexerPoll::BlockUnread {
            header_id: *header_id,
            height,
        }
    }

    /// A box spent now can be filed under other script bytes. The block that
    /// created it has them: record them and apply again. Anything else ends the
    /// task.
    fn after_failed_apply(&self, store: &IndexerStore, error: IndexerError) -> IndexerPoll {
        let IndexerError::OwnerNotListed {
            box_id,
            inclusion_height,
            ..
        } = &error
        else {
            return IndexerPoll::Halted(error);
        };
        let created_at = u32::try_from(*inclusion_height).unwrap_or(0);
        let creating_block = match chain_read!(self.chain.header_id_at(created_at)) {
            Some(id) => read_block!(self, &id, created_at),
            None => None,
        };
        let recorded = match creating_block {
            Some(block) => record_received_scripts(store, &block.transactions, |id| id == box_id),
            None => Ok(false),
        };
        match recorded {
            Ok(true) => {
                tracing::info!(
                    box_id = %hex::encode(box_id.as_bytes()),
                    created_at,
                    "recorded the script bytes of a box indexed by an earlier version",
                );
                IndexerPoll::Race
            }
            Ok(false) => IndexerPoll::Halted(error),
            Err(failed) => IndexerPoll::Halted(failed),
        }
    }

    fn do_rollback(
        &self,
        store: &IndexerStore,
        meta: &IndexerMeta,
        prev_id: HeaderId,
        observation_tip: u32,
    ) -> IndexerPoll {
        self.handle.set_status(IndexerStatus::Syncing);

        let prev_height = meta.indexed_height;
        let capture = self.observer.as_ref().is_some_and(|observer| {
            observer.observes(prev_height as u32, observation_tip, Some(&prev_id))
        });
        let block = match self.chain.full_block(&prev_id) {
            Ok(Some(block)) => Ok(block),
            Ok(None) => Err(IndexerPoll::SectionRetry {
                header_id: prev_id,
                height: prev_height,
            }),
            Err(error) => Err(IndexerPoll::Halted(error)),
        };
        let (result, transactions) = match block {
            Ok(block) => {
                let indexed = IndexerBlock {
                    height: block.height,
                    header_id: block.header_id,
                    transactions: &block.transactions,
                };
                let result = rollback_one_block_with_changes(store, meta, &indexed, capture);
                (result, block.transactions)
            }
            // An earlier version can have followed a block whose transactions
            // this one does not read, and the sections of a block that left
            // the chain can be gone. The ids in the index are then enough.
            Err(unread) => {
                let ids = match ids_in_index(store, meta) {
                    Ok(Some(ids)) => ids,
                    Ok(None) => return unread,
                    Err(error) => return IndexerPoll::Halted(error),
                };
                tracing::warn!(
                    height = prev_height,
                    header_id = %hex::encode(prev_id.as_bytes()),
                    "cannot read the transactions of a block that left the chain; rolling it back \
                     from the index alone",
                );
                (roll_back(store, meta, &ids, None, capture), Vec::new())
            }
        };
        match result {
            Ok((next_meta, changes)) => {
                self.handle.set_indexed_height(next_meta.indexed_height);
                if let (Some(observer), Some(changes)) = (&self.observer, changes) {
                    observer.on_committed(changes);
                }
                IndexerPoll::RolledBack(prev_height)
            }
            Err(error) => {
                // The boxes of this block can be filed under other script
                // bytes: record them and roll back again.
                let listed_elsewhere = matches!(
                    error,
                    IndexerError::SegmentTopologyError { .. }
                        | IndexerError::SegmentEntryMissing { .. }
                );
                if !listed_elsewhere {
                    return IndexerPoll::Halted(error);
                }
                match record_received_scripts(store, &transactions, |_| true) {
                    Ok(true) => IndexerPoll::Race,
                    Ok(false) => IndexerPoll::Halted(error),
                    Err(failed) => IndexerPoll::Halted(failed),
                }
            }
        }
    }

    /// Headers far above the last indexed block: the node still syncs, and the
    /// index has more to do or waits for its next block.
    fn headers_far_above(&self) -> bool {
        u32::try_from(self.handle.indexed_height() + CATCHUP_TIP_MARGIN)
            .is_ok_and(|above| !matches!(self.chain.best_header_id_at(above), Ok(None)))
    }

    /// Time spent on many missed blocks is not time at the tip.
    fn restart_tip_timer_if_behind(&mut self) {
        let running = self.at_tip.as_ref().is_some_and(|tip| tip.since.is_some());
        if running && self.headers_far_above() {
            self.at_tip = Some(AtTip::default());
        }
    }

    /// Once per run: after a sync the database needs less page cache. Call
    /// when there is nothing to index.
    fn shrink_cache_at_tip(&mut self, after: Duration) -> Result<(), IndexerError> {
        // An empty chain has nothing to index either.
        let syncing = !matches!(self.handle.status(), IndexerStatus::CaughtUp)
            || self.handle.indexed_height() == 0
            || self.headers_far_above();
        let Some(at_tip) = &mut self.at_tip else {
            return Ok(());
        };
        if syncing {
            at_tip.since = None;
        } else if at_tip.since.get_or_insert_with(Instant::now).elapsed() >= after {
            // With a query in progress, wait for as long again.
            at_tip.since = None;
            self.make_durable();
            if self.handle.use_at_tip_cache()? {
                self.at_tip = None;
            }
        }
        Ok(())
    }

    /// Long-running driver loop. Exits cleanly when `cancel` flips to
    /// `true`, halts on terminal errors (sets `IndexerStatus::Halted`
    /// and returns).
    ///
    /// This method blocks the calling thread. Use [`Self::spawn`] in production;
    /// never call it directly on a shared async runtime worker.
    ///
    /// Sleeping policy:
    /// - `Idle`: sleep `poll_idle`, with a 50 ms minimum.
    /// - `Applied` / `RolledBack`: tight loop (no sleep — backfill
    ///   throughput is bound by I/O, not wall clock).
    /// - `Race`: a cancellation-aware 50 ms delay.
    /// - `SectionRetry` / `AppliedGap`: 1 s backoff per attempt; halt
    ///   `SectionMissing` after [`MAX_SECTION_RETRIES`].
    /// - `BlockUnread`: the same pause, without a limit.
    /// - `Halted`: set status, exit.
    pub fn run(mut self, cancel: Arc<AtomicBool>, poll_idle: Duration) {
        self.drive(cancel, poll_idle);
        self.make_durable();
    }

    /// Put the commits since the last durable one on disk. Without it the next
    /// start indexes their blocks again.
    fn make_durable(&mut self) {
        let Some(store) = self.handle.store().filter(|_| self.not_durable > 0) else {
            return;
        };
        let result = self
            .chain
            .make_durable()
            .and_then(|()| Ok(store.begin_write()?.commit()?));
        match result {
            Ok(()) => {
                self.not_durable = 0;
                self.not_durable_since = None;
            }
            Err(error) => tracing::warn!(%error, "the last indexed blocks are not on disk yet"),
        }
    }

    /// Blocks can be rare. The last ones do not wait for the next without a
    /// limit.
    fn make_durable_if_overdue(&mut self) {
        let since = self.not_durable_since;
        if since.is_some_and(|since| since.elapsed() >= self.durable_after) {
            // After a failure, wait for as long again.
            self.not_durable_since = Some(Instant::now());
            self.make_durable();
        }
    }

    fn drive(&mut self, cancel: Arc<AtomicBool>, poll_idle: Duration) {
        // Share the driver's cancel flag with `step` so an in-progress
        // secondary-index rebuild can drain promptly on shutdown.
        self.cancel = cancel.clone();
        if let Err(error) = self.handle.finish_boot(&cancel) {
            if !cancel.load(Ordering::Acquire) {
                if error.is_storage_error() {
                    crate::handle::report_indexer_storage_failure(
                        None,
                        "indexer_finish_boot",
                        None,
                        &error,
                    );
                }
                tracing::error!(%error, "indexer background boot failed");
                self.handle
                    .set_status(IndexerStatus::Halted(error.halt_reason()));
            }
            return;
        }
        let poll_idle = poll_idle.max(MIN_POLL_DELAY);
        let mut section_retry_count: u32 = 0;
        loop {
            if cancel.load(Ordering::Acquire) {
                return;
            }
            self.restart_tip_timer_if_behind();
            self.make_durable_if_overdue();
            match self.step_batch() {
                IndexerPoll::Idle => {
                    section_retry_count = 0;
                    let path = self
                        .at_tip
                        .as_ref()
                        .and_then(|_| Some(self.handle.store()?.path().to_path_buf()));
                    if let Err(error) = self.shrink_cache_at_tip(self.at_tip_cache_after) {
                        tracing::error!(%error, "the index database did not open again");
                        if error.is_storage_error() {
                            crate::handle::report_indexer_storage_failure(
                                path.as_deref(),
                                "indexer_reopen",
                                Some(self.handle.indexed_height()),
                                &error,
                            );
                        }
                        self.handle
                            .set_status(IndexerStatus::Halted(error.halt_reason()));
                        if let Some(call) = self.on_database_lost.take() {
                            call();
                        }
                        return;
                    }
                    if !sleep_or_cancel(poll_idle, &cancel) {
                        return;
                    }
                }
                IndexerPoll::Applied(_) | IndexerPoll::RolledBack(_) => {
                    section_retry_count = 0;
                }
                IndexerPoll::Race => {
                    section_retry_count = 0;
                    if !sleep_or_cancel(MIN_POLL_DELAY, &cancel) {
                        return;
                    }
                }
                IndexerPoll::SectionRetry { header_id, height } => {
                    section_retry_count += 1;
                    if section_retry_count >= MAX_SECTION_RETRIES {
                        tracing::error!(
                            header_id = ?header_id,
                            height,
                            attempts = MAX_SECTION_RETRIES,
                            "indexer halted: section bytes still missing",
                        );
                        self.handle
                            .set_status(IndexerStatus::Halted(IndexerHaltReason::SectionMissing));
                        return;
                    }
                    if !sleep_or_cancel(SECTION_RETRY_DELAY, &cancel) {
                        return;
                    }
                }
                IndexerPoll::BlockUnread { .. } => {
                    section_retry_count = 0;
                    if !sleep_or_cancel(UNREAD_BLOCK_DELAY, &cancel) {
                        return;
                    }
                }
                // Same budget as missing sections: absent chain data below an
                // anchored tip must end in a diagnosed halt, not spin.
                IndexerPoll::AppliedGap { height } => {
                    section_retry_count += 1;
                    if section_retry_count >= MAX_SECTION_RETRIES {
                        tracing::error!(
                            height,
                            attempts = MAX_SECTION_RETRIES,
                            "indexer halted: applied chain has no block at this height \
                             below its committed tip",
                        );
                        self.handle
                            .set_status(IndexerStatus::Halted(IndexerHaltReason::SectionMissing));
                        return;
                    }
                    if !sleep_or_cancel(SECTION_RETRY_DELAY, &cancel) {
                        return;
                    }
                }
                IndexerPoll::Halted(e) => {
                    let reason = e.halt_reason();
                    tracing::error!(error = %e, reason = ?reason, "indexer halted in-loop");
                    if e.is_storage_error() {
                        crate::handle::report_indexer_storage_failure(
                            self.handle.store().as_deref().map(IndexerStore::path),
                            "indexer_task",
                            Some(self.handle.indexed_height()),
                            &e,
                        );
                    }
                    self.handle.set_status(IndexerStatus::Halted(reason));
                    return;
                }
            }
        }
    }
}

/// Bounded retry: 5 attempts × 1 s backoff before halting on
/// SectionMissing.
pub const MAX_SECTION_RETRIES: u32 = 5;
const SECTION_RETRY_DELAY: Duration = Duration::from_secs(1);
/// Each look at such a block reads its transactions again.
const UNREAD_BLOCK_DELAY: Duration = Duration::from_secs(5);
const MIN_POLL_DELAY: Duration = Duration::from_millis(50);
const CATCHUP_MAX_BLOCKS: usize = 256;
/// 22,000 mainnet blocks from height 1,927,190: 2 s indexed 6% faster than 1 s
/// and wrote 3% less with the same memory. 4 s took 60 MB more.
const CATCHUP_TIME_BUDGET: Duration = Duration::from_secs(2);
const CATCHUP_BYTE_BUDGET: u64 = 32 * 1024 * 1024;
const CATCHUP_TIP_MARGIN: u64 = 32;
/// Time at the tip before the database gets a smaller page cache.
const AT_TIP_CACHE_AFTER: Duration = Duration::from_secs(600);

#[cfg(test)]
#[path = "task_batch_tests.rs"]
mod batch_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "task_mainnet_bench.rs"]
mod task_mainnet_bench;

/// Returns `true` if the sleep elapsed; `false` if the cancel flag
/// flipped during sleep. Used by the driver loop to exit promptly on
/// shutdown.
fn sleep_or_cancel(d: Duration, cancel: &AtomicBool) -> bool {
    let started = std::time::Instant::now();
    loop {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        let remaining = d.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return true;
        }
        // Honor cancellation even with a long configured idle interval.
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}
