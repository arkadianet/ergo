//! Background persist pipeline.
//!
//! Moves redb write transactions off the block-processing hot path.
//! A dedicated thread owns the write handle; the main thread sends
//! pre-serialized `PersistJob`s over a bounded channel and continues
//! validating the next block immediately.
//!
//! Crash safety: redb guarantees per-transaction atomicity. In-memory
//! state leads persisted state by up to `queue_depth` blocks. On restart,
//! the persisted tip is read from CHAIN_STATE_META and replay continues
//! from the block store.
//!
//! Backpressure: bounded channel. When full, the main thread blocks on
//! send. This bounds memory from in-flight dirty sets.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender};
use redb::{Database, ReadableTable};
use tracing::{debug, warn};

use crate::store::{
    StateError, CHAIN_INDEX, CHAIN_STATE_META, HEADER_CHAIN_INDEX, HEADER_META, STATE_META,
    UNDO_LOG,
};
use crate::tree_files::{BlockState, Changes, TreeFiles};

/// Shared commit progress + error state used as a real barrier between the
/// persist worker and any caller of `flush()`.
///
/// **Why count-based, not height-based.** Heights are not monotonic across
/// rollback / reorg: branch A may apply to height 100, then `rollback_to(95)`
/// drops the in-memory tip, then branch B queues new jobs at heights
/// 96..=H. A height-based watermark from branch A would falsely satisfy any
/// branch-B target ≤ A's high-water — letting `flush_persist_pipeline()`
/// return before B's jobs commit and breaking the rollback/reorg
/// precondition that durable tip == in-memory tip. We track the *count* of
/// jobs queued (`sent_count` on the pipeline) vs. the count that have
/// committed (`committed_count` here). Counts are strictly monotonic across
/// any sequence of branches.
///
/// Why this exists at all: the per-job `PersistResult` channel is bounded
/// to `queue_depth + 1` (see `PersistPipeline::new`), but the worker
/// batches up to `MAX_BATCH_BLOCKS` jobs into one redb commit and emits
/// one result event per job via `try_send`. When the batch exceeds the
/// channel capacity (or the producer hasn't drained between submissions)
/// those completion events are silently dropped. A flush implementation
/// that only watches `result_rx` therefore can't tell "all jobs committed"
/// from "events were dropped". The `CommitWatch` records commit progress
/// on the worker side regardless of the channel's success — its state is
/// the durable source of truth for "have N jobs committed".
///
/// Scope: this barrier proves *redb-committed N jobs*. It does NOT prove
/// *OS-fsync* — durability beyond redb's commit is governed by the
/// per-job `Durability::Immediate`/`None` setting and the separate `force_durable_flush`
/// path in `StateStore`.
struct CommitWatch {
    state: Mutex<CommitState>,
    cond: Condvar,
    /// Runs when a commit is done and its jobs are not counted yet.
    #[cfg(test)]
    before_count: Mutex<Option<Box<dyn Fn() + Send>>>,
}

#[derive(Default)]
struct CommitState {
    /// Mirror of `committed_count` that the AVL arena can read without
    /// taking a lock. The arena pins clean nodes to the sequence number
    /// of the job carrying their bytes and releases the pin once this
    /// reaches it, so publishing it is what makes those nodes evictable
    /// again. `None` when no arena is attached (tests constructing a
    /// bare pipeline).
    durable_seq: Option<Arc<AtomicU64>>,
    /// Number of jobs the worker has successfully committed to redb so
    /// far. Strictly monotonic on success — independent of block height,
    /// so it remains correct across rollback / reorg branch swaps.
    committed_count: u64,
    /// The highest count that a caller has waited for.
    wanted_count: u64,
    /// `committed_count` after the commit in progress. Readers can see its
    /// blocks shortly before they are counted.
    begun_count: u64,
    synchronously_durable_count: u64,
    /// First persist error since pipeline start, if any. Sticky:
    /// subsequent `wait_for` calls keep returning it until the pipeline
    /// is reconstructed. The carried `height` is informational.
    error: Option<(u32, String)>,
    /// Set when the worker thread is exiting (channel closed / shutdown).
    closed: bool,
    listener: Option<CommitListener>,
    /// A commit that readers may already see is about to be made durable.
    flushing: bool,
}

impl CommitWatch {
    fn new(durable_seq: Option<Arc<AtomicU64>>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CommitState {
                durable_seq,
                ..CommitState::default()
            }),
            cond: Condvar::new(),
            #[cfg(test)]
            before_count: Mutex::default(),
        })
    }

    /// Take the `state` mutex, recovering from any prior `PoisonError`
    /// by extracting the inner guard. The fields we mutate
    /// (`committed_count`, `error`, `closed`) are all monotone
    /// or sticky-first-wins, so a thread that died holding the lock
    /// did not leave them in a half-updated state we need to drop —
    /// continuing with the same state is the right action. Avoids
    /// turning a hypothetical poisoning into a hard panic on the
    /// reorg/rollback `flush()` barrier.
    fn take_lock(&self) -> std::sync::MutexGuard<'_, CommitState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record_committed_jobs(&self, n: u64, synchronously_durable: bool) {
        #[cfg(test)]
        if let Some(call) = &*self.before_count.lock().unwrap() {
            call();
        }
        let mut s = self.take_lock();
        s.committed_count = s.committed_count.saturating_add(n);
        if synchronously_durable {
            s.synchronously_durable_count = s.committed_count;
        }
        // Publish under the same lock that advances the count, so the
        // watermark can never run ahead of a commit that has been
        // recorded. Release ordering pairs with the arena's acquire load:
        // a reader that sees this value also sees the redb commit that
        // produced it.
        if let Some(seq) = &s.durable_seq {
            seq.store(s.committed_count, Ordering::Release);
        }
        self.cond.notify_all();
        let listener = s.listener.clone();
        drop(s);
        if let Some(listener) = listener {
            listener();
        }
    }

    fn rebind_arena_progress(&self, durable_seq: Option<Arc<AtomicU64>>) {
        let mut state = self.take_lock();
        if let Some(seq) = &durable_seq {
            seq.store(state.committed_count, Ordering::Release);
        }
        state.durable_seq = durable_seq;
    }

    /// A commit of `n` jobs begins.
    fn record_begun(&self, n: u64) {
        let mut state = self.take_lock();
        state.begun_count = state.committed_count + n;
    }

    /// Whether a caller waits for jobs that are not committed.
    fn is_wanted(&self) -> bool {
        let state = self.take_lock();
        state.wanted_count > state.committed_count
    }

    /// The number of jobs a durable commit would surely cover, if readers can
    /// have seen one that is not durable.
    fn jobs_to_flush(&self) -> Option<u64> {
        let state = self.take_lock();
        let visible = state.begun_count.max(state.committed_count);
        (visible > state.synchronously_durable_count).then_some(state.committed_count)
    }

    /// The next commit will be made durable right after it.
    fn record_flushing(&self) {
        self.take_lock().flushing = true;
    }

    /// Jobs readers can see that a crash would still lose.
    fn jobs_not_durable(&self) -> u64 {
        let state = self.take_lock();
        state.committed_count - state.synchronously_durable_count
    }

    /// The first `count` jobs are on disk.
    fn record_durable_jobs(&self, count: u64) {
        let mut state = self.take_lock();
        state.synchronously_durable_count = state.synchronously_durable_count.max(count);
    }

    /// Every job committed so far is on disk.
    fn record_durable(&self) {
        let mut state = self.take_lock();
        state.synchronously_durable_count = state.committed_count;
        state.flushing = false;
        self.cond.notify_all();
    }

    fn wait_flushed(&self) -> Result<(), StateError> {
        let mut state = self.take_lock();
        while state.flushing {
            if let Some((height, error)) = &state.error {
                return Err(StateError::PersistFailed {
                    height: *height,
                    error: error.clone(),
                });
            }
            if state.closed {
                return Err(StateError::InternalInvariant {
                    what: "persist worker ended before a durable commit",
                });
            }
            state = self.cond.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        Ok(())
    }

    fn record_error(&self, height: u32, error: String) {
        let mut s = self.take_lock();
        if s.error.is_none() {
            s.error = Some((height, error));
        }
        self.cond.notify_all();
    }

    fn record_closed(&self) {
        let mut s = self.take_lock();
        s.closed = true;
        self.cond.notify_all();
    }

    fn error(&self) -> Option<(u32, String)> {
        self.take_lock().error.clone()
    }

    /// Block until `committed_count >= target_count` or an error is
    /// recorded. Returns `Ok(())` when the target is reached;
    /// `Err((h, e))` for the first error since pipeline start, OR for an
    /// unexpected worker shutdown before the target was reached.
    ///
    /// **No false-success on close.** Callers (`flush_persist_pipeline`)
    /// rely on `Ok(())` meaning "every queued job has committed" so it
    /// is safe to mutate the database — `rollback_to` assumes the
    /// persisted tip equals the in-memory tip. If the worker thread
    /// panics or the channel is closed
    /// before all queued jobs land, we MUST surface that as an error
    /// so the barrier never lies.
    fn wait_for(&self, target_count: u64) -> Result<(), (u32, String)> {
        let mut s = self.take_lock();
        s.wanted_count = s.wanted_count.max(target_count);
        loop {
            if let Some((h, e)) = &s.error {
                return Err((*h, e.clone()));
            }
            if s.committed_count >= target_count {
                return Ok(());
            }
            if s.closed {
                // Worker exited before completing every queued job and
                // recorded no error. Treat this as a fatal barrier
                // failure: the persist thread died (panic), or was
                // shut down concurrently with a flush request. Either
                // way, pretending the queued jobs committed would
                // corrupt the rollback/reorg invariant.
                return Err((
                    0,
                    format!(
                        "persist worker exited with {} of {target_count} \
                         queued jobs committed",
                        s.committed_count
                    ),
                ));
            }
            // Same poison-recovery contract as `take_lock`.
            s = self.cond.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Pipeline sequence progress. Counts distinguish admission, transaction
/// commit and synchronous durability; they are not chain heights and remain
/// monotonic across reorgs. A flush barrier proves `committed_jobs` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistProgress {
    pub enqueued_jobs: u64,
    pub committed_jobs: u64,
    pub synchronously_durable_jobs: u64,
}

/// RAII guard the worker holds so the watch is marked closed even on
/// panic. Clones the underlying `Arc<CommitWatch>` for the worker thread
/// and signals close on drop.
struct WorkerWatchGuard(Arc<CommitWatch>);

impl Drop for WorkerWatchGuard {
    fn drop(&mut self) {
        self.0.record_closed();
    }
}

/// A single block's worth of pre-serialized persist data.
///
/// Built on the main thread, consumed by the persist thread.
/// AVL payloads are serialized before send. The worker merges chain metadata
/// with the latest transaction-visible header selection before writing it.
pub(crate) struct PersistJob {
    pub emission: crate::store::emission::EmissionTransition,
    /// Height of the block being persisted.
    pub height: u32,
    /// Identifier of the block's header.
    pub header_id: [u8; 32],
    /// AVL nodes to write: (node_id, serialized_bytes).
    pub avl_writes: Vec<(u64, Vec<u8>)>,
    /// AVL node IDs to delete.
    pub avl_deletes: Vec<u64>,
    /// Undo log composite key (4-byte height BE + 32-byte header_id).
    pub undo_key: Vec<u8>,
    /// Serialized UndoEntry.
    pub undo_bytes: Vec<u8>,
    /// State root after the block.
    pub state_root: [u8; 33],
    /// Serialized StateMeta (for "root" key).
    pub state_meta_bytes: Vec<u8>,
    /// Serialized AllocMeta (for "allocator" key).
    pub alloc_meta_bytes: Vec<u8>,
    /// Serialized ChainStateMeta (for "chain_state" key).
    pub chain_state_bytes: Vec<u8>,
    /// True iff this block extended best_header_height. Triggers
    /// HEADER_CHAIN_INDEX rewrite on the persist thread.
    pub best_header_bumped: bool,
    /// Pre-bump best_header_height, needed by rewrite_best_chain_into_index.
    pub old_best_header_height: u32,
    /// Pre-apply `chain_state.best_full_block_height`, captured by
    /// `persist_apply` BEFORE the staged update. Used by the
    /// pipeline-seam eviction to compute the Scala-parity prune
    /// range `[new_min - diff, new_min)` where
    /// `diff = last.height - first.old_best_full_block_height`.
    /// Carrying this in the job (rather than re-reading current
    /// state in `execute_batch`) handles the archive→pruned
    /// transition: an archive prefix at heights [1, old_tip] must
    /// stay intact when pruning starts; only the heights between
    /// `new_min - diff` and `new_min` are evicted.
    pub old_best_full_block_height: u32,
    /// Whether this batch requires `Durability::Immediate` rather than
    /// `Durability::None`.
    /// Set per `ibd_blocks_since_flush >= ibd_flush_interval` so durable
    /// commits happen periodically during IBD. At the tip only for blocks
    /// that must not wait; the writer counts the others.
    pub durable: bool,
    /// Prune undo entries below this height (None = no pruning).
    pub prune_below: Option<u32>,
    /// Parent header_id at the moment this job was queued — i.e. the
    /// previous best_header_id (or [0u8; 32] for the first block on a
    /// fresh chain). Used only by the test-helpers HEADER_META synthesis
    /// in `execute_batch` so the chain-walk inside
    /// `rewrite_best_chain_into_index` terminates correctly when the
    /// unchecked-test harness runs without populating HEADER_META.
    /// Production never touches this — header_proc has already written
    /// HEADER_META before apply_block is called.
    #[cfg_attr(not(feature = "test-helpers"), allow(dead_code))]
    pub parent_header_id: [u8; 32],
    /// Voted protocol parameters parsed from this block's extension.
    /// `Some` iff `height % 1024 == 0 && height > 0` (i.e. this block
    /// is an epoch start). Computed in the sync layer (block_proc)
    /// before the job is queued.
    pub voted_params_row: Option<ergo_validation::ActiveProtocolParameters>,
    /// Id and bytes of the block's AD proof section, if the store keeps it.
    pub ad_proofs_section: Option<crate::store::AdProofsRow>,
    /// Exact wire bytes, pinned until the worker finishes publication.
    pub downloads: crate::block_files::Downloads,
}

impl PersistJob {
    /// Tree nodes the job writes or deletes.
    fn node_count(&self) -> usize {
        self.avl_writes.len() + self.avl_deletes.len()
    }
}

#[derive(Clone, Copy)]
struct CommittedHeights {
    full_block: u32,
    header: u32,
}

impl CommittedHeights {
    fn before(job: &PersistJob) -> Self {
        Self {
            full_block: job.old_best_full_block_height,
            header: job.old_best_header_height,
        }
    }

    fn after(job: &PersistJob) -> Self {
        Self {
            full_block: job.height,
            header: if job.best_header_bumped {
                job.height
            } else {
                job.old_best_header_height
            },
        }
    }
}

/// One block-section payload to persist alongside the AVL / chain
/// metadata in the same redb commit.
#[derive(Clone)]
pub struct PersistedBlockSection {
    /// 32-byte modifier id of the section.
    pub modifier_id: [u8; 32],
    /// Section type byte (e.g. `100` header, `102` block transactions).
    pub section_type: u8,
    /// Serialized section bytes.
    pub bytes: Vec<u8>,
}

/// Result sent back from the persist thread after each job.
pub enum PersistResult {
    /// Job committed successfully.
    Ok {
        /// Height of the persisted block.
        height: u32,
        /// Number of AVL nodes written in this commit (only non-zero
        /// for the last job in a batch — earlier jobs report `0`).
        avl_writes: u32,
        /// Wall-clock time of the redb commit in milliseconds.
        commit_ms: f64,
    },
    /// Job (or its containing batch) failed.
    Err {
        /// Height of the failing block.
        height: u32,
        /// Error message.
        error: String,
    },
}

/// When a commit that is not durable by itself, and that no block will soon
/// make durable, started to wait for a durable one. Later commits of the same
/// database make it durable, so one mark stands for any number of commits.
#[derive(Debug, Default)]
pub(crate) struct DeferredCommits {
    since: Mutex<Option<Instant>>,
    /// At the tip, the number of blocks one durable commit is for. Zero while
    /// the node syncs, and when every block gets its own.
    tip_blocks: AtomicU32,
}

/// Near the tip, one commit in this many waits for the disk. Each of those
/// writes redb's whole page allocator, whose size follows the file. A crash
/// costs at most as many blocks, which are downloaded and applied again.
pub const TIP_BLOCKS_PER_DURABLE_COMMIT: u32 = 8;

/// Longest time a deferred commit waits. A crash loses at most this much of
/// the headers, which are then downloaded again.
const MAX_DEFERRED: Duration = Duration::from_secs(10);

/// The same at the tip, where the next blocks make the headers durable. Longer
/// than [`TIP_BLOCKS_PER_DURABLE_COMMIT`] blocks usually take.
pub const MAX_DEFERRED_AT_TIP: Duration = Duration::from_secs(30 * 60);

impl DeferredCommits {
    /// Call with the write transaction open, so that a durable commit on
    /// another thread either comes later or cannot have cleared the mark.
    pub(crate) fn mark(&self) {
        let mut since = self.since.lock().unwrap_or_else(|e| e.into_inner());
        since.get_or_insert_with(Instant::now);
    }

    #[cfg(test)]
    pub(crate) fn elapse_for_test(&self, duration: Duration) {
        let mut since = self.since.lock().unwrap();
        *since.as_mut().expect("no deferred commit") -= duration;
    }

    pub(crate) fn overdue(&self) -> bool {
        let since = self.since.lock().unwrap_or_else(|e| e.into_inner());
        let limit = match self.tip_blocks() {
            0 => MAX_DEFERRED,
            _ => MAX_DEFERRED_AT_TIP,
        };
        since.is_some_and(|since| since.elapsed() >= limit)
    }

    /// Digest mode has a single foreground writer and can clear this
    /// age after its own durable commit.
    pub(crate) fn reset_age(&self) {
        *self.since.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Change only while no job waits for the background writer.
    pub(crate) fn set_tip_blocks(&self, blocks: u32) {
        self.tip_blocks.store(blocks, Ordering::Release);
    }

    pub(crate) fn tip_blocks(&self) -> u32 {
        self.tip_blocks.load(Ordering::Acquire)
    }

    /// Commit durably, and with it all that was committed before.
    pub(crate) fn make_durable(&self, db: &Database) -> Result<(), redb::Error> {
        let write_txn = crate::begin_write_qr(db)?;
        // Earlier commits are finished once this transaction holds the lock.
        *self.since.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let files = crate::redb_util::tree_files_of(db);
        let record = files.as_ref().map(|files| files.committed());
        write_txn.commit()?;
        if let Some((files, record)) = files.zip(record) {
            files.durable_up_to(record);
        }
        Ok(())
    }
}

/// How the background writer works, besides its queue.
#[derive(Debug, Clone)]
pub(crate) struct WorkerOptions {
    pub voting_length: u32,
    pub blocks_to_keep: i32,
    pub redb_cache_bytes: usize,
    pub deferred: Arc<DeferredCommits>,
    pub files: Arc<TreeFiles>,
}

/// Lets a store in another file follow the chain without getting ahead of what
/// a crash leaves of it. A block at the tip can be read shortly before it is
/// on disk; a store that kept it durably in that moment could be left with a
/// block nobody can supply again.
#[derive(Clone)]
pub struct FlushGate {
    watch: Arc<CommitWatch>,
    db: Arc<Database>,
    deferred: Arc<DeferredCommits>,
}

impl FlushGate {
    /// Wait for a durable commit that is about to follow the blocks a reader
    /// has just seen. Blocks that a later one makes durable are not waited for.
    pub fn wait(&self) -> Result<(), StateError> {
        self.watch.wait_flushed()
    }

    /// Put the blocks a reader has seen on disk. Call before another file keeps
    /// something of them durably. While the node syncs this does nothing.
    pub fn make_durable(&self) -> Result<(), StateError> {
        self.watch.wait_flushed()?;
        if self.deferred.tip_blocks() == 0 {
            return Ok(());
        }
        if let Some(jobs) = self.watch.jobs_to_flush() {
            // Waits for a commit in progress, whose blocks may be visible.
            self.deferred.make_durable(&self.db)?;
            self.watch.record_durable_jobs(jobs);
        }
        Ok(())
    }
}

/// Called after each commit that readers can see.
pub type CommitListener = Arc<dyn Fn() + Send + Sync>;

/// Handle to the background persist thread.
///
/// The main thread sends `PersistJob`s and optionally checks for results.
pub struct PersistPipeline {
    tx: Option<Sender<PersistJob>>,
    result_rx: Receiver<PersistResult>,
    thread: Option<thread::JoinHandle<()>>,
    /// Shared with the worker. Authoritative source of "have N jobs
    /// committed" — independent of the bounded `result_rx`, so silent
    /// channel drops cannot break the flush barrier.
    commit_watch: Arc<CommitWatch>,
    /// Total number of jobs ever passed to `send()`. Used by `flush()`
    /// as the count the worker must reach before we return. Counting
    /// (not heights) is what keeps the barrier correct across rollback
    /// and reorg branch swaps where heights re-decrease.
    sent_count: AtomicU64,
}

/// Maximum number of `PersistJob`s coalesced into a single redb write
/// transaction. Larger values amortize btree-rebalance and commit
/// overhead across more blocks at the cost of bounded crash-recovery
/// loss (any uncommitted batch is replayed from chain state on restart —
/// same semantics as today's `ibd_flush_interval`).
///
/// Profiling at h=505k showed the persist thread dominates CPU time
/// because every block triggers a full btree-mutate / page-write /
/// commit cycle. Batching shifts that cycle from per-block to per-batch.
///
/// Crash-recovery invariant: a batch commit either lands all N blocks
/// atomically or none of them. On restart, sync resumes from the last
/// committed CHAIN_STATE_META height — re-downloads + re-applies any
/// blocks that were in flight during the crash. Identical recovery
/// path to the existing `ibd_flush_interval` durability strategy.
pub(crate) const MAX_BATCH_BLOCKS: usize = 50;

/// Database cache a batch needs per tree node it changes, for the undo data.
/// The pages a transaction writes stay in the cache until its commit. When they
/// are more than a small part of it, the cache writes them to the disk for
/// nothing.
const CACHE_BYTES_PER_BATCH_NODE: usize = 2 << 10;

/// See [`PersistPipeline::wait_for_more`].
const BLOCKS_WORTH_WAITING_FOR: usize = 16;
const MAX_WAIT_FOR_BLOCKS: Duration = Duration::from_millis(500);

/// Removes the table that held the state tree before 0.20, a few rows at a
/// time, while a node at the tip has nothing else to write. A sync would share
/// the disk with it.
struct OldTree<'a> {
    db: &'a Database,
    left: bool,
}

impl OldTree<'_> {
    /// The 6.3 million rows of mainnet take about half an hour.
    const ROWS: usize = 4_000;
    const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 1_000 });

    fn is_due(&self, deferred: &DeferredCommits) -> bool {
        self.left && deferred.tip_blocks() > 0
    }

    fn remove_some(&mut self, deferred: &DeferredCommits) {
        let removed = || -> Result<bool, StateError> {
            use redb::ReadableDatabase;

            // Most starts have no old table. Even an empty write would
            // sync the files and could set a new mark just after the
            // flush gate cleared it. Only this worker removes the table.
            match self.db.begin_read()?.open_table(crate::store::AVL_NODES) {
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(true),
                Err(error) => return Err(error.into()),
                Ok(_) => {}
            }
            let mut txn = crate::begin_write_qr(self.db)?;
            txn.set_durability(redb::Durability::None)?;
            let done = crate::tree_files::remove_old_rows(&txn, Self::ROWS)?;
            // Mark under the writer lock, before a later durable commit
            // can cover this removal and clear its mark.
            deferred.mark();
            txn.commit()?;
            Ok(done)
        };
        match removed() {
            Ok(done) => self.left = !done,
            Err(error) => {
                // The next start tries again.
                self.left = false;
                warn!(%error, "cannot remove the old table of the state tree");
            }
        }
        if !self.left {
            debug!("the old table of the state tree is gone");
        }
    }
}

#[derive(Clone, Copy)]
struct PersistFailureContext<'a> {
    db_path: &'a Path,
    committed_full_block_height: Option<u32>,
    committed_header_height: Option<u32>,
    attempted_height: Option<u32>,
}

impl<'a> PersistFailureContext<'a> {
    fn storage_context(
        self,
        operation: &'static str,
    ) -> crate::storage_observability::StorageFailureContext<'a> {
        crate::storage_observability::StorageFailureContext {
            subsystem: "state",
            component: "persist_worker",
            database_path: Some(self.db_path),
            operation,
            best_full_block_height: self.committed_full_block_height,
            best_header_height: self.committed_header_height,
            attempted_height: self.attempted_height,
        }
    }
}

#[derive(Debug)]
struct PersistBatchError {
    operation: &'static str,
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
    observed: bool,
}

impl PersistBatchError {
    fn unobserved(operation: &'static str, message: String) -> Self {
        Self {
            operation,
            message,
            source: None,
            observed: false,
        }
    }

    fn unobserved_with_source<E>(operation: &'static str, message: String, source: E) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        Self {
            operation,
            message,
            source: Some(Box::new(source)),
            observed: false,
        }
    }

    fn report_if_needed(&self, context: PersistFailureContext<'_>) {
        if self.observed {
            return;
        }
        crate::storage_observability::report_storage_failure(
            &context.storage_context(self.operation),
            self,
        );
    }
}

impl std::fmt::Display for PersistBatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for PersistBatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn Error + 'static))
    }
}

fn observe_persist_error<E>(
    context: PersistFailureContext<'_>,
    operation: &'static str,
    error: E,
) -> PersistBatchError
where
    E: Error + Send + Sync + 'static,
{
    let message = error.to_string();
    crate::storage_observability::report_storage_failure(
        &context.storage_context(operation),
        &error,
    );
    PersistBatchError {
        operation,
        message,
        source: Some(Box::new(error)),
        observed: true,
    }
}

trait ObservePersistError<T> {
    fn observe_persist_error(
        self,
        context: PersistFailureContext<'_>,
        operation: &'static str,
    ) -> Result<T, PersistBatchError>;
}

impl<T, E> ObservePersistError<T> for Result<T, E>
where
    E: Error + Send + Sync + 'static,
{
    fn observe_persist_error(
        self,
        context: PersistFailureContext<'_>,
        operation: &'static str,
    ) -> Result<T, PersistBatchError> {
        self.map_err(|error| observe_persist_error(context, operation, error))
    }
}

impl PersistPipeline {
    /// Attach a replacement arena to the existing job sequence. Publishing the
    /// current count and changing its mirror under the commit lock prevents a
    /// concurrent commit from updating only the arena being retired.
    pub(crate) fn rebind_arena_progress(&self, durable_seq: Option<Arc<AtomicU64>>) {
        self.commit_watch.rebind_arena_progress(durable_seq);
    }

    pub fn progress(&self) -> PersistProgress {
        let state = self.commit_watch.take_lock();
        PersistProgress {
            enqueued_jobs: self.sent_count.load(Ordering::Acquire),
            committed_jobs: state.committed_count,
            synchronously_durable_jobs: state.synchronously_durable_count,
        }
    }

    pub(crate) fn record_durable_barrier(&self) {
        let mut state = self.commit_watch.take_lock();
        // Not the end of `flushing`: the worker can be about to commit again.
        state.synchronously_durable_count = state.committed_count;
    }

    pub(crate) fn flush_gate(
        &self,
        db: Arc<Database>,
        deferred: Arc<DeferredCommits>,
    ) -> FlushGate {
        FlushGate {
            watch: Arc::clone(&self.commit_watch),
            db,
            deferred,
        }
    }

    /// Whether a crash would lose committed jobs.
    pub(crate) fn waits_for_durable(&self) -> bool {
        self.commit_watch.jobs_not_durable() > 0
    }

    /// Replace the function that is called after each commit.
    pub(crate) fn set_commit_listener(&self, listener: CommitListener) {
        self.commit_watch.take_lock().listener = Some(listener);
    }

    /// Wait for the durable commit that follows a durable job.
    #[cfg(test)]
    pub(crate) fn wait_until_durable(&self, jobs: u64) {
        let started = Instant::now();
        while self.progress().synchronously_durable_jobs < jobs {
            assert!(started.elapsed() < Duration::from_secs(20), "not durable");
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Jobs waiting in the input channel. Excludes the worker's current
    /// batch and result channel; this is not total queued payload memory.
    pub fn queued_jobs(&self) -> usize {
        self.tx.as_ref().map_or(0, crossbeam_channel::Sender::len)
    }

    /// Deterministic pending-result fixture, without a background worker.
    #[cfg(feature = "test-utils")]
    pub(crate) fn with_pending_failure_for_test(height: u32) -> Self {
        let (tx, _rx) = bounded(1);
        let (result_tx, result_rx) = bounded(1);
        result_tx
            .send(PersistResult::Err {
                height,
                error: "injected pending persistence failure".into(),
            })
            .unwrap();
        let commit_watch = CommitWatch::new(None);
        commit_watch.record_error(height, "injected pending persistence failure".into());
        commit_watch.record_closed();
        Self {
            tx: Some(tx),
            result_rx,
            thread: None,
            commit_watch,
            sent_count: AtomicU64::new(0),
        }
    }

    /// Spawn the persist thread with a bounded job queue.
    ///
    /// `queue_depth`: max in-flight jobs before backpressure blocks the sender.
    /// Larger values let the persist thread coalesce more jobs into one
    /// redb txn (see `MAX_BATCH_BLOCKS`). 64-128 is a good range.
    pub(crate) fn new(
        db: Arc<Database>,
        db_path: PathBuf,
        queue_depth: usize,
        options: WorkerOptions,
        durable_seq: Option<Arc<AtomicU64>>,
    ) -> Self {
        let (tx, rx) = bounded::<PersistJob>(queue_depth);
        let (result_tx, result_rx) = bounded::<PersistResult>(queue_depth + 1);
        let commit_watch = CommitWatch::new(durable_seq);
        let worker_watch = Arc::clone(&commit_watch);

        let handle = thread::Builder::new()
            .name("persist".into())
            .spawn(move || {
                let _guard = WorkerWatchGuard(Arc::clone(&worker_watch));
                Self::persist_loop(db, db_path, rx, result_tx, worker_watch, options);
            })
            .expect("failed to spawn persist thread");

        Self {
            tx: Some(tx),
            result_rx,
            thread: Some(handle),
            commit_watch,
            sent_count: AtomicU64::new(0),
        }
    }

    /// Send a job. Blocks if the queue is full (backpressure).
    ///
    /// Returns `StateError::InvalidPrecondition` if the pipeline has
    /// been shut down (`tx` cleared via `shutdown_pipeline`) — that
    /// case is a caller-lifecycle misuse. Returns
    /// `StateError::InternalInvariant` if the worker thread died
    /// (channel closed). Both are recoverable at the caller
    /// (typically: log + initiate a clean node shutdown).
    ///
    /// `sent_count` is incremented BEFORE the send. On a closed
    /// channel the count is one ahead of what the worker observed —
    /// `flush_to_count` then surfaces the bumped count via the
    /// commit_watch's terminal-error path rather than waiting
    /// forever on an unreachable target.
    pub(crate) fn send(&self, job: PersistJob) -> Result<u64, StateError> {
        self.check_health()?;
        // The sequence this job is assigned: jobs commit in FIFO order and
        // `committed_count` counts them, so "job `seq` is durable" is
        // exactly `committed_count >= seq`. The caller hands it to
        // `NodeArena::commit` so the arena can pin this job's nodes.
        let seq = self.sent_count.fetch_add(1, Ordering::AcqRel) + 1;
        let tx = self.tx.as_ref().ok_or(StateError::InvalidPrecondition {
            what: "persist pipeline already shut down",
        })?;
        let height = job.height;
        let send_start = std::time::Instant::now();
        if tx.send(job).is_err() {
            self.check_health()?;
            return Err(StateError::InternalInvariant {
                what: "persist worker thread died (channel closed)",
            });
        }
        self.check_health()?;
        let send_ms = send_start.elapsed().as_secs_f64() * 1000.0;
        if send_ms >= 1.0 {
            debug!(height, send_ms, "persist queue wait");
        }
        Ok(seq)
    }

    /// The watch is authoritative even when the notification channel is full.
    pub(crate) fn check_health(&self) -> Result<(), StateError> {
        match self.commit_watch.error() {
            Some((height, error)) => Err(StateError::PersistFailed { height, error }),
            None => Ok(()),
        }
    }

    /// Drain any completed results without blocking.
    /// Returns the latest error if any job failed.
    pub fn drain_results(&self) -> Option<PersistResult> {
        let mut last_err = None;
        for result in self.drain_all_results() {
            if matches!(&result, PersistResult::Err { .. }) {
                last_err = Some(result);
            }
        }
        last_err
    }

    /// Drain all completed results without blocking.
    pub fn drain_all_results(&self) -> Vec<PersistResult> {
        let mut out = Vec::new();
        while let Ok(result) = self.result_rx.try_recv() {
            out.push(result);
        }
        out
    }

    /// Block until every job sent so far has committed to redb.
    ///
    /// Real barrier: reads `sent_count` and waits on the `CommitWatch`
    /// until the worker reports `committed_count >= target` or surfaces
    /// an error. Independent of the bounded `result_rx`, so silent
    /// channel drops (which happen routinely when `MAX_BATCH_BLOCKS >
    /// queue_depth + 1`) do not break this barrier. **Count-based, not
    /// height-based** — heights re-decrease across rollback and would
    /// false-pass on a stale watermark from a previous branch.
    ///
    /// Scope: this proves redb has committed every queued job. It does
    /// NOT prove all pages are durably flushed, because some batches use
    /// `Durability::None`. The `force_durable_flush` path on `StateStore`
    /// is the final OS-fsync barrier.
    ///
    /// Returns `None` on success; `Some(PersistResult::Err)` if any job
    /// since pipeline start failed (sticky — a single failure persists
    /// until the pipeline is reconstructed).
    pub fn flush(&self) -> Option<PersistResult> {
        let target = self.sent_count.load(Ordering::Acquire);
        match self.commit_watch.wait_for(target) {
            Ok(()) => None,
            Err((height, error)) => Some(PersistResult::Err { height, error }),
        }
    }

    /// Close admission, join the worker and preserve its first failure.
    /// `Drop` is only a best-effort fallback; explicit callers must inspect
    /// this result before reporting a successful shutdown.
    pub(crate) fn shutdown(&mut self) -> Result<(), StateError> {
        drop(self.tx.take());
        if let Some(handle) = self.thread.take() {
            if handle.join().is_err() {
                self.commit_watch
                    .record_error(0, "persist worker panicked".into());
            }
        }
        match self.flush() {
            Some(PersistResult::Err { height, error }) => {
                Err(StateError::PersistFailed { height, error })
            }
            _ => Ok(()),
        }
    }

    fn report_flush_failure(db_path: &Path, committed: Option<u32>, error: &redb::Error) {
        crate::storage_observability::report_storage_failure(
            &PersistFailureContext {
                db_path,
                committed_full_block_height: committed,
                committed_header_height: None,
                attempted_height: committed,
            }
            .storage_context("background_persist_flush"),
            error,
        );
    }

    /// While the node syncs, give the next blocks a moment to come along. Each
    /// commit writes some pages whatever is in it, and a node that several
    /// blocks change is written once. A caller that waits ends this.
    fn wait_for_more(
        rx: &Receiver<PersistJob>,
        watch: &CommitWatch,
        batch: &mut Vec<PersistJob>,
        max_nodes: usize,
    ) {
        if batch.iter().any(|job| job.durable) {
            return;
        }
        let mut nodes: usize = batch.iter().map(PersistJob::node_count).sum();
        let started = Instant::now();
        while batch.len() < BLOCKS_WORTH_WAITING_FOR
            && nodes < max_nodes
            && started.elapsed() < MAX_WAIT_FOR_BLOCKS
            && !watch.is_wanted()
        {
            match rx.recv_timeout(Duration::from_millis(5)) {
                Ok(job) => {
                    let durable = job.durable;
                    nodes += job.node_count();
                    batch.push(job);
                    if durable {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Wait for the next jobs to write in one transaction. `None` once the
    /// channel is closed and empty. Empty when there is no job, but a deferred
    /// commit has waited for long enough.
    fn next_batch(
        rx: &Receiver<PersistJob>,
        deferred: &DeferredCommits,
        max_nodes: usize,
        old_tree: &mut OldTree<'_>,
    ) -> Option<Vec<PersistJob>> {
        let first = loop {
            let pause = match old_tree.is_due(deferred) {
                true => OldTree::PAUSE,
                false => MAX_DEFERRED / 2,
            };
            match rx.recv_timeout(pause) {
                Ok(job) => break job,
                Err(RecvTimeoutError::Timeout) if deferred.overdue() => return Some(Vec::new()),
                Err(RecvTimeoutError::Timeout) if old_tree.is_due(deferred) => {
                    old_tree.remove_some(deferred);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        };
        // Drain additional queued jobs without blocking. Batches
        // naturally degrade to size 1 when no other jobs are pending
        // (tip-sync), and grow up to MAX_BATCH_BLOCKS during IBD when
        // the main thread is feeding faster than redb commits.
        let mut nodes = first.node_count();
        let mut batch = Vec::with_capacity(MAX_BATCH_BLOCKS);
        batch.push(first);
        while batch.len() < MAX_BATCH_BLOCKS && nodes < max_nodes {
            match rx.try_recv() {
                Ok(job) => {
                    nodes += job.node_count();
                    batch.push(job);
                }
                Err(_) => break,
            }
        }
        Some(batch)
    }

    fn persist_loop(
        db: Arc<Database>,
        db_path: PathBuf,
        rx: Receiver<PersistJob>,
        result_tx: Sender<PersistResult>,
        watch: Arc<CommitWatch>,
        options: WorkerOptions,
    ) {
        let WorkerOptions {
            voting_length,
            blocks_to_keep,
            redb_cache_bytes,
            deferred,
            files,
        } = options;
        let max_nodes = redb_cache_bytes / CACHE_BYTES_PER_BATCH_NODE;
        let mut committed_heights = None;
        let mut old_tree = OldTree {
            db: &db,
            left: true,
        };

        loop {
            let Some(mut batch) = Self::next_batch(&rx, &deferred, max_nodes, &mut old_tree) else {
                return;
            };
            if batch.is_empty() {
                if let Err(error) = deferred.make_durable(&db) {
                    let heights = committed_heights.map(|h: CommittedHeights| h.full_block);
                    Self::report_flush_failure(&db_path, heights, &error);
                    watch.record_error(heights.unwrap_or(0), error.to_string());
                    return;
                }
                watch.record_durable();
                continue;
            }

            if deferred.tip_blocks() == 0 {
                Self::wait_for_more(&rx, &watch, &mut batch, max_nodes);
            }

            // Capture per-job heights / write counts before consuming the batch.
            let heights: Vec<u32> = batch.iter().map(|j| j.height).collect();
            let total_writes: u32 = batch.iter().map(|j| j.node_count() as u32).sum();
            let batch_size = batch.len();
            // Commit without waiting for the disk first: readers, and with them
            // the next mining work, then see the block at once. The durable
            // commit follows directly if it is due.
            let tip_blocks = u64::from(deferred.tip_blocks());
            let waiting = watch.jobs_not_durable() + batch_size as u64;
            let durable = batch.iter().any(|job| job.durable)
                || (tip_blocks > 0 && waiting >= tip_blocks)
                || deferred.overdue();
            for job in &mut batch {
                job.durable = false;
            }
            watch.record_begun(batch_size as u64);
            if durable {
                watch.record_flushing();
            }
            let committed_before =
                *committed_heights.get_or_insert_with(|| CommittedHeights::before(&batch[0]));
            let committed_after = CommittedHeights::after(
                batch
                    .last()
                    .expect("persist batches always contain the first received job"),
            );

            match Self::execute_batch_with_committed_heights(
                &db,
                &files,
                &db_path,
                batch,
                voting_length,
                blocks_to_keep,
                Some(committed_before),
            ) {
                Ok(commit_ms) => {
                    committed_heights = Some(committed_after);
                    if batch_size > 1 {
                        debug!(
                            n = batch_size,
                            h_lo = heights.first().copied().unwrap_or(0),
                            h_hi = heights.last().copied().unwrap_or(0),
                            writes = total_writes,
                            commit_ms,
                            "persist batch",
                        );
                    }
                    // After the commit: a durable one before it did not cover
                    // it. A sync has its own interval instead.
                    if !durable && tip_blocks > 0 {
                        deferred.mark();
                    }
                    // Authoritative commit barrier: bump the watch FIRST,
                    // then emit per-job result events. Any waiter in
                    // `flush()` unblocks as soon as the watch advances,
                    // regardless of whether the bounded `result_rx`
                    // accepts the events that follow. Increment by
                    // batch size — the count tracks "jobs successfully
                    // committed" so heights re-decreasing across
                    // rollback / reorg cannot false-pass an old
                    // watermark.
                    watch.record_committed_jobs(batch_size as u64, false);
                    let last_height = heights.last().copied().unwrap_or(0);
                    if durable {
                        let started = Instant::now();
                        if let Err(error) = deferred.make_durable(&db) {
                            Self::report_flush_failure(&db_path, Some(last_height), &error);
                            let error = error.to_string();
                            watch.record_error(last_height, error.clone());
                            let _ = result_tx.try_send(PersistResult::Err {
                                height: last_height,
                                error,
                            });
                            return;
                        }
                        watch.record_durable();
                        debug!(
                            height = last_height,
                            flush_ms = started.elapsed().as_secs_f64() * 1000.0,
                            "persist flush",
                        );
                    }

                    // Send one Ok per job — preserves the result API
                    // for any other consumers. `try_send` may drop
                    // events when the batch exceeds `result_rx`'s
                    // capacity; that is fine because `watch` is the
                    // barrier source of truth.
                    let last_idx = heights.len().saturating_sub(1);
                    for (i, h) in heights.into_iter().enumerate() {
                        let _ = result_tx.try_send(PersistResult::Ok {
                            height: h,
                            avl_writes: if i == last_idx { total_writes } else { 0 },
                            commit_ms: if i == last_idx { commit_ms } else { 0.0 },
                        });
                    }
                }
                Err(e) => {
                    let last_h = *heights.last().unwrap_or(&0);
                    // Bump the watch's error state FIRST so any waiter
                    // in `flush()` unblocks even if the result channel
                    // is full.
                    watch.record_error(last_h, e.clone());

                    // Surface the error against every job in the batch —
                    // none of them landed (atomic commit failed for all).
                    for h in heights {
                        let _ = result_tx.try_send(PersistResult::Err {
                            height: h,
                            error: e.clone(),
                        });
                    }
                    // Every later delta depends on this batch. Continuing would
                    // commit a tip whose AVL/undo changes are missing. Dropping
                    // the receiver also wakes blocked producers with the sticky
                    // original failure rather than admitting more work.
                    return;
                }
            }
        }
    }

    /// Execute one or more `PersistJob`s in a single redb write transaction.
    ///
    /// Atomicity: all jobs commit together or none. A node touched by two
    /// blocks is written once, with the later block's value. CHAIN_STATE_META, STATE_META,
    /// and AllocMeta are written ONCE from the LAST job — earlier per-block
    /// snapshots are dominated by the final state. UNDO_LOG receives one
    /// entry per job (kept for rollback granularity). HEADER_CHAIN_INDEX
    /// is rewritten ONCE if any job bumped best_header, walking back from
    /// the LAST bumping job's tip to the FIRST bumping job's old base.
    /// Pruning uses the LAST job's `prune_below` (pruning is monotonic).
    /// Durability: Immediate iff ANY job in the batch is durable.
    #[cfg(test)]
    fn execute_batch(
        db: &Arc<Database>,
        db_path: &Path,
        jobs: Vec<PersistJob>,
        voting_length: u32,
        blocks_to_keep: i32,
    ) -> Result<f64, String> {
        let committed_heights = jobs.first().map(CommittedHeights::before);
        let files = crate::tree_files::testing::files_of(db);
        Self::execute_batch_with_committed_heights(
            db,
            &files,
            db_path,
            jobs,
            voting_length,
            blocks_to_keep,
            committed_heights,
        )
    }

    fn execute_batch_with_committed_heights(
        db: &Database,
        files: &TreeFiles,
        db_path: &Path,
        jobs: Vec<PersistJob>,
        voting_length: u32,
        blocks_to_keep: i32,
        committed_heights: Option<CommittedHeights>,
    ) -> Result<f64, String> {
        let failure_context = PersistFailureContext {
            db_path,
            committed_full_block_height: committed_heights.map(|heights| heights.full_block),
            committed_header_height: committed_heights.map(|heights| heights.header),
            attempted_height: jobs.last().map(|job| job.height),
        };
        Self::execute_batch_inner(
            db,
            files,
            jobs,
            voting_length,
            blocks_to_keep,
            failure_context,
        )
        .map_err(|error| {
            error.report_if_needed(failure_context);
            error.to_string()
        })
    }

    fn execute_batch_inner(
        db: &Database,
        files: &TreeFiles,
        jobs: Vec<PersistJob>,
        voting_length: u32,
        blocks_to_keep: i32,
        failure_context: PersistFailureContext<'_>,
    ) -> Result<f64, PersistBatchError> {
        if jobs.is_empty() {
            return Ok(0.0);
        }

        let batch_start = std::time::Instant::now();
        files
            .make_room()
            .observe_persist_error(failure_context, "background_persist_batch")?;
        let mut write_txn = crate::redb_util::begin_write_deferred(db)
            .observe_persist_error(failure_context, "background_persist_begin_write")?;
        let writer_wait_ms = batch_start.elapsed().as_secs_f64() * 1000.0;

        // Durability mode per batch:
        //   - `None`: makes writes visible without a durability guarantee.
        //   - `Immediate`: for callers that commit here only. The writer thread
        //     follows with an empty durable commit when one is due.
        // The explicit mode guarantees a synchronous durability boundary on
        // every supported backend.
        let block_files = crate::block_files::of(db);
        let any_durable = jobs.iter().any(|j| j.durable);
        let durability = if any_durable {
            redb::Durability::Immediate
        } else {
            redb::Durability::None
        };
        #[cfg(any(test, feature = "test-utils"))]
        let durability = crate::redb_util::test_durability(db, durability);
        write_txn
            .set_durability(durability)
            .observe_persist_error(failure_context, "background_persist_set_durability")?;

        // 1. State tree — only what the last block of the batch left of each
        //    node. The record goes to the journal now and counts with the
        //    commit below; if this function fails before it, it is taken back.
        let tree_record = {
            let mut nodes = Changes::new();
            for job in &jobs {
                nodes.extend(
                    job.avl_writes
                        .iter()
                        .map(|(id, node)| (*id, Some(node.as_slice()))),
                );
                nodes.extend(job.avl_deletes.iter().map(|id| (*id, None)));
            }
            let last = jobs.last().expect("non-empty checked above");
            let block = BlockState {
                height: last.height,
                header_id: last.header_id,
                root: last.state_root,
            };
            files
                .append(block, &nodes)
                .observe_persist_error(failure_context, "background_persist_batch")?
        };

        // 2. UNDO_LOG — one entry per job. Required for rollback granularity:
        //    rollback_to(target) walks undo entries by height, so each block
        //    needs its own entry even when batched.
        {
            let mut undo_table = write_txn
                .open_table(UNDO_LOG)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            for job in &jobs {
                crate::store::emission::prune_identity(&write_txn, job.prune_below).map_err(
                    |e| {
                        PersistBatchError::unobserved_with_source(
                            "emission_identity",
                            e.to_string(),
                            e,
                        )
                    },
                )?;
                crate::store::emission::persist_transition(
                    &write_txn,
                    &job.header_id,
                    &job.emission,
                )
                .map_err(|e| {
                    PersistBatchError::unobserved_with_source("emission_identity", e.to_string(), e)
                })?;
                crate::store::undo::insert_undo(&mut undo_table, &job.undo_key, &job.undo_bytes)
                    .observe_persist_error(failure_context, "background_persist_batch")?;
            }
        }

        // 3. STATE_META — only the LAST job's snapshot matters; earlier ones
        //    are intermediate states the batch txn collapses.
        let last = jobs.last().expect("non-empty checked above");
        {
            let mut meta_table = write_txn
                .open_table(STATE_META)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            meta_table
                .insert("root", last.state_meta_bytes.as_slice())
                .observe_persist_error(failure_context, "background_persist_batch")?;
            meta_table
                .insert("allocator", last.alloc_meta_bytes.as_slice())
                .observe_persist_error(failure_context, "background_persist_batch")?;
            meta_table
                .insert(
                    crate::store::NODE_FORMAT_VERSION_KEY,
                    crate::store::NODE_FORMAT_V2,
                )
                .observe_persist_error(failure_context, "background_persist_batch")?;
        }

        // 4. CHAIN_INDEX — one entry per job (height → header_id), so range
        //    lookups still work for every applied block.
        {
            let mut chain_table = write_txn
                .open_table(CHAIN_INDEX)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            for job in &jobs {
                chain_table
                    .insert(job.height as u64, job.header_id.as_slice())
                    .observe_persist_error(failure_context, "background_persist_batch")?;
            }
        }

        // Full-block writers own the applied pointer. A header transaction
        // may have selected another tip since this job was queued, including
        // a fork at the same height; retain that committed header selection.
        let mut merged_chain =
            crate::chain::ChainStateMeta::deserialize(&last.chain_state_bytes)
                .observe_persist_error(failure_context, "background_persist_chain_state_decode")?;
        let mut rewrite_header = jobs.iter().any(|j| j.best_header_bumped);
        {
            let mut cs_table = write_txn
                .open_table(CHAIN_STATE_META)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            let committed = cs_table
                .get("chain_state")
                .observe_persist_error(failure_context, "background_persist_batch")?
                .map(|row| crate::chain::ChainStateMeta::deserialize(row.value()))
                .transpose()
                .observe_persist_error(failure_context, "background_persist_chain_state_decode")?;
            if let Some(committed) = committed {
                // A full-block apply can advance the header pointer only if
                // header-first sync has not already selected this height.
                if !rewrite_header
                    || committed.best_header_height >= merged_chain.best_header_height
                {
                    merged_chain.best_header_id = committed.best_header_id;
                    merged_chain.best_header_height = committed.best_header_height;
                    merged_chain.best_header_score = committed.best_header_score;
                    merged_chain.header_availability = committed.header_availability;
                    rewrite_header = false;
                }
            }
            cs_table
                .insert("chain_state", merged_chain.serialize().as_slice())
                .observe_persist_error(failure_context, "background_persist_batch")?;
        }

        // 6. HEADER_CHAIN_INDEX — rewrite once if any job in the batch
        //    bumped best_header. Use the FIRST bumping job's old base
        //    (walk-back lower bound) and the LAST bumping job's tip
        //    (walk-back start). Intermediate bumps are subsumed.
        if let Some(first_bump) = jobs
            .iter()
            .find(|j| j.best_header_bumped)
            .filter(|_| rewrite_header)
        {
            let last_bump = jobs
                .iter()
                .rev()
                .find(|j| j.best_header_bumped)
                .expect("first_bump exists, so rev().find() also finds one");

            // Test-only: harnesses driving apply_block_unchecked_for_test bump
            // best_header without writing HEADER_META, so synthesize minimal
            // rows for every bumping job in the batch, linking each block's
            // parent_id to the previous bumping job's header_id. Mirrors the
            // synchronous persist_apply path; production always populates
            // HEADER_META via header_proc before apply_block, so this is a
            // no-op there.
            #[cfg(feature = "test-helpers")]
            {
                let mut m_table = write_txn
                    .open_table(HEADER_META)
                    .observe_persist_error(failure_context, "background_persist_batch")?;
                // Track each just-synthesized header so the next bump in
                // the same batch links to it. The first bump links to the
                // job's `parent_header_id` (which captures the pre-batch
                // best_header_id from the source `chain_state`).
                let mut prev_header_id: Option<[u8; 32]> = None;
                for job in jobs.iter().filter(|j| j.best_header_bumped) {
                    let present = m_table
                        .get(job.header_id.as_slice())
                        .observe_persist_error(failure_context, "background_persist_batch")?
                        .is_some();
                    if !present {
                        let parent_id = prev_header_id.unwrap_or(job.parent_header_id);
                        let meta = crate::chain::HeaderMeta {
                            parent_id,
                            height: job.height,
                            cumulative_score: vec![job.height as u8],
                            pow_validity: 1,
                            timestamp: 1_700_000_000 + job.height as u64,
                        };
                        m_table
                            .insert(job.header_id.as_slice(), meta.serialize().as_slice())
                            .observe_persist_error(failure_context, "background_persist_batch")?;
                    }
                    prev_header_id = Some(job.header_id);
                }
            }

            let m_table = write_txn
                .open_table(HEADER_META)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            let mut idx_table = write_txn
                .open_table(HEADER_CHAIN_INDEX)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            crate::store::rewrite_best_chain_into_index(
                &mut idx_table,
                &m_table,
                last_bump.header_id,
                last_bump.height,
                first_bump.old_best_header_height,
            )
            .observe_persist_error(failure_context, "background_persist_batch")?;
        }

        // 7. Undo prune — use the LAST job's `prune_below`. Pruning is
        //    monotonic: a higher prune_below subsumes any earlier value.
        if let Some(prune_below) = last.prune_below {
            let prune_upper = (prune_below + 1).to_be_bytes();
            let mut undo_table = write_txn
                .open_table(UNDO_LOG)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            let mut to_delete: Vec<Vec<u8>> = Vec::new();
            {
                let range = undo_table
                    .range::<&[u8]>(..prune_upper.as_slice())
                    .observe_persist_error(failure_context, "background_persist_batch")?;
                for entry in range {
                    let (key, _) =
                        entry.observe_persist_error(failure_context, "background_persist_batch")?;
                    to_delete.push(key.value().to_vec());
                }
            }
            for key in &to_delete {
                undo_table
                    .remove(key.as_slice())
                    .observe_persist_error(failure_context, "background_persist_batch")?;
            }
        }

        // 7b. Mode 3 block-section eviction at the
        // pipeline-batch seam. Iterates PER-JOB so the
        // sentinel-advance and prune-range exactly match what
        // the synchronous-seam would do if the batch were
        // applied block-by-block. Each job's `diff = job.height -
        // job.old_best_full_block_height` (typically 1 for
        // contiguous forward apply) drives a single-block range
        // `[max(1, new_min - diff), new_min)` per the Scala
        // formula. Across a voting-epoch snap, the per-job
        // iteration preserves the snap-skip behavior (sync seam
        // leaves some sub-sentinel heights on disk by design);
        // a batch-wide range would over-evict those heights and
        // diverge from sync semantics. Co-committed with all
        // other batch writes in the existing write_txn.
        // No-op for archive / Mode 6 / `blocks_to_keep <= 0`.
        if blocks_to_keep > 0 {
            // Read the current sentinel once inside the write_txn;
            // track in-memory across per-job iterations so the
            // final advance covers all increments.
            let mut stored_min: Option<u32> = {
                let meta = write_txn
                    .open_table(crate::store::STATE_META)
                    .observe_persist_error(failure_context, "background_persist_batch")?;
                let bytes_opt = meta
                    .get(crate::store::MINIMAL_FULL_BLOCK_HEIGHT_KEY)
                    .observe_persist_error(failure_context, "background_persist_batch")?
                    .map(|g| g.value().to_vec());
                drop(meta);
                match bytes_opt {
                    Some(bytes) => {
                        if bytes.len() != 4 {
                            return Err(PersistBatchError::unobserved(
                                "background_persist_prune_sentinel_decode",
                                format!(
                                    "minimal_full_block_height payload has unexpected length: {}",
                                    bytes.len()
                                ),
                            ));
                        }
                        let mut buf = [0u8; 4];
                        buf.copy_from_slice(&bytes);
                        Some(u32::from_le_bytes(buf))
                    }
                    None => None,
                }
            };
            let mut sentinel_advanced = false;
            for job in &jobs {
                let current_min = stored_min.unwrap_or(1);
                let new_min = crate::store::compute_minimal_full_block_height(
                    current_min,
                    job.height,
                    blocks_to_keep,
                    voting_length,
                );
                if new_min > current_min {
                    let advance = job.height.saturating_sub(job.old_best_full_block_height);
                    let removed =
                        crate::store::pruned_heights(stored_min, new_min, advance, voting_length);
                    for h in removed.clone() {
                        crate::store::StateStore::delete_block_sections_at_height_in_txn(
                            &write_txn,
                            block_files.as_deref(),
                            h,
                        )
                        .observe_persist_error(failure_context, "background_persist_batch")?;
                    }
                    if block_files.is_some() {
                        crate::block_files::BlockFiles::trim(&write_txn, removed, false)
                            .observe_persist_error(failure_context, "background_persist_prune")?;
                    }
                    stored_min = Some(new_min);
                    sentinel_advanced = true;
                }
            }
            if let Some(new_min) = stored_min.filter(|_| sentinel_advanced) {
                crate::store::StateStore::advance_minimal_full_block_height_in_txn(
                    &write_txn, new_min,
                )
                .observe_persist_error(failure_context, "background_persist_batch")?;
            }
        }

        // 8. VOTED_PARAMS — write at most one row per job at the job's
        //    `epoch_start_height`. `voted_params_row` is `Some` only on
        //    epoch-start blocks (h%1024==0, h>0), so most jobs are no-ops
        //    here. Two epoch-starts in one batch is impossible at the
        //    current MAX_BATCH_BLOCKS, but the loop tolerates it: keys
        //    are distinct, no conflict.
        //
        //    Defensive: validate the same invariants enforced in the
        //    synchronous persist_apply (epoch-aligned height, matching
        //    embedded epoch_start_height). The async path is the IBD
        //    hot path and must not be the weakest link.
        {
            let mut t = write_txn
                .open_table(crate::active_params::VOTED_PARAMS)
                .observe_persist_error(failure_context, "background_persist_batch")?;
            for job in &jobs {
                if let Some(p) = &job.voted_params_row {
                    if !(job.height.is_multiple_of(voting_length) && job.height > 0) {
                        return Err(PersistBatchError::unobserved(
                            "background_persist_voted_params_epoch_gate",
                            format!(
                                "voted_params_row supplied for non-epoch-start height {} \
                                 (voting_length={voting_length})",
                                job.height
                            ),
                        ));
                    }
                    if p.epoch_start_height != job.height {
                        return Err(PersistBatchError::unobserved(
                            "background_persist_voted_params_height_match",
                            format!(
                                "voted_params_row.epoch_start_height ({}) != block height ({})",
                                p.epoch_start_height, job.height
                            ),
                        ));
                    }
                    let bytes = p.serialize().map_err(|error| {
                        PersistBatchError::unobserved_with_source(
                            "background_persist_voted_params_serialize",
                            format!("voted_params at h={}: {error}", job.height),
                            error,
                        )
                    })?;
                    t.insert(p.epoch_start_height as u64, bytes.as_slice())
                        .observe_persist_error(failure_context, "background_persist_batch")?;
                }
            }
        }

        // 9. Publish the batch's sections in the same transaction. Even
        // an empty batch of sections may make earlier light writes durable.
        let inputs = jobs.iter().flat_map(|job| {
            crate::block_files::applied_inputs(
                &job.downloads,
                job.ad_proofs_section.as_ref(),
                job.height,
            )
        });
        let appended = crate::store::sections::publish(
            &write_txn,
            block_files.as_deref(),
            inputs,
            true,
            any_durable,
        )
        .observe_persist_error(failure_context, "background_persist_sections")?;

        let commit_start = std::time::Instant::now();
        let write_ms =
            commit_start.duration_since(batch_start).as_secs_f64() * 1000.0 - writer_wait_ms;
        tree_record
            .commit(write_txn, any_durable)
            .observe_persist_error(failure_context, "background_persist_commit")?;
        if let Some(appended) = appended {
            appended.committed();
        }
        if let Some(block_files) = &block_files {
            for job in &jobs {
                block_files.published(&job.downloads);
            }
        }
        let commit_ms = commit_start.elapsed().as_secs_f64() * 1000.0;
        // Log single-job batches too: they dominate when proof generation is
        // slower than persistence, and can still contain the periodic fsync.
        // Separate writer acquisition from mutation and commit so contention
        // with section/header writes is not mistaken for storage flush time.
        debug!(
            n = jobs.len(),
            h_lo = jobs.first().map(|j| j.height).unwrap_or(0),
            h_hi = jobs.last().map(|j| j.height).unwrap_or(0),
            durable = any_durable,
            writer_wait_ms,
            write_ms,
            commit_ms,
            "persist transaction timing",
        );
        Ok(commit_ms)
    }
}

/// Panic-safe stderr write. `eprintln!` panics when stderr is broken
/// (closed pipe). This Drop runs on the shutdown path — if it panics,
/// the redb clean-shutdown commit is skipped and the database needs
/// repair on restart. Swallow write errors here so the join always
/// completes.
macro_rules! shutdown_log {
    ($($arg:tt)*) => {{
        use ::std::io::Write;
        let _ = ::std::writeln!(::std::io::stderr().lock(), $($arg)*);
    }};
}

impl Drop for PersistPipeline {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            shutdown_log!("[persist] shutdown failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{ReadableDatabase, ReadableTableMetadata};
    use std::time::Duration;

    use crate::test_helpers::SharedBuf;

    // ----- helpers -----

    fn test_options(db: &Arc<Database>) -> WorkerOptions {
        WorkerOptions {
            voting_length: 1024,
            blocks_to_keep: -1,
            redb_cache_bytes: crate::DEFAULT_STATE_REDB_CACHE_BYTES,
            deferred: Default::default(),
            files: crate::tree_files::testing::files_of(db),
        }
    }

    /// Build a minimal `PersistJob` at `height` whose execute_batch path
    /// writes only the redb tables that always populate (no AVL changes,
    /// no best-header bump, no voted params, no prune).
    fn minimal_job(height: u32) -> PersistJob {
        let mut undo_key = (height).to_be_bytes().to_vec();
        undo_key.extend_from_slice(&[height as u8; 32]);
        PersistJob {
            emission: crate::store::emission::EmissionTransition::default(),
            height,
            header_id: [height as u8; 32],
            avl_writes: Vec::new(),
            avl_deletes: Vec::new(),
            undo_key,
            undo_bytes: vec![0u8; 1],
            state_root: [0; 33],
            state_meta_bytes: vec![0u8; 1],
            alloc_meta_bytes: vec![0u8; 1],
            chain_state_bytes: crate::chain::ChainStateMeta {
                best_header_id: [0; 32],
                best_header_height: 0,
                best_header_score: vec![0],
                best_full_block_id: [height as u8; 32],
                best_full_block_height: height,
                header_availability: crate::chain::HeaderAvailability::Dense,
            }
            .serialize(),
            best_header_bumped: false,
            old_best_header_height: 0,
            old_best_full_block_height: 0,
            durable: false,
            prune_below: None,
            parent_header_id: [0u8; 32],
            voted_params_row: None,
            ad_proofs_section: None,
            downloads: vec![],
        }
    }

    #[test]
    fn stale_block_snapshot_preserves_newer_header_and_same_height_fork() {
        for current_height in [10, 11] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("persist.redb");
            let db = Arc::new(Database::create(&path).unwrap());
            let mut current = crate::chain::ChainState::empty().to_persisted();
            current.best_header_height = current_height;
            current.best_header_id = [0xbb; 32];
            current.best_header_score = vec![42];
            current.header_availability = crate::chain::HeaderAvailability::PoPowSparse {
                dense_from_height: 10,
                proof_suffix_height: 10,
            };
            let write = db.begin_write().unwrap();
            write
                .open_table(CHAIN_STATE_META)
                .unwrap()
                .insert("chain_state", current.serialize().as_slice())
                .unwrap();
            write.commit().unwrap();
            let mut job = minimal_job(8);
            let mut old =
                crate::chain::ChainStateMeta::deserialize(&job.chain_state_bytes).unwrap();
            old.best_header_id = [0xaa; 32];
            old.best_header_height = 10;
            old.best_header_score = vec![20];
            job.chain_state_bytes = old.serialize();
            PersistPipeline::execute_batch(&db, &path, vec![job], 1024, -1).unwrap();
            let read = db.begin_read().unwrap();
            let row = read.open_table(CHAIN_STATE_META).unwrap();
            let result = crate::chain::ChainStateMeta::deserialize(
                row.get("chain_state").unwrap().unwrap().value(),
            )
            .unwrap();
            assert_eq!(result.best_header_id, current.best_header_id);
            assert_eq!(result.best_header_height, current_height);
            assert_eq!(result.header_availability, current.header_availability);
            assert_eq!(result.best_full_block_height, 8);
        }
    }

    #[test]
    fn worker_failure_is_terminal_with_full_notifications_and_shutdown_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("persist.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let mut pipeline = PersistPipeline::new(db.clone(), path, 1, test_options(&db), None);
        for height in 1..=2 {
            pipeline.send(minimal_job(height)).unwrap();
            assert!(pipeline.flush().is_none());
        }
        let mut bad = minimal_job(3);
        let mut params = ergo_validation::active_params::scala_launch_mainnet();
        params.epoch_start_height = 3;
        bad.voted_params_row = Some(params);
        let _ = pipeline.send(bad);
        assert!(matches!(
            pipeline.flush(),
            Some(PersistResult::Err { height: 3, .. })
        ));
        assert!(matches!(
            pipeline.send(minimal_job(4)),
            Err(StateError::PersistFailed { height: 3, .. })
        ));
        assert!(matches!(
            pipeline.shutdown(),
            Err(StateError::PersistFailed { height: 3, .. })
        ));
        // The commit watch advances before notifications, so flush alone
        // cannot prove their delivery. The joined worker must have sent both
        // successes before receiving the failing job, filling the channel
        // and preventing its error notification from fitting.
        assert_eq!(pipeline.result_rx.len(), 2);
        for height in 1..=2 {
            assert!(matches!(
                pipeline.result_rx.try_recv(),
                Ok(PersistResult::Ok { height: got, .. }) if got == height
            ));
        }
        assert!(pipeline.result_rx.is_empty());
        let read = db.begin_read().unwrap();
        let chain = read.open_table(CHAIN_INDEX).unwrap();
        assert!(chain.get(3).unwrap().is_none());
        assert!(chain.get(4).unwrap().is_none());
        assert!(chain.get(2).unwrap().is_some());
    }

    fn fresh_pipeline(queue_depth: usize) -> (tempfile::TempDir, PersistPipeline) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("persist.redb");
        let db = Arc::new(Database::create(&path).expect("create db"));
        // Tests don't exercise the per-epoch voted_params gate, so mainnet
        // voting_length is a safe default — the gate only fires on jobs
        // that carry `voted_params_row = Some(_)`, which the unit tests
        // here don't synthesize.
        let p = PersistPipeline::new(db.clone(), path, queue_depth, test_options(&db), None);
        (dir, p)
    }

    fn capture_batch_failure(
        db: &Arc<Database>,
        path: &Path,
        jobs: Vec<PersistJob>,
        voting_length: u32,
        blocks_to_keep: i32,
    ) -> (String, Vec<serde_json::Value>) {
        let writer = SharedBuf::new();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_target(false)
            .with_writer(writer.clone())
            .finish();

        let error = tracing::subscriber::with_default(subscriber, || {
            PersistPipeline::execute_batch(db, path, jobs, voting_length, blocks_to_keep)
                .expect_err("batch must fail")
        });
        let output = String::from_utf8(writer.bytes()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (error, events)
    }

    // ----- happy path -----

    #[test]
    fn arena_rebind_preserves_progress_and_retires_old_mirror() {
        let old = Arc::new(AtomicU64::new(0));
        let watch = CommitWatch::new(Some(Arc::clone(&old)));
        watch.record_committed_jobs(3, true);
        let replacement = Arc::new(AtomicU64::new(0));
        watch.rebind_arena_progress(Some(Arc::clone(&replacement)));
        assert_eq!(replacement.load(Ordering::Acquire), 3);
        watch.record_committed_jobs(1, true);
        assert_eq!(replacement.load(Ordering::Acquire), 4);
        assert_eq!(old.load(Ordering::Acquire), 3);

        let initially_unattached = CommitWatch::new(None);
        initially_unattached.record_committed_jobs(2, true);
        initially_unattached.rebind_arena_progress(Some(Arc::clone(&replacement)));
        assert_eq!(replacement.load(Ordering::Acquire), 2);
        initially_unattached.record_committed_jobs(1, true);
        assert_eq!(replacement.load(Ordering::Acquire), 3);
    }

    #[test]
    fn corrupt_prune_sentinel_batch_failure_emits_one_diagnostic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("persist.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let write_txn = db.begin_write().unwrap();
        {
            let mut table = write_txn.open_table(crate::store::STATE_META).unwrap();
            table
                .insert(
                    crate::store::MINIMAL_FULL_BLOCK_HEIGHT_KEY,
                    &[1u8, 2, 3][..],
                )
                .unwrap();
        }
        write_txn.commit().unwrap();

        let (error, events) = capture_batch_failure(&db, &path, vec![minimal_job(8)], 1024, 100);

        assert!(error.contains("unexpected length"));
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0]["fields"]["operation"],
            "background_persist_prune_sentinel_decode"
        );
    }

    #[test]
    fn voted_parameter_direct_failures_each_emit_one_diagnostic() {
        let mut non_epoch = ergo_validation::active_params::scala_launch_mainnet();
        non_epoch.epoch_start_height = 1;
        let mut non_epoch_job = minimal_job(1);
        non_epoch_job.voted_params_row = Some(non_epoch);

        let mut wrong_height = ergo_validation::active_params::scala_launch_mainnet();
        wrong_height.epoch_start_height = 0;
        let mut wrong_height_job = minimal_job(1024);
        wrong_height_job.voted_params_row = Some(wrong_height);

        let mut invalid_codec = ergo_validation::active_params::scala_launch_mainnet();
        invalid_codec.epoch_start_height = 1024;
        invalid_codec.extra.push((1, 7));
        let mut invalid_codec_job = minimal_job(1024);
        invalid_codec_job.voted_params_row = Some(invalid_codec);

        let cases = [
            (
                non_epoch_job,
                "background_persist_voted_params_epoch_gate",
                "non-epoch-start",
            ),
            (
                wrong_height_job,
                "background_persist_voted_params_height_match",
                "epoch_start_height",
            ),
            (
                invalid_codec_job,
                "background_persist_voted_params_serialize",
                "reserved id",
            ),
        ];

        for (job, operation, expected_error) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("persist.redb");
            let db = Arc::new(Database::create(&path).unwrap());
            let (error, events) = capture_batch_failure(&db, &path, vec![job], 1024, -1);

            assert!(error.contains(expected_error), "{error}");
            assert_eq!(events.len(), 1, "{operation}");
            assert_eq!(events[0]["fields"]["operation"], operation);
        }
    }

    #[test]
    fn typed_redb_batch_failure_is_not_reported_twice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("persist.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let write_txn = db.begin_write().unwrap();
        {
            let wrong_schema: redb::TableDefinition<&str, &str> =
                redb::TableDefinition::new("undo_log");
            write_txn.open_table(wrong_schema).unwrap();
        }
        write_txn.commit().unwrap();

        let (_error, events) = capture_batch_failure(&db, &path, vec![minimal_job(1)], 1024, -1);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["fields"]["operation"], "background_persist_batch");
    }

    #[test]
    fn batch_failure_reports_committed_and_attempted_heights() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("persist.redb");
        let db = Arc::new(Database::create(&path).unwrap());

        let mut first = minimal_job(701);
        first.old_best_full_block_height = 700;
        first.old_best_header_height = 900;
        let mut last = minimal_job(702);
        last.old_best_full_block_height = 701;
        last.old_best_header_height = 900;
        let mut params = ergo_validation::active_params::scala_launch_mainnet();
        params.epoch_start_height = 702;
        last.voted_params_row = Some(params);

        let (_error, events) = capture_batch_failure(&db, &path, vec![first, last], 1024, -1);

        assert_eq!(events.len(), 1);
        let fields = &events[0]["fields"];
        assert_eq!(fields["best_full_block_height"], 700);
        assert_eq!(fields["best_header_height"], 900);
        assert_eq!(fields["attempted_height"], 702);
    }

    #[test]
    fn consecutive_failed_batches_keep_last_successful_worker_heights() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("persist.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let writer = SharedBuf::new();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_target(false)
            .with_writer(writer.clone())
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let (job_tx, job_rx) = bounded(4);
        let (result_tx, result_rx) = bounded(4);
        let watch = CommitWatch::new(None);
        let worker_db = Arc::clone(&db);
        let worker_path = path.clone();
        let options = test_options(&db);
        let worker = std::thread::spawn(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                PersistPipeline::persist_loop(
                    worker_db,
                    worker_path,
                    job_rx,
                    result_tx,
                    watch,
                    options,
                );
            });
        });

        let mut initial_success = minimal_job(800);
        initial_success.old_best_full_block_height = 799;
        initial_success.old_best_header_height = 900;
        job_tx.send(initial_success).unwrap();
        assert!(matches!(
            result_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            PersistResult::Ok { height: 800, .. }
        ));

        let mut reorg_success = minimal_job(700);
        reorg_success.old_best_full_block_height = 800;
        reorg_success.old_best_header_height = 650;
        job_tx.send(reorg_success).unwrap();
        assert!(matches!(
            result_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            PersistResult::Ok { height: 700, .. }
        ));

        let mut first = minimal_job(701);
        first.old_best_full_block_height = 700;
        first.old_best_header_height = 650;
        let mut non_epoch = ergo_validation::active_params::scala_launch_mainnet();
        non_epoch.epoch_start_height = 701;
        first.voted_params_row = Some(non_epoch);
        job_tx.send(first).unwrap();
        assert!(matches!(
            result_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            PersistResult::Err { height: 701, .. }
        ));

        // Once one delta fails, no later delta may commit, even if valid.
        worker.join().unwrap();
        assert!(job_tx.send(minimal_job(702)).is_err());
        drop(job_tx);
        let read = db.begin_read().unwrap();
        let chain = read.open_table(CHAIN_INDEX).unwrap();
        assert!(chain.get(701).unwrap().is_none());
        assert!(chain.get(702).unwrap().is_none());

        let output = String::from_utf8(writer.bytes()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["fields"]["best_full_block_height"], 700);
        assert_eq!(events[0]["fields"]["best_header_height"], 650);
    }

    #[test]
    fn flush_with_no_jobs_returns_immediately() {
        let (_d, p) = fresh_pipeline(1);
        // Vacuous barrier: nothing was ever queued.
        assert!(p.flush().is_none(), "flush of empty pipeline should be Ok");
    }

    #[test]
    fn progress_distinguishes_committed_jobs_from_synchronous_durability() {
        let (_directory, pipeline) = fresh_pipeline(4);
        pipeline.send(minimal_job(1)).unwrap();
        assert!(pipeline.flush().is_none());
        assert_eq!(
            pipeline.progress(),
            PersistProgress {
                enqueued_jobs: 1,
                committed_jobs: 1,
                synchronously_durable_jobs: 0
            }
        );
        let mut durable = minimal_job(2);
        durable.durable = true;
        pipeline.send(durable).unwrap();
        assert!(pipeline.flush().is_none());
        // The disk is waited for after the commit, by the worker alone.
        pipeline.wait_until_durable(2);
        assert_eq!(
            pipeline.progress(),
            PersistProgress {
                enqueued_jobs: 2,
                committed_jobs: 2,
                synchronously_durable_jobs: 2
            }
        );
    }

    #[test]
    fn a_durable_job_anywhere_in_a_batch_ends_the_wait() {
        // The durable job may already have been drained, or it may arrive
        // while the worker waits. In either case leave the next job queued.
        for already_drained in [true, false] {
            let (tx, rx) = crossbeam_channel::unbounded();
            let mut batch = vec![minimal_job(1)];
            let mut durable = minimal_job(2);
            durable.durable = true;
            if already_drained {
                batch.push(durable);
                batch.push(minimal_job(3));
            } else {
                tx.send(durable).unwrap();
            }
            tx.send(minimal_job(4)).unwrap();
            drop(tx);
            PersistPipeline::wait_for_more(&rx, &CommitWatch::new(None), &mut batch, usize::MAX);
            assert_eq!(batch.len(), if already_drained { 3 } else { 2 });
            assert_eq!(rx.try_recv().unwrap().height, 4);
        }
    }

    #[test]
    fn waiting_for_more_blocks_obeys_the_same_node_limit_as_draining() {
        for (max_nodes, expected) in [(0, 1), (3, 1), (4, 2), (6, 2), (7, 3)] {
            let job = |height| {
                let mut job = minimal_job(height);
                job.avl_writes = vec![(1, vec![1]), (2, vec![2])];
                job.avl_deletes = vec![3];
                job
            };
            let (tx, rx) = crossbeam_channel::unbounded();
            let mut batch = vec![job(1)];
            for height in 2..=4 {
                tx.send(job(height)).unwrap();
            }
            drop(tx);
            PersistPipeline::wait_for_more(&rx, &CommitWatch::new(None), &mut batch, max_nodes);
            assert_eq!(batch.len(), expected, "limit {max_nodes}");
            assert_eq!(rx.len(), 4 - expected);
        }
    }

    #[test]
    fn a_batch_ends_when_it_holds_enough_tree_nodes() {
        let (tx, rx) = crossbeam_channel::unbounded();
        for height in 1..=9 {
            let mut job = minimal_job(height);
            job.avl_writes = vec![(1, vec![1]), (2, vec![2])];
            job.avl_deletes = vec![3];
            tx.send(job).unwrap();
        }
        let deferred = DeferredCommits::default();
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("batch.redb")).unwrap();
        let batch = |max_nodes| {
            let mut old_tree = OldTree {
                db: &db,
                left: false,
            };
            let jobs =
                PersistPipeline::next_batch(&rx, &deferred, max_nodes, &mut old_tree).unwrap();
            jobs.iter().map(|job| job.height).collect::<Vec<_>>()
        };
        assert_eq!(batch(0), [1]);
        assert_eq!(batch(3), [2]);
        assert_eq!(batch(4), [3, 4]);
        assert_eq!(batch(usize::MAX), [5, 6, 7, 8, 9]);
    }

    #[test]
    fn the_last_block_of_a_batch_decides_about_a_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let job = |height: u32, writes: &[(u64, u8)], deletes: &[u64]| {
            let mut job = minimal_job(height);
            job.avl_writes = writes.iter().map(|(id, node)| (*id, vec![*node])).collect();
            job.avl_deletes = deletes.to_vec();
            job
        };
        let jobs = vec![
            job(1, &[(5, 1), (3, 1), (4, 1), (9, 1)], &[]),
            job(2, &[(3, 2), (7, 2)], &[5, 4]),
            job(3, &[(4, 3)], &[9, 8]),
        ];
        PersistPipeline::execute_batch(&db, &path, jobs, 1024, -1).unwrap();
        let rows: Vec<_> = crate::tree_files::testing::nodes(&db)
            .into_iter()
            .map(|(id, node)| (id, node[0]))
            .collect();
        assert_eq!(rows, [(3, 2), (4, 3), (7, 2)]);
    }

    #[test]
    fn the_listener_hears_of_a_block_once_readers_see_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("listener.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let pipeline = PersistPipeline::new(db.clone(), path, 4, test_options(&db), None);
        let (tx, seen) = crossbeam_channel::unbounded();
        pipeline.set_commit_listener(Arc::new(move || {
            let read = db.begin_read().unwrap();
            let chain = read.open_table(CHAIN_INDEX).unwrap();
            tx.send(chain.len().unwrap()).unwrap();
        }));
        for height in 1..=3 {
            let mut job = minimal_job(height);
            job.durable = true;
            pipeline.send(job).unwrap();
            let rows = seen.recv_timeout(Duration::from_secs(20)).unwrap();
            assert_eq!(rows, u64::from(height));
        }
    }

    #[test]
    fn the_gate_opens_when_a_visible_block_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gate.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let options = test_options(&db);
        let deferred = Arc::clone(&options.deferred);
        let mut pipeline = PersistPipeline::new(Arc::clone(&db), path, 4, options, None);
        let gate = pipeline.flush_gate(db, Arc::clone(&deferred));
        gate.wait().unwrap();
        // A synced block is not followed by a flush, and nobody waits for one.
        pipeline.send(minimal_job(1)).unwrap();
        assert!(pipeline.flush().is_none());
        gate.wait().unwrap();
        assert_eq!(pipeline.progress().synchronously_durable_jobs, 0);
        for height in 2..=6 {
            let mut job = minimal_job(height);
            job.durable = true;
            pipeline.send(job).unwrap();
            assert!(pipeline.flush().is_none());
            gate.wait().unwrap();
            let progress = pipeline.progress();
            assert_eq!(progress.synchronously_durable_jobs, u64::from(height));
        }
        // At the tip one commit in a few is durable, or when a follower asks.
        deferred.set_tip_blocks(4);
        for (height, durable) in [(7, 6), (8, 6), (9, 6), (10, 10), (11, 10)] {
            pipeline.send(minimal_job(height)).unwrap();
            assert!(pipeline.flush().is_none());
            gate.wait().unwrap();
            assert_eq!(pipeline.progress().synchronously_durable_jobs, durable);
        }
        gate.make_durable().unwrap();
        assert_eq!(pipeline.progress().synchronously_durable_jobs, 11);
        // The count starts again after it.
        for (height, durable) in [(12, 11), (13, 11), (14, 11), (15, 15), (16, 15)] {
            pipeline.send(minimal_job(height)).unwrap();
            assert!(pipeline.flush().is_none());
            gate.wait().unwrap();
            assert_eq!(pipeline.progress().synchronously_durable_jobs, durable);
        }
        // While the node syncs, nobody can ask for one.
        deferred.set_tip_blocks(0);
        gate.make_durable().unwrap();
        assert_eq!(pipeline.progress().synchronously_durable_jobs, 15);
        pipeline.shutdown().unwrap();
        gate.wait().unwrap();
        // A flush that never ends in success is an error, not a wait.
        pipeline.commit_watch.record_flushing();
        assert!(gate.wait().is_err());
        pipeline.commit_watch.record_error(6, "disk full".into());
        assert!(matches!(gate.wait(), Err(StateError::PersistFailed { .. })));
    }

    #[test]
    fn the_gate_covers_a_visible_block_that_is_not_counted_yet() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gate.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let options = test_options(&db);
        let deferred = Arc::clone(&options.deferred);
        deferred.set_tip_blocks(8);
        let mut pipeline = PersistPipeline::new(Arc::clone(&db), path, 4, options, None);
        let gate = pipeline.flush_gate(db, Arc::clone(&deferred));
        let (send, durable) = std::sync::mpsc::channel();
        let before_count = &pipeline.commit_watch.before_count;
        *before_count.lock().unwrap() = Some(Box::new(move || {
            // A durable commit takes the mark away.
            deferred.mark();
            gate.make_durable().unwrap();
            send.send(deferred.since.lock().unwrap().is_none()).unwrap();
        }));
        pipeline.send(minimal_job(1)).unwrap();
        assert!(durable.recv().unwrap());
        assert!(pipeline.flush().is_none());
        *pipeline.commit_watch.before_count.lock().unwrap() = None;
        pipeline.shutdown().unwrap();
    }

    #[test]
    fn idle_cleanup_marks_only_a_real_old_tree_commit() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("cleanup.redb")).unwrap();
        let deferred = DeferredCommits::default();
        deferred.set_tip_blocks(8);
        for present in [false, true] {
            if present {
                let tx = crate::begin_write_qr(&db).unwrap();
                tx.open_table(crate::store::AVL_NODES)
                    .unwrap()
                    .insert(1, &[1][..])
                    .unwrap();
                tx.commit().unwrap();
            }
            let mut old = OldTree {
                db: &db,
                left: true,
            };
            old.remove_some(&deferred);
            assert!(!old.is_due(&deferred));
            assert_eq!(deferred.since.lock().unwrap().is_some(), present);
            let read = db.begin_read().unwrap();
            assert!(matches!(
                read.open_table(crate::store::AVL_NODES),
                Err(redb::TableError::TableDoesNotExist(_))
            ));
        }
    }

    #[test]
    fn a_block_at_the_tip_waits_for_the_disk_only_for_a_while() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mark.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let options = test_options(&db);
        let deferred = Arc::clone(&options.deferred);
        let mut pipeline = PersistPipeline::new(Arc::clone(&db), path, 4, options, None);
        let gate = pipeline.flush_gate(db, Arc::clone(&deferred));
        let waits_after = |height| {
            pipeline.send(minimal_job(height)).unwrap();
            assert!(pipeline.flush().is_none());
            deferred.since.lock().unwrap().is_some()
        };
        // While the node syncs, only `--ibd-flush-interval` counts.
        assert!(!waits_after(1));
        deferred.set_tip_blocks(8);
        assert!(waits_after(2));
        // No header comes between the durable commit and the next block.
        gate.make_durable().unwrap();
        assert!(deferred.since.lock().unwrap().is_none());
        assert!(waits_after(3));
        pipeline.shutdown().unwrap();
    }

    #[test]
    fn a_deferred_commit_is_overdue_until_a_durable_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("deferred.redb")).unwrap();
        let deferred = DeferredCommits::default();
        assert!(!deferred.overdue());
        let past = Instant::now().checked_sub(MAX_DEFERRED).unwrap();
        *deferred.since.lock().unwrap() = Some(past);
        // Another commit does not start the wait again.
        deferred.mark();
        assert!(deferred.overdue());
        deferred.make_durable(&db).unwrap();
        assert!(!deferred.overdue());
        deferred.mark();
        assert!(!deferred.overdue());
        // At the tip the next blocks are waited for.
        *deferred.since.lock().unwrap() = Some(past);
        deferred.set_tip_blocks(8);
        assert!(!deferred.overdue());
    }

    #[test]
    fn flush_blocks_until_worker_commits() {
        let (_d, p) = fresh_pipeline(8);
        for h in 1..=4u32 {
            p.send(minimal_job(h)).expect("test pipeline alive");
        }
        // Real barrier: returns only after redb has committed all 4 jobs.
        assert!(p.flush().is_none());
        assert_eq!(p.sent_count.load(Ordering::Acquire), 4);
        let s = p.commit_watch.state.lock().unwrap();
        assert_eq!(
            s.committed_count, 4,
            "watch should reflect 4 committed jobs, got {}",
            s.committed_count
        );
    }

    // ----- error paths -----

    #[test]
    fn flush_target_already_drained_returns_immediately() {
        // flush() must be honest even when the result channel was
        // drained before it was called. A height-based implementation
        // could block forever on `wait_for_height` because the
        // completion events had already been consumed. The commit-watch
        // barrier does not depend on result-channel state.
        let (_d, p) = fresh_pipeline(8);
        for h in 1..=3u32 {
            p.send(minimal_job(h)).expect("test pipeline alive");
        }
        // First flush waits for the worker.
        assert!(p.flush().is_none());
        // Drain the result channel so any subsequent recv() would block.
        let _ = p.drain_all_results();
        // Second flush must return immediately — the barrier is the
        // commit watch, not the result channel.
        let start = std::time::Instant::now();
        assert!(p.flush().is_none());
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "second flush blocked unexpectedly: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn wait_for_returns_error_when_closed_before_target_reached() {
        // `wait_for` must NOT return Ok(()) when `closed` is set if the
        // target wasn't reached and no error was recorded — otherwise
        // flush_persist_pipeline would lie to rollback_to and let the
        // database mutate against a stale durable tip. The Err for
        // close-without-commit is the contract this test pins.
        let watch = CommitWatch::new(None);
        let watch_signal = Arc::clone(&watch);
        let waiter = thread::spawn(move || watch.wait_for(5));
        // Tiny sleep to let the waiter park on the condvar.
        std::thread::sleep(Duration::from_millis(50));
        watch_signal.record_closed();
        let result = waiter.join().expect("waiter thread panicked");
        match result {
            Err((_, msg)) => {
                assert!(
                    msg.contains("persist worker exited"),
                    "unexpected error message: {msg}"
                );
            }
            Ok(()) => panic!("wait_for must NOT return Ok on close-without-target"),
        }
    }

    #[test]
    fn flush_honest_after_rollback_branch_swap() {
        // A height-based watermark from branch A would false-pass on any
        // branch-B target ≤ A's high-water — letting flush() return
        // before B's jobs commit and breaking the rollback/reorg
        // precondition. Count-based tracking is immune.
        //
        // We exercise the simulated branch swap directly on
        // `CommitWatch`: branch A "commits" 5 jobs at heights 96..=100,
        // then branch B sends 3 jobs (the producer would queue these
        // after a rollback). The watch tracks counts, so the new target
        // is 8 — branch A's 5 do NOT satisfy a target of 8.
        let watch = CommitWatch::new(None);
        watch.record_committed_jobs(5, false); // branch A
        let watch_clone = Arc::clone(&watch);
        let waiter = thread::spawn(move || watch_clone.wait_for(8));
        // Branch B is still in flight; waiter should be blocked.
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !waiter.is_finished(),
            "wait_for(8) must block when committed_count is 5 — \
             a height-based barrier would have false-passed here"
        );
        // Worker commits branch B.
        watch.record_committed_jobs(3, false);
        // Now waiter must complete promptly.
        let result = waiter.join().expect("waiter thread panicked");
        assert!(
            result.is_ok(),
            "wait_for(8) should succeed once 8 jobs are committed"
        );
    }

    #[test]
    fn flush_honest_when_batch_overflows_result_channel() {
        // Smallest legal queue_depth is 1 (so result_rx capacity = 2).
        // Submit a batch larger than that capacity AND do NOT drain
        // `result_rx` between submissions, so the worker's per-job
        // `try_send` silently drops completion events. A result-channel-
        // based `flush()` would have no way to know those drops
        // happened; the commit-watch barrier records every committed
        // batch regardless of channel state.
        //
        // Note: queue_depth=1 backpressures the producer between sends,
        // so we get separate batches of size 1 — each commit increments
        // the watch but the result channel can still drop the second
        // and third events if try_recv doesn't keep pace.
        let (_d, p) = fresh_pipeline(1);
        for h in 1..=5u32 {
            p.send(minimal_job(h)).expect("test pipeline alive");
        }
        // No drain of result_rx between sends; events may have been
        // silently dropped on the worker side. flush() must still
        // return promptly with no error.
        assert!(p.flush().is_none());
        let s = p.commit_watch.state.lock().unwrap();
        assert_eq!(
            s.committed_count, 5,
            "watch should reflect every committed batch, got {}",
            s.committed_count
        );
    }

    // ----- poison recovery -----

    #[test]
    fn poisoned_mutex_does_not_panic_and_surfaces_closed_via_wait_for() {
        // Poison `CommitWatch.state` by panicking inside a thread that
        // is holding the lock. After the thread joins, the mutex is
        // poisoned — subsequent `.lock()` calls return Err(PoisonError).
        // The hardening contract is: every `CommitWatch` method must
        // recover via `into_inner()` instead of `.expect()`-panicking,
        // because callers (`flush_persist_pipeline` → `wait_for`) sit
        // on the rollback/reorg path and turning a poison into a panic
        // there is strictly worse than continuing with the prior state.
        let watch = CommitWatch::new(None);
        let w = Arc::clone(&watch);
        let _ = std::thread::spawn(move || {
            let _g = w.state.lock().expect("not poisoned yet");
            panic!("intentionally poisoning the mutex for test");
        })
        .join();
        assert!(
            watch.state.is_poisoned(),
            "thread panic should have poisoned the watch mutex",
        );

        // record_closed (called from WorkerWatchGuard::Drop) must not
        // panic on a poisoned mutex.
        watch.record_closed();

        // wait_for must surface the closed-with-zero-commits as the
        // designed error path, not panic on the lock.
        let r = watch.wait_for(1);
        assert!(
            matches!(r, Err((0, ref msg)) if msg.contains("persist worker exited")),
            "wait_for on poisoned+closed watch should return the worker-exited error, got {r:?}",
        );
    }

    #[test]
    fn poisoned_mutex_record_error_surfaces_via_wait_for() {
        let watch = CommitWatch::new(None);
        let w = Arc::clone(&watch);
        let _ = std::thread::spawn(move || {
            let _g = w.state.lock().expect("not poisoned yet");
            panic!("intentionally poisoning the mutex for test");
        })
        .join();
        assert!(watch.state.is_poisoned());

        // record_error on a poisoned mutex must not panic and must
        // still let wait_for surface the recorded error.
        watch.record_error(42, "test error".to_string());
        let r = watch.wait_for(1);
        assert!(
            matches!(r, Err((42, ref e)) if e == "test error"),
            "wait_for should surface the recorded error, got {r:?}",
        );
    }

    #[test]
    fn send_after_tx_taken_yields_invalid_precondition() {
        // Pins the post-shutdown classification: clearing `tx` is a
        // caller-lifecycle event, so `send()` must report it as a
        // precondition violation rather than as an internal failure.
        let (_d, mut p) = fresh_pipeline(1);
        // Simulate the Drop-time `self.tx.take()` step. Dropping the
        // taken sender closes the channel and lets the spawned worker
        // exit cleanly so the test's later Drop joins quickly.
        let _closed = p.tx.take();
        let err = p
            .send(minimal_job(1))
            .expect_err("send after tx.take() must error");
        match err {
            StateError::InvalidPrecondition { what } => {
                assert!(
                    what.contains("persist pipeline already shut down"),
                    "unexpected `what`: {what}"
                );
            }
            other => panic!("expected InvalidPrecondition, got {other:?}"),
        }
    }

    #[test]
    fn send_after_receiver_dropped_yields_internal_invariant() {
        // Pins the worker-died classification. We splice in a sender
        // whose receiver has been dropped; the real worker has already
        // exited (its rx closed when we replaced the original tx).
        let (_d, mut p) = fresh_pipeline(1);
        let (orphan_tx, orphan_rx) = bounded::<PersistJob>(1);
        drop(orphan_rx);
        p.tx = Some(orphan_tx);
        let err = p
            .send(minimal_job(1))
            .expect_err("send to closed channel must error");
        match err {
            StateError::InternalInvariant { what } => {
                assert!(
                    what.contains("persist worker thread died"),
                    "unexpected `what`: {what}"
                );
            }
            other => panic!("expected InternalInvariant, got {other:?}"),
        }
    }
}
