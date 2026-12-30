//! Node arena abstraction for the AVL+ tree.
//!
//! Crate-private trait that decouples tree logic from storage backend.
//! Two implementations:
//! - `MemoryArena`: HashMap-backed, used by tests and genesis init.
//! - `CachedDiskArena`: Three-tier (dirty + LRU + redb), used in production.

use redb::ReadableDatabase;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::hash::BuildHasherDefault;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Instant;

use crossbeam_channel::Sender;
use ergo_primitives::digest::Digest32;
use lru::LruCache;
use redb::{Database, ReadOnlyTable, ReadableTable};

use super::node::{AvlNode, NodeId, NodeIdHasher, NodeMap, NodeSet};
use crate::store::AVL_NODES;

/// Minimal crate-private abstraction over node storage.
///
/// All reads return owned `AvlNode` (no references) to support
/// interior mutability in the disk-backed arena.
/// Internal trait — not part of public API. Exposed for integration tests only.
pub trait NodeArena {
    /// Get a node by ID. Returns None if not found.
    fn get(&self, id: NodeId) -> Option<AvlNode>;

    /// Store a node (insert or overwrite).
    fn put(&mut self, id: NodeId, node: AvlNode);

    /// Remove a node from the arena.
    fn remove(&mut self, id: NodeId);

    /// Check if a node exists.
    fn contains(&self, id: NodeId) -> bool;

    /// Set a node's cached label (derived data, not a structural change).
    /// Uses interior mutability — takes &self, not &mut self.
    fn set_label(&self, id: NodeId, label: Digest32);

    /// Number of nodes currently in the arena.
    fn len(&self) -> usize;

    /// True when the arena has no known nodes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterate all nodes. Escape hatch for rare maintenance operations
    /// (genesis init, snapshot export). Materializes all nodes — violates
    /// the bounded-memory story while running.
    fn iter_all(&self) -> Vec<(NodeId, AvlNode)>;

    /// Flush dirty state once its bytes are (or will be) in redb.
    /// For MemoryArena: no-op. For CachedDiskArena: moves dirty → clean.
    ///
    /// `durability` says whether the caller has already written those
    /// bytes to redb or merely queued them — see [`CommitDurability`].
    /// Getting it wrong is a correctness bug, not a performance one: a
    /// clean node is evictable, and evicting a node redb does not yet
    /// hold makes the next cold read serve pre-commit bytes.
    fn commit(&mut self, durability: CommitDurability);

    /// Discard uncommitted state after a failed operation.
    /// For MemoryArena: no-op. For CachedDiskArena: clears dirty + clean.
    fn abort(&mut self);

    /// Take the set of node IDs whose labels were computed since last commit.
    /// Labels are derived cache data — they are written to redb in the same
    /// transaction as the block commit but are NOT part of the undo log.
    /// Safe to lose on abort (deterministically recomputable).
    fn take_label_dirty(&mut self) -> NodeSet;

    /// Total arena reads since last reset. Used by the K v2 read-count
    /// regression tests to prove `root_digest()` is O(1) and mutations read
    /// only the mutation path.
    fn read_count(&self) -> u64;

    /// Reset the read counter to zero.
    fn reset_read_count(&self);

    /// Bytes currently held in the clean LRU cache. Default 0 for arenas
    /// without a byte-budgeted cache (e.g. `MemoryArena`).
    fn cache_clean_bytes(&self) -> usize {
        0
    }

    /// Configured byte budget for the clean cache. Default 0 means
    /// unbudgeted / not applicable.
    fn cache_capacity_bytes(&self) -> usize {
        0
    }

    /// Change the byte budget of the clean cache. Nodes over a lower one are
    /// evicted. No-op for arenas without a budget.
    fn set_cache_capacity_bytes(&mut self, _bytes: usize) {}

    /// Number of nodes currently in the clean cache.
    fn cache_clean_len(&self) -> usize {
        0
    }

    /// Number of structurally modified (dirty) nodes pending commit.
    fn cache_dirty_len(&self) -> usize {
        0
    }

    /// Bytes held in the clean cache that redb does not hold yet, because
    /// the persist job carrying them has not committed. These are pinned
    /// against eviction, so this is the amount by which the cache may
    /// legitimately exceed its byte budget. Default 0.
    fn cache_unpersisted_bytes(&self) -> usize {
        0
    }

    /// Handle to the durable watermark this arena consults before
    /// releasing pins, for the persist pipeline to advance as jobs
    /// commit. `None` for arenas with no disk tier, which never pin.
    fn durable_seq_handle(&self) -> Option<Arc<AtomicU64>> {
        None
    }

    /// Open a snapshot read session for a bulk cold-read walk.
    ///
    /// While the returned guard is alive, every cache miss reads through
    /// one already-open redb read transaction and one already-open table
    /// handle instead of opening its own. Closing is by `Drop`.
    ///
    /// Arenas with no disk tier (e.g. [`MemoryArena`]) return an inert
    /// guard.
    fn begin_read_session(&self) -> ReadSession {
        ReadSession::inert()
    }

    /// Whether reading a node that is not cached waits for the disk, judged by
    /// the last such reads. Always false without a disk tier.
    fn reads_are_slow(&self) -> bool {
        false
    }

    /// The node, unless reading it would leave memory.
    fn get_cached(&self, id: NodeId) -> Option<AvlNode> {
        self.get(id)
    }

    /// Bring what is wanted below nodes that are not cached into the clean
    /// cache, reading in several threads. Only saves time: what this leaves
    /// out is read by [`Self::get`] as ever. Needs an open read session, and
    /// must not run between the changes of a block.
    fn load_below(&self, _wanted: Vec<(NodeId, Below)>) {}
}

/// What is wanted below a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Below {
    /// The leaves where these keys are or belong, ascending.
    Keys(Vec<[u8; 32]>),
    /// The last leaf.
    Last,
}

impl Below {
    /// Split what is wanted below an internal node among its children. A
    /// removed key equal to the separator also changes the leaf before it, the
    /// last one on the left.
    pub(crate) fn split(
        self,
        separator: &[u8; 32],
        left: NodeId,
        right: NodeId,
        mut push: impl FnMut(NodeId, Below),
    ) {
        match self {
            Below::Last => push(right, Below::Last),
            Below::Keys(mut keys) => {
                let above = keys.split_off(keys.partition_point(|key| key < separator));
                if !keys.is_empty() {
                    push(left, Below::Keys(keys));
                }
                if above.first() == Some(separator) {
                    push(left, Below::Last);
                }
                if !above.is_empty() {
                    push(right, Below::Keys(above));
                }
            }
        }
    }
}

// ============================================================================
// Commit durability
// ============================================================================

/// Whether the bytes being moved dirty → clean are already in redb.
///
/// The clean cache is evictable and its backstop is redb, so a clean node
/// is only sound once redb can serve it. The synchronous persist path
/// commits its write transaction before calling [`NodeArena::commit`] and
/// passes [`CommitDurability::Durable`]. The pipeline path only *queues* a
/// `PersistJob`, and the worker commits it later — it passes
/// [`CommitDurability::PendingJob`] so the arena can pin those nodes until
/// the job's commit is acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitDurability {
    /// Redb already holds these bytes; the nodes are immediately evictable.
    Durable,
    /// The bytes are in persist job `seq`, which has not committed yet.
    /// The nodes stay pinned until the durable watermark reaches `seq`.
    PendingJob(u64),
}

// ============================================================================
// Read sessions
// ============================================================================

/// The redb handles a read session keeps open.
///
/// Only the table is stored: `ReadOnlyTable` owns a clone of the
/// transaction's `Arc<TransactionGuard>`, so holding it pins the same
/// snapshot the originating `ReadTransaction` did.
type SessionTable = ReadOnlyTable<u64, &'static [u8]>;

/// What an open session holds: the table handle (which pins the redb
/// snapshot) and the durable watermark observed just before that snapshot
/// was opened. Every persist job at or below `durable_floor` is in the
/// snapshot; anything the worker commits later is not, and the arena keeps
/// those nodes pinned in cache for as long as the session lives.
struct SessionState {
    table: Arc<SessionTable>,
    durable_floor: u64,
}

/// Session state shared between an arena and its live [`ReadSession`].
///
/// Shared ownership (rather than a borrow of the arena) is what lets the
/// state-apply walk hold a session open across `&mut AvlTree` mutations:
/// the guard closes the session on drop without borrowing the tree.
type SessionSlot = Arc<Mutex<Option<SessionState>>>;

/// Lock a session slot, tolerating poisoning.
///
/// The slot holds a redb read handle and nothing else — a panic elsewhere
/// cannot leave it half-updated, so there is no invariant for poisoning to
/// protect.
fn lock_session(slot: &SessionSlot) -> MutexGuard<'_, Option<SessionState>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// RAII handle for an open snapshot read session.
///
/// A session pins one redb snapshot. On the persist-pipeline path that
/// snapshot can lag the committed database: `NodeArena::commit` is NOT the
/// redb write boundary there — it only queues a job, and the worker thread
/// commits it later and advances the durable watermark. Two rules keep a
/// lagging snapshot harmless:
///
/// * **Pin floor.** While a session is open, the arena releases no pin
///   for a job above the watermark it observed when the session opened
///   (`SessionState::durable_floor`). A node whose durable copy postdates
///   the snapshot therefore stays in the clean cache and is never read
///   from disk through the stale snapshot — neither missing (not yet in
///   the snapshot) nor stale (an in-place rewrite the snapshot predates).
/// * **Miss fallback.** A cache miss the session's table cannot serve is
///   retried on a fresh one-shot transaction, so the session is only ever
///   a fast path for reads that hit, never the authority on absence.
///
/// Callers still scope the guard to a single walk (one hydration, or one
/// block's pre-persist mutation walk): a session defers redb page reuse and
/// holds pins past their natural release for as long as it lives, and
/// [`NodeArena::commit`] / [`NodeArena::abort`] close any guard a panicking
/// walk leaked so neither cost outlives the block boundary.
#[must_use = "the read session closes as soon as the guard is dropped"]
pub struct ReadSession {
    slot: Option<SessionSlot>,
}

impl ReadSession {
    /// A guard that owns no session. Returned by arenas without a disk
    /// tier, and by a nested `begin_read_session` whose outer guard already
    /// owns the session.
    fn inert() -> Self {
        Self { slot: None }
    }
}

impl Drop for ReadSession {
    fn drop(&mut self) {
        if let Some(slot) = &self.slot {
            *lock_session(slot) = None;
        }
    }
}

// ============================================================================
// MemoryArena
// ============================================================================

/// HashMap-backed arena. Used by tests and genesis initialization.
pub struct MemoryArena {
    nodes: NodeMap<AvlNode>,
    /// Interior mutability for set_label (which takes &self).
    label_updates: RefCell<Vec<(NodeId, Digest32)>>,
    read_count: AtomicU64,
}

impl Default for MemoryArena {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryArena {
    pub fn new() -> Self {
        Self {
            nodes: NodeMap::default(),
            label_updates: RefCell::new(Vec::new()),
            read_count: AtomicU64::new(0),
        }
    }

    fn flush_labels(&mut self) {
        let updates = self.label_updates.get_mut();
        for (id, label) in updates.drain(..) {
            if let Some(node) = self.nodes.get_mut(&id) {
                match node {
                    AvlNode::Leaf { label: l, .. } => *l = Some(label),
                    AvlNode::Internal { label: l, .. } => *l = Some(label),
                }
            }
        }
    }
}

impl NodeArena for MemoryArena {
    fn get(&self, id: NodeId) -> Option<AvlNode> {
        self.read_count.fetch_add(1, Ordering::Relaxed);
        let node = self.nodes.get(&id)?.clone();
        let updates = self.label_updates.borrow();
        if updates.is_empty() {
            return Some(node);
        }
        for (uid, label) in updates.iter() {
            if *uid == id {
                let mut patched = node;
                match &mut patched {
                    AvlNode::Leaf { label: l, .. } => *l = Some(*label),
                    AvlNode::Internal { label: l, .. } => *l = Some(*label),
                }
                return Some(patched);
            }
        }
        Some(node)
    }

    fn put(&mut self, id: NodeId, node: AvlNode) {
        self.flush_labels();
        self.nodes.insert(id, node);
    }

    fn remove(&mut self, id: NodeId) {
        self.flush_labels();
        self.nodes.remove(&id);
    }

    fn contains(&self, id: NodeId) -> bool {
        self.nodes.contains_key(&id)
    }

    fn set_label(&self, id: NodeId, label: Digest32) {
        self.label_updates.borrow_mut().push((id, label));
    }

    fn len(&self) -> usize {
        self.nodes.len()
    }

    fn iter_all(&self) -> Vec<(NodeId, AvlNode)> {
        self.nodes.iter().map(|(&id, n)| (id, n.clone())).collect()
    }

    fn commit(&mut self, _durability: CommitDurability) {
        // No disk tier: nothing is ever read back from redb, so
        // durability of the caller's write is irrelevant here.
        self.flush_labels();
    }

    fn abort(&mut self) {
        self.label_updates.get_mut().clear();
    }

    fn take_label_dirty(&mut self) -> NodeSet {
        NodeSet::default() // MemoryArena applies labels inline, nothing to persist
    }

    fn read_count(&self) -> u64 {
        self.read_count.load(Ordering::Relaxed)
    }

    fn reset_read_count(&self) {
        self.read_count.store(0, Ordering::Relaxed);
    }
}

// ============================================================================
// CachedDiskArena
// ============================================================================

/// A node that cannot be read ends the walk with a panic (see
/// [`CachedDiskArena::load_from_redb`]), so the cause has to be in the log.
fn report_read_failure(error: &(dyn std::error::Error + 'static)) {
    crate::storage_observability::report_storage_failure(
        &crate::storage_observability::StorageFailureContext {
            subsystem: "state",
            component: "state_tree",
            database_path: None,
            operation: "read_node",
            best_full_block_height: None,
            best_header_height: None,
            attempted_height: None,
        },
        error,
    );
}

/// Approximate in-memory byte size of an AvlNode.
fn node_byte_size(node: &AvlNode) -> usize {
    match node {
        AvlNode::Leaf { value, .. } => {
            // key(32) + value.len() + next_key(32) + label(33) + overhead(~40)
            137 + value.len()
        }
        AvlNode::Internal { .. } => {
            // key(32) + left(8) + right(8) + balance(1) + label(33) + overhead(~40)
            122
        }
    }
}

/// Apply a label to a node in-place.
fn apply_label(node: &mut AvlNode, label: Digest32) {
    match node {
        AvlNode::Leaf { label: l, .. } => *l = Some(label),
        AvlNode::Internal { label: l, .. } => *l = Some(label),
    }
}

/// Disk-backed node arena with byte-budgeted LRU cache and non-evictable dirty map.
///
/// Three-tier storage:
/// 1. `dirty` (HashMap) — structurally modified nodes, non-evictable until commit/abort.
/// 2. `clean_cache` (LruCache) — recently read committed nodes, byte-budgeted LRU eviction.
/// 3. redb `AVL_NODES` table — all committed nodes, authoritative on cache miss.
///
/// Lookup order: dirty → clean_cache → redb.
///
/// CONCURRENCY: Owned exclusively by StateStore on the state-application
/// thread. Must NOT be shared with concurrent validation or mempool workers.
/// Use a separate SnapshotReader for concurrent UTXO reads.
pub struct CachedDiskArena {
    /// Structurally modified nodes — non-evictable until commit/abort.
    dirty: RefCell<NodeMap<AvlNode>>,
    /// IDs of nodes removed from the tree this block (in dirty or was in clean).
    /// Tracked so that `contains()` returns false for removed nodes even though
    /// they still exist in redb.
    removed: RefCell<NodeSet>,
    /// Clean committed nodes — byte-budgeted LRU eviction to redb.
    clean_cache: RefCell<LruCache<NodeId, AvlNode, BuildHasherDefault<NodeIdHasher>>>,
    /// Redb handle for cold reads.
    db: Arc<Database>,
    /// Open read session, if a `ReadSession` guard is currently alive.
    session: SessionSlot,
    /// Byte budget for the clean cache only.
    byte_budget: usize,
    clean_bytes: Cell<usize>,
    /// Clean nodes whose bytes redb does not hold yet: node id → the
    /// persist job sequence carrying them, and their cached byte size.
    /// Pinned against eviction until `durable_seq` reaches that sequence.
    /// Empty on the synchronous persist path.
    unpersisted: RefCell<NodeMap<(u64, usize)>>,
    /// The same pins indexed by job: sequence → node ids pinned to it.
    /// Releasing job `s` pops exactly the buckets `<= s` instead of
    /// walking every pin. An id rewritten by a later job leaves a stale
    /// entry in its old bucket; the release step ignores it by checking
    /// the id's current sequence in `unpersisted`.
    pins_by_job: RefCell<BTreeMap<u64, Vec<NodeId>>>,
    /// Running sum of the sizes in `unpersisted`, so the hot eviction
    /// path can tell "nothing is evictable" without walking the map.
    unpersisted_bytes: Cell<usize>,
    /// Sequence number of the last persist job whose redb commit
    /// completed. Written by the persist worker, read here. Monotonic;
    /// stays 0 when no pipeline is attached (and then nothing is ever
    /// pinned, because commits pass `Durable`).
    durable_seq: Arc<AtomicU64>,
    /// True while the pin set is holding the cache over budget. Latches
    /// so the warning fires on entering that state, not once per insert.
    overrun_logged: Cell<bool>,
    /// Nodes with newly-computed labels (derived cache, not in undo log).
    label_dirty: RefCell<NodeSet>,
    read_count: AtomicU64,
    /// Running mean of the time one read from redb takes, in nanoseconds.
    read_nanos: Cell<u64>,
}

/// Reads that take longer than this on average come from the disk. One from
/// the page cache takes a few microseconds.
const SLOW_READ_NANOS: u64 = 25_000;

type ReadTask = Box<dyn FnOnce() + Send>;

/// Threads for [`CachedDiskArena::load_below`]. They wait for the disk nearly
/// all the time, so there can be more of them than processors. Started when
/// reads turn out to be slow for the first time.
static READERS: LazyLock<Sender<ReadTask>> = LazyLock::new(|| {
    let (tx, rx) = crossbeam_channel::unbounded::<ReadTask>();
    for n in 0..16 {
        let rx = rx.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("state-read-{n}"))
            .stack_size(512 << 10)
            .spawn(move || {
                for task in rx {
                    // A damaged row ends the task. The walk that needs the
                    // node meets it again and reports it.
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task));
                }
            });
        if let Err(error) = spawned {
            tracing::warn!(%error, "cannot start a thread that reads state nodes ahead");
        }
    }
    tx
});

// Send: yes, Sync: no.
// CachedDiskArena uses `RefCell` for interior mutation, which forbids
// shared (`&self`) cross-thread access. Owning the arena IS safe to
// move between threads (e.g. spawning the node action loop with
// `tokio::spawn`); all interior types (HashMap, LruCache, redb's
// Database/ReadTransaction, AtomicU64, Cell) are themselves `Send`.
// The `+ Send` bound on `Box<dyn NodeArena + Send>` in `AvlTree`
// surfaces this.

impl CachedDiskArena {
    /// Create a new disk-backed arena.
    ///
    /// `byte_budget`: max bytes for the clean LRU cache (dirty map is unbounded
    /// but small — bounded by per-block mutation count).
    pub fn new(db: Arc<Database>, byte_budget: usize) -> Self {
        Self {
            dirty: RefCell::new(NodeMap::default()),
            removed: RefCell::new(NodeSet::default()),
            // The byte budget is the only bound on the clean cache:
            // `enforce_budget` evicts by LRU until `clean_bytes <=
            // byte_budget`, so an item cap would be a second, redundant
            // one. `unbounded` starts from an empty table that grows
            // geometrically with occupancy instead of pre-allocating a
            // slot per ~100 budgeted bytes — a 1 GiB budget used to
            // reserve ~10.7M slots up front and fault them in cold.
            clean_cache: RefCell::new(LruCache::unbounded_with_hasher(Default::default())),
            db,
            session: SessionSlot::default(),
            byte_budget,
            clean_bytes: Cell::new(0),
            unpersisted: RefCell::new(NodeMap::default()),
            pins_by_job: RefCell::new(BTreeMap::new()),
            unpersisted_bytes: Cell::new(0),
            durable_seq: Arc::new(AtomicU64::new(0)),
            overrun_logged: Cell::new(false),
            label_dirty: RefCell::new(NodeSet::default()),
            read_count: AtomicU64::new(0),
            read_nanos: Cell::new(0),
        }
    }

    /// Count `reads` reads that took `nanos` on average into the running mean.
    fn note_read_time(&self, nanos: u64, reads: usize) {
        let weight = reads.min(8) as u64;
        self.read_nanos
            .set((self.read_nanos.get() * (16 - weight) + nanos * weight) / 16);
    }

    /// Close any open read session. Called at the commit/abort boundary,
    /// past which a session's snapshot would be stale.
    fn clear_session(&self) {
        *lock_session(&self.session) = None;
    }

    /// Access the set of nodes whose labels were computed (for persist_apply).
    pub fn take_label_dirty(&self) -> NodeSet {
        std::mem::take(&mut *self.label_dirty.borrow_mut())
    }

    /// Drop pins whose persist job has since committed.
    ///
    /// Check the oldest pin bucket before splitting off durable jobs,
    /// without scanning the pins still held. `commit` can register more
    /// pins for a job after an earlier insertion observed its ack, so an
    /// unchanged watermark does not imply there is nothing to release.
    fn release_durable_pins(&self) {
        let mut durable = self.durable_seq.load(Ordering::Acquire);
        // An open read session pins its snapshot; nodes made durable after
        // that snapshot must stay in cache until it closes (see
        // [`ReadSession`]), so the release floor is the watermark the
        // session opened on.
        if let Some(session) = lock_session(&self.session).as_ref() {
            durable = durable.min(session.durable_floor);
        }
        let mut by_job = self.pins_by_job.borrow_mut();
        if by_job
            .first_key_value()
            .is_none_or(|(&seq, _)| seq > durable)
        {
            return;
        }
        // Buckets strictly above the watermark stay; everything else is
        // durable now.
        let still_pending = by_job.split_off(&durable.saturating_add(1));
        let released = std::mem::replace(&mut *by_job, still_pending);
        drop(by_job);

        let mut unpersisted = self.unpersisted.borrow_mut();
        let mut freed = 0usize;
        for (seq, ids) in released {
            for id in ids {
                // A rewrite by a later job re-pinned this id under a newer
                // sequence; that bucket entry is the live one, this one
                // is stale and must not release it.
                if let Some(&(current_seq, size)) = unpersisted.get(&id) {
                    if current_seq == seq {
                        unpersisted.remove(&id);
                        freed += size;
                    }
                }
            }
        }
        self.unpersisted_bytes
            .set(self.unpersisted_bytes.get().saturating_sub(freed));
        if unpersisted.is_empty() {
            self.overrun_logged.set(false);
        }
    }

    /// Drop the pin on `id`, if it had one. Called when a node leaves the
    /// clean cache by mutation or removal rather than by eviction.
    fn unpin(&self, id: NodeId) {
        if let Some((_seq, size)) = self.unpersisted.borrow_mut().remove(&id) {
            self.unpersisted_bytes
                .set(self.unpersisted_bytes.get().saturating_sub(size));
        }
    }

    /// Load a node from redb. Uses the open session's table if there is
    /// one; a miss there is retried on a fresh snapshot, so a session that
    /// lags the persist worker can never turn a present node into `None`.
    fn load_from_redb(&self, id: NodeId) -> Option<AvlNode> {
        let session = lock_session(&self.session);
        if let Some(state) = session.as_ref() {
            if let Some(node) = Self::read_node_from_table(&state.table, id) {
                return Some(node);
            }
        }
        drop(session);
        // No session, or the session's snapshot predates this node — open
        // a one-shot read transaction and table.
        let table = self
            .db
            .begin_read()
            .map_err(|e| report_read_failure(&e))
            .ok()?
            .open_table(AVL_NODES)
            .map_err(|e| report_read_failure(&e))
            .ok()?;
        Self::read_node_from_table(&table, id)
    }

    fn read_node_from_table(table: &SessionTable, id: NodeId) -> Option<AvlNode> {
        let guard = table.get(id).map_err(|e| report_read_failure(&e)).ok()??;
        // Corrupt persisted bytes are unrecoverable here. The
        // `NodeArena::get` contract returns `Option<AvlNode>` (None =
        // missing), so we fail loud rather than silently masking
        // corruption as a cache miss — the digest invariant would
        // diverge if we returned None for a present-but-corrupt row.
        Some(
            crate::store::node_from_bytes(guard.value())
                .expect("avl arena: node_from_bytes failed on persisted bytes"),
        )
    }

    /// Evict LRU entries from clean_cache until clean_bytes <= byte_budget,
    /// skipping nodes redb cannot serve yet.
    ///
    /// A pinned node (one whose persist job has not committed) is never
    /// evicted: its only copy outside the in-flight job is right here, so
    /// dropping it would make the next cold read fall through to redb and
    /// return pre-commit bytes — or nothing at all, for a node created in
    /// the window. When the pins alone exceed the budget the cache
    /// deliberately over-runs; that over-run is bounded by the persist
    /// queue (`queue_depth` jobs x one block's structural writes), because
    /// the job channel is bounded and blocks the applier when full.
    fn enforce_budget(&self) {
        self.release_durable_pins();
        let bytes_before = self.clean_bytes.get();
        if bytes_before <= self.byte_budget {
            return;
        }
        // Fast path for the fully-pinned state: nothing here can be
        // evicted, so skip cycling the whole cache through `held`.
        if self.unpersisted_bytes.get() >= bytes_before {
            self.log_pin_overrun(bytes_before);
            return;
        }

        let unpersisted = self.unpersisted.borrow();
        let mut cache = self.clean_cache.borrow_mut();
        let mut bytes = bytes_before;
        // Walk from the LRU end. A pinned victim is promoted to the MRU
        // end in place (no pop/re-put, no allocation) so it is not
        // re-examined until it ages out again; `pinned_seen` bounds the
        // walk at one pass over the cache when everything left is pinned.
        let mut pinned_seen = 0usize;
        while bytes > self.byte_budget {
            let Some((&id, _)) = cache.peek_lru() else {
                break;
            };
            if unpersisted.contains_key(&id) {
                pinned_seen += 1;
                if pinned_seen >= cache.len() {
                    break;
                }
                cache.promote(&id);
                continue;
            }
            let Some((_, node)) = cache.pop_lru() else {
                break;
            };
            bytes -= node_byte_size(&node);
        }
        self.clean_bytes.set(bytes);
        drop(cache);
        drop(unpersisted);
        if bytes > self.byte_budget {
            self.log_pin_overrun(bytes);
        }
    }

    /// Warn once per over-run episode that pins are holding the clean
    /// cache above its byte budget. Latched by `overrun_logged` so a
    /// stalled persist worker produces one line, not one per insert.
    fn log_pin_overrun(&self, bytes: usize) {
        if self.overrun_logged.replace(true) {
            return;
        }
        tracing::warn!(
            clean_bytes = bytes,
            byte_budget = self.byte_budget,
            unpersisted_bytes = self.unpersisted_bytes.get(),
            unpersisted_nodes = self.unpersisted.borrow().len(),
            "avl arena: clean cache over budget — persist jobs have not \
             committed, so their nodes cannot be evicted",
        );
    }

    /// Move a committed node into the clean cache, pinning it to its
    /// persist job when that job was pending at the start of `commit`.
    fn insert_committed(&mut self, id: NodeId, node: AvlNode, pin_to_seq: Option<u64>) {
        if let Some(seq) = pin_to_seq {
            let size = node_byte_size(&node);
            // A re-write in a later job supersedes the earlier pin;
            // only the delta in size is added to the running total.
            // The earlier bucket entry goes stale and is skipped at
            // release because the id's sequence no longer matches.
            let prev = self
                .unpersisted
                .get_mut()
                .insert(id, (seq, size))
                .map_or(0, |(_, old_size)| old_size);
            self.pins_by_job.get_mut().entry(seq).or_default().push(id);
            self.unpersisted_bytes
                .set(self.unpersisted_bytes.get() + size - prev);
        }
        self.insert_clean(id, node);
    }

    /// Insert a node into the clean cache, enforcing the byte budget.
    fn insert_clean(&self, id: NodeId, node: AvlNode) {
        let size = node_byte_size(&node);
        let mut cache = self.clean_cache.borrow_mut();
        let replaced = cache.put(id, node).map_or(0, |old| node_byte_size(&old));
        self.clean_bytes
            .set(self.clean_bytes.get() + size - replaced);
        drop(cache);
        self.enforce_budget();
    }
}

impl NodeArena for CachedDiskArena {
    fn get(&self, id: NodeId) -> Option<AvlNode> {
        self.read_count.fetch_add(1, Ordering::Relaxed);
        // 1. Check dirty map. It holds no removed node.
        if let Some(node) = self.dirty.borrow().get(&id) {
            return Some(node.clone());
        }
        if self.removed.borrow().contains(&id) {
            return None;
        }
        // 2. Check clean cache.
        {
            let mut cache = self.clean_cache.borrow_mut();
            if let Some(node) = cache.get(&id) {
                return Some(node.clone());
            }
        }
        // 3. Fall through to redb.
        let started = Instant::now();
        let node = self.load_from_redb(id)?;
        self.note_read_time(started.elapsed().as_nanos() as u64, 1);
        // Insert into clean cache for future reads.
        self.insert_clean(id, node.clone());
        Some(node)
    }

    fn put(&mut self, id: NodeId, node: AvlNode) {
        // A dirty node is in none of the other places.
        if let Some(dirty) = self.dirty.get_mut().get_mut(&id) {
            *dirty = node;
            return;
        }
        // Remove from removed set if present (node is being re-inserted).
        self.removed.get_mut().remove(&id);
        // Leaving the clean cache for the dirty map: the pin (if any) is
        // released here and re-taken by the next `commit`, which knows the
        // job sequence the new bytes will travel in.
        self.unpin(id);
        // Remove from clean cache — node is now dirty.
        if let Some(old) = self.clean_cache.get_mut().pop(&id) {
            let bytes = self.clean_bytes.get();
            self.clean_bytes
                .set(bytes.saturating_sub(node_byte_size(&old)));
        }
        self.dirty.get_mut().insert(id, node);
    }

    fn remove(&mut self, id: NodeId) {
        self.dirty.get_mut().remove(&id);
        self.unpin(id);
        if let Some(old) = self.clean_cache.get_mut().pop(&id) {
            let bytes = self.clean_bytes.get();
            self.clean_bytes
                .set(bytes.saturating_sub(node_byte_size(&old)));
        }
        self.removed.get_mut().insert(id);
    }

    fn contains(&self, id: NodeId) -> bool {
        if self.removed.borrow().contains(&id) {
            return false;
        }
        if self.dirty.borrow().contains_key(&id) {
            return true;
        }
        if self.clean_cache.borrow_mut().contains(&id) {
            return true;
        }
        // Fall through to redb.
        self.load_from_redb(id).is_some()
    }

    fn set_label(&self, id: NodeId, label: Digest32) {
        // Try dirty first.
        {
            let mut dirty = self.dirty.borrow_mut();
            if let Some(node) = dirty.get_mut(&id) {
                apply_label(node, label);
                self.label_dirty.borrow_mut().insert(id);
                return;
            }
        }
        // Try clean cache.
        {
            let mut cache = self.clean_cache.borrow_mut();
            if let Some(node) = cache.get_mut(&id) {
                apply_label(node, label);
                self.label_dirty.borrow_mut().insert(id);
            }
        }
        // Node is not cached — label will be computed again on next access.
        // This is a no-op, which is correct: labels are derived data.
    }

    fn len(&self) -> usize {
        // Approximate: dirty + clean (doesn't count redb-only nodes).
        self.dirty.borrow().len() + self.clean_cache.borrow_mut().len()
    }

    fn iter_all(&self) -> Vec<(NodeId, AvlNode)> {
        // Escape hatch: iterate redb + overlay dirty.
        let mut result = NodeMap::default();
        // Load all from redb.
        if let Ok(txn) = self.db.begin_read() {
            if let Ok(table) = txn.open_table(AVL_NODES) {
                if let Ok(iter) = table.iter() {
                    for (k, v) in iter.flatten() {
                        let id = k.value();
                        // Same loud-fail policy as `read_node_from_txn`:
                        // `iter_all` is a diagnostic / genesis-init / snapshot
                        // escape hatch, not a hot path; corrupt rows would
                        // leave the snapshot or genesis seed silently wrong.
                        let node = crate::store::node_from_bytes(v.value()).expect(
                            "avl arena iter_all: node_from_bytes failed on persisted bytes",
                        );
                        result.insert(id, node);
                    }
                }
            }
        }
        // Overlay dirty nodes (current uncommitted state).
        for (id, node) in self.dirty.borrow().iter() {
            result.insert(*id, node.clone());
        }
        // Remove nodes that were deleted this block.
        for id in self.removed.borrow().iter() {
            result.remove(id);
        }
        result.into_iter().collect()
    }

    fn commit(&mut self, durability: CommitDurability) {
        // A session is walk-scoped; a guard leaked by a panicking walk
        // must not carry its pin floor and snapshot past the block
        // boundary, so close it here.
        self.clear_session();
        // Move dirty → clean. On the synchronous path redb already holds
        // these bytes; on the pipeline path it does not yet, so each node
        // is pinned to the job that carries it and stays unevictable until
        // that job's commit is acknowledged.
        let pin_to_seq = match durability {
            CommitDurability::Durable => None,
            // Already acknowledged between the send and this call — the
            // nodes are durable, so pinning them would be pure overhead.
            CommitDurability::PendingJob(seq)
                if seq <= self.durable_seq.load(Ordering::Acquire) =>
            {
                None
            }
            CommitDurability::PendingJob(seq) => Some(seq),
        };
        let dirty = std::mem::take(self.dirty.get_mut());
        for (id, node) in dirty {
            self.insert_committed(id, node, pin_to_seq);
        }
        // Clear removed set. Deleted nodes are unreachable from the root
        // and `next_id` never recycles an id (`AvlTree::allocate`), so a
        // deletion still in flight cannot be observed as a resurrected
        // node the way a stale write could.
        self.removed.get_mut().clear();
        self.label_dirty.get_mut().clear();
    }

    fn abort(&mut self) {
        self.clear_session();
        self.dirty.get_mut().clear();
        self.removed.get_mut().clear();
        self.clean_cache.get_mut().clear();
        self.clean_bytes.set(0);
        // The clean cache is gone, so there is nothing left to pin.
        // Callers must flush the persist pipeline before aborting — the
        // rebuild that follows reads redb, which lags any in-flight job.
        self.unpersisted.get_mut().clear();
        self.pins_by_job.get_mut().clear();
        self.unpersisted_bytes.set(0);
        self.overrun_logged.set(false);
        self.label_dirty.get_mut().clear();
    }

    fn take_label_dirty(&mut self) -> NodeSet {
        std::mem::take(self.label_dirty.get_mut())
    }

    fn read_count(&self) -> u64 {
        self.read_count.load(Ordering::Relaxed)
    }

    fn reset_read_count(&self) {
        self.read_count.store(0, Ordering::Relaxed);
    }

    fn cache_clean_bytes(&self) -> usize {
        self.clean_bytes.get()
    }

    fn cache_capacity_bytes(&self) -> usize {
        self.byte_budget
    }

    fn set_cache_capacity_bytes(&mut self, bytes: usize) {
        let lower = bytes < self.byte_budget;
        self.byte_budget = bytes;
        self.enforce_budget();
        if lower {
            // The table of a cache does not get smaller with it. `resize` is
            // what the crate offers to shrink it; the bound stays far away.
            let cache = self.clean_cache.get_mut();
            let unbounded = if cache.cap() == NonZeroUsize::MAX {
                NonZeroUsize::new(usize::MAX - 1).expect("not zero")
            } else {
                NonZeroUsize::MAX
            };
            cache.resize(unbounded);
        }
    }

    fn cache_clean_len(&self) -> usize {
        self.clean_cache.borrow().len()
    }

    fn cache_dirty_len(&self) -> usize {
        self.dirty.borrow().len()
    }

    fn cache_unpersisted_bytes(&self) -> usize {
        // Pins are released lazily on the eviction path; settle them here
        // so the gauge reports what is pinned NOW, not what was pinned at
        // the last budget enforcement (a flushed pipeline must read 0).
        //
        // Borrow rule: this takes `pins_by_job` and `unpersisted` mutably
        // through the `RefCell`s. It must not be called while `commit`,
        // `put`, `remove` or `abort` hold `get_mut` on those maps — the
        // arena is single-threaded and those never call back into the
        // gauge, so the invariant is structural, but a new caller inside
        // one of them would panic on the `RefCell`.
        self.release_durable_pins();
        self.unpersisted_bytes.get()
    }

    fn durable_seq_handle(&self) -> Option<Arc<AtomicU64>> {
        Some(Arc::clone(&self.durable_seq))
    }

    fn begin_read_session(&self) -> ReadSession {
        let mut slot = lock_session(&self.session);
        if slot.is_some() {
            // Already inside a session. The outer guard owns it; an inner
            // guard that closed it on drop would silently downgrade the
            // rest of the outer walk back to one-shot transactions.
            return ReadSession::inert();
        }
        // A session is a pure optimization: if redb declines to open the
        // transaction or the table, fall back to per-read transactions
        // rather than failing the walk.
        // Read the watermark BEFORE opening the snapshot: the worker
        // commits a job and then publishes its seq (release), so a
        // snapshot opened after an acquire load of `n` contains every job
        // <= n. Jobs above the floor may or may not be in the snapshot,
        // which is exactly why their pins are held for the session's life.
        let durable_floor = self.durable_seq.load(Ordering::Acquire);
        let Ok(txn) = self.db.begin_read() else {
            return ReadSession::inert();
        };
        let Ok(table) = txn.open_table(AVL_NODES) else {
            return ReadSession::inert();
        };
        *slot = Some(SessionState {
            table: Arc::new(table),
            durable_floor,
        });
        ReadSession {
            slot: Some(Arc::clone(&self.session)),
        }
    }

    fn reads_are_slow(&self) -> bool {
        self.read_nanos.get() > SLOW_READ_NANOS
    }

    fn get_cached(&self, id: NodeId) -> Option<AvlNode> {
        if self.removed.borrow().contains(&id) {
            return None;
        }
        if let Some(node) = self.dirty.borrow().get(&id) {
            return Some(node.clone());
        }
        self.clean_cache.borrow_mut().get(&id).cloned()
    }

    fn load_below(&self, wanted: Vec<(NodeId, Below)>) {
        // One read after the other is as fast.
        if wanted.len() < 2 {
            return;
        }
        // A node that is not cached is read through the session's snapshot, as
        // in `load_from_redb`. The snapshot is current for everything below it
        // too: a change to a node changes its parent, which holds its label,
        // so the parent of a node that is still to be written is as well, and
        // that one would be cached.
        let table = match lock_session(&self.session).as_ref() {
            Some(state) => Arc::clone(&state.table),
            None => return,
        };
        let (tx, rx) = crossbeam_channel::unbounded();
        for (id, below) in wanted {
            let (table, tx) = (Arc::clone(&table), tx.clone());
            let task = move || {
                let started = Instant::now();
                let mut nodes = Vec::new();
                let mut open = vec![(id, below)];
                while let Some((id, below)) = open.pop() {
                    let Some(node) = Self::read_node_from_table(&table, id) else {
                        continue;
                    };
                    if let AvlNode::Internal {
                        key, left, right, ..
                    } = &node
                    {
                        below.split(key, *left, *right, |id, below| open.push((id, below)));
                    }
                    nodes.push((id, node));
                }
                let _ = tx.send((nodes, started.elapsed()));
            };
            if READERS.send(Box::new(task)).is_err() {
                return;
            }
        }
        // Ends when the last task has dropped its sender.
        drop(tx);
        for (nodes, elapsed) in rx {
            if !nodes.is_empty() {
                let nanos = elapsed.as_nanos() as u64 / nodes.len() as u64;
                self.note_read_time(nanos, nodes.len());
            }
            for (id, node) in nodes {
                if !self.clean_cache.borrow().contains(&id) {
                    self.insert_clean(id, node);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avl::tree::AvlTree;
    use redb::Database;
    use std::ops::Range;
    use tempfile::TempDir;

    // ----- helpers -----

    /// A leaf whose value encodes `tag`, so a read can be attributed to the
    /// snapshot it came from.
    fn leaf(tag: u8) -> AvlNode {
        AvlNode::Leaf {
            key: [tag; 32],
            value: vec![tag; 8],
            next_key: [0xFF; 32],
            label: None,
        }
    }

    fn leaf_tag(node: &AvlNode) -> u8 {
        match node {
            AvlNode::Leaf { value, .. } => value[0],
            AvlNode::Internal { .. } => panic!("expected a leaf"),
        }
    }

    /// Persist `(id, leaf(tag))` for every pair into a committed `AVL_NODES`.
    fn persist(db: &Database, nodes: &[(NodeId, u8)]) {
        let txn = crate::begin_write_qr(db).expect("begin write");
        {
            let mut table = txn.open_table(AVL_NODES).expect("open avl_nodes");
            for (id, tag) in nodes {
                table
                    .insert(*id, crate::store::node_to_bytes(&leaf(*tag)).as_slice())
                    .expect("insert node");
            }
        }
        txn.commit().expect("commit");
    }

    fn fixture(nodes: &[(NodeId, u8)]) -> (TempDir, Arc<Database>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(Database::create(dir.path().join("arena.redb")).expect("create redb"));
        persist(&db, nodes);
        (dir, db)
    }

    impl CachedDiskArena {
        fn session_is_open(&self) -> bool {
            lock_session(&self.session).is_some()
        }
    }

    fn key(index: u32) -> [u8; 32] {
        *ergo_primitives::digest::blake2b256(&index.to_be_bytes()).as_bytes()
    }

    /// A tree of `keys` in a database, opened with an empty cache.
    fn stored_tree(keys: Range<u32>, nanos_per_read: u64) -> (TempDir, AvlTree) {
        let mut tree = AvlTree::new();
        for index in keys {
            tree.insert(key(index), vec![index as u8; 40]);
        }
        let (dir, db) = fixture(&[]);
        let txn = crate::begin_write_qr(&db).unwrap();
        {
            let mut table = txn.open_table(AVL_NODES).unwrap();
            for (id, node) in tree.all_nodes() {
                table
                    .insert(id, crate::store::node_to_bytes(&node).as_slice())
                    .unwrap();
            }
        }
        txn.commit().unwrap();
        let arena = CachedDiskArena::new(db, 16 << 20);
        arena.read_nanos.set(nanos_per_read);
        let tree = AvlTree::new_with_arena(
            Box::new(arena),
            tree.root_id(),
            tree.tree_height(),
            tree.next_id(),
            tree.root_label(),
        );
        (dir, tree)
    }

    // ----- happy path -----

    #[test]
    fn loaded_paths_hold_what_a_block_reads_and_change_no_result() {
        let slow = 10 * SLOW_READ_NANOS;
        let (_a, mut loaded) = stored_tree(0..4000, slow);
        let (_b, mut plain) = stored_tree(0..4000, 0);
        // The first read is one alone; the others are loaded below the root.
        loaded.lookup(&key(0));
        let removed: Vec<_> = (0..200).map(|i| key(i * 7)).collect();
        let inserted: Vec<_> = (5000..5100).map(key).collect();
        let all = [removed.clone(), inserted.clone(), vec![key(9999)]].concat();
        loaded.load_paths(all.clone());
        let cached = loaded.arena_cache_clean_len();
        assert!(cached > 1500, "{cached} nodes");
        for key in &all {
            assert_eq!(loaded.lookup(key), plain.lookup(key));
        }
        assert_eq!(
            loaded.arena_cache_clean_len(),
            cached,
            "every node on the way was loaded"
        );
        for key in &removed {
            assert_eq!(loaded.remove(key), plain.remove(key));
        }
        for key in inserted {
            assert_eq!(loaded.insert(key, vec![1; 9]), None);
            assert_eq!(plain.insert(key, vec![1; 9]), None);
        }
        assert_eq!(loaded.root_digest(), plain.root_digest());
        assert_eq!(loaded.root_digest(), loaded.forced_full_recompute_digest());
    }

    #[test]
    fn nothing_is_loaded_ahead_while_reads_are_fast() {
        let (_dir, tree) = stored_tree(0..100, 0);
        tree.load_paths((0..100).map(key).collect());
        assert_eq!(tree.arena_cache_clean_len(), 0);
    }

    #[test]
    fn loading_ahead_keeps_the_nodes_of_pending_jobs() {
        let slow = 10 * SLOW_READ_NANOS;
        let (_dir, mut tree) = stored_tree(0..1000, slow);
        tree.lookup(&key(0));
        // Changed by a block whose job is not committed: redb has the old
        // nodes, the cache the new ones.
        for index in 0..50 {
            tree.remove(&key(index)).unwrap();
            tree.insert(key(index), vec![0xEE; 5]);
        }
        tree.take_change_log();
        tree.arena_commit(CommitDurability::PendingJob(1));
        tree.load_paths((0..1000).map(key).collect());
        for index in 0..1000 {
            let expected = if index < 50 {
                vec![0xEE; 5]
            } else {
                vec![index as u8; 40]
            };
            assert_eq!(tree.lookup(&key(index)), Some(expected), "{index}");
        }
    }

    #[test]
    fn pending_job_ack_during_node_registration_releases_all_pins() {
        for budget in [0, 1024] {
            let (_dir, db) = fixture(&[]);
            let mut arena = CachedDiskArena::new(Arc::clone(&db), budget);

            // `commit` captures this once before iterating over dirty nodes.
            let pin_to_seq = Some(1);
            arena.insert_committed(1, leaf(0xA1), pin_to_seq);
            assert!(arena.cache_unpersisted_bytes() > 0);
            assert_eq!(arena.cache_clean_len(), 1);

            // The worker commits the entire job between node insertions.
            persist(&db, &[(1, 0xA1), (2, 0xA2), (3, 0xA3)]);
            arena.durable_seq.store(1, Ordering::Release);
            arena.insert_committed(2, leaf(0xA2), pin_to_seq);
            assert_eq!(arena.cache_unpersisted_bytes(), 0);

            // The next iteration registers another pin for the same job,
            // after budget enforcement has already observed its ack.
            // No further job or watermark advance is needed to release it.
            arena.insert_committed(3, leaf(0xA3), pin_to_seq);
            assert_eq!(arena.cache_unpersisted_bytes(), 0);
            assert!(arena.cache_clean_bytes() <= budget);
            assert_eq!(leaf_tag(&arena.get(3).expect("durable node")), 0xA3);
        }
    }

    #[test]
    fn read_session_cold_reads_match_sessionless_reads() {
        let (_dir, db) = fixture(&[(1, 0xA1), (2, 0xA2), (3, 0xA3)]);

        let sessionless = CachedDiskArena::new(Arc::clone(&db), 0);
        let expected: Vec<u8> = (1..=3)
            .map(|id| leaf_tag(&sessionless.get(id).expect("cold read")))
            .collect();

        let arena = CachedDiskArena::new(Arc::clone(&db), 0);
        let session = arena.begin_read_session();
        let observed: Vec<u8> = (1..=3)
            .map(|id| leaf_tag(&arena.get(id).expect("cold read in session")))
            .collect();
        drop(session);

        assert_eq!(observed, expected);
    }

    #[test]
    fn read_session_missing_node_returns_none() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let arena = CachedDiskArena::new(Arc::clone(&db), 0);
        let _session = arena.begin_read_session();
        assert!(arena.get(99).is_none());
    }

    // ----- session lifecycle -----

    #[test]
    fn read_session_closes_when_guard_drops() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let arena = CachedDiskArena::new(db, 0);
        let session = arena.begin_read_session();
        assert!(arena.session_is_open());
        drop(session);
        assert!(!arena.session_is_open());
    }

    #[test]
    fn read_session_nested_guard_drop_leaves_outer_session_open() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let arena = CachedDiskArena::new(db, 0);
        let outer = arena.begin_read_session();
        let inner = arena.begin_read_session();
        drop(inner);
        assert!(
            arena.session_is_open(),
            "an inner guard must not close the session its outer guard owns"
        );
        drop(outer);
        assert!(!arena.session_is_open());
    }

    #[test]
    fn arena_commit_closes_leaked_read_session() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let mut arena = CachedDiskArena::new(db, 1 << 20);
        std::mem::forget(arena.begin_read_session());
        assert!(arena.session_is_open());
        arena.commit(CommitDurability::Durable);
        assert!(!arena.session_is_open());
    }

    #[test]
    fn arena_abort_closes_leaked_read_session() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let mut arena = CachedDiskArena::new(db, 1 << 20);
        std::mem::forget(arena.begin_read_session());
        assert!(arena.session_is_open());
        arena.abort();
        assert!(!arena.session_is_open());
    }

    // ----- clean-cache sizing -----

    /// The byte budget is the only bound: with no item cap in play, a
    /// budget sized for three leaves holds exactly three however many
    /// nodes are read through it.
    #[test]
    fn clean_cache_evicts_on_byte_budget_not_item_count() {
        let nodes: Vec<(NodeId, u8)> = (1..=10u64).map(|id| (id, id as u8)).collect();
        let (_dir, db) = fixture(&nodes);
        let three_leaves = 3 * node_byte_size(&leaf(1));

        let arena = CachedDiskArena::new(db, three_leaves);
        assert_eq!(
            arena.cache_clean_len(),
            0,
            "a freshly built cache holds nothing"
        );
        for (id, _) in &nodes {
            arena.get(*id).expect("cold read");
        }

        assert_eq!(arena.cache_clean_len(), 3);
        assert!(arena.cache_clean_bytes() <= three_leaves);
    }

    #[test]
    fn clean_cache_occupancy_grows_only_with_reads() {
        let nodes: Vec<(NodeId, u8)> = (1..=10u64).map(|id| (id, id as u8)).collect();
        let (_dir, db) = fixture(&nodes);

        // A budget far larger than the working set: occupancy must track
        // what was read, not what was budgeted.
        let arena = CachedDiskArena::new(db, 1 << 30);
        assert_eq!(arena.cache_clean_len(), 0);
        for (n, (id, _)) in nodes.iter().enumerate() {
            arena.get(*id).expect("cold read");
            assert_eq!(arena.cache_clean_len(), n + 1);
        }
    }

    #[test]
    fn a_lower_budget_evicts_and_a_higher_one_makes_room() {
        let nodes: Vec<(NodeId, u8)> = (1..=10u64).map(|id| (id, id as u8)).collect();
        let (_dir, db) = fixture(&nodes);
        let one = node_byte_size(&leaf(1));
        let mut arena = CachedDiskArena::new(db, 100 * one);
        let read_all = |arena: &CachedDiskArena| {
            for (id, tag) in &nodes {
                assert_eq!(leaf_tag(&arena.get(*id).expect("stored node")), *tag);
            }
        };
        read_all(&arena);
        for (budget, kept) in [(4, 4), (2, 2), (6, 6), (100, 10)] {
            arena.set_cache_capacity_bytes(budget * one);
            assert!(arena.cache_clean_len() <= kept);
            assert!(arena.cache_clean_bytes() <= budget * one);
            read_all(&arena);
            assert_eq!(arena.cache_clean_len(), kept);
        }
    }

    /// The reason `commit`/`abort` close the session: an open session pins
    /// the snapshot it was opened on, so a cold read taken after a redb
    /// commit would still see the pre-commit bytes.
    #[test]
    fn read_session_miss_falls_back_to_a_fresh_snapshot() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let arena = CachedDiskArena::new(Arc::clone(&db), 0);

        let _session = arena.begin_read_session();
        persist(&db, &[(2, 0xC2)]);
        assert_eq!(
            leaf_tag(
                &arena
                    .get(2)
                    .expect("a node absent from the session snapshot")
            ),
            0xC2,
            "a session miss must be retried on a fresh snapshot, never reported as absent"
        );
    }

    #[test]
    fn read_session_pins_the_snapshot_it_opened_on() {
        let (_dir, db) = fixture(&[(1, 0xA1)]);
        let arena = CachedDiskArena::new(Arc::clone(&db), 0);

        let session = arena.begin_read_session();
        assert_eq!(leaf_tag(&arena.get(1).expect("cold read")), 0xA1);
        persist(&db, &[(1, 0xB1)]);
        assert_eq!(
            leaf_tag(&arena.get(1).expect("cold read in session")),
            0xA1,
            "a session must keep serving its own snapshot"
        );
        drop(session);

        assert_eq!(
            leaf_tag(&arena.get(1).expect("cold read after session")),
            0xB1,
            "a closed session must not outlive its snapshot"
        );
    }
}
