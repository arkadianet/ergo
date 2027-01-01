//! The nodes of the state tree, in their own files next to `state.redb`.
//!
//! A checkpoint file holds the whole tree at one moment (`base.rs`); a journal
//! holds what each commit changed since (`journal.rs`). A node is read from the
//! journal if it changed, from the checkpoint otherwise. When a journal is long
//! enough, a thread writes the next checkpoint and the old files are removed.
//!
//! `state.redb` decides what counts. Each of its commits that belongs to a
//! block names the journal record with the block's changes (`TreeRow`). A
//! record is written before the commit that names it, and is on disk before
//! that commit is. So after a crash the journal can hold more than
//! `state.redb` knows of, never less: `TreeFiles::open` cuts it off after the
//! named record. `docs/state-tree-files.md` describes the format and the rules.

mod base;
mod convert;
mod fs;
mod journal;
#[cfg(test)]
mod power;
#[cfg(test)]
mod power_cases;
mod reader;
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod testing;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use redb::{ReadableTable, WriteTransaction};
use tracing::{info, warn};

use crate::avl::node::NodeIdHasher;
use crate::store::{StateError, CHAIN_STATE_META, DATA_DIR_STATE_TYPE_KEY, STATE_META};
use base::{Base, BaseWriter};
pub(crate) use convert::{convert, remove_old_rows};
pub(crate) use journal::Changes;
use journal::Slot;
pub(crate) use reader::expected_state;
pub use reader::NodeReader;
use reader::TreeView;

/// For tests that record what is written to `state.redb`.
#[cfg(test)]
pub(crate) fn recording_backend(path: &Path) -> Option<impl redb::StorageBackend> {
    power::backend(path)
}

/// `STATE_META` key of the [`TreeRow`].
pub(crate) const TREE_ROW_KEY: &str = "tree_files";

/// Recorded state type of a directory whose tree is in files. Versions before
/// 0.20 compare it with `utxo` before they write anything, refuse the
/// directory and show this text.
pub(crate) const STATE_TYPE: &str = "utxo (state tree in files: needs ergo-node 0.20 or newer)";

const FORMAT_VERSION: u32 = 1;
const TIP_LEN: usize = 8 + 4 + 32 + 33;
const CURRENT: &str = "CURRENT";
const CURRENT_MAGIC: &[u8; 8] = b"ERGOCURR";
const CURRENT_LEN: usize = 8 + 4 + 16 + 8 + 4;

fn io_error(path: &Path, what: &'static str, error: std::io::Error) -> StateError {
    StateError::TreeFilesIo {
        path: path.display().to_string(),
        what,
        error,
    }
}

fn damaged(path: &Path, reason: impl Into<Cow<'static, str>>) -> StateError {
    StateError::TreeFilesDamaged {
        path: path.display().to_string(),
        reason: reason.into().into_owned(),
    }
}

fn create_file(path: &Path) -> Result<File, StateError> {
    fs::create(path).map_err(|error| io_error(path, "create", error))
}

fn write_all_at(file: &File, path: &Path, bytes: &[u8], at: u64) -> Result<(), StateError> {
    fs::write_all_at(file, path, bytes, at).map_err(|error| io_error(path, "write", error))
}

fn sync_dir(path: &Path) -> Result<(), StateError> {
    fs::sync_dir(path).map_err(|error| io_error(path, "sync", error))
}

fn check_file_header(
    path: &Path,
    header: &[u8],
    magic: &[u8; 8],
    id: &StoreId,
) -> Result<(), StateError> {
    let (bytes, crc) = header.split_at(header.len() - 4);
    if &bytes[..8] != magic || crc32fast::hash(bytes).to_le_bytes() != crc {
        return Err(damaged(path, "the start of the file does not match"));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    if version != FORMAT_VERSION {
        return Err(damaged(
            path,
            format!("format {version} is unknown; a newer version of the node wrote it"),
        ));
    }
    if bytes[12..28] != id.0 {
        return Err(damaged(path, "the file belongs to another state tree"));
    }
    Ok(())
}

/// Names one state tree. A conversion or an installed snapshot makes a new one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct StoreId([u8; 16]);

impl StoreId {
    fn new() -> Self {
        // Two trees of one directory must differ; nothing else relies on it.
        let mut id = [0; 16];
        for half in id.as_chunks_mut::<8>().0 {
            let mut hasher = std::hash::RandomState::new().build_hasher();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            hasher.write_u128(now.map_or(0, |now| now.as_nanos()));
            *half = hasher.finish().to_le_bytes();
        }
        Self(id)
    }

    fn dir_name(&self) -> String {
        hex::encode(self.0)
    }
}

/// The block whose state a record leaves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct BlockState {
    pub height: u32,
    pub header_id: [u8; 32],
    pub root: [u8; 33],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct TreeTip {
    seq: u64,
    block: BlockState,
}

impl TreeTip {
    fn to_bytes(self) -> [u8; TIP_LEN] {
        let mut bytes = [0; TIP_LEN];
        bytes[..8].copy_from_slice(&self.seq.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.block.height.to_le_bytes());
        bytes[12..44].copy_from_slice(&self.block.header_id);
        bytes[44..].copy_from_slice(&self.block.root);
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            seq: u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")),
            block: BlockState {
                height: u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes")),
                header_id: bytes[12..44].try_into().expect("32 bytes"),
                root: bytes[44..TIP_LEN].try_into().expect("33 bytes"),
            },
        }
    }
}

/// What `state.redb` knows of the tree files: which tree, and its last record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct TreeRow {
    store: StoreId,
    seq: u64,
}

impl TreeRow {
    pub fn to_bytes(self) -> [u8; 28] {
        let mut bytes = [0; 28];
        bytes[..4].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes[4..20].copy_from_slice(&self.store.0);
        bytes[20..].copy_from_slice(&self.seq.to_le_bytes());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        let corrupt = |reason: String| StateError::DbCorruption {
            table: "state_meta",
            key: TREE_ROW_KEY.into(),
            reason,
        };
        if bytes.len() != 28 {
            return Err(corrupt(format!(
                "row has len {} (expected 28)",
                bytes.len()
            )));
        }
        let version = u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"));
        if version != FORMAT_VERSION {
            return Err(corrupt(format!(
                "format {version} is unknown; a newer version of the node wrote it"
            )));
        }
        Ok(Self {
            store: StoreId(bytes[4..20].try_into().expect("16 bytes")),
            seq: u64::from_le_bytes(bytes[20..].try_into().expect("8 bytes")),
        })
    }

    pub fn read(txn: &redb::ReadTransaction) -> Result<Option<Self>, StateError> {
        match txn.open_table(STATE_META) {
            Ok(table) => match table.get(TREE_ROW_KEY)? {
                Some(row) => Self::from_bytes(row.value()).map(Some),
                None => Ok(None),
            },
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Write the row, and with it that the tree is in files.
    fn write(self, txn: &WriteTransaction) -> Result<(), StateError> {
        txn.open_table(STATE_META)?
            .insert(TREE_ROW_KEY, self.to_bytes().as_slice())?;
        let mut chain = txn.open_table(CHAIN_STATE_META)?;
        let old = chain
            .get(DATA_DIR_STATE_TYPE_KEY)?
            .is_some_and(|kind| kind.value() == b"utxo");
        if old {
            chain.insert(DATA_DIR_STATE_TYPE_KEY, STATE_TYPE.as_bytes())?;
        }
        Ok(())
    }
}

/// When a journal is long enough for a new checkpoint.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// Bounds what a start has to read.
    journal_bytes: u64,
    /// Bounds the memory: about 20 bytes each. A hash table of 2^21 places is
    /// full with 1.8 million, and the blocks up to the next durable commit
    /// still come on top.
    changed_nodes: usize,
    /// Bytes per second the checkpoint is written with.
    write_rate: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            journal_bytes: 512 << 20,
            changed_nodes: 1_600_000,
            write_rate: 200 << 20,
        }
    }
}

type SlotMap = HashMap<u64, Slot, BuildHasherDefault<NodeIdHasher>>;

/// What a journal holds, by node.
#[derive(Default)]
struct Slots {
    newest: SlotMap,
    /// What a record replaced, while a reader may still be at an earlier one:
    /// `(node, number of the replacing record)`. `None` means that the journal
    /// did not have the node before.
    older: BTreeMap<(u64, u64), Option<Slot>>,
    /// The keys of `older`, by record.
    expiry: VecDeque<(u64, u64)>,
}

impl Slots {
    fn change(&mut self, seq: u64, id: u64, slot: Slot) {
        let old = self.newest.insert(id, slot);
        self.older.insert((id, seq), old);
        self.expiry.push_back((seq, id));
    }

    /// Take back what record `seq`, the last one, changed.
    fn undo(&mut self, seq: u64) {
        while let Some((_, id)) = self.expiry.pop_back_if(|(last, _)| *last == seq) {
            match self.older.remove(&(id, seq)).flatten() {
                Some(old) => self.newest.insert(id, old),
                None => self.newest.remove(&id),
            };
        }
    }

    /// Forget what readers at record `seq` and later do not need.
    fn forget_before(&mut self, seq: u64) {
        while let Some((replaced, id)) = self.expiry.pop_front_if(|(first, _)| *first <= seq) {
            self.older.remove(&(id, replaced));
        }
    }

    /// The journal's node at record `seq`.
    fn at(&self, seq: u64, id: u64) -> Option<Slot> {
        if !self.older.is_empty() {
            let mut later = self.older.range((id, seq + 1)..=(id, u64::MAX));
            if let Some((_, old)) = later.next() {
                return *old;
            }
        }
        self.newest.get(&id).copied()
    }
}

/// One journal file and what it holds.
struct Layer {
    file: File,
    path: PathBuf,
    generation: u64,
    /// The record before the first one of this journal.
    after: TreeTip,
    /// The last record, once a newer journal follows; `u64::MAX` before.
    last: AtomicU64,
    /// Where the next record goes.
    end: AtomicU64,
    slots: RwLock<Slots>,
}

impl Layer {
    fn slots(&self) -> std::sync::RwLockReadGuard<'_, Slots> {
        self.slots.read().unwrap_or_else(|e| e.into_inner())
    }

    fn slots_mut(&self) -> std::sync::RwLockWriteGuard<'_, Slots> {
        self.slots.write().unwrap_or_else(|e| e.into_inner())
    }

    fn sync(&self) -> Result<(), StateError> {
        fs::sync_data(&self.file, &self.path).map_err(|error| io_error(&self.path, "sync", error))
    }
}

/// Captured with the redb writer held. A delayed notification cannot
/// make later commits, or the same sequence in a new tree, durable.
#[derive(Clone, Copy)]
pub(crate) struct Committed {
    store: StoreId,
    tip: TreeTip,
}

struct Index {
    base: Arc<Base>,
    /// The journals after the checkpoint, oldest first. The last one grows.
    layers: Vec<Arc<Layer>>,
    /// The last record whose commit is done.
    tip: TreeTip,
    /// Last successful durable tree commit or covered deferred commit.
    durable: Option<TreeTip>,
    /// How many readers are at which record.
    readers: BTreeMap<u64, usize>,
}

#[derive(Default)]
struct Checkpoints {
    running: bool,
    thread: Option<JoinHandle<()>>,
    failed: Option<(Instant, String)>,
}

/// One tree: a directory with a checkpoint and the journals after it.
struct Store {
    id: StoreId,
    dir: PathBuf,
    index: RwLock<Index>,
    checkpoints: Mutex<Checkpoints>,
    checkpoint_ended: Condvar,
    stop: AtomicBool,
}

impl Store {
    fn index(&self) -> std::sync::RwLockReadGuard<'_, Index> {
        self.index.read().unwrap_or_else(|e| e.into_inner())
    }

    fn index_mut(&self) -> std::sync::RwLockWriteGuard<'_, Index> {
        self.index.write().unwrap_or_else(|e| e.into_inner())
    }

    fn checkpoints(&self) -> MutexGuard<'_, Checkpoints> {
        self.checkpoints.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn base_path(&self, generation: u64) -> PathBuf {
        self.dir.join(format!("{generation:08}.checkpoint"))
    }

    fn journal_path(&self, generation: u64) -> PathBuf {
        self.dir.join(format!("{generation:08}.journal"))
    }

    /// A later journal can still hold records whose numbers are about to be
    /// reused. We must find and remove it before accepting another commit.
    fn remove_unused_files(&self) -> Result<(), StateError> {
        let index = self.index();
        let last = index.layers.last().expect("one journal").generation;
        let failed = |error| io_error(&self.dir, "list", error);
        let entries = std::fs::read_dir(&self.dir)
            .map_err(failed)?
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(failed)?;
        for entry in entries {
            let path = entry.path();
            if path == index.base.path || index.layers.iter().any(|layer| layer.path == path) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let journal = name.strip_suffix(".journal");
            if journal.is_none() && !name.ends_with(".checkpoint") && !name.ends_with(".new") {
                continue;
            }
            if let Err(error) = fs::remove_file(&path) {
                if journal
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|n| n > last)
                {
                    return Err(io_error(&path, "remove", error));
                }
                warn!(path = %path.display(), %error, "cannot remove a state tree file");
            }
        }
        Ok(())
    }

    fn get(&self, id: u64) -> Result<Option<Vec<u8>>, StateError> {
        let index = self.index();
        for layer in index.layers.iter().rev() {
            // Not what is still to be committed, or never will be.
            let slot = layer.slots().at(index.tip.seq, id);
            if let Some(slot) = slot {
                let layer = Arc::clone(layer);
                drop(index);
                return layer.read(id, slot);
            }
        }
        let base = Arc::clone(&index.base);
        drop(index);
        base.get(id)
    }

    /// Point to the checkpoint to start from. The file appears complete.
    fn write_current(&self, generation: u64, sync: bool) -> Result<(), StateError> {
        let mut bytes = Vec::with_capacity(CURRENT_LEN);
        bytes.extend_from_slice(CURRENT_MAGIC);
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&self.id.0);
        bytes.extend_from_slice(&generation.to_le_bytes());
        let crc = crc32fast::hash(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        let path = self.dir.join(CURRENT);
        let new = self.dir.join("CURRENT.new");
        let file = create_file(&new)?;
        write_all_at(&file, &new, &bytes, 0)?;
        if sync {
            fs::sync(&file, &new).map_err(|error| io_error(&new, "sync", error))?;
        }
        drop(file);
        fs::rename(&new, &path).map_err(|error| io_error(&path, "replace", error))?;
        if sync {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn read_current(dir: &Path, id: &StoreId) -> Result<u64, StateError> {
        let path = dir.join(CURRENT);
        let bytes = std::fs::read(&path).map_err(|error| io_error(&path, "read", error))?;
        if bytes.len() != CURRENT_LEN {
            return Err(damaged(&path, "the file has another length"));
        }
        check_file_header(&path, &bytes, CURRENT_MAGIC, id)?;
        Ok(u64::from_le_bytes(
            bytes[28..36].try_into().expect("8 bytes"),
        ))
    }

    fn new_layer(&self, generation: u64, after: TreeTip, sync: bool) -> Result<Layer, StateError> {
        let path = self.journal_path(generation);
        let file = create_file(&path)?;
        let header = journal::file_header(&self.id, after.seq);
        write_all_at(&file, &path, &header, 0)?;
        if sync {
            fs::sync(&file, &path).map_err(|error| io_error(&path, "sync", error))?;
            sync_dir(&self.dir)?;
        }
        Ok(Layer {
            file,
            path,
            generation,
            after,
            last: AtomicU64::new(u64::MAX),
            end: AtomicU64::new(header.len() as u64),
            slots: RwLock::default(),
        })
    }

    /// Stop a checkpoint that is being written and wait until it has ended.
    /// The store writes no other one.
    fn stop_checkpoint(&self) {
        self.stop.store(true, Ordering::Release);
        let thread = self.checkpoints().thread.take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }

    /// Write the first journal and all before it into a new checkpoint. No
    /// record is added to that journal any more, and `state.redb` has all of
    /// its commits on disk, so nothing goes back behind the checkpoint.
    fn write_checkpoint(&self, limits: Limits, sync: bool) -> Result<(), StateError> {
        let started = Instant::now();
        let (tip, frozen, view) = {
            let index = self.index();
            let tip = index.layers[1].after;
            let frozen = Arc::clone(&index.layers[0]);
            let base = Arc::clone(&index.base);
            let view = TreeView::unregistered(tip.seq, base, vec![Arc::clone(&frozen)]);
            (tip, frozen, view)
        };
        let generation = frozen.generation + 1;
        let new = self.dir.join("checkpoint.new");
        let mut written = 0u64;
        let mut progress = || {
            if self.stop.load(Ordering::Acquire) {
                return Err(StateError::OperatorInterrupted);
            }
            written += 8 << 20;
            let due = Duration::from_secs_f64(written as f64 / limits.write_rate as f64);
            std::thread::sleep(due.saturating_sub(started.elapsed()));
            Ok(())
        };
        let mut writer = BaseWriter::create(&new, &self.id, &tip, sync, &mut progress)?;
        view.scan(|id, node| writer.push(id, node))?;
        let mut base = writer.finish()?;
        let path = self.base_path(generation);
        fs::rename(&new, &path).map_err(|error| io_error(&path, "replace", error))?;
        base.path = path;
        if sync {
            sync_dir(&self.dir)?;
        }
        self.write_current(generation, sync)?;
        info!(
            height = tip.block.height,
            nodes = base.node_count,
            mb = base.bytes() >> 20,
            seconds = started.elapsed().as_secs_f64(),
            "state tree checkpoint written",
        );
        let old = {
            let mut index = self.index_mut();
            index.layers.remove(0);
            std::mem::replace(&mut index.base, Arc::new(base))
        };
        // Readers that still use the old files have them open.
        for path in [&old.path, &frozen.path] {
            if let Err(error) = fs::remove_file(path) {
                warn!(path = %path.display(), %error, "cannot remove an old state tree file");
            }
        }
        Ok(())
    }
}

impl Layer {
    fn read(&self, id: u64, slot: Slot) -> Result<Option<Vec<u8>>, StateError> {
        if slot.is_gone() {
            return Ok(None);
        }
        journal::read_node(&self.file, &self.path, id, slot).map(Some)
    }
}

#[derive(Default)]
struct Writer {
    /// The last journal has records that are not on disk yet.
    not_synced: bool,
    /// Why nothing can be written any more.
    failed: Option<String>,
    /// A sync failed. What the kernel dropped then cannot be told, and another
    /// sync would not say either.
    sync_failed: bool,
    record: Vec<u8>,
}

/// The state tree of one `state.redb`. Only the process that has the database
/// open for writing, and so holds its lock, has one.
pub struct TreeFiles {
    /// Holds one directory per tree; more than one only for a moment.
    root: PathBuf,
    /// `None` until there is a state.
    store: RwLock<Option<Arc<Store>>>,
    writer: Mutex<Writer>,
    limits: Mutex<Limits>,
    sync: AtomicBool,
    closed: AtomicBool,
}

impl std::fmt::Debug for TreeFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeFiles")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// `state.redb` -> `state.tree`
pub(crate) fn root_of(database: &Path) -> PathBuf {
    database.with_extension("tree")
}

impl TreeFiles {
    fn empty(database: &Path) -> Self {
        Self {
            root: root_of(database),
            store: RwLock::new(None),
            writer: Mutex::default(),
            limits: Mutex::default(),
            sync: AtomicBool::new(true),
            closed: AtomicBool::new(false),
        }
    }

    /// Open the tree that `state.redb` names, at the record it names, whose
    /// state must be `expected`. Call with the database open for writing: its
    /// lock covers these files. Whatever the database does not know of is
    /// removed: journal records after that one, and files a crash left behind.
    pub(crate) fn open(
        database: &Path,
        row: Option<TreeRow>,
        expected: Option<(u32, [u8; 33])>,
    ) -> Result<Self, StateError> {
        let files = Self::empty(database);
        let Some(row) = row else {
            files.remove_others(None);
            return Ok(files);
        };
        let store = Self::open_store(&files.root, row, expected, false)?;
        store.remove_unused_files()?;
        files.remove_others(Some(&store.dir));
        // An empty journal that a crash left must not come back when there are
        // records with the numbers it goes on from.
        sync_dir(&store.dir)?;
        *files.store.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(store));
        Ok(files)
    }

    fn open_store(
        root: &Path,
        row: TreeRow,
        expected: Option<(u32, [u8; 33])>,
        read_only: bool,
    ) -> Result<Store, StateError> {
        let dir = root.join(row.store.dir_name());
        if !dir.is_dir() {
            return Err(damaged(
                &dir,
                "the directory is missing; state.redb is of no use without it. \
                 Restore both from one backup, or sync into an empty data directory",
            ));
        }
        let first = Store::read_current(&dir, &row.store)?;
        let store = Store {
            id: row.store,
            index: RwLock::new(Index {
                base: Arc::new(Base::open(
                    &dir.join(format!("{first:08}.checkpoint")),
                    &row.store,
                )?),
                layers: Vec::new(),
                durable: None,
                tip: TreeTip {
                    seq: row.seq,
                    block: BlockState {
                        height: 0,
                        header_id: [0; 32],
                        root: [0; 33],
                    },
                },
                readers: BTreeMap::new(),
            }),
            dir,
            checkpoints: Mutex::default(),
            checkpoint_ended: Condvar::new(),
            stop: AtomicBool::new(false),
        };
        let mut index = store.index_mut();
        let mut tip = index.base.tip;
        if row.seq < tip.seq {
            return Err(damaged(
                &index.base.path,
                format!(
                    "the tree files start at record {} (height {}), but state.redb is at the \
                     older record {}. Restore both from one backup",
                    tip.seq, tip.block.height, row.seq
                ),
            ));
        }
        let mut generation = first;
        loop {
            let path = store.journal_path(generation);
            let file = OpenOptions::new()
                .read(true)
                .write(!read_only)
                .open(&path)
                .map_err(|error| io_error(&path, "open", error))?;
            // The next journal, if there is anything in it, says where this one
            // ended. After a power cut, a record that was taken back can still
            // follow here.
            let next = journal::goes_on_from(&store.journal_path(generation + 1), &store.id)?;
            let end = next.map_or(row.seq, |next| next.min(row.seq));
            let mut slots = Slots::default();
            let replayed = journal::replay(&file, &path, &store.id, tip.seq, end, |id, slot| {
                slots.newest.insert(id, slot);
            })?;
            let after = tip;
            tip = replayed.tip.unwrap_or(tip);
            index.layers.push(Arc::new(Layer {
                file,
                path,
                generation,
                after,
                last: AtomicU64::new(u64::MAX),
                end: AtomicU64::new(replayed.end),
                slots: RwLock::new(slots),
            }));
            if tip.seq == row.seq {
                break;
            }
            let ended = index.layers.last().expect("one journal");
            ended.last.store(tip.seq, Ordering::Release);
            generation += 1;
            if next != Some(tip.seq) {
                let path = &index.layers.last().expect("one journal").path;
                return Err(damaged(
                    path,
                    format!(
                        "the journal ends with record {}, but state.redb needs it up to {}",
                        tip.seq, row.seq
                    ),
                ));
            }
        }
        if let Some((height, root)) = expected {
            if (tip.block.height, tip.block.root) != (height, root) {
                return Err(damaged(
                    &store.dir,
                    format!(
                        "record {} belongs to height {}, but state.redb is at height {height}, \
                         or they have different state roots. Restore both from one backup",
                        tip.seq, tip.block.height
                    ),
                ));
            }
        }
        if !read_only {
            let last = index.layers.last().expect("one journal");
            let end = last.end.load(Ordering::Acquire);
            let failed = |error| io_error(&last.path, "cut", error);
            let len = last.file.metadata().map_err(failed)?.len();
            if len > end {
                info!(
                    height = tip.block.height,
                    bytes = len - end,
                    "the state tree journal is cut back to the last block of state.redb",
                );
                fs::set_len(&last.file, &last.path, end).map_err(failed)?;
                fs::sync(&last.file, &last.path).map_err(failed)?;
            }
        }
        index.tip = tip;
        index.durable = Some(tip);
        drop(index);
        Ok(store)
    }

    /// Remove trees that no `state.redb` was ever made to name. Another
    /// complete tree is left alone: its database may only have been moved away.
    fn remove_others(&self, current: Option<&Path>) {
        let entries = match std::fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                warn!(path = %self.root.display(), %error, "cannot list other state trees");
                return;
            }
        };
        for entry in entries {
            let dir = match entry {
                Ok(entry) => entry.path(),
                Err(error) => {
                    warn!(path = %self.root.display(), %error, "cannot list a state tree");
                    continue;
                }
            };
            let is_tree = dir
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.len() == 32 && hex::decode(name).is_ok());
            if !is_tree || current == Some(dir.as_path()) {
                continue;
            }
            // An interrupted commit can leave a complete tree on either side
            // of the switch. Even a leftover unnamed.new proves nothing.
            match dir.join(CURRENT).try_exists() {
                Ok(false) => {}
                Ok(true) => {
                    warn!(
                        path = %dir.display(),
                        "a complete state tree may belong to another state.redb; check before deleting it",
                    );
                    continue;
                }
                Err(error) => {
                    warn!(path = %dir.display(), %error, "cannot check another state tree");
                    continue;
                }
            }
            if let Err(error) = fs::remove_tree(&dir) {
                warn!(path = %dir.display(), %error, "cannot remove a state tree");
            }
        }
    }

    fn current(&self) -> Option<Arc<Store>> {
        self.store.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn lock_writer(&self) -> Result<MutexGuard<'_, Writer>, StateError> {
        let writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        match &writer.failed {
            Some(reason) => Err(StateError::TreeFilesStopped {
                reason: reason.clone(),
            }),
            None => Ok(writer),
        }
    }

    fn limits(&self) -> Limits {
        *self.limits.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn set_limits_for_test(&self, changed_nodes: usize, journal_bytes: u64) {
        *self.limits.lock().unwrap() = Limits {
            journal_bytes,
            changed_nodes,
            write_rate: u64::MAX,
        };
    }

    /// For tests that do not restart: do not wait for the disk.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn disable_sync_for_test(&self) {
        self.sync.store(false, Ordering::Release);
    }

    fn syncs(&self) -> bool {
        self.sync.load(Ordering::Acquire)
    }

    /// A node as the last commit left it.
    pub(crate) fn get(&self, id: u64) -> Result<Option<Vec<u8>>, StateError> {
        match self.current() {
            Some(store) => store.get(id),
            None => Ok(None),
        }
    }

    /// Read the tree as the last commit left it. `None` before there is one.
    pub(crate) fn view(&self) -> Option<TreeView> {
        self.current().map(|store| TreeView::newest(&store))
    }

    /// Even a commit that need not sync must stop after a journal failure.
    pub(crate) fn ensure_writable(&self) -> Result<(), StateError> {
        self.lock_writer().map(drop)
    }

    /// Put everything the committed transactions name on disk. A durable
    /// commit of `state.redb` must never name a record that is missing there.
    pub(crate) fn sync(&self) -> Result<(), StateError> {
        let mut writer = self.lock_writer()?;
        self.sync_locked(&mut writer)
    }

    fn sync_locked(&self, writer: &mut Writer) -> Result<(), StateError> {
        if !writer.not_synced {
            return Ok(());
        }
        if let Some(store) = self.current().filter(|_| self.syncs()) {
            let layer = Arc::clone(store.index().layers.last().expect("one journal"));
            if let Err(error) = layer.sync() {
                writer.failed = Some(error.to_string());
                writer.sync_failed = true;
                return Err(error);
            }
        }
        writer.not_synced = false;
        Ok(())
    }

    /// Write the nodes a commit changes to the journal. The commit follows
    /// with [`Pending::commit`]; without it nothing has happened. Call with the
    /// write transaction open.
    pub(crate) fn append(
        &self,
        block: BlockState,
        changes: &Changes<'_>,
    ) -> Result<Pending<'_>, StateError> {
        let mut writer = self.lock_writer()?;
        let store = self.current().ok_or(StateError::InternalInvariant {
            what: "state tree files: changes before there is a tree",
        })?;
        let (layer, seq) = {
            let index = store.index();
            let layer = Arc::clone(index.layers.last().expect("one journal"));
            (layer, index.tip.seq + 1)
        };
        let start = layer.end.load(Ordering::Acquire);
        let tip = TreeTip { seq, block };
        let slots = journal::encode(&mut writer.record, &tip, changes)?;
        if let Err(error) = write_all_at(&layer.file, &layer.path, &writer.record, start) {
            Self::cut(&mut writer, &layer, start);
            return Err(error);
        }
        let end = start + writer.record.len() as u64;
        if writer.record.capacity() > 4 << 20 {
            writer.record = Vec::new();
        }
        let slots = slots
            .into_iter()
            .map(|(id, slot)| Ok((id, slot.shifted(start)?)))
            .collect::<Result<Vec<_>, StateError>>()
            .inspect_err(|_| Self::cut(&mut writer, &layer, start))?;
        {
            let mut held = layer.slots_mut();
            for (id, slot) in slots {
                held.change(seq, id, slot);
            }
        }
        layer.end.store(end, Ordering::Release);
        Ok(Pending {
            files: self,
            writer,
            store,
            layer,
            start,
            tip,
            done: false,
        })
    }

    /// Take back what was written behind `end`. A new journal does not start,
    /// and nothing is committed durably, before that is on disk as well.
    fn cut(writer: &mut Writer, layer: &Layer, end: u64) {
        writer.not_synced = true;
        if let Err(error) = fs::set_len(&layer.file, &layer.path, end) {
            writer.failed = Some(io_error(&layer.path, "cut", error).to_string());
        }
    }

    /// Bound the memory and the journal when checkpoints cannot keep up, or
    /// cannot be written. Call before each write transaction that adds a
    /// block: others must be able to write while this waits.
    pub(crate) fn make_room(&self) -> Result<(), StateError> {
        let Some(store) = self.current() else {
            return Ok(());
        };
        let limits = self.limits();
        let is_full = || {
            let index = store.index();
            let last = index.layers.last().expect("one journal");
            last.end.load(Ordering::Acquire) > 2 * limits.journal_bytes
                || last.slots().newest.len() > 2 * limits.changed_nodes
        };
        if !is_full() {
            return Ok(());
        }
        // One that a crash interrupted may not have been started again yet.
        self.checkpoint_if_due(&*self.lock_writer()?, None);
        let mut state = store.checkpoints();
        while state.running {
            state = store
                .checkpoint_ended
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
        let failed = state.failed.as_ref().map(|(_, reason)| reason.clone());
        drop(state);
        match failed {
            Some(reason) if is_full() => Err(StateError::TreeFilesStopped { reason }),
            _ => Ok(()),
        }
    }

    /// The last record whose commit is done. Read it with the write
    /// transaction open that makes everything before it durable.
    pub(crate) fn committed(&self) -> Option<Committed> {
        self.current().map(|store| Committed {
            store: store.id,
            tip: store.index().tip,
        })
    }

    pub(crate) fn durable_block(&self) -> Option<BlockState> {
        self.current()?.index().durable.map(|tip| tip.block)
    }

    /// Called after the covering transaction succeeds. Order updates
    /// by journal sequence, including rollbacks to a lower height.
    pub(crate) fn durable_up_to(self: &Arc<Self>, record: Option<Committed>) {
        let Some(record) = record else { return };
        if let Ok(writer) = self.lock_writer() {
            let Some(store) = self.current().filter(|s| s.id == record.store) else {
                return;
            };
            {
                let mut index = store.index_mut();
                if index.durable.is_none_or(|t| t.seq < record.tip.seq) {
                    index.durable = Some(record.tip);
                }
            }
            self.checkpoint_if_due(&writer, Some(record.tip.seq));
        }
    }

    /// Start the next checkpoint, or one that did not get to its end. A new one
    /// needs all records on disk, and `state.redb` with them, up to `durable`.
    fn checkpoint_if_due(&self, writer: &Writer, durable: Option<u64>) {
        let Some(store) = self.current() else { return };
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut state = store.checkpoints();
        let failed_lately = state
            .failed
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(60));
        if state.running || failed_lately {
            return;
        }
        let limits = self.limits();
        let (count, last, tip) = {
            let index = store.index();
            let last = Arc::clone(index.layers.last().expect("one journal"));
            (index.layers.len(), last, index.tip)
        };
        if count == 1 {
            let due = last.end.load(Ordering::Acquire) >= limits.journal_bytes
                || last.slots().newest.len() >= limits.changed_nodes;
            if !due || Some(tip.seq) != durable || writer.not_synced {
                return;
            }
            match store.new_layer(last.generation + 1, tip, self.syncs()) {
                Ok(layer) => {
                    last.last.store(tip.seq, Ordering::Release);
                    store.index_mut().layers.push(Arc::new(layer));
                }
                Err(error) => {
                    warn!(%error, "cannot start a new state tree journal; trying again later");
                    state.failed = Some((Instant::now(), error.to_string()));
                    return;
                }
            }
        }
        if let Some(ended) = state.thread.take() {
            let _ = ended.join();
        }
        let sync = self.syncs();
        let target = Arc::clone(&store);
        let spawned = std::thread::Builder::new()
            .name("state-checkpoint".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    target.write_checkpoint(limits, sync)
                }));
                let finished = matches!(result, Ok(Ok(())));
                let failed = match result {
                    Ok(Ok(())) => None,
                    Ok(Err(StateError::OperatorInterrupted)) => None,
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some("the checkpoint thread panicked".to_string()),
                };
                if !finished {
                    let _ = fs::remove_file(&target.dir.join("checkpoint.new"));
                }
                if let Some(error) = &failed {
                    warn!(%error, "cannot write a state tree checkpoint; trying again later");
                }
                let mut state = target.checkpoints();
                state.running = false;
                state.failed = failed.map(|error| (Instant::now(), error));
                target.checkpoint_ended.notify_all();
            });
        match spawned {
            Ok(thread) => {
                state.running = true;
                state.failed = None;
                state.thread = Some(thread);
            }
            Err(error) => state.failed = Some((Instant::now(), error.to_string())),
        }
    }

    /// Wait for the checkpoint that is being written, if any.
    #[cfg(test)]
    pub(crate) fn wait_for_idle_checkpoint(&self) {
        if let Some(store) = self.current() {
            let mut state = store.checkpoints();
            while state.running {
                state = store.checkpoint_ended.wait(state).unwrap();
            }
        }
    }

    /// Put the journal on disk and end the checkpoint thread. Closing the
    /// database makes its last commits durable, so this comes before. `false`
    /// if the journal is not on disk: then the database must not be closed.
    #[must_use]
    pub(crate) fn close(&self) -> bool {
        self.closed.store(true, Ordering::Release);
        // Who holds this may be about to start a checkpoint, for the last time.
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        if !writer.sync_failed {
            // Also after another failure: earlier commits need their records.
            if let Err(error) = self.sync_locked(&mut writer) {
                warn!(%error, "cannot sync the state tree journal");
            }
        }
        let synced = !writer.not_synced;
        drop(writer);
        if let Some(store) = self.current() {
            store.stop_checkpoint();
        }
        synced
    }

    /// Write a new tree of `nodes`, in the order of their ids, beside the
    /// current one. It counts once [`TreeFiles::replace`] has committed it.
    pub(crate) fn create(
        &self,
        block: BlockState,
        nodes: impl FnOnce(&mut BaseWriter<'_>) -> Result<(), StateError>,
    ) -> Result<NewTree, StateError> {
        let sync = self.syncs();
        let id = StoreId::new();
        let dir = self.root.join(id.dir_name());
        for dir in [&self.root, &dir] {
            fs::create_dir(dir).map_err(|error| io_error(dir, "create", error))?;
        }
        let mut new = NewTree {
            store: None,
            dir: dir.clone(),
        };
        let tip = TreeTip { seq: 1, block };
        let mut progress = || Ok(());
        let path = dir.join(format!("{:08}.checkpoint", 1));
        let mut writer = BaseWriter::create(&path, &id, &tip, sync, &mut progress)?;
        nodes(&mut writer)?;
        let store = Store {
            id,
            dir,
            index: RwLock::new(Index {
                base: Arc::new(writer.finish()?),
                layers: Vec::new(),
                tip,
                durable: Some(tip),
                readers: BTreeMap::new(),
            }),
            checkpoints: Mutex::default(),
            checkpoint_ended: Condvar::new(),
            stop: AtomicBool::new(false),
        };
        let layer = store.new_layer(1, tip, sync)?;
        store.index_mut().layers.push(Arc::new(layer));
        new.store = Some(Arc::new(store));
        Ok(new)
    }

    /// Commit `txn`, which must be durable, with `new` as the tree.
    pub(crate) fn replace(&self, txn: WriteTransaction, new: NewTree) -> Result<(), StateError> {
        let mut writer = self.lock_writer()?;
        new.row().write(&txn)?;
        // Only now is the new tree checked and complete. Publish CURRENT
        // before the database can name it. Never mark the old tree as
        // disposable while a failed commit could leave it in use.
        new.store().write_current(1, self.syncs())?;
        if self.syncs() {
            sync_dir(&self.root)?;
            // Empty for a bare name: the current directory.
            sync_dir(self.root.parent().unwrap_or(Path::new("")))?;
        }
        // Readers wait for the end of the commit, so that they find the tree
        // the transaction they open names.
        let mut current = self.store.write().unwrap_or_else(|e| e.into_inner());
        if let Err(error) = txn.commit() {
            // It may have reached the disk all the same.
            writer.failed = Some(format!("a commit failed: {error}"));
            std::mem::forget(new);
            return Err(error.into());
        }
        let old = std::mem::replace(&mut *current, new.into_store());
        drop(current);
        writer.not_synced = false;
        drop(writer);
        if let Some(old) = old {
            old.stop_checkpoint();
            if let Err(error) = fs::remove_tree(&old.dir) {
                warn!(path = %old.dir.display(), %error, "cannot remove the old state tree");
            }
        }
        Ok(())
    }
}

/// A staged tree without `CURRENT`. Dropping it removes its files.
pub(crate) struct NewTree {
    store: Option<Arc<Store>>,
    dir: PathBuf,
}

impl NewTree {
    fn store(&self) -> &Arc<Store> {
        self.store.as_ref().expect("a created tree")
    }

    fn row(&self) -> TreeRow {
        TreeRow {
            store: self.store().id,
            seq: self.store().index().tip.seq,
        }
    }

    fn into_store(mut self) -> Option<Arc<Store>> {
        self.dir = PathBuf::new();
        self.store.take()
    }
}

impl Drop for NewTree {
    fn drop(&mut self) {
        if !self.dir.as_os_str().is_empty() {
            let _ = fs::remove_tree(&self.dir);
        }
    }
}

/// A record in the journal whose commit has not happened.
#[must_use]
pub(crate) struct Pending<'a> {
    files: &'a TreeFiles,
    writer: MutexGuard<'a, Writer>,
    store: Arc<Store>,
    layer: Arc<Layer>,
    start: u64,
    tip: TreeTip,
    done: bool,
}

impl Pending<'_> {
    /// Commit `txn` with the record. A durable commit waits for the record to
    /// be on disk first; for another, [`TreeFiles::sync`] does it before the
    /// next durable one.
    pub fn commit(mut self, txn: WriteTransaction, durable: bool) -> Result<(), StateError> {
        #[cfg(test)]
        if power::no_commit(&self.layer.path) {
            return Err(StateError::NoCommittedState);
        }
        let row = TreeRow {
            store: self.store.id,
            seq: self.tip.seq,
        };
        row.write(&txn)?;
        self.writer.not_synced = true;
        if durable {
            self.files.sync_locked(&mut self.writer)?;
        }
        self.done = true;
        if let Err(error) = txn.commit() {
            // It may have reached the disk all the same, so the record stays.
            // The next start asks the database.
            self.writer.failed = Some(format!("a commit failed: {error}"));
            return Err(error.into());
        }
        let first_reader = {
            let mut index = self.store.index_mut();
            index.tip = self.tip;
            if durable {
                index.durable = Some(self.tip);
            }
            // Readers from before this journal do not look into it.
            let mut readers = index.readers.range(self.layer.after.seq..);
            readers.next().map(|(seq, _)| *seq)
        };
        let seq = self.tip.seq;
        let needed = first_reader.map_or(seq, |reader| reader.min(seq));
        self.layer.slots_mut().forget_before(needed);
        if durable {
            self.files.checkpoint_if_due(&self.writer, Some(seq));
        }
        Ok(())
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.layer.slots_mut().undo(self.tip.seq);
        self.layer.end.store(self.start, Ordering::Release);
        TreeFiles::cut(&mut self.writer, &self.layer, self.start);
    }
}
