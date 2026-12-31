//! What a power cut can leave on the disk.
//!
//! A [`Watch`] records every change a store makes below a directory: those of
//! the tree files (`fs.rs`) and, through a storage backend, those of redb. The
//! [`Disk`] model replays them. What was not synced when the power went can be
//! lost, kept or torn, each change for itself: written bytes, the length of a
//! file, the names in a directory. [`explore`] cuts the power after every
//! operation, builds these states and starts from each of them.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{Error, ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use redb::{Database, ReadableDatabase};

use super::reader::expected_state;
use super::{NodeReader, TreeFiles, TreeRow};
use crate::avl::digest::{internal_label, leaf_label, root_digest};
use crate::avl::node::AvlNode;
use crate::store::{committed_root_id, node_from_bytes};

#[derive(Clone, Debug, Hash)]
pub(super) enum Op {
    Create(PathBuf),
    Write(PathBuf, u64, Vec<u8>),
    SetLen(PathBuf, u64),
    Sync(PathBuf),
    /// What was written before stays unsynced for good: the kernel takes the
    /// pages for clean, and no later sync writes them.
    SyncFailed(PathBuf),
    SyncDir(PathBuf),
    Rename(PathBuf, PathBuf),
    Remove(PathBuf),
    CreateDir(PathBuf),
}

/// Makes the `skip + 1`th operation of a kind fail, on a file whose name ends
/// like this.
#[derive(Clone, Copy, Debug)]
pub(super) enum Fault {
    Sync(&'static str, usize),
    SyncDir(&'static str, usize),
    /// Match the destination of the rename.
    Rename(&'static str, usize),
    /// Half of the bytes are written.
    Write(&'static str, usize),
    Remove(&'static str, usize),
    SetLen(&'static str, usize),
    Create(&'static str, usize),
    /// The record is in the journal, but its commit does not come.
    NoCommit,
}

#[derive(Default)]
struct Watched {
    log: Vec<Op>,
    faults: Vec<Fault>,
}

pub(super) struct Watch {
    root: PathBuf,
    state: Mutex<Watched>,
}

static WATCHES: Mutex<Vec<Weak<Watch>>> = Mutex::new(Vec::new());

/// The watch over `path`, if a test has set one.
pub(super) fn watch(path: &Path) -> Option<Arc<Watch>> {
    let watches = WATCHES.lock().unwrap_or_else(|e| e.into_inner());
    let mut watches = watches.iter().filter_map(Weak::upgrade);
    watches.find(|watch| path.starts_with(&watch.root))
}

/// Whether the commit of the record just written to `path` fails.
pub(super) fn no_commit(path: &Path) -> bool {
    let Some(watch) = watch(path) else {
        return false;
    };
    let mut state = watch.state.lock().unwrap();
    let due = state
        .faults
        .iter()
        .position(|f| matches!(f, Fault::NoCommit));
    due.map(|n| state.faults.remove(n)).is_some()
}

impl Watch {
    /// Record what happens below `root` from now on. Nothing waits for the
    /// real disk there.
    pub fn start(root: &Path) -> Arc<Self> {
        let watch = Arc::new(Self {
            root: root.into(),
            state: Mutex::default(),
        });
        let mut watches = WATCHES.lock().unwrap_or_else(|e| e.into_inner());
        watches.retain(|watch| watch.strong_count() > 0);
        watches.push(Arc::downgrade(&watch));
        watch
    }

    pub fn fail(&self, fault: Fault) {
        self.state.lock().unwrap().faults.push(fault);
    }

    pub fn faults_left(&self) -> usize {
        self.state.lock().unwrap().faults.len()
    }

    pub fn log(&self) -> Vec<Op> {
        self.state.lock().unwrap().log.clone()
    }

    pub fn change<T>(&self, op: Op, real: impl FnOnce() -> Result<T>) -> Result<T>
    where
        T: Any,
    {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.is_due(&op) {
            if let Op::Sync(path) = op {
                state.log.push(Op::SyncFailed(path));
            }
            return Err(Error::other("a fault of the test"));
        }
        let op = match op {
            Op::Create(path) if path.exists() => Op::SetLen(path, 0),
            op => op,
        };
        let done = match (&op, T::nothing()) {
            (Op::Sync(_) | Op::SyncDir(_), Some(nothing)) => nothing,
            _ => real()?,
        };
        state.log.push(op);
        Ok(done)
    }

    pub fn write(
        &self,
        path: &Path,
        bytes: &[u8],
        at: u64,
        real: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fails = state.is_due(&Op::Write(path.into(), at, Vec::new()));
        let bytes = if fails {
            &bytes[..bytes.len() / 2]
        } else {
            bytes
        };
        real(bytes)?;
        state.log.push(Op::Write(path.into(), at, bytes.into()));
        match fails {
            true => Err(ErrorKind::StorageFull.into()),
            false => Ok(()),
        }
    }
}

/// What an operation returns: nothing, or a file.
pub(super) trait Any: Sized {
    fn nothing() -> Option<Self> {
        None
    }
}
impl Any for File {}
impl Any for () {
    fn nothing() -> Option<Self> {
        Some(())
    }
}

impl Watched {
    fn is_due(&mut self, op: &Op) -> bool {
        let due = self.faults.iter_mut().position(|fault| {
            let (path, end, skip) = match (op, fault) {
                (Op::Sync(path), Fault::Sync(end, skip))
                | (Op::SyncDir(path), Fault::SyncDir(end, skip))
                | (Op::Rename(_, path), Fault::Rename(end, skip))
                | (Op::Write(path, ..), Fault::Write(end, skip))
                | (Op::Remove(path), Fault::Remove(end, skip))
                | (Op::SetLen(path, _), Fault::SetLen(end, skip))
                | (Op::Create(path), Fault::Create(end, skip)) => (path, end, skip),
                _ => return false,
            };
            if !path.to_string_lossy().ends_with(*end) {
                return false;
            }
            let due = *skip == 0;
            *skip = skip.saturating_sub(1);
            due
        });
        due.map(|n| self.faults.remove(n)).is_some()
    }
}

/// The storage of a watched `state.redb`.
#[derive(Debug)]
pub(super) struct Backend {
    path: PathBuf,
    file: File,
}

pub(super) fn backend(path: &Path) -> Option<Backend> {
    watch(path)?;
    let file = File::options().read(true).write(true).open(path).unwrap();
    let path = path.into();
    Some(Backend { path, file })
}

impl redb::StorageBackend for Backend {
    fn len(&self) -> Result<u64> {
        Ok(self.file.metadata()?.len())
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        super::fs::read_exact_at(&self.file, out, offset)
    }
    fn set_len(&self, len: u64) -> Result<()> {
        super::fs::set_len(&self.file, &self.path, len)
    }
    fn sync_data(&self) -> Result<()> {
        super::fs::sync_data(&self.file, &self.path)
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        super::fs::write_all_at(&self.file, &self.path, data, offset)
    }
}

/// A database that is only in memory: one state of `state.redb`.
#[derive(Debug)]
struct Image(Mutex<Vec<u8>>);

impl redb::StorageBackend for Image {
    fn len(&self) -> Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let bytes = self.0.lock().unwrap();
        let from = offset as usize;
        let part = bytes.get(from..from + out.len());
        out.copy_from_slice(part.ok_or(ErrorKind::UnexpectedEof)?);
        Ok(())
    }
    fn set_len(&self, len: u64) -> Result<()> {
        self.0.lock().unwrap().resize(len as usize, 0);
        Ok(())
    }
    fn sync_data(&self) -> Result<()> {
        Ok(())
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        put(&mut self.0.lock().unwrap(), offset as usize, data);
        Ok(())
    }
}

fn put(file: &mut Vec<u8>, at: usize, bytes: &[u8]) {
    if file.len() < at + bytes.len() {
        file.resize(at + bytes.len(), 0);
    }
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

// ----- the model -----

#[derive(Clone, Debug)]
enum Change {
    Write(u64, Vec<u8>),
    SetLen(u64),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Status {
    Pending,
    /// A sync of it failed.
    Stuck,
    Synced,
}

#[derive(Clone, Default)]
struct Inode {
    synced: Vec<u8>,
    changes: Vec<(Change, Status)>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Entry {
    Dir,
    File(usize),
}

/// `(old name, new name, what it names)`
type NameChange = (Option<PathBuf>, Option<PathBuf>, Entry);

#[derive(Default)]
struct Disk {
    inodes: Vec<Inode>,
    names: BTreeMap<PathBuf, Entry>,
    synced_names: BTreeMap<PathBuf, Entry>,
    name_changes: Vec<NameChange>,
}

/// What became of an unsynced change.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fate {
    Lost,
    Kept,
    /// Only the first half of the bytes.
    Torn,
    /// The second half reached disk first.
    Tail,
    /// The file got its length, but not the bytes.
    Zeros,
}

const FATES: [Fate; 5] = [Fate::Lost, Fate::Kept, Fate::Torn, Fate::Tail, Fate::Zeros];

type Files = BTreeMap<PathBuf, Option<Vec<u8>>>;

impl Disk {
    /// Everything below `root` is on disk.
    fn read(root: &Path) -> Self {
        let mut disk = Self::default();
        let mut todo = vec![root.to_path_buf()];
        while let Some(dir) = todo.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let entry = if path.is_dir() {
                    todo.push(path.clone());
                    Entry::Dir
                } else {
                    disk.inodes.push(Inode {
                        synced: std::fs::read(&path).unwrap(),
                        changes: Vec::new(),
                    });
                    Entry::File(disk.inodes.len() - 1)
                };
                disk.names.insert(path, entry);
            }
        }
        disk.synced_names = disk.names.clone();
        disk
    }

    fn inode(&mut self, path: &Path) -> &mut Inode {
        match self.names.get(path) {
            Some(Entry::File(n)) => &mut self.inodes[*n],
            other => panic!("{path:?} is {other:?}"),
        }
    }

    fn rename(&mut self, from: Option<&Path>, to: Option<&Path>, entry: Entry) {
        if let Some(from) = from {
            self.names.remove(from);
        }
        if let Some(to) = to {
            self.names.insert(to.into(), entry);
        }
        let change = (from.map(Into::into), to.map(Into::into), entry);
        self.name_changes.push(change);
    }

    fn apply(&mut self, op: &Op) {
        match op {
            Op::Create(path) => {
                self.inodes.push(Inode::default());
                let entry = Entry::File(self.inodes.len() - 1);
                self.rename(None, Some(path), entry);
            }
            Op::CreateDir(path) => self.rename(None, Some(path), Entry::Dir),
            Op::Remove(path) => {
                let entry = self.names[path];
                self.rename(Some(path), None, entry);
            }
            Op::Rename(from, to) => {
                let entry = self.names[from];
                self.rename(Some(from), Some(to), entry);
            }
            Op::Write(path, at, bytes) => {
                let change = Change::Write(*at, bytes.clone());
                self.inode(path).changes.push((change, Status::Pending));
            }
            Op::SetLen(path, len) => {
                let change = Change::SetLen(*len);
                self.inode(path).changes.push((change, Status::Pending));
            }
            Op::Sync(path) => {
                let inode = self.inode(path);
                for (_, status) in &mut inode.changes {
                    if *status == Status::Pending {
                        *status = Status::Synced;
                    }
                }
                let stuck = inode.changes.iter();
                let done = stuck.take_while(|c| c.1 == Status::Synced).count();
                for (change, _) in inode.changes.drain(..done) {
                    make(&mut inode.synced, &change, Fate::Kept);
                }
            }
            Op::SyncFailed(path) => {
                for (_, status) in &mut self.inode(path).changes {
                    if *status == Status::Pending {
                        *status = Status::Stuck;
                    }
                }
            }
            Op::SyncDir(dir) => {
                let changes = std::mem::take(&mut self.name_changes);
                for change in changes {
                    let name = change.0.as_ref().or(change.1.as_ref()).unwrap();
                    match name.parent() == Some(dir) {
                        true => name_change(&mut self.synced_names, &change),
                        false => self.name_changes.push(change),
                    }
                }
            }
        }
    }

    /// The unsynced changes below `root`: how many fates each can have.
    fn open_changes(&self, root: &Path) -> Vec<usize> {
        let mut open = Vec::new();
        for (from, to, _) in &self.name_changes {
            let name = from.as_ref().or(to.as_ref()).unwrap();
            if name.starts_with(root) {
                open.push(2);
            }
        }
        for n in self.used(root) {
            for (change, status) in &self.inodes[n].changes {
                match (change, status) {
                    (_, Status::Synced) => {}
                    (Change::Write(..), _) => open.push(FATES.len()),
                    (Change::SetLen(_), _) => open.push(2),
                }
            }
        }
        open
    }

    /// The files that a name below `root` can still lead to.
    fn used(&self, root: &Path) -> Vec<usize> {
        let below = |path: &Path| path.starts_with(root);
        let changed = self.name_changes.iter().filter(|(from, to, _)| {
            from.as_deref().is_some_and(below) || to.as_deref().is_some_and(below)
        });
        let named = self.names.iter().chain(&self.synced_names);
        let entries = named.filter(|(path, _)| below(path)).map(|(_, e)| *e);
        let mut used: Vec<_> = entries
            .chain(changed.map(|(_, _, entry)| *entry))
            .filter_map(|entry| match entry {
                Entry::File(n) => Some(n),
                Entry::Dir => None,
            })
            .collect();
        used.sort_unstable();
        used.dedup();
        used
    }

    /// The files below `root` when the open changes have these fates.
    fn files(&self, root: &Path, fates: &[Fate]) -> Files {
        let mut fates = fates.iter().copied();
        let mut names = self.synced_names.clone();
        for change in &self.name_changes {
            let name = change.0.as_ref().or(change.1.as_ref()).unwrap();
            if name.starts_with(root) && fates.next().unwrap() == Fate::Kept {
                name_change(&mut names, change);
            }
        }
        let mut contents = HashMap::new();
        for n in self.used(root) {
            let mut bytes = self.inodes[n].synced.clone();
            for (change, status) in &self.inodes[n].changes {
                let fate = match status {
                    Status::Synced => Fate::Kept,
                    _ => fates.next().unwrap(),
                };
                make(&mut bytes, change, fate);
            }
            contents.insert(n, bytes);
        }
        let mut files = Files::new();
        for (path, entry) in names.iter().filter(|(path, _)| path.starts_with(root)) {
            // Without the entry of its directory a file cannot be found.
            let mut above = path
                .ancestors()
                .skip(1)
                .take_while(|dir| dir.starts_with(root));
            if above.all(|dir| names.get(dir) == Some(&Entry::Dir)) {
                let bytes = match entry {
                    Entry::Dir => None,
                    Entry::File(n) => Some(contents[n].clone()),
                };
                files.insert(path.clone(), bytes);
            }
        }
        files
    }
}

fn make(file: &mut Vec<u8>, change: &Change, fate: Fate) {
    match (change, fate) {
        (_, Fate::Lost) => {}
        (Change::SetLen(len), _) => file.resize(*len as usize, 0),
        (Change::Write(at, bytes), Fate::Kept) => put(file, *at as usize, bytes),
        (Change::Write(at, bytes), Fate::Torn) => {
            put(file, *at as usize, &bytes[..bytes.len() / 2]);
        }
        (Change::Write(at, bytes), Fate::Tail) => {
            let middle = bytes.len() / 2;
            put(file, *at as usize + middle, &bytes[middle..]);
        }
        (Change::Write(at, bytes), Fate::Zeros) => {
            // Bytes that were there before stay.
            let end = *at as usize + bytes.len();
            if file.len() < end {
                file.resize(end, 0);
            }
        }
    }
}

#[test]
fn either_half_of_an_overwrite_can_reach_the_disk_first() {
    let change = Change::Write(1, b"1234".to_vec());
    for (fate, expected) in [(Fate::Torn, b"a12def"), (Fate::Tail, b"abc34f")] {
        let mut file = b"abcdef".to_vec();
        make(&mut file, &change, fate);
        assert_eq!(&file, expected);
    }
}

fn name_change(names: &mut BTreeMap<PathBuf, Entry>, (from, to, entry): &NameChange) {
    if let Some(from) = from {
        names.remove(from);
    }
    if let Some(to) = to {
        names.insert(to.clone(), *entry);
    }
}

/// More states and more restarts, for a run by hand.
pub(super) fn thorough() -> bool {
    std::env::var_os("ERGO_POWER_CUTS").is_some_and(|value| value == "all")
}

/// All combinations of fates if there are at most `all_of`, else those where
/// one of the first or last `ends` changes differs from the rest, and `random`
/// ones.
fn combinations(
    open: &[usize],
    rng: &mut StdRng,
    (all_of, ends, random): (usize, usize, usize),
) -> Vec<Vec<Fate>> {
    let count = open.iter().try_fold(1usize, |all, n| all.checked_mul(*n));
    if let Some(count) = count.filter(|count| *count <= all_of) {
        return (0..count)
            .map(|mut n| {
                let fate = |of: &usize| {
                    let fate = FATES[n % of];
                    n /= of;
                    fate
                };
                open.iter().map(fate).collect()
            })
            .collect();
    }
    let (lost, kept) = (vec![Fate::Lost; open.len()], vec![Fate::Kept; open.len()]);
    let mut all = vec![lost.clone(), kept.clone()];
    for n in (0..open.len()).filter(|n| *n < ends || n + ends >= open.len()) {
        for fate in &FATES[..open[n]] {
            for base in [&lost, &kept] {
                let mut fates = base.clone();
                fates[n] = *fate;
                all.push(fates);
            }
        }
    }
    for _ in 0..random {
        let fates = open.iter().map(|of| FATES[rng.random_range(0..*of)]);
        all.push(fates.collect());
    }
    all
}

// ----- starting from a state -----

type Nodes = BTreeMap<u64, Vec<u8>>;

/// What one state of `state.redb` says.
#[derive(Clone, PartialEq, Debug)]
pub(super) struct Said {
    pub row: Option<TreeRow>,
    pub state: Option<(u32, [u8; 33])>,
    root_id: u64,
}

/// Open the database as the next start does. A tree in the old table must be
/// complete.
fn read_database(bytes: Vec<u8>) -> std::result::Result<Said, String> {
    if bytes.is_empty() {
        return Ok(Said {
            row: None,
            state: None,
            root_id: 0,
        });
    }
    let image = Image(Mutex::new(bytes));
    let db = Database::builder().create_with_backend(image);
    let txn = db.map_err(|e| format!("redb: {e}"))?;
    let txn = txn.begin_read().map_err(|e| e.to_string())?;
    let state = expected_state(&txn).map_err(|e| e.to_string())?;
    let said = Said {
        row: TreeRow::read(&txn).map_err(|e| e.to_string())?,
        state,
        root_id: state.map_or(0, |_| committed_root_id(&txn).unwrap()),
    };
    if said.row.is_none() && state.is_some() {
        let mut nodes = Nodes::new();
        let table = NodeReader::from_table(&txn).map_err(|e| e.to_string())?;
        let read = table.scan(|id, node| {
            nodes.insert(id, node.into());
            Ok(())
        });
        read.map_err(|e| format!("the old table: {e}"))?;
        check_root(&nodes, &said).map_err(|e| format!("the old table: {e}"))?;
    }
    Ok(said)
}

/// The nodes lead to the state root, and there are no others.
fn check_root(nodes: &Nodes, said: &Said) -> std::result::Result<(), String> {
    fn walk(
        nodes: &Nodes,
        id: u64,
        seen: &mut usize,
    ) -> std::result::Result<(ergo_primitives::digest::Digest32, u8), String> {
        *seen += 1;
        let node = nodes.get(&id).ok_or(format!("node {id} is missing"))?;
        match node_from_bytes(node).map_err(|e| e.to_string())? {
            AvlNode::Leaf {
                key,
                value,
                next_key,
                ..
            } => Ok((leaf_label(&key, &value, &next_key), 0)),
            AvlNode::Internal {
                balance,
                left,
                right,
                ..
            } => {
                let (left, l) = walk(nodes, left, seen)?;
                let (right, r) = walk(nodes, right, seen)?;
                Ok((internal_label(balance, &left, &right), l.max(r) + 1))
            }
        }
    }
    let mut seen = 0;
    let (label, height) = walk(nodes, said.root_id, &mut seen)?;
    let root = said.state.ok_or("there is no state")?.1;
    if root_digest(&label, height).as_bytes() != &root {
        return Err("another state root".into());
    }
    match nodes.len() - seen {
        0 => Ok(()),
        more => Err(format!("{more} nodes too many")),
    }
}

fn write_files(from: &Path, to: &Path, files: &Files) {
    for (path, bytes) in files {
        let path = to.join(path.strip_prefix(from).unwrap());
        match bytes {
            None => std::fs::create_dir(path).unwrap(),
            Some(bytes) => std::fs::write(path, bytes).unwrap(),
        }
    }
}

fn hash_of(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default, Debug)]
pub(super) struct Found {
    pub cuts: usize,
    pub states: usize,
    /// Cuts followed by a full store restart and a second round of cuts.
    pub restarted: Vec<usize>,
    /// Different heights and forms the database had.
    pub said: usize,
    pub problems: Vec<String>,
    /// What the database says when nothing unsynced was kept at the end.
    pub last: Option<Said>,
}

/// A state to start from in another directory: all files.
pub(super) type Restart<'a> = &'a mut dyn FnMut(&dyn Fn(&Path), &Said);

/// Cut the power after every operation of `log`, which began with `before`,
/// and open every state that can be left. Some are handed to `restart` as well.
pub(super) fn explore(
    root: &Path,
    before: &Path,
    log: &[Op],
    seed: u64,
    restart: Option<(usize, Restart<'_>)>,
) -> Found {
    let mut rng = StdRng::seed_from_u64(seed);
    // What redb leaves is its own matter; here it only has to say what it says.
    let of_redb = if thorough() { (64, 6, 6) } else { (8, 1, 3) };
    // Reserve the last restart for the durable state after the whole log.
    // Pick one of the distinct, readable states in each interval of cuts,
    // giving later checkpoints and rollbacks the same chance as startup.
    let intervals = restart.as_ref().map_or(0, |(n, _)| n - 1);
    let mut choose = StdRng::seed_from_u64(!seed);
    let mut counts = vec![0_usize; intervals];
    let mut samples = vec![None; intervals];
    let mut disk = Disk::read(before);
    let move_root = |map: BTreeMap<PathBuf, Entry>| -> BTreeMap<PathBuf, Entry> {
        let moved = |path: PathBuf| root.join(path.strip_prefix(before).unwrap());
        map.into_iter().map(|(path, e)| (moved(path), e)).collect()
    };
    disk.names = move_root(disk.names);
    disk.synced_names = move_root(disk.synced_names);
    let database = root.join("state.redb");
    let tree = root.join("state.tree");
    let mut found = Found::default();
    let mut read: HashMap<u64, Said> = HashMap::new();
    let mut said: Vec<(Said, Files)> = Vec::new();
    let mut seen = HashSet::new();
    let mut nodes_at: HashMap<u64, Nodes> = HashMap::new();
    for cut in 0..=log.len() {
        if cut > 0 {
            disk.apply(&log[cut - 1]);
        }
        let touches = |op: Option<&Op>| match op {
            Some(Op::Write(path, ..) | Op::SetLen(path, _)) => (*path == database, false),
            Some(Op::Sync(path) | Op::SyncFailed(path)) => (*path == database, true),
            _ => (false, false),
        };
        // redb writes many pages between two syncs. The states just before and
        // after a sync have all of them; look at a few in between.
        let (last, _) = touches(cut.checked_sub(1).and_then(|n| log.get(n)));
        let (next, next_syncs) = touches(log.get(cut));
        if cut == 0 || last && (!next || next_syncs || rng.random_bool(0.1)) {
            said.clear();
            for fates in combinations(&disk.open_changes(&database), &mut rng, of_redb) {
                let files = disk.files(&database, &fates);
                let bytes = files.get(&database).cloned().flatten().unwrap_or_default();
                let key = hash_of(&bytes);
                let this = match read.get(&key) {
                    Some(said) => said.clone(),
                    None => match read_database(bytes) {
                        Ok(said) => read.entry(key).or_insert(said).clone(),
                        // redb has not finished its first commit in a new file.
                        // Versions before 0.20 cannot open that either.
                        Err(_) if !disk.inode(&database).synced.starts_with(b"redb") => continue,
                        Err(error) => {
                            let what = format!("cut {cut} {fates:?}: state.redb: {error}");
                            found.problems.push(what);
                            continue;
                        }
                    },
                };
                if !said.iter().any(|(other, _)| *other == this) {
                    said.push((this, files));
                }
            }
        }
        found.cuts += 1;
        for fates in combinations(&disk.open_changes(&tree), &mut rng, (64, 6, 12)) {
            let files = disk.files(&tree, &fates);
            let key = hash_of(&files);
            for (said, redb) in &said {
                let rows = said.row.map(TreeRow::to_bytes);
                if !seen.insert(hash_of((key, rows, said.state.map(|s| s.0)))) {
                    continue;
                }
                found.states += 1;
                let result = start(root, &files, said, &mut nodes_at);
                if let Err(error) = result {
                    let op = cut.checked_sub(1).map(|n| short(&log[n]));
                    let height = said.state.map(|state| state.0);
                    found.problems.push(format!(
                        "cut {cut} after {op:?}, height {height:?}, record {:?}, {fates:?}: \
                         {error}",
                        said.row.map(|row| row.seq)
                    ));
                } else if intervals > 0 && cut < log.len() {
                    let i = cut * intervals / log.len();
                    counts[i] += 1;
                    if choose.random_range(0..counts[i]) == 0 {
                        samples[i] = Some((cut, redb.clone(), files.clone(), said.clone()));
                    }
                }
            }
        }
    }
    let lost = vec![Fate::Lost; disk.open_changes(&database).len()];
    let files = disk.files(&database, &lost);
    let bytes = files.get(&database).cloned().flatten().unwrap_or_default();
    found.last = read_database(bytes).ok();
    if let Some((_, restart)) = restart {
        let mut again = |cut, redb: &Files, tree: &Files, said: &Said| {
            found.restarted.push(cut);
            restart(
                &|to| {
                    write_files(root, to, redb);
                    write_files(root, to, tree);
                },
                said,
            );
        };
        for (cut, redb, tree, said) in samples.into_iter().flatten() {
            again(cut, &redb, &tree, &said);
        }
        if let Some(said) = &found.last {
            let lost = vec![Fate::Lost; disk.open_changes(&tree).len()];
            again(log.len(), &files, &disk.files(&tree, &lost), said);
        }
    }
    found.said = read
        .values()
        .filter_map(|said| said.row)
        .map(|r| r.seq)
        .collect::<HashSet<_>>()
        .len();
    found
}

fn short(op: &Op) -> String {
    match op {
        Op::Write(path, at, bytes) => format!("Write({path:?}, {at}, {} bytes)", bytes.len()),
        op => format!("{op:?}"),
    }
}

/// Open the tree files as the next start does, and compare the tree with the
/// state root.
fn start(
    from: &Path,
    files: &Files,
    said: &Said,
    nodes_at: &mut HashMap<u64, Nodes>,
) -> std::result::Result<(), String> {
    let dir = tempfile::tempdir().unwrap();
    let _quiet = Watch::start(dir.path());
    write_files(from, dir.path(), files);
    let path = dir.path().join("state.redb");
    let opened = std::panic::catch_unwind(|| TreeFiles::open(&path, said.row, said.state));
    let tree = opened
        .map_err(|_| "a panic".to_string())?
        .map_err(|e| e.to_string())?;
    let Some(row) = said.row else {
        return Ok(());
    };
    let mut nodes = Nodes::new();
    let view = NodeReader::files(tree.view().ok_or("there is no tree")?);
    let read = view.scan(|id, node| {
        nodes.insert(id, node.into());
        Ok(())
    });
    read.map_err(|e| e.to_string())?;
    let key = hash_of((row.seq, said.state));
    match nodes_at.get(&key) {
        Some(same) if *same == nodes => Ok(()),
        _ => {
            check_root(&nodes, said)?;
            nodes_at.insert(key, nodes);
            Ok(())
        }
    }
}
