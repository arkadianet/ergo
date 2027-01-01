//! What a power cut can leave on the disk.
//!
//! A [`Watch`] records the tree operations and, through a storage backend,
//! the redb operations below the same directory. The
//! [`Disk`] model replays them. What was not synced when the power went can be
//! lost, kept or torn, each change for itself: written bytes, the length of a
//! file, the names in a directory. [`explore`] cuts the power after every
//! operation, builds these states and starts from each of them.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use redb::{Database, ReadableDatabase};

use super::reader::expected_state;
use super::{NodeReader, TreeFiles, TreeRow};
use crate::avl::digest::{internal_label, leaf_label, root_digest};
use crate::avl::node::AvlNode;
use crate::block_files::power::{Observed, Promises};
use crate::store::{committed_root_id, node_from_bytes};

use ergo_storage::power::{combinations, write_files, Disk, Fate, Files, Op};
pub(super) use ergo_storage::power::{no_commit, thorough, watch, Fault, Watch};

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

// ----- starting from a state -----

type Nodes = BTreeMap<u64, Vec<u8>>;

/// What one state of `state.redb` says.
#[derive(Clone, PartialEq, Debug)]
pub(super) struct Said {
    pub row: Option<TreeRow>,
    pub state: Option<(u32, [u8; 33])>,
    root_id: u64,
    pub(super) blocks: Promises,
}

/// Open the database as the next start does. A tree in the old table must be
/// complete.
fn read_database(bytes: Vec<u8>) -> std::result::Result<Said, String> {
    if bytes.is_empty() {
        return Ok(Said {
            row: None,
            state: None,
            root_id: 0,
            blocks: Promises::default(),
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
        blocks: Promises::read(&txn).map_err(|e| e.to_string())?,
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

fn hash_of(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default, Debug)]
pub(super) struct Found {
    pub cuts: usize,
    pub states: usize,
    pub observed: HashSet<Observed>,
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
    let mut disk = Disk::from_copy(before, root);
    let database = root.join("state.redb");
    // Combine changes from all of the database's file stores. Keep redb
    // separate because it has many more independent page writes.
    let mut dirs = vec![root.join("state.tree")];
    for entry in std::fs::read_dir(before).unwrap() {
        let name = entry.unwrap().file_name();
        if name.to_string_lossy().starts_with("blocks-") {
            dirs.push(root.join(name));
        }
    }
    for op in log {
        if let Op::CreateDir(path) = op {
            if path.parent() == Some(root)
                && path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("blocks-")
            {
                dirs.push(path.clone());
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    let changes = |disk: &Disk| {
        dirs.iter()
            .flat_map(|d| disk.open_changes(d))
            .collect::<Vec<_>>()
    };
    let stores = |disk: &Disk, mut fates: &[Fate]| {
        let mut all = Files::new();
        for dir in &dirs {
            let n = disk.open_changes(dir).len();
            all.extend(disk.files(dir, &fates[..n]));
            fates = &fates[n..];
        }
        assert!(fates.is_empty());
        all
    };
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
                        Err(_) if !disk.synced(&database).starts_with(b"redb") => continue,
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
        for fates in combinations(&changes(&disk), &mut rng, (64, 6, 12)) {
            let files = stores(&disk, &fates);
            let key = hash_of(&files);
            for (said, redb) in &said {
                let rows = said.row.map(TreeRow::to_bytes);
                if !seen.insert(hash_of((key, rows, said.state.map(|s| s.0), &said.blocks))) {
                    continue;
                }
                found.states += 1;
                let result = start(root, &files, said, &mut nodes_at, &mut found.observed);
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
            let lost = vec![Fate::Lost; changes(&disk).len()];
            again(log.len(), &files, &stores(&disk, &lost), said);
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
    observations: &mut HashSet<Observed>,
) -> std::result::Result<(), String> {
    let dir = tempfile::tempdir().unwrap();
    let _quiet = Watch::start(dir.path());
    write_files(from, dir.path(), files);
    observations.insert(
        said.blocks
            .check(dir.path())
            .map_err(|e| format!("block files: {e}"))?,
    );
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
