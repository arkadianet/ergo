//! For tests that build or damage a tree by hand.

use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use redb::Database;

use super::{BlockState, TreeFiles};
use crate::avl::arena::CachedDiskArena;
use crate::avl::node::{AvlNode, NodeId};

/// Files that no store holds, with their databases.
static HELD: Mutex<Vec<(Weak<Database>, Arc<TreeFiles>)>> = Mutex::new(Vec::new());

fn attach(db: &Arc<Database>, files: &Arc<TreeFiles>) {
    crate::redb_util::attach_tree_files(db, files);
    let mut held = HELD.lock().unwrap();
    held.retain(|(db, _)| db.strong_count() > 0);
    held.push((Arc::downgrade(db), Arc::clone(files)));
}

/// Keep the tree of an open store for a test that goes on with only the
/// database.
pub fn hold(db: &Arc<Database>) {
    attach(db, &files_of(db));
}

/// Give a database without a state an empty tree.
pub fn new_tree(db: &Arc<Database>, path: &Path) -> Arc<TreeFiles> {
    let files = Arc::new(TreeFiles::empty(path));
    let block = BlockState {
        height: 0,
        header_id: [0; 32],
        root: [0; 33],
    };
    let tree = files.create(block, |_| Ok(())).unwrap();
    files
        .replace(crate::begin_write_qr(db).unwrap(), tree)
        .unwrap();
    attach(db, &files);
    files
}

/// The tree of `db`. A database without one gets an empty tree, whose files are
/// gone with the test.
pub fn files_of(db: &Arc<Database>) -> Arc<TreeFiles> {
    crate::redb_util::tree_files_of(db).unwrap_or_else(|| {
        let dir = tempfile::tempdir().unwrap();
        new_tree(db, &dir.path().join("state.redb"))
    })
}

/// An arena over the tree of `db`.
pub fn arena(db: &Arc<Database>, byte_budget: usize) -> CachedDiskArena {
    CachedDiskArena::new(files_of(db), byte_budget)
}

pub fn put(db: &Arc<Database>, nodes: impl IntoIterator<Item = (NodeId, AvlNode)>) {
    let nodes = nodes.into_iter();
    let nodes = nodes.map(|(id, node)| (id, Some(crate::store::node_to_bytes(&node))));
    change(db, &nodes.collect::<Vec<_>>());
}

/// Write nodes, or remove those without bytes, without touching anything else.
pub fn change(db: &Arc<Database>, nodes: &[(u64, Option<Vec<u8>>)]) {
    let files = files_of(db);
    let block = files.current().expect("a tree").index().tip.block;
    let nodes = nodes.iter().map(|(id, node)| (*id, node.as_deref()));
    let txn = crate::begin_write_qr(db).unwrap();
    let record = files.append(block, &nodes.collect()).unwrap();
    record.commit(txn, true).unwrap();
}

/// All nodes of the last commit, by id.
pub fn nodes(db: &Database) -> Vec<(u64, Vec<u8>)> {
    let files = crate::redb_util::tree_files_of(db);
    let (_, reader) = super::NodeReader::begin_read(db, files.as_deref()).unwrap();
    let mut all = Vec::new();
    reader
        .scan(|id, node| {
            all.push((id, node.to_vec()));
            Ok(())
        })
        .unwrap();
    all
}

/// Put a stopped node's tree back into the table that versions before 0.20
/// used, as if one of them had written the directory.
pub fn to_old_format(path: &Path) {
    use crate::store::{AVL_NODES, CHAIN_STATE_META, DATA_DIR_STATE_TYPE_KEY, STATE_META};
    use redb::ReadableDatabase;

    let db = Database::open(path).unwrap();
    let read = db.begin_read().unwrap();
    let nodes = super::NodeReader::open_offline(path, &read).unwrap();
    let write = crate::begin_write_qr(&db).unwrap();
    let mut table = write.open_table(AVL_NODES).unwrap();
    nodes
        .scan(|id, node| Ok(table.insert(id, node).map(drop)?))
        .unwrap();
    drop(table);
    let mut meta = write.open_table(STATE_META).unwrap();
    meta.remove(super::TREE_ROW_KEY).unwrap();
    drop(meta);
    let mut chain = write.open_table(CHAIN_STATE_META).unwrap();
    chain
        .insert(DATA_DIR_STATE_TYPE_KEY, b"utxo".as_slice())
        .unwrap();
    drop(chain);
    write.commit().unwrap();
    drop((nodes, read, db));
    std::fs::remove_dir_all(super::root_of(path)).unwrap();
}

/// After a test has written another height or state root into `state.redb`:
/// make the tree files belong to it again.
pub fn follow_tip(db: &Database) {
    use redb::ReadableDatabase;

    let Some(files) = crate::redb_util::tree_files_of(db) else {
        return;
    };
    let state = super::expected_state(&db.begin_read().unwrap()).unwrap();
    let Some((height, root)) = state.filter(|_| files.current().is_some()) else {
        return;
    };
    let block = BlockState {
        height,
        header_id: [0; 32],
        root,
    };
    let txn = crate::begin_write_qr(db).unwrap();
    let record = files.append(block, &super::Changes::new()).unwrap();
    record.commit(txn, true).unwrap();
}

/// Copy a store as a killed process leaves it.
pub fn copy_store(from: &Path, to: &Path) {
    // Even different database filenames can name the same block files.
    assert_ne!(
        from.parent().unwrap().canonicalize().unwrap(),
        to.parent().unwrap().canonicalize().unwrap()
    );
    // The database first: the tree can be ahead of it, never behind.
    std::fs::copy(from, to).unwrap();
    for entry in std::fs::read_dir(from.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().starts_with("blocks-") && entry.path().is_dir() {
            let dest = to.parent().unwrap().join(entry.file_name());
            std::fs::create_dir_all(&dest).unwrap();
            for f in std::fs::read_dir(entry.path()).unwrap() {
                let f = f.unwrap();
                std::fs::copy(f.path(), dest.join(f.file_name())).unwrap();
            }
        }
    }
    let (from, to) = (super::root_of(from), super::root_of(to));
    let _ = std::fs::remove_dir_all(&to);
    for tree in std::fs::read_dir(from).into_iter().flatten() {
        let tree = tree.unwrap();
        let target = to.join(tree.file_name());
        std::fs::create_dir_all(&target).unwrap();
        for file in std::fs::read_dir(tree.path()).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), target.join(file.file_name())).unwrap();
        }
    }
}

/// Open the database of a stopped store together with its tree.
pub fn open_database(path: &Path) -> Arc<Database> {
    use redb::ReadableDatabase;

    let db = Arc::new(Database::open(path).unwrap());
    let row = super::TreeRow::read(&db.begin_read().unwrap()).unwrap();
    let files = Arc::new(TreeFiles::open(path, row, None).unwrap());
    attach(&db, &files);
    db
}
