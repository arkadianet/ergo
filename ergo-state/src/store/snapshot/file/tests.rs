use std::collections::BTreeMap;

use super::*;
use crate::avl::snapshot_codec::{SnapshotServer, MAINNET_MANIFEST_DEPTH};
use crate::avl::tree::AvlTree;
use crate::store::meta::StateMeta;
use crate::store::{node_to_bytes, StateStore, STATE_META};
use crate::tree_files::{testing, BlockState};
use redb::Durability;

// ----- helpers -----

fn tree(from: u32, to: u32) -> AvlTree {
    let mut tree = AvlTree::new();
    for n in from..to {
        let key = *blake2b256(&n.to_be_bytes()).as_bytes();
        tree.insert(key, vec![n as u8; (n % 300) as usize]);
    }
    tree
}

/// Bytes of an internal node as old databases have them, without labels.
fn without_labels(node: &AvlNode) -> Vec<u8> {
    let AvlNode::Internal {
        key,
        left,
        right,
        balance,
        ..
    } = node
    else {
        return node_to_bytes(node);
    };
    let mut bytes = vec![1];
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(&left.to_be_bytes());
    bytes.extend_from_slice(&right.to_be_bytes());
    bytes.push(*balance as u8);
    bytes
}

/// Make `tree` the state after the block at `height`.
fn commit(
    store: &StateStore,
    tree: &AvlTree,
    height: u32,
    durability: Durability,
    bytes: fn(&AvlNode) -> Vec<u8>,
) {
    let mut write = crate::begin_write_qr(&store.db).unwrap();
    write.set_durability(durability).unwrap();
    let mut nodes: BTreeMap<_, _> = testing::nodes(&store.db)
        .into_iter()
        .map(|(id, _)| (id, None))
        .collect();
    nodes.extend(tree.all_nodes().iter().map(|(id, n)| (*id, Some(bytes(n)))));
    let block = BlockState {
        height,
        header_id: [0; 32],
        root: *tree.root_digest().as_bytes(),
    };
    let changes = nodes.iter().map(|(id, node)| (*id, node.as_deref()));
    let record = store.tree_files.append(block, &changes.collect()).unwrap();
    {
        let meta = StateMeta {
            height,
            tree_height: tree.tree_height(),
            root_digest: *tree.root_digest().as_bytes(),
            root_node_id: tree.root_id(),
        };
        let mut metas = write.open_table(STATE_META).unwrap();
        metas.insert("root", meta.serialize().as_slice()).unwrap();
    }
    let durable = matches!(durability, Durability::Immediate);
    record.commit(write, durable).unwrap();
}

fn store() -> (tempfile::TempDir, StateStore) {
    let tmp = tempfile::tempdir().unwrap();
    let mut store = StateStore::open(&tmp.path().join("state.redb")).unwrap();
    store.initialize_genesis(&[([1; 32], vec![1])]).unwrap();
    (tmp, store)
}

fn go_on() -> impl FnMut() -> Result<(), &'static str> {
    || Ok(())
}

fn files(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| entries.count())
}

/// What a peer gets from the file is what it got from the snapshot in memory.
fn assert_same(file: &SnapshotFile, tree: &AvlTree, height: u32, depth: u8) {
    let server = SnapshotServer::build(tree, height, depth).unwrap();
    assert_eq!(file.height(), server.height);
    assert_eq!(file.manifest_id(), server.manifest_id.as_bytes());
    assert_eq!(file.manifest_bytes().unwrap(), server.manifest_bytes);
    assert_eq!(file.chunk_count(), server.chunks.len());
    for (id, bytes) in &server.chunks {
        let chunk = file.chunk_bytes(id.as_bytes()).unwrap();
        assert_eq!(chunk.as_ref(), Some(bytes));
    }
    assert_eq!(file.chunk_bytes(&[0xEE; 32]).unwrap(), None);
}

// ----- happy path -----

#[test]
fn the_file_serves_the_same_bytes_as_the_snapshot_in_memory() {
    let (tmp, store) = store();
    let dir = tmp.path().join("snapshots");
    for (count, depth) in [
        (0, 14),
        (1, 1),
        (2, 1),
        (7, 3),
        (500, 1),
        (500, 6),
        (3000, 9),
        (3000, MAINNET_MANIFEST_DEPTH),
    ] {
        for bytes in [node_to_bytes, without_labels] {
            let tree = tree(0, count);
            let height = 100 + count;
            commit(&store, &tree, height, Durability::Immediate, bytes);
            let snapshot = store.committed_snapshot().unwrap().unwrap();
            let file = snapshot
                .write_snapshot_file(&dir, depth, &mut go_on())
                .unwrap();
            assert_same(&file, &tree, height, depth);
            assert_same(
                &SnapshotFile::open(file.path()).unwrap(),
                &tree,
                height,
                depth,
            );
        }
    }
}

#[test]
fn blocks_applied_meanwhile_do_not_change_the_file() {
    let (tmp, store) = store();
    commit(
        &store,
        &tree(0, 900),
        10,
        Durability::Immediate,
        node_to_bytes,
    );
    let taken = tree(300, 1500);
    commit(&store, &taken, 11, Durability::None, node_to_bytes);
    let snapshot = store.committed_snapshot().unwrap().unwrap();
    commit(&store, &tree(5, 80), 12, Durability::None, node_to_bytes);
    let mut chunks = 0;
    let mut apply = || {
        chunks += 1;
        if chunks % 10 == 0 {
            let durability = match chunks % 20 {
                0 => Durability::Immediate,
                _ => Durability::None,
            };
            let next = tree(chunks, chunks + 700);
            commit(&store, &next, 12 + chunks, durability, node_to_bytes);
        }
        Ok(())
    };
    let file = snapshot
        .write_snapshot_file(tmp.path().join("s").as_path(), 6, &mut apply)
        .unwrap();
    assert!(chunks > 30);
    assert_same(&file, &taken, 11, 6);
}

// ----- error paths -----

#[test]
fn a_snapshot_that_is_not_finished_leaves_no_file() {
    let (tmp, store) = store();
    let dir = tmp.path().join("snapshots");
    let tree = tree(0, 900);
    commit(&store, &tree, 10, Durability::Immediate, node_to_bytes);
    let write = |may_go_on: &mut dyn FnMut() -> Result<(), &'static str>| {
        let snapshot = store.committed_snapshot().unwrap().unwrap();
        let result = snapshot.write_snapshot_file(&dir, 5, may_go_on);
        assert_eq!(files(&dir), 0);
        result.err().unwrap()
    };
    let mut chunks = 0;
    let stopped = write(&mut || {
        chunks += 1;
        assert!(chunks == 1 || files(&dir) == 1);
        (chunks < 20).then_some(()).ok_or("the node stops")
    });
    assert!(matches!(
        stopped,
        SnapshotFileError::Stopped("the node stops")
    ));
    // A node is missing.
    let nodes = tree.all_nodes();
    let (id, _) = nodes
        .iter()
        .find(|(_, node)| matches!(node, AvlNode::Leaf { .. }))
        .unwrap();
    testing::change(&store.db, &[(*id, None)]);
    assert!(matches!(
        write(&mut go_on()),
        SnapshotFileError::State(StateError::DbCorruption { .. })
    ));
}

#[test]
fn a_damaged_file_is_not_served() {
    let (tmp, store) = store();
    commit(
        &store,
        &tree(0, 900),
        10,
        Durability::Immediate,
        node_to_bytes,
    );
    let snapshot = store.committed_snapshot().unwrap().unwrap();
    let file = snapshot
        .write_snapshot_file(tmp.path(), 5, &mut go_on())
        .unwrap();
    let good = std::fs::read(file.path()).unwrap();
    let copy = tmp.path().join("copy.snapshot");
    let ids: Vec<_> = file.chunks.keys().copied().collect();
    for at in (0..good.len())
        .step_by(97)
        .chain(good.len() - 400..good.len())
    {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        std::fs::write(&copy, &bytes).unwrap();
        let noticed = SnapshotFile::open(&copy).and_then(|copy| {
            copy.manifest_bytes()?;
            ids.iter().try_for_each(|id| copy.chunk_bytes(id).map(drop))
        });
        assert!(noticed.is_err(), "byte {at}");
    }
    for len in [0, 10, 40, 300, good.len() / 2, good.len() - 1] {
        std::fs::write(&copy, &good[..len]).unwrap();
        assert!(SnapshotFile::open(&copy).is_err());
    }
}
