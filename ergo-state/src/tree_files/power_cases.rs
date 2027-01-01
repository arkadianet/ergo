//! What a store does, with the power cut at every point of it (`power.rs`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use super::power::{explore, thorough, Fault, Found, Said, Watch};
use super::*;
use crate::avl::tree::AvlTree;
use crate::store::StateStore;

type Changed = (
    BTreeMap<[u8; 32], ()>,
    BTreeMap<[u8; 32], Vec<u8>>,
    ergo_primitives::digest::ADDigest,
);

fn key(n: u32) -> [u8; 32] {
    *ergo_primitives::digest::blake2b256(&n.to_be_bytes()).as_bytes()
}

fn genesis() -> Vec<([u8; 32], Vec<u8>)> {
    (0..8).map(|n| (key(n), vec![n as u8; 30])).collect()
}

fn header_id(height: u32, branch: u8) -> [u8; 32] {
    let mut id = [branch; 32];
    id[..4].copy_from_slice(&height.to_be_bytes());
    id
}

/// The blocks of a chain that leaves branch 0 after `fork`.
#[derive(Clone, Copy)]
struct Chain {
    fork: u32,
}

impl Chain {
    fn branch(self, height: u32) -> u8 {
        u8::from(height > self.fork)
    }

    /// The changes of the blocks up to `height`, and the root after each.
    fn blocks(self, branch: u8, height: u32) -> Vec<Changed> {
        let mut tree = AvlTree::new();
        for (key, value) in genesis() {
            tree.insert(key, value);
        }
        (1..=height)
            .map(|height| {
                let branch = branch.min(self.branch(height));
                let id = |i| key(1000 * u32::from(branch) + 100 + height * 4 + i);
                let created: BTreeMap<_, _> = (0..3u32)
                    .map(|i| (id(i), vec![height as u8; 20 + (height * i) as usize]))
                    .collect();
                let mut spent = BTreeMap::new();
                if height > 4 && self.branch(height - 4) == branch {
                    let old = 1000 * u32::from(branch) + 100 + (height - 4) * 4;
                    spent.insert(key(old), ());
                }
                for key in spent.keys() {
                    tree.remove(key).unwrap();
                }
                for (key, value) in &created {
                    tree.insert(*key, value.clone());
                }
                (spent, created, tree.root_digest())
            })
            .collect()
    }
}

fn apply(
    store: &mut StateStore,
    chain: Chain,
    branch: u8,
    heights: std::ops::RangeInclusive<u32>,
) -> Result<(), StateError> {
    let blocks = chain.blocks(branch, *heights.end());
    for height in heights {
        let (spent, created, root) = blocks[height as usize - 1].clone();
        let id = header_id(height, branch.min(chain.branch(height)));
        let changes = (spent, created, Default::default());
        store.apply_utxo_changes(height, &id, &root, changes, None, None)?;
    }
    Ok(())
}

fn open(path: &Path) -> StateStore {
    let mut store = StateStore::open(path).unwrap();
    if !store.genesis_committed() {
        store.initialize_genesis(&genesis()).unwrap();
    }
    files(&store).set_limits_for_test(45, 1 << 20);
    store
}

fn files(store: &StateStore) -> Arc<TreeFiles> {
    crate::redb_util::tree_files_of(&store.db_arc()).unwrap()
}

/// The headers that a store looks up when the blocks of a branch come after a
/// rollback.
fn add_headers(store: &StateStore, chain: Chain, heights: std::ops::RangeInclusive<u32>) {
    let write = crate::begin_write_qr(&store.db_arc()).unwrap();
    for height in heights {
        let meta = crate::chain::HeaderMeta {
            parent_id: header_id(height - 1, chain.branch(height - 1)),
            height,
            cumulative_score: vec![1],
            pow_validity: 1,
            timestamp: 1,
        };
        let mut table = write.open_table(crate::store::HEADER_META).unwrap();
        let id = header_id(height, chain.branch(height));
        table.insert(id.as_slice(), &*meta.serialize()).unwrap();
    }
    write.commit().unwrap();
}

/// Record `work` on a copy of what `prepare` leaves, and cut the power
/// everywhere. Starts some of the states for good, goes on with a few blocks,
/// and cuts the power there as well.
fn cut_everywhere(
    name: &str,
    prepare: impl Fn(&Path),
    faults: &[Fault],
    work: impl Fn(&Path),
) -> Found {
    let before = tempfile::tempdir().unwrap();
    prepare(&before.path().join("state.redb"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    if before.path().join("state.redb").exists() {
        testing::copy_store(&before.path().join("state.redb"), &path);
    }
    let watch = Watch::start(dir.path());
    faults.iter().for_each(|fault| watch.fail(*fault));
    work(&path);
    assert_eq!(watch.faults_left(), 0, "{name}: a fault did not happen");
    let log = watch.log();
    let most = match (thorough(), faults.is_empty()) {
        (true, _) => 40,
        (false, true) => 6,
        (false, false) => 2,
    };
    let mut problems = Vec::new();
    let mut again = |write: &dyn Fn(&Path), said: &Said| {
        let (left, next) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        write(left.path());
        write(next.path());
        let watch = Watch::start(next.path());
        let path = next.path().join("state.redb");
        let went_on = std::panic::catch_unwind(|| -> Result<(), StateError> {
            let mut store = open(&path);
            said.blocks.read_back(&store)?;
            let height = store.height();
            assert_eq!(height, said.state.map_or(0, |state| state.0));
            let (_, tip) = store.reader_handle().committed_tip().unwrap().unwrap();
            // Only the fixture's own chains have a next block.
            let headers = store.chain_state().best_header_height;
            if height == 0 && headers == 0 || height > 0 && tip == header_id(height, tip[4]) {
                let branch = if height == 0 { 0 } else { tip[4] };
                let chain = Chain {
                    fork: if branch == 0 { 100 } else { 12 },
                };
                store.set_ibd_mode(true, 2).unwrap();
                apply(&mut store, chain, branch, height + 1..=height + 3)?;
            }
            Ok(())
        });
        match went_on {
            Ok(Ok(())) => {}
            Ok(Err(error)) => problems.push(format!(
                "cannot go on from {:?} at {:?} with {error}",
                said.row, said.state
            )),
            Err(_) => problems.push(format!("a panic after {said:?}")),
        }
        let log = watch.log();
        let found = explore(next.path(), left.path(), &log, 2, None);
        problems.extend(found.problems);
    };
    let mut found = explore(dir.path(), before.path(), &log, 1, Some((most, &mut again)));
    assert_eq!(
        found.restarted.last(),
        Some(&log.len()),
        "{name}: the last durable state must restart, even after a fault"
    );
    assert!(found.restarted.len() <= most);
    found.problems.append(&mut problems);
    eprintln!(
        "{name}: {} operations, {} states, {} records, restarted at {:?}, {} problems",
        found.cuts,
        found.states,
        found.said,
        found.restarted,
        found.problems.len()
    );
    for problem in found.problems.iter().take(6) {
        eprintln!("  {}", problem.chars().take(700).collect::<String>());
    }
    found
}

fn sound(name: &str, prepare: impl Fn(&Path), faults: &[Fault], work: impl Fn(&Path)) -> Found {
    let found = cut_everywhere(name, prepare, faults, work);
    assert!(found.problems.is_empty(), "{name}");
    found
}

/// A new journal begins right after a record was taken back from the old one,
/// and goes on while its checkpoint is not finished.
#[test]
fn a_journal_that_follows_one_that_was_cut() {
    let faults = [Fault::Create("checkpoint.new", 0)];
    let found = sound("cut", new_store, &faults, |path| {
        let chain = Chain { fork: 100 };
        let mut store = open(path);
        files(&store).set_limits_for_test(1000, 1 << 20);
        store.set_ibd_mode(true, 0).unwrap();
        apply(&mut store, chain, 0, 4..=5).unwrap();
        aborted(&mut store, chain, 6);
        files(&store).set_limits_for_test(1, 1 << 20);
        // Someone else's durable commit.
        store.set_ibd_mode(false, 0).unwrap();
        files(&store).wait_for_idle_checkpoint();
        files(&store).set_limits_for_test(1000, 1 << 20);
        store.set_ibd_mode(true, 0).unwrap();
        apply(&mut store, chain, 0, 6..=9).unwrap();
    });
    assert_eq!(height_of(&found), 9);
}

/// The index makes the blocks it has seen durable from its own thread. When it
/// says so, there can be newer blocks that are not. A checkpoint with those
/// would be ahead of what a power cut leaves of `state.redb`.
#[test]
fn a_durable_commit_that_newer_blocks_have_overtaken() {
    let found = sound("overtaken", new_store, &[], |path| {
        let chain = Chain { fork: 100 };
        let mut store = open(path);
        files(&store).set_limits_for_test(1000, 1 << 20);
        store.set_ibd_mode(true, 0).unwrap();
        apply(&mut store, chain, 0, 4..=5).unwrap();
        let durable = files(&store).committed();
        store.set_ibd_mode(true, 100).unwrap();
        apply(&mut store, chain, 0, 6..=8).unwrap();
        files(&store).set_limits_for_test(1, 1 << 20);
        crate::begin_write_qr(&store.db_arc())
            .unwrap()
            .abort()
            .unwrap();
        files(&store).durable_up_to(durable);
        files(&store).wait_for_idle_checkpoint();
        files(&store).set_limits_for_test(1000, 1 << 20);
        apply(&mut store, chain, 0, 9..=10).unwrap();
        // The power goes here: no clean stop.
        std::mem::forget(store);
    });
    assert_eq!(height_of(&found), 5);
}

/// A downloaded section and a header waiting for the background writer
/// may be lost together with the block. Neither may sync its journal early.
/// A submitted section and a header without a background writer must sync it.
#[test]
fn light_commits_between_blocks_and_the_next_durable_commit() {
    use ergo_ser::modifier_id::TYPE_BLOCK_TRANSACTIONS as TXS;

    for fail in [false, true] {
        let faults = [Fault::Sync(JOURNAL, 0)];
        let found = sound(
            "light commits",
            new_store,
            if fail { &faults } else { &[] },
            |path| {
                let mut store = open(path);
                let tree = files(&store);
                tree.set_limits_for_test(1000, 1 << 20);
                let pending = || tree.writer.lock().unwrap().not_synced;
                let chain = Chain { fork: 100 };
                store.set_ibd_mode(true, 100).unwrap();
                apply(&mut store, chain, 0, 4..=4).unwrap();
                assert!(pending());
                store
                    .store_block_section_typed(&key(40), b"download", TXS)
                    .unwrap();
                assert_eq!(
                    store.get_block_section(&key(40)).unwrap().unwrap(),
                    b"download"
                );
                assert!(pending(), "a downloaded section synced the journal");

                // The same header tables as the writer uses, with no timer racing
                // the test to make these commits durable.
                let mut headers = crate::header_store::HeaderSectionTables::new(store.db_arc());
                headers.deferred = Some(Default::default());
                let meta = crate::chain::HeaderMeta {
                    parent_id: header_id(4, 0),
                    height: 5,
                    cumulative_score: vec![5],
                    pow_validity: 1,
                    timestamp: 1,
                };
                headers
                    .store_validated_header(
                        &key(50),
                        b"header",
                        &meta,
                        None,
                        &mut store.chain_state().to_persisted(),
                    )
                    .unwrap();
                assert_eq!(store.get_header(&key(50)).unwrap().unwrap(), b"header");
                assert!(pending(), "a deferred header synced the journal");
                let saved =
                    store.store_block_sections_durable(&key(50), &[(&key(51), b"submitted", TXS)]);
                if fail {
                    assert!(saved.is_err());
                    assert!(store.get_block_section(&key(51)).unwrap().is_none());
                    assert!(matches!(
                        store.store_block_section_typed(&key(52), b"later", TXS),
                        Err(StateError::TreeFilesStopped { .. })
                    ));
                    return;
                }
                saved.unwrap();
                assert!(!pending());
                apply(&mut store, chain, 0, 5..=5).unwrap();
                assert!(pending());
                store
                    .store_validated_header(&key(53), b"other header", &meta, None)
                    .unwrap();
                assert!(!pending(), "a durable header did not sync the journal");
            },
        );
        assert_eq!(height_of(&found), if fail { 3 } else { 5 });
    }
}

/// The database file itself is there, whatever else a new node has done.
fn empty_file(path: &Path) {
    std::fs::write(path, []).unwrap();
}

fn new_store(path: &Path) {
    let mut store = open(path);
    apply(&mut store, Chain { fork: 12 }, 0, 1..=3).unwrap();
}

fn height_of(found: &Found) -> u32 {
    found.last.as_ref().unwrap().state.unwrap().0
}

// ----- cases -----

#[test]
fn blocks_checkpoints_a_rollback_and_a_clean_stop() {
    let found = sound("blocks", new_store, &[], |path| {
        let chain = Chain { fork: 12 };
        let mut store = open(path);
        store.enable_persist_pipeline(4).unwrap();
        store.set_ibd_mode(false, 3).unwrap();
        apply(&mut store, chain, 0, 4..=16).unwrap();
        store.flush_persist_pipeline().unwrap();
        files(&store).wait_for_idle_checkpoint();
        store.rollback_to(12).unwrap();
        add_headers(&store, chain, 13..=26);
        apply(&mut store, chain, 1, 13..=26).unwrap();
        store.shutdown_cleanly().unwrap();
    });
    assert_eq!(height_of(&found), 26, "a clean stop loses nothing");
    assert!(found.said > 5);
    // Also exercise an intermediate state in the later half, before shutdown.
    let last = found.cuts - 1;
    assert!(found
        .restarted
        .iter()
        .any(|&cut| cut > last / 2 && cut < last));
}

/// A block whose commit fails after its record is in the journal.
fn aborted(store: &mut StateStore, chain: Chain, height: u32) {
    let watch = super::power::watch(store.database_path()).unwrap();
    let others = watch.faults_left();
    watch.fail(Fault::NoCommit);
    apply(store, chain, 0, height..=height).unwrap_err();
    assert_eq!(watch.faults_left(), others);
    assert_eq!(store.height(), height - 1);
}

#[test]
fn blocks_that_are_taken_back_before_their_commit() {
    let found = sound("aborts", new_store, &[], |path| {
        let chain = Chain { fork: 100 };
        let mut store = open(path);
        store.set_ibd_mode(true, 3).unwrap();
        for height in 4..=24 {
            if height % 2 == 0 {
                aborted(&mut store, chain, height);
                aborted(&mut store, chain, height);
            }
            apply(&mut store, chain, 0, height..=height).unwrap();
            if height == 14 {
                files(&store).wait_for_idle_checkpoint();
            }
        }
    });
    assert_eq!(height_of(&found), 24);
}

#[test]
fn a_new_store() {
    let found = sound("new", empty_file, &[], new_store);
    assert_eq!(height_of(&found), 3);
}

fn old_store(path: &Path) {
    let mut store = open(path);
    apply(&mut store, Chain { fork: 12 }, 0, 1..=3).unwrap();
    crate::maintenance::test_set_tip(&store.db_arc(), 3);
    drop(store);
    testing::to_old_format(path);
}

#[test]
fn a_conversion() {
    let found = sound("conversion", old_store, &[], |path| {
        let store = StateStore::open(path).unwrap();
        store.verify_or_init_state_type("utxo").unwrap();
    });
    assert_eq!(height_of(&found), 3);
    assert!(found.last.unwrap().row.is_some());
}

#[test]
fn a_conversion_that_fails() {
    for fault in [
        Fault::Write(".checkpoint", 0),
        Fault::Sync(".checkpoint", 0),
        Fault::Create(".journal", 0),
        Fault::Sync("CURRENT.new", 0),
        Fault::Rename("CURRENT", 0),
        Fault::SyncDir("", 0), // first journal
        Fault::SyncDir("", 1), // CURRENT
        Fault::SyncDir("state.tree", 0),
    ] {
        let found = sound(
            &format!("conversion, {fault:?}"),
            old_store,
            &[fault],
            |path| {
                assert!(StateStore::open(path).is_err());
            },
        );
        assert!(found.last.unwrap().row.is_none(), "still an old directory");
    }
}

/// The journal after the last one, with a record that `state.redb` never came
/// to name. The start removes it, and goes on with the same numbers in the
/// journal before.
#[test]
fn a_journal_that_was_removed_stays_away() {
    let prepare = |path: &Path| {
        new_store(path);
        let db = testing::open_database(path);
        let files = crate::redb_util::tree_files_of(&db).unwrap();
        let store = files.current().unwrap();
        let tip = store.index().tip;
        let next = TreeTip {
            seq: tip.seq + 1,
            ..tip
        };
        let layer = store.new_layer(2, tip, true).unwrap();
        let mut record = Vec::new();
        let node = [7; 50];
        let changes = Changes::from([(1, None), (900, Some(&node[..]))]);
        journal::encode(&mut record, &next, &changes).unwrap();
        let end = layer.end.load(Ordering::Acquire);
        write_all_at(&layer.file, &layer.path, &record, end).unwrap();
    };
    let failed = sound(
        "sync after removal",
        prepare,
        &[Fault::SyncDir("", 0)],
        |path| {
            assert!(StateStore::open(path).is_err());
        },
    );
    assert_eq!(height_of(&failed), 3);
    let found = sound("removed", prepare, &[], |path| {
        let mut store = open(path);
        store.set_ibd_mode(true, 0).unwrap();
        apply(&mut store, Chain { fork: 100 }, 0, 4..=6).unwrap();
    });
    assert_eq!(height_of(&found), 6);
}

#[test]
fn a_checkpoint_that_cannot_publish_its_files() {
    for fault in [
        Fault::SyncDir("", 1), // new journal, after the sync on open
        Fault::Rename(".checkpoint", 0),
        Fault::SyncDir("", 2), // checkpoint
        Fault::Rename("CURRENT", 0),
        Fault::SyncDir("", 3), // CURRENT
    ] {
        let found = sound(
            &format!("checkpoint, {fault:?}"),
            new_store,
            &[fault],
            |path| {
                let mut store = open(path);
                files(&store).set_limits_for_test(1, 1 << 20);
                store.set_ibd_mode(true, 0).unwrap();
                apply(&mut store, Chain { fork: 100 }, 0, 4..=4).unwrap();
                files(&store).wait_for_idle_checkpoint();
            },
        );
        assert_eq!(height_of(&found), 4);
    }
}

#[test]
fn a_tree_that_replaces_another() {
    let found = sound("snapshot", empty_file, &[], |path| {
        let mut store = StateStore::open(path).unwrap();
        store.initialize_genesis(&genesis()).unwrap();
        let headers = crate::test_helpers::seed_dense_mainnet_headers(&mut store, 2).unwrap();
        let (height, id) = headers[1];
        let (tree, root) = crate::test_helpers::reconstructed_snapshot_fixture(24, height);
        store
            .install_snapshot_state(tree, height, id, &root)
            .unwrap();
    });
    assert_eq!(height_of(&found), 2);
}

/// Whatever fails, and whatever the node does then: the next start finds a
/// block.
fn with_faults(pipeline: bool, cases: &[&[Fault]]) {
    for faults in cases {
        let name = format!("{faults:?}, writer thread: {pipeline}");
        sound(&name, new_store, faults, |path| {
            let chain = Chain { fork: 100 };
            let mut store = open(path);
            if pipeline {
                store.enable_persist_pipeline(4).unwrap();
                store.set_ibd_mode(false, 3).unwrap();
            } else {
                store.set_ibd_mode(true, 3).unwrap();
            }
            for height in 4..=24 {
                if apply(&mut store, chain, 0, height..=height).is_err() {
                    break;
                }
            }
            let _ = store.shutdown_cleanly();
        });
    }
}

const JOURNAL: &str = ".journal";
const SYNCS: [&[Fault]; 5] = [
    &[Fault::Sync(JOURNAL, 0)],
    &[Fault::Sync(JOURNAL, 1)],
    &[Fault::Sync(JOURNAL, 2)],
    &[Fault::Sync(JOURNAL, 3)],
    &[Fault::Sync(JOURNAL, 4)],
];
const OTHERS: [&[Fault]; 7] = [
    &[Fault::Write(JOURNAL, 1)],
    &[Fault::Write(JOURNAL, 4)],
    &[Fault::Write(JOURNAL, 0), Fault::SetLen(JOURNAL, 0)],
    &[Fault::Create("00000002.journal", 0)],
    &[Fault::Sync("checkpoint.new", 0)],
    &[Fault::Sync("CURRENT.new", 0)],
    &[Fault::Sync("state.redb", 5)],
];

#[test]
fn a_journal_that_cannot_be_synced_by_the_writer_thread() {
    with_faults(true, &SYNCS);
}

#[test]
fn a_journal_that_cannot_be_synced() {
    with_faults(false, &SYNCS);
}

#[test]
fn a_disk_that_fails_the_writer_thread() {
    with_faults(true, &OTHERS);
}

#[test]
fn a_disk_that_fails() {
    with_faults(false, &OTHERS);
}

/// A mined block must survive as one unit. Check the three exact wire
/// payloads independently of the catalog and of the current tree row.
#[test]
fn submission_publishes_header_body_and_proof_as_one_unit() {
    use ergo_ser::modifier_id::ExpectedSections;
    let fixtures: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../test-vectors/mainnet/headers_1_10.json"
    ))
    .unwrap();
    let bytes = hex::decode(fixtures[3]["bytes"].as_str().unwrap()).unwrap();
    let h = ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&bytes))
        .unwrap();
    let id = ergo_storage::hash(&bytes);
    let expected = ExpectedSections::from_header(
        &id,
        h.transactions_root.as_bytes(),
        h.extension_root.as_bytes(),
        h.ad_proofs_root.as_bytes(),
    );
    let meta = crate::chain::HeaderMeta {
        parent_id: *h.parent_id.as_bytes(),
        height: h.height,
        cumulative_score: vec![4],
        pow_validity: 1,
        timestamp: h.timestamp,
    };
    let sections = [
        (
            &expected.transactions_id,
            b"transactions plus witnesses".as_slice(),
            102,
        ),
        (&expected.extension_id, b"extension".as_slice(), 108),
        (&expected.ad_proofs_id, b"proof".as_slice(), 104),
    ];
    let expected: BTreeMap<_, _> = sections
        .iter()
        .map(|(id, data, _)| (**id, ergo_storage::hash(data)))
        .collect();
    for fault in [
        None,
        Some(Fault::Write(".blk", 0)),
        Some(Fault::Write(".blk", 1)),
        Some(Fault::SyncDir("", 0)),
        Some(Fault::SyncDir("", 2)),
        Some(Fault::Sync(".blk", 0)),
        Some(Fault::Sync(".blk", 1)),
    ] {
        let found = sound("submission", new_store, &[], |path| {
            let mut store = open(path);
            store.set_ad_proofs_suffix_length(Some(100), false);
            // Count only directory operations in the submission itself.
            if let Some(fault) = fault {
                super::power::watch(path).unwrap().fail(fault);
            }
            let result = store.store_submitted_block(&id, &bytes, &meta, None, &sections);
            assert_eq!(result.is_err(), fault.is_some(), "{result:?}");
            assert_eq!(store.get_header(&id).unwrap().is_some(), fault.is_none());
            if fault.is_some() {
                assert!(crate::begin_write_qr(&store.db_arc()).is_err());
            }
        });
        let mut saw_submission = false;
        for observed in found.observed {
            if observed.headers.contains(&id) {
                assert_eq!(observed.sections, expected);
                saw_submission = true;
            } else {
                assert!(observed.sections.is_empty());
            }
        }
        assert_eq!(saw_submission, fault.is_none());
    }
}

/// Stage independent, deterministic wire payloads. Use the same header
/// prefixes and height lookups as network delivery. The long body and
/// proof cross different frame boundaries. An extension shares a body frame.
fn downloads(height: u32, branch: u8) -> Vec<([u8; 32], Vec<u8>, u8)> {
    let header = header_id(height, branch);
    [(102, 65_545), (104, 131_079), (108, 68)]
        .into_iter()
        .map(|(kind, len)| {
            let mut bytes = header.to_vec();
            bytes.resize(len, kind);
            (ergo_storage::hash(&bytes), bytes, kind)
        })
        .collect()
}

fn deliver(store: &StateStore, height: u32, branch: u8) {
    for (id, bytes, kind) in downloads(height, branch) {
        assert!(store
            .receive_block_section(id, bytes, kind)
            .unwrap()
            .is_empty());
    }
}

fn at_fork(path: &Path) {
    let mut store = open(path);
    apply(&mut store, Chain { fork: 12 }, 0, 1..=12).unwrap();
    let tx = crate::begin_write_qr(&store.db_arc()).unwrap();
    for (h, branch) in [(13, 0), (14, 0), (13, 1)] {
        for (id, _, _) in downloads(h, branch) {
            tx.open_table(crate::store::SECTION_HEIGHT_INDEX)
                .unwrap()
                .insert(id.as_slice(), h)
                .unwrap();
        }
    }
    tx.commit().unwrap();
}

/// The file holding height 13 is sealed while the next light commit is
/// pending. A cut can recover an active file, a seal and its successor,
/// a displaced branch by ID, or the new branch at exactly the same height.
#[test]
fn applied_frames_roll_over_and_survive_a_pipeline_rollback() {
    let chain = Chain { fork: 12 };
    let found = sound("rollover", at_fork, &[], |path| {
        let mut store = open(path);
        store.set_ad_proofs_suffix_length(Some(100), false);
        store.enable_persist_pipeline(4).unwrap();
        store.set_ibd_mode(true, 100).unwrap();
        deliver(&store, 13, 0);
        apply(&mut store, chain, 0, 13..=13).unwrap();
        store.flush_persist_pipeline().unwrap();
        crate::begin_write_qr(&store.db_arc())
            .unwrap()
            .commit()
            .unwrap();
        crate::block_files::power::rollover(&store.db_arc(), ergo_storage::block::Stream::Body);
        deliver(&store, 14, 0);
        apply(&mut store, chain, 0, 14..=14).unwrap();
        store.flush_persist_pipeline().unwrap();
        store.set_ibd_mode(false, 0).unwrap();
        store.rollback_to(12).unwrap();
        add_headers(&store, chain, 13..=16);
        deliver(&store, 13, 1);
        apply(&mut store, chain, 1, 13..=13).unwrap();
        store.shutdown_cleanly().unwrap();
    });
    assert_eq!(height_of(&found), 13);
    let mut phases = [false; 4];
    let mut expected = BTreeMap::new();
    for (h, branch) in [(13u64, 0), (14, 0), (13, 1)] {
        for (id, bytes, _) in downloads(h as u32, branch) {
            expected.insert(id, (h, branch, ergo_storage::hash(&bytes)));
        }
    }
    for observed in found.observed {
        let replaced = observed.chain.get(&13) == Some(&header_id(13, 1));
        let displaced = !observed.displaced.is_empty();
        if replaced {
            phases[3] = true;
        } else if displaced {
            phases[2] = true;
        } else if observed.chain.contains_key(&14) {
            phases[1] = true;
        } else if observed.chain.contains_key(&13) {
            phases[0] = true;
        }
        assert_eq!(
            observed.sealed,
            usize::from(displaced || observed.chain.contains_key(&14))
        );
        for (id, &(height, branch, digest)) in &expected {
            let old = displaced && branch == 0;
            let current = observed.chain.get(&height) == Some(&header_id(height as u32, branch));
            assert_eq!(observed.displaced.contains(id), old);
            assert_eq!(
                observed.sections.get(id),
                (old || current).then_some(&digest)
            );
        }
    }
    assert_eq!(phases, [true; 4]);
}

#[test]
fn a_pipeline_file_failure_never_publishes_the_applied_height() {
    for fault in [Fault::Write(".blk", 1), Fault::Sync(".blk", 1)] {
        let found = sound("applied failure", at_fork, &[fault], |path| {
            let mut store = open(path);
            store.set_ad_proofs_suffix_length(Some(100), false);
            store.enable_persist_pipeline(4).unwrap();
            store.set_ibd_mode(false, 0).unwrap();
            deliver(&store, 13, 0);
            let result = apply(&mut store, Chain { fork: 12 }, 0, 13..=13)
                .and_then(|()| store.flush_persist_pipeline());
            // A write failure precedes visibility. The worker can report
            // a sync failure after a visibility waiter has returned.
            if matches!(fault, Fault::Write(..)) {
                assert!(result.is_err());
            }
            assert!(store.shutdown_cleanly().is_err());
        });
        assert_eq!(height_of(&found), 12);
        for observed in found.observed {
            assert!(!observed.chain.contains_key(&13));
            assert!(observed.sections.is_empty());
        }
    }
}

/// The number of visible jobs alone cannot identify a durable branch.
#[test]
fn derived_files_observe_only_durable_block_identities_across_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let chain = Chain { fork: 3 };
    let mut store = open(&path);
    let reader = store.reader_handle();
    store.set_ibd_mode(true, 100).unwrap();
    apply(&mut store, chain, 0, 1..=3).unwrap();
    let earlier = files(&store).committed();
    store.set_ibd_mode(false, 0).unwrap();
    store.set_ibd_mode(true, 100).unwrap();
    assert_eq!(reader.durable_applied_tip(), Some((3, header_id(3, 0))));
    apply(&mut store, chain, 0, 4..=6).unwrap();
    assert_eq!(reader.committed_tip().unwrap(), Some((6, header_id(6, 0))));
    assert_eq!(reader.durable_applied_tip(), Some((3, header_id(3, 0))));
    store.set_ibd_mode(false, 0).unwrap();
    store.set_ibd_mode(true, 100).unwrap();
    let old_branch = files(&store).committed();
    assert_eq!(reader.durable_applied_tip(), Some((6, header_id(6, 0))));
    files(&store).durable_up_to(earlier);
    assert_eq!(reader.durable_applied_tip(), Some((6, header_id(6, 0))));
    store.rollback_to(3).unwrap();
    files(&store).durable_up_to(old_branch);
    assert_eq!(reader.durable_applied_tip(), Some((3, header_id(3, 0))));
    add_headers(&store, chain, 4..=6);
    apply(&mut store, chain, 1, 4..=6).unwrap();
    store.set_ibd_mode(false, 0).unwrap();
    store.set_ibd_mode(true, 100).unwrap();
    assert_eq!(reader.durable_applied_tip(), Some((6, header_id(6, 1))));
    drop((reader, store));
    assert_eq!(
        open(&path).reader_handle().durable_applied_tip(),
        Some((6, header_id(6, 1)))
    );
}

/// A cut between unlink and directory sync may bring the file back.
/// It must never remove a file from a state that still promises it.
#[test]
fn pruning_removes_block_references_before_unlinking_the_last_files() {
    let found = sound("prune block files", at_fork, &[], |path| {
        let mut store = open(path);
        store.set_ad_proofs_suffix_length(Some(100), false);
        deliver(&store, 13, 0);
        apply(&mut store, Chain { fork: 12 }, 0, 13..=13).unwrap();
        let db = store.db_arc();
        crate::begin_write_qr(&db).unwrap().commit().unwrap();
        let tx = crate::redb_util::begin_write_light(&db).unwrap();
        crate::block_files::BlockFiles::trim(&tx, 13..14, false).unwrap();
        tx.commit().unwrap();
        let files = crate::block_files::of(&db).unwrap();
        assert_eq!(
            files.collect_due(&db, std::time::Instant::now()).unwrap(),
            2
        );
        store.shutdown_cleanly().unwrap();
    });
    let mut seen = [false; 2];
    for observed in found.observed {
        if !observed.chain.contains_key(&13) {
            assert_eq!(observed.catalog_files, 0);
            continue;
        }
        let kept = !observed.sections.is_empty();
        seen[usize::from(kept)] = true;
        if kept {
            assert_eq!(observed.catalog_files, 2);
            for (id, bytes, _) in downloads(13, 0) {
                assert_eq!(observed.sections[&id], ergo_storage::hash(&bytes));
            }
        } else {
            assert!(matches!(observed.catalog_files, 0 | 2));
        }
    }
    assert_eq!(seen, [true; 2]);
}
