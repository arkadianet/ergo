use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ergo_primitives::digest::blake2b256;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use redb::{Database, ReadableDatabase, ReadableTable};

use super::*;
use crate::avl::tree::AvlTree;
use crate::store::{StateStore, AVL_NODES};

thread_local! {
    static STOP_AT: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Lets a test end a call at a certain point.
pub(super) fn reached(point: &'static str) {
    if STOP_AT.get() == Some(point) {
        panic!("stopped at: {point}");
    }
}

// ----- helpers -----

type Nodes = BTreeMap<u64, Vec<u8>>;

fn block(height: u32) -> BlockState {
    BlockState {
        height,
        header_id: [height as u8; 32],
        root: [height as u8; 33],
    }
}

fn all(reader: &NodeReader) -> Nodes {
    let mut nodes = Nodes::new();
    reader
        .scan(|id, node| {
            assert!(nodes.insert(id, node.to_vec()).is_none(), "node {id} twice");
            Ok(())
        })
        .unwrap();
    nodes
}

/// A checkpoint with some blocks, and three records after it.
struct Sample {
    dir: tempfile::TempDir,
    row: TreeRow,
    /// The nodes after records 1 to 4, and the end of each in the journal.
    states: Vec<(Nodes, u64)>,
}

impl Sample {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let files = TreeFiles::empty(&path);
        let mut nodes: Nodes = (1..100).map(|id| (id * 3, vec![id as u8; 90])).collect();
        nodes.insert(500, vec![7; 9000]);
        nodes.insert(501, vec![]);
        let tree = files.create(block(1), |tree| {
            nodes.iter().try_for_each(|(id, node)| tree.push(*id, node))
        });
        let write = crate::begin_write_qr(&db).unwrap();
        files.replace(write, tree.unwrap()).unwrap();
        let end = |files: &TreeFiles| {
            let store = files.current().unwrap();
            let layer = Arc::clone(&store.index().layers[0]);
            layer.end.load(Ordering::Acquire)
        };
        let mut states = vec![(nodes.clone(), end(&files))];
        for (height, changes) in [
            (
                2,
                vec![(3, Some(vec![2; 40])), (4, Some(vec![2; 5])), (500, None)],
            ),
            (3, vec![(4, None), (600, Some(vec![3; 30]))]),
            (
                4,
                vec![(4, Some(vec![4; 8])), (6, None), (601, Some(vec![]))],
            ),
        ] {
            let write = crate::begin_write_qr(&db).unwrap();
            let slices = changes.iter().map(|(id, node)| (*id, node.as_deref()));
            let record = files.append(block(height), &slices.collect()).unwrap();
            record.commit(write, true).unwrap();
            for (id, node) in changes {
                match node {
                    Some(node) => nodes.insert(id, node),
                    None => nodes.remove(&id),
                };
            }
            states.push((nodes.clone(), end(&files)));
        }
        let row = TreeRow::read(&db.begin_read().unwrap()).unwrap().unwrap();
        assert_eq!(row.seq, 4);
        Self { dir, row, states }
    }

    fn file(&self, name: &str) -> PathBuf {
        let root = root_of(&self.dir.path().join("state.redb"));
        root.join(self.row.store.dir_name()).join(name)
    }

    /// Open at record `seq` and read everything.
    fn read(&self, seq: u64) -> Result<Nodes, StateError> {
        let row = TreeRow { seq, ..self.row };
        let root = root_of(&self.dir.path().join("state.redb"));
        let state = block(seq as u32);
        let expected = Some((state.height, state.root));
        let store = TreeFiles::open_store(&root, row, expected, true)?;
        let view = TreeView::newest(&Arc::new(store));
        let mut nodes = Nodes::new();
        view.scan(|id, node| {
            nodes.insert(id, node.to_vec());
            Ok(())
        })?;
        let reader = NodeReader::files(view);
        for id in (0..700).step_by(9) {
            assert_eq!(reader.get(id)?.as_ref(), nodes.get(&id));
        }
        Ok(nodes)
    }
}

// ----- the format -----

#[test]
fn a_journal_cut_anywhere_gives_every_complete_record_or_an_error() {
    let sample = Sample::new();
    let journal = sample.file("00000001.journal");
    let whole = fs::read(&journal).unwrap();
    assert_eq!(whole.len() as u64, sample.states[3].1);
    for len in (0..whole.len()).rev() {
        fs::write(&journal, &whole[..len]).unwrap();
        for seq in 1..=4u64 {
            let (nodes, end) = &sample.states[seq as usize - 1];
            match sample.read(seq) {
                Ok(found) => assert!(found == *nodes && *end <= len as u64),
                Err(StateError::TreeFilesDamaged { reason, .. }) => {
                    assert!(*end > len as u64, "{len} {seq}: {reason}");
                }
                Err(error) => panic!("{error}"),
            }
        }
    }
}

#[test]
fn a_changed_bit_anywhere_is_found_or_does_not_matter() {
    let sample = Sample::new();
    for name in ["00000001.journal", "00000001.checkpoint", CURRENT] {
        let path = sample.file(name);
        let whole = fs::read(&path).unwrap();
        let mut found = 0;
        for at in 0..whole.len() {
            // Every byte at the start and the end of a page, a part of the rest.
            if name.ends_with("checkpoint") && (40..4060).contains(&(at % 4096)) && at % 31 != 0 {
                continue;
            }
            let mut bytes = whole.clone();
            bytes[at] ^= 1 << (at % 8);
            fs::write(&path, &bytes).unwrap();
            for seq in [1, 2, 4] {
                let (nodes, end) = &sample.states[seq - 1];
                let matters = match name {
                    "00000001.journal" => (at as u64) < *end,
                    // Unused bytes of the first page.
                    "00000001.checkpoint" => !(109..4096).contains(&at),
                    _ => true,
                };
                match sample.read(seq as u64) {
                    Ok(read) => assert!(read == *nodes && !matters, "{name} {at} {seq}"),
                    Err(StateError::TreeFilesDamaged { .. }) => found += 1,
                    Err(error) => panic!("{name} {at}: {error}"),
                }
            }
        }
        assert!(found > 40);
        fs::write(&path, &whole).unwrap();
    }
    assert_eq!(sample.read(4).unwrap(), sample.states[3].0);
}

/// Lengths and counts that make no sense are an error, no panic and no huge
/// allocation, also when somebody has made the checksums match.
#[test]
fn nonsense_with_the_right_checksums_is_an_error() {
    let sample = Sample::new();
    let read = |what: &str| {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sample.read(4)));
        match result.unwrap_or_else(|_| panic!("a panic: {what}")) {
            Ok(_) => 0,
            Err(StateError::TreeFilesDamaged { .. }) => 1,
            Err(StateError::InternalInvariant { .. }) => 1,
            Err(error) => panic!("{what}: {error}"),
        }
    };
    let put = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let values = [0, 1, 2, 0xffff, 0x7fff_ffff, u32::MAX - 1, u32::MAX];

    let path = sample.file("00000001.journal");
    let whole = fs::read(&path).unwrap();
    let (header, start) = (40, sample.states[0].1 as usize);
    assert_eq!(start, header);
    let end = sample.states[1].1 as usize;
    let mut refused = 0;
    for at in start..end - 4 {
        for value in values {
            let mut bytes = whole.clone();
            put(&mut bytes, at, value);
            // 97 bytes of the record's start, their checksum, and that of all.
            let crc = crc32fast::hash(&bytes[start..start + 93]);
            put(&mut bytes, start + 93, crc);
            let len = u64::from_le_bytes(bytes[start + 4..start + 12].try_into().unwrap());
            if let Some(last) = start
                .checked_add(len as usize)
                .filter(|e| *e <= bytes.len())
            {
                if len > 100 {
                    let crc = crc32fast::hash(&bytes[start..last - 4]);
                    put(&mut bytes, last - 4, crc);
                }
            }
            fs::write(&path, &bytes).unwrap();
            refused += read(&format!("journal byte {at} = {value}"));
        }
    }
    assert!(refused > 100);
    fs::write(&path, &whole).unwrap();

    let path = sample.file("00000001.checkpoint");
    let whole = fs::read(&path).unwrap();
    let footer = whole.len() - 64;
    let blocks = u64::from_le_bytes(whole[footer + 8..footer + 16].try_into().unwrap()) as usize;
    let index = footer - blocks * 12 - 4;
    let mut refused = 0;
    // The start of the first block, the index, and the footer.
    let places = (4096 + 4..4096 + 60).chain(index..footer + 24);
    for at in places {
        for value in values {
            let mut bytes = whole.clone();
            put(&mut bytes, at, value);
            let crc = crc32fast::hash(&bytes[4096 + 4..2 * 4096]);
            put(&mut bytes, 4096, crc);
            let crc = crc32fast::hash(&bytes[index..footer]);
            put(&mut bytes, footer + 40, crc);
            let crc = crc32fast::hash(&bytes[footer..footer + 60]);
            put(&mut bytes, footer + 60, crc);
            fs::write(&path, &bytes).unwrap();
            refused += read(&format!("checkpoint byte {at} = {value}"));
        }
    }
    assert!(refused > 100);
}

#[test]
fn files_that_do_not_belong_to_the_database_are_refused() {
    let sample = Sample::new();
    let open = |row, expected| {
        let path = sample.dir.path().join("state.redb");
        TreeFiles::open(&path, Some(row), Some(expected)).map(drop)
    };
    let says = |result: Result<(), StateError>, text: &str| {
        let error = result.unwrap_err().to_string();
        assert!(error.contains(text), "{error}");
    };
    // The database is older than the checkpoint, newer than the journal, at
    // another block, or belongs to another tree.
    let row = |seq| TreeRow { seq, ..sample.row };
    says(open(row(0), (0, [0; 33])), "older record 0");
    says(open(row(5), (5, [5; 33])), "needs it up to 5");
    says(open(row(4), (4, [9; 33])), "different state roots");
    let other = TreeRow {
        store: StoreId::new(),
        seq: 4,
    };
    says(open(other, (4, [4; 33])), "is missing");
    // Nothing was changed by that. A record too many is cut off.
    assert_eq!(sample.read(4).unwrap(), sample.states[3].0);
    open(row(3), (3, [3; 33])).unwrap();
    assert_eq!(sample.read(3).unwrap(), sample.states[2].0);
    let len = fs::metadata(sample.file("00000001.journal")).unwrap().len();
    assert_eq!(len, sample.states[2].1);
}

#[test]
fn current_tree_listing_failure_is_an_io_error() {
    let sample = Sample::new();
    let root = root_of(&sample.dir.path().join("state.redb"));
    let mut store = TreeFiles::open_store(&root, sample.row, None, false).unwrap();
    // A file in place of a directory fails even for a privileged test user.
    store.dir = sample.file(CURRENT);
    assert!(matches!(
        store.remove_unused_files(),
        Err(StateError::TreeFilesIo { what: "list", .. })
    ));
}

#[test]
fn a_later_journal_must_go_before_reusing_its_record_numbers() {
    use super::power::{Fault, Watch};

    let sample = Sample::new();
    let path = sample.dir.path().join("state.redb");
    let later = sample.file("00000002.journal");
    // The database kept record 3. A later journal already holds record 4.
    let bytes = fs::read(sample.file("00000001.journal")).unwrap();
    let mut abandoned = journal::file_header(&sample.row.store, 3).to_vec();
    abandoned.extend_from_slice(&bytes[sample.states[2].1 as usize..]);
    fs::write(&later, abandoned).unwrap();
    assert_eq!(
        journal::goes_on_from(&later, &sample.row.store).unwrap(),
        Some(3)
    );
    let open = || {
        TreeFiles::open(
            &path,
            Some(TreeRow {
                seq: 3,
                ..sample.row
            }),
            Some((3, [3; 33])),
        )
    };
    let watch = Watch::start(sample.dir.path());
    watch.fail(Fault::Remove("00000002.journal", 0));
    let error = open().map(drop).expect_err("must not reuse record 4");
    assert!(
        matches!(&error, StateError::TreeFilesIo { path, what: "remove", .. } if path.ends_with("00000002.journal")),
        "{error}"
    );
    assert!(!error.is_damage());
    assert!(later.exists());
    assert_eq!(watch.faults_left(), 0);

    // Failure to remove an older journal or a partial checkpoint is harmless.
    for name in ["00000000.journal", "checkpoint.new"] {
        fs::write(sample.file(name), []).unwrap();
        watch.fail(Fault::Remove(name, 0));
    }
    let files = open().unwrap();
    assert!(!later.exists());
    assert_eq!(watch.faults_left(), 0);
    let db = Database::open(&path).unwrap();
    let write = crate::begin_write_qr(&db).unwrap();
    files
        .append(block(14), &Changes::new())
        .unwrap()
        .commit(write, true)
        .unwrap();
    drop(files);
    // A restart must see the replacement, not the abandoned record.
    TreeFiles::open(&path, Some(sample.row), Some((14, [14; 33]))).unwrap();
}

// ----- the same as the table -----

/// Changes go to the files and, with the same commits, to the old table.
#[test]
fn random_changes_give_the_same_as_the_old_table() {
    for seed in 0..5 {
        let mut rng = StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let mut db = Arc::new(Database::create(&path).unwrap());
        let mut files = Arc::new(TreeFiles::empty(&path));
        files.disable_sync_for_test();
        let tree = files.create(block(0), |_| Ok(())).unwrap();
        let write = crate::begin_write_qr(&db).unwrap();
        drop(write.open_table(AVL_NODES).unwrap());
        files.replace(write, tree).unwrap();
        crate::redb_util::attach_tree_files(&db, &files);
        files.set_limits_for_test(150, 1 << 20);
        let mut views = Vec::new();
        let mut checkpoints = 0;
        let same = |(txn, reader): &(redb::ReadTransaction, NodeReader)| {
            let table = NodeReader::from_table(txn).unwrap();
            let nodes = all(reader);
            assert_eq!(nodes, all(&table));
            for id in (0..450).step_by(7) {
                assert_eq!(reader.get(id).unwrap().as_ref(), nodes.get(&id));
            }
        };
        for height in 1..300u32 {
            let nodes: BTreeMap<u64, Option<Vec<u8>>> = (0..rng.random_range(0..12))
                .map(|_| {
                    let len = match rng.random_range(0..40) {
                        0 => rng.random_range(4000..12000),
                        _ => rng.random_range(0..200),
                    };
                    let node = vec![rng.random(); len];
                    (
                        rng.random_range(0..400),
                        rng.random_bool(0.7).then_some(node),
                    )
                })
                .collect();
            let durable = rng.random_bool(0.3);
            let mut write = match durable {
                true => crate::begin_write_qr(&db).unwrap(),
                false => crate::redb_util::begin_write_deferred(&db).unwrap(),
            };
            if !durable {
                write.set_durability(redb::Durability::None).unwrap();
            }
            {
                let mut table = write.open_table(AVL_NODES).unwrap();
                for (id, node) in &nodes {
                    match node {
                        Some(node) => drop(table.insert(id, node.as_slice()).unwrap()),
                        None => drop(table.remove(id).unwrap()),
                    }
                }
            }
            let changes = nodes.iter().map(|(id, node)| (*id, node.as_deref()));
            let record = files.append(block(height), &changes.collect()).unwrap();
            if rng.random_bool(0.1) {
                // The commit does not happen.
                drop(record);
                drop(write);
            } else {
                record.commit(write, durable).unwrap();
            }
            match rng.random_range(0..12) {
                0..3 => views.push(NodeReader::begin_read(&db, Some(&files)).unwrap()),
                3 if !views.is_empty() => {
                    let n = rng.random_range(0..views.len());
                    same(&views.swap_remove(n));
                }
                4 => files.wait_for_idle_checkpoint(),
                5 => {
                    views.drain(..).for_each(|view| same(&view));
                    let row = TreeRow::read(&db.begin_read().unwrap()).unwrap().unwrap();
                    checkpoints += files.current().unwrap().index().base.tip.seq;
                    assert!(files.close());
                    drop(files);
                    // The files end with their database.
                    drop(db);
                    db = Arc::new(Database::open(&path).unwrap());
                    files = Arc::new(TreeFiles::open(&path, Some(row), None).unwrap());
                    crate::redb_util::attach_tree_files(&db, &files);
                    files.set_limits_for_test(150, 1 << 20);
                }
                _ => {}
            }
            same(&NodeReader::begin_read(&db, Some(&files)).unwrap());
        }
        views.iter().for_each(same);
        assert!(checkpoints > 0);
        drop(views);
        files.wait_for_idle_checkpoint();
        // Without readers, the next record lets go of what they needed.
        testing::change(&db, &[]);
        let slots = files.current().unwrap();
        let index = slots.index();
        assert!(index.readers.is_empty());
        assert_eq!(index.layers.last().unwrap().slots().older.len(), 0);
    }
}

#[test]
fn a_commit_that_can_reach_the_disk_comes_after_the_records_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = StateStore::open(&path).unwrap();
    store.initialize_genesis(&genesis()).unwrap();
    let db = store.db_arc();
    let files = crate::redb_util::tree_files_of(&db).unwrap();
    let waits = || files.writer.lock().unwrap().not_synced;
    let commit = |durability| {
        let mut write = crate::redb_util::begin_write_deferred(&db).unwrap();
        write.set_durability(durability).unwrap();
        let block = files.current().unwrap().index().tip.block;
        let record = files.append(block, &Changes::new()).unwrap();
        let durable = matches!(durability, redb::Durability::Immediate);
        record.commit(write, durable).unwrap();
    };
    commit(redb::Durability::None);
    assert!(waits());
    // Any other transaction, whoever opens it and whatever it is for.
    drop(crate::begin_write_qr(&db).unwrap());
    assert!(!waits());
    commit(redb::Durability::None);
    assert!(waits());
    commit(redb::Durability::Immediate);
    assert!(!waits());
}

/// A small tree with `count` nodes, and its files.
fn small_tree(count: u64) -> (tempfile::TempDir, Arc<Database>, Arc<TreeFiles>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let db = Arc::new(Database::create(&path).unwrap());
    let files = testing::new_tree(&db, &path);
    let nodes: Vec<_> = (0..count).map(|id| (id, Some(vec![0; 9]))).collect();
    testing::change(&db, &nodes);
    (dir, db, files)
}

#[test]
fn a_node_is_read_as_the_last_commit_left_it() {
    let (_dir, db, files) = small_tree(3);
    let write = crate::begin_write_qr(&db).unwrap();
    let new = [1; 9];
    let changes = Changes::from([(1, Some(&new[..])), (2, None), (7, Some(&new[..]))]);
    let record = files.append(block(1), &changes).unwrap();
    let read = |id| files.get(id).unwrap();
    let old = Some(vec![0; 9]);
    assert_eq!(
        [read(1), read(2), read(7)],
        [old.clone(), old.clone(), None]
    );
    // Also when the commit fails, after which the record stays.
    record.commit(write, true).unwrap();
    assert_eq!(
        [read(1), read(2), read(7)],
        [Some(vec![1; 9]), None, Some(vec![1; 9])]
    );
    let write = crate::begin_write_qr(&db).unwrap();
    let record = files.append(block(2), &Changes::from([(1, None)])).unwrap();
    drop(record);
    drop(write);
    assert_eq!(read(1), Some(vec![1; 9]));
}

#[test]
fn a_journal_does_not_grow_without_end_when_no_other_can_start() {
    let (_dir, db, files) = small_tree(3);
    files.set_limits_for_test(100, 1 << 30);
    let store = files.current().unwrap();
    // Nothing can be created under this name.
    std::fs::create_dir(store.journal_path(2)).unwrap();
    let node = Some(vec![2; 9]);
    let mut stopped = None;
    for n in 0..100u64 {
        if let Err(error) = files.make_room() {
            stopped = Some((n, error.to_string()));
            break;
        }
        let nodes: Vec<_> = (n * 10..n * 10 + 10).map(|id| (id, node.clone())).collect();
        testing::change(&db, &nodes);
    }
    let (after, error) = stopped.expect("it grew without end");
    assert!((20..25).contains(&after), "{after}");
    assert!(error.contains("00000002.journal"), "{error}");
}

#[test]
fn a_checkpoint_that_a_crash_ended_is_made_up_for_before_the_journal_is_full() {
    let (_dir, db, files) = small_tree(3);
    let store = files.current().unwrap();
    let tip = store.index().tip;
    // As after a start that found two journals.
    let layer = store.new_layer(2, tip, true).unwrap();
    let old = Arc::clone(&store.index().layers[0]);
    old.last.store(tip.seq, Ordering::Release);
    store.index_mut().layers.push(Arc::new(layer));
    files.make_room().unwrap();
    assert!(!store.checkpoints().running, "there is no need yet");
    let nodes: Vec<_> = (0..50).map(|id| (id, Some(vec![2; 9]))).collect();
    let nodes: Vec<_> = nodes.into_iter().collect();
    testing::change(&db, &nodes);
    files.wait_for_idle_checkpoint();
    files.set_limits_for_test(10, 1 << 30);
    files.make_room().unwrap();
    assert_eq!(store.index().layers.len(), 1, "written before it goes on");
    assert_eq!(testing::nodes(&db).len(), 50);
}

#[test]
fn no_checkpoint_starts_after_the_end() {
    let (_dir, db, files) = small_tree(50);
    assert!(files.close());
    files.set_limits_for_test(1, 1);
    files.durable_up_to(files.committed());
    let store = files.current().unwrap();
    assert!(!store.checkpoints().running);
    assert_eq!(store.index().layers.len(), 1);
    drop(store);
    // Without a store or a reader the files are closed, though the database is
    // still open.
    let weak = Arc::downgrade(&files);
    drop(files);
    let (_dir2, _db2, _files2) = small_tree(1);
    drop(db);
    let (_dir3, _db3, _files3) = small_tree(1);
    assert_eq!(weak.strong_count(), 0);
}

/// A reader keeps what it can still read, not what comes later in a journal
/// that it does not look into.
#[test]
fn a_long_reader_does_not_hold_later_journals() {
    let (_dir, db, files) = small_tree(200);
    let reader = NodeReader::begin_read(&db, Some(&files)).unwrap();
    let before = all(&reader.1);
    testing::change(&db, &[(0, Some(vec![1; 3]))]);
    files.set_limits_for_test(1, 1 << 30);
    files.durable_up_to(files.committed());
    files.wait_for_idle_checkpoint();
    files.set_limits_for_test(100_000, 1 << 30);
    for n in 0..50u8 {
        let nodes: Vec<_> = (0..100).map(|id| (id, Some(vec![n; 5]))).collect();
        testing::change(&db, &nodes);
    }
    let store = files.current().unwrap();
    let kept = store.index().layers.last().unwrap().slots().older.len();
    assert_eq!(kept, 0);
    assert_eq!(all(&reader.1), before);
}

/// A disk error ends all writing; the next start asks the database.
#[test]
fn nothing_is_written_after_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = StateStore::open(&path).unwrap();
    store.initialize_genesis(&genesis()).unwrap();
    let mut model = Model::new();
    for height in 1..=10 {
        apply(&mut store, height, 0, model.next(height, 0));
    }
    let root = store.root_digest();
    let db = store.db_arc();
    let files = crate::redb_util::tree_files_of(&db).unwrap();
    files.writer.lock().unwrap().failed = Some("no space left".into());
    let error = crate::begin_write_qr(&db).map(drop).unwrap_err();
    assert!(error.to_string().contains("no space left"), "{error}");
    assert!(crate::storage_observability::ErrorDiagnostics::from_error(&error).is_poisoned());
    assert!(files.append(block(11), &Changes::new()).is_err());
    drop((store, files, db));
    let store = StateStore::open(&path).unwrap();
    assert_eq!(computed_root(&store), (10, *root.as_bytes()));
}

// ----- a whole store -----

fn key(n: u32) -> [u8; 32] {
    *blake2b256(&n.to_be_bytes()).as_bytes()
}

/// What the block at `height` on `branch` spends and creates. Known without
/// the state, so that another process can check it.
fn changes_at(height: u32, branch: u8) -> (Vec<u32>, Vec<(u32, Vec<u8>)>) {
    let created = (0..6).map(|i| {
        let n = 1000 + height * 8 + i;
        (n, vec![branch ^ n as u8; 40 + (n % 90) as usize])
    });
    let spent = match height {
        1..=20 => vec![],
        _ => vec![1000 + (height - 20) * 8, 1000 + (height - 20) * 8 + 3],
    };
    (spent, created.collect())
}

struct Model {
    tree: AvlTree,
}

fn genesis() -> Vec<([u8; 32], Vec<u8>)> {
    (0..300).map(|n| (key(n), vec![n as u8; 100])).collect()
}

impl Model {
    fn new() -> Self {
        let mut tree = AvlTree::new();
        for (key, value) in genesis() {
            tree.insert(key, value);
        }
        Self { tree }
    }

    /// The changes of a block, in the order a block applies them, and the root.
    fn next(&mut self, height: u32, branch: u8) -> Changed {
        let (spent, created) = changes_at(height, branch);
        let spent: BTreeMap<_, _> = spent.into_iter().map(|n| (key(n), ())).collect();
        let created: BTreeMap<_, _> = created.into_iter().map(|(n, v)| (key(n), v)).collect();
        for key in spent.keys() {
            self.tree.remove(key).unwrap();
        }
        for (key, value) in &created {
            self.tree.insert(*key, value.clone());
        }
        (spent, created, self.tree.root_digest())
    }
}

type Changed = (
    BTreeMap<[u8; 32], ()>,
    BTreeMap<[u8; 32], Vec<u8>>,
    ergo_primitives::digest::ADDigest,
);

fn header_id(height: u32, branch: u8) -> [u8; 32] {
    let mut id = [branch; 32];
    id[..4].copy_from_slice(&height.to_be_bytes());
    id
}

fn apply(store: &mut StateStore, height: u32, branch: u8, (spent, created, root): Changed) {
    let id = header_id(height, branch);
    let changes = (spent, created, Default::default());
    store
        .apply_utxo_changes(height, &id, &root, changes, None, None)
        .unwrap();
}

/// Read the whole tree of a stopped or running store and compute its root.
fn computed_root(store: &StateStore) -> (u32, [u8; 33]) {
    let snapshot = store.committed_snapshot().unwrap().unwrap();
    let prover = snapshot.hydrate_prover().unwrap();
    drop(prover);
    let dir = tempfile::tempdir().unwrap();
    // Writing the snapshot file computes every label from the leaves up.
    snapshot
        .write_snapshot_file(dir.path(), 4, &mut || Ok(()))
        .unwrap();
    (
        snapshot.best_full_block_height(),
        *snapshot.state_root().as_bytes(),
    )
}

#[test]
fn rollbacks_go_across_checkpoints() {
    for pipeline in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let mut store = StateStore::open(&path).unwrap();
        if !pipeline {
            store = store.with_non_durable_commits_for_test();
        }
        store.initialize_genesis(&genesis()).unwrap();
        let files = crate::redb_util::tree_files_of(&store.db_arc()).unwrap();
        files.set_limits_for_test(700, 1 << 30);
        if pipeline {
            store.enable_persist_pipeline(8).unwrap();
        }
        let base = |files: &TreeFiles| files.current().unwrap().index().base.tip.block.height;
        let mut model = Model::new();
        let mut roots = vec![model.tree.root_digest()];
        for height in 1..=500 {
            let changed = model.next(height, 0);
            roots.push(changed.2);
            apply(&mut store, height, 0, changed);
            if height == 300 {
                store.flush_persist_pipeline().unwrap();
                files.wait_for_idle_checkpoint();
            }
        }
        store.flush_persist_pipeline().unwrap();
        files.wait_for_idle_checkpoint();
        let old = store.committed_snapshot().unwrap().unwrap();
        assert!(base(&files) > 300, "checkpoint at {}", base(&files));
        // Behind the checkpoint, which has the blocks that are taken back.
        store.rollback_to(300).unwrap();
        assert_eq!(store.root_digest(), roots[300]);
        assert_eq!(computed_root(&store), (300, *roots[300].as_bytes()));
        // Another branch, longer than the old one, and further checkpoints.
        let write = crate::begin_write_qr(&store.db_arc()).unwrap();
        for height in 301..=620 {
            let parent_branch = if height == 301 { 0 } else { 9 };
            let meta = crate::chain::HeaderMeta {
                parent_id: header_id(height - 1, parent_branch),
                height,
                cumulative_score: vec![1],
                pow_validity: 1,
                timestamp: 1,
            };
            let mut table = write.open_table(crate::store::HEADER_META).unwrap();
            table
                .insert(header_id(height, 9).as_slice(), &*meta.serialize())
                .unwrap();
        }
        write.commit().unwrap();
        let mut model = Model::new();
        (1..=300).for_each(|height| drop(model.next(height, 0)));
        for height in 301..=620 {
            let changed = model.next(height, 9);
            apply(&mut store, height, 9, changed);
        }
        store.flush_persist_pipeline().unwrap();
        files.wait_for_idle_checkpoint();
        assert!(base(&files) > 500, "checkpoint at {}", base(&files));
        let root = model.tree.root_digest();
        assert_eq!(computed_root(&store), (620, *root.as_bytes()));
        // The reader from before is still at its block.
        assert_eq!(old.best_full_block_height(), 500);
        let kept = tempfile::tempdir().unwrap();
        old.write_snapshot_file(kept.path(), 4, &mut || Ok(()))
            .unwrap();
        drop(old);
        store.shutdown_cleanly().unwrap();
        drop(store);
        let mut store = StateStore::open(&path).unwrap();
        assert_eq!(store.root_digest(), root);
        assert_eq!(computed_root(&store), (620, *root.as_bytes()));
        store.rollback_to(450).unwrap();
        assert_eq!(computed_root(&store).0, 450);
    }
}

#[test]
fn a_second_node_is_refused_and_touches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = StateStore::open(&path).unwrap();
    store.initialize_genesis(&genesis()).unwrap();
    let mut model = Model::new();
    for height in 1..=30 {
        apply(&mut store, height, 0, model.next(height, 0));
    }
    let list = || {
        let id = fs::read_dir(root_of(&path)).unwrap().next().unwrap();
        let mut names: Vec<_> = fs::read_dir(id.unwrap().path())
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|entry| (entry.file_name(), entry.metadata().unwrap().len()))
            .collect();
        names.sort();
        names
    };
    let before = list();
    assert!(StateStore::open(&path).is_err());
    assert_eq!(list(), before);
    for height in 31..=40 {
        apply(&mut store, height, 0, model.next(height, 0));
    }
    assert_eq!(computed_root(&store).0, 40);
}

// ----- conversion -----

/// A directory as a version before 0.20 leaves it.
fn old_directory(blocks: u32) -> (tempfile::TempDir, PathBuf, [u8; 33]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = StateStore::open(&path).unwrap();
    store.initialize_genesis(&genesis()).unwrap();
    let mut model = Model::new();
    for height in 1..=blocks {
        apply(&mut store, height, 0, model.next(height, 0));
    }
    if blocks > 0 {
        let id = crate::maintenance::test_set_tip(&store.db_arc(), blocks);
        // The header has another id than the block was applied with.
        let write = crate::begin_write_qr(&store.db_arc()).unwrap();
        {
            let mut undo = write.open_table(crate::store::UNDO_LOG).unwrap();
            let key = |id: [u8; 32]| [&blocks.to_be_bytes()[..], &id].concat();
            let old = key(header_id(blocks, 0));
            let row = crate::store::undo::read_undo(&undo, &old).unwrap();
            // One row, as versions before 0.20 stored it.
            undo.insert(&*key(id), &*row.unwrap()).unwrap();
        }
        write.commit().unwrap();
    }
    drop(store);
    testing::to_old_format(&path);
    (dir, path, *model.tree.root_digest().as_bytes())
}

fn recorded_type(path: &Path) -> String {
    let db = Database::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(CHAIN_STATE_META).unwrap();
    let row = table.get(DATA_DIR_STATE_TYPE_KEY).unwrap().unwrap();
    String::from_utf8(row.value().to_vec()).unwrap()
}

#[test]
fn a_genesis_only_utxo_directory_converts_and_reopens() {
    let (_dir, path, root) = old_directory(0);
    assert_eq!(recorded_type(&path), "utxo");
    for _ in 0..2 {
        let store = StateStore::open(&path).unwrap();
        store.verify_or_init_state_type("utxo").unwrap();
        assert_eq!(computed_root(&store), (0, root));
        drop(store);
        assert_eq!(recorded_type(&path), STATE_TYPE);
    }
}

#[test]
fn an_old_directory_is_converted_once_and_then_refused_by_old_versions() {
    let (_dir, path, root) = old_directory(60);
    assert_eq!(recorded_type(&path), "utxo");
    // Stopped after everything is written, but before the commit.
    STOP_AT.set(Some("converted, not named"));
    let stopped = std::panic::catch_unwind(|| StateStore::open(&path).map(drop));
    STOP_AT.set(None);
    assert!(stopped.is_err());
    assert_eq!(recorded_type(&path), "utxo", "still an old directory");

    let mut store = StateStore::open(&path).unwrap();
    assert_eq!(store.root_digest().as_bytes(), &root);
    assert_eq!(computed_root(&store), (60, root));
    store.verify_or_init_state_type("utxo").unwrap();
    let trees = fs::read_dir(root_of(&path)).unwrap().count();
    assert_eq!(trees, 1, "what the first try left is gone");
    drop(store);
    // What versions before 0.20 compare with "utxo", and show.
    assert_eq!(recorded_type(&path), STATE_TYPE);
    let peek = StateStore::peek(&path).unwrap();
    assert_eq!(peek.state_type.as_deref(), Some("utxo"));

    // The undo data is still there. A node at the tip empties the old table.
    let mut store = StateStore::open(&path).unwrap();
    store.enable_persist_pipeline(4).unwrap();
    store.rollback_to(50).unwrap();
    let mut model = Model::new();
    (1..=50).for_each(|height| drop(model.next(height, 0)));
    assert_eq!(store.root_digest(), model.tree.root_digest());
    for height in 51..=55 {
        apply(&mut store, height, 3, model.next(height, 3));
    }
    store.flush_persist_pipeline().unwrap();
    let has_table = |store: &StateStore| {
        let txn = store.db_arc().begin_read().unwrap();
        txn.open_table(AVL_NODES).is_ok()
    };
    std::thread::sleep(Duration::from_millis(50));
    assert!(has_table(&store), "a sync leaves it alone");
    store.set_ibd_mode(false, 8).unwrap();
    let begin = Instant::now();
    while has_table(&store) {
        assert!(begin.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(computed_root(&store).0, 55);
}

#[test]
fn a_stale_marker_cannot_discard_a_tree_that_another_database_names() {
    let (_dir, path, root) = old_directory(3);
    let away = path.with_file_name("away.redb");
    let store = StateStore::open(&path).unwrap();
    let files = crate::redb_util::tree_files_of(&store.db_arc()).unwrap();
    let tree = files.current().unwrap().dir.clone();
    drop((store, files));
    // A previous version could lose the unlink after the database commit.
    fs::write(tree.join("unnamed.new"), []).unwrap();
    fs::rename(&path, &away).unwrap();
    let mut other = StateStore::open(&path).unwrap();
    other.initialize_genesis(&[]).unwrap();
    drop(other);
    assert!(tree.join(CURRENT).exists());
    fs::rename(&away, &path).unwrap();
    let store = StateStore::open(&path).unwrap();
    assert_eq!(computed_root(&store), (3, root));
}

#[test]
fn the_tree_of_a_database_that_was_moved_away_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let away = dir.path().join("away.redb");
    let mut store = StateStore::open(&path).unwrap();
    store.initialize_genesis(&genesis()).unwrap();
    let root = store.root_digest();
    drop(store);
    fs::rename(&path, &away).unwrap();
    let mut other = StateStore::open(&path).unwrap();
    other.initialize_genesis(&[]).unwrap();
    assert_ne!(other.root_digest(), root);
    drop(other);
    fs::rename(&away, &path).unwrap();
    let store = StateStore::open(&path).unwrap();
    assert_eq!(computed_root(&store), (0, *root.as_bytes()));
}

/// A node that only follows headers has the genesis state in the same table.
#[test]
fn a_node_without_blocks_stays_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = StateStore::open(&path).unwrap();
    store.verify_or_init_state_type("digest").unwrap();
    store.initialize_genesis(&genesis()).unwrap();
    let root = store.root_digest();
    drop(store);
    testing::to_old_format(&path);
    let db = Database::open(&path).unwrap();
    let write = crate::begin_write_qr(&db).unwrap();
    write
        .open_table(CHAIN_STATE_META)
        .unwrap()
        .insert(DATA_DIR_STATE_TYPE_KEY, b"digest".as_slice())
        .unwrap();
    write.commit().unwrap();
    drop(db);
    for _ in 0..2 {
        let mut store = StateStore::open(&path).unwrap();
        store.verify_or_init_state_type("digest").unwrap();
        assert_eq!(store.root_digest(), root);
        drop(store);
        assert_eq!(recorded_type(&path), "digest");
    }
}

#[test]
fn a_damaged_old_tree_is_not_converted() {
    let (_dir, path, _) = old_directory(30);
    let db = Database::open(&path).unwrap();
    let write = crate::begin_write_qr(&db).unwrap();
    {
        let mut table = write.open_table(AVL_NODES).unwrap();
        let (id, mut node) = {
            let row = table.iter().unwrap().nth(200).unwrap().unwrap();
            (row.0.value(), row.1.value().to_vec())
        };
        let last = node.len() - 40;
        node[last] ^= 1;
        table.insert(id, node.as_slice()).unwrap();
    }
    write.commit().unwrap();
    drop(db);
    let error = StateStore::open(&path).map(drop).unwrap_err().to_string();
    assert!(error.contains("conversion to tree files"), "{error}");
    assert_eq!(recorded_type(&path), "utxo", "nothing was switched");
    assert_eq!(fs::read_dir(root_of(&path)).unwrap().count(), 0);
}

#[test]
fn the_old_table_is_copied_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::create(dir.path().join("rows.redb")).unwrap();
    let mut rng = StdRng::seed_from_u64(3);
    for rows in [0, 1, 2, 17, 5_000, 90_000] {
        let write = crate::begin_write_qr(&db).unwrap();
        let mut expected = Nodes::new();
        {
            let mut table = write.open_table(AVL_NODES).unwrap();
            table.retain(|_, _| false).unwrap();
            let mut id = rng.random_range(0..100);
            for n in 0..rows {
                // Few ids are left of the old ones.
                id += 1 + rng.random_range(0..if n < rows / 2 { 300 } else { 3 });
                let node = vec![n as u8; n % 50];
                table.insert(id, node.as_slice()).unwrap();
                expected.insert(id, node);
            }
        }
        write.commit().unwrap();
        let table = db.begin_read().unwrap().open_table(AVL_NODES).unwrap();
        let mut found = Vec::new();
        convert::copy_rows(&table, |id, node| {
            found.push((id, node.to_vec()));
            Ok(())
        })
        .unwrap();
        assert!(found.into_iter().eq(expected));
        // A visitor that fails ends the readers.
        let error = StateError::NoCommittedState;
        let mut error = Some(error);
        let stopped = convert::copy_rows(&table, |_, _| error.take().map_or(Ok(()), Err));
        assert_eq!(stopped.is_err(), rows > 0);
    }
}

#[test]
fn old_rows_go_in_steps() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::create(dir.path().join("rows.redb")).unwrap();
    let write = crate::begin_write_qr(&db).unwrap();
    assert!(remove_old_rows(&write, 10).unwrap(), "there is no table");
    {
        let mut table = write.open_table(AVL_NODES).unwrap();
        for id in 0..25 {
            table.insert(id * 7, [1].as_slice()).unwrap();
        }
    }
    let left = |write: &WriteTransaction| {
        let table = write.open_table(AVL_NODES).unwrap();
        table.iter().unwrap().count()
    };
    assert!(!remove_old_rows(&write, 10).unwrap());
    assert_eq!(left(&write), 15);
    assert!(!remove_old_rows(&write, 10).unwrap());
    assert_eq!(left(&write), 5);
    assert!(remove_old_rows(&write, 10).unwrap());
    assert!(write.list_tables().unwrap().next().is_none());
}

// ----- a process that is killed -----

const CHILD_DIR: &str = "ERGO_TREE_TEST_DIR";
/// With this the child only opens the store, which converts an old one.
const CHILD_ONLY_OPENS: &str = "ERGO_TREE_TEST_ONLY_OPEN";
/// The fixture has no headers, which the store asks for at the first epoch
/// start (1,024). A fast machine gets there within seconds.
const LAST_HEIGHT: u32 = 1_000;

/// Open the store and compare it with the blocks up to its height.
fn check_store(path: &Path) -> u32 {
    let store = StateStore::open(path).unwrap();
    let height = store.height();
    let mut model = Model::new();
    (1..=height).for_each(|height| drop(model.next(height, 0)));
    let root = *model.tree.root_digest().as_bytes();
    assert_eq!(computed_root(&store), (height, root));
    height
}

/// Not a test of its own: with a directory in the environment, checks what
/// `child_that_applies_blocks` left there. For runs by hand on a full disk.
#[test]
fn child_that_checks_a_directory() {
    if let Some(dir) = std::env::var_os("ERGO_TREE_CHECK_DIR") {
        eprintln!(
            "height {}",
            check_store(&PathBuf::from(dir).join("state.redb"))
        );
    }
}

/// Not a test of its own: the process that the tests below kill.
#[test]
fn child_that_applies_blocks() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let path = PathBuf::from(dir).join("state.redb");
    let mut store = StateStore::open(&path).unwrap();
    let wait_for_the_end = || loop {
        std::thread::sleep(Duration::from_secs(1));
    };
    if std::env::var_os(CHILD_ONLY_OPENS).is_some() {
        fs::write(path.with_file_name("started"), b"").unwrap();
        wait_for_the_end();
    }
    if !store.genesis_committed() {
        store.initialize_genesis(&genesis()).unwrap();
    }
    let files = crate::redb_util::tree_files_of(&store.db_arc()).unwrap();
    files.set_limits_for_test(600, 1 << 30);
    // Like a node at the tip: one commit in 8 waits for the disk.
    store.enable_persist_pipeline(8).unwrap();
    store.set_ibd_mode(false, 8).unwrap();
    let mut model = Model::new();
    (1..=store.height()).for_each(|height| drop(model.next(height, 0)));
    fs::write(path.with_file_name("started"), b"").unwrap();
    for height in store.height() + 1..=LAST_HEIGHT {
        apply(&mut store, height, 0, model.next(height, 0));
        if height % 97 == 0 {
            // A reorganization that ends on the same chain.
            store.rollback_to(height - 30).unwrap();
            let mut again = Model::new();
            (1..=height - 30).for_each(|h| drop(again.next(h, 0)));
            for h in height - 29..=height {
                apply(&mut store, h, 0, again.next(h, 0));
            }
        }
    }
    wait_for_the_end();
}

/// Start the child, and kill it some time after its start, or after it has
/// opened the store. Returns how long that took.
fn run_and_kill(dir: &Path, only_open: bool, wait: bool, after: Duration) -> Duration {
    let started = dir.join("started");
    let _ = fs::remove_file(&started);
    let output = tempfile::tempfile().unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    if only_open {
        command.env(CHILD_ONLY_OPENS, "1");
    }
    let mut child = command
        .args(["--exact", "tree_files::tests::child_that_applies_blocks"])
        .arg("--nocapture")
        .env(CHILD_DIR, dir)
        .stdout(output.try_clone().unwrap())
        .stderr(output.try_clone().unwrap())
        .spawn()
        .unwrap();
    let check = |child: &mut std::process::Child| {
        if let Some(status) = child.try_wait().unwrap() {
            use std::io::{Read, Seek};
            let mut text = String::new();
            let mut output = &output;
            output.rewind().unwrap();
            output.read_to_string(&mut text).unwrap();
            panic!("the child ended by itself ({status}):\n{text}");
        }
    };
    let begin = Instant::now();
    while wait && !started.exists() {
        assert!(begin.elapsed() < Duration::from_secs(60));
        check(&mut child);
        std::thread::sleep(Duration::from_millis(1));
    }
    let opened = begin.elapsed();
    std::thread::sleep(after);
    check(&mut child);
    child.kill().unwrap();
    child.wait().unwrap();
    opened
}

#[test]
fn a_killed_node_comes_back_to_one_block() {
    let mut dir = tempfile::tempdir().unwrap();
    let mut rng = StdRng::seed_from_u64(1);
    let (mut interrupted, mut cut, mut blocks, mut before) = (0, 0, 0, 0);
    // On a busy machine a round gets little done, on a fast one a lot.
    let begin = Instant::now();
    for round in 0..200 {
        let enough = blocks > 300 && cut > 3 && interrupted > 0;
        if round >= 20 && (enough || begin.elapsed().as_secs() > 60) {
            break;
        }
        let path = dir.path().join("state.redb");
        let after = Duration::from_millis(rng.random_range(0..400));
        run_and_kill(dir.path(), false, true, after);
        let trees = fs::read_dir(root_of(&path)).unwrap();
        let files: Vec<_> = trees
            .flat_map(|tree| fs::read_dir(tree.unwrap().path()).unwrap())
            .map(|entry| entry.unwrap().path())
            .collect();
        interrupted += usize::from(files.iter().any(|file| file.ends_with("checkpoint.new")));
        let len = |files: &[PathBuf]| -> u64 {
            let journals = files
                .iter()
                .filter(|file| file.extension() == Some("journal".as_ref()));
            journals
                .map(|file| fs::metadata(file).map_or(0, |m| m.len()))
                .sum()
        };
        let long = len(&files);
        let height = check_store(&path);
        cut += usize::from(len(&files) < long);
        blocks += height.saturating_sub(before);
        before = height;
        if height > LAST_HEIGHT * 2 / 3 {
            dir = tempfile::tempdir().unwrap();
            before = 0;
        }
    }
    eprintln!("{blocks} blocks, {interrupted} checkpoints interrupted, {cut} journals cut");
    assert!(blocks > 20 && cut > 0);
}

#[test]
fn a_killed_conversion_begins_again() {
    let (dir, path, root) = old_directory(200);
    let mut rng = StdRng::seed_from_u64(2);
    // How long a child takes from its start to the end of the conversion.
    let whole = run_and_kill(dir.path(), true, true, Duration::ZERO);
    let mut unfinished = 0;
    for _ in 0..30 {
        if recorded_type(&path) == STATE_TYPE {
            let store = StateStore::open(&path).unwrap();
            assert_eq!(computed_root(&store), (200, root));
            drop(store);
            // Once more from the start.
            testing::to_old_format(&path);
        }
        let after = whole.mul_f64(rng.random_range(0.2..1.1));
        run_and_kill(dir.path(), true, false, after);
        unfinished += usize::from(recorded_type(&path) != STATE_TYPE);
    }
    eprintln!("{unfinished} conversions ended early");
    let store = StateStore::open(&path).unwrap();
    assert_eq!(computed_root(&store), (200, root));
}
