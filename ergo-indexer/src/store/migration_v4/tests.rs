use super::*;
use crate::apply::TemplateKey;
use crate::rebuild::rebuild_secondary_indexes;
use crate::store::{IndexerStore, OpenOutcome};
use crate::test_fixtures::{blocks, build, snapshot, token_id, tree_id, TREE_A};
use redb::ReadableDatabase;

/// A fresh index and a schema-3 copy of it, both built from `chain`.
fn fresh_and_schema_3(
    dir: &std::path::Path,
    chain: &[Vec<ergo_ser::transaction::Transaction>],
    template_key: TemplateKey,
) -> (IndexerStore, std::path::PathBuf) {
    let fresh = build(&dir.join("fresh.redb"), chain, TemplateKey::Current);
    let path = dir.join("legacy.redb");
    let legacy = build(&path, chain, template_key);
    to_schema_3_layout(legacy.db()).unwrap();
    (fresh, path)
}

fn remove_old_row(path: &std::path::Path, key: &Digest32) {
    let (store, outcome) = IndexerStore::open_for_boot(path, 1 << 20).unwrap();
    assert_eq!(outcome, OpenOutcome::MigrationPending);
    let write = store.begin_write().unwrap();
    assert!(write
        .open_table(ADDRESS_SEGMENTS)
        .unwrap()
        .remove(key.as_bytes().as_slice())
        .unwrap()
        .is_some());
    write.commit().unwrap();
}

fn migrate(path: &std::path::Path) -> IndexerStore {
    let (store, outcome) = IndexerStore::open(path).unwrap();
    assert_eq!(
        outcome,
        OpenOutcome::Migrated {
            previous_version: 3
        }
    );
    store
}

#[test]
fn schema_3_index_migrates_to_exactly_a_fresh_index() {
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(true);
    let (fresh, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    let migrated = migrate(&path);
    assert!(!migrated.secondary_repair_pending().unwrap());
    assert_eq!(snapshot(&migrated), snapshot(&fresh));
    // The fixture spills every kind, so rows really moved.
    let read = migrated.db().begin_read().unwrap();
    for table in [TEMPLATE_SEGMENTS, TOKEN_SEGMENTS] {
        assert!(read.open_table(table).unwrap().len().unwrap() >= 2);
    }
}

#[test]
fn missing_address_row_is_rebuilt_from_the_address_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(true);
    let (fresh, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    remove_old_row(&path, &box_segment_id(&tree_id(TREE_A), 1));
    let migrated = migrate(&path);
    assert!(!migrated.secondary_repair_pending().unwrap());
    assert_eq!(snapshot(&migrated), snapshot(&fresh));
}

#[test]
fn out_of_order_address_row_is_rebuilt_from_the_address_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(true);
    let (fresh, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    // Replace tree A's page 0 with a well-formed page of later numbers.
    {
        let (store, _) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
        let write = store.begin_write().unwrap();
        {
            let mut rows = write.open_table(ADDRESS_SEGMENTS).unwrap();
            let mut w = VlqWriter::new();
            write_segment(
                &mut w,
                &Segment {
                    boxes: (5_000..5_000 + SEGMENT_THRESHOLD as i64).collect(),
                    ..Segment::empty()
                },
            );
            rows.insert(
                box_segment_id(&tree_id(TREE_A), 0).as_bytes().as_slice(),
                w.as_slice(),
            )
            .unwrap();
        }
        write.commit().unwrap();
    }
    let migrated = migrate(&path);
    assert!(!migrated.secondary_repair_pending().unwrap());
    assert_eq!(snapshot(&migrated), snapshot(&fresh));
}

/// A template or token row is moved only when no address uses its key; one
/// left in place owes a rebuild of the template and token lists.
#[test]
fn rows_an_address_uses_are_never_moved() {
    let dir = tempfile::tempdir().unwrap();
    let db = redb::Database::create(dir.path().join("rows.redb")).unwrap();
    let parent = Digest32::from_bytes([7; 32]);
    let page = |first: i64| {
        let mut w = VlqWriter::new();
        write_segment(
            &mut w,
            &Segment {
                boxes: (first..first + SEGMENT_THRESHOLD as i64).collect(),
                ..Segment::empty()
            },
        );
        w.result()
    };
    let write = db.begin_write().unwrap();
    {
        let mut old_table = write.open_table(ADDRESS_SEGMENTS).unwrap();
        let mut target = write.open_table(TEMPLATE_SEGMENTS).unwrap();
        for n in 0..2 {
            old_table
                .insert(
                    box_segment_id(&parent, n).as_bytes().as_slice(),
                    page(i64::from(n) * 1_000).as_slice(),
                )
                .unwrap();
        }
        let kept = HashSet::from([box_segment_id(&parent, 0)]);
        let moved = move_rows(
            &mut old_table,
            &kept,
            &mut target,
            &parent,
            &parent,
            2,
            &[5_000],
            Order::Strict,
            &|| Ok(()),
        )
        .unwrap();
        assert!(!moved, "a row left in place owes a rebuild");
        assert!(old_table
            .get(box_segment_id(&parent, 0).as_bytes().as_slice())
            .unwrap()
            .is_some());
        assert!(old_table
            .get(box_segment_id(&parent, 1).as_bytes().as_slice())
            .unwrap()
            .is_none());
        assert!(target
            .get(RawSpillKey::new(&parent, 0).as_bytes())
            .unwrap()
            .is_none());
    }
    drop(write);
}

#[test]
fn missing_token_row_owes_a_secondary_rebuild() {
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(false);
    let (fresh, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    remove_old_row(
        &path,
        &box_segment_id(&crate::segment_id::token_unique_id(&token_id()), 0),
    );
    let migrated = migrate(&path);
    assert!(migrated.secondary_repair_pending().unwrap());
    rebuild_secondary_indexes(&migrated).unwrap();
    assert_eq!(snapshot(&migrated), snapshot(&fresh));
}

#[test]
fn address_list_that_cannot_be_rebuilt_halts_and_keeps_schema_3() {
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(false);
    let (_, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    remove_old_row(&path, &box_segment_id(&tree_id(TREE_A), 0));
    // Remove the source too: the first transaction's id.
    {
        let (store, _) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
        let write = store.begin_write().unwrap();
        write
            .open_table(NUMERIC_TX)
            .unwrap()
            .remove(0_u64.to_be_bytes().as_slice())
            .unwrap();
        write.commit().unwrap();
    }
    let before = {
        let (store, _) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
        snapshot(&store)
    };
    let result = IndexerStore::open(&path);
    assert!(
        matches!(
            &result,
            Err(IndexerError::MigrationFailed { source })
                if matches!(**source, IndexerError::AddressRepairFailed { .. })
        ),
        "{:?}",
        result.err()
    );
    let (store, outcome) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
    assert_eq!(outcome, OpenOutcome::MigrationPending);
    assert_eq!(snapshot(&store), before);
}

/// The step is one transaction: stopped at any checkpoint, including the
/// last one, after every move and repair is staged, it leaves the schema-3
/// database as it was, and a later run gives exactly a fresh index.
#[test]
fn migration_stopped_partway_keeps_schema_3_and_reruns_cleanly() {
    use std::cell::Cell;
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(true);
    let (fresh, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    // Make the step write a repair as well as moves.
    remove_old_row(&path, &box_segment_id(&tree_id(TREE_A), 1));
    let scratch = dir.path().join("count.redb");
    std::fs::copy(&path, &scratch).unwrap();
    let checkpoints = {
        let (store, _) = IndexerStore::open_for_boot(&scratch, 1 << 20).unwrap();
        let calls = Cell::new(0_u32);
        migrate_controlled(store.db(), &|| {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .unwrap();
        calls.get()
    };
    assert!(checkpoints > 4);
    let (store, outcome) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
    assert_eq!(outcome, OpenOutcome::MigrationPending);
    let before = snapshot(&store);
    for stop in [checkpoints / 2, checkpoints] {
        let calls = Cell::new(0_u32);
        let result = migrate_controlled(store.db(), &|| {
            calls.set(calls.get() + 1);
            if calls.get() == stop {
                Err(IndexerError::MigrationCancelled)
            } else {
                Ok(())
            }
        });
        assert!(matches!(result, Err(IndexerError::MigrationCancelled)));
        assert_eq!(snapshot(&store), before, "stopped at checkpoint {stop}");
    }
    migrate_cancellable(store.db(), &std::sync::atomic::AtomicBool::new(false)).unwrap();
    assert_eq!(snapshot(&store), snapshot(&fresh));
}

fn rewrite_address(path: &std::path::Path, edit: impl FnOnce(&mut crate::address::IndexedAddress)) {
    let (store, _) = IndexerStore::open_for_boot(path, 1 << 20).unwrap();
    let write = store.begin_write().unwrap();
    {
        let mut addresses = write.open_table(INDEXED_ADDRESS).unwrap();
        let id = tree_id(TREE_A);
        let mut addr = decode_address(
            addresses
                .get(id.as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value(),
        )
        .unwrap();
        edit(&mut addr);
        let mut w = VlqWriter::new();
        crate::address::write_indexed_address(&mut w, &addr);
        addresses
            .insert(id.as_bytes().as_slice(), w.as_slice())
            .unwrap();
    }
    write.commit().unwrap();
}

fn assert_halts_at_schema_3(path: &std::path::Path) {
    let result = IndexerStore::open(path);
    assert!(
        matches!(&result, Err(IndexerError::MigrationFailed { .. })),
        "{:?}",
        result.err()
    );
    let (_, outcome) = IndexerStore::open_for_boot(path, 1 << 20).unwrap();
    assert_eq!(outcome, OpenOutcome::MigrationPending, "still schema 3");
}

/// An address head out of order cannot be matched by the rebuilt list.
#[test]
fn address_head_out_of_order_halts_and_keeps_schema_3() {
    let dir = tempfile::tempdir().unwrap();
    let (_, path) = fresh_and_schema_3(dir.path(), &blocks(false), TemplateKey::Current);
    rewrite_address(&path, |addr| addr.segment.boxes.swap(0, 1));
    assert_halts_at_schema_3(&path);
}

/// A box number that resolves to a box with another number stops the
/// rebuild of an address list.
#[test]
fn box_number_resolving_to_another_box_halts_and_keeps_schema_3() {
    let dir = tempfile::tempdir().unwrap();
    let (_, path) = fresh_and_schema_3(dir.path(), &blocks(false), TemplateKey::Current);
    remove_old_row(&path, &box_segment_id(&tree_id(TREE_A), 0));
    {
        let (store, _) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
        let write = store.begin_write().unwrap();
        {
            let mut numeric = write.open_table(NUMERIC_BOX).unwrap();
            let id = |n: u64, t: &redb::Table<&[u8], &[u8]>| {
                t.get(n.to_be_bytes().as_slice())
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec()
            };
            let (one, two) = (id(1, &numeric), id(2, &numeric));
            numeric
                .insert(1_u64.to_be_bytes().as_slice(), two.as_slice())
                .unwrap();
            numeric
                .insert(2_u64.to_be_bytes().as_slice(), one.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
    }
    assert_halts_at_schema_3(&path);
}

/// A parent row must sit under its own id.
#[test]
fn address_row_under_another_key_halts_and_keeps_schema_3() {
    let dir = tempfile::tempdir().unwrap();
    let (_, path) = fresh_and_schema_3(dir.path(), &blocks(false), TemplateKey::Current);
    {
        let (store, _) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
        let write = store.begin_write().unwrap();
        {
            let mut addresses = write.open_table(INDEXED_ADDRESS).unwrap();
            let row = addresses
                .get(tree_id(TREE_A).as_bytes().as_slice())
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            addresses
                .insert([0x42_u8; 32].as_slice(), row.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
    }
    assert_halts_at_schema_3(&path);
}

/// The rebuild clears only the template and token tables.
#[test]
fn secondary_rebuild_never_touches_address_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = build(
        &dir.path().join("indexer.redb"),
        &blocks(true),
        TemplateKey::Current,
    );
    let before = snapshot(&store);
    rebuild_secondary_indexes(&store).unwrap();
    assert_eq!(snapshot(&store), before);
}

/// Copy an offline schema-3 index (under `ERGO_INDEXER_MIGRATION_COPY_DIR`,
/// default `target/`), migrate only the copy and report what the step found
/// and how long it took. The copy is deleted unless
/// `ERGO_INDEXER_MIGRATION_KEEP` is set.
#[test]
#[ignore = "copies ERGO_INDEXER_MIGRATION_SOURCE into worktree target before benchmarking"]
fn schema_three_real_data_copy_benchmark() {
    use std::time::Instant;
    let source = std::env::var_os("ERGO_INDEXER_MIGRATION_SOURCE")
        .expect("set ERGO_INDEXER_MIGRATION_SOURCE to an offline schema-3 index");
    // The copy is as large as the source; put it on a filesystem with room.
    let target = std::env::var_os("ERGO_INDEXER_MIGRATION_COPY_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("target")
        });
    std::fs::create_dir_all(&target).unwrap();
    let copy = tempfile::Builder::new()
        .prefix("indexer-schema3-bench-")
        .tempdir_in(target)
        .unwrap();
    let path = copy.path().join("indexer.redb");
    let start = Instant::now();
    let bytes = std::fs::copy(&source, &path).expect("copy; the source is never opened");
    eprintln!(
        "copy: {bytes} bytes in {:.1}s",
        start.elapsed().as_secs_f64()
    );
    let (store, outcome) = IndexerStore::open_for_boot(&path, 1 << 30).unwrap();
    assert_eq!(
        outcome,
        OpenOutcome::MigrationPending,
        "source must be schema 3"
    );
    // A schema-2 index is also pending; it needs the 2 -> 3 step first.
    assert_eq!(
        meta::read_schema_version(&store.db().begin_read().unwrap()).unwrap(),
        Some(3),
        "source must be schema 3"
    );
    let before = store.read_meta().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let start = Instant::now();
    tracing::subscriber::with_default(subscriber, || migrate_schema_3_to_4(store.db())).unwrap();
    eprintln!("migrate: {:.1}s", start.elapsed().as_secs_f64());
    assert_eq!(store.read_meta().unwrap(), before, "checkpoint preserved");
    eprintln!(
        "secondary rebuild owed: {}",
        store.secondary_repair_pending().unwrap()
    );
    let read = store.db().begin_read().unwrap();
    for (name, table) in [
        ("segments", ADDRESS_SEGMENTS),
        ("template_segments", TEMPLATE_SEGMENTS),
        ("token_segments", TOKEN_SEGMENTS),
    ] {
        eprintln!(
            "{name}: {} rows",
            read.open_table(table).unwrap().len().unwrap()
        );
    }
    drop(read);
    drop(store);
    if std::env::var_os("ERGO_INDEXER_MIGRATION_KEEP").is_some() {
        eprintln!("migrated copy retained at {}", copy.keep().display());
    }
}

/// A tool that only reads boxes (`ergo-node revalidate`) reads a schema-3
/// index as it is and leaves it at schema 3 for the node to migrate.
#[test]
fn tools_read_a_schema_3_index_without_migrating_it() {
    let dir = tempfile::tempdir().unwrap();
    let chain = blocks(false);
    let (fresh, path) = fresh_and_schema_3(dir.path(), &chain, TemplateKey::Current);
    {
        let store = IndexerStore::open_existing_unmigrated(&path, 1 << 20).unwrap();
        assert_eq!(store.read_meta().unwrap(), fresh.read_meta().unwrap());
        let id = crate::test_fixtures::box_id(&chain[0][0], 7);
        assert_eq!(store.read_box(&id).unwrap(), fresh.read_box(&id).unwrap());
    }
    let (store, outcome) = IndexerStore::open_for_boot(&path, 1 << 20).unwrap();
    assert_eq!(outcome, OpenOutcome::MigrationPending, "still schema 3");
    drop(store);
    let missing = dir.path().join("absent.redb");
    assert!(matches!(
        IndexerStore::open_existing_unmigrated(&missing, 1 << 20),
        Err(IndexerError::BootStoreMissing)
    ));
    assert!(!missing.exists());
}
