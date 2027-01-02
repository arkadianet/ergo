use super::*;

#[test]
fn origin_requires_an_exact_record() {
    let origin = Origin {
        nonce: [7; 16],
        store: [9; 16],
        height: 12,
        head: [3; 32],
        sections: 17,
    };
    let mut bytes = origin.encode();
    assert_eq!(Origin::parse(&bytes).unwrap(), origin);
    for n in 0..bytes.len() {
        bytes[n] ^= 1;
        assert!(Origin::parse(&bytes).is_err());
        bytes[n] ^= 1;
        assert!(Origin::parse(&bytes[..n]).is_err());
    }
}

use crate::store::{sections, SECTION_HEIGHT_INDEX};
use ergo_storage::power::{Fault, Watch};

const PAIR: TableDefinition<(), (u32, [u8; 32])> = TableDefinition::new("anchor");
const NUMBERS: TableDefinition<u64, &[u8]> = TableDefinition::new("numbers");
const OLD: Id = [7; 32];
const PROOF: Id = [8; 32];
const EXTRA: Id = [9; 32];

fn seed(path: &Path) -> Result<()> {
    let db = Database::create(path)?;
    let tx = crate::begin_write_qr(&db)?;
    tx.open_table(PAIR)?.insert((), (15, [2; 32]))?;
    for n in [65536, 256, 11, 2, 1] {
        tx.open_table(NUMBERS)?
            .insert(n, n.to_le_bytes().as_slice())?;
    }
    for (id, kind, bytes) in [(OLD, 102, b"historical".as_slice()), (PROOF, 104, b"proof")] {
        tx.open_table(SECTION_HEIGHT_INDEX)?
            .insert(id.as_slice(), 1)?;
        sections::publish(
            &tx,
            None,
            [Input {
                id,
                kind,
                height: 1,
                bytes,
            }],
            true,
            true,
        )?;
    }
    sections::insert_untagged(&tx, &EXTRA, b"unattached")?;
    tx.commit()?;
    Ok(())
}

fn assert_available(path: &Path, split: bool) -> Result<()> {
    let db = Arc::new(Database::open(path)?);
    let files = BlockFiles::attach(&db, path)?;
    let read = db.begin_read()?;
    assert_eq!(has_source(&read)?, split);
    assert_eq!(read.table(BLOCK_SECTIONS)?.is_none(), split);
    assert_eq!(
        read.open_table(PAIR)?.get(())?.unwrap().value(),
        (15, [2; 32])
    );
    let table = read.open_table(NUMBERS)?;
    let numbers = table
        .iter()?
        .map(|kv| kv.unwrap().0.value())
        .collect::<Vec<_>>();
    assert_eq!(numbers, [1, 2, 11, 256, 65536]);
    assert_eq!(sections::tag_of(&read, &OLD)?, Some(102));
    assert_eq!(sections::tag_of(&read, &EXTRA)?, None);
    assert_eq!(
        sections::read_with(&read, Some(&files), &OLD)?.unwrap(),
        b"historical"
    );
    assert_eq!(
        sections::read_with(&read, Some(&files), &EXTRA)?.unwrap(),
        b"unattached"
    );
    assert!(sections::open_with(&read, Some(&files))?.contains_all(&[OLD, PROOF, EXTRA])?);
    if split {
        assert!(sections::read_with(&read, None, &OLD).is_err());
        let offline = BlockFiles::offline(&read, path)?.unwrap();
        assert_eq!(
            sections::read_with(&read, Some(&offline), &OLD)?.unwrap(),
            b"historical"
        );
    }
    Ok(())
}

#[test]
fn every_interrupted_swap_keeps_one_complete_public_view() -> Result<()> {
    for step in 0..7 {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state.redb");
        seed(&path)?;
        let interrupted = split(&path, |phase| {
            let point = match phase {
                Phase::Intent => 0,
                Phase::Table { copy: true, .. } => 1,
                Phase::Table { copy: false, .. } => 2,
                Phase::Checked => 3,
                Phase::Moved => 4,
                Phase::Installed => 5,
                Phase::Finished => 6,
            };
            if point == step {
                return Err(StateError::OperatorInterrupted);
            }
            Ok(())
        });
        assert!(
            matches!(interrupted, Err(StateError::OperatorInterrupted)),
            "step {step}: {interrupted:?}"
        );
        if step == 4 {
            assert!(!path.exists());
            assert!(crate::store::StateStore::open(&path).is_err());
            assert!(!path.exists());
        }
        assert_eq!(recover(&path)?, step < 6);
        assert!(!recover(&path)?);
        assert_available(&path, step >= 5)?;
        assert_eq!(split(&path, |_| Ok(()))?, step < 5);
        assert_available(&path, true)?;
    }
    Ok(())
}

#[test]
fn interrupted_directory_operations_and_copy_writes_preserve_the_source() -> Result<()> {
    for fault in [
        Fault::Write(".intent", 0),
        Fault::Sync(".intent", 0),
        Fault::Sync(".redb", 0),
        Fault::Rename(".block-swap", 0),
        Fault::Rename(".redb", 0),
        Fault::Rename("state.redb", 0),
        Fault::Remove(".block-swap", 0),
        Fault::SyncDir("", 0),
        Fault::SyncDir("", 1),
        Fault::SyncDir("", 2),
        Fault::SyncDir("", 3),
        Fault::SyncDir("", 4),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state.redb");
        seed(&path)?;
        let watch = Watch::start(temp.path());
        watch.fail(fault);
        assert!(split(&path, |_| Ok(())).is_err());
        assert_eq!(watch.faults_left(), 0);
        drop(watch);
        recover(&path)?;
        split(&path, |_| Ok(()))?;
        assert_available(&path, true)?;
    }
    Ok(())
}

#[test]
fn a_missing_or_substituted_previous_database_cannot_look_empty() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    seed(&path)?;
    assert!(split(&path, |_| Ok(()))?);
    let db = Arc::new(Database::open(&path)?);
    let read = db.begin_read()?;
    let old = pending(&read)?.unwrap().previous(&path);
    let hold = temp.path().join("hold");
    std::fs::rename(&old, &hold).unwrap();
    assert!(BlockFiles::offline(&read, &path).is_err());
    assert!(BlockFiles::attach(&db, &path).is_err());
    seed(&old)?;
    assert!(BlockFiles::offline(&read, &path).is_err());
    assert!(BlockFiles::attach(&db, &path).is_err());
    Ok(())
}

#[test]
fn previous_bytes_obey_current_removals_and_an_older_snapshot_survives() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    seed(&path)?;
    split(&path, |_| Ok(()))?;
    let db = Arc::new(Database::open(&path)?);
    let files = BlockFiles::attach(&db, &path)?;
    let _pin = files.pin();
    let read = db.begin_read()?;
    let tx = crate::begin_write_qr(&db)?;
    assert_eq!(sections::remove(&tx, Some(&files), &[EXTRA])?, 1);
    assert_eq!(files.remove_known(&tx, 1, &[PROOF])?, 1);
    files.forget_markers(&tx, &[PROOF], 1..2, true)?;
    tx.commit()?;
    let now = db.begin_read()?;
    for id in [EXTRA, PROOF] {
        assert!(sections::open_with(&read, Some(&files))?.contains(&id)?);
        assert!(!sections::open_with(&now, Some(&files))?.contains(&id)?);
        assert!(sections::read_with(&now, Some(&files), &id)?.is_none());
    }
    assert_eq!(
        sections::read_with(&now, Some(&files), &OLD)?.unwrap(),
        b"historical"
    );
    Ok(())
}

fn live(path: &Path) -> Result<(Arc<Database>, Arc<BlockFiles>, Converter)> {
    let db = Arc::new(Database::open(path)?);
    let files = BlockFiles::attach(&db, path)?;
    let converter = Converter::open(db.clone(), path)?.unwrap();
    Ok((db, files, converter))
}

fn advance(converter: &mut Converter) -> Result<Progress> {
    for _ in 0..64 {
        let latest = converter.step()?;
        if matches!(latest.stage, Stage::WaitingForReaders | Stage::Finished) {
            return Ok(latest);
        }
    }
    panic!("conversion failed to finish")
}

#[test]
fn previous_database_outlives_pinned_readers_and_directory_sync_is_retried() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    seed(&path)?;
    split(&path, |_| Ok(()))?;
    let (db, files, mut converter) = live(&path)?;
    let pin = files.pin();
    let read = db.begin_read()?;
    let old = pending(&read)?.unwrap().previous(&path);
    let tx = crate::begin_write_qr(&db)?;
    sections::remove(&tx, Some(&files), &[PROOF])?;
    tx.commit()?;
    let report = advance(&mut converter)?;
    assert_eq!((report.scanned, report.written, report.skipped), (3, 2, 1));
    assert_eq!(converter.step()?.stage, Stage::WaitingForReaders);
    assert!(old.is_file());
    assert_eq!(
        sections::read_with(&read, Some(&files), &PROOF)?.unwrap(),
        b"proof"
    );
    let later = files.pin();
    let new = db.begin_read()?;
    assert_eq!(files.read(&new, &PROOF)?, Lookup::Deleted);
    assert!(
        matches!(files.read(&new,&EXTRA)?,Lookup::Stored(Section{kind:0,height:0,..},bytes) if bytes==b"unattached")
    );
    drop((read, pin));
    let watch = Watch::start(temp.path());
    watch.fail(Fault::SyncDir("", 0));
    assert!(converter.step().is_err());
    assert_eq!(watch.faults_left(), 0);
    assert!(!old.exists());
    drop((watch, new, later, converter, files, db));
    let (db, files, mut converter) = live(&path)?;
    assert_eq!(converter.step()?.stage, Stage::Finished);
    assert!(Converter::open(db.clone(), &path)?.is_none());
    let tx = db.begin_read()?;
    assert_eq!(
        sections::read_with(&tx, Some(&files), &OLD)?.unwrap(),
        b"historical"
    );
    assert!(sections::read_with(&tx, Some(&files), &PROOF)?.is_none());
    Ok(())
}

#[test]
fn failed_frame_sync_never_advances_the_cursor_or_loses_the_source() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    seed(&path)?;
    split(&path, |_| Ok(()))?;
    let (db, files, mut converter) = live(&path)?;
    let watch = Watch::start(temp.path());
    watch.fail(Fault::Sync(".blk", 0));
    assert!(converter.step().is_err());
    assert_eq!(watch.faults_left(), 0);
    assert_eq!(converter.progress().scanned, 0);
    drop((watch, converter, files, db));
    let (db, files, mut converter) = live(&path)?;
    assert_eq!(converter.progress().scanned, 0);
    assert_eq!(
        sections::read_with(&db.begin_read()?, Some(&files), &EXTRA)?.unwrap(),
        b"unattached"
    );
    let report = advance(&mut converter)?;
    assert_eq!(report.written, 3);
    assert_eq!(converter.step()?.stage, Stage::Finished);
    Ok(())
}

fn original_at(db: &Database, height: u32, bytes: &[u8]) -> Result<Id> {
    let head = crate::maintenance::test_set_tip(db, height);
    let id = ergo_ser::modifier_id::compute_section_id(102, &head, &[2; 32]);
    let tx = crate::begin_write_qr(db)?;
    tx.open_table(SECTION_HEIGHT_INDEX)?
        .insert(id.as_slice(), height)?;
    sections::publish(
        &tx,
        None,
        [Input {
            id,
            kind: 102,
            height,
            bytes,
        }],
        true,
        true,
    )?;
    tx.commit()?;
    Ok(id)
}

fn applied_original(path: &Path) -> Result<(Id, Id)> {
    {
        let mut state = crate::store::StateStore::open(path)?;
        state.initialize_genesis(&[([1; 32], vec![1; 40])])?;
    }
    seed(path)?;
    let state = crate::store::StateStore::open(path)?;
    let db = state.db_arc();
    Ok((
        original_at(&db, 1, b"beginning")?,
        original_at(&db, 1_701, &vec![19; 120_000])?,
    ))
}

fn many_originals(path: &Path) -> Result<Vec<Id>> {
    let mut ids = vec![OLD, PROOF, EXTRA];
    {
        let mut state = crate::store::StateStore::open(path)?;
        state.initialize_genesis(&[([1; 32], vec![1; 40])])?;
    }
    seed(path)?;
    {
        let state = crate::store::StateStore::open(path)?;
        let db = state.db_arc();
        // 33 applied originals across 16 groups force at least one split
        // with a two-ID budget. The other three are only in the ID walk.
        for h in 1..=33 {
            ids.push(original_at(&db, h, b"old")?);
        }
    }
    split(path, |_| Ok(()))?;
    Ok(ids)
}

#[test]
fn conversion_checks_each_section_on_the_current_branch() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    let ids = many_originals(&path)?;
    let (db, files, mut converter) = live(&path)?;
    // The second applied header changed, and a different section lost
    // its height binding. Only those rows must go into the by-ID stream.
    let tx = crate::begin_write_qr(&db)?;
    tx.open_table(crate::store::CHAIN_INDEX)?
        .insert(2, [71; 32].as_slice())?;
    tx.open_table(SECTION_HEIGHT_INDEX)?
        .remove(ids[5].as_slice())?;
    tx.commit()?;
    assert_eq!(converter.step()?.heights, 33);
    let read = db.begin_read()?;
    for (i, id) in ids[3..].iter().enumerate() {
        assert_eq!(catalog::by_id(&read, id)?.is_some(), i == 1 || i == 2);
        assert!(matches!(files.read(&read, id)?, Lookup::Stored(_, bytes) if bytes == b"old"));
    }
    Ok(())
}

#[test]
fn oversized_receipts_count_each_deleted_original_once_across_restart() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    let ids = many_originals(&path)?;
    let (db, files, mut converter) = live(&path)?;
    let tx = crate::begin_write_qr(&db)?;
    sections::remove(&tx, Some(&files), &ids)?;
    tx.commit()?;
    assert_eq!(converter.step_with_limit(2)?.skipped, 33);
    for _ in 0..receipts::GROUPS {
        converter.step_with_limit(2)?;
        let (_, cursor, _) = convert::state(&db.begin_read()?)?.unwrap();
        if cursor.after.is_some() {
            break;
        }
    }
    let (_, cursor, _) = convert::state(&db.begin_read()?)?.unwrap();
    assert!(cursor.after.is_some(), "expected a partial group");
    drop((converter, files, db));

    let (db, files, mut converter) = live(&path)?;
    assert_eq!(converter.progress().scanned, cursor.scanned);
    for _ in 0..64 {
        let report = converter.step_with_limit(2)?;
        if report.stage == Stage::WaitingForReaders {
            break;
        }
    }
    let report = converter.progress();
    assert_eq!(report.stage, Stage::WaitingForReaders);
    assert_eq!(
        (report.scanned, report.written, report.skipped),
        (36, 0, 36)
    );
    assert_eq!(converter.step()?.stage, Stage::Finished);
    let read = db.begin_read()?;
    for id in ids {
        assert!(sections::read_with(&read, Some(&files), &id)?.is_none());
    }
    Ok(())
}

#[test]
fn oversized_receipts_still_recheck_applied_bytes_on_the_last_page() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    let ids = many_originals(&path)?;
    let (db, files, mut converter) = live(&path)?;
    let old = pending(&db.begin_read()?)?.unwrap().previous(&path);
    assert_eq!(converter.step_with_limit(2)?.written, 33);

    let mut groups = BTreeMap::<u8, Vec<Id>>::new();
    for &id in &ids[3..] {
        groups.entry(receipts::group(&id)).or_default().push(id);
    }
    let large = groups.values().find(|g| g.len() > 2).unwrap();
    let id = *large.iter().max().unwrap();
    let tx = crate::begin_write_qr(&db)?;
    let height = tx
        .open_table(SECTION_HEIGHT_INDEX)?
        .get(id.as_slice())?
        .unwrap()
        .value();
    sections::remove(&tx, Some(&files), &[id])?;
    tx.commit()?;
    let tx = crate::begin_write_qr(&db)?;
    tx.open_table(SECTION_HEIGHT_INDEX)?
        .insert(id.as_slice(), height)?;
    let input = Input {
        id,
        kind: 102,
        height,
        bytes: b"different",
    };
    let batch = sections::publish(&tx, Some(&files), [input], false, true)?.unwrap();
    tx.commit()?;
    batch.committed();
    for _ in 0..64 {
        if let Err(e) = converter.step_with_limit(2) {
            assert!(e.to_string().contains("newer section conflicts"), "{e}");
            assert!(old.is_file());
            return Ok(());
        }
    }
    panic!("conversion accepted conflicting applied bytes")
}

#[test]
fn sparse_source_skips_missing_chain_but_rejects_a_bad_entry() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sparse.redb");
    seed(&path)?;
    let origin = Origin {
        nonce: [7; 16],
        store: [9; 16],
        height: 1_701,
        head: [3; 32],
        sections: 3,
    };
    let open = || -> Result<Source> {
        let db = Database::builder().open_read_only(&path)?;
        Ok(Source {
            tx: db.begin_read()?,
            _database: db,
        })
    };
    {
        let source = open()?;
        let mut next = convert::Cursor::default();
        for count in [512, 1_000, 1_512, 1_701] {
            assert!(rows::ordered(&source, origin, &mut next)?.is_empty());
            assert_eq!(next.ordered, count);
        }
    }
    {
        let db = Database::open(&path)?;
        let tx = crate::begin_write_qr(&db)?;
        tx.open_table(crate::store::CHAIN_INDEX)?
            .insert(702, [1; 31].as_slice())?;
        tx.commit()?;
    }
    let mut next = convert::Cursor::default();
    assert!(rows::ordered(&open()?, origin, &mut next).is_err());
    Ok(())
}

#[test]
fn grouped_transactions_span_both_databases_until_the_last_reader_finishes() -> Result<()> {
    use crate::store::TransactionRead;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    let (first, last) = applied_original(&path)?;
    split(&path, |_| Ok(()))?;
    let (db, files, mut converter) = live(&path)?;
    converter.step()?;
    assert_eq!(converter.step()?.heights, 1_000);

    let first_request = |range| TransactionRead {
        id: first,
        height: 1,
        range,
    };
    let requests = [
        first_request(Some(2..5)),
        TransactionRead {
            id: last,
            height: 1_701,
            range: Some(65_530..65_550),
        },
        first_request(None),
        first_request(Some(4..8)),
    ];
    let expected = [
        Some(b"gin".to_vec()),
        Some(vec![19; 20]),
        Some(b"beginning".to_vec()),
        Some(b"nnin".to_vec()),
    ];
    let pin = files.pin();
    let before = db.begin_read()?;
    assert!(before.table(BLOCK_SECTIONS)?.is_none());
    assert_eq!(files.read(&before, &first)?, Lookup::Legacy);
    let prior = sections::open_with(&before, Some(&files))?;
    assert_eq!(prior.transactions(&requests)?, expected);
    assert!(prior.transactions(&[first_request(Some(4..10))]).is_err());

    assert_eq!(advance(&mut converter)?.stage, Stage::WaitingForReaders);
    let after = db.begin_read()?;
    assert!(matches!(files.read(&after, &first)?, Lookup::Stored(..)));
    assert_eq!(
        sections::open_with(&after, Some(&files))?.transactions(&requests)?,
        expected
    );
    assert_eq!(prior.transactions(&requests)?, expected);
    drop(prior);
    drop((before, pin));
    assert_eq!(converter.step()?.stage, Stage::Finished);
    assert_eq!(
        sections::open_with(&after, Some(&files))?.transactions(&requests)?,
        expected
    );
    Ok(())
}

#[test]
fn recent_first_then_history_then_every_remaining_id_after_restart() -> Result<()> {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state.redb");
    let (first, last) = applied_original(&path)?;
    split(&path, |_| Ok(()))?;
    let (db, files, mut converter) = live(&path)?;
    assert_eq!(converter.step()?.heights, 512);
    assert_eq!(converter.step()?.heights, 1_000);
    let read = db.begin_read()?;
    assert_eq!(files.read(&read, &first)?, Lookup::Legacy);
    assert!(matches!(files.read(&read,&last)?,Lookup::Stored(_,bytes) if bytes==vec![19;120_000]));
    drop((read, converter, files, db));
    let (db, files, mut converter) = live(&path)?;
    assert_eq!(converter.progress().heights, 1_000);
    assert_eq!(converter.step()?.heights, 1_512);
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 1)?;
    tx.commit()?;
    let report = advance(&mut converter)?;
    assert_eq!(
        (report.written, report.scanned, report.total_sections),
        (5, 5, 5)
    );
    assert_eq!(converter.step()?.stage, Stage::Finished);
    let read = db.begin_read()?;
    assert!(matches!(files.read(&read,&first)?,Lookup::Stored(_,bytes) if bytes==b"beginning"));
    assert!(matches!(files.read(&read,&last)?,Lookup::Stored(_,bytes) if bytes==vec![19;120_000]));
    assert!(matches!(
        catalog::by_id(&read, &last)?,
        Some(ById::Present { .. })
    ));
    crate::maintenance::inspect_block_files(&path, &read, || Ok(()))?;
    Ok(())
}

#[test]
fn a_cursor_without_its_identity_cannot_make_unconverted_rows_disappear() -> Result<()> {
    for fault in ["identity", "nonce", "premature", "conflict", "cursor"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        seed(&path)?;
        split(&path, |_| Ok(()))?;
        let (db, files, _) = live(&path)?;
        let tx = crate::begin_write_qr(&db)?;
        let origin = pending(&tx)?.unwrap();
        let old = origin.previous(&path);
        let mut t = tx.open_table(UPGRADE)?;
        match fault {
            "nonce" => {
                tx.open_table(STATE_META)?.remove(NONCE)?;
            }
            "identity" => {
                t.remove(PENDING)?;
                t.insert("cursor", b"position".as_slice())?;
            }
            "premature" => {
                t.remove(PENDING)?;
                t.insert("verified", origin.encode().as_slice())?;
            }
            "conflict" => {
                t.insert("verified", origin.encode().as_slice())?;
            }
            "cursor" => {
                t.insert("cursor", b"bad".as_slice())?;
            }
            _ => unreachable!(),
        }
        drop(t);
        tx.commit()?;
        drop((files, db));
        assert!(live(&path).is_err(), "{fault}");
        assert!(old.is_file());
    }
    Ok(())
}

#[test]
fn inventory_is_read_only_and_charges_only_for_outstanding_phases() -> Result<()> {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("state.redb");
    assert!(!inventory(&path)?.unwrap().upgrading());
    assert!(!path.exists());
    seed(&path)?;
    let old = std::fs::read(&path).unwrap();
    let before = inventory(&path)?.unwrap();
    assert_eq!(old, std::fs::read(&path).unwrap());
    assert!(before.needs_swap());
    assert_eq!(before.sections, 3);
    assert_eq!(before.tree_bytes, 0);
    assert_eq!(before.total(u64::MAX), u64::MAX);
    assert!(before.copy_bytes > 0 && before.block_bytes > 0);
    split(&path, |_| Ok(()))?;
    let during = inventory(&path)?.unwrap();
    assert!(!during.needs_swap());
    assert_eq!(during.sections, 3);
    assert_eq!(during.copy_bytes, 0);
    assert!(during.pending && !during.verified);
    let (db, files, mut converter) = live(&path)?;
    advance(&mut converter)?;
    drop((db, files, converter));
    let ending = inventory(&path)?.unwrap();
    assert!(ending.pending && ending.verified);
    assert_eq!(ending.total(100), 100);
    let (db, files, mut converter) = live(&path)?;
    assert_eq!(converter.step()?.stage, Stage::Finished);
    drop((db, files, converter));
    assert!(!inventory(&path)?.unwrap().upgrading());
    Ok(())
}
