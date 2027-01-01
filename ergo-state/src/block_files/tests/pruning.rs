use super::*;

fn trim(db: &Database, heights: std::ops::Range<u32>, proof_only: bool) -> Result<()> {
    let tx = crate::redb_util::begin_write_light(db)?;
    BlockFiles::trim(&tx, heights, proof_only)?;
    tx.commit()?;
    Ok(())
}

#[test]
fn disjoint_removals_clip_a_shared_frame_and_preserve_a_former_archive() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    let mut inputs = vec![];
    for h in 1..=8 {
        inputs.push(section(h, 102, h.into(), b"body"));
        inputs.push(section(10 + h, 104, h.into(), b"proof"));
    }
    apply(&db, &files, &inputs)?;
    let before = db.begin_read()?;
    assert_eq!(catalog::at_height(&before, Stream::Body, 1)?[0].last, 8);
    let tx = crate::begin_write_qr(&db)?;
    sections::insert_untagged(&tx, &[3; 32], b"shadowed legacy")?;
    tx.open_table(SECTION_HEIGHT_INDEX)?
        .insert([22u8; 32].as_slice(), 3)?;
    tx.commit()?;
    let table = HeaderSectionTables::new(db.clone());
    table.store_block_section_typed(&[22; 32], b"fork at three", 102)?;
    table.store_block_section_typed(&[23; 32], b"unknown", 102)?;
    trim(&db, 3..5, false)?;
    trim(&db, 6..7, false)?;
    assert_eq!(prune::intervals(&db.begin_read()?)?, [3..5, 6..7]);
    assert_eq!(table.get_block_section(&[22; 32])?, None);
    assert_eq!(catalog::by_id(&db.begin_read()?, &[22; 32])?, None);
    assert_eq!(table.get_block_section(&[23; 32])?.unwrap(), b"unknown");
    for h in 1..=8 {
        let keep = !matches!(h, 3 | 4 | 6);
        for id in [h, 10 + h] {
            assert_eq!(table.get_block_section(&[id; 32])?.is_some(), keep);
            assert!(sections::read_with(&before, Some(&files), &[id; 32])?.is_some());
        }
    }
    trim(&db, 4..6, false)?;
    trim(&db, 1..3, false)?;
    trim(&db, 7..8, true)?;
    let ranges = prune::intervals(&db.begin_read()?)?;
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0], 1..7);
    assert_eq!(table.get_block_section(&[7; 32])?.unwrap(), b"body");
    assert_eq!(table.get_block_section(&[17; 32])?, None);
    assert_eq!(files.collect(&db)?, 0);
    // This fixture owns a bare redb handle. Mirror the barrier in
    // StateStore::drop before letting redb close a light transaction.
    files.sync()?;
    drop((before, files, db, table));
    let (db, files) = attach(&path);
    let view = db.begin_read()?;
    assert_eq!(files.read(&view, &[3; 32])?, Lookup::Deleted);
    assert_eq!(sections::read_with(&view, Some(&files), &[3; 32])?, None);
    assert!(matches!(files.read(&view, &[7; 32])?, Lookup::Stored(..)));
    assert!(matches!(files.read(&view, &[18; 32])?, Lookup::Stored(..)));
    assert!(matches!(files.read(&view, &[23; 32])?, Lookup::Stored(..)));
    Ok(())
}

#[test]
fn a_displaced_id_pins_its_file_independently_of_the_applied_frame() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    apply(
        &db,
        &files,
        &[section(1, 102, 1, b"a"), section(2, 102, 2, b"b")],
    )?;
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 1)?;
    tx.commit()?;
    trim(&db, 1..2, false)?;
    assert_eq!(files.collect(&db)?, 0);
    let table = HeaderSectionTables::new(db.clone());
    assert_eq!(table.get_block_section(&[2; 32])?.unwrap(), b"b");
    assert!(table.delete_block_section(&[2; 32])?);
    assert_eq!(files.collect(&db)?, 1);
    assert!(file_table(&db.begin_read()?)?.is_empty());
    assert_eq!(catalog::meta(&db.begin_read()?)?.unwrap().next, 2);
    Ok(())
}

#[test]
fn retiring_a_file_waits_for_earlier_snapshots_and_retries_directory_sync() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = crate::store::StateStore::open(&path)?;
    store.initialize_genesis(&[])?;
    let db = store.db_arc();
    let files = of(&db).unwrap();
    let reader = store.reader_handle();
    apply(&db, &files, &[section(1, 102, 1, b"first")])?;
    let before = reader.committed_snapshot()?.unwrap();
    let file = files.dir.join(Stream::Body.name(1));
    trim(&db, 1..2, false)?;
    assert_eq!(files.collect(&db)?, 0);
    assert!(file.exists());
    assert!(file_table(&db.begin_read()?)?.is_empty());
    apply(&db, &files, &[section(2, 102, 2, b"second")])?;
    assert_eq!(catalog::meta(&db.begin_read()?)?.unwrap().next, 3);
    let after = reader.committed_snapshot()?.unwrap();
    assert_eq!(before.block_section(&[1; 32])?.unwrap(), b"first");
    assert!(before.block_section(&[2; 32])?.is_none());
    assert!(after.block_section(&[1; 32])?.is_none());
    assert_eq!(after.block_section(&[2; 32])?.unwrap(), b"second");
    drop(before);
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Remove(".blk", 0));
    assert!(files.collect(&db).is_err());
    assert!(file.exists());
    watch.fail(Fault::SyncDir("", 0));
    assert!(files.collect(&db).is_err());
    assert!(!file.exists());
    assert_eq!(watch.faults_left(), 0);
    assert_eq!(files.collect(&db)?, 1);
    assert_eq!(files.collect(&db)?, 0);
    assert_eq!(after.block_section(&[2; 32])?.unwrap(), b"second");
    Ok(())
}

#[test]
fn expiring_proofs_needs_no_permanent_marker_but_hidden_bodies_stay_hidden() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    apply(
        &db,
        &files,
        &[
            section(1, 102, 1, b"body"),
            section(2, 104, 1, b"proof"),
            section(3, 108, 1, b"ext"),
        ],
    )?;
    let ids = [[1; 32], [2; 32]];
    let tx = crate::begin_write_qr(&db)?;
    for id in &ids {
        assert!(files.hide(&tx, id, false)?);
    }
    BlockFiles::trim(&tx, 1..2, true)?;
    files.forget_markers(&tx, &ids, 1..2, true)?;
    tx.commit()?;
    let view = db.begin_read()?;
    assert_eq!(catalog::by_id(&view, &ids[0])?, Some(ById::Deleted));
    assert_eq!(catalog::by_id(&view, &ids[1])?, None);
    assert_eq!(files.presence(&view, &ids)?, [Some(false), None]);
    assert_eq!(files.presence(&view, &[[3; 32]])?, [Some(true)]);
    Ok(())
}

#[test]
fn a_bad_zero_counter_cannot_destroy_applied_or_displaced_bytes() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    apply(&db, &files, &[section(1, 102, 1, b"body")])?;
    let path = files.dir.join(Stream::Body.name(1));
    let original = std::fs::read(&path).unwrap();
    for displaced in [false, true] {
        let tx = crate::begin_write_qr(&db)?;
        tx.open_table(references::COUNTS)?.insert(1, 1)?;
        if displaced {
            files.rollback(&tx, 0)?;
        }
        tx.open_table(references::COUNTS)?.insert(1, 0)?;
        tx.commit()?;
        assert!(files.collect(&db).is_err());
        let view = db.begin_read()?;
        assert_eq!(file_table(&view)?.len(), 1);
        assert_eq!(files.presence(&view, &[[1; 32]])?, [Some(true)]);
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    Ok(())
}
