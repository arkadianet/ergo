use super::*;
use crate::maintenance::{inspect_block_files, repair_block_files};

#[test]
fn doctor_checks_physical_and_logical_frames_and_repairs_only_exact_seals() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(
        &db,
        &files,
        &[
            section(1, 102, 1, &vec![5; 132_000]),
            section(2, 108, 1, b"ext"),
            section(3, 104, 1, b"proof"),
        ],
    )?;
    power::rollover(&db, Stream::Body);
    apply(&db, &files, &[section(4, 102, 2, b"active")])?;
    let sealed = files.dir.join(Stream::Body.name(1));
    let bytes = std::fs::read(&sealed).unwrap();
    let mut damaged = bytes.clone();
    // Include the embedded dictionary in the damaged sector.
    damaged[4096..8192].fill(0);
    let read = db.begin_read()?;
    let report = inspect_block_files(&path, &read, || Ok(()))?.unwrap();
    assert_eq!((report.files, report.sealed, report.frames), (3, 1, 5));
    assert_eq!(report.applied_intervals, 5);
    assert!(matches!(
        inspect_block_files(&path, &read, || Err(StateError::OperatorInterrupted)),
        Err(StateError::OperatorInterrupted)
    ));
    assert!(
        repair_block_files(&path, &read, || Ok(())).is_err(),
        "writer owns the directory"
    );
    drop(files);
    std::fs::write(&sealed, &damaged).unwrap();
    assert!(inspect_block_files(&path, &read, || Ok(())).is_err());
    assert_eq!(std::fs::read(&sealed).unwrap(), damaged);
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Rename(".blk", 0));
    assert!(repair_block_files(&path, &read, || Ok(())).is_err());
    assert_eq!(watch.faults_left(), 0);
    assert_eq!(std::fs::read(&sealed).unwrap(), damaged);
    drop(watch);
    assert_eq!(
        repair_block_files(&path, &read, || Ok(()))?,
        [Stream::Body.name(1)]
    );
    assert_eq!(std::fs::read(&sealed).unwrap(), bytes);
    assert_eq!(inspect_block_files(&path, &read, || Ok(()))?, Some(report));
    assert!(repair_block_files(&path, &read, || Ok(()))?.is_empty());
    Ok(())
}

#[test]
fn inspection_refuses_valid_frames_with_the_wrong_independent_catalog_hash() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"tx")])?;
    let tx = crate::begin_write_qr(&db)?;
    let mut row = catalog::at_height(&tx, Stream::Body, 1)?[0];
    catalog::erase_applied(&tx, row)?;
    row.at.hash[0] ^= 1;
    catalog::put_applied(&tx, row)?;
    tx.commit()?;
    let error = inspect_block_files(&path, &db.begin_read()?, || Ok(())).unwrap_err();
    assert!(error.to_string().contains("hash mismatch"), "{error}");
    Ok(())
}

#[test]
fn restoring_derived_counts_does_not_rewrite_or_release_shared_frames() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(
        &db,
        &files,
        &[section(1, 102, 1, b"tx1"), section(2, 102, 2, b"tx2")],
    )?;
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 1)?;
    tx.delete_table(references::COUNTS)?;
    tx.delete_table(references::HEIGHTS)?;
    tx.commit()?;
    let body = files.dir.join(Stream::Body.name(1));
    let before = std::fs::read(&body).unwrap();
    drop((files, db));
    let (db, files) = attach(&path);
    let report = inspect_block_files(&path, &db.begin_read()?, || Ok(()))?.unwrap();
    assert_eq!((report.applied_intervals, report.by_id), (1, 1));
    assert_eq!(files.collect(&db)?, 0);
    assert_eq!(std::fs::read(&body).unwrap(), before);
    let tx = crate::begin_write_qr(&db)?;
    tx.open_table(references::COUNTS)?.insert(1, 1)?;
    tx.commit()?;
    assert!(inspect_block_files(&path, &db.begin_read()?, || Ok(())).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn offline_repair_reconstructs_unreadable_pages_and_preserves_device_errors() -> Result<()> {
    use ergo_storage::power::unreadable::during;
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"sealed")])?;
    power::rollover(&db, Stream::Body);
    apply(&db, &files, &[section(2, 102, 2, b"active")])?;
    let sealed = files.dir.join(Stream::Body.name(1));
    drop(files);
    let read = db.begin_read()?;
    let expected = std::fs::read(&sealed).unwrap();
    let original = std::fs::File::open(&sealed).unwrap();
    during(&original, &[7, 4097], || {
        let err = repair_block_files(&path, &read, || Ok(())).unwrap_err();
        assert!(
            matches!(err, StateError::BlockFilesIo { error, .. } if error.raw_os_error() == Some(5))
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(std::fs::read(&sealed).unwrap(), expected);
    during(&original, &[4097], || {
        let repaired = repair_block_files(&path, &read, || Ok(())).unwrap();
        assert_eq!(repaired, [Stream::Body.name(1)]);
        assert_eq!(std::fs::read(&sealed)?, expected);
        assert!(inspect_block_files(&path, &read, || Ok(()))
            .unwrap()
            .is_some());
        Ok(())
    })
    .unwrap();
    Ok(())
}
