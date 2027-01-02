use super::*;
use std::time::{Duration, Instant};

fn destroy(files: &BlockFiles, at: Location) -> (PathBuf, Vec<u8>, Vec<u8>) {
    let path = files.reader(at.number).unwrap().path().to_owned();
    let bytes = std::fs::read(&path).unwrap();
    let mut lost = bytes.clone();
    lost[at.offset as usize..][..at.length as usize].fill(0);
    std::fs::write(&path, &lost).unwrap();
    (path, bytes, lost)
}

#[test]
fn peers_must_restore_an_exact_split_frame_including_old_witnesses_and_extension() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    let tx = (0..93_000).map(|n| (n % 193) as u8).collect::<Vec<_>>();
    let ext = b"extension";
    apply(
        &db,
        &files,
        &[section(1, 102, 1, &tx), section(2, 108, 1, ext)],
    )?;
    let read = db.begin_read()?;
    let frame = catalog::at_height(&read, Stream::Body, 1)?[1].at;
    let (file, original, damaged) = destroy(&files, frame);
    let offline = BlockFiles::offline(&read, &path)?.unwrap();
    assert!(offline.read(&read, &[1; 32]).is_err());
    let start = Instant::now();
    assert!(offline.repair_tick(&db, start)?.is_empty());
    assert!(files.read(&read, &[1; 32]).is_err());
    assert!(files.presence(&read, &[[2; 32]]).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), damaged);
    let wanted = [(102, [1; 32]), (108, [2; 32])];
    let fill = |bytes: &[u8], now| -> Result<()> {
        assert_eq!(files.repair_tick(&db, now)?, wanted);
        assert!(!files.repair_delivery(104, [1; 32], bytes));
        assert!(files.repair_delivery(102, [1; 32], &bytes[..37]));
        assert_eq!(files.repair_tick(&db, now)?, wanted);
        assert!(files.repair_delivery(108, [2; 32], ext));
        assert_eq!(files.repair_tick(&db, now)?, [wanted[0]]);
        assert!(files.repair_delivery(102, [1; 32], bytes));
        Ok(())
    };
    let mut other = tx.clone();
    other[82_300] ^= 1;
    fill(&other, start)?;
    assert!(files.repair_tick(&db, start).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), damaged);
    assert!(files.repair_tick(&db, start).unwrap().is_empty());
    let retry = start + Duration::from_secs(11);
    fill(&tx, retry)?;
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Rename(".blk", 0));
    assert!(files.repair_tick(&db, retry).is_err());
    assert_eq!(watch.faults_left(), 0);
    drop(watch);
    assert_eq!(std::fs::read(&file).unwrap(), damaged);
    let retry = retry + Duration::from_secs(11);
    fill(&tx, retry)?;
    assert!(files.repair_tick(&db, retry)?.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), original);
    assert_eq!(files.presence(&read, &[[1; 32], [2; 32]])?, [Some(true); 2]);
    assert!(catalog::by_id(&read, &[1; 32])?.is_none());
    apply(&db, &files, &[section(3, 102, 2, b"after repair")])?;
    drop((read, db, files, offline));
    let (db, files) = attach(&path);
    let read = db.begin_read()?;
    for (id, bytes) in [
        (1, tx.as_slice()),
        (2, ext.as_slice()),
        (3, b"after repair"),
    ] {
        assert_eq!(
            sections::read_with(&read, Some(&files), &[id; 32])?.unwrap(),
            bytes
        );
    }
    crate::maintenance::inspect_block_files(&path, &read, || Ok(()))?;
    Ok(())
}

#[test]
fn sealed_damage_uses_parity_without_requesting_peers() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"one")])?;
    power::rollover(&db, Stream::Body);
    apply(&db, &files, &[section(2, 102, 2, b"two")])?;
    let read = db.begin_read()?;
    let frame = catalog::at_height(&read, Stream::Body, 1)?[0].at;
    assert!(active::plan(&read, frame, Stream::Body).is_err());
    let (file, original, _) = destroy(&files, frame);
    assert!(files.presence(&read, &[[1; 32]]).is_err());
    assert!(files.repair_tick(&db, Instant::now())?.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), original);
    assert_eq!(files.presence(&read, &[[1; 32]])?, [Some(true)]);
    Ok(())
}

#[test]
fn a_pruned_reference_cancels_a_request_even_after_the_reply_arrives() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    apply(&db, &files, &[section(1, 104, 1, b"proof")])?;
    let read = db.begin_read()?;
    let at = catalog::at_height(&read, Stream::Proof, 1)?[0].at;
    let (file, _, damaged) = destroy(&files, at);
    assert!(files.read(&read, &[1; 32]).is_err());
    assert_eq!(files.repair_tick(&db, Instant::now())?, [(104, [1; 32])]);
    assert!(files.repair_delivery(104, [1; 32], b"proof"));
    let tx = crate::begin_write_qr(&db)?;
    BlockFiles::trim(&tx, 1..2, true)?;
    tx.commit()?;
    assert!(files.repair_tick(&db, Instant::now())?.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), damaged);
    assert_eq!(files.collect(&db)?, 1);
    assert!(!file.exists());
    Ok(())
}

#[test]
fn failed_directory_sync_after_active_rename_stops_appends_until_restart() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 104, 1, b"proof")])?;
    let read = db.begin_read()?;
    let at = catalog::at_height(&read, Stream::Proof, 1)?[0].at;
    let (name, original, _) = destroy(&files, at);
    assert!(files.read(&read, &[1; 32]).is_err());
    assert_eq!(files.repair_tick(&db, Instant::now())?, [(104, [1; 32])]);
    assert!(files.repair_delivery(104, [1; 32], b"proof"));
    let watch = Watch::start(dir.path());
    watch.fail(Fault::SyncDir("", 0));
    assert!(files.repair_tick(&db, Instant::now()).is_err());
    assert_eq!(watch.faults_left(), 0);
    assert!(files.ensure_writable().is_err());
    assert_eq!(std::fs::read(name).unwrap(), original);
    drop((watch, read, db, files));
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(2, 104, 2, b"second")])?;
    assert_eq!(
        files.presence(&db.begin_read()?, &[[1; 32], [2; 32]])?,
        [Some(true); 2]
    );
    Ok(())
}

#[test]
fn a_damaged_active_frame_cannot_become_its_own_parity_reference() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    apply(&db, &files, &[section(1, 102, 1, b"old")])?;
    power::rollover(&db, Stream::Body);
    let at = catalog::at_height(&db.begin_read()?, Stream::Body, 1)?[0].at;
    destroy(&files, at);
    assert!(apply(&db, &files, &[section(2, 102, 2, b"new")]).is_err());
    let read = db.begin_read()?;
    assert!(catalog::info(&read, at.number)?.seal.is_none());
    assert!(catalog::at_height(&read, Stream::Body, 2)?.is_empty());
    active::plan(&read, at, Stream::Body)?;
    Ok(())
}

#[test]
fn previous_dictionary_survives_prefix_repair_reopen_and_rollover() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    assert_eq!(files.dictionary.hash(), hash(BUILTIN));

    // Seed an empty store as 0.20 would, before publishing its first file.
    let previous = include_bytes!("../mainnet-0.20.dict");
    let mut old = Arc::try_unwrap(files).unwrap();
    old.dictionary = Arc::new(Dictionary::new(previous.as_slice().into()).unwrap());
    let tx = crate::begin_write_qr(&db)?;
    let mut meta = catalog::meta(&tx)?.unwrap();
    meta.dictionary = old.dictionary.hash();
    assert_eq!(
        hex::encode(meta.dictionary),
        "b1f0a5b28a03848b31a7c81a116de78bad07278c5fa1885ed32f2e16d7556b24"
    );
    tx.open_table(STATE_META)?
        .insert(META, meta.encode().unwrap().as_slice())?;
    tx.commit()?;
    let body = &previous[32_768..49_152];
    apply(&db, &old, &[section(1, 102, 1, body)])?;
    let file = old.dir.join(Stream::Body.name(1));
    drop(old);

    let original = std::fs::read(&file).unwrap();
    let mut damaged = original.clone();
    damaged[4096] ^= 1;
    std::fs::write(&file, damaged).unwrap();
    assert!(BlockFiles::attach(&db, &path).is_err());
    crate::maintenance::repair_block_files(&path, &db.begin_read()?, || Ok(()))?;
    assert_eq!(std::fs::read(&file).unwrap(), original);

    let files = BlockFiles::attach(&db, &path)?;
    assert_eq!(files.dictionary.hash(), meta.dictionary);
    power::rollover(&db, Stream::Body);
    apply(&db, &files, &[section(2, 102, 2, body)])?;
    drop(files);
    let read = db.begin_read()?;
    let offline = BlockFiles::offline(&read, &path)?.unwrap();
    assert_eq!(catalog::meta(&read)?.unwrap().dictionary, meta.dictionary);
    for id in [1, 2] {
        assert_eq!(
            sections::read_with(&read, Some(&offline), &[id; 32])?.unwrap(),
            body
        );
    }
    Ok(())
}

#[test]
fn offline_recovery_requires_intact_frames_to_restore_dictionary_and_end_padding() -> Result<()> {
    use crate::maintenance::{inspect_block_files, repair_block_files};
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"body")])?;
    let read = db.begin_read()?;
    let at = catalog::at_height(&read, Stream::Body, 1)?[0].at;
    let name = files.reader(at.number)?.path().to_owned();
    drop(files);
    let original = std::fs::read(&name).unwrap();
    let mut damaged = original.clone();
    damaged[5000] ^= 1;
    damaged.pop();
    let mut bad = damaged.clone();
    bad[at.offset as usize] ^= 1;
    std::fs::write(&name, &bad).unwrap();
    assert!(repair_block_files(&path, &read, || Ok(())).is_err());
    assert_eq!(std::fs::read(&name).unwrap(), bad);
    std::fs::write(&name, &damaged).unwrap();
    assert!(inspect_block_files(&path, &read, || Ok(())).is_err());
    assert_eq!(
        repair_block_files(&path, &read, || Ok(()))?,
        [Stream::Body.name(at.number)]
    );
    assert_eq!(std::fs::read(&name).unwrap(), original);
    inspect_block_files(&path, &read, || Ok(()))?;
    Ok(())
}

#[test]
fn lost_final_frame_and_layout_cannot_look_like_zero_padding() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    apply(&db, &files, &[section(1, 102, 1, &vec![7; 65_560])])?;
    let rows = catalog::at_height(&db.begin_read()?, Stream::Body, 1)?;
    assert_eq!(rows.len(), 2);
    let at = rows[1].at;
    assert_ne!(at.offset as usize % ergo_storage::PAGE, 0);
    destroy(&files, at);
    let tx = crate::begin_write_qr(&db)?;
    assert!(tx
        .open_table(active::PLANS)?
        .remove(active::key(at.number, at.offset).as_slice())?
        .is_some());
    tx.commit()?;
    power::rollover(&db, Stream::Body);
    assert!(apply(&db, &files, &[section(2, 102, 2, b"new")]).is_err());
    let read = db.begin_read()?;
    assert!(catalog::info(&read, at.number)?.seal.is_none());
    assert!(catalog::at_height(&read, Stream::Body, 2)?.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn sealed_repair_survives_unreadable_frames_and_a_cold_dictionary() -> Result<()> {
    use ergo_storage::power::unreadable::during;
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"one")])?;
    power::rollover(&db, Stream::Body);
    apply(&db, &files, &[section(2, 102, 2, b"two")])?;
    let read = db.begin_read()?;
    let at = catalog::at_height(&read, Stream::Body, 1)?[0].at;
    let name = files.dir.join(Stream::Body.name(at.number));
    let expected = std::fs::read(&name).unwrap();
    drop(files);
    for offset in [u64::from(at.offset), 4097] {
        // A fresh process has no strong handle for a sealed file. A
        // failure may occur before the reader even gets to the frame.
        let files = BlockFiles::attach(&db, &path)?;
        let source = std::fs::File::open(&name).unwrap();
        during(&source, &[offset], || {
            let err = files.presence(&read, &[[1; 32]]).unwrap_err();
            assert!(matches!(err, StateError::BlockFilesIo { error, .. } if error.raw_os_error() == Some(5)));
            assert!(files.repair_tick(&db, Instant::now()).unwrap().is_empty());
            assert_eq!(files.presence(&read, &[[1; 32]]).unwrap(), [Some(true)]);
            assert_eq!(std::fs::read(&name)?, expected);
            Ok(())
        }).unwrap();
    }
    Ok(())
}
