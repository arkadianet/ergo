use super::*;
use crate::header_store::HeaderSectionTables;
use crate::store::{sections, MINIMAL_FULL_BLOCK_HEIGHT_KEY, SECTION_HEIGHT_INDEX};
use ergo_storage::power::{Fault, Op, Watch};
use tempfile::tempdir;

fn attach(path: &Path) -> (Arc<Database>, Arc<BlockFiles>) {
    let db = Arc::new(Database::create(path).unwrap());
    let files = BlockFiles::attach(&db, path).unwrap();
    (db, files)
}

fn section(id: u8, kind: u8, height: u32, bytes: &[u8]) -> Input<'_> {
    Input {
        id: [id; 32],
        kind,
        height,
        bytes,
    }
}

fn apply(db: &Database, files: &BlockFiles, inputs: &[Input<'_>]) -> Result<()> {
    let tx = crate::begin_write_qr(db)?;
    for s in inputs {
        tx.open_table(SECTION_HEIGHT_INDEX)?
            .insert(s.id.as_slice(), s.height)?;
    }
    let batch = sections::publish(&tx, Some(files), inputs.iter().copied(), true, true)?.unwrap();
    tx.commit()?;
    batch.committed();
    Ok(())
}

#[test]
fn range_reads_check_the_full_section_id_across_a_rollback() -> Result<()> {
    use crate::store::TransactionRead;
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    // IDs differ only at the very end. Keep all bodies in one frame.
    let bytes = (1..=24u8).map(|i| [i; 31]).collect::<Vec<_>>();
    let inputs = bytes
        .iter()
        .map(|b| {
            let mut s = section(7, 102, u32::from(b[0]), b);
            s.id[31] = b[0];
            s
        })
        .collect::<Vec<_>>();
    let mut mixed = inputs.clone();
    let mut extension = section(7, 108, 4, b"extension");
    extension.id[31] = 99;
    mixed.insert(4, extension);
    apply(&db, &files, &mixed)?;
    let live = db.begin_read()?;
    let frames = catalog::at_height(&live, Stream::Body, 1)?;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].last, 24);
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 0)?;
    tx.commit()?;
    let displaced = db.begin_read()?;
    let order = [17usize, 18, 19, 3, 2, 1, 0, 23, 12, 13, 23, 0, 0, 2];
    let requests = order
        .iter()
        .enumerate()
        .map(|(j, &i)| TransactionRead {
            id: inputs[i].id,
            height: inputs[i].height,
            range: (j % 3 != 1).then_some(5..14),
        })
        .collect::<Vec<_>>();
    let expected = order
        .iter()
        .enumerate()
        .map(|(j, &i)| {
            Some(if j % 3 == 1 {
                bytes[i].to_vec()
            } else {
                bytes[i][5..14].to_vec()
            })
        })
        .collect::<Vec<_>>();
    for snapshot in [&live, &displaced] {
        let sections = sections::open_with(snapshot, Some(&files))?;
        assert_eq!(sections.transactions(&requests)?, expected);
        let mut wrong_height = requests.clone();
        wrong_height[2].height -= 1;
        assert!(sections.transactions(&wrong_height).is_err());
    }
    Ok(())
}

#[test]
fn batched_large_bodies_share_only_with_their_own_extension() -> Result<()> {
    use ergo_storage::block::{BODY_TARGET, LARGE_TX_TARGET, PROOF_TARGET};

    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    let large = vec![7; BODY_TARGET + 1];
    let split = vec![8; LARGE_TX_TARGET + 1];
    let proof = vec![9; PROOF_TARGET + 1];
    let inputs = [
        section(1, 102, 1, b"first"),
        section(2, 102, 2, &large),
        section(3, 104, 2, &proof),
        section(4, 108, 2, b"ext"),
        section(5, 102, 3, &split), // no extension
        section(6, 108, 4, b"x"),   // no transactions
        section(7, 102, 5, &large[..BODY_TARGET]),
    ];
    apply(&db, &files, &inputs)?;
    let read = db.begin_read()?;
    let layout = |height| -> Result<Vec<_>> {
        catalog::at_height(&read, Stream::Body, height)?
            .into_iter()
            .map(|row| {
                Ok((
                    row.first,
                    row.last,
                    active::plan(&read, row.at, row.stream)?.raw_size(),
                ))
            })
            .collect()
    };
    assert_eq!(layout(1)?, [(1, 1, 5)]);
    assert_eq!(layout(2)?, [(2, 2, large.len() + 3)]);
    assert_eq!(layout(3)?, [(3, 3, LARGE_TX_TARGET), (3, 3, 1)]);
    // The missing transaction section starts a new ordinary frame. A
    // transaction section exactly at the threshold can still share it.
    assert_eq!(layout(5)?, [(4, 5, BODY_TARGET), (5, 5, 1)]);
    assert_eq!(catalog::at_height(&read, Stream::Proof, 2)?.len(), 2);
    for s in inputs {
        assert_eq!(
            sections::read_with(&read, Some(&files), &s.id)?.unwrap(),
            s.bytes
        );
    }
    let at = catalog::at_height(&read, Stream::Body, 2)?[0].at;
    let plan = active::plan(&read, at, Stream::Body)?;
    plan.rebuild(
        &files.dictionary,
        [large.as_slice(), b"ext"].concat(),
        at.hash,
    )
    .unwrap();

    // Both tip publication and a by-ID override still split at 64 KiB.
    apply(&db, &files, &[section(8, 102, 6, &large)])?;
    let tables = HeaderSectionTables::new(db.clone());
    tables.store_block_section_typed(&[9; 32], &large, 102)?;
    let current = db.begin_read()?;
    assert_eq!(catalog::at_height(&current, Stream::Body, 6)?.len(), 2);
    assert!(matches!(catalog::by_id(&current, &[9; 32])?,
        Some(ById::Present { frames, .. }) if frames.len() == 2));
    Ok(())
}

#[test]
fn one_snapshot_resolves_ranges_across_frames_by_height_and_by_id() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    const FRAME: u32 = ergo_storage::block::LARGE_TX_TARGET as u32;
    const END: u32 = 3 * FRAME + 123;
    let cross = FRAME - 7..2 * FRAME + 15;
    let big: Vec<_> = (0..END).map(|i| (i % 241) as u8).collect();
    let middle = &big[cross.start as usize..cross.end as usize];
    let first = section(1, 102, 1, b"first");
    let body = section(2, 102, 2, &big);
    let extension = section(3, 108, 2, b"extension");
    let proof = section(4, 104, 2, b"proof");
    {
        let (db, files) = attach(&path);
        let before = db.begin_read()?;
        apply(&db, &files, &[first, body, extension, proof])?;
        assert_eq!(files.read(&before, &first.id)?, Lookup::Legacy);
        let current = db.begin_read()?;
        let rows = catalog::at_height(&current, Stream::Body, 2)?;
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| (row.first, row.last) == (2, 2)));
        assert_eq!(catalog::at_height(&current, Stream::Proof, 2)?.len(), 1);
        let tx = crate::begin_write_qr(&db)?;
        files.rollback(&tx, 1)?;
        tx.commit()?;
        let after = db.begin_read()?;
        assert_eq!(catalog::by_id(&current, &body.id)?, None);
        assert!(matches!(catalog::by_id(&after, &body.id)?,
            Some(ById::Present {frames, ..}) if frames.len() == 4));
        assert!(catalog::at_height(&after, Stream::Body, 2)?.is_empty());
        assert!(catalog::at_height(&after, Stream::Proof, 2)?.is_empty());
        assert_eq!(catalog::at_height(&after, Stream::Body, 1)?[0].last, 1);
        let query = Request {
            id: body.id,
            expected: Some((2, 102)),
            range: Some(cross.clone()),
        };
        for tx in [&current, &after] {
            let ids = [first.id, body.id, extension.id, proof.id, body.id, [55; 32]];
            let sections = sections::open_with(tx, Some(&files))?;
            use crate::store::TransactionRead;
            let range = |r| TransactionRead {
                id: body.id,
                height: 2,
                range: Some(r),
            };
            let legacy = TransactionRead {
                id: [67; 32],
                height: 67,
                range: None,
            };
            let result = sections.transactions(&[
                range(cross.clone()),
                range(1..2),
                range(70_000..70_000),
                legacy,
                range(cross.clone()),
            ])?;
            assert_eq!(
                result,
                [
                    Some(middle.to_vec()),
                    Some(vec![big[1]]),
                    Some(vec![]),
                    None,
                    Some(middle.to_vec())
                ]
            );
            // The middle range alone needs the last frame. A neighbouring
            // bad range or conflicting expected height must still fail.
            assert_eq!(
                sections.transactions(&[range(2..4), range(END - 3..END), range(2..4)])?,
                [
                    Some(big[2..4].to_vec()),
                    Some(big[END as usize - 3..].to_vec()),
                    Some(big[2..4].to_vec()),
                ]
            );
            // A later whole-section request needs every frame, including
            // ones outside both of its neighbours' ranges.
            assert_eq!(
                sections.transactions(&[
                    range(2..4),
                    TransactionRead {
                        id: body.id,
                        height: 2,
                        range: None
                    },
                    range(3..3),
                ])?,
                [Some(big[2..4].to_vec()), Some(big.clone()), Some(vec![])]
            );
            assert!(sections
                .transactions(&[range(1..2), range(END..END + 1)])
                .is_err());
            assert!(sections
                .transactions(&[
                    range(1..2),
                    TransactionRead {
                        height: 3,
                        ..range(2..3)
                    }
                ])
                .is_err());
            assert!(sections.transactions(&[range(END..END + 1)]).is_err());
            assert!(sections.transactions(&[range(END + 1..END + 1)]).is_err());
            assert!(sections
                .transactions(&[TransactionRead {
                    id: extension.id,
                    height: 2,
                    range: Some(1..2)
                }])
                .is_err());
            assert!(sections.contains_all(&ids[..5])?);
            assert!(!sections.contains_all(&ids)?);
            for id in ids {
                assert_eq!(sections.contains(&id)?, sections.get(&id)?.is_some());
            }
            let results = files.read_many(
                tx,
                &[
                    query.clone(),
                    Request::whole(first.id),
                    Request::whole(extension.id),
                    Request::whole(proof.id),
                    Request::whole(body.id),
                ],
                true,
            )?;
            for (answer, (s, expected)) in results.into_iter().zip([
                (body, middle),
                (first, first.bytes),
                (extension, extension.bytes),
                (proof, proof.bytes),
                (body, body.bytes),
            ]) {
                let Lookup::Stored(found, bytes) = answer else {
                    panic!("missing section")
                };
                assert_eq!(found.id, s.id);
                assert_eq!(bytes, expected);
            }
            assert!(files
                .read_many(
                    tx,
                    &[Request {
                        expected: Some((3, 102)),
                        ..query.clone()
                    }],
                    true
                )
                .is_err());
        }
        // A new branch at the same height cannot take over the displaced ID.
        apply(&db, &files, &[section(5, 102, 2, b"alternative")])?;
    }
    let (db, files) = attach(&path);
    let current = db.begin_read()?;
    assert_eq!(
        sections::read_with(&current, Some(&files), &body.id)?.unwrap(),
        big
    );
    assert_eq!(
        sections::read_with(&current, Some(&files), &[5; 32])?.unwrap(),
        b"alternative"
    );
    Ok(())
}

#[test]
fn catalog_handles_are_lazy_and_last_only_for_one_read() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    let a = section(1, 102, 1, b"applied");
    let b = section(2, 102, 2, b"displaced");
    apply(&db, &files, &[a, b])?;
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 1)?;

    // redb forbids opening a table twice on a writer. Only the
    // applied section needs the height table. Its open error must
    // propagate, and release any handles acquired before the error.
    let held = tx.open_table(SECTION_HEIGHT_INDEX)?;
    assert!(matches!(files.read(&tx, &b.id)?, Lookup::Stored(..)));
    assert!(files.read(&tx, &a.id).is_err());
    drop(held);
    // The by-ID path and a request carrying a checked section kind
    // do not consult the modifier table. An untyped height lookup does.
    let mut held = sections::tag_reader(&tx);
    held(&a.id)?;
    assert!(matches!(files.read(&tx, &b.id)?, Lookup::Stored(..)));
    let typed = Request {
        expected: Some((a.height, a.kind)),
        ..Request::whole(a.id)
    };
    assert!(matches!(
        files.read_many(&tx, &[typed], false)?.as_slice(),
        [Lookup::Stored(..)]
    ));
    assert!(files.read(&tx, &a.id).is_err());
    drop(held);
    let ids = [a.id, b.id, a.id, b.id];
    let reads = files.read_many(&tx, &ids.map(Request::whole), false)?;
    for (got, expected) in reads.into_iter().zip([a, b, a, b]) {
        let Lookup::Stored(section, bytes) = got else {
            panic!("lost section")
        };
        assert_eq!(section.id, expected.id);
        assert_eq!(bytes, expected.bytes);
    }
    // No handle is retained after resolution.
    drop(tx.open_table(catalog::BY_ID)?);
    drop(tx.open_table(catalog::FRAMES)?);
    drop(tx.open_table(SECTION_HEIGHT_INDEX)?);
    sections::tag_of(&tx, &a.id)?;
    tx.commit()?;
    Ok(())
}

#[test]
fn rollback_respects_deletions_and_newer_bytes_in_shared_frames() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    let tables = HeaderSectionTables::new(db.clone());
    let tx = crate::begin_write_qr(&db)?;
    sections::insert_untagged(&tx, &[1; 32], b"legacy")?;
    sections::insert_untagged(&tx, &[3; 32], b"untouched")?;
    tx.commit()?;
    let old = db.begin_read()?;
    apply(
        &db,
        &files,
        &[section(1, 102, 3, b"first"), section(2, 108, 3, b"second")],
    )?;
    let pinned = db.begin_read()?;
    tables.store_block_section_typed(&[2; 32], b"replacement", 108)?;
    assert!(tables.delete_block_section(&[1; 32])?);
    assert!(!tables.delete_block_section(&[1; 32])?);
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 0)?;
    tx.commit()?;
    assert_eq!(
        sections::read_with(&old, Some(&files), &[1; 32])?.unwrap(),
        b"legacy"
    );
    assert_eq!(
        sections::read_with(&pinned, Some(&files), &[1; 32])?.unwrap(),
        b"first"
    );
    assert_eq!(tables.get_block_section(&[1; 32])?, None);
    assert_eq!(tables.get_block_section(&[2; 32])?.unwrap(), b"replacement");
    assert_eq!(tables.get_block_section(&[3; 32])?.unwrap(), b"untouched");
    for tx in [&old, &pinned, &db.begin_read()?] {
        let view = sections::open_with(tx, Some(&files))?;
        for id in [[1; 32], [2; 32], [3; 32], [4; 32]] {
            assert_eq!(view.contains(&id)?, view.get(&id)?.is_some());
        }
    }
    assert_eq!(sections::modifier_type(&db.begin_read()?, &[1; 32])?, None);
    Ok(())
}

#[test]
fn all_inputs_pass_the_guard_before_append_and_unrelated_writers_sync() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    let tables = HeaderSectionTables::new(db.clone());
    let tx = crate::begin_write_qr(&db)?;
    tx.open_table(STATE_META)?
        .insert(MINIMAL_FULL_BLOCK_HEIGHT_KEY, 7u32.to_le_bytes().as_slice())?;
    tx.open_table(SECTION_HEIGHT_INDEX)?
        .insert([1u8; 32].as_slice(), 8)?;
    tx.commit()?;
    let watch = Watch::start(dir.path());
    assert!(matches!(
        tables
            .store_block_sections_durable(
                &[(&[1; 32], b"kept", 102), (&[2; 32], b"unknown", 108),]
            ),
        Err(StateError::PrunedSection { .. })
    ));
    assert!(!files.dir.exists());
    assert_eq!(tables.get_block_section(&[1; 32])?, None);
    tables.store_block_section_typed(&[1; 32], b"kept", 102)?;
    assert!(!watch.log().iter().any(|op| matches!(op, Op::Sync(_))));
    crate::begin_write_qr(&db)?.commit()?;
    let log = watch.log();
    let data = log.iter().position(|op| matches!(op, Op::Sync(_))).unwrap();
    assert!(log[data + 1..]
        .iter()
        .any(|op| matches!(op, Op::SyncDir(d) if d == &files.dir)));
    crate::begin_write_qr(&db)?.commit()?;
    assert_eq!(watch.log().len(), log.len());
    Ok(())
}

#[test]
fn failed_sync_stops_every_writer_and_recovery_clears_only_owned_orphans() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    let tables = HeaderSectionTables::new(db.clone());
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Sync(".blk", 0));
    assert!(matches!(
        tables.store_block_sections_durable(&[(&[1; 32], b"lost", 102)]),
        Err(StateError::BlockFilesIo { .. })
    ));
    assert_eq!(watch.faults_left(), 0);
    assert!(crate::begin_write_qr(&db).is_err());
    assert!(crate::redb_util::begin_write_light(&db).is_err());
    assert!(files.sync().is_err());
    assert!(crate::redb_util::write_refusal(&db).is_some());
    let orphan = files.dir.join(Stream::Body.name(1));
    assert!(orphan.exists());
    let other = files.dir.join("notes.blk");
    std::fs::write(&other, b"other").unwrap();
    drop((tables, files, db));
    let (db, files) = attach(&path);
    assert!(!orphan.exists());
    assert!(other.exists());
    assert_eq!(files.read(&db.begin_read()?, &[1; 32])?, Lookup::Legacy);
    apply(&db, &files, &[section(2, 102, 2, b"new")])?;
    Ok(())
}

/// Simulate the resulting directory state, without assuming which
/// filesystems can lose an entry during a power cut.
#[test]
fn a_missing_published_name_stops_recovery_without_replacing_the_file() -> Result<()> {
    for sealed in [false, true] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let (db, files) = attach(&path);
        let first = section(1, 102, 1, b"original");
        apply(&db, &files, &[first])?;
        if sealed {
            power::rollover(&db, Stream::Body);
            apply(&db, &files, &[section(2, 102, 2, b"next")])?;
        }
        let name = files.dir.join(Stream::Body.name(1));
        drop((files, db));
        let saved = dir.path().join("saved");
        std::fs::rename(&name, &saved).unwrap();
        let db = Arc::new(Database::open(&path)?);
        assert!(matches!(
            BlockFiles::attach(&db, &path),
            Err(StateError::BlockFilesIo { .. })
        ));
        assert!(!name.exists());
        drop(db);
        std::fs::rename(&saved, &name).unwrap();
        let (db, files) = attach(&path);
        assert_eq!(
            sections::read_with(&db.begin_read()?, Some(&files), &first.id)?.unwrap(),
            first.bytes
        );
    }
    Ok(())
}

/// Opening a stale database image must not cut the active writer's tail.
#[test]
#[cfg(not(windows))]
fn recovery_needs_exclusive_access_to_this_block_directory() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let copy = dir.path().join("copied.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"old")])?;
    std::fs::copy(&path, &copy).unwrap();
    apply(&db, &files, &[section(2, 102, 2, b"new")])?;
    let copied = Arc::new(Database::open(&copy)?);
    assert!(matches!(
        BlockFiles::attach(&copied, &copy),
        Err(StateError::BlockFilesIo { what: "lock", .. })
    ));
    assert_eq!(
        sections::read_with(&db.begin_read()?, Some(&files), &[2; 32])?.unwrap(),
        b"new"
    );
    Ok(())
}

#[test]
fn offline_readers_require_the_catalog_and_leave_a_crash_tail_alone() -> Result<()> {
    use crate::{reader::ChainStoreReader, store::StateStore};
    use std::io::Write;
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let mut store = StateStore::open(&path)?;
    store.initialize_genesis(&[])?;
    let id = [31; 32];
    store.store_block_sections_durable(&[99; 32], &[(&id, b"file only", 102)])?;
    let file = of(&store.db_arc()).unwrap().dir.join(Stream::Body.name(1));
    store.shutdown_cleanly()?;
    drop(store);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(b"not committed")
        .unwrap();
    let original = std::fs::read(&file).unwrap();
    let db = Arc::new(Database::open(&path).unwrap());
    let bare = ChainStoreReader::new_from_db(db.clone());
    assert!(bare.get_block_section(&id).is_err());
    assert!(bare.block_sections_exist(&[id]).is_err());
    let reader = ChainStoreReader::offline(db.clone(), &path)?;
    assert_eq!(reader.get_block_section(&id)?.unwrap(), b"file only");
    let snapshot = reader.committed_snapshot()?.unwrap();
    assert_eq!(snapshot.block_section(&id)?.unwrap(), b"file only");
    drop((snapshot, reader, bare, db));
    assert_eq!(std::fs::read(file).unwrap(), original);
    Ok(())
}

#[test]
fn presence_requires_complete_authenticated_coverage_without_decompression() -> Result<()> {
    let dir = tempdir().unwrap();
    let (db, files) = attach(&dir.path().join("state.redb"));
    let body = vec![8; 160_000];
    let large = section(13, 102, 1, &body);
    let empty = section(14, 108, 1, b"");
    apply(&db, &files, &[large, empty])?;
    let tx = crate::begin_write_qr(&db)?;
    files.rollback(&tx, 0)?;
    assert_eq!(
        files.presence(&tx, &[large.id, empty.id])?,
        [Some(true), Some(true)]
    );
    let Some(ById::Present { section, frames }) = catalog::by_id(&tx, &large.id)? else {
        panic!("missing displaced section")
    };
    assert_eq!(frames.len(), 3);
    for missing in 0..frames.len() {
        let mut refs = frames.clone();
        refs.remove(missing);
        catalog::put_id(
            &tx,
            &large.id,
            &ById::Present {
                section,
                frames: refs,
            },
        )?;
        assert!(files.presence(&tx, &[large.id]).is_err());
    }
    let mut refs = frames;
    refs[0].hash[0] ^= 1;
    catalog::put_id(
        &tx,
        &large.id,
        &ById::Present {
            section,
            frames: refs,
        },
    )?;
    assert!(files.presence(&tx, &[large.id]).is_err());
    Ok(())
}

#[test]
fn an_archive_larger_than_the_descriptor_limit_reopens() -> Result<()> {
    // Restrict only a single-test child. The parent test harness can be
    // using other databases and must retain its own descriptor budget.
    #[cfg(unix)]
    if std::env::var_os("ERGO_LIMITED_FILE_TEST").is_none() {
        let status = std::process::Command::new("sh")
            .args(["-c", r#"ulimit -n 48 || exit 1; exec "$@""#, "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "block_files::tests::an_archive_larger_than_the_descriptor_limit_reopens",
                "--nocapture",
            ])
            .env("ERGO_LIMITED_FILE_TEST", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return Ok(());
    }
    const COUNT: u8 = 96;
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    for n in 1..=COUNT {
        if n != 1 {
            power::rollover(&db, Stream::Body);
        }
        apply(&db, &files, &[section(n, 102, n.into(), &[n; 100])])?;
    }
    let check = |files: &BlockFiles, tx: &redb::ReadTransaction| -> Result<()> {
        let pinned = files.reader(1)?;
        let first = catalog::at_height(tx, Stream::Body, 1)?[0].at;
        for n in (1..=COUNT).rev().chain(1..=COUNT) {
            let Lookup::Stored(_, bytes) = files.read(tx, &[n; 32])? else {
                panic!("lost height {n}")
            };
            assert_eq!(bytes, [n; 100]);
        }
        let mut decoder = ergo_storage::block::Decoder::new(&files.dictionary).unwrap();
        let frame = pinned
            .read(catalog::info(tx, 1)?, first, &mut decoder, true)
            .unwrap();
        assert_eq!(frame.pieces().next().unwrap().1, [1; 100]);
        assert!(Arc::ptr_eq(&pinned, &files.reader(1)?));
        Ok(())
    };
    check(&files, &db.begin_read()?)?;
    drop((files, db));
    {
        let db = Database::builder().open_read_only(&path).unwrap();
        let tx = db.begin_read()?;
        let files = BlockFiles::offline(&tx, &path)?.unwrap();
        check(&files, &tx)?;
    }
    let (db, files) = attach(&path);
    check(&files, &db.begin_read()?)?;
    apply(
        &db,
        &files,
        &[section(COUNT + 1, 102, u32::from(COUNT) + 1, b"next")],
    )?;
    Ok(())
}

#[test]
fn cold_readers_share_one_reopened_file_and_check_its_own_dictionary() -> Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    apply(&db, &files, &[section(1, 102, 1, b"first")])?;
    power::rollover(&db, Stream::Body);
    apply(&db, &files, &[section(2, 102, 2, b"next")])?;
    let name = files.dir.join(Stream::Body.name(1));
    drop(files);
    let files = BlockFiles::attach(&db, &path)?;
    let mut image = std::fs::read(&name).unwrap();
    image[80] ^= 1;
    std::fs::write(&name, &image).unwrap();
    assert!(files.reader(1).is_err());
    drop(files);
    let tx = db.begin_read()?;
    assert!(BlockFiles::offline(&tx, &path).is_err());
    assert!(BlockFiles::attach(&db, &path).is_err());
    image[80] ^= 1;
    std::fs::write(&name, image).unwrap();
    let files = BlockFiles::attach(&db, &path)?;
    let gate = std::sync::Barrier::new(8);
    let reads = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    gate.wait();
                    files.reader(1).unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(reads.iter().all(|f| Arc::ptr_eq(&reads[0], f)));
    let active = files.writer.lock().unwrap().active[&Stream::Body].reader();
    assert!(Arc::ptr_eq(&active, &files.reader(2)?));
    Ok(())
}

#[test]
fn swapping_matching_block_files_between_stores_is_rejected_on_open() -> Result<()> {
    let a = tempdir().unwrap();
    let b = tempdir().unwrap();
    let path = a.path().join("state.redb");
    let (db, files) = attach(&path);
    let (other_db, other) = attach(&b.path().join("state.redb"));
    assert_ne!(files.id, other.id);
    assert_eq!(files.dictionary.hash(), other.dictionary.hash());
    for (db, files) in [(&db, &files), (&other_db, &other)] {
        apply(db, files, &[section(1, 102, 1, b"same")])?;
        power::rollover(db, Stream::Body);
        apply(db, files, &[section(2, 102, 2, b"tail")])?;
    }
    let file = files.dir.join(Stream::Body.name(1));
    let foreign = other.dir.join(Stream::Body.name(1));
    drop(files);
    drop(other);
    let files = BlockFiles::attach(&db, &path)?;
    std::fs::copy(foreign, &file).unwrap();
    assert!(files.reader(1).is_err());
    drop(files);
    assert!(BlockFiles::offline(&db.begin_read()?, &path).is_err());
    assert!(BlockFiles::attach(&db, &path).is_err());
    Ok(())
}
mod pruning;

mod maintenance;
mod recovery;

#[test]
fn grouped_ranges_respect_old_table_bytes_and_current_tombstones() -> Result<()> {
    use crate::store::{sections::BLOCK_SECTIONS, TransactionRead};
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.redb");
    let (db, files) = attach(&path);
    let id = [4; 32];
    let tx = crate::begin_write_qr(&db)?;
    tx.open_table(BLOCK_SECTIONS)?
        .insert(id.as_slice(), b"original".as_slice())?;
    tx.open_table(SECTION_HEIGHT_INDEX)?
        .insert(id.as_slice(), 9)?;
    tx.commit()?;
    let before = db.begin_read()?;
    let old = sections::open_with(&before, Some(&files))?;
    let range = |r| TransactionRead {
        id,
        height: 9,
        range: r,
    };
    let requests = [range(Some(2..4)), range(None), range(Some(3..6))];
    let original = [
        Some(b"ig".to_vec()),
        Some(b"original".to_vec()),
        Some(b"gin".to_vec()),
    ];
    assert_eq!(old.transactions(&requests)?, original);
    assert!(old.transactions(&[range(Some(1..15))]).is_err());
    let tx = crate::begin_write_qr(&db)?;
    BlockFiles::trim(&tx, 9..10, false)?;
    tx.commit()?;
    assert_eq!(old.transactions(&requests)?, original);
    let now = db.begin_read()?;
    assert_eq!(
        sections::open_with(&now, Some(&files))?.transactions(&requests)?,
        [None, None, None]
    );
    Ok(())
}
