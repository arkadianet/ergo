use super::*;

const STORE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
use crate::{
    hash,
    power::{combinations, Disk, Fault, Op, Watch},
    PAGE,
};
use rand::{rngs::StdRng, SeedableRng};
use std::io::Result;
use tempfile::tempdir;

fn dict() -> Dictionary {
    Dictionary::new(b"Ergo file test. ".repeat(8).into_boxed_slice()).unwrap()
}

fn frame(dict: &Dictionary, height: u32) -> Packed {
    let mut encoder = Encoder::new(dict, Stream::Proof, PROOF_TARGET).unwrap();
    let mut packed = None;
    let mut emit = |f| {
        packed = Some(f);
        Ok(())
    };
    encoder
        .push(
            hash(&height.to_le_bytes()),
            104,
            height,
            &vec![height as u8; 5010],
            &mut emit,
        )
        .unwrap();
    encoder.flush(&mut emit).unwrap();
    packed.unwrap()
}

#[test]
fn published_pages_are_never_touched_again_and_old_views_remain_readable() -> Result<()> {
    let dir = tempdir()?;
    let watch = Watch::start(dir.path());
    let dict = dict();
    let mut decoder = Decoder::new(&dict)?;
    let mut w = ActiveFile::create(dir.path(), STORE, 1, Stream::Proof, &dict)?;
    let r = w.reader();
    let first = w.append(&frame(&dict, 1))?.unwrap();
    let second = w.append(&frame(&dict, 2))?.unwrap();
    assert_eq!(first.offset + first.length, second.offset);
    let old = w.info();
    w.sync()?;
    let cut = watch.log().len();
    w.sync()?;
    assert_eq!(watch.log().len(), cut);
    let next = w.append(&frame(&dict, 3))?.unwrap();
    assert_eq!(next.offset, 2 * PAGE as u32);
    let sealed = w.seal()?;
    assert!(watch.log()[cut..].iter().all(|op| !matches!(op,
        Op::Write(_, at, _) | Op::SetLen(_, at) if *at < (2 * PAGE) as u64)));
    assert_eq!(
        r.read(old, first, &mut decoder, true)?.parts()[0]
            .section
            .height,
        1
    );
    assert!(r.read(old, next, &mut decoder, true).is_err());
    let mut wrong = first;
    wrong.hash[0] ^= 1;
    assert!(r.read(old, wrong, &mut decoder, true).is_err());
    let mut locations = Vec::new();
    r.inspect(sealed, &mut decoder, |at, _| {
        locations.push(at);
        Ok(())
    })?;
    assert_eq!(locations, [first, second, next]);
    assert!(ActiveFile::resume(dir.path(), STORE, 1, sealed, &dict).is_err());
    assert!(ActiveFile::create(dir.path(), STORE, 1, Stream::Proof, &dict).is_err());
    Ok(())
}

#[test]
fn restart_keeps_only_the_recovered_page_boundary_including_after_an_uncommitted_seal() -> Result<()>
{
    let dir = tempdir()?;
    let dict = dict();
    let mut w = ActiveFile::create(dir.path(), STORE, 1, Stream::Proof, &dict)?;
    let original = w.append(&frame(&dict, 1))?.unwrap();
    let old = w.info();
    w.sync()?;
    let path = dir.path().join(Stream::Proof.name(1));
    let durable = std::fs::read(&path)?;
    let lost = w.append(&frame(&dict, 2))?.unwrap();
    w.seal()?;
    let mut resumed = ActiveFile::resume(dir.path(), STORE, 1, old, &dict)?;
    assert_eq!(std::fs::read(&path)?, durable);
    let other = resumed.append(&frame(&dict, 3))?.unwrap();
    assert_eq!(other.offset, lost.offset);
    assert_ne!(other.hash, lost.hash);
    resumed.sync()?;
    let r = resumed.reader();
    let mut decoder = Decoder::new(&dict)?;
    r.read(old, original, &mut decoder, true)?;
    r.read(resumed.info(), other, &mut decoder, true)?;
    assert!(r.read(resumed.info(), lost, &mut decoder, true).is_err());
    assert!(std::fs::read(&path)?.starts_with(&durable));
    Ok(())
}

#[test]
fn short_or_nonzero_durable_padding_is_corruption_even_with_a_valid_last_frame() -> Result<()> {
    let dir = tempdir()?;
    let bytes = include_bytes!("../../../test-vectors/storage-v1/proof.blk");
    let path = dir.path().join(Stream::Proof.name(2));
    let info = catalog::FileInfo {
        stream: Stream::Proof,
        end: 4229,
        seal: None,
    };
    let dict = dict();
    let mut wrong = bytes.to_vec();
    wrong[4230] = 9;
    for damaged in [&bytes[..4229], &bytes[..8191], &wrong] {
        std::fs::write(&path, damaged)?;
        assert!(ActiveFile::resume(dir.path(), STORE, 2, info, &dict).is_err());
        assert_eq!(std::fs::read(&path)?, damaged);
    }
    std::fs::write(&path, bytes)?;
    let mut w = ActiveFile::resume(dir.path(), STORE, 2, info, &dict)?;
    assert_eq!(w.append(&frame(&dict, 3))?.unwrap().offset, 8192);
    Ok(())
}

#[test]
fn failed_sync_or_short_write_stops_the_file_even_if_the_device_recovers() -> Result<()> {
    for fault in [
        Fault::Write(".blk", 0),
        Fault::Write(".blk", 1),
        Fault::Sync(".blk", 0),
        Fault::SyncDir("", 0),
    ] {
        let dir = tempdir()?;
        let dict = dict();
        let watch = Watch::start(dir.path());
        let mut w = ActiveFile::create(dir.path(), STORE, 2, Stream::Proof, &dict)?;
        watch.fail(fault);
        let packed = frame(&dict, 1);
        assert!(w.append(&packed).and_then(|_| w.sync()).is_err());
        assert_eq!(watch.faults_left(), 0);
        let n = watch.log().len();
        assert!(w.append(&packed).is_err());
        assert!(w.sync().is_err());
        assert!(w.seal().is_err());
        assert_eq!(watch.log().len(), n);
    }
    Ok(())
}

#[test]
fn at_every_cut_the_last_promised_prefix_can_be_reopened() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    let path = root.join(Stream::Proof.name(1));
    let dict = dict();
    let before = tempdir()?;
    let watch = Watch::start(root);
    let mut w = ActiveFile::create(root, STORE, 1, Stream::Proof, &dict)?;
    let mut commits = vec![];
    for height in [1, 2, 3] {
        w.append(&frame(&dict, height))?;
        w.sync()?;
        commits.push((watch.log().len(), std::fs::read(&path)?, w.info()));
    }
    let sealed = w.seal()?;
    commits.push((watch.log().len(), std::fs::read(&path)?, sealed));
    let log = watch.log();
    let explore = |skip: fn(&Op) -> bool| -> Result<usize> {
        let mut disk = Disk::from_copy(before.path(), root);
        let mut rng = StdRng::seed_from_u64(31);
        let mut broken = 0;
        for (i, op) in log.iter().enumerate() {
            if !skip(op) {
                disk.apply(op);
            }
            let Some((_, data, info)) = commits.iter().rev().find(|(at, ..)| *at <= i + 1) else {
                continue;
            };
            for choice in combinations(&disk.open_changes(root), &mut rng, (25, 2, 3)) {
                let files = disk.files(root, &choice);
                if !files
                    .get(&path)
                    .and_then(Option::as_deref)
                    .is_some_and(|b| b.starts_with(data))
                {
                    broken += 1;
                    continue;
                }
                let copy = tempdir()?;
                crate::power::write_files(root, copy.path(), &files);
                if info.seal.is_none() {
                    ActiveFile::resume(copy.path(), STORE, 1, *info, &dict)?;
                }
                let file = BlockFile::open(copy.path(), STORE, 1, Stream::Proof, &dict)?;
                file.check_recovered(*info)?;
                file.inspect(*info, &mut Decoder::new(&dict)?, |_, _| Ok(()))?;
                assert_eq!(std::fs::read(file.path())?, *data);
            }
        }
        Ok(broken)
    };
    assert_eq!(explore(|_| false)?, 0);
    assert!(explore(|op| matches!(op, Op::Sync(_)))? > 0);
    assert!(explore(|op| matches!(op, Op::SyncDir(_)))? > 0);
    Ok(())
}

#[test]
fn a_failed_prefix_write_does_not_reserve_the_number() -> Result<()> {
    let dir = tempdir()?;
    let watch = Watch::start(dir.path());
    let dict = dict();
    let path = dir.path().join(Stream::Proof.name(1));
    watch.fail(Fault::Write(".blk", 0));
    assert!(ActiveFile::create(dir.path(), STORE, 1, Stream::Proof, &dict).is_err());
    assert_eq!(watch.faults_left(), 0);
    assert!(!path.try_exists()?);
    let file = ActiveFile::create(dir.path(), STORE, 1, Stream::Proof, &dict)?;
    let bytes = std::fs::read(&path)?;
    assert!(ActiveFile::create(dir.path(), STORE, 1, Stream::Proof, &dict).is_err());
    assert_eq!(std::fs::read(&path)?, bytes);
    drop(file);
    Ok(())
}

#[test]
fn selecting_by_part_checks_the_crc_before_omitting_decompression() -> Result<()> {
    let root = tempdir()?;
    let dict = dict();
    let mut decoder = Decoder::new(&dict)?;
    let mut w = ActiveFile::create(root.path(), STORE, 1, Stream::Proof, &dict)?;
    let packed = frame(&dict, 7);
    let location = w.append(&packed)?.unwrap();
    w.sync()?;
    let r = w.reader();
    let info = w.info();
    let skipped = r.read_if(info, location, &mut decoder, |p| p[0].section.height == 8)?;
    assert_eq!(skipped.parts()[0].section.height, 7);
    assert!(matches!(skipped, ReadFrame::Parts(_)));
    let kept = r.read_if(info, location, &mut decoder, |p| p[0].section.height == 7)?;
    let ReadFrame::Decoded(data) = kept else {
        panic!("needed frame")
    };
    assert_eq!(data.pieces().next().unwrap().1, [7u8; 5010]);
    let path = r.path();
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    let last = u64::from(location.offset + location.length - 1);
    crate::fs::write_all_at(&file, path, &[packed.bytes.last().unwrap() ^ 1], last)?;
    assert!(r
        .read_if(info, location, &mut decoder, |_| panic!("unchecked table"))
        .is_err());
    Ok(())
}
