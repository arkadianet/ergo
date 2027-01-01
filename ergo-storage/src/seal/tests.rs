use super::*;
use crate::power::{Fault, Watch};
use std::io::ErrorKind;
use tempfile::tempdir;

#[test]
fn repair_is_published_only_after_the_new_file_is_synced() -> Result<()> {
    use crate::power::{combinations, Disk, Op};
    use rand::{rngs::StdRng, SeedableRng};

    let before = tempdir()?;
    let dir = tempdir()?;
    let root = dir.path();
    let path = root.join("file");
    let new = root.join("repair.new");
    let mut bad = BODY.to_vec();
    bad[PAGE + 9] ^= 1;
    std::fs::write(before.path().join("file"), &bad)?;
    std::fs::write(&path, &bad)?;
    let watch = Watch::start(root);
    Seal::new(2, crate::hash(BODY))?.repair_to(&File::open(&path)?, &new)?;
    fs::rename(&new, &path)?;
    fs::sync_dir(root)?;
    let log = watch.log();
    let explore = |skip_sync| {
        let mut disk = Disk::from_copy(before.path(), root);
        let mut wrong = 0;
        let mut rng = StdRng::seed_from_u64(17);
        for op in &log {
            if skip_sync && matches!(op, Op::Sync(_)) {
                continue;
            }
            disk.apply(op);
            for choice in combinations(&disk.open_changes(root), &mut rng, (24, 2, 4)) {
                let files = disk.files(root, &choice);
                let visible = files[&path].as_deref().unwrap();
                if visible != bad && visible != BODY {
                    wrong += 1;
                }
            }
        }
        if !skip_sync {
            assert!(disk.open_changes(root).is_empty());
            assert_eq!(disk.files(root, &[])[&path].as_deref(), Some(BODY));
        }
        wrong
    };
    assert_eq!(explore(false), 0);
    assert!(
        explore(true) > 0,
        "the test must detect a skipped file sync"
    );
    Ok(())
}

const BODY: &[u8] = include_bytes!("../../../test-vectors/storage-v1/body.blk");
const DIRECTORY: &[u8] = include_bytes!("../../../test-vectors/storage-v1/directory.idx");
const RUN: &[u8] = include_bytes!("../../../test-vectors/storage-v1/run.idx");
const BRANCHES: &[u8] = include_bytes!("../../../test-vectors/storage-v1/branches.idx");

#[test]
fn exact_seals_of_the_independently_encoded_examples() -> Result<()> {
    for (input, n) in [(BODY, 2), (DIRECTORY, 3), (RUN, 2), (BRANCHES, 6)] {
        let dir = tempdir()?;
        let path = dir.path().join("sealed");
        let f = fs::create_new(&path)?;
        fs::write_all_at(&f, &path, &input[..n * PAGE], 0)?;
        let s = Seal::append(&f, &path, n as u32)?;
        assert_eq!(input, std::fs::read(&path)?);
        assert_eq!(s.hash(), crate::hash(input));
        s.verify(&f)?;
        assert_eq!(s.pages(), n as u32);
        assert_eq!(s.file_len(), input.len() as u64);
        assert!(Seal::append(&f, &path, n as u32).is_err());
        assert!(fs::create_new(&path).is_err());
        assert!(s.repair_to(&f, &path).is_err());
        s.verify(&f)?;
    }
    Ok(())
}

#[test]
fn sizes_are_bounded_and_exact() -> Result<()> {
    assert!(Seal::new(0, [0; 32]).is_err());
    assert!(Seal::new(MAX_PAGES + 1, [0; 32]).is_err());
    assert!(Seal::new(u32::MAX, [0; 32]).is_err());
    for pages in [
        1,
        63,
        64,
        65,
        GROUP - 1,
        GROUP,
        GROUP + 1,
        2 * GROUP,
        MAX_PAGES,
    ] {
        let s = Seal::new(pages, [0; 32])?;
        let mut data = 0;
        let mut parity = s.parity_start();
        for g in s.groups() {
            assert_eq!(g.at, data);
            assert_eq!(g.sums, s.data_len() + (data / PAGE as u64) * 4);
            assert_eq!(g.parity, parity);
            assert!(g.width <= 256);
            data += (g.count * PAGE) as u64;
            parity += (g.width * PAGE) as u64;
        }
        assert_eq!(s.data_len(), data);
        assert_eq!(s.file_len(), parity);
    }
    Ok(())
}

#[test]
fn damage_to_any_sector_or_footer_restores_the_exact_file() -> Result<()> {
    let dir = tempdir()?;
    let source = dir.path().join("original");
    let destination = dir.path().join("fresh");
    let s = Seal::new(6, crate::hash(BRANCHES))?;
    for (i, part) in BRANCHES.chunks(512).enumerate() {
        let mut bad = BRANCHES.to_vec();
        for byte in &mut bad[512 * i..512 * i + part.len()] {
            *byte ^= 0x5a;
        }
        std::fs::write(&source, &bad)?;
        let f = File::open(&source)?;
        assert!(s.verify(&f).is_err());
        s.repair_to(&f, &destination)?;
        assert_eq!(std::fs::read(&source)?, bad);
        assert_eq!(std::fs::read(&destination)?, BRANCHES);
        std::fs::remove_file(&destination)?;
    }
    Ok(())
}

#[test]
fn one_error_per_lane_is_recoverable_but_two_in_one_lane_are_rejected() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("data");
    let fixed = dir.path().join("repaired");
    let f = fs::create_new(&path)?;
    for i in 0..65_usize {
        fs::write_all_at(&f, &path, &[i as u8; PAGE], (i * PAGE) as u64)?;
    }
    let s = Seal::append(&f, &path, 65)?;
    let original = std::fs::read(&path)?;
    for i in [63, 64] {
        fs::write_all_at(&f, &path, &[0; PAGE], i * PAGE as u64)?;
    }
    s.repair_to(&f, &fixed)?;
    assert_eq!(std::fs::read(&fixed)?, original);
    std::fs::remove_file(&fixed)?;
    fs::write_all_at(&f, &path, &[0; PAGE], 62 * PAGE as u64)?;
    let bad = std::fs::read(&path)?;
    assert_eq!(
        s.repair_to(&f, &fixed).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(bad, std::fs::read(&path)?);
    assert!(!fixed.exists());
    Ok(())
}

#[test]
fn shortening_the_file_or_changing_the_external_identity_cannot_pass() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("original");
    let fixed = dir.path().join("fresh");
    let f = fs::create_new(&path)?;
    let s = Seal::new(2, crate::hash(BODY))?;
    fs::write_all_at(&f, &path, BODY, 0)?;
    let wrong = Seal::new(2, [0; 32])?;
    assert!(wrong.repair_to(&f, &fixed).is_err());
    assert!(!fixed.exists());
    fs::set_len(&f, &path, s.data_len())?;
    assert!(s.check_len(&f).is_err());
    s.repair_to(&f, &fixed)?;
    assert_eq!(std::fs::read(&fixed)?, BODY);
    std::fs::remove_file(&fixed)?;
    fs::set_len(&f, &path, s.data_len() - 1)?;
    assert_eq!(
        s.repair_to(&f, &fixed).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert!(!fixed.exists());
    Ok(())
}

#[test]
fn no_replacement_after_full_disk_or_sync_failure() -> Result<()> {
    for fault in [
        Fault::Write("target", 0),
        Fault::Write("target", 2),
        Fault::Sync("target", 0),
    ] {
        let dir = tempdir()?;
        let source = dir.path().join("source");
        let target = dir.path().join("target");
        std::fs::write(&source, DIRECTORY)?;
        let watch = Watch::start(dir.path());
        watch.fail(fault);
        let f = File::open(&source)?;
        let s = Seal::new(3, crate::hash(DIRECTORY))?;
        assert!(s.repair_to(&f, &target).is_err());
        assert_eq!(watch.faults_left(), 0);
        assert!(!target.exists());
        s.verify(&f)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unreadable_pages_in_different_lanes_are_restored_from_parity() -> Result<()> {
    use crate::power::unreadable::during;
    let dir = tempdir()?;
    let path = dir.path().join("data");
    let fixed = dir.path().join("new");
    let f = fs::create_new(&path)?;
    let page = PAGE as u64;
    for i in 0..65 {
        fs::write_all_at(&f, &path, &[i as u8 + 1; PAGE], i * page)?;
    }
    let seal = Seal::append(&f, &path, 65)?;
    let original = std::fs::read(&path)?;
    for faults in [
        &[page + 7, 64 * page + 41][..],
        &[page + 7, seal.parity_start() + 11],
        &[page + 7, seal.data_len() + 3],
        &[seal.data_len() + 2],
        &[seal.parity_start() + 37],
    ] {
        during(&f, faults, || {
            assert_eq!(seal.verify(&f).unwrap_err().raw_os_error(), Some(5));
            seal.repair_to(&f, &fixed)?;
            seal.verify(&File::open(&fixed)?)?;
            assert_eq!(std::fs::read(&fixed)?, original);
            std::fs::remove_file(&fixed)
        })?;
    }
    during(&f, &[page + 7, 3 * page + 41], || {
        assert!(seal.repair_to(&f, &fixed).is_err());
        assert!(!fixed.try_exists()?);
        Ok(())
    })?;
    assert_eq!(std::fs::read(&path)?, original);
    Ok(())
}
