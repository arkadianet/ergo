use super::{
    positions::{Block, Input, Transaction},
    run::{Run, RunWriter},
    *,
};
use crate::{
    hash,
    power::{combinations, Disk, Fault, Op, Watch},
    PAGE,
};
use rand::{rngs::StdRng, SeedableRng};
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;

fn id(h: u32) -> [u8; 32] {
    hash(&h.to_le_bytes())
}
fn anchor(height: u32) -> Anchor {
    Anchor {
        height,
        head: id(height),
    }
}
fn applied(h: u32) -> Result<Option<[u8; 32]>> {
    Ok(Some(id(h)))
}

fn empty() -> Manifest {
    Manifest {
        generation: 1,
        anchor: Anchor::default(),
        next_tx: 0,
        next_box: 0,
        files: vec![],
    }
}

fn span(first: u32) -> Span {
    Span {
        first,
        last: first + 511,
        head: id(first + 511),
        first_tx: u64::from(first - 1),
        tx_count: 512,
        first_box: u64::from(first - 1),
        box_count: 512,
    }
}

fn group(s: &mut Store, first: u32) -> Result<(Descriptor, Descriptor)> {
    let span = span(first);
    let mut dir = DirectoryWriter::create(&s.temporary(1), span)?;
    for h in first..=span.last {
        let tx = Transaction {
            wire_len: 39,
            api_len: 39,
            id: id(h),
            direct: true,
            tokens: 0,
            outputs: vec![1],
            inputs: vec![Input {
                length: 34,
                number: u64::from(h - 1),
            }],
        };
        dir.push(&Block {
            head: id(h),
            version: 1,
            preamble: 33,
            transactions: vec![tx],
        })?;
    }
    let directory = dir.finish()?;
    s.install(1, directory)?;
    let mut run = RunWriter::create(&s.temporary(2), span)?;
    run.push(&first.to_be_bytes(), Some(&span.head))?;
    let run = run.finish()?;
    s.install(2, run)?;
    Ok((directory, run))
}

fn next(s: &mut Store) -> Result<Manifest> {
    let (d, r) = group(s, 1)?;
    Ok(Manifest {
        generation: 2,
        anchor: anchor(512),
        next_tx: 512,
        next_box: 512,
        files: vec![d, r],
    })
}

fn verify(g: &Arc<Generation>) -> Result<()> {
    for d in &g.manifest().files {
        let reader = g.read(*d)?;
        reader.verify()?;
        if d.kind == Kind::Run {
            let run = Run::open(reader)?;
            run.inspect(|_| Ok(()))?;
        } else {
            let dir = Directory::open(reader)?;
            let final_block = dir.get(d.last, 1024)?;
            assert_eq!(final_block.block.head, id(d.last));
        }
    }
    Ok(())
}

fn two_groups(s: &mut Store) -> Result<Manifest> {
    let mut m = next(s)?;
    let (d2, r2) = group(s, 513)?;
    m.anchor = anchor(1024);
    m.next_tx = 1024;
    m.next_box = 1024;
    m.files.insert(1, d2);
    m.files.push(r2);
    Ok(m)
}

fn merge_pair(s: &mut Store, mut m: Manifest) -> Result<Manifest> {
    let mut merged = RunWriter::create(&s.temporary(3), span(1).join(span(513))?)?;
    for first in [1u32, 513] {
        merged.push(&first.to_be_bytes(), Some(&id(first + 511)))?;
    }
    let combined = merged.finish()?;
    s.install(3, combined)?;
    m.files.truncate(2);
    m.files.push(combined);
    m.generation += 1;
    Ok(m)
}

#[test]
fn size_reads_only_published_files_and_never_changes_damaged_copies() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path();
    assert_eq!(published_bytes(dir)?, 0);
    let mut s = Store::open(dir, anchor(1400), applied)?;
    let first = empty();
    s.publish(first.clone(), anchor(1400), 200, applied)?;
    let m = two_groups(&mut s)?;
    // The private outputs are complete but still unpublished.
    assert_eq!(published_bytes(dir)?, 0);
    let old = s.publish(m.clone(), anchor(1400), 200, applied)?;
    let len = |m: &Manifest| {
        m.files
            .iter()
            .map(|d| fs::metadata(dir.join(d.name())).unwrap().len())
            .sum::<u64>()
    };
    assert_eq!(published_bytes(dir)?, len(&m));
    let merged = merge_pair(&mut s, m.clone())?;
    assert_eq!(published_bytes(dir)?, len(&m));
    s.publish(merged.clone(), anchor(1400), 200, applied)?;
    assert_eq!(published_bytes(dir)?, len(&merged));
    verify(&old)?;
    let a = dir.join("MANIFEST.A");
    let b = dir.join("MANIFEST.B");
    fs::write(&a, m.encode()?)?;
    assert_eq!(published_bytes(dir)?, len(&merged));
    fs::write(&a, b"torn")?;
    assert_eq!(published_bytes(dir)?, len(&merged));
    assert_eq!(fs::read(&a)?, b"torn");
    fs::write(&b, b"torn")?;
    assert!(published_bytes(dir).is_err());
    Ok(())
}

fn verify_numbers(g: &Generation) -> Result<()> {
    let dirs = g.manifest().directories();
    for boxes in [false, true] {
        for n in 0..1024 {
            let d = g.by_number(n, boxes)?;
            assert_eq!(d, dirs[(n / 512) as usize]);
            assert_eq!(g.header(d)?.span, span(d.first));
        }
        for bad in [1024, u64::MAX] {
            assert!(g.by_number(bad, boxes).is_err());
        }
    }
    for &d in &g.manifest().files {
        let h = g.header(d)?;
        assert_eq!(
            (h.kind, h.span.first, h.span.last),
            (d.kind, d.first, d.last)
        );
        // Keeping the same family and starting height is insufficient.
        let other = if d.kind == Kind::Directory {
            g.manifest().runs()[0]
        } else {
            dirs[0]
        };
        assert!(g
            .header(Descriptor {
                seal: other.seal,
                ..d
            })
            .is_err());
        for first in [0, 2, u32::MAX] {
            assert!(g.header(Descriptor { first, ..d }).is_err());
        }
    }
    Ok(())
}

#[test]
fn readers_pin_their_generation_and_the_store_lock_until_the_last_drop() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path();
    let mut s = Store::open(dir, anchor(1400), applied)?;
    s.publish(empty(), anchor(1400), 200, applied)?;
    let m = two_groups(&mut s)?;
    let r2 = m.files[3];
    let old = s.publish(m.clone(), anchor(1400), 200, applied)?;
    let m = merge_pair(&mut s, m)?;
    let combined = m.files[2];
    let new = s.publish(m, anchor(1400), 200, applied)?;
    fs::write(s.temporary(77), b"in flight")?;
    s.collect()?;
    assert!(s.temporary(77).exists());
    verify(&old)?;
    verify_numbers(&old)?;
    verify_numbers(&new)?;
    assert!(old.read(combined).is_err());
    assert!(new.read(r2).is_err());
    drop(old);
    s.collect()?;
    assert!(!dir.join(r2.name()).exists());
    verify(&new)?;
    drop(s);
    assert!(Store::open(dir, anchor(1400), applied).is_err());
    drop(new);
    let reopened = Store::open(dir, anchor(1400), applied)?;
    assert!(!reopened.temporary(77).exists());
    verify(&reopened.current().unwrap())?;
    verify_numbers(&reopened.current().unwrap())?;
    Ok(())
}

#[test]
fn failure_of_either_manifest_leaves_a_retryable_publication() -> Result<()> {
    for fault in [
        Fault::Write("MANIFEST.new", 0),
        Fault::Sync("MANIFEST.new", 0),
        Fault::Rename("MANIFEST.A", 0),
        Fault::SyncDir("", 1),
        Fault::Sync("MANIFEST.new", 1),
        Fault::Rename("MANIFEST.B", 0),
        Fault::SyncDir("", 2),
    ] {
        let tmp = tempdir()?;
        let mut s = Store::open(tmp.path(), anchor(712), applied)?;
        let watch = Watch::start(tmp.path());
        s.publish(empty(), anchor(712), 200, applied)?;
        let m = next(&mut s)?;
        watch.fail(fault);
        assert!(
            s.publish(m.clone(), anchor(712), 200, applied).is_err(),
            "{fault:?}"
        );
        assert_eq!(watch.faults_left(), 0);
        assert_eq!(s.current().unwrap().manifest(), &empty());
        let before_rename = matches!(
            fault,
            Fault::Write("MANIFEST.new", 0) | Fault::Sync("MANIFEST.new", 0)
        );
        assert_eq!(s.pending().is_none(), before_rename);
        let orphan = tmp.path().join(format!("r-{}.idx", "ab".repeat(32)));
        fs::write(&orphan, b"discard me")?;
        s.collect()?;
        assert!(!orphan.exists());
        assert!(m.files.iter().all(|d| tmp.path().join(d.name()).exists()));
        let view = s.publish(m.clone(), anchor(712), 200, applied)?;
        assert_eq!(view.manifest(), &m);
        verify(&view)?;
    }
    Ok(())
}

#[test]
fn recovery_repairs_one_copy_and_one_page_or_reports_unavailable() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path();
    let mut s = Store::open(dir, anchor(712), applied)?;
    s.publish(empty(), anchor(712), 200, applied)?;
    let m = next(&mut s)?;
    s.publish(m.clone(), anchor(712), 200, applied)?;
    drop(s);
    let a = dir.join("MANIFEST.A");
    let b = dir.join("MANIFEST.B");
    fs::write(&a, b"torn")?;
    let path = dir.join(m.files[0].name());
    let original = fs::read(&path)?;
    let mut broken = original.clone();
    broken[PAGE + 33] ^= 31;
    fs::write(&path, &broken)?;
    let s = Store::open(dir, anchor(712), applied)?;
    assert_eq!(fs::read(&a)?, fs::read(&b)?);
    assert_eq!(fs::read(&path)?, original);
    verify(&s.current().unwrap())?;
    drop(s);
    broken[2 * PAGE + 33] ^= 17;
    fs::write(&path, &broken)?;
    assert!(Store::open(dir, anchor(712), applied).is_err());
    assert_eq!(fs::read(&path)?, broken);
    fs::write(&path, &original)?;
    let mut conflict = m.clone();
    conflict.next_box += 1;
    fs::write(&a, conflict.encode()?)?;
    assert!(Store::open(dir, anchor(712), applied).is_err());
    fs::write(&a, b"torn")?;
    fs::write(&b, b"torn")?;
    assert!(Store::open(dir, anchor(712), applied).is_err());
    assert_eq!(fs::read(&path)?, original);
    Ok(())
}

#[test]
fn restart_uses_the_last_complete_generation_on_the_applied_chain() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path();
    let mut s = Store::open(dir, anchor(712), applied)?;
    s.publish(empty(), anchor(712), 200, applied)?;
    let m = next(&mut s)?;
    for (h, k) in [(711, 200), (712, 201), (511, 0)] {
        assert!(s.publish(m.clone(), anchor(h), k, applied).is_err());
    }
    assert!(s
        .publish(m.clone(), anchor(712), 200, |_| Ok(Some(id(123))))
        .is_err());
    s.publish(m.clone(), anchor(712), 200, applied)?;
    drop(s);
    fs::write(dir.join("MANIFEST.A"), empty().encode()?)?;
    let reopened = Store::open(dir, anchor(712), |n| {
        applied(if n == 512 { 511 } else { n })
    })?;
    assert_eq!(reopened.current().unwrap().manifest(), &empty());
    assert_eq!(fs::read(dir.join("MANIFEST.B"))?, empty().encode()?);
    assert!(!dir.join(m.files[0].name()).exists());
    Ok(())
}

#[test]
fn every_publication_cut_keeps_a_complete_generation() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path();
    let mut store = Store::open(dir, anchor(712), applied)?;
    store.publish(empty(), anchor(712), 200, applied)?;
    let base = tempdir()?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        fs::copy(entry.path(), base.path().join(entry.file_name()))?;
    }
    let watch = Watch::start(dir);
    let m = next(&mut store)?;
    store.publish(m.clone(), anchor(712), 200, applied)?;
    let log = watch.log();
    drop(watch);
    drop(store);
    let explore = |skip: Option<fn(&Op) -> bool>| -> Result<usize> {
        let mut disk = Disk::from_copy(base.path(), dir);
        let mut rng = StdRng::seed_from_u64(84);
        let mut broken = 0;
        let mut restarted = std::collections::BTreeSet::new();
        for (i, op) in log.iter().enumerate() {
            if !skip.is_some_and(|f| f(op)) {
                disk.apply(op);
            }
            let settings = if crate::power::thorough() {
                (100, 4, 15)
            } else {
                (25, 1, 3)
            };
            for choice in combinations(&disk.open_changes(dir), &mut rng, settings) {
                let files = disk.files(dir, &choice);
                let get = |name: &str| files.get(&dir.join(name)).and_then(Option::as_deref);
                let mut visible = vec![];
                let mut incomplete = false;
                for name in ["MANIFEST.A", "MANIFEST.B"] {
                    if let Some(manifest) = get(name).and_then(|v| Manifest::decode(v).ok()) {
                        if manifest
                            .files
                            .iter()
                            .any(|d| !get(&d.name()).is_some_and(|b| hash(b) == d.seal.hash()))
                        {
                            incomplete = true;
                        }
                        visible.push(manifest.generation);
                    }
                }
                if incomplete || visible.is_empty() || (i + 1 == log.len() && visible != [2, 2]) {
                    broken += 1;
                    continue;
                }
                let expected = *visible.iter().max().unwrap();
                if skip.is_none() && restarted.insert((i, expected)) {
                    let copy = tempdir()?;
                    crate::power::write_files(dir, copy.path(), &files);
                    let reopened = Store::open(copy.path(), anchor(712), applied)?;
                    let g = reopened.current().expect("one valid generation");
                    assert_eq!(g.manifest().generation, expected);
                    verify(&g)?;
                    assert_eq!(
                        fs::read(copy.path().join("MANIFEST.A"))?,
                        fs::read(copy.path().join("MANIFEST.B"))?
                    );
                }
            }
        }
        if skip.is_none() {
            assert!(restarted.len() >= log.len());
            assert!(restarted.iter().any(|(_, g)| *g == 1));
            assert!(restarted.iter().any(|(_, g)| *g == 2));
        }
        Ok(broken)
    };
    assert_eq!(explore(None)?, 0);
    assert!(
        explore(Some(
            |op| matches!(op,Op::Sync(path) if !path.ends_with("MANIFEST.new"))
        ))? > 0
    );
    assert!(explore(Some(|op| matches!(op, Op::SyncDir(_))))? > 0);
    assert!(
        explore(Some(
            |op| matches!(op,Op::Sync(path) if path.ends_with("MANIFEST.new"))
        ))? > 0
    );
    assert!(
        explore(Some(
            |op| matches!(op,Op::Rename(_,p) if p.ends_with("MANIFEST.B"))
        ))? > 0
    );
    Ok(())
}

#[test]
fn retry_after_directory_sync_failure_resyncs_the_parent() -> Result<()> {
    let parent = tempdir()?;
    let dir = parent.path().join("index");
    let watch = Watch::start(parent.path());
    watch.fail(Fault::SyncDir("", 0));
    assert!(Store::open(&dir, anchor(800), applied).is_err());
    assert!(dir.is_dir());
    assert_eq!(watch.faults_left(), 0);
    let before = watch.log().len();
    let mut s = Store::open(&dir, anchor(800), applied)?;
    s.publish(empty(), anchor(800), 200, applied)?;
    assert!(watch.log()[before..].iter().any(|op| matches!(op,
        Op::SyncDir(path) if path == parent.path()
    )));
    Ok(())
}

#[test]
fn new_seals_recheck_the_previous_anchor_and_keep_all_directories() -> Result<()> {
    let dir = tempdir()?;
    let mut s = Store::open(dir.path(), anchor(1400), applied)?;
    s.publish(empty(), anchor(1400), 200, applied)?;
    let m = next(&mut s)?;
    s.publish(m.clone(), anchor(1400), 200, applied)?;
    let (d, r) = group(&mut s, 513)?;
    let mut new = m.clone();
    new.anchor = anchor(1024);
    new.next_tx = 1024;
    new.next_box = 1024;
    new.generation += 1;
    new.files.insert(1, d);
    new.files.push(r);
    assert!(s
        .publish(new.clone(), anchor(1400), 200, |h| {
            if h == 512 {
                Ok(Some(id(999)))
            } else {
                applied(h)
            }
        })
        .is_err());
    assert_eq!(s.current().unwrap().manifest(), &m);
    s.publish(new, anchor(1400), 200, applied)?;
    Ok(())
}

#[test]
fn startup_frees_orphans_before_restoring_the_other_manifest() -> Result<()> {
    let tmp = tempdir()?;
    let dir = tmp.path();
    let mut s = Store::open(dir, anchor(1400), applied)?;
    s.publish(empty(), anchor(1400), 200, applied)?;
    let m = two_groups(&mut s)?;
    s.publish(m.clone(), anchor(1400), 200, applied)?;
    let merged = merge_pair(&mut s, m.clone())?;
    let watch = Watch::start(dir);
    // Interrupt the merge after A is durable. Only B still names the
    // two input runs, and restart cannot yet afford to replace B.
    watch.fail(Fault::Write("MANIFEST.new", 1));
    assert!(s
        .publish(merged.clone(), anchor(1400), 200, applied)
        .is_err());
    assert_eq!(watch.faults_left(), 0);
    s.collect()?;
    drop(s);
    let orphan = dir.join(format!("r-{}.idx", "bc".repeat(32)));
    fs::write(&orphan, b"orphan")?;
    watch.fail(Fault::Write("MANIFEST.new", 0));
    assert!(Store::open(dir, anchor(1400), applied).is_err());
    assert_eq!(watch.faults_left(), 0);
    assert!(!orphan.try_exists()?);
    assert!(m
        .files
        .iter()
        .chain(&merged.files)
        .all(|d| dir.join(d.name()).exists()));
    let opened = Store::open(dir, anchor(1400), applied)?;
    assert_eq!(opened.current().unwrap().manifest(), &merged);
    assert!(m.runs().iter().all(|d| !dir.join(d.name()).exists()));
    verify(&opened.current().unwrap())
}

#[cfg(unix)]
#[test]
fn unreadable_sectors_during_startup_are_repaired_or_preserve_the_original_io_error() -> Result<()>
{
    use crate::power::unreadable::during;
    let tmp = tempdir()?;
    let dir = tmp.path();
    let mut store = Store::open(dir, anchor(712), applied)?;
    store.publish(empty(), anchor(712), 200, applied)?;
    let m = next(&mut store)?;
    store.publish(m.clone(), anchor(712), 200, applied)?;
    drop(store);
    let path = dir.join(m.files[0].name());
    let original = fs::read(&path)?;
    let f = std::fs::File::open(&path)?;
    during(&f, &[7, PAGE as u64 + 1], || {
        let err = Store::open(dir, anchor(712), applied)
            .err()
            .expect("one lane cannot repair two pages");
        assert_eq!(err.raw_os_error(), Some(5));
        assert!(!dir.join("repair.new").try_exists()?);
        Ok(())
    })?;
    assert_eq!(fs::read(&path)?, original);
    during(&f, &[PAGE as u64 + 1], || {
        let repaired = Store::open(dir, anchor(712), applied)?;
        verify(&repaired.current().unwrap())
    })?;
    assert_eq!(fs::read(&path)?, original);
    Ok(())
}
