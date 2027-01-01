use super::*;
use crate::test_fixtures::{box_id, candidate, input, token_id, TREE_A, TREE_B};
use ergo_ser::{token::Token, transaction::Transaction};
use ergo_storage::{
    hash,
    index::{Anchor, GROUP},
    power::{Fault, Watch},
};
use std::io::Result;

pub(super) fn fill(index: &mut Index, end: u32, fork: bool) -> Result<Vec<Id>> {
    let mut heads = vec![index.window().tip().anchor.head];
    while index.window().tip().anchor.height < end {
        let tip = index.window().tip();
        let input_id = match index.window().layers().back() {
            None if tip.anchor.height == 0 => token_id(),
            _ => {
                let head = index.view();
                let id = if let Some(layer) = head.layers().last() {
                    layer.block.transactions[0].id
                } else {
                    let g = head.prefix().generation().unwrap();
                    let d = *g.manifest().directories().last().unwrap();
                    let directory = ergo_storage::index::Directory::open(g.read(d)?)?;
                    directory.get(tip.anchor.height, 4096)?.block.transactions[0].id
                };
                let mut w = ergo_primitives::writer::VlqWriter::new();
                let row = rows::balance(
                    crate::test_fixtures::tree_id(TREE_A).as_bytes(),
                    token_id().as_bytes(),
                );
                let tree = if head.live(&row)?.is_some() {
                    TREE_A
                } else {
                    TREE_B
                };
                let (id, _) = output_record(
                    &mut w,
                    id,
                    0,
                    candidate(
                        tree,
                        vec![Token {
                            token_id: token_id(),
                            amount: 7,
                        }],
                    ),
                )?;
                ergo_primitives::digest::Digest32::from_bytes(id)
            }
        };
        let tree = if fork || tip.next_box.is_multiple_of(2) {
            TREE_A
        } else {
            TREE_B
        };
        let tx = Transaction {
            inputs: vec![input(input_id)],
            data_inputs: vec![],
            output_candidates: vec![candidate(
                tree,
                vec![Token {
                    token_id: token_id(),
                    amount: 7,
                }],
            )],
        };
        let output = box_id(&tx, 0);
        let block = make_block(tip, vec![tx], 1);
        assert!(index.apply(&[*token_id().as_bytes()], block.source())?);
        assert!(index.window().layers().back().unwrap().live
            [&rows::key(rows::BOX, output.as_bytes())]
            .is_some());
        heads.push(hash(&block.header));
    }
    Ok(heads)
}

pub(super) fn anchor(height: u32, ids: &[Id]) -> Anchor {
    Anchor {
        height,
        head: ids[height as usize],
    }
}

#[test]
fn batch_size_and_interleaved_seals_produce_identical_files() -> Result<()> {
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let mut bulk = Index::open(a.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
    let mut small = Index::open(b.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
    let end = GROUP * 4 + 200;
    let ids = fill(&mut bulk, end, false)?;
    assert_eq!(fill(&mut small, end, false)?, ids);
    let durable = anchor(end, &ids);
    let applied = |h: u32| Ok(Some(ids[h as usize]));
    let unsealed = bulk.view();
    assert_eq!(bulk.seal(durable, 200, true, applied)?, 4 * GROUP);
    for _ in 0..2 {
        assert_eq!(small.seal(durable, 200, false, applied)?, GROUP);
    }
    let pin = small.view();
    let job = small.next_merge()?.unwrap();
    assert!(small.next_merge()?.is_none());
    let worker = std::thread::spawn(move || job.build());
    for _ in 0..2 {
        assert_eq!(small.seal(durable, 200, false, applied)?, GROUP);
    }
    small.publish_merge(worker.join().unwrap()?, durable, 200, applied)?;
    while let Some(job) = small.next_merge()? {
        small.publish_merge(job.build()?, durable, 200, applied)?;
    }
    let full = bulk.view();
    let incremental = small.view();
    let manifest = incremental.prefix().generation().unwrap().manifest();
    assert_eq!(
        manifest.files,
        full.prefix().generation().unwrap().manifest().files
    );
    assert_eq!(manifest.runs().len(), 1);
    assert_eq!(manifest.directories().len(), 4);
    let old = pin.prefix().generation().unwrap().manifest().runs()[0];
    let retired = b.path().join(old.name());
    small.collect()?;
    assert!(retired.exists());
    for tree in [TREE_A, TREE_B] {
        let k = rows::balance(
            crate::test_fixtures::tree_id(tree).as_bytes(),
            token_id().as_bytes(),
        );
        assert_eq!(pin.live(&k)?, unsealed.live(&k)?);
        assert_eq!(full.live(&k)?, unsealed.live(&k)?);
        assert_eq!(incremental.live(&k)?, unsealed.live(&k)?);
    }
    drop(pin);
    small.collect()?;
    assert!(!retired.exists());
    let wanted = manifest.clone();
    drop((incremental, small));
    let recovered = Index::open(b.path(), durable, 64 << 20, applied)?;
    assert_eq!(
        recovered.view().prefix().generation().unwrap().manifest(),
        &wanted
    );
    assert_eq!(recovered.window().tip().anchor, anchor(GROUP * 4, &ids));
    Ok(())
}

#[test]
fn only_the_durable_branch_outside_the_rollback_window_can_be_sealed() -> Result<()> {
    for keep in [50, 200, 1000] {
        let dir = tempfile::tempdir()?;
        let mut index = Index::open(dir.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
        let ids = fill(&mut index, GROUP + keep, false)?;
        let applied = |h: u32| Ok(Some(ids[h as usize]));
        let durable = anchor(GROUP + keep, &ids);
        assert_eq!(
            index.seal(anchor(durable.height - 1, &ids), keep, true, applied)?,
            0
        );
        let mut wrong = durable;
        wrong.head[0] ^= 1;
        assert!(index.seal(wrong, keep, true, applied).is_err());
        assert!(index
            .seal(durable, keep, true, |h| if h == GROUP {
                Ok(Some([99; 32]))
            } else {
                applied(h)
            })
            .is_err());
        assert_eq!(index.seal(durable, keep, true, applied)?, GROUP);
        let pinned = index.view();
        for depth in [1, 199, 200, keep] {
            if depth > keep {
                continue;
            }
            index.rollback(anchor(durable.height - depth, &ids))?;
            assert_eq!(index.window().tip().anchor.height, durable.height - depth);
            assert_eq!(pinned.tip().anchor, durable);
            if depth != keep {
                fill(&mut index, durable.height, false)?;
                assert_eq!(index.window().tip().anchor, durable);
            }
        }
        assert!(index.rollback(anchor(GROUP - 1, &ids)).is_err());
        fill(&mut index, durable.height, true)?;
        assert_ne!(index.window().tip().anchor, durable);
        assert_eq!(pinned.tip().anchor, durable);
    }
    Ok(())
}

#[test]
fn failed_build_or_second_manifest_never_discards_unsealed_changes() -> Result<()> {
    for fault in [
        Fault::Write(".new", 0),
        Fault::Sync("MANIFEST.new", 1),
        Fault::Rename("MANIFEST.B", 0),
    ] {
        let dir = tempfile::tempdir()?;
        let mut index = Index::open(dir.path(), Anchor::default(), 32 << 20, |_| Ok(None))?;
        let ids = fill(&mut index, GROUP, false)?;
        let durable = anchor(GROUP, &ids);
        let applied = |h: u32| Ok(Some(ids[h as usize]));
        let watch = Watch::start(dir.path());
        watch.fail(fault);
        assert!(index.seal(durable, 0, false, applied).is_err());
        assert_eq!(watch.faults_left(), 0);
        assert_eq!(index.window().base(), Tip::default());
        assert_eq!(index.view().tip().anchor, durable);
        index.recover(durable, 0, applied)?;
        if index.window().base() == Tip::default() {
            assert_eq!(index.seal(durable, 0, false, applied)?, GROUP);
        }
        assert_eq!(index.window().base().anchor, durable);
        assert!(index.window().layers().is_empty());
        drop(index);
        let recovered = Index::open(dir.path(), durable, 32 << 20, applied)?;
        assert_eq!(recovered.window().tip().anchor, durable);
    }
    Ok(())
}

#[test]
fn first_manifest_write_failure_can_release_the_entire_private_seal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut index = Index::open(dir.path(), Anchor::default(), 32 << 20, |_| Ok(None))?;
    let ids = fill(&mut index, GROUP, false)?;
    let durable = anchor(GROUP, &ids);
    let applied = |h: u32| Ok(Some(ids[h as usize]));
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Write("MANIFEST.new", 0));
    assert!(index.seal(durable, 0, false, applied).is_err());
    assert_eq!(watch.faults_left(), 0);
    // No manifest may refer to these files, so recovery must not need
    // another write to a full volume.
    watch.fail(Fault::Write("MANIFEST.new", 0));
    index.recover(durable, 0, applied)?;
    assert_eq!(watch.faults_left(), 1);
    assert_eq!(index.window().base(), Tip::default());
    assert_eq!(index.view().tip().anchor, durable);
    assert!(std::fs::read_dir(dir.path())?.all(|p| p.unwrap().file_name() == "LOCK"));
    drop(watch);
    assert_eq!(index.seal(durable, 0, false, applied)?, GROUP);
    Ok(())
}

#[test]
fn retry_and_merge_after_a_small_rollback_still_check_both_chain_ids() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut index = Index::open(dir.path(), Anchor::default(), 32 << 20, |_| Ok(None))?;
    let end = 2 * GROUP + 200;
    let ids = fill(&mut index, end, false)?;
    let durable = anchor(end, &ids);
    let applied = |h: u32| Ok(Some(ids[h as usize]));
    assert_eq!(index.seal(durable, 200, false, applied)?, GROUP);
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Write("MANIFEST.new", 1));
    assert!(index.seal(durable, 200, false, applied).is_err());
    assert_eq!(watch.faults_left(), 0);
    let shorter = anchor(end - 10, &ids);
    let wrong = |h: u32| {
        if h == 2 * GROUP {
            Ok(Some([99; 32]))
        } else {
            applied(h)
        }
    };
    assert!(index.recover(shorter, 200, wrong).is_err());
    let mut other = shorter;
    other.head[0] ^= 1;
    assert!(index.recover(other, 200, applied).is_err());
    assert!(index
        .recover(anchor(2 * GROUP - 1, &ids), 200, applied)
        .is_err());
    index.recover(shorter, 200, applied)?;
    assert_eq!(index.window().base().anchor, anchor(2 * GROUP, &ids));
    index.rollback(shorter)?;
    let job = index.next_merge()?.unwrap().build()?;
    assert!(index.publish_merge(job, shorter, 200, wrong).is_err());
    index.recover(shorter, 200, applied)?;
    let job = index.next_merge()?.unwrap().build()?;
    index.publish_merge(job, shorter, 200, applied)?;
    assert_eq!(
        index
            .view()
            .prefix()
            .generation()
            .unwrap()
            .manifest()
            .runs()
            .len(),
        1
    );
    Ok(())
}
