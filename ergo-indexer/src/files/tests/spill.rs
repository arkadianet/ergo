use super::{
    seal::{anchor, fill},
    *,
};
use crate::test_fixtures::{candidate, token_id, TREE_A, TREE_B};
use ergo_indexer_types::{BoxOwner, Page, SortDir};
use ergo_primitives::writer::VlqWriter;
use ergo_ser::token::Token;
use ergo_storage::index::{Anchor, GROUP};
use std::io::Result;

/// Each synthetic transaction pays a single output. The directory
/// stores its transaction ID, so derive the actual box ID before reading
/// the live table. Only the final output remains unspent.
fn live_id(view: &View) -> Result<Id> {
    let last = view.tip().next_box - 1;
    let tx = view.lookup().output(last)?.unwrap().id;
    for script in [TREE_A, TREE_B] {
        let c = candidate(
            script,
            vec![Token {
                token_id: token_id(),
                amount: 7,
            }],
        );
        let (id, _) = output_record(&mut VlqWriter::new(), tx, 0, c)?;
        if let Some(entry) = view.live_box(&id)? {
            assert_eq!(entry.number, last);
            return Ok(id);
        }
    }
    Err(invalid("missing unspent output"))
}

fn same_answers(a: &View, b: &View) -> Result<()> {
    assert_eq!(a.tip(), b.tip());
    let id = live_id(a)?;
    assert_eq!(a.live_box(&id)?, b.live_box(&id)?);
    let owner = BoxOwner::Token(token_id());
    let list = List::Boxes(owner);
    assert_eq!(a.count(list)?, b.count(list)?);
    for dir in [SortDir::Asc, SortDir::Desc] {
        for offset in [0, 2, GROUP - 2] {
            let selection = Selection {
                page: Page { offset, limit: 6 },
                dir,
                after: None,
            };
            assert_eq!(a.numbers(list, selection)?, b.numbers(list, selection)?);
            assert_eq!(a.unspent(owner, selection)?, b.unspent(owner, selection)?);
        }
    }
    let last = a.tip().next_box - 1;
    for n in [0, 1, last / 2, last - 1, last] {
        let x = a.lookup().output(n)?.unwrap();
        assert_eq!(Some(&x), b.lookup().output(n)?.as_ref());
        assert_eq!(a.lookup().transaction(n)?, b.lookup().transaction(n)?);
        assert_eq!(a.lookup().spending_input(n)?, b.lookup().spending_input(n)?);
    }
    Ok(())
}

#[test]
fn even_zero_budget_reaches_the_tip_and_seals_the_same_bytes() -> Result<()> {
    let a = tempfile::tempdir()?;
    let mut ram = Index::open(a.path(), Anchor::default(), usize::MAX, |_| Ok(None))?;
    let end = GROUP + 200;
    let ids = fill(&mut ram, end, false)?;
    let durable = anchor(end, &ids);
    let applied = |h: u32| Ok(Some(ids[h as usize]));
    let before = ram.view();
    assert_eq!(ram.seal(durable, 200, true, applied)?, GROUP);
    let expected = ram.view();
    for limit in [0, 123_456] {
        let b = tempfile::tempdir()?;
        let mut disk = Index::open(b.path(), Anchor::default(), limit, |_| Ok(None))?;
        assert_eq!(fill(&mut disk, end, false)?, ids);
        assert!(disk.window().memory() <= limit);
        let pin = disk.view();
        same_answers(&pin, &before)?;
        assert_eq!(disk.seal(durable, 200, true, applied)?, GROUP);
        same_answers(&disk.view(), &expected)?;
        assert_eq!(
            disk.view().prefix().generation().unwrap().manifest().files,
            expected.prefix().generation().unwrap().manifest().files
        );
        drop(disk);
        same_answers(&pin, &before)?;
        let mut reopened = Index::open(b.path(), durable, limit, applied)?;
        assert_eq!(reopened.view().tip().anchor, anchor(GROUP, &ids));
        fill(&mut reopened, end, false)?;
        same_answers(&reopened.view(), &expected)?;
    }
    Ok(())
}

#[test]
fn ordered_layers_match_a_flat_sort_even_with_empty_heights() -> Result<()> {
    let mut window = Window::new(Tip::default(), usize::MAX);
    for block in blocks() {
        window.apply(&Empty, &GENESIS, block.source())?;
    }
    // A middle stream can run out while others still have identical
    // keys. The remaining ordinals must continue to index the old tips.
    let mut layers = window
        .layers()
        .iter()
        .map(|b| b.as_ref())
        .collect::<Vec<_>>();
    let empty = Layer {
        previous: layers[1].previous,
        tip: layers[1].tip,
        block: layers[1].block.clone(),
        history: Default::default(),
        live: Default::default(),
    };
    layers[1] = &empty;
    for n in 0..=layers.len() {
        let mut expected = Vec::new();
        for (i, layer) in layers[..n].iter().enumerate() {
            for (key, value) in &layer.history {
                expected.push((key.as_slice(), i, Some(value.as_slice())));
            }
            for (key, value) in &layer.live {
                expected.push((key.as_slice(), i, value.as_deref()));
            }
        }
        expected.sort_by_key(|&(key, i, _)| (key, i));
        assert!(merge::ordered(layers[..n].iter().copied()).eq(expected));
    }
    Ok(())
}

#[test]
fn mixed_run_matches_mainnet_vector_and_propagates_errors() -> Result<()> {
    use crate::files::{merge, spill::Spill};
    use ergo_storage::index::run::RunWriter;

    let dir = tempfile::tempdir()?;
    let mut window = Window::new(Tip::default(), usize::MAX);
    for block in &blocks()[..2] {
        window.apply(&Empty, &GENESIS, block.source())?;
    }
    let first = window.layers()[0].as_ref();
    let second = window.layers()[1].as_ref();
    let span = first.span().join(second.span())?;
    let expected = include_bytes!("../../../../test-vectors/storage-v1/run.idx").as_slice();
    let path = dir.path().join("resident");
    let mut run = RunWriter::create(&path, span)?;
    merge::layers(&mut run, [first, second].into_iter(), true)?;
    run.finish()?;
    assert_eq!(std::fs::read(path)?, expected);

    let disk = Spill::append(None, Some(dir.path()), Tip::default(), [first].into_iter())?;
    let tail = || merge::ordered([second].into_iter());
    let path = dir.path().join("mixed");
    let mut run = RunWriter::create(&path, span)?;
    merge::spilled(&mut run, disk.changes(1)?, tail(), true)?;
    run.finish()?;
    assert_eq!(std::fs::read(path)?, expected);

    let mut run = RunWriter::create(&dir.path().join("duplicate"), span)?;
    let duplicate = merge::ordered([first].into_iter());
    let err = merge::spilled(&mut run, disk.changes(1)?, duplicate, true).unwrap_err();
    assert!(err
        .to_string()
        .contains("overwritten or deleted history key"));

    let mut run = RunWriter::create(&dir.path().join("failed"), span)?;
    let failed = disk
        .changes(1)?
        .chain([Err(std::io::Error::other("spill read"))]);
    let err = merge::spilled(&mut run, failed, tail(), true).unwrap_err();
    assert_eq!(err.to_string(), "spill read");
    Ok(())
}

#[test]
fn spill_only_complete_groups_if_the_rollback_tail_still_fits() -> Result<()> {
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let mut ram = Index::open(a.path(), Anchor::default(), usize::MAX, |_| Ok(None))?;
    let end = GROUP + 200;
    let ids = fill(&mut ram, end, false)?;
    let before = GROUP + 40;
    let limit = ram
        .window()
        .layers()
        .iter()
        .take(before as usize)
        .map(|l| l.memory())
        .sum();
    let mut disk = Index::open(b.path(), Anchor::default(), limit, |_| Ok(None))?;
    assert_eq!(fill(&mut disk, before, false)?, ids[..=before as usize]);
    let pin = disk.view();
    let id = live_id(&pin)?;
    crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
    assert!(fill(&mut disk, before + 1, false).is_err());
    assert!(disk.window().spill.is_none());
    assert_eq!(disk.window().memory(), limit);
    same_answers(&disk.view(), &pin)?;

    assert_eq!(fill(&mut disk, end, false)?, ids[before as usize..]);
    assert_eq!(disk.window().resident_base().anchor, anchor(GROUP, &ids));
    assert_eq!(disk.window().layers().len(), 200);
    assert!(disk.window().memory() <= limit);
    assert!(pin.live_box(&id)?.is_some());
    assert!(disk.view().live_box(&id)?.is_none());
    same_answers(&disk.view(), &ram.view())?;
    let bytes = disk.window().memory();
    for index in [&mut ram, &mut disk] {
        assert_eq!(
            index.seal(anchor(end, &ids), 200, false, |h| Ok(Some(ids[h as usize])))?,
            GROUP
        );
        assert_eq!(index.window().memory(), bytes);
        assert!(index.window().spill.is_none());
        index.rollback(anchor(GROUP + 10, &ids))?;
        fill(index, end, true)?;
    }
    same_answers(&disk.view(), &ram.view())
}

#[test]
fn mixed_seal_preserves_the_split_on_failure_and_the_tail_on_success() -> Result<()> {
    // Cover a two-directory seal and the same data sealed one group at
    // a time. The latter must retain deletions that mask earlier rows.
    retry_mixed_seal(true)?;
    retry_mixed_seal(false)
}

fn retry_mixed_seal(batch: bool) -> Result<()> {
    use ergo_storage::power::{Fault, Watch};

    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let mut ram = Index::open(a.path(), Anchor::default(), usize::MAX, |_| Ok(None))?;
    let end = 2 * GROUP + 200;
    let ids = fill(&mut ram, end, false)?;
    let durable = anchor(end, &ids);
    let applied = |h: u32| Ok(Some(ids[h as usize]));

    // Start a fresh batch at the first complete directory. The next
    // spill must end inside the second directory, leaving both the end
    // of that directory and the rollback window in memory.
    let split = GROUP + 3 * GROUP / 4;
    let limit = ram
        .window()
        .layers()
        .iter()
        .skip(GROUP as usize)
        .take((split - GROUP) as usize - 1)
        .map(|l| l.memory())
        .sum();
    let mut mixed = Index::open(b.path(), Anchor::default(), limit, |_| Ok(None))?;
    assert_eq!(fill(&mut mixed, end, false)?, ids);
    if !batch {
        for index in [&mut ram, &mut mixed] {
            assert_eq!(index.seal(durable, 200, false, applied)?, GROUP);
        }
    }
    let pin = mixed.view();
    let old = ram.view();
    let spill = pin.spill.as_ref().unwrap();
    assert_eq!(spill.tip().anchor.height, split);
    let charge = mixed.window().memory();
    let watch = Watch::start(b.path());
    watch.fail(Fault::Write("MANIFEST.new", 0));
    assert!(mixed.seal(durable, 200, batch, applied).is_err());
    assert_eq!(watch.faults_left(), 0);
    assert_eq!(mixed.window().memory(), charge);
    assert!(std::sync::Arc::ptr_eq(
        mixed.window().spill.as_ref().unwrap(),
        spill
    ));
    mixed.recover(durable, 200, applied)?;
    same_answers(&mixed.view(), &old)?;

    for index in [&mut ram, &mut mixed] {
        let expected = if batch { 2 * GROUP } else { GROUP };
        assert_eq!(index.seal(durable, 200, batch, applied)?, expected);
        assert_eq!(index.window().layers().len(), 200);
        assert!(index.window().spill.is_none());
    }
    assert_eq!(mixed.window().memory(), ram.window().memory());
    same_answers(&mixed.view(), &ram.view())?;
    assert_eq!(
        mixed.view().prefix().generation().unwrap().manifest().files,
        ram.view().prefix().generation().unwrap().manifest().files
    );
    for index in [&mut ram, &mut mixed] {
        index.rollback(anchor(2 * GROUP, &ids))?;
        fill(index, end, true)?;
    }
    assert_ne!(mixed.view().tip(), pin.tip());
    same_answers(&mixed.view(), &ram.view())?;
    drop(mixed);
    same_answers(&pin, &old)?;
    // A pinned generation keeps the store lock even after its writer exits.
    drop(pin);
    let mut reopened = Index::open(b.path(), durable, limit, applied)?;
    assert_eq!(reopened.view().tip().anchor, anchor(2 * GROUP, &ids));
    fill(&mut reopened, end, true)?;
    same_answers(&reopened.view(), &ram.view())
}

#[test]
fn rollback_of_a_spilled_branch_preserves_old_views_and_removes_stale_rows() -> Result<()> {
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let mut disk = Index::open(a.path(), Anchor::default(), 0, |_| Ok(None))?;
    let mut ram = Index::open(b.path(), Anchor::default(), usize::MAX, |_| Ok(None))?;
    let ids = fill(&mut disk, 12, false)?;
    assert_eq!(fill(&mut ram, 12, false)?, ids);
    let pin = disk.view();
    let old = ram.view();
    let old_id = live_id(&old)?;
    for idx in [&mut disk, &mut ram] {
        idx.rollback(anchor(3, &ids))?;
        fill(idx, 12, true)?;
    }
    assert_ne!(old.tip(), disk.view().tip());
    assert!(disk.view().live_box(&old_id)?.is_none());
    same_answers(&pin, &old)?;
    same_answers(&disk.view(), &ram.view())?;
    disk.rollback(Anchor::default())?;
    assert_eq!(disk.view().tip(), Tip::default());
    assert_eq!(fill(&mut disk, 12, false)?, ids);
    same_answers(&disk.view(), &old)
}

#[test]
fn failed_spill_preserves_the_resident_window_for_retry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("temporarily-missing");
    let steps = blocks();
    let limit = project(&Empty, Tip::default(), &GENESIS, steps[0].source())?.memory();
    let mut window = Window::new(Tip::default(), limit).in_dir(&missing);
    window.apply(&Empty, &GENESIS, steps[0].source())?;
    let tip = window.tip();
    assert_eq!(tip.anchor.height, 1);
    assert!(window.apply(&Empty, &GENESIS, steps[1].source()).is_err());
    assert_eq!(window.tip(), tip);
    assert_eq!(window.memory(), limit);
    std::fs::create_dir(&missing)?;
    window.apply(&Empty, &GENESIS, steps[1].source())?;
    assert_eq!(window.tip().anchor.height, 2);
    assert_eq!(window.memory(), 0);
    drop(window);
    assert!(std::fs::read_dir(&missing)?.next().is_none());
    Ok(())
}

#[test]
fn failed_spill_snapshot_can_switch_forks_and_retain_its_pinned_history() -> Result<()> {
    for trim in [false, true] {
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let mut disk = Index::open(a.path(), Anchor::default(), 0, |_| Ok(None))?;
        let mut ram = Index::open(b.path(), Anchor::default(), usize::MAX, |_| Ok(None))?;
        let ids = fill(&mut disk, 5, false)?;
        fill(&mut ram, 5, false)?;
        let pin = disk.view();
        let original = ram.view();
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
        if trim {
            assert!(disk.rollback(anchor(2, &ids)).is_err());
        } else {
            assert!(fill(&mut disk, 6, false).is_err());
        }
        same_answers(&disk.view(), &original)?;
        fill(&mut disk, 9, true)?;
        fill(&mut ram, 9, true)?;
        same_answers(&disk.view(), &ram.view())?;
        let spill = disk.view();
        let rows = spill
            .spill
            .as_ref()
            .unwrap()
            .changes(9)?
            .collect::<Result<Vec<_>>>()?;
        let expected =
            crate::files::merge::ordered(ram.window().layers().iter().map(std::sync::Arc::as_ref))
                .map(|(key, _, value)| (key.to_vec(), value.map(<[u8]>::to_vec)))
                .collect::<Vec<_>>();
        assert_eq!(
            rows.into_iter()
                .map(|r| (r.key, r.value))
                .collect::<Vec<_>>(),
            expected
        );
        same_answers(&pin, &original)?;
    }
    Ok(())
}
