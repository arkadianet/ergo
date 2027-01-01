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
