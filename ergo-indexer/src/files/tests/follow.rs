use super::*;
use crate::test_fixtures::{box_id, candidate, input, token_id, TREE_A, TREE_B};
use ergo_primitives::digest::Digest32;
use ergo_ser::transaction::Transaction;
use ergo_storage::{
    hash,
    index::GROUP,
    power::{Fault, Watch},
};
use std::{
    collections::BTreeMap,
    io::Result,
    sync::{
        atomic::{AtomicU32, Ordering::Relaxed},
        Arc,
    },
};

mod queries;

#[derive(Clone, Default)]
struct Branch {
    anchors: Vec<(Anchor, Digest32)>,
    blocks: BTreeMap<Id, Fixture>,
    durable: u32,
    headers: u32,
    reads: Arc<AtomicU32>,
    groups: Arc<AtomicU32>,
}

impl Branch {
    fn at(&self, height: u32) -> Anchor {
        if height == 0 {
            return Anchor::default();
        }
        self.anchors[(height - 1) as usize].0
    }

    fn extend(&mut self, end: u32, tree: &str) {
        while self.tip().height < end {
            let previous = self.tip();
            let spent = self.anchors.last().map_or_else(token_id, |v| v.1);
            let tx = Transaction {
                inputs: vec![input(spent)],
                data_inputs: vec![],
                output_candidates: vec![candidate(tree, vec![])],
            };
            let output = box_id(&tx, 0);
            let block = make_block(
                Tip {
                    anchor: previous,
                    ..Tip::default()
                },
                vec![tx],
                1,
            );
            let at = Anchor {
                height: previous.height + 1,
                head: hash(&block.header),
            };
            self.blocks.insert(at.head, block);
            self.anchors.push((at, output));
        }
        self.durable = end;
    }

    fn wire(&self, at: Anchor) -> Wire {
        let b = &self.blocks[&at.head];
        Wire {
            header: b.header.clone(),
            transactions: b.transactions.clone(),
        }
    }

    fn offer(&self, feed: &Feed, height: u32) {
        let at = self.at(height);
        feed.offer(at, self.wire(at));
    }

    fn follower(&self, dir: &std::path::Path, feed: &Feed) -> Result<Follower> {
        Follower::open(
            dir,
            self,
            vec![*token_id().as_bytes()],
            200,
            64 << 20,
            feed.clone(),
        )
    }
}

impl Snapshot for Branch {
    fn tip(&self) -> Anchor {
        self.anchors.last().map_or_else(Anchor::default, |v| v.0)
    }
    fn headers(&self) -> u32 {
        self.headers
    }
    fn durable(&self) -> Anchor {
        self.at(self.durable)
    }
    fn applied(&self, height: u32) -> Result<Option<Id>> {
        Ok((height <= self.tip().height).then(|| self.at(height).head))
    }
    fn blocks(&self, anchors: &[Anchor]) -> Result<Vec<Wire>> {
        self.groups.fetch_add(1, Relaxed);
        assert!(anchors.len() <= 32);
        anchors.iter().map(|&a| self.block(a)).collect()
    }

    fn block(&self, at: Anchor) -> Result<Wire> {
        self.reads.fetch_add(1, Relaxed);
        Ok(self.wire(at))
    }
}

#[test]
fn the_handoff_waits_for_commit_and_rejects_a_superseded_branch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    let feed = Feed::new(1 << 20);
    let mut task = chain.follower(dir.path(), &feed)?;
    let publication = task.publication();
    chain.extend(6, TREE_A);
    for h in 1..=6 {
        chain.offer(&feed, h);
    }
    let queued = chain.anchors.pop().unwrap();
    chain.durable = 3;
    assert_eq!(task.step(&chain, 3)?.applied, 3);
    assert!(publication.pin(&chain, 2)?.is_none(), "no partial rebuild");
    assert!(task.step(&chain, 3)?.caught_up);
    assert!(feed.counts().queued_bytes > 0);
    let old = publication.pin(&chain, 0)?.unwrap();
    chain.anchors.push(queued);
    assert!(publication.pin(&chain, 0)?.is_none());
    assert_eq!(
        publication.pin(&chain, 1)?.unwrap().tip().anchor,
        chain.at(5)
    );
    assert!(task.step(&chain, 1)?.caught_up);
    assert_eq!(feed.counts().used, 6);
    assert_eq!(feed.counts().queued_bytes, 0);
    assert_eq!(chain.reads.load(Relaxed), 0);
    chain.offer(&feed, 5);
    chain.anchors.truncate(4);
    chain.extend(6, TREE_B);
    assert!(publication.pin(&chain, 2)?.is_none());
    chain.offer(&feed, 6);
    let report = task.step(&chain, 2)?;
    assert_eq!((report.rolled_back, report.applied), (2, 2));
    assert_eq!((chain.reads.load(Relaxed), feed.counts().used), (1, 7));
    assert_ne!(old.tip().anchor, chain.at(5));
    assert_eq!(
        publication.pin(&chain, 0)?.unwrap().tip().anchor,
        chain.tip()
    );
    Ok(())
}

#[test]
fn overflow_falls_back_and_a_tiny_budget_still_reaches_the_tip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(4, TREE_A);
    let feed = Feed::new(1100);
    for h in 1..=4 {
        chain.offer(&feed, h);
    }
    let before = feed.counts();
    assert!(before.queued_bytes <= 1100);
    assert!(before.queued_bytes > 0);
    let mut task = chain.follower(dir.path(), &feed)?;
    assert!(task.step(&chain, 4)?.caught_up);
    assert!(feed.counts().used < 4);
    assert_eq!(feed.counts().used + feed.counts().from_store, 4);
    let tiny = tempfile::tempdir()?;
    let mut tiny_task = Follower::open(
        tiny.path(),
        &chain,
        vec![*token_id().as_bytes()],
        200,
        1,
        Feed::new(0),
    )?;
    assert!(tiny_task.step(&chain, 4)?.caught_up);
    assert_eq!(tiny_task.tip(), chain.tip());
    assert_eq!(tiny_task.memory(), 0);
    assert!(tiny_task.publication().pin(&chain, 2)?.is_some());
    Ok(())
}

#[test]
fn followers_resume_at_durable_groups_and_merge_behind_an_old_reader() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(GROUP + 200, TREE_A);
    chain.durable -= 1;
    let feed = Feed::new(0);
    let mut task = chain.follower(dir.path(), &feed)?;
    let report = task.step(&chain, u32::MAX)?;
    assert_eq!((report.applied, report.sealed), (GROUP + 200, 0));
    chain.durable += 1;
    assert_eq!(task.step(&chain, 0)?.sealed, GROUP);
    let old = task.publication().pin(&chain, 0)?.unwrap();
    chain.extend(GROUP * 2 + 200, TREE_A);
    assert_eq!(task.step(&chain, GROUP)?.sealed, GROUP);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !task.step(&chain, 0)?.merged {
        assert!(std::time::Instant::now() < until);
        std::thread::yield_now();
    }
    assert_eq!(old.tip().anchor, chain.at(GROUP + 200));
    assert!(old.lookup().transaction(3)?.is_some());
    let count = task
        .publication()
        .pin(&chain, 0)?
        .unwrap()
        .prefix()
        .generation()
        .unwrap()
        .manifest()
        .runs()
        .len();
    assert_eq!(count, 1);
    drop((old, task));
    let mut task = chain.follower(dir.path(), &feed)?;
    assert_eq!(task.tip(), chain.at(GROUP * 2));
    assert_eq!(task.step(&chain, 200)?.applied, 200);
    assert_eq!(task.tip(), chain.tip());
    chain.anchors.truncate((GROUP * 2) as usize);
    chain.extend(GROUP * 2 + 200, TREE_B);
    assert_eq!(task.step(&chain, 200)?.rolled_back, 200);
    assert_eq!(task.tip(), chain.tip());
    Ok(())
}

#[test]
fn failing_a_seal_hides_the_view_and_retries_without_advancing_the_node() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(GROUP + 200, TREE_A);
    let mut task = chain.follower(dir.path(), &Feed::new(0))?;
    let watch = Watch::start(dir.path());
    watch.fail(Fault::Sync("MANIFEST.new", 1));
    assert!(task.step(&chain, u32::MAX).is_err());
    assert_eq!(watch.faults_left(), 0);
    assert!(task.publication().pin(&chain, 2)?.is_none());
    let durable = chain.durable();
    chain.extend(GROUP + 202, TREE_A);
    chain.durable -= 2;
    assert!(task.step(&chain, u32::MAX)?.caught_up);
    assert_eq!(task.sealed(), chain.at(GROUP));
    assert_eq!(task.tip(), chain.tip());
    assert_eq!(chain.durable(), durable);
    Ok(())
}

#[test]
fn observers_skip_replayed_history_and_reverse_only_announced_changes() -> Result<()> {
    use crate::{BlockChanges, BoxChangeKind::*, IndexerObserver};
    use std::sync::{Arc, Mutex};
    #[derive(Default)]
    struct Observer(Mutex<Vec<BlockChanges>>);
    impl IndexerObserver for Observer {
        fn observes(&self, h: u32, tip: u32, rollback: Option<&Digest32>) -> bool {
            rollback.is_some() || tip.saturating_sub(h) < 2
        }
        fn on_committed(&self, changes: BlockChanges) {
            self.0.lock().unwrap().push(changes)
        }
    }
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let observer = Arc::new(Observer::default());
    let mut task = Follower::open(
        dir.path(),
        &chain,
        vec![*token_id().as_bytes()],
        200,
        0,
        Feed::new(0),
    )?
    .with_observer(observer.clone(), 3);
    task.step(&chain, 3)?;
    assert!(observer.0.lock().unwrap().is_empty());
    chain.extend(5, TREE_A);
    chain.headers = 50;
    task.step(&chain, 2)?;
    assert!(observer.0.lock().unwrap().is_empty());
    chain.headers = 6;
    chain.extend(6, TREE_A);
    let replaced = chain.tip().head;
    task.step(&chain, 1)?;
    chain.anchors.truncate(4);
    chain.extend(6, TREE_B);
    task.step(&chain, 2)?;
    let changes = observer.0.lock().unwrap();
    assert_eq!(
        changes.iter().map(|c| c.height).collect::<Vec<_>>(),
        [6, 6, 5, 6]
    );
    assert_eq!(changes[0].header_id.as_bytes(), &replaced);
    assert_eq!(changes[1].header_id.as_bytes(), &replaced);
    assert_eq!(changes[3].header_id.as_bytes(), &chain.tip().head);
    let orig = &changes[0].boxes;
    let undo = &changes[1].boxes;
    assert_eq!(
        orig.iter().map(|c| c.kind).collect::<Vec<_>>(),
        [Spent, Created]
    );
    assert_eq!(
        undo.iter().map(|c| c.kind).collect::<Vec<_>>(),
        [Reverted, Unspent]
    );
    assert!(orig[0].record.is_spent());
    assert!(!undo[1].record.is_spent());
    assert_eq!(orig[1].record, undo[0].record);
    assert_eq!(orig[0].box_id, undo[1].box_id);
    Ok(())
}

#[test]
fn grouped_box_records_check_spending_identity_and_support_full_transaction_fallback() -> Result<()>
{
    for fallback in [false, true] {
        let mut chain = Branch::default();
        for (i, mut b) in blocks().into_iter().enumerate() {
            if i == 0 && fallback {
                b.transactions[33] |= 128;
                b.transactions.insert(34, 0);
            }
            let at = Anchor {
                height: (i + 1) as u32,
                head: hash(&b.header),
            };
            chain.blocks.insert(at.head, b);
            chain.anchors.push((at, token_id()));
        }
        chain.durable = 5;
        let dir = tempfile::tempdir()?;
        let mut task = Follower::open(
            dir.path(),
            &chain,
            GENESIS.to_vec(),
            200,
            64 << 20,
            Feed::new(0),
        )?;
        task.step(&chain, 5)?;
        let view = task.publication().pin(&chain, 0)?.unwrap();
        let ordered: Vec<_> = (0..view.tip().next_tx).rev().collect();
        let txs = view.transactions(&chain, &ordered)?;
        for (&n, tx) in ordered.iter().zip(&txs) {
            let loc = view.lookup().transaction(n)?.unwrap();
            let block = &chain.blocks[&loc.body.head];
            let bytes = &block.transactions[loc.bytes.start as usize..loc.bytes.end as usize];
            let decoded =
                inspect_transaction(bytes, loc.body.version, &loc.body.head, &loc.transaction)?;
            let mut writer = ergo_primitives::writer::VlqWriter::new();
            assert_eq!(
                tx.id.as_bytes(),
                ergo_ser::transaction::transaction_id(&decoded)
                    .unwrap()
                    .as_bytes()
            );
            assert_eq!(
                tx.size,
                crate::apply::serialized_tx_size(&mut writer, &decoded).unwrap()
            );
            assert_eq!(tx.global_index, n as i64);
            assert_eq!(
                tx.data_inputs,
                decoded
                    .data_inputs
                    .iter()
                    .map(|di| di.box_id)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                view.transaction_by_id(&chain, tx.id.as_bytes())?.as_ref(),
                Some(tx)
            );
        }
        assert_eq!(view.transaction_by_id(&chain, &[0; 32])?, None);
        let numbers: Vec<_> = (0..view.tip().next_box).rev().collect();
        chain.reads.store(0, Relaxed);
        let records = view.boxes(&chain, &numbers)?;
        assert_eq!(chain.reads.load(Relaxed), 5);
        assert!(records.iter().any(|b| b.is_spent()));
        assert!(records.iter().any(|b| !b.is_spent()));
        for (n, row) in numbers.into_iter().zip(records) {
            let id = row.box_data.box_id().unwrap();
            assert_eq!(row.global_index, n as i64);
            assert_eq!(view.box_by_id(&chain, id.as_bytes())?, Some(row));
            let mut alias = *id.as_bytes();
            alias[15] ^= 1;
            assert_eq!(view.box_by_id(&chain, &alias)?, None);
        }
    }
    Ok(())
}

#[test]
fn the_directory_cannot_bind_a_proof_from_a_different_box() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let mut task = chain.follower(dir.path(), &Feed::new(0))?;
    task.step(&chain, 3)?;
    let view = task.publication().pin(&chain, 0)?.unwrap();
    let input = view.lookup().spending_input(0)?.unwrap();
    let at = input.direct.unwrap().start as usize;
    chain.blocks.get_mut(&input.body.head).unwrap().transactions[at] ^= 1;
    assert!(view.boxes(&chain, &[0]).is_err());
    Ok(())
}

#[test]
fn offline_revalidation_replays_only_the_requested_tail_without_writing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(GROUP + 205, TREE_A);
    let genesis = [*token_id().as_bytes()];
    let mut task = chain.follower(dir.path(), &Feed::new(0))?;
    assert_eq!(task.step(&chain, u32::MAX)?.sealed, GROUP);
    let open = |through, memory, stop| {
        View::offline(dir.path(), &chain, through, &genesis, memory, || stop)
    };
    assert!(open(GROUP + 1, 64 << 20, false).is_err());
    drop(task);
    let copy = dir.path().join("MANIFEST.B");
    std::fs::write(&copy, b"torn")?;
    let tmp = dir.path().join("MANIFEST.new");
    std::fs::write(&tmp, b"unfinished")?;
    assert_eq!(open(GROUP + 1, 0, false)?.tip().anchor, chain.at(GROUP + 1));
    assert!(open(GROUP + 1, 64 << 20, true).is_err());
    assert!(open(GROUP + 206, 64 << 20, false).is_err());
    chain.reads.store(0, Relaxed);
    let view = open(GROUP + 8, 64 << 20, false)?;
    assert_eq!(view.tip().anchor, chain.at(GROUP + 8));
    assert_eq!(chain.reads.load(Relaxed), 8);
    let id = chain.anchors[GROUP as usize - 1].1;
    let record = view.box_by_id(&chain, id.as_bytes())?.unwrap();
    assert_eq!(record.inclusion_height, GROUP as i32);
    assert_eq!(record.spending_height, Some(GROUP as i32 + 1));
    assert!(chain.follower(dir.path(), &Feed::new(0)).is_err());
    drop(view);
    assert_eq!(std::fs::read(&copy)?, b"torn");
    assert_eq!(std::fs::read(&tmp)?, b"unfinished");
    assert_eq!(
        chain.follower(dir.path(), &Feed::new(0))?.tip(),
        chain.at(GROUP)
    );
    assert_ne!(std::fs::read(&copy)?, b"torn");
    Ok(())
}

#[test]
fn transaction_page_shares_data_input_reads_and_omits_genesis_input_numbers() -> Result<()> {
    let tx = Transaction {
        inputs: vec![input(token_id())],
        data_inputs: vec![
            ergo_ser::input::DataInput {
                box_id: Digest32::from_bytes([46; 32]),
            },
            ergo_ser::input::DataInput {
                box_id: Digest32::from_bytes([9; 32]),
            },
        ],
        output_candidates: vec![candidate(TREE_A, vec![])],
    };
    let fixture = make_block(Tip::default(), vec![tx], 1);
    let mut chain = Branch::default();
    let head = hash(&fixture.header);
    chain.anchors.push((Anchor { height: 1, head }, token_id()));
    chain.blocks.insert(head, fixture);
    chain.durable = 1;
    let dir = tempfile::tempdir()?;
    let mut task = chain.follower(dir.path(), &Feed::new(0))?;
    task.step(&chain, 1)?;
    let view = task.publication().pin(&chain, 0)?.unwrap();
    chain.reads.store(0, Relaxed);
    let rows = view.transactions(&chain, &[0, 0])?;
    assert_eq!(chain.reads.load(Relaxed), 1);
    assert_eq!(rows[0], rows[1]);
    assert!(rows[0].input_nums.is_empty());
    assert_eq!(rows[0].output_nums, [0]);
    assert_eq!(
        rows[0].data_inputs,
        [
            Digest32::from_bytes([46; 32]),
            Digest32::from_bytes([9; 32])
        ]
    );
    Ok(())
}

#[test]
fn a_mixed_handoff_groups_only_the_holes_up_to_the_step_limit() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(100, TREE_A);
    let feed = Feed::new(1 << 20);
    for h in [1, 35, 36, 50, 100] {
        chain.offer(&feed, h);
    }
    let mut f = chain.follower(root.path(), &feed)?;
    assert_eq!(f.step(&chain, 42)?.applied, 42);
    assert_eq!(feed.counts().used, 3);
    assert_eq!(chain.reads.load(Relaxed), 39);
    assert_eq!(chain.groups.load(Relaxed), 3);
    assert!(f.step(&chain, 100)?.caught_up);
    assert_eq!(feed.counts().used, 5);
    assert_eq!(feed.counts().from_store, 95);
    assert_eq!(chain.reads.load(Relaxed), 95);
    assert_eq!(chain.groups.load(Relaxed), 6);
    assert_eq!(f.tip(), chain.tip());
    Ok(())
}

#[test]
fn a_low_volume_pauses_writes_but_a_deferred_merge_keeps_serving() -> Result<()> {
    use std::io::ErrorKind;
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(GROUP + 200, TREE_A);
    let available = Arc::new(AtomicU32::new(0));
    let status = available.clone();
    let mut task = chain
        .follower(dir.path(), &Feed::new(0))?
        .with_space_check(move |extra| match status.load(Relaxed) {
            0 => Err(ErrorKind::StorageFull.into()),
            1 if extra > 0 => Err(ErrorKind::StorageFull.into()),
            _ => Ok(()),
        });
    assert_eq!(
        task.step(&chain, GROUP + 200).unwrap_err().kind(),
        ErrorKind::StorageFull
    );
    assert_eq!(task.tip().height, 0);
    assert!(task.publication().pin(&chain, 0)?.is_none());
    available.store(1, Relaxed);
    assert_eq!(task.step(&chain, GROUP + 200)?.sealed, GROUP);
    chain.extend(2 * GROUP + 200, TREE_A);
    assert_eq!(task.step(&chain, GROUP)?.sealed, GROUP);
    for _ in 0..4 {
        assert!(!task.step(&chain, 0)?.merged);
        assert_eq!(
            task.publication().pin(&chain, 0)?.unwrap().tip().anchor,
            chain.tip()
        );
    }
    available.store(2, Relaxed);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !task.step(&chain, 0)?.merged {
        assert!(std::time::Instant::now() < until);
        std::thread::yield_now();
    }
    assert_eq!(
        task.publication().pin(&chain, 0)?.unwrap().tip().anchor,
        chain.tip()
    );
    Ok(())
}

#[derive(Default)]
struct Notifications(std::sync::Mutex<Vec<(u32, Digest32)>>);

impl crate::IndexerObserver for Notifications {
    fn on_committed(&self, changes: crate::BlockChanges) {
        self.0
            .lock()
            .unwrap()
            .push((changes.height, changes.header_id))
    }
}

fn observed(path: &std::path::Path, chain: &Branch, obs: &Arc<Notifications>) -> Result<Follower> {
    Ok(Follower::open(
        path,
        chain,
        vec![*token_id().as_bytes()],
        200,
        0,
        Feed::new(0),
    )?
    .with_observer(obs.clone(), 0))
}

fn notification(at: Anchor) -> (u32, Digest32) {
    (at.height, Digest32::from_bytes(at.head))
}

#[test]
fn spill_retry_after_a_failed_snapshot_does_not_need_a_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    assert_eq!(task.step(&chain, 1)?.applied, 1);
    for _ in 0..2 {
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
        let first = task.step(&chain, 1).unwrap_err();
        assert!(first
            .to_string()
            .contains("injected spill snapshot failure"));
        assert_eq!(task.tip(), chain.at(1));
        assert!(!task.publication().available());
    }
    assert!(task.step(&chain, 2)?.caught_up);
    assert_eq!(task.tip(), chain.at(3));
    assert_eq!(
        *obs.0.lock().unwrap(),
        (1..=3)
            .map(|h| notification(chain.at(h)))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn only_a_committed_rollback_publishes_retractions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let old = chain.clone();
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    assert!(task.step(&chain, 3)?.caught_up);
    obs.0.lock().unwrap().clear();
    chain.anchors.truncate(1);
    chain.durable = 1;
    crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
    let first = task.step(&chain, 3).unwrap_err();
    assert!(first
        .to_string()
        .contains("injected spill snapshot failure"));
    assert_eq!(task.tip(), old.at(3));
    assert!(obs.0.lock().unwrap().is_empty());
    assert!(task.step(&chain, 3)?.caught_up);
    assert_eq!(
        *obs.0.lock().unwrap(),
        vec![notification(old.at(3)), notification(old.at(2))]
    );
    Ok(())
}

#[test]
fn retraction_payload_retry_preserves_order_and_never_repeats_a_callback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(4, TREE_A);
    let old = chain.clone();
    let obs = Arc::new(Notifications::default());
    let mut task = observed(dir.path(), &chain, &obs)?;
    assert!(task.step(&chain, 4)?.caught_up);
    obs.0.lock().unwrap().clear();
    chain.anchors.truncate(1);
    chain.extend(3, TREE_B);
    // Block 4 can be reversed, then reading the input of block 3 fails.
    let damaged = &mut chain.blocks.get_mut(&old.at(2).head).unwrap().transactions;
    let saved = std::mem::take(damaged);
    assert!(task.step(&chain, 4).is_err());
    assert_eq!(task.tip(), old.at(1));
    assert_eq!(*obs.0.lock().unwrap(), vec![notification(old.at(4))]);
    assert!(task.step(&chain, 4).is_err());
    chain.blocks.get_mut(&old.at(2).head).unwrap().transactions = saved;
    assert!(task.step(&chain, 4)?.caught_up);
    let expected = [old.at(4), old.at(3), old.at(2), chain.at(2), chain.at(3)].map(notification);
    assert_eq!(*obs.0.lock().unwrap(), expected);
    Ok(())
}

#[test]
fn retry_failed_compensation_before_following_either_branch() -> Result<()> {
    for fork in [false, true] {
        let dir = tempfile::tempdir()?;
        let mut chain = Branch::default();
        chain.extend(3, TREE_A);
        let obs = Arc::new(Notifications::default());
        let mut task = observed(dir.path(), &chain, &obs)?;
        task.step(&chain, 1)?;
        // Only reconstruction of the spent box needs the old transaction.
        let old = chain.at(1).head;
        let saved = std::mem::take(&mut chain.blocks.get_mut(&old).unwrap().transactions);
        // Accept the next append, fail opening the compensating trim's snapshot.
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(1));
        let first = task.step(&chain, 1).unwrap_err();
        assert!(
            first
                .to_string()
                .contains("injected spill snapshot failure"),
            "{first}"
        );
        assert_eq!(task.tip(), chain.at(2));
        chain.blocks.get_mut(&old).unwrap().transactions = saved;
        if fork {
            chain.anchors.truncate(1);
            chain.extend(3, TREE_B);
        }
        crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
        assert!(task.step(&chain, 3).is_err());
        assert_eq!(*obs.0.lock().unwrap(), vec![notification(chain.at(1))]);
        assert!(task.step(&chain, 3)?.caught_up);
        assert_eq!(task.tip(), chain.tip());
        assert_eq!(
            *obs.0.lock().unwrap(),
            (1..=3)
                .map(|h| notification(chain.at(h)))
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}
