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
mod retry;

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
fn a_smaller_window_waits_for_both_tips_and_replaces_an_idle_view() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(4, TREE_A);
    let feed = Feed::new(0);
    let mut task = chain.follower(dir.path(), &feed)?;
    feed.lower_memory_limit(0);
    feed.lower_memory_limit(64 << 20);
    assert!(!task.step(&chain, 2)?.caught_up);
    assert!(task.memory() > 0);
    chain.headers = 5;
    assert!(task.step(&chain, 2)?.caught_up);
    let publication = task.publication();
    let before = publication.pin(&chain, 0)?.unwrap();
    assert_eq!(before.layers().len(), 4);

    chain.headers = 4;
    assert!(task.step(&chain, 0)?.caught_up);
    assert_eq!(task.memory(), 0);
    let after = publication.pin(&chain, 0)?.unwrap();
    assert!(after.layers().is_empty());
    let old = before.lookup().transaction(2)?.unwrap();
    assert_eq!(after.lookup().transaction(2)?.unwrap(), old);
    chain.anchors.truncate(2);
    chain.extend(4, TREE_B);
    assert_eq!(task.step(&chain, 2)?.rolled_back, 2);
    let fork = publication.pin(&chain, 0)?.unwrap();
    assert_ne!(fork.lookup().transaction(2)?.unwrap(), old);
    assert_eq!(after.lookup().transaction(2)?.unwrap(), old);
    assert_eq!(before.lookup().transaction(2)?.unwrap(), old);
    Ok(())
}

#[test]
fn a_deferred_or_failed_trim_keeps_the_window_for_retry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(4, TREE_A);
    let feed = Feed::new(0);
    let available = Arc::new(AtomicU32::new(0));
    let space = available.clone();
    let mut task = chain
        .follower(dir.path(), &feed)?
        .with_space_check(move |extra| {
            if extra > 0 && space.load(Relaxed) == 0 {
                return Err(std::io::ErrorKind::StorageFull.into());
            }
            Ok(())
        });
    task.step(&chain, 4)?;
    let bytes = task.memory();
    let before = task.publication().pin(&chain, 0)?.unwrap();
    let limit = before.layers().last().unwrap().memory();
    feed.lower_memory_limit(limit);
    task.step(&chain, 0)?;
    assert_eq!(task.memory(), bytes);
    assert!(Arc::ptr_eq(
        &before,
        &task.publication().pin(&chain, 0)?.unwrap()
    ));
    available.store(1, Relaxed);
    crate::files::spill::FAIL_SNAPSHOT_AFTER.set(Some(0));
    assert!(task.step(&chain, 0)?.caught_up);
    assert!(Arc::ptr_eq(
        &before,
        &task.publication().pin(&chain, 0)?.unwrap()
    ));
    task.step(&chain, 0)?;
    assert_eq!(task.memory(), bytes);
    assert_eq!(task.tip(), chain.tip());
    chain.extend(5, TREE_A);
    task.step(&chain, 1)?;
    assert_eq!(task.memory(), limit);
    let after = task.publication().pin(&chain, 0)?.unwrap();
    assert_eq!(after.layers().len(), 1);
    assert_eq!(
        after.lookup().transaction(0)?,
        before.lookup().transaction(0)?
    );
    Ok(())
}

#[test]
fn an_already_fitting_window_only_changes_future_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(3, TREE_A);
    let feed = Feed::new(0);
    let mut task = chain
        .follower(dir.path(), &feed)?
        .with_space_check(|extra| {
            assert_eq!(extra, 0);
            Ok(())
        });
    task.step(&chain, 3)?;
    let pin = task.publication().pin(&chain, 0)?.unwrap();
    feed.lower_memory_limit(task.memory());
    task.step(&chain, 0)?;
    assert!(Arc::ptr_eq(
        &pin,
        &task.publication().pin(&chain, 0)?.unwrap()
    ));
    chain.extend(4, TREE_A);
    assert!(task.step(&chain, 1)?.caught_up);
    assert_eq!(task.memory(), 0);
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
            // Exercise whole-transaction fallback for a spending input
            // as well as a creating output.
            if (i == 0 || i == 2) && fallback {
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
        // Mixed, out-of-order and repeated requests must keep both the
        // output candidate and its optional proof in the original slot.
        let slots = [0, records.len() - 1, 1, 0, records.len() - 1];
        let page = slots.map(|i| numbers[i]);
        assert_eq!(
            view.boxes(&chain, &page)?,
            slots.map(|i| records[i].clone())
        );
        // Repeated and out-of-order hits across more than two windows.
        // Absent proofs leave a gap between the range and result slots.
        let spent: Vec<_> = (0..records.len())
            .filter(|&i| records[i].is_spent())
            .collect();
        let live = records.iter().position(|b| !b.is_spent()).unwrap();
        let slots = [spent[1], spent[0], live, spent[2], spent[1]].repeat(71);
        let request: Vec<_> = slots.iter().map(|&i| numbers[i]).collect();
        let expected: Vec<_> = slots.iter().map(|&i| records[i].clone()).collect();
        assert_eq!(view.boxes(&chain, &request)?, expected);
        assert!(view.boxes(&chain, &[])?.is_empty());
        for (n, row) in numbers.into_iter().zip(records) {
            let id = row.box_data.box_id().unwrap();
            assert_eq!(row.global_index, n as i64);
            assert_eq!(view.boxes(&chain, &[n])?, std::slice::from_ref(&row));
            let mut created = row.clone();
            created.spending_tx_id = None;
            created.spending_height = None;
            created.spending_proof = None;
            assert_eq!(
                view.outputs(&chain, &[n], false)?,
                [(*id.as_bytes(), created)]
            );
            assert_eq!(view.box_by_id(&chain, id.as_bytes())?, Some(row));
            let mut alias = *id.as_bytes();
            alias[15] ^= 1;
            assert_eq!(view.box_by_id(&chain, &alias)?, None);
        }
    }
    Ok(())
}

#[test]
fn variable_length_payouts_and_proofs_agree_with_point_reads_in_both_directions() -> Result<()> {
    use ergo_ser::{
        input::{ContextExtension, SpendingProof},
        token::Token,
    };
    let k = token_id();
    let payout = Transaction {
        inputs: vec![input(k)],
        data_inputs: vec![],
        output_candidates: (0..9)
            .map(|i| {
                let tokens = if i % 2 == 0 {
                    vec![Token {
                        token_id: k,
                        amount: 1 << i,
                    }]
                } else {
                    vec![]
                };
                candidate(TREE_A, tokens)
            })
            .collect(),
    };
    let spend = Transaction {
        inputs: (0..9)
            .map(|i| {
                let mut s = input(box_id(&payout, i));
                s.spending_proof = SpendingProof::new(
                    vec![i as u8; usize::from(i) * 33],
                    ContextExtension::empty(),
                )
                .unwrap();
                s
            })
            .collect(),
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_B, vec![]), candidate(TREE_A, vec![])],
    };
    let mut chain = Branch::default();
    let block = make_block(Tip::default(), vec![payout, spend], 1);
    let at = Anchor {
        height: 1,
        head: hash(&block.header),
    };
    chain.blocks.insert(at.head, block);
    chain.anchors.push((at, k));
    chain.durable = 1;
    let dir = tempfile::tempdir()?;
    let mut task = chain.follower(dir.path(), &Feed::new(0))?;
    task.step(&chain, 1)?;
    let view = task.publication().pin(&chain, 0)?.unwrap();
    assert_eq!(view.tip().next_box, 11);
    assert!(view.lookup().output(8)?.unwrap().direct.is_some());
    assert!(view.lookup().spending_input(8)?.unwrap().direct.is_some());
    let mut order: Vec<_> = (0..11).collect();
    order.extend((0..11).rev());
    // Cover every pair of offsets, including gaps in both directions,
    // repetitions and transitions through outputs without a proof.
    for from in 0..11 {
        for to in 0..11 {
            order.extend([from, to]);
        }
    }
    let expected = order
        .iter()
        .map(|n| Ok(view.boxes(&chain, &[*n])?.pop().unwrap()))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(view.boxes(&chain, &order)?, expected);
    assert!(view.boxes(&chain, &[9, 10, 11]).is_err());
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
    let expected = view.boxes(&chain, &[0])?.pop().unwrap();
    let id = expected.box_data.box_id().unwrap();
    assert_eq!(view.box_by_id(&chain, id.as_bytes())?, Some(expected));
    let input = view.lookup().spending_input(0)?.unwrap();
    let at = input.direct.unwrap().start as usize;
    chain.blocks.get_mut(&input.body.head).unwrap().transactions[at] ^= 1;
    assert!(view.boxes(&chain, &[0]).is_err());
    let mut page = vec![1; 129];
    page.extend([1, 2, 0, 1]);
    assert!(view.boxes(&chain, &page).is_err());
    assert!(view.box_by_id(&chain, id.as_bytes()).is_err());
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
fn transaction_page_keeps_mixed_layouts_in_order_and_checks_the_full_read() -> Result<()> {
    let mut previous = token_id();
    let mut txs = Vec::new();
    for i in 0..3 {
        let tx = Transaction {
            inputs: vec![input(previous)],
            data_inputs: if i == 1 {
                vec![]
            } else {
                vec![ergo_ser::input::DataInput {
                    box_id: Digest32::from_bytes([i + 1; 32]),
                }]
            },
            output_candidates: vec![candidate(TREE_A, vec![])],
        };
        previous = box_id(&tx, 0);
        txs.push(tx);
    }
    let mut block = make_block(Tip::default(), txs, 1);
    // A non-minimal input count in just the first transaction.
    assert_eq!(block.transactions[33], 1);
    block.transactions[33] |= 128;
    block.transactions.insert(34, 0);
    let mut chain = Branch::default();
    let head = hash(&block.header);
    chain.anchors.push((Anchor { height: 1, head }, previous));
    chain.blocks.insert(head, block);
    chain.durable = 1;
    let dir = tempfile::tempdir()?;
    let mut task = chain.follower(dir.path(), &Feed::new(0))?;
    task.step(&chain, 1)?;
    let view = task.publication().pin(&chain, 0)?.unwrap();
    let numbers = [2, 0, 1, 2, 1, 0];
    chain.reads.store(0, Relaxed);
    let rows = view.transactions(&chain, &numbers)?;
    assert_eq!(chain.reads.load(Relaxed), 1);
    for (&n, row) in numbers.iter().zip(&rows) {
        assert_eq!(row.global_index, n as i64);
        assert_eq!(row.output_nums, [n as i64]);
        if n == 1 {
            assert!(row.data_inputs.is_empty());
        } else {
            assert_eq!(row.data_inputs, [Digest32::from_bytes([n as u8 + 1; 32])]);
        }
        assert_eq!(
            view.transaction_by_id(&chain, row.id.as_bytes())?.as_ref(),
            Some(row)
        );
    }
    let ids = rows.iter().map(|row| row.id).collect::<Vec<_>>();
    assert_eq!(view.transactions_by_id(&chain, &[])?, Some(Vec::new()));
    assert_eq!(view.transactions_by_id(&chain, &ids)?.unwrap(), rows);
    let mut alias = *ids[0].as_bytes();
    alias[31] ^= 1; // Same index prefix, different full ID.
    let alias = Digest32::from_bytes(alias);
    assert!(view
        .transactions_by_id(&chain, &[ids[0], alias, ids[1]])?
        .is_none());

    // A changed input ID must fail the independent whole-transaction check.
    chain.blocks.get_mut(&head).unwrap().transactions[35] ^= 1;
    assert!(view.transactions(&chain, &numbers).is_err());
    assert!(view
        .transaction_by_id(&chain, rows[1].id.as_bytes())
        .is_err());
    // A miss before the corrupt row must still stop the search.
    assert!(view.transactions_by_id(&chain, &[alias, ids[1]])?.is_none());
    assert!(view.transactions_by_id(&chain, &[ids[1], alias]).is_err());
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
