//! Batching against the same real mainnet interval used by the backfill oracle.

use super::*;
use std::collections::HashMap;
use std::sync::atomic::AtomicU32;
use std::sync::Mutex;

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use serde::Deserialize;

#[derive(Deserialize)]
struct TxVector {
    bytes: String,
    height: u32,
}
#[derive(Deserialize)]
struct HeaderVector {
    id: String,
    height: u32,
}

fn corpus() -> Vec<IndexerFullBlock> {
    let txs: Vec<TxVector> = serde_json::from_str(include_str!(
        "../../test-vectors/mainnet/transactions_1_200.json"
    ))
    .unwrap();
    let headers: Vec<HeaderVector> = serde_json::from_str(include_str!(
        "../../test-vectors/mainnet/headers_1_500.json"
    ))
    .unwrap();
    txs.into_iter()
        .map(|tx| {
            let header = headers.iter().find(|h| h.height == tx.height).unwrap();
            IndexerFullBlock {
                height: tx.height as i32,
                header_id: Digest32::from_bytes(
                    hex::decode(&header.id).unwrap().try_into().unwrap(),
                ),
                transactions: vec![ergo_ser::transaction::read_transaction(&mut VlqReader::new(
                    &hex::decode(tx.bytes).unwrap(),
                ))
                .unwrap()],
            }
        })
        .collect()
}

type LoadHook = Box<dyn Fn(u32) + Send + Sync>;
struct Chain {
    blocks: Mutex<HashMap<HeaderId, IndexerFullBlock>>,
    headers: Mutex<Vec<HeaderId>>,
    tip: AtomicU32,
    /// The best header chain has nothing above it.
    best_header_tip: AtomicU32,
    hook: Mutex<Option<LoadHook>>,
    /// Calls of `make_durable`.
    flushes: AtomicU32,
}
impl Chain {
    fn new(blocks: &[IndexerFullBlock]) -> Self {
        Self {
            blocks: Mutex::new(blocks.iter().map(|b| (b.header_id, b.clone())).collect()),
            headers: Mutex::new(blocks.iter().map(|b| b.header_id).collect()),
            tip: AtomicU32::new(blocks.len() as u32),
            best_header_tip: AtomicU32::new(u32::MAX),
            hook: Mutex::new(None),
            flushes: AtomicU32::new(0),
        }
    }
}
impl IndexerChainSource for Chain {
    fn committed_tip(&self) -> Result<ChainTip, crate::IndexerError> {
        let height = self.tip.load(Ordering::Relaxed);
        Ok(ChainTip {
            height,
            header_id: match height {
                0 => ergo_primitives::digest::Digest32::from_bytes([0; 32]),
                height => self.headers.lock().unwrap()[height as usize - 1],
            },
        })
    }
    fn header_id_at(&self, h: u32) -> Result<Option<HeaderId>, crate::IndexerError> {
        Ok(h.checked_sub(1)
            .and_then(|index| self.headers.lock().unwrap().get(index as usize).copied()))
    }
    // Tests drop applied rows only to model State unwinding for a competing
    // branch, so the best-header chain names another block at those heights.
    fn best_header_id_at(&self, h: u32) -> Result<Option<HeaderId>, crate::IndexerError> {
        if h > self.best_header_tip.load(Ordering::Relaxed) {
            return Ok(None);
        }
        Ok(Some(
            self.header_id_at(h)?
                .unwrap_or(Digest32::from_bytes([0xF0; 32])),
        ))
    }
    fn full_block(&self, id: &HeaderId) -> Result<Option<IndexerFullBlock>, crate::IndexerError> {
        let Some(block) = self.blocks.lock().unwrap().get(id).cloned() else {
            return Ok(None);
        };
        if let Some(hook) = &*self.hook.lock().unwrap() {
            hook(block.height as u32);
        }
        Ok(Some(block))
    }
    fn make_durable(&self) -> Result<(), crate::IndexerError> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn setup(
    blocks: &[IndexerFullBlock],
) -> (
    tempfile::TempDir,
    IndexerHandle,
    Arc<Chain>,
    IndexerTask<Chain>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
    let handle = IndexerHandle::with_store(store, 0);
    let chain = Arc::new(Chain::new(blocks));
    let task = IndexerTask::new(handle.clone(), chain.clone());
    (tmp, handle, chain, task)
}

fn unlimited_time(task: &mut IndexerTask<Chain>, count: usize) -> IndexerPoll {
    task.step_with_budget(count, Duration::from_secs(60), u64::MAX)
}

struct CommitObserver {
    handle: IndexerHandle,
    seen: Mutex<Vec<crate::events::BlockChanges>>,
}

impl crate::events::IndexerObserver for CommitObserver {
    fn on_committed(&self, changes: crate::events::BlockChanges) {
        let durable = self.handle.store().unwrap().read_meta().unwrap();
        assert_eq!(self.handle.indexed_height(), durable.indexed_height);
        if changes.boxes.iter().any(|change| {
            matches!(
                change.kind,
                crate::events::BoxChangeKind::Unspent | crate::events::BoxChangeKind::Reverted
            )
        }) {
            assert_eq!(durable.indexed_height, u64::from(changes.height - 1));
        } else {
            assert!(durable.indexed_height >= u64::from(changes.height));
            assert!(self
                .handle
                .store()
                .unwrap()
                .read_undo(u64::from(changes.height))
                .unwrap()
                .is_some());
        }
        self.seen.lock().unwrap().push(changes);
    }
}

fn commit_observer(handle: &IndexerHandle) -> Arc<CommitObserver> {
    Arc::new(CommitObserver {
        handle: handle.clone(),
        seen: Mutex::new(Vec::new()),
    })
}

#[test]
fn observer_boundary_in_one_commit_does_not_filter_index_rows() {
    #[derive(Default)]
    struct Tail(Mutex<Vec<u32>>);
    impl IndexerObserver for Tail {
        fn observes(&self, height: u32, tip: u32, _rollback: Option<&HeaderId>) -> bool {
            tip.saturating_sub(height) < 2
        }
        fn on_committed(&self, changes: BlockChanges) {
            assert!(!changes.boxes.is_empty());
            self.0.lock().unwrap().push(changes.height);
        }
    }
    let blocks = corpus();
    let (_tmp, handle, _chain, task) = setup(&blocks[..4]);
    let tail = Arc::new(Tail::default());
    let mut task = task.with_observer(tail.clone());
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(4)
    ));
    assert_eq!(*tail.0.lock().unwrap(), [3, 4]);
    let store = handle.store().unwrap();
    assert_eq!(store.read_meta().unwrap().indexed_height, 4);
    for height in 1..=4 {
        assert!(store.read_undo(height).unwrap().is_some());
    }
}

#[test]
fn observed_mainnet_batch_and_rollback_publish_only_committed_row_changes() {
    use crate::events::BoxChangeKind;
    let blocks = corpus();
    let (_tmp, handle, chain, task) = setup(&blocks[..3]);
    let observer = commit_observer(&handle);
    let mut task = task.with_observer(observer.clone());
    let pending = observer.clone();
    *chain.hook.lock().unwrap() = Some(Box::new(move |_| {
        assert!(
            pending.seen.lock().unwrap().is_empty(),
            "no event before batch commit"
        );
    }));
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(3)
    ));
    *chain.hook.lock().unwrap() = None;
    let reference: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../test-vectors/mainnet/transactions_1_200.json"
    ))
    .unwrap();
    {
        let observed = observer.seen.lock().unwrap();
        assert_eq!(
            observed.iter().map(|b| b.height).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        for (i, block) in observed.iter().enumerate() {
            assert_eq!(block.header_id, blocks[i].header_id);
            let reference_tx = &reference[i]["id"];
            for change in &block.boxes {
                assert_eq!(
                    hex::encode(change.tx_id.as_bytes()),
                    reference_tx.as_str().unwrap()
                );
                assert_eq!(change.record.box_data.box_id().unwrap(), change.box_id);
                match change.kind {
                    BoxChangeKind::Created => assert!(change.record.spending_tx_id.is_none()),
                    BoxChangeKind::Spent => {
                        assert_eq!(change.record.spending_tx_id, Some(change.tx_id))
                    }
                    _ => panic!("inverse event on forward apply"),
                }
            }
        }
    }
    chain.tip.store(2, Ordering::Relaxed);
    chain.headers.lock().unwrap().truncate(2);
    assert!(matches!(task.step(), IndexerPoll::RolledBack(3)));
    let observed = observer.seen.lock().unwrap();
    let inverse = &observed[3];
    assert_eq!(inverse.header_id, observed[2].header_id);
    assert_eq!(inverse.boxes.len(), observed[2].boxes.len());
    for (backward, forward) in inverse.boxes.iter().zip(observed[2].boxes.iter().rev()) {
        assert_eq!(backward.box_id, forward.box_id);
        assert_eq!(backward.tx_id, forward.tx_id);
        assert_eq!(backward.record.box_data, forward.record.box_data);
        match (backward.kind, forward.kind) {
            (BoxChangeKind::Reverted, BoxChangeKind::Created) => {}
            (BoxChangeKind::Unspent, BoxChangeKind::Spent) => {
                assert!(backward.record.spending_tx_id.is_none())
            }
            kinds => panic!("wrong rollback order/kinds: {kinds:?}"),
        }
    }
}

#[test]
fn observed_failed_batch_and_failed_rollback_emit_nothing() {
    let blocks = corpus();
    let (_tmp, handle, chain, task) = setup(&blocks[..3]);
    let observer = commit_observer(&handle);
    let mut task = task.with_observer(observer.clone());
    chain
        .blocks
        .lock()
        .unwrap()
        .get_mut(&blocks[1].header_id)
        .unwrap()
        .transactions[0]
        .inputs[0]
        .box_id = Digest32::from_bytes([0xab; 32]);
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Halted(_)
    ));
    assert!(observer.seen.lock().unwrap().is_empty());
    chain
        .blocks
        .lock()
        .unwrap()
        .insert(blocks[1].header_id, blocks[1].clone());
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(3)
    ));
    assert_eq!(
        observer.seen.lock().unwrap().len(),
        3,
        "retry emits each committed block once"
    );
    let before = handle.store().unwrap().read_meta().unwrap();
    let mut broken = blocks[2].clone();
    broken.transactions[0].output_candidates[0].value += 1;
    chain
        .blocks
        .lock()
        .unwrap()
        .insert(broken.header_id, broken);
    chain.tip.store(2, Ordering::Relaxed);
    chain.headers.lock().unwrap().truncate(2);
    assert!(matches!(task.step(), IndexerPoll::Halted(_)));
    assert_eq!(handle.store().unwrap().read_meta().unwrap(), before);
    assert_eq!(
        observer.seen.lock().unwrap().len(),
        3,
        "rollback abort emits no partial inverses"
    );
}

#[test]
fn request_holds_one_commit_across_apply_and_rollback() {
    use ergo_indexer_types::{Page, SortDir};

    let blocks = corpus();
    let (_tmp, handle, chain, mut task) = setup(&blocks[..4]);
    let first = handle.request_view().unwrap();
    assert!(matches!(task.step(), IndexerPoll::Applied(1)));
    // The view is acquired by the first read, not when routing the request.
    let tip = first.indexed_tip().unwrap();
    assert_eq!(tip, Some((1, blocks[0].header_id)));
    let next_tx = first.health().unwrap().global_txs;
    let next_box = first.health().unwrap().global_boxes;
    let old_rent = first.storage_rent_eligible_total(4).unwrap();
    assert!(matches!(task.step(), IndexerPoll::Applied(2)));
    let second = handle.request_view().unwrap();
    let tx = second.tx_by_global_index(next_tx).unwrap().unwrap();
    let output = second.box_by_global_index(next_box).unwrap().unwrap();
    let owner =
        crate::segment_id::tree_hash_from_bytes(output.box_data.candidate.ergo_tree_bytes());
    let page = Page {
        offset: 0,
        limit: 100,
    };
    let rows = second
        .address_boxes_paged(&owner, page, SortDir::Asc)
        .unwrap();
    assert!(rows.contains(&output));
    let clone = first.clone();
    assert_eq!(clone.indexed_height(), 1);
    assert_eq!(clone.indexed_tip().unwrap(), tip);
    assert_eq!(clone.health().unwrap().global_txs, next_tx);
    assert_eq!(clone.tx_by_id(&tx.id).unwrap(), None);
    assert_eq!(clone.box_by_global_index(next_box).unwrap(), None);
    assert_eq!(clone.storage_rent_eligible_total(4).unwrap(), old_rent);
    assert!(clone.address_total_boxes(&owner).unwrap() < rows.len() as u64);

    chain.tip.store(1, Ordering::Relaxed);
    chain.headers.lock().unwrap().truncate(1);
    assert!(matches!(task.step_batch(), IndexerPoll::RolledBack(2)));
    assert_eq!(handle.indexed_tip().unwrap(), tip);
    assert_eq!(handle.tx_by_id(&tx.id).unwrap(), None);
    assert_eq!(
        second.indexed_tip().unwrap(),
        Some((2, blocks[1].header_id))
    );
    assert_eq!(second.tx_by_id(&tx.id).unwrap(), Some(tx));
    assert_eq!(
        second.address_total_boxes(&owner).unwrap(),
        rows.len() as u64
    );
    assert_eq!(
        second
            .address_boxes_paged(&owner, page, SortDir::Asc)
            .unwrap(),
        rows
    );
    let rent = second
        .storage_rent_eligible_paged(4, page, SortDir::Asc)
        .unwrap();
    assert!(rent
        .iter()
        .any(|row| row.global_box_index == output.global_index));
    assert_eq!(
        second.storage_rent_eligible_total(4).unwrap(),
        rent.len() as u64
    );
}

#[test]
fn batched_mainnet_interval_matches_single_commits_and_rolls_back_per_height() {
    let blocks = corpus();
    let (_a, ha, _ca, mut single) = setup(&blocks);
    let (_b, hb, cb, mut batched) = setup(&blocks);
    for _ in &blocks {
        assert!(matches!(single.step(), IndexerPoll::Applied(_)));
    }
    while hb.indexed_height() < blocks.len() as u64 {
        assert!(matches!(
            unlimited_time(&mut batched, 16),
            IndexerPoll::Applied(_)
        ));
    }
    let a = ha.store().unwrap();
    let b = hb.store().unwrap();
    assert_eq!(a.read_meta().unwrap(), b.read_meta().unwrap());
    assert_eq!(
        a.read_storage_rent_entries().unwrap(),
        b.read_storage_rent_entries().unwrap()
    );
    let meta = a.read_meta().unwrap();
    for n in 0..meta.global_box_index {
        let id = a.read_numeric_box(n).unwrap().unwrap();
        assert_eq!(a.read_box(&id).unwrap(), b.read_box(&id).unwrap());
        let indexed = a.read_box(&id).unwrap().unwrap();
        let owner =
            crate::segment_id::tree_hash_from_bytes(indexed.box_data.candidate.ergo_tree_bytes());
        assert_eq!(
            a.read_address(&owner).unwrap(),
            b.read_address(&owner).unwrap()
        );
        assert_eq!(
            a.read_address_box_entries(&owner).unwrap(),
            b.read_address_box_entries(&owner).unwrap()
        );
    }
    for n in 0..meta.global_tx_index {
        let id = a.read_numeric_tx(n).unwrap().unwrap();
        assert_eq!(a.read_tx(&id).unwrap(), b.read_tx(&id).unwrap());
    }
    for h in 1..=meta.indexed_height {
        assert_eq!(a.read_undo(h).unwrap(), b.read_undo(h).unwrap());
    }
    // State has rolled back ten blocks. Indexer must retain every undo within
    // each committed batch, not only an undo at the batch boundary.
    cb.tip.store(190, Ordering::Relaxed);
    cb.headers.lock().unwrap().truncate(190);
    for height in (191..=200).rev() {
        assert!(matches!(batched.step_batch(), IndexerPoll::RolledBack(h) if h == height));
    }
    let (_c, hc, _cc, mut reference) = setup(&blocks[..190]);
    while hc.indexed_height() < 190 {
        assert!(matches!(
            unlimited_time(&mut reference, 16),
            IndexerPoll::Applied(_)
        ));
    }
    assert_eq!(
        b.read_meta().unwrap(),
        hc.store().unwrap().read_meta().unwrap()
    );
    assert_eq!(
        b.read_storage_rent_entries().unwrap(),
        hc.store().unwrap().read_storage_rent_entries().unwrap()
    );
}

#[test]
fn readers_see_only_committed_batch_checkpoints() {
    let blocks = corpus();
    let (_tmp, handle, chain, mut task) = setup(&blocks[..5]);
    let observer = handle.clone();
    *chain.hook.lock().unwrap() = Some(Box::new(move |height| {
        if height > 1 {
            assert_eq!(observer.indexed_height(), 0);
            assert_eq!(
                observer
                    .store()
                    .unwrap()
                    .read_meta()
                    .unwrap()
                    .indexed_height,
                0
            );
            assert!(observer.store().unwrap().read_undo(1).unwrap().is_none());
        }
    }));
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(5)
    ));
    assert_eq!(handle.indexed_height(), 5);
    assert_eq!(
        handle.store().unwrap().read_meta().unwrap().indexed_height,
        5
    );
}

#[test]
fn failed_batch_aborts_all_rows_reopens_and_reuses_scratch() {
    let blocks = corpus();
    let (tmp, handle, chain, mut task) = setup(&blocks[..3]);
    chain
        .blocks
        .lock()
        .unwrap()
        .get_mut(&blocks[1].header_id)
        .unwrap()
        .transactions[0]
        .inputs[0]
        .box_id = Digest32::from_bytes([0xAB; 32]);
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Halted(IndexerError::InputMissing { .. })
    ));
    assert_eq!(handle.indexed_height(), 0);
    let store = handle.store().unwrap();
    assert_eq!(store.read_meta().unwrap(), IndexerMeta::empty());
    assert!(store.read_numeric_tx(0).unwrap().is_none());
    assert!(store.read_undo(1).unwrap().is_none());
    assert!(store.read_storage_rent_entries().unwrap().is_empty());
    chain
        .blocks
        .lock()
        .unwrap()
        .insert(blocks[1].header_id, blocks[1].clone());
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(3)
    ));
    let expected = store.read_meta().unwrap();
    drop(store);
    drop(task);
    drop(handle);
    let (reopened, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
    assert_eq!(reopened.read_meta().unwrap(), expected);
    assert!(reopened.read_undo(2).unwrap().is_some());
}

#[test]
fn aborted_batch_remains_absent_after_reopen() {
    let blocks = corpus();
    let (tmp, handle, chain, mut task) = setup(&blocks[..3]);
    chain
        .blocks
        .lock()
        .unwrap()
        .get_mut(&blocks[1].header_id)
        .unwrap()
        .transactions[0]
        .inputs[0]
        .box_id = Digest32::from_bytes([0xAB; 32]);
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Halted(_)
    ));
    drop(task);
    drop(handle);
    let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
    assert_eq!(store.read_meta().unwrap(), IndexerMeta::empty());
    assert!(store.read_undo(1).unwrap().is_none());
    assert!(store.read_numeric_tx(0).unwrap().is_none());
    assert!(store.read_numeric_box(0).unwrap().is_none());
    assert!(store.read_storage_rent_entries().unwrap().is_empty());
}

#[test]
fn secondary_drift_stops_batch_until_repair_finishes() {
    let blocks = corpus();
    let (_tmp, handle, chain, mut task) = setup(&blocks[..5]);
    assert!(matches!(
        unlimited_time(&mut task, 2),
        IndexerPoll::Applied(2)
    ));
    let store = handle.store().unwrap();
    let spent = store
        .read_box(&blocks[2].transactions[0].inputs[0].box_id)
        .unwrap()
        .unwrap();
    let template =
        crate::template::template_hash_for_box_bytes(spent.box_data.candidate.ergo_tree_bytes())
            .unwrap()
            .unwrap();
    // Simulate a lost derived segment, leaving primary box/address rows intact.
    let write = store.begin_write().unwrap();
    {
        let mut table = write
            .open_table(crate::store::tables::INDEXED_TEMPLATE)
            .unwrap();
        assert!(table
            .remove(template.as_bytes().as_slice())
            .unwrap()
            .is_some());
    }
    write.commit().unwrap();
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(3)
    ));
    assert!(store.secondary_repair_pending().unwrap());
    assert_eq!(handle.indexed_height(), 3);
    let observer = store.clone();
    *chain.hook.lock().unwrap() = Some(Box::new(move |height| {
        if height > 3 {
            assert!(!observer.secondary_repair_pending().unwrap());
        }
    }));
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(5)
    ));
    assert!(!store.secondary_repair_pending().unwrap());
    let (_reference_tmp, reference_handle, _, mut reference) = setup(&blocks[..5]);
    assert!(matches!(
        unlimited_time(&mut reference, 16),
        IndexerPoll::Applied(5)
    ));
    assert_eq!(
        store.read_template_box_entries(&template).unwrap(),
        reference_handle
            .store()
            .unwrap()
            .read_template_box_entries(&template)
            .unwrap()
    );
}

#[test]
fn mid_batch_reorg_discards_uncommitted_progress() {
    let blocks = corpus();
    let (_tmp, handle, chain, mut task) = setup(&blocks[..3]);
    let weak = Arc::downgrade(&chain);
    *chain.hook.lock().unwrap() = Some(Box::new(move |height| {
        if height == 2 {
            weak.upgrade().unwrap().headers.lock().unwrap()[0] = Digest32::from_bytes([0xAB; 32]);
        }
    }));
    assert!(matches!(unlimited_time(&mut task, 16), IndexerPoll::Race));
    assert_eq!(handle.indexed_height(), 0);
    assert_eq!(
        handle.store().unwrap().read_meta().unwrap(),
        IndexerMeta::empty()
    );
}

#[test]
fn cancellation_and_budgets_commit_only_completed_prefix() {
    let blocks = corpus();
    for (max, time, bytes, expected) in [
        (3, Duration::from_secs(60), u64::MAX, 3),
        (16, Duration::ZERO, u64::MAX, 1),
        (16, Duration::from_secs(60), 1, 1),
    ] {
        let (_tmp, handle, _chain, mut task) = setup(&blocks[..5]);
        assert!(
            matches!(task.step_with_budget(max, time, bytes), IndexerPoll::Applied(h) if h == expected)
        );
        assert_eq!(
            handle.store().unwrap().read_meta().unwrap().indexed_height,
            expected
        );
    }
    let (_tmp, handle, chain, mut task) = setup(&blocks[..5]);
    let cancel = task.cancel.clone();
    *chain.hook.lock().unwrap() = Some(Box::new(move |height| {
        if height == 2 {
            cancel.store(true, Ordering::Release);
        }
    }));
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(1)
    ));
    assert_eq!(handle.indexed_height(), 1);
}

#[test]
fn missing_section_after_progress_commits_prefix_then_uses_normal_retry() {
    let blocks = corpus();
    let (_tmp, handle, chain, mut task) = setup(&blocks[..3]);
    chain.blocks.lock().unwrap().remove(&blocks[1].header_id);
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(1)
    ));
    assert!(matches!(
        task.step_batch(),
        IndexerPoll::SectionRetry { height: 2, .. }
    ));
    assert_eq!(handle.indexed_height(), 1);
}

#[test]
#[ignore = "manual mainnet index catch-up benchmark"]
fn benchmark_mainnet_index_batches() {
    let blocks = corpus();
    for batch in [1, 4, 16] {
        let mut samples = Vec::new();
        let mut commits = 0;
        for iteration in 0..6 {
            let (_tmp, handle, _chain, mut task) = setup(&blocks);
            let start = Instant::now();
            commits = 0;
            while handle.indexed_height() < 200 {
                assert!(matches!(
                    task.step_with_budget(batch, Duration::from_millis(50), 8 * 1024 * 1024),
                    IndexerPoll::Applied(_)
                ));
                commits += 1;
            }
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            if iteration > 0 {
                samples.push(ms);
            }
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "blocks=200 batch_limit={batch} commits_last_sample={commits} median_ms={:.3}",
            samples[2]
        );
    }
}

struct FailingChain {
    inner: Arc<Chain>,
    operation: &'static str,
    fail_at: usize,
    calls: std::sync::atomic::AtomicUsize,
}

impl FailingChain {
    fn check(&self, operation: &'static str) -> Result<(), crate::IndexerError> {
        if operation == self.operation
            && self.calls.fetch_add(1, Ordering::Relaxed) + 1 == self.fail_at
        {
            return Err(crate::IndexerError::ChainRead {
                operation,
                source: Box::new(std::io::Error::other("controlled source read failure")),
            });
        }
        Ok(())
    }
}

impl IndexerChainSource for FailingChain {
    fn committed_tip(&self) -> Result<ChainTip, crate::IndexerError> {
        self.check("tip")?;
        self.inner.committed_tip()
    }
    fn header_id_at(&self, height: u32) -> Result<Option<HeaderId>, crate::IndexerError> {
        self.check("header")?;
        self.inner.header_id_at(height)
    }
    fn best_header_id_at(&self, height: u32) -> Result<Option<HeaderId>, crate::IndexerError> {
        self.check("best header")?;
        self.inner.best_header_id_at(height)
    }
    fn full_block(&self, id: &HeaderId) -> Result<Option<IndexerFullBlock>, crate::IndexerError> {
        self.check("block")?;
        self.inner.full_block(id)
    }
}

#[test]
fn every_batch_source_error_aborts_all_uncommitted_rows() {
    let blocks: Vec<_> = corpus().into_iter().take(2).collect();
    for (operation, fail_at) in [
        ("tip", 1),
        ("header", 1),
        ("block", 1),
        ("header", 2),
        ("header", 3),
        ("block", 2),
        ("header", 4),
        ("header", 5),
        ("header", 6),
        ("header", 7),
        ("header", 8),
    ] {
        let (_tmp, handle, chain, _) = setup(&blocks);
        let source = Arc::new(FailingChain {
            inner: chain,
            operation,
            fail_at,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut task = IndexerTask::new(handle.clone(), source);
        let outcome = task.step_with_budget(2, Duration::from_secs(60), u64::MAX);
        assert!(
            matches!(
                outcome,
                IndexerPoll::Halted(crate::IndexerError::ChainRead { .. })
            ),
            "{operation}#{fail_at}: {outcome:?}"
        );
        let store = handle.store().unwrap();
        assert_eq!(store.read_meta().unwrap(), IndexerMeta::empty());
        assert!(store.read_numeric_box(0).unwrap().is_none());
        assert!(store.read_numeric_tx(0).unwrap().is_none());
        assert!(store.read_undo(1).unwrap().is_none());
        assert_eq!(handle.indexed_height(), 0);
        // An explicit retry after the controlled failure uses a clean scratch
        // and checkpoint, rather than leaked in-memory batch progress.
        assert!(matches!(
            task.step_with_budget(2, Duration::from_secs(60), u64::MAX),
            IndexerPoll::Applied(2)
        ));
    }
}

#[test]
fn public_step_reports_chain_failure_as_halted_not_caught_up() {
    let blocks: Vec<_> = corpus().into_iter().take(1).collect();
    let (_tmp, handle, chain, _) = setup(&blocks);
    handle.set_status(IndexerStatus::CaughtUp);
    let source = Arc::new(FailingChain {
        inner: chain,
        operation: "tip",
        fail_at: 1,
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut task = IndexerTask::new(handle.clone(), source);
    assert!(matches!(
        task.step(),
        IndexerPoll::Halted(crate::IndexerError::ChainRead { .. })
    ));
    assert_eq!(
        handle.status(),
        IndexerStatus::Halted(IndexerHaltReason::DbCorruption)
    );
}

#[test]
fn rollback_source_failure_preserves_the_committed_checkpoint_and_undo() {
    let blocks: Vec<_> = corpus().into_iter().take(2).collect();
    let (_tmp, handle, chain, mut task) = setup(&blocks);
    assert!(matches!(task.step(), IndexerPoll::Applied(1)));
    let store = handle.store().unwrap();
    let before = store.read_meta().unwrap();
    let undo = store.read_undo(1).unwrap();
    let first_box = store.read_numeric_box(0).unwrap();
    // The committed tip still agrees with its canonical height, while the
    // indexed height belongs to the old fork and needs one rollback.
    chain.headers.lock().unwrap()[0] = Digest32::from_bytes([0x42; 32]);
    let source = Arc::new(FailingChain {
        inner: chain,
        operation: "block",
        fail_at: 1,
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut task = IndexerTask::new(handle.clone(), source);
    assert!(matches!(
        task.step(),
        IndexerPoll::Halted(crate::IndexerError::ChainRead { .. })
    ));
    assert_eq!(store.read_meta().unwrap(), before);
    assert_eq!(store.read_undo(1).unwrap(), undo);
    assert_eq!(store.read_numeric_box(0).unwrap(), first_box);
    assert_eq!(handle.indexed_height(), 1);
    assert_eq!(
        handle.status(),
        IndexerStatus::Halted(IndexerHaltReason::DbCorruption)
    );
}

#[test]
fn best_header_evidence_read_failure_halts_without_unwinding() {
    let blocks: Vec<_> = corpus().into_iter().take(2).collect();
    let (_tmp, handle, chain, mut task) = setup(&blocks);
    assert!(matches!(
        unlimited_time(&mut task, 2),
        IndexerPoll::Applied(2)
    ));
    let store = handle.store().unwrap();
    let before = store.read_meta().unwrap();
    let undo = store.read_undo(2).unwrap();
    // The applied chain lost height 2, so the gate must consult the
    // best-header chain; that read failing is a halt, not absent evidence.
    chain.tip.store(1, Ordering::Relaxed);
    chain.headers.lock().unwrap().truncate(1);
    let source = Arc::new(FailingChain {
        inner: chain,
        operation: "best header",
        fail_at: 1,
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut task = IndexerTask::new(handle.clone(), source);
    assert!(matches!(
        task.step(),
        IndexerPoll::Halted(crate::IndexerError::ChainRead {
            operation: "best header",
            ..
        })
    ));
    assert_eq!(store.read_meta().unwrap(), before);
    assert_eq!(store.read_undo(2).unwrap(), undo);
    assert_eq!(handle.indexed_height(), 2);
}

fn empty_blocks(end: u32) -> Vec<IndexerFullBlock> {
    (1_u32..=end)
        .map(|height| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&height.to_be_bytes());
            IndexerFullBlock {
                height: height as i32,
                header_id: Digest32::from_bytes(id),
                transactions: vec![],
            }
        })
        .collect()
}

#[test]
fn adaptive_batches_expand_far_behind_and_publish_per_block_near_tip() {
    let blocks = empty_blocks(600);
    let (_tmp, handle, chain, mut task) = setup(&blocks);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(256)));
    assert_eq!(handle.indexed_height(), 256);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(512)));
    // A moving State tip can bring the next poll inside the near-tip margin.
    chain.tip.store(544, Ordering::Relaxed);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(513)));
    // 33 behind: a batch starts but ends on entering the last 32 blocks.
    chain.tip.store(546, Ordering::Relaxed);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(514)));
    while handle.indexed_height() < 546 {
        let next = handle.indexed_height() + 1;
        assert!(matches!(task.step_batch(), IndexerPoll::Applied(h) if h == next));
    }
    assert!(matches!(task.step_batch(), IndexerPoll::Idle));
}

#[cfg(target_os = "linux")]
#[test]
fn adaptive_replay_reopen_and_rollback_match_every_table() {
    let blocks = corpus();
    let (_a, reference, _ca, mut single) = setup(&blocks);
    let (tmp, handle, chain, mut batched) = setup(&blocks);
    // Force a boundary within the corpus, then exercise the public adaptive path.
    assert!(matches!(
        unlimited_time(&mut batched, 73),
        IndexerPoll::Applied(73)
    ));
    while handle.indexed_height() < 200 {
        assert!(matches!(batched.step_batch(), IndexerPoll::Applied(_)));
    }
    for _ in &blocks {
        assert!(matches!(single.step(), IndexerPoll::Applied(_)));
    }
    super::task_mainnet_bench::assert_all_rows_equal(
        &reference.store().unwrap().test_snapshot(),
        &handle.store().unwrap().test_snapshot(),
    );
    // Retain every per-height undo across a large batch and its boundary.
    chain.tip.store(65, Ordering::Relaxed);
    chain.headers.lock().unwrap().truncate(65);
    for height in (66..=200).rev() {
        assert!(matches!(batched.step_batch(), IndexerPoll::RolledBack(h) if h == height));
    }
    drop(batched);
    drop(handle);
    let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
    let resumed = IndexerHandle::with_store(store, 65);
    let mut task = IndexerTask::new(resumed.clone(), Arc::new(Chain::new(&blocks)));
    while resumed.indexed_height() < 200 {
        assert!(matches!(task.step_batch(), IndexerPoll::Applied(_)));
    }
    super::task_mainnet_bench::assert_all_rows_equal(
        &reference.store().unwrap().test_snapshot(),
        &resumed.store().unwrap().test_snapshot(),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn adaptive_maximum_batch_preserves_undo_pruning_and_spill_rollback() {
    let first_tx = corpus()[0].transactions[0].clone();
    let mut blocks = empty_blocks(600);
    for block in &mut blocks {
        let mut tx = first_tx.clone();
        for candidate in &mut tx.output_candidates {
            candidate.creation_height = block.height as u32;
            candidate.value = 1_000_000;
        }
        block.transactions = vec![tx];
    }
    let (_a, reference, _ca, mut single) = setup(&blocks);
    let (tmp, handle, chain, mut batched) = setup(&blocks);
    assert!(matches!(batched.step_batch(), IndexerPoll::Applied(256)));
    assert!(matches!(batched.step_batch(), IndexerPoll::Applied(512)));
    while handle.indexed_height() < 600 {
        assert!(matches!(batched.step_batch(), IndexerPoll::Applied(_)));
    }
    for _ in &blocks {
        assert!(matches!(single.step(), IndexerPoll::Applied(_)));
    }
    super::task_mainnet_bench::assert_all_rows_equal(
        &reference.store().unwrap().test_snapshot(),
        &handle.store().unwrap().test_snapshot(),
    );
    assert!(handle.store().unwrap().read_undo(399).unwrap().is_none());
    assert!(handle.store().unwrap().read_undo(400).unwrap().is_some());
    // Rewind through the 512 checkpoint and the address/template spill boundary.
    chain.tip.store(400, Ordering::Relaxed);
    chain.headers.lock().unwrap().truncate(400);
    for height in (401..=600).rev() {
        assert!(matches!(batched.step_batch(), IndexerPoll::RolledBack(h) if h == height));
    }
    drop(batched);
    drop(handle);
    let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
    let resumed = IndexerHandle::with_store(store, 400);
    let mut task = IndexerTask::new(resumed.clone(), Arc::new(Chain::new(&blocks)));
    while resumed.indexed_height() < 600 {
        assert!(matches!(task.step_batch(), IndexerPoll::Applied(_)));
    }
    super::task_mainnet_bench::assert_all_rows_equal(
        &reference.store().unwrap().test_snapshot(),
        &resumed.store().unwrap().test_snapshot(),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn adaptive_cancelled_prefix_reopens_and_resumes_identically() {
    let blocks = corpus();
    let (tmp, handle, chain, mut task) = setup(&blocks);
    let cancel = task.cancel.clone();
    *chain.hook.lock().unwrap() = Some(Box::new(move |height| {
        if height == 80 {
            cancel.store(true, Ordering::Release);
        }
    }));
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(79)));
    drop(task);
    drop(handle);
    let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
    assert_eq!(store.read_meta().unwrap().indexed_height, 79);
    let handle = IndexerHandle::with_store(store, 79);
    let mut task = IndexerTask::new(handle.clone(), Arc::new(Chain::new(&blocks)));
    while handle.indexed_height() < 200 {
        assert!(matches!(task.step_batch(), IndexerPoll::Applied(_)));
    }
    let (_tmp, reference, _chain, mut single) = setup(&blocks);
    for _ in &blocks {
        assert!(matches!(single.step(), IndexerPoll::Applied(_)));
    }
    super::task_mainnet_bench::assert_all_rows_equal(
        &reference.store().unwrap().test_snapshot(),
        &handle.store().unwrap().test_snapshot(),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "subprocess helper for abrupt indexer termination"]
fn abrupt_catchup_child() {
    let path = std::path::PathBuf::from(std::env::var("INDEXER_CRASH_INDEX").unwrap());
    let (store, _) = IndexerStore::open(&path).unwrap();
    let handle = IndexerHandle::with_store(store, 0);
    let blocks = corpus();
    let chain = Arc::new(Chain::new(&blocks));
    let mut task = IndexerTask::new(handle, chain.clone());
    assert!(matches!(
        unlimited_time(&mut task, 16),
        IndexerPoll::Applied(16)
    ));
    let stage = std::env::var("INDEXER_CRASH_STAGE").unwrap();
    if stage.starts_with("near tip") {
        // A batch up to 32 blocks below the tip, then 22 commits of one block.
        chain.tip.store(60, Ordering::Relaxed);
        assert!(matches!(task.step_batch(), IndexerPoll::Applied(28)));
        for height in 29..=50 {
            assert!(matches!(task.step_batch(), IndexerPoll::Applied(h) if h == height));
        }
        if stage == "near tip, stopped" {
            task.make_durable();
        }
        std::process::exit(0);
    }
    if stage == "uncommitted" {
        *chain.hook.lock().unwrap() = Some(Box::new(|height| {
            if height == 80 {
                // Exit without running database or transaction destructors.
                std::process::exit(0);
            }
        }));
        task.step_batch();
        panic!("catch-up did not reach the crash hook");
    }
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(_)));
    std::process::exit(0);
}

#[cfg(target_os = "linux")]
#[test]
fn abrupt_catchup_reopens_old_or_committed_checkpoint_and_resumes_all_rows() {
    for stage in ["uncommitted", "committed", "near tip", "near tip, stopped"] {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("crash.redb");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "task::batch_tests::abrupt_catchup_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("INDEXER_CRASH_INDEX", &path)
            .env("INDEXER_CRASH_STAGE", stage)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        let (store, _) = IndexerStore::open(&path).unwrap();
        let height = store.read_meta().unwrap().indexed_height;
        match stage {
            "uncommitted" => assert_eq!(height, 16),
            "near tip" => assert_eq!(height, 44),
            "near tip, stopped" => assert_eq!(height, 50),
            _ => assert!(height > 16),
        }
        let handle = IndexerHandle::with_store(store, height);
        let blocks = corpus();
        let mut task = IndexerTask::new(handle.clone(), Arc::new(Chain::new(&blocks)));
        while handle.indexed_height() < 200 {
            assert!(matches!(task.step_batch(), IndexerPoll::Applied(_)));
        }
        let (_tmp, reference, _chain, mut single) = setup(&blocks);
        for _ in &blocks {
            assert!(matches!(single.step(), IndexerPoll::Applied(_)));
        }
        super::task_mainnet_bench::assert_all_rows_equal(
            &reference.store().unwrap().test_snapshot(),
            &handle.store().unwrap().test_snapshot(),
        );
    }
}

#[test]
fn adaptive_byte_budget_commits_the_completed_large_block_prefix() {
    use ergo_indexer_types::PROTOCOL_GENESIS_BOX_IDS_MAINNET;
    use ergo_ser::input::{ContextExtension, Input, SpendingProof};
    let mut blocks = empty_blocks(600);
    let input = Input {
        box_id: Digest32::from_bytes(PROTOCOL_GENESIS_BOX_IDS_MAINNET[0]),
        spending_proof: SpendingProof::new(vec![0; 65000], ContextExtension::empty()).unwrap(),
    };
    // Each synthetic block serializes slightly over 8 MiB. Budget accounting
    // includes proofs; input identities isolate batching from spend lookup.
    for block in &mut blocks[..6] {
        block.transactions = vec![Transaction {
            inputs: vec![input.clone(); 130],
            data_inputs: vec![],
            output_candidates: vec![],
        }];
    }
    let (_tmp, handle, _chain, mut task) = setup(&blocks);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(4)));
    assert_eq!(
        handle.store().unwrap().read_meta().unwrap().indexed_height,
        4
    );
}

#[test]
fn adaptive_time_budget_includes_later_block_loading_and_keeps_the_prefix() {
    let blocks = empty_blocks(600);
    let (_tmp, handle, chain, mut task) = setup(&blocks);
    *chain.hook.lock().unwrap() = Some(Box::new(|height| match height {
        2 => std::thread::sleep(Duration::from_millis(100)),
        3 => std::thread::sleep(CATCHUP_TIME_BUDGET),
        _ => {}
    }));
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(2)));
    assert_eq!(handle.indexed_height(), 2);
}

const SYNC_CACHE: usize = 2 << 20;
const TIP_CACHE: usize = 1 << 20;

/// An index of 40 blocks that was opened with the page cache for a sync.
fn synced_index(
    cache: ergo_state::CacheBudget,
) -> (
    tempfile::TempDir,
    IndexerHandle,
    Arc<Chain>,
    IndexerTask<Chain>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let config = crate::IndexerConfig {
        enabled: true,
        ..Default::default()
    };
    let handle = IndexerHandle::boot_with_cache(&config, tmp.path(), cache, None).unwrap();
    let chain = Arc::new(Chain::new(&corpus()[..40]));
    chain.best_header_tip.store(40, Ordering::Relaxed);
    let mut task = IndexerTask::new(handle.clone(), chain.clone());
    while !matches!(task.step_batch(), IndexerPoll::Idle) {}
    assert_eq!(handle.status(), IndexerStatus::CaughtUp);
    (tmp, handle, chain, task)
}

fn cache_of(handle: &IndexerHandle) -> usize {
    handle.store().unwrap().redb_cache_capacity_bytes()
}

const BUDGET: ergo_state::CacheBudget = ergo_state::CacheBudget {
    syncing: SYNC_CACHE,
    at_tip: TIP_CACHE,
};

#[test]
fn an_index_at_the_tip_gets_the_small_cache_once_and_goes_on() {
    let (tmp, handle, chain, mut task) = synced_index(BUDGET);
    let before = handle.store().unwrap().read_meta().unwrap();

    // Not long enough at the tip, then headers of blocks still to come.
    task.shrink_cache_at_tip(Duration::from_secs(600)).unwrap();
    assert_eq!(cache_of(&handle), SYNC_CACHE);
    chain.best_header_tip.store(1_000, Ordering::Relaxed);
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), SYNC_CACHE);

    chain.best_header_tip.store(40, Ordering::Relaxed);
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), TIP_CACHE);
    assert!(task.at_tip.is_none());
    let store = handle.store().unwrap();
    assert_eq!(store.read_meta().unwrap(), before);
    // The file is locked again.
    assert!(redb::Database::open(tmp.path().join("indexer.redb")).is_err());

    // The next block is indexed as before.
    let next = corpus()[40].clone();
    chain.headers.lock().unwrap().push(next.header_id);
    chain.blocks.lock().unwrap().insert(next.header_id, next);
    chain.tip.store(41, Ordering::Relaxed);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(41)));
    assert_eq!(store.read_meta().unwrap().indexed_height, 41);
}

#[test]
fn an_empty_index_keeps_the_cache_for_the_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let config = crate::IndexerConfig {
        enabled: true,
        ..Default::default()
    };
    let handle = IndexerHandle::boot_with_cache(&config, tmp.path(), BUDGET, None).unwrap();
    let mut task = IndexerTask::new(handle.clone(), Arc::new(Chain::new(&[])));
    assert!(matches!(task.step_batch(), IndexerPoll::Idle));
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), SYNC_CACHE);
    assert!(task.at_tip.unwrap().since.is_none());
}

#[test]
fn many_missed_blocks_start_the_time_at_the_tip_again() {
    let (_tmp, _handle, chain, mut task) = synced_index(BUDGET);
    task.shrink_cache_at_tip(Duration::from_secs(600)).unwrap();
    // A few new blocks belong to the time at the tip.
    chain.best_header_tip.store(43, Ordering::Relaxed);
    task.restart_tip_timer_if_behind();
    assert!(task.at_tip.as_ref().unwrap().since.is_some());
    chain.best_header_tip.store(1_000, Ordering::Relaxed);
    task.restart_tip_timer_if_behind();
    assert!(task.at_tip.as_ref().unwrap().since.is_none());
}

#[test]
fn the_cache_stays_while_a_query_reads() {
    let (_tmp, handle, _chain, mut task) = synced_index(BUDGET);
    let reader = handle.store().unwrap().page_reader().unwrap();
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), SYNC_CACHE);
    assert_eq!(reader.read_meta().unwrap().indexed_height, 40);
    drop(reader);
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), TIP_CACHE);
}

#[test]
fn the_cache_can_reopen_after_the_last_request_reader_drops() {
    let (_tmp, handle, _chain, mut task) = synced_index(BUDGET);
    let request = handle.request_view().unwrap();
    let worker = request.clone();
    let tip = worker.indexed_tip().unwrap();
    drop(request);
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), SYNC_CACHE);
    assert_eq!(worker.indexed_tip().unwrap(), tip);
    drop(worker);
    let queued = handle.request_view().unwrap();
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert_eq!(cache_of(&handle), TIP_CACHE);
    assert_eq!(queued.indexed_tip().unwrap(), tip);
}

#[test]
fn a_cache_size_of_the_operator_stays() {
    let (_tmp, handle, _chain, mut task) = synced_index(ergo_state::CacheBudget::fixed(3 << 20));
    let store = handle.store().unwrap();
    task.shrink_cache_at_tip(Duration::ZERO).unwrap();
    assert!(Arc::ptr_eq(&store, &handle.store().unwrap()));
    assert_eq!(cache_of(&handle), 3 << 20);
}

#[test]
fn an_index_that_does_not_open_again_halts_and_reports_it() {
    let (tmp, handle, _chain, mut task) = synced_index(BUDGET);
    let path = tmp.path().join("indexer.redb");
    let moved = tmp.path().join("moved.redb");
    std::fs::rename(&path, &moved).unwrap();
    std::fs::create_dir(&path).unwrap();
    task.at_tip_cache_after = Duration::ZERO;
    let lost = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&lost);
    task.on_database_lost(move || seen.store(true, Ordering::Release))
        .run(Arc::new(AtomicBool::new(false)), Duration::ZERO);
    assert!(lost.load(Ordering::Acquire));
    assert!(matches!(handle.status(), IndexerStatus::Halted(_)));
    assert!(handle.store().is_none());
    // Nothing is lost and the closed file is complete.
    let (store, _) = IndexerStore::open(&moved).unwrap();
    assert_eq!(store.read_meta().unwrap().indexed_height, 40);
}

#[test]
fn near_the_tip_one_commit_in_a_few_is_durable() {
    let blocks = empty_blocks(100);
    let (_tmp, _handle, chain, mut task) = setup(&blocks);
    let mut durable = vec![];
    for height in 1..=100 {
        chain.tip.store(height, Ordering::Relaxed);
        assert!(matches!(task.step_batch(), IndexerPoll::Applied(h) if h == u64::from(height)));
        if task.not_durable == 0 {
            durable.push(height);
        }
    }
    assert_eq!(durable, [8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96]);
}

#[test]
fn a_block_without_a_next_one_gets_on_disk_after_a_while() {
    let blocks = empty_blocks(3);
    let (_tmp, handle, chain, mut task) = setup(&blocks);
    chain.tip.store(1, Ordering::Relaxed);
    assert!(matches!(task.step_batch(), IndexerPoll::Applied(1)));
    task.make_durable_if_overdue();
    assert_eq!(task.not_durable, 1);
    // The page cache was made smaller before, with its only flush.
    task.at_tip = None;
    task.durable_after = Duration::ZERO;
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&cancel);
    let worker = std::thread::spawn(move || task.run(stop, Duration::ZERO));
    // Each new block again, and before the thread stops.
    for height in 1..=3 {
        chain.tip.store(height, Ordering::Relaxed);
        let started = Instant::now();
        while chain.flushes.load(Ordering::Relaxed) < height {
            assert!(started.elapsed() < Duration::from_secs(20), "no flush");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    cancel.store(true, Ordering::Release);
    worker.join().unwrap();
    assert_eq!(handle.indexed_height(), 3);
    assert_eq!(chain.flushes.load(Ordering::Relaxed), 3);
}
