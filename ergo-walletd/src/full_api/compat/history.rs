//! The bytes of the wallet's past transactions.
//!
//! The wallet keeps which transactions concern it, not their bytes, so a
//! listing in the Scala shape asks the node for the blocks that hold them. The
//! client binds a block to its header, and the id is checked here. What has been
//! fetched stays in memory, so a client that polls its history costs the node
//! nothing, and listings at the same time ask for a block once.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use ergo_ser::transaction::read_transaction_with_id;
use ergo_wallet_service::{ChainBlock, ChainClient, ChainClientError, CommittedTip};
use parking_lot::{Condvar, Mutex};

use crate::chain_http::ask_patiently;
use crate::scala_error::ScalaError;

type Id = [u8; 32];
/// The bytes of transactions by id.
pub(super) type Fetched = HashMap<Id, Arc<[u8]>>;

/// Blocks asked for at the same time.
const PARALLEL: usize = 4;
/// Tries for one block while the node's tip moves.
const TRIES: usize = 5;
/// How long one listing waits for a node that limits its requests. What was
/// fetched until then is kept, so the next listing gets further.
const PATIENCE: Duration = Duration::from_secs(60);
/// Bytes of transactions kept in memory.
const KEPT_BYTES: usize = 64 * 1024 * 1024;

/// A transaction and where it is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Wanted {
    pub id: Id,
    pub height: u32,
}

#[derive(Default)]
struct Kept {
    by_id: HashMap<Id, Arc<[u8]>>,
    oldest_first: VecDeque<Id>,
    bytes: usize,
}

impl Kept {
    fn insert(&mut self, id: Id, bytes: Arc<[u8]>) {
        self.bytes += bytes.len();
        if let Some(former) = self.by_id.insert(id, bytes) {
            self.bytes -= former.len();
            return;
        }
        self.oldest_first.push_back(id);
        while self.bytes > KEPT_BYTES {
            let Some(oldest) = self.oldest_first.pop_front() else {
                return;
            };
            if let Some(dropped) = self.by_id.remove(&oldest) {
                self.bytes -= dropped.len();
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct History {
    kept: Mutex<Kept>,
    /// Heights that a listing is asking for now.
    asked: Mutex<HashSet<u32>>,
    answered: Condvar,
}

/// The right to ask for a block; its end lets the listings that wait go on.
struct Asking<'a> {
    history: &'a History,
    height: u32,
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.history.asked.lock().remove(&self.height);
        self.history.answered.notify_all();
    }
}

impl History {
    /// The bytes of every wanted transaction, or an error: a listing with
    /// holes would look complete. Blocks, so call it off the async workers.
    pub(crate) fn fetch(
        &self,
        chain: &dyn ChainClient,
        wanted: &[Wanted],
    ) -> Result<Fetched, ScalaError> {
        let mut found = HashMap::new();
        let mut missing: BTreeMap<u32, Vec<Id>> = BTreeMap::new();
        {
            let kept = self.kept.lock();
            for Wanted { id, height } in wanted {
                match kept.by_id.get(id) {
                    Some(bytes) => {
                        found.insert(*id, bytes.clone());
                    }
                    None => missing.entry(*height).or_default().push(*id),
                }
            }
        }
        if missing.is_empty() {
            return Ok(found);
        }
        let node = Node::new(chain)?;
        let queue = Mutex::new(missing.into_iter());
        let fetched = Mutex::new(Ok(Fetched::new()));
        std::thread::scope(|scope| {
            for _ in 0..PARALLEL {
                let work = || loop {
                    if fetched.lock().is_err() {
                        return;
                    }
                    let Some((height, ids)) = queue.lock().next() else {
                        return;
                    };
                    let block = self.block(&node, height, &ids);
                    let mut fetched = fetched.lock();
                    match (block, fetched.as_mut()) {
                        (Ok(block), Ok(all)) => all.extend(block),
                        (Err(error), Ok(_)) => *fetched = Err(error),
                        _ => {}
                    }
                };
                // Reading a transaction can take a deep stack.
                let worker =
                    std::thread::Builder::new().stack_size(crate::DECODE_THREAD_STACK_BYTES);
                if let Err(error) = worker.spawn_scoped(scope, work) {
                    tracing::warn!(%error, "no thread for the wallet's history");
                }
            }
        });
        found.extend(fetched.into_inner()?);
        if wanted.iter().any(|wanted| !found.contains_key(&wanted.id)) {
            return Err(ScalaError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "node_unavailable",
                "Not all transactions of the wallet could be read. Try again",
            ));
        }
        Ok(found)
    }

    /// The wanted transactions of one block, asked for by one listing at a
    /// time: the others find them in memory.
    fn block(&self, node: &Node<'_>, height: u32, ids: &[Id]) -> Result<Fetched, ScalaError> {
        let expired = || unavailable(format!("The wallet timed out waiting for block {height}"));
        let mut asked = self.asked.lock();
        while asked.contains(&height) {
            if self.answered.wait_until(&mut asked, node.until).timed_out() {
                return Err(expired());
            }
        }
        {
            let kept = self.kept.lock();
            let kept = ids
                .iter()
                .map(|id| Some((*id, kept.by_id.get(id)?.clone())));
            if let Some(all) = kept.collect::<Option<Fetched>>() {
                return Ok(all);
            }
        }
        // A previous fetch may have failed, or another worker might have
        // exhausted the listing's time while this height was queued.
        if Instant::now() >= node.until {
            return Err(expired());
        }
        asked.insert(height);
        drop(asked);
        let _asking = Asking {
            history: self,
            height,
        };
        let block = node.transactions_of(height, ids)?;
        let mut kept = self.kept.lock();
        for (id, bytes) in &block {
            kept.insert(*id, bytes.clone());
        }
        Ok(block)
    }
}

fn unavailable(detail: String) -> ScalaError {
    ScalaError::new(StatusCode::SERVICE_UNAVAILABLE, "node_unavailable", detail)
}

/// The node during one listing.
struct Node<'a> {
    chain: &'a dyn ChainClient,
    /// Asked for once, and again only when the node has moved on.
    tip: Mutex<CommittedTip>,
    until: Instant,
}

impl<'a> Node<'a> {
    fn new(chain: &'a dyn ChainClient) -> Result<Self, ScalaError> {
        let until = Instant::now() + PATIENCE;
        let tip = ask_patiently(until, || chain.committed_tip()).map_err(|error| {
            tracing::warn!(%error, "the node gave no tip for the wallet's history");
            unavailable("The node did not say which block is its last".to_owned())
        })?;
        Ok(Self {
            chain,
            tip: Mutex::new(tip),
            until,
        })
    }

    fn expired() -> ChainClientError {
        ChainClientError::Timeout("the wallet history request timed out".into())
    }

    /// A wait for another worker or a retry can use the last of our time.
    fn ask<T>(
        &self,
        mut request: impl FnMut() -> Result<T, ChainClientError>,
    ) -> Result<T, ChainClientError> {
        ask_patiently(self.until, || {
            if Instant::now() >= self.until {
                return Err(Self::expired());
            }
            request()
        })
    }

    fn block(&self, height: u32) -> Result<ChainBlock, ChainClientError> {
        let mut tried = 0;
        loop {
            let tip = self
                .tip
                .try_lock_until(self.until)
                .ok_or_else(Self::expired)?
                .clone();
            match self.ask(|| self.chain.block_at(height, tip.clone())) {
                Err(error @ (ChainClientError::StaleTip { .. } | ChainClientError::Conflict))
                    if tried < TRIES =>
                {
                    tracing::debug!(height, %error, "asking for the block again");
                    tried += 1;
                    let wait = Duration::from_millis(100 << tried);
                    if Instant::now() + wait >= self.until {
                        return Err(error);
                    }
                    std::thread::sleep(wait);
                    let mut current = self
                        .tip
                        .try_lock_until(self.until)
                        .ok_or_else(Self::expired)?;
                    // Another worker may have asked already.
                    if *current == tip {
                        *current = self.ask(|| self.chain.committed_tip())?;
                    }
                }
                answer => return answer,
            }
        }
    }

    fn transactions_of(&self, height: u32, ids: &[Id]) -> Result<Fetched, ScalaError> {
        let block = self.block(height).map_err(|error| {
            tracing::warn!(height, %error, "the node gave no block for the wallet's history");
            unavailable(match error {
                ChainClientError::HistoryPruned { .. } => format!(
                    "The node no longer has block {height}, which holds a transaction of this \
                     wallet"
                ),
                ChainClientError::Overloaded { .. } => format!(
                    "The node limits the requests of this wallet and has not given block {height} \
                     yet. Try again: the blocks before it need no new request"
                ),
                _ => format!(
                    "The node did not give block {height}, which holds a transaction of this \
                     wallet"
                ),
            })
        })?;
        ids.iter()
            .map(|id| {
                block
                    .transactions
                    .iter()
                    .find(|transaction| transaction.tx_id == *id)
                    .and_then(|transaction| transaction.bytes.as_deref())
                    .filter(|bytes| read_transaction_with_id(bytes, id).is_ok())
                    .map(|bytes| (*id, Arc::from(bytes)))
                    .ok_or_else(|| {
                        unavailable(format!(
                            "Block {height} of the node does not hold transaction {}",
                            hex::encode(id)
                        ))
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::input::{ContextExtension, Input, SpendingProof};
    use ergo_ser::transaction::{transaction_id, write_transaction, Transaction};
    use ergo_wallet_service::{
        BlocksSinceRequest, BlocksSinceResponse, ChainSnapshot, ChainTransaction, SubmitRequest,
        SubmitResponse, UtxoLookup,
    };

    use super::*;

    // ----- helpers -----

    /// A transaction without outputs that spends box `n`, and its id.
    fn transaction(n: u8) -> (Id, Vec<u8>) {
        let tx = Transaction {
            inputs: vec![Input {
                box_id: ergo_primitives::digest::Digest32::from_bytes([n; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        (*transaction_id(&tx).unwrap().as_bytes(), w.result())
    }

    /// A node with one transaction in each block. It refuses the first
    /// `limited` requests for a block, and has moved on after `moved` blocks.
    #[derive(Default)]
    struct Chain {
        limited: u32,
        moved: Option<u32>,
        /// How long a block takes.
        slow: Duration,
        /// In every block in the place of its own transaction.
        other: Option<(Id, Vec<u8>)>,
        tips: AtomicU32,
        blocks: AtomicU32,
    }

    impl ChainClient for Chain {
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            let asked = self.tips.fetch_add(1, Ordering::SeqCst);
            Ok(CommittedTip::new(100 + asked, [1; 32]))
        }

        fn block_at(&self, height: u32, tip: CommittedTip) -> Result<ChainBlock, ChainClientError> {
            let asked = self.blocks.fetch_add(1, Ordering::SeqCst);
            if asked < self.limited {
                return Err(ChainClientError::Overloaded {
                    detail: String::new(),
                    retry_after: Some(Duration::from_millis(300)),
                });
            }
            if self.moved.is_some_and(|moved| asked >= moved) && tip.height == 100 {
                return Err(ChainClientError::Conflict);
            }
            std::thread::sleep(self.slow);
            let own = || transaction(height as u8);
            let (tx_id, bytes) = self.other.clone().unwrap_or_else(own);
            Ok(ChainBlock {
                block_id: [2; 32],
                height,
                parent_id: [3; 32],
                header_bytes: vec![],
                transactions: vec![ChainTransaction {
                    tx_id,
                    inputs: vec![],
                    outputs: vec![],
                    bytes: Some(bytes),
                }],
            })
        }

        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }

        fn blocks_since(
            &self,
            _: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }

        fn lookup_utxo(&self, _: Id, _: CommittedTip) -> Result<UtxoLookup, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }

        fn submit(&self, _: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }
    }

    fn listing(blocks: u32) -> Vec<Wanted> {
        (1..=blocks)
            .map(|height| Wanted {
                id: transaction(height as u8).0,
                height,
            })
            .collect()
    }

    // ----- blocks -----

    /// A client that gave up on a long listing asks again while the first one
    /// still runs.
    #[test]
    fn listings_at_the_same_time_ask_for_a_block_once() {
        let chain = Chain {
            slow: Duration::from_millis(20),
            ..Chain::default()
        };
        let history = History::default();
        std::thread::scope(|scope| {
            for blocks in [12, 12, 8] {
                let (history, chain) = (&history, &chain);
                scope.spawn(move || {
                    let found = history.fetch(chain, &listing(blocks)).ok().unwrap();
                    assert_eq!(found.len(), blocks as usize);
                });
            }
        });
        assert_eq!(chain.blocks.load(Ordering::SeqCst), 12);
        assert!(history.asked.lock().is_empty());
    }

    /// A listing that fails does not leave the others waiting.
    #[test]
    fn a_refused_block_is_asked_for_again() {
        let chain = Chain {
            limited: 1,
            ..Chain::default()
        };
        let history = History::default();
        let node = Node {
            until: Instant::now() + Duration::from_millis(150),
            ..Node::new(&chain).unwrap()
        };
        let ids = [transaction(1).0];
        assert!(history.block(&node, 1, &ids).is_err());
        assert!(history.asked.lock().is_empty());
        let next = Node::new(&chain).unwrap();
        assert!(history.block(&next, 1, &ids).is_ok());
        assert_eq!(chain.blocks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_history_waiter_times_out_without_starting_a_second_fetch() {
        let history = History::default();
        let chain = Chain::default();
        let id = transaction(1).0;
        history.asked.lock().insert(1);
        let owner = Asking {
            history: &history,
            height: 1,
        };
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let (history, chain) = (&history, &chain);
            scope.spawn(move || {
                let node = Node {
                    until: Instant::now() + Duration::from_millis(50),
                    ..Node::new(chain).unwrap()
                };
                tx.send(history.block(&node, 1, &[id])).unwrap();
            });
            // Release the owner even if the waiter missed its deadline.
            let answer = rx.recv_timeout(Duration::from_secs(3));
            assert!(history.asked.lock().contains(&1));
            drop(owner);
            let err = answer.unwrap().unwrap_err();
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        });
        assert_eq!(chain.blocks.load(Ordering::SeqCst), 0);
        assert!(history.asked.lock().is_empty());
    }

    #[test]
    fn a_listing_past_its_deadline_neither_claims_a_height_nor_retries() {
        let chain = Chain::default();
        let history = History::default();
        let node = Node {
            until: Instant::now(),
            ..Node::new(&chain).unwrap()
        };
        assert!(history.block(&node, 1, &[transaction(1).0]).is_err());
        assert!(matches!(node.block(1), Err(ChainClientError::Timeout(_))));
        assert!(history.asked.lock().is_empty());
        assert_eq!(chain.blocks.load(Ordering::SeqCst), 0);
    }

    /// What is shown is the reading that has the id the block commits to: for a
    /// script that is written back in another form than it was sent in, and for
    /// one of a version that the newest script version does not read.
    #[test]
    fn a_transaction_is_read_as_its_block_reads_it() {
        for tree in ["0b09d801d701007fd17201", "0c09d1c77d2f3d38da6410"] {
            let bytes = hex::decode(format!("0000000101{tree}010000")).unwrap();
            let mut reader =
                ergo_primitives::reader::VlqReader::new(&bytes).with_activated_script_version(1);
            let committed = ergo_ser::transaction::read_transaction(&mut reader).unwrap();
            let id = *transaction_id(&committed).unwrap().as_bytes();
            let chain = Chain {
                other: Some((id, bytes)),
                ..Chain::default()
            };
            let wanted = [Wanted { id, height: 1 }];
            let found = History::default().fetch(&chain, &wanted).ok().unwrap();
            let entry = ergo_wallet_protocol::scala::types::WalletTransactionEntry {
                tx_id: hex::encode(id),
                block_height: 1,
                block_id: String::new(),
                wallet_outputs: vec![],
                wallet_inputs: vec![],
                scan_ids: vec![10],
            };
            let network = ergo_ser::address::NetworkPrefix::Mainnet;
            let shown =
                super::super::transactions::wallet_transaction(entry, &found[&id], 1, network);
            let shown = serde_json::to_value(shown.ok().unwrap()).unwrap();
            let expected = ergo_rest_json::encode::transaction(&committed).unwrap();
            assert_eq!(shown["id"], expected.id);
            assert_eq!(shown["size"], expected.size);
            assert_eq!(
                shown["outputs"][0]["ergoTree"],
                expected.outputs[0].ergo_tree
            );
        }
        // Bytes with another id than the block names are not shown.
        let chain = Chain {
            other: Some(([5; 32], transaction(1).1)),
            ..Chain::default()
        };
        let wanted = [Wanted {
            id: [5; 32],
            height: 1,
        }];
        assert!(History::default().fetch(&chain, &wanted).is_err());
    }

    // ----- the node's limits -----

    #[test]
    fn a_node_that_limits_its_requests_is_asked_again() {
        let chain = Chain {
            limited: 6,
            ..Chain::default()
        };
        let history = History::default();
        let started = Instant::now();
        let found = history.fetch(&chain, &listing(9)).ok().unwrap();
        assert_eq!(found.len(), 9);
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(chain.blocks.load(Ordering::SeqCst), 9 + 6);
        assert_eq!(chain.tips.load(Ordering::SeqCst), 1, "one tip a listing");

        // From memory.
        history.fetch(&chain, &listing(9)).ok().unwrap();
        assert_eq!(chain.blocks.load(Ordering::SeqCst), 9 + 6);
        assert_eq!(chain.tips.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_new_tip_is_asked_for_once() {
        let chain = Chain {
            moved: Some(3),
            ..Chain::default()
        };
        let found = History::default().fetch(&chain, &listing(9)).ok().unwrap();
        assert_eq!(found.len(), 9);
        assert_eq!(chain.tips.load(Ordering::SeqCst), 2);
    }

    /// Waiting ends where the patience ends, not after a number of refusals.
    #[test]
    fn a_wait_has_an_end() {
        let refuse = |after| {
            move || -> Result<(), _> {
                Err(ChainClientError::Overloaded {
                    detail: String::new(),
                    retry_after: Some(Duration::from_secs(after)),
                })
            }
        };
        let started = Instant::now();
        ask_patiently(started + Duration::from_millis(100), refuse(1)).unwrap_err();
        assert!(started.elapsed() < Duration::from_millis(100));
        // An absurd `Retry-After` counts as the longest wait.
        let mut asked = 0;
        ask_patiently(Instant::now() + Duration::from_secs(6), || {
            asked += 1;
            if asked == 1 {
                refuse(1_000_000)()
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}
