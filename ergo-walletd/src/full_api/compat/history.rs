//! The bytes of the wallet's past transactions.
//!
//! The wallet keeps which transactions concern it, not their bytes, so a
//! listing in the Scala shape asks the node for the blocks that hold them. The
//! client binds a block to its header, and the id is checked here. What has been fetched stays in
//! memory, so a client that polls its history costs the node nothing.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use ergo_wallet_service::{ChainBlock, ChainClient, ChainClientError, CommittedTip};
use parking_lot::Mutex;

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
                    let block = node.fetch_from_block(height, &ids);
                    if let Ok(block) = &block {
                        let mut kept = self.kept.lock();
                        for (id, bytes) in block {
                            kept.insert(*id, bytes.clone());
                        }
                    }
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

    fn block(&self, height: u32) -> Result<ChainBlock, ChainClientError> {
        let mut tried = 0;
        loop {
            let tip = self.tip.lock().clone();
            match ask_patiently(self.until, || self.chain.block_at(height, tip.clone())) {
                Err(error @ (ChainClientError::StaleTip { .. } | ChainClientError::Conflict))
                    if tried < TRIES =>
                {
                    tracing::debug!(height, %error, "asking for the block again");
                    tried += 1;
                    std::thread::sleep(Duration::from_millis(100 << tried));
                    let mut current = self.tip.lock();
                    // Another worker may have asked already.
                    if *current == tip {
                        *current = ask_patiently(self.until, || self.chain.committed_tip())?;
                    }
                }
                answer => return answer,
            }
        }
    }

    fn fetch_from_block(&self, height: u32, ids: &[Id]) -> Result<Fetched, ScalaError> {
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
                    .filter(|bytes| {
                        super::transactions::id_of(bytes).is_ok_and(|actual| actual == *id)
                    })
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
    use ergo_ser::transaction::{write_transaction, Transaction};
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
        let bytes = w.result();
        (super::super::transactions::id_of(&bytes).unwrap(), bytes)
    }

    /// A node with one transaction in each block. It refuses the first
    /// `limited` requests for a block, and has moved on after `moved` blocks.
    #[derive(Default)]
    struct Chain {
        limited: u32,
        moved: Option<u32>,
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
            let (tx_id, bytes) = transaction(height as u8);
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
