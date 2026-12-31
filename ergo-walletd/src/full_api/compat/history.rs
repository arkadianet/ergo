//! The bytes of the wallet's past transactions.
//!
//! The wallet keeps which transactions concern it, not their bytes, so a
//! listing in the Scala shape asks the node for the blocks that hold them. The
//! client binds a block to its header, and the id is checked here. What has been fetched stays in
//! memory, so a client that polls its history costs the node nothing.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use axum::http::StatusCode;
use ergo_wallet_service::{ChainClient, ChainClientError};
use parking_lot::Mutex;

use crate::scala_error::ScalaError;

type Id = [u8; 32];
/// The bytes of transactions by id.
pub(super) type Fetched = HashMap<Id, Arc<[u8]>>;

/// Blocks asked for at the same time.
const PARALLEL: usize = 4;
/// Tries for one block while the node is busy or its tip moves.
const TRIES: usize = 5;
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
                    let block = from_block(chain, height, &ids);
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

fn from_block(chain: &dyn ChainClient, height: u32, ids: &[Id]) -> Result<Fetched, ScalaError> {
    let unavailable = |detail: String| {
        ScalaError::new(StatusCode::SERVICE_UNAVAILABLE, "node_unavailable", detail)
    };
    let mut tried = 0;
    let block = loop {
        match chain
            .committed_tip()
            .and_then(|tip| chain.block_at(height, tip))
        {
            Ok(block) => break block,
            Err(ChainClientError::HistoryPruned { .. }) => {
                return Err(unavailable(format!(
                    "The node no longer has block {height}, which holds a transaction of this \
                     wallet"
                )))
            }
            Err(
                error @ (ChainClientError::StaleTip { .. }
                | ChainClientError::Conflict
                | ChainClientError::Overloaded(_)),
            ) if tried < TRIES => {
                tracing::debug!(height, %error, "asking for the block again");
                tried += 1;
                std::thread::sleep(std::time::Duration::from_millis(100 << tried));
            }
            Err(error) => {
                tracing::warn!(height, %error, "the node gave no block for the wallet's history");
                return Err(unavailable(format!(
                    "The node did not give block {height}, which holds a transaction of this \
                     wallet"
                )));
            }
        }
    };
    ids.iter()
        .map(|id| {
            block
                .transactions
                .iter()
                .find(|transaction| transaction.tx_id == *id)
                .and_then(|transaction| transaction.bytes.as_deref())
                .filter(|bytes| super::transactions::id_of(bytes).is_ok_and(|actual| actual == *id))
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
