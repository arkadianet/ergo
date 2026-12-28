use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::transaction::{read_transaction, write_transaction_preserving_extension_encodings};
use ergo_state::store::StateError;
use ergo_wallet_protocol::chain as wire;
use ergo_wallet_service::engine::SigningView;
use ergo_wallet_service::ChainClientError;

use super::InProcessChainClient;

pub(super) struct SpendingProvider {
    pub snapshot: crate::snapshot::SnapshotHandle,
    pub min_relay_fee_nano_erg: u64,
    pub max_tx_size_bytes: usize,
    pub private_queue: Option<Arc<ergo_mining::private_queue::PrivateTransactionQueue>>,
    pub encodings: parking_lot::Mutex<EncodingCache>,
}

/// What a caller tracks, decoded from a [`wire::SpendingContextRequest`].
#[derive(Default)]
struct SpendingHints {
    /// The caller's own boxes: their pool spends must be listed.
    box_ids: HashSet<Digest32>,
    /// Trees the caller's own outputs pay to: pool spends of pool outputs to
    /// them must be listed.
    trees: HashSet<Vec<u8>>,
    /// Boxes the caller's scans track: their pool spends are listed when
    /// their connected group fits.
    scan_box_ids: HashSet<Digest32>,
    /// Trees the caller's scans match: pool outputs to them are listed when
    /// their connected group fits.
    scan_trees: HashSet<Vec<u8>>,
}

impl SpendingHints {
    /// Decodes the entries of a request the API has already validated.
    fn from_wire(request: &wire::SpendingContextRequest) -> Result<Self, ChainClientError> {
        fn invalid<E>(_: E) -> ChainClientError {
            ChainClientError::Protocol("invalid spending context request".into())
        }
        fn ids(entries: &[String]) -> Result<HashSet<Digest32>, ChainClientError> {
            let mut ids = HashSet::with_capacity(entries.len());
            for id in entries {
                let mut bytes = [0u8; 32];
                hex::decode_to_slice(id, &mut bytes).map_err(invalid)?;
                ids.insert(Digest32::from_bytes(bytes));
            }
            Ok(ids)
        }
        fn trees(entries: &[String]) -> Result<HashSet<Vec<u8>>, ChainClientError> {
            entries
                .iter()
                .map(|tree| hex::decode(tree).map_err(invalid))
                .collect()
        }
        Ok(Self {
            box_ids: ids(&request.relevant_box_ids)?,
            trees: trees(&request.relevant_trees)?,
            scan_box_ids: ids(&request.relevant_scan_box_ids)?,
            scan_trees: trees(&request.relevant_scan_trees)?,
        })
    }

    fn names_box(&self, id: &Digest32) -> bool {
        self.box_ids.contains(id) || self.scan_box_ids.contains(id)
    }

    fn names_tree(&self, tree: &[u8]) -> bool {
        self.trees.contains(tree) || self.scan_trees.contains(tree)
    }
}

/// The node's own encoding of the pool transactions the last context listed.
///
/// An entry is reused while the pool holds the same received bytes. The cache
/// keeps a reference to those bytes, so a matching pointer always means the
/// same allocation and contents. It holds only the transactions of the last
/// context, which the wire budget bounds.
#[derive(Default)]
pub(super) struct EncodingCache {
    entries: HashMap<Digest32, CachedEncoding>,
}

struct CachedEncoding {
    received: Arc<[u8]>,
    encoded: Arc<[u8]>,
}

impl EncodingCache {
    /// The node's encoding of each of `txs`, in order. Afterwards the cache
    /// holds exactly these transactions.
    fn encode(&mut self, txs: &[&PoolEntry]) -> Vec<Arc<[u8]>> {
        let mut next = HashMap::with_capacity(txs.len());
        let encoded = txs
            .iter()
            .map(|(id, received)| {
                let encoded = match self.entries.remove(id) {
                    Some(cached) if Arc::ptr_eq(&cached.received, received) => cached.encoded,
                    _ => node_encoding(received),
                };
                next.insert(
                    *id,
                    CachedEncoding {
                        received: received.clone(),
                        encoded: encoded.clone(),
                    },
                );
                encoded
            })
            .collect();
        self.entries = next;
        encoded
    }
}

/// A pool transaction as this node writes it. The received encoding may
/// differ from the node's own while the transaction id, signed bytes and box
/// ids are the same, so a receiver that checks the encoding against its own
/// writer accepts this form. Bytes that do not read back as one transaction
/// are returned unchanged.
fn node_encoding(received: &Arc<[u8]>) -> Arc<[u8]> {
    let mut reader = VlqReader::new(received);
    let Ok(tx) = read_transaction(&mut reader) else {
        return received.clone();
    };
    if !reader.is_empty() {
        return received.clone();
    }
    let mut writer = VlqWriter::new();
    if write_transaction_preserving_extension_encodings(&mut writer, &tx).is_err() {
        return received.clone();
    }
    let bytes = writer.result();
    if bytes.as_slice() == received.as_ref() {
        received.clone()
    } else {
        Arc::from(bytes)
    }
}

/// Wire bytes one listed transaction costs: its hex and the JSON quotes and
/// separator.
fn listed_cost(bytes: &[u8]) -> usize {
    bytes.len().saturating_mul(2).saturating_add(4)
}

/// A pool transaction's id and received bytes.
type PoolEntry = (Digest32, Arc<[u8]>);

/// The pool maps a partial listing reads, borrowed from one publication.
struct PoolView<'a> {
    /// Transactions with their received bytes, in pool priority order.
    transactions: &'a [PoolEntry],
    /// Box id → the pool transaction spending it, for every pool input.
    inputs: &'a HashMap<Digest32, Digest32>,
    /// Box id → box, for every pool output.
    outputs: &'a HashMap<Digest32, ergo_ser::ergo_box::ErgoBox>,
}

impl<'a> PoolView<'a> {
    fn of(pool: &'a crate::snapshot::NodeSnapshot) -> Self {
        Self {
            transactions: &pool.pool_full_txs,
            inputs: &pool.pool_inputs,
            outputs: &pool.pool_outputs,
        }
    }
}

fn creator(output: &ergo_ser::ergo_box::ErgoBox) -> Digest32 {
    Digest32::from_bytes(*output.transaction_id.as_bytes())
}

/// The pool transactions to list for `hints` when the whole pool does not fit
/// `budget`, in pool priority order, or `None` when the required ones do not
/// fit.
///
/// Relevant transactions are those spending a hinted box, creating a hinted
/// box or an output to a hinted tree, and, transitively, those spending an
/// output of a relevant transaction.
///
/// Required transactions are those spending one of the caller's own boxes,
/// or a pool output to one of its own trees, with their relevant in-pool
/// ancestors. They are all listed or there is no partial listing: leaving one
/// out would show the caller's box, or its unconfirmed output, as unspent.
///
/// The other relevant transactions, scan matches included, follow in pool
/// priority order, parents before children; a required parent counts as
/// already listed. Each is listed only together with its group: every
/// unlisted relevant transaction connected to it through spent outputs, in
/// either direction, and only when the whole group fits. Otherwise the group
/// is left out together with its relevant descendants. So no
/// listed transaction spends an output of one that was left out, and an
/// output of a listed optional transaction is not spent by an unlisted
/// relevant one.
fn partial_listing<'a>(
    pool: &PoolView<'a>,
    hints: &SpendingHints,
    budget: usize,
) -> Option<Vec<&'a PoolEntry>> {
    let position: HashMap<Digest32, usize> = pool
        .transactions
        .iter()
        .enumerate()
        .map(|(index, (id, _))| (*id, index))
        .collect();
    // Pool spends of the caller's own boxes, confirmed or in the pool, and of
    // pool outputs to its own trees.
    let own_boxes = hints.box_ids.iter().chain(
        pool.outputs
            .iter()
            .filter(|(_, output)| hints.trees.contains(output.candidate.ergo_tree_bytes()))
            .map(|(box_id, _)| box_id),
    );
    let mut required_roots = HashSet::new();
    for box_id in own_boxes {
        if let Some(tx) = pool.inputs.get(box_id) {
            if !position.contains_key(tx) {
                return None;
            }
            required_roots.insert(*tx);
        }
    }

    let mut outputs_by_tx: HashMap<Digest32, Vec<Digest32>> = HashMap::new();
    let mut relevant = HashSet::new();
    let mut pending = Vec::new();
    let mut mark = |tx: Digest32, pending: &mut Vec<Digest32>| {
        if position.contains_key(&tx) && relevant.insert(tx) {
            pending.push(tx);
        }
    };
    for tx in &required_roots {
        mark(*tx, &mut pending);
    }
    for id in &hints.scan_box_ids {
        if let Some(tx) = pool.inputs.get(id) {
            mark(*tx, &mut pending);
        }
    }
    for (box_id, output) in pool.outputs.iter() {
        let tx = creator(output);
        outputs_by_tx.entry(tx).or_default().push(*box_id);
        if hints.names_box(box_id) || hints.names_tree(output.candidate.ergo_tree_bytes()) {
            mark(tx, &mut pending);
        }
    }
    while let Some(tx) = pending.pop() {
        for output in outputs_by_tx.get(&tx).into_iter().flatten() {
            if let Some(spender) = pool.inputs.get(output) {
                mark(*spender, &mut pending);
            }
        }
    }

    // Parent and child edges among the relevant transactions.
    let mut parents: HashMap<Digest32, HashSet<Digest32>> = HashMap::new();
    let mut children: HashMap<Digest32, Vec<Digest32>> = HashMap::new();
    for (box_id, spender) in pool.inputs.iter() {
        if !relevant.contains(spender) {
            continue;
        }
        let Some(parent) = pool.outputs.get(box_id).map(creator) else {
            continue;
        };
        if relevant.contains(&parent) && parents.entry(*spender).or_default().insert(parent) {
            children.entry(parent).or_default().push(*spender);
        }
    }

    // The required transactions and their relevant ancestors must all be
    // listed.
    let mut required = HashSet::new();
    let mut pending: Vec<Digest32> = required_roots.into_iter().collect();
    while let Some(tx) = pending.pop() {
        if required.insert(tx) {
            pending.extend(parents.get(&tx).into_iter().flatten().copied());
        }
    }
    let cost = |tx: &Digest32| listed_cost(&pool.transactions[position[tx]].1);
    let required_cost = required
        .iter()
        .fold(0usize, |total, tx| total.saturating_add(cost(tx)));
    let mut remaining = budget.checked_sub(required_cost)?;

    // Pool priority order, parents first. Required parents are already
    // listed, so only the other relevant parents are waited for.
    let mut waiting: HashMap<Digest32, usize> = relevant
        .iter()
        .filter(|tx| !required.contains(*tx))
        .map(|tx| {
            let open = parents.get(tx).map_or(0, |parents| {
                parents
                    .iter()
                    .filter(|parent| !required.contains(*parent))
                    .count()
            });
            (*tx, open)
        })
        .collect();
    let mut ready: std::collections::BinaryHeap<std::cmp::Reverse<usize>> = waiting
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(tx, _)| std::cmp::Reverse(position[tx]))
        .collect();
    let mut listed = required;
    let mut left_out = HashSet::new();
    while let Some(std::cmp::Reverse(index)) = ready.pop() {
        let tx = pool.transactions[index].0;
        if !listed.contains(&tx) && !left_out.contains(&tx) {
            match listing_group(
                tx, &parents, &children, &listed, &left_out, &cost, remaining,
            ) {
                Ok((group, group_cost)) => {
                    remaining -= group_cost;
                    listed.extend(group);
                }
                Err(reached) => {
                    // Every transaction the walk reached is connected to `tx`
                    // through unlisted relevant transactions, so its own
                    // group is the same one and cannot be listed later
                    // either: the room only shrinks and the left-out set only
                    // grows. They are left out now with their relevant
                    // descendants, so the group is walked once. A
                    // descendant already left out has its own descendants
                    // left out too.
                    let mut pending: Vec<Digest32> = reached.into_iter().collect();
                    while let Some(next) = pending.pop() {
                        if left_out.insert(next) {
                            pending.extend(children.get(&next).into_iter().flatten().copied());
                        }
                    }
                }
            }
        }
        for child in children.get(&tx).into_iter().flatten() {
            if let Some(count) = waiting.get_mut(child) {
                *count -= 1;
                if *count == 0 {
                    ready.push(std::cmp::Reverse(position[child]));
                }
            }
        }
    }
    Some(
        pool.transactions
            .iter()
            .filter(|(id, _)| listed.contains(id))
            .collect(),
    )
}

/// The transactions listed together with `tx`, and their cost, or, when
/// they do not fit `remaining` or one of them must stay out, the members the
/// walk reached before it stopped.
///
/// The group is `tx` with its relevant descendants and, for each member, the
/// relevant parents not yet listed, closed under both: every member's
/// descendants and unlisted parents are members. Listed transactions keep
/// all their relevant descendants listed, so the walk stops at them, and the
/// group is every unlisted relevant transaction connected to `tx` through
/// unlisted relevant transactions.
fn listing_group(
    tx: Digest32,
    parents: &HashMap<Digest32, HashSet<Digest32>>,
    children: &HashMap<Digest32, Vec<Digest32>>,
    listed: &HashSet<Digest32>,
    left_out: &HashSet<Digest32>,
    cost: &impl Fn(&Digest32) -> usize,
    remaining: usize,
) -> Result<(HashSet<Digest32>, usize), HashSet<Digest32>> {
    let mut group = HashSet::new();
    let mut group_cost = 0usize;
    let mut pending = vec![tx];
    while let Some(next) = pending.pop() {
        if listed.contains(&next) || !group.insert(next) {
            continue;
        }
        #[cfg(test)]
        tests::GROUP_VISITS.with(|visits| visits.set(visits.get() + 1));
        if left_out.contains(&next) {
            return Err(group);
        }
        group_cost = group_cost.saturating_add(cost(&next));
        if group_cost > remaining {
            return Err(group);
        }
        pending.extend(children.get(&next).into_iter().flatten().copied());
        pending.extend(parents.get(&next).into_iter().flatten().copied());
    }
    Ok((group, group_cost))
}

/// The pool transactions a context lists.
struct PoolListing {
    transactions: Vec<Arc<[u8]>>,
    /// Wire bytes the listed transactions cost.
    wire_bytes: usize,
    /// Whether the listing is the whole pool.
    complete: bool,
}

/// The pool transactions to list and whether they are the whole pool.
///
/// The whole pool is listed when it fits `budget`. Otherwise, with a request,
/// the relevant transactions are listed as [`partial_listing`] chooses them
/// and the context is marked incomplete; without one, or when the required
/// transactions do not fit, the context is over budget, as it always was.
fn pool_listing(
    provider: &SpendingProvider,
    pool: &crate::snapshot::NodeSnapshot,
    request: Option<&wire::SpendingContextRequest>,
    budget: usize,
) -> Result<PoolListing, ChainClientError> {
    let mut cache = provider.encodings.lock();
    // Received sizes decide whether the whole pool is tried, so an oversized
    // pool is never read or re-encoded just to be declined.
    let received = pool.pool_full_txs.iter().fold(0usize, |total, (_, bytes)| {
        total.saturating_add(listed_cost(bytes))
    });
    if received <= budget {
        let all = pool.pool_full_txs.iter().collect::<Vec<_>>();
        let encoded = cache.encode(&all);
        let used = total_cost(&encoded);
        if used <= budget {
            return Ok(PoolListing {
                transactions: encoded,
                wire_bytes: used,
                complete: true,
            });
        }
    }
    let Some(request) = request else {
        return Err(over_budget());
    };
    let hints = SpendingHints::from_wire(request)?;
    let chosen = partial_listing(&PoolView::of(pool), &hints, budget).ok_or_else(over_budget)?;
    let encoded = cache.encode(&chosen);
    let used = total_cost(&encoded);
    // The choice is made on received sizes; should the node's encoding of it
    // not fit, the context is unavailable rather than cut further.
    if used > budget {
        return Err(over_budget());
    }
    Ok(PoolListing {
        transactions: encoded,
        wire_bytes: used,
        complete: false,
    })
}

fn total_cost(transactions: &[Arc<[u8]>]) -> usize {
    transactions.iter().fold(0usize, |total, bytes| {
        total.saturating_add(listed_cost(bytes))
    })
}

pub(super) fn capture(
    client: &InProcessChainClient,
    request: Option<&wire::SpendingContextRequest>,
) -> Result<wire::SpendingContext, ChainClientError> {
    let provider = client
        .spending
        .as_ref()
        .ok_or(ChainClientError::Unsupported)?;
    let state = client.state.as_ref().ok_or(ChainClientError::Unsupported)?;
    let committed = client
        .reader
        .committed_snapshot()
        .map_err(|e| InProcessChainClient::state_error("spending snapshot", e))?
        .ok_or(ChainClientError::Unsupported)?;
    let settings = committed
        .validation_settings()
        .map_err(|e| InProcessChainClient::state_error("adopted settings", e))?;
    let view = super::super::chain_snapshot::ChainSnapshot::from_committed(
        committed,
        state.reemission_rules(),
    )
    .map_err(|e| match e {
        StateError::NoCommittedState => InProcessChainClient::no_block_yet(),
        e => InProcessChainClient::state_error("spending view", e),
    })?;
    let tip = view.tip();
    let pool = provider.snapshot.load_full();
    if pool.publication_sequence == 0
        || pool.tip.best_full_block.height != tip.height
        || pool.tip.best_full_block.header_id != hex::encode(tip.header_id)
    {
        return Err(ChainClientError::Unavailable(
            "mempool publication does not belong to the committed signing tip".into(),
        ));
    }
    // Charge the hex representation before allocating per-transaction strings.
    // The reserve covers fixed metadata, parameter names, settings and trees;
    // variable headers and reservations are charged separately below, and the
    // pool gets what remains.
    let mut wire_bytes = 256 * 1024usize;
    let headers = view
        .headers()
        .iter()
        .zip(view.header_ids())
        .map(|(header, id)| {
            let bytes = client.header_bytes(id)?;
            charge(
                &mut wire_bytes,
                bytes.len().saturating_mul(2).saturating_add(512),
            )?;
            Ok(wire::ChainHeader {
                height: header.height,
                header_id: hex::encode(id),
                parent_id: hex::encode(header.parent_id.as_bytes()),
                timestamp_unix_ms: header.timestamp,
                header_bytes: hex::encode(bytes),
            })
        })
        .collect::<Result<Vec<_>, ChainClientError>>()?;
    let p = view.active_params();
    let proposed_update = p.proposed_update.serialize();
    let activated_update = p.activated_update.serialize();
    let announced_settings = p.announced_settings.as_ref().map(|s| s.serialize());
    let adopted_settings = settings.update_from_initial.serialize();
    for bytes in [&proposed_update, &activated_update, &adopted_settings]
        .into_iter()
        .chain(announced_settings.as_ref())
    {
        charge(&mut wire_bytes, bytes.len().saturating_mul(2))?;
    }
    if let Some(rules) = view.reemission_rules() {
        charge(
            &mut wire_bytes,
            rules.pay_to_reemission_tree.len().saturating_mul(2),
        )?;
        if let Some(emission) = &rules.emission {
            charge(
                &mut wire_bytes,
                emission.emission_tree.len().saturating_mul(2),
            )?;
        }
    }
    let pre = &view.state_context().sigma_pre_header;
    let (private_queue_revision, private_reserved_inputs) = match provider.private_queue.as_ref() {
        Some(queue) => {
            let (revision, inputs) = queue.reservation_snapshot();
            charge(&mut wire_bytes, inputs.len().saturating_mul(67))?;
            (
                Some(revision),
                inputs.into_iter().map(hex::encode).collect(),
            )
        }
        None => (None, Vec::new()),
    };
    let listing = pool_listing(
        provider,
        &pool,
        request,
        wire::MAX_SPENDING_CONTEXT_BYTES.saturating_sub(wire_bytes),
    )?;
    charge(&mut wire_bytes, listing.wire_bytes)?;
    let reemission = view
        .reemission_rules()
        .map(|rules| wire::SpendingReemissionRules {
            check_rules: rules.check_rules,
            activation_height: rules.activation_height,
            reemission_token_id: hex::encode(rules.reemission_token_id),
            pay_to_reemission_tree: hex::encode(&rules.pay_to_reemission_tree),
            emission: rules.emission.as_ref().map(|emission| {
                let m = emission.monetary;
                wire::SpendingEmissionRules {
                    emission_nft_id: hex::encode(emission.emission_nft_id),
                    emission_tree: hex::encode(&emission.emission_tree),
                    monetary: wire::SpendingMonetaryParameters {
                        fixed_rate: m.fixed_rate,
                        fixed_rate_period: m.fixed_rate_period,
                        epoch_length: m.epoch_length,
                        one_epoch_reduction: m.one_epoch_reduction,
                        founders_initial_reward: m.founders_initial_reward,
                        miner_reward_delay: m.miner_reward_delay,
                    },
                }
            }),
        });
    client.ensure_tip_unchanged(&tip)?;
    Ok(wire::SpendingContext {
        version: wire::SPENDING_CONTEXT_VERSION,
        network: pool.info.network.clone(),
        tip: super::wire_tip(tip).map_err(|e| ChainClientError::Protocol(e.to_string()))?,
        headers,
        pre_header: wire::SpendingPreHeader {
            version: pre.version,
            parent_id: hex::encode(pre.parent_id),
            height: pre.height,
            timestamp: pre.timestamp,
            n_bits: pre.n_bits,
            // The wire's synthetic successor always carries three vote bytes.
            votes: pre.votes.bytes().ok_or_else(|| {
                ChainClientError::Protocol("synthetic pre-header has no votes".into())
            })?,
            miner_pubkey: hex::encode(pre.miner_pubkey),
        },
        pre_header_source: wire::SpendingPreHeaderSource::SyntheticCommittedTip,
        previous_state_digest: hex::encode(view.state_context().previous_state_digest.as_bytes()),
        parameters: wire::SpendingParameters {
            missing_core_parameters: p.missing_core_parameters,
            epoch_start_height: p.epoch_start_height,
            block_version: p.block_version,
            storage_fee_factor: p.storage_fee_factor,
            min_value_per_byte: p.min_value_per_byte,
            max_block_size: p.max_block_size,
            max_block_cost: p.max_block_cost,
            token_access_cost: p.token_access_cost,
            input_cost: p.input_cost,
            data_input_cost: p.data_input_cost,
            output_cost: p.output_cost,
            subblocks_per_block: p.subblocks_per_block,
            extra: p.extra.clone(),
            proposed_update: hex::encode(proposed_update),
            activated_update: hex::encode(activated_update),
            announced_settings: announced_settings.map(hex::encode),
        },
        validation_settings: hex::encode(adopted_settings),
        reemission,
        pruned: state.is_pruned(),
        minimum_history_height: Some(
            client
                .reader
                .minimal_full_block_height()
                .map_err(|e| InProcessChainClient::state_error("retained history height", e))?,
        ),
        min_relay_fee_nano_erg: provider.min_relay_fee_nano_erg,
        max_tx_size_bytes: u32::try_from(provider.max_tx_size_bytes).map_err(|_| {
            ChainClientError::Protocol("node transaction-size limit exceeds u32".into())
        })?,
        mempool_sequence: pool.publication_sequence,
        mempool_transactions: listing
            .transactions
            .iter()
            .map(|bytes| hex::encode(bytes.as_ref()))
            .collect(),
        mempool_complete: listing.complete,
        private_mining_configured: pool.mining_enabled && provider.private_queue.is_some(),
        private_queue_revision,
        private_reserved_inputs,
    })
}

fn charge(bytes: &mut usize, amount: usize) -> Result<(), ChainClientError> {
    *bytes = bytes.saturating_add(amount);
    if *bytes > wire::MAX_SPENDING_CONTEXT_BYTES {
        return Err(over_budget());
    }
    Ok(())
}

fn over_budget() -> ChainClientError {
    ChainClientError::SpendingContextOverBudget(
        "spending context exceeds the 8 MiB wire budget; reduce the node pool before retrying"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};

    thread_local! {
        /// Transactions [`listing_group`] walked on this thread.
        pub(super) static GROUP_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    const WALLET_TREE: &str =
        "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const OTHER_TREE: &str =
        "0008cd02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    fn tree(hex_tree: &str) -> ergo_ser::ergo_tree::ErgoTree {
        ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(&hex::decode(hex_tree).unwrap()))
            .unwrap()
    }

    /// A transaction's bytes and the same transaction in another encoding the
    /// node reads.
    fn transaction_bytes() -> (Vec<u8>, Vec<u8>) {
        use ergo_ser::input::{ContextExtension, Input, SpendingProof};
        let tree = tree(WALLET_TREE);
        let tx = ergo_ser::transaction::Transaction {
            inputs: vec![Input {
                box_id: Digest32::from_bytes([0x31; 32]),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: Vec::new(),
            output_candidates: vec![ErgoBoxCandidate::new(
                10_000_000,
                tree,
                1,
                Vec::new(),
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        let mut writer = VlqWriter::new();
        write_transaction_preserving_extension_encodings(&mut writer, &tx).unwrap();
        let canonical = writer.result();
        let mut received = vec![0x81, 0x00];
        received.extend_from_slice(&canonical[1..]);
        (canonical, received)
    }

    #[test]
    fn encoding_cache_reencodes_once_per_received_copy() {
        let (canonical, received) = transaction_bytes();
        let id = Digest32::from_bytes([1; 32]);
        let mut cache = EncodingCache::default();

        // Bytes already in the node's encoding are shared, not copied.
        let same: Arc<[u8]> = Arc::from(canonical.clone());
        let encoded = cache.encode(&[&(id, same.clone())]);
        assert!(Arc::ptr_eq(&encoded[0], &same));

        let different: Arc<[u8]> = Arc::from(received.clone());
        let first = cache.encode(&[&(id, different.clone())]);
        assert_eq!(first[0].as_ref(), canonical.as_slice());
        // The same received copy reuses the cached encoding.
        let again = cache.encode(&[&(id, different.clone())]);
        assert!(Arc::ptr_eq(&again[0], &first[0]));
        // Another copy under the same id is encoded afresh.
        let copy: Arc<[u8]> = Arc::from(received.clone());
        let fresh = cache.encode(&[&(id, copy)]);
        assert!(!Arc::ptr_eq(&fresh[0], &first[0]));
        assert_eq!(fresh[0].as_ref(), canonical.as_slice());

        // Unreadable bytes are listed as received.
        let opaque: Arc<[u8]> = Arc::from(vec![0xff; 8]);
        let other = Digest32::from_bytes([2; 32]);
        let listed = cache.encode(&[&(other, opaque.clone())]);
        assert!(Arc::ptr_eq(&listed[0], &opaque));
        // The cache keeps only the last listing.
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.entries.contains_key(&other));
    }

    /// A pool for [`partial_listing`]: ids, sizes and the input and output
    /// maps. Received bytes are filler of the given size; only their cost
    /// matters to the choice.
    #[derive(Default)]
    struct TestPool {
        transactions: Vec<PoolEntry>,
        inputs: HashMap<Digest32, Digest32>,
        outputs: HashMap<Digest32, ErgoBox>,
    }

    fn id(byte: u8) -> Digest32 {
        Digest32::from_bytes([byte; 32])
    }

    impl TestPool {
        /// Adds transaction `tx` of `size` received bytes, spending `spends`
        /// and creating the boxes `creates` (box id byte and tree).
        fn add(&mut self, tx: u8, size: usize, spends: &[u8], creates: &[(u8, &str)]) {
            let spends: Vec<Digest32> = spends.iter().map(|input| id(*input)).collect();
            let creates: Vec<(Digest32, &str)> = creates
                .iter()
                .map(|(output, tree_hex)| (id(*output), *tree_hex))
                .collect();
            self.add_ids(id(tx), size, &spends, &creates);
        }

        /// [`Self::add`] with full ids, for pools of more than 256
        /// transactions.
        fn add_ids(
            &mut self,
            tx: Digest32,
            size: usize,
            spends: &[Digest32],
            creates: &[(Digest32, &str)],
        ) {
            self.transactions.push((tx, Arc::from(vec![0u8; size])));
            for input in spends {
                self.inputs.insert(*input, tx);
            }
            for (index, (output, tree_hex)) in creates.iter().enumerate() {
                let candidate = ErgoBoxCandidate::new(
                    1_000_000,
                    tree(tree_hex),
                    1,
                    Vec::new(),
                    ergo_ser::register::AdditionalRegisters::empty(),
                )
                .unwrap();
                let output_box = ErgoBox::new(
                    candidate,
                    ergo_primitives::digest::ModifierId::from_bytes(*tx.as_bytes()),
                    index as u16,
                );
                self.outputs.insert(*output, output_box);
            }
        }

        fn list(&self, hints: &SpendingHints, budget: usize) -> Option<Vec<u8>> {
            self.list_ids(hints, budget)
                .map(|listed| listed.iter().map(|tx| tx.as_bytes()[0]).collect())
        }

        fn list_ids(&self, hints: &SpendingHints, budget: usize) -> Option<Vec<Digest32>> {
            let view = PoolView {
                transactions: &self.transactions,
                inputs: &self.inputs,
                outputs: &self.outputs,
            };
            partial_listing(&view, hints, budget)
                .map(|listed| listed.iter().map(|(tx, _)| *tx).collect())
        }
    }

    fn box_ids(bytes: &[u8]) -> HashSet<Digest32> {
        bytes.iter().map(|byte| id(*byte)).collect()
    }

    fn trees(trees: &[&str]) -> HashSet<Vec<u8>> {
        trees
            .iter()
            .map(|tree| hex::decode(tree).unwrap())
            .collect()
    }

    /// Hints naming the caller's own boxes and trees.
    fn own(boxes: &[u8], own_trees: &[&str]) -> SpendingHints {
        SpendingHints {
            box_ids: box_ids(boxes),
            trees: trees(own_trees),
            ..Default::default()
        }
    }

    /// Hints naming scan boxes and trees only.
    fn scans(boxes: &[u8], scan_trees: &[&str]) -> SpendingHints {
        SpendingHints {
            scan_box_ids: box_ids(boxes),
            scan_trees: trees(scan_trees),
            ..Default::default()
        }
    }

    /// Cost of `n` transactions of `size` received bytes.
    fn costs(size: usize, n: usize) -> usize {
        listed_cost(&vec![0u8; size]) * n
    }

    /// The wallet's pending spend of its box 0xb0 (tx 0x01, change 0xc1 to
    /// the wallet) and a large pool spend of that change (tx 0x03) are
    /// required: both are listed ahead of a transaction that only pays the
    /// wallet, or there is no partial listing. Listing 0x01 without 0x03
    /// would show the change as unspent. The `None` at a budget that fits
    /// 0x01 and 0x02 but not 0x03 fails when only spends of the named boxes
    /// are required.
    #[test]
    fn own_spends_and_spends_of_own_pool_outputs_are_required() {
        let mut pool = TestPool::default();
        // Higher priority, only pays the wallet.
        pool.add(0x02, 100, &[0xa2], &[(0xc2, WALLET_TREE)]);
        pool.add(0x01, 100, &[0xb0], &[(0xc1, WALLET_TREE)]);
        // Spends the change of the wallet's spend; large.
        pool.add(0x03, 2_000, &[0xc1], &[(0xc3, OTHER_TREE)]);
        pool.add(0x04, 100, &[0xa4], &[(0xc4, OTHER_TREE)]);
        let hints = own(&[0xb0], &[WALLET_TREE]);

        let all = pool.list(&hints, costs(100, 2) + costs(2_000, 1));
        assert_eq!(all, Some(vec![0x02, 0x01, 0x03]));
        // Room for the required pair only: the payment is left out.
        let required = pool.list(&hints, costs(100, 1) + costs(2_000, 1));
        assert_eq!(required, Some(vec![0x01, 0x03]));
        // Room for 0x01 and the payment, not for the spend of the change.
        assert_eq!(pool.list(&hints, costs(100, 2)), None);
        // The spend of a pool output to the wallet tree is required even
        // when the wallet names none of its confirmed boxes, and its parent
        // with it.
        assert_eq!(pool.list(&own(&[], &[WALLET_TREE]), costs(100, 2)), None);
        assert_eq!(
            pool.list(&own(&[], &[WALLET_TREE]), costs(100, 1) + costs(2_000, 1)),
            Some(vec![0x01, 0x03])
        );
        // A payment to the wallet that nothing spends may be left out.
        let mut payment = TestPool::default();
        payment.add(0x01, 2_000, &[0xa1], &[(0xc1, WALLET_TREE)]);
        payment.add(0x02, 100, &[0xa2], &[(0xc2, WALLET_TREE)]);
        assert_eq!(
            payment.list(&own(&[], &[WALLET_TREE]), costs(100, 1)),
            Some(vec![0x02])
        );
    }

    /// Scan boxes and scan trees are listed when their group fits and never
    /// make the listing unavailable; the same box named as the caller's own
    /// is required.
    #[test]
    fn scan_matches_are_listed_when_they_fit() {
        let mut pool = TestPool::default();
        // Pays the scan tree.
        pool.add(0x01, 100, &[0xa1], &[(0xc1, OTHER_TREE)]);
        // Spends the scan-tracked box 0xd0; large.
        pool.add(0x02, 2_000, &[0xd0], &[(0xc2, OTHER_TREE)]);
        let hints = scans(&[0xd0], &[OTHER_TREE]);
        assert_eq!(pool.list(&hints, 0), Some(Vec::new()));
        assert_eq!(pool.list(&hints, costs(100, 1)), Some(vec![0x01]));
        assert_eq!(
            pool.list(&hints, costs(100, 1) + costs(2_000, 1)),
            Some(vec![0x01, 0x02])
        );
        assert_eq!(pool.list(&own(&[0xd0], &[]), costs(100, 1)), None);
    }

    /// A relevant transaction left out for size takes its relevant
    /// descendants with it, while later independent ones are still tried.
    #[test]
    fn descendants_of_a_left_out_transaction_are_left_out() {
        let mut pool = TestPool::default();
        // Pays the scan tree but is too large for the budget.
        pool.add(0x01, 2_000, &[0xa1], &[(0xc1, WALLET_TREE)]);
        // Spends 0x01's output; small enough to fit on its own.
        pool.add(0x02, 100, &[0xc1], &[(0xc2, OTHER_TREE)]);
        // A grandchild through 0x02.
        pool.add(0x03, 100, &[0xc2], &[(0xc3, OTHER_TREE)]);
        // An independent payment to the scan tree.
        pool.add(0x04, 100, &[0xa4], &[(0xc4, WALLET_TREE)]);
        // Unrelated.
        pool.add(0x05, 100, &[0xa5], &[(0xc5, OTHER_TREE)]);
        let hints = scans(&[], &[WALLET_TREE]);

        assert_eq!(pool.list(&hints, costs(100, 4)), Some(vec![0x04]));
        assert_eq!(
            pool.list(&hints, costs(2_000, 1) + costs(100, 3)),
            Some(vec![0x01, 0x02, 0x03, 0x04])
        );
    }

    /// A required parent counts as listed: its optional child competes with
    /// other optional transactions by pool priority at once. Pool order is
    /// B (0x01), C (0x02), A (0x03); A spends the wallet's box, B spends A's
    /// output to another tree, C pays the wallet. With room for A and one
    /// more, B is listed ahead of C. When B waits for A to be decided, C
    /// takes the room instead.
    #[test]
    fn optional_children_of_required_transactions_compete_by_priority() {
        let mut pool = TestPool::default();
        pool.add(0x01, 100, &[0xc3], &[(0xc1, OTHER_TREE)]);
        pool.add(0x02, 100, &[0xa2], &[(0xc2, WALLET_TREE)]);
        pool.add(0x03, 100, &[0xb0], &[(0xc3, OTHER_TREE)]);
        let hints = own(&[0xb0], &[WALLET_TREE]);
        assert_eq!(pool.list(&hints, costs(100, 2)), Some(vec![0x01, 0x03]));
        assert_eq!(
            pool.list(&hints, costs(100, 3)),
            Some(vec![0x01, 0x02, 0x03])
        );
        // A child of an optional parent that is left out still stays out,
        // also when its other parent is required: 0x05 spends outputs of
        // 0x03 and of 0x04, which spends a scan box and does not fit.
        let mut both = TestPool::default();
        both.add(0x05, 100, &[0xc3, 0xc4], &[(0xc5, OTHER_TREE)]);
        both.add(0x03, 100, &[0xb0], &[(0xc3, OTHER_TREE)]);
        both.add(0x04, 2_000, &[0xd4], &[(0xc4, OTHER_TREE)]);
        let hints = SpendingHints {
            box_ids: box_ids(&[0xb0]),
            scan_box_ids: box_ids(&[0xd4]),
            ..Default::default()
        };
        assert_eq!(both.list(&hints, costs(100, 2)), Some(vec![0x03]));
    }

    /// An optional transaction is listed only with all its relevant
    /// descendants. P (0x01) pays the scan tree and C (0x02) spends P's
    /// output: with room for P alone neither is listed, so P's output is not
    /// shown unspent while C spends it. A shared descendant is counted once
    /// and brings its other relevant parent into the group.
    #[test]
    fn optional_transactions_are_listed_with_their_relevant_descendants() {
        let mut pool = TestPool::default();
        pool.add(0x01, 100, &[0xa1], &[(0xc1, WALLET_TREE)]);
        pool.add(0x02, 2_000, &[0xc1], &[(0xc2, OTHER_TREE)]);
        // An independent payment to the scan tree.
        pool.add(0x03, 100, &[0xa3], &[(0xc3, WALLET_TREE)]);
        let hints = scans(&[], &[WALLET_TREE]);
        assert_eq!(pool.list(&hints, costs(100, 1)), Some(vec![0x03]));
        assert_eq!(
            pool.list(&hints, costs(100, 1) + costs(2_000, 1)),
            Some(vec![0x01, 0x02])
        );

        // 0x06 spends outputs of both 0x04 and 0x05, which pay the scan
        // tree; 0x05 has the lowest priority.
        let mut shared = TestPool::default();
        shared.add(0x04, 100, &[0xa4], &[(0xc4, WALLET_TREE)]);
        shared.add(0x06, 100, &[0xc4, 0xc5], &[(0xc6, OTHER_TREE)]);
        shared.add(0x07, 100, &[0xa7], &[(0xc7, OTHER_TREE)]);
        shared.add(0x05, 100, &[0xa5], &[(0xc5, WALLET_TREE)]);
        assert_eq!(
            shared.list(&hints, costs(100, 3)),
            Some(vec![0x04, 0x06, 0x05])
        );
        assert_eq!(shared.list(&hints, costs(100, 2)), Some(Vec::new()));
    }

    /// A child placed before its parent in pool order is still decided after
    /// it, and the parent of a required spend is listed with it.
    #[test]
    fn parents_are_decided_first_and_required_ancestors_are_listed() {
        let mut pool = TestPool::default();
        // Child first in pool order: spends 0xc2, created by 0x02.
        pool.add(0x01, 100, &[0xc2], &[(0xc1, OTHER_TREE)]);
        // Pays the scan tree, too large to fit.
        pool.add(0x02, 2_000, &[0xa2], &[(0xc2, WALLET_TREE)]);
        assert_eq!(
            pool.list(&scans(&[], &[WALLET_TREE]), costs(100, 1)),
            Some(Vec::new())
        );

        // The wallet names the pool box 0xc2: its spender 0x01 is required
        // and 0x02, the parent, with it.
        assert_eq!(
            pool.list(&own(&[0xc2], &[]), costs(2_000, 1) + costs(100, 1)),
            Some(vec![0x01, 0x02])
        );
        assert_eq!(pool.list(&own(&[0xc2], &[]), costs(100, 1)), None);
    }

    /// An id for pools of more than 256 transactions or boxes.
    fn wide(tag: u8, n: usize) -> Digest32 {
        let mut bytes = [0x77; 32];
        bytes[0] = tag;
        bytes[1..3].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        Digest32::from_bytes(bytes)
    }

    /// Group walks visited with `f` running on this thread.
    fn group_visits<T>(f: impl FnOnce() -> T) -> (T, usize) {
        GROUP_VISITS.with(|visits| visits.set(0));
        let result = f();
        (result, GROUP_VISITS.with(|visits| visits.get()))
    }

    /// A group that does not fit is walked once, however many of its
    /// members come up in pool order. Roots R1..Rn pay the scan tree and C1
    /// spends R1's output; each later Cj spends Rj's output and C(j-1)'s.
    /// The roots come first in pool order, Rn highest, then the Cs and a
    /// small independent payment. All the Rs and Cs form one group, larger
    /// than the room. Each root's walk goes down the C chain and stops for
    /// size well before it meets a transaction already left out, so when
    /// only the walked root and its descendants are left out, every root
    /// walks about as many transactions as fit, n times over.
    #[test]
    fn a_group_that_does_not_fit_is_walked_once() {
        const ROOTS: usize = 600;
        const ROOM: usize = 100;
        let mut pool = TestPool::default();
        let root = |j: usize| wide(0x10, j);
        let root_box = |j: usize| wide(0x20, j);
        let chain = |j: usize| wide(0x30, j);
        let chain_box = |j: usize| wide(0x40, j);
        for j in (1..=ROOTS).rev() {
            pool.add_ids(
                root(j),
                100,
                &[wide(0x50, j)],
                &[(root_box(j), WALLET_TREE)],
            );
        }
        for j in 1..=ROOTS {
            let mut spends = vec![root_box(j)];
            if j > 1 {
                spends.push(chain_box(j - 1));
            }
            pool.add_ids(chain(j), 100, &spends, &[(chain_box(j), OTHER_TREE)]);
        }
        let payment = wide(0x60, 0);
        pool.add_ids(
            payment,
            100,
            &[wide(0x50, 0)],
            &[(wide(0x70, 0), WALLET_TREE)],
        );
        let hints = scans(&[], &[WALLET_TREE]);

        let (listed, visits) = group_visits(|| pool.list_ids(&hints, costs(100, ROOM)));
        assert_eq!(listed, Some(vec![payment]));
        // A transaction is walked once before it is listed or left out, and
        // each walk stops at most once at one already left out.
        let transactions = pool.transactions.len();
        assert!(
            visits <= 2 * transactions,
            "{visits} group visits for {transactions} transactions"
        );

        // With room for everything the whole group is listed.
        let (listed, _) = group_visits(|| pool.list_ids(&hints, costs(100, transactions)));
        assert_eq!(listed.map(|listed| listed.len()), Some(transactions));
    }

    /// The listing [`partial_listing`] documents, computed the slow way: in
    /// pool priority order, parents first, each undecided transaction's
    /// whole group is collected and listed when nothing in it is left out
    /// and it fits; otherwise the transaction and its relevant descendants
    /// are left out. Hints name scan trees only, so nothing is required.
    fn reference_listing(pool: &TestPool, scan_tree: &[u8], budget: usize) -> Vec<Digest32> {
        let creator_of = |box_id: &Digest32| pool.outputs.get(box_id).map(creator);
        // Relevant: pays the scan tree or spends an output of a relevant
        // transaction. Iterate to a fixed point.
        let mut relevant: HashSet<Digest32> = pool
            .outputs
            .values()
            .filter(|output| output.candidate.ergo_tree_bytes() == scan_tree)
            .map(creator)
            .collect();
        loop {
            let before = relevant.len();
            for (box_id, spender) in &pool.inputs {
                if creator_of(box_id).is_some_and(|parent| relevant.contains(&parent)) {
                    relevant.insert(*spender);
                }
            }
            if relevant.len() == before {
                break;
            }
        }
        let mut parents: HashMap<Digest32, HashSet<Digest32>> = HashMap::new();
        let mut children: HashMap<Digest32, HashSet<Digest32>> = HashMap::new();
        for (box_id, spender) in &pool.inputs {
            if let Some(parent) = creator_of(box_id) {
                if relevant.contains(&parent) && relevant.contains(spender) {
                    parents.entry(*spender).or_default().insert(parent);
                    children.entry(parent).or_default().insert(*spender);
                }
            }
        }
        let cost = |tx: &Digest32| {
            let (_, bytes) = pool.transactions.iter().find(|(id, _)| id == tx).unwrap();
            listed_cost(bytes)
        };
        let mut remaining = budget;
        let mut listed = HashSet::new();
        let mut left_out = HashSet::new();
        let mut decided = HashSet::new();
        while decided.len() < relevant.len() {
            let (tx, _) = pool
                .transactions
                .iter()
                .find(|(tx, _)| {
                    relevant.contains(tx)
                        && !decided.contains(tx)
                        && parents
                            .get(tx)
                            .is_none_or(|parents| parents.iter().all(|p| decided.contains(p)))
                })
                .unwrap();
            decided.insert(*tx);
            if listed.contains(tx) || left_out.contains(tx) {
                continue;
            }
            let mut group = HashSet::new();
            let mut pending = vec![*tx];
            while let Some(next) = pending.pop() {
                if !listed.contains(&next) && group.insert(next) {
                    pending.extend(children.get(&next).into_iter().flatten());
                    pending.extend(parents.get(&next).into_iter().flatten());
                }
            }
            let group_cost: usize = group.iter().map(cost).sum();
            if group.iter().all(|member| !left_out.contains(member)) && group_cost <= remaining {
                remaining -= group_cost;
                listed.extend(group);
            } else {
                let mut pending = vec![*tx];
                while let Some(next) = pending.pop() {
                    if left_out.insert(next) {
                        pending.extend(children.get(&next).into_iter().flatten());
                    }
                }
            }
        }
        pool.transactions
            .iter()
            .filter(|(tx, _)| listed.contains(tx))
            .map(|(tx, _)| *tx)
            .collect()
    }

    /// Partial listings of random pools match [`reference_listing`].
    #[test]
    fn partial_listings_match_the_documented_choice() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        let scan_tree = hex::decode(WALLET_TREE).unwrap();
        for case in 0..400 {
            let count = 2 + next(14);
            let mut unspent: Vec<Digest32> = Vec::new();
            let mut added = Vec::new();
            for tx in 0..count {
                let mut spends = vec![wide(0x50, tx)];
                for _ in 0..next(3) {
                    if !unspent.is_empty() {
                        spends.push(unspent.swap_remove(next(unspent.len())));
                    }
                }
                let creates: Vec<(Digest32, &str)> = (0..2)
                    .map(|index| {
                        let tree = if next(3) == 0 {
                            WALLET_TREE
                        } else {
                            OTHER_TREE
                        };
                        (wide(0x20, 2 * tx + index), tree)
                    })
                    .collect();
                unspent.extend(creates.iter().map(|(box_id, _)| *box_id));
                added.push((wide(0x10, tx), 50 + next(450), spends, creates));
            }
            // Pool priority order is unrelated to creation order.
            let mut pool = TestPool::default();
            while !added.is_empty() {
                let (tx, size, spends, creates) = added.swap_remove(next(added.len()));
                pool.add_ids(tx, size, &spends, &creates);
            }
            let total: usize = pool
                .transactions
                .iter()
                .map(|(_, bytes)| listed_cost(bytes))
                .sum();
            let budget = next(total + 2);
            let hints = scans(&[], &[WALLET_TREE]);
            assert_eq!(
                pool.list_ids(&hints, budget),
                Some(reference_listing(&pool, &scan_tree, budget)),
                "case {case}"
            );
        }
    }
}
