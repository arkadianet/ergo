//! Opportunistic, bounded near-tip mempool hydration. Only the selected
//! socket owns a request or a batch, so normal disconnect cleanup releases
//! the bytes. Reconnecting cannot replenish the node's sampling budget.

use std::time::{Duration, Instant};

use ergo_mempool::{AdmissionOutcome, ErgoValidator, Mempool, TxId, Validator};
use ergo_p2p::extensions::{ExtensionMessage, MAX_MEMPOOL_BYTES, MAX_MEMPOOL_COUNT, MEMPOOL_SYNC};
use ergo_p2p::peer::{PeerId, Penalty};
use ergo_state::ChainStateRead;
use ergo_sync::coordinator::Action;

use super::extensions::WorkWindow;
use super::{admission, fee_filter, flush_actions, tip_context, NodeState};

const MAX_SAMPLES: u32 = 3;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(30);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const BATCH_LIFETIME: Duration = Duration::from_secs(30);
const SERVE_INTERVAL: Duration = Duration::from_secs(30);
const SERVE_SCAN: u32 = 256;

#[derive(Default)]
pub(super) struct Budget {
    serving: WorkWindow,
    samples: u32,
    last_sample: Option<Instant>,
    useful: bool,
}

#[derive(Default)]
pub(super) struct Session {
    last_tag: u32,
    last_served: Option<Instant>,
    sampled: bool,
    download: Option<Box<Download>>,
}

struct Download {
    tag: u32,
    sent: Instant,
    tip: [u8; 32],
    min_rate: u64,
    batch: Option<Batch>,
}

struct Batch {
    received: Instant,
    remaining: std::vec::IntoIter<Vec<u8>>,
    seen: Vec<TxId>,
}

/// Check the operation and reply tag before the codec can copy any
/// transactions. Consume a matching request once, even on a malformed reply.
pub(super) fn handle(
    state: &mut NodeState,
    peer: PeerId,
    payload: &[u8],
    now: Instant,
) -> Vec<Action> {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return Vec::new();
    };
    if !runtime.extensions.agreed.mempool_sync || !payload.starts_with(&MEMPOOL_SYNC) {
        return Vec::new();
    }
    let invalid = Action::Penalize {
        peer,
        penalty: Penalty::Misbehavior,
    };
    if payload.get(2) == Some(&1) {
        let Some(tag) = payload.get(3..7) else {
            return vec![invalid];
        };
        let Some(mut download) = runtime
            .extensions
            .pool
            .download
            .take_if(|d| d.batch.is_none() && d.tag.to_be_bytes() == tag)
        else {
            return Vec::new();
        };
        if now.saturating_duration_since(download.sent) >= REPLY_TIMEOUT
            || !can_receive(state, peer, &download)
        {
            return Vec::new();
        }
        let Ok(ExtensionMessage::Mempool { transactions, .. }) = ExtensionMessage::decode(payload)
        else {
            return vec![invalid];
        };
        if !transactions.is_empty() {
            download.batch = Some(Batch {
                received: now,
                seen: Vec::with_capacity(transactions.len()),
                remaining: transactions.into_iter(),
            });
            if let Some(runtime) = state.registry.peers.get_mut(&peer) {
                runtime.extensions.pool.download = Some(download);
            }
        }
    } else if fee_filter::ready(state) {
        let Ok(ExtensionMessage::GetMempool {
            tag,
            min_rate,
            max_count,
            max_bytes,
        }) = ExtensionMessage::decode(payload)
        else {
            return vec![invalid];
        };
        serve(state, peer, now, tag, min_rate, max_count, max_bytes);
    }
    Vec::new()
}

fn serve(
    state: &mut NodeState,
    peer: PeerId,
    now: Instant,
    tag: u32,
    min_rate: u64,
    max_count: u8,
    max_bytes: u32,
) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let session = &mut runtime.extensions.pool;
    if tag <= session.last_tag {
        return;
    }
    session.last_tag = tag;
    // This synchronous action owns the only producer. Check capacity for
    // the entire reply, then charge the worst-case scan before touching
    // the pool. Empty results use the same work and cadence.
    if session
        .last_served
        .is_some_and(|at| now.saturating_duration_since(at) < SERVE_INTERVAL)
        || runtime.outbound_tx.slots() == 0
        || runtime.outbound_tx.room() < max_bytes as usize + 13
        || state.serve_throttle.remaining_bytes(peer, now) < u64::from(max_bytes)
        || !state.registry.pool_budget.serving.reserve(now, 1, 2)
        || !state.serve_throttle.try_record_serve_work(now, SERVE_SCAN)
    {
        return;
    }
    session.last_served = Some(now);
    let floor = min_rate.max(runtime.extensions.fees.remote_floor(now));
    let transactions = state.mempool.select_for_relay(floor, max_count, max_bytes);
    if let Ok(bytes) = runtime
        .outbound_tx
        .try_send_extension(ExtensionMessage::Mempool { tag, transactions })
    {
        state.serve_throttle.record(peer, now, bytes as u64);
    }
}

fn can_receive(state: &NodeState, peer: PeerId, download: &Download) -> bool {
    fee_filter::ready(state)
        && state.store.chain_state_meta().best_full_block_id == download.tip
        && !state.mempool.peer_budget_spent(peer)
}

/// A peer can supply at most one transaction for ordinary admission per
/// tick. Distinct byte strings can still have identical transaction IDs.
fn admit_one(state: &mut NodeState, peer: PeerId, batch: &mut Batch, min_rate: u64, now: Instant) {
    let Some(bytes) = batch.remaining.next() else {
        return;
    };
    if bytes.len() > state.mempool.config().max_tx_size_bytes {
        return;
    }
    let Ok(tx) = ErgoValidator.peek_fee(&bytes, tip_context::activated_script_version(state))
    else {
        return;
    };
    if Mempool::fee_rate(tx.fee, bytes.len()) < min_rate.max(state.mempool.relay_floor())
        || batch.seen.contains(&tx.tx_id)
        || state.mempool.contains(&tx.tx_id)
        || state.mempool.is_staged(&tx.tx_id)
        || state.mempool.is_private_transaction(&tx.tx_id)
        || state.mempool.is_invalidated_from(&tx.tx_id, peer)
    {
        return;
    }
    batch.seen.push(tx.tx_id);
    let (outcome, actions) = admission::admit_transaction(state, peer, &bytes, now);
    if matches!(outcome, AdmissionOutcome::Admitted { .. }) {
        state.registry.pool_budget.useful = true;
        state.peer_manager.note_progress(&peer, now);
    }
    if !actions.is_empty() {
        flush_actions(state, actions);
    }
}

pub(super) fn tick(state: &mut NodeState, now: Instant) {
    // Do not schedule another supplier until this socket's entire request
    // or queued batch is gone. The same tip must still be admissible.
    let active = state
        .registry
        .peers
        .iter_mut()
        .find_map(|(&peer, runtime)| runtime.extensions.pool.download.take().map(|d| (peer, d)));
    if let Some((peer, mut download)) = active {
        if !can_receive(state, peer, &download) {
            return;
        }
        if let Some(batch) = &mut download.batch {
            if now.saturating_duration_since(batch.received) >= BATCH_LIFETIME {
                return;
            }
            admit_one(state, peer, batch, download.min_rate, now);
            if batch.remaining.len() == 0 {
                return;
            }
        } else if now.saturating_duration_since(download.sent) >= REPLY_TIMEOUT {
            return;
        }
        // Flushing admission actions can have removed a penalized peer.
        if let Some(runtime) = state.registry.peers.get_mut(&peer) {
            runtime.extensions.pool.download = Some(download);
        }
        return;
    }

    let budget = &state.registry.pool_budget;
    if budget.useful
        || budget.samples >= MAX_SAMPLES
        || budget
            .last_sample
            .is_some_and(|at| now.saturating_duration_since(at) < SAMPLE_INTERVAL)
        || !fee_filter::ready(state)
    {
        return;
    }
    let tag = budget.samples + 1;
    let mut floor = None;
    for (&peer, runtime) in &mut state.registry.peers {
        if !runtime.extensions.agreed.mempool_sync
            || runtime.extensions.pool.sampled
            || state.mempool.peer_budget_spent(peer)
        {
            continue;
        }
        let min_rate = *floor.get_or_insert_with(|| state.mempool.relay_floor());
        let request = ExtensionMessage::GetMempool {
            tag,
            min_rate,
            max_count: MAX_MEMPOOL_COUNT,
            max_bytes: MAX_MEMPOOL_BYTES,
        };
        if runtime.outbound_tx.try_send_extension(request).is_err() {
            continue;
        }
        state.registry.pool_budget.samples = tag;
        state.registry.pool_budget.last_sample = Some(now);
        runtime.extensions.pool.sampled = true;
        runtime.extensions.pool.download = Some(Box::new(Download {
            tag,
            min_rate,
            sent: now,
            tip: state.store.chain_state_meta().best_full_block_id,
            batch: None,
        }));
        break;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{connect_test_peer, make_digest_state, tx_refetch::node_at_tip};
    use crate::peer_loop::outbound::Receiver;

    fn peer(n: u8) -> PeerId {
        ([10, n, 0, 1], 9030).into()
    }

    fn connect(state: &mut NodeState, peer: PeerId, now: Instant) -> Receiver {
        let rx = connect_test_peer(state, peer, now);
        state
            .registry
            .peers
            .get_mut(&peer)
            .unwrap()
            .extensions
            .agreed
            .mempool_sync = true;
        rx
    }

    fn request(tag: u32) -> Vec<u8> {
        ExtensionMessage::GetMempool {
            tag,
            min_rate: 0,
            max_count: 1,
            max_bytes: 8,
        }
        .encode()
        .unwrap()
    }

    fn next(rx: &mut Receiver) -> ExtensionMessage {
        ExtensionMessage::decode(&rx.try_recv().unwrap().payload).unwrap()
    }

    fn next_sample(rx: &mut Receiver) -> u32 {
        let ExtensionMessage::GetMempool {
            tag,
            max_count,
            max_bytes,
            ..
        } = next(rx)
        else {
            panic!("expected a mempool sample request");
        };
        assert_eq!(max_count, MAX_MEMPOOL_COUNT);
        assert_eq!(max_bytes, MAX_MEMPOOL_BYTES);
        tag
    }

    fn malformed_reply(tag: u32) -> Vec<u8> {
        // A matching tag would reach the decoder and fail the count cap.
        let mut raw = ExtensionMessage::Mempool {
            tag,
            transactions: vec![],
        }
        .encode()
        .unwrap();
        raw[7] = 255;
        raw
    }

    #[test]
    fn digest_unsynced_and_unnegotiated_peers_exchange_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let mut state = make_digest_state(&dir.path().join("digest.redb"));
        let mut rx = connect(&mut state, peer(1), now);
        tick(&mut state, now);
        assert!(handle(&mut state, peer(1), &request(1), now).is_empty());
        assert!(rx.try_recv().is_err());

        let dir = tempfile::tempdir().unwrap();
        let mut state = node_at_tip(dir.path());
        let mut rx = connect(&mut state, peer(1), now);
        tick(&mut state, now);
        assert!(handle(&mut state, peer(1), &request(1), now).is_empty());
        assert!(rx.try_recv().is_err());
        state
            .coordinator
            .sync_state_mut()
            .mark_headers_chain_synced();
        let mut legacy = connect_test_peer(&mut state, peer(2), now);
        tick(&mut state, now);
        assert_eq!(next_sample(&mut rx), 1);
        assert!(handle(&mut state, peer(2), &request(1), now).is_empty());
        assert!(legacy.try_recv().is_err());
    }

    #[test]
    fn empty_responses_cost_work_and_obey_socket_and_global_limits() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = node_at_tip(dir.path());
        state
            .coordinator
            .sync_state_mut()
            .mark_headers_chain_synced();
        let now = Instant::now();
        let mut a = connect(&mut state, peer(1), now);
        let mut b = connect(&mut state, peer(2), now);
        let mut c = connect(&mut state, peer(3), now);
        let before = state.serve_throttle.remaining_serve_work(now);
        for p in [peer(1), peer(1), peer(2), peer(3)] {
            assert!(handle(&mut state, p, &request(1), now).is_empty());
        }
        for rx in [&mut a, &mut b] {
            assert_eq!(
                next(rx),
                ExtensionMessage::Mempool {
                    tag: 1,
                    transactions: vec![]
                }
            );
            assert!(rx.try_recv().is_err());
        }
        assert!(c.try_recv().is_err());
        assert_eq!(
            before - state.serve_throttle.remaining_serve_work(now),
            2 * SERVE_SCAN
        );
        let later = now + Duration::from_secs(1);
        handle(&mut state, peer(1), &request(2), later);
        assert!(a.try_recv().is_err());
        handle(&mut state, peer(3), &request(1), later);
        assert!(c.try_recv().is_err());
        handle(&mut state, peer(3), &request(2), later);
        assert_eq!(
            next(&mut c),
            ExtensionMessage::Mempool {
                tag: 2,
                transactions: vec![]
            }
        );
        handle(&mut state, peer(1), &request(3), now + SERVE_INTERVAL);
        assert_eq!(
            next(&mut a),
            ExtensionMessage::Mempool {
                tag: 3,
                transactions: vec![]
            }
        );
    }

    #[test]
    fn crossed_and_duplicate_replies_cannot_replace_a_batch_and_disconnect_releases_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = node_at_tip(dir.path());
        state
            .coordinator
            .sync_state_mut()
            .mark_headers_chain_synced();
        let now = Instant::now();
        let mut a = connect(&mut state, peer(1), now);
        tick(&mut state, now);
        let tag = next_sample(&mut a);
        let mut b = connect(&mut state, peer(2), now);
        assert!(handle(&mut state, peer(2), &malformed_reply(tag), now).is_empty());
        assert!(handle(&mut state, peer(1), &malformed_reply(tag + 1), now).is_empty());
        let payload = ExtensionMessage::Mempool {
            tag,
            transactions: vec![vec![0], vec![1]],
        }
        .encode()
        .unwrap();
        assert!(handle(&mut state, peer(1), &payload, now).is_empty());
        assert!(handle(&mut state, peer(1), &malformed_reply(tag), now).is_empty());
        tick(&mut state, now);
        let download = state.registry.peers[&peer(1)]
            .extensions
            .pool
            .download
            .as_ref()
            .unwrap();
        assert_eq!(download.batch.as_ref().unwrap().remaining.len(), 1);
        state.peer_manager.disconnect(&peer(1));
        crate::node::cleanup_disconnected_peer(&mut state, &peer(1));
        tick(&mut state, now + REPLY_TIMEOUT);
        assert!(b.try_recv().is_err());
        tick(&mut state, now + SAMPLE_INTERVAL);
        assert_eq!(next_sample(&mut b), tag + 1);
        assert_eq!(state.mempool_peer_tx_rejected_total, 0);
    }

    #[test]
    fn stale_and_expired_samples_skip_decoding_and_retries_stop_after_three() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = node_at_tip(dir.path());
        state
            .coordinator
            .sync_state_mut()
            .mark_headers_chain_synced();
        let now = Instant::now();
        for n in 1..=4 {
            let at = now + SAMPLE_INTERVAL * (n - 1);
            let p = peer(n as u8);
            let mut rx = connect(&mut state, p, at);
            tick(&mut state, at);
            if n > MAX_SAMPLES {
                assert!(rx.try_recv().is_err());
                break;
            }
            let tag = next_sample(&mut rx);
            assert_eq!(tag, n);
            if n == 1 {
                state
                    .registry
                    .peers
                    .get_mut(&p)
                    .unwrap()
                    .extensions
                    .pool
                    .download
                    .as_mut()
                    .unwrap()
                    .tip = [0; 32];
            }
            let received = if n == 2 { at + REPLY_TIMEOUT } else { at };
            let actions = handle(&mut state, p, &malformed_reply(tag), received);
            if n == 3 {
                assert!(matches!(actions.as_slice(), [Action::Penalize { .. }]));
            } else {
                assert!(actions.is_empty());
            }
            assert!(state.registry.peers[&p].extensions.pool.download.is_none());
        }
    }
}
