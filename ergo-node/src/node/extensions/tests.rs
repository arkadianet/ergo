use super::*;
use crate::node::tests::{connect_test_peer, make_state};
use crate::node::{flush_actions, handle_message};
use crate::peer_loop::outbound::Receiver;
use ergo_p2p::extensions::{DeclineReason, HistoryRange};
use ergo_p2p::message::{self, CODE_MODIFIER, CODE_P2P_EXTENSION};
use ergo_state::test_helpers::{recovery_chain, recovery_header};

fn connect(state: &mut NodeState, peer: PeerId, now: Instant) -> Receiver {
    let rx = connect_test_peer(state, peer, now);
    state.registry.peers.get_mut(&peer).unwrap().extensions = PeerExtensions::new(Extensions {
        section_declines: true,
        history_ranges: true,
        ..Default::default()
    });
    rx
}

fn next_control(rx: &mut Receiver) -> ExtensionMessage {
    let frame = rx.try_recv().unwrap();
    assert_eq!(frame.code, CODE_P2P_EXTENSION);
    ExtensionMessage::decode(&frame.payload).unwrap()
}

fn request(state: &mut NodeState, peer: PeerId, now: Instant, tag: u32, ids: Vec<[u8; 32]>) {
    let msg = ExtensionMessage::GetSections {
        tag,
        modifier_type: 102,
        ids,
    };
    let actions = handle_message(state, peer, CODE_P2P_EXTENSION, &msg.encode().unwrap(), now);
    flush_actions(state, actions);
}

#[test]
fn moving_serving_floor_coalesces_and_an_inflight_request_gets_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let peer = ([10, 0, 0, 3], 9030).into();
    let now = Instant::now();
    let store = state.store.as_utxo_mut().unwrap();
    let chain = recovery_chain(store);
    let txs = |i: usize| ergo_ser::modifier_id::compute_section_id(102, &chain[i], &[0; 32]);
    for i in 0..2 {
        store.store_block_section(&txs(i), &[42]).unwrap();
    }
    let mut rx = connect(&mut state, peer, now);
    send_initial_history(&mut state, peer, now);
    let ExtensionMessage::History(first) = next_control(&mut rx) else {
        panic!()
    };
    assert_eq!(
        first.range_for(102),
        HistoryRange::Inclusive { low: 1, high: 2 }
    );
    state
        .store
        .as_utxo()
        .unwrap()
        .write_minimal_full_block_height(2)
        .unwrap();
    tick(&mut state, now + Duration::from_secs(29));
    assert!(rx.try_recv().is_err());

    let ids = vec![txs(0), txs(1), [9; 32]];
    request(
        &mut state,
        peer,
        now + Duration::from_secs(29),
        1,
        ids.clone(),
    );
    assert_eq!(
        next_control(&mut rx),
        ExtensionMessage::declined(
            1,
            &[
                Some(DeclineReason::Pruned),
                None,
                Some(DeclineReason::NotFound)
            ]
        )
        .unwrap()
    );
    let frame = rx.try_recv().unwrap();
    assert_eq!(frame.code, CODE_MODIFIER);
    assert_eq!(
        message::deserialize_modifiers(&frame.payload)
            .unwrap()
            .modifiers,
        [(txs(1), vec![42])]
    );
    let work = state.serve_throttle.remaining_serve_work(now + UPDATE);
    request(&mut state, peer, now + UPDATE, 1, ids);
    assert_eq!(
        state.serve_throttle.remaining_serve_work(now + UPDATE),
        work
    );
    assert!(
        rx.try_recv().is_err(),
        "a replay must not trigger any serving"
    );

    tick(&mut state, now + UPDATE);
    let ExtensionMessage::History(next) = next_control(&mut rx) else {
        panic!()
    };
    assert_eq!(
        next.range_for(102),
        HistoryRange::Inclusive { low: 2, high: 2 }
    );
    tick(&mut state, now + UPDATE * 2);
    assert!(rx.try_recv().is_err());
    tick(&mut state, now + UPDATE + REFRESH);
    assert_eq!(next_control(&mut rx), ExtensionMessage::History(next));
}

#[test]
fn history_accepts_receive_jitter_without_allowing_rapid_replacements() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let peer = ([10, 0, 0, 3], 9030).into();
    let now = Instant::now();
    let _rx = connect(&mut state, peer, now);
    recovery_chain(state.store.as_utxo_mut().unwrap());
    let mut hint = local_history_ranges(&state).unwrap();
    let coverage = |s: &NodeState| s.registry.peers[&peer].extensions.snapshot_coverage(2);

    // Sends are 30 seconds apart, but the second packet arrives 100 ms faster.
    hint.ranges[4] = HistoryRange::Empty;
    receive_history(&mut state, peer, hint, now + Duration::from_millis(200));
    assert_eq!(coverage(&state), Some(false));
    hint.ranges[4] = HistoryRange::Inclusive { low: 2, high: 2 };
    let second = now + UPDATE + Duration::from_millis(100);
    receive_history(&mut state, peer, hint, second);
    assert_eq!(coverage(&state), Some(true));

    hint.ranges[4] = HistoryRange::Empty;
    receive_history(&mut state, peer, hint, second + Duration::from_secs(28));
    assert_eq!(coverage(&state), Some(true));
    tick(&mut state, second + EXPIRE);
    assert_eq!(
        coverage(&state),
        None,
        "rejected updates cannot refresh a hint"
    );
}

#[test]
fn history_needs_a_local_anchor_and_loses_weight_on_conflict_expiry_or_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let peer = ([10, 0, 0, 3], 9030).into();
    let now = Instant::now();
    let _rx = connect(&mut state, peer, now);
    let mut source = make_state(&dir.path().join("remote.redb"));
    recovery_chain(source.store.as_utxo_mut().unwrap());
    let mut hint = local_history_ranges(&source).unwrap();
    hint.ranges[4] = HistoryRange::Inclusive { low: 2, high: 2 };
    let coverage = |s: &NodeState| s.registry.peers[&peer].extensions.snapshot_coverage(2);
    receive_history(&mut state, peer, hint, now);
    assert_eq!(coverage(&state), None);
    assert_eq!(state.store.chain_state_meta().best_header_height, 0);
    let ids = recovery_chain(state.store.as_utxo_mut().unwrap());
    tick(&mut state, now + Duration::from_secs(1));
    assert_eq!(coverage(&state), Some(true));
    let mut bad = hint;
    bad.anchor_id = [1; 32];
    receive_history(&mut state, peer, bad, now + Duration::from_secs(2));
    assert_eq!(
        coverage(&state),
        Some(true),
        "rate limit before replacement"
    );
    receive_history(&mut state, peer, bad, now + UPDATE);
    assert_eq!(coverage(&state), None);
    receive_history(&mut state, peer, hint, now + UPDATE * 2);
    assert_eq!(coverage(&state), Some(true));
    let new_id = recovery_header(
        state.store.as_utxo_mut().unwrap(),
        ids[3],
        5,
        301,
        true,
        true,
    );
    tick(&mut state, now + UPDATE * 3);
    assert_eq!(
        coverage(&state),
        None,
        "reorg invalidates a formerly matching anchor"
    );
    hint.anchor_id = new_id;
    receive_history(&mut state, peer, hint, now + UPDATE * 3);
    assert_eq!(coverage(&state), Some(true));
    tick(&mut state, now + UPDATE * 3 + EXPIRE);
    assert_eq!(coverage(&state), None);
    receive_history(&mut state, peer, hint, now + UPDATE * 3 + EXPIRE);
    let old = state.registry.peers[&peer].outbound_tx.connection_id();
    state.peer_manager.disconnect(&peer);
    crate::node::cleanup_disconnected_peer(&mut state, &peer);
    let _new_rx = connect(&mut state, peer, now + UPDATE * 3 + EXPIRE);
    crate::node::events::handle_event_batch(
        &mut state,
        vec![crate::peer_loop::PeerEvent::Disconnected {
            peer,
            penalty: Some(ergo_p2p::peer::Penalty::Misbehavior),
            connection: old,
        }],
    );
    assert_eq!(coverage(&state), None);
    assert_eq!(state.peer_manager.get(&peer).unwrap().score.raw_score(), 0);
}

#[test]
fn busy_is_bounded_and_never_counts_as_data_or_overflows_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let now = Instant::now();
    let peer = ([10, 0, 0, 3], 9030).into();
    let mut rx = connect(&mut state, peer, now);
    let all = state.serve_throttle.remaining_serve_work(now);
    assert!(state.serve_throttle.try_record_serve_work(now, all));
    let ids = (0u32..400)
        .map(|i| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    request(&mut state, peer, now + Duration::from_secs(1), 1, ids);
    assert_eq!(
        next_control(&mut rx),
        ExtensionMessage::Decline {
            tag: 1,
            reasons: vec![0xff; 100]
        }
    );
    assert_eq!(state.peer_manager.get(&peer).unwrap().last_progress, now);
    assert_eq!(state.sections_received_total, 0);
    let runtime = &state.registry.peers[&peer];
    while runtime.outbound_tx.slots() > 0 {
        assert!(state
            .registry
            .try_send(&peer, message::CODE_GET_PEERS, vec![]));
    }
    request(
        &mut state,
        peer,
        now + Duration::from_secs(2),
        2,
        vec![[1; 32]],
    );
    while let Ok(frame) = rx.try_recv() {
        assert_eq!(frame.code, message::CODE_GET_PEERS);
    }
    assert!(state
        .registry
        .try_send(&peer, message::CODE_GET_PEERS, vec![]));
}

#[test]
fn split_hits_preserve_decline_positions_and_share_the_serving_budget() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let now = Instant::now();
    let peer = ([10, 0, 0, 3], 9030).into();
    let mut rx = connect(&mut state, peer, now);
    for id in [1, 3] {
        state
            .store
            .as_utxo()
            .unwrap()
            .store_block_section(&[id; 32], &vec![42; 1_100_000])
            .unwrap();
    }
    let work = state.serve_throttle.remaining_serve_work(now);
    let bytes = state.serve_throttle.remaining_bytes(peer, now);
    request(&mut state, peer, now, 1, vec![[1; 32], [2; 32], [3; 32]]);
    assert_eq!(
        next_control(&mut rx),
        ExtensionMessage::Decline {
            tag: 1,
            reasons: vec![4]
        }
    );
    let mut cost = 8;
    for id in [1, 3] {
        let frame = rx.try_recv().unwrap();
        assert_eq!(frame.code, CODE_MODIFIER);
        cost += frame.payload.len() as u64;
        let items = message::deserialize_modifiers(&frame.payload)
            .unwrap()
            .modifiers;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, [id; 32]);
    }
    assert_eq!(
        bytes - state.serve_throttle.remaining_bytes(peer, now),
        cost
    );
    assert_eq!(work - state.serve_throttle.remaining_serve_work(now), 3);
    assert!(rx.try_recv().is_err());
}
