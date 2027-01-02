use super::*;
use crate::node::tests::{connect_test_peer, make_state};
use crate::node::{handle_message, sync_helpers};
use crate::peer_loop::outbound::Receiver;
use ergo_p2p::message::{CODE_P2P_EXTENSION, CODE_SYNC_INFO};
use ergo_p2p::peer::SyncVersion;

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
        .header_ranges = true;
    rx
}

fn seed(state: &mut NodeState, count: usize) -> [u8; 32] {
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../../test-vectors/mainnet/headers_1_10.json"
    ))
    .unwrap();
    state
        .store
        .as_utxo_mut()
        .unwrap()
        .initialize_genesis(&[])
        .unwrap();
    let mut first = None;
    for row in rows.iter().take(count) {
        let bytes = hex::decode(row["bytes"].as_str().unwrap()).unwrap();
        let id = ergo_sync::header_proc::process_header(&mut state.store, &bytes)
            .unwrap()
            .header_id;
        first.get_or_insert(id);
    }
    first.unwrap()
}

fn next(rx: &mut Receiver) -> ExtensionMessage {
    let frame = rx.try_recv().unwrap();
    assert_eq!(frame.code, CODE_P2P_EXTENSION);
    ExtensionMessage::decode(&frame.payload).unwrap()
}

fn expects_fallback(actions: &[Action], target: PeerId) {
    assert!(actions.iter().any(|action| matches!(action,
        Action::SendToPeer { peer, code: CODE_SYNC_INFO, .. } if *peer == target
    )));
}

#[test]
fn only_the_matching_response_can_consume_a_live_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("node.redb"));
    let now = Instant::now();
    let a = peer(1);
    let b = peer(2);
    let mut rx = connect(&mut state, a, now);
    let _other = connect(&mut state, b, now);
    // No locally validated point yet. Normal SyncInfo discovers genesis.
    sync_helpers::send_initial_sync_info(&mut state, &a, SyncVersion::V2, now);
    assert_eq!(rx.try_recv().unwrap().code, CODE_SYNC_INFO);
    let after = seed(&mut state, 1);
    sync_helpers::send_initial_sync_info(&mut state, &a, SyncVersion::V2, now);
    assert_eq!(
        next(&mut rx),
        ExtensionMessage::GetHeaders {
            tag: 1,
            after,
            limit: 400
        }
    );
    assert!(try_request(&mut state, a, now));
    assert!(rx.try_recv().is_err());
    assert!(!try_request(&mut state, b, now), "same anchor");
    // A syntactically bad compressed frame must be ignored before codec
    // admission unless the socket AND live tag match.
    let mut bad = vec![4, 1, 2, 0, 0, 0, 2, 0, 0, 0, 12, 0];
    assert!(!solicited(&state, &a, &bad));
    assert!(handle(&mut state, a, &bad, now).is_empty());
    bad[6] = 1;
    assert!(handle(&mut state, b, &bad, now).is_empty());
    assert!(solicited(&state, &a, &bad));
    let actions = handle_message(&mut state, a, CODE_P2P_EXTENSION, &bad, now);
    expects_fallback(&actions, a);
    assert!(actions.iter().any(|a| matches!(a, Action::Penalize { .. })));
    assert!(!waiting(&state, &a));
    assert!(handle(&mut state, a, &bad, now).is_empty());
    assert_eq!(state.sections_received_total, 0);
    assert_eq!(state.executor.orphan_headers_len(), 0);
}

#[test]
fn empty_or_timed_out_pages_resume_legacy_without_retrying_the_same_tag() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("node.redb"));
    let now = Instant::now();
    let a = peer(1);
    let mut rx = connect(&mut state, a, now);
    let after = seed(&mut state, 1);
    assert!(try_request(&mut state, a, now));
    next(&mut rx);
    expire(&mut state, now + DELIVERY_TIMEOUT);
    assert_eq!(rx.try_recv().unwrap().code, CODE_SYNC_INFO);
    assert!(!waiting(&state, &a));
    assert!(!try_request(&mut state, a, now + DELIVERY_TIMEOUT));
    let later = now + DELIVERY_TIMEOUT + FALLBACK_INTERVAL;
    assert!(try_request(&mut state, a, later));
    assert_eq!(
        next(&mut rx),
        ExtensionMessage::GetHeaders {
            tag: 2,
            after,
            limit: 400
        }
    );
    let empty = |tag| {
        ExtensionMessage::Headers {
            tag,
            headers: vec![],
        }
        .encode()
        .unwrap()
    };
    assert!(handle(&mut state, a, &empty(1), later).is_empty());
    assert!(waiting(&state, &a));
    let actions = handle(&mut state, a, &empty(2), later);
    expects_fallback(&actions, a);
    assert_eq!(actions.len(), 1);
    assert!(!waiting(&state, &a));
    assert_eq!(state.peer_manager.get(&a).unwrap().last_progress, now);
    state
        .registry
        .peers
        .get_mut(&a)
        .unwrap()
        .extensions
        .headers
        .last_sent = u32::MAX;
    assert!(!try_request(&mut state, a, later + FALLBACK_INTERVAL));
}

#[test]
fn full_page_resumes_after_the_peer_or_global_work_window_resets() {
    let raw = std::fs::read("../test-vectors/mainnet/headers_1_2000.json").unwrap();
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&raw).unwrap();
    let page = ExtensionMessage::Headers {
        tag: 1,
        headers: rows[1..=usize::from(MAX_HEADER_COUNT)]
            .iter()
            .map(|row| hex::decode(row["bytes"].as_str().unwrap()).unwrap())
            .collect(),
    }
    .encode()
    .unwrap();
    for global in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("node.redb"));
        let now = Instant::now();
        let a = peer(1);
        let mut rx = connect(&mut state, a, now);
        seed(&mut state, 1);
        assert!(try_request(&mut state, a, now));
        next(&mut rx);
        // Spend the rest of this window before the full response arrives.
        let (window, cap) = if global {
            (&mut state.registry.header_work, GLOBAL_WORK)
        } else {
            let runtime = state.registry.peers.get_mut(&a).unwrap();
            (&mut runtime.extensions.headers.request_work, PEER_WORK)
        };
        assert!(window.reserve(now, cap - u32::from(MAX_HEADER_COUNT), cap));
        expects_fallback(&handle(&mut state, a, &page, now), a);
        let tip = state.store.chain_state_meta();
        assert_eq!(tip.best_header_height, 1 + u32::from(MAX_HEADER_COUNT));
        assert!(!waiting(&state, &a));
        assert!(!try_request(
            &mut state,
            a,
            now + Duration::from_millis(999)
        ));
        assert!(try_request(&mut state, a, now + Duration::from_secs(1)));
        assert_eq!(
            next(&mut rx),
            ExtensionMessage::GetHeaders {
                tag: 2,
                after: tip.best_header_id,
                limit: MAX_HEADER_COUNT,
            }
        );
    }
}

#[test]
fn budget_and_queue_bound_even_empty_or_replayed_requests() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("node.redb"));
    let now = Instant::now();
    let peer = peer(1);
    let mut rx = connect(&mut state, peer, now);
    let request = |state: &mut NodeState, tag, at| {
        let payload = ExtensionMessage::GetHeaders {
            tag,
            after: [77; 32],
            limit: 400,
        }
        .encode()
        .unwrap();
        assert!(handle_message(state, peer, CODE_P2P_EXTENSION, &payload, at).is_empty());
    };
    let budget = state.serve_throttle.remaining_serve_work(now);
    request(&mut state, 1, now);
    let held = rx.try_recv().unwrap();
    assert_eq!(
        ExtensionMessage::decode(&held.payload).unwrap(),
        ExtensionMessage::Headers {
            tag: 1,
            headers: vec![]
        }
    );
    request(&mut state, 2, now);
    assert!(rx.try_recv().is_err());
    drop(held);
    request(&mut state, 1, now);
    request(&mut state, 2, now);
    assert!(rx.try_recv().is_err());
    assert_eq!(state.serve_throttle.remaining_serve_work(now), budget - 400);
    for tag in 3..=16 {
        request(&mut state, tag, now);
        next(&mut rx);
    }
    request(&mut state, 17, now);
    assert!(rx.try_recv().is_err());
    let left = state.serve_throttle.remaining_serve_work(now);
    assert_eq!(left, budget - PEER_WORK);
    assert!(state.serve_throttle.try_record_serve_work(now, left));
    request(&mut state, 18, now + Duration::from_secs(1));
    assert!(rx.try_recv().is_err());
    assert_eq!(state.peer_manager.get(&peer).unwrap().last_progress, now);
}

#[test]
fn a_short_page_uses_canonical_successors_and_a_stale_anchor_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = make_state(&dir.path().join("server.redb"));
    let mut client = make_state(&dir.path().join("client.redb"));
    let after = seed(&mut server, 5);
    assert_eq!(seed(&mut client, 1), after);
    let (headers, cost) = successors(&server.store, after, 400, 400409);
    assert_eq!(headers.len(), 4);
    assert_eq!(
        cost,
        9 + headers.iter().map(|b| 2 + b.len() as u64).sum::<u64>()
    );
    let first_fits = 9 + 2 + headers[0].len() as u64;
    assert_eq!(
        successors(&server.store, after, 400, first_fits).0,
        headers[..1]
    );
    assert_eq!(successors(&server.store, after, 2, 400409).0, headers[..2]);
    let now = Instant::now();
    let a = peer(1);
    let _rx = connect(&mut client, a, now);
    assert!(try_request(&mut client, a, now));
    // Legacy delivery races the page. Its stale range cannot create a
    // side branch or duplicate the progress accounting.
    ergo_sync::header_proc::process_header(&mut client.store, &headers[0]).unwrap();
    let encoded = ExtensionMessage::Headers {
        tag: 1,
        headers: headers.clone(),
    }
    .encode()
    .unwrap();
    let actions = handle(&mut client, a, &encoded, now);
    expects_fallback(&actions, a);
    assert_eq!(actions.len(), 1);
    assert_eq!(client.sections_received_total, 0);
    assert_eq!(client.store.chain_state_meta().best_header_height, 2);
    let later = now + FALLBACK_INTERVAL;
    assert!(try_request(&mut client, a, later));
    let encoded = ExtensionMessage::Headers {
        tag: 2,
        headers: headers[1..].to_vec(),
    }
    .encode()
    .unwrap();
    expects_fallback(&handle(&mut client, a, &encoded, later), a);
    assert_eq!(client.sections_received_total, 3);
    assert_eq!(client.store.chain_state_meta().best_header_height, 5);
    assert_eq!(client.executor.orphan_headers_len(), 0);
    assert!(!try_request(&mut client, a, later + Duration::from_secs(1)));
}

#[test]
fn outstanding_and_validation_caps_survive_many_independent_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("node.redb"));
    let now = Instant::now();
    seed(&mut state, 1);
    let mut receivers: Vec<_> = (1..=9).map(|n| connect(&mut state, peer(n), now)).collect();
    // Simulate eight requests anchored at successive tips that have since
    // been superseded by standard deliveries from other senders.
    for i in 1..=8 {
        assert!(try_request(&mut state, peer(i), now));
        let live = &mut state
            .registry
            .peers
            .get_mut(&peer(i))
            .unwrap()
            .extensions
            .headers
            .request;
        live.as_mut().unwrap().after = [i; 32];
    }
    assert!(!try_request(&mut state, peer(9), now));
    assert!(receivers[8].try_recv().is_err());
    crate::node::cleanup_disconnected_peer(&mut state, &peer(1));
    assert!(try_request(&mut state, peer(9), now));
    // Releasing a page frees a slot but never refunds validation work.
    state
        .registry
        .peers
        .get_mut(&peer(9))
        .unwrap()
        .extensions
        .headers
        .request = None;
    let used = 9 * u32::from(MAX_HEADER_COUNT);
    assert!(state
        .registry
        .header_work
        .reserve(now, GLOBAL_WORK - used, GLOBAL_WORK));
    assert!(!try_request(&mut state, peer(9), now));
    assert!(try_request(
        &mut state,
        peer(9),
        now + Duration::from_secs(1)
    ));
}
