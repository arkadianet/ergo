//! Matched pages enter the same real-PoW pipeline as ordinary headers.
use super::*;
use ergo_p2p::delivery::{DeliveryAction, ModifierStatus};
use ergo_ser::header::serialize_header;
use ergo_state::StateBackendKind;

#[test]
fn maximum_page_settles_racing_requests_and_rehydrates_the_index() {
    let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../../test-vectors/mainnet/headers_1_500.json"
    ))
    .unwrap();
    let mut headers = rows
        .iter()
        .map(|row| hex::decode(row["bytes"].as_str().unwrap()).unwrap());
    let mut store = StateBackendKind::Utxo(open_initialized_store());
    let anchor = header_proc::process_header(&mut store, &headers.next().unwrap())
        .unwrap()
        .header_id;
    let mut executor = restarted_executor(&store);
    let mut coordinator = SyncCoordinator::new(0);
    let now = Instant::now();
    let page: Vec<_> = headers.take(400).collect();
    // Draft EIP interoperability vector. Check the same page that will
    // enter validation, including a real compressed transport round trip.
    let plain = ergo_p2p::extensions::ExtensionMessage::Headers {
        tag: 8,
        headers: page,
    }
    .encode()
    .unwrap();
    assert_eq!(plain.len() + 13, 112_295);
    assert_eq!(hex::encode(&blake2b256(&plain).as_bytes()[..4]), "809a584d");
    assert_eq!(
        hex::encode(blake2b256(&plain[7..]).as_bytes()),
        "5b0a32b474e1b9c3687857f768bd4899968e080ca80157b2036220354dfd3fb2"
    );
    let compressed = ergo_p2p::extensions::compress_header_page(&plain).unwrap();
    let page = ergo_p2p::extensions::ExtensionMessage::decode(&compressed)
        .unwrap()
        .into_headers(400)
        .unwrap();
    let first = *blake2b256(&page[0]).as_bytes();
    let last = *blake2b256(&page[399]).as_bytes();
    assert_eq!(
        hex::encode(last),
        "1ad70106e443d6617a33505075413c9ac8de7d0a8adf7751097ef4838567250a"
    );
    let other = peer(9031);
    coordinator
        .delivery_mut()
        .request(other, 101, &[first], now);
    let result =
        executor.import_header_range(peer(9030), anchor, page, &mut store, &mut coordinator, now);
    assert!(result.actions.is_empty());
    assert!(result.complete);
    assert_eq!(result.accepted, 400);
    assert_eq!(executor.header_perf.take().headers, 400);
    assert_eq!(executor.orphan_headers_len(), 0);
    assert_eq!(coordinator.take_first_deliverers().len(), 400);
    assert_eq!(coordinator.delivery().inflight_count(&other), 0);
    assert_eq!(
        coordinator.delivery().on_received(101, &first, &other),
        DeliveryAction::Ignore
    );
    assert_eq!(
        coordinator.delivery().status(101, &last),
        ModifierStatus::Received
    );
    assert_eq!(store.chain_state_meta().best_header_id, last);
    assert_eq!(store.get_header_id_at_height(401).unwrap(), Some(last));
    assert_eq!(restarted_executor(&store).header_index_get(401), Some(last));
}

#[test]
fn stale_empty_and_malformed_pages_do_no_pow_or_buffering() {
    let h = mainnet_headers_1_10();
    let mut store = sparse_popow_store(&h, &[1, 5], 6..=7);
    let anchor = store.chain_state_meta().best_header_id;
    let mut exec = restarted_executor(&store);
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let eighth = h[7].0.clone();
    let mut bad_height = h[8].1.clone();
    bad_height.height += 1;
    let mut trailing = h[8].0.clone();
    trailing.push(0);
    // A leading zero on the proof distance is valid in a legacy 33 and
    // normalizes to the same ID, but is not a canonical range encoding.
    let mut padded = eighth.clone();
    let AutolykosSolution::V1 { d, .. } = &h[7].1.solution else {
        panic!()
    };
    let len_index = padded.len() - d.len() - 1;
    padded[len_index] += 1;
    padded.insert(len_index + 1, 0);
    assert_eq!(
        ergo_ser::header::header_id_from_bytes(&padded)
            .unwrap()
            .as_bytes(),
        blake2b256(&eighth).as_bytes()
    );
    for (after, page, penalize) in [
        (id(42), vec![eighth.clone()], false),
        (
            *blake2b256(&h[5].0).as_bytes(),
            vec![h[6].0.clone(), eighth.clone()],
            false,
        ),
        (anchor, vec![padded], true),
        (anchor, vec![], false),
        (anchor, vec![eighth.clone(); 401], true),
        (anchor, vec![vec![0; 1000]], true),
        (anchor, vec![h[8].0.clone(), eighth.clone()], true),
        (anchor, vec![eighth.clone(), eighth.clone()], true),
        (anchor, vec![eighth.clone(), h[9].0.clone()], true),
        (
            anchor,
            vec![eighth.clone(), serialize_header(&bad_height).unwrap().0],
            true,
        ),
        (anchor, vec![eighth, trailing], true),
    ] {
        let result = exec.import_header_range(peer(9030), after, page, &mut store, &mut coord, now);
        assert!(!result.complete);
        assert_eq!(result.accepted, 0);
        if penalize {
            assert!(matches!(
                result.actions.as_slice(),
                [Action::Penalize {
                    penalty: Penalty::Misbehavior,
                    ..
                }]
            ));
        } else {
            assert!(result.actions.is_empty());
        }
    }
    assert_eq!(exec.header_perf.take().headers, 0);
    assert_eq!(store.chain_state_meta().best_header_id, anchor);
    assert_eq!(exec.orphan_headers_len(), 0);
    assert!(coord.take_first_deliverers().is_empty());
}

#[test]
fn first_failed_pow_or_checkpoint_stops_the_page_and_preserves_the_valid_prefix() {
    let h = mainnet_headers_1_10();
    for bad_pow in [false, true] {
        let mut store = sparse_popow_store(&h, &[1, 5], 6..=7);
        let anchor = store.chain_state_meta().best_header_id;
        let mut exec = restarted_executor(&store);
        let mut coord = SyncCoordinator::new(0);
        let mut ninth = h[8].1.clone();
        if bad_pow {
            let AutolykosSolution::V1 { nonce, .. } = &mut ninth.solution else {
                panic!()
            };
            nonce[0] ^= 1;
        } else {
            exec.set_header_checkpoint(Some(header_proc::HeaderCheckpoint {
                height: 9,
                block_id: id(99),
            }));
        }
        let (bytes, ninth_id) = serialize_header(&ninth).unwrap();
        let mut tenth = h[9].1.clone();
        tenth.parent_id = ninth_id;
        let (tail, last_id) = serialize_header(&tenth).unwrap();
        let now = Instant::now();
        coord
            .delivery_mut()
            .request(peer(9031), 101, &[*ninth_id.as_bytes()], now);
        let page = vec![h[7].0.clone(), bytes, tail];
        let result =
            exec.import_header_range(peer(9030), anchor, page, &mut store, &mut coord, now);
        assert!(!result.complete);
        assert_eq!(result.accepted, 1);
        assert!(
            matches!(result.actions.as_slice(), [Action::Penalize { peer: p, penalty: Penalty::Misbehavior }] if *p == peer(9030))
        );
        assert_eq!(exec.orphan_headers_len(), 0);
        assert_eq!(store.chain_state_meta().best_header_height, 8);
        assert_eq!(
            coord.delivery().status(101, ninth_id.as_bytes()),
            ModifierStatus::Requested
        );
        assert!(store.get_header(ninth_id.as_bytes()).unwrap().is_none());
        assert!(store.get_header(last_id.as_bytes()).unwrap().is_none());
        assert_eq!(
            restarted_executor(&store).header_index_get(8),
            Some(*blake2b256(&h[7].0).as_bytes())
        );
    }
}

#[test]
fn range_wakes_legacy_orphans_and_counts_only_its_own_headers() {
    let h = mainnet_headers_1_10();
    let mut store = sparse_popow_store(&h, &[1, 5], 6..=7);
    let anchor = store.chain_state_meta().best_header_id;
    let mut exec = restarted_executor(&store);
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    exec.execute(validate_header_action(&h, 9), &mut store, &mut coord, now);
    assert_eq!(exec.orphan_headers_len(), 1);
    coord.sync_state_mut().mark_headers_chain_synced();
    let result = exec.import_header_range(
        peer(9031),
        anchor,
        vec![h[7].0.clone()],
        &mut store,
        &mut coord,
        now,
    );
    assert!(result.complete);
    assert_eq!(result.accepted, 1);
    assert_eq!(store.chain_state_meta().best_header_height, 9);
    assert_eq!(exec.orphan_headers_len(), 0);
    // The ordinary section download window and sender attribution still apply.
    assert_eq!(result.actions.len(), 4);
    assert!(result.actions.iter().all(|action| matches!(
        action,
        Action::SendToPeer {
            code: ergo_p2p::message::CODE_REQUEST_MODIFIER,
            ..
        }
    )));
    assert_eq!(coord.sync_state().pending_count(), 2);
}
