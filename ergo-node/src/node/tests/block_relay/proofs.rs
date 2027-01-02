use ergo_p2p::extensions::{ExtensionMessage, ProofMessage};
use ergo_sync::proof_client::{verify_response, ProofResult};

fn query(
    state: &mut NodeState,
    peer: SocketAddr,
    now: Instant,
    rx: &mut crate::peer_loop::outbound::Receiver,
    req: &ProofMessage,
) -> Option<ProofMessage> {
    let payload = ExtensionMessage::Proof(req.clone()).encode().unwrap();
    let actions = handle_message(state, peer, message::CODE_P2P_EXTENSION, &payload, now);
    assert!(actions.is_empty());
    let frame = rx.try_recv().ok()?;
    assert_eq!(frame.code, message::CODE_P2P_EXTENSION);
    let ExtensionMessage::Proof(response) = ExtensionMessage::decode(&frame.payload).unwrap()
    else {
        panic!("expected proof reply");
    };
    Some(response)
}

#[test]
fn proofs_against_applied_mainnet_blocks_are_bound_to_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let ids = prepare_mainnet_catch_up(state.store.as_utxo_mut().unwrap());
    let now = Instant::now();
    state
        .executor
        .try_apply_next_blocks(&mut state.store, &mut state.coordinator, now);
    assert_eq!(state.store.chain_state_meta().best_full_block_id, ids[9]);
    let header = |idx: usize| {
        read_header(&mut VlqReader::new(
            &state.store.get_header(&ids[idx]).unwrap().unwrap(),
        ))
        .unwrap()
    };
    let (tip, first) = (header(9), header(0));
    let (key, value) = crate::genesis::mainnet_genesis_boxes()
        .into_iter()
        .find(|(key, _)| state.store.as_utxo().unwrap().get_box_bytes(key).is_some())
        .unwrap();
    let peer = test_peer();
    let mut rx = connect_test_peer(&mut state, peer, now);
    let get = ProofMessage::GetBoxProof {
        tag: 1,
        header_id: ids[9],
        ids: vec![key, [42; 32]],
    };
    assert!(query(&mut state, peer, now, &mut rx, &get).is_none());
    state
        .registry
        .peers
        .get_mut(&peer)
        .unwrap()
        .extensions
        .agreed
        .proofs = true;
    let boxes = query(&mut state, peer, now, &mut rx, &get).unwrap();
    assert_eq!(
        verify_response(&tip, &get, &boxes),
        Some(ProofResult::Boxes(vec![Some(value), None]))
    );
    assert!(verify_response(&first, &get, &boxes).is_none());
    assert!(verify_response(&tip, &get, &ProofMessage::Unavailable { tag: 2 }).is_none());
    // An unsolicited reply and a replay buy no response and spend no work.
    assert!(query(&mut state, peer, now, &mut rx, &boxes).is_none());
    assert!(query(&mut state, peer, now, &mut rx, &get).is_none());
    let id = hex::decode("4c6282be413c6e300a530618b37790be5f286ded758accc2aebd41554a1be308")
        .unwrap()
        .try_into()
        .unwrap();
    let tx = ProofMessage::GetTxProof {
        tag: 2,
        header_id: ids[0],
        ids: vec![id, [42; 32]],
    };
    let reply = query(&mut state, peer, now, &mut rx, &tx).unwrap();
    assert_eq!(
        verify_response(&first, &tx, &reply),
        Some(ProofResult::Included(vec![true, false]))
    );
    let older = |tag| ProofMessage::GetBoxProof {
        tag,
        header_id: ids[0],
        ids: vec![key],
    };
    assert!(query(&mut state, peer, now, &mut rx, &older(3)).is_none());
    let later = now + Duration::from_secs(1);
    let unavailable = query(&mut state, peer, later, &mut rx, &older(4)).unwrap();
    assert_eq!(
        verify_response(&first, &older(4), &unavailable),
        Some(ProofResult::Unavailable)
    );
}

#[test]
fn proof_work_limit_is_shared_across_sockets_even_on_misses() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = make_state(&dir.path().join("state.redb"));
    let now = Instant::now();
    for idx in 1..=5 {
        let peer = SocketAddr::from(([11, idx, 0, 1], 9030));
        let mut rx = connect_test_peer(&mut state, peer, now);
        state
            .registry
            .peers
            .get_mut(&peer)
            .unwrap()
            .extensions
            .agreed
            .proofs = true;
        let request = ProofMessage::GetBoxProof {
            tag: 1,
            header_id: [1; 32],
            ids: vec![[1; 32]],
        };
        assert_eq!(
            query(&mut state, peer, now, &mut rx, &request).is_some(),
            idx <= 4
        );
    }
}
