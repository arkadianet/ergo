// ----- which AD proofs a UTXO node keeps -----

fn ad_proof_section(state: &NodeState, block: [u8; 32]) -> [u8; 32] {
    let bytes = state.store.get_header(&block).unwrap().unwrap();
    let header = read_header(&mut VlqReader::new(&bytes)).unwrap();
    ExpectedSections::from_header(
        &block,
        header.transactions_root.as_bytes(),
        header.extension_root.as_bytes(),
        header.ad_proofs_root.as_bytes(),
    )
    .ad_proofs_id
}

fn has_ad_proof(state: &NodeState, block: [u8; 32]) -> bool {
    let id = ad_proof_section(state, block);
    state.store.get_block_section(&id).unwrap().is_some()
}

/// Heights from one whose block still has its proof.
fn heights_with_ad_proof(state: &NodeState, blocks: &[[u8; 32]]) -> Vec<u32> {
    (1..)
        .zip(blocks)
        .filter(|(_, id)| has_ad_proof(state, **id))
        .map(|(height, _)| height)
        .collect()
}

fn compat_bridge(state: &NodeState) -> crate::api_bridge::ScalaCompatBridge {
    let spec = ergo_chain_spec::ChainSpec::devnet();
    crate::api_bridge::ScalaCompatBridge::new(
        std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::snapshot::NodeSnapshot::empty(
                ergo_api::types::ApiInfo {
                    agent_name: "test".into(),
                    node_name: "test".into(),
                    network: "devnet".into(),
                    version: "test".into(),
                    started_at_unix_ms: 0,
                    uptime_seconds: 0,
                    target_block_interval_ms: 1,
                },
                ergo_api::types::ApiWeightFunction::Cost,
            ),
        )),
        crate::api_bridge::ScalaCompatStatic {
            name: "test".into(),
            app_version: "test".into(),
            network: "devnet".into(),
            state_type: crate::config::StateType::Utxo,
            launch_time_unix_ms: 0,
            voting_length: spec.voting.voting_length,
            rest_api_url: None,
            min_relay_fee_nano_erg: 0,
        },
        state.store.as_utxo().unwrap().reader_handle(),
        spec.difficulty,
    )
}

fn set_suffix(state: &mut NodeState, length: Option<u32>) {
    state
        .store
        .as_utxo_mut()
        .unwrap()
        .set_ad_proofs_suffix_length(length, true);
}

#[test]
fn node_without_ad_proofs_mines_serves_and_answers_without_them() {
    use ergo_api::NodeChainQuery;
    let dir = tempfile::tempdir().unwrap();
    let (mut state, handle) = named_devnet_node(dir.path(), "miner");
    let (mut peer, _) = named_devnet_node(dir.path(), "peer");
    set_suffix(&mut state, None);
    let mut rx = register_connected_peer(&mut state, test_peer());
    for _ in 0..3 {
        let block = mine_and_apply(&mut state, &handle);
        assert!(!has_ad_proof(&state, block));

        // Mined blocks are announced without the proof, and everything that
        // is announced is served.
        let announced = inventories(&mut rx);
        let kinds: Vec<_> = announced.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [101, 102, 108]);
        assert_announced_ids_served(&mut state, &announced);
        // A request for the proof gets no reply.
        let proof = ad_proof_section(&state, block);
        let request = message::serialize_inv(&InvData {
            type_id: ModifierTypeId::ADProofs.as_byte(),
            ids: vec![proof],
        })
        .unwrap();
        assert!(handle_message(
            &mut state,
            test_peer(),
            message::CODE_REQUEST_MODIFIER,
            &request,
            Instant::now(),
        )
        .is_empty());

        // The block is complete for the API, with `adProofs: null`; the proof
        // itself is not found.
        let api = compat_bridge(&state);
        let full = api.full_block_by_id(&hex::encode(block)).unwrap();
        assert!(full.ad_proofs.is_none());
        assert_eq!(full.header.ad_proofs_id, hex::encode(proof));
        assert!(api.modifier_by_id(&hex::encode(proof)).is_none());

        // Another node applies the block from what this one has.
        let header = state.store.get_header(&block).unwrap().unwrap();
        remote_header(&mut peer, &header);
        for (kind, ids) in &announced[1..] {
            let bytes = state.store.get_block_section(&ids[0]).unwrap().unwrap();
            peer.store
                .store_block_section_typed(&ids[0], &bytes, *kind)
                .unwrap();
        }
        apply(&mut peer, block);
    }
}

#[test]
fn recent_block_sizes_follow_the_removal_of_ad_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let (mut state, handle) = named_devnet_node(dir.path(), "sizes");
    let blocks: Vec<_> = (0..4)
        .map(|_| mine_and_apply(&mut state, &handle))
        .collect();
    let proof_len = |state: &NodeState, height: usize| {
        let proof = ad_proof_section(state, blocks[height - 1]);
        state
            .store
            .get_block_section(&proof)
            .unwrap()
            .unwrap()
            .len() as u64
    };
    let sizes = |state: &NodeState| {
        state
            .recent_blocks_cache
            .as_ref()
            .unwrap()
            .blocks
            .iter()
            .map(|b| (b.height, b.size_bytes))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    handle_sync_tick_at(&mut state, Instant::now());
    let before = sizes(&state);
    let proofs: Vec<_> = (1..=4).map(|h| proof_len(&state, h)).collect();
    assert!(proofs.iter().all(|n| *n > 0));
    set_suffix(&mut state, Some(1));
    // Proofs at heights 1 and 2 leave the store without the tip moving.
    handle_sync_tick_at(&mut state, Instant::now());
    let same_tip = sizes(&state);
    for h in 1..=4 {
        let removed = if h < 3 { proofs[h as usize - 1] } else { 0 };
        assert_eq!(same_tip[&h], before[&h] - removed, "height {h}");
    }
    // A new tip normally reuses its ancestors. Height 3 just lost its proof.
    mine_and_apply(&mut state, &handle);
    handle_sync_tick_at(&mut state, Instant::now());
    let advanced = sizes(&state);
    assert_eq!(advanced[&3], before[&3] - proofs[2]);
    assert_eq!(advanced[&4], before[&4]);
    assert_eq!(advanced[&2], same_tip[&2]);
}

#[test]
fn recent_blocks_retry_the_oldest_height_after_a_proof_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let (mut state, handle) = named_devnet_node(dir.path(), "retry");
    let first = mine_and_apply(&mut state, &handle);
    for _ in 2..=4 {
        mine_and_apply(&mut state, &handle);
    }
    handle_sync_tick_at(&mut state, Instant::now());
    let cached = state.recent_blocks_cache.as_ref().unwrap();
    let original = cached.blocks.clone();
    let scan = cached.proof_scan;
    assert_eq!(original.len(), 4);
    let proof = ad_proof_section(&state, first);
    let proof_len = state
        .store
        .get_block_section(&proof)
        .unwrap()
        .unwrap()
        .len() as u64;

    // The sweep remeasures height 1 while its extension is unavailable.
    // The remaining [4, 3, 2] is contiguous but incomplete.
    let kind = ModifierTypeId::Extension.as_byte();
    let (_, ids) = stored_inventory(&state, first)
        .into_iter()
        .find(|(ty, _)| *ty == kind)
        .unwrap();
    let id = ids[0];
    let ext = state.store.get_block_section(&id).unwrap().unwrap();
    assert!(state.store.delete_block_section(&id).unwrap());
    set_suffix(&mut state, Some(2));
    handle_sync_tick_at(&mut state, Instant::now());
    assert!(!has_ad_proof(&state, first));
    let retained = state.recent_blocks_cache.as_ref().unwrap();
    assert_eq!(retained.proof_scan, scan);
    assert!(std::sync::Arc::ptr_eq(&retained.blocks, &original));

    state
        .store
        .store_block_section_typed(&id, &ext, kind)
        .unwrap();
    handle_sync_tick_at(&mut state, Instant::now());
    let refreshed = state.recent_blocks_cache.as_ref().unwrap();
    assert!(refreshed.proof_scan > scan);
    assert_eq!(refreshed.blocks.len(), 4);
    assert_eq!(refreshed.blocks[3].height, 1);
    assert_eq!(
        refreshed.blocks[3].size_bytes,
        original[3].size_bytes - proof_len
    );
}

#[test]
fn ad_proofs_that_leave_the_suffix_are_removed_by_the_sync_tick() {
    let dir = tempfile::tempdir().unwrap();
    let (mut state, handle) = named_devnet_node(dir.path(), "node");
    let blocks: Vec<_> = (0..8)
        .map(|_| mine_and_apply(&mut state, &handle))
        .collect();
    handle_sync_tick_at(&mut state, Instant::now());
    let all: Vec<_> = (1..=8).collect();
    assert_eq!(heights_with_ad_proof(&state, &blocks), all);
    // Without the setting, stored proofs stay when they leave the suffix.
    let store = state.store.as_utxo_mut().unwrap();
    store.set_ad_proofs_suffix_length(Some(2), false);
    handle_sync_tick_at(&mut state, Instant::now());
    assert_eq!(heights_with_ad_proof(&state, &blocks), all);

    set_suffix(&mut state, Some(2));
    handle_sync_tick_at(&mut state, Instant::now());
    assert_eq!(heights_with_ad_proof(&state, &blocks), [6, 7, 8]);
    // Transactions and extensions stay.
    for id in &blocks {
        for (kind, ids) in stored_inventory(&state, *id) {
            if kind == 102 || kind == 108 {
                assert!(state.store.get_block_section(&ids[0]).unwrap().is_some());
            }
        }
    }
    // The type index forgets a removed proof as well.
    let reader = state.store.as_utxo().unwrap().reader_handle();
    let removed = ad_proof_section(&state, blocks[0]);
    assert!(reader.get_modifier_type(&removed).unwrap().is_none());

    let mut blocks = blocks;
    blocks.push(mine_and_apply(&mut state, &handle));
    handle_sync_tick_at(&mut state, Instant::now());
    assert_eq!(heights_with_ad_proof(&state, &blocks), [7, 8, 9]);

    set_suffix(&mut state, None);
    handle_sync_tick_at(&mut state, Instant::now());
    assert!(heights_with_ad_proof(&state, &blocks).is_empty());
}

/// Every call does a bounded piece, and a restart goes on from there.
#[test]
fn ad_proof_removal_is_bounded_and_resumes_after_restart() {
    use ergo_state::store::SectionRemovalLimits;
    let dir = tempfile::tempdir().unwrap();
    let difficulty = ergo_chain_spec::ChainSpec::devnet().difficulty;
    let (mut state, handle) = named_devnet_node(dir.path(), "node");
    let blocks: Vec<_> = (0..9)
        .map(|_| mine_and_apply(&mut state, &handle))
        .collect();
    let remove = |state: &mut NodeState, limits: SectionRemovalLimits| {
        let store = state.store.as_utxo_mut().unwrap();
        store.set_ad_proofs_suffix_length(Some(1), true);
        store.remove_expired_ad_proofs(limits).unwrap()
    };
    let wide = SectionRemovalLimits {
        time: Duration::from_secs(60),
        ..Default::default()
    };
    // One proof reaches the byte limit.
    let one = SectionRemovalLimits { bytes: 1, ..wide };
    assert_eq!(remove(&mut state, one), 1);
    assert_eq!(remove(&mut state, one), 1);
    assert_eq!(
        heights_with_ad_proof(&state, &blocks),
        (3..=9).collect::<Vec<_>>()
    );
    // No time left still makes progress.
    let hurried = SectionRemovalLimits {
        time: Duration::ZERO,
        ..wide
    };
    assert_eq!(remove(&mut state, hurried), 1);
    let two_heights = SectionRemovalLimits { heights: 2, ..wide };
    assert_eq!(remove(&mut state, two_heights), 2);
    assert_eq!(heights_with_ad_proof(&state, &blocks), [6, 7, 8, 9]);
    drop(state);

    let mut state = reopened_node(&dir.path().join("node"), difficulty);
    // Starting over at height one would find nothing in one height.
    let one_height = SectionRemovalLimits { heights: 1, ..wide };
    assert_eq!(remove(&mut state, one_height), 1);
    assert_eq!(remove(&mut state, wide), 1);
    assert_eq!(heights_with_ad_proof(&state, &blocks), [8, 9]);
    assert_eq!(remove(&mut state, wide), 0);
}

#[test]
fn proof_section_size_limit_is_what_one_modifier_message_carries() {
    use ergo_state::store::ad_proofs::MAX_SENDABLE_SECTION_BYTES;
    assert!(message::single_modifier_fits(MAX_SENDABLE_SECTION_BYTES));
    assert!(!message::single_modifier_fits(
        MAX_SENDABLE_SECTION_BYTES + 1
    ));
}

/// A digest node applies blocks from their proofs and keeps them.
#[test]
fn digest_node_keeps_the_ad_proofs_it_applies() {
    let dir = tempfile::tempdir().unwrap();
    let (mut source, handle) = named_devnet_node(dir.path(), "source");
    let mut state = digest_peer(&mut source, dir.path());
    state.coordinator.set_requires_proofs(true);
    let blocks: Vec<_> = (0..4)
        .map(|_| {
            let id = mine_and_apply(&mut source, &handle);
            copy_remote_block(&source, &mut state, id);
            apply(&mut state, id);
            id
        })
        .collect();
    handle_sync_tick_at(&mut state, Instant::now());
    assert_eq!(heights_with_ad_proof(&state, &blocks), [1, 2, 3, 4]);
}

// ----- blocks below the pruning floor -----

/// Heights from one whose block still has a section.
fn heights_with_sections(state: &NodeState, blocks: &[[u8; 32]]) -> Vec<u32> {
    let stored = |id: &[u8; 32]| {
        stored_inventory(state, *id).iter().any(|(kind, ids)| {
            *kind != ModifierTypeId::Header.as_byte()
                && state.store.get_block_section(&ids[0]).unwrap().is_some()
        })
    };
    (1..)
        .zip(blocks)
        .filter(|(_, id)| stored(id))
        .map(|(height, _)| height)
        .collect()
}

#[test]
fn blocks_left_below_the_pruning_floor_are_removed_by_the_sync_tick() {
    let dir = tempfile::tempdir().unwrap();
    let difficulty = ergo_chain_spec::ChainSpec::devnet().difficulty;
    let (mut state, handle) = named_devnet_node(dir.path(), "node");
    state.store.as_utxo_mut().unwrap().set_blocks_to_keep(6);
    let blocks: Vec<_> = (0..8)
        .map(|_| mine_and_apply(&mut state, &handle))
        .collect();
    assert_eq!(heights_with_sections(&state, &blocks), [3, 4, 5, 6, 7, 8]);

    // The floor moves past two blocks without removing them.
    let store = state.store.as_utxo().unwrap();
    store.write_minimal_full_block_height(5).unwrap();
    handle_sync_tick_at(&mut state, Instant::now());
    assert_eq!(heights_with_sections(&state, &blocks), [5, 6, 7, 8]);

    // The node starts again from what is left.
    drop(state);
    let state = reopened_node(&dir.path().join("node"), difficulty);
    assert_eq!(state.store.chain_state_meta().best_full_block_height, 8);
    assert_eq!(heights_with_sections(&state, &blocks), [5, 6, 7, 8]);
}

#[test]
fn rest_serves_the_applied_tip_while_its_sections_wait_for_commit() {
    use ergo_api::NodeChainQuery;
    use std::sync::mpsc;
    let dir = tempfile::tempdir().unwrap();
    let (mut source, handle) = named_devnet_node(dir.path(), "miner");
    let (mut target, _) = named_devnet_node(dir.path(), "peer");
    let parent = mine_and_apply(&mut source, &handle);
    copy_remote_block(&source, &mut target, parent);
    drain_prepared(&mut target);
    let id = mine_and_apply(&mut source, &handle);
    copy_remote_block(&source, &mut target, id);
    let header_bytes = source.store.get_header(&id).unwrap().unwrap();
    let header = read_header(&mut VlqReader::new(&header_bytes)).unwrap();
    let expected = ExpectedSections::from_header(
        &id,
        header.transactions_root.as_bytes(),
        header.extension_root.as_bytes(),
        header.ad_proofs_root.as_bytes(),
    );
    let store = target.store.as_utxo_mut().unwrap();
    store.enable_persist_pipeline(4).unwrap();
    let reader = store.reader_handle();
    let db = store.db_arc();
    let api = compat_bridge(&target);
    // Hold the one redb writer, so the API is queried between application
    // and commit without a race against the persist thread.
    let (locked, ready) = mpsc::channel();
    let (release, unblock) = mpsc::channel();
    let guard = std::thread::spawn(move || {
        let _txn = db.begin_write().unwrap();
        locked.send(()).unwrap();
        unblock.recv_timeout(std::time::Duration::from_secs(10))
    });
    ready.recv().unwrap();
    apply(&mut target, id);
    assert_eq!(reader.committed_tip().unwrap(), Some((1, parent)));
    assert!(reader
        .get_block_section(&expected.transactions_id)
        .unwrap()
        .is_none());
    let block_id = hex::encode(id);
    let before = api
        .try_full_block_by_id(&block_id)
        .unwrap()
        .expect("applied tip");
    for section in [expected.transactions_id, expected.extension_id] {
        assert!(api.modifier_by_id(&hex::encode(section)).is_some());
    }
    release.send(()).unwrap();
    guard.join().unwrap().unwrap();
    target
        .store
        .as_utxo()
        .unwrap()
        .flush_persist_pipeline()
        .unwrap();
    assert_eq!(reader.committed_tip().unwrap(), Some((2, id)));
    assert!(reader
        .get_block_section(&expected.transactions_id)
        .unwrap()
        .is_some());
    let after = api.try_full_block_by_id(&block_id).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(before).unwrap(),
        serde_json::to_value(after).unwrap()
    );
}

/// A digest verifier needs all three sections. Its first supplier is a
/// UTXO archive whose proof policy changed after the header was mined.
/// The other peer knows only legacy 22/33. No timeout tick runs here.
#[test]
fn digest_reroutes_only_the_missing_archive_proof_and_applies_the_block() {
    use ergo_p2p::extensions::{DeclineReason, ExtensionMessage};
    use ergo_p2p::types::ModifiersData;

    let dir = tempfile::tempdir().unwrap();
    let (mut archive, handle) = named_devnet_node(dir.path(), "archive");
    let mut digest = digest_peer(&mut archive, dir.path());
    digest.coordinator.set_requires_proofs(true);
    digest
        .coordinator
        .sync_state_mut()
        .mark_headers_chain_synced();
    let block = mine_and_apply(&mut archive, &handle);
    let id = ad_proof_section(&archive, block);
    let proof = archive.store.get_block_section(&id).unwrap().unwrap();
    set_suffix(&mut archive, None);
    handle_sync_tick_at(&mut archive, Instant::now());
    assert!(!has_ad_proof(&archive, block));

    let now = Instant::now();
    let first = test_peer();
    let other = SocketAddr::from(([10, 0, 0, 2], 9030));
    let mut requests = connect_test_peer(&mut digest, first, now);
    let mut fallback = connect_test_peer(&mut digest, other, now);
    let mut replies = connect_test_peer(&mut archive, first, now);
    for node in [&mut archive, &mut digest] {
        node.registry
            .peers
            .get_mut(&first)
            .unwrap()
            .extensions
            .agreed
            .section_declines = true;
    }
    let actions = digest.executor.execute(
        Action::ValidateHeader {
            peer: first,
            modifier_id: block,
            header_bytes: archive.store.get_header(&block).unwrap().unwrap(),
        },
        &mut digest.store,
        &mut digest.coordinator,
        now,
    );
    flush_actions(&mut digest, actions);
    let mut asked = Vec::new();
    while let Ok(frame) = requests.try_recv() {
        assert_eq!(frame.code, message::CODE_P2P_EXTENSION);
        let ExtensionMessage::GetSections { modifier_type, .. } =
            ExtensionMessage::decode(&frame.payload).unwrap()
        else {
            panic!("expected tagged section request")
        };
        asked.push(modifier_type);
        let actions = handle_message(&mut archive, first, frame.code, &frame.payload, now);
        flush_actions(&mut archive, actions);
    }
    asked.sort();
    assert_eq!(asked, [102, 104, 108]);
    let mut hits = Vec::new();
    let mut misses = 0;
    while let Ok(frame) = replies.try_recv() {
        if frame.code == message::CODE_MODIFIER {
            hits.push(
                message::deserialize_modifiers(&frame.payload)
                    .unwrap()
                    .type_id,
            );
        } else {
            let ExtensionMessage::Decline { reasons, .. } =
                ExtensionMessage::decode(&frame.payload).unwrap()
            else {
                panic!("expected decline")
            };
            assert_eq!(reasons, [DeclineReason::NotFound as u8]);
            misses += 1;
        }
        let actions = handle_message(&mut digest, first, frame.code, &frame.payload, now);
        flush_actions(&mut digest, actions);
    }
    hits.sort();
    assert_eq!((hits, misses), (vec![102, 108], 1));
    let retry = fallback.try_recv().expect("same-turn retry on legacy peer");
    assert_eq!(retry.code, message::CODE_REQUEST_MODIFIER);
    let inv = message::deserialize_inv(&retry.payload).unwrap();
    assert_eq!((inv.type_id, inv.ids), (104, vec![id]));
    assert!(fallback.try_recv().is_err());
    assert_eq!(
        digest.peer_manager.get(&first).unwrap().score.raw_score(),
        0
    );

    let answer = message::serialize_modifiers(&ModifiersData {
        type_id: 104,
        modifiers: vec![(id, proof)],
    })
    .unwrap();
    let actions = handle_message(&mut digest, other, message::CODE_MODIFIER, &answer, now);
    flush_actions(&mut digest, actions);
    drain_prepared(&mut digest);
    assert_eq!(digest.store.chain_state_meta().best_full_block_id, block);
    assert!(has_ad_proof(&digest, block));
}
