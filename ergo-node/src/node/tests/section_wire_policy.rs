//! #317: real typed persistence, RequestModifier serving and REST bridge,
//! compared with an unmodified Scala node's production HistoryStorage.
use super::*;
use ergo_api::NodeChainQuery;

#[test]
fn scala_section_storage_fixture_pins_received_wire_policy_and_rest_sizes() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/scala/block_section_storage_6_0_7.json"
    ))
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let wire = hex::decode(case["wire_hex"].as_str().unwrap()).unwrap();
        let label = case["label"].as_str().unwrap();
        assert_eq!(
            case["accepted"], true,
            "{label}: this fixture scopes accepted inputs"
        );
        let header_bytes = hex::decode(case["header_hex"].as_str().unwrap()).unwrap();
        let header = ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(
            &header_bytes,
        ))
        .unwrap();
        let header_id = *ergo_primitives::digest::blake2b256(&header_bytes).as_bytes();
        assert_eq!(hex::encode(header_id), case["header_id"], "{label}");
        let section_id: [u8; 32] = hex::decode(case["section_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            ergo_ser::modifier_id::compute_section_id(
                102,
                &header_id,
                header.transactions_root.as_bytes()
            ),
            section_id,
            "{label}"
        );
        let bt = ergo_ser::block_transactions::read_block_transactions(
            &mut ergo_primitives::reader::VlqReader::new(&wire),
        )
        .unwrap();
        let ids: Vec<_> = bt
            .transactions
            .iter()
            .map(|tx| ergo_ser::transaction::transaction_id(tx).unwrap())
            .collect();
        assert_eq!(
            ids.iter()
                .map(|id| hex::encode(id.as_bytes()))
                .collect::<Vec<_>>(),
            case["tx_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect::<Vec<_>>(),
            "{label}"
        );
        ergo_sync::coordinator::verify_section_modifier_id(102, &section_id, &wire).unwrap();
        let canonical = hex::decode(case["canonical_hex"].as_str().unwrap()).unwrap();
        let mut writer = ergo_primitives::writer::VlqWriter::new();
        ergo_ser::block_transactions::write_block_transactions_with_version(
            &mut writer,
            &bt,
            header.version,
        )
        .unwrap();
        assert_eq!(
            writer.result(),
            canonical,
            "{label}: canonical writer must match Scala"
        );
        assert_eq!(case["stored_hex"], case["canonical_hex"], "{label}");
        assert_eq!(case["served_hex"], case["canonical_hex"], "{label}");

        for digest in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("state.redb");
            let mut state = if digest {
                make_digest_state(&path)
            } else {
                make_state(&path)
            };
            state
                .store
                .store_validated_header(
                    &header_id,
                    &header_bytes,
                    &ergo_state::chain::HeaderMeta {
                        parent_id: *header.parent_id.as_bytes(),
                        height: header.height,
                        cumulative_score: vec![1],
                        pow_validity: 1,
                        timestamp: header.timestamp,
                    },
                    None,
                )
                .unwrap();
            state.executor.execute(
                Action::PersistSection {
                    modifier_id: section_id,
                    section_bytes: wire.clone(),
                    section_type: 102,
                },
                &mut state.store,
                &mut state.coordinator,
                Instant::now(),
            );
            assert_eq!(
                state.store.get_block_section(&section_id).unwrap().unwrap(),
                wire,
                "{label}"
            );
            let request = message::serialize_inv(&InvData {
                type_id: 102,
                ids: vec![section_id],
            })
            .unwrap();
            let peer = test_peer();
            let _receiver = register_connected_peer(&mut state, peer);
            let actions = handle_message(
                &mut state,
                peer,
                message::CODE_REQUEST_MODIFIER,
                &request,
                Instant::now(),
            );
            assert_eq!(actions.len(), 1, "{label}");
            let Action::SendToPeer { code, payload, .. } = &actions[0] else {
                panic!("{label}: no response")
            };
            assert_eq!(*code, message::CODE_MODIFIER);
            let served = message::deserialize_modifiers(payload).unwrap();
            assert_eq!(
                served.modifiers,
                vec![(section_id, wire.clone())],
                "{label}"
            );

            // This fixture only carries a transactions section. A peer's
            // pending delivery can be served immediately, but cannot be
            // expected to survive restart until explicitly published.
            state
                .store
                .store_block_sections_durable(&header_id, &[(&section_id, wire.as_slice(), 102)])
                .unwrap();

            let publisher = crate::snapshot::SnapshotPublisher::new(
                ergo_api::types::ApiInfo {
                    agent_name: "test".into(),
                    node_name: "test".into(),
                    network: "mainnet".into(),
                    version: "test".into(),
                    started_at_unix_ms: 0,
                    uptime_seconds: 0,
                    target_block_interval_ms: 120_000,
                },
                Instant::now(),
                ergo_api::types::ApiWeightFunction::Cost,
            );
            let bridge = crate::api_bridge::ScalaCompatBridge::new(
                publisher.handle(),
                crate::api_bridge::ScalaCompatStatic {
                    name: "test".into(),
                    app_version: "test".into(),
                    network: "mainnet".into(),
                    state_type: crate::config::StateType::Utxo,
                    voting_length: 1024,
                    launch_time_unix_ms: 0,
                    rest_api_url: None,
                    min_relay_fee_nano_erg: 1_000_000,
                },
                state.store.reader_handle(),
                ergo_chain_spec::DifficultyParams::mainnet(),
            );
            // This is the production NodeChainQuery method called by
            // GET /blocks/{id}/transactions, not a raw-P2P JSON substitute.
            let rest = serde_json::to_value(
                bridge
                    .try_block_transactions_by_id(&hex::encode(header_id))
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                rest, case["rest_json_cached"],
                "{label}: REST parsed values and received size"
            );
            let mut canonical_size_rest = rest;
            canonical_size_rest["size"] = serde_json::json!(canonical.len());
            assert_eq!(
                canonical_size_rest, case["rest_json_reopened"],
                "{label}: only section size changes on Scala cache eviction"
            );
            drop(bridge);
            state.store.shutdown_cleanly().unwrap();
            drop(state);
            if digest {
                let store = ergo_state::DigestStateStore::open(
                    &path,
                    ergo_validation::scala_launch(),
                    ergo_chain_spec::VotingParams {
                        voting_length: 2,
                        ..ergo_chain_spec::VotingParams::mainnet()
                    },
                    [0; 33],
                )
                .unwrap();
                assert_eq!(store.get_block_section(&section_id).unwrap().unwrap(), wire);
            } else {
                let store = StateStore::open(&path).unwrap();
                assert_eq!(store.get_block_section(&section_id).unwrap().unwrap(), wire);
            }
        }
    }
}

/// The transactions section id does not commit to the version marker, so a
/// peer can answer a request with the right id and another block version.
/// Only the copy whose marker carries the header's version is admitted (Scala
/// v6.0.8 `Header.isCorrespondingModifier`); another copy is dropped, its
/// sender penalized, and the request stays outstanding for another peer.
#[test]
fn transactions_section_with_another_version_marker_is_not_admitted() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/scala/block_section_storage_6_0_7.json"
    ))
    .unwrap();
    let case = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["label"] == "true_leaf_opcode_v4")
        .unwrap();
    let wire = hex::decode(case["wire_hex"].as_str().unwrap()).unwrap();
    let header_bytes = hex::decode(case["header_hex"].as_str().unwrap()).unwrap();
    let header =
        ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&header_bytes))
            .unwrap();
    assert_eq!(header.version, 4);
    let header_id = *ergo_primitives::digest::blake2b256(&header_bytes).as_bytes();
    let section_id: [u8; 32] = hex::decode(case["section_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let with_marker = |delta: u32| {
        let mut w = ergo_primitives::writer::VlqWriter::new();
        w.put_u32(10_000_000 + delta);
        let marker = w.result();
        assert_eq!(marker.len(), 4);
        assert_eq!(&wire[32..36], [0x84, 0xad, 0xe2, 0x04]);
        [&wire[..32], &marker[..], &wire[36..]].concat()
    };

    let directory = tempfile::tempdir().unwrap();
    let mut state = make_state(&directory.path().join("state.redb"));
    state
        .store
        .store_validated_header(
            &header_id,
            &header_bytes,
            &ergo_state::chain::HeaderMeta {
                parent_id: *header.parent_id.as_bytes(),
                height: header.height,
                cumulative_score: vec![1],
                pow_validity: 1,
                timestamp: header.timestamp,
            },
            None,
        )
        .unwrap();
    let peer = test_peer();
    let _receiver = register_connected_peer(&mut state, peer);
    let now = Instant::now();
    state
        .coordinator
        .delivery_mut()
        .request(peer, 102, &[section_id], now);

    // +2, +3, +5: other versions; +256 reads as 0; +128 and +384 as -128.
    for delta in [2u32, 3, 5, 256, 128, 384] {
        let copy = with_marker(delta);
        assert_eq!(
            ergo_sync::coordinator::verify_section_modifier_id(102, &section_id, &copy),
            Ok(()),
            "+{delta} keeps the section id"
        );
        let payload = message::serialize_modifiers(&ergo_p2p::types::ModifiersData {
            type_id: 102,
            modifiers: vec![(section_id, copy)],
        })
        .unwrap();
        let actions = handle_message(&mut state, peer, message::CODE_MODIFIER, &payload, now);
        assert!(
            actions.iter().any(|action| matches!(
                action,
                Action::Penalize {
                    peer: penalized,
                    penalty: Penalty::Misbehavior,
                } if *penalized == peer
            )),
            "+{delta}: sender penalized"
        );
        assert!(
            state
                .store
                .get_block_section(&section_id)
                .unwrap()
                .is_none(),
            "+{delta}: copy not stored"
        );
        assert_eq!(
            state.coordinator.delivery().status(102, &section_id),
            ergo_p2p::delivery::ModifierStatus::Requested,
            "+{delta}: request stays outstanding"
        );
    }

    let payload = message::serialize_modifiers(&ergo_p2p::types::ModifiersData {
        type_id: 102,
        modifiers: vec![(section_id, wire.clone())],
    })
    .unwrap();
    let actions = handle_message(&mut state, peer, message::CODE_MODIFIER, &payload, now);
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Action::Penalize { .. })),
        "honest copy: no penalty"
    );
    assert_eq!(
        state.store.get_block_section(&section_id).unwrap(),
        Some(wire),
        "honest copy stored as received"
    );
}

#[tokio::test]
async fn compressed_extension_keeps_serve_cost_throttle_and_section_verification() {
    use ergo_p2p::block_compression;
    use ergo_p2p::connection::Connection;
    use ergo_p2p::delivery::ModifierStatus;
    use ergo_p2p::handshake::PeerFeature;
    use ergo_primitives::{digest::ModifierId, writer::VlqWriter};
    use ergo_ser::extension::{write_extension, Extension, ExtensionField};
    use ergo_ser::modifier_id::{compute_section_id, TYPE_EXTENSION};
    use tokio::net::{TcpListener, TcpStream};

    let dir = tempfile::tempdir().unwrap();
    let mut serving = make_state(&dir.path().join("source.redb"));
    let mut receiving = make_state(&dir.path().join("target.redb"));
    let now = Instant::now();
    let peer = test_peer();
    let mut ids = Vec::new();
    for header in [[7; 32], [8; 32]] {
        let ext = Extension {
            header_id: ModifierId::from_bytes(header),
            fields: (0..36)
                .map(|i| ExtensionField {
                    key: [1, i],
                    value: vec![3; 64],
                })
                .collect(),
        };
        let fields: Vec<_> = ext
            .fields
            .iter()
            .map(|f| (f.key.as_slice(), f.value.as_slice()))
            .collect();
        let root = ergo_crypto::merkle::extension_root(&fields);
        let id = compute_section_id(TYPE_EXTENSION, &header, &root);
        let mut w = VlqWriter::new();
        write_extension(&mut w, &ext).unwrap();
        serving
            .store
            .store_block_section_typed(&id, &w.result(), TYPE_EXTENSION)
            .unwrap();
        ids.push(id);
    }
    let request = message::serialize_inv(&InvData {
        type_id: TYPE_EXTENSION,
        ids: ids.clone(),
    })
    .unwrap();
    let before = serving.serve_throttle.remaining_bytes(peer, now);
    let replies = handle_message(
        &mut serving,
        peer,
        message::CODE_REQUEST_MODIFIER,
        &request,
        now,
    );
    let [Action::SendToPeer { code, payload, .. }] = replies.as_slice() else {
        panic!("expected one extension reply")
    };
    assert_eq!(*code, message::CODE_MODIFIER);
    assert_eq!(
        before - serving.serve_throttle.remaining_bytes(peer, now),
        payload.len() as u64
    );
    let packed = block_compression::encode(payload).unwrap();
    let mut hs = receiving.our_handshake.clone();
    hs.peer_spec
        .features
        .push(PeerFeature::P2pExtensions(vec![block_compression::V1]));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let mut sender = Connection::new(socket, receiving.magic);
    let mut reader = Connection::after_handshake(
        listener.accept().await.unwrap().0,
        receiving.magic,
        vec![],
        &hs,
        &hs,
    );
    sender
        .send(message::CODE_P2P_EXTENSION, packed.clone())
        .await
        .unwrap();
    let (frame, _charge) = reader
        .read_frame_body_metered(&receiving.event_byte_budget)
        .await
        .unwrap();
    assert_eq!(frame.code, message::CODE_MODIFIER);
    assert_eq!(&frame.payload, payload);

    // Only a real request can exempt the reply from the decoded byte cap.
    fill_byte_window_leaving(&mut receiving, peer, now, packed.len() as u64 + 32);
    assert!(refused_for_rate(
        &mut receiving,
        peer,
        frame.code,
        &frame.payload,
        now
    ));
    receiving
        .coordinator
        .delivery_mut()
        .request(peer, TYPE_EXTENSION, &ids, now);
    let actions = handle_message(&mut receiving, peer, frame.code, &frame.payload, now);
    assert!(!actions.iter().any(|a| matches!(a, Action::Penalize { .. })));
    for id in ids {
        assert_eq!(
            receiving.coordinator.delivery().status(TYPE_EXTENSION, &id),
            ModifierStatus::Received
        );
    }

    // A valid Zstd checksum cannot authorize sections with the wrong IDs.
    let another: SocketAddr = "127.0.0.1:9998".parse().unwrap();
    let mut bad = message::deserialize_modifiers(&frame.payload).unwrap();
    let wrong_ids = [[9; 32], [10; 32]];
    for ((id, _), wrong) in bad.modifiers.iter_mut().zip(wrong_ids) {
        *id = wrong;
    }
    let bad = message::serialize_modifiers(&bad).unwrap();
    receiving
        .coordinator
        .delivery_mut()
        .request(another, TYPE_EXTENSION, &wrong_ids, now);
    sender
        .send(
            message::CODE_P2P_EXTENSION,
            block_compression::encode(&bad).unwrap(),
        )
        .await
        .unwrap();
    let (frame, _charge) = reader
        .read_frame_body_metered(&receiving.event_byte_budget)
        .await
        .unwrap();
    let actions = handle_message(&mut receiving, another, frame.code, &frame.payload, now);
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Penalize {
            penalty: Penalty::Misbehavior,
            ..
        }
    )));
    assert_ne!(
        receiving
            .coordinator
            .delivery()
            .status(TYPE_EXTENSION, &wrong_ids[0]),
        ModifierStatus::Received
    );
}
