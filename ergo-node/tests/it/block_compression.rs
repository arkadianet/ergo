//! Real dial, accept, queue, framing and peer tasks on loopback only.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ergo_node::peer_loop::{self, outbound, PeerEvent};
use ergo_p2p::block_compression::{self, V1};
use ergo_p2p::connection::{Connection, ReadBudget, PER_READER_MAX};
use ergo_p2p::framing::{serialize_frame, wire_len, MessageFrame, MAINNET_MAGIC};
use ergo_p2p::handshake::{
    deserialize_handshake, serialize_handshake, Handshake, PeerFeature, PeerSpec, Version,
};
use ergo_p2p::message::{self, CODE_MODIFIER, CODE_P2P_EXTENSION};
use ergo_p2p::peer::Penalty;
use ergo_p2p::types::ModifiersData;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

pub(super) fn handshake(offers: &[[u8; 2]]) -> Handshake {
    Handshake {
        time: 1700000000000,
        peer_spec: PeerSpec {
            agent_name: "ergo-rust/0.21.0".into(),
            version: Version::CURRENT,
            node_name: "same-name".into(),
            declared_address: None,
            features: if offers.is_empty() {
                vec![]
            } else {
                vec![PeerFeature::P2pExtensions(offers.to_vec())]
            },
        },
    }
}

fn reply(kind: u8) -> MessageFrame {
    let payload = message::serialize_modifiers(&ModifiersData {
        type_id: kind,
        modifiers: vec![([1; 32], vec![0xA5; 4096]), ([2; 32], vec![0xBB; 2048])],
    })
    .unwrap();
    MessageFrame {
        code: CODE_MODIFIER,
        payload,
    }
}

async fn pair(
    listener: &TcpListener,
    dial: Handshake,
    accept: Handshake,
) -> (Connection, Connection) {
    let (tx, mut events) = mpsc::channel(4);
    let target = listener.local_addr().unwrap();
    let dialing = peer_loop::dial_task(target, MAINNET_MAGIC, dial, tx.clone());
    let accepting = async {
        let (stream, addr) = listener.accept().await.unwrap();
        peer_loop::accept_task(addr, stream, MAINNET_MAGIC, accept, tx).await;
    };
    timeout(WAIT, async { tokio::join!(dialing, accepting) })
        .await
        .unwrap();
    assert!(matches!(
        events.recv().await,
        Some(PeerEvent::TcpConnected { .. })
    ));
    let mut client = None;
    let mut server = None;
    for _ in 0..2 {
        let Some(PeerEvent::HandshakeComplete { addr, conn, .. }) = events.recv().await else {
            panic!("handshake failed")
        };
        if addr == target {
            client = Some(*conn)
        } else {
            server = Some(*conn)
        }
    }
    (client.unwrap(), server.unwrap())
}

struct Peer {
    send: outbound::Sender,
    events: mpsc::Receiver<PeerEvent>,
    budget: ReadBudget,
    received: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    fn start(conn: Connection) -> Self {
        let (tx, events) = mpsc::channel(4);
        let (send, rx) = outbound::channel(8);
        let budget = ReadBudget::new(PER_READER_MAX);
        let received = Arc::<AtomicU64>::default();
        let sent = Arc::<AtomicU64>::default();
        let task = tokio::spawn(peer_loop::peer_task(
            conn.stream().peer_addr().unwrap(),
            conn,
            tx,
            budget.clone(),
            rx,
            received.clone(),
            sent.clone(),
        ));
        Self {
            send,
            events,
            budget,
            received,
            sent,
            task,
        }
    }

    async fn event(&mut self) -> PeerEvent {
        timeout(WAIT, self.events.recv()).await.unwrap().unwrap()
    }

    async fn close(self) {
        drop(self.send);
        timeout(WAIT, self.task).await.unwrap().unwrap();
        drop(self.events);
        assert_eq!(
            self.budget.bytes().available_permits(),
            self.budget.capacity()
        );
        assert_eq!(self.budget.slots_available(), 1);
    }
}

#[tokio::test]
async fn node_offers_the_extension_only_when_configured() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut offer = handshake(&[V1]);
    offer.peer_spec.features.push(PeerFeature::SessionId {
        magic: MAINNET_MAGIC,
        session_id: 42,
    });
    for enabled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::common::make_test_config(dir.path().to_owned());
        config.known_peers = vec![listener.local_addr().unwrap()];
        config.block_compression = enabled;
        let node = crate::common::spawn_node(config).await;
        let (stream, addr) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let (tx, mut events) = mpsc::channel(2);
        peer_loop::accept_task(addr, stream, MAINNET_MAGIC, offer.clone(), tx).await;
        let Some(PeerEvent::HandshakeComplete {
            conn, peer_spec, ..
        }) = events.recv().await
        else {
            panic!("configured node handshake failed")
        };
        assert_eq!(conn.block_compression(), enabled);
        assert_eq!(
            peer_spec
                .features
                .contains(&PeerFeature::P2pExtensions(vec![V1])),
            enabled
        );
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn mixed_peers_gossip_and_reconnect_use_only_the_two_handshakes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new = handshake(&[V1, [7, 1]]);
    let old = handshake(&[]);
    let (client, server) = pair(&listener, new.clone(), handshake(&[V1])).await;
    assert!(client.block_compression() && server.block_compression());
    let mut a = Peer::start(client);
    let mut b = Peer::start(server);

    // Keep the negotiated peer alive while a second peer using the same
    // address, name and version advertises another peer's capabilities.
    let (plain, mut remote) = pair(&listener, new.clone(), old.clone()).await;
    assert!(!plain.block_compression() && !remote.block_compression());
    let mut plain = Peer::start(plain);
    remote
        .send(
            message::CODE_PEERS,
            message::serialize_peers(std::slice::from_ref(&new.peer_spec)),
        )
        .await
        .unwrap();
    assert!(matches!(
        plain.event().await,
        PeerEvent::Message {
            code: message::CODE_PEERS,
            ..
        }
    ));
    plain.send.try_send(reply(102)).unwrap();
    assert_eq!(
        timeout(WAIT, remote.read_message())
            .await
            .unwrap()
            .unwrap()
            .code,
        CODE_MODIFIER
    );

    // Both directions use the real peer loop. Account by wire size, charge
    // the event channel for the original bytes and deliver exactly code 33.
    for kind in [102, 108] {
        let (sender, receiver) = if kind == 102 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let original = reply(kind);
        let wire = wire_len(block_compression::encode(&original.payload).unwrap().len());
        sender.send.try_send(original.clone()).unwrap();
        let PeerEvent::Message { code, payload, .. } = receiver.event().await else {
            panic!("message")
        };
        assert_eq!(code, CODE_MODIFIER);
        assert_eq!(payload.as_slice(), original.payload);
        assert_eq!(
            message::deserialize_modifiers(&payload).unwrap().type_id,
            kind
        );
        assert_eq!(
            receiver.budget.bytes().available_permits(),
            PER_READER_MAX - payload.len()
        );
        assert_eq!(receiver.budget.slots_available(), 1);
        assert_eq!(receiver.received.load(Ordering::Relaxed), wire as u64);
        drop(payload);
        timeout(WAIT, async {
            while sender.sent.load(Ordering::Relaxed) != wire as u64 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    a.close().await;
    b.close().await;
    plain.close().await;

    // Same dial target after disconnect. Either side can turn compression
    // off, and an unsupported revision does not imply support for v1.
    for (local, other) in [
        (new.clone(), old.clone()),
        (old, new.clone()),
        (new.clone(), handshake(&[[1, 2]])),
    ] {
        let (conn, mut other) = pair(&listener, local, other).await;
        assert!(!conn.block_compression() && !other.block_compression());
        let peer = Peer::start(conn);
        peer.send.try_send(reply(108)).unwrap();
        let got = timeout(WAIT, other.read_message()).await.unwrap().unwrap();
        assert_eq!(got.code, CODE_MODIFIER);
        assert_eq!(got.payload, reply(108).payload);
        peer.close().await;
    }
}

#[tokio::test]
async fn backpressure_preserves_mixed_frame_order_and_shutdown_releases_the_slot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (conn, remote) = pair(&listener, handshake(&[V1]), handshake(&[V1])).await;
    let mut peer = Peer::start(conn);
    let mut stream = remote.into_stream();
    let original = reply(108);
    let packed = serialize_frame(
        &MAINNET_MAGIC,
        &MessageFrame {
            code: CODE_P2P_EXTENSION,
            payload: block_compression::encode(&original.payload).unwrap(),
        },
    );
    let plain = serialize_frame(&MAINNET_MAGIC, &reply(102));
    let wait_for_slot = |budget: ReadBudget| async move {
        timeout(WAIT, async {
            while budget.slots_available() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    };
    let budget = peer.budget.clone();
    let hold = budget
        .bytes()
        .try_acquire_many(PER_READER_MAX as u32)
        .unwrap();
    stream
        .write_all(&[&packed[..], &plain, &packed].concat())
        .await
        .unwrap();
    wait_for_slot(budget.clone()).await;
    assert!(peer.events.try_recv().is_err());
    peer.send
        .try_send(MessageFrame {
            code: message::CODE_GET_PEERS,
            payload: vec![],
        })
        .unwrap();
    drop(hold);
    for kind in [108, 102, 108] {
        let PeerEvent::Message { code, payload, .. } = peer.event().await else {
            panic!("lost a frame during backpressure")
        };
        assert_eq!(code, CODE_MODIFIER);
        assert_eq!(payload.as_slice(), reply(kind).payload);
    }
    let hold = budget
        .bytes()
        .try_acquire_many(PER_READER_MAX as u32)
        .unwrap();
    stream.write_all(&packed).await.unwrap();
    wait_for_slot(budget.clone()).await;
    drop(peer.send);
    timeout(WAIT, peer.task).await.unwrap().unwrap();
    assert_eq!(budget.slots_available(), 1);
    drop(hold);
    assert_eq!(budget.bytes().available_permits(), PER_READER_MAX);
}

#[tokio::test]
async fn negotiated_peers_still_send_standard_frames_when_compression_cannot_help() {
    use rand::{rngs::StdRng, RngExt, SeedableRng};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (conn, mut wire) = pair(&listener, handshake(&[V1]), handshake(&[V1])).await;
    assert!(conn.block_compression());
    let peer = Peer::start(conn);
    let mut noise = vec![0; 8192];
    let mut rng = StdRng::seed_from_u64(78);
    rng.fill(noise.as_mut_slice());
    let ids: [[u8; 32]; 2] = rng.random();
    let batch = |data: Vec<u8>| MessageFrame {
        code: CODE_MODIFIER,
        payload: message::serialize_modifiers(&ModifiersData {
            type_id: 102,
            modifiers: vec![(ids[0], data), (ids[1], vec![1])],
        })
        .unwrap(),
    };
    for original in [
        MessageFrame {
            code: CODE_MODIFIER,
            payload: message::serialize_modifiers(&ModifiersData {
                type_id: 102,
                modifiers: vec![([9; 32], vec![0; 32 * 1024])],
            })
            .unwrap(),
        },
        batch(vec![0; 128]),
        batch(noise),
        batch(vec![0; 128 * 1024]), // over the expansion limit
        batch(vec![0; block_compression::MAX_DECODED]),
        reply(2),   // mempool
        reply(101), // headers
        reply(104), // proofs
    ] {
        peer.send.try_send(original.clone()).unwrap();
        let got = timeout(WAIT, wire.read_message()).await.unwrap().unwrap();
        assert_eq!(got.code, CODE_MODIFIER);
        assert_eq!(got.payload, original.payload);
    }
    peer.close().await;
}

#[tokio::test]
async fn scala_609_vectors_stay_standard_in_both_directions() {
    // HandshakeSerializer and MessageSerializer(ModifiersSpec), v6.0.9
    // cf631e4c. Fixed session 42, mainnet magic, synthetic sections above.
    let wire = hex::decode(
        "80d095ffbc31076572676f7265660600090e7363616c612d3630392d74657374000103050100020454",
    )
    .unwrap();
    let scala = deserialize_handshake(&wire).unwrap();
    assert_eq!(serialize_handshake(&scala), wire);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (conn, mut reference) =
        pair(&listener, handshake(&[V1, [2, 1], [3, 1], [4, 1]]), scala).await;
    assert_eq!(conn.extensions(), Default::default());
    assert_eq!(reference.extensions(), Default::default());
    let mut peer = Peer::start(conn);
    for (kind, prefix) in [
        (102, "010002042100001846fb9788b66602"),
        (108, "01000204210000184653216d136c02"),
    ] {
        peer.send.try_send(reply(kind)).unwrap();
        let frame = timeout(WAIT, reference.read_message())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.code, 33);
        assert_eq!(
            hex::encode(&serialize_frame(&MAINNET_MAGIC, &frame)[..15]),
            prefix
        );
        reference.write_message(&frame).await.unwrap();
        let PeerEvent::Message { code, payload, .. } = peer.event().await else {
            panic!("message")
        };
        assert_eq!(code, 33);
        assert_eq!(payload.as_slice(), reply(kind).payload);
    }
    peer.close().await;
}

#[tokio::test]
async fn invalid_envelopes_never_enter_the_event_queue_and_release_admission() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let envelope = block_compression::encode(&reply(102).payload).unwrap();
    let pack = |payload| {
        serialize_frame(
            &MAINNET_MAGIC,
            &MessageFrame {
                code: CODE_P2P_EXTENSION,
                payload,
            },
        )
    };
    let valid = pack(envelope.clone());
    let mut outer = valid.clone();
    outer[9] ^= 1;
    let mut inner = envelope.clone();
    *inner.last_mut().unwrap() ^= 1;
    let mut wrong_length = envelope.clone();
    wrong_length[2..6].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut oversized = valid[..9].to_vec();
    oversized[5..9].copy_from_slice(&(block_compression::MAX_ENCODED as u32 + 1).to_be_bytes());
    for (enabled, wire, penalty) in [
        (false, valid.clone(), None),
        (true, oversized, Some(Penalty::Misbehavior)),
        (true, pack(wrong_length), Some(Penalty::Misbehavior)),
        (true, pack(inner), Some(Penalty::Misbehavior)),
        (
            true,
            pack(envelope[..envelope.len() - 1].to_vec()),
            Some(Penalty::Misbehavior),
        ),
        (true, outer, None),
        (true, valid[..valid.len() - 1].to_vec(), None),
    ] {
        let local = if enabled {
            handshake(&[V1])
        } else {
            handshake(&[])
        };
        let (conn, remote) = pair(&listener, local, handshake(&[V1])).await;
        let mut peer = Peer::start(conn);
        let mut socket = remote.into_stream();
        socket.write_all(&wire).await.unwrap();
        socket.shutdown().await.unwrap();
        let PeerEvent::Disconnected { penalty: got, .. } = peer.event().await else {
            panic!("malformed reply accepted")
        };
        assert_eq!(got, penalty);
        peer.close().await;
    }
}

/// A real node serves the same partial batch to legacy, Zstd-only, control-
/// only and fully upgraded peers. An old mainnet header enables an anchored
/// advertisement without making this node believe it is caught up.
#[tokio::test]
async fn mixed_section_requests_and_history_on_live_sockets() {
    use ergo_p2p::extensions::{ExtensionMessage, Extensions, HistoryRange, ProofMessage};
    use ergo_p2p::types::InvData;
    use ergo_state::store::StateStore;

    let all = Extensions {
        block_compression: true,
        section_declines: true,
        history_ranges: true,
        header_ranges: false,
        proofs: true,
        addr_v2: false,
        keepalive: false,
        fee_filter: false,
        mempool_sync: false,
    };
    let original = reply(102);
    for offers in [
        vec![],
        vec![V1],
        vec![[2, 1]],
        vec![[3, 1]],
        vec![[7, 1]],
        all.offers(),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::common::make_test_config(dir.path().to_owned());
        config.known_peers = vec![listener.local_addr().unwrap()];
        config.block_compression = true;
        config.section_declines = true;
        config.history_ranges = true;
        config.proofs = true;
        let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../test-vectors/mainnet/headers_1_10.json"
        ))
        .unwrap();
        let id = hex::decode(rows[0]["id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        {
            let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
            store
                .initialize_genesis(&ergo_node::genesis::mainnet_genesis_boxes())
                .unwrap();
            let bytes = hex::decode(rows[0]["bytes"].as_str().unwrap()).unwrap();
            let header =
                ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&bytes))
                    .unwrap();
            store
                .store_validated_header(
                    &id,
                    &bytes,
                    &ergo_state::chain::HeaderMeta {
                        parent_id: *header.parent_id.as_bytes(),
                        height: 1,
                        cumulative_score: vec![1],
                        pow_validity: 1,
                        timestamp: header.timestamp,
                    },
                    Some((1, vec![1])),
                )
                .unwrap();
            for (section, data) in message::deserialize_modifiers(&original.payload)
                .unwrap()
                .modifiers
            {
                store
                    .store_block_section_typed(&section, &data, 102)
                    .unwrap();
            }
            store.shutdown_cleanly().unwrap();
        }
        let node = crate::common::spawn_node(config).await;
        let mut remote = handshake(&offers);
        remote.peer_spec.features.push(PeerFeature::SessionId {
            magic: MAINNET_MAGIC,
            session_id: 42,
        });
        let (stream, addr) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let (tx, mut events) = mpsc::channel(2);
        peer_loop::accept_task(addr, stream, MAINNET_MAGIC, remote, tx).await;
        let Some(PeerEvent::HandshakeComplete {
            mut conn,
            peer_spec,
            ..
        }) = events.recv().await
        else {
            panic!("node failed handshake")
        };
        assert!(peer_spec
            .features
            .contains(&PeerFeature::P2pExtensions(all.offers())));
        assert_eq!(conn.extensions().offers(), offers);
        let agreed = conn.extensions();
        if agreed.proofs {
            // The header is known but its state has not been applied.
            let get = ExtensionMessage::Proof(ProofMessage::GetBoxProof {
                tag: 7,
                header_id: id,
                ids: vec![[1; 32]],
            });
            conn.send(CODE_P2P_EXTENSION, get.encode().unwrap())
                .await
                .unwrap();
        }
        let ids = vec![[1; 32], [99; 32], [2; 32]];
        if agreed.section_declines {
            let get = ExtensionMessage::GetSections {
                tag: 7,
                modifier_type: 102,
                ids,
            };
            conn.send(CODE_P2P_EXTENSION, get.encode().unwrap())
                .await
                .unwrap();
        } else {
            conn.send(
                message::CODE_REQUEST_MODIFIER,
                message::serialize_inv(&InvData { type_id: 102, ids }).unwrap(),
            )
            .await
            .unwrap();
        }

        let budget = ReadBudget::new(PER_READER_MAX);
        let mut history = false;
        let mut declined = false;
        let mut unavailable = false;
        timeout(WAIT, async {
            loop {
                let admitted = conn.read_admitted_frame(&budget).await.unwrap();
                let wire = admitted.wire_len();
                let (frame, _permit) = admitted.into_message().await.unwrap();
                match frame.code {
                    CODE_P2P_EXTENSION => match ExtensionMessage::decode(&frame.payload).unwrap() {
                        ExtensionMessage::History(hint) => {
                            assert!(!history && agreed.history_ranges);
                            assert_eq!((hint.anchor_height, hint.anchor_id), (1, id));
                            assert_eq!(
                                hint.range_for(101),
                                HistoryRange::Inclusive { low: 1, high: 1 }
                            );
                            assert_eq!(hint.range_for(104), HistoryRange::Empty);
                            history = true;
                        }
                        ExtensionMessage::Proof(ProofMessage::Unavailable { tag: 7 }) => {
                            assert!(!unavailable && agreed.proofs);
                            unavailable = true;
                        }
                        ExtensionMessage::Decline { tag, reasons } => {
                            assert!(!declined && agreed.section_declines);
                            assert_eq!((tag, reasons), (7, vec![4])); // position 1, NotFound
                            declined = true;
                        }
                        other => panic!("unexpected control: {other:?}"),
                    },
                    CODE_MODIFIER => {
                        assert_eq!(frame.payload, original.payload);
                        assert_eq!(
                            wire < wire_len(frame.payload.len()),
                            agreed.block_compression
                        );
                        break;
                    }
                    message::CODE_GET_PEERS | message::CODE_SYNC_INFO => {}
                    code => panic!("unexpected message {code}"),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(
            (history, declined, unavailable),
            (
                agreed.history_ranges,
                agreed.section_declines,
                agreed.proofs
            )
        );
        drop(conn);
        node.shutdown().await.unwrap();
    }
}
