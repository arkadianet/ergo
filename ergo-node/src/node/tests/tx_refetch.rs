//! Fetching a transaction from another announcer, driven through the message
//! handler and the sync tick with real admission.

use super::*;

use ergo_p2p::delivery::{ModifierStatus, DELIVERY_TIMEOUT};
use ergo_p2p::types::ModifiersData;
use ergo_primitives::digest::{Digest32, ModifierId};
use ergo_primitives::group_element::GroupElement;
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::{read_ergo_tree, ErgoTree};
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::sigma_value::{SigmaBoolean, SECP256K1_GENERATOR};
use ergo_ser::transaction::{bytes_to_sign, transaction_id, write_transaction, Transaction};
use ergo_wallet::proving::hints::HintsBag;
use ergo_wallet::proving::node_position::NodePosition;
use ergo_wallet::proving::randomness::Sha256DerivedRng;

const TX: u8 = ModifierTypeId::Transaction as u8;
const BOX_VALUE: u64 = 1_000_000_000;
const FEE: u64 = 2_000_000;

fn peer(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 9030)
}

fn tree(bytes: &[u8]) -> ErgoTree {
    read_ergo_tree(&mut VlqReader::new(bytes)).unwrap()
}

fn generator_key_box() -> ErgoBox {
    let script = ergo_sigma::schnorr::build_prove_dlog_ergo_tree(&SECP256K1_GENERATOR);
    ErgoBox {
        candidate: ErgoBoxCandidate::new(BOX_VALUE, tree(&script), 1, vec![], Default::default())
            .unwrap(),
        transaction_id: ModifierId::from_bytes([0x51; 32]),
        index: 0,
    }
}

/// A node at height 12 whose UTXO set holds [`generator_key_box`].
fn node_at_tip(directory: &Path) -> NodeState {
    let spendable = generator_key_box();
    let mut store = StateStore::open(&directory.join("state.redb"))
        .unwrap()
        .with_non_durable_commits_for_test();
    store
        .initialize_genesis(&[(
            *spendable.box_id().unwrap().as_bytes(),
            serialize_ergo_box(&spendable).unwrap(),
        )])
        .unwrap();
    let mut parent = ModifierId::from_bytes([0; 32]);
    for height in 1..=12u32 {
        let root = store.root_digest();
        let header = Header {
            version: 3,
            parent_id: parent,
            ad_proofs_root: Digest32::from_bytes([0; 32]),
            transactions_root: Digest32::from_bytes([0; 32]),
            state_root: root,
            timestamp: 1_700_000_000 + u64::from(height),
            extension_root: Digest32::from_bytes([0; 32]),
            n_bits: 16842752,
            height,
            votes: [0; 3],
            unparsed_bytes: Vec::new(),
            solution: AutolykosSolution::V2 {
                pk: GroupElement::from([3; 33]),
                nonce: [0; 8],
            },
        };
        let (bytes, id) = serialize_header(&header).unwrap();
        store.store_header(id.as_bytes(), &bytes).unwrap();
        store
            .apply_block_unchecked_for_test(height, id.as_bytes(), &root, &[])
            .unwrap();
        parent = id;
    }
    let mut node = make_state_with_store(store);
    node.executor.hydrate_block_context(&node.store).unwrap();
    node
}

/// A transaction spending `box_id`, as its id, a copy with a valid proof and a
/// copy with a proof that fails.
fn transaction_copies(box_id: Digest32) -> ([u8; 32], Vec<u8>, Vec<u8>) {
    let output = |value, script: &[u8]| {
        ErgoBoxCandidate::new(value, tree(script), 12, vec![], Default::default()).unwrap()
    };
    let with_proof = |proof| Transaction {
        inputs: vec![Input {
            box_id,
            spending_proof: SpendingProof::new(proof, ContextExtension::empty()).unwrap(),
        }],
        data_inputs: vec![],
        output_candidates: vec![
            output(
                BOX_VALUE - FEE,
                &ergo_sigma::schnorr::build_prove_dlog_ergo_tree(&SECP256K1_GENERATOR),
            ),
            output(FEE, ergo_validation::MAINNET_FEE_PROPOSITION_BYTES),
        ],
    };
    let proof = ergo_wallet::proving::schnorr::prove_schnorr(
        &SigmaBoolean::ProveDlog(GroupElement::from(SECP256K1_GENERATOR)),
        &k256::Scalar::ONE,
        &bytes_to_sign(&with_proof(vec![])).unwrap(),
        &HintsBag::empty(),
        NodePosition::crypto_tree_prefix(),
        &mut Sha256DerivedRng::from_seed([9; 32]),
    )
    .unwrap();
    let mut broken = proof.clone();
    broken[55] ^= 1;
    let (good, bad) = (with_proof(proof), with_proof(broken));
    let id = *transaction_id(&good).unwrap().as_bytes();
    assert_eq!(&id, transaction_id(&bad).unwrap().as_bytes());
    let bytes = |tx: &Transaction| {
        let mut w = VlqWriter::new();
        write_transaction(&mut w, tx).unwrap();
        w.result()
    };
    (id, bytes(&good), bytes(&bad))
}

fn spendable_transaction() -> ([u8; 32], Vec<u8>, Vec<u8>) {
    transaction_copies(generator_key_box().box_id().unwrap())
}

/// Give peer `n` a live connection, so that messages to it can be sent.
fn connect(node: &mut NodeState, n: u8, now: Instant) -> impl Sized {
    let addr = peer(n);
    node.peer_manager.register_outbound(addr, now).unwrap();
    node.peer_manager.mark_tcp_connected(&addr);
    let spec = node.our_handshake.peer_spec.clone();
    node.peer_manager
        .complete_handshake(&addr, spec, None, now)
        .unwrap();
    let (outbound_tx, outbound_rx) = crate::peer_loop::outbound::channel(64);
    node.registry.peers.insert(
        addr,
        PeerRuntime {
            sync_version: SyncVersion::V2,
            outbound_tx,
        },
    );
    outbound_rx
}

fn announce(node: &mut NodeState, n: u8, id: [u8; 32], now: Instant) -> Vec<Action> {
    let payload = message::serialize_inv(&InvData {
        type_id: TX,
        ids: vec![id],
    })
    .unwrap();
    handle_message(node, peer(n), message::CODE_INV, &payload, now)
}

fn deliver(node: &mut NodeState, n: u8, id: [u8; 32], tx: &[u8], now: Instant) -> Vec<Action> {
    let payload = message::serialize_modifiers(&ModifiersData {
        type_id: TX,
        modifiers: vec![(id, tx.to_vec())],
    })
    .unwrap();
    handle_message(node, peer(n), message::CODE_MODIFIER, &payload, now)
}

fn asks(actions: &[Action], n: u8, id: [u8; 32]) -> bool {
    matches!(
        actions,
        [Action::SendToPeer { peer: to, code: message::CODE_REQUEST_MODIFIER, payload }]
            if *to == peer(n) && message::deserialize_inv(payload).unwrap().ids == [id]
    )
}

#[test]
fn a_copy_with_a_failing_proof_does_not_stop_the_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node_at_tip(dir.path());
    let now = Instant::now();
    let (id, good, bad) = spendable_transaction();
    assert!(asks(&announce(&mut node, 1, id, now), 1, id));
    for n in 2..=4 {
        assert!(announce(&mut node, n, id, now).is_empty());
    }

    // The peer that sent the failing copy is penalized and the next is asked.
    let actions = deliver(&mut node, 1, id, &bad, now);
    assert!(matches!(
        actions[0],
        Action::Penalize { peer: p, penalty: Penalty::Misbehavior } if p == peer(1)
    ));
    assert!(asks(&actions[1..], 2, id));
    // A peer relaying the same bytes adds nothing and is not blamed for them.
    assert!(asks(&deliver(&mut node, 2, id, &bad, now), 3, id));
    assert_eq!(node.mempool_peer_tx_rejected_total, 1);
    // The good copy is pooled; the last announcer is not needed any more.
    assert!(deliver(&mut node, 3, id, &good, now).is_empty());
    assert!(node.mempool.contains(&Digest32::from_bytes(id)));
    assert_eq!(node.mempool_peer_tx_admitted_total, 1);
    assert_eq!(node.mempool_tx_requested_total, 3);
    assert_eq!(
        node.coordinator.delivery().status(TX, &id),
        ModifierStatus::Received
    );
    assert!(crate::node::refetch_transactions(&mut node, now).is_empty());
}

#[test]
fn an_unanswered_request_moves_on_at_the_next_tick_and_the_slow_answer_is_taken() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node_at_tip(dir.path());
    let mut now = Instant::now();
    let _connections = (connect(&mut node, 1, now), connect(&mut node, 2, now));
    let (id, good, _) = spendable_transaction();
    announce(&mut node, 1, id, now);
    announce(&mut node, 2, id, now);

    now += DELIVERY_TIMEOUT + Duration::from_millis(1);
    handle_sync_tick_at(&mut node, now);
    assert_eq!(node.mempool_tx_requested_total, 2);
    assert_eq!(node.coordinator.delivery().inflight_count(&peer(2)), 1);

    // The slow peer's answer is still welcome, and so is the second peer's.
    // Pooling it announces it to the other peer; nobody is penalized.
    let relayed = deliver(&mut node, 1, id, &good, now);
    assert!(matches!(
        relayed.as_slice(),
        [Action::SendToPeer { peer: to, code: message::CODE_INV, .. }] if *to == peer(2)
    ));
    assert!(node.mempool.contains(&Digest32::from_bytes(id)));
    assert!(deliver(&mut node, 2, id, &good, now).is_empty());
}

#[test]
fn a_transaction_pooled_meanwhile_is_not_fetched_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node_at_tip(dir.path());
    let mut now = Instant::now();
    let (id, good, _) = spendable_transaction();
    announce(&mut node, 1, id, now);
    announce(&mut node, 2, id, now);
    let submitted = crate::node::admission::admit_api_transaction(
        &mut node,
        &good,
        ergo_api::types::SubmitMode::Broadcast,
        now,
    );
    assert_eq!(submitted.unwrap(), hex::encode(id));

    now += DELIVERY_TIMEOUT + Duration::from_millis(1);
    handle_sync_tick_at(&mut node, now);
    assert_eq!(node.mempool_tx_requested_total, 1);
    assert_eq!(node.coordinator.delivery().total_inflight(), 0);
}

#[test]
fn a_transaction_with_an_unknown_input_is_not_asked_of_every_announcer() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node_at_tip(dir.path());
    let now = Instant::now();
    let (id, tx, _) = transaction_copies(Digest32::from_bytes([0xEE; 32]));
    announce(&mut node, 1, id, now);
    announce(&mut node, 2, id, now);

    assert!(deliver(&mut node, 1, id, &tx, now).is_empty());
    assert!(announce(&mut node, 3, id, now).is_empty());
    assert_eq!(node.mempool_tx_requested_total, 1);
    // Its parent may be known by now: a later announcement fetches it.
    let later = now + Duration::from_secs(60);
    assert!(asks(&announce(&mut node, 3, id, later), 3, id));
}

#[test]
fn a_transaction_that_arrives_before_the_node_can_check_it_is_not_lost() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = make_state(&dir.path().join("state.redb"));
    let now = Instant::now();
    let (id, tx, _) = spendable_transaction();
    announce(&mut node, 1, id, now);
    assert!(deliver(&mut node, 1, id, &tx, now).is_empty());
    assert_eq!(
        node.coordinator.delivery().status(TX, &id),
        ModifierStatus::Unknown
    );
    let later = now + Duration::from_secs(60);
    assert!(asks(&announce(&mut node, 2, id, later), 2, id));
}
