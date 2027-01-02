//! End-to-end checks through normal transaction admission, typed outbound
//! queues and the inbound extension dispatcher on two independent nodes.
use super::*;
use crate::node::{fee_filter, mempool_sync};
use crate::peer_loop::outbound::Receiver;
use ergo_p2p::extensions::ExtensionMessage;
use ergo_p2p::message::CODE_P2P_EXTENSION;

fn ready_node(dir: &Path) -> NodeState {
    let mut node = node_at_tip(dir);
    node.coordinator
        .sync_state_mut()
        .mark_headers_chain_synced();
    assert!(fee_filter::ready(&node));
    node
}

fn attach(node: &mut NodeState, n: u8, now: Instant, fees: bool, pool: bool) -> Receiver {
    let rx = connect_test_peer(node, peer(n), now);
    let agreed = &mut node
        .registry
        .peers
        .get_mut(&peer(n))
        .unwrap()
        .extensions
        .agreed;
    agreed.fee_filter = fees;
    agreed.mempool_sync = pool;
    rx
}

fn extension(node: &mut NodeState, n: u8, now: Instant, msg: ExtensionMessage) {
    let bytes = msg.encode().unwrap();
    assert!(handle_message(node, peer(n), CODE_P2P_EXTENSION, &bytes, now).is_empty());
}

fn take(rx: &mut Receiver) -> ExtensionMessage {
    let frame = rx.try_recv().unwrap();
    assert_eq!(frame.code, CODE_P2P_EXTENSION);
    ExtensionMessage::decode(&frame.payload).unwrap()
}

fn submit(node: &mut NodeState, bytes: &[u8], now: Instant) {
    crate::node::admission::admit_api_transaction(
        node,
        bytes,
        ergo_api::types::SubmitMode::Broadcast,
        now,
    )
    .unwrap();
}

#[test]
fn fee_filter_changes_only_the_negotiated_recipients_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = ready_node(dir.path());
    let now = Instant::now();
    let mut high = attach(&mut node, 1, now, true, false);
    let mut equal = attach(&mut node, 2, now, true, false);
    let mut legacy = attach(&mut node, 3, now, false, false);
    fee_filter::tick(&mut node, now);
    let hint = ExtensionMessage::FeeFilter {
        min_rate: node.mempool.relay_floor(),
    };
    assert_eq!(take(&mut high), hint);
    assert_eq!(take(&mut equal), hint);
    assert!(legacy.try_recv().is_err());
    let (id, tx, _) = spendable_transaction();
    let rate = Mempool::fee_rate(FEE, tx.len());
    for (n, min_rate) in [(1, rate + 1), (2, rate)] {
        extension(&mut node, n, now, ExtensionMessage::FeeFilter { min_rate });
    }
    submit(&mut node, &tx, now);
    assert!(high.try_recv().is_err());
    for rx in [&mut equal, &mut legacy] {
        let frame = rx.try_recv().unwrap();
        assert_eq!(frame.code, message::CODE_INV);
        assert_eq!(
            message::deserialize_inv(&frame.payload).unwrap().ids,
            vec![id]
        );
    }
    // A floor never blocks explicit fetch or changes local admission.
    let get = message::serialize_inv(&InvData {
        type_id: TX,
        ids: vec![id],
    })
    .unwrap();
    let replies = handle_message(
        &mut node,
        peer(1),
        message::CODE_REQUEST_MODIFIER,
        &get,
        now,
    );
    let [Action::SendToPeer {
        code: message::CODE_MODIFIER,
        payload,
        ..
    }] = replies.as_slice()
    else {
        panic!("missing requested transaction");
    };
    assert_eq!(
        message::deserialize_modifiers(payload).unwrap().modifiers,
        vec![(id, tx)]
    );
}

#[test]
fn one_round_trip_hydrates_a_signed_transaction_once() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut client = ready_node(a.path());
    let mut server = ready_node(b.path());
    let now = Instant::now();
    let (id, tx, _) = spendable_transaction();
    submit(&mut server, &tx, now);
    let mut to_client = attach(&mut server, 1, now, false, true);
    let mut to_server = attach(&mut client, 2, now, false, true);
    mempool_sync::tick(&mut client, now);
    let get = take(&mut to_server);
    assert!(matches!(get, ExtensionMessage::GetMempool { .. }));
    extension(&mut server, 1, now, get);
    let reply = take(&mut to_client);
    assert!(matches!(&reply, ExtensionMessage::Mempool {transactions,..} if transactions == &[tx]));
    extension(&mut client, 2, now, reply.clone());
    extension(&mut client, 2, now, reply);
    mempool_sync::tick(&mut client, now + Duration::from_millis(10));
    assert!(client.mempool.contains(&Digest32::from_bytes(id)));
    assert_eq!(client.mempool_peer_tx_admitted_total, 1);
    assert_eq!(client.mempool_tx_requested_total, 0);
    mempool_sync::tick(&mut client, now + Duration::from_secs(61));
    assert!(
        to_server.try_recv().is_err(),
        "no request loop or echo to source"
    );
}

#[test]
fn hydration_does_not_bypass_signature_validation() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = ready_node(dir.path());
    let now = Instant::now();
    let (id, _, broken) = spendable_transaction();
    let mut rx = attach(&mut node, 1, now, false, true);
    mempool_sync::tick(&mut node, now);
    let ExtensionMessage::GetMempool { tag, .. } = take(&mut rx) else {
        panic!("missing request");
    };
    extension(
        &mut node,
        1,
        now,
        ExtensionMessage::Mempool {
            tag,
            transactions: vec![broken],
        },
    );
    mempool_sync::tick(&mut node, now + Duration::from_millis(10));
    assert!(!node.mempool.contains(&Digest32::from_bytes(id)));
    assert_eq!(node.mempool_peer_tx_rejected_total, 1);
}
