//! Live sockets check that independently negotiated controls never leak
//! into the legacy discovery path.
use std::time::Duration;

use ergo_node::peer_loop::{self, PeerEvent};
use ergo_p2p::connection::{Connection, ReadBudget, PER_READER_MAX};
use ergo_p2p::extensions::{ExtensionMessage, PeerAddress, ADDR_V2, KEEPALIVE};
use ergo_p2p::framing::MAINNET_MAGIC;
use ergo_p2p::handshake::PeerFeature;
use ergo_p2p::message::{self, CODE_P2P_EXTENSION};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

async fn accept(listener: &TcpListener, offers: &[[u8; 2]]) -> Connection {
    let mut remote = super::block_compression::handshake(offers);
    remote.peer_spec.features.push(PeerFeature::SessionId {
        magic: MAINNET_MAGIC,
        session_id: 42,
    });
    let (stream, addr) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    let (tx, mut events) = mpsc::channel(2);
    peer_loop::accept_task(addr, stream, MAINNET_MAGIC, remote, tx).await;
    let Some(PeerEvent::HandshakeComplete { conn, .. }) = events.recv().await else {
        panic!("handshake failed")
    };
    *conn
}

async fn send(conn: &mut Connection, msg: ExtensionMessage) {
    conn.send(CODE_P2P_EXTENSION, msg.encode().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn discovery_and_keepalive_are_independent_of_each_other_and_peers_code_two() {
    let overlays = vec![
        PeerAddress::TorV3([0x11; 32], 9030),
        PeerAddress::I2p([0x22; 32]),
        PeerAddress::Reticulum([0x33; 16]),
    ];
    for offers in [
        vec![],
        vec![[1, 1]],
        vec![ADDR_V2],
        vec![KEEPALIVE],
        vec![ADDR_V2, KEEPALIVE],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::common::make_test_config(dir.path().to_owned());
        config.known_peers = vec![listener.local_addr().unwrap()];
        config.addr_v2 = true;
        config.keepalive = true;
        config.block_compression = true;
        config.addr_v2_announce = overlays.clone();
        let node = crate::common::spawn_node(config).await;
        let mut conn = accept(&listener, &offers).await;
        assert_eq!(conn.extensions().offers(), offers);
        let agreed = conn.extensions();
        if agreed.addr_v2 {
            send(&mut conn, ExtensionMessage::GetAddrV2 { tag: 7 }).await;
        }
        if agreed.keepalive {
            send(&mut conn, ExtensionMessage::Ping { nonce: 123 }).await;
        }
        conn.send(message::CODE_GET_PEERS, Vec::new())
            .await
            .unwrap();
        let budget = ReadBudget::new(PER_READER_MAX);
        timeout(WAIT, async {
            let (mut got_list, mut got_echo, mut got_request) = (false, false, false);
            loop {
                let admitted = conn.read_admitted_frame(&budget).await.unwrap();
                let (frame, _permit) = admitted.into_message().await.unwrap();
                match frame.code {
                    CODE_P2P_EXTENSION => match ExtensionMessage::decode(&frame.payload).unwrap() {
                        ExtensionMessage::GetAddrV2 { tag } if agreed.addr_v2 => {
                            assert!(!got_request);
                            got_request = true;
                            send(
                                &mut conn,
                                ExtensionMessage::AddrV2 {
                                    tag,
                                    addresses: vec![],
                                },
                            )
                            .await;
                        }
                        ExtensionMessage::AddrV2 { tag: 7, addresses } if agreed.addr_v2 => {
                            assert_eq!(addresses.len(), overlays.len());
                            assert!(overlays.iter().all(|address| addresses.contains(address)));
                            got_list = true;
                        }
                        ExtensionMessage::Ping { nonce } if agreed.keepalive => {
                            send(&mut conn, ExtensionMessage::Pong { nonce }).await;
                        }
                        ExtensionMessage::Pong { nonce: 123 } if agreed.keepalive => {
                            got_echo = true
                        }
                        other => panic!("unexpected control {other:?}"),
                    },
                    message::CODE_GET_PEERS | message::CODE_SYNC_INFO => {}
                    message::CODE_PEERS => {
                        assert_eq!(frame.code, 2);
                        assert_eq!(frame.payload, message::serialize_peers(&[]));
                        assert_eq!(
                            (got_list, got_echo, got_request),
                            (agreed.addr_v2, agreed.keepalive, agreed.addr_v2)
                        );
                        break;
                    }
                    other => panic!("unexpected message {other}"),
                }
            }
        })
        .await
        .unwrap();
        drop(conn);
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn cold_mempools_negotiate_independently_without_serving_or_requesting_transactions() {
    use ergo_p2p::extensions::{FEE_FILTER, MAX_MEMPOOL_BYTES, MAX_MEMPOOL_COUNT, MEMPOOL_SYNC};

    for offers in [
        vec![],
        vec![[1, 1]],
        vec![FEE_FILTER],
        vec![MEMPOOL_SYNC],
        vec![FEE_FILTER, MEMPOOL_SYNC],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::common::make_test_config(dir.path().to_owned());
        config.known_peers = vec![listener.local_addr().unwrap()];
        config.block_compression = true;
        config.fee_filter = true;
        config.mempool_sync = true;
        let node = crate::common::spawn_node(config).await;
        let mut conn = accept(&listener, &offers).await;
        assert_eq!(conn.extensions().offers(), offers);
        if conn.extensions().fee_filter {
            send(
                &mut conn,
                ExtensionMessage::FeeFilter { min_rate: u64::MAX },
            )
            .await;
        }
        if conn.extensions().mempool_sync {
            send(
                &mut conn,
                ExtensionMessage::GetMempool {
                    tag: 7,
                    min_rate: 0,
                    max_count: MAX_MEMPOOL_COUNT,
                    max_bytes: MAX_MEMPOOL_BYTES,
                },
            )
            .await;
        }
        // Code 2 acts as a barrier for the preceding controls on this socket.
        conn.send(message::CODE_GET_PEERS, Vec::new())
            .await
            .unwrap();
        let budget = ReadBudget::new(PER_READER_MAX);
        timeout(WAIT, async {
            loop {
                let admitted = conn.read_admitted_frame(&budget).await.unwrap();
                let (frame, _permit) = admitted.into_message().await.unwrap();
                match frame.code {
                    message::CODE_GET_PEERS | message::CODE_SYNC_INFO => {}
                    message::CODE_PEERS => break,
                    other => panic!("unexpected frame while bootstrapping {other}"),
                }
            }
        })
        .await
        .unwrap();
        drop(conn);
        node.shutdown().await.unwrap();
    }
}
