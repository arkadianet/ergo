use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use ergo_primitives::digest::ModifierId;
use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::opcode::Expr;
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;
use ergo_wallet_service::{ChainClient, ChainClientError, CommittedTip};
use reqwest::Url;

use ergo_walletd::chain_http::HttpChainClient;
use ergo_walletd::config::ApiKey;

use crate::support::PATIENCE;

fn id(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn sample_box(tx_id: [u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let tree = ErgoTree {
        version: 0,
        reserved_header_bits: 0,
        has_deserialize: Default::default(),
        read_types: Default::default(),
        has_size: true,
        constant_segregation: true,
        constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
        body: Expr::Const {
            tpe: SigmaType::SBoolean,
            val: SigmaValue::Boolean(true),
        },
    };
    let candidate =
        ErgoBoxCandidate::new(1, tree, 1, Vec::new(), AdditionalRegisters::empty()).unwrap();
    let ergo_box = ErgoBox {
        candidate,
        transaction_id: ModifierId::from_bytes(tx_id),
        index: 0,
    };
    let box_id = *ergo_box.box_id().unwrap().as_bytes();
    (serialize_ergo_box(&ergo_box).unwrap(), box_id)
}

fn serve_once<F>(handler: F) -> (String, thread::JoinHandle<()>)
where
    F: FnOnce(String, String) -> (u16, String) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = vec![0u8; 8192];
        let count = stream.read(&mut request).unwrap();
        let request = String::from_utf8_lossy(&request[..count]).to_string();
        let mut lines = request.lines();
        let first = lines.next().unwrap_or_default().to_string();
        let path = first
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_string();
        let header = request
            .lines()
            .find(|line| line.to_ascii_lowercase().starts_with("api_key:"))
            .unwrap_or_default()
            .to_string();
        let (status, body) = handler(path, header);
        let response = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    (format!("http://{address}/"), handle)
}

pub(crate) fn client(url: &str) -> HttpChainClient {
    HttpChainClient::with_timeouts(
        Url::parse(url).unwrap(),
        ApiKey::from_test(b"secret".to_vec()),
        PATIENCE,
        PATIENCE,
    )
    .unwrap()
}

/// A node of another version has no `wallet-sync` routes. Every request says so,
/// a box lookup included, whose 404 otherwise means "no such box".
#[test]
fn a_node_of_another_version_is_named_as_the_cause() {
    // The answer of a node up to 0.18 to a path it does not know.
    let unknown = r#"{"error":404,"reason":"not-found","detail":"The requested resource/endpoint could not be found."}"#;
    for (status, body) in [(404, unknown)] {
        let tip = || CommittedTip {
            height: 9,
            header_id: [9; 32],
        };
        let requests: [fn(&HttpChainClient, CommittedTip) -> Option<ChainClientError>; 4] = [
            |client, _| client.committed_tip().err(),
            |client, _| client.snapshot().err(),
            |client, tip| client.lookup_utxo([1; 32], tip).err(),
            |client, tip| client.block_at(9, tip).err(),
        ];
        for request in requests {
            let (url, handle) = serve_once(move |path, _| {
                assert!(path.starts_with("/api/v1/wallet-sync/"));
                (status, body.to_string())
            });
            let error = request(&client(&url), tip()).expect("the node does not serve it");
            assert_eq!(error, ChainClientError::VersionMismatch);
            let message = error.to_string();
            assert!(message.contains("update ergo-walletd and the node together"));
            handle.join().unwrap();
        }
    }
}

#[test]
fn auth_header_is_sent_and_status_mapping_is_typed() {
    let (url, handle) = serve_once(|path, header| {
        assert!(path.starts_with("/api/v1/wallet-sync/tip"));
        assert!(header.to_ascii_lowercase().contains("secret"));
        (200, format!(r#"{{"height":1,"headerId":"{}"}}"#, id(1)))
    });
    assert_eq!(client(&url).committed_tip().unwrap().height, 1);
    handle.join().unwrap();

    let (url, handle) = serve_once(|_, _| {
        (
            410,
            format!(
                r#"{{"type":"pruned","tip":{{"height":9,"headerId":"{}"}},"minimumHeight":4}}"#,
                id(9)
            ),
        )
    });
    let error = client(&url)
        .blocks_since(ergo_wallet_service::BlocksSinceRequest {
            cursor: ergo_wallet_service::ChainCursor::genesis(),
            limit: 1,
        })
        .unwrap_err();
    assert!(matches!(
        error,
        ChainClientError::HistoryPruned {
            minimum_height: Some(4)
        }
    ));
    handle.join().unwrap();

    let (url, handle) = serve_once(|_, _| (409, "stale".to_string()));
    assert!(matches!(
        client(&url).committed_tip(),
        Err(ChainClientError::Conflict)
    ));
    handle.join().unwrap();
}

/// The node's own answer for a box it does not have.
const NO_SUCH_BOX: &str = r#"{"error":{"reason":"box_not_found","message":"the requested box is not in the committed UTXO set","detail":"the box may be spent or unknown to this node"}}"#;

#[test]
fn not_found_box_lookup_is_an_explicit_absent_utxo() {
    let (url, handle) = serve_once(|path, _| {
        assert!(path.starts_with("/api/v1/wallet-sync/boxes/"));
        (404, NO_SUCH_BOX.to_string())
    });
    let lookup = client(&url)
        .lookup_utxo([3; 32], CommittedTip::new(1, [1; 32]))
        .unwrap();
    assert!(lookup.utxo.is_none());
    assert_eq!(lookup.tip, CommittedTip::new(1, [1; 32]));
    handle.join().unwrap();
}

/// A newer node may say more than this one, and an older one less: the reason is
/// what counts.
#[test]
fn a_missing_box_is_known_by_the_reason_alone() {
    for body in [
        r#"{"error":{"reason":"box_not_found"}}"#,
        r#"{"error":{"reason":"box_not_found","message":"","detail":"","hint":"x"},"requestId":7}"#,
    ] {
        let (url, handle) = serve_once(move |_, _| (404, body.to_string()));
        let answer = client(&url).lookup_utxo([3; 32], CommittedTip::new(1, [1; 32]));
        assert!(answer.expect(body).utxo.is_none());
        handle.join().unwrap();
    }
}

/// A box is missing only when the node says so in its own words. What a proxy,
/// another service or another version answers says nothing about it, and taking
/// it for "spent" would hide coins.
#[test]
fn no_other_answer_makes_a_box_missing() {
    let html = "<html><body>404 Not Found</body></html>";
    for (status, body) in [
        (404, ""),
        (404, "not found"),
        (404, html),
        (404, "null"),
        (404, "{}"),
        (404, r#"{"message":"no Route matched with those values"}"#),
        (404, r#"{"error":"box_not_found"}"#),
        (404, r#"{"error":404,"reason":"box_not_found","detail":""}"#),
        (404, r#"{"error":{"message":"box_not_found"}}"#),
        (
            404,
            r#"{"error":{"reason":"tx_not_found","message":"","detail":""}}"#,
        ),
        (
            404,
            r#"{"error":{"reason":"not_found","message":"","detail":""}}"#,
        ),
        (200, NO_SUCH_BOX),
        (410, NO_SUCH_BOX),
        (500, NO_SUCH_BOX),
        (200, ""),
        (200, html),
        (200, "null"),
        (200, "{}"),
        (204, ""),
    ] {
        let (url, handle) = serve_once(move |_, _| (status, body.to_string()));
        let answer = client(&url).lookup_utxo([3; 32], CommittedTip::new(1, [1; 32]));
        assert!(answer.is_err(), "{status} {body}: {answer:?}");
        handle.join().unwrap();
    }
}

/// The other requests fail as well on an answer that is not the node's. That is
/// an outage, which the sync waits out.
#[test]
fn answers_that_are_not_the_nodes_are_errors() {
    use ergo_wallet_service::{BlocksSinceRequest, ChainCursor, SubmitRequest};
    type Ask = fn(&HttpChainClient) -> Option<ChainClientError>;
    let asks: [(&str, Ask); 7] = [
        ("tip", |c| c.committed_tip().err()),
        ("bounded tip", |c| c.committed_tip_within(PATIENCE).err()),
        ("snapshot", |c| c.snapshot().err()),
        ("block", |c| {
            c.block_at(9, CommittedTip::new(9, [9; 32])).err()
        }),
        ("blocks", |c| {
            let cursor = ChainCursor::genesis();
            c.blocks_since(BlocksSinceRequest { cursor, limit: 1 })
                .err()
        }),
        ("submit", |c| {
            let request = SubmitRequest {
                transaction: vec![1],
                snapshot_id: None,
            };
            c.submit(request).err()
        }),
        ("admission", |c| {
            let request = ergo_wallet_protocol::chain::SubmitRequest {
                transaction: "01".into(),
                snapshot_id: None,
            };
            c.admit_transaction(request).err()
        }),
    ];
    for (name, ask) in asks {
        for (status, body) in [
            (404, "<html>404</html>"),
            (404, ""),
            (404, NO_SUCH_BOX),
            (200, "<html>welcome</html>"),
            (200, "{}"),
            (200, ""),
            (200, r#"{"tip":{"height":1,"#),
            (400, "<html>400</html>"),
            (410, "<html>410</html>"),
            (410, ""),
            (500, ""),
            (500, NO_SUCH_BOX),
            (501, "{}"),
            (520, "<html>520</html>"),
        ] {
            let (url, handle) = serve_once(move |_, _| (status, body.to_string()));
            let error = ask(&client(&url)).unwrap_or_else(|| panic!("{name}: {status} {body}"));
            let outage = matches!(error, ChainClientError::Unavailable(_));
            assert!(outage, "{name}: {status} {body}: {error:?}");
            handle.join().unwrap();
        }
        let unknown = r#"{"error":404,"reason":"not-found","detail":""}"#;
        let (url, handle) = serve_once(move |_, _| (404, unknown.to_string()));
        assert_eq!(ask(&client(&url)), Some(ChainClientError::VersionMismatch));
        handle.join().unwrap();
    }
}

#[test]
fn canonical_box_identity_and_forward_tip_identity_are_checked() {
    let (bytes, box_id) = sample_box([4; 32]);
    let (url, handle) = serve_once(move |_, _| {
        (
            200,
            format!(
                r#"{{"tip":{{"height":1,"headerId":"{}"}},"box":{{"boxId":"{}","bytes":"{}","value":"2","assets":[],"creationTxId":"{}","creationOutputIndex":0,"creationHeight":1}}}}"#,
                id(1),
                id(3),
                hex::encode(&bytes),
                id(4)
            ),
        )
    });
    assert!(matches!(
        client(&url).lookup_utxo(box_id, CommittedTip::new(1, [1; 32])),
        Err(ChainClientError::Protocol(_))
    ));
    handle.join().unwrap();

    let (url, handle) = serve_once(|_, _| {
        (
            200,
            format!(
                r#"{{"type":"forward","tip":{{"height":1,"headerId":"{}"}},"blocks":[{{"blockId":"{}","height":1,"parentId":"{}","headerBytes":"00","transactions":[]}}]}}"#,
                id(2),
                id(1),
                id(0)
            ),
        )
    });
    assert!(matches!(
        client(&url).blocks_since(ergo_wallet_service::BlocksSinceRequest {
            cursor: ergo_wallet_service::ChainCursor::genesis(),
            limit: 1,
        }),
        Err(ChainClientError::Protocol(_))
    ));
    handle.join().unwrap();
}

// ----- the node's address index -----

/// Serve `requests` requests, one connection each, answering from `handler`
/// with `(status, body)` for the request path.
pub(crate) fn serve_many<F>(
    requests: usize,
    handler: F,
) -> (String, thread::JoinHandle<Vec<String>>)
where
    F: Fn(&str) -> (u16, String) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..requests {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![0u8; 8192];
            let count = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..count]).to_string();
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or_default()
                .to_string();
            let (status, body) = handler(&path);
            seen.push(path);
            let response = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            // The client hangs up on a body it will not read.
            let _ = stream.write_all(response.as_bytes());
        }
        seen
    });
    (format!("http://{address}/"), handle)
}

const KEY: [u8; 33] = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98,
];

fn indexed_tx(number: u32) -> String {
    format!(
        r#"{{"id":"{}","inclusionHeight":{},"blockId":"{}","inputs":[],"outputs":[]}}"#,
        hex::encode([number as u8; 32]),
        number,
        hex::encode([0xB0 | (number as u8 & 0x0F); 32]),
    )
}

fn page_of(path: &str, total: u32) -> String {
    let query = path.split_once('?').map_or("", |(_, query)| query);
    let value = |name: &str| -> u32 {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .unwrap()
            .parse()
            .unwrap()
    };
    let (offset, limit) = (value("offset"), value("limit"));
    let items: Vec<String> = (offset..total.min(offset + limit))
        .map(|number| indexed_tx(number + 1))
        .collect();
    format!(r#"{{"items":[{}],"total":{total}}}"#, items.join(","))
}

const HEALTHY: &str = r#"{"status":"caughtUp","indexedHeight":120,"fullHeight":120,"repair":{"pending":false,"skipped":0,"driftSkips":0},"totals":{"boxes":1,"txs":1}}"#;

const CAUGHT_UP: &str = r#"{"indexedHeight":120,"fullHeight":120,"status":"caughtUp"}"#;

fn key_tree() -> Vec<u8> {
    ergo_ser::address::build_p2pk_tree_bytes(&KEY).unwrap()
}

#[test]
fn address_history_reads_every_page_of_the_index_listing() {
    // 120 transactions: three pages of 50, 50 and 20, after the height probe.
    let (url, handle) = serve_many(5, |path| {
        if path.starts_with("/blockchain/indexedHeight") {
            (200, CAUGHT_UP.to_string())
        } else if path.starts_with("/api/v1/indexer/status") {
            (200, HEALTHY.to_string())
        } else {
            assert!(
                path.starts_with("/blockchain/transaction/byAddress/"),
                "{path}"
            );
            (200, page_of(path, 120))
        }
    });
    let history = client(&url)
        .address_history(ergo_ser::address::NetworkPrefix::Testnet, &[key_tree()])
        .unwrap()
        .unwrap();
    assert_eq!(history.indexed_height, 120);
    assert_eq!(history.transactions.len(), 120);
    assert_eq!(history.transactions[0].height, 1);
    assert_eq!(history.transactions[119].height, 120);
    let seen = handle.join().unwrap();
    assert!(seen[2].contains("offset=0&limit=50"), "{seen:?}");
    assert!(seen[3].contains("offset=50&limit=50"), "{seen:?}");
    assert!(seen[4].contains("offset=100&limit=50"), "{seen:?}");
}

#[test]
fn a_listing_that_moves_while_it_is_read_is_read_again() {
    // The first read sees a total of 60, then 61 on its second page: a block
    // arrived and shifted the pages. The second attempt sees a steady 61.
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let (url, handle) = serve_many(2 + 2 + 2, move |path| {
        if path.starts_with("/blockchain/indexedHeight") {
            return (200, CAUGHT_UP.to_string());
        }
        if path.starts_with("/api/v1/indexer/status") {
            return (200, HEALTHY.to_string());
        }
        let call = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let total = if call == 0 { 60 } else { 61 };
        (200, page_of(path, total))
    });
    let history = client(&url)
        .address_history(ergo_ser::address::NetworkPrefix::Testnet, &[key_tree()])
        .unwrap()
        .unwrap();
    assert_eq!(history.transactions.len(), 61);
    handle.join().unwrap();
}

#[test]
fn a_node_with_no_usable_index_answers_none_not_an_error() {
    for (status, body) in [
        (404, "{}".to_string()),
        (
            200,
            r#"{"indexedHeight":5,"fullHeight":120,"status":"syncing"}"#.to_string(),
        ),
    ] {
        let (url, handle) = serve_many(1, move |_| (status, body.clone()));
        let tree = key_tree();
        let client = client(&url);
        assert!(client
            .address_history(
                ergo_ser::address::NetworkPrefix::Testnet,
                std::slice::from_ref(&tree)
            )
            .unwrap()
            .is_none());
        handle.join().unwrap();
    }
    // A listing the index refuses while it is mid-sync is the same answer.
    let (url, handle) = serve_many(3, |path| {
        if path.starts_with("/blockchain/indexedHeight") {
            (200, CAUGHT_UP.to_string())
        } else if path.starts_with("/api/v1/indexer/status") {
            (200, HEALTHY.to_string())
        } else {
            (503, r#"{"reason":"indexer-syncing"}"#.to_string())
        }
    });
    assert!(client(&url)
        .address_history(ergo_ser::address::NetworkPrefix::Testnet, &[key_tree()])
        .unwrap()
        .is_none());
    handle.join().unwrap();
}

#[test]
fn addresses_used_asks_only_for_the_number_of_transactions() {
    let (url, handle) = serve_many(4, |path| {
        if path.starts_with("/blockchain/indexedHeight") {
            return (200, CAUGHT_UP.to_string());
        }
        if path.starts_with("/api/v1/indexer/status") {
            return (200, HEALTHY.to_string());
        }
        assert!(path.ends_with("offset=0&limit=0"), "{path}");
        // The plain script has history, the reward script has none.
        if path.contains(
            &ergo_ser::address::encode_p2pk_from_pubkey(
                ergo_ser::address::NetworkPrefix::Testnet,
                &KEY,
            )
            .unwrap(),
        ) {
            (200, page_of(path, 7))
        } else {
            (200, r#"{"items":[],"total":0}"#.to_string())
        }
    });
    let trees = vec![
        key_tree(),
        ergo_wallet_service::address_index::reward_script(&KEY),
    ];
    let used = client(&url)
        .addresses_used(ergo_ser::address::NetworkPrefix::Testnet, &trees)
        .unwrap()
        .unwrap();
    assert_eq!(used.used, vec![true, false]);
    assert_eq!(used.indexed_height, 120);
    handle.join().unwrap();
}

#[test]
fn an_index_with_a_pending_or_skipped_repair_is_not_used() {
    for repair in [
        r#"{"pending":true,"skipped":0,"driftSkips":0}"#,
        r#"{"pending":false,"skipped":3,"driftSkips":0}"#,
    ] {
        let body = format!(
            r#"{{"status":"caughtUp","indexedHeight":120,"fullHeight":120,"repair":{repair},"totals":{{"boxes":1,"txs":1}}}}"#
        );
        let (url, handle) = serve_many(2, move |path| {
            if path.starts_with("/blockchain/indexedHeight") {
                (200, CAUGHT_UP.to_string())
            } else {
                (200, body.clone())
            }
        });
        assert!(client(&url)
            .addresses_used(ergo_ser::address::NetworkPrefix::Testnet, &[key_tree()])
            .unwrap()
            .is_none());
        handle.join().unwrap();
    }
}

#[test]
fn an_index_whose_health_cannot_be_read_is_not_used() {
    // A scoped key cannot read /api/v1/indexer/status, and a node may answer
    // 404, 503 or something unparseable. Unknown health takes the safe path.
    for (status, body) in [
        (401, "{}"),
        (403, "{}"),
        (404, "{}"),
        (503, "{}"),
        (200, "not json"),
        (200, r#"{"status":"caughtUp"}"#),
    ] {
        let (url, handle) = serve_many(2, move |path| {
            if path.starts_with("/blockchain/indexedHeight") {
                (200, CAUGHT_UP.to_string())
            } else {
                (status, body.to_string())
            }
        });
        assert!(
            client(&url)
                .addresses_used(ergo_ser::address::NetworkPrefix::Testnet, &[key_tree()])
                .unwrap()
                .is_none(),
            "{status} {body}"
        );
        handle.join().unwrap();
    }
}

#[test]
fn an_index_that_refuses_the_wallet_or_sends_nonsense_is_not_used() {
    let bad_item = |id: &str, height: i64, block: &str| {
        format!(
            r#"{{"items":[{{"id":"{id}","inclusionHeight":{height},"blockId":"{block}"}}],"total":1}}"#
        )
    };
    let good = hex::encode([1u8; 32]);
    let cases = [
        (401, "{}".to_string()),
        (403, "{}".to_string()),
        (200, "not json".to_string()),
        (200, bad_item("zz", 5, &good)),
        (200, bad_item(&good, -1, &good)),
        (200, bad_item(&good, 5, "abcd")),
    ];
    for (status, body) in cases {
        let listing_body = body.clone();
        let (url, handle) = serve_many(3, move |path| {
            if path.starts_with("/blockchain/indexedHeight") {
                (200, CAUGHT_UP.to_string())
            } else if path.starts_with("/api/v1/indexer/status") {
                (200, HEALTHY.to_string())
            } else {
                (status, listing_body.clone())
            }
        });
        let client = client(&url);
        assert!(
            client
                .address_history(ergo_ser::address::NetworkPrefix::Testnet, &[key_tree()])
                .unwrap()
                .is_none(),
            "{status} {body}"
        );
        handle.join().unwrap();
    }
}
