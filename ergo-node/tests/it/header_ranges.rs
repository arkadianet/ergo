//! Reproduce with `cargo test --locked -p ergo-node --test it header_range_rtt -- --ignored --nocapture`.
//! Two real headers-only nodes dial a local relay. Only framed traffic is
//! delayed, independently in each direction. Neither node can dial the other
//! directly. Both modes use the same validated genesis anchor and supplier.

use super::common;
use ergo_node::config::StateType;
use ergo_p2p::extensions::{Extensions, HEADER_RANGES, MAX_HEADER_COUNT};
use ergo_p2p::framing::{parse_frame_header, wire_len, HEADER_LENGTH, MAINNET_MAGIC};
use ergo_p2p::handshake::{deserialize_handshake_with_consumed, MAX_HANDSHAKE_SIZE};
use ergo_p2p::message::{self, SyncInfo};
use ergo_state::store::StateStore;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep_until, timeout, Instant};

const DELAY: Duration = Duration::from_millis(55);
const FULL: Extensions = Extensions {
    block_compression: true,
    history_ranges: true,
    section_declines: true,
    header_ranges: true,
    proofs: false,
    addr_v2: false,
    keepalive: false,
    fee_filter: false,
    mempool_sync: false,
};

fn seed(dir: &Path, headers: &[Vec<u8>]) {
    let mut store = StateStore::open(&dir.join("state.redb")).unwrap();
    store.verify_or_init_state_type("digest").unwrap();
    store
        .initialize_genesis(&ergo_node::genesis::mainnet_genesis_boxes())
        .unwrap();
    store.begin_header_batch();
    for bytes in headers {
        ergo_sync::header_proc::process_header(&mut store, bytes).unwrap();
    }
    store.flush_header_batch().unwrap();
    assert_eq!(
        store.chain_state().best_header_height as usize,
        headers.len()
    );
    store.shutdown_cleanly().unwrap();
}

async fn dial(dir: &Path, offers: Extensions) -> (ergo_node::RunHandle, TcpStream, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = common::make_test_config(dir.to_owned());
    config.state_type = StateType::Digest;
    config.verify_transactions = false;
    config.blocks_to_keep = 0;
    config.mempool_config.enabled = false;
    config.header_ranges = offers.header_ranges;
    config.history_ranges = offers.history_ranges;
    config.block_compression = offers.block_compression;
    config.section_declines = offers.section_declines;
    config.known_peers = vec![listener.local_addr().unwrap()];
    let node = common::spawn_node(config).await;
    let (mut stream, _) = listener.accept().await.unwrap();
    stream.set_nodelay(true).unwrap();
    // Both ends wait for the other handshake before writing any frames.
    let mut hs = Vec::new();
    loop {
        assert!(hs.len() < MAX_HANDSHAKE_SIZE);
        assert!(stream.read_buf(&mut hs).await.unwrap() > 0);
        if let Ok((_, n)) = deserialize_handshake_with_consumed(&hs) {
            assert_eq!(n, hs.len());
            return (node, stream, hs);
        }
    }
}

#[derive(Default, Debug)]
struct Traffic {
    frames: usize,
    bytes: usize,
    compressed_pages: usize,
    data_pages: usize,
    range_frames: usize,
    legacy_batches: usize,
}

// Give every frame an independent deadline. A burst of
// adjacent messages takes one link delay, even if the first is large.
async fn relay(
    mut input: ReadHalf<'_>,
    mut output: WriteHalf<'_>,
    target: Option<&[u8]>,
    stats: &mut Traffic,
) {
    let (send, mut receive) = mpsc::channel::<(Instant, Vec<u8>)>(16);
    let read = async {
        loop {
            let mut wire = vec![0; HEADER_LENGTH];
            input.read_exact(&mut wire).await.unwrap();
            let header = parse_frame_header(&MAINNET_MAGIC, &wire).unwrap().unwrap();
            assert!(header.payload_len <= ergo_p2p::connection::MAX_PAYLOAD_SIZE);
            wire.resize(wire_len(header.payload_len), 0);
            input.read_exact(&mut wire[HEADER_LENGTH..]).await.unwrap();
            let payload = &wire[wire.len() - header.payload_len..];
            // Post-acceptance V2 SyncInfo is the first event after the
            // downloader validates, selects and stores the final header.
            if let Some(last) = target {
                if header.code == message::CODE_SYNC_INFO
                    && matches!(
                        message::deserialize_sync_info(payload).unwrap(),
                        SyncInfo::V2 { headers } if headers.first().map(Vec::as_slice) == Some(last)
                    )
                {
                    return;
                }
            }
            stats.frames += 1;
            stats.bytes += wire.len();
            if header.code == message::CODE_P2P_EXTENSION && payload.starts_with(&HEADER_RANGES) {
                stats.range_frames += 1;
                // Skip the reverse-direction anchor probe and any empty
                // response. Compression workers may fall back to raw pages.
                match payload[2] {
                    1 if payload.len() > 9 => stats.data_pages += 1,
                    2 => {
                        stats.compressed_pages += 1;
                        stats.data_pages += 1;
                    }
                    _ => {}
                }
            }
            stats.legacy_batches += usize::from(header.code == message::CODE_MODIFIER);
            send.send((Instant::now() + DELAY, wire)).await.unwrap();
        }
    };
    let write = async {
        while let Some((at, frame)) = receive.recv().await {
            sleep_until(at).await;
            output.write_all(&frame).await.unwrap();
        }
    };
    tokio::select! {
        () = read => {}
        () = write => panic!("relay stopped before reaching the target"),
    }
}

async fn trial(headers: &[Vec<u8>], local: Extensions, remote: Extensions) -> (Duration, Traffic) {
    let ranges = local.header_ranges && remote.header_ranges;
    let height = headers.len();
    let client_dir = tempfile::tempdir().unwrap();
    let server_dir = tempfile::tempdir().unwrap();
    seed(client_dir.path(), &headers[..1]);
    seed(server_dir.path(), headers);
    let ((client, mut a, hello_a), (server, mut b, hello_b)) =
        timeout(Duration::from_secs(30), async {
            tokio::join!(
                dial(client_dir.path(), local),
                dial(server_dir.path(), remote)
            )
        })
        .await
        .unwrap();

    let mut up = Traffic::default();
    let mut down = Traffic::default();
    let started = Instant::now();
    tokio::try_join!(a.write_all(&hello_b), b.write_all(&hello_a)).unwrap();
    let (ar, aw) = a.split();
    let (br, bw) = b.split();
    let result = timeout(Duration::from_secs(20), async {
        tokio::select! {
            () = relay(ar, bw, Some(&headers[height - 1]), &mut up) => {}
            () = relay(br, aw, None, &mut down) => unreachable!(),
        }
    })
    .await;
    let elapsed = started.elapsed();
    assert!(
        result.is_ok(),
        "timeout at {:?}, {up:?}, {down:?}",
        client.read.tip().best_header.height
    );
    assert_eq!(up.range_frames + down.range_frames > 0, ranges);
    if ranges {
        assert_eq!(
            down.data_pages,
            (height - 1).div_ceil(usize::from(MAX_HEADER_COUNT))
        );
        assert_eq!(down.legacy_batches, 0);
    } else {
        assert!(down.legacy_batches > 0);
    }
    eprintln!(
        "header_range_rtt ranges={ranges} headers={} ms={:.1} headers/s={:.0} frames={} bytes={} compressed_pages={} legacy_batches={}",
        height - 1,
        elapsed.as_secs_f64() * 1000.,
        (height - 1) as f64 / elapsed.as_secs_f64(),
        up.frames + down.frames, up.bytes + down.bytes, down.compressed_pages, down.legacy_batches
    );
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    // Check the committed tip independently of the wire marker.
    let mut store = StateStore::open(&client_dir.path().join("state.redb")).unwrap();
    assert_eq!(store.chain_state().best_header_height as usize, height);
    assert_eq!(
        store
            .get_header(&store.chain_state().best_header_id)
            .unwrap()
            .unwrap(),
        headers[height - 1]
    );
    store.shutdown_cleanly().unwrap();
    (elapsed, down)
}

fn fixture() -> Vec<Vec<u8>> {
    let raw = std::fs::read("../test-vectors/mainnet/headers_1_2000.json").unwrap();
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&raw).unwrap();
    let headers: Vec<_> = rows
        .iter()
        .map(|r| hex::decode(r["bytes"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(headers.len(), 2000);
    headers
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_offers_sync_headers_via_standard_messages() {
    let zstd = Extensions {
        block_compression: true,
        ..Default::default()
    };
    let headers = fixture();
    for (local, remote) in [(FULL, zstd), (Extensions::default(), FULL)] {
        trial(&headers[..32], local, remote).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn range_only_client_continues_from_a_full_page_to_a_short_page() {
    let client = Extensions {
        header_ranges: true,
        ..Default::default()
    };
    trial(&fixture()[..432], client, FULL).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "wall-clock loopback throughput benchmark"]
async fn header_range_rtt() {
    let headers = fixture();
    let mut timings = [Vec::new(), Vec::new()];
    // Reverse order in the middle trial to avoid always warming up on legacy.
    for mode in [false, true, true, false, false, true] {
        let offers = Extensions {
            header_ranges: mode,
            ..Default::default()
        };
        let (elapsed, down) = trial(&headers, offers, offers).await;
        if mode {
            assert!(down.compressed_pages > 0);
        }
        timings[mode as usize].push(elapsed);
    }
    let [legacy, ranges] = timings.map(|mut v| {
        v.sort();
        v[1].as_secs_f64()
    });
    eprintln!("header_range_rtt median speedup {:.2}x", legacy / ranges);
}
