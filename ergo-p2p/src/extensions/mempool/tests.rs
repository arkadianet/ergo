use super::*;
use crate::framing::{serialize_frame, MessageFrame, MAINNET_MAGIC};
use crate::message::CODE_P2P_EXTENSION;
use ExtensionMessage::{FeeFilter, GetMempool, Mempool};

fn request(max_count: u8, max_bytes: u32) -> ExtensionMessage {
    GetMempool {
        tag: 7,
        min_rate: 1_000_000,
        max_count,
        max_bytes,
    }
}

fn batch(transactions: Vec<Vec<u8>>) -> ExtensionMessage {
    Mempool {
        tag: 7,
        transactions,
    }
}

fn wire(msg: ExtensionMessage) -> Vec<u8> {
    let payload = msg.encode().unwrap();
    assert_eq!(ExtensionMessage::decode(&payload), Ok(msg));
    payload
}

#[test]
fn eip_frames_pin_the_rate_request_empty_and_synthetic_replies() {
    for (msg, expected) in [
        (
            FeeFilter {
                min_rate: 1_000_000,
            },
            "01000204780000000ad40cee620a0100000000000f4240",
        ),
        (
            FeeFilter { min_rate: 0 },
            "01000204780000000ace5e7f070a010000000000000000",
        ),
        (
            request(MAX_MEMPOOL_COUNT, MAX_MEMPOOL_BYTES),
            "010002047800000014f5af900e0b01000000000700000000000f42401000020000",
        ),
        (batch(vec![]), "01000204780000000812408a470b01010000000700"),
        (
            batch(vec![vec![1, 2, 3], vec![4, 5]]),
            "0100020478000000152216d54a0b0101000000070200000003010203000000020405",
        ),
    ] {
        let frame = MessageFrame {
            code: CODE_P2P_EXTENSION,
            payload: wire(msg),
        };
        assert_eq!(
            hex::encode(serialize_frame(&MAINNET_MAGIC, &frame)),
            expected
        );
    }
}

#[test]
fn all_rate_bits_are_data_and_only_valid_request_limits_are_accepted() {
    let mut fee = wire(FeeFilter { min_rate: u64::MAX });
    assert_eq!(fee[2..], [255; 8]);
    assert!(ExtensionMessage::decode(&fee[..9]).is_err());
    fee.push(0);
    assert!(ExtensionMessage::decode(&fee).is_err());

    let smallest = wire(GetMempool {
        tag: u32::MAX,
        min_rate: u64::MAX,
        max_count: 1,
        max_bytes: 8,
    });
    assert_eq!(smallest.len(), 20);
    for (count, bytes) in [
        (0, 8),
        (17, 8),
        (255, 8),
        (1, 7),
        (1, 131_073),
        (1, u32::MAX),
    ] {
        let mut raw = smallest.clone();
        raw[15] = count;
        raw[16..].copy_from_slice(&bytes.to_be_bytes());
        assert_eq!(ExtensionMessage::decode(&raw), Err(InvalidMempool));
        assert_eq!(request(count, bytes).encode(), Err(InvalidMempool));
    }
    assert_eq!(get(0, 0, 1, 8), Err(InvalidTag));
    assert_eq!(reply(0, &[]), Err(InvalidTag));
    for mut raw in [smallest, wire(batch(vec![]))] {
        raw[3..7].fill(0);
        assert_eq!(ExtensionMessage::decode(&raw), Err(InvalidTag));
    }
}

#[test]
fn exact_payload_cap_includes_every_length_and_the_eight_byte_prefix() {
    let max = |n| batch(vec![vec![1; 98_304], vec![2; n]]);
    let mut payload = wire(max(32_752));
    assert_eq!(payload.len(), 131_072);
    assert_eq!(max(32_753).encode(), Err(InvalidMempool));
    payload.push(0);
    assert!(ExtensionMessage::decode(&payload).is_err());

    let mut too_long = wire(batch(vec![vec![1; 98_304]]));
    too_long[8..12].copy_from_slice(&98_305u32.to_be_bytes());
    too_long.push(1);
    assert_eq!(ExtensionMessage::decode(&too_long), Err(InvalidMempool));
    assert_eq!(batch(vec![vec![1; 98_305]]).encode(), Err(InvalidMempool));
    assert_eq!(batch(vec![vec![]]).encode(), Err(InvalidMempool));
    assert_eq!(wire(batch(vec![vec![0]])).len(), 13);
}

#[test]
fn malformed_lengths_counts_duplicate_bytes_and_trailing_data_fail() {
    let transactions = |n: u8| (0..n).map(|i| vec![i]).collect();
    let mut full = wire(batch(transactions(16)));
    full[7] = 17;
    full.extend_from_slice(&[0, 0, 0, 1, 16]);
    assert_eq!(ExtensionMessage::decode(&full), Err(InvalidMempool));
    assert_eq!(batch(transactions(17)).encode(), Err(InvalidMempool));
    let mut raw = wire(batch(vec![vec![1; 3], vec![2; 3]]));
    for len in 0..raw.len() {
        assert!(ExtensionMessage::decode(&raw[..len]).is_err());
    }
    for len in [0, 2, 4, u32::MAX] {
        let mut bad = raw.clone();
        bad[8..12].copy_from_slice(&len.to_be_bytes());
        assert_eq!(ExtensionMessage::decode(&bad), Err(InvalidMempool));
    }
    for count in [0, 1, 3, 255] {
        let mut bad = raw.clone();
        bad[7] = count;
        assert_eq!(ExtensionMessage::decode(&bad), Err(InvalidMempool));
    }
    raw[12..15].fill(2);
    assert_eq!(ExtensionMessage::decode(&raw), Err(InvalidMempool));
    assert_eq!(batch(vec![vec![2; 3]; 2]).encode(), Err(InvalidMempool));
}
