use super::*;
use crate::framing::{deserialize_frame, serialize_frame, MessageFrame, MAINNET_MAGIC};
use crate::message::CODE_P2P_EXTENSION;
use ExtensionMessage::{CompressedHeaders, GetHeaders, Headers};

#[test]
fn draft_mainnet_vectors_cover_all_operations_and_an_empty_page() {
    for (message, wire) in [
        (
            GetHeaders {
                tag: 7,
                after: [0x11; 32],
                limit: 2,
            },
            concat!(
                "0100020478000000298c31d09d04010000000007",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "0002",
            ),
        ),
        (
            Headers {
                tag: 7,
                headers: vec![],
            },
            "010002047800000009df2689ff040101000000070000",
        ),
        (
            Headers {
                tag: 7,
                headers: vec![vec![0xaa; 2], vec![0xbb; 3]],
            },
            "01000204780000001296048b010401010000000700020002aaaa0003bbbbbb",
        ),
    ] {
        let frame = MessageFrame {
            code: CODE_P2P_EXTENSION,
            payload: message.encode().unwrap(),
        };
        assert_eq!(hex::encode(serialize_frame(&MAINNET_MAGIC, &frame)), wire);
        assert_eq!(ExtensionMessage::decode(&frame.payload).unwrap(), message);
    }
    // Generated independently with zstd -1 --check. Other encoders may
    // choose different blocks for the same length-prefixed pairs.
    let wire = hex::decode(concat!(
        "01000204780000002895d9c9960401020000000700000066",
        "28b52ffd24668500004000020030aa0030bb0200806810012d1bdb9176"
    ))
    .unwrap();
    let (frame, used) = deserialize_frame(&MAINNET_MAGIC, &wire).unwrap().unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(frame.code, CODE_P2P_EXTENSION);
    let reply = ExtensionMessage::decode(&frame.payload).unwrap();
    assert!(matches!(
        reply,
        CompressedHeaders {
            tag: 7,
            original_len: 102,
            ..
        }
    ));
    assert_eq!(reply.encode().unwrap(), frame.payload);
    assert_eq!(
        reply.into_headers(2).unwrap(),
        [vec![0xaa; 48], vec![0xbb; 48]]
    );
}

#[test]
fn requests_require_an_exact_length_bounded_limit_and_nonzero_tag() {
    let request = |limit| GetHeaders {
        tag: u32::MAX,
        after: [13; 32],
        limit,
    };
    for n in [1, 400] {
        let wire = request(n).encode().unwrap();
        assert_eq!(wire.len(), 41);
        assert_eq!(ExtensionMessage::decode(&wire), Ok(request(n)));
        for i in 0..wire.len() {
            assert!(ExtensionMessage::decode(&wire[..i]).is_err());
        }
        assert!(ExtensionMessage::decode(&[wire, vec![0]].concat()).is_err());
    }
    let mut bytes = request(1).encode().unwrap();
    for limit in [0u16, 401, u16::MAX] {
        assert!(request(limit).encode().is_err());
        bytes[39..].copy_from_slice(&limit.to_be_bytes());
        assert!(ExtensionMessage::decode(&bytes).is_err());
    }
    bytes[3..7].fill(0);
    assert_eq!(ExtensionMessage::decode(&bytes), Err(InvalidTag));
    assert!(ExtensionMessage::header_reply(0, vec![]).is_err());
}

#[test]
fn pages_reject_out_of_bounds_counts_lengths_padding_and_truncation() {
    let page = |headers| Headers { tag: 1, headers };
    let max = page(vec![vec![1; 999]; 400]);
    let wire = max.encode().unwrap();
    assert_eq!(wire.len(), 400_409);
    assert_eq!(ExtensionMessage::decode(&wire), Ok(max));
    // This page is too compressible for the expansion cap.
    assert!(compress_header_page(&wire).is_none());
    assert!(page(vec![vec![0]; 401]).encode().is_err());
    assert!(page(vec![vec![0; 1000]]).encode().is_err());
    assert!(page(vec![vec![]]).encode().is_err());
    assert!(page(vec![]).into_headers(0).is_err());
    assert!(page(vec![]).into_headers(401).is_err());
    assert!(page(vec![]).into_headers(1).unwrap().is_empty());
    let plain = page(vec![vec![2], vec![3; 999]]);
    let wire = plain.encode().unwrap();
    assert_eq!(ExtensionMessage::decode(&wire), Ok(plain.clone()));
    assert!(plain.into_headers(1).is_err());
    for n in 0..wire.len() {
        assert!(ExtensionMessage::decode(&wire[..n]).is_err());
        assert!(compress_header_page(&wire[..n]).is_none());
    }
    for (pos, value) in [
        (0, 5),
        (1, 2),
        (2, 3),
        (6, 0),
        (8, 0),
        (8, 1),
        (7, 2),
        (10, 0),
        (12, 4),
    ] {
        let mut bad = wire.clone();
        bad[pos] = value;
        assert!(ExtensionMessage::decode(&bad).is_err());
        assert!(compress_header_page(&bad).is_none());
    }
    let trailing = [wire, vec![0]].concat();
    assert!(ExtensionMessage::decode(&trailing).is_err());
    assert!(compress_header_page(&trailing).is_none());
}

#[test]
fn queued_and_direct_compression_use_the_same_policy_and_live_limit() {
    let headers = vec![vec![1; 999], vec![2; 999]];
    let wire = plain(5, &headers).unwrap();
    let compressed = compress_header_page(&wire).unwrap();
    assert!(compressed.len() < wire.len());
    let decoded = ExtensionMessage::decode(&compressed).unwrap();
    assert_eq!(
        decoded,
        ExtensionMessage::header_reply(5, headers.clone()).unwrap()
    );
    assert!(decoded.clone().into_headers(1).is_err());
    assert_eq!(decoded.into_headers(2).unwrap(), headers);
    assert!(compress_header_page(&compressed).is_none());
    // Even a small decoded body can contain more headers than requested.
    let small = ExtensionMessage::header_reply(5, vec![vec![3; 60]; 2]).unwrap();
    assert!(matches!(small, CompressedHeaders { .. }));
    assert!(small.into_headers(1).is_err());
    for entries in [vec![], vec![vec![1]], vec![vec![1; 999]; 400]] {
        assert!(matches!(
            ExtensionMessage::header_reply(6, entries).unwrap(),
            Headers { .. }
        ));
    }
}

// Deliberately bypass the encoder to check the receive-side restrictions.
fn envelope(body: &[u8], checksum: bool) -> Vec<u8> {
    let mut compressor = zstd::bulk::Compressor::new(1).unwrap();
    compressor.include_checksum(checksum).unwrap();
    let mut wire = vec![4, 1, 2, 0, 0, 0, 1];
    wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
    wire.extend(compressor.compress(body).unwrap());
    wire
}

#[test]
fn compressed_frames_are_deferred_and_consume_the_whole_body_once() {
    let body = &plain(1, &[vec![42; 200]]).unwrap()[TAGGED_PREFIX..];
    let wire = envelope(body, true);
    let read = |bytes: &[u8]| ExtensionMessage::decode(bytes)?.into_headers(400);
    for n in 0..wire.len() {
        assert!(read(&wire[..n]).is_err());
    }
    let mut corrupt = wire.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    // Transport parsing does no decompression, even on a bad Zstd checksum.
    let opaque = ExtensionMessage::decode(&corrupt).unwrap();
    assert!(opaque.into_headers(400).is_err());
    for suffix in [
        &[0u8][..],
        &wire[11..],
        &[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0],
    ] {
        let mut extra = wire.clone();
        extra.extend_from_slice(suffix);
        assert!(read(&extra).is_err());
    }
    for (pos, value) in [(1, 0), (3, 0), (3, 199)] {
        let mut bad = body.to_owned();
        bad[pos] = value;
        assert!(read(&envelope(&bad, true)).is_err());
    }
}

#[test]
fn frame_metadata_and_expansion_are_checked_before_decompression() {
    let body = vec![0; 4096];
    assert!(ExtensionMessage::decode(&envelope(&body, false)).is_err());
    assert!(ExtensionMessage::decode(&envelope(&vec![0; 65537], true)).is_err());
    assert!(ExtensionMessage::decode(&envelope(&[0, 0], true)).is_err());
    let mut wire = envelope(&body, true);
    for len in [0, 4095, 4097, MAX_BODY as u32 + 1, u32::MAX] {
        wire[7..11].copy_from_slice(&len.to_be_bytes());
        assert!(ExtensionMessage::decode(&wire).is_err());
    }
    wire[7..11].copy_from_slice(&4096u32.to_be_bytes());
    for bad_header in [
        // A 512 KiB window fits bulk block replies but exceeds the page cap.
        &[0x28, 0xb5, 0x2f, 0xfd, 0x44, 0x48, 0, 0x0f][..],
        // Nonzero dictionary ID, unknown size and a skippable frame.
        &[0x28, 0xb5, 0x2f, 0xfd, 0x65, 1, 0, 0x0f],
        &[0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x10],
        &[0x50, 0x2a, 0x4d, 0x18, 0, 0x10, 0, 0],
    ] {
        wire.truncate(11);
        wire.extend_from_slice(bad_header);
        assert!(ExtensionMessage::decode(&wire).is_err());
    }
}
