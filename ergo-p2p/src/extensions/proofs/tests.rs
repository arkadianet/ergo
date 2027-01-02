use super::*;
use crate::extensions::ExtensionMessage;
use crate::framing::{serialize_frame, MessageFrame, MAINNET_MAGIC};
use crate::message::CODE_P2P_EXTENSION;
use ProofMessage::{BoxProof, GetBoxProof, GetTxProof, TxProof, Unavailable};
use TxProofStep::{EmptyRight, Left, Right};

fn wire(message: ProofMessage) -> Vec<u8> {
    let expected = ExtensionMessage::Proof(message);
    let payload = expected.encode().unwrap();
    assert_eq!(ExtensionMessage::decode(&payload), Ok(expected));
    payload
}

fn assert_vector(message: ProofMessage, expected: &str) {
    let frame = MessageFrame {
        code: CODE_P2P_EXTENSION,
        payload: wire(message),
    };
    assert_eq!(
        hex::encode(serialize_frame(&MAINNET_MAGIC, &frame)),
        expected
    );
}

#[test]
fn eip_mainnet_frames_use_a_box_hit_and_miss_and_the_first_mainnet_transaction() {
    let box_id = "8b96ab118273f5d5177e205985036860492938e0d0023fa0c16d95834a7a55c1";
    assert_vector(
        GetBoxProof {
            tag: 7,
            header_id: [0x11; 32],
            ids: vec![hex::decode(box_id).unwrap().try_into().unwrap(), [0x22; 32]],
        },
        concat!(
            "010002047800000068d0bf5a8007010000000007",
            "111111111111111111111111111111111111111111111111111111111111111102",
            "8b96ab118273f5d5177e205985036860492938e0d0023fa0c16d95834a7a55c1",
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
    );
    let proof = concat!(
        "020000000000000000000000000000000000000000000000000000000000000000",
        "8b96ab118273f5d5177e205985036860492938e0d0023fa0c16d95834a7a55c1",
        "0000000002ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0000002dc0843d00d191a30400010000111111111111111111111111111111111111111111111111111111111111111100000402",
    );
    assert_vector(
        BoxProof {
            tag: 7,
            proof: hex::decode(proof).unwrap(),
        },
        &format!("0100020478000000a11428cce307010100000007{proof}"),
    );
    let digest = |hex| hex::decode(hex).unwrap().try_into().unwrap();
    assert_vector(
        GetTxProof {
            tag: 8,
            header_id: digest("b0244dfc267baca974a4caee06120321562784303a8a688976ae56170e4d175b"),
            ids: vec![digest(
                "4c6282be413c6e300a530618b37790be5f286ded758accc2aebd41554a1be308",
            )],
        },
        concat!(
            "010002047800000048aaefc0b607010200000008",
            "b0244dfc267baca974a4caee06120321562784303a8a688976ae56170e4d175b01",
            "4c6282be413c6e300a530618b37790be5f286ded758accc2aebd41554a1be308",
        ),
    );
    assert_vector(
        TxProof {
            tag: 8,
            branches: vec![Some(vec![EmptyRight])],
        },
        "01000204780000000ac9732eaa07010300000008010102",
    );
    assert_vector(
        Unavailable { tag: 9 },
        "010002047800000007edbddfbc07010400000009",
    );
}

#[test]
fn requests_require_a_bounded_distinct_list_and_exclude_only_avl_sentinels() {
    for op in [GET_BOX, GET_TX] {
        let request = |ids| {
            let tag = u32::MAX;
            let header_id = [0xab; 32];
            if op == GET_BOX {
                GetBoxProof {
                    tag,
                    header_id,
                    ids,
                }
            } else {
                GetTxProof {
                    tag,
                    header_id,
                    ids,
                }
            }
        };
        let ids: Vec<_> = (1..=8).map(|i| [i; 32]).collect();
        let batch = request(ids);
        let cap = if op == GET_BOX { 131_079 } else { 4_240 };
        assert_eq!(batch.max_reply_payload(), Some(cap));
        let payload = wire(batch);
        assert_eq!(payload.len(), 296);
        for n in 0..payload.len() {
            assert!(ExtensionMessage::decode(&payload[..n]).is_err());
        }
        for ids in [vec![], vec![[1; 32]; 2], (1..=9).map(|i| [i; 32]).collect()] {
            assert!(request(ids).encode().is_err());
        }
        let mut bad = payload.clone();
        bad[REQUEST_PREFIX..REQUEST_PREFIX + 32].fill(2);
        assert_eq!(ExtensionMessage::decode(&bad), Err(InvalidProof));
        for n in [0, 7, 9, 255] {
            let mut bad = payload.clone();
            bad[REQUEST_PREFIX - 1] = n;
            assert_eq!(ExtensionMessage::decode(&bad), Err(InvalidProof));
        }
        for byte in [0, 0xff] {
            let mut id = wire(request(vec![[1; 32]]));
            id[REQUEST_PREFIX..].fill(byte);
            let msg = request(vec![[byte; 32]]);
            if op == GET_BOX {
                assert_eq!(msg.encode(), Err(InvalidProof));
                assert_eq!(ExtensionMessage::decode(&id), Err(InvalidProof));
            } else {
                assert_eq!(wire(msg), id);
            }
        }
    }
}

#[test]
fn all_operations_require_nonzero_tags_and_unavailable_is_exact() {
    for message in [
        GetBoxProof {
            tag: 0,
            header_id: [1; 32],
            ids: vec![[2; 32]],
        },
        GetTxProof {
            tag: 0,
            header_id: [1; 32],
            ids: vec![[2; 32]],
        },
        BoxProof {
            tag: 0,
            proof: vec![1],
        },
        TxProof {
            tag: 0,
            branches: vec![None],
        },
        Unavailable { tag: 0 },
    ] {
        assert_eq!(message.encode(), Err(InvalidTag));
    }
    for (op, size) in [
        (GET_BOX, 72),
        (BOX, 8),
        (GET_TX, 72),
        (TX, 9),
        (UNAVAILABLE, 7),
    ] {
        let mut bytes = vec![0; size];
        bytes[..3].copy_from_slice(&[7, 1, op]);
        assert_eq!(ExtensionMessage::decode(&bytes), Err(InvalidTag));
    }
    let unavailable = Unavailable { tag: 1 };
    assert_eq!(unavailable.max_reply_payload(), None);
    let mut payload = wire(unavailable);
    payload.push(0);
    assert!(ExtensionMessage::decode(&payload).is_err());
}

#[test]
fn opaque_lookup_proof_is_capped_in_both_directions() {
    let reply = |size| BoxProof {
        tag: 123,
        proof: vec![0xab; size],
    };
    assert_eq!(reply(0).encode(), Err(InvalidProof));
    let mut largest = wire(reply(MAX_BOX_PROOF_BYTES));
    assert_eq!(largest.len(), 131_079);
    largest.push(0);
    assert!(ExtensionMessage::decode(&largest).is_err());
    assert_eq!(reply(MAX_BOX_PROOF_BYTES + 1).encode(), Err(InvalidProof));
}

#[test]
fn branches_are_exact_bounded_and_preserve_positions_and_sides() {
    let reply = |branches| TxProof { tag: 7, branches };
    let full = wire(reply(vec![Some(vec![Right([0; 32]); 16]); 8]));
    assert_eq!(full.len(), 4_240);
    let mut bytes = wire(reply(vec![
        None,
        Some(vec![EmptyRight, Left([0x11; 32]), Right([0x22; 32])]),
        None,
    ]));
    assert_eq!(&bytes[7..12], &[3, 0, 3, 2, 1]);
    assert_eq!(bytes[44], 0);
    for n in 0..bytes.len() {
        assert!(ExtensionMessage::decode(&bytes[..n]).is_err());
    }
    for (index, value) in [(7, 0), (7, 9), (9, 17), (10, 3), (11, 255)] {
        let mut bad = bytes.clone();
        bad[index] = value;
        assert_eq!(ExtensionMessage::decode(&bad), Err(InvalidProof));
    }
    bytes.push(0);
    assert_eq!(ExtensionMessage::decode(&bytes), Err(InvalidProof));
    for branches in [
        vec![],
        vec![None; 9],
        vec![Some(vec![])],
        vec![Some(vec![EmptyRight; 17])],
    ] {
        assert_eq!(reply(branches).encode(), Err(InvalidProof));
    }
}
