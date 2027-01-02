use super::*;
use crate::framing::{serialize_frame, MessageFrame, MAINNET_MAGIC};
use crate::message::CODE_P2P_EXTENSION;
use ExtensionMessage::{AddrV2, GetAddrV2};
use PeerAddress::{I2p, Ip, Reticulum, TorV3};

const ONION: &str = "ceirceirceirceirceirceirceirceirceirceirceirceircei7l4yd.onion:9030";
const B32: &str = "eirceirceirceirceirceirceirceirceirceirceirceirceira.b32.i2p";

fn examples() -> [(&'static str, PeerAddress); 5] {
    [
        ("192.0.2.1:9030", Ip(([192, 0, 2, 1], 9030).into())),
        (
            "[2001:db8::1]:9030",
            Ip("[2001:db8::1]:9030".parse().unwrap()),
        ),
        (ONION, TorV3([0x11; 32], 9030)),
        (B32, I2p([0x22; 32])),
        (
            "rns:33333333333333333333333333333333",
            Reticulum([0x33; 16]),
        ),
    ]
}

fn reply_with(addresses: Vec<PeerAddress>) -> ExtensionMessage {
    AddrV2 { tag: 7, addresses }
}

#[test]
fn draft_frames_use_canonical_addresses_and_big_endian_ports() {
    for (msg, expected) in [
        (
            GetAddrV2 { tag: 7 },
            "0100020478000000075278fac608010000000007",
        ),
        (
            reply_with(vec![]),
            "0100020478000000089fc4e2580801010000000700",
        ),
        (
            reply_with(examples().into_iter().map(|(_, addr)| addr).collect()),
            concat!(
                "0100020478000000806a9651460801010000000705",
                "0104c00002012346",
                "021020010db80000000000000000000000012346",
                "042011111111111111111111111111111111111111111111111111111111111111112346",
                "052022222222222222222222222222222222222222222222222222222222222222220000",
                "8010333333333333333333333333333333330000",
            ),
        ),
    ] {
        let frame = MessageFrame {
            code: CODE_P2P_EXTENSION,
            payload: msg.encode().unwrap(),
        };
        assert_eq!(
            hex::encode(serialize_frame(&MAINNET_MAGIC, &frame)),
            expected
        );
        assert_eq!(ExtensionMessage::decode(&frame.payload), Ok(msg));
    }
}

#[test]
fn endpoint_text_round_trips_and_checks_overlay_encodings() {
    for (text, addr) in examples() {
        assert_eq!(text.parse(), Ok(addr));
        assert_eq!(text.to_ascii_uppercase().parse(), Ok(addr));
        assert_eq!(addr.to_string(), text);
    }
    for bad in [
        "example.org:9030",
        "127.0.0.1:0",
        "[::ffff:192.0.2.1]:9030",
        "[fe80::1%2]:9030",
        "abc.onion:80",
        "abc.b32.i2p",
        "rns:1234",
        "rns:00000000000000000000000000000000",
        "rns:3333333333333333333333333333333g",
    ] {
        assert_eq!(bad.parse::<PeerAddress>(), Err(InvalidPeerAddress), "{bad}");
    }
    for bad in [
        ONION.replacen('c', "b", 1),           // checksum mismatch
        ONION.replace("yd.onion", "yc.onion"), // wrong version
        ONION.replace("9030", "65536"),
        ONION.replace("9030", "+80"),
        ONION.replace("9030", "0"),
        B32.replace("a.b32", "b.b32"), // nonzero trailing bits
        format!("{B32}:9030"),
        format!("{}.b32.i2p", "a".repeat(52)),
    ] {
        assert_eq!(bad.parse::<PeerAddress>(), Err(InvalidPeerAddress), "{bad}");
    }
}

#[test]
fn invalid_addresses_fail_in_both_directions() {
    for address in [
        Ip(([1, 2, 3, 4], 0).into()),
        Ip("[::1]:0".parse().unwrap()),
        Ip("[::ffff:192.0.2.1]:9030".parse().unwrap()),
        TorV3([0; 32], 9030),
        TorV3([1; 32], 0),
        I2p([0; 32]),
        Reticulum([0; 16]),
    ] {
        assert_eq!(reply_with(vec![address]).encode(), Err(InvalidAddresses));
        let mut raw = vec![8, 1, REPLY, 0, 0, 0, 7, 1];
        address.write_to(&mut raw);
        assert_eq!(ExtensionMessage::decode(&raw), Err(InvalidAddresses));
    }
    for address in [I2p([1; 32]), Reticulum([1; 16])] {
        let mut raw = reply_with(vec![address]).encode().unwrap();
        *raw.last_mut().unwrap() = 1;
        assert_eq!(ExtensionMessage::decode(&raw), Err(InvalidAddresses));
    }
}

#[test]
fn address_replies_have_exact_counts_distinct_entries_and_bounded_lengths() {
    let full = reply_with((1..=32).map(|i| I2p([i; 32])).collect());
    let raw = full.encode().unwrap();
    assert_eq!(raw.len(), 1160);
    assert_eq!(ExtensionMessage::decode(&raw), Ok(full));
    for len in 0..raw.len() {
        assert!(ExtensionMessage::decode(&raw[..len]).is_err());
    }
    for (offset, value) in [
        (6, 0), // zero tag
        (7, 31),
        (7, 33),
        (7, 255),
        (8, 3),
        (8, 255),
        (8, IPV4), // unknown network or wrong width
        (9, 0),
        (9, 31),
        (9, 255),
    ] {
        let mut bad = raw.clone();
        bad[offset] = value;
        assert!(ExtensionMessage::decode(&bad).is_err());
    }
    let mut dup = raw;
    dup[10..42].fill(2);
    assert_eq!(ExtensionMessage::decode(&dup), Err(InvalidAddresses));
    assert_eq!(
        reply_with(vec![I2p([1; 32]); 2]).encode(),
        Err(InvalidAddresses)
    );
    assert_eq!(
        reply_with((1..=33).map(|i| I2p([i; 32])).collect()).encode(),
        Err(InvalidAddresses)
    );
    assert_eq!(GetAddrV2 { tag: 0 }.encode(), Err(InvalidTag));
    assert_eq!(
        ExtensionMessage::decode(&[8, 1, 0, 0, 0, 0, 0]),
        Err(InvalidTag)
    );
}
