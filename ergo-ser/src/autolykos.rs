use ergo_primitives::group_element::{read_group_element, GroupElement};
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use crate::error::WriteError;

/// Length in bytes of the Autolykos PoW nonce.
pub const NONCE_LENGTH: usize = 8;

/// Autolykos proof-of-work solution. V1 (header version 1) carries an
/// extra group element `w` and a length-prefixed `d` payload that v2
/// drops, so the wire formats are not interchangeable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutolykosSolution {
    /// Header v1 layout — Autolykos v1 with full `pk + w + nonce + d`.
    V1 {
        /// Miner's public key.
        pk: GroupElement,
        /// Auxiliary group element committed alongside `pk`.
        w: GroupElement,
        /// 8-byte mining nonce.
        nonce: [u8; NONCE_LENGTH],
        /// Length-prefixed `d` payload (variable size).
        d: Vec<u8>,
    },
    /// Header v2+ layout — Autolykos v2 with just `pk + nonce`.
    V2 {
        /// Miner's public key.
        pk: GroupElement,
        /// 8-byte mining nonce.
        nonce: [u8; NONCE_LENGTH],
    },
}

impl AutolykosSolution {
    /// Borrow the miner public key, regardless of solution version.
    pub fn pk(&self) -> &GroupElement {
        match self {
            Self::V1 { pk, .. } | Self::V2 { pk, .. } => pk,
        }
    }

    /// Borrow the 8-byte nonce, regardless of solution version.
    pub fn nonce(&self) -> &[u8; NONCE_LENGTH] {
        match self {
            Self::V1 { nonce, .. } | Self::V2 { nonce, .. } => nonce,
        }
    }
}

/// Canonical minimal unsigned big-endian form of an Autolykos v1 `d`
/// payload: every leading `0x00` byte stripped, so value 0 encodes as an
/// empty payload and no encoding carries a redundant leading zero.
///
/// Mirrors Scala `BigIntegers.asUnsignedByteArray` (`ErgoHeader.scala:67`),
/// which strips the sign byte Java's `BigInteger.toByteArray` prepends and
/// emits the minimal unsigned encoding. The reference re-encodes `d` from
/// its numeric value on every serialize, so a non-canonical input
/// canonicalizes on the wire instead of round-tripping byte-identically.
fn canonical_d(d: &[u8]) -> &[u8] {
    let start = d.iter().position(|&b| b != 0).unwrap_or(d.len());
    &d[start..]
}

/// Refuse a `d` payload whose unsigned value leaves the reference's
/// 256-bit signed range.
///
/// Scala parses `d` with `BigIntegers.fromUnsignedByteArray(...).toSignedBigIntValueExact`
/// (`ErgoHeader.scala:77`), which throws `ArithmeticException("BigInteger
/// out of 256 bit range")` unless `value.bitLength() <= 255`
/// (`Extensions.scala:199-207`) — i.e. `0 <= d <= 2^255 - 1`. Equivalently,
/// the minimal unsigned encoding is at most 32 bytes and, at exactly 32
/// bytes, has its top bit clear. `d = 2^255` (32 bytes `80 00..00`,
/// bitLength 256) and anything larger (e.g. `d = 2^256`, 33 bytes) are
/// rejected; `d = 2^255 - 1` (32 bytes `7F ff..ff`, bitLength 255) is the
/// exact accepted upper bound.
fn check_d_range(d: &[u8]) -> Result<(), ReadError> {
    let minimal = canonical_d(d);
    if minimal.len() > 32 || (minimal.len() == 32 && minimal[0] & 0x80 != 0) {
        return Err(ReadError::InvalidData(
            "Autolykos V1 d out of 256 bit range".into(),
        ));
    }
    Ok(())
}

/// Serialize an Autolykos solution. The variant tag is implicit — callers
/// that consume the bytes must already know whether the matching block
/// header is v1 (Autolykos v1) or v2+ (Autolykos v2).
pub fn write_solution(w: &mut VlqWriter, sol: &AutolykosSolution) -> Result<(), WriteError> {
    match sol {
        AutolykosSolution::V1 {
            pk,
            w: w_elem,
            nonce,
            d,
        } => {
            // Scala re-encodes `d` from its numeric value on every
            // serialize (`BigIntegers.asUnsignedByteArray`), emitting the
            // minimal unsigned big-endian bytes. Canonicalize here so a
            // header built with a non-canonical `d` (e.g. dLen=1 [0x00])
            // produces the same wire bytes as the reference instead of
            // round-tripping the caller's padding.
            let d = canonical_d(d);
            // Scala writes `d` length as a single unsigned byte
            // (`putUByte`); a longer payload would silently wrap on
            // `as u8` and produce wire bytes the read side rejects.
            // Surface the bound as WriteError so callers building a
            // header from caller-supplied data get a recoverable error.
            if d.len() > u8::MAX as usize {
                return Err(WriteError::InvalidData(format!(
                    "Autolykos V1 d payload too long for Scala wire format: {} bytes (max 255)",
                    d.len()
                )));
            }
            w.put_bytes(pk.as_bytes());
            w.put_bytes(w_elem.as_bytes());
            w.put_bytes(nonce);
            w.put_u8(d.len() as u8);
            w.put_bytes(d);
        }
        AutolykosSolution::V2 { pk, nonce } => {
            w.put_bytes(pk.as_bytes());
            w.put_bytes(nonce);
        }
    }
    Ok(())
}

/// Decode an Autolykos solution from `r`. `block_version == 1` selects
/// the v1 layout; any higher version selects the v2 layout.
pub fn read_solution(r: &mut VlqReader, block_version: u8) -> Result<AutolykosSolution, ReadError> {
    let pk = read_group_element(r)?;

    if block_version == 1 {
        let w = read_group_element(r)?;
        let nonce = r.get_array::<NONCE_LENGTH>()?;
        let d_len = r.get_u8()? as usize;
        let d = r.get_bytes(d_len)?.to_vec();
        // Scala parses `d` as an unsigned BigInteger and range-checks it
        // (`toSignedBigIntValueExact`, ErgoHeader.scala:77): a `d` whose
        // value needs more than 255 bits is an ArithmeticException and the
        // whole header is refused. Canonicalize to the minimal unsigned
        // form so the in-memory `d` matches what the reference holds after
        // parse (its numeric value, re-encoded minimally on serialize).
        check_d_range(&d)?;
        Ok(AutolykosSolution::V1 {
            pk,
            w,
            nonce,
            d: canonical_d(&d).to_vec(),
        })
    } else {
        let nonce = r.get_array::<NONCE_LENGTH>()?;
        Ok(AutolykosSolution::V2 { pk, nonce })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::group_element::canonical_encoding;

    // ----- round-trips -----

    #[test]
    fn solution_v2_roundtrips() {
        let sol = AutolykosSolution::V2 {
            pk: GroupElement::from_bytes([0x02; 33]),
            nonce: [0xAA; 8],
        };
        let mut w = VlqWriter::new();
        write_solution(&mut w, &sol).unwrap();
        let data = w.result();
        assert_eq!(data.len(), 33 + 8);
        let mut r = VlqReader::new(&data);
        let decoded = read_solution(&mut r, 2).unwrap();
        assert_eq!(decoded, sol);
    }

    #[test]
    fn solution_v1_roundtrips() {
        let sol = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0xBB; 8],
            d: vec![0x01, 0x02, 0x03],
        };
        let mut w = VlqWriter::new();
        write_solution(&mut w, &sol).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_solution(&mut r, 1).unwrap();
        assert_eq!(decoded, sol);
    }

    // ----- error paths -----

    #[test]
    fn solution_v1_d_above_255_returns_invalid_data() {
        // Scala caps the v1 `d` payload length at 255 (single
        // `putUByte`). The writer surfaces an over-cap payload as
        // `WriteError` so `write_header` (which calls `write_solution`)
        // can propagate the error rather than crash the process. The
        // payload must stay 256 bytes after canonicalization: leading
        // zero bytes are stripped before the length is written (a
        // 256-byte all-zero `d` is the value 0 and encodes as dLen=0).
        let sol = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0; 8],
            d: {
                let mut v = vec![0x01u8];
                v.extend(std::iter::repeat(0u8).take(255));
                v
            },
        };
        let mut w = VlqWriter::new();
        let err = write_solution(&mut w, &sol).unwrap_err();
        let WriteError::InvalidData(msg) = &err;
        assert!(msg.contains("256"), "msg should name length, got: {msg}");
        assert!(msg.contains("max 255"), "msg should name cap, got: {msg}");
    }

    // ----- d range and canonicalization (Scala ErgoHeader.scala:67,77) -----

    /// Build wire bytes for a v1 solution carrying the given raw `d`
    /// payload, then parse them back.
    fn v1_roundtrip_d(d: Vec<u8>) -> Result<AutolykosSolution, ReadError> {
        let sol = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0; 8],
            d,
        };
        let mut w = VlqWriter::new();
        write_solution(&mut w, &sol).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        read_solution(&mut r, 1)
    }

    /// `d = 2^255` (32 bytes `80 00..00`, unsigned bitLength 256) exceeds
    /// the reference's 256-bit signed range and is refused at parse, like
    /// Scala's `toSignedBigIntValueExact` ArithmeticException.
    #[test]
    fn solution_v1_d_2p255_refused() {
        let mut d = vec![0x80u8];
        d.extend(std::iter::repeat(0u8).take(31));
        let err = v1_roundtrip_d(d).unwrap_err();
        match &err {
            ReadError::InvalidData(msg) => {
                assert!(msg.contains("256 bit"), "msg should name the range, got: {msg}");
            }
            other => panic!("expected InvalidData, got {other:?}"),
        }
    }

    /// `d = 2^256` (33 bytes `01 00..00`, bitLength 257) is refused too —
    /// the payload is one byte longer than any in-range value needs.
    #[test]
    fn solution_v1_d_2p256_refused() {
        let mut d = vec![0x01u8];
        d.extend(std::iter::repeat(0u8).take(32));
        assert!(v1_roundtrip_d(d).is_err());
    }

    /// `d = 2^255 - 1` (32 bytes `7F ff..ff`, bitLength 255) is the exact
    /// accepted upper bound and round-trips byte-identically (already
    /// minimal).
    #[test]
    fn solution_v1_d_2p255_minus_1_accepted() {
        let mut d = vec![0x7Fu8];
        d.extend(std::iter::repeat(0xFFu8).take(31));
        let expected_d = d.clone();
        let decoded = v1_roundtrip_d(d).unwrap();
        match decoded {
            AutolykosSolution::V1 { d, .. } => assert_eq!(d, expected_d),
            AutolykosSolution::V2 { .. } => panic!("expected V1"),
        }
    }

    /// A non-canonical `d` encoding is accepted at parse and canonicalized:
    /// leading zero bytes are stripped, value 0 encodes as an empty
    /// payload (vector B: dLen=1 [0x00] in, dLen=0 out).
    #[test]
    fn solution_v1_d_noncanonical_input_canonicalized() {
        // dLen=1, [0x00] -> value 0 -> dLen=0.
        let decoded = v1_roundtrip_d(vec![0x00]).unwrap();
        match decoded {
            AutolykosSolution::V1 { d, .. } => assert_eq!(d, Vec::<u8>::new()),
            AutolykosSolution::V2 { .. } => panic!("expected V1"),
        }
        // [0x00, 0x01] -> value 1 -> [0x01].
        let decoded = v1_roundtrip_d(vec![0x00, 0x01]).unwrap();
        match decoded {
            AutolykosSolution::V1 { d, .. } => assert_eq!(d, vec![0x01]),
            AutolykosSolution::V2 { .. } => panic!("expected V1"),
        }
        // A 256-byte all-zero payload is the value 0: it must NOT hit the
        // writer's length cap (canonical form is empty) and must parse to
        // an empty `d`.
        let decoded = v1_roundtrip_d(vec![0u8; 256]).unwrap();
        match decoded {
            AutolykosSolution::V1 { d, .. } => assert_eq!(d, Vec::<u8>::new()),
            AutolykosSolution::V2 { .. } => panic!("expected V1"),
        }
    }

    /// The range check is parse-side only, exactly like Scala: the writer
    /// does not inspect `d`'s value, so an out-of-range `d` serializes
    /// (the reference's `asUnsignedByteArray` has no range check) and the
    /// refusal happens when the bytes are parsed back.
    #[test]
    fn solution_v1_out_of_range_d_serializes_but_refuses_on_read() {
        let mut d = vec![0x80u8];
        d.extend(std::iter::repeat(0u8).take(31));
        let sol = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0; 8],
            d: d.clone(),
        };
        let mut w = VlqWriter::new();
        write_solution(&mut w, &sol).unwrap();
        let data = w.result();
        // The wire bytes carry the full 32-byte payload ...
        assert!(data.ends_with(&d));
        // ... and parsing them back is what refuses.
        let mut r = VlqReader::new(&data);
        assert!(read_solution(&mut r, 1).is_err());
    }

    // ----- properties -----

    /// SEC1 lead byte `read_group_element` accepts: identity (0x00) or a
    /// compressed point (0x02/0x03) — byte-exact with Scala
    /// `GroupElementSerializer.parse`. Generators for point-valued fields
    /// must draw the lead from this set (the remaining 32 bytes stay
    /// arbitrary: the wire layer does not curve-check).
    fn sec1_point_bytes() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        use proptest::strategy::Strategy as _;
        (
            proptest::prelude::prop::sample::select(vec![0x00u8, 0x02, 0x03]),
            proptest::collection::vec(proptest::prelude::any::<u8>(), 32..=32),
        )
            .prop_map(|(lead, rest)| {
                let mut v = Vec::with_capacity(33);
                v.push(lead);
                v.extend(rest);
                v
            })
    }

    proptest::proptest! {
        /// Round-trip property for AutolykosSolution::V2: for any
        /// 33-byte pk bytes and 8-byte nonce, `read_solution ∘
        /// write_solution` is the identity. V2 is a fixed 41-byte
        /// layout (33 + 8) so the wire-form is deterministic and the
        /// property catches any drift in the field order or length.
        #[test]
        fn proptest_solution_v2_roundtrips(
            pk_bytes in sec1_point_bytes(),
            nonce_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 8..=8),
        ) {
            let pk_arr: [u8; 33] = pk_bytes.try_into().unwrap();
            let nonce_arr: [u8; 8] = nonce_bytes.try_into().unwrap();
            let sol = AutolykosSolution::V2 {
                pk: GroupElement::from_bytes(pk_arr),
                nonce: nonce_arr,
            };
            let mut w = VlqWriter::new();
            write_solution(&mut w, &sol).unwrap();
            let data = w.result();
            proptest::prop_assert_eq!(data.len(), 41);
            let mut r = VlqReader::new(&data);
            let decoded = read_solution(&mut r, 2).unwrap();
            // A `0x00`-lead point IS the identity and re-encodes as 33 zeroes
            // (Scala `GroupElementSerializer`), so the fixed point of the
            // round-trip is the canonical form, not the drawn bytes.
            let expected = AutolykosSolution::V2 {
                pk: GroupElement::from_bytes(canonical_encoding(pk_arr)),
                nonce: nonce_arr,
            };
            proptest::prop_assert_eq!(decoded, expected);
        }

        /// Round-trip property for AutolykosSolution::V1. V1's wire form
        /// is variable length (33 pk + 33 w + 8 nonce + 1 d_len + d_len
        /// bytes). `d` is drawn up to 33 bytes so both sides of the
        /// reference's range boundary appear: payloads whose minimal
        /// unsigned value fits 255 bits (`bitLength <= 255`, i.e. at most
        /// 32 bytes with the top bit clear at 32) must round-trip as their
        /// canonical minimal encoding, and payloads above it (`d = 2^255`
        /// at 32 bytes `80 00..00`, `d = 2^256` at 33 bytes) must be
        /// refused at parse. The 255-byte wire-length cap is exercised by
        /// `solution_v1_d_above_255_returns_invalid_data`.
        #[test]
        fn proptest_solution_v1_roundtrips_within_d_range(
            pk_bytes in sec1_point_bytes(),
            w_bytes in sec1_point_bytes(),
            nonce_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 8..=8),
            d in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..=33),
        ) {
            let pk_arr: [u8; 33] = pk_bytes.try_into().unwrap();
            let w_arr: [u8; 33] = w_bytes.try_into().unwrap();
            let nonce_arr: [u8; 8] = nonce_bytes.try_into().unwrap();
            let sol = AutolykosSolution::V1 {
                pk: GroupElement::from_bytes(pk_arr),
                w: GroupElement::from_bytes(w_arr),
                nonce: nonce_arr,
                d: d.clone(),
            };
            let mut writer = VlqWriter::new();
            write_solution(&mut writer, &sol).unwrap();
            let data = writer.result();
            let mut reader = VlqReader::new(&data);
            // Mirror the reference range rule on the canonical bytes:
            // unsigned bitLength <= 255 <=> minimal encoding <= 32 bytes
            // and, at 32 bytes, top bit clear.
            let minimal = canonical_d(&d);
            let in_range =
                minimal.len() <= 32 && !(minimal.len() == 32 && minimal[0] & 0x80 != 0);
            if in_range {
                let decoded = read_solution(&mut reader, 1).unwrap();
                let expected = AutolykosSolution::V1 {
                    pk: GroupElement::from_bytes(canonical_encoding(pk_arr)),
                    w: GroupElement::from_bytes(canonical_encoding(w_arr)),
                    nonce: nonce_arr,
                    d: minimal.to_vec(),
                };
                proptest::prop_assert_eq!(decoded, expected);
            } else {
                proptest::prop_assert!(read_solution(&mut reader, 1).is_err());
            }
        }
    }
}
