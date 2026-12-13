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
        /// The PoW distance `d`: an unsigned big-endian magnitude, kept as
        /// received (it may be empty or carry leading zero bytes). Read it
        /// as a number, never as signed bytes. Writers emit the value in
        /// the canonical form of their reference serializer, which can
        /// differ from these bytes: see [`node_pow_distance_bytes`] and
        /// [`sigma_pow_distance_bytes`].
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

/// `d` without its leading zero bytes: the minimal big-endian magnitude,
/// empty for zero.
fn pow_distance_magnitude(d: &[u8]) -> &[u8] {
    let start = d.iter().position(|&b| b != 0).unwrap_or(d.len());
    &d[start..]
}

/// The bytes the node codec writes for `d`: BouncyCastle
/// `BigIntegers.asUnsignedByteArray`, as ergo-core's
/// `AutolykosV1SolutionSerializer` calls it. That is the minimal
/// big-endian magnitude, with zero written as one `0x00` byte: the
/// BouncyCastle release the 6.0.x node bundles (1.85.1) keeps the single
/// byte of zero's `toByteArray`, as 1.70 does. BouncyCastle 1.66 writes zero
/// as an empty array; the 6.0.x jars are the reference here.
///
/// ergo-core hashes these re-serialized bytes for the header id, so P2P
/// header ids, stored header bytes and NiPoPoW proofs all use this form.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/mining/AutolykosSolution.scala#L68-L85>
pub fn node_pow_distance_bytes(d: &[u8]) -> &[u8] {
    match pow_distance_magnitude(d) {
        [] => &[0],
        magnitude => magnitude,
    }
}

/// The bytes the script codec writes for `d`: sigma-state's own
/// `sigma.crypto.BigIntegers.asUnsignedByteArray`, as
/// `AutolykosSolution.sigmaSerializerV1` calls it. That is the minimal
/// big-endian magnitude, with zero written as NO bytes (`dLen = 0`): the
/// helper drops the leading `0x00` of `toByteArray` even when it is the
/// only byte.
///
/// `SHeader` data values (constants, registers, `Global.serialize`,
/// `Global.deserializeTo`) use this form.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/ErgoHeader.scala#L61-L80>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/crypto/BigIntegers.scala#L104-L118>
pub fn sigma_pow_distance_bytes(d: &[u8]) -> &[u8] {
    pow_distance_magnitude(d)
}

/// Whether `d` fits sigma-state's 256-bit signed range (`d < 2^255`).
/// `sigmaSerializerV1.parse` reads `d` unsigned and then calls
/// `toSignedBigIntValueExact`, which throws an `ArithmeticException` for a
/// larger value. The node codec has no such bound.
pub fn pow_distance_fits_sigma(d: &[u8]) -> bool {
    let magnitude = pow_distance_magnitude(d);
    magnitude.len() < 32 || (magnitude.len() == 32 && magnitude[0] < 0x80)
}

/// Serialize an Autolykos solution with the node codec (ergo-core). The
/// variant tag is implicit — callers that consume the bytes must already
/// know whether the matching block header is v1 (Autolykos v1) or v2+
/// (Autolykos v2). A v1 `d` is written in the form
/// [`node_pow_distance_bytes`] gives.
pub fn write_solution(w: &mut VlqWriter, sol: &AutolykosSolution) -> Result<(), WriteError> {
    write_solution_with(w, sol, node_pow_distance_bytes)
}

/// Serialize an Autolykos solution with the script codec (sigma-state
/// `ErgoHeader.sigmaSerializer`), used for `SHeader` data values. Only a
/// v1 `d` differs from [`write_solution`]: it is written in the form
/// [`sigma_pow_distance_bytes`] gives.
pub fn write_sigma_solution(w: &mut VlqWriter, sol: &AutolykosSolution) -> Result<(), WriteError> {
    write_solution_with(w, sol, sigma_pow_distance_bytes)
}

fn write_solution_with(
    w: &mut VlqWriter,
    sol: &AutolykosSolution,
    d_form: fn(&[u8]) -> &[u8],
) -> Result<(), WriteError> {
    match sol {
        AutolykosSolution::V1 {
            pk,
            w: w_elem,
            nonce,
            d,
        } => {
            let d = d_form(d);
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

/// Decode an Autolykos solution from `r` with the node codec (ergo-core).
/// `block_version == 1` selects the v1 layout; any higher version selects
/// the v2 layout. A v1 `d` of any length (0..=255 bytes) and any value is
/// accepted, as ergo-core reads it with no range check, and kept as
/// received.
pub fn read_solution(r: &mut VlqReader, block_version: u8) -> Result<AutolykosSolution, ReadError> {
    let pk = read_group_element(r)?;

    if block_version == 1 {
        let w = read_group_element(r)?;
        let nonce = r.get_array::<NONCE_LENGTH>()?;
        let d_len = r.get_u8()? as usize;
        let d = r.get_bytes(d_len)?.to_vec();
        Ok(AutolykosSolution::V1 { pk, w, nonce, d })
    } else {
        let nonce = r.get_array::<NONCE_LENGTH>()?;
        Ok(AutolykosSolution::V2 { pk, nonce })
    }
}

/// Decode an Autolykos solution from `r` with the script codec
/// (sigma-state `ErgoHeader.sigmaSerializer`), used for `SHeader` data
/// values. Same layout as [`read_solution`], but a v1 `d` at or above
/// `2^255` is refused, as [`pow_distance_fits_sigma`] describes.
pub fn read_sigma_solution(
    r: &mut VlqReader,
    block_version: u8,
) -> Result<AutolykosSolution, ReadError> {
    let solution = read_solution(r, block_version)?;
    if let AutolykosSolution::V1 { d, .. } = &solution {
        if !pow_distance_fits_sigma(d) {
            return Err(ReadError::InvalidData(
                "Autolykos V1 d out of 256 bit range (sigma-state ArithmeticException)".into(),
            ));
        }
    }
    Ok(solution)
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
        // `putUByte`). The writer surfaces a 256-byte payload as
        // `WriteError` so `write_header` (which calls `write_solution`)
        // can propagate the error rather than crash the process. The cap
        // applies to the canonical bytes, so the value needs 256
        // significant bytes.
        let sol = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0; 8],
            d: vec![0x01u8; 256],
        };
        for write in [write_solution, write_sigma_solution] {
            let mut w = VlqWriter::new();
            let err = write(&mut w, &sol).unwrap_err();
            let WriteError::InvalidData(msg) = &err;
            assert!(msg.contains("256"), "msg should name length, got: {msg}");
            assert!(msg.contains("max 255"), "msg should name cap, got: {msg}");
        }
        // 256 bytes whose value fits one byte are written as that byte.
        let mut d = vec![0u8; 256];
        d[255] = 7;
        let sol = AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0; 8],
            d,
        };
        let mut w = VlqWriter::new();
        write_solution(&mut w, &sol).unwrap();
        assert_eq!(&w.result()[33 + 33 + 8..], &[1, 7]);
    }

    // ----- PoW distance forms -----

    fn v1_with_d(d: Vec<u8>) -> AutolykosSolution {
        AutolykosSolution::V1 {
            pk: GroupElement::from_bytes([0x02; 33]),
            w: GroupElement::from_bytes([0x03; 33]),
            nonce: [0xBB; 8],
            d,
        }
    }

    /// The `dLen || d` tail each writer emits for a v1 solution with `d`.
    fn written_d(
        write: fn(&mut VlqWriter, &AutolykosSolution) -> Result<(), WriteError>,
        d: &[u8],
    ) -> Vec<u8> {
        let mut w = VlqWriter::new();
        write(&mut w, &v1_with_d(d.to_vec())).unwrap();
        w.result()[33 + 33 + 8..].to_vec()
    }

    /// 2^255 - 1, the largest `d` sigma-state reads.
    fn max_sigma_d() -> Vec<u8> {
        let mut d = vec![0xFF; 32];
        d[0] = 0x7F;
        d
    }

    /// `d` = 2^255: 0x80 followed by 31 zero bytes.
    fn two_pow_255() -> Vec<u8> {
        let mut d = vec![0u8; 32];
        d[0] = 0x80;
        d
    }

    /// `d` = 2^256: 0x01 followed by 32 zero bytes.
    fn two_pow_256() -> Vec<u8> {
        let mut d = vec![0u8; 33];
        d[0] = 0x01;
        d
    }

    /// ergo-core writes `d` with BouncyCastle `asUnsignedByteArray`: the
    /// minimal magnitude, and a single `0x00` for zero. Checked against
    /// bcprov 1.85.1 and the released node jar (ergo-6.0.8.jar).
    #[test]
    fn node_writer_emits_bouncycastle_form() {
        let cases: [(&[u8], &[u8]); 7] = [
            (&[], &[1, 0x00]),
            (&[0x00], &[1, 0x00]),
            (&[0x00, 0x00, 0x00], &[1, 0x00]),
            (&[0x01], &[1, 0x01]),
            (&[0x00, 0x05], &[1, 0x05]),
            (&[0x00, 0x80], &[1, 0x80]),
            (&[0xFF, 0x00], &[2, 0xFF, 0x00]),
        ];
        for (d, expected) in cases {
            assert_eq!(written_d(write_solution, d), expected, "d = {d:02x?}");
        }
        let mut padded = vec![0x00];
        padded.extend(max_sigma_d());
        let mut expected = vec![32];
        expected.extend(max_sigma_d());
        assert_eq!(written_d(write_solution, &padded), expected);
    }

    /// sigma-state writes `d` with its own `asUnsignedByteArray`, which also
    /// drops the single `0x00` of zero: zero is an empty field (`dLen = 0`).
    #[test]
    fn sigma_writer_emits_sigma_state_form() {
        let cases: [(&[u8], &[u8]); 6] = [
            (&[], &[0]),
            (&[0x00], &[0]),
            (&[0x00, 0x00], &[0]),
            (&[0x01], &[1, 0x01]),
            (&[0x00, 0x05], &[1, 0x05]),
            (&[0x00, 0x80], &[1, 0x80]),
        ];
        for (d, expected) in cases {
            assert_eq!(written_d(write_sigma_solution, d), expected, "d = {d:02x?}");
        }
    }

    /// The node codec reads any `d` (no range check), keeps it as received,
    /// and the two codecs agree on every `d` except zero.
    #[test]
    fn node_reader_accepts_every_d_and_keeps_it() {
        for d in [
            vec![],
            vec![0x00],
            max_sigma_d(),
            two_pow_255(),
            two_pow_256(),
            vec![0xFF; 255],
        ] {
            let mut w = VlqWriter::new();
            w.put_bytes(&[0x02; 33]);
            w.put_bytes(&[0x03; 33]);
            w.put_bytes(&[0xBB; 8]);
            w.put_u8(d.len() as u8);
            w.put_bytes(&d);
            let bytes = w.result();
            let decoded = read_solution(&mut VlqReader::new(&bytes), 1).unwrap();
            assert_eq!(decoded, v1_with_d(d.clone()));
            let magnitude = pow_distance_magnitude(&d);
            if !magnitude.is_empty() {
                assert_eq!(node_pow_distance_bytes(&d), sigma_pow_distance_bytes(&d));
            }
        }
    }

    /// sigma-state reads `d` unsigned and requires it to fit a signed 256-bit
    /// value (`toSignedBigIntValueExact`): 2^255 - 1 is the largest accepted
    /// value, with or without leading zero bytes.
    #[test]
    fn sigma_reader_bounds_d_below_2_pow_255() {
        let mut padded_max = vec![0x00];
        padded_max.extend(max_sigma_d());
        let mut padded_small = vec![0x00; 254];
        padded_small.push(0x09);
        for (d, accepted) in [
            (vec![], true),
            (vec![0x00], true),
            (vec![0x80], true),
            (max_sigma_d(), true),
            (padded_max, true),
            (padded_small, true),
            (two_pow_255(), false),
            (two_pow_256(), false),
            (vec![0xFF; 32], false),
            (vec![0xFF; 255], false),
        ] {
            assert_eq!(pow_distance_fits_sigma(&d), accepted, "d = {d:02x?}");
            let mut w = VlqWriter::new();
            w.put_bytes(&[0x02; 33]);
            w.put_bytes(&[0x03; 33]);
            w.put_bytes(&[0xBB; 8]);
            w.put_u8(d.len() as u8);
            w.put_bytes(&d);
            let bytes = w.result();
            let read = read_sigma_solution(&mut VlqReader::new(&bytes), 1);
            assert_eq!(read.is_ok(), accepted, "d = {d:02x?}: {read:?}");
            if accepted {
                assert_eq!(read.unwrap(), v1_with_d(d));
            }
        }
        // V2 solutions carry no `d`.
        let mut w = VlqWriter::new();
        w.put_bytes(&[0x02; 33]);
        w.put_bytes(&[0xBB; 8]);
        assert!(read_sigma_solution(&mut VlqReader::new(&w.result()), 2).is_ok());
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

        /// Round-trip property for AutolykosSolution::V1 with valid
        /// d-payload length (≤ 255 bytes). V1's wire form is variable
        /// length (33 pk + 33 w + 8 nonce + 1 d_len + d_len bytes).
        /// The 255-cap is exercised by the existing
        /// `solution_v1_d_above_255_returns_invalid_data` regression
        /// test; this property covers everything below the cap.
        #[test]
        fn proptest_solution_v1_roundtrips_within_d_cap(
            pk_bytes in sec1_point_bytes(),
            w_bytes in sec1_point_bytes(),
            nonce_bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 8..=8),
            d in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..=255),
        ) {
            let pk_arr: [u8; 33] = pk_bytes.try_into().unwrap();
            let w_arr: [u8; 33] = w_bytes.try_into().unwrap();
            let nonce_arr: [u8; 8] = nonce_bytes.try_into().unwrap();
            let sol = AutolykosSolution::V1 {
                pk: GroupElement::from_bytes(pk_arr),
                w: GroupElement::from_bytes(w_arr),
                nonce: nonce_arr,
                d,
            };
            let mut writer = VlqWriter::new();
            write_solution(&mut writer, &sol).unwrap();
            let data = writer.result();
            let mut reader = VlqReader::new(&data);
            let decoded = read_solution(&mut reader, 1).unwrap();
            // The writer emits `d` in its canonical node form, so that is
            // the round-trip's fixed point, not the drawn bytes.
            let expected = AutolykosSolution::V1 {
                pk: GroupElement::from_bytes(canonical_encoding(pk_arr)),
                w: GroupElement::from_bytes(canonical_encoding(w_arr)),
                nonce: nonce_arr,
                d: match &sol {
                    AutolykosSolution::V1 { d, .. } => node_pow_distance_bytes(d).to_vec(),
                    AutolykosSolution::V2 { .. } => unreachable!(),
                },
            };
            proptest::prop_assert_eq!(decoded, expected);
        }
    }
}
