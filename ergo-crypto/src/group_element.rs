//! GroupElement (secp256k1 point) decompression and on-curve validation.
//!
//! Bridges the compressed SEC1 wire format (`[u8; 33]` — the source-of-truth
//! representation `ergo-compiler`'s typed AST stores for `GroupElement`
//! constants) to the decompressed affine `(x, y)` coordinate pair for the
//! ErgoScript typed-tree s-expression printer (`ergo-compiler/src/typed_print.rs`)
//! and the `String + GroupElement`/`ProveDlog` constant fold
//! (`ergo-compiler/src/typer/assign.rs::const_java_to_string`).
//!
//! # Padded vs. unpadded hex — TWO Scala surfaces, TWO formats
//!
//! [`decompress_to_affine_hex`] returns each coordinate as a FIXED-WIDTH,
//! zero-padded 64-char hex string (32 bytes, one `{:02x}` per byte) — this is
//! byte-level SEC1 fidelity, not a Scala rendering.
//!
//! Neither Scala surface that ultimately prints these coordinates uses that
//! padded form:
//! - The typed-tree printer's `Ecp @(x,y,1)` (`TyperOracle.scala` `renderField`,
//!   reached via `case p: Product` recursing into BouncyCastle's `ECPoint`,
//!   which falls to `case other => "@" + other.toString`) — `ECPoint.toString`
//!   composes `getRawXCoord`/`getRawYCoord`, each an `ECFieldElement` whose
//!   `.toString` is `toBigInteger().toString(16)` — **UNPADDED**.
//! - `CryptoFacade.showPoint` (`Platform.scala:81-85`,
//!   `p.value.getRawXCoord.toString.substring(0, 6)`) — same unpadded
//!   `BigInteger.toString(16)` source, truncated to 6 chars — used by the
//!   `String + GroupElement` fold.
//!
//! Both are oracle-pinned on a **leading-zero** y-coordinate (63 hex chars,
//! not 64) at `golden_seed.txt` §23(d)/(f) — the padding only diverges from
//! Java's unpadded form when a coordinate's top nibble is zero (~1/8 of
//! points), which no prior capture (generator, g3) happened to exercise.
//! Callers reproducing either Scala surface MUST run [`strip_leading_zero_hex`]
//! on this function's output first.
//!
//! [`decode_point`] is the one 33-byte decoder: the evaluator
//! (`ergo-sigma/src/evaluator/opcodes/sigma.rs::decode_group_element`), the
//! Schnorr and DH-tuple verifiers, the wallet prover and
//! [`decompress_to_affine_hex`] all call it, each with its own error type
//! (`EvalError` at eval time, `GroupElementError` at compile time).
//!
//! # Identity policy
//!
//! `ergo-sigma`'s eval-time `decode_group_element` treats `bytes[0] == 0x00`
//! as a shortcut for the group identity (`ProjectivePoint::IDENTITY`) — valid
//! at run time. This compile-time coordinate helper rejects identity because
//! it cannot return finite affine coordinates for infinity. A JVM environment
//! can contain infinity; rejecting such a lifted literal is therefore a known
//! unsupported compiler case, not proof that Scala cannot construct it.
//! Off-curve compressed points are rejected during reference decoding as well.
//! See the D-T5 ledger note in `ergo-compiler/src/lib.rs`.

use std::hash::{BuildHasher, RandomState};
use std::sync::{Mutex, MutexGuard, OnceLock};

use ergo_primitives::group_element::is_decodable_lead;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::{AffinePoint, ProjectivePoint, Sec1Point};

/// Decode a 33-byte group element encoding to a curve point, accepting
/// exactly what Scala's `GroupElementSerializer.parse` accepts.
///
/// - A `0x00` lead is the identity, whatever the other 32 bytes hold.
/// - A `0x02`/`0x03` lead is a compressed point; an x with no curve point
///   gives `None`.
/// - Any other lead gives `None`
///   ([`is_decodable_lead`]). `k256`'s SEC1 parser on its own also accepts
///   the `0x05` compact tag and reads `05‖x` as the even-y point, which Scala
///   refuses.
///
/// Every evaluator, verifier and prover decoder goes through here, so they
/// all apply the wire reader's lead rule.
///
/// Decompressing a point costs a square root in the field, and the same keys
/// are decoded again and again: once where a box naming a key is validated,
/// once more where it is spent, and for every other box of that address. The
/// points most recently decoded are kept by their encoding (`Decoded`).
pub fn decode_point(bytes: &[u8; 33]) -> Option<ProjectivePoint> {
    if !is_decodable_lead(bytes[0]) {
        return None;
    }
    if bytes[0] == 0x00 {
        return Some(ProjectivePoint::IDENTITY);
    }
    let decoded = Decoded::shared();
    if let Some(point) = decoded.get(bytes) {
        return Some(point.into());
    }
    let point = decompress(bytes)?;
    decoded.put(bytes, point);
    Some(point.into())
}

/// The point a `0x02`/`0x03` encoding names, if its x is on the curve.
fn decompress(bytes: &[u8; 33]) -> Option<AffinePoint> {
    let encoded = Sec1Point::from_bytes(bytes).ok()?;
    AffinePoint::from_sec1_point(&encoded).into()
}

/// Points [`decode_point`] decompressed, by their 33-byte encoding.
///
/// A fixed table with one slot per hash value: a point takes the slot its
/// encoding hashes to and replaces what was there, so the table never grows
/// and needs no bookkeeping. Only points on the curve are kept; an encoding
/// that names none is decompressed, and refused, every time.
struct Decoded {
    /// Keyed per process, so no peer can choose keys that share a slot.
    hasher: RandomState,
    slots: Box<[Mutex<Slot>]>,
}

/// An encoding and the point it names, or nothing yet.
type Slot = Option<([u8; 33], AffinePoint)>;

/// Slots in [`Decoded`]; about a megabyte.
const DECODED_POINTS: usize = 8192;

impl Decoded {
    fn new(slots: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            slots: (0..slots).map(|_| Mutex::new(None)).collect(),
        }
    }

    fn shared() -> &'static Self {
        static DECODED: OnceLock<Decoded> = OnceLock::new();
        DECODED.get_or_init(|| Self::new(DECODED_POINTS))
    }

    fn slot(&self, bytes: &[u8; 33]) -> MutexGuard<'_, Slot> {
        let at = self.hasher.hash_one(bytes) as usize % self.slots.len();
        // A slot holds a whole value or none, so one a panic left is usable.
        self.slots[at]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn get(&self, bytes: &[u8; 33]) -> Option<AffinePoint> {
        match &*self.slot(bytes) {
            Some((kept, point)) if kept == bytes => Some(*point),
            _ => None,
        }
    }

    fn put(&self, bytes: &[u8; 33], point: AffinePoint) {
        *self.slot(bytes) = Some((*bytes, point));
    }
}

/// Compile-time GroupElement literal validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupElementError {
    /// `bytes[0] == 0x00` — the group identity has no finite affine
    /// coordinates for this helper to return; see the module doc.
    #[error("GroupElement literal is the identity point (0x00 prefix)")]
    Identity,
    /// A lead byte other than `0x00`, `0x02` or `0x03`, which Scala's
    /// `GroupElementSerializer` cannot decode ([`is_decodable_lead`]).
    #[error("GroupElement literal has an invalid SEC1 prefix")]
    InvalidPrefix,
    /// A well-formed SEC1 prefix (`0x02`/`0x03`) whose x-coordinate has no
    /// valid y on the secp256k1 curve.
    #[error("GroupElement literal is not on the secp256k1 curve")]
    NotOnCurve,
}

/// Decompress a 33-byte SEC1-compressed secp256k1 point to its affine `(x, y)`
/// hex coordinates — lowercase, FIXED-WIDTH zero-padded 64 hex chars each (32
/// bytes). This is byte-level SEC1 fidelity, NOT the Scala `.toString`/`Ecp
/// @(x,y,1)` rendering — see the module doc's "Padded vs. unpadded hex"
/// section. Callers reproducing either Scala print surface must run
/// [`strip_leading_zero_hex`] on each coordinate first.
///
/// Errors on the identity sentinel (`bytes[0] == 0x00`), a lead byte Scala
/// cannot decode, or an off-curve point.
pub fn decompress_to_affine_hex(bytes: &[u8; 33]) -> Result<(String, String), GroupElementError> {
    if bytes[0] == 0x00 {
        return Err(GroupElementError::Identity);
    }
    if !is_decodable_lead(bytes[0]) {
        return Err(GroupElementError::InvalidPrefix);
    }
    let point = decode_point(bytes).ok_or(GroupElementError::NotOnCurve)?;
    let uncompressed = point.to_affine().to_sec1_point(false);
    let x = uncompressed
        .x()
        .expect("uncompressed encoding always carries x");
    let y = uncompressed
        .y()
        .expect("uncompressed encoding always carries y");
    Ok((to_hex(x), to_hex(y)))
}

/// `true` iff `bytes` decodes to a valid, non-identity secp256k1 point.
pub fn is_on_curve(bytes: &[u8; 33]) -> bool {
    decompress_to_affine_hex(bytes).is_ok()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Strip the leading `'0'` nibbles a [`decompress_to_affine_hex`] coordinate is
/// zero-padded with, reproducing Java's `BigInteger.toString(16)` — the source
/// of BOTH Scala coordinate-rendering surfaces (see the module doc). An
/// all-zero input (unreachable for a valid on-curve coordinate — the point at
/// infinity has no affine `(x,y)`) returns `"0"`, matching
/// `BigInteger.ZERO.toString(16)`.
pub fn strip_leading_zero_hex(padded: &str) -> &str {
    let trimmed = padded.trim_start_matches('0');
    if trimmed.is_empty() {
        "0"
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- helpers -----

    /// secp256k1 generator G, SEC1-compressed (parity 0x02, even y).
    fn generator_bytes() -> [u8; 33] {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        let x = hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .expect("valid hex");
        bytes[1..].copy_from_slice(&x);
        bytes
    }

    /// `g3 = 7*G`, a fixed non-generator point (`env.rs`/
    /// `typer_oracle_parity.rs` `non_generator_ge`; oracle-captured
    /// golden_seed.txt §23(c)).
    fn g3_bytes() -> [u8; 33] {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        let x = hex::decode("5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc")
            .expect("valid hex");
        bytes[1..].copy_from_slice(&x);
        bytes
    }

    /// A well-formed SEC1 prefix (`0x02`) whose x-coordinate (`5`) has no
    /// valid y on secp256k1 — `x^3 + 7 mod p` is not a quadratic residue
    /// (independently verified: `pow(5**3 + 7, (p-1)//2, p) == p-1`, i.e. a
    /// quadratic non-residue, for secp256k1's field prime
    /// `p = 2**256 - 2**32 - 977`).
    fn off_curve_bytes() -> [u8; 33] {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        bytes[32] = 0x05;
        bytes
    }

    /// The pubkey behind `PK("3WzPmMVoyrrj1m9NkmpWchWoiZy1wN3wYsmn8gE1cZXcdwck7LBg")`
    /// (testnet) — chosen because its y-coordinate has a leading zero nibble
    /// (`0ab0902e...`), the case golden_seed.txt §23(d)/(f) live-captures.
    /// Sign byte `0x03` (odd y) independently confirmed against the oracle.
    fn leading_zero_y_bytes() -> [u8; 33] {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x03;
        let x = hex::decode("f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8")
            .expect("valid hex");
        bytes[1..].copy_from_slice(&x);
        bytes
    }

    // ----- happy path -----

    #[test]
    fn decompress_generator_matches_golden_seed_l52_l124() {
        // Oracle: test-vectors/ergoscript/typer/golden_seed.txt L54 (g1.negate)
        // and L126 (PK(...) — same generator key), both embedding
        // `(79be667e...f81798,483ada77...0d4b8,1)`.
        let (x, y) = decompress_to_affine_hex(&generator_bytes()).expect("on-curve");
        assert_eq!(
            x,
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(
            y,
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        );
    }

    #[test]
    fn decompress_g3_matches_golden_seed_23c() {
        // Oracle: golden_seed.txt §23(c) L493-494 — `tce g3` /
        // `tce proveDlog(g3)`, both `(5cbdf064...c4f9bc,6aebca40...87264da,1)`.
        let (x, y) = decompress_to_affine_hex(&g3_bytes()).expect("on-curve");
        assert_eq!(
            x,
            "5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"
        );
        assert_eq!(
            y,
            "6aebca40ba255960a3178d6d861a54dba813d0b813fde7b5a5082628087264da"
        );
    }

    #[test]
    fn is_on_curve_true_for_generator_and_g3() {
        assert!(is_on_curve(&generator_bytes()));
        assert!(is_on_curve(&g3_bytes()));
    }

    #[test]
    fn decompress_leading_zero_y_matches_golden_seed_23d_23f() {
        // Oracle: golden_seed.txt §23(d)/(f) — the PK(...) fold and plain Ecp
        // render both embed this x/y pair. Our fixed-width decompress pads y
        // to 64 chars (leading zero present); the two Scala print surfaces
        // DON'T pad —
        // that's exactly what `strip_leading_zero_hex` corrects for.
        let (x, y) = decompress_to_affine_hex(&leading_zero_y_bytes()).expect("on-curve");
        assert_eq!(
            x,
            "f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8"
        );
        assert_eq!(
            y,
            "0ab0902e8d880a89758212eb65cdaf473a1a06da521fa91f29b5cb52db03ed81"
        );
    }

    #[test]
    fn strip_leading_zero_hex_drops_leading_zeros() {
        assert_eq!(
            strip_leading_zero_hex(
                "0ab0902e8d880a89758212eb65cdaf473a1a06da521fa91f29b5cb52db03ed81"
            ),
            "ab0902e8d880a89758212eb65cdaf473a1a06da521fa91f29b5cb52db03ed81"
        );
    }

    #[test]
    fn strip_leading_zero_hex_no_leading_zero_is_unchanged() {
        assert_eq!(
            strip_leading_zero_hex(
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            ),
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }

    #[test]
    fn strip_leading_zero_hex_all_zero_returns_zero() {
        assert_eq!(strip_leading_zero_hex(&"0".repeat(64)), "0");
    }

    // ----- error paths -----

    #[test]
    fn decompress_off_curve_point_errors() {
        let err = decompress_to_affine_hex(&off_curve_bytes()).unwrap_err();
        assert_eq!(err, GroupElementError::NotOnCurve);
        assert!(!is_on_curve(&off_curve_bytes()));
    }

    /// `05‖x` with `x` on the curve: `k256` alone reads it as the even-y
    /// point, Scala's `GroupElementSerializer` refuses the lead (#683).
    #[test]
    fn decode_point_refuses_lead_0x05_for_on_curve_x() {
        for valid in [generator_bytes(), leading_zero_y_bytes()] {
            assert!(decode_point(&valid).is_some());
            let mut compact = valid;
            compact[0] = 0x05;
            assert!(decode_point(&compact).is_none());
            assert_eq!(
                decompress_to_affine_hex(&compact).unwrap_err(),
                GroupElementError::InvalidPrefix
            );
        }
    }

    #[test]
    fn decode_point_accepts_only_identity_and_compressed_leads() {
        let x = &generator_bytes()[1..];
        for lead in 0u8..=0xff {
            let mut bytes = [0u8; 33];
            bytes[0] = lead;
            bytes[1..].copy_from_slice(x);
            let decoded = decode_point(&bytes);
            match lead {
                0x00 => assert_eq!(decoded, Some(ProjectivePoint::IDENTITY)),
                0x02 | 0x03 => assert!(decoded.is_some(), "lead {lead:#04x}"),
                _ => assert!(decoded.is_none(), "lead {lead:#04x}"),
            }
        }
        assert!(decode_point(&off_curve_bytes()).is_none());
    }

    #[test]
    fn decompress_identity_prefix_errors() {
        // bytes[0] == 0x00 — the group-identity sentinel (see module doc's
        // identity policy: never JVM-constructible, so this is a reject not
        // an accept-as-identity like the eval-time `decode_group_element`).
        let bytes = [0u8; 33];
        let err = decompress_to_affine_hex(&bytes).unwrap_err();
        assert_eq!(err, GroupElementError::Identity);
        assert!(!is_on_curve(&bytes));
    }

    // ----- kept points -----

    #[test]
    fn a_kept_point_is_the_point_its_encoding_decompresses_to() {
        for bytes in [generator_bytes(), g3_bytes(), leading_zero_y_bytes()] {
            let expected = ProjectivePoint::from(decompress(&bytes).unwrap());
            assert_eq!(decode_point(&bytes), Some(expected));
            // Now from the table.
            assert_eq!(decode_point(&bytes), Some(expected));
        }
    }

    #[test]
    fn the_two_points_of_one_x_are_kept_apart() {
        let even = generator_bytes();
        let mut odd = even;
        odd[0] = 0x03;
        for _ in 0..2 {
            let (even, odd) = (decode_point(&even).unwrap(), decode_point(&odd).unwrap());
            assert_eq!(even, -odd);
            assert_ne!(even, odd);
        }
    }

    #[test]
    fn a_point_decodes_after_another_took_its_slot() {
        let decoded = Decoded::new(1);
        let (first, second) = (generator_bytes(), g3_bytes());
        decoded.put(&first, decompress(&first).unwrap());
        assert_eq!(decoded.get(&first), decompress(&first));
        decoded.put(&second, decompress(&second).unwrap());
        assert_eq!(decoded.get(&first), None);
        assert_eq!(decoded.get(&second), decompress(&second));
    }

    #[test]
    fn an_encoding_off_the_curve_is_refused_each_time_and_not_kept() {
        let bytes = off_curve_bytes();
        assert!(decode_point(&bytes).is_none());
        assert!(decode_point(&bytes).is_none());
        assert_eq!(Decoded::shared().get(&bytes), None);
    }
}
