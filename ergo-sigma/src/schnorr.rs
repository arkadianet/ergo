// A 0x00 lead is the identity, 0x02/0x03 a compressed point; any other lead,
// 0x05 included, is refused as by Scala's `GroupElementSerializer` (#683).
use ergo_crypto::group_element::decode_point;
use k256::elliptic_curve::ops::MulByGeneratorVartime;
use k256::{ProjectivePoint, Scalar};
use thiserror::Error;

use super::{GROUP_SIZE, SOUNDNESS_BYTES};
use crate::leaf::{
    bytes_to_scalar, challenge_matches, challenge_to_scalar, hash_leaf, point_to_bytes, Challenge,
};
use ergo_primitives::digest::Blake2b256;

/// Failure modes for [`verify_schnorr`] / `compute_dlog_commitment`.
#[derive(Debug, Error)]
pub enum SchnorrError {
    /// Proof bytes are shorter than `SOUNDNESS_BYTES + GROUP_SIZE`.
    #[error("proof too short: expected {expected} bytes, got {actual}")]
    ProofTooShort {
        /// Required length in bytes.
        expected: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// Public key bytes are not a valid SEC1-compressed secp256k1 point.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Response scalar `z` could not be decoded as a valid `Scalar`
    /// modulo the group order.
    #[error("invalid response scalar")]
    InvalidResponse,
    /// Recomputed Fiat-Shamir challenge does not match the proof's.
    #[error("challenge mismatch")]
    ChallengeMismatch,
}

/// Verify a standalone proveDlog (Schnorr) proof.
///
/// Algorithm (from Scala Interpreter.verifySignature / DLogProtocol):
/// 1. Parse proof: e (24 bytes) || z (32 bytes)
/// 2. Compute commitment: a = g^z * h^(-e) where h = public key
/// 3. Serialize Fiat-Shamir tree bytes for the leaf
/// 4. expected_e = Blake2b256(fiat_shamir_bytes || message)[0..24]
/// 5. Verify expected_e == e
pub fn verify_schnorr(
    pk_bytes: &[u8; 33],
    proof_bytes: &[u8],
    message: &[u8],
) -> Result<(), SchnorrError> {
    if proof_bytes.len() < SOUNDNESS_BYTES + GROUP_SIZE {
        return Err(SchnorrError::ProofTooShort {
            expected: SOUNDNESS_BYTES + GROUP_SIZE,
            actual: proof_bytes.len(),
        });
    }

    let (challenge, rest) = proof_bytes.split_first_chunk::<SOUNDNESS_BYTES>().unwrap();
    let commitment = compute_dlog_commitment(pk_bytes, challenge, &rest[..GROUP_SIZE])?;
    let mut hash = Blake2b256::default();
    hash_leaf(&mut hash, &dlog_tree_bytes(pk_bytes), &commitment);
    if challenge_matches(hash, message, challenge) {
        Ok(())
    } else {
        Err(SchnorrError::ChallengeMismatch)
    }
}

/// Compute the DLog commitment point from challenge and response.
/// Returns the compressed point bytes (33 bytes).
/// a = g^z * h^(-e) where h = public key
pub(crate) fn compute_dlog_commitment(
    pk_bytes: &[u8; 33],
    challenge: &Challenge,
    z_bytes: &[u8],
) -> Result<[u8; 33], SchnorrError> {
    let pk = decode_point(pk_bytes).ok_or(SchnorrError::InvalidPublicKey)?;
    let z_scalar = bytes_to_scalar(z_bytes).ok_or(SchnorrError::InvalidResponse)?;
    let e_scalar = challenge_to_scalar(challenge);
    Ok(point_to_bytes(&dlog_commitment(&pk, &e_scalar, &z_scalar)))
}

/// `g^z * h^(-e)`: the commitment a verifier recomputes from the public key
/// `h`, the challenge `e` and the response `z` of a proof.
///
/// All three are public, so this uses the curve's variable-time
/// multiplication, which takes about a quarter less time than the
/// constant-time one and gives the same point. A prover's secrets never
/// come through here.
pub(crate) fn dlog_commitment(h: &ProjectivePoint, e: &Scalar, z: &Scalar) -> ProjectivePoint {
    ProjectivePoint::mul_by_generator_and_mul_add_vartime(z, &-*e, h)
}

/// Build ErgoTree bytes for ProveDlog(pk) with constant segregation.
/// Matches: ErgoTree.withSegregation(ZeroHeader, SigmaPropConstant(ProveDlog(pk)))
pub fn build_prove_dlog_ergo_tree(pk_bytes: &[u8; 33]) -> Vec<u8> {
    dlog_tree_bytes(pk_bytes).to_vec()
}

pub(crate) fn dlog_tree_bytes(pk: &[u8; 33]) -> [u8; 39] {
    let mut tree = [0; 39];
    // v0 with segregation, one SSigmaProp constant, ProveDlog.
    tree[..4].copy_from_slice(&[0x10, 1, 0x08, 0xcd]);
    tree[4..37].copy_from_slice(pk);
    tree[37..].copy_from_slice(&[0x73, 0]); // ConstantPlaceholder(0)
    tree
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake2b256;

    /// The variable-time commitment is the point the constant-time
    /// arithmetic gives, including where a term or the sum is the identity.
    #[test]
    fn the_variable_time_commitment_is_the_constant_time_point() {
        let g = ProjectivePoint::GENERATOR;
        let mut cases = vec![
            (g, Scalar::ZERO, Scalar::ZERO),
            (g, Scalar::ZERO, Scalar::from(7u64)),
            (g, Scalar::from(7u64), Scalar::ZERO),
            // z*G - e*G is the identity.
            (g, Scalar::from(7u64), Scalar::from(7u64)),
            (
                ProjectivePoint::IDENTITY,
                Scalar::from(5u64),
                Scalar::from(9u64),
            ),
            (ProjectivePoint::IDENTITY, Scalar::ZERO, Scalar::ZERO),
            (-g, -Scalar::ONE, -Scalar::ONE),
            (g * Scalar::from(3u64), -Scalar::ONE, Scalar::ONE),
        ];
        for i in 1..=200u64 {
            let seed = blake2b256(&i.to_be_bytes());
            let h = ProjectivePoint::mul_by_generator(&bytes_to_scalar(&seed[..]).unwrap());
            let z = bytes_to_scalar(&blake2b256(&seed[..])[..]).unwrap();
            cases.push((h, challenge_to_scalar(seed.first_chunk().unwrap()), z));
        }
        for (h, e, z) in cases {
            let expected = ProjectivePoint::mul_by_generator(&z) - h * e;
            assert_eq!(
                point_to_bytes(&dlog_commitment(&h, &e, &z)),
                point_to_bytes(&expected)
            );
        }
    }

    /// Byte-shape pin for the `SigmaPropConstant(ProveDlog(pk))`
    /// ErgoTree encoding. Uses a dummy `[0x02; 33]` point — this is
    /// NOT a proof-verification oracle, only an encoding-layout
    /// guard. Drift in the surrounding bytes would silently change
    /// the Fiat-Shamir leaf bytes that `verify_sigma_proof` hashes,
    /// so the layout must stay byte-stable.
    #[test]
    fn build_prove_dlog_ergo_tree_emits_known_layout() {
        let pk = [0x02u8; 33]; // dummy compressed point
        let tree = build_prove_dlog_ergo_tree(&pk);
        // header(1) + count(1) + type(1) + tag(1) + pk(33) + opcode(1) + index(1) = 39
        assert_eq!(tree.len(), 39);
        assert_eq!(tree[0], 0x10); // header
        assert_eq!(tree[1], 1); // 1 constant
        assert_eq!(tree[2], 0x08); // SSigmaProp
        assert_eq!(tree[3], 0xCD); // ProveDlog tag
        assert_eq!(&tree[4..37], &pk);
        assert_eq!(tree[37], 0x73); // ConstantPlaceholder opcode
        assert_eq!(tree[38], 0x00); // index 0
    }

    /// A proof for secret 1 whose Fiat-Shamir leaf hashes `pk_bytes` as given.
    fn prove_with_secret_one(pk_bytes: &[u8; 33], message: &[u8]) -> Vec<u8> {
        let r = Scalar::from(7u64);
        let commitment = point_to_bytes(&ProjectivePoint::mul_by_generator(&r));
        let mut hash_input = vec![1, 0, 39];
        hash_input.extend_from_slice(&build_prove_dlog_ergo_tree(pk_bytes));
        hash_input.extend_from_slice(&[0, 33]);
        hash_input.extend_from_slice(&commitment);
        hash_input.extend_from_slice(message);
        let challenge = blake2b256(&hash_input)[..SOUNDNESS_BYTES].to_vec();
        let z = r + challenge_to_scalar(challenge.first_chunk().unwrap());
        let mut proof = challenge;
        proof.extend_from_slice(&z.to_bytes());
        proof
    }

    /// #683: `05‖G.x` is not a public key. Before the fix it decoded as `G`
    /// and this proof (secret 1, leaf hashing the `05…` bytes) verified;
    /// Scala cannot build the key at all.
    #[test]
    fn lead_0x05_public_key_is_refused() {
        let mut generator = [0u8; 33];
        generator[0] = 0x02;
        generator[1..].copy_from_slice(
            &hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        );
        let message = b"683";
        let proof = prove_with_secret_one(&generator, message);
        verify_schnorr(&generator, &proof, message).expect("control: canonical key verifies");

        let mut compact = generator;
        compact[0] = 0x05;
        let proof = prove_with_secret_one(&compact, message);
        assert!(matches!(
            verify_schnorr(&compact, &proof, message),
            Err(SchnorrError::InvalidPublicKey)
        ));
    }
}
