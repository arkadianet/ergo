// A 0x00 lead is the identity, 0x02/0x03 a compressed point; any other lead,
// 0x05 included, is refused as by Scala's `GroupElementSerializer` (#683).
use ergo_crypto::group_element::decode_point;
use k256::elliptic_curve::ops::LinearCombination;
use k256::{ProjectivePoint, Scalar};
use thiserror::Error;

use super::{GROUP_SIZE, SOUNDNESS_BYTES};
use crate::leaf::{
    bytes_to_scalar, challenge_matches, challenge_to_scalar, hash_leaf, point_to_bytes, Challenge,
};
use ergo_primitives::digest::Blake2b256;

/// Failure modes for [`verify_dht`] / `compute_dht_commitment`.
#[derive(Debug, Error)]
pub enum DhtError {
    /// Proof bytes are shorter than `SOUNDNESS_BYTES + GROUP_SIZE`.
    #[error("proof too short: expected {expected} bytes, got {actual}")]
    ProofTooShort {
        /// Required length in bytes.
        expected: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// One of the four group elements (`g`, `h`, `u`, `v`) is not on
    /// the curve. The contained name identifies which one.
    #[error("invalid group element: {which}")]
    InvalidPoint {
        /// Name of the offending input (`"g"`, `"h"`, `"u"`, or `"v"`).
        which: &'static str,
    },
    /// Response scalar `z` could not be decoded as a valid `Scalar`
    /// modulo the group order.
    #[error("invalid response scalar")]
    InvalidResponse,
    /// Recomputed Fiat-Shamir challenge does not match the proof's.
    #[error("challenge mismatch")]
    ChallengeMismatch,
}

/// Verify a standalone ProveDHTuple (Diffie-Hellman tuple) proof.
///
/// Proves knowledge of `x` such that `u = g^x` and `v = h^x`.
///
/// Algorithm (from DiffieHellmanTupleProver.computeCommitment):
/// 1. Parse proof: challenge e (24 bytes) || response z (32 bytes)
/// 2. Reconstruct commitments:
///    a = g^z * u^(-e)
///    b = h^z * v^(-e)
/// 3. Serialize Fiat-Shamir leaf with ProveDHTuple proposition
/// 4. expected_e = Blake2b256(fs_bytes || message)[0..24]
/// 5. Verify expected_e == e
pub fn verify_dht(
    g_bytes: &[u8; 33],
    h_bytes: &[u8; 33],
    u_bytes: &[u8; 33],
    v_bytes: &[u8; 33],
    proof_bytes: &[u8],
    message: &[u8],
) -> Result<(), DhtError> {
    if proof_bytes.len() < SOUNDNESS_BYTES + GROUP_SIZE {
        return Err(DhtError::ProofTooShort {
            expected: SOUNDNESS_BYTES + GROUP_SIZE,
            actual: proof_bytes.len(),
        });
    }

    let (challenge, rest) = proof_bytes.split_first_chunk::<SOUNDNESS_BYTES>().unwrap();
    let commitment = compute_dht_commitment(
        g_bytes,
        h_bytes,
        u_bytes,
        v_bytes,
        challenge,
        &rest[..GROUP_SIZE],
    )?;
    let mut hash = Blake2b256::default();
    hash_leaf(
        &mut hash,
        &dht_tree_bytes(g_bytes, h_bytes, u_bytes, v_bytes),
        &commitment,
    );
    if challenge_matches(hash, message, challenge) {
        Ok(())
    } else {
        Err(DhtError::ChallengeMismatch)
    }
}

/// Compute DHT commitment points from challenge and response.
/// Returns concatenated a(33) ++ b(33) = 66 bytes.
/// a = g^z * u^(-e), b = h^z * v^(-e)
pub(crate) fn compute_dht_commitment(
    g_bytes: &[u8; 33],
    h_bytes: &[u8; 33],
    u_bytes: &[u8; 33],
    v_bytes: &[u8; 33],
    challenge: &Challenge,
    z_bytes: &[u8],
) -> Result<[u8; 66], DhtError> {
    let g = decode_point(g_bytes).ok_or(DhtError::InvalidPoint { which: "g" })?;
    let h = decode_point(h_bytes).ok_or(DhtError::InvalidPoint { which: "h" })?;
    let u = decode_point(u_bytes).ok_or(DhtError::InvalidPoint { which: "u" })?;
    let v = decode_point(v_bytes).ok_or(DhtError::InvalidPoint { which: "v" })?;
    let z_scalar = bytes_to_scalar(z_bytes).ok_or(DhtError::InvalidResponse)?;
    let e_scalar = challenge_to_scalar(challenge);

    let a = dht_commitment(&g, &u, &e_scalar, &z_scalar);
    let b = dht_commitment(&h, &v, &e_scalar, &z_scalar);

    let mut commitment = [0; 66];
    commitment[..33].copy_from_slice(&point_to_bytes(&a));
    commitment[33..].copy_from_slice(&point_to_bytes(&b));
    Ok(commitment)
}

/// `base^z * public^(-e)`: one of the two commitments a verifier recomputes
/// for a Diffie-Hellman tuple. Every input is public, so this uses the
/// curve's variable-time multiplication; see `schnorr::dlog_commitment`.
fn dht_commitment(
    base: &ProjectivePoint,
    public: &ProjectivePoint,
    e: &Scalar,
    z: &Scalar,
) -> ProjectivePoint {
    ProjectivePoint::lincomb_vartime(&[(*base, *z), (*public, -*e)])
}

/// Build ErgoTree bytes for ProveDHTuple(g,h,u,v) with constant segregation.
pub fn build_prove_dht_ergo_tree(
    g: &[u8; 33],
    h: &[u8; 33],
    u: &[u8; 33],
    v: &[u8; 33],
) -> Vec<u8> {
    dht_tree_bytes(g, h, u, v).to_vec()
}

pub(crate) fn dht_tree_bytes(g: &[u8; 33], h: &[u8; 33], u: &[u8; 33], v: &[u8; 33]) -> [u8; 138] {
    let mut tree = [0; 138];
    // v0 with segregation, one SSigmaProp constant, ProveDHTuple.
    tree[..4].copy_from_slice(&[0x10, 1, 0x08, 0xce]);
    for (slot, point) in tree[4..136]
        .as_chunks_mut::<33>()
        .0
        .iter_mut()
        .zip([g, h, u, v])
    {
        slot.copy_from_slice(point);
    }
    tree[136..].copy_from_slice(&[0x73, 0]); // ConstantPlaceholder(0)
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
            (g, g, Scalar::ZERO, Scalar::ZERO),
            (g, g, Scalar::from(7u64), Scalar::from(7u64)),
            (
                g,
                ProjectivePoint::IDENTITY,
                Scalar::from(5u64),
                Scalar::from(9u64),
            ),
            (
                ProjectivePoint::IDENTITY,
                g,
                Scalar::from(5u64),
                Scalar::from(9u64),
            ),
            (g, -g, -Scalar::ONE, -Scalar::ONE),
        ];
        for i in 1..=100u64 {
            let seed = blake2b256(&i.to_be_bytes());
            let base = g * bytes_to_scalar(&seed[..]).unwrap();
            let public = base * bytes_to_scalar(&blake2b256(&seed[..])[..]).unwrap();
            let z = bytes_to_scalar(&blake2b256(&seed[1..])[..]).unwrap();
            cases.push((
                base,
                public,
                challenge_to_scalar(seed.first_chunk().unwrap()),
                z,
            ));
        }
        for (base, public, e, z) in cases {
            let expected = base * z - public * e;
            assert_eq!(
                point_to_bytes(&dht_commitment(&base, &public, &e, &z)),
                point_to_bytes(&expected)
            );
        }
    }

    /// Byte-shape pin for the `SigmaPropConstant(ProveDHTuple(g,h,u,v))`
    /// ErgoTree encoding. Uses a dummy `[0x02; 33]` point in every
    /// slot — this is NOT a proof-verification oracle, only an
    /// encoding-layout guard. Drift in the surrounding bytes would
    /// silently change the Fiat-Shamir leaf bytes that
    /// `verify_sigma_proof` hashes, so the layout must stay
    /// byte-stable.
    #[test]
    fn build_dht_ergo_tree_emits_known_layout() {
        let g = [0x02u8; 33];
        let tree = build_prove_dht_ergo_tree(&g, &g, &g, &g);
        // header(1) + count(1) + type(1) + tag(1) + 4*pk(132) + opcode(1) + index(1) = 138
        assert_eq!(tree.len(), 138);
        assert_eq!(tree[0], 0x10);
        assert_eq!(tree[1], 1);
        assert_eq!(tree[2], 0x08);
        assert_eq!(tree[3], 0xCE);
    }
}
