//! Fixed-width values and Fiat-Shamir framing shared by the standalone
//! leaf verifiers, composite proofs and wallet hint extraction.

use ergo_primitives::digest::Blake2b256;
use k256::elliptic_curve::{group::GroupEncoding, ops::Reduce, PrimeField};
use k256::{FieldBytes, ProjectivePoint, Scalar};

use crate::{GROUP_SIZE, SOUNDNESS_BYTES};

pub(crate) type Challenge = [u8; SOUNDNESS_BYTES];

pub(crate) fn point_to_bytes(point: &ProjectivePoint) -> [u8; 33] {
    point.to_affine().to_bytes().into()
}

/// A 192-bit unsigned challenge is always below the secp256k1 order.
pub(crate) fn challenge_to_scalar(challenge: &Challenge) -> Scalar {
    let mut padded = [0; GROUP_SIZE];
    padded[GROUP_SIZE - SOUNDNESS_BYTES..].copy_from_slice(challenge);
    Scalar::from_repr(FieldBytes::from(padded)).expect("challenge below group order")
}

/// Scala reads an unchecked unsigned response of up to 32 bytes. The
/// reference point multiplication reduces it modulo the group order,
/// including noncanonical responses.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/SigSerializer.scala#L197-L207>
pub(crate) fn bytes_to_scalar(bytes: &[u8]) -> Option<Scalar> {
    let mut padded = [0; GROUP_SIZE];
    let start = GROUP_SIZE.checked_sub(bytes.len())?;
    padded[start..].copy_from_slice(bytes);
    Some(<Scalar as Reduce<FieldBytes>>::reduce(&padded.into()))
}

/// Scala FiatShamirTree.toBytes writes the leaf tag followed by two
/// signed-short-length-prefixed strings. The proposition is the canonical
/// constant-segregated ErgoTree, even for an inline spend.
pub(crate) fn hash_leaf(hash: &mut Blake2b256, proposition: &[u8], commitment: &[u8]) {
    hash.update(&[1]);
    hash.update(&(proposition.len() as i16).to_be_bytes());
    hash.update(proposition);
    hash.update(&(commitment.len() as i16).to_be_bytes());
    hash.update(commitment);
}

pub(crate) fn challenge_matches(
    mut hash: Blake2b256,
    message: &[u8],
    challenge: &Challenge,
) -> bool {
    hash.update(message);
    &hash.finalize().as_bytes()[..SOUNDNESS_BYTES] == challenge
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_longer_than_group_width_is_rejected() {
        assert!(bytes_to_scalar(&[0; 33]).is_none());
        assert!(bytes_to_scalar(&[0; 32]).is_some());
    }
}
