use thiserror::Error;

use super::dht;
use super::schnorr;
use super::{GROUP_SIZE, SOUNDNESS_BYTES};
use crate::leaf::{challenge_matches, hash_leaf, Challenge};
use ergo_primitives::digest::Blake2b256;

use ergo_ser::sigma_value::{is_valid_cthreshold_shape, SigmaChildren};

pub use ergo_ser::sigma_value::SigmaBoolean;

/// Per-leaf data extracted from a fully-parsed sigma proof tree.
///
/// Returned by [`extract_proof_leaves`] for use by multi-sig hint
/// extractors (e.g., `ergo-wallet::proving::extract::bag_for_multisig`).
/// Keeping this flat avoids leaking the crate-private `UncheckedTree`
/// internals.
#[derive(Debug, Clone)]
pub struct ProofLeaf {
    /// The sigma proposition this leaf proves (e.g., `ProveDlog(pk)`).
    pub proposition: SigmaBoolean,
    /// Commitment bytes recomputed from challenge + response.
    ///
    /// Schnorr (ProveDlog): 33 bytes = compressed `R = g^z - pk*e`.
    /// DHT (ProveDHTuple): 66 bytes = compressed `a(33) || b(33)`.
    pub commitment_bytes: Vec<u8>,
    /// Fiat-Shamir challenge for this leaf (24 bytes, 192-bit soundness).
    pub challenge: [u8; SOUNDNESS_BYTES],
    /// Schnorr response scalar `z` (32 bytes, big-endian).
    pub response: [u8; GROUP_SIZE],
    /// Depth-first position from the crypto-tree root `[0]` (Scala CryptoTreePrefix).
    pub position: Vec<u32>,
}

/// Parse a sigma proof and compute commitments; return all leaf nodes.
///
/// Mirrors the path the verifier takes (Steps 1-4), but instead of
/// performing a Fiat-Shamir check, returns per-leaf data so callers
/// can populate a `HintsBag` for multi-sig protocols.
///
/// Uses `[0]` as the position root, matching Scala `NodePosition.CryptoTreePrefix`.
///
/// This is an unmetered protocol primitive. Callers must bound the logical
/// proposition size or precharge its crypto cost before passing untrusted
/// inputs. Shared storage does not bound the expanded proof/leaf output. Use
/// [`extract_proof_leaves_with_cost`] when an enforcing budget is available.
pub fn extract_proof_leaves(
    proposition: &SigmaBoolean,
    proof_bytes: &[u8],
) -> Result<Vec<ProofLeaf>, SigmaVerifyError> {
    // A trivial ROOT proposition has no cryptographic leaves to extract, so
    // short-circuit before parsing — mirroring verify_sigma_proof's root
    // handling. Only a NESTED trivial child signals the reduction-invariant
    // violation that `parse_and_compute_challenges` rejects. A trivially
    // reduced input (e.g. a script reducing to `sigmaProp(true)`) reaches here
    // via the wallet's `bag_for_transaction`; it must yield an empty bag, not
    // an error that would break hint extraction for the whole transaction.
    if matches!(proposition, SigmaBoolean::TrivialProp(_)) {
        return Ok(Vec::new());
    }
    let mut offset = 0;
    let tree = parse_and_compute_challenges(proposition, proof_bytes, &mut offset)?;
    collect_leaves(&tree)
}

/// The nodes are already in depth-first order. Keep one count of remaining
/// children per ancestor and copy the position only for a returned leaf.
fn collect_leaves(tree: &UncheckedTree<'_>) -> Result<Vec<ProofLeaf>, SigmaVerifyError> {
    let mut out = Vec::new();
    let mut position = vec![0];
    let mut remaining = Vec::new();
    for node in &tree.nodes {
        match node {
            UncheckedNode::Leaf(leaf) => out.push(ProofLeaf {
                proposition: leaf.proposition.clone(),
                commitment_bytes: leaf.with_commitment(|_, bytes| bytes.to_vec())?,
                challenge: leaf.challenge,
                response: leaf.response,
                position: position.clone(),
            }),
            UncheckedNode::And { children, .. }
            | UncheckedNode::Or { children, .. }
            | UncheckedNode::Threshold { children, .. } => {
                if *children > 0 {
                    remaining.push(*children);
                    position.push(0);
                    continue;
                }
            }
        }
        // Complete this subtree, ascending through any finished parents.
        while let Some(left) = remaining.last_mut() {
            *left -= 1;
            if *left > 0 {
                *position.last_mut().unwrap() += 1;
                break;
            }
            remaining.pop();
            position.pop();
        }
    }
    Ok(out)
}

/// Borrow the public inputs and keep proof fields inline. Computing each
/// commitment only when it is consumed avoids storing a second proof tree.
#[derive(Debug)]
struct UncheckedLeaf<'a> {
    proposition: &'a SigmaBoolean,
    challenge: Challenge,
    response: [u8; GROUP_SIZE],
}

impl<'a> UncheckedLeaf<'a> {
    fn read(
        proposition: &'a SigmaBoolean,
        challenge: Challenge,
        proof: &[u8],
        offset: &mut usize,
    ) -> Self {
        // Scala getBytesUnsafe reads min(n, remaining). A short unsigned
        // response is left-padded, including when no bytes are left.
        let start = (*offset).min(proof.len());
        let count = GROUP_SIZE.min(proof.len() - start);
        *offset = start + count;
        let mut response = [0; GROUP_SIZE];
        response[GROUP_SIZE - count..].copy_from_slice(&proof[start..*offset]);
        Self {
            proposition,
            challenge,
            response,
        }
    }

    fn with_commitment<R>(
        &self,
        consume: impl FnOnce(&[u8], &[u8]) -> R,
    ) -> Result<R, SigmaVerifyError> {
        match self.proposition {
            SigmaBoolean::ProveDlog(ge) => {
                let pk = ge.as_bytes();
                let commitment =
                    schnorr::compute_dlog_commitment(pk, &self.challenge, &self.response)
                        .map_err(|_| SigmaVerifyError::InvalidPoint("DLog commitment".into()))?;
                Ok(consume(&schnorr::dlog_tree_bytes(pk), &commitment))
            }
            SigmaBoolean::ProveDHTuple { g, h, u, v } => {
                let (g, h, u, v) = (g.as_bytes(), h.as_bytes(), u.as_bytes(), v.as_bytes());
                let commitment =
                    dht::compute_dht_commitment(g, h, u, v, &self.challenge, &self.response)
                        .map_err(|_| SigmaVerifyError::InvalidPoint("DHT commitment".into()))?;
                Ok(consume(&dht::dht_tree_bytes(g, h, u, v), &commitment))
            }
            _ => unreachable!("only DLog and DHT propositions are proof leaves"),
        }
    }

    fn hash_into(&self, hash: &mut Blake2b256) -> Result<(), SigmaVerifyError> {
        self.with_commitment(|prop, commitment| hash_leaf(hash, prop, commitment))
    }
}

/// Storing nodes in depth-first preorder keeps parsing, hashing and destruction
/// independent of the native call stack. Child counts suffice for traversals.
#[derive(Debug)]
struct UncheckedTree<'a> {
    nodes: Vec<UncheckedNode<'a>>,
}

#[derive(Debug)]
enum UncheckedNode<'a> {
    Leaf(UncheckedLeaf<'a>),
    And {
        challenge: Challenge,
        children: usize,
    },
    Or {
        challenge: Challenge,
        children: usize,
    },
    Threshold {
        challenge: Challenge,
        children: usize,
        k: u16,
    },
}

impl UncheckedNode<'_> {
    fn challenge(&self) -> &Challenge {
        match self {
            Self::Leaf(leaf) => &leaf.challenge,
            Self::And { challenge, .. }
            | Self::Or { challenge, .. }
            | Self::Threshold { challenge, .. } => challenge,
        }
    }
}

/// Failure modes for [`verify_sigma_proof`].
#[derive(Debug, Error)]
pub enum SigmaVerifyError {
    /// Proof bytes ran out while parsing — `offset` points at the
    /// position where the next read failed.
    #[error("proof too short at offset {offset}")]
    ProofTooShort {
        /// Byte position the parser had reached when the read failed.
        offset: usize,
    },
    /// Recomputed Fiat-Shamir challenge does not match the root
    /// challenge embedded in the proof.
    #[error("challenge mismatch")]
    ChallengeMismatch,
    /// One of the curve points (commitment recomputation) was invalid.
    /// Carries a short label identifying which point.
    #[error("invalid point in proposition: {0}")]
    InvalidPoint(String),
    /// `Cor` proposition has no last child for challenge computation.
    #[error("empty children in conjecture")]
    EmptyChildren,
    #[error("invalid Cthreshold: k={k}, n={n}")]
    InvalidThreshold { k: u16, n: usize },
    /// A `TrivialProp` appeared as a conjecture child during proof parsing.
    /// Reduction (`AtLeast.reduce`, `SigmaOr` / `SigmaAnd`) must fold these
    /// out before verification; reaching the parser means that invariant was
    /// violated. Rejected rather than panicked because this runs on the
    /// consensus transaction-verification path.
    #[error("unexpected trivial proposition as conjecture child")]
    UnexpectedTrivialChild,
    /// Only under a local policy ([`crate::policy`]): the proof is valid and
    /// longer than what its check reads.
    #[error("proof of {len} bytes, of which its check takes {max}")]
    ProofLengthPolicy {
        /// Bytes the check reads, or may leave unread.
        max: usize,
        /// Bytes of the proof.
        len: usize,
    },
}

/// Failure when metering a proposition before verification or hint extraction.
#[derive(Debug, Error)]
pub enum BudgetedSigmaError {
    /// The proposition's reference crypto charge exceeds the caller's budget.
    #[error(transparent)]
    Cost(#[from] ergo_primitives::cost::CostError),
    /// Metering succeeded, but proof parsing or commitment computation failed.
    #[error(transparent)]
    Verification(#[from] SigmaVerifyError),
}

fn charge_crypto(
    proposition: &SigmaBoolean,
    cost: &mut ergo_primitives::cost::CostAccumulator,
) -> Result<(), ergo_primitives::cost::CostError> {
    cost.add(ergo_primitives::cost::JitCost::from_jit_block_aligned(
        crate::crypto_cost::estimate_crypto_cost(proposition),
    ))
}

/// Charge reference crypto cost before expanding a proof tree, then verify it.
///
/// The caller supplies the enforcing budget. The charge is block-aligned like
/// Scala's per-input crypto charge; it does not include expression reduction.
/// A recording-only accumulator deliberately provides no resource ceiling.
pub fn verify_sigma_proof_with_cost(
    proposition: &SigmaBoolean,
    proof_bytes: &[u8],
    message: &[u8],
    cost: &mut ergo_primitives::cost::CostAccumulator,
) -> Result<bool, BudgetedSigmaError> {
    charge_crypto(proposition, cost)?;
    Ok(verify_sigma_proof(proposition, proof_bytes, message)?)
}

/// Charge reference crypto cost before expanding proof leaves for multisig.
///
/// Use an enforcing accumulator for untrusted propositions. Returned leaf
/// positions and commitments count logical occurrences, including shared ones.
pub fn extract_proof_leaves_with_cost(
    proposition: &SigmaBoolean,
    proof_bytes: &[u8],
    cost: &mut ergo_primitives::cost::CostAccumulator,
) -> Result<Vec<ProofLeaf>, BudgetedSigmaError> {
    charge_crypto(proposition, cost)?;
    Ok(extract_proof_leaves(proposition, proof_bytes)?)
}

fn validate_cthreshold_shape(k: u16, children: &SigmaChildren) -> Result<usize, SigmaVerifyError> {
    let n = children.len();
    if is_valid_cthreshold_shape(k, n) {
        Ok(n)
    } else {
        Err(SigmaVerifyError::InvalidThreshold { k, n })
    }
}

fn validate_cthreshold_tree(proposition: &SigmaBoolean) -> Result<(), SigmaVerifyError> {
    let mut pending = vec![proposition];
    let mut visited = std::collections::HashSet::new();
    while let Some(proposition) = pending.pop() {
        if !visited.insert(proposition as *const SigmaBoolean) {
            continue;
        }
        match proposition {
            SigmaBoolean::Cthreshold { k, children } => {
                validate_cthreshold_shape(*k, children)?;
                pending.extend(children.iter().rev());
            }
            SigmaBoolean::Cand(children) | SigmaBoolean::Cor(children) => {
                pending.extend(children.iter().rev());
            }
            _ => {}
        }
    }
    Ok(())
}

/// Verify a sigma proof against a proposition and message.
///
/// This is the top-level entry point that handles AND/OR composition.
/// Single DLog/DHT leaves use the same commitment and framing as composite
/// proofs without allocating traversal state.
///
/// This unmetered protocol primitive assumes the caller has bounded the
/// logical proposition size or already charged its crypto cost. Prefer
/// [`verify_sigma_proof_with_cost`] for untrusted reduced propositions, or
/// [`crate::reduce::verify_spending_proof_with_context_and_cost`] for scripts.
pub fn verify_sigma_proof(
    proposition: &SigmaBoolean,
    proof_bytes: &[u8],
    message: &[u8],
) -> Result<bool, SigmaVerifyError> {
    // Trivial propositions don't need proof verification
    match proposition {
        SigmaBoolean::TrivialProp(true) => return accepted(UNREAD_PROOF_BYTES, proof_bytes),
        SigmaBoolean::TrivialProp(false) => return Ok(false),
        _ => {}
    }

    let is_leaf = matches!(
        proposition,
        SigmaBoolean::ProveDlog(_) | SigmaBoolean::ProveDHTuple { .. }
    );
    if proof_bytes.is_empty() {
        if !is_leaf {
            validate_cthreshold_tree(proposition)?;
        }
        return Ok(false);
    }

    let mut offset = 0;
    let mut hash = Blake2b256::default();
    let challenge = if is_leaf {
        let challenge = read_challenge(proof_bytes, &mut offset)?;
        UncheckedLeaf::read(proposition, challenge, proof_bytes, &mut offset)
            .hash_into(&mut hash)?;
        challenge
    } else {
        // Finish parsing before any point multiplication, including on a
        // malformed proof that fails near the end of a large composite.
        let tree = parse_and_compute_challenges(proposition, proof_bytes, &mut offset)?;
        hash_tree(&tree, &mut hash)?;
        *tree.nodes[0].challenge()
    };
    if !challenge_matches(hash, message, &challenge) {
        return Ok(false);
    }
    accepted(offset, proof_bytes)
}

/// Bytes a proof may have where none is needed. A script can reduce to `true`
/// in a block and to a key while it was signed; its proof comes along. This
/// holds the proof for one of 36 keys.
const UNREAD_PROOF_BYTES: usize = 2_048;

/// The answer for a valid proof of which the check takes `max` bytes. Consensus
/// ignores the rest; a local policy declines a proof that has any.
fn accepted(max: usize, proof: &[u8]) -> Result<bool, SigmaVerifyError> {
    if max < proof.len() && crate::policy::active().is_some() {
        return Err(SigmaVerifyError::ProofLengthPolicy {
            max,
            len: proof.len(),
        });
    }
    Ok(true)
}

/// Parse proof bytes in Scala's depth-first order. OR frames retain the XOR
/// of preceding children; threshold frames retain the reference polynomial.
fn parse_and_compute_challenges<'a>(
    prop: &'a SigmaBoolean,
    proof: &[u8],
    offset: &mut usize,
) -> Result<UncheckedTree<'a>, SigmaVerifyError> {
    enum ChildChallenges {
        And,
        Or(Challenge),
        Threshold(gf2_192::gf2_192poly::Gf2_192Poly),
    }
    struct Frame<'a> {
        node: usize,
        children: &'a SigmaChildren,
        next: usize,
        challenges: ChildChallenges,
    }
    let mut nodes: Vec<UncheckedNode> = Vec::new();
    let mut frames: Vec<Frame<'_>> = Vec::new();
    let mut pending = Some((prop, None));
    while let Some((prop, provided_challenge)) = pending.take() {
        if let SigmaBoolean::Cthreshold { k, children } = prop {
            validate_cthreshold_shape(*k, children)?;
        }
        let challenge = if let Some(challenge) = provided_challenge {
            challenge
        } else {
            read_challenge(proof, offset)?
        };
        let index = nodes.len();
        let mut frame = None;
        let node = match prop {
            SigmaBoolean::TrivialProp(_) => return Err(SigmaVerifyError::UnexpectedTrivialChild),
            SigmaBoolean::ProveDlog(_) | SigmaBoolean::ProveDHTuple { .. } => {
                UncheckedNode::Leaf(UncheckedLeaf::read(prop, challenge, proof, offset))
            }
            SigmaBoolean::Cand(children) | SigmaBoolean::Cor(children) => {
                let is_and = matches!(prop, SigmaBoolean::Cand(_));
                // Deliberately match the JVM consensus quirk: CAND's empty loop
                // builds an unchecked node, while COR indexes its last child
                // and fails. The empty AND still needs its Fiat-Shamir challenge.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/SigSerializer.scala#L210-L240
                // The proposition's child count is read as an unsigned short;
                // Fiat-Shamir framing below uses signed-short bits separately.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/SigmaBoolean.scala#L80-L86
                if children.is_empty() && !is_and {
                    return Err(SigmaVerifyError::EmptyChildren);
                }
                frame = Some(Frame {
                    node: index,
                    children,
                    next: 0,
                    challenges: if is_and {
                        ChildChallenges::And
                    } else {
                        ChildChallenges::Or(challenge)
                    },
                });
                let children = children.len();
                if is_and {
                    UncheckedNode::And {
                        challenge,
                        children,
                    }
                } else {
                    UncheckedNode::Or {
                        challenge,
                        children,
                    }
                }
            }
            SigmaBoolean::Cthreshold { k, children } => {
                let n = validate_cthreshold_shape(*k, children)?;
                // Deliberately match the JVM consensus quirk: k=0, n=0 parses
                // a constant polynomial and an unchecked node with no children.
                // Constructor bounds above still reject every invalid shape.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/SigSerializer.scala#L242-L263
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/UncheckedTree.scala#L46-L54
                let n_coeffs = n
                    .checked_sub(usize::from(*k))
                    .ok_or(SigmaVerifyError::InvalidThreshold { k: *k, n })?;
                let coeff_size = SOUNDNESS_BYTES
                    .checked_mul(n_coeffs)
                    .ok_or(SigmaVerifyError::ProofTooShort { offset: *offset })?;
                // Deliberately match the JVM consensus quirk: readBytesChecked
                // consumes whatever remains and only warns on a short read.
                // GF2_192_Poly uses length / 24 complete coefficients, ignoring
                // the consumed partial coefficient. Costs still use n-k.
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/SigSerializer.scala#L156-L163
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/SigSerializer.scala#L247-L253
                // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/crypto/GF2_192_Poly.scala#L50-L58
                let start = (*offset).min(proof.len());
                let count = coeff_size.min(proof.len() - start);
                *offset = start + count;
                let complete_count = count / SOUNDNESS_BYTES * SOUNDNESS_BYTES;
                let coeff_bytes = &proof[start..start + complete_count];
                let polynomial = gf2_192::gf2_192poly::Gf2_192Poly::try_from(
                    gf2_192::gf2_192poly::CoefficientsByteRepr {
                        coeff0: challenge,
                        more_coeffs: coeff_bytes,
                    },
                )
                .map_err(|_| SigmaVerifyError::ProofTooShort { offset: *offset })?;
                frame = Some(Frame {
                    node: index,
                    children,
                    next: 0,
                    challenges: ChildChallenges::Threshold(polynomial),
                });
                UncheckedNode::Threshold {
                    challenge,
                    children: n,
                    k: *k,
                }
            }
        };
        nodes.push(node);
        if let Some(parent) = frames.last_mut() {
            if let ChildChallenges::Or(xor) = &mut parent.challenges {
                if parent.next < parent.children.len() {
                    xor_bytes(xor, nodes[index].challenge());
                }
            }
        }
        if let Some(frame) = frame {
            frames.push(frame);
        }
        while let Some(frame) = frames.last_mut() {
            if frame.next == frame.children.len() {
                frames.pop();
                continue;
            }
            let child_index = frame.next;
            let challenge = match &frame.challenges {
                ChildChallenges::And => Some(*nodes[frame.node].challenge()),
                ChildChallenges::Or(xor) if child_index + 1 == frame.children.len() => Some(*xor),
                ChildChallenges::Or(_) => None,
                ChildChallenges::Threshold(poly) => {
                    let bytes: [u8; SOUNDNESS_BYTES] =
                        poly.evaluate((child_index + 1) as u8).into();
                    Some(bytes)
                }
            };
            pending = Some((&frame.children[child_index], challenge));
            frame.next += 1;
            break;
        }
    }
    Ok(UncheckedTree { nodes })
}

/// Feed Scala FiatShamirTree.toBytes directly into Blake2b in preorder.
fn hash_tree(tree: &UncheckedTree<'_>, hash: &mut Blake2b256) -> Result<(), SigmaVerifyError> {
    // Deliberately match the JVM consensus quirk: children.length.toShort
    // wraps counts above 32767 in Fiat-Shamir framing, even though the wire
    // proposition's getUShort keeps its unsigned count (e.g. 40000 children).
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/UnprovenTree.scala#L267-L289
    const INTERNAL_NODE_PREFIX: u8 = 0;
    const AND_CONJECTURE: u8 = 0;
    const OR_CONJECTURE: u8 = 1;

    const THRESHOLD_CONJECTURE: u8 = 2;

    for node in &tree.nodes {
        let children = match node {
            UncheckedNode::Leaf(leaf) => {
                leaf.hash_into(hash)?;
                continue;
            }
            UncheckedNode::And { children, .. } => {
                hash.update(&[INTERNAL_NODE_PREFIX, AND_CONJECTURE]);
                children
            }
            UncheckedNode::Or { children, .. } => {
                hash.update(&[INTERNAL_NODE_PREFIX, OR_CONJECTURE]);
                children
            }
            UncheckedNode::Threshold { children, k, .. } => {
                // Scala writes k.toByte here, independent of its u16 wire width.
                hash.update(&[INTERNAL_NODE_PREFIX, THRESHOLD_CONJECTURE, *k as u8]);
                children
            }
        };
        hash.update(&(*children as i16).to_be_bytes());
    }
    Ok(())
}

fn read_challenge(proof: &[u8], offset: &mut usize) -> Result<Challenge, SigmaVerifyError> {
    let bytes = proof
        .get(*offset..)
        .and_then(|remaining| remaining.first_chunk::<SOUNDNESS_BYTES>())
        .ok_or(SigmaVerifyError::ProofTooShort { offset: *offset })?;
    *offset += SOUNDNESS_BYTES;
    Ok(*bytes)
}

fn xor_bytes(buf: &mut [u8], other: &[u8]) {
    for (a, b) in buf.iter_mut().zip(other.iter()) {
        *a ^= *b;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake2b256;
    use ergo_primitives::group_element::GroupElement;

    #[test]
    fn deep_proof_paths_and_partial_failure_fit_a_bounded_stack() {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                use k256::elliptic_curve::group::GroupEncoding;
                let point = k256::ProjectivePoint::GENERATOR.to_affine().to_bytes();
                let mut prop = SigmaBoolean::ProveDlog(GroupElement::from_bytes(point.into()));
                for depth in 0..10_000 {
                    prop = match depth % 3 {
                        0 => SigmaBoolean::Cand(vec![prop].into()),
                        1 => SigmaBoolean::Cor(vec![prop].into()),
                        _ => SigmaBoolean::Cthreshold {
                            k: 1,
                            children: vec![prop].into(),
                        },
                    };
                }
                // A single-child conjecture forwards its challenge. Parsing,
                // commitments, Fiat-Shamir bytes, leaf positions and cleanup
                // must all tolerate depth independently of the native stack.
                let proof = [0u8; SOUNDNESS_BYTES + GROUP_SIZE];
                assert!(!verify_sigma_proof(&prop, &proof, b"depth regression").unwrap());
                let leaves = extract_proof_leaves(&prop, &proof).unwrap();
                assert_eq!(leaves.len(), 1);
                assert_eq!(leaves[0].position, vec![0; 10_001]);
                assert!(leaves[0].challenge.iter().all(|byte| *byte == 0));

                // OR needs an explicit challenge for its first child. This
                // error occurs below the entire valid prefix; dropping the
                // partially populated proof arena must also stay iterative.
                let mut failing = SigmaBoolean::Cor(vec![prop.clone(), prop.clone()].into());
                for _ in 0..10_000 {
                    failing = SigmaBoolean::Cand(vec![failing].into());
                }
                assert!(matches!(
                    verify_sigma_proof(&failing, &[0; SOUNDNESS_BYTES], b""),
                    Err(SigmaVerifyError::ProofTooShort {
                        offset: SOUNDNESS_BYTES
                    })
                ));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn leaf_positions_follow_nested_siblings_and_empty_conjectures() {
        let leaf = SigmaBoolean::ProveDlog(GroupElement::from_bytes([0; 33]));
        let empty = SigmaBoolean::Cand(vec![].into());
        let nested = SigmaBoolean::Cand(vec![empty.clone(), leaf.clone(), leaf.clone()].into());
        let prop = SigmaBoolean::Cand(vec![leaf.clone(), nested, empty, leaf].into());
        let proof = [0; SOUNDNESS_BYTES + 4 * GROUP_SIZE];
        let leaves = extract_proof_leaves(&prop, &proof).unwrap();
        let paths = leaves
            .iter()
            .map(|leaf| leaf.position.as_slice())
            .collect::<Vec<_>>();
        assert_eq!(paths, [&[0, 0][..], &[0, 1, 1], &[0, 1, 2], &[0, 3]]);
    }

    #[test]
    fn empty_proof_threshold_validation_visits_shared_nodes_once() {
        let mut prop = threshold_prop(2, 1);
        for _ in 0..64 {
            prop = SigmaBoolean::Cand(vec![prop.clone(), prop].into());
        }
        assert!(matches!(
            verify_sigma_proof(&prop, &[], b""),
            Err(SigmaVerifyError::InvalidThreshold { k: 2, n: 1 })
        ));
    }

    #[test]
    fn enforcing_budget_rejects_shared_proof_expansion_before_parsing() {
        use ergo_primitives::cost::{CostAccumulator, JitCost};
        let mut prop = SigmaBoolean::ProveDlog(GroupElement::from_bytes([2; 33]));
        for _ in 0..64 {
            prop = SigmaBoolean::Cand(vec![prop.clone(), prop].into());
        }
        let mut budget = CostAccumulator::new(JitCost::from_jit(100_000));
        let proof = [0; SOUNDNESS_BYTES];
        assert!(matches!(
            verify_sigma_proof_with_cost(&prop, &proof, b"", &mut budget),
            Err(BudgetedSigmaError::Cost(_))
        ));
        let mut budget = CostAccumulator::new(JitCost::from_jit(100_000));
        assert!(matches!(
            extract_proof_leaves_with_cost(&prop, &proof, &mut budget),
            Err(BudgetedSigmaError::Cost(_))
        ));
    }

    fn threshold_prop(k: u16, n: usize) -> SigmaBoolean {
        SigmaBoolean::Cthreshold {
            k,
            children: vec![SigmaBoolean::ProveDlog(GroupElement::from_bytes([2u8; 33])); n].into(),
        }
    }

    #[test]
    fn empty_conjectures_require_their_fiat_shamir_challenge() {
        let message = b"empty conjecture consensus regression";
        for (prop, fs_bytes) in [
            (SigmaBoolean::Cand(vec![].into()), vec![0, 0, 0, 0]),
            (threshold_prop(0, 0), vec![0, 2, 0, 0, 0]),
            (
                SigmaBoolean::Cand(vec![threshold_prop(0, 0)].into()),
                vec![0, 0, 0, 1, 0, 2, 0, 0, 0],
            ),
        ] {
            let mut input = fs_bytes;
            input.extend_from_slice(message);
            let mut proof = blake2b256(&input)[..SOUNDNESS_BYTES].to_vec();
            assert!(verify_sigma_proof(&prop, &proof, message).unwrap());
            assert!(extract_proof_leaves(&prop, &proof).unwrap().is_empty());
            assert!(!verify_sigma_proof(&prop, &[], message).unwrap());
            assert!(matches!(
                verify_sigma_proof(&prop, &proof[..SOUNDNESS_BYTES - 1], message),
                Err(SigmaVerifyError::ProofTooShort { .. })
            ));
            proof[0] ^= 1;
            assert!(!verify_sigma_proof(&prop, &proof, message).unwrap());
        }
        assert!(matches!(
            verify_sigma_proof(
                &SigmaBoolean::Cor(vec![].into()),
                &[0; SOUNDNESS_BYTES],
                message
            ),
            Err(SigmaVerifyError::EmptyChildren)
        ));
        assert!(matches!(
            verify_sigma_proof(&threshold_prop(1, 0), &[0; SOUNDNESS_BYTES], message),
            Err(SigmaVerifyError::InvalidThreshold { k: 1, n: 0 })
        ));
    }

    #[test]
    fn cthreshold_invalid_shapes_return_typed_errors() {
        for (k, n) in [(2u16, 1usize), (u16::MAX, 1), (0, 256)] {
            let prop = threshold_prop(k, n);
            let result = verify_sigma_proof(&prop, &[], b"msg");
            assert!(matches!(
                result,
                Err(SigmaVerifyError::InvalidThreshold {
                    k: actual_k,
                    n: actual_n,
                }) if actual_k == k && actual_n == n
            ));
        }
    }

    #[test]
    fn cand_and_cor_reject_nested_invalid_cthreshold_with_empty_proof() {
        let invalid = threshold_prop(2, 1);
        for prop in [
            SigmaBoolean::Cand(vec![SigmaBoolean::Cor(vec![invalid.clone()].into())].into()),
            SigmaBoolean::Cor(vec![SigmaBoolean::Cand(vec![invalid].into())].into()),
        ] {
            assert!(matches!(
                verify_sigma_proof(&prop, &[], b"msg"),
                Err(SigmaVerifyError::InvalidThreshold { k: 2, n: 1 })
            ));
        }
    }

    #[test]
    fn cthreshold_valid_boundaries_are_not_invalid() {
        for n in [1usize, 255] {
            let prop = threshold_prop(n as u16, n);
            let result = verify_sigma_proof(&prop, &[0u8; SOUNDNESS_BYTES + GROUP_SIZE], b"msg");
            assert!(!matches!(
                result,
                Err(SigmaVerifyError::InvalidThreshold { .. })
            ));
        }
    }

    #[test]
    fn threshold_short_coefficients_consume_partials_and_keep_complete_coefficients() {
        let challenge = [0x37; SOUNDNESS_BYTES];
        let coefficients: Vec<u8> = (0..3 * SOUNDNESS_BYTES).map(|i| i as u8 + 1).collect();
        for k in 0..=3 {
            let prop = SigmaBoolean::Cthreshold {
                k,
                children: vec![SigmaBoolean::Cand(vec![].into()); 3].into(),
            };
            let requested = (3 - k as usize) * SOUNDNESS_BYTES;
            for available in 0..=requested {
                let mut proof = challenge.to_vec();
                proof.extend_from_slice(&coefficients[..available]);
                let mut offset = 0;
                let parsed = parse_and_compute_challenges(&prop, &proof, &mut offset).unwrap();
                assert_eq!(offset, proof.len(), "k={k}, available={available}");
                let complete = available / SOUNDNESS_BYTES * SOUNDNESS_BYTES;
                let polynomial = gf2_192::gf2_192poly::Gf2_192Poly::try_from(
                    gf2_192::gf2_192poly::CoefficientsByteRepr {
                        coeff0: challenge,
                        more_coeffs: &coefficients[..complete],
                    },
                )
                .unwrap();
                let UncheckedNode::Threshold { children, .. } = &parsed.nodes[0] else {
                    panic!("threshold root expected");
                };
                assert_eq!(*children, 3);
                assert_eq!(parsed.nodes.len(), 4);
                for (i, child) in parsed.nodes[1..].iter().enumerate() {
                    let expected: [u8; SOUNDNESS_BYTES] = polynomial.evaluate((i + 1) as u8).into();
                    assert_eq!(child.challenge(), &expected);
                }
            }
        }
    }

    #[test]
    fn truncated_threshold_proofs_verify_under_and_or_and_threshold_parents() {
        let threshold = SigmaBoolean::Cthreshold {
            k: 1,
            children: vec![SigmaBoolean::Cand(vec![].into()); 3].into(),
        };
        // Independent Fiat-Shamir framing: threshold(1,3), then three AND(0)s.
        let threshold_fs = [0, 2, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (prop, prefix) in [
            (threshold.clone(), vec![]),
            (
                SigmaBoolean::Cand(vec![threshold.clone()].into()),
                vec![0, 0, 0, 1],
            ),
            (
                SigmaBoolean::Cor(vec![threshold.clone()].into()),
                vec![0, 1, 0, 1],
            ),
            (
                SigmaBoolean::Cthreshold {
                    k: 1,
                    children: vec![threshold].into(),
                },
                vec![0, 2, 1, 0, 1],
            ),
        ] {
            let message = b"truncated threshold regression";
            let mut hash_input = prefix;
            hash_input.extend_from_slice(&threshold_fs);
            hash_input.extend_from_slice(message);
            let challenge = blake2b256(&hash_input);
            for available in 0..=2 * SOUNDNESS_BYTES {
                let mut proof = challenge[..SOUNDNESS_BYTES].to_vec();
                proof.extend(vec![0xa5; available]);
                assert!(
                    verify_sigma_proof(&prop, &proof, message).unwrap(),
                    "{available}"
                );
            }
        }
    }

    #[test]
    fn read_challenge_rejects_offset_overflow() {
        let mut offset = usize::MAX;
        let result = read_challenge(&[0], &mut offset);
        assert!(matches!(
            result,
            Err(SigmaVerifyError::ProofTooShort { offset: pos })
                if pos == usize::MAX
        ));
        assert_eq!(offset, usize::MAX);
    }

    // A reduced sigma tree must never carry a nested TrivialProp child —
    // `AtLeast.reduce` / `SigmaOr` / `SigmaAnd` fold them out before proof
    // parsing. If one reaches the parser anyway (e.g. a future reduction
    // bug), the verifier must REJECT, not panic: this runs on the consensus
    // transaction-validation path with no `catch_unwind` above it. Regression
    // guard for the AtLeast trivial-fold fix.
    #[test]
    fn cthreshold_with_trivial_child_rejects_not_panics() {
        let prop = SigmaBoolean::Cthreshold {
            k: 2,
            children: vec![
                SigmaBoolean::TrivialProp(true),
                SigmaBoolean::ProveDlog(GroupElement::from_bytes([2u8; 33])),
                SigmaBoolean::ProveDlog(GroupElement::from_bytes([3u8; 33])),
            ]
            .into(),
        };
        // Non-empty proof so we pass the empty-proof early return in
        // verify_sigma_proof and actually reach the parser.
        let proof = vec![0u8; 64];
        let result = verify_sigma_proof(&prop, &proof, b"msg");
        assert!(
            matches!(result, Err(SigmaVerifyError::UnexpectedTrivialChild)),
            "trivial child must be rejected with UnexpectedTrivialChild, not panic; got {result:?}"
        );
    }

    // A TRIVIAL ROOT proposition has no cryptographic leaves to extract —
    // mirror verify_sigma_proof's root short-circuit and return an empty bag,
    // NOT an error. A trivially-reduced input (e.g. a script reducing to
    // `sigmaProp(true)`) reaches extract_proof_leaves through the wallet's
    // bag_for_transaction; erroring there would break hint extraction for the
    // whole transaction.
    #[test]
    fn extract_proof_leaves_trivial_root_returns_empty() {
        for root in [
            SigmaBoolean::TrivialProp(true),
            SigmaBoolean::TrivialProp(false),
        ] {
            let leaves = extract_proof_leaves(&root, &[]);
            assert!(
                matches!(&leaves, Ok(v) if v.is_empty()),
                "trivial root must yield an empty leaf set, got {leaves:?}"
            );
        }
    }

    // The root fast path must NOT mask a NESTED trivial child — that is the
    // reduction-invariant violation the parser rejects (paired with the
    // AtLeast fold). extract_proof_leaves must still surface it as an error.
    #[test]
    fn extract_proof_leaves_nested_trivial_child_rejects() {
        let prop = SigmaBoolean::Cthreshold {
            k: 2,
            children: vec![
                SigmaBoolean::TrivialProp(true),
                SigmaBoolean::ProveDlog(GroupElement::from_bytes([2u8; 33])),
                SigmaBoolean::ProveDlog(GroupElement::from_bytes([3u8; 33])),
            ]
            .into(),
        };
        let proof = vec![0u8; 64];
        let result = extract_proof_leaves(&prop, &proof);
        assert!(
            matches!(result, Err(SigmaVerifyError::UnexpectedTrivialChild)),
            "nested trivial child must still be rejected, got {result:?}"
        );
    }
}
