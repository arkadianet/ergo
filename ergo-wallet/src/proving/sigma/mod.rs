//! Compound sigma proof production — AND/OR/threshold composition over ProveDlog and
//! ProveDHTuple leaves.
//!
//! Mirrors Scala `ErgoProvingInterpreter.signInputs` / `prove` logic.
//! The serialization order matches `ergo_sigma::verify::parse_and_compute_challenges`
//! exactly; a proof produced here must survive `verify_sigma_proof` without
//! modification.
//!
//! # Algorithm
//!
//! 1. **Build** — walk the proposition tree, sampling commitments:
//!    - REAL leaf (registry holds the secret): sample `r`; commit = `g^r`.
//!    - SIMULATED leaf (no secret): sample random `(e, z)`; back-derive
//!      commitment `R = g^z - pk*e` (Schnorr) or `(A,B) = (g^z-u*e, h^z-v*e)` (DHT).
//! 2. **Root challenge** — hash the full commitment tree (all leaves real + simulated)
//!    via Fiat-Shamir; extract root_challenge = blake2b256(fs_bytes || message)[0..24].
//! 3. **Propagate + finalize**:
//!    - AND: all children receive the parent challenge.
//!    - OR: real child's challenge = parent ⊕ XOR(all simulated siblings);
//!      simulated children keep their pre-assigned challenges.
//!    - Threshold: Lagrange interpolation over GF(2^192); real children's
//!      challenges come from evaluating Q at their 1-indexed positions.
//!    - Real leaf: z = r + e*x mod q.
//!    - Simulated leaf: z already chosen in step 1.
//! 4. **Serialize** depth-first matching the verifier's read order:
//!    - Write root_challenge[0..24].
//!    - AND: recurse into each child (no per-child challenge bytes — children share parent).
//!    - OR: for each child except the last, write child_challenge(24B) then recurse.
//!      For the last child, write nothing (verifier reconstructs via XOR).
//!    - Threshold: write (n-k) polynomial coefficients (each 24B, coeff0 implicit from
//!      root challenge), then recurse into each child in order.
//!    - Leaf: write z(32B).

use ergo_primitives::cost::JitCost;
use ergo_ser::sigma_value::SigmaBoolean;
use ergo_sigma::SOUNDNESS_BYTES;

use crate::error::WalletError;
use crate::proving::hints::HintsBag;
use crate::proving::node_position::NodePosition;
use crate::proving::randomness::ProvingRng;
use crate::proving::secrets::SecretRegistry;

mod build;
mod crypto;
mod fiat_shamir;
mod finalize;
mod hints;
mod serialize;
mod tree;

use build::{build_tree, can_respond};
use fiat_shamir::fiat_shamir_bytes;
use finalize::complete_tree;
use serialize::serialize_tree;

// Placeholder costs per the plan. Will be tuned in a later phase.
pub(super) const COST_PER_LEAF: u64 = 50;
pub(super) const COST_PER_NODE: u64 = 1;

/// Produce a proof for an arbitrary `SigmaBoolean` tree.
///
/// Returns `(proof_bytes, accumulated_cost)`.
/// The proof bytes are compatible with `ergo_sigma::verify::verify_sigma_proof`.
///
/// `hints` supports the multi-sig path (empty for single-sig).
pub fn prove_sigma(
    proposition: &SigmaBoolean,
    secrets: &SecretRegistry,
    message: &[u8],
    hints: &HintsBag,
    rng: &mut dyn ProvingRng,
) -> Result<(Vec<u8>, JitCost), WalletError> {
    prove_sigma_inner(proposition, secrets, message, hints, rng, true)
}

/// First round of distributed signing: like [`prove_sigma`], but the
/// result is NOT self-verified, because leaves that other parties
/// committed to (`RealCommitment` hints for keys this registry lacks)
/// are left unsigned. Feed the result to
/// [`crate::proving::extract::bag_for_multisig`] with this prover's keys
/// as `real_secrets` and the non-signers' keys as `simulated_secrets`;
/// the next signer proves with that bag plus their own commitments.
/// Mirrors Scala `ErgoProvingInterpreter.sign` with hints.
pub fn prove_sigma_partial(
    proposition: &SigmaBoolean,
    secrets: &SecretRegistry,
    message: &[u8],
    hints: &HintsBag,
    rng: &mut dyn ProvingRng,
) -> Result<(Vec<u8>, JitCost), WalletError> {
    prove_sigma_inner(proposition, secrets, message, hints, rng, false)
}

fn prove_sigma_inner(
    proposition: &SigmaBoolean,
    secrets: &SecretRegistry,
    message: &[u8],
    hints: &HintsBag,
    rng: &mut dyn ProvingRng,
    self_verify: bool,
) -> Result<(Vec<u8>, JitCost), WalletError> {
    match proposition {
        SigmaBoolean::TrivialProp(true) => return Ok((Vec::new(), JitCost::ZERO)),
        SigmaBoolean::TrivialProp(false) => {
            return Err(WalletError::MissingSecret(
                "TrivialProp(false) is always unprovable".into(),
            ))
        }
        _ => {}
    }

    // Without a secret or another party's response for a leaf it must prove,
    // the prover would simulate that leaf, or leave its response zero, and the
    // proof would fail the self-check below as if the prover were wrong. The
    // OR and threshold arms of `build_tree` already check their children; this
    // covers a single leaf and AND. A partial proof skips the check: other
    // parties sign the leaves it lacks.
    let root = NodePosition::crypto_tree_prefix();
    if self_verify && !can_respond(proposition, secrets, hints, &root) {
        return Err(WalletError::MissingSecret(unprovable(
            proposition,
            secrets,
            hints,
            &root,
        )));
    }

    // Compound node: three-phase algorithm.
    let tree = build_tree(
        proposition,
        secrets,
        hints,
        NodePosition::crypto_tree_prefix(),
        rng,
    )?;
    let fs_bytes = fiat_shamir_bytes(&tree);
    let mut hash_input = Vec::with_capacity(fs_bytes.len() + message.len());
    hash_input.extend_from_slice(&fs_bytes);
    hash_input.extend_from_slice(message);
    let hash = ergo_sigma::blake2b256(&hash_input);
    let root_ch: [u8; SOUNDNESS_BYTES] = hash[..SOUNDNESS_BYTES].try_into().unwrap();

    let (completed, raw_cost) = complete_tree(tree, root_ch)?;
    let cost = JitCost::try_from_jit(raw_cost)
        .map_err(|_| WalletError::MissingSecret("cost overflow".into()))?;

    let mut proof = Vec::new();
    proof.extend_from_slice(&root_ch);
    serialize_tree(&completed, &mut proof);

    if !self_verify {
        return Ok((proof, cost));
    }
    match ergo_sigma::verify::verify_sigma_proof(proposition, &proof, message) {
        Ok(true) => Ok((proof, cost)),
        _ => Err(WalletError::SelfVerifyFailed),
    }
}

/// What the prover lacks to prove `prop`, which [`can_respond`] refused at
/// `position`. Through AND, it names the first child that cannot be proved.
fn unprovable(
    prop: &SigmaBoolean,
    secrets: &SecretRegistry,
    hints: &HintsBag,
    position: &NodePosition,
) -> String {
    match prop {
        SigmaBoolean::TrivialProp(_) => "TrivialProp(false) is always unprovable".into(),
        SigmaBoolean::ProveDlog(ge) => {
            format!("no secret for ProveDlog({})", hex::encode(ge.as_bytes()))
        }
        SigmaBoolean::ProveDHTuple { u, v, .. } => format!(
            "no secret for ProveDHTuple(u = {}, v = {})",
            hex::encode(u.as_bytes()),
            hex::encode(v.as_bytes())
        ),
        SigmaBoolean::Cand(children) => children
            .iter()
            .enumerate()
            .find_map(|(i, child)| {
                let at = position.child(i as u32);
                (!can_respond(child, secrets, hints, &at))
                    .then(|| unprovable(child, secrets, hints, &at))
            })
            .map_or_else(
                || "AND with empty children".into(),
                |missing| format!("AND proposition: {missing}"),
            ),
        SigmaBoolean::Cor(_) => "OR proposition: no branch is provable".into(),
        SigmaBoolean::Cthreshold { k, .. } => {
            format!("threshold k-of-n: fewer than k={k} branches are provable")
        }
    }
}
