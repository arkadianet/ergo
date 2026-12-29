use ergo_p2p::message;
use ergo_p2p::peer::{PeerId, Penalty};
use ergo_sync::coordinator::Action;
use ergo_sync::popow_bootstrap::PopowProofOutcome;
use tracing::{debug, info, warn};

use super::super::NodeState;

/// Handle an inbound NiPoPoW proof (message code 91). Decode the
/// wire frame, parse the proof bytes, hand to the
/// `popow_bootstrap` reducer's `on_proof_received`, and penalize on
/// bootstrap rejection or verifier errors (strong signals of malicious
/// or misconfigured peers).
///
/// No-op when bootstrap is disabled or the reducer is terminal, and for a
/// message from a peer that was not asked or whose address already answered:
/// it is dropped unread, without a penalty. The wire codec is byte-strict, so
/// a parse failure of a requested proof is penalized.
pub(super) fn handle_inbound_popow_proof(
    state: &mut NodeState,
    peer: PeerId,
    payload: Vec<u8>,
) -> Vec<Action> {
    use ergo_validation::popow::NipopowVerificationResult;

    if state
        .popow_bootstrap
        .as_ref()
        .is_none_or(|popow| popow.is_terminal())
    {
        // Either NiPoPoW disabled or reducer already terminal —
        // silently drop. A peer responding late after we've already
        // applied a proof is not misbehavior.
        return Vec::new();
    }
    if !state
        .popow_bootstrap
        .as_ref()
        .is_some_and(|popow| popow.awaits_proof_from(&peer))
    {
        debug!(peer = %peer, "NiPoPoW: proof not requested, or its address already answered; dropping");
        return Vec::new();
    }

    // Step 1: parse the outer wire frame (length-prefixed proof
    // bytes + mandatory pad_length).
    let proof_bytes = match message::deserialize_nipopow_proof(&payload) {
        Ok(b) => b,
        Err(e) => {
            warn!(peer = %peer, error = %e, "bad NipopowProof wire frame");
            return vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }];
        }
    };

    // Step 2: parse the proof structure.
    let proof = match ergo_ser::popow_proof::deserialize_nipopow_proof(&proof_bytes) {
        Ok(p) => p,
        Err(e) => {
            warn!(peer = %peer, error = %e, "bad NipopowProof body");
            return vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }];
        }
    };

    // Step 2b: header-level checkpoint (Scala `hdrCheckpoint`) at INGRESS.
    // The proof-apply path writes proof headers straight into the store,
    // bypassing `header_proc::finalize_header`, so a proof carrying a
    // different header at the operator's anchor height must never reach the
    // verifier: counting it toward quorum or letting it win best-proof
    // selection would let one forged proof interfere with an honest
    // bootstrap. Rejecting here keeps the reducer running and untouched, and
    // penalises the sender like any other invalid header.
    if let Err(e) = ergo_sync::popow_bootstrap::check_proof_against_checkpoint(
        &proof,
        state.executor.header_checkpoint(),
    ) {
        warn!(peer = %peer, error = %e, "NiPoPoW: proof violates the configured header checkpoint");
        return vec![Action::Penalize {
            peer,
            penalty: Penalty::Misbehavior,
        }];
    }

    // Step 3: hand to reducer + verifier.
    let result = match state.popow_bootstrap.as_mut() {
        Some(popow) => match popow.on_proof_received(peer, proof) {
            PopowProofOutcome::Verified(r) => r,
            // Late proof after apply/abandon: not misbehavior (see the
            // terminal check above).
            PopowProofOutcome::Ignored | PopowProofOutcome::Unrequested => return Vec::new(),
            PopowProofOutcome::Duplicate => {
                // Scala parity (ErgoNodeViewSynchronizer.scala:1082-1093):
                // a peer gets one response, regardless of its validity.
                info!(peer = %peer, "NiPoPoW: duplicate proof from peer that already answered, dropping");
                return Vec::new();
            }
            PopowProofOutcome::Declined(reason) => {
                info!(peer = %peer, reason = %reason, "NiPoPoW: proof not used");
                return Vec::new();
            }
            PopowProofOutcome::Rejected(reason) => {
                warn!(peer = %peer, error = %reason, "NiPoPoW: bootstrap proof rejected");
                return vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }];
            }
        },
        None => return Vec::new(),
    };

    match result {
        NipopowVerificationResult::BetterChain { total_proofs } => {
            info!(
                peer = %peer,
                total_proofs,
                "NiPoPoW: BetterChain (best-proof replaced)"
            );
            maybe_capture_verified_proof(peer, &proof_bytes);
            Vec::new()
        }
        NipopowVerificationResult::NoBetterChain { total_proofs } => {
            info!(
                peer = %peer,
                total_proofs,
                "NiPoPoW: NoBetterChain (proof valid but not better)"
            );
            maybe_capture_verified_proof(peer, &proof_bytes);
            Vec::new()
        }
        NipopowVerificationResult::WrongGenesis => {
            // Strong signal of malicious peer or wrong-network
            // configuration — penalize.
            warn!(peer = %peer, "NiPoPoW: WrongGenesis");
            vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }]
        }
        NipopowVerificationResult::ValidationError => {
            warn!(peer = %peer, "NiPoPoW: ValidationError");
            vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }]
        }
        NipopowVerificationResult::MalformedHeader => {
            // Peer sent a proof containing a header that decodes
            // cleanly via `read_header` but cannot be reserialized
            // via `serialize_header` (e.g., `version ∈ [2, 4]` with
            // non-empty `unparsed_bytes`, or `unparsed_bytes.len() > 255`).
            // Same penalty class as `ValidationError` — both indicate
            // a peer that is either malicious or running broken
            // software. The verifier rejects this input rather than
            // panicking on it.
            warn!(peer = %peer, "NiPoPoW: MalformedHeader (header reserialize bounds)");
            vec![Action::Penalize {
                peer,
                penalty: Penalty::Misbehavior,
            }]
        }
    }
}

/// Scala-oracle capture hook. If env var `ERGO_CAPTURE_NIPOPOW_PROOF` is
/// set, write the raw inbound proof bytes to that path as a one-shot
/// capture. Lets an operator dump a real Scala-served proof for use as a
/// pinned test vector (`test-vectors/mainnet/nipopow_proof_<peer>_<ts>.bin`)
/// without recompiling. Capture once per node lifetime — first proof wins
/// to keep the dump deterministic.
///
/// Called only from the `BetterChain`/`NoBetterChain` result arms — i.e.
/// after the proof has passed wire-frame parse, structure parse, AND the
/// reducer/verifier's genesis + validation checks. A malformed or
/// wrong-genesis proof must never be captured as if it were a clean
/// Scala-oracle fixture.
fn maybe_capture_verified_proof(peer: PeerId, proof_bytes: &[u8]) {
    if let Ok(capture_path) = std::env::var("ERGO_CAPTURE_NIPOPOW_PROOF") {
        if !capture_path.is_empty() && !std::path::Path::new(&capture_path).exists() {
            if let Err(e) = std::fs::write(&capture_path, proof_bytes) {
                warn!(peer = %peer, error = %e, "failed to write NipopowProof capture");
            } else {
                info!(
                    peer = %peer,
                    path = %capture_path,
                    bytes = proof_bytes.len(),
                    "NipopowProof captured for Scala-oracle test fixture",
                );
            }
        }
    }
}
