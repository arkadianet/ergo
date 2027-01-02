//! One bounded proof job per request. The node has no outstanding client
//! queries of its own, so peer-supplied proofs never trigger verification.
use std::time::Instant;

use ergo_p2p::extensions::{ExtensionMessage, ProofMessage};
use ergo_p2p::peer::PeerId;
use ergo_primitives::reader::VlqReader;
use ergo_ser::header::read_header;
use ergo_state::{ChainStateRead, HeaderSectionStore, StateBackendKind};

use super::NodeState;

fn answer(store: &StateBackendKind, request: ProofMessage) -> Option<ProofMessage> {
    match request {
        ProofMessage::GetBoxProof {
            tag,
            header_id,
            ids,
        } => {
            // Never reconstruct past states or use the best *header* as the
            // anchor for the live UTXO set. The prover rechecks the root.
            let utxo = store.as_utxo()?;
            let tip = store.chain_state_meta();
            if tip.best_full_block_height == 0 || header_id != tip.best_full_block_id {
                return None;
            }
            let bytes = store.get_header(&header_id).ok()??;
            let header = read_header(&mut VlqReader::new(&bytes)).ok()?;
            let proof = utxo
                .prove_box_lookups(header.state_root.as_bytes(), &ids)
                .ok()??;
            Some(ProofMessage::BoxProof { tag, proof })
        }
        ProofMessage::GetTxProof {
            tag,
            header_id,
            ids,
        } => {
            let branches = ergo_sync::tx_proof::prove(store, &header_id, &ids)?;
            Some(ProofMessage::TxProof { tag, branches })
        }
        _ => None,
    }
}

pub(super) fn serve(state: &mut NodeState, peer: PeerId, request: ProofMessage, now: Instant) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let ext = &mut runtime.extensions;
    let tag = request.tag();
    if tag <= ext.last_proof {
        return;
    }
    ext.last_proof = tag;

    // Charge worst-case work before any store access, including for misses.
    // A reconnect cannot reset the global budget. Never block on backpressure.
    let Some(cap) = request.max_reply_payload() else {
        return;
    };
    if runtime.outbound_tx.slots() == 0
        || runtime.outbound_tx.room() < cap + 13
        || state.serve_throttle.remaining_bytes(peer, now) < cap as u64
        || !ext.proof_work.reserve(now, 1, 2)
        || !state.registry.proof_work.reserve(now, 1, 4)
        || !state.serve_throttle.try_record_serve_work(now, 1_024)
    {
        return;
    }
    let reply = answer(&state.store, request).unwrap_or(ProofMessage::Unavailable { tag });
    let message = ExtensionMessage::Proof(reply);
    if let Ok(size) = runtime.outbound_tx.try_send_extension(message) {
        state.serve_throttle.record(peer, now, size as u64);
    }
}
