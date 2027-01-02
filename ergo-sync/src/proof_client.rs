//! Verification for an on-demand proof client. The caller owns the request
//! for this connection, its deadline and the independently validated header.
use ergo_p2p::extensions::ProofMessage;
use ergo_ser::header::{serialize_header, Header};

#[derive(Debug, PartialEq, Eq)]
pub enum ProofResult {
    /// In request order. A missing value is authenticated non-membership.
    Boxes(Vec<Option<Vec<u8>>>),
    /// Only true entries prove inclusion. False says nothing about absence.
    Included(Vec<bool>),
    /// No evidence. The client may try another supplier.
    Unavailable,
}

/// Reject a wrong anchor, stale tag, crossed operation, or invalid witness.
/// A valid Unavailable response is distinct from a failed verification.
pub fn verify_response(
    header: &Header,
    request: &ProofMessage,
    response: &ProofMessage,
) -> Option<ProofResult> {
    let header_id = match request {
        ProofMessage::GetBoxProof { header_id, .. }
        | ProofMessage::GetTxProof { header_id, .. } => header_id,
        _ => return None,
    };
    if request.tag() == 0
        || request.tag() != response.tag()
        || serialize_header(header).ok()?.1.as_bytes() != header_id
    {
        return None;
    }
    match (request, response) {
        (_, ProofMessage::Unavailable { .. }) => Some(ProofResult::Unavailable),
        (ProofMessage::GetBoxProof { ids, .. }, ProofMessage::BoxProof { proof, .. }) => {
            Some(ProofResult::Boxes(
                ergo_state::verify_box_lookups(header.state_root.as_bytes(), ids, proof).ok()?,
            ))
        }
        (ProofMessage::GetTxProof { ids, .. }, ProofMessage::TxProof { branches, .. }) => Some(
            ProofResult::Included(crate::tx_proof::verify(header, ids, branches)?),
        ),
        _ => None,
    }
}
