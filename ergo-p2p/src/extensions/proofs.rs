//! Header-pinned AVL+ lookups and transaction inclusion proofs. The wire
//! codec bounds the evidence. A client must match the socket, request tag
//! and operation before verifying it against the original header and IDs.

use super::{tagged, ExtensionError, TAGGED_PREFIX};
use ExtensionError::{InvalidProof, InvalidTag};

pub const PROOFS: [u8; 2] = [7, 1];
pub const MAX_PROOF_IDS: usize = 8;
pub const MAX_BOX_PROOF_BYTES: usize = 128 * 1024;
pub const MAX_TX_PROOF_DEPTH: usize = 16;

const GET_BOX: u8 = 0;
const BOX: u8 = 1;
const GET_TX: u8 = 2;
const TX: u8 = 3;
const UNAVAILABLE: u8 = 4;
const REQUEST_PREFIX: usize = TAGGED_PREFIX + 32 + 1;
const MAX_TX_PAYLOAD: usize = TAGGED_PREFIX + 1 + MAX_PROOF_IDS * (1 + MAX_TX_PROOF_DEPTH * 33);
pub(super) const MAX_PAYLOAD: usize = TAGGED_PREFIX + MAX_BOX_PROOF_BYTES;

/// A sibling of the running hash, starting at the leaf. The odd trailing
/// node in a level has an empty right sibling, including a singleton tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxProofStep {
    Right([u8; 32]),
    Left([u8; 32]),
    EmptyRight,
}

pub type TxProofBranch = Vec<TxProofStep>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofMessage {
    GetBoxProof {
        tag: u32,
        header_id: [u8; 32],
        ids: Vec<[u8; 32]>,
    },
    /// One AVL+ lookup proof for all requested keys, including leaf values.
    BoxProof { tag: u32, proof: Vec<u8> },
    GetTxProof {
        tag: u32,
        header_id: [u8; 32],
        ids: Vec<[u8; 32]>,
    },
    /// One entry per requested ID, in order. None makes no assertion.
    TxProof {
        tag: u32,
        branches: Vec<Option<TxProofBranch>>,
    },
    /// No evidence is available for this request.
    Unavailable { tag: u32 },
}

pub(super) fn valid_length(op: u8, len: usize) -> bool {
    match op {
        GET_BOX | GET_TX => {
            (REQUEST_PREFIX + 32..=REQUEST_PREFIX + MAX_PROOF_IDS * 32).contains(&len)
                && (len - REQUEST_PREFIX).is_multiple_of(32)
        }
        BOX => (TAGGED_PREFIX + 1..=MAX_PAYLOAD).contains(&len),
        TX => (TAGGED_PREFIX + 2..=MAX_TX_PAYLOAD).contains(&len),
        UNAVAILABLE => len == TAGGED_PREFIX,
        _ => false,
    }
}

/// Shared by the protocol codec and callers constructing proof batches.
pub fn valid_tx_proof_ids(ids: &[[u8; 32]]) -> bool {
    (1..=MAX_PROOF_IDS).contains(&ids.len())
        && ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id))
}

fn check_ids(op: u8, ids: &[[u8; 32]]) -> Result<(), ExtensionError> {
    // The all-zero and all-one keys are reserved by the AVL+ tree.
    if !valid_tx_proof_ids(ids)
        || (op == GET_BOX && ids.iter().any(|id| *id == [0; 32] || *id == [0xff; 32]))
    {
        return Err(InvalidProof);
    }
    Ok(())
}

impl ProofMessage {
    pub fn tag(&self) -> u32 {
        match self {
            Self::GetBoxProof { tag, .. }
            | Self::BoxProof { tag, .. }
            | Self::GetTxProof { tag, .. }
            | Self::TxProof { tag, .. }
            | Self::Unavailable { tag } => *tag,
        }
    }

    pub fn is_request(&self) -> bool {
        self.max_reply_payload().is_some()
    }

    /// Maximum response size including the extension envelope, excluding
    /// outer framing. Servers can check queue and byte budgets before reads.
    pub fn max_reply_payload(&self) -> Option<usize> {
        match self {
            Self::GetBoxProof { .. } => Some(MAX_PAYLOAD),
            Self::GetTxProof { .. } => Some(MAX_TX_PAYLOAD),
            _ => None,
        }
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, ExtensionError> {
        let tag = self.tag();
        match self {
            Self::GetBoxProof { header_id, ids, .. } | Self::GetTxProof { header_id, ids, .. } => {
                let op = if matches!(self, Self::GetBoxProof { .. }) {
                    GET_BOX
                } else {
                    GET_TX
                };
                check_ids(op, ids)?;
                let mut out = tagged(PROOFS, op, tag, 32 + 1 + 32 * ids.len())?;
                out.extend_from_slice(header_id);
                out.push(ids.len() as u8);
                out.extend_from_slice(ids.as_flattened());
                Ok(out)
            }
            Self::BoxProof { proof, .. } => {
                if !(1..=MAX_BOX_PROOF_BYTES).contains(&proof.len()) {
                    return Err(InvalidProof);
                }
                let mut out = tagged(PROOFS, BOX, tag, proof.len())?;
                out.extend_from_slice(proof);
                Ok(out)
            }
            Self::TxProof { branches, .. } => encode_branches(tag, branches),
            Self::Unavailable { .. } => tagged(PROOFS, UNAVAILABLE, tag, 0),
        }
    }
}

fn encode_branches(
    tag: u32,
    branches: &[Option<TxProofBranch>],
) -> Result<Vec<u8>, ExtensionError> {
    if !(1..=MAX_PROOF_IDS).contains(&branches.len()) {
        return Err(InvalidProof);
    }
    let mut size = 1 + branches.len();
    for branch in branches.iter().flatten() {
        if !(1..=MAX_TX_PROOF_DEPTH).contains(&branch.len()) {
            return Err(InvalidProof);
        }
        for step in branch {
            size += if *step == TxProofStep::EmptyRight {
                1
            } else {
                33
            };
        }
    }
    let mut out = tagged(PROOFS, TX, tag, size)?;
    out.push(branches.len() as u8);
    for branch in branches {
        let steps = branch.as_deref().unwrap_or_default();
        out.push(steps.len() as u8);
        for step in steps {
            match step {
                TxProofStep::Right(hash) | TxProofStep::Left(hash) => {
                    out.push(u8::from(matches!(step, TxProofStep::Left(_))));
                    out.extend_from_slice(hash);
                }
                TxProofStep::EmptyRight => out.push(2),
            }
        }
    }
    Ok(out)
}

fn decode_branches(body: &[u8]) -> Result<Vec<Option<TxProofBranch>>, ExtensionError> {
    let (&count, mut rest) = body.split_first().ok_or(InvalidProof)?;
    let count = usize::from(count);
    if !(1..=MAX_PROOF_IDS).contains(&count) {
        return Err(InvalidProof);
    }
    let mut branches = Vec::with_capacity(count);
    for _ in 0..count {
        let (&depth, mut steps) = rest.split_first().ok_or(InvalidProof)?;
        let depth = usize::from(depth);
        if depth > MAX_TX_PROOF_DEPTH {
            return Err(InvalidProof);
        }
        let mut branch = Vec::with_capacity(depth);
        for _ in 0..depth {
            let (&side, tail) = steps.split_first().ok_or(InvalidProof)?;
            steps = tail;
            branch.push(match side {
                0 | 1 => {
                    let (hash, tail) = steps.split_first_chunk::<32>().ok_or(InvalidProof)?;
                    steps = tail;
                    if side == 0 {
                        TxProofStep::Right(*hash)
                    } else {
                        TxProofStep::Left(*hash)
                    }
                }
                2 => TxProofStep::EmptyRight,
                _ => return Err(InvalidProof),
            });
        }
        branches.push((depth > 0).then_some(branch));
        rest = steps;
    }
    if !rest.is_empty() {
        return Err(InvalidProof);
    }
    Ok(branches)
}

// The outer codec has checked the operation, fixed offsets and payload cap.
pub(super) fn decode(payload: &[u8]) -> Result<ProofMessage, ExtensionError> {
    let tag = u32::from_be_bytes(payload[3..7].try_into().unwrap());
    if tag == 0 {
        return Err(InvalidTag);
    }
    let body = &payload[TAGGED_PREFIX..];
    match payload[2] {
        op @ (GET_BOX | GET_TX) => {
            let header_id = body[..32].try_into().unwrap();
            let (ids, tail) = body[33..].as_chunks::<32>();
            if !tail.is_empty() || ids.len() != usize::from(body[32]) {
                return Err(InvalidProof);
            }
            check_ids(op, ids)?;
            let ids = ids.to_vec();
            Ok(if op == GET_BOX {
                ProofMessage::GetBoxProof {
                    tag,
                    header_id,
                    ids,
                }
            } else {
                ProofMessage::GetTxProof {
                    tag,
                    header_id,
                    ids,
                }
            })
        }
        BOX => Ok(ProofMessage::BoxProof {
            tag,
            proof: body.to_vec(),
        }),
        TX => Ok(ProofMessage::TxProof {
            tag,
            branches: decode_branches(body)?,
        }),
        UNAVAILABLE => Ok(ProofMessage::Unavailable { tag }),
        _ => Err(InvalidProof),
    }
}

#[cfg(test)]
mod tests;
