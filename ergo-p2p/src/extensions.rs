//! Socket-local byte-120 negotiation and storage-independent control messages.
//! All integers are unsigned big endian except the canonical Scorex VLQ count.
//! Bulk section replies have their own bounded codec in [`crate::block_compression`].

use std::collections::HashSet;

use ergo_primitives::vlq::{decode_vlq, encode_vlq_into};

use crate::block_compression;
use crate::handshake::Handshake;
use crate::message::MAX_INV_OBJECTS;
use crate::types::ModifierTypeId;

mod addr_v2;
pub use addr_v2::{InvalidPeerAddress, PeerAddress, ADDR_V2, MAX_ADDR_V2, MAX_ADDR_V2_PAYLOAD};
mod header_ranges;
pub use header_ranges::{compress_header_page, HEADER_RANGES, MAX_HEADER_BYTES, MAX_HEADER_COUNT};
mod mempool;
pub use mempool::{
    FEE_FILTER, MAX_MEMPOOL_BYTES, MAX_MEMPOOL_COUNT, MAX_MEMPOOL_TX_BYTES, MEMPOOL_SYNC,
};
mod proofs;
pub use proofs::{
    valid_tx_proof_ids, ProofMessage, TxProofBranch, TxProofStep, MAX_BOX_PROOF_BYTES,
    MAX_PROOF_IDS, MAX_TX_PROOF_DEPTH, PROOFS,
};

pub const SECTION_DECLINES: [u8; 2] = [2, 1];
pub const HISTORY_RANGES: [u8; 2] = [3, 1];
pub const KEEPALIVE: [u8; 2] = [9, 1];
const KEEPALIVE_SIZE: usize = 2 + 1 + 8;
const GET: u8 = 0;
const DECLINE: u8 = 1;
const TAGGED_PREFIX: usize = 2 + 1 + 4;
const MAX_REASONS: usize = MAX_INV_OBJECTS.div_ceil(4);
const RANGE_COUNT: usize = 5;
const HISTORY_SIZE: usize = 2 + 4 + 32 + RANGE_COUNT * 8;
const MAX_REQUEST: usize = TAGGED_PREFIX + 1 + 2 + 32 * MAX_INV_OBJECTS;
const MAX_DECLINE: usize = TAGGED_PREFIX + MAX_REASONS;

/// The enabled pairs, or their intersection after the two handshakes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Extensions {
    pub block_compression: bool,
    pub section_declines: bool,
    pub history_ranges: bool,
    pub header_ranges: bool,
    pub proofs: bool,
    pub addr_v2: bool,
    pub keepalive: bool,
    pub fee_filter: bool,
    pub mempool_sync: bool,
}

impl Extensions {
    /// One list in canonical order, with no options in the handshake.
    pub fn offers(self) -> Vec<[u8; 2]> {
        [
            block_compression::V1,
            SECTION_DECLINES,
            HISTORY_RANGES,
            HEADER_RANGES,
            PROOFS,
            ADDR_V2,
            KEEPALIVE,
            FEE_FILTER,
            MEMPOOL_SYNC,
        ]
        .into_iter()
        .filter(|pair| self.supports(*pair))
        .collect()
    }

    pub fn supports(self, pair: [u8; 2]) -> bool {
        match pair {
            block_compression::V1 => self.block_compression,
            SECTION_DECLINES => self.section_declines,
            HISTORY_RANGES => self.history_ranges,
            HEADER_RANGES => self.header_ranges,
            PROOFS => self.proofs,
            ADDR_V2 => self.addr_v2,
            KEEPALIVE => self.keepalive,
            FEE_FILTER => self.fee_filter,
            MEMPOOL_SYNC => self.mempool_sync,
            _ => false,
        }
    }

    pub(crate) fn negotiated(local: &Handshake, remote: &Handshake) -> Self {
        let agreed = |pair| local.offers_extension(pair) && remote.offers_extension(pair);
        Self {
            block_compression: agreed(block_compression::V1),
            section_declines: agreed(SECTION_DECLINES),
            history_ranges: agreed(HISTORY_RANGES),
            header_ranges: agreed(HEADER_RANGES),
            proofs: agreed(PROOFS),
            addr_v2: agreed(ADDR_V2),
            keepalive: agreed(KEEPALIVE),
            fee_filter: agreed(FEE_FILTER),
            mempool_sync: agreed(MEMPOOL_SYNC),
        }
    }

    pub(crate) fn max_payload(self) -> usize {
        [
            (self.block_compression, block_compression::MAX_ENCODED),
            (self.section_declines, MAX_REQUEST),
            (self.history_ranges, HISTORY_SIZE),
            (self.header_ranges, header_ranges::MAX_PAYLOAD),
            (self.proofs, proofs::MAX_PAYLOAD),
            (self.addr_v2, MAX_ADDR_V2_PAYLOAD),
            (self.keepalive, KEEPALIVE_SIZE),
            (self.fee_filter, mempool::FEE_FILTER_SIZE),
            (self.mempool_sync, MAX_MEMPOOL_BYTES as usize),
        ]
        .into_iter()
        .filter_map(|(enabled, size)| enabled.then_some(size))
        .max()
        .unwrap_or(0)
    }
}

/// Called on the first three payload bytes, before admitting a large read.
pub(crate) fn valid_length(pair: [u8; 2], operation: u8, len: usize) -> bool {
    match pair {
        block_compression::V1 => block_compression::encoded_size_ok(len),
        SECTION_DECLINES => match operation {
            GET => (TAGGED_PREFIX + 1 + 1 + 32..=MAX_REQUEST).contains(&len),
            DECLINE => (TAGGED_PREFIX + 1..=MAX_DECLINE).contains(&len),
            _ => false,
        },
        HISTORY_RANGES => len == HISTORY_SIZE,
        HEADER_RANGES => header_ranges::valid_length(operation, len),
        PROOFS => proofs::valid_length(operation, len),
        ADDR_V2 => addr_v2::valid_length(operation, len),
        KEEPALIVE => matches!(operation, 0 | 1) && len == KEEPALIVE_SIZE,
        FEE_FILTER => len == mempool::FEE_FILTER_SIZE,
        MEMPOOL_SYNC => mempool::valid_length(operation, len),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum DeclineReason {
    NotFound = 1,
    Pruned = 2,
    Busy = 3,
}

/// A hint on the sender's selected chain, never evidence for chain selection.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub enum HistoryRange {
    #[default]
    Unknown,
    Empty,
    Inclusive {
        low: u32,
        high: u32,
    },
}

impl HistoryRange {
    pub fn covers(&self, height: u32) -> Option<bool> {
        match *self {
            Self::Unknown => None,
            Self::Empty => Some(false),
            Self::Inclusive { low, high } => Some(low <= height && height <= high),
        }
    }

    fn from_bounds(low: u32, high: u32, anchor: u32) -> Result<Self, ExtensionError> {
        match (low, high) {
            (0, 0) => Ok(Self::Unknown),
            (0, 1) => Ok(Self::Empty),
            _ if low > 0 && low <= high && high <= anchor => Ok(Self::Inclusive { low, high }),
            _ => Err(ExtensionError::InvalidRange),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct HistoryRanges {
    pub anchor_height: u32,
    pub anchor_id: [u8; 32],
    /// Headers, block transactions, AD proofs, extensions, snapshots.
    pub ranges: [HistoryRange; RANGE_COUNT],
}

impl HistoryRanges {
    pub fn range_for(&self, modifier_type: u8) -> HistoryRange {
        match ModifierTypeId::from_byte(modifier_type) {
            Some(ModifierTypeId::Header) => self.ranges[0],
            Some(ModifierTypeId::BlockTransactions) => self.ranges[1],
            Some(ModifierTypeId::ADProofs) => self.ranges[2],
            Some(ModifierTypeId::Extension) => self.ranges[3],
            _ => HistoryRange::Unknown,
        }
    }

    /// Snapshot discovery uses messages 76–81 and has no modifier type.
    pub fn snapshots(&self) -> HistoryRange {
        self.ranges[4]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionMessage {
    GetSections {
        tag: u32,
        modifier_type: u8,
        ids: Vec<[u8; 32]>,
    },
    Decline {
        tag: u32,
        /// Two bits per position, low bits first. The matching request
        /// supplies the exact number of positions.
        reasons: Vec<u8>,
    },
    History(HistoryRanges),
    Proof(ProofMessage),
    GetAddrV2 {
        tag: u32,
    },
    AddrV2 {
        tag: u32,
        addresses: Vec<PeerAddress>,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    /// nanoERG per KiB. Zero clears the filter.
    FeeFilter {
        min_rate: u64,
    },
    GetMempool {
        tag: u32,
        min_rate: u64,
        max_count: u8,
        /// Includes the entire reply payload, starting with the pair.
        max_bytes: u32,
    },
    /// Opaque until the node checks the live request and its tighter limits.
    Mempool {
        tag: u32,
        transactions: Vec<Vec<u8>>,
    },
    GetHeaders {
        tag: u32,
        after: [u8; 32],
        limit: u16,
    },
    Headers {
        tag: u32,
        headers: Vec<Vec<u8>>,
    },
    /// Opaque until the node has matched this socket and tag to a live
    /// request and reserved work for its limit.
    CompressedHeaders {
        tag: u32,
        original_len: u32,
        frame: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExtensionError {
    #[error("invalid control message prefix or length")]
    InvalidEnvelope,
    #[error("zero request tag")]
    InvalidTag,
    #[error("invalid typed section list")]
    InvalidRequest,
    #[error("invalid section decline mask")]
    InvalidDecline,
    #[error("invalid history anchor or range")]
    InvalidRange,
    #[error("invalid header range request or reply")]
    InvalidHeaders,
    #[error("invalid proof request or reply")]
    InvalidProof,
    #[error("invalid AddrV2 address list")]
    InvalidAddresses,
    #[error("zero keepalive nonce")]
    InvalidNonce,
    #[error("invalid mempool request or reply")]
    InvalidMempool,
}

fn check_request(modifier_type: u8, ids: &[[u8; 32]]) -> Result<(), ExtensionError> {
    if !ModifierTypeId::is_block_body_section(modifier_type)
        || !(1..=MAX_INV_OBJECTS).contains(&ids.len())
    {
        return Err(ExtensionError::InvalidRequest);
    }
    let mut seen = HashSet::with_capacity(ids.len());
    if !ids.iter().all(|id| seen.insert(id)) {
        return Err(ExtensionError::InvalidRequest);
    }
    Ok(())
}

fn check_reasons(reasons: &[u8]) -> Result<(), ExtensionError> {
    if !(1..=MAX_REASONS).contains(&reasons.len()) || reasons.iter().all(|&b| b == 0) {
        return Err(ExtensionError::InvalidDecline);
    }
    Ok(())
}

fn check_anchor(height: u32) -> Result<(), ExtensionError> {
    if !(1..=i32::MAX as u32).contains(&height) {
        return Err(ExtensionError::InvalidRange);
    }
    Ok(())
}

fn tagged(pair: [u8; 2], op: u8, tag: u32, size: usize) -> Result<Vec<u8>, ExtensionError> {
    if tag == 0 {
        return Err(ExtensionError::InvalidTag);
    }
    let mut out = Vec::with_capacity(TAGGED_PREFIX + size);
    out.extend_from_slice(&pair);
    out.push(op);
    out.extend_from_slice(&tag.to_be_bytes());
    Ok(out)
}

impl ExtensionMessage {
    /// Build one decline for the entire original request. A zero position
    /// carries no assertion about delivery.
    pub fn declined(tag: u32, reasons: &[Option<DeclineReason>]) -> Result<Self, ExtensionError> {
        if tag == 0 {
            return Err(ExtensionError::InvalidTag);
        }
        if !(1..=MAX_INV_OBJECTS).contains(&reasons.len()) {
            return Err(ExtensionError::InvalidDecline);
        }
        let mut packed = vec![0; reasons.len().div_ceil(4)];
        for (i, reason) in reasons.iter().enumerate() {
            if let Some(reason) = reason {
                packed[i / 4] |= (*reason as u8) << (2 * (i % 4));
            }
        }
        check_reasons(&packed)?;
        Ok(Self::Decline {
            tag,
            reasons: packed,
        })
    }

    /// Validate length and padding against the *original* request before
    /// acting on any position, including after partial success.
    pub fn unpack_decline(
        reasons: &[u8],
        count: usize,
    ) -> Result<Vec<Option<DeclineReason>>, ExtensionError> {
        check_reasons(reasons)?;
        if !(1..=MAX_INV_OBJECTS).contains(&count)
            || reasons.len() != count.div_ceil(4)
            || (!count.is_multiple_of(4) && reasons[count / 4] >> (2 * (count % 4)) != 0)
        {
            return Err(ExtensionError::InvalidDecline);
        }
        Ok((0..count)
            .map(|i| match (reasons[i / 4] >> (2 * (i % 4))) & 3 {
                1 => Some(DeclineReason::NotFound),
                2 => Some(DeclineReason::Pruned),
                3 => Some(DeclineReason::Busy),
                _ => None,
            })
            .collect())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ExtensionError> {
        match self {
            Self::GetSections {
                tag,
                modifier_type,
                ids,
            } => {
                check_request(*modifier_type, ids)?;
                let mut out = tagged(SECTION_DECLINES, GET, *tag, 1 + 2 + 32 * ids.len())?;
                out.push(*modifier_type);
                encode_vlq_into(ids.len() as u64, &mut out);
                out.extend_from_slice(ids.as_flattened());
                Ok(out)
            }
            Self::Decline { tag, reasons } => {
                check_reasons(reasons)?;
                let mut out = tagged(SECTION_DECLINES, DECLINE, *tag, reasons.len())?;
                out.extend_from_slice(reasons);
                Ok(out)
            }
            Self::Proof(message) => message.encode(),
            Self::GetAddrV2 { tag } => tagged(ADDR_V2, GET, *tag, 0),
            Self::AddrV2 { tag, addresses } => addr_v2::reply(*tag, addresses),
            Self::FeeFilter { min_rate } => {
                let mut out = Vec::with_capacity(mempool::FEE_FILTER_SIZE);
                out.extend_from_slice(&FEE_FILTER);
                out.extend_from_slice(&min_rate.to_be_bytes());
                Ok(out)
            }
            Self::GetMempool {
                tag,
                min_rate,
                max_count,
                max_bytes,
            } => mempool::get(*tag, *min_rate, *max_count, *max_bytes),
            Self::Mempool { tag, transactions } => mempool::reply(*tag, transactions),
            Self::Ping { nonce } | Self::Pong { nonce } => {
                if *nonce == 0 {
                    return Err(ExtensionError::InvalidNonce);
                }
                let mut out = Vec::with_capacity(KEEPALIVE_SIZE);
                out.extend_from_slice(&KEEPALIVE);
                out.push(u8::from(matches!(self, Self::Pong { .. })));
                out.extend_from_slice(&nonce.to_be_bytes());
                Ok(out)
            }
            Self::GetHeaders { tag, after, limit } => header_ranges::get(*tag, after, *limit),
            Self::Headers { tag, headers } => header_ranges::plain(*tag, headers),
            Self::CompressedHeaders {
                tag,
                original_len,
                frame,
            } => header_ranges::compressed(*tag, *original_len, frame),
            Self::History(history) => {
                check_anchor(history.anchor_height)?;
                let mut out = Vec::with_capacity(HISTORY_SIZE);
                out.extend_from_slice(&HISTORY_RANGES);
                out.extend_from_slice(&history.anchor_height.to_be_bytes());
                out.extend_from_slice(&history.anchor_id);
                for range in history.ranges {
                    let (low, high) = match range {
                        HistoryRange::Unknown => (0, 0),
                        HistoryRange::Empty => (0, 1),
                        HistoryRange::Inclusive { low, high } => (low, high),
                    };
                    if HistoryRange::from_bounds(low, high, history.anchor_height)? != range {
                        return Err(ExtensionError::InvalidRange);
                    }
                    out.extend_from_slice(&low.to_be_bytes());
                    out.extend_from_slice(&high.to_be_bytes());
                }
                Ok(out)
            }
        }
    }

    /// Parse a checksum-verified control payload, including its pair.
    /// The socket enforces negotiation independently of this codec.
    pub fn decode(payload: &[u8]) -> Result<Self, ExtensionError> {
        let &[id, version, op, ..] = payload else {
            return Err(ExtensionError::InvalidEnvelope);
        };
        let pair = [id, version];
        if !valid_length(pair, op, payload.len()) {
            return Err(ExtensionError::InvalidEnvelope);
        }
        // The pair-specific length check above covers all fixed offsets.
        match pair {
            SECTION_DECLINES => {
                let tag = u32::from_be_bytes(payload[3..7].try_into().unwrap());
                if tag == 0 {
                    return Err(ExtensionError::InvalidTag);
                }
                if op == DECLINE {
                    let reasons = &payload[TAGGED_PREFIX..];
                    check_reasons(reasons)?;
                    return Ok(Self::Decline {
                        tag,
                        reasons: reasons.to_vec(),
                    });
                }
                let modifier_type = payload[7];
                let (count, used) =
                    decode_vlq(&payload[8..]).map_err(|_| ExtensionError::InvalidRequest)?;
                if !(1..=MAX_INV_OBJECTS as u64).contains(&count)
                    || used != if count < 128 { 1 } else { 2 }
                {
                    return Err(ExtensionError::InvalidRequest);
                }
                let (ids, tail) = payload[8 + used..].as_chunks::<32>();
                if !tail.is_empty() || ids.len() != count as usize {
                    return Err(ExtensionError::InvalidRequest);
                }
                check_request(modifier_type, ids)?;
                Ok(Self::GetSections {
                    tag,
                    modifier_type,
                    ids: ids.to_vec(),
                })
            }
            HEADER_RANGES => header_ranges::decode(payload),
            PROOFS => proofs::decode(payload).map(Self::Proof),
            ADDR_V2 => addr_v2::decode(payload),
            FEE_FILTER => Ok(Self::FeeFilter {
                min_rate: u64::from_be_bytes(payload[2..].try_into().unwrap()),
            }),
            MEMPOOL_SYNC => mempool::decode(payload),
            KEEPALIVE => {
                let nonce = u64::from_be_bytes(payload[3..].try_into().unwrap());
                if nonce == 0 {
                    return Err(ExtensionError::InvalidNonce);
                }
                Ok(if op == 0 {
                    Self::Ping { nonce }
                } else {
                    Self::Pong { nonce }
                })
            }
            HISTORY_RANGES => {
                let anchor_height = u32::from_be_bytes(payload[2..6].try_into().unwrap());
                check_anchor(anchor_height)?;
                let anchor_id = payload[6..38].try_into().unwrap();
                let mut ranges = [HistoryRange::Unknown; RANGE_COUNT];
                for (range, bytes) in ranges.iter_mut().zip(payload[38..].as_chunks::<8>().0) {
                    let low = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                    let high = u32::from_be_bytes(bytes[4..].try_into().unwrap());
                    *range = HistoryRange::from_bounds(low, high, anchor_height)?;
                }
                Ok(Self::History(HistoryRanges {
                    anchor_height,
                    anchor_id,
                    ranges,
                }))
            }
            _ => Err(ExtensionError::InvalidEnvelope),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{serialize_frame, MessageFrame, MAINNET_MAGIC};
    use crate::message::CODE_P2P_EXTENSION;
    use DeclineReason::{Busy, NotFound, Pruned};
    use HistoryRange::{Empty, Inclusive, Unknown};

    #[test]
    fn keepalive_frames_use_a_nonzero_big_endian_nonce_and_exact_length() {
        let nonce = 0x0102_0304_0506_0708;
        for (msg, expected) in [
            (
                ExtensionMessage::Ping { nonce },
                "01000204780000000bc1cf2b4e0901000102030405060708",
            ),
            (
                ExtensionMessage::Pong { nonce },
                "01000204780000000b0d1772160901010102030405060708",
            ),
        ] {
            let mut frame = MessageFrame {
                code: CODE_P2P_EXTENSION,
                payload: msg.encode().unwrap(),
            };
            assert_eq!(
                hex::encode(serialize_frame(&MAINNET_MAGIC, &frame)),
                expected
            );
            assert_eq!(ExtensionMessage::decode(&frame.payload), Ok(msg));
            assert!(ExtensionMessage::decode(&frame.payload[..10]).is_err());
            frame.payload[3..].fill(0);
            assert_eq!(
                ExtensionMessage::decode(&frame.payload),
                Err(ExtensionError::InvalidNonce)
            );
        }
        for msg in [
            ExtensionMessage::Ping { nonce: 0 },
            ExtensionMessage::Pong { nonce: 0 },
        ] {
            assert_eq!(msg.encode(), Err(ExtensionError::InvalidNonce));
        }
    }

    fn request(n: usize) -> ExtensionMessage {
        ExtensionMessage::GetSections {
            tag: u32::MAX,
            modifier_type: 104,
            ids: (0..n)
                .map(|i| {
                    let mut id = [0; 32];
                    id[..4].copy_from_slice(&(i as u32).to_be_bytes());
                    id
                })
                .collect(),
        }
    }

    fn history() -> HistoryRanges {
        let body = Inclusive {
            low: 180_001,
            high: 200_000,
        };
        HistoryRanges {
            anchor_height: 200_000,
            anchor_id: [0x11; 32],
            ranges: [
                Inclusive {
                    low: 1,
                    high: 200_000,
                },
                body,
                Empty,
                body,
                Inclusive {
                    low: 156_671,
                    high: 156_671,
                },
            ],
        }
    }

    #[test]
    fn draft_mainnet_control_vectors() {
        let vectors = [
            (
                ExtensionMessage::GetSections {
                    tag: 7,
                    modifier_type: 102,
                    ids: vec![[0xaa; 32], [0xbb; 32], [0xcc; 32]],
                },
                concat!(
                    "01000204780000006931ee23ca020100000000076603",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                ),
            ),
            (
                ExtensionMessage::declined(7, &[None, Some(Pruned), None]).unwrap(),
                "0100020478000000080f2595a70201010000000708",
            ),
            (
                ExtensionMessage::declined(7, &[Some(NotFound), Some(Pruned), Some(Busy)]).unwrap(),
                "010002047800000008a36e54300201010000000739",
            ),
            (
                ExtensionMessage::History(history()),
                concat!(
                    "01000204780000004e8ee27ea9030100030d40",
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    "0000000100030d400002bf2100030d400000000000000001",
                    "0002bf2100030d40000263ff000263ff"
                ),
            ),
        ];
        for (msg, wire) in vectors {
            let frame = MessageFrame {
                code: CODE_P2P_EXTENSION,
                payload: msg.encode().unwrap(),
            };
            assert_eq!(hex::encode(serialize_frame(&MAINNET_MAGIC, &frame)), wire);
            assert_eq!(ExtensionMessage::decode(&frame.payload), Ok(msg));
        }
    }

    #[test]
    fn strict_get_requires_canonical_count_unique_body_ids_and_full_consumption() {
        for n in [1, 127, 128, 399, 400] {
            let msg = request(n);
            let mut bytes = msg.encode().unwrap();
            assert_eq!(ExtensionMessage::decode(&bytes), Ok(msg));
            assert!(ExtensionMessage::decode(&bytes[..bytes.len() - 1]).is_err());
            bytes.push(0);
            assert!(ExtensionMessage::decode(&bytes).is_err());
        }
        let max = request(400).encode().unwrap();
        assert_eq!(max.len(), 12_810);
        assert_eq!(&max[8..10], &[0x90, 3]);
        for n in [0, 401] {
            assert!(request(n).encode().is_err());
        }
        let mut wire = request(2).encode().unwrap();
        for (pos, value) in [
            (0, 1),
            (1, 2),
            (2, 2),
            (7, 2),
            (7, 101),
            (7, 111),
            (8, 0),
            (8, 1),
            (8, 3),
        ] {
            let mut bad = wire.clone();
            bad[pos] = value;
            assert!(ExtensionMessage::decode(&bad).is_err());
        }
        for count in [&[0x82, 0][..], &[0x91, 3], &[0xff; 10]] {
            let mut bad = wire.clone();
            bad.splice(8..9, count.iter().copied());
            assert!(ExtensionMessage::decode(&bad).is_err());
        }
        wire[3..7].fill(0);
        assert!(ExtensionMessage::decode(&wire).is_err());
        wire[6] = 1;
        wire.copy_within(9..41, 41);
        assert!(ExtensionMessage::decode(&wire).is_err());
    }

    #[test]
    fn reasons_are_bounded_and_padding_is_checked_before_using_any_position() {
        for n in 1..=400 {
            let list = (0..n)
                .map(|i| [Some(Busy), Some(Pruned), Some(NotFound), None][i % 4])
                .collect::<Vec<_>>();
            let msg = ExtensionMessage::declined(7, &list).unwrap();
            let wire = msg.encode().unwrap();
            assert!(wire.len() <= 107);
            let ExtensionMessage::Decline { reasons, .. } =
                ExtensionMessage::decode(&wire).unwrap()
            else {
                panic!("expected decline");
            };
            assert_eq!(ExtensionMessage::unpack_decline(&reasons, n), Ok(list));
        }
        for (packed, count) in [
            (&[0][..], 1),
            (&[1], 0),
            (&[1], 5),
            (&[1, 0], 4),
            (&[9], 1),
            (&[0x41], 3),
            (&[1; 101], 401),
        ] {
            assert!(ExtensionMessage::unpack_decline(packed, count).is_err());
        }
        for invalid in [vec![], vec![None; 4], vec![Some(Busy); 401]] {
            assert!(ExtensionMessage::declined(1, &invalid).is_err());
        }
        assert!(ExtensionMessage::declined(0, &[Some(Busy)]).is_err());
        for mut wire in [vec![2, 1, 1, 0, 0, 0, 0, 1], vec![2, 1, 1, 0, 0, 0, 1, 0]] {
            assert!(ExtensionMessage::decode(&wire).is_err());
            wire.resize(108, 1);
            assert!(ExtensionMessage::decode(&wire).is_err());
        }
    }

    #[test]
    fn ranges_are_signed_scala_heights_with_distinct_sentinels() {
        let mut ranges = history();
        assert_eq!(ranges.range_for(101).covers(1), Some(true));
        assert_eq!(ranges.range_for(102).covers(180_000), Some(false));
        assert_eq!(ranges.range_for(108).covers(180_001), Some(true));
        assert_eq!(ranges.range_for(104), Empty);
        assert_eq!(ranges.range_for(2), Unknown);
        assert_eq!(ranges.snapshots().covers(156_671), Some(true));
        ranges.ranges[4] = Unknown;
        let msg = ExtensionMessage::History(ranges);
        let mut bytes = msg.encode().unwrap();
        assert_eq!(ExtensionMessage::decode(&bytes), Ok(msg));
        for (low, high) in [(0u32, 2u32), (2, 1), (1, 200_001), (200_001, 200_001)] {
            bytes[70..74].copy_from_slice(&low.to_be_bytes());
            bytes[74..].copy_from_slice(&high.to_be_bytes());
            assert!(ExtensionMessage::decode(&bytes).is_err());
        }
        bytes[70..].fill(0);
        for anchor in [0u32, 1 << 31, u32::MAX] {
            bytes[2..6].copy_from_slice(&anchor.to_be_bytes());
            assert!(ExtensionMessage::decode(&bytes).is_err());
        }
        bytes[2..6].copy_from_slice(&(i32::MAX as u32).to_be_bytes());
        assert!(ExtensionMessage::decode(&bytes).is_ok());
        assert!(ExtensionMessage::decode(&bytes[..77]).is_err());
        bytes.push(0);
        assert!(ExtensionMessage::decode(&bytes).is_err());
        ranges.ranges[4] = Inclusive { low: 0, high: 1 };
        assert!(ExtensionMessage::History(ranges).encode().is_err());
    }
}
