//! Fee hints and bounded mempool batches. The two offers are independent.
//! This layer rejects duplicate byte strings. The node must still perform
//! transaction ID deduplication, ordinary validation and fee admission.

use std::collections::HashSet;

use super::{tagged, ExtensionError, ExtensionMessage, GET, TAGGED_PREFIX};
use ExtensionError::{InvalidMempool, InvalidTag};

pub const FEE_FILTER: [u8; 2] = [10, 1];
pub const MEMPOOL_SYNC: [u8; 2] = [11, 1];
pub const MAX_MEMPOOL_COUNT: u8 = 16;
pub const MAX_MEMPOOL_BYTES: u32 = 128 * 1024;
pub const MAX_MEMPOOL_TX_BYTES: usize = 96 * 1024;
pub(super) const FEE_FILTER_SIZE: usize = 2 + 8;
const REPLY: u8 = 1;
const GET_SIZE: usize = TAGGED_PREFIX + 8 + 1 + 4;
const REPLY_PREFIX: usize = TAGGED_PREFIX + 1;

pub(super) fn valid_length(op: u8, len: usize) -> bool {
    match op {
        GET => len == GET_SIZE,
        REPLY => {
            len == REPLY_PREFIX || (REPLY_PREFIX + 5..=MAX_MEMPOOL_BYTES as usize).contains(&len)
        }
        _ => false,
    }
}

fn check_limits(max_count: u8, max_bytes: u32) -> Result<(), ExtensionError> {
    if !(1..=MAX_MEMPOOL_COUNT).contains(&max_count)
        || !(REPLY_PREFIX as u32..=MAX_MEMPOOL_BYTES).contains(&max_bytes)
    {
        return Err(InvalidMempool);
    }
    Ok(())
}

pub(super) fn get(
    tag: u32,
    min_rate: u64,
    max_count: u8,
    max_bytes: u32,
) -> Result<Vec<u8>, ExtensionError> {
    check_limits(max_count, max_bytes)?;
    let mut out = tagged(MEMPOOL_SYNC, GET, tag, GET_SIZE - TAGGED_PREFIX)?;
    out.extend_from_slice(&min_rate.to_be_bytes());
    out.push(max_count);
    out.extend_from_slice(&max_bytes.to_be_bytes());
    Ok(out)
}

// Check all bounds before copying transaction bytes or allocating a frame.
fn payload_len(transactions: &[impl AsRef<[u8]>]) -> Result<usize, ExtensionError> {
    if transactions.len() > usize::from(MAX_MEMPOOL_COUNT) {
        return Err(InvalidMempool);
    }
    let mut seen = HashSet::with_capacity(transactions.len());
    let mut len = REPLY_PREFIX;
    for tx in transactions {
        let bytes = tx.as_ref();
        if !(1..=MAX_MEMPOOL_TX_BYTES).contains(&bytes.len()) {
            return Err(InvalidMempool);
        }
        len += 4 + bytes.len();
        if len > MAX_MEMPOOL_BYTES as usize || !seen.insert(bytes) {
            return Err(InvalidMempool);
        }
    }
    Ok(len)
}

pub(super) fn reply(tag: u32, transactions: &[Vec<u8>]) -> Result<Vec<u8>, ExtensionError> {
    let len = payload_len(transactions)?;
    let mut out = tagged(MEMPOOL_SYNC, REPLY, tag, len - TAGGED_PREFIX)?;
    out.push(transactions.len() as u8);
    for tx in transactions {
        out.extend_from_slice(&(tx.len() as u32).to_be_bytes());
        out.extend_from_slice(tx);
    }
    Ok(out)
}

// The outer codec has checked the operation, fixed offsets and payload cap.
pub(super) fn decode(payload: &[u8]) -> Result<ExtensionMessage, ExtensionError> {
    let tag = u32::from_be_bytes(payload[3..7].try_into().unwrap());
    if tag == 0 {
        return Err(InvalidTag);
    }
    if payload[2] == GET {
        let min_rate = u64::from_be_bytes(payload[7..15].try_into().unwrap());
        let max_count = payload[15];
        let max_bytes = u32::from_be_bytes(payload[16..].try_into().unwrap());
        check_limits(max_count, max_bytes)?;
        return Ok(ExtensionMessage::GetMempool {
            tag,
            min_rate,
            max_count,
            max_bytes,
        });
    }
    let count = payload[TAGGED_PREFIX];
    let mut rest = &payload[REPLY_PREFIX..];
    if count > MAX_MEMPOOL_COUNT || rest.len() < 5 * usize::from(count) {
        return Err(InvalidMempool);
    }
    let mut transactions = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (len, tail) = rest.split_first_chunk::<4>().ok_or(InvalidMempool)?;
        let (tx, tail) = tail
            .split_at_checked(u32::from_be_bytes(*len) as usize)
            .ok_or(InvalidMempool)?;
        transactions.push(tx);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(InvalidMempool);
    }
    payload_len(&transactions)?;
    Ok(ExtensionMessage::Mempool {
        tag,
        transactions: transactions.into_iter().map(<[u8]>::to_vec).collect(),
    })
}

#[cfg(test)]
mod tests;
