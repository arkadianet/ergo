//! Sorted runs. Leaf entries are packed in byte order. The writer and
//! inspector use the same deterministic packing rule for branch levels.

mod read;
#[cfg(test)]
mod tests;
mod write;

use super::{
    page::{Writer, BRANCH, LEAF, OVERFLOW},
    Descriptor, Header, Kind, Reader, Span, PAYLOAD,
};
use crate::{
    invalid,
    wire::{put_blob, put_var, var_len, Cursor},
};
use std::io::Result;

pub use read::{PointReader, Ranked, Records, Run};
pub use write::RunWriter;

pub const MAX_KEY: usize = 65;
pub const MAX_VALUE: usize = 16 * 1024 * 1024;
pub const INLINE: usize = 3072;
const MAX_DEPTH: usize = 32;

/// An absent value removes a previous binding. An empty value is present.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct Child {
    key: Vec<u8>,
    page: u32,
    count: u64,
}

fn common(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

fn leaf_cost(prev: &[u8], key: &[u8], code: u64) -> usize {
    // Both lengths fit in one V byte for keys of at most 65 bytes.
    let value = code.saturating_sub(1) as usize;
    2 + key.len() - common(prev, key) + var_len(code) + if value > INLINE { 4 } else { value }
}

/// Pack a level at a time. At most one first key per child page is held
/// in memory. No values or other keys are needed to write the branches.
fn branches(mut children: Vec<Child>, mut emit: impl FnMut(&[u8]) -> Result<u32>) -> Result<u32> {
    let mut depth = 1;
    while children.len() > 1 {
        if depth >= MAX_DEPTH {
            return Err(invalid("index tree too deep"));
        }
        let mut level = Vec::new();
        let mut at = 0;
        let mut bytes = Vec::with_capacity(PAYLOAD);
        while at < children.len() {
            bytes.clear();
            bytes.extend_from_slice(&[0; 2]);
            let start = at;
            let mut count = 0u64;
            while let Some(c) = children.get(at) {
                if bytes.len() + 1 + c.key.len() + 12 > PAYLOAD {
                    break;
                }
                put_blob(&mut bytes, &c.key);
                bytes.extend_from_slice(&c.page.to_le_bytes());
                bytes.extend_from_slice(&c.count.to_le_bytes());
                count = count
                    .checked_add(c.count)
                    .ok_or_else(|| invalid("index child count overflow"))?;
                at += 1;
            }
            bytes[..2].copy_from_slice(&((at - start) as u16).to_le_bytes());
            let page = emit(&bytes)?;
            level.push(Child {
                key: std::mem::take(&mut children[start].key),
                page,
                count,
            });
        }
        children = level;
        depth += 1;
    }
    Ok(children.first().map_or(0, |c| c.page))
}
