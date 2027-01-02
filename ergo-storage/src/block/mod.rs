//! The block file prefix and independently decodable frames.
//!
//! The state transaction decides which frames are visible. This module has
//! no global height or database handle. It checks the bytes the caller
//! pinned and never infers an identity from a file name.

pub mod catalog;
mod dictionary;
mod file;
#[cfg(test)]
mod file_tests;
mod frame;
mod range;
#[cfg(test)]
mod tests;

use std::io::Result;

use crate::invalid;
pub use dictionary::{Dictionary, MAX_DICTIONARY};
pub use file::{ActiveFile, BlockFile};
pub use frame::{
    Decoder, Encoder, Frame, Packed, Part, ReadFrame, RecoveryPlan, HEADER, MAX_FRAME, MAX_PARTS,
    MAX_RAW, MAX_STORED, MIN_FRAME,
};
pub use range::Assembly;

/// Target lengths for new writes. The decoder never consults these values.
pub const BODY_TARGET: usize = 64 * 1024;
/// Only for isolated large transaction sections in multi-height batches.
pub const LARGE_TX_TARGET: usize = 256 * 1024;
pub const PROOF_TARGET: usize = 128 * 1024;
/// Excludes the checksum table and parity.
pub const MAX_FILE_DATA: u32 = 64 * 1024 * 1024;

/// Two independently prunable streams.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Stream {
    Body = 1,
    Proof = 2,
}

impl TryFrom<u8> for Stream {
    type Error = std::io::Error;
    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Body),
            2 => Ok(Self::Proof),
            _ => Err(invalid("unknown block stream")),
        }
    }
}

impl Stream {
    /// Kind zero is reserved for untyped sections from legacy databases.
    pub fn for_kind(kind: u8) -> Result<Self> {
        match kind {
            0 | 102 | 108 => Ok(Self::Body),
            104 => Ok(Self::Proof),
            _ => Err(invalid("unknown block section kind")),
        }
    }

    pub fn target(self) -> usize {
        match self {
            Self::Body => BODY_TARGET,
            Self::Proof => PROOF_TARGET,
        }
    }

    pub fn name(self, number: u64) -> String {
        let letter = match self {
            Self::Body => 'b',
            Self::Proof => 'p',
        };
        format!("{letter}-{number:016x}.blk")
    }
}

/// The same identity is repeated on each continuation of a section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Section {
    pub id: [u8; 32],
    pub kind: u8,
    pub height: u32,
    pub length: u32,
}

#[cfg(all(test, target_os = "linux"))]
mod benchmark;
