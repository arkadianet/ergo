//! The optional index owns immutable, content-addressed files. A manifest
//! names a complete generation. Higher layers decide which applied blocks
//! are durable and old enough to seal.

mod directory;
#[cfg(test)]
mod directory_tests;
mod manifest;
mod page;
pub mod positions;
pub mod run;
mod store;
#[cfg(test)]
mod store_tests;
pub use directory::{Directory, DirectoryWriter, Located};
pub use manifest::{Anchor, Manifest, MAX_MANIFEST};
pub use page::{Header, Reader, PAYLOAD};
pub use store::{published_bytes, Generation, Store};

use crate::{invalid, seal::Seal};
use std::io::Result;

/// Each directory spans one full, aligned group.
pub const GROUP: u32 = 512;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum Kind {
    Directory = 1,
    Run = 2,
}

impl TryFrom<u8> for Kind {
    type Error = std::io::Error;
    fn try_from(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Self::Directory),
            2 => Ok(Self::Run),
            _ => Err(invalid("unknown index file kind")),
        }
    }
}

/// A file interval, inclusive, and its contribution to the global numbering.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Span {
    pub first: u32,
    pub last: u32,
    pub head: [u8; 32],
    pub first_tx: u64,
    pub tx_count: u64,
    pub first_box: u64,
    pub box_count: u64,
}

impl Span {
    pub fn next_tx(self) -> Result<u64> {
        self.first_tx
            .checked_add(self.tx_count)
            .ok_or_else(|| invalid("transaction number overflow"))
    }

    pub fn next_box(self) -> Result<u64> {
        self.first_box
            .checked_add(self.box_count)
            .ok_or_else(|| invalid("box number overflow"))
    }

    /// Combine adjacent spans. A production manifest also requires the
    /// resulting interval to be an aligned multiple of a full group.
    pub fn join(self, right: Self) -> Result<Self> {
        self.check()?;
        right.check()?;
        if self.last.checked_add(1) != Some(right.first)
            || self.next_tx()? != right.first_tx
            || self.next_box()? != right.first_box
        {
            return Err(invalid("discontinuous index spans"));
        }
        Ok(Self {
            last: right.last,
            head: right.head,
            tx_count: right.next_tx()? - self.first_tx,
            box_count: right.next_box()? - self.first_box,
            ..self
        })
    }

    fn check(self) -> Result<()> {
        if self.first == 0 || self.last < self.first {
            return Err(invalid("invalid index height interval"));
        }
        self.next_tx()?;
        self.next_box()?;
        Ok(())
    }
}

/// The externally published descriptor of a protected file.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct Descriptor {
    pub kind: Kind,
    pub first: u32,
    pub last: u32,
    pub seal: Seal,
}

impl Descriptor {
    pub fn name(self) -> String {
        let prefix = match self.kind {
            Kind::Directory => 'd',
            Kind::Run => 'r',
        };
        format!("{prefix}-{}.idx", hex::encode(self.seal.hash()))
    }

    fn check(self, group: u32) -> Result<()> {
        if self.first == 0 || self.last < self.first {
            return Err(invalid("invalid index file interval"));
        }
        let width = self.last - self.first + 1;
        if group == 0
            || !(self.first - 1).is_multiple_of(width)
            || !width.is_multiple_of(group)
            || !(width / group).is_power_of_two()
            || (self.kind == Kind::Directory && width != group)
        {
            return Err(invalid("unaligned index file interval"));
        }
        Ok(())
    }
}
