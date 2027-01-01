//! Derived index over applied blocks. A block is checked against its header
//! and its predecessor before it can add a layer. Files contain only the
//! sealed prefix. A reader may retain the old prefix and its layers.
mod apply;
mod block;
mod changes;
mod feed;
mod follow;
mod history;
mod lists;
mod live;
mod lookup;
mod merge;
mod query;
mod records;
pub mod rows;
mod seal;
mod service;
mod source;
mod spill;
mod transactions;
pub mod upgrade;
mod window;

pub use ergo_storage::index::{published_bytes, Anchor};
use std::io::{self, Result};

pub use apply::{output_record, project, Layer};
pub use block::{inspect_transaction, Applied};
pub use feed::{Feed, FeedCounts, Wire};
pub use follow::{Follower, Publication, Step};
pub use lists::{List, Numbers, Selection};
pub use lookup::{Body, InputLocation, Lookup, OutputLocation, TransactionLocation};
pub use query::Queries;
pub use seal::{Index, Merge, Merged, Prefix, View};
pub use service::Service;
pub use source::{Chain, Offline, Piece, Snapshot};
pub use window::Window;

pub type Id = [u8; 32];

/// The exact continuation of a prefix, including its global numbering.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct Tip {
    pub anchor: Anchor,
    pub next_tx: u64,
    pub next_box: u64,
}

/// Read the newest live value. History is written once and never needed
/// to apply a transaction. An I/O failure must never look like absence.
pub trait Live {
    fn live(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
}

/// The empty prefix before the first applied block.
pub struct Empty;

impl Live for Empty {
    fn live(&self, _key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn decode(error: impl std::fmt::Display) -> io::Error {
    invalid(error.to_string())
}

#[cfg(test)]
mod tests;

/// Keep the configured index volume, including when it is a custom path.
pub fn directory(database: &std::path::Path) -> std::path::PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".files");
    name.into()
}
