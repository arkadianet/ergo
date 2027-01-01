//! The snapshot joins a visible applied branch with a conservative
//! durability boundary. A moving best-header chain never supplies IDs.
use super::{decode, invalid, Anchor, Id, Wire};
use ergo_ser::{
    header::read_header,
    modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS},
};
use ergo_state::{reader::ChainStoreReader, store::CommittedSnapshot};
use ergo_storage::hash;
use std::io::{Error, Result};

/// An exact subrange in the original transactions section.
#[derive(Clone, Debug)]
pub struct Piece {
    pub block: Anchor,
    pub bytes: std::ops::Range<u32>,
}

pub trait Snapshot {
    fn tip(&self) -> Anchor;
    fn headers(&self) -> u32;
    fn durable(&self) -> Anchor;
    fn applied(&self, height: u32) -> Result<Option<Id>>;
    /// Also usable on displaced blocks while observing rollback.
    fn block(&self, at: Anchor) -> Result<Wire>;

    /// A reader over a legacy store can coalesce work by block.
    /// A file-backed store can resolve the same requests by frame.
    fn pieces(&self, ranges: &[Piece]) -> Result<Vec<Vec<u8>>> {
        let mut groups = std::collections::BTreeMap::<_, Vec<usize>>::new();
        for (i, r) in ranges.iter().enumerate() {
            groups
                .entry((r.block.height, r.block.head))
                .or_default()
                .push(i);
        }
        let mut result = vec![Vec::new(); ranges.len()];
        for ((height, head), requested) in groups {
            let block = self.block(Anchor { height, head })?;
            for i in requested {
                let span = &ranges[i].bytes;
                result[i] = block
                    .transactions
                    .get(span.start as usize..span.end as usize)
                    .ok_or_else(|| invalid("range outside applied transaction bytes"))?
                    .to_vec();
            }
        }
        Ok(result)
    }

    fn contains(&self, at: Anchor) -> Result<bool> {
        if at.height == 0 {
            return Ok(at == Anchor::default());
        }
        Ok(at.height <= self.tip().height && self.applied(at.height)? == Some(at.head))
    }
}

/// One pinned state transaction for the complete operation. The state
/// reader pins the corresponding physical block files before opening it.
pub struct Chain {
    pub(super) view: Option<CommittedSnapshot>,
    durable: Anchor,
}

impl Chain {
    pub fn open(reader: &ChainStoreReader) -> Result<Self> {
        // Read the durable identity first. If a rollback intervened, the
        // following transaction will expose the mismatch. Retry on the
        // next poll without flushing the state.
        let durable = reader
            .durable_applied_tip()
            .map_or_else(Anchor::default, |(height, head)| Anchor { height, head });
        let view = reader.committed_snapshot().map_err(Error::other)?;
        let chain = Self { view, durable };
        if !chain.contains(durable)? {
            return Err(Error::new(
                std::io::ErrorKind::WouldBlock,
                "durable branch changed while opening index snapshot",
            ));
        }
        Ok(chain)
    }

    pub fn state(&self) -> Result<&CommittedSnapshot> {
        self.view
            .as_ref()
            .ok_or_else(|| invalid("missing applied state"))
    }
}

impl Snapshot for Chain {
    fn tip(&self) -> Anchor {
        self.view.as_ref().map_or_else(Anchor::default, |v| Anchor {
            height: v.best_full_block_height(),
            head: v.best_full_block_id(),
        })
    }

    fn headers(&self) -> u32 {
        self.view
            .as_ref()
            .map_or(0, CommittedSnapshot::best_header_height)
    }

    fn durable(&self) -> Anchor {
        self.durable
    }

    fn applied(&self, height: u32) -> Result<Option<Id>> {
        if height == 0 {
            return Ok(Some([0; 32]));
        }
        if height > self.tip().height {
            return Ok(None);
        }
        self.state()?
            .applied_header_id_at_height(height)
            .map_err(Error::other)
    }

    fn block(&self, at: Anchor) -> Result<Wire> {
        let view = self.state()?;
        let header = view
            .get_header_bytes(&at.head)
            .map_err(Error::other)?
            .ok_or_else(|| invalid("missing applied block header"))?;
        let id = transactions_id(&header, at)?;
        let transactions = view
            .block_section(&id)
            .map_err(Error::other)?
            .ok_or_else(|| invalid("missing applied transactions section"))?;
        Ok(Wire {
            header,
            transactions,
        })
    }
}

fn transactions_id(header: &[u8], at: Anchor) -> Result<Id> {
    if hash(header) != at.head {
        return Err(invalid("stored header disagrees with its ID"));
    }
    let parsed =
        read_header(&mut ergo_primitives::reader::VlqReader::new(header)).map_err(decode)?;
    if parsed.height != at.height {
        return Err(invalid("stored header disagrees with applied height"));
    }
    Ok(compute_section_id(
        TYPE_BLOCK_TRANSACTIONS,
        &at.head,
        parsed.transactions_root.as_bytes(),
    ))
}

/// For use only while the caller owns the stopped chain store exclusively.
pub struct Offline<'a> {
    reader: &'a ChainStoreReader,
    at: Anchor,
}

impl<'a> Offline<'a> {
    pub fn new(reader: &'a ChainStoreReader) -> Result<Self> {
        let (height, head) = reader
            .committed_tip()
            .map_err(Error::other)?
            .ok_or_else(|| invalid("missing applied state"))?;
        Ok(Self {
            reader,
            at: Anchor { height, head },
        })
    }
}

impl Snapshot for Offline<'_> {
    fn tip(&self) -> Anchor {
        self.at
    }
    fn headers(&self) -> u32 {
        self.at.height
    }
    fn durable(&self) -> Anchor {
        self.at
    }
    fn applied(&self, height: u32) -> Result<Option<Id>> {
        if height == 0 {
            return Ok(Some([0; 32]));
        }
        self.reader
            .applied_header_id_at_height(height)
            .map_err(Error::other)
    }
    fn block(&self, at: Anchor) -> Result<Wire> {
        let header = self
            .reader
            .get_header(&at.head)
            .map_err(Error::other)?
            .ok_or_else(|| invalid("missing offline block header"))?;
        let id = transactions_id(&header, at)?;
        let transactions = self
            .reader
            .get_block_section(&id)
            .map_err(Error::other)?
            .ok_or_else(|| invalid("missing offline block transactions"))?;
        Ok(Wire {
            header,
            transactions,
        })
    }
}
