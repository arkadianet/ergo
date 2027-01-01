//! Offline replacement of the state database. The previous file remains
//! a read-only source until every section has a durable replacement.
use super::*;
use crate::store::sections::BLOCK_SECTIONS;
use redb::{ReadTransaction, ReadableTableMetadata, TableDefinition};

mod convert;
mod copy;
mod receipts;
mod rows;
pub use convert::{Converter, Progress, Stage};
mod swap;
pub(crate) use swap::require_settled;
pub use swap::{recover, split, Phase};

#[cfg(test)]
mod tests;

const UPGRADE: TableDefinition<&str, &[u8]> = TableDefinition::new("block_source_v1");
const PENDING: &str = "pending";
const NONCE: &str = "block_source_id";
const CACHE: usize = 48 << 20;
const MAGIC: &[u8; 8] = b"ERGSRC01";

/// The same checked record identifies the source during the swap and
/// after the node begins writing the smaller database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Origin {
    nonce: [u8; 16],
    store: [u8; 16],
    sections: u64,
    height: u32,
    head: Id,
}

impl Origin {
    const LEN: usize = 8 + 16 + 16 + 8 + 4 + 32 + 32;

    fn for_tx(tx: &ReadTransaction) -> Result<Self> {
        let nonce = tx
            .open_table(STATE_META)?
            .get(NONCE)?
            .ok_or_else(|| bad("missing original block database nonce"))?
            .value()
            .try_into()
            .map_err(|_| bad("invalid block database nonce"))?;
        let store = catalog::meta(tx)?
            .ok_or_else(|| bad("missing block store identity"))?
            .id;
        let sections = tx.open_table(BLOCK_SECTIONS)?.len()?;
        let (height, head) = crate::reader::committed_tip_in(tx)?.unwrap_or_default();
        Ok(Self {
            nonce,
            store,
            sections,
            height,
            head,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.store);
        bytes.extend_from_slice(&self.sections.to_le_bytes());
        bytes.extend_from_slice(&self.height.to_le_bytes());
        bytes.extend_from_slice(&self.head);
        bytes.extend_from_slice(&hash(&bytes));
        bytes
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::LEN
            || !bytes.starts_with(MAGIC)
            || hash(&bytes[..Self::LEN - 32]) != bytes[Self::LEN - 32..]
        {
            return Err(bad("invalid block upgrade identity"));
        }
        let mut c = ergo_storage::wire::Cursor::new(&bytes[8..Self::LEN - 32]);
        let origin = Self {
            nonce: decode(c.array())?,
            store: decode(c.array())?,
            sections: u64::from_le_bytes(decode(c.array())?),
            height: u32::from_le_bytes(decode(c.array())?),
            head: decode(c.array())?,
        };
        decode(c.end())?;
        Ok(origin)
    }

    fn previous(&self, path: &Path) -> PathBuf {
        path.with_file_name(format!("old-blocks-{}.redb", hex::encode(self.nonce)))
    }

    fn check(&self, tx: &ReadTransaction) -> Result<()> {
        if Self::for_tx(tx)? != *self || has_source(tx)? {
            return Err(bad("previous block database does not match the upgrade"));
        }
        Ok(())
    }
}

fn pending(tx: &impl Tables) -> Result<Option<Origin>> {
    let Some(t) = tx.table(UPGRADE)? else {
        return Ok(None);
    };
    let row = t.get(PENDING)?;
    row.map(|v| Origin::parse(v.value())).transpose()
}

pub(super) fn has_source(tx: &impl Tables) -> Result<bool> {
    Ok(pending(tx)?.is_some())
}

/// The read transaction and its database share one lifetime. A missing
/// source is a startup error, even if the requested section is at the tip.
pub(super) struct Source {
    tx: ReadTransaction,
    _database: redb::ReadOnlyDatabase,
}

impl Source {
    pub(super) fn open(tx: &ReadTransaction, path: &Path) -> Result<Option<Arc<Self>>> {
        let Some(origin) = pending(tx)? else {
            return Ok(None);
        };
        if catalog::meta(tx)?.is_none_or(|m| m.id != origin.store) {
            return Err(bad("block store disagrees with attached source"));
        }
        let previous = origin.previous(path);
        if !swap::regular(&previous)? {
            return Err(bad(&format!(
                "required block source is missing at {}",
                previous.display()
            )));
        }
        let database = Database::builder()
            .set_cache_size(CACHE)
            .open_read_only(&previous)?;
        let tx = database.begin_read()?;
        origin.check(&tx)?;
        Ok(Some(Arc::new(Self {
            tx,
            _database: database,
        })))
    }
}

impl BlockFiles {
    fn source(&self) -> Option<Arc<Source>> {
        self.source
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn previous(&self, id: &Id) -> Result<Option<Vec<u8>>> {
        let Some(source) = self.source() else {
            return Ok(None);
        };
        let table = source.tx.open_table(BLOCK_SECTIONS)?;
        Ok(table.get(id.as_slice())?.map(|v| v.value().to_vec()))
    }

    pub(crate) fn previously_present(&self, id: &Id) -> Result<bool> {
        let Some(source) = self.source() else {
            return Ok(false);
        };
        let table = source.tx.open_table(BLOCK_SECTIONS)?;
        Ok(table.get(id.as_slice())?.is_some())
    }
}
