//! Catalog access through the snapshot supplied by the caller. A write
//! transaction also sees earlier sections of its own batch.

use super::*;
use redb::{Key, ReadTransaction, ReadableTable, TableDefinition, Value, WriteTransaction};

pub(super) const META: &str = "block_files";
pub(super) const FILES: TableDefinition<u64, &[u8]> = TableDefinition::new("block_files_v1");
pub(super) const FRAMES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_frames_v1");
pub(super) const BY_ID: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_by_id_v1");

pub(crate) trait Tables {
    type Table<'t, K: Key + 'static, V: Value + 'static>: ReadableTable<K, V>
    where
        Self: 't;
    fn table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<K, V>,
    ) -> Result<Option<Self::Table<'_, K, V>>>;
}

fn existing<T>(t: std::result::Result<T, redb::TableError>) -> Result<Option<T>> {
    match t {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Tables for ReadTransaction {
    type Table<'t, K: Key + 'static, V: Value + 'static> = redb::ReadOnlyTable<K, V>;
    fn table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<K, V>,
    ) -> Result<Option<Self::Table<'_, K, V>>> {
        existing(self.open_table(definition))
    }
}

impl Tables for WriteTransaction {
    type Table<'t, K: Key + 'static, V: Value + 'static> = redb::Table<'t, K, V>;
    fn table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<K, V>,
    ) -> Result<Option<Self::Table<'_, K, V>>> {
        existing(self.open_table(definition))
    }
}

pub(super) fn meta(tx: &impl Tables) -> Result<Option<Store>> {
    let Some(table) = tx.table(STATE_META)? else {
        return Ok(None);
    };
    let Some(raw) = table.get(META)? else {
        return Ok(None);
    };
    Ok(Some(decode(Store::decode(raw.value()))?))
}

pub(super) fn info(tx: &impl Tables, number: u64) -> Result<FileInfo> {
    let table = tx
        .table(FILES)?
        .ok_or_else(|| bad("missing block file catalog"))?;
    let row = table
        .get(number)?
        .ok_or_else(|| bad("missing referenced block file"))?;
    decode(FileInfo::decode(row.value()))
}

pub(super) fn by_id(tx: &impl Tables, id: &Id) -> Result<Option<ById>> {
    by_id_in(tx.table(BY_ID)?.as_ref(), id)
}

pub(super) fn by_id_in(
    table: Option<&impl ReadableTable<&'static [u8], &'static [u8]>>,
    id: &Id,
) -> Result<Option<ById>> {
    let Some(table) = table else {
        return Ok(None);
    };
    let Some(row) = table.get(id.as_slice())? else {
        return Ok(None);
    };
    Ok(Some(decode(ById::decode(*id, row.value()))?))
}

pub(super) fn put_id(tx: &WriteTransaction, id: &Id, entry: &ById) -> Result<()> {
    let bytes = decode(entry.encode())?;
    let old = tx
        .open_table(BY_ID)?
        .insert(id.as_slice(), bytes.as_slice())?
        .map(|v| decode(ById::decode(*id, v.value())))
        .transpose()?;
    if let Some(old) = old {
        references::by_id(tx, &old, false)?;
    }
    references::by_id(tx, entry, true)
}

pub(super) fn erase_id(tx: &WriteTransaction, id: &Id) -> Result<()> {
    let old = tx
        .open_table(BY_ID)?
        .remove(id.as_slice())?
        .map(|v| decode(ById::decode(*id, v.value())))
        .transpose()?;
    if let Some(entry) = old {
        references::by_id(tx, &entry, false)?;
    }
    Ok(())
}

pub(super) fn at_height(tx: &impl Tables, stream: Stream, height: u32) -> Result<Vec<Applied>> {
    at_height_in(tx.table(FRAMES)?.as_ref(), stream, height)
}

pub(super) fn at_height_in(
    rows: Option<&impl ReadableTable<&'static [u8], &'static [u8]>>,
    stream: Stream,
    height: u32,
) -> Result<Vec<Applied>> {
    let Some(rows) = rows else {
        return Ok(vec![]);
    };
    let key = Applied::seek(stream, height);
    let mut found = vec![];
    for entry in rows.range(key.as_slice()..)? {
        let (k, v) = entry?;
        let row = decode(Applied::decode(k.value(), v.value()))?;
        if row.stream != stream || row.first > height {
            break;
        }
        found.push(row);
    }
    Ok(found)
}

pub(super) fn put_applied(tx: &WriteTransaction, entry: Applied) -> Result<()> {
    let (key, value) = decode(entry.encode())?;
    if tx
        .open_table(FRAMES)?
        .insert(key.as_slice(), value.as_slice())?
        .is_some()
    {
        return Err(bad("duplicate physical applied frame"));
    }
    references::link(tx, entry.at.number, true)
}

pub(super) fn erase_applied(tx: &WriteTransaction, entry: Applied) -> Result<()> {
    let (key, expected) = decode(entry.encode())?;
    if tx
        .open_table(FRAMES)?
        .remove(key.as_slice())?
        .is_none_or(|v| v.value() != expected)
    {
        return Err(bad("applied frame changed during removal"));
    }
    references::link(tx, entry.at.number, false)
}
