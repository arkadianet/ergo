//! Recover space from the known, derived table index under the node's
//! data directory lock. No table index writer is started after this point.
//! Once unlink is durable, absence also selects a file rebuild on restart.
use super::{invalid, Anchor, Id};
use ergo_storage::{fs, hash};
use redb::{Database, ReadableDatabase, ReadableTableMetadata, TableDefinition, TableHandle};
use std::{
    fs::{File, Metadata},
    io::{Error, ErrorKind, Result},
    path::{Path, PathBuf},
};

/// Last table format recognized by the pre-upgrade checks.
pub const TABLE_SCHEMA: u32 = 4;

const MAGIC: &[u8; 8] = b"ERGBLD01";
const RECORD: usize = 8 + 32 + 36 + 36 + 32;
const BYTES: &[&str] = &[
    "indexed_box",
    "indexed_tx",
    "indexed_address",
    "indexed_template",
    "indexed_token",
    "numeric_box",
    "numeric_tx",
    "segments",
    "template_segments",
    "token_segments",
];

fn regular(path: &Path) -> Result<Option<Metadata>> {
    match path.symlink_metadata() {
        Ok(row) if row.is_file() => Ok(Some(row)),
        Ok(_) => Err(invalid(format!(
            "expected a regular file at {}",
            path.display()
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// A previous operator choice to keep a database beside an active file
/// index is sticky. A durable plan always needs its last sync on restart.
pub fn needed(path: &Path) -> Result<bool> {
    Ok(pending(&sibling(path, ".rebuild"))?.is_some()
        || (regular(path)?.is_some() && !super::directory(path).try_exists()?))
}

fn identity(path: &Path) -> Result<Id> {
    let meta = regular(path)?.ok_or_else(|| invalid("previous index disappeared"))?;
    let mut stamp = meta.len().to_le_bytes().to_vec();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(invalid("previous index has another name"));
        }
        stamp.extend(meta.dev().to_le_bytes());
        stamp.extend(meta.ino().to_le_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        stamp.extend(meta.creation_time().to_le_bytes());
        stamp.extend(meta.last_write_time().to_le_bytes());
    }
    let mut page = [0; 4096];
    fs::read_exact_at(&File::open(path)?, &mut page, 0)?;
    stamp.extend(page);
    Ok(hash(&stamp))
}

/// Keep this small, read-only description independent of the retired
/// writer. Unknown tables, schemas, types or counters forbid reclamation.
fn anchor(tx: &redb::ReadTransaction) -> Result<Anchor> {
    if tx
        .list_multimap_tables()
        .map_err(Error::other)?
        .next()
        .is_some()
    {
        return Err(invalid("unexpected multimap in the previous index"));
    }
    for table in tx.list_tables().map_err(Error::other)? {
        let name = table.name();
        if !BYTES.contains(&name)
            && !matches!(
                name,
                "indexer_meta" | "indexer_undo" | "received_scripts" | "unspent_by_creation_height"
            )
        {
            return Err(invalid(format!(
                "unrecognized table {name} in previous index"
            )));
        }
        if name == "unspent_by_creation_height" {
            tx.open_table(TableDefinition::<(u32, i64), &[u8]>::new(name))
                .map_err(Error::other)?;
        } else if name == "received_scripts" {
            tx.open_table(TableDefinition::<&[u8], &[u8]>::new(name))
                .map_err(Error::other)?;
        }
    }
    let table = tx
        .open_table(TableDefinition::<&str, &[u8]>::new("indexer_meta"))
        .map_err(Error::other)?;
    let field = |name: &str| -> Result<Vec<u8>> {
        let v = table
            .get(name)
            .map_err(Error::other)?
            .ok_or_else(|| invalid("missing previous index metadata"))?;
        if v.value().len() > 32 {
            return Err(invalid("oversized previous index metadata"));
        }
        Ok(v.value().to_vec())
    };
    if field("schema_version")? != TABLE_SCHEMA.to_be_bytes() {
        return Err(invalid("unrecognized previous index schema"));
    }
    let counter = |key| -> Result<u64> {
        Ok(u64::from_be_bytes(
            field(key)?
                .try_into()
                .map_err(|_| invalid("invalid previous index counter"))?,
        ))
    };
    let height =
        u32::try_from(counter("indexed_height")?).map_err(|_| invalid("invalid index height"))?;
    let id = field("indexed_header_id")?;
    let head = if height == 0 && id.is_empty() {
        [0; 32]
    } else {
        id.try_into()
            .map_err(|_| invalid("invalid previous index header"))?
    };
    tx.open_table(TableDefinition::<u64, &[u8]>::new("indexer_undo"))
        .map_err(Error::other)?;
    let boxes = counter("global_box_index")?;
    let txs = counter("global_tx_index")?;
    if (height == 0) != (head == [0; 32]) || (height == 0 && (boxes != 0 || txs != 0)) {
        return Err(invalid("inconsistent previous index tip"));
    }
    for &name in BYTES {
        let table = tx
            .open_table(TableDefinition::<&[u8], &[u8]>::new(name))
            .map_err(Error::other)?;
        let rows = table.len().map_err(Error::other)?;
        if (name == "numeric_box" && rows != boxes) || (name == "numeric_tx" && rows != txs) {
            return Err(invalid("previous index row counts disagree"));
        }
    }
    Ok(Anchor { height, head })
}

fn plan(stamp: Id, old: Anchor, source: Anchor) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(stamp);
    for at in [old, source] {
        bytes.extend(at.height.to_le_bytes());
        bytes.extend(at.head);
    }
    bytes.extend(hash(&bytes));
    bytes
}

fn pending(path: &Path) -> Result<Option<[u8; RECORD]>> {
    let Some(meta) = regular(path)? else {
        return Ok(None);
    };
    let mut bytes = [0; RECORD];
    if meta.len() != RECORD as u64 {
        return Err(invalid("truncated index rebuild plan"));
    }
    fs::read_exact_at(&File::open(path)?, &mut bytes, 0)?;
    if !bytes.starts_with(MAGIC) || hash(&bytes[..RECORD - 32]) != bytes[RECORD - 32..] {
        return Err(invalid("damaged index rebuild plan"));
    }
    Ok(Some(bytes))
}

fn publish(marker: &Path, bytes: &[u8]) -> Result<()> {
    // An interrupted temporary never authorizes an unlink. Never reopen
    // a stale temporary for writing, even when the record was torn.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(Error::other)?
        .as_nanos();
    let temp = sibling(marker, &format!(".{}-{now}.new", std::process::id()));
    let file = fs::create_new(&temp)?;
    let result = (|| {
        fs::write_all_at(&file, &temp, bytes, 0)?;
        fs::sync(&file, &temp)?;
        drop(file);
        fs::rename(&temp, marker)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// The caller holds the data directory lock and validates a consistent
/// state snapshot before the old index can be released. Recheck both
/// identities on every retry, including after an interrupted directory sync.
pub fn reclaim(path: &Path, check: impl FnOnce(Anchor) -> Result<Anchor>) -> Result<bool> {
    let marker = sibling(path, ".rebuild");
    let dir = path
        .parent()
        .ok_or_else(|| invalid("index has no parent directory"))?;
    let previous = pending(&marker)?;
    let present = regular(path)?.is_some();
    if present {
        let stamp = identity(path)?;
        let db = Database::builder()
            .set_cache_size(8 << 20)
            .open_read_only(path)
            .map_err(Error::other)?;
        let old = anchor(&db.begin_read().map_err(Error::other)?)?;
        let source = check(old)?;
        if old.height > source.height || (old.height == source.height && old != source) {
            return Err(invalid("previous index disagrees with the state tip"));
        }
        let record = plan(stamp, old, source);
        if let Some(bytes) = previous {
            if bytes.as_slice() != record {
                return Err(invalid("source or index changed during index rebuild"));
            }
        } else {
            publish(&marker, &record)?;
        }
        fs::sync_dir(dir)?;
        if identity(path)? != stamp
            || pending(&marker)?.as_ref().map(|s| &s[..]) != Some(&record[..])
        {
            return Err(invalid("previous index or plan changed before removal"));
        }
        fs::remove_file(path)?;
        drop(db);
    } else if previous.is_none() {
        return Ok(false);
    }
    fs::sync_dir(dir)?;
    fs::remove_file(&marker)?;
    fs::sync_dir(dir)?;
    Ok(true)
}

#[cfg(test)]
mod tests;
