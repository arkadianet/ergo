//! Convert a bounded batch outside the sync loop. No state writer is
//! held while reading the old database. New bytes are synced and read
//! through the candidate catalog before the durable progress record.
use super::{read::Request, rows::Row, *};
use crate::store::{CHAIN_INDEX, SECTION_HEIGHT_INDEX};
use redb::WriteTransaction;

const POSITION: &str = "cursor";
const VERIFIED: &str = "verified";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Cursor {
    pub ordered: u32,
    pub group: u8,
    pub after: Option<Id>,
    pub scanned: u64,
    pub written: u64,
    pub skipped: u64,
}

impl Cursor {
    fn load(tx: &impl Tables, origin: Origin) -> Result<Self> {
        let table = tx
            .table(UPGRADE)?
            .ok_or_else(|| bad("missing conversion state"))?;
        let row = table.get(POSITION)?;
        let Some(value) = row else {
            return Ok(Self::default());
        };
        let (bytes, expected) = value
            .value()
            .split_last_chunk::<32>()
            .ok_or_else(|| bad("short conversion cursor"))?;
        if hash(bytes) != *expected {
            return Err(bad("damaged conversion cursor"));
        }
        let mut c = ergo_storage::wire::Cursor::new(bytes);
        decode(c.expect(&origin.nonce))?;
        let cursor = Self {
            ordered: decode(c.u32())?,
            group: decode(c.u8())?,
            after: match decode(c.u8())? {
                0 => None,
                1 => Some(decode(c.array())?),
                _ => return Err(bad("invalid side cursor")),
            },
            scanned: decode(c.u64())?,
            written: decode(c.u64())?,
            skipped: decode(c.u64())?,
        };
        decode(c.end())?;
        if cursor.ordered > origin.height
            || cursor.group > receipts::GROUPS
            || cursor.scanned > origin.sections
            || cursor.written > origin.sections
            || cursor.skipped > origin.sections
            || cursor
                .after
                .as_ref()
                .is_some_and(|id| receipts::group(id) != cursor.group)
            || (cursor.ordered < origin.height
                && (cursor.group != 0 || cursor.after.is_some() || cursor.scanned != 0))
        {
            return Err(bad("conversion cursor outside original database"));
        }
        Ok(cursor)
    }

    fn save(self, tx: &WriteTransaction, origin: Origin) -> Result<()> {
        let mut bytes = origin.nonce.to_vec();
        bytes.extend_from_slice(&self.ordered.to_le_bytes());
        bytes.push(self.group);
        bytes.push(self.after.is_some() as u8);
        if let Some(id) = self.after {
            bytes.extend_from_slice(&id);
        }
        for n in [self.scanned, self.written, self.skipped] {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
        bytes.extend_from_slice(&hash(&bytes));
        tx.open_table(UPGRADE)?.insert(POSITION, bytes.as_slice())?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Stage {
    Applied,
    ById,
    WaitingForReaders,
    Finished,
}

#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub stage: Stage,
    pub heights: u32,
    pub total_heights: u32,
    pub scanned: u64,
    pub total_sections: u64,
    pub written: u64,
    pub skipped: u64,
}

pub struct Converter {
    db: Arc<Database>,
    files: Arc<BlockFiles>,
    path: PathBuf,
    origin: Origin,
    cursor: Cursor,
    checked: receipts::Checked,
    draining: bool,
    done: bool,
}

fn verified(tx: &impl Tables) -> Result<Option<Origin>> {
    let Some(t) = tx.table(UPGRADE)? else {
        return Ok(None);
    };
    let row = t.get(VERIFIED)?;
    row.map(|v| Origin::parse(v.value())).transpose()
}

/// A node that has already resumed can append, roll back and prune while
/// old blocks are imported. Do not insert a height interval across an
/// existing one, even when it lies in a gap in the original database.
fn clear_interval(tx: &WriteTransaction, rows: &[Row]) -> Result<bool> {
    let (Some(first), Some(last)) = (rows.first(), rows.last()) else {
        return Ok(true);
    };
    if first.header.is_none() {
        return Ok(false);
    }
    let table = tx.open_table(catalog::FRAMES)?;
    for stream in [Stream::Body, Stream::Proof] {
        let key = Applied::seek(stream, first.height);
        if let Some(row) = table.range(key.as_slice()..)?.next() {
            let (k, v) = row?;
            let row = decode(Applied::decode(k.value(), v.value()))?;
            if row.stream == stream && row.first <= last.height {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

// Classify a batch in the candidate write transaction. Open each table
// only when a legacy row needs it, and release both before publishing.
struct Branch<'a> {
    tx: &'a WriteTransaction,
    chain: Option<redb::Table<'a, u64, &'static [u8]>>,
    heights: Option<redb::Table<'a, &'static [u8], u32>>,
}

impl Branch<'_> {
    fn still_applied(&mut self, row: &Row) -> Result<bool> {
        let Some(header) = row.header else {
            return Ok(false);
        };
        let chain = match &mut self.chain {
            Some(t) => t,
            None => self.chain.insert(self.tx.open_table(CHAIN_INDEX)?),
        };
        let Some(entry) = chain.get(u64::from(row.height))? else {
            return Ok(false);
        };
        if entry.value() != header {
            return Ok(false);
        }
        let heights = match &mut self.heights {
            Some(t) => t,
            None => self
                .heights
                .insert(self.tx.open_table(SECTION_HEIGHT_INDEX)?),
        };
        let current = heights.get(row.id.as_slice())?;
        Ok(current.is_some_and(|h| h.value() == row.height))
    }
}

fn transfer<'a>(
    files: &'a BlockFiles,
    tx: &WriteTransaction,
    rows: &[Row],
    next: &mut Cursor,
    checked: &receipts::Checked,
) -> Result<Batch<'a>> {
    let requests: Vec<_> = rows.iter().map(|s| Request::whole(s.id)).collect();
    let before = files.read_many(tx, &requests, true)?;
    let clear = clear_interval(tx, rows)?;
    let mut ordered = Vec::new();
    let mut separate = Vec::new();
    let mut deleted = vec![false; rows.len()];
    let mut branch = Branch {
        tx,
        chain: None,
        heights: None,
    };
    for (i, (old, row)) in before.into_iter().zip(rows).enumerate() {
        match old {
            Lookup::Deleted => {
                deleted[i] = true;
                // A receipt means the ordered pass already accounted for
                // this section, including any deletion seen on that pass.
                if !checked.contains(&row.id) {
                    next.skipped += 1;
                }
            }
            Lookup::Stored(_, bytes) => {
                if bytes != row.bytes {
                    return Err(bad("newer section conflicts with the original bytes"));
                }
            }
            Lookup::Legacy => {
                if clear && branch.still_applied(row)? {
                    ordered.push(row.input());
                } else {
                    separate.push(row.input());
                }
                next.written += 1;
            }
        }
    }
    drop(branch);
    let mut batch = files.batch()?;
    batch.applied(tx, &ordered)?;
    for row in separate {
        batch.by_id(tx, row)?;
    }
    batch.prepare(true)?;
    let after = files.read_many(tx, &requests, true)?;
    for ((old, now), hidden) in rows.iter().zip(after).zip(deleted) {
        match now {
            Lookup::Deleted if hidden => {}
            Lookup::Stored(section, bytes)
                if !hidden && section.id == old.id && bytes == old.bytes => {}
            _ => return Err(bad("historical section failed read-back before commit")),
        }
    }
    Ok(batch)
}

/// Check all the conversion records together before serving any sections.
/// The absence of a pending record alone does not prove completion.
pub(super) fn state(tx: &impl Tables) -> Result<Option<(Origin, Cursor, bool)>> {
    let (origin, draining) = match (pending(tx)?, verified(tx)?) {
        (None, None) => {
            if let Some(t) = tx.table(UPGRADE)? {
                if !t.is_empty()? {
                    return Err(bad("block conversion lost its source identity"));
                }
            }
            return Ok(None);
        }
        (Some(o), None) => (o, false),
        (None, Some(o)) => (o, true),
        _ => return Err(bad("conflicting conversion records")),
    };
    let meta = tx
        .table(STATE_META)?
        .ok_or_else(|| bad("missing state metadata during block conversion"))?;
    if meta.get(NONCE)?.is_none_or(|n| n.value() != origin.nonce) {
        return Err(bad("wrong original nonce during block conversion"));
    }
    drop(meta);
    if catalog::meta(tx)?.is_none_or(|m| m.id != origin.store) {
        return Err(bad("block store disagrees with attached source"));
    }
    let cursor = Cursor::load(tx, origin)?;
    if draining != (cursor.group == receipts::GROUPS)
        || draining && (cursor.scanned != origin.sections || cursor.ordered != origin.height)
    {
        return Err(bad("source release before final verification"));
    }
    Ok(Some((origin, cursor, draining)))
}

impl Converter {
    /// Only a live, attached state store may run the converter.
    pub fn open(db: Arc<Database>, path: &Path) -> Result<Option<Self>> {
        let tx = db.begin_read()?;
        let Some((origin, cursor, draining)) = state(&tx)? else {
            return Ok(None);
        };
        let files =
            super::super::of(&db).ok_or_else(|| bad("conversion needs the state file writer"))?;
        if files.id != origin.store || path.parent() != files.dir.parent() {
            return Err(bad("wrong state database for conversion"));
        }
        Ok(Some(Self {
            db,
            files,
            path: path.into(),
            origin,
            cursor,
            draining,
            done: false,
            checked: receipts::Checked::default(),
        }))
    }

    pub fn progress(&self) -> Progress {
        let stage = if self.done {
            Stage::Finished
        } else if self.draining {
            Stage::WaitingForReaders
        } else if self.cursor.ordered < self.origin.height {
            Stage::Applied
        } else {
            Stage::ById
        };
        Progress {
            stage,
            heights: self.cursor.ordered,
            total_heights: self.origin.height,
            scanned: self.cursor.scanned,
            total_sections: self.origin.sections,
            written: self.cursor.written,
            skipped: self.cursor.skipped,
        }
    }

    pub fn step(&mut self) -> Result<Progress> {
        self.step_with_limit(receipts::MAX_IDS)
    }

    pub(super) fn step_with_limit(&mut self, receipt_limit: usize) -> Result<Progress> {
        if self.done {
            return Ok(self.progress());
        }
        if self.draining {
            return self.retire();
        }
        let source = self
            .files
            .source()
            .ok_or_else(|| bad("missing block source while converting"))?;
        let mut next = self.cursor;
        let applied = next.ordered < self.origin.height;
        let rows = if applied {
            rows::ordered(&source, self.origin, &mut next)?
        } else {
            self.checked.load(
                &self.db.begin_read()?,
                self.origin,
                next.group,
                next.after,
                receipt_limit,
            )?;
            rows::remaining(&source, &self.checked, &mut next)?
        };
        drop(source);
        let tx = crate::begin_write_qr(&self.db)?;
        if pending(&tx)? != Some(self.origin) || Cursor::load(&tx, self.origin)? != self.cursor {
            return Err(bad("conversion progress changed during batch"));
        }
        if applied {
            receipts::record(
                &tx,
                self.origin,
                self.cursor.ordered,
                rows.iter().map(|r| r.id),
            )?;
        } else if next.group != self.cursor.group {
            receipts::discard(&tx, self.cursor.group)?;
        }
        let complete = next.group == receipts::GROUPS;
        if complete && next.scanned != self.origin.sections {
            return Err(bad("historical section count changed"));
        }
        let batch = transfer(&self.files, &tx, &rows, &mut next, &self.checked)?;
        next.save(&tx, self.origin)?;
        if complete {
            let mut table = tx.open_table(UPGRADE)?;
            table.remove(PENDING)?;
            table.insert(VERIFIED, self.origin.encode().as_slice())?;
        }
        tx.commit()?;
        batch.committed();
        self.cursor = next;
        if complete {
            self.draining = true;
            self.files.retire_source()?;
        }
        Ok(self.progress())
    }

    fn retire(&mut self) -> Result<Progress> {
        if !self.files.release_source()? {
            return Ok(self.progress());
        }
        let path = self.origin.previous(&self.path);
        if swap::regular(&path)? {
            let old = Database::builder()
                .set_cache_size(CACHE)
                .open_read_only(&path)?;
            self.origin.check(&old.begin_read()?)?;
            drop(old);
            fs::remove_file(&path).at(&path, "remove verified previous database")?;
        }
        let dir = path.parent().expect("source directory");
        fs::sync_dir(dir).at(dir, "sync block source removal")?;
        let tx = crate::begin_write_qr(&self.db)?;
        if verified(&tx)? != Some(self.origin) {
            return Err(bad("wrong source at retirement"));
        }
        tx.delete_table(UPGRADE)?;
        tx.delete_table(receipts::RECEIPTS)?;
        tx.open_table(STATE_META)?.remove(NONCE)?;
        tx.commit()?;
        self.done = true;
        Ok(self.progress())
    }
}
