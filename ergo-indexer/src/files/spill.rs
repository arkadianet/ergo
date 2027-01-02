//! A private, replayable extension of the window. Never name it in a
//! manifest. The anonymous file disappears with the last request. A
//! read transaction pins exactly the rows its request saw, even if the
//! follower rolls back and reuses the same heights on another branch.
use super::{history::Bounds, invalid, Id, Layer, Live, Snapshot, Tip, Window};
use ergo_storage::index::{positions::Block, run::Record, Located};
use redb::{
    backends::FileBackend, Database, Durability, ReadOnlyTable, ReadableDatabase, ReadableTable,
    TableDefinition, WriteTransaction,
};
use std::{
    io::{Error, Result},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
};

type Version = (&'static [u8], u32);
type Value = Option<&'static [u8]>;
const ROWS: TableDefinition<Version, Value> = TableDefinition::new("versions");
const BLOCKS: TableDefinition<u32, &[u8]> = TableDefinition::new("positions");

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_SNAPSHOT_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    pub(super) static NEXT_DATABASE: std::cell::Cell<Option<Arc<Database>>> = const { std::cell::Cell::new(None) };
}

pub(super) struct Spill {
    // Only the follower writes. A commit can succeed even if we fail to
    // open its snapshot. In that case this pinned view still owns the tip.
    restore: AtomicBool,
    rows: ReadOnlyTable<Version, Value>,
    blocks: ReadOnlyTable<u32, &'static [u8]>,
    db: Arc<Database>,
    base: Tip,
    tips: Vec<Tip>,
}

impl Spill {
    /// redb latches a backend I/O failure. In that case even the previous
    /// read transaction can no longer page in its rows. Rebuild in a fresh
    /// anonymous file from the exact pinned headers, including displaced
    /// blocks needed for retractions. Never publish a partial replacement.
    pub(super) fn recover(
        slot: &mut Option<Arc<Self>>,
        dir: Option<&Path>,
        prefix: &impl Live,
        snapshot: &impl Snapshot,
        genesis: &[Id],
    ) -> Result<bool> {
        let Some(old) = slot else {
            return Ok(false);
        };
        match old.db.try_begin_write() {
            Ok(tx) => return tx.abort().map(|()| false).map_err(Error::other),
            Err(redb::TransactionError::Storage(redb::StorageError::PreviousIo)) => {}
            Err(e) => return Err(Error::other(e)),
        }
        let mut replay = Window::new(old.base, 0);
        if let Some(dir) = dir {
            replay = replay.in_dir(dir);
        }
        for &tip in &old.tips {
            let wire = snapshot.block(tip.anchor)?;
            replay.apply(prefix, genesis, wire.source())?;
            if replay.tip() != tip {
                return Err(invalid("private index replay disagrees with pinned tip"));
            }
        }
        *slot = replay.spill;
        Ok(true)
    }

    pub fn tip(&self) -> Tip {
        *self.tips.last().expect("nonempty spill")
    }

    pub fn at(&self, height: u32) -> Option<Tip> {
        if height == self.base.anchor.height {
            return Some(self.base);
        }
        self.tips
            .get(
                height
                    .checked_sub(self.base.anchor.height)?
                    .checked_sub(1)? as usize,
            )
            .copied()
    }

    fn snapshot(db: Arc<Database>, base: Tip, tips: Vec<Tip>) -> Result<Arc<Self>> {
        #[cfg(test)]
        if let Some(left) = FAIL_SNAPSHOT_AFTER.get() {
            FAIL_SNAPSHOT_AFTER.set(left.checked_sub(1));
            if left == 0 {
                return Err(Error::other("injected spill snapshot failure"));
            }
        }
        let read = db.begin_read().map_err(Error::other)?;
        Ok(Arc::new(Self {
            restore: AtomicBool::new(false),
            rows: read.open_table(ROWS).map_err(Error::other)?,
            blocks: read.open_table(BLOCKS).map_err(Error::other)?,
            db,
            base,
            tips,
        }))
    }

    // A previous append or trim may have changed the backing tables even
    // though the window never accepted the replacement snapshot. Replay
    // the exact pinned rows only on this error path. A new fork may reuse
    // the same heights with entirely different keys.
    fn begin_write(db: &Database, old: Option<&Self>) -> Result<WriteTransaction> {
        let mut tx = db.begin_write().map_err(Error::other)?;
        tx.set_durability(Durability::None).map_err(Error::other)?;
        if let Some(pin) = old.filter(|s| s.restore.load(Relaxed)) {
            tx.delete_table(ROWS).map_err(Error::other)?;
            tx.delete_table(BLOCKS).map_err(Error::other)?;
            let mut rows = tx.open_table(ROWS).map_err(Error::other)?;
            let mut blocks = tx.open_table(BLOCKS).map_err(Error::other)?;
            for row in pin.rows.iter().map_err(Error::other)? {
                let (k, v) = row.map_err(Error::other)?;
                rows.insert(k.value(), v.value()).map_err(Error::other)?;
            }
            for row in pin.blocks.iter().map_err(Error::other)? {
                let (h, v) = row.map_err(Error::other)?;
                blocks.insert(h.value(), v.value()).map_err(Error::other)?;
            }
        }
        Ok(tx)
    }

    fn commit(
        tx: WriteTransaction,
        old: Option<&Self>,
        db: Arc<Database>,
        base: Tip,
        tips: Vec<Tip>,
    ) -> Result<Arc<Self>> {
        tx.commit()
            .map_err(Error::other)
            .and_then(|_| Self::snapshot(db, base, tips))
            .inspect_err(|_| {
                if let Some(previous) = old {
                    previous.restore.store(true, Relaxed);
                }
            })
    }

    fn temporary(dir: Option<&Path>) -> Result<Arc<Database>> {
        #[cfg(test)]
        if let Some(db) = NEXT_DATABASE.take() {
            return Ok(db);
        }
        let file = match dir {
            Some(dir) => tempfile::tempfile_in(dir)?,
            None => tempfile::tempfile()?,
        };
        let backend = FileBackend::new(file).map_err(Error::other)?;
        let db = Database::builder()
            .set_cache_size(4 << 20)
            .create_with_backend(backend)
            .map_err(Error::other)?;
        Ok(Arc::new(db))
    }

    pub fn append<'a>(
        old: Option<&Self>,
        dir: Option<&Path>,
        base: Tip,
        layers: impl Iterator<Item = &'a Layer> + Clone,
    ) -> Result<Arc<Self>> {
        let (db, prior) = if let Some(spill) = old {
            (spill.db.clone(), spill.tips.as_slice())
        } else {
            (Self::temporary(dir)?, &[][..])
        };
        // Every append extends the pinned prefix. Leave space for the
        // incoming batch when copying the old tips, even for one block.
        let mut tips = Vec::with_capacity(prior.len() + layers.size_hint().0);
        tips.extend_from_slice(prior);
        let txn = Self::begin_write(&db, old)?;
        {
            let mut rows = txn.open_table(ROWS).map_err(Error::other)?;
            let mut positions = txn.open_table(BLOCKS).map_err(Error::other)?;
            let start = tips.len();
            for layer in layers.clone() {
                let height = layer.tip.anchor.height;
                if layer.previous != tips.last().copied().unwrap_or(base) {
                    return Err(invalid("non-contiguous private index layers"));
                }
                let bytes = layer.block.encode()?;
                if positions
                    .insert(height, bytes.as_slice())
                    .map_err(Error::other)?
                    .is_some()
                {
                    return Err(invalid("conflicting private index layer"));
                }
                tips.push(layer.tip);
            }
            // A batch can be much larger than the page cache. Visit the
            // tree once in key order, keeping all versions for rollback.
            for (k, i, v) in super::merge::ordered(layers) {
                rows.insert((k, tips[start + i].anchor.height), v)
                    .map_err(Error::other)?;
            }
        }
        Self::commit(txn, old, db, base, tips)
    }

    /// Discard sealed or rolled-back heights. The all-sealed case drops
    /// the whole database with no rewrite.
    pub fn keep(self: &Arc<Self>, base: Tip, end: u32) -> Result<Option<Arc<Self>>> {
        let start = base.anchor.height;
        let end = end.min(self.tip().anchor.height);
        if start >= end {
            return Ok(None);
        }
        if start == self.base.anchor.height && end == self.tip().anchor.height {
            return Ok(Some(self.clone()));
        }
        let range = start + 1..=end;
        let txn = Self::begin_write(&self.db, Some(self))?;
        txn.open_table(ROWS)
            .map_err(Error::other)?
            .retain(|(_, h), _| range.contains(&h))
            .map_err(Error::other)?;
        txn.open_table(BLOCKS)
            .map_err(Error::other)?
            .retain(|h, _| range.contains(&h))
            .map_err(Error::other)?;
        let tips = self
            .tips
            .iter()
            .filter(|t| range.contains(&t.anchor.height))
            .copied()
            .collect();
        Self::commit(txn, Some(self), self.db.clone(), base, tips).map(Some)
    }

    pub fn numbered(&self, number: u64, limit: impl Fn(Tip) -> u64) -> Result<u32> {
        let i = self.tips.partition_point(|t| limit(*t) <= number);
        self.tips
            .get(i)
            .map(|t| t.anchor.height)
            .ok_or_else(|| invalid("missing private index number"))
    }

    pub fn located(&self, height: u32) -> Result<Located> {
        let missing = || invalid("missing private index directory");
        let tip = self.at(height).ok_or_else(missing)?;
        let before = self
            .at(height.checked_sub(1).ok_or_else(missing)?)
            .ok_or_else(missing)?;
        let record = self
            .blocks
            .get(height)
            .map_err(Error::other)?
            .ok_or_else(missing)?;
        let block = Block::decode(record.value())?;
        if block.head != tip.anchor.head {
            return Err(invalid("private directory names another block"));
        }
        Ok(Located {
            height,
            first_tx: before.next_tx,
            first_box: before.next_box,
            block,
        })
    }

    pub fn latest(&self, key: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        let mut versions = self
            .rows
            .range((key, 0)..=(key, u32::MAX))
            .map_err(Error::other)?;
        Ok(versions
            .next_back()
            .transpose()
            .map_err(Error::other)?
            .map(|(_, v)| v.value().map(<[u8]>::to_vec)))
    }

    /// Iterate every change in key and then height order, retaining
    /// tombstones so that the seal can use the same fold as a RAM layer.
    pub fn changes(&self, through: u32) -> Result<impl Iterator<Item = Result<Record>> + '_> {
        let iter = self.rows.iter().map_err(Error::other)?;
        Ok(iter.filter_map(move |item| match item {
            Err(e) => Some(Err(Error::other(e))),
            Ok((k, v)) => {
                let (key, h) = k.value();
                (h <= through).then(|| {
                    Ok(Record {
                        key: key.to_vec(),
                        value: v.value().map(<[u8]>::to_vec),
                    })
                })
            }
        }))
    }

    /// One newest binding per distinct key, in either direction.
    pub fn range(
        &self,
        bounds: &Bounds,
        desc: bool,
    ) -> Result<impl Iterator<Item = Result<Record>>> {
        let mut iter = self
            .rows
            .range((bounds.lo.as_slice(), 0)..(bounds.hi.as_slice(), 0))
            .map_err(Error::other)?;
        let mut next =
            std::iter::from_fn(move || if desc { iter.next_back() } else { iter.next() })
                .map(|item| {
                    let (key, value) = item.map_err(Error::other)?;
                    Ok(Record {
                        key: key.value().0.to_vec(),
                        value: value.value().map(<[u8]>::to_vec),
                    })
                })
                .peekable();
        Ok(std::iter::from_fn(move || {
            let mut row = match next.next()? {
                Ok(row) => row,
                Err(e) => return Some(Err(e)),
            };
            while matches!(next.peek(), Some(Ok(r)) if r.key == row.key) {
                if let Some(Ok(newer)) = next.next() {
                    if !desc {
                        row = newer;
                    }
                }
            }
            Some(Ok(row))
        }))
    }
}
