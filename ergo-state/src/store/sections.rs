//! Block section bytes and modifier tags in a caller's transaction.
//!
//! The caller chooses the snapshot, durability and commit boundary. In
//! particular, block application can store a proof alongside the state,
//! and a sweep can advance its cursor alongside the removals.

use crate::block_files::{Batch, BlockFiles, Input, Lookup, Tables};
use ergo_ser::modifier_id::TYPE_HEADER;
use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};

use super::{StateError, MINIMAL_FULL_BLOCK_HEIGHT_KEY, SECTION_HEIGHT_INDEX, STATE_META};

/// Block sections: modifier_id (32 bytes) → section bytes.
/// Keyed by the section's own computed ID (not header_id).
/// Section ID = blake2b256_prefixed(type_id, header_id, section_digest).
pub(crate) const BLOCK_SECTIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("block_sections");

/// Modifier type index: modifier_id (32 bytes) → type_byte (1 byte).
///
/// Lets `/blocks/modifier/{id}` dispatch from id alone without re-parsing
/// the value. Populated at section/header write time. Type bytes:
///
/// - 101 (`Header`)              → value lives in `HEADERS`
/// - 102 (`BlockTransactions`)   → value lives in `BLOCK_SECTIONS`
/// - 104 (`ADProofs`)            → value lives in `BLOCK_SECTIONS`
/// - 108 (`Extension`)           → value lives in `BLOCK_SECTIONS`
///
/// Pre-existing data (from before this index) is back-filled
/// deterministically by walking known headers and computing each header's
/// expected three section ids; sections whose id matches one of those
/// triples is tagged with the matching type byte. See
/// `back_fill_modifier_type_index`.
const MODIFIER_TYPE_INDEX: TableDefinition<&[u8], u8> = TableDefinition::new("modifier_type_index");

/// A transactions section derived from a pinned header. The range is
/// absolute within its original wire bytes. None requests the entire section.
#[derive(Debug, Clone)]
pub struct TransactionRead {
    pub id: [u8; 32],
    pub height: u32,
    pub range: Option<std::ops::Range<u32>>,
}

/// The caller chooses the snapshot. Keep the old table open while it still
/// supplies rows. A deletion in the file catalog takes precedence.
pub(crate) struct Sections<'a, Tx, T> {
    txn: &'a Tx,
    files: Option<&'a BlockFiles>,
    legacy: Option<T>,
}

type ReadSections<'a> =
    Sections<'a, ReadTransaction, redb::ReadOnlyTable<&'static [u8], &'static [u8]>>;
type WriteSections<'a> =
    Sections<'a, WriteTransaction, redb::Table<'a, &'static [u8], &'static [u8]>>;

pub(crate) fn open_with<'a>(
    txn: &'a ReadTransaction,
    files: Option<&'a BlockFiles>,
) -> Result<ReadSections<'a>, redb::TableError> {
    let legacy = match txn.open_table(BLOCK_SECTIONS) {
        Ok(t) => Some(t),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(e) => return Err(e),
    };
    Ok(Sections { txn, files, legacy })
}

#[cfg(test)]
pub(crate) fn open(txn: &ReadTransaction) -> Result<ReadSections<'_>, redb::TableError> {
    open_with(txn, None)
}

pub(super) fn in_write_with<'a>(
    txn: &'a WriteTransaction,
    files: Option<&'a BlockFiles>,
) -> Result<WriteSections<'a>, StateError> {
    Ok(Sections {
        txn,
        files,
        legacy: Some(txn.open_table(BLOCK_SECTIONS)?),
    })
}

#[cfg(test)]
pub(super) fn in_write(txn: &WriteTransaction) -> Result<WriteSections<'_>, StateError> {
    in_write_with(txn, None)
}

pub(crate) enum SectionBytes<'a> {
    Legacy(redb::AccessGuard<'a, &'static [u8]>),
    File(Vec<u8>),
}

impl std::ops::Deref for SectionBytes<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Legacy(g) => g.value(),
            Self::File(v) => v,
        }
    }
}

impl<Tx: Tables, T: ReadableTable<&'static [u8], &'static [u8]>> Sections<'_, Tx, T> {
    pub(crate) fn transactions(
        &self,
        requests: &[TransactionRead],
    ) -> Result<Vec<Option<Vec<u8>>>, StateError> {
        let answers = match self.files {
            Some(files) => {
                let queries: Vec<_> = requests
                    .iter()
                    .map(|q| crate::block_files::Request {
                        id: q.id,
                        expected: Some((q.height, ergo_ser::modifier_id::TYPE_BLOCK_TRANSACTIONS)),
                        range: q.range.clone(),
                    })
                    .collect();
                files.read_many(self.txn, &queries, false)?
            }
            None => {
                crate::block_files::require_legacy(self.txn)?;
                requests.iter().map(|_| Lookup::Legacy).collect()
            }
        };
        let mut old = std::collections::BTreeMap::new();
        let mut out = Vec::with_capacity(answers.len());
        for (q, answer) in requests.iter().zip(answers) {
            let bytes = match answer {
                Lookup::Deleted => None,
                Lookup::Stored(_, bytes) => Some(bytes),
                Lookup::Legacy => {
                    let row = match old.entry(q.id) {
                        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::btree_map::Entry::Vacant(e) => {
                            e.insert(self.previous(&q.id)?)
                        }
                    };
                    match (row.as_deref(), &q.range) {
                        (None, _) => None,
                        (Some(bytes), None) => Some(bytes.to_vec()),
                        (Some(bytes), Some(range)) => Some(
                            bytes
                                .get(range.start as usize..range.end as usize)
                                .ok_or_else(|| StateError::DbCorruption {
                                    table: "block_sections",
                                    key: hex::encode(q.id),
                                    reason: "transaction range exceeds original section".into(),
                                })?
                                .to_vec(),
                        ),
                    }
                }
            };
            out.push(bytes);
        }
        Ok(out)
    }

    pub(crate) fn get(&self, id: &[u8; 32]) -> Result<Option<SectionBytes<'_>>, StateError> {
        if let Some(files) = self.files {
            match files.read(self.txn, id)? {
                Lookup::Legacy => {}
                Lookup::Deleted => return Ok(None),
                Lookup::Stored(_, bytes) => return Ok(Some(SectionBytes::File(bytes))),
            }
        }
        if self.files.is_none() {
            crate::block_files::require_legacy(self.txn)?;
        }
        self.previous(id)
    }

    fn previous(&self, id: &[u8; 32]) -> Result<Option<SectionBytes<'_>>, StateError> {
        if let Some(files) = self.files {
            if let Some(bytes) = files.previous(id)? {
                return Ok(Some(SectionBytes::File(bytes)));
            }
        }
        let Some(legacy) = &self.legacy else {
            return Ok(None);
        };
        Ok(legacy.get(id.as_slice())?.map(SectionBytes::Legacy))
    }

    pub(crate) fn contains(&self, id: &[u8; 32]) -> Result<bool, StateError> {
        self.contains_all(std::slice::from_ref(id))
    }

    pub(crate) fn contains_all(&self, ids: &[[u8; 32]]) -> Result<bool, StateError> {
        let resolved = match self.files {
            Some(files) => Some(files.presence(self.txn, ids)?),
            None => {
                crate::block_files::require_legacy(self.txn)?;
                None
            }
        };
        for (i, id) in ids.iter().enumerate() {
            match resolved.as_ref().and_then(|r| r[i]) {
                Some(true) => continue,
                Some(false) => return Ok(false),
                None => {
                    if let Some(files) = self.files {
                        if files.previously_present(id)? {
                            continue;
                        }
                    }
                    let Some(legacy) = &self.legacy else {
                        return Ok(false);
                    };
                    if legacy.get(id.as_slice())?.is_none() {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

pub(crate) fn read_with(
    txn: &ReadTransaction,
    files: Option<&BlockFiles>,
    id: &[u8; 32],
) -> Result<Option<Vec<u8>>, StateError> {
    let table = match open_with(txn, files) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let bytes = table.get(id)?.map(|row| match row {
        SectionBytes::Legacy(g) => g.value().to_vec(),
        SectionBytes::File(v) => v,
    });
    Ok(bytes)
}

#[cfg(test)]
fn read(txn: &ReadTransaction, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
    read_with(txn, None, id)
}

pub(crate) fn modifier_type(
    txn: &ReadTransaction,
    id: &[u8; 32],
) -> Result<Option<u8>, StateError> {
    tag_of(txn, id)
}

pub(crate) fn tag_of(txn: &impl Tables, id: &[u8; 32]) -> Result<Option<u8>, StateError> {
    tag_reader(txn)(id)
}

/// Open the modifier table on the first untyped lookup in a batch.
/// An absent table is a valid result on an old snapshot. An open
/// error must propagate and must never be remembered as absence.
pub(crate) fn tag_reader(
    txn: &impl Tables,
) -> impl FnMut(&[u8; 32]) -> Result<Option<u8>, StateError> + '_ {
    let mut table = None;
    move |id| {
        let tags = match &mut table {
            Some(tags) => tags,
            None => table.insert(txn.table(MODIFIER_TYPE_INDEX)?),
        };
        let Some(tags) = tags else { return Ok(None) };
        let tag = tags.get(id.as_slice())?.map(|tag| tag.value());
        Ok(tag)
    }
}

pub(crate) fn tag_header(txn: &WriteTransaction, id: &[u8; 32]) -> Result<(), StateError> {
    txn.open_table(MODIFIER_TYPE_INDEX)?
        .insert(id.as_slice(), TYPE_HEADER)?;
    Ok(())
}

/// Only fixtures can seed legacy sections without a type or prune check.
#[cfg(any(test, feature = "test-helpers"))]
pub(crate) fn insert_untagged(
    txn: &WriteTransaction,
    id: &[u8; 32],
    bytes: &[u8],
) -> Result<(), StateError> {
    txn.open_table(BLOCK_SECTIONS)?
        .insert(id.as_slice(), bytes)?;
    Ok(())
}

pub(crate) fn remove_legacy(txn: &WriteTransaction, id: &[u8; 32]) -> Result<bool, StateError> {
    let mut table = txn.open_table(BLOCK_SECTIONS)?;
    let found = table.remove(id.as_slice())?.is_some();
    Ok(found)
}

/// Height eviction retains the modifier tag and the section's height
/// tombstone. A late delivery still has to pass the prune guard.
pub(super) fn prune(
    txn: &WriteTransaction,
    files: Option<&BlockFiles>,
    ids: &[[u8; 32]],
) -> Result<u32, StateError> {
    let mut table = txn.open_table(BLOCK_SECTIONS)?;
    let mut removed = 0;
    for id in ids {
        let legacy = table.remove(id.as_slice())?.is_some();
        let present = match files {
            Some(f) => f.hide(txn, id, legacy)?,
            None => legacy,
        };
        removed += u32::from(present);
    }
    Ok(removed)
}

/// Refetch, expiry and duplicate removal clear tags even for missing bytes.
pub(crate) fn remove(
    txn: &WriteTransaction,
    files: Option<&BlockFiles>,
    ids: &[[u8; 32]],
) -> Result<u32, StateError> {
    let removed = prune(txn, files, ids)?;
    let mut tags = txn.open_table(MODIFIER_TYPE_INDEX)?;
    for id in ids {
        tags.remove(id.as_slice())?;
    }
    Ok(removed)
}

/// Legacy stores need a tag only for bytes they actually have. The
/// backfill already obtained the headers from the header table.
pub(super) struct Backfill<'a> {
    sections: WriteSections<'a>,
}

impl<'a> Backfill<'a> {
    pub(super) fn open(
        txn: &'a WriteTransaction,
        files: Option<&'a BlockFiles>,
    ) -> Result<Self, StateError> {
        Ok(Self {
            sections: in_write_with(txn, files)?,
        })
    }

    pub(super) fn tag_if_missing(&mut self, id: &[u8; 32], kind: u8) -> Result<bool, StateError> {
        let tx = self.sections.txn;
        // Release the table handle before the section lookup. It may
        // need to consult this very table inside the same write.
        if tag_of(tx, id)?.is_some() {
            return Ok(false);
        }
        if kind != TYPE_HEADER && !self.sections.contains(id)? {
            return Ok(false);
        }
        tx.open_table(MODIFIER_TYPE_INDEX)?
            .insert(id.as_slice(), kind)?;
        Ok(true)
    }
}

/// Check inside the writer, including on the second check at application.
/// Downloads accepted before pruning advanced may no longer be admissible.
fn checked_height(write_txn: &WriteTransaction, modifier_id: &[u8; 32]) -> Result<u32, StateError> {
    // Sentinel guard — read sentinel + section-height INSIDE
    // the write_txn so a concurrent persist worker that's
    // advancing the sentinel can't race the check-then-write.
    // Gate fires whenever `sentinel > 1` (sentinel-based, not
    // `blocks_to_keep > 0`): the sentinel is also written by
    // `install_snapshot_state` and `apply_popow_proof`, so a
    // Mode 2 / NiPoPoW-bootstrapped archive node also needs
    // the resurrection guard. A fresh archive-from-genesis
    // store reads sentinel = 1 (default) and the gate is
    // inert.
    let sentinel: u32 = {
        let meta = write_txn.open_table(STATE_META)?;
        let bytes_opt = meta
            .get(MINIMAL_FULL_BLOCK_HEIGHT_KEY)?
            .map(|g| g.value().to_vec());
        drop(meta);
        match bytes_opt {
            Some(bytes) => {
                if bytes.len() != 4 {
                    return Err(StateError::DbCorruption {
                        table: "state_meta",
                        key: hex::encode(MINIMAL_FULL_BLOCK_HEIGHT_KEY.as_bytes()),
                        reason: format!(
                            "minimal_full_block_height payload has unexpected length: {}",
                            bytes.len()
                        ),
                    });
                }
                let mut buf = [0u8; 4];
                buf.copy_from_slice(&bytes);
                u32::from_le_bytes(buf)
            }
            None => 1,
        }
    };
    let height = write_txn
        .open_table(SECTION_HEIGHT_INDEX)?
        .get(modifier_id.as_slice())?
        .map_or(0, |g| g.value());
    if sentinel > 1 && height < sentinel {
        return Err(StateError::PrunedSection {
            section_id: hex::encode(modifier_id),
            section_height: height,
            sentinel,
        });
    }
    Ok(height)
}

/// Validate the whole batch before appending. A rejected delivery must
/// leave the writer usable and the transaction free to abort.
pub(crate) fn publish<'f, 'b>(
    txn: &WriteTransaction,
    files: Option<&'f BlockFiles>,
    inputs: impl IntoIterator<Item = Input<'b>>,
    applied: bool,
    durable: bool,
) -> Result<Option<Batch<'f>>, StateError> {
    use ergo_ser::modifier_id::{TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION};
    let mut checked = Vec::new();
    for mut input in inputs {
        if !matches!(
            input.kind,
            TYPE_BLOCK_TRANSACTIONS | TYPE_EXTENSION | TYPE_AD_PROOFS
        ) || input.bytes.len() > 64 << 20
        {
            return Err(StateError::InvalidPrecondition {
                what: "invalid section kind or length",
            });
        }
        let height = match checked_height(txn, &input.id) {
            Err(error @ StateError::PrunedSection { .. }) if applied => {
                tracing::debug!(%error, "left out a section below the pruning floor");
                continue;
            }
            result => result?,
        };
        if height != 0 && input.height != 0 && height != input.height {
            return Err(StateError::InvalidPrecondition {
                what: "applied section height mismatch",
            });
        }
        input.height = height;
        checked.push(input);
    }
    if !checked.is_empty() {
        let mut tags = txn.open_table(MODIFIER_TYPE_INDEX)?;
        for s in &checked {
            tags.insert(s.id.as_slice(), s.kind)?;
        }
    }
    let Some(files) = files else {
        // Standalone table users without a section store (including fixtures).
        if !checked.is_empty() {
            let mut legacy = txn.open_table(BLOCK_SECTIONS)?;
            for s in checked {
                legacy.insert(s.id.as_slice(), s.bytes)?;
            }
        }
        return Ok(None);
    };
    let mut batch = files.batch()?;
    if applied {
        batch.apply_checked(txn, &checked)?;
    } else {
        for section in checked {
            batch.by_id(txn, section)?;
        }
    }
    batch.prepare(durable)?;
    Ok(Some(batch))
}

#[cfg(test)]
fn insert(tx: &WriteTransaction, id: &[u8; 32], bytes: &[u8], kind: u8) -> Result<(), StateError> {
    publish(
        tx,
        None,
        [Input {
            id: *id,
            bytes,
            kind,
            height: 0,
        }],
        false,
        false,
    )?;
    Ok(())
}

#[cfg(test)]
fn insert_ad_proofs(tx: &WriteTransaction, id: &[u8; 32], bytes: &[u8]) -> Result<(), StateError> {
    publish(
        tx,
        None,
        [Input {
            id: *id,
            bytes,
            kind: ergo_ser::modifier_id::TYPE_AD_PROOFS,
            height: 0,
        }],
        true,
        false,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_ser::modifier_id::{TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION};
    use redb::{backends::InMemoryBackend, Database, ReadableDatabase};

    fn database() -> Database {
        Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap()
    }

    #[test]
    fn missing_tables_and_unreadable_tables_have_distinct_outcomes() -> Result<(), StateError> {
        let db = database();
        let empty = db.begin_read()?;
        let id = [1; 32];
        assert_eq!(read(&empty, &id)?, None);
        assert_eq!(modifier_type(&empty, &id)?, None);

        let txn = db.begin_write()?;
        txn.open_table(TableDefinition::<u64, u64>::new("block_sections"))?;
        txn.open_table(TableDefinition::<u64, u64>::new("modifier_type_index"))?;
        txn.commit()?;
        let wrong = db.begin_read()?;
        assert!(matches!(read(&wrong, &id), Err(StateError::TableError(_))));
        assert!(matches!(
            modifier_type(&wrong, &id),
            Err(StateError::TableError(_))
        ));
        Ok(())
    }

    #[test]
    fn tag_batches_retry_failed_opens_and_remain_bound_to_one_snapshot() -> Result<(), StateError> {
        let db = database();
        let old = db.begin_read()?;
        let mut missing = tag_reader(&old);
        let id = [6; 32];
        assert_eq!(missing(&id)?, None);
        let txn = db.begin_write()?;
        let mut reader = tag_reader(&txn);
        let mut held = txn.open_table(MODIFIER_TYPE_INDEX)?;
        assert!(reader(&id).is_err());
        held.insert(id.as_slice(), TYPE_EXTENSION)?;
        drop(held);
        assert_eq!(reader(&id)?, Some(TYPE_EXTENSION));
        assert_eq!(reader(&[7; 32])?, None);
        assert_eq!(reader(&id)?, Some(TYPE_EXTENSION));
        drop(reader);
        tag_header(&txn, &[7; 32])?;
        txn.commit()?;
        assert_eq!(missing(&id)?, None);
        assert_eq!(tag_of(&db.begin_read()?, &id)?, Some(TYPE_EXTENSION));
        Ok(())
    }

    #[test]
    fn the_section_and_tag_follow_the_callers_transaction() -> Result<(), StateError> {
        let db = database();
        let id = [2; 32];
        let txn = db.begin_write()?;
        insert(&txn, &id, b"pending", TYPE_EXTENSION)?;
        assert_eq!(&*in_write(&txn)?.get(&id)?.unwrap(), b"pending");
        txn.abort()?;
        let view = db.begin_read()?;
        assert_eq!(read(&view, &id)?, None);
        assert_eq!(modifier_type(&view, &id)?, None);

        let txn = db.begin_write()?;
        insert(&txn, &id, b"original", TYPE_BLOCK_TRANSACTIONS)?;
        txn.commit()?;
        let first = db.begin_read()?;
        let txn = db.begin_write()?;
        insert(&txn, &id, b"replacement", TYPE_BLOCK_TRANSACTIONS)?;
        txn.commit()?;
        let second = db.begin_read()?;
        let txn = db.begin_write()?;
        assert_eq!(remove(&txn, None, &[id, id])?, 1);
        txn.commit()?;
        let last = db.begin_read()?;
        assert_eq!(read(&first, &id)?.unwrap(), b"original");
        assert_eq!(read(&second, &id)?.unwrap(), b"replacement");
        assert_eq!(modifier_type(&first, &id)?, Some(TYPE_BLOCK_TRANSACTIONS));
        assert_eq!(modifier_type(&second, &id)?, Some(TYPE_BLOCK_TRANSACTIONS));
        assert_eq!(read(&last, &id)?, None);
        assert_eq!(modifier_type(&last, &id)?, None);
        Ok(())
    }

    #[test]
    fn pruning_keeps_the_height_and_blocks_late_delivery_in_the_same_write(
    ) -> Result<(), StateError> {
        let db = database();
        let id = [3; 32];
        let txn = db.begin_write()?;
        txn.open_table(SECTION_HEIGHT_INDEX)?
            .insert(id.as_slice(), 6)?;
        insert_ad_proofs(&txn, &id, b"proof")?;
        assert_eq!(prune(&txn, None, &[id])?, 1);
        txn.open_table(STATE_META)?
            .insert(MINIMAL_FULL_BLOCK_HEIGHT_KEY, 7u32.to_le_bytes().as_slice())?;
        for (key, height) in [(id, 6), ([4; 32], 0)] {
            assert!(matches!(
                insert(&txn, &key, b"late", TYPE_AD_PROOFS),
                Err(StateError::PrunedSection {section_height, sentinel: 7, ..}) if section_height == height
            ));
            insert_ad_proofs(&txn, &key, b"generated")?;
        }
        txn.commit()?;
        let current = db.begin_read()?;
        assert!(!open(&current)?.contains(&id)?);
        assert_eq!(modifier_type(&current, &id)?, Some(TYPE_AD_PROOFS));
        assert_eq!(read(&current, &[4; 32])?, None);

        // Removing a stale tag must not remove the height tombstone.
        let txn = db.begin_write()?;
        assert_eq!(remove(&txn, None, &[id])?, 0);
        txn.commit()?;
        let after = db.begin_read()?;
        assert_eq!(modifier_type(&after, &id)?, None);
        assert_eq!(
            after
                .open_table(SECTION_HEIGHT_INDEX)?
                .get(id.as_slice())?
                .unwrap()
                .value(),
            6
        );
        Ok(())
    }

    #[test]
    fn backfill_only_tags_present_sections_and_preserves_existing_tags() -> Result<(), StateError> {
        let db = database();
        let header = [1; 32];
        let present = [2; 32];
        let missing = [3; 32];
        let txn = db.begin_write()?;
        insert_untagged(&txn, &present, b"before tags")?;
        {
            let mut pending = Backfill::open(&txn, None)?;
            assert!(pending.tag_if_missing(&header, TYPE_HEADER)?);
            assert!(pending.tag_if_missing(&present, TYPE_EXTENSION)?);
            assert!(!pending.tag_if_missing(&present, TYPE_AD_PROOFS)?);
            assert!(!pending.tag_if_missing(&missing, TYPE_AD_PROOFS)?);
        }
        txn.commit()?;
        let view = db.begin_read()?;
        assert_eq!(modifier_type(&view, &header)?, Some(TYPE_HEADER));
        assert_eq!(modifier_type(&view, &present)?, Some(TYPE_EXTENSION));
        assert_eq!(modifier_type(&view, &missing)?, None);
        Ok(())
    }
}
