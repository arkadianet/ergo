//! Block section bytes and modifier tags in a caller's transaction.
//!
//! The caller chooses the snapshot, durability and commit boundary. In
//! particular, block application can store a proof alongside the state,
//! and a sweep can advance its cursor alongside the removals.

use ergo_ser::modifier_id::TYPE_HEADER;
use redb::{ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};

use super::{StateError, MINIMAL_FULL_BLOCK_HEIGHT_KEY, SECTION_HEIGHT_INDEX, STATE_META};

/// Block sections: modifier_id (32 bytes) → section bytes.
/// Keyed by the section's own computed ID (not header_id).
/// Section ID = blake2b256_prefixed(type_id, header_id, section_digest).
const BLOCK_SECTIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_sections");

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

/// Keep the table open across a batch of lookups. Reading a section's
/// length or checking its presence need not allocate a copy of the bytes.
pub(crate) struct Sections<T>(T);

type ReadSections = Sections<redb::ReadOnlyTable<&'static [u8], &'static [u8]>>;
type WriteSections<'a> = Sections<redb::Table<'a, &'static [u8], &'static [u8]>>;

pub(crate) fn open(txn: &ReadTransaction) -> Result<ReadSections, redb::TableError> {
    txn.open_table(BLOCK_SECTIONS).map(Sections)
}

/// Used by startup recovery and migrations that must see pending writes.
pub(super) fn in_write(txn: &WriteTransaction) -> Result<WriteSections<'_>, StateError> {
    Ok(Sections(txn.open_table(BLOCK_SECTIONS)?))
}

pub(crate) struct SectionBytes<'a>(redb::AccessGuard<'a, &'static [u8]>);

impl std::ops::Deref for SectionBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.value()
    }
}

impl<T: ReadableTable<&'static [u8], &'static [u8]>> Sections<T> {
    pub(crate) fn get(&self, id: &[u8; 32]) -> Result<Option<SectionBytes<'_>>, StateError> {
        Ok(self.0.get(id.as_slice())?.map(SectionBytes))
    }

    pub(crate) fn contains(&self, id: &[u8; 32]) -> Result<bool, StateError> {
        Ok(self.get(id)?.is_some())
    }
}

/// An empty store need not have either table yet.
pub(crate) fn read(txn: &ReadTransaction, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
    let table = match open(txn) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let bytes = table.get(id)?.map(|row| row.to_vec());
    Ok(bytes)
}

pub(crate) fn modifier_type(
    txn: &ReadTransaction,
    id: &[u8; 32],
) -> Result<Option<u8>, StateError> {
    let tags = match txn.open_table(MODIFIER_TYPE_INDEX) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(tags.get(id.as_slice())?.map(|tag| tag.value()))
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

/// Height eviction retains the modifier tag and the section's height
/// tombstone. A late delivery still has to pass the prune guard.
pub(super) fn prune(txn: &WriteTransaction, ids: &[[u8; 32]]) -> Result<u32, StateError> {
    let mut table = txn.open_table(BLOCK_SECTIONS)?;
    let mut removed = 0;
    for id in ids {
        if table.remove(id.as_slice())?.is_some() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Refetch, expiry and duplicate removal clear tags even for missing bytes.
pub(crate) fn remove(txn: &WriteTransaction, ids: &[[u8; 32]]) -> Result<u32, StateError> {
    let removed = prune(txn, ids)?;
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
    tags: redb::Table<'a, &'static [u8], u8>,
}

impl<'a> Backfill<'a> {
    pub(super) fn open(txn: &'a WriteTransaction) -> Result<Self, StateError> {
        Ok(Self {
            sections: in_write(txn)?,
            tags: txn.open_table(MODIFIER_TYPE_INDEX)?,
        })
    }

    pub(super) fn tag_if_missing(&mut self, id: &[u8; 32], kind: u8) -> Result<bool, StateError> {
        if self.tags.get(id.as_slice())?.is_some() {
            return Ok(false);
        }
        if kind != TYPE_HEADER && !self.sections.contains(id)? {
            return Ok(false);
        }
        self.tags.insert(id.as_slice(), kind)?;
        Ok(true)
    }
}

/// The prune-guarded insert behind every typed section write: the section
/// bytes into `BLOCK_SECTIONS` and its type into `MODIFIER_TYPE_INDEX`,
/// unless the sentinel is above one and the section's
/// `SECTION_HEIGHT_INDEX` height is missing or below it
/// ([`StateError::PrunedSection`]).
pub(crate) fn insert(
    write_txn: &redb::WriteTransaction,
    modifier_id: &[u8; 32],
    section_bytes: &[u8],
    section_type: u8,
) -> Result<(), StateError> {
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
    if sentinel > 1 {
        // Section height — tombstone-retained by eviction so
        // sub-sentinel resurrection attempts are detected
        // post-eviction (see delete_block_sections_at_height_in_txn).
        // Fail-CLOSED on Ok(None): the boot backfill gate
        // makes SECTION_HEIGHT_INDEX complete
        // when sentinel > 1, so an unindexed section is
        // either an orphan or an attacker direct-write
        // attempt — either way, reject.
        let section_height: Option<u32> = match write_txn.open_table(SECTION_HEIGHT_INDEX) {
            Ok(t) => t.get(modifier_id.as_slice())?.map(|g| g.value()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.into()),
        };
        match section_height {
            Some(height) if height >= sentinel => {}
            Some(height) => {
                return Err(StateError::PrunedSection {
                    section_id: hex::encode(modifier_id),
                    section_height: height,
                    sentinel,
                });
            }
            None => {
                return Err(StateError::PrunedSection {
                    section_id: hex::encode(modifier_id),
                    section_height: 0,
                    sentinel,
                });
            }
        }
    }
    {
        let mut table = write_txn.open_table(BLOCK_SECTIONS)?;
        table.insert(modifier_id.as_slice(), section_bytes)?;
    }
    {
        let mut idx = write_txn.open_table(MODIFIER_TYPE_INDEX)?;
        idx.insert(modifier_id.as_slice(), section_type)?;
    }
    Ok(())
}

/// Write the AD proof of a block in the transaction that applies the block.
/// A proof the prune guard refuses is left out: the block does not need it.
pub(crate) fn insert_ad_proofs(
    write_txn: &redb::WriteTransaction,
    section_id: &[u8; 32],
    section_bytes: &[u8],
) -> Result<(), StateError> {
    match insert(
        write_txn,
        section_id,
        section_bytes,
        ergo_ser::modifier_id::TYPE_AD_PROOFS,
    ) {
        Err(error @ StateError::PrunedSection { .. }) => {
            tracing::debug!(%error, "left out the AD proof of an applied block");
            Ok(())
        }
        result => result,
    }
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
        assert_eq!(remove(&txn, &[id, id])?, 1);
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
        assert_eq!(prune(&txn, &[id])?, 1);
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
        assert_eq!(remove(&txn, &[id])?, 0);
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
            let mut pending = Backfill::open(&txn)?;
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
