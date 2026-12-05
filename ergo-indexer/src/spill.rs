//! Spill-row storage, one table per parent kind.
//!
//! A parent record (address, template or token) keeps its newest list entries
//! in its own row and moves each full page of 512 older entries into a spill
//! row (see [`crate::segment_buffer`]). Each kind stores its spill rows in its
//! own table, as the parent records already are:
//!
//! | Kind     | Table               | Key                                                    |
//! |----------|---------------------|--------------------------------------------------------|
//! | address  | `segments`          | `box_segment_id(tree_hash, n)`, `tx_segment_id(tree_hash, n)` |
//! | template | `template_segments` | `template_hash ‖ u32be(n)`                             |
//! | token    | `token_segments`    | `token_id ‖ u32be(n)`                                  |
//!
//! Within a table, a key is determined by its parent id, list and page number.
//!
//! The kind is a type parameter of the per-block staging ([`Staged`]) and of
//! the table handle ([`SpillTable`]), and [`SpillParent`] fixes the kind of
//! each record type. The list operations in `segment_buffer` take a record and
//! the staging and table of that record's kind, so passing another kind's
//! staging or table is a type error.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::marker::PhantomData;

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use redb::{ReadableTable, Table, TableDefinition, WriteTransaction};

use crate::address::IndexedAddress;
use crate::error::{IndexerError, SpillParentKind};
use crate::segment::{read_persisted_segment, Segment};
use crate::segment_id::box_segment_id;
use crate::store::tables::{
    ADDRESS_SEGMENTS, LEGACY_SHARED_SEGMENTS, TEMPLATE_SEGMENTS, TOKEN_SEGMENTS,
};
use crate::template::IndexedTemplate;
use crate::token::IndexedToken;

/// A parent kind: the table its spill rows live in and how their keys are
/// formed.
pub(crate) trait SpillKind: 'static {
    const KIND: SpillParentKind;
    const TABLE: TableDefinition<'static, &'static [u8], &'static [u8]>;
    type Key: Copy + Eq + Hash;

    /// Key of box spill row `n` of `parent`.
    fn box_key(parent: &Digest32, n: i32) -> Self::Key;

    fn key_bytes(key: &Self::Key) -> &[u8];
}

/// Address spill rows. Keys keep the Scala-compatible derivation
/// (`box_segment_id` / `tx_segment_id` of the tree hash).
pub(crate) enum AddressSpills {}

/// Template spill rows, keyed by [`RawSpillKey`] of the template hash.
pub(crate) enum TemplateSpills {}

/// Token spill rows, keyed by [`RawSpillKey`] of the token id.
pub(crate) enum TokenSpills {}

/// Template spill rows in the schema 2-3 layout, which the 2 → 3 migration
/// still writes: the shared `segments` table, keyed by `box_segment_id` of the
/// template hash. The 3 → 4 migration then moves them to `template_segments`.
pub(crate) enum LegacyTemplateSpills {}

impl SpillKind for AddressSpills {
    const KIND: SpillParentKind = SpillParentKind::Address;
    const TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> = ADDRESS_SEGMENTS;
    type Key = Digest32;

    fn box_key(parent: &Digest32, n: i32) -> Digest32 {
        box_segment_id(parent, n)
    }

    fn key_bytes(key: &Digest32) -> &[u8] {
        key.as_bytes()
    }
}

impl SpillKind for TemplateSpills {
    const KIND: SpillParentKind = SpillParentKind::Template;
    const TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> = TEMPLATE_SEGMENTS;
    type Key = RawSpillKey;

    fn box_key(parent: &Digest32, n: i32) -> RawSpillKey {
        RawSpillKey::new(parent, n)
    }

    fn key_bytes(key: &RawSpillKey) -> &[u8] {
        &key.0
    }
}

impl SpillKind for TokenSpills {
    const KIND: SpillParentKind = SpillParentKind::Token;
    const TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> = TOKEN_SEGMENTS;
    type Key = RawSpillKey;

    fn box_key(parent: &Digest32, n: i32) -> RawSpillKey {
        RawSpillKey::new(parent, n)
    }

    fn key_bytes(key: &RawSpillKey) -> &[u8] {
        &key.0
    }
}

impl SpillKind for LegacyTemplateSpills {
    const KIND: SpillParentKind = SpillParentKind::Template;
    const TABLE: TableDefinition<'static, &'static [u8], &'static [u8]> = LEGACY_SHARED_SEGMENTS;
    type Key = Digest32;

    fn box_key(parent: &Digest32, n: i32) -> Digest32 {
        box_segment_id(parent, n)
    }

    fn key_bytes(key: &Digest32) -> &[u8] {
        key.as_bytes()
    }
}

/// `parent ‖ u32be(n)`: 36 bytes, so a parent's rows sort together in page
/// order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct RawSpillKey([u8; 36]);

impl RawSpillKey {
    /// `n` is a page number below a parent's (non-negative) page count.
    pub(crate) fn new(parent: &Digest32, n: i32) -> Self {
        debug_assert!(n >= 0, "spill page number must be non-negative");
        let mut key = [0u8; 36];
        key[..32].copy_from_slice(parent.as_bytes());
        key[32..].copy_from_slice(&(n as u32).to_be_bytes());
        Self(key)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A record type whose list spills, and the kind its spill rows belong to.
pub(crate) trait SpillParent {
    type Kind: SpillKind;

    /// The id the record's spill keys are formed from.
    fn spill_parent(&self) -> Digest32;

    fn segment_mut(&mut self) -> &mut crate::segment::Segment;
}

impl SpillParent for IndexedAddress {
    type Kind = AddressSpills;

    fn spill_parent(&self) -> Digest32 {
        self.tree_hash
    }

    fn segment_mut(&mut self) -> &mut Segment {
        &mut self.segment
    }
}

impl SpillParent for IndexedTemplate {
    type Kind = TemplateSpills;

    fn spill_parent(&self) -> Digest32 {
        self.template_hash
    }

    fn segment_mut(&mut self) -> &mut Segment {
        &mut self.segment
    }
}

impl SpillParent for IndexedToken {
    type Kind = TokenSpills;

    fn spill_parent(&self) -> Digest32 {
        self.token_id
    }

    fn segment_mut(&mut self) -> &mut Segment {
        &mut self.segment
    }
}

/// A template rebuilt by the 2 → 3 migration, which writes the schema 2-3
/// layout.
pub(crate) struct LegacyTemplate<'a>(pub(crate) &'a mut IndexedTemplate);

impl SpillParent for LegacyTemplate<'_> {
    type Kind = LegacyTemplateSpills;

    fn spill_parent(&self) -> Digest32 {
        self.0.template_hash
    }

    fn segment_mut(&mut self) -> &mut Segment {
        &mut self.0.segment
    }
}

/// Spill rows written and deleted while applying or rolling back one block
/// (or one rebuild chunk), for one kind. Persisted by
/// `segment_buffer::flush_staged_spills`.
pub(crate) struct Staged<K: SpillKind> {
    pub(crate) rows: HashMap<K::Key, Segment>,
    /// Rows removed by a merge-back. A delete wins over a staged row.
    pub(crate) deleted: HashSet<K::Key>,
}

impl<K: SpillKind> Default for Staged<K> {
    fn default() -> Self {
        Self {
            rows: HashMap::new(),
            deleted: HashSet::new(),
        }
    }
}

impl<K: SpillKind> Staged<K> {
    pub(crate) fn clear(&mut self) {
        self.rows.clear();
        self.deleted.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.deleted.is_empty()
    }
}

/// The per-block staging of all three kinds.
#[derive(Default)]
pub(crate) struct SpillStaging {
    pub(crate) address: Staged<AddressSpills>,
    pub(crate) template: Staged<TemplateSpills>,
    pub(crate) token: Staged<TokenSpills>,
}

impl SpillStaging {
    pub(crate) fn clear(&mut self) {
        self.address.clear();
        self.template.clear();
        self.token.clear();
    }
}

/// A write transaction's handle on one kind's spill table.
pub(crate) struct SpillTable<'txn, K: SpillKind> {
    table: Table<'txn, &'static [u8], &'static [u8]>,
    kind: PhantomData<K>,
}

impl<'txn, K: SpillKind> SpillTable<'txn, K> {
    pub(crate) fn open(txn: &'txn WriteTransaction) -> Result<Self, IndexerError> {
        Ok(Self {
            table: txn.open_table(K::TABLE)?,
            kind: PhantomData,
        })
    }

    /// Read and decode a row. A row with trailing bytes is an error, so a
    /// malformed row is never loaded, changed and written back clean.
    pub(crate) fn get(&self, key: &K::Key) -> Result<Option<Segment>, IndexerError> {
        let Some(guard) = self.table.get(K::key_bytes(key))? else {
            return Ok(None);
        };
        decode_spill(guard.value()).map(Some)
    }

    /// Write one row under `key`, serialized by `serialize` into the shared
    /// `writer` (see `apply::write_then_insert`).
    pub(crate) fn write_row(
        &mut self,
        key: &K::Key,
        writer: &mut ergo_primitives::writer::VlqWriter,
        serialize: impl FnOnce(&mut ergo_primitives::writer::VlqWriter) -> Result<(), IndexerError>,
    ) -> Result<(), IndexerError> {
        crate::apply::write_then_insert(&mut self.table, writer, K::key_bytes(key), serialize)
    }

    /// The bare table, for tests that plant malformed rows.
    #[cfg(test)]
    pub(crate) fn raw_mut(&mut self) -> &mut Table<'txn, &'static [u8], &'static [u8]> {
        &mut self.table
    }

    pub(crate) fn remove(&mut self, key: &K::Key) -> Result<(), IndexerError> {
        self.table.remove(K::key_bytes(key))?;
        Ok(())
    }
}

/// Decode one spill row, rejecting trailing bytes.
pub(crate) fn decode_spill(bytes: &[u8]) -> Result<Segment, IndexerError> {
    let mut r = VlqReader::new(bytes);
    let seg = read_persisted_segment(&mut r).map_err(|source| IndexerError::DbDecode {
        context: "segment",
        source,
    })?;
    if !r.is_empty() {
        return Err(IndexerError::DbRowLength {
            context: "segment",
            expected: r.position(),
            got: bytes.len(),
        });
    }
    Ok(seg)
}

#[cfg(test)]
mod tests {
    use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

    use super::*;
    use crate::apply::TemplateKey;
    use crate::segment_id::tx_segment_id;
    use crate::test_fixtures::{blocks, build, token_id, tree_id, TREE_A};

    /// Each kind's spilled pages land in its own table under its own key
    /// form, and the address table holds exactly the address pages.
    #[test]
    fn each_kind_spills_into_its_own_table() {
        let dir = tempfile::tempdir().unwrap();
        let store = build(
            &dir.path().join("indexer.redb"),
            &blocks(true),
            TemplateKey::Current,
        );
        let tree_a = tree_id(TREE_A);
        let template = crate::template::template_hash_for_box_bytes(&hex::decode(TREE_A).unwrap())
            .unwrap()
            .unwrap();
        let read = store.db().begin_read().unwrap();
        let addresses = read.open_table(ADDRESS_SEGMENTS).unwrap();
        let templates = read.open_table(TEMPLATE_SEGMENTS).unwrap();
        let tokens = read.open_table(TOKEN_SEGMENTS).unwrap();
        for n in 0..2 {
            assert!(addresses
                .get(box_segment_id(&tree_a, n).as_bytes().as_slice())
                .unwrap()
                .is_some());
            assert!(templates
                .get(RawSpillKey::new(&template, n).as_bytes())
                .unwrap()
                .is_some());
            assert!(tokens
                .get(RawSpillKey::new(&token_id(), n).as_bytes())
                .unwrap()
                .is_some());
        }
        let mut address_pages = 0;
        for row in read
            .open_table(crate::store::tables::INDEXED_ADDRESS)
            .unwrap()
            .iter()
            .unwrap()
        {
            let (_, value) = row.unwrap();
            let addr = crate::address::read_indexed_address(
                &mut ergo_primitives::reader::VlqReader::new(value.value()),
            )
            .unwrap();
            for n in 0..addr.segment.box_segment_count {
                assert!(addresses
                    .get(box_segment_id(&addr.tree_hash, n).as_bytes().as_slice())
                    .unwrap()
                    .is_some());
            }
            for n in 0..addr.segment.tx_segment_count {
                assert!(addresses
                    .get(tx_segment_id(&addr.tree_hash, n).as_bytes().as_slice())
                    .unwrap()
                    .is_some());
            }
            address_pages += addr.segment.box_segment_count + addr.segment.tx_segment_count;
        }
        assert_eq!(addresses.len().unwrap(), address_pages as u64);
    }
}
