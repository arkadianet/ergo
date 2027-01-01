//! Reading the tree at one block while the next ones are applied.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use redb::{Database, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable};

use super::base::Base;
use super::journal::Slot;
use super::{damaged, root_of, Layer, Store, TreeFiles, TreeRow};
use crate::store::{StateError, AVL_NODES, STATE_META};

/// The tree at one record. The files it reads stay open, and the journal keeps
/// what later records replace, until this is dropped.
pub struct TreeView {
    /// The store, and the record this reader is registered with.
    registered: Option<(Arc<Store>, u64)>,
    seq: u64,
    base: Arc<Base>,
    layers: Vec<Arc<Layer>>,
}

impl TreeView {
    /// The tree after the last commit.
    pub(super) fn newest(store: &Arc<Store>) -> Self {
        let mut index = store.index_mut();
        let seq = index.tip.seq;
        *index.readers.entry(seq).or_default() += 1;
        Self {
            registered: Some((Arc::clone(store), seq)),
            seq,
            base: Arc::clone(&index.base),
            layers: index.layers.clone(),
        }
    }

    /// For journals that no record is added to any more.
    pub(super) fn unregistered(seq: u64, base: Arc<Base>, layers: Vec<Arc<Layer>>) -> Self {
        Self {
            registered: None,
            seq,
            base,
            layers,
        }
    }

    /// Go on to record `seq`, which was committed after this view was made.
    /// `false` if this view cannot; a new one can.
    fn advance(&mut self, seq: u64) -> bool {
        let Some((_, from)) = &self.registered else {
            return false;
        };
        if seq < *from {
            return false;
        }
        // A new journal was started in between. It does not keep what this
        // reader would need.
        let last = self.layers.last().expect("one journal");
        if seq > last.last.load(Ordering::Acquire) {
            return false;
        }
        self.seq = seq;
        true
    }

    fn get(&self, id: u64) -> Result<Option<Vec<u8>>, StateError> {
        for layer in self.layers.iter().rev() {
            let slot = layer.slots().at(self.seq, id);
            if let Some(slot) = slot {
                return layer.read(id, slot);
            }
        }
        self.base.get(id)
    }

    /// Visit all nodes in the order of their ids.
    pub(super) fn scan(
        &self,
        mut visit: impl FnMut(u64, &[u8]) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        // The newest journal comes first, so that its version is kept.
        let mut changed: Vec<(u64, u32, Slot)> = Vec::new();
        for (n, layer) in self.layers.iter().rev().enumerate() {
            let slots = layer.slots();
            changed.reserve_exact(slots.newest.len());
            for id in slots.newest.keys() {
                if let Some(slot) = slots.at(self.seq, *id) {
                    changed.push((*id, n as u32, slot));
                }
            }
        }
        changed.sort_unstable_by_key(|(id, n, _)| (*id, *n));
        changed.dedup_by_key(|(id, _, _)| *id);
        let mut changed = changed.into_iter().peekable();
        let read = |(id, n, slot): (u64, u32, Slot)| {
            self.layers[self.layers.len() - 1 - n as usize].read(id, slot)
        };
        self.base.scan(0..self.base.blocks(), |id, node| {
            while let Some(change) = changed.next_if(|(changed, _, _)| *changed < id) {
                if let Some(node) = read(change)? {
                    visit(change.0, &node)?;
                }
            }
            match changed.next_if(|(changed, _, _)| *changed == id) {
                Some(change) => match read(change)? {
                    Some(node) => visit(id, &node),
                    None => Ok(()),
                },
                None => visit(id, node),
            }
        })?;
        for change in changed {
            if let Some(node) = read(change)? {
                visit(change.0, &node)?;
            }
        }
        Ok(())
    }
}

impl Drop for TreeView {
    fn drop(&mut self) {
        if let Some((store, seq)) = &self.registered {
            let mut index = store.index_mut();
            if let Some(count) = index.readers.get_mut(seq) {
                *count -= 1;
                if *count == 0 {
                    index.readers.remove(seq);
                }
            }
        }
    }
}

/// The nodes of the state tree at the block of one `state.redb` transaction.
pub struct NodeReader(Source);

enum Source {
    Files(TreeView),
    /// The table that versions before 0.20 used, in a directory that no newer
    /// node has opened yet.
    Table(ReadOnlyTable<u64, &'static [u8]>),
    /// There is no state yet.
    Empty,
}

impl NodeReader {
    pub(crate) fn files(view: TreeView) -> Self {
        Self(Source::Files(view))
    }

    pub(super) fn from_table(txn: &ReadTransaction) -> Result<Self, StateError> {
        match txn.open_table(AVL_NODES) {
            Ok(table) => Ok(Self(Source::Table(table))),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(Self(Source::Empty)),
            Err(error) => Err(error.into()),
        }
    }

    /// Open a transaction of the running node's database, and the tree at the
    /// same block.
    pub(crate) fn begin_read(
        db: &Database,
        files: Option<&TreeFiles>,
    ) -> Result<(ReadTransaction, Self), StateError> {
        // The view comes first, so that everything the transaction can name is
        // still there. It only fails to reach the transaction's record if a
        // whole journal was written, or the tree replaced, in between.
        for _ in 0..100 {
            let view = files.and_then(TreeFiles::view);
            let txn = db.begin_read()?;
            let Some(row) = TreeRow::read(&txn)? else {
                let nodes = Self::from_table(&txn)?;
                return Ok((txn, nodes));
            };
            if files.is_none() {
                return Err(StateError::InvalidPrecondition {
                    what: "the state tree files of this database are not open",
                });
            }
            if let Some(mut view) = view {
                let same = view.registered.as_ref().map(|(store, _)| store.id) == Some(row.store);
                if same && view.advance(row.seq) {
                    return Ok((txn, Self::files(view)));
                }
            }
            std::thread::yield_now();
        }
        Err(StateError::InternalInvariant {
            what: "state tree files: no view of the transaction's block",
        })
    }

    pub(crate) fn begin_at(
        db: &Database,
        files: Option<&TreeFiles>,
        offline: Option<&Path>,
    ) -> Result<(ReadTransaction, Self), StateError> {
        if let (None, Some(path)) = (files, offline) {
            let txn = db.begin_read()?;
            let nodes = Self::open_offline(path, &txn)?;
            return Ok((txn, nodes));
        }
        Self::begin_read(db, files)
    }

    /// The tree at the block of `txn`, for a command that has `database` open
    /// while no node runs. Changes nothing.
    pub fn open_offline(database: &Path, txn: &ReadTransaction) -> Result<Self, StateError> {
        let Some(row) = TreeRow::read(txn)? else {
            return Self::from_table(txn);
        };
        let expected = expected_state(txn)?;
        let store = TreeFiles::open_store(&root_of(database), row, expected, true)?;
        Ok(Self::files(TreeView::newest(&Arc::new(store))))
    }

    /// The bytes of a node, checked against their checksum.
    pub fn get(&self, id: u64) -> Result<Option<Vec<u8>>, StateError> {
        match &self.0 {
            Source::Files(view) => view.get(id),
            Source::Table(table) => Ok(table.get(id)?.map(|node| node.value().to_vec())),
            Source::Empty => Ok(None),
        }
    }

    /// Visit all nodes in the order of their ids.
    pub fn scan(
        &self,
        mut visit: impl FnMut(u64, &[u8]) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        match &self.0 {
            Source::Files(view) => view.scan(visit),
            Source::Table(table) => {
                for row in table.iter()? {
                    let (id, node) = row?;
                    visit(id.value(), node.value())?;
                }
                Ok(())
            }
            Source::Empty => Ok(()),
        }
    }
}

/// Height and state root that `state.redb` records.
pub(crate) fn expected_state(txn: &ReadTransaction) -> Result<Option<(u32, [u8; 33])>, StateError> {
    let table = match txn.open_table(STATE_META) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(row) = table.get("root")? else {
        return Ok(None);
    };
    match row.value().split_first_chunk::<4>() {
        Some((height, rest)) if rest.len() == 42 => Ok(Some((
            u32::from_be_bytes(*height),
            rest[1..34].try_into().expect("33 bytes"),
        ))),
        _ => Err(damaged(
            Path::new("state.redb"),
            "the row of the state root has another length",
        )),
    }
}
