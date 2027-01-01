//! Event payloads are needed only near the tip. Reconstruct old inputs
//! by number and check the full ID before handing a box to the observer.
//! Keep just the identities of announcements still inside the window.
use super::{
    decode, inspect_transaction, invalid, records, Anchor, Id, Index, Snapshot, View, Wire,
};
use crate::{BlockChanges, BoxChange, BoxChangeKind, IndexerObserver};
use ergo_primitives::{digest::Digest32, writer::VlqWriter};
use std::{collections::BTreeMap, io::Result, sync::Arc};

pub(super) struct Observations {
    observer: Arc<dyn IndexerObserver>,
    through: u32,
    announced: BTreeMap<u32, Id>,
}

impl Observations {
    pub(super) fn new(observer: Arc<dyn IndexerObserver>, through: u32) -> Self {
        Self {
            observer,
            through,
            announced: BTreeMap::new(),
        }
    }

    pub(super) fn applied(
        &mut self,
        snapshot: &impl Snapshot,
        index: &Index,
        block: &Wire,
        genesis: &[Id],
    ) -> Result<()> {
        let at = index.window().tip().anchor;
        let tip = snapshot.tip().height.max(snapshot.headers());
        if at.height <= self.through || !self.observer.observes(at.height, tip, None) {
            return Ok(());
        }
        let view = index.view();
        let changes = describe(snapshot, &view, at, block, genesis)?;
        self.observer.on_committed(changes);
        self.announced.insert(at.height, at.head);
        Ok(())
    }

    pub(super) fn sealed(&mut self, base: u32) {
        self.announced.retain(|h, _| *h > base);
    }

    pub(super) fn rollback(
        &mut self,
        snapshot: &impl Snapshot,
        index: &Index,
        fork: Anchor,
        genesis: &[Id],
    ) -> Result<()> {
        self.through = self.through.min(fork.height);
        let tip = snapshot.tip().height.max(snapshot.headers());
        let view = index.view();
        while let Some((&height, &head)) = self.announced.last_key_value() {
            if height <= fork.height {
                break;
            }
            let at = Anchor { height, head };
            let id = Digest32::from_bytes(at.head);
            if self.observer.observes(at.height, tip, Some(&id)) {
                let block = snapshot.block(at)?;
                let mut changes = describe(snapshot, &view, at, &block, genesis)?;
                changes.boxes.reverse();
                for change in &mut changes.boxes {
                    change.kind = match change.kind {
                        BoxChangeKind::Created => BoxChangeKind::Reverted,
                        BoxChangeKind::Spent => {
                            change.record.spending_height = None;
                            change.record.spending_proof = None;
                            change.record.spending_tx_id = None;
                            BoxChangeKind::Unspent
                        }
                        _ => unreachable!("only forward changes were collected"),
                    };
                }
                self.observer.on_committed(changes);
            }
            self.announced.remove(&at.height);
        }
        Ok(())
    }
}

fn describe(
    snapshot: &impl Snapshot,
    view: &View,
    at: Anchor,
    wire: &Wire,
    genesis: &[Id],
) -> Result<BlockChanges> {
    let height = at.height;
    let (first, positions) =
        if let Some(layer) = view.layers().iter().rev().find(|l| l.tip.anchor == at) {
            (
                layer.previous.next_box,
                std::borrow::Cow::Borrowed(&layer.block),
            )
        } else {
            let located = view
                .spill
                .as_ref()
                .ok_or_else(|| invalid("missing announced layer"))?
                .located(height)?;
            (located.first_box, std::borrow::Cow::Owned(located.block))
        };
    if positions.head != at.head
        || ergo_storage::hash(&wire.header) != at.head
        || !wire.transactions.starts_with(&at.head)
    {
        return Err(invalid("event bytes for another block"));
    }
    let mut txs = Vec::new();
    let mut wanted = Vec::new();
    for i in 0..positions.transactions.len() {
        let (row, span) = positions.transaction(i)?;
        let bytes = wire
            .transactions
            .get(span.start as usize..span.end as usize)
            .ok_or_else(|| invalid("short event transaction"))?;
        let tx = inspect_transaction(bytes, positions.version, &at.head, row)?;
        for (input, known) in tx.inputs.iter().zip(&row.inputs) {
            if known.number < first && !genesis.contains(input.box_id.as_bytes()) {
                wanted.push(known.number);
            }
        }
        txs.push((tx, row));
    }
    let mut old = view.outputs(snapshot, &wanted, false)?.into_iter();
    let mut fresh = Vec::new();
    let mut boxes = Vec::new();
    let mut writer = VlqWriter::new();
    for (tx, row) in txs {
        let tx_id = Digest32::from_bytes(row.id);
        for (input, known) in tx.inputs.into_iter().zip(&row.inputs) {
            if genesis.contains(input.box_id.as_bytes()) {
                continue;
            }
            let (got, mut record) = if known.number < first {
                old.next().ok_or_else(|| invalid("missing event input"))?
            } else {
                let n: usize = (known.number - first).try_into().map_err(decode)?;
                fresh
                    .get(n)
                    .cloned()
                    .ok_or_else(|| invalid("unknown intra-block event input"))?
            };
            if &got != input.box_id.as_bytes() {
                return Err(invalid("event input differs from indexed box"));
            }
            record.spending_tx_id = Some(tx_id);
            record.spending_height = Some(height.try_into().map_err(decode)?);
            record.spending_proof = Some(input.spending_proof);
            boxes.push(BoxChange {
                kind: BoxChangeKind::Spent,
                box_id: input.box_id,
                tx_id,
                record,
            });
        }
        for (ordinal, candidate) in tx.output_candidates.into_iter().enumerate() {
            let n = first
                .checked_add(fresh.len() as u64)
                .ok_or_else(|| invalid("event box number overflow"))?;
            let (id, record) =
                records::created(&mut writer, n, height, row.id, ordinal, candidate)?;
            fresh.push((id, record.clone()));
            boxes.push(BoxChange {
                kind: BoxChangeKind::Created,
                box_id: Digest32::from_bytes(id),
                tx_id,
                record,
            });
        }
    }
    Ok(BlockChanges {
        height,
        header_id: Digest32::from_bytes(at.head),
        boxes,
    })
}
