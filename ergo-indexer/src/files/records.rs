//! Read only the parts needed for each indexed box. All locations and
//! all section bytes in one answer come from the caller's pinned views.
use super::{
    decode, inspect_transaction, invalid, output_record, Anchor, Body, Id, InputLocation, Lookup,
    OutputLocation, Piece, Snapshot, TransactionLocation, View,
};
use ergo_indexer_types::IndexedErgoBox;
use ergo_primitives::{
    digest::{Digest32, ModifierId},
    writer::VlqWriter,
};
use ergo_ser::{block_transactions::stored, token::TokenId};
use std::{io::Result, ops::Range};

enum Layout<D> {
    Direct(D),
    Full(Box<TransactionLocation>),
}

// The transaction's outputs share a single token table. Each page reads
// and retains only one copy for a run of requests in that transaction.
enum Table {
    Empty,
    Read,
    Reuse,
}

struct Request<T, D = ()> {
    source: T,
    layout: Layout<D>,
}

type Row = (
    Request<OutputLocation, Table>,
    Option<Request<InputLocation>>,
);

fn need(ranges: &mut Vec<Piece>, body: Body, bytes: Range<u32>) {
    ranges.push(Piece {
        block: Anchor {
            height: body.height,
            head: body.head,
        },
        bytes,
    });
}

fn whole(
    lookup: &mut Lookup<'_>,
    ranges: &mut Vec<Piece>,
    number: u64,
    id: Id,
) -> Result<Box<TransactionLocation>> {
    let tx = lookup
        .transaction(number)?
        .ok_or_else(|| invalid("unknown transaction"))?;
    if tx.transaction.id != id {
        return Err(invalid("box position disagrees with transaction ID"));
    }
    need(ranges, tx.body, tx.bytes.clone());
    Ok(Box::new(tx))
}

fn plan_output(
    lookup: &mut Lookup<'_>,
    ranges: &mut Vec<Piece>,
    out: OutputLocation,
    previous: Option<&OutputLocation>,
) -> Result<Request<OutputLocation, Table>> {
    let layout = match &out.direct {
        Some((tokens, bytes)) => {
            let table = if tokens.is_empty() {
                Table::Empty
            } else if previous.is_some_and(|p| {
                p.transaction == out.transaction
                    && p.body == out.body
                    && p.direct.as_ref().is_some_and(|(r, _)| r == tokens)
            }) {
                Table::Reuse
            } else {
                need(ranges, out.body, tokens.clone());
                Table::Read
            };
            need(ranges, out.body, bytes.clone());
            Layout::Direct(table)
        }
        None => Layout::Full(whole(lookup, ranges, out.transaction, out.id)?),
    };
    Ok(Request {
        source: out,
        layout,
    })
}

fn plan_input(
    lookup: &mut Lookup<'_>,
    ranges: &mut Vec<Piece>,
    input: InputLocation,
) -> Result<Request<InputLocation>> {
    let layout = match &input.direct {
        Some(bytes) => {
            need(ranges, input.body, bytes.clone());
            Layout::Direct(())
        }
        None => Layout::Full(whole(lookup, ranges, input.transaction, input.id)?),
    };
    Ok(Request {
        source: input,
        layout,
    })
}

pub(super) fn created(
    writer: &mut VlqWriter,
    number: u64,
    height: u32,
    tx: Id,
    ordinal: usize,
    candidate: ergo_ser::ergo_box::ErgoBoxCandidate,
) -> Result<(Id, IndexedErgoBox)> {
    let (id, box_data) = output_record(writer, tx, ordinal, candidate)?;
    Ok((
        id,
        IndexedErgoBox {
            box_data,
            global_index: number.try_into().map_err(decode)?,
            inclusion_height: height.try_into().map_err(decode)?,
            spending_tx_id: None,
            spending_height: None,
            spending_proof: None,
        },
    ))
}

fn resolve(
    row: Row,
    ids: &mut Vec<TokenId>,
    writer: &mut VlqWriter,
    mut next_output: impl FnMut() -> Result<Vec<u8>>,
    mut next_input: impl FnMut() -> Result<Vec<u8>>,
) -> Result<(Id, IndexedErgoBox)> {
    let (output, spend) = row;
    let out = output.source;
    let ordinal = usize::from(out.ordinal);
    let body = out.body;
    let candidate = match output.layout {
        Layout::Direct(table) => {
            match table {
                Table::Empty => *ids = Vec::new(),
                Table::Read => {
                    *ids = Vec::new();
                    let table = next_output()?;
                    let (tokens, extra) = table.as_chunks::<32>();
                    if !extra.is_empty() {
                        return Err(invalid("unaligned token table"));
                    }
                    *ids = tokens.iter().copied().map(TokenId::from_bytes).collect();
                }
                Table::Reuse => {}
            }
            stored::output(
                &next_output()?,
                body.version,
                &ModifierId::from_bytes(body.head),
                ids,
            )
            .map_err(decode)?
        }
        Layout::Full(tx) => {
            *ids = Vec::new();
            let decoded =
                inspect_transaction(&next_output()?, body.version, &body.head, &tx.transaction)?;
            decoded
                .output_candidates
                .into_iter()
                .nth(ordinal)
                .ok_or_else(|| invalid("unknown output ordinal"))?
        }
    };
    let (id, mut record) = created(writer, out.number, body.height, out.id, ordinal, candidate)?;
    if let Some(spend) = spend {
        let s = spend.source;
        let body = s.body;
        let input = match spend.layout {
            Layout::Direct(()) => stored::input(
                &next_input()?,
                body.version,
                &ModifierId::from_bytes(body.head),
            )
            .map_err(decode)?,
            Layout::Full(tx) => {
                let decoded =
                    inspect_transaction(&next_input()?, body.version, &body.head, &tx.transaction)?;
                decoded
                    .inputs
                    .into_iter()
                    .nth(usize::from(s.ordinal))
                    .ok_or_else(|| invalid("unknown input ordinal"))?
            }
        };
        if input.box_id.as_bytes() != &id
            || body.height < out.body.height
            || s.transaction <= out.transaction
        {
            return Err(invalid("spending input disagrees with indexed output"));
        }
        record.spending_tx_id = Some(Digest32::from_bytes(s.id));
        record.spending_height = Some(body.height.try_into().map_err(decode)?);
        record.spending_proof = Some(input.spending_proof);
    }
    Ok((id, record))
}

fn fetch(snapshot: &impl Snapshot, ranges: &[Piece]) -> Result<Vec<Vec<u8>>> {
    let bytes = snapshot.pieces(ranges)?;
    if bytes.len() != ranges.len()
        || bytes
            .iter()
            .zip(ranges)
            .any(|(b, p)| b.len() != p.bytes.len())
    {
        return Err(invalid("incorrect set of block ranges"));
    }
    Ok(bytes)
}

// Take each piece as it is decoded, freeing the buffers as we go.
fn pieces(bytes: &mut [Vec<u8>]) -> impl FnMut() -> Result<Vec<u8>> + '_ {
    let mut iter = bytes.iter_mut();
    move || {
        iter.next()
            .map(std::mem::take)
            .ok_or_else(|| invalid("missing block range"))
    }
}

// A single box never shares a token table or a spending lookup with
// another row. Keep its only request inline.
struct SingleBox {
    ranges: Vec<Piece>,
    split: usize,
    row: Row,
}

impl SingleBox {
    fn plan(lookup: &mut Lookup<'_>, out: OutputLocation, spent: bool) -> Result<Self> {
        let number = out.number;
        // At most a token table, one output and one spending input.
        let mut ranges = Vec::with_capacity(3);
        let output = plan_output(lookup, &mut ranges, out, None)?;
        let split = ranges.len();
        let input = if spent {
            lookup
                .spending_input(number)?
                .map(|i| plan_input(lookup, &mut ranges, i))
                .transpose()?
        } else {
            None
        };
        Ok(Self {
            ranges,
            split,
            row: (output, input),
        })
    }

    fn read(self, snapshot: &impl Snapshot) -> Result<(Id, IndexedErgoBox)> {
        let mut bytes = fetch(snapshot, &self.ranges)?;
        drop(self.ranges);
        let (outputs, inputs) = bytes.split_at_mut(self.split);
        let mut next_output = pieces(outputs);
        let mut next_input = pieces(inputs);
        resolve(
            self.row,
            &mut Vec::new(),
            &mut VlqWriter::new(),
            &mut next_output,
            &mut next_input,
        )
    }
}

// Keep a reordered batch within one spending lookup window, so grouping
// outputs cannot split spends of the same transaction across windows.
const SPEND_WINDOW: usize = 128;
const _: () = assert!(SPEND_WINDOW <= u8::MAX as usize + 1);

// Each item carries its unique destination in the original batch. Both
// callers use at most SPEND_WINDOW slots. Walk cycles without a second buffer.
fn restore_order<T, S>(values: &mut [T], slots: &mut [S], original: impl Fn(&S) -> u8) {
    debug_assert_eq!(values.len(), slots.len());
    for i in 0..slots.len() {
        while usize::from(original(&slots[i])) != i {
            let j = usize::from(original(&slots[i]));
            values.swap(i, j);
            slots.swap(i, j);
        }
    }
}

impl View {
    pub(super) fn outputs(
        &self,
        snapshot: &impl Snapshot,
        numbers: &[u64],
        spent: bool,
    ) -> Result<Vec<(Id, IndexedErgoBox)>> {
        self.read_boxes(snapshot, numbers, spent, std::convert::identity)
    }

    // The index is keyed by original box number, while the input bytes
    // live in the spending transaction. Group a bounded window of hits
    // by that transaction to reuse its checked block and directory.
    fn plan_spends(
        &self,
        lookup: &mut Lookup<'_>,
        numbers: &[u64],
        rows: &mut [Row],
        ranges: &mut Vec<Piece>,
    ) -> Result<()> {
        #[derive(Clone, Copy, Default)]
        struct Hit {
            slot: usize,
            tx: u64,
            ordinal: u16,
            order: u8,
        }

        let mut prior: Option<usize> = None;
        let mut plan = |hits: &mut [Hit]| -> Result<()> {
            let sorted = hits.is_sorted_by_key(|h| h.tx);
            if !sorted {
                hits.sort_unstable_by_key(|h| (h.tx, h.ordinal));
            }
            let start = ranges.len();
            for h in hits.iter() {
                let previous = prior.and_then(|i| rows[i].1.as_ref()).map(|r| &r.source);
                let input = lookup.input_at(numbers[h.slot], h.tx, h.ordinal, previous)?;
                rows[h.slot].1 = Some(plan_input(lookup, ranges, input)?);
                prior = Some(h.slot);
            }
            if !sorted {
                // Each hit adds one range, even on the full-transaction
                // fallback. Return these to hit order, skipping unspent slots.
                let added = &mut ranges[start..];
                restore_order(added, hits, |h| h.order);
            }
            Ok(())
        };
        // An all-live page has no input positions to plan.
        let mut pending = None;
        let mut used = 0;
        self.visit_spends(numbers, |slot, tx, ordinal| {
            let hits = pending.get_or_insert_with(|| [Hit::default(); SPEND_WINDOW]);
            hits[used] = Hit {
                slot,
                tx,
                ordinal,
                order: used as u8,
            };
            used += 1;
            if used == hits.len() {
                plan(hits)?;
                used = 0;
            }
            Ok(())
        })?;
        if let Some(hits) = &mut pending {
            plan(&mut hits[..used])?;
        }
        Ok(())
    }

    // Change notifications retain the verified ID. Pages only need the
    // record, so project it before collecting a potentially large payout.
    fn read_boxes<T>(
        &self,
        snapshot: &impl Snapshot,
        numbers: &[u64],
        spent: bool,
        project: impl Fn((Id, IndexedErgoBox)) -> T,
    ) -> Result<Vec<T>> {
        let mut lookup = self.lookup();
        if let &[n] = numbers {
            let out = lookup
                .output(n)?
                .ok_or_else(|| invalid("unknown box number"))?;
            let request = SingleBox::plan(&mut lookup, out, spent)?;
            drop(lookup);
            return Ok(vec![project(request.read(snapshot)?)]);
        }
        let mut ranges = Vec::new();
        let mut rows: Vec<Row> = Vec::with_capacity(numbers.len());
        for &n in numbers {
            let prior = rows.last().map(|(out, _)| &out.source);
            let out = lookup
                .output_after(n, prior)?
                .ok_or_else(|| invalid("unknown box number"))?;
            rows.push((plan_output(&mut lookup, &mut ranges, out, prior)?, None));
        }
        // Each lookup retains just the last directory and block. Plan the
        // spending inputs in a second pass so adjacent outputs of a payout
        // (and adjacent inputs of a consolidation) reuse that block.
        let split = ranges.len();
        if spent {
            self.plan_spends(&mut lookup, numbers, &mut rows, &mut ranges)?;
        }
        drop(lookup);
        let mut bytes = fetch(snapshot, &ranges)?;
        // The result buffer can be large. Release the validated range
        // descriptions before reserving it.
        drop(ranges);
        let (outputs, inputs) = bytes.split_at_mut(split);
        let mut next_output = pieces(outputs);
        let mut next_input = pieces(inputs);
        let mut writer = VlqWriter::new();
        let mut ids = Vec::new();
        let mut result = Vec::with_capacity(rows.len());
        for row in rows {
            let record = resolve(
                row,
                &mut ids,
                &mut writer,
                &mut next_output,
                &mut next_input,
            )?;
            result.push(project(record));
        }
        Ok(result)
    }

    /// Transaction pages interleave old inputs with consecutive outputs.
    /// Read by creation order to share directories, then give each result
    /// back to its original slot, including repeated box numbers.
    pub(super) fn transaction_boxes(
        &self,
        snapshot: &impl Snapshot,
        numbers: &[u64],
    ) -> Result<Vec<IndexedErgoBox>> {
        if !(4..=SPEND_WINDOW).contains(&numbers.len())
            || numbers.is_sorted()
            || numbers.is_sorted_by(|a, b| a >= b)
        {
            return self.boxes(snapshot, numbers);
        }
        let mut slots = [0u8; SPEND_WINDOW];
        let slots = &mut slots[..numbers.len()];
        for (i, slot) in slots.iter_mut().enumerate() {
            *slot = i as u8;
        }
        slots.sort_unstable_by_key(|&slot| numbers[usize::from(slot)]);
        let mut ordered = [0; SPEND_WINDOW];
        for (&slot, n) in slots.iter().zip(&mut ordered) {
            *n = numbers[usize::from(slot)];
        }
        let mut rows = self.boxes(snapshot, &ordered[..numbers.len()])?;
        restore_order(&mut rows, slots, |&i| i);
        Ok(rows)
    }

    pub fn boxes(&self, snapshot: &impl Snapshot, numbers: &[u64]) -> Result<Vec<IndexedErgoBox>> {
        self.read_boxes(snapshot, numbers, true, |(_, record)| record)
    }

    pub fn box_by_id(&self, snapshot: &impl Snapshot, id: &Id) -> Result<Option<IndexedErgoBox>> {
        self.lookup().match_output(
            id,
            |lookup, out| SingleBox::plan(lookup, out, true)?.read(snapshot),
            |record| Ok(record.is_spent()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_adjacent_requests_for_the_same_table_share_a_read() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let view =
            super::super::Index::open(dir.path(), Anchor::default(), 0, |_| Ok(None))?.view();
        let mut lookup = view.lookup();
        let mut ranges = Vec::new();
        let mut previous = None;
        for (transaction, ordinal, table) in [
            (0, 3, 64..96),
            (0, 0, 64..96),
            (0, 3, 64..96),
            (1, 0, 128..128),
            (0, 2, 64..96),
            (2, 0, 256..320),
        ] {
            let start = table.end + 1 + u32::from(ordinal);
            let out = OutputLocation {
                body: Body {
                    height: 1,
                    head: [2; 32],
                    version: 1,
                },
                number: transaction * 4 + u64::from(ordinal),
                transaction,
                ordinal,
                id: [transaction as u8; 32],
                direct: Some((table, start..start + 1)),
            };
            let row = plan_output(&mut lookup, &mut ranges, out, previous.as_ref())?;
            previous = Some(row.source);
        }
        let spans: Vec<_> = ranges.into_iter().map(|p| p.bytes).collect();
        assert_eq!(
            spans,
            [
                64..96,
                100..101,
                97..98,
                100..101,
                129..130,
                64..96,
                99..100,
                256..320,
                321..322
            ]
        );
        Ok(())
    }
}
