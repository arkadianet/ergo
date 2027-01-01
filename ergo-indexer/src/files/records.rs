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

enum Layout {
    Direct,
    Full(Box<TransactionLocation>),
}

struct Request<T> {
    source: T,
    layout: Layout,
}

type Row = (Request<OutputLocation>, Option<Request<InputLocation>>);

fn need(ranges: &mut Vec<Piece>, body: Body, bytes: Range<u32>) {
    ranges.push(Piece {
        block: Anchor {
            height: body.height,
            head: body.head,
        },
        bytes,
    });
}

fn whole(lookup: &mut Lookup<'_>, ranges: &mut Vec<Piece>, number: u64, id: Id) -> Result<Layout> {
    let tx = lookup
        .transaction(number)?
        .ok_or_else(|| invalid("unknown transaction"))?;
    if tx.transaction.id != id {
        return Err(invalid("box position disagrees with transaction ID"));
    }
    need(ranges, tx.body, tx.bytes.clone());
    Ok(Layout::Full(Box::new(tx)))
}

fn plan_output(
    lookup: &mut Lookup<'_>,
    ranges: &mut Vec<Piece>,
    out: OutputLocation,
) -> Result<Request<OutputLocation>> {
    let layout = match &out.direct {
        Some((tokens, bytes)) => {
            if !tokens.is_empty() {
                need(ranges, out.body, tokens.clone());
            }
            need(ranges, out.body, bytes.clone());
            Layout::Direct
        }
        None => whole(lookup, ranges, out.transaction, out.id)?,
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
            Layout::Direct
        }
        None => whole(lookup, ranges, input.transaction, input.id)?,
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
    writer: &mut VlqWriter,
    mut next_output: impl FnMut() -> Result<Vec<u8>>,
    mut next_input: impl FnMut() -> Result<Vec<u8>>,
) -> Result<(Id, IndexedErgoBox)> {
    let (output, spend) = row;
    let out = output.source;
    let ordinal = usize::from(out.ordinal);
    let body = out.body;
    let candidate = match output.layout {
        Layout::Direct => {
            let mut ids = Vec::new();
            if out.direct.as_ref().is_some_and(|(r, _)| !r.is_empty()) {
                let table = next_output()?;
                let (tokens, extra) = table.as_chunks::<32>();
                if !extra.is_empty() {
                    return Err(invalid("unaligned token table"));
                }
                ids.extend(tokens.iter().copied().map(TokenId::from_bytes));
            }
            stored::output(
                &next_output()?,
                body.version,
                &ModifierId::from_bytes(body.head),
                &ids,
            )
            .map_err(decode)?
        }
        Layout::Full(tx) => {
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
            Layout::Direct => stored::input(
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

// Take each piece as it is decoded, freeing the buffers as we go.
fn pieces(bytes: &mut [Vec<u8>]) -> impl FnMut() -> Result<Vec<u8>> + '_ {
    let mut iter = bytes.iter_mut();
    move || {
        iter.next()
            .map(std::mem::take)
            .ok_or_else(|| invalid("missing block range"))
    }
}

impl View {
    pub(super) fn outputs(
        &self,
        snapshot: &impl Snapshot,
        numbers: &[u64],
        spent: bool,
    ) -> Result<Vec<(Id, IndexedErgoBox)>> {
        let mut lookup = self.lookup();
        let mut ranges = Vec::new();
        let mut rows: Vec<Row> = Vec::with_capacity(numbers.len());
        for &n in numbers {
            let prior = rows.last().map(|(out, _)| &out.source);
            let out = lookup
                .output_after(n, prior)?
                .ok_or_else(|| invalid("unknown box number"))?;
            rows.push((plan_output(&mut lookup, &mut ranges, out)?, None));
        }
        // Each lookup retains just the last directory and block. Plan the
        // spending inputs in a second pass so adjacent outputs of a payout
        // (and adjacent inputs of a consolidation) reuse that block.
        let split = ranges.len();
        if spent {
            self.visit_spends(numbers, |slot, tx, ordinal| {
                let prior = rows[..slot]
                    .last()
                    .and_then(|(_, s)| s.as_ref())
                    .map(|s| &s.source);
                let input = lookup.input_at(numbers[slot], tx, ordinal, prior)?;
                rows[slot].1 = Some(plan_input(&mut lookup, &mut ranges, input)?);
                Ok(())
            })?;
        }
        drop(lookup);
        let mut bytes = snapshot.pieces(&ranges)?;
        if bytes.len() != ranges.len()
            || bytes
                .iter()
                .zip(&ranges)
                .any(|(b, p)| b.len() != p.bytes.len())
        {
            return Err(invalid("incorrect set of block ranges"));
        }
        let (outputs, inputs) = bytes.split_at_mut(split);
        let mut next_output = pieces(outputs);
        let mut next_input = pieces(inputs);
        let mut writer = VlqWriter::new();
        rows.into_iter()
            .map(|row| resolve(row, &mut writer, &mut next_output, &mut next_input))
            .collect()
    }

    pub fn boxes(&self, snapshot: &impl Snapshot, numbers: &[u64]) -> Result<Vec<IndexedErgoBox>> {
        self.outputs(snapshot, numbers, true)
            .map(|rows| rows.into_iter().map(|(_, v)| v).collect())
    }

    pub fn box_by_id(&self, snapshot: &impl Snapshot, id: &Id) -> Result<Option<IndexedErgoBox>> {
        let mut matched = None;
        let found = self.lookup().output_by_id(id, |out| {
            let (got, record) = self
                .outputs(snapshot, &[out.number], true)?
                .pop()
                .expect("one output");
            if &got == id {
                matched = Some(record);
            }
            Ok(got)
        })?;
        match (found, matched) {
            (Some(_), Some(record)) => Ok(Some(record)),
            (None, None) => Ok(None),
            _ => Err(invalid("box lookup disagrees with its binding")),
        }
    }
}
