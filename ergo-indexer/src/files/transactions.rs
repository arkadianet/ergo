//! The directory supplies global numbering, the API size and all
//! transaction fields except the data input IDs. Coalesce just those
//! ranges across a page, keeping the full fallback for older encodings.
use super::{
    decode, inspect_transaction, invalid, Anchor, Id, Piece, Snapshot, TransactionLocation, View,
};
use ergo_indexer_types::{BoxId, IndexedTxDto, TxId};
use ergo_primitives::reader::VlqReader;
use std::io::Result;

enum Layout {
    Empty,
    Data,
    Whole,
}

fn data_inputs(bytes: &[u8]) -> Result<Vec<BoxId>> {
    let mut r = VlqReader::new(bytes);
    let n = usize::from(r.get_u16().map_err(decode)?);
    let (ids, tail) = bytes[r.position()..].as_chunks::<32>();
    if ids.len() != n || !tail.is_empty() {
        return Err(invalid("invalid directory data input range"));
    }
    Ok(ids.iter().copied().map(BoxId::from_bytes).collect())
}

fn number(n: u64) -> Result<i64> {
    n.try_into()
        .map_err(|_| invalid("transaction number out of range"))
}

fn small(n: u32) -> Result<i32> {
    n.try_into()
        .map_err(|_| invalid("transaction field out of range"))
}

impl View {
    fn transaction_rows(
        &self,
        snapshot: &impl Snapshot,
        rows: Vec<TransactionLocation>,
    ) -> Result<Vec<IndexedTxDto>> {
        let mut pieces = Vec::new();
        let mut layouts = Vec::with_capacity(rows.len());
        for row in &rows {
            let (layout, bytes) = match row.transaction.positions(row.bytes.start)? {
                Some(p) if p.data_inputs.len() == 1 => {
                    layouts.push(Layout::Empty);
                    continue;
                }
                Some(p) => (Layout::Data, p.data_inputs),
                None => (Layout::Whole, row.bytes.clone()),
            };
            layouts.push(layout);
            pieces.push(Piece {
                block: Anchor {
                    height: row.body.height,
                    head: row.body.head,
                },
                bytes,
            });
        }
        let mut values = snapshot.pieces(&pieces)?.into_iter();
        if values.len() != pieces.len() {
            return Err(invalid("missing transaction pieces"));
        }
        let mut next = || {
            values
                .next()
                .ok_or_else(|| invalid("missing transaction range"))
        };
        rows.into_iter()
            .zip(layouts)
            .map(|(row, layout)| {
                let tx = row.transaction;
                let data_inputs = match layout {
                    Layout::Empty => Vec::new(),
                    Layout::Data => data_inputs(&next()?)?,
                    Layout::Whole => {
                        inspect_transaction(&next()?, row.body.version, &row.body.head, &tx)?
                            .data_inputs
                            .into_iter()
                            .map(|di| di.box_id)
                            .collect()
                    }
                };
                let end = row
                    .first_box
                    .checked_add(tx.outputs.len() as u64)
                    .filter(|&n| n <= self.tip().next_box)
                    .ok_or_else(|| invalid("transaction outputs outside index"))?;
                if tx
                    .inputs
                    .iter()
                    .any(|i| i.number != 0 && i.number >= row.first_box)
                {
                    return Err(invalid("transaction input refers to a later output"));
                }
                Ok(IndexedTxDto {
                    id: TxId::from_bytes(tx.id),
                    index_in_block: small(row.ordinal)?,
                    height: small(row.body.height)?,
                    size: small(tx.api_len)?,
                    global_index: number(row.number)?,
                    // The first block has no indexed predecessor. Subsequent
                    // protocol-genesis spends keep their zero placeholder.
                    input_nums: if row.body.height == 1 {
                        Vec::new()
                    } else {
                        tx.inputs
                            .iter()
                            .map(|i| number(i.number))
                            .collect::<Result<_>>()?
                    },
                    output_nums: (row.first_box..end).map(number).collect::<Result<_>>()?,
                    data_inputs,
                })
            })
            .collect()
    }

    pub fn transactions(
        &self,
        snapshot: &impl Snapshot,
        numbers: &[u64],
    ) -> Result<Vec<IndexedTxDto>> {
        let mut lookup = self.lookup();
        let rows = numbers
            .iter()
            .map(|&n| {
                lookup
                    .transaction(n)?
                    .ok_or_else(|| invalid("unknown transaction number"))
            })
            .collect::<Result<_>>()?;
        self.transaction_rows(snapshot, rows)
    }

    pub fn transaction_by_id(
        &self,
        snapshot: &impl Snapshot,
        id: &Id,
    ) -> Result<Option<IndexedTxDto>> {
        let Some(row) = self.lookup().transaction_by_id(id)? else {
            return Ok(None);
        };
        Ok(self.transaction_rows(snapshot, vec![row])?.pop())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_input_count_must_match_the_entire_range() {
        let mut field = vec![2];
        field.extend([7; 32]);
        assert!(data_inputs(&field).is_err());
        field.extend([8; 32]);
        assert_eq!(
            data_inputs(&field).unwrap(),
            [BoxId::from_bytes([7; 32]), BoxId::from_bytes([8; 32])]
        );
        field.push(0);
        assert!(data_inputs(&field).is_err());
    }
}
