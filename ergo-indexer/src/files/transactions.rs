//! The directory supplies global numbering, the API size and all
//! transaction fields except the data input IDs. Coalesce just those
//! ranges across a page, keeping the full fallback for older encodings.
use super::{
    decode, inspect_transaction, invalid, lookup::Row, Anchor, Id, Lookup, Piece, Snapshot,
    TransactionLocation, View,
};
use ergo_indexer_types::{BoxId, IndexedTxDto, TxId};
use ergo_primitives::reader::VlqReader;
use std::io::Result;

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

// Direct rows borrow their directory entries during projection. Keep
// an owned copy only if reading the original transaction is necessary.
enum Layout {
    Ready(IndexedTxDto),
    Data(IndexedTxDto),
    Whole(TransactionLocation),
}

fn output_numbers(first: u64, count: usize, next: u64) -> Result<Vec<i64>> {
    let end = first
        .checked_add(count as u64)
        .filter(|&n| n <= next)
        .ok_or_else(|| invalid("transaction outputs outside index"))?;
    // The last number bounds every output, even at i64::MAX.
    if first < end {
        number(end - 1)?;
    }
    Ok((first..end).map(|n| n as i64).collect())
}

fn project(row: Row<'_>, next_box: u64, data_inputs: Vec<BoxId>) -> Result<IndexedTxDto> {
    let tx = row.transaction;
    // The first block has no indexed predecessor. Subsequent
    // protocol-genesis spends keep their zero placeholder.
    let genesis = row.body.height == 1;
    let mut input_nums = Vec::with_capacity(if genesis { 0 } else { tx.inputs.len() });
    for input in &tx.inputs {
        if input.number != 0 && input.number >= row.first_box {
            return Err(invalid("transaction input refers to a later output"));
        }
        if !genesis {
            input_nums.push(number(input.number)?);
        }
    }
    Ok(IndexedTxDto {
        id: TxId::from_bytes(tx.id),
        index_in_block: small(row.ordinal)?,
        height: small(row.body.height)?,
        size: small(tx.api_len)?,
        global_index: number(row.number)?,
        input_nums,
        output_nums: output_numbers(row.first_box, tx.outputs.len(), next_box)?,
        data_inputs,
    })
}

struct Page {
    next_box: u64,
    rows: Vec<Layout>,
    pieces: Vec<Piece>,
}

impl Page {
    fn new(next_box: u64, count: usize) -> Self {
        Self {
            next_box,
            rows: Vec::with_capacity(count),
            pieces: Vec::new(),
        }
    }

    fn find(lookup: &mut Lookup<'_>, next_box: u64, id: &Id) -> Result<Option<Self>> {
        lookup.match_transaction(id, |row| {
            let mut page = Self::new(next_box, 1);
            page.push(row)?;
            Ok(page)
        })
    }

    fn push(&mut self, row: Row<'_>) -> Result<()> {
        let block = Anchor {
            height: row.body.height,
            head: row.body.head,
        };
        let layout = match row.transaction.positions(row.bytes.start)? {
            Some(p) if p.data_inputs.len() == 1 => {
                Layout::Ready(project(row, self.next_box, Vec::new())?)
            }
            Some(p) => {
                self.pieces.push(Piece {
                    block,
                    bytes: p.data_inputs,
                });
                Layout::Data(project(row, self.next_box, Vec::new())?)
            }
            None => {
                self.pieces.push(Piece {
                    block,
                    bytes: row.bytes.clone(),
                });
                Layout::Whole(row.into_location())
            }
        };
        self.rows.push(layout);
        Ok(())
    }

    fn finish(self, snapshot: &impl Snapshot) -> Result<Vec<IndexedTxDto>> {
        let mut values = snapshot.pieces(&self.pieces)?.into_iter();
        if values.len() != self.pieces.len() {
            return Err(invalid("missing transaction pieces"));
        }
        drop(self.pieces);
        let mut next = || {
            values
                .next()
                .ok_or_else(|| invalid("missing transaction range"))
        };
        self.rows
            .into_iter()
            .map(|layout| match layout {
                Layout::Ready(tx) => Ok(tx),
                Layout::Data(mut tx) => {
                    tx.data_inputs = data_inputs(&next()?)?;
                    Ok(tx)
                }
                Layout::Whole(row) => {
                    let data = inspect_transaction(
                        &next()?,
                        row.body.version,
                        &row.body.head,
                        &row.transaction,
                    )?
                    .data_inputs
                    .into_iter()
                    .map(|di| di.box_id)
                    .collect();
                    project(
                        Row {
                            body: row.body,
                            number: row.number,
                            ordinal: row.ordinal,
                            first_box: row.first_box,
                            bytes: row.bytes,
                            transaction: &row.transaction,
                        },
                        self.next_box,
                        data,
                    )
                }
            })
            .collect()
    }
}

impl View {
    pub fn transactions(
        &self,
        snapshot: &impl Snapshot,
        numbers: &[u64],
    ) -> Result<Vec<IndexedTxDto>> {
        let mut lookup = self.lookup();
        let mut page = Page::new(self.tip().next_box, numbers.len());
        for &n in numbers {
            page.push(
                lookup
                    .row(n)?
                    .ok_or_else(|| invalid("unknown transaction number"))?,
            )?;
        }
        drop(lookup);
        page.finish(snapshot)
    }

    pub fn transaction_by_id(
        &self,
        snapshot: &impl Snapshot,
        id: &Id,
    ) -> Result<Option<IndexedTxDto>> {
        let Some(page) = Page::find(&mut self.lookup(), self.tip().next_box, id)? else {
            return Ok(None);
        };
        Ok(page.finish(snapshot)?.pop())
    }

    /// Reassemble a block in caller order. Keep one directory lookup,
    /// but resolve each full ID and its bytes before trying the next
    /// one. A miss must not mask an earlier read failure or vice versa.
    pub fn transactions_by_id(
        &self,
        snapshot: &impl Snapshot,
        ids: &[TxId],
    ) -> Result<Option<Vec<IndexedTxDto>>> {
        let next_box = self.tip().next_box;
        let mut lookup = self.lookup();
        let mut rows = Vec::with_capacity(ids.len());
        for id in ids {
            let Some(page) = Page::find(&mut lookup, next_box, id.as_bytes())? else {
                return Ok(None);
            };
            if !page.pieces.is_empty() {
                // Don't retain the directory record over a block read.
                lookup = self.lookup();
            }
            rows.extend(page.finish(snapshot)?);
        }
        Ok(Some(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn output_ranges_check_both_the_view_and_the_last_representable_number() -> Result<()> {
        let max = i64::MAX as u64;
        assert_eq!(
            output_numbers(max - 1, 2, max + 1)?,
            [i64::MAX - 1, i64::MAX]
        );
        assert!(output_numbers(max, 2, max + 2).is_err());
        assert!(output_numbers(max, 1, max).is_err());
        assert!(output_numbers(u64::MAX, 1, u64::MAX).is_err());
        assert!(output_numbers(u64::MAX, 0, u64::MAX)?.is_empty());
        Ok(())
    }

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
