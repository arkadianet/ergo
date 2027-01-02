//! Resolve global numbers within a pinned prefix and its unsealed suffix.
//! Keep only the last directory and last decoded block during one lookup.
//! Returned positions are absolute ranges in the original transactions
//! section, never offsets in a reserialization.
use super::{invalid, rows, Id, View};
use ergo_storage::index::{
    positions::{Block, Transaction},
    Directory, Located,
};
use std::{io::Result, ops::Range};

const RECORD_LIMIT: usize = 16 << 20;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Body {
    pub height: u32,
    pub head: Id,
    pub version: u8,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TransactionLocation {
    pub body: Body,
    pub number: u64,
    pub ordinal: u32,
    pub first_box: u64,
    pub bytes: Range<u32>,
    pub transaction: Transaction,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct OutputLocation {
    pub body: Body,
    pub number: u64,
    pub ordinal: u16,
    pub transaction: u64,
    pub id: Id,
    /// None requires reading the entire transaction. Otherwise read the
    /// token dictionary and the selected output candidate, in that order.
    pub direct: Option<(Range<u32>, Range<u32>)>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct InputLocation {
    pub body: Body,
    pub ordinal: u16,
    pub transaction: u64,
    pub id: Id,
    pub direct: Option<Range<u32>>,
}

pub struct Lookup<'a> {
    view: &'a View,
    directory: Option<Directory>,
    block: Option<Located>,
    last: Option<Boundary>,
}

// Borrow the checked directory row for projection. Only a whole-wire
// fallback or a caller that keeps the location needs an owned copy.
pub(super) struct Row<'a> {
    pub body: Body,
    pub number: u64,
    pub ordinal: u32,
    pub first_box: u64,
    pub bytes: Range<u32>,
    pub transaction: &'a Transaction,
}

impl Row<'_> {
    pub fn into_location(self) -> TransactionLocation {
        TransactionLocation {
            body: self.body,
            number: self.number,
            ordinal: self.ordinal,
            first_box: self.first_box,
            bytes: self.bytes,
            transaction: self.transaction.clone(),
        }
    }
}

struct At<'a> {
    height: u32,
    first_tx: u64,
    first_box: u64,
    block: &'a Block,
    last: &'a mut Option<Boundary>,
}

// A pinned view has one immutable block per height. Remember just one
// transaction boundary for the duration of a lookup. Sequential pages
// can then cross a transaction in either direction without recounting
// all the preceding outputs and wire lengths.
#[derive(Clone, Copy)]
struct Boundary {
    height: u32,
    ordinal: u32,
    bytes: u32,
    boxes: u32,
}

impl<'a> At<'a> {
    fn body(&self) -> Body {
        Body {
            height: self.height,
            head: self.block.head,
            version: self.block.version,
        }
    }

    #[inline]
    fn boundary(&self, target: u32, boxes: bool) -> Option<Boundary> {
        let rows = &self.block.transactions;
        let key = |p: Boundary| if boxes { p.boxes } else { p.ordinal };
        let start = Boundary {
            height: self.height,
            ordinal: 0,
            bytes: self.block.preamble,
            boxes: 0,
        };
        if !boxes && target == 0 {
            return Some(start);
        }
        let mut p = self
            .last
            .filter(|&p| p.height == self.height && key(p).abs_diff(target) <= target)
            .unwrap_or(start);
        while key(p) > target {
            p.ordinal = p.ordinal.checked_sub(1)?;
            let tx = rows.get(p.ordinal as usize)?;
            p.bytes = p.bytes.checked_sub(tx.wire_len)?;
            p.boxes = p.boxes.checked_sub(u32::try_from(tx.outputs.len()).ok()?)?;
        }
        if boxes {
            for tx in rows.get(p.ordinal as usize..)? {
                let end = p.boxes.checked_add(u32::try_from(tx.outputs.len()).ok()?)?;
                if target < end {
                    return Some(p);
                }
                p.boxes = end;
                p.bytes = p.bytes.checked_add(tx.wire_len)?;
                p.ordinal = p.ordinal.checked_add(1)?;
            }
            return None;
        }
        // At most u32::MAX rows, with u32 lengths and u16 output
        // counts. Accumulate in u64 and check the final offsets once.
        let skipped = rows.get(p.ordinal as usize..target as usize)?;
        let (bytes, outputs) = skipped
            .iter()
            .fold((u64::from(p.bytes), u64::from(p.boxes)), |(b, n), tx| {
                (b + u64::from(tx.wire_len), n + tx.outputs.len() as u64)
            });
        p.bytes = u32::try_from(bytes).ok()?;
        p.boxes = u32::try_from(outputs).ok()?;
        p.ordinal = target;
        Some(p)
    }

    #[inline]
    fn seek(
        &mut self,
        target: u32,
        boxes: bool,
    ) -> Result<(Boundary, &'a Transaction, Range<u32>)> {
        let p = self
            .boundary(target, boxes)
            .ok_or_else(|| invalid("number outside block"))?;
        let tx = self
            .block
            .transactions
            .get(p.ordinal as usize)
            .ok_or_else(|| invalid("transaction ordinal out of bounds"))?;
        let end = p
            .bytes
            .checked_add(tx.wire_len)
            .ok_or_else(|| invalid("directory position overflow"))?;
        if p.ordinal != 0 {
            *self.last = Some(p);
        }
        Ok((p, tx, p.bytes..end))
    }
}

impl View {
    pub fn lookup(&self) -> Lookup<'_> {
        Lookup {
            view: self,
            directory: None,
            block: None,
            last: None,
        }
    }
}

// The previous position checked the complete layout. If both fields
// are in that same transaction, count only the bytes between them.
fn shifted<T>(
    before: u16,
    bytes: &Range<u32>,
    now: u16,
    entries: &[T],
    length: impl Fn(&T) -> u32,
) -> Option<Range<u32>> {
    let size = length(entries.get(usize::from(now))?);
    let gap = match before.abs_diff(now) {
        0 => return Some(bytes.clone()),
        1 => 0,
        _ => {
            let range = usize::from(before.min(now)) + 1..usize::from(before.max(now));
            // At most u16::MAX lengths, each at most u32::MAX.
            let n: u64 = entries
                .get(range)?
                .iter()
                .map(|x| u64::from(length(x)))
                .sum();
            u32::try_from(n).ok()?
        }
    };
    if now > before {
        let start = bytes.end.checked_add(gap)?;
        Some(start..start.checked_add(size)?)
    } else {
        let end = bytes.start.checked_sub(gap)?;
        Some(end.checked_sub(size)?..end)
    }
}

impl Lookup<'_> {
    fn numbered(&mut self, number: u64, boxes: bool) -> Result<Option<At<'_>>> {
        let limit = |t: super::Tip| if boxes { t.next_box } else { t.next_tx };
        if number >= limit(self.view.tip()) {
            return Ok(None);
        }
        let prefix = self.view.prefix();
        if number >= limit(prefix.tip()) {
            if let Some(spill) = self.view.spill.as_ref().filter(|s| number < limit(s.tip())) {
                let h = spill.numbered(number, limit)?;
                if self.block.as_ref().is_none_or(|b| b.height != h) {
                    self.block = None;
                    self.block = Some(spill.located(h)?);
                }
                return Ok(Some(self.cached()));
            }
            let layers = self.view.layers();
            let i = layers.partition_point(|l| limit(l.tip) <= number);
            let layer = layers
                .get(i)
                .ok_or_else(|| invalid("unsealed number missing"))?;
            return Ok(Some(At {
                height: layer.tip.anchor.height,
                first_tx: layer.previous.next_tx,
                first_box: layer.previous.next_box,
                block: &layer.block,
                last: &mut self.last,
            }));
        }
        // A pinned generation has contiguous, non-overlapping number
        // ranges. The open directory already knows both of its bounds.
        if self.directory.as_ref().is_none_or(|dir| {
            let s = dir.span();
            let (first, count) = if boxes {
                (s.first_box, s.box_count)
            } else {
                (s.first_tx, s.tx_count)
            };
            number.checked_sub(first).is_none_or(|n| n >= count)
        }) {
            let generation = prefix
                .generation()
                .ok_or_else(|| invalid("missing directory generation"))?;
            let d = generation.by_number(number, boxes)?;
            // Release the old file, locators and variable-sized record
            // before allocating the next ones, even on a failed open.
            self.block = None;
            self.directory = None;
            self.directory = Some(Directory::open(generation.read(d)?)?);
        }
        let dir = self.directory.as_ref().expect("directory opened");
        let height = if boxes {
            dir.height_by_box(number)?
        } else {
            dir.height_by_tx(number)?
        };
        if self.block.as_ref().is_none_or(|b| b.height != height) {
            self.block = None;
            self.block = Some(dir.get(height, RECORD_LIMIT)?);
        }
        Ok(Some(self.cached()))
    }

    fn cached(&mut self) -> At<'_> {
        let b = self.block.as_ref().expect("block loaded");
        At {
            height: b.height,
            first_tx: b.first_tx,
            first_box: b.first_box,
            block: &b.block,
            last: &mut self.last,
        }
    }

    pub fn transaction(&mut self, number: u64) -> Result<Option<TransactionLocation>> {
        Ok(self.row(number)?.map(Row::into_location))
    }

    pub(super) fn row(&mut self, number: u64) -> Result<Option<Row<'_>>> {
        let Some(mut at) = self.numbered(number, false)? else {
            return Ok(None);
        };
        let ordinal = relative(number, at.first_tx)?;
        let (position, tx, bytes) = at.seek(ordinal, false)?;
        let first_box = at
            .first_box
            .checked_add(u64::from(position.boxes))
            .ok_or_else(|| invalid("first box number overflow"))?;
        Ok(Some(Row {
            body: at.body(),
            number,
            ordinal,
            first_box,
            bytes,
            transaction: tx,
        }))
    }

    pub fn transaction_by_id(&mut self, id: &Id) -> Result<Option<TransactionLocation>> {
        self.match_transaction(id, |row| Ok(row.into_location()))
    }

    pub(super) fn match_transaction<T>(
        &mut self,
        id: &Id,
        mut found: impl FnMut(Row<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        self.view.candidate(rows::TX_ID, id, |number| {
            let row = self
                .row(number)?
                .ok_or_else(|| invalid("unknown transaction number"))?;
            (row.transaction.id == *id).then(|| found(row)).transpose()
        })
    }

    pub fn output(&mut self, number: u64) -> Result<Option<OutputLocation>> {
        self.output_after(number, None)
    }

    /// The previous location must come from this page in the pinned view.
    pub(super) fn output_after(
        &mut self,
        number: u64,
        previous: Option<&OutputLocation>,
    ) -> Result<Option<OutputLocation>> {
        let Some(mut at) = self.numbered(number, true)? else {
            return Ok(None);
        };
        let target = relative(number, at.first_box)?;
        let (position, tx, bytes) = at.seek(target, true)?;
        let ordinal = target - position.boxes;
        let transaction = at
            .first_tx
            .checked_add(u64::from(position.ordinal))
            .ok_or_else(|| invalid("transaction number overflow"))?;
        let ordinal = u16::try_from(ordinal).map_err(|_| invalid("output ordinal overflow"))?;
        let nearby = previous
            .filter(|p| p.transaction == transaction && p.body == at.body() && p.id == tx.id)
            .and_then(|p| {
                let (table, range) = p.direct.as_ref()?;
                Some((
                    table.clone(),
                    shifted(p.ordinal, range, ordinal, &tx.outputs, |n| *n)?,
                ))
            });
        let direct = match nearby {
            Some(pair) => Some(pair),
            None => match tx.positions(bytes.start)? {
                Some(p) => Some((p.token_table.clone(), p.output(usize::from(ordinal))?)),
                None => None,
            },
        };
        Ok(Some(OutputLocation {
            body: at.body(),
            number,
            ordinal,
            transaction,
            id: tx.id,
            direct,
        }))
    }

    /// Supply a checked, full box ID derived from the output bytes. An
    /// index prefix collision is a candidate miss. A mismatching live
    /// binding is a storage error.
    pub fn output_by_id(
        &mut self,
        id: &Id,
        mut identify: impl FnMut(&OutputLocation) -> Result<Id>,
    ) -> Result<Option<OutputLocation>> {
        let view = self.view;
        self.match_output(
            id,
            |_, output| Ok((identify(&output)?, output)),
            |output| Ok(view.spent(output.number)?.is_some()),
        )
    }

    /// A record reader also resolves the spending input when it checks
    /// the output ID. Carry that result through the binding checks so a
    /// matching candidate never needs a second directory or spend lookup.
    pub(super) fn match_output<T>(
        &mut self,
        id: &Id,
        mut read: impl FnMut(&mut Self, OutputLocation) -> Result<(Id, T)>,
        spent: impl Fn(&T) -> Result<bool>,
    ) -> Result<Option<T>> {
        if let Some(live) = self.view.live_box(id)? {
            let output = self
                .output(live.number)?
                .ok_or_else(|| invalid("missing live output"))?;
            if output.body.height != live.inclusion {
                return Err(invalid("live binding disagrees with output"));
            }
            let (got, row) = read(self, output)?;
            if got != *id {
                return Err(invalid("live binding disagrees with output"));
            }
            return Ok(Some(row));
        }
        self.view.candidate(rows::BOX_ID, id, |number| {
            let output = self
                .output(number)?
                .ok_or_else(|| invalid("unknown box number"))?;
            let (got, row) = read(self, output)?;
            if got != *id {
                return Ok(None);
            }
            if !spent(&row)? {
                return Err(invalid("output is neither spent nor live"));
            }
            Ok(Some(row))
        })
    }

    /// A spending row must point back to exactly this box number. The
    /// caller also checks the full box ID in the input before using a proof.
    pub fn spending_input(&mut self, number: u64) -> Result<Option<InputLocation>> {
        self.view
            .spent(number)?
            .map(|(tx, ordinal)| self.input_at(number, tx, ordinal, None))
            .transpose()
    }

    pub(super) fn input_at(
        &mut self,
        number: u64,
        transaction: u64,
        ordinal: u16,
        previous: Option<&InputLocation>,
    ) -> Result<InputLocation> {
        let mut at = self
            .numbered(transaction, false)?
            .ok_or_else(|| invalid("unknown spending transaction"))?;
        let i = relative(transaction, at.first_tx)?;
        let (_, tx, bytes) = at.seek(i, false)?;
        let input = tx
            .inputs
            .get(usize::from(ordinal))
            .ok_or_else(|| invalid("missing spending input"))?;
        if input.number != number {
            return Err(invalid("spending input refers to another box"));
        }
        let nearby = previous
            .filter(|p| p.transaction == transaction && p.body == at.body() && p.id == tx.id)
            .and_then(|p| {
                shifted(p.ordinal, p.direct.as_ref()?, ordinal, &tx.inputs, |n| {
                    n.length
                })
            });
        let direct = match nearby {
            Some(range) => Some(range),
            None => tx
                .positions(bytes.start)?
                .map(|p| p.input(usize::from(ordinal)))
                .transpose()?,
        };
        Ok(InputLocation {
            body: at.body(),
            ordinal,
            transaction,
            id: tx.id,
            direct,
        })
    }
}

fn relative(number: u64, first: u64) -> Result<u32> {
    number
        .checked_sub(first)
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| invalid("number outside block"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shifted_offsets_are_checked_across_gaps() {
        let lengths = [7, 19, 1, 8];
        assert_eq!(shifted(0, &(5..12), 3, &lengths, |n| *n), Some(32..40));
        assert_eq!(shifted(3, &(32..40), 0, &lengths, |n| *n), Some(5..12));
        assert_eq!(shifted(3, &(26..34), 0, &lengths, |n| *n), None);
        let end = u32::MAX;
        assert_eq!(shifted(0, &(end - 34..end - 27), 3, &lengths, |n| *n), None);
        let overflow = [1, u32::MAX, 3, 1];
        assert_eq!(shifted(0, &(0..1), 3, &overflow, |n| *n), None);
        assert_eq!(shifted(3, &(8..9), 0, &overflow, |n| *n), None);
    }

    fn block(counts: &[usize], preamble: u32) -> Block {
        let transactions = counts
            .iter()
            .enumerate()
            .map(|(i, &n)| {
                let outputs: Vec<_> = (0..n).map(|j| 1 + (i + j) as u32).collect();
                Transaction {
                    wire_len: 4 + outputs.iter().sum::<u32>(),
                    api_len: 11,
                    id: [i as u8; 32],
                    direct: true,
                    tokens: 0,
                    outputs,
                    inputs: vec![],
                }
            })
            .collect();
        Block {
            head: [1; 32],
            version: 1,
            preamble,
            transactions,
        }
    }

    #[test]
    fn both_number_spaces_match_independent_point_reads() -> Result<()> {
        let mut last = None;
        for height in [1, 2, 1] {
            let block = if height == 1 {
                block(&[1, 2, 0, 4, 0, 1, 6, 0], 34)
            } else {
                block(&[0, 3, 1, 2, 0, 0, 1, 4], 38)
            };
            let (_, boxes) = block.sizes()?;
            let mut at = At {
                height,
                first_tx: 12,
                first_box: 34,
                block: &block,
                last: &mut last,
            };
            let txs = block.transactions.len() as u32;
            for target in [txs - 1, 0, 2, 5, 4]
                .into_iter()
                .chain(0..txs)
                .chain((0..txs).rev())
            {
                let (p, tx, bytes) = at.seek(target, false)?;
                assert_eq!((tx, bytes), block.transaction(target as usize)?);
                assert_eq!(p.ordinal, target);
                assert_eq!(
                    p.boxes,
                    block.transactions[..target as usize]
                        .iter()
                        .map(|tx| tx.outputs.len() as u32)
                        .sum::<u32>()
                );
            }
            for target in (0..boxes)
                .chain((0..boxes).rev())
                .chain([4, 7, 2, 2, 8, 0, boxes - 1])
            {
                let (p, tx, bytes) = at.seek(target, true)?;
                let (i, j) = block.output(target)?;
                assert_eq!((tx, bytes), block.transaction(i)?);
                assert_eq!((p.ordinal as usize, (target - p.boxes) as usize), (i, j));
            }
            assert!(at.seek(boxes, true).is_err());
            assert!(at.seek(txs, false).is_err());
            assert!(at.seek(u32::MAX, false).is_err());
            assert!(at.seek(u32::MAX, true).is_err());
        }
        Ok(())
    }

    #[test]
    fn a_failed_seek_cannot_wrap_positions_or_advance_the_boundary() -> Result<()> {
        let mut block = block(&[1, 1, 1], 34);
        block.transactions[2].wire_len = u32::MAX;
        let mut last = None;
        let mut at = At {
            height: 1,
            first_tx: 0,
            first_box: 0,
            block: &block,
            last: &mut last,
        };
        let (_, _, before) = at.seek(1, false)?;
        assert!(at.seek(2, true).is_err());
        assert!(at.seek(2, false).is_err());
        assert_eq!(at.seek(1, true)?.2, before);
        Ok(())
    }
}
