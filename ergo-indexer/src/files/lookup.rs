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
    hint: Body,
    first_tx: u64,
    first_box: u64,
    block: &'a Block,
}

impl View {
    pub fn lookup(&self) -> Lookup<'_> {
        Lookup {
            view: self,
            directory: None,
            block: None,
        }
    }
}

// Transaction::positions checked the lengths of the entire transaction
// for the preceding request. Walk one step in that same layout instead
// of rescanning both lists for every output or spending input.
fn adjacent(before: u16, bytes: &Range<u32>, now: u16, length: u32) -> Option<Range<u32>> {
    match i32::from(now) - i32::from(before) {
        -1 => Some(bytes.start.checked_sub(length)?..bytes.start),
        0 => Some(bytes.clone()),
        1 => Some(bytes.end..bytes.end.checked_add(length)?),
        _ => None,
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
                hint: Body {
                    height: layer.tip.anchor.height,
                    head: layer.block.head,
                    version: layer.block.version,
                },
                first_tx: layer.previous.next_tx,
                first_box: layer.previous.next_box,
                block: &layer.block,
            }));
        }
        let generation = prefix
            .generation()
            .ok_or_else(|| invalid("missing directory generation"))?;
        let d = generation.by_number(number, boxes)?;
        if self
            .directory
            .as_ref()
            .is_none_or(|dir| dir.span().first != d.first)
        {
            self.directory = Some(Directory::open(generation.read(d)?)?);
            self.block = None;
        }
        let dir = self.directory.as_ref().expect("directory opened");
        let height = if boxes {
            dir.height_by_box(number)?
        } else {
            dir.height_by_tx(number)?
        };
        if self.block.as_ref().is_none_or(|b| b.height != height) {
            self.block = Some(dir.get(height, RECORD_LIMIT)?);
        }
        Ok(Some(self.cached()))
    }

    fn cached(&self) -> At<'_> {
        let b = self.block.as_ref().expect("block loaded");
        At {
            hint: Body {
                height: b.height,
                head: b.block.head,
                version: b.block.version,
            },
            first_tx: b.first_tx,
            first_box: b.first_box,
            block: &b.block,
        }
    }

    pub fn transaction(&mut self, number: u64) -> Result<Option<TransactionLocation>> {
        Ok(self.row(number)?.map(Row::into_location))
    }

    pub(super) fn row(&mut self, number: u64) -> Result<Option<Row<'_>>> {
        let Some(at) = self.numbered(number, false)? else {
            return Ok(None);
        };
        let ordinal = relative(number, at.first_tx)?;
        let (tx, bytes) = at.block.transaction(ordinal as usize)?;
        let first_box = at.block.transactions[..ordinal as usize]
            .iter()
            .try_fold(at.first_box, |n, t| n.checked_add(t.outputs.len() as u64))
            .ok_or_else(|| invalid("first box number overflow"))?;
        Ok(Some(Row {
            body: at.hint,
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
        let Some(at) = self.numbered(number, true)? else {
            return Ok(None);
        };
        let (i, ordinal) = at.block.output(relative(number, at.first_box)?)?;
        let (tx, bytes) = at.block.transaction(i)?;
        let transaction = at
            .first_tx
            .checked_add(i as u64)
            .ok_or_else(|| invalid("transaction number overflow"))?;
        let ordinal = u16::try_from(ordinal).map_err(|_| invalid("output ordinal overflow"))?;
        let nearby = previous
            .filter(|p| p.transaction == transaction && p.body == at.hint && p.id == tx.id)
            .and_then(|p| {
                let (table, range) = p.direct.as_ref()?;
                let len = tx.outputs[usize::from(ordinal)];
                Some((table.clone(), adjacent(p.ordinal, range, ordinal, len)?))
            });
        let direct = match nearby {
            Some(pair) => Some(pair),
            None => match tx.positions(bytes.start)? {
                Some(p) => Some((p.token_table.clone(), p.output(usize::from(ordinal))?)),
                None => None,
            },
        };
        Ok(Some(OutputLocation {
            body: at.hint,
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
        let at = self
            .numbered(transaction, false)?
            .ok_or_else(|| invalid("unknown spending transaction"))?;
        let i = relative(transaction, at.first_tx)? as usize;
        let (tx, bytes) = at.block.transaction(i)?;
        let input = tx
            .inputs
            .get(usize::from(ordinal))
            .ok_or_else(|| invalid("missing spending input"))?;
        if input.number != number {
            return Err(invalid("spending input refers to another box"));
        }
        let nearby = previous
            .filter(|p| p.transaction == transaction && p.body == at.hint && p.id == tx.id)
            .and_then(|p| adjacent(p.ordinal, p.direct.as_ref()?, ordinal, input.length));
        let direct = match nearby {
            Some(range) => Some(range),
            None => tx
                .positions(bytes.start)?
                .map(|p| p.input(usize::from(ordinal)))
                .transpose()?,
        };
        Ok(InputLocation {
            body: at.hint,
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
