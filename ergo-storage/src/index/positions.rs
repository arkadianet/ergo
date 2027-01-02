//! Directory records use original wire lengths. API sizes and encodings may
//! differ, and are never used for seeking into a block section.

use crate::{
    invalid,
    wire::{put_var, var_len, Cursor},
};
use std::io::Result;
use std::ops::Range;

// Two lengths, the ID, the layout flag and three counts.
const MIN_TX: usize = 38;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    pub head: [u8; 32],
    pub version: u8,
    pub preamble: u32,
    pub transactions: Vec<Transaction>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transaction {
    pub wire_len: u32,
    pub api_len: u32,
    pub id: [u8; 32],
    /// True only after comparing counts and independent decodes with
    /// the complete transaction in its original reader scope.
    pub direct: bool,
    pub tokens: u32,
    pub outputs: Vec<u32>,
    pub inputs: Vec<Input>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Input {
    pub length: u32,
    pub number: u64,
}

/// Absolute ranges in the original transactions section. The input and
/// output arrays are represented by their start offsets and lengths.
#[derive(Debug, Clone)]
pub struct Positions<'a> {
    pub transaction: Range<u32>,
    pub token_table: Range<u32>,
    pub data_inputs: Range<u32>,
    pub output_start: u32,
    pub input_start: u32,
    pub tx: &'a Transaction,
}

impl Positions<'_> {
    pub fn input(&self, ordinal: usize) -> Result<Range<u32>> {
        let slot = self
            .tx
            .inputs
            .get(ordinal)
            .ok_or_else(|| invalid("input ordinal out of bounds"))?;
        let at = self.input_start
            + self.tx.inputs[..ordinal]
                .iter()
                .map(|i| i.length)
                .sum::<u32>();
        Ok(at..at + slot.length)
    }

    pub fn output(&self, ordinal: usize) -> Result<Range<u32>> {
        let length = self
            .tx
            .outputs
            .get(ordinal)
            .ok_or_else(|| invalid("output ordinal out of bounds"))?;
        let at = self.output_start + self.tx.outputs[..ordinal].iter().sum::<u32>();
        Ok(at..at + length)
    }
}

fn plus(a: u32, b: u32) -> Result<u32> {
    a.checked_add(b)
        .ok_or_else(|| invalid("directory position overflow"))
}

fn minus(a: u32, b: u32) -> Result<u32> {
    a.checked_sub(b)
        .ok_or_else(|| invalid("directory position underflow"))
}

fn small(c: &mut Cursor<'_>) -> Result<u32> {
    u32::try_from(c.var()?).map_err(|_| invalid("directory integer overflows u32"))
}

fn sum_len(lengths: impl ExactSizeIterator<Item = u32> + Clone) -> Result<u32> {
    // Sum each length as (length - 1), then restore the count. A zero
    // becomes u32::MAX before widening and forces the sum out of range.
    // The u16 count bound keeps the wide sum below 2^48.
    if lengths.len() >= 8 {
        let count = lengths.len() as u64;
        let total = count
            + lengths
                .clone()
                .map(|n| u64::from(n.wrapping_sub(1)))
                .sum::<u64>();
        if let Ok(total) = u32::try_from(total) {
            return Ok(total);
        }
    }
    // Keep small lists cheap and preserve the first error on invalid ones.
    let mut sum = 0;
    for n in lengths {
        if n == 0 {
            return Err(invalid("empty input or output in directory"));
        }
        sum = plus(sum, n)?;
    }
    Ok(sum)
}

impl Transaction {
    /// Return None if the full transaction must be read. Validate the
    /// minimum required space for either layout without reading any bytes.
    pub fn positions(&self, start: u32) -> Result<Option<Positions<'_>>> {
        let ni = self.inputs.len();
        let no = self.outputs.len();
        if ni > u16::MAX as usize || no > u16::MAX as usize || self.api_len == 0 {
            return Err(invalid("invalid directory transaction counts or size"));
        }
        let end = plus(start, self.wire_len)?;
        let input_start = plus(start, var_len(ni as u64) as u32)?;
        let inputs_end = plus(input_start, sum_len(self.inputs.iter().map(|i| i.length))?)?;
        let output_start = minus(end, sum_len(self.outputs.iter().copied())?)?;
        let table_end = minus(output_start, var_len(no as u64) as u32)?;
        let table_start = minus(
            table_end,
            self.tokens
                .checked_mul(32)
                .ok_or_else(|| invalid("token table overflow"))?,
        )?;
        let count_at = minus(table_start, var_len(u64::from(self.tokens)) as u32)?;
        if inputs_end >= count_at {
            return Err(invalid("directory transaction ranges overlap"));
        }
        if !self.direct {
            return Ok(None);
        }
        let gap = count_at - inputs_end;
        let count = gap / 32;
        if count > u16::MAX as u32 || count * 32 + var_len(u64::from(count)) as u32 != gap {
            return Err(invalid("incorrect data input length"));
        }
        Ok(Some(Positions {
            transaction: start..end,
            token_table: table_start..table_end,
            data_inputs: inputs_end..count_at,
            output_start,
            input_start,
            tx: self,
        }))
    }

    fn append(&self, bytes: &mut Vec<u8>) {
        put_var(bytes, self.wire_len as u64);
        put_var(bytes, self.api_len as u64);
        bytes.extend_from_slice(&self.id);
        bytes.push(u8::from(self.direct));
        put_var(bytes, self.tokens as u64);
        put_var(bytes, self.outputs.len() as u64);
        for n in &self.outputs {
            put_var(bytes, u64::from(*n));
        }
        put_var(bytes, self.inputs.len() as u64);
        for input in &self.inputs {
            put_var(bytes, u64::from(input.length));
        }
        for input in &self.inputs {
            put_var(bytes, input.number);
        }
    }

    fn parse(c: &mut Cursor<'_>) -> Result<Self> {
        let wire_len = small(c)?;
        let api_len = small(c)?;
        let id = c.array()?;
        let direct = match c.u8()? {
            0 => false,
            1 => true,
            _ => return Err(invalid("unknown transaction layout")),
        };
        let tokens = small(c)?;
        let n = c.size(u16::MAX as usize)?;
        if n > c.left() {
            return Err(invalid("missing directory outputs"));
        }
        let mut outputs = Vec::with_capacity(n);
        for _ in 0..n {
            outputs.push(small(c)?);
        }
        let n = c.size(u16::MAX as usize)?;
        if n > c.left() / 2 {
            return Err(invalid("missing directory inputs"));
        }
        let mut inputs = Vec::with_capacity(n);
        for _ in 0..n {
            inputs.push(Input {
                length: small(c)?,
                number: 0,
            });
        }
        for input in &mut inputs {
            input.number = c.var()?;
        }
        Ok(Self {
            wire_len,
            api_len,
            id,
            direct,
            tokens,
            outputs,
            inputs,
        })
    }
}

impl Block {
    /// Check the cumulative length in the original section and return
    /// (section length, output count).
    pub fn sizes(&self) -> Result<(u32, u32)> {
        if self.preamble < 33 {
            return Err(invalid("short transaction section preamble"));
        }
        let mut offset = self.preamble;
        let mut count = 0;
        for tx in &self.transactions {
            tx.positions(offset)?;
            offset = plus(offset, tx.wire_len)?;
            count = plus(count, tx.outputs.len() as u32)?;
        }
        Ok((offset, count))
    }

    pub fn transaction(&self, index: usize) -> Result<(&Transaction, Range<u32>)> {
        let tx = self
            .transactions
            .get(index)
            .ok_or_else(|| invalid("transaction ordinal out of bounds"))?;
        let start = self.transactions[..index]
            .iter()
            .try_fold(self.preamble, |at, t| plus(at, t.wire_len))?;
        Ok((tx, start..plus(start, tx.wire_len)?))
    }

    pub fn output(&self, mut ordinal: u32) -> Result<(usize, usize)> {
        for (i, t) in self.transactions.iter().enumerate() {
            let count = u32::try_from(t.outputs.len()).map_err(|_| invalid("too many outputs"))?;
            if ordinal < count {
                return Ok((i, ordinal as usize));
            }
            ordinal -= count;
        }
        Err(invalid("global box number outside block"))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_counted().map(|(bytes, _)| bytes)
    }

    // The directory also needs the box count checked by sizes().
    pub(super) fn encode_counted(&self) -> Result<(Vec<u8>, u32)> {
        let (_, boxes) = self.sizes()?;
        // Every output has a length, every input a length and number.
        // Skip the smaller allocations in the normal doubling sequence
        // without a separate pass over all variable-width fields.
        let header = self.head.len() + 3; // version, preamble length and count
        let min = self.transactions.iter().fold(header, |n, tx| {
            n + MIN_TX + tx.outputs.len() + 2 * tx.inputs.len()
        });
        let mut b = Vec::with_capacity(min.next_power_of_two());
        b.extend_from_slice(&self.head);
        b.push(self.version);
        put_var(&mut b, u64::from(self.preamble));
        put_var(&mut b, self.transactions.len() as u64);
        for t in &self.transactions {
            t.append(&mut b);
        }
        Ok((b, boxes))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::decode_counted(bytes).map(|(block, _)| block)
    }

    pub(super) fn decode_counted(bytes: &[u8]) -> Result<(Self, u32)> {
        let mut c = Cursor::new(bytes);
        let head = c.array()?;
        let version = c.u8()?;
        let preamble = small(&mut c)?;
        let count = c.size(c.left() / MIN_TX)?;
        let mut transactions = Vec::new();
        transactions
            .try_reserve_exact(count)
            .map_err(std::io::Error::other)?;
        for _ in 0..count {
            transactions.push(Transaction::parse(&mut c)?);
        }
        c.end()?;
        let b = Self {
            head,
            version,
            preamble,
            transactions,
        };
        let (_, boxes) = b.sizes()?;
        Ok((b, boxes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_sums_match_checked_addition_and_keep_the_first_error() {
        for n in [0, 1, 7, 8, 9, 15, 16, 17, 32, 129, u16::MAX as usize] {
            let total = |v: &[u32]| sum_len(v.iter().copied()).map_err(|e| e.to_string());
            let mut lengths: Vec<_> = (0..n).map(|i| 1 + (i % 509) as u32).collect();
            assert_eq!(total(&lengths), Ok(lengths.iter().sum()));
            lengths.fill(1);
            if n == 0 {
                continue;
            }
            lengths[n - 1] = u32::MAX - (n - 1) as u32;
            assert_eq!(total(&lengths), Ok(u32::MAX));
            lengths[n - 1] = 0;
            let empty = "empty input or output in directory".to_string();
            assert_eq!(total(&lengths), Err(empty.clone()));
            if n >= 3 {
                lengths[0] = u32::MAX;
                assert_eq!(
                    total(&lengths),
                    Err("directory position overflow".to_string())
                );
                lengths[1] = 0;
                assert_eq!(total(&lengths), Err(empty));
            }
        }
    }
}
