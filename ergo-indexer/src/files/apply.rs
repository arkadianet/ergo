//! Project one applied block. All writes stay local until the complete
//! block, including its last spend, has succeeded.

use super::{decode, invalid, rows::*, Applied, Id, Live, Tip};
use crate::fields::{
    as_written, decode_decimals_r6, decode_description_r5, decode_name_r4, is_mint,
    template_hash_for_box_bytes,
};
use ergo_primitives::{
    digest::{blake2b256, Digest32},
    writer::VlqWriter,
};
use ergo_ser::{
    ergo_box::{box_id_with, ErgoBox, ErgoBoxCandidate},
    transaction::Transaction,
};
use ergo_storage::{
    index::{
        positions::{Block, Transaction as Record},
        Anchor, Span,
    },
    wire::put_var,
};
use std::collections::{btree_map::Entry, BTreeMap, HashSet};
use std::io::Result;

/// Sorted immutable changes and the exact directory record for one height.
/// A present value of length zero is a list entry. None removes a live key.
#[derive(Debug, PartialEq, Eq)]
pub struct Layer {
    pub previous: Tip,
    pub tip: Tip,
    pub block: Block,
    pub history: BTreeMap<Vec<u8>, Vec<u8>>,
    pub live: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Layer {
    pub fn span(&self) -> Span {
        Span {
            first: self.tip.anchor.height,
            last: self.tip.anchor.height,
            head: self.tip.anchor.head,
            first_tx: self.previous.next_tx,
            tx_count: self.tip.next_tx - self.previous.next_tx,
            first_box: self.previous.next_box,
            box_count: self.tip.next_box - self.previous.next_box,
        }
    }

    /// Budget for the directory, key/value buffers and ordered map nodes.
    /// Charged at admission, independently of how many readers pin a layer.
    pub fn memory(&self) -> usize {
        let history = self
            .history
            .iter()
            .map(|(k, v)| 128 + k.capacity() + v.capacity())
            .sum::<usize>();
        let live = self
            .live
            .iter()
            .map(|(k, v)| 160 + k.capacity() + v.as_ref().map_or(0, Vec::capacity))
            .sum::<usize>();
        let directory = self
            .block
            .transactions
            .iter()
            .map(|tx| {
                128 + tx.inputs.capacity()
                    * std::mem::size_of::<ergo_storage::index::positions::Input>()
                    + tx.outputs.capacity() * std::mem::size_of::<u32>()
            })
            .sum::<usize>();
        512 + history + live + directory
    }
}

fn advance(counter: &mut u64) -> Result<u64> {
    let number = *counter;
    *counter = number
        .checked_add(1)
        .ok_or_else(|| invalid("index number overflow"))?;
    Ok(number)
}

fn change(old: u64, value: u64, credit: bool) -> Result<u64> {
    if credit {
        old.checked_add(value)
    } else {
        old.checked_sub(value)
    }
    .ok_or_else(|| invalid("index balance out of range"))
}

/// The three protocol boxes have no global numbers. Supply their IDs
/// from the active network, including when restoring a sealed prefix.
pub fn project(
    base: &impl Live,
    previous: Tip,
    genesis: &[Id],
    source: Applied<'_>,
) -> Result<Layer> {
    let (mut block, transactions) = source.check(previous)?;
    let mut changes = Changes {
        base,
        height: previous.anchor.height + 1,
        history: BTreeMap::new(),
        live: BTreeMap::new(),
    };
    let mut tip = Tip {
        anchor: Anchor {
            height: changes.height,
            head: block.head,
        },
        ..previous
    };
    let mut writer = VlqWriter::new();
    for (tx, row) in transactions.into_iter().zip(&mut block.transactions) {
        let t = advance(&mut tip.next_tx)?;
        changes.transaction(tx, row, t, &mut tip.next_box, genesis, &mut writer)?;
    }
    Ok(Layer {
        previous,
        tip,
        block,
        history: changes.history,
        live: changes.live,
    })
}

struct Changes<'a, L> {
    base: &'a L,
    height: u32,
    history: BTreeMap<Vec<u8>, Vec<u8>>,
    live: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl<L: Live> Changes<'_, L> {
    // Decode earlier changes in the same block in place. A removal
    // masks the previous layer just as it does for an external reader.
    fn read<T>(&self, key: &[u8], decode: impl FnOnce(&[u8]) -> Result<T>) -> Result<Option<T>> {
        if let Some(change) = self.live.get(key) {
            return change.as_deref().map(decode).transpose();
        }
        self.base.live(key)?.as_deref().map(decode).transpose()
    }

    // Look up a balance or metadata row only once for a read-modify-write.
    // A local removal masks the prefix, including after a zero balance.
    fn current(&mut self, key: Vec<u8>) -> Result<&mut Option<Vec<u8>>> {
        Ok(match self.live.entry(key) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let old = self.base.live(e.key())?;
                e.insert(old)
            }
        })
    }

    fn transaction(
        &mut self,
        tx: Transaction,
        row: &mut Record,
        t: u64,
        next: &mut u64,
        genesis: &[Id],
        writer: &mut VlqWriter,
    ) -> Result<()> {
        self.history.insert(by_id(TX_ID, &row.id, t), vec![]);
        let mut input_tokens = HashSet::new();
        let first = tx
            .inputs
            .first()
            .ok_or_else(|| invalid("missing first input"))?
            .box_id;
        for (i, input) in tx.inputs.iter().enumerate() {
            let id = input.box_id.as_bytes();
            if genesis.contains(id) {
                // Retain the wire length and placeholder number. In particular
                // never delete or mark a spend against global box zero.
                continue;
            }
            let old = self.read(&key(BOX, id), LiveBox::decode)?.ok_or_else(|| {
                invalid(format!(
                    "missing input {} at height {}",
                    hex::encode(id),
                    self.height
                ))
            })?;
            if old.number >= *next || old.inclusion > self.height {
                return Err(invalid("spent box lies beyond the applied prefix"));
            }
            row.inputs[i].number = old.number;
            let mut spending = amount(t);
            put_var(&mut spending, i as u64);
            if self
                .history
                .insert(list(SPENT, &[], old.number), spending)
                .is_some()
            {
                return Err(invalid("box spent twice in one block"));
            }
            for (token, _) in &old.tokens {
                input_tokens.insert(Digest32::from_bytes(*token));
            }
            self.update(id, &old, t, false)?;
        }
        for (ordinal, candidate) in tx.output_candidates.into_iter().enumerate() {
            let n = advance(next)?;
            let (id, output) = output_record(writer, row.id, ordinal, candidate)?;
            let c = &output.candidate;
            for token in &c.tokens {
                if is_mint(&token.token_id, &first, &input_tokens) {
                    let slot = self.current(key(METADATA, token.token_id.as_bytes()))?;
                    let metadata = match slot.as_deref().map(Metadata::decode).transpose()? {
                        Some(mut metadata) => {
                            metadata.emission = change(metadata.emission, token.amount, true)?;
                            metadata
                        }
                        None => {
                            let registers = c.additional_registers();
                            Metadata {
                                creating_box: id,
                                emission: token.amount,
                                name: decode_name_r4(registers),
                                description: decode_description_r5(registers),
                                decimals: decode_decimals_r6(registers),
                            }
                        }
                    };
                    *slot = Some(metadata.encode());
                } else if !input_tokens.contains(&token.token_id) {
                    return Err(invalid("unaccounted output token"));
                }
            }
            let b = LiveBox {
                number: n,
                value: c.value,
                inclusion: self.height,
                creation: c.creation_height,
                length: writer
                    .len()
                    .try_into()
                    .map_err(|_| invalid("standalone box too large"))?,
                address: *blake2b256(c.ergo_tree_bytes()).as_bytes(),
                template: template_hash_for_box_bytes(c.ergo_tree_bytes())
                    .map_err(decode)?
                    .map(|d| *d.as_bytes()),
                tokens: c
                    .tokens
                    .iter()
                    .map(|token| (*token.token_id.as_bytes(), token.amount))
                    .collect(),
            };
            self.history.insert(by_id(BOX_ID, &id, n), vec![]);
            self.update(&id, &b, t, true)?;
        }
        Ok(())
    }

    /// A box created and then spent within this block has no live change.
    /// Balances are different. A zero balance must still mask the prefix.
    fn entry(&mut self, k: Vec<u8>, credit: bool, data: impl FnOnce() -> Vec<u8>) {
        if credit {
            self.live.insert(k, Some(data()));
        } else {
            match self.live.entry(k) {
                Entry::Occupied(e) if e.get().is_some() => {
                    e.remove();
                }
                Entry::Occupied(_) => {}
                Entry::Vacant(e) => {
                    e.insert(None);
                }
            }
        }
    }

    fn listing(&mut self, tag: u8, live: u8, owner: &Id, n: u64, credit: bool) {
        if credit {
            self.history.insert(list(tag, owner, n), vec![]);
        }
        self.entry(list(live, owner, n), credit, Vec::new);
    }

    fn update(&mut self, id: &Id, b: &LiveBox, t: u64, credit: bool) -> Result<()> {
        self.history.insert(list(ACTIVITY, &b.address, t), vec![]);
        self.entry(key(BOX, id), credit, || b.encode());
        self.entry(rent(b.creation, b.number), credit, || b.rent_value(id));
        self.listing(ADDRESS, LIVE_ADDRESS, &b.address, b.number, credit);
        if let Some(template) = &b.template {
            self.listing(TEMPLATE, LIVE_TEMPLATE, template, b.number, credit);
        }
        let erg = self.current(key(ERG, &b.address))?;
        let old = erg.as_deref().map(read_amount).transpose()?.unwrap_or(0);
        let n = change(old, b.value, credit)?;
        *erg = (n != 0).then(|| amount(n));
        for (i, (token, count)) in b.tokens.iter().enumerate() {
            // History counts token entries. The live set has exactly one
            // membership per box, even for an intra-block spend.
            if credit {
                let mut position = list(TOKEN, token, b.number);
                position.push(u8::try_from(i).map_err(decode)?);
                self.history.insert(position, vec![]);
            }
            if !b.tokens[..i].iter().any(|(earlier, _)| earlier == token) {
                self.entry(list(LIVE_TOKEN, token, b.number), credit, Vec::new);
            }
            let slot = self.current(balance(&b.address, token))?;
            let mut value = slot
                .as_deref()
                .map(Balance::decode)
                .transpose()?
                .unwrap_or(Balance {
                    amount: 0,
                    first_box: b.number,
                    ordinal: i as u32,
                });
            value.amount = change(value.amount, *count, credit)?;
            *slot = (value.amount != 0).then(|| value.encode());
        }
        Ok(())
    }
}

/// Index and lookup must agree on the original script representation
/// and on the bytes used to compute the standalone box ID.
pub fn output_record(
    writer: &mut VlqWriter,
    transaction: Id,
    ordinal: usize,
    candidate: ErgoBoxCandidate,
) -> Result<(Id, ErgoBox)> {
    let output = ErgoBox {
        candidate: as_written(candidate),
        transaction_id: Digest32::from_bytes(transaction).into(),
        index: ordinal
            .try_into()
            .map_err(|_| invalid("box index exceeds u16"))?,
    };
    let id = box_id_with(writer, &output).map_err(decode)?;
    Ok((*id.as_bytes(), output))
}
