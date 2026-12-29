use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ergo_primitives::digest::Digest32;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::register::{write_registers_versioned, RegisterValue};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{CollValue, SigmaValue};
use ergo_ser::transaction::Transaction;
use ergo_sigma::evaluator::{EvalBox, EvalBoxLazyVals};

/// Lazy values that the transactions of one block share.
///
/// Follows `UtxoState.applyTransactions`, which keeps one object for each
/// output of the block. Only the boxes [`box_bytes_depend_on_reader`] names and
/// a second transaction uses are kept here; for any other box, values computed
/// for each transaction are the same.
///
/// The transactions that touch a box kept here are validated in block order;
/// `build_tx_layers` arranges that.
#[derive(Debug, Default)]
pub(crate) struct SharedBoxValues {
    by_id: HashMap<Digest32, Arc<EvalBoxLazyVals>>,
}

impl SharedBoxValues {
    /// Find the shared boxes among `block_outputs`, the outputs of
    /// `transactions`.
    pub(super) fn for_block(
        transactions: &[Transaction],
        block_outputs: &HashMap<Digest32, ErgoBox>,
    ) -> Self {
        let mut by_id = HashMap::new();
        // Any number of data inputs can name one box: look at it once.
        let mut looked_at = HashSet::new();
        for tx in transactions {
            let spent = tx.inputs.iter().map(|input| input.box_id);
            let read = tx.data_inputs.iter().map(|data| data.box_id);
            for id in spent.chain(read) {
                let Some(output) = block_outputs.get(&id) else {
                    continue;
                };
                if output.candidate.additional_registers().registers.is_empty()
                    || !looked_at.insert(id)
                {
                    continue;
                }
                if box_bytes_depend_on_reader(&output.candidate) {
                    let values = EvalBoxLazyVals::from_candidate(&output.candidate);
                    by_id.insert(id, Arc::new(values));
                }
            }
        }
        Self { by_id }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub(super) fn contains(&self, id: &Digest32) -> bool {
        self.by_id.contains_key(id)
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = &Digest32> {
        self.by_id.keys()
    }

    /// Give the boxes of one transaction the values the block shares. Every
    /// other box keeps values that only this transaction sees.
    pub(crate) fn install(&self, boxes: &mut [EvalBox]) {
        if self.is_empty() {
            return;
        }
        for b in boxes {
            if let Some(values) = self.by_id.get(&Digest32::from_bytes(b.id)) {
                b.lazy_vals = values.clone();
            }
        }
    }
}

/// Whether the registers of this box are written differently before and from
/// tree version 3. The other parts of a box are written the same way.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValueSerializer.scala#L157-L170>
pub fn box_bytes_depend_on_reader(candidate: &ErgoBoxCandidate) -> bool {
    let registers = candidate.additional_registers();
    if registers.registers.iter().all(is_plain_constant) {
        return false;
    }
    let written = |version| {
        let mut writer = VlqWriter::new();
        write_registers_versioned(&mut writer, registers, version).map(|()| writer.result())
    };
    written(0) != written(3)
}

/// Whether the register holds a constant made of values that every reader
/// writes the same way, so that nothing needs to be written to find out.
fn is_plain_constant(register: &RegisterValue) -> bool {
    fn plain(value: &SigmaValue) -> bool {
        match value {
            SigmaValue::Unit
            | SigmaValue::Boolean(_)
            | SigmaValue::Byte(_)
            | SigmaValue::Short(_)
            | SigmaValue::Int(_)
            | SigmaValue::Long(_)
            | SigmaValue::BigInt(_)
            | SigmaValue::GroupElement(_)
            | SigmaValue::SigmaProp(_)
            | SigmaValue::AvlTree(_)
            | SigmaValue::Coll(CollValue::Bytes(_) | CollValue::BoolBits(_)) => true,
            // Tuple items left out here carry no data.
            SigmaValue::Coll(CollValue::Values(_)) | SigmaValue::Tuple(_) => {
                value.children().iter().all(plain)
            }
            // Among them a box value, and an item kept as an expression.
            _ => false,
        }
    }
    // A collection under a tuple type is a `Tuple` node, not a constant.
    let node = matches!(
        (&register.tpe, &register.value),
        (SigmaType::STuple(_), SigmaValue::Coll(_))
    );
    !node && plain(&register.value)
}
