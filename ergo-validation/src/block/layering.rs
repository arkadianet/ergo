use std::collections::HashMap;

use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::transaction::Transaction;

use crate::error::ValidationError;
use crate::tx::CheckedTransaction;

use super::error::BlockValidationError;
use super::overlay::BlockUtxoOverlay;
use super::shared_boxes::SharedBoxValues;

/// Topological layering of a block's transactions for parallel validation.
///
/// Every tx index in `[0, txs.len())` appears in exactly one layer. For any
/// backward dependency where tx `j` spends (or data-reads) an output of tx
/// `i` with `i < j`, `layer[j] > layer[i]`. Within a single layer no tx has
/// a recorded backward dependency on another member, and no two members touch
/// the same box of [`SharedBoxValues`], so members validate concurrently
/// against an overlay containing outputs of lower layers. Forward references are not recorded:
/// data inputs resolve against every output of the block regardless of
/// layer, and a forward spend is rejected when the block's removals apply
/// before the producing insertion.
///
/// Also rejects intra-block double-spends (two txs listing the same input
/// `box_id`) up front — this was caught implicitly by the sequential
/// [`BlockUtxoOverlay`](super::overlay::BlockUtxoOverlay) (the second tx's
/// input resolution returned `None`), but parallel validation must reject
/// explicitly since both txs would see the same pre-block UTXO snapshot.
#[derive(Debug)]
pub(crate) struct TxLayers {
    /// `layers[L]` = ascending-sorted tx indices whose dependency depth is `L`.
    pub(crate) layers: Vec<Vec<usize>>,
}

// (tx index, re-serialized tx bytes, resolved inputs, resolved data inputs).
// The per-tx group-element points are NOT carried here: they are borrowed and
// indexed (`group_elements[i]`) inside the parallel closure, avoiding a per-tx
// Vec clone — the points slice is `Sync` and outlives the parallel section.
pub(crate) type TxLayerInput = (usize, Vec<u8>, Vec<ErgoBox>, Vec<ErgoBox>);
pub(crate) struct TxLayerSuccess {
    pub checked: CheckedTransaction,
    pub block_cost: u64,
    pub checked_peak: ergo_primitives::cost::JitCost,
}
pub(crate) type TxLayerResult = (usize, Result<TxLayerSuccess, ValidationError>);

#[cfg(test)]
impl TxLayers {
    pub(crate) fn layer_count(&self) -> usize {
        self.layers.len()
    }
    pub(crate) fn tx_count(&self) -> usize {
        self.layers.iter().map(|v| v.len()).sum()
    }
}

/// Build the topological layering for a block's transactions.
///
/// Returns [`BlockValidationError::DoubleSpendInBlock`] if two txs list the
/// same `box_id` as an input.
///
/// Boxes whose `transaction_id` or `box_id` derivation fails (a structural
/// failure: malformed token table, duplicate output ids, etc.) are
/// omitted from the output→owner map. Layering correctness depends only
/// on syntactically well-formed boxes being mapped, which is the case
/// for any tx that will pass per-tx validation. Anything skipped here
/// is a structurally invalid tx that downstream `validate_transaction_parsed`
/// will reject explicitly — typically with `Deserialization` or
/// `InputBoxNotFound`. The whole block is rejected in either case.
///
/// Use the overlay built for this same transaction slice.
pub(super) fn build_tx_layers(
    txs: &[Transaction],
    shared: &SharedBoxValues,
    overlay: &BlockUtxoOverlay<'_>,
) -> Result<TxLayers, BlockValidationError> {
    // 1. Detect intra-block double-spend. Two txs listing the same box_id
    //    as input are mutually exclusive regardless of whether the box is
    //    pre-block or created by another tx in the same block.
    let mut first_spender: HashMap<Digest32, usize> = HashMap::new();
    for (i, tx) in txs.iter().enumerate() {
        for input in &tx.inputs {
            if let Some(prev) = first_spender.insert(input.box_id, i) {
                return Err(BlockValidationError::DoubleSpendInBlock {
                    first: prev,
                    second: i,
                    box_id: hex::encode(input.box_id.as_bytes()),
                });
            }
        }
    }

    // 2. Map each output box_id → owning tx index so input resolution in
    //    step 3 can detect intra-block produce→consume edges.
    // Double-spend detection is complete. Reuse its table for the next
    // pass, reserving for the IDs actually derived by the overlay.
    let mut output_owner = first_spender;
    output_owner.clear();
    output_owner.reserve(overlay.output_count());
    for (i, tx) in txs.iter().enumerate() {
        // Transaction outputs normally already have the identity used
        // by ErgoBox::new. A candidate taken from a parsed whole box
        // can retain different bytes or a different serialization version.
        // Preserve the original layering rules for such transactions.
        if tx
            .output_candidates
            .iter()
            .all(|c| c.received_box_identity().is_none() && c.box_serialization_version() == 1)
        {
            for &id in overlay.output_ids(i) {
                output_owner.insert(id, i);
            }
            continue;
        }
        let tx_id = match ergo_ser::transaction::transaction_id(tx) {
            Ok(id) => id,
            Err(_) => continue, // malformed — will be rejected by canonical check
        };
        for (idx, output) in tx.output_candidates.iter().enumerate() {
            let ergo_box = ErgoBox {
                candidate: output.clone(),
                transaction_id: tx_id,
                index: idx as u16,
            };
            if let Ok(box_id) = ergo_box.box_id() {
                output_owner.insert(box_id, i);
            }
        }
    }

    // 3. Compute dependency depth per tx. A block's canonical tx order
    //    places dependencies at lower indices, so forward iteration with
    //    layer[j] = max(layer[dep]) + 1 is sufficient. Backwards edges
    //    (j depends on k>j) are not recorded: a forward data read resolves
    //    through the overlay's whole-block outputs, and a forward spend
    //    fails when the block's state changes apply.
    //    The transactions that touch a shared box (its creator, spender and
    //    readers) read it in block order: each waits for the one before it.
    let mut created_shared: HashMap<usize, Vec<Digest32>> = HashMap::new();
    for id in shared.ids() {
        if let Some(&owner) = output_owner.get(id) {
            created_shared.entry(owner).or_default().push(*id);
        }
    }
    let mut last_toucher: HashMap<Digest32, usize> = HashMap::new();

    let mut layer: Vec<usize> = vec![0; txs.len()];
    for (i, tx) in txs.iter().enumerate() {
        let mut max_dep_layer: Option<usize> = None;
        let record_dep = |other_idx: usize, cur: &mut Option<usize>| {
            if other_idx < i {
                let l = layer[other_idx];
                *cur = Some(cur.map_or(l, |m| m.max(l)));
            }
        };
        for input in &tx.inputs {
            if let Some(&j) = output_owner.get(&input.box_id) {
                record_dep(j, &mut max_dep_layer);
            }
        }
        for di in &tx.data_inputs {
            if let Some(&j) = output_owner.get(&di.box_id) {
                record_dep(j, &mut max_dep_layer);
            }
        }
        if !created_shared.is_empty() {
            let spent = tx.inputs.iter().map(|input| input.box_id);
            let read = tx.data_inputs.iter().map(|di| di.box_id);
            let created = created_shared.get(&i).into_iter().flatten().copied();
            for id in spent.chain(read).chain(created) {
                if shared.contains(&id) {
                    if let Some(j) = last_toucher.insert(id, i) {
                        record_dep(j, &mut max_dep_layer);
                    }
                }
            }
        }
        if let Some(ml) = max_dep_layer {
            layer[i] = ml + 1;
        }
    }

    // 4. Bucket tx indices into layer vectors. Preserves ascending order
    //    within each layer because we iterate input in ascending tx index.
    let max_layer = layer.iter().copied().max().unwrap_or(0);
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_layer + 1];
    for (i, l) in layer.iter().enumerate() {
        layers[*l].push(i);
    }

    Ok(TxLayers { layers })
}

#[cfg(test)]
mod layering_tests {
    use super::*;
    use crate::context::UtxoView;
    use ergo_ser::ergo_box::ErgoBoxCandidate;
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::input::{ContextExtension, DataInput, Input, SpendingProof};
    use ergo_ser::opcode::Expr;
    use ergo_ser::register::AdditionalRegisters;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;

    fn plan(txs: &[Transaction]) -> Result<TxLayers, BlockValidationError> {
        struct NoLookup;
        impl UtxoView for NoLookup {
            fn get_box(&self, _: &Digest32) -> Option<ErgoBox> {
                panic!("planning must not read the UTXO set")
            }
        }
        let overlay = BlockUtxoOverlay::new(&NoLookup, txs);
        build_tx_layers(txs, &SharedBoxValues::default(), &overlay)
    }

    fn simple_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
            body: Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(true),
            },
        }
    }

    fn make_candidate(value: u64) -> ErgoBoxCandidate {
        ErgoBoxCandidate::new(
            value,
            simple_tree(),
            100,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap()
    }

    fn input_of(box_id: Digest32) -> Input {
        Input {
            box_id,
            spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
        }
    }

    fn input_filled(fill: u8) -> Input {
        input_of(Digest32::from_bytes([fill; 32]))
    }

    fn tx_with(inputs: Vec<Input>, data_inputs: Vec<DataInput>, outputs: usize) -> Transaction {
        Transaction {
            inputs,
            data_inputs,
            output_candidates: (0..outputs)
                .map(|_| make_candidate(1_000_000_000))
                .collect(),
        }
    }

    fn first_output_box_id(tx: &Transaction) -> Digest32 {
        let tx_id = ergo_ser::transaction::transaction_id(tx).unwrap();
        let ergo_box = ErgoBox {
            candidate: tx.output_candidates[0].clone(),
            transaction_id: tx_id,
            index: 0,
        };
        ergo_box.box_id().unwrap()
    }

    #[test]
    fn a_received_box_keeps_its_original_dependency_identity() {
        use ergo_primitives::reader::VlqReader;
        use ergo_ser::ergo_box::{read_ergo_box, serialize_ergo_box};
        use ergo_ser::transaction::transaction_id;

        // Layering historically uses a literal ErgoBox. Resealing the
        // same parsed candidate in the overlay clears its wire identity.
        let mut maker = tx_with(vec![input_filled(1)], vec![], 2);
        maker.output_candidates[0] = make_candidate(1);
        let id = transaction_id(&maker).unwrap();
        let sealed = ErgoBox::new(maker.output_candidates[0].clone(), id, 0);
        let bytes = serialize_ergo_box(&sealed).unwrap();
        assert_eq!(bytes[0], 1);
        let mut extended = vec![0x81, 0];
        extended.extend_from_slice(&bytes[1..]);
        let parsed =
            read_ergo_box(&mut VlqReader::new(&extended).with_activated_script_version(1)).unwrap();
        let received = parsed.box_id().unwrap();
        let canonical = sealed.box_id().unwrap();
        assert_ne!(canonical, received);
        maker.output_candidates[0] = parsed.candidate;
        assert_eq!(transaction_id(&maker).unwrap(), id);
        assert_eq!(first_output_box_id(&maker), received);
        let other = ErgoBox::new(maker.output_candidates[1].clone(), id, 1)
            .box_id()
            .unwrap();
        let txs = [
            maker,
            tx_with(vec![input_of(canonical)], vec![], 1),
            tx_with(vec![input_of(received)], vec![], 1),
            tx_with(vec![input_filled(3)], vec![DataInput { box_id: other }], 1),
        ];
        let layers = plan(&txs).unwrap();
        assert_eq!(layers.layers, vec![vec![0, 1], vec![2, 3]]);
    }

    #[test]
    fn a_failed_id_write_does_not_affect_the_next_transaction() {
        use ergo_ser::token::Token;

        // Exceed the wire limit after writing a complete first output.
        let mut malformed = tx_with(vec![input_filled(1)], vec![], 2);
        let token = Token {
            token_id: Digest32::from_bytes([9; 32]),
            amount: 1,
        };
        malformed.output_candidates[1] = ErgoBoxCandidate::new(
            1_000_000,
            simple_tree(),
            100,
            vec![token; 256],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        assert!(ergo_ser::transaction::transaction_id(&malformed).is_err());
        let creator = tx_with(vec![input_filled(2)], vec![], 1);
        let spend = tx_with(vec![input_of(first_output_box_id(&creator))], vec![], 1);
        let layers = plan(&[malformed, creator, spend]).unwrap();
        assert_eq!(layers.layers, vec![vec![0, 1], vec![2]]);
    }

    #[test]
    fn a_forward_read_does_not_put_a_later_output_in_an_earlier_layer() {
        let creator = tx_with(vec![input_filled(1)], vec![], 1);
        let box_id = first_output_box_id(&creator);
        let txs = [
            tx_with(vec![input_filled(2)], vec![DataInput { box_id }], 1),
            creator,
            tx_with(vec![input_of(box_id)], vec![], 1),
        ];
        let layers = plan(&txs).unwrap();
        assert_eq!(layers.layers, vec![vec![0, 1], vec![2]]);
    }

    #[test]
    fn empty_block_has_no_layers() {
        let layers = plan(&[]).unwrap();
        // Empty input → Vec::new max → 0, so we allocate one empty layer.
        // Consumers iterate layers, so one empty layer is indistinguishable from zero.
        assert_eq!(layers.tx_count(), 0);
    }

    #[test]
    fn independent_txs_all_in_layer_0() {
        // Three txs, each spending distinct pre-block boxes. No intra-block deps.
        let txs = vec![
            tx_with(vec![input_filled(1)], vec![], 1),
            tx_with(vec![input_filled(2)], vec![], 1),
            tx_with(vec![input_filled(3)], vec![], 1),
        ];
        let layers = plan(&txs).unwrap();
        assert_eq!(layers.layer_count(), 1, "no deps → single layer");
        assert_eq!(layers.layers[0], vec![0, 1, 2]);
    }

    #[test]
    fn layers_do_not_preserve_global_original_error_order() {
        let producer = tx_with(vec![input_filled(1)], vec![], 1);
        let dependent = tx_with(vec![input_of(first_output_box_id(&producer))], vec![], 1);
        let independent = tx_with(vec![input_filled(2)], vec![], 1);
        let layers = plan(&[producer, dependent, independent]).unwrap();
        assert_eq!(layers.layers, vec![vec![0, 2], vec![1]]);
        assert_eq!(
            layers.layers.into_iter().flatten().collect::<Vec<_>>(),
            vec![0, 2, 1]
        );
        // If tx2 fails in layer0, validation never reaches tx1 in layer1.
        // This assertion describes scheduling, not a reference verdict.
    }

    #[test]
    fn linear_chain_builds_deep_layering() {
        // tx0 spends pre-block box. tx1 spends tx0's output. tx2 spends tx1's output.
        let tx0 = tx_with(vec![input_filled(1)], vec![], 1);
        let tx0_out = first_output_box_id(&tx0);
        let tx1 = tx_with(vec![input_of(tx0_out)], vec![], 1);
        let tx1_out = first_output_box_id(&tx1);
        let tx2 = tx_with(vec![input_of(tx1_out)], vec![], 1);

        let layers = plan(&[tx0, tx1, tx2]).unwrap();
        assert_eq!(layers.layer_count(), 3, "chain length 3 → three layers");
        assert_eq!(layers.layers[0], vec![0]);
        assert_eq!(layers.layers[1], vec![1]);
        assert_eq!(layers.layers[2], vec![2]);
    }

    #[test]
    fn data_input_creates_dependency() {
        // tx0 creates an output, tx1 READS it as a data input — still a dep.
        let tx0 = tx_with(vec![input_filled(1)], vec![], 1);
        let tx0_out = first_output_box_id(&tx0);
        let tx1 = tx_with(
            vec![input_filled(2)],
            vec![DataInput { box_id: tx0_out }],
            1,
        );
        let layers = plan(&[tx0, tx1]).unwrap();
        assert_eq!(layers.layer_count(), 2);
        assert_eq!(layers.layers[0], vec![0]);
        assert_eq!(layers.layers[1], vec![1]);
    }

    #[test]
    fn fan_out_single_layer_of_children() {
        // tx0 has two outputs; tx1 and tx2 each spend one. tx1 and tx2 are
        // siblings of each other → both at layer 1, not serialized.
        let tx0 = tx_with(vec![input_filled(1)], vec![], 2);
        let tx_id = ergo_ser::transaction::transaction_id(&tx0).unwrap();
        let out0 = ErgoBox {
            candidate: tx0.output_candidates[0].clone(),
            transaction_id: tx_id,
            index: 0,
        }
        .box_id()
        .unwrap();
        let out1 = ErgoBox {
            candidate: tx0.output_candidates[1].clone(),
            transaction_id: tx_id,
            index: 1,
        }
        .box_id()
        .unwrap();
        let tx1 = tx_with(vec![input_of(out0)], vec![], 1);
        let tx2 = tx_with(vec![input_of(out1)], vec![], 1);

        let layers = plan(&[tx0, tx1, tx2]).unwrap();
        assert_eq!(layers.layer_count(), 2);
        assert_eq!(layers.layers[0], vec![0]);
        assert_eq!(
            layers.layers[1],
            vec![1, 2],
            "fan-out children share a layer"
        );
    }

    #[test]
    fn fan_in_uses_max_parent_layer() {
        // tx0, tx1 are independent at layer 0. tx2 spends outputs of both.
        let tx0 = tx_with(vec![input_filled(1)], vec![], 1);
        let tx1 = tx_with(vec![input_filled(2)], vec![], 1);
        let out0 = first_output_box_id(&tx0);
        let out1 = first_output_box_id(&tx1);
        let tx2 = tx_with(vec![input_of(out0), input_of(out1)], vec![], 1);

        let layers = plan(&[tx0, tx1, tx2]).unwrap();
        assert_eq!(layers.layer_count(), 2);
        assert_eq!(layers.layers[0], vec![0, 1]);
        assert_eq!(layers.layers[1], vec![2]);
    }

    #[test]
    fn a_spend_does_not_make_the_spender_a_box_creator() {
        let id = Digest32::from_bytes([7; 32]);
        let spend = tx_with(vec![input_of(id)], vec![], 1);
        let read = tx_with(vec![input_filled(1)], vec![DataInput { box_id: id }], 1);
        assert_eq!(plan(&[spend, read]).unwrap().layers, vec![vec![0, 1]]);

        let duplicate = tx_with(vec![input_of(id), input_of(id)], vec![], 1);
        assert!(matches!(
            plan(&[duplicate]),
            Err(BlockValidationError::DoubleSpendInBlock {
                first: 0,
                second: 0,
                ..
            })
        ));
    }

    #[test]
    fn intra_block_double_spend_rejected() {
        // tx0 and tx1 both try to consume the same pre-block box — must reject
        // BEFORE parallel dispatch; sequential overlay's implicit catch is
        // not available when both see the pre-block UTXO snapshot.
        let shared = Digest32::from_bytes([7u8; 32]);
        let tx0 = tx_with(vec![input_of(shared)], vec![], 1);
        let tx1 = tx_with(vec![input_of(shared)], vec![], 1);
        let err = plan(&[tx0, tx1]).unwrap_err();
        match err {
            BlockValidationError::DoubleSpendInBlock { first, second, .. } => {
                assert_eq!((first, second), (0, 1));
            }
            other => panic!("expected DoubleSpendInBlock, got {other:?}"),
        }
    }

    /// Test-only `UtxoView` that exposes a single fixed box.
    struct OneBoxUtxo {
        id: Digest32,
        b: ErgoBox,
    }

    impl UtxoView for OneBoxUtxo {
        fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
            if *box_id == self.id {
                Some(self.b.clone())
            } else {
                None
            }
        }
    }

    /// Data-input resolution sees pre-block UTXO ∪ in-block creates,
    /// ignoring intra-block spends.
    ///
    /// Mainnet oracle evidence pinned here:
    /// - Block 290684 — data input to a box SPENT earlier in the same
    ///   block resolves through the pre-block base (we don't filter
    ///   `spent_in_block`).
    /// - Block 422179 — data input to a box CREATED earlier in the
    ///   same block resolves through the block's outputs.
    ///
    /// Complements `data_input_creates_dependency` (the scheduling
    /// edge) with the lookup contract.
    #[test]
    fn data_input_resolution_unions_preblock_with_inblock_creates() {
        let pre_block_id = Digest32::from_bytes([1u8; 32]);
        let pre_block_box = ErgoBox {
            candidate: make_candidate(1_000_000_000),
            transaction_id: ergo_primitives::digest::ModifierId::from_bytes([0u8; 32]),
            index: 0,
        };
        let base = OneBoxUtxo {
            id: pre_block_id,
            b: pre_block_box.clone(),
        };

        // Apply a tx that spends the pre-block box and creates a new one.
        let creator = tx_with(vec![input_of(pre_block_id)], vec![], 1);
        let created_id = first_output_box_id(&creator);
        let mut overlay = BlockUtxoOverlay::new(&base, std::slice::from_ref(&creator));
        overlay.apply_tx(0, &creator);

        // Spending-input view (UtxoView::get_box) respects in-block changes:
        //   - pre-block id is now spent_in_block → None
        //   - newly-created id belongs to an applied tx → Some
        assert!(
            overlay.get_box(&pre_block_id).is_none(),
            "spending view must hide a box spent earlier in the block"
        );
        assert!(
            overlay.get_box(&created_id).is_some(),
            "spending view must surface an in-block-created box for the next tx"
        );

        // Data-input view (get_box_from_base) is the union of pre-block
        // UTXO + in-block creates, with no spent_in_block filter:
        //   - pre-block id still resolves even though it's spent_in_block
        //     (mainnet block 290684)
        //   - newly-created id resolves via the block's outputs
        //     (mainnet block 422179, tx 2 data input on settlementHeight=422179 box)
        assert!(
            overlay.get_box_from_base(&pre_block_id).is_some(),
            "data-input view must surface a box that pre-block UTXO has, \
             even after intra-block spend (block 290684 parity)"
        );
        assert!(
            overlay.get_box_from_base(&created_id).is_some(),
            "data-input view must surface in-block-created outputs \
             (block 422179 parity: tx 2 data-inputs a box with settlementHeight=422179)"
        );
    }

    /// A data input may name an output of a LATER transaction in the block:
    /// Scala resolves data inputs through `createdOutputs`, every output of
    /// the block, and their AVL lookups never fail. A regular input must not
    /// spend that output before its producer is applied.
    #[test]
    fn forward_output_resolves_for_data_inputs_but_not_for_spends() {
        let producer = tx_with(vec![input_filled(2)], vec![], 1);
        let produced_id = first_output_box_id(&producer);
        let reader = tx_with(
            vec![input_filled(1)],
            vec![DataInput {
                box_id: produced_id,
            }],
            1,
        );
        let base = OneBoxUtxo {
            id: Digest32::from_bytes([9u8; 32]),
            b: ErgoBox::new(
                make_candidate(1_000_000_000),
                ergo_primitives::digest::ModifierId::from_bytes([0u8; 32]),
                0,
            ),
        };
        let txs = [reader, producer];
        let mut overlay = BlockUtxoOverlay::new(&base, &txs);

        assert!(
            overlay.get_box_from_base(&produced_id).is_some(),
            "data-input view must surface a later transaction's output"
        );
        assert!(
            overlay.get_box(&produced_id).is_none(),
            "spending view must not surface an output before its producer is applied"
        );

        overlay.apply_tx(1, &txs[1]);
        assert!(overlay.get_box(&produced_id).is_some());
    }
}
