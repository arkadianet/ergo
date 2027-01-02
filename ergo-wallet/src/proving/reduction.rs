//! Legacy synthetic-context reduction shared by signing, commitments and
//! hint extraction. Explicit-context signing has a separate validation path.

use crate::{tx_context::BlockchainStateContext, WalletError};
use ergo_primitives::cost::CostAccumulator;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::input::ContextExtension;
use ergo_ser::sigma_value::SigmaBoolean;
use ergo_sigma::reduce::{trivial_reduce, ReductionError};

pub(super) struct SyntheticReduction<'a, E> {
    state: &'a BlockchainStateContext,
    inputs: &'a [ErgoBox],
    data_inputs: &'a [ErgoBox],
    outputs: &'a [ErgoBoxCandidate],
    extension: E,
}

impl<'a, E: Fn(usize) -> &'a ContextExtension> SyntheticReduction<'a, E> {
    pub(super) fn new(
        state: &'a BlockchainStateContext,
        inputs: &'a [ErgoBox],
        data_inputs: &'a [ErgoBox],
        outputs: &'a [ErgoBoxCandidate],
        extension: E,
    ) -> Self {
        Self {
            state,
            inputs,
            data_inputs,
            outputs,
            extension,
        }
    }

    pub(super) fn reduce(
        &self,
        index: usize,
        cost: &mut CostAccumulator,
    ) -> Result<SigmaBoolean, WalletError> {
        let input = &self.inputs[index];
        let tree = input.candidate.ergo_tree();
        match trivial_reduce(tree) {
            Ok(prop) => Ok(prop),
            Err(
                ReductionError::NotTriviallyReducible | ReductionError::BodyConstantNotSigmaProp(_),
            ) => {
                // P2PK inputs never need participant conversion. For scripts
                // that do, retain the original per-input lazy caches: some
                // evaluator values depend on the first reader's tree version.
                let context = self.state.build_reduction_with_extensions(
                    input,
                    (self.extension)(index),
                    self.inputs,
                    self.data_inputs,
                    self.outputs,
                    (0..self.inputs.len()).map(&self.extension),
                );
                ergo_sigma::evaluator::reduce_expr_with_cost(
                    &tree.body,
                    &context.as_borrowed(),
                    &tree.constants,
                    cost,
                )
                .map_err(|e| WalletError::TxBuild(format!("reduce: {e:?}")))
            }
            Err(e) => Err(WalletError::TxBuild(format!("trivial_reduce: {e:?}"))),
        }
    }
}
