//! In-block UTXO overlay + greedy mempool selection for candidate
//! assembly.
//!
//! Mirrors the consensus behavior of `ergo-validation`'s block validator
//! so a candidate this selects is one the validator (the parity anchor
//! that judges the submitted block) will accept:
//!
//! - The overlay replicates `BlockUtxoOverlay`'s two distinct resolution
//!   rules — regular inputs filter intra-block spends and surface
//!   intra-block creates; data inputs surface creates but DO NOT filter
//!   spends (mainnet block 422179 parity). It is fallible where the
//!   validator's is not: selection sees unvalidated mempool txs, so a box
//!   whose id can't be derived is skipped, never `expect()`-panicked.
//! - Selection is a sequential greedy pass in the snapshot's
//!   relay-priority order:
//!   skip any tx that double-spends an already-consumed box (this is how a
//!   pinned storage-rent self-claim excludes conflicting fee-bearing bot
//!   claims — seed the overlay with the rent tx first), skip any tx that
//!   fails revalidation against the candidate's frozen context, or would exceed
//!   the remaining block cost/size budget. Later fitting transactions retain
//!   their priority order and can still fill the block.
//!   This deliberately differs from Scala's `CandidateGenerator.collectTxs`,
//!   which stops at the first limit overflow; filling later entries is mining
//!   policy and does not change consensus validation.
//! - A transaction that uses an output of the candidate which
//!   [`box_bytes_depend_on_reader`] names waits for a later block
//!   (`parent_unconfirmed`).
//! - Block cost is summed exactly as the validator does: each tx is
//!   validated with its OWN fresh `CostAccumulator` (because `add` commits
//!   before checking the limit, a shared accumulator would be polluted by
//!   a rejected tx), and the per-tx `total_block_cost()` is folded into a
//!   running total compared against the budget. The accumulator's limit is
//!   the block cost the candidate can still accept (never more than the
//!   maximum block cost), so an evaluation that cannot fit stops there. A
//!   stop at that limit is a fit decision (`cost_budget`), not a consensus
//!   failure. Exceeding the full maximum block cost is a consensus failure,
//!   but only a selection whose cost budget is at least the maximum block
//!   cost can reach it: a candidate's budget is the maximum block cost less a
//!   safety gap and the pinned transactions, so in candidates every cost-limit
//!   hit is a stop.
//! - Mempool selection can keep [`CandidateFailures`] across builds. A
//!   transaction that failed validation, or was stopped by the remaining cost,
//!   is not validated again on the same parent and context while that result
//!   still holds. At the next height some remembered transactions are tried
//!   after all other work, and repeated failures queue an eviction; see
//!   [`crate::candidate_failures`], which also says which stops count.
//! - Validations that end without including their transaction are bounded by
//!   two budgets of one maximum block cost per selection, each validation
//!   charged at least the minimum transaction cost. Each budget is checked
//!   before a validation, so a selection can go over it by at most one
//!   transaction's validation, which is limited to the remaining cost:
//!   - Consensus failures and stops the admission cost did not predict (it fit
//!     what remained) share the failed-work budget. A transaction that passes
//!     but leaves too little to collect its fee is such a stop. Once it is spent,
//!     transactions that would need script validation are left for later
//!     builds (`failed_work_budget`), and the memory notes it so the engine
//!     asks for another build on the same parent. Remembered results let each
//!     later build reach further down the order (a selection that could keep
//!     none of its new results in the memory does not ask), and remembered
//!     failures and stops the admission cost did not predict come after
//!     ordinary work at the next height, with their public dependents, so the
//!     budget goes first to transactions not yet known to fail. Transactions
//!     that keep failing are evicted after a few heights, which ends the delay
//!     they cause.
//!   - Stops the admission cost predicted (it exceeded what remained) have a
//!     budget of their own, so a congested pool does not spend the failed-work
//!     budget on transactions that were never expected to fit, and a smaller
//!     transaction later in the order can still fill the candidate. Once it is
//!     spent, transactions whose admission cost exceeds the remaining cost are
//!     left out as `cost_budget` without validation; those whose admission
//!     cost fits are still validated. The memory notes the skipped ones as
//!     left work, so a later build on the same parent, which skips the stops
//!     remembered so far, validates them (under the same rule about kept
//!     results).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

use ergo_mempool::validator::spends_unknown_script_version;
use ergo_mempool::{pool::Entry, MempoolReadSnapshot};
use ergo_primitives::digest::{Digest32, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::block_transactions::{
    block_form, block_form_of_received, BlockFormError, BlockFormTransaction,
    INTERPRETER_60_BLOCK_VERSION,
};
use ergo_ser::ergo_box::{box_id_with, ErgoBox, MAX_RELAY_DATALESS_ITEMS};
use ergo_ser::header::Header;
use ergo_ser::transaction::{read_transaction, transaction_id, Transaction};
use ergo_validation::block::box_bytes_depend_on_reader;
use ergo_validation::{
    is_relayable_output, validate_transaction_parsed_with_group_elements, CheckedTransaction,
    CostAccumulator, JitCost, LocalScriptPolicy, ProtocolParams, ReemissionRuleInputs,
    ScriptPolicyScope, TransactionContext, TxValidationCtx, TxValidationRules, UtxoView,
    ValidationError, INTERPRETER_INIT_COST,
};

use crate::assembled_block::TransactionSection;
use crate::candidate_failures::{CandidateFailures, CostStop, Remembered};
use crate::coinbase::{fee_collection_cost, fee_outputs};
use crate::error::{check_build_cancelled, MiningError};
use crate::inspection::ExcludedTransaction;
use crate::policy::BlockPolicy;

/// Intra-block UTXO overlay over a base `UtxoView` (the committed state
/// tip). Tracks boxes created and spent by txs already placed in the
/// candidate so later txs can spend earlier outputs and conflicts are
/// excluded.
pub struct CandidateOverlay<'a> {
    base: &'a dyn UtxoView,
    in_block_outputs: HashMap<Digest32, ErgoBox>,
    spent_in_block: HashSet<Digest32>,
    /// Outputs [`box_bytes_depend_on_reader`] names.
    reader_dependent_outputs: HashSet<Digest32>,
    /// Only user outputs, in transaction and output order. Pinned emission
    /// and rent outputs never participate in fee collection.
    user_fee_ids: Vec<Digest32>,
    box_writer: VlqWriter,
}

impl<'a> CandidateOverlay<'a> {
    pub fn new(base: &'a dyn UtxoView) -> Self {
        Self {
            base,
            in_block_outputs: HashMap::new(),
            spent_in_block: HashSet::new(),
            reader_dependent_outputs: HashSet::new(),
            user_fee_ids: Vec::new(),
            box_writer: VlqWriter::new(),
        }
    }

    /// Record a tx's effects: its inputs become spent, its outputs become
    /// available to later txs. Returns an error only if the tx id can't be
    /// derived (a malformed already-structurally-validated tx); the caller
    /// applies only txs that have passed validation, so this never fails in
    /// practice, but it is surfaced rather than panicked.
    pub fn apply_tx(&mut self, tx: &Transaction) -> Result<(), MiningError> {
        let tx_id = transaction_id(tx).map_err(|e| MiningError::IdComputation {
            op: "overlay_tx_id",
            reason: format!("{e:?}"),
        })?;
        self.apply_tx_with_id(tx, tx_id);
        Ok(())
    }

    /// Reuse the id already computed by consensus validation. Context-sensitive
    /// checks still run for every candidate; only immutable id work is reused.
    pub fn apply_checked(&mut self, checked: &CheckedTransaction) {
        self.apply_tx_with_id(
            checked.transaction(),
            ModifierId::from_bytes(*checked.tx_id()),
        );
    }

    fn apply_tx_with_id(&mut self, tx: &Transaction, tx_id: ModifierId) {
        let outputs = tx
            .output_candidates
            .iter()
            .enumerate()
            .map(|(idx, output)| ErgoBox {
                candidate: output.clone(),
                transaction_id: tx_id,
                index: idx as u16,
            });
        self.apply_outputs(tx, outputs, false);
    }

    fn apply_outputs(
        &mut self,
        tx: &Transaction,
        outputs: impl Iterator<Item = ErgoBox>,
        user_tx: bool,
    ) {
        self.spent_in_block
            .extend(tx.inputs.iter().map(|i| i.box_id));
        self.in_block_outputs.reserve(outputs.size_hint().0);
        for output in outputs {
            if let Ok(id) = box_id_with(&mut self.box_writer, &output) {
                if box_bytes_depend_on_reader(&output.candidate) {
                    self.reader_dependent_outputs.insert(id);
                }
                if user_tx
                    && output.candidate.ergo_tree_bytes()
                        == ergo_validation::MAINNET_FEE_PROPOSITION_BYTES
                {
                    self.user_fee_ids.push(id);
                }
                self.in_block_outputs.insert(id, output);
            }
        }
    }

    pub(crate) fn unspent_fee_boxes(&self) -> impl Iterator<Item = (Digest32, &ErgoBox)> {
        self.user_fee_ids
            .iter()
            .filter(|id| !self.is_spent(id))
            .filter_map(|id| self.in_block_outputs.get(id).map(|b| (*id, b)))
    }

    /// Undo the last selected user transaction. A later child has already
    /// been trimmed, so no retained transaction spends a removed output.
    /// Removing its spends can make an earlier fee box collectible again.
    pub(crate) fn pop_user(&mut self, checked: &CheckedTransaction) {
        let tx = checked.transaction();
        for input in &tx.inputs {
            self.spent_in_block.remove(&input.box_id);
        }
        let tx_id = ModifierId::from_bytes(*checked.tx_id());
        for (index, output) in tx.output_candidates.iter().enumerate().rev() {
            let b = ErgoBox::new(output.clone(), tx_id, index as u16);
            if let Ok(id) = box_id_with(&mut self.box_writer, &b) {
                self.in_block_outputs.remove(&id);
                self.reader_dependent_outputs.remove(&id);
                if output.ergo_tree_bytes() == ergo_validation::MAINNET_FEE_PROPOSITION_BYTES {
                    let removed = self.user_fee_ids.pop();
                    debug_assert_eq!(removed, Some(id));
                }
            }
        }
    }

    /// True if `box_id` has been spent by a tx already in the candidate.
    pub fn is_spent(&self, box_id: &Digest32) -> bool {
        self.spent_in_block.contains(box_id)
    }

    /// True if `box_id` exists in the base UTXO set or was created by a tx
    /// already placed in the candidate (whether or not it is spent since).
    fn is_known(&self, box_id: &Digest32) -> bool {
        self.in_block_outputs.contains_key(box_id) || self.base.get_box(box_id).is_some()
    }

    /// Resolve a regular input: `None` if spent in-block, else an
    /// intra-block create, else the base UTXO set.
    fn resolve_input(&self, box_id: &Digest32) -> Option<ErgoBox> {
        if self.spent_in_block.contains(box_id) {
            return None;
        }
        self.in_block_outputs
            .get(box_id)
            .cloned()
            .or_else(|| self.base.get_box(box_id))
    }

    /// Resolve a data input: an intra-block create, else the base UTXO
    /// set. Does NOT filter intra-block spends (mainnet block 422179
    /// parity).
    fn resolve_data_input(&self, box_id: &Digest32) -> Option<ErgoBox> {
        self.in_block_outputs
            .get(box_id)
            .cloned()
            .or_else(|| self.base.get_box(box_id))
    }

    /// True if `tx` spends or data-reads one of [`Self::reader_dependent_outputs`].
    fn uses_reader_dependent_output(&self, tx: &Transaction) -> bool {
        let spent = tx.inputs.iter().map(|input| &input.box_id);
        let read = tx.data_inputs.iter().map(|data| &data.box_id);
        spent
            .chain(read)
            .any(|id| self.reader_dependent_outputs.contains(id))
    }

    fn resolve_inputs(&self, tx: &Transaction) -> Option<Vec<ErgoBox>> {
        tx.inputs
            .iter()
            .map(|i| self.resolve_input(&i.box_id))
            .collect()
    }

    fn resolve_data_inputs(&self, tx: &Transaction) -> Option<Vec<ErgoBox>> {
        tx.data_inputs
            .iter()
            .map(|d| self.resolve_data_input(&d.box_id))
            .collect()
    }

    /// Resolve a transaction's regular + data inputs against the overlay,
    /// for validating a tx assembled after selection (e.g. the fee tx,
    /// which spends fee-proposition outputs of already-included user txs).
    /// `None` if any input is unresolved.
    pub fn resolve_tx(&self, tx: &Transaction) -> Option<(Vec<ErgoBox>, Vec<ErgoBox>)> {
        Some((self.resolve_inputs(tx)?, self.resolve_data_inputs(tx)?))
    }
}

/// Validation results kept across builds, as one mempool selection uses them.
pub struct SelectionMemory<'a> {
    /// Read and updated with this selection's results.
    pub failures: &'a mut CandidateFailures,
    /// The selection's cost budget is the whole user budget: no storage-rent
    /// claim or prioritized transactions took a share. Only then does a stop
    /// in an otherwise empty candidate show that the transaction needs more
    /// than any candidate at this height can give.
    pub whole_budget: bool,
}

/// Outcome of mempool selection.
#[derive(Debug, Default)]
pub struct Selected {
    /// Validated user transactions in inclusion order, each paired with its
    /// block cost. The per-tx cost lets the caller recompute the block-cost
    /// total as it trims the tail to fit the fee tx + size cap.
    pub checked: Vec<(CheckedTransaction, u64)>,
    /// Sum of selected transactions' fees (nanoERG).
    pub total_fee: u64,
    /// Sum of selected transactions' block cost.
    pub total_cost: u64,
    /// Sum of selected transactions' serialized sizes (bytes).
    pub total_size: u64,
    /// Fee outputs of the selected transactions, without those of a requested
    /// prefix. The cost of collecting them is kept free (`fee_collection_cost`) and not part of `total_cost`.
    pub fee_boxes: usize,
    /// Pooled txs whose CONSENSUS re-validation failed against the candidate's
    /// frozen tip+1 context (Component B's "suspect" feed). These are the only
    /// skip class that maps to a provable invalidity; the node re-validates each
    /// against the live tip and evicts the still-invalid ones
    /// (`Mempool::recheck_ids`). Resolve/conflict/budget skips are deliberately
    /// NOT collected — they are in-block ordering / fit losses, not tx
    /// invalidity, and would be re-validated as non-hard-invalid (kept) anyway.
    pub suspects: Vec<Digest32>,
    /// Exact transaction IDs excluded by local policy, ordering or budgets,
    /// including requirements this candidate could not satisfy.
    pub excluded: Vec<ExcludedTransaction>,
    /// Required IDs, including their available in-block ancestors.
    pub required: HashSet<Digest32>,
    /// Block cost charged for consensus failures and stops the admission cost
    /// did not predict. Its budget of one maximum block cost is checked before
    /// each validation, so it can exceed the budget by at most one validation,
    /// which is limited to the remaining cost.
    pub failed_work: u64,
    /// Block cost charged for stops the admission cost predicted. Its budget of
    /// one maximum block cost is checked before each validation, so it can
    /// exceed the budget by at most one validation, which is limited to the
    /// remaining cost.
    pub predicted_stop_work: u64,
}

impl Selected {
    /// Record a skipped transaction, marking a skipped requirement.
    fn exclude(&mut self, tx_id: Digest32, reason: &str) {
        let required = self.required.contains(&tx_id);
        self.excluded
            .push(ExcludedTransaction::new(tx_id, reason, required));
    }
}

/// Validate supplied transactions in request order using the ordinary selector.
#[allow(clippy::too_many_arguments)]
pub fn select_prioritized_txs_cancellable(
    overlay: &mut CandidateOverlay,
    transactions: &[Transaction],
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    select_requested_txs_cancellable(
        overlay,
        transactions,
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        &BlockPolicy::default(),
        false,
        should_cancel,
    )
}

/// A requested prefix either fits in full or refuses the candidate. Operator
/// exclusions win; requirements and private/public work follow the prefix.
#[allow(clippy::too_many_arguments)]
pub fn select_requested_txs_cancellable(
    overlay: &mut CandidateOverlay,
    transactions: &[Transaction],
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    policy: &BlockPolicy,
    atomic: bool,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    policy.validate()?;
    select_requested_txs_recording_passes(
        overlay,
        transactions,
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        policy,
        atomic,
        None,
        None,
        should_cancel,
    )
}

/// [`select_requested_txs_cancellable`] that records each requested
/// transaction that passes in `passes`, as a pass in mempool selection is
/// recorded: its failure record is cleared and an eviction still waiting in
/// the watched queue is withdrawn at once. Nothing else is read or recorded:
/// the prefix validates every requested transaction, whatever the memory
/// remembers, and a requested transaction that fails refuses the request
/// instead of counting towards eviction. The caller passes `None` for a build
/// whose reward key is not this node's. Both callers validate the policy first.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_requested_txs_recording_passes(
    overlay: &mut CandidateOverlay,
    transactions: &[Transaction],
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    policy: &BlockPolicy,
    atomic: bool,
    passes: Option<&mut CandidateFailures>,
    section: Option<&mut TransactionSection>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    let excluded: HashSet<_> = policy.excluded_ids()?.into_iter().collect();
    let mut requested = Vec::with_capacity(transactions.len());
    for tx in transactions {
        check_build_cancelled(should_cancel)?;
        let form = block_form(tx, ctx.pre_header_version)
            .map_err(|e| MiningError::InvalidRequest(format!("transaction: {e}")))?;
        let id = Digest32::from_bytes(*form.id.as_bytes());
        if excluded.contains(&id) {
            return Err(MiningError::InvalidRequest(format!(
                "requested transaction {} excluded by operator policy",
                hex::encode(id.as_bytes())
            )));
        }
        requested.push(form);
    }
    let selected = select_ordered_entries_cancellable(
        overlay,
        SelectionPlan {
            requested,
            ..Default::default()
        },
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        passes.map(MemoryUse::PassesOnly),
        0,
        section,
        should_cancel,
    )?;
    if atomic && selected.checked.len() != transactions.len() {
        let failure = selected
            .excluded
            .first()
            .expect("every selection skip has a reason");
        return Err(MiningError::InvalidRequest(format!(
            "requested transaction {}: {}",
            hex::encode(failure.tx_id.as_bytes()),
            failure.reason
        )));
    }
    Ok(selected)
}

/// Greedily select mempool transactions into the candidate.
///
/// `overlay` must already have the pinned txs (emission, and the
/// storage-rent self-claim if any) applied, so their consumed boxes are in
/// the spent set before selection — that is what excludes conflicting
/// fee-bearing claims. Selected txs are applied to `overlay` so a later
/// fee-collecting tx can resolve their fee outputs.
///
/// `cost_budget` / `size_budget` are the block budgets remaining after the
/// pinned txs (and a safety gap). Transactions that do not fit, conflict, fail
/// to resolve, or fail revalidation are skipped. A skipped parent's descendants
/// cannot resolve its outputs, while later independent transactions can fit.
#[allow(clippy::too_many_arguments)]
pub fn select_user_txs(
    overlay: &mut CandidateOverlay,
    snapshot: &MempoolReadSnapshot,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
) -> Result<Selected, MiningError> {
    select_user_txs_cancellable(
        overlay,
        snapshot,
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        &|| false,
    )
}

/// Selection with cooperative cancellation at transaction boundaries. A newer
/// mempool snapshot on the same parent must not cancel this pass: its validated
/// result can still be published while the next refresh waits.
#[allow(clippy::too_many_arguments)]
pub fn select_user_txs_cancellable(
    overlay: &mut CandidateOverlay,
    snapshot: &MempoolReadSnapshot,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    select_user_txs_with_policy_cancellable(
        overlay,
        snapshot,
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        &[],
        &BlockPolicy::default(),
        None,
        should_cancel,
    )
}

/// Select mandatory transactions, their ancestors, then private transactions,
/// and finally public transactions. Every transaction receives the usual
/// frozen-context consensus validation. Requirements never bypass a limit,
/// and an unmet requirement never withholds the candidate: it is recorded in
/// [`Selected::excluded`] with a `required_` reason instead.
///
/// `memory`, when given, is read and updated with this selection's results
/// (see [`crate::candidate_failures`]).
#[allow(clippy::too_many_arguments)]
pub fn select_user_txs_with_policy_cancellable(
    overlay: &mut CandidateOverlay,
    snapshot: &MempoolReadSnapshot,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    private_transactions: &[Entry],
    policy: &BlockPolicy,
    memory: Option<SelectionMemory<'_>>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    select_user_txs_after_prefix_cancellable(
        overlay,
        snapshot,
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        private_transactions,
        policy,
        memory,
        0,
        should_cancel,
    )
}

/// [`select_user_txs_with_policy_cancellable`] for a candidate that already
/// has `prefix_fee_boxes` fee outputs. One transaction collects them together
/// with those of this selection; `cost_budget` still includes its cost.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_user_txs_after_prefix_cancellable(
    overlay: &mut CandidateOverlay,
    snapshot: &MempoolReadSnapshot,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    private_transactions: &[Entry],
    policy: &BlockPolicy,
    memory: Option<SelectionMemory<'_>>,
    prefix_fee_boxes: usize,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    policy.validate()?;
    selection_plan(snapshot, private_transactions, policy)?.select(
        overlay,
        ctx,
        params,
        last_headers,
        cost_budget,
        size_budget,
        reemission_rules,
        memory,
        prefix_fee_boxes,
        None,
        should_cancel,
    )
}

/// How one selection uses the validation results kept across builds.
enum MemoryUse<'a> {
    /// Read and update them: mempool selection.
    Selection(SelectionMemory<'a>),
    /// Record passes only: a requested prefix.
    PassesOnly(&'a mut CandidateFailures),
}

#[allow(clippy::too_many_arguments)]
fn select_ordered_entries_cancellable(
    overlay: &mut CandidateOverlay,
    plan: SelectionPlan<'_>,
    ctx: &TransactionContext,
    params: &ProtocolParams,
    last_headers: &[Header],
    cost_budget: u64,
    size_budget: u64,
    reemission_rules: Option<&ReemissionRuleInputs>,
    memory: Option<MemoryUse<'_>>,
    prefix_fee_boxes: usize,
    mut section: Option<&mut TransactionSection>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Selected, MiningError> {
    let (mut failures, whole_budget, mut passes) = match memory {
        Some(MemoryUse::Selection(memory)) => (Some(memory.failures), memory.whole_budget, None),
        Some(MemoryUse::PassesOnly(passes)) => (None, false, Some(passes)),
        None => (None, false, None),
    };
    let mut sel = Selected {
        required: plan.required,
        excluded: plan.unmet,
        ..Default::default()
    };
    check_build_cancelled(should_cancel)?;
    if let Some(memory) = failures.as_deref_mut() {
        memory.begin(ctx);
    }
    if cost_budget == 0 || size_budget == 0 {
        let reason = if cost_budget == 0 {
            "cost_budget"
        } else {
            "size_budget"
        };
        for form in plan.requested {
            sel.exclude(Digest32::from_bytes(*form.id.as_bytes()), reason);
        }
        for entry in plan.ordered {
            sel.exclude(entry.tx_id, reason);
        }
        return Ok(sel);
    }
    let block_cap = JitCost::from_block_cost(params.max_block_cost).map_err(|e| {
        MiningError::IdComputation {
            op: "select_block_cap",
            reason: format!("{e:?}"),
        }
    })?;

    // Every valid tx has at least one input and output, and scripts are on.
    // Entry::cost is an observation at admission, not a lower bound: a changed
    // context can take a cheaper script branch or change voted cost parameters.
    let minimum_tx_cost = INTERPRETER_INIT_COST
        .saturating_add(params.input_cost)
        .saturating_add(params.output_cost);

    // Transactions a remembered result puts after all other work (see
    // `CandidateFailures::demoted`) go last, and the public transactions that
    // depend on them go with them, so parents still come before children.
    // Requirements and the private lane keep their place ahead of public work
    // (their in-plan ancestors are in the same set). The partition is stable
    // and runs only while such results are remembered.
    let mut ordered = plan.ordered;
    if let Some(memory) = failures.as_deref_mut() {
        // A full per-parent memory drops the results of transactions no longer
        // in the pool, so this selection's results can be remembered.
        if memory.current_is_full() {
            let planned: HashSet<Digest32> = ordered.iter().map(|e| e.tx_id).collect();
            memory.make_room(|tx_id| planned.contains(tx_id));
        }
    }
    if let Some(memory) = failures.as_deref() {
        if memory.has_demoted() {
            ordered = demote_with_dependents(ordered, |e| {
                if sel.required.contains(&e.tx_id) || plan.private_lane.contains(&e.tx_id) {
                    None
                } else {
                    Some(memory.demoted(&e.tx_id))
                }
            });
        }
    }
    // Budgets for validations that end without including their transaction
    // (see the module docs).
    let failed_work_budget = params.max_block_cost;
    let predicted_stop_budget = params.max_block_cost;
    // Kept free for the transaction that collects the fee outputs.
    let collecting = |own: usize| fee_collection_cost(prefix_fee_boxes + own, params);

    // A missing input needs a distinction between a skipped pooled parent
    // and an orphan. Most candidates never need this index.
    let pooled_outputs = OnceCell::new();
    let pooled = |id: &Digest32| {
        pooled_outputs
            .get_or_init(|| {
                ordered
                    .iter()
                    .flat_map(|e| e.outputs.iter().copied())
                    .collect::<HashSet<_>>()
            })
            .contains(id)
    };
    // A large backlog should not size the overlay for every pooled tx.
    // Use the consensus cost floor to bound the initial reservation, with
    // one spend and up to two outputs (change and fee) per transaction.
    let hint = (cost_budget / minimum_tx_cost.max(1))
        .min(ordered.len() as u64)
        .min(1024) as usize;
    sel.checked.reserve(hint);
    overlay.spent_in_block.reserve(hint);
    overlay.in_block_outputs.reserve(hint * 2);
    overlay.user_fee_ids.reserve(hint);

    // Stage the very boxes used for the relay checks. On success move them
    // into the overlay instead of sealing and cloning every output twice.
    let mut outputs = Vec::new();
    let mut requested_inputs = Vec::new();
    // A requested transaction is already in block form. Borrow metadata
    // from pooled entries and avoid manufacturing a second snapshot for
    // a request. Keep the same cheap conflict and admission checks for both.
    enum Source<'a> {
        Requested(BlockFormTransaction),
        Pooled(&'a Entry),
    }
    let sources = plan
        .requested
        .into_iter()
        .map(Source::Requested)
        .chain(ordered.iter().copied().map(Source::Pooled));
    for source in sources {
        check_build_cancelled(should_cancel)?;
        let (tx_id, size_bytes, admission_cost, fee, input_ids) = match &source {
            Source::Pooled(entry) => (
                entry.tx_id,
                entry.size_bytes,
                entry.cost,
                entry.fee,
                entry.inputs.as_slice(),
            ),
            Source::Requested(form) => {
                requested_inputs.clear();
                requested_inputs.extend(form.transaction.inputs.iter().map(|i| i.box_id));
                (
                    Digest32::from_bytes(*form.id.as_bytes()),
                    form.bytes.len() as u32,
                    0,
                    0,
                    requested_inputs.as_slice(),
                )
            }
        };
        let remaining_cost = cost_budget
            .saturating_sub(sel.total_cost)
            .saturating_sub(collecting(sel.fee_boxes));
        if remaining_cost < minimum_tx_cost {
            sel.exclude(tx_id, "cost_budget");
            continue;
        }
        // A large priority entry must not block smaller independent entries.
        if sel.total_size.saturating_add(u64::from(size_bytes)) > size_budget {
            sel.exclude(tx_id, "size_budget");
            continue;
        }

        // A result remembered for this parent and context still holds: the
        // transaction failed validation, or needs more cost than remains.
        if let Some(remembered) = failures
            .as_deref()
            .filter(|memory| !memory.current_is_empty())
            .and_then(|memory| memory.remembered(&tx_id))
        {
            match remembered {
                Remembered::Failed => {
                    sel.exclude(tx_id, "consensus_validation_failed");
                    continue;
                }
                Remembered::Declined => {
                    sel.exclude(tx_id, "script_policy");
                    continue;
                }
                Remembered::NeedsMoreThan(cost) if remaining_cost <= cost => {
                    sel.exclude(tx_id, "cost_budget");
                    continue;
                }
                Remembered::NeedsMoreThan(_) => {}
            }
        }

        // Conflict / double-spend: cheap precheck on the precomputed input
        // ids before parsing. Excludes fee-bearing bot claims on a box the
        // pinned rent tx already consumed, and intra-block double-spends.
        if input_ids.iter().any(|id| overlay.is_spent(id)) {
            sel.exclude(tx_id, "input_conflict");
            continue;
        }

        // The direct block reader and the pool reader have identical
        // contexts at v4+ with the corresponding activation. Older blocks
        // still require the independent activated-context compatibility pass.
        let read = |bytes: &[u8]| {
            block_form_of_received(bytes, ctx.activated_script_version, ctx.pre_header_version)
        };
        let form = match source {
            Source::Pooled(entry) => read(&entry.bytes),
            Source::Requested(form)
                if (ctx.pre_header_version as i8) >= INTERPRETER_60_BLOCK_VERSION as i8
                    && ctx.activated_script_version == ctx.pre_header_version - 1 =>
            {
                Ok(form)
            }
            Source::Requested(form) => read(&form.bytes),
        };
        let form = match form {
            Ok(form) => form,
            Err(BlockFormError::Received(_) | BlockFormError::Write(_)) => {
                sel.exclude(tx_id, "malformed_transaction");
                continue;
            }
            Err(BlockFormError::ReadBack(_) | BlockFormError::Changed(_)) => {
                sel.exclude(tx_id, "serialized_form");
                continue;
            }
        };
        let tx = form.transaction;
        let size = u64::from(size_bytes).max(form.bytes.len() as u64);
        if sel.total_size.saturating_add(size) > size_budget {
            sel.exclude(tx_id, "size_budget");
            continue;
        }
        // Leave the transaction for a block after the one that creates the
        // box. Local policy, not a consensus rule.
        if overlay.uses_reader_dependent_output(&tx) {
            sel.exclude(tx_id, "parent_unconfirmed");
            continue;
        }
        check_build_cancelled(should_cancel)?;

        // The structural part of compute_tx_init_cost is a candidate-context
        // floor. Token access and script/proof costs can only add to it. Skip
        // before UTXO resolution and validation, leaving later cheap txs eligible.
        let structural_cost = INTERPRETER_INIT_COST
            .saturating_add((tx.inputs.len() as u64).saturating_mul(params.input_cost))
            .saturating_add((tx.data_inputs.len() as u64).saturating_mul(params.data_input_cost))
            .saturating_add((tx.output_candidates.len() as u64).saturating_mul(params.output_cost));
        if structural_cost > remaining_cost {
            sel.exclude(tx_id, "cost_budget");
            continue;
        }

        // The mempool's output policy, for transactions that did not come
        // through it. A policy decline is not a suspect.
        outputs.clear();
        if tx.output_candidates.iter().enumerate().any(|(index, out)| {
            let b = ErgoBox::new(out.clone(), tx_id.into(), index as u16);
            let relayable = is_relayable_output(&b);
            outputs.push(b);
            !relayable
        }) {
            sel.exclude(tx_id, "output_policy");
            continue;
        }

        // Resolve inputs/data-inputs against the evolving overlay. A None
        // means an input is already spent in-block or not yet available
        // (e.g. a child whose parent was not included) — skip the tx.
        let Some(resolved_inputs) = overlay.resolve_inputs(&tx) else {
            // An input that neither the UTXO set nor any pooled transaction
            // can supply will never resolve: report the tx so the node
            // re-checks it and drops it from the pool. A parent that was
            // merely not included (order, budget) is not reported.
            if input_ids
                .iter()
                .any(|id| !overlay.is_known(id) && !pooled(id))
            {
                sel.suspects.push(tx_id);
            }
            sel.exclude(tx_id, "input_unavailable");
            continue;
        };
        let Some(resolved_data_inputs) = overlay.resolve_data_inputs(&tx) else {
            // Same report for a data input nothing can supply: a pooled
            // reader of a box whose creator left the pool is not its child,
            // so no removal cascade reaches it.
            if tx
                .data_inputs
                .iter()
                .any(|d| !overlay.is_known(&d.box_id) && !pooled(&d.box_id))
            {
                sel.suspects.push(tx_id);
            }
            sel.exclude(tx_id, "data_input_unavailable");
            continue;
        };
        check_build_cancelled(should_cancel)?;

        // The mempool's limits, over the transaction and every box it reads.
        let dataless = resolved_inputs
            .iter()
            .chain(&resolved_data_inputs)
            .map(|held| held.candidate.dataless_items())
            .fold(tx.dataless_items(), u64::saturating_add);
        // And its rule for scripts this node cannot check.
        if dataless > MAX_RELAY_DATALESS_ITEMS
            || spends_unknown_script_version(&resolved_inputs, ctx.activated_script_version)
        {
            sel.exclude(tx_id, "script_policy");
            continue;
        }

        // The admission cost exceeds what remains, so a stop is predicted.
        // Once the budget for such stops is spent, leave the transaction out
        // without validating it. The admission cost is not a lower bound, so
        // it may still fit: a later build on the same parent skips the stops
        // remembered so far and spends its budget further down the order.
        let predicted_stop = admission_cost > remaining_cost;
        if predicted_stop && sel.predicted_stop_work >= predicted_stop_budget {
            if let Some(memory) = failures.as_deref_mut() {
                memory.note_left_work();
            }
            sel.exclude(tx_id, "cost_budget");
            continue;
        }
        // The budget for failed validations is spent: leave script validation
        // of the rest of the order to later builds. The cheap checks above
        // still report their reasons and suspects.
        if sel.failed_work >= failed_work_budget {
            if let Some(memory) = failures.as_deref_mut() {
                memory.note_left_work();
            }
            sel.exclude(tx_id, "failed_work_budget");
            continue;
        }

        // Revalidate against the candidate's frozen context with a FRESH
        // accumulator (a shared one would be polluted by a rejected tx),
        // limited to the cost the candidate can still accept.
        let limit_cost = remaining_cost.min(params.max_block_cost);
        let limit = if limit_cost == params.max_block_cost {
            block_cap
        } else {
            // The largest JIT total whose block cost (JIT / 10) still fits.
            JitCost::try_from_jit(limit_cost.saturating_mul(10).saturating_add(9)).map_err(|e| {
                MiningError::IdComputation {
                    op: "select_tx_cost_limit",
                    reason: format!("{e:?}"),
                }
            })?
        };
        let mut cost = CostAccumulator::new(limit);
        let validated = {
            let mut cx = TxValidationCtx {
                ctx,
                params,
                cost: &mut cost,
                last_headers,
                rules: TxValidationRules {
                    reemission: reemission_rules,
                },
            };
            #[cfg(test)]
            tests::VALIDATION_CALLS.with(|calls| calls.set(calls.get() + 1));
            // Blocks this node assembles follow the same local script policy
            // as its mempool.
            let _policy = ScriptPolicyScope::local(LocalScriptPolicy::STANDARD);
            validate_transaction_parsed_with_group_elements(
                tx,
                &form.bytes,
                &form.group_elements,
                resolved_inputs,
                resolved_data_inputs,
                false,
                &mut cx,
            )
        };
        let checked = match validated {
            Ok(checked) => {
                if let Some(memory) = failures.as_deref_mut().or(passes.as_deref_mut()) {
                    memory.record_pass(&tx_id);
                }
                checked
            }
            Err(error) => {
                let spent = cost.total_block_cost().min(limit_cost).max(minimum_tx_cost);
                if limit_cost < params.max_block_cost && stopped_by_cost_limit(&error, &cost, limit)
                {
                    // It needs more than the candidate can still accept: a fit
                    // decision, never a consensus-invalid suspect. Each kind
                    // of stop is charged to its own budget; the memory decides
                    // what the stop means on later builds and parents.
                    let stop = if !predicted_stop {
                        sel.failed_work = sel.failed_work.saturating_add(spent);
                        CostStop::Unpredicted
                    } else {
                        sel.predicted_stop_work = sel.predicted_stop_work.saturating_add(spent);
                        if sel.total_cost == 0 && whole_budget {
                            CostStop::Oversize
                        } else {
                            CostStop::Predicted
                        }
                    };
                    if let Some(memory) = failures.as_deref_mut() {
                        memory.record_cost_stop(tx_id, remaining_cost, stop);
                    }
                    sel.exclude(tx_id, "cost_budget");
                    continue;
                }
                sel.failed_work = sel.failed_work.saturating_add(spent);
                if matches!(error, ValidationError::ScriptPolicy { .. }) {
                    // Declined by the local script policy: valid at the new
                    // tip, so not a suspect. The memory skips it for the rest
                    // of this parent and counts it towards eviction.
                    sel.exclude(tx_id, "script_policy");
                    if let Some(memory) = failures.as_deref_mut() {
                        memory.record_policy_decline(tx_id);
                    }
                    continue;
                }
                // Consensus re-validation failed against the candidate's
                // tip+1 context: this tx is (likely) invalid at the new tip.
                // Flag it as a suspect so the node re-validates it live and
                // evicts it if still invalid — instead of it lingering until
                // the next full recheck pass. (Only this skip class is
                // collected; see `Selected::suspects`.) The memory skips it
                // for the rest of this parent and counts the failure.
                sel.suspects.push(tx_id);
                sel.exclude(tx_id, "consensus_validation_failed");
                if let Some(memory) = failures.as_deref_mut() {
                    memory.record_failure(tx_id);
                }
                continue;
            }
        };
        check_build_cancelled(should_cancel)?;

        // Validation used a fresh accumulator and has not touched the overlay.
        // A budget skip is a fit decision, never a consensus-invalid suspect.
        // The accumulator's limit already keeps a passing transaction within
        // the remaining cost; its fee outputs still have to be collected.
        let tx_cost = cost.total_block_cost();
        let total_cost = sel.total_cost.saturating_add(tx_cost);
        let fee_boxes = sel.fee_boxes + fee_outputs(checked.transaction());
        if total_cost.saturating_add(collecting(fee_boxes)) > cost_budget {
            // Charged to the budget that was checked before this validation.
            let work = if predicted_stop {
                &mut sel.predicted_stop_work
            } else {
                &mut sel.failed_work
            };
            *work = work.saturating_add(tx_cost);
            // It passed: neither counted as a failure nor demoted.
            if let Some(memory) = failures.as_deref_mut() {
                memory.record_cost_stop(tx_id, remaining_cost, CostStop::Predicted);
            }
            sel.exclude(tx_id, "cost_budget");
            continue;
        }

        // The validation result, never the pool's metadata, determines
        // output identity. An Entry can also come from a private source.
        let id = ModifierId::from_bytes(*checked.tx_id());
        overlay.apply_outputs(
            checked.transaction(),
            outputs.drain(..).map(|mut b| {
                b.transaction_id = id;
                b
            }),
            true,
        );
        sel.total_cost = total_cost;
        sel.fee_boxes = fee_boxes;
        sel.total_size = sel.total_size.saturating_add(size);
        sel.total_fee = sel.total_fee.saturating_add(fee);
        if let Some(section) = &mut section {
            section.push(form.bytes);
        }
        sel.checked.push((checked, tx_cost));
    }

    Ok(sel)
}

#[derive(Default)]
pub(crate) struct SelectionPlan<'a> {
    /// The caller-supplied prefix has already passed the block-form check.
    requested: Vec<BlockFormTransaction>,
    ordered: Vec<&'a Entry>,
    required: HashSet<Digest32>,
    /// Private transactions and the pooled ancestors planned with them.
    private_lane: HashSet<Digest32>,
    /// Policy exclusions in snapshot-then-private observation order.
    excluded: Vec<Digest32>,
    /// Requirements no selection could satisfy: absent from both pools, or
    /// depending on an excluded transaction.
    unmet: Vec<ExcludedTransaction>,
}

/// What the rent prefix must leave to user selection, which runs after it.
#[derive(Debug, Default)]
pub struct RentProtection {
    /// Inputs owned by the private lane or an available required
    /// transaction/ancestor; rent must not sweep them.
    pub inputs: HashSet<Digest32>,
    /// Whether any required transaction is available to select.
    pub required_waiting: bool,
    /// Summed admission cost of the available required transactions and
    /// their ancestors. Selection revalidates them; this sizes rent's gap.
    pub required_cost: u64,
    /// Summed serialized size of the same transactions.
    pub required_size: u64,
}

/// Measure the operator work the rent prefix must not crowd out.
pub fn rent_protection(
    snapshot: &MempoolReadSnapshot,
    private: &[Entry],
    policy: &BlockPolicy,
) -> Result<RentProtection, MiningError> {
    let plan = selection_plan(snapshot, private, policy)?;
    let mut protection = plan.required_work();
    protection
        .inputs
        .extend(private.iter().flat_map(|e| e.inputs.iter().copied()));
    for entry in plan.required_entries() {
        protection.inputs.extend(entry.inputs.iter().copied());
    }
    Ok(protection)
}

impl SelectionPlan<'_> {
    fn required_entries(&self) -> impl Iterator<Item = &Entry> {
        // Requirements and their ancestors are the contiguous first lane.
        self.ordered.iter().take(self.required.len()).copied()
    }

    /// The candidate protects every pooled input separately. It only needs
    /// the admission budgets from this same dependency walk.
    pub(crate) fn required_work(&self) -> RentProtection {
        let mut protection = RentProtection::default();
        for entry in self.required_entries() {
            protection.required_waiting = true;
            protection.required_cost = protection.required_cost.saturating_add(entry.cost);
            protection.required_size = protection
                .required_size
                .saturating_add(u64::from(entry.size_bytes));
        }
        protection
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select(
        mut self,
        overlay: &mut CandidateOverlay,
        ctx: &TransactionContext,
        params: &ProtocolParams,
        last_headers: &[Header],
        cost_budget: u64,
        size_budget: u64,
        reemission_rules: Option<&ReemissionRuleInputs>,
        memory: Option<SelectionMemory<'_>>,
        prefix_fee_boxes: usize,
        section: Option<&mut TransactionSection>,
        should_cancel: &dyn Fn() -> bool,
    ) -> Result<Selected, MiningError> {
        for id in self.excluded.drain(..) {
            self.unmet.push(ExcludedTransaction::new(
                id,
                "excluded_by_policy",
                self.required.contains(&id),
            ));
        }
        select_ordered_entries_cancellable(
            overlay,
            self,
            ctx,
            params,
            last_headers,
            cost_budget,
            size_budget,
            reemission_rules,
            memory.map(MemoryUse::Selection),
            prefix_fee_boxes,
            section,
            should_cancel,
        )
    }
}

fn selection_plan<'a>(
    snapshot: &'a MempoolReadSnapshot,
    private: &'a [Entry],
    policy: &BlockPolicy,
) -> Result<SelectionPlan<'a>, MiningError> {
    plan_after_prefix(snapshot, private, policy, &HashSet::new(), |_| true)
}

/// Borrow the pending entries directly, including on a retry. Requirements
/// already covered by the requested prefix need no ancestry walk or reserve.
pub(crate) fn plan_after_prefix<'a>(
    snapshot: &'a MempoolReadSnapshot,
    private: &'a [Entry],
    policy: &BlockPolicy,
    included: &HashSet<Digest32>,
    keep: impl Fn(&Entry) -> bool,
) -> Result<SelectionPlan<'a>, MiningError> {
    let pending = |e: &&Entry| keep(e) && !included.contains(&e.tx_id);
    let excluded: HashSet<_> = policy.excluded_ids()?.into_iter().collect();
    let mut entries = HashMap::with_capacity(snapshot.len() + private.len());
    let mut excluded_ids = Vec::new();
    for entry in snapshot.iter().chain(private).filter(pending) {
        if excluded.contains(&entry.tx_id) {
            excluded_ids.push(entry.tx_id);
        }
        entries.insert(entry.tx_id, entry);
    }
    let output_count = entries.values().map(|entry| entry.outputs.len()).sum();
    let mut output_owners = HashMap::with_capacity(output_count);
    for entry in entries.values() {
        output_owners.extend(entry.outputs.iter().map(|id| (*id, entry.tx_id)));
    }
    let graph = PoolGraph {
        entries,
        output_owners,
        excluded,
    };
    let mut plan = SelectionPlan {
        ordered: Vec::with_capacity(graph.entries.len()),
        excluded: excluded_ids,
        ..Default::default()
    };
    let mut done = HashSet::with_capacity(graph.entries.len());
    let mut requirements = HashSet::new();
    let mut walk = Ancestry::default();
    for id in policy.required_ids()? {
        if included.contains(&id) || !requirements.insert(id) {
            continue;
        }
        // A failed mandatory walk commits nothing, including ancestors it
        // visited before encountering an exclusion.
        match graph.ancestry(id, true, &done, &mut walk)? {
            Ok(()) => {
                for entry in walk.ordered.drain(..) {
                    done.insert(entry.tx_id);
                    plan.required.insert(entry.tx_id);
                    plan.ordered.push(entry);
                }
            }
            Err(reason) => {
                plan.unmet.push(ExcludedTransaction::new(id, reason, true));
                done.insert(id);
            }
        }
    }
    for (index, seed) in private.iter().chain(snapshot.iter()).enumerate() {
        if !pending(&seed) || done.contains(&seed.tx_id) {
            continue;
        }
        // Ordinary walks skip missing and excluded transactions; they never fail.
        if graph
            .ancestry(seed.tx_id, false, &done, &mut walk)?
            .is_err()
        {
            continue;
        }
        for entry in walk.ordered.drain(..) {
            done.insert(entry.tx_id);
            if index < private.len() {
                plan.private_lane.insert(entry.tx_id);
            }
            plan.ordered.push(entry);
        }
    }
    Ok(plan)
}

/// Reuse the DFS stack and sets across independent seeds. A failed mandatory
/// walk is discarded in full before the next seed.
#[derive(Default)]
struct Ancestry<'a> {
    ordered: Vec<&'a Entry>,
    planned: HashSet<Digest32>,
    active: HashSet<Digest32>,
    stack: Vec<(Digest32, bool)>,
    parents: Vec<Digest32>,
}

/// Dependency edges between the pooled transactions selection may use.
struct PoolGraph<'a> {
    entries: HashMap<Digest32, &'a Entry>,
    output_owners: HashMap<Digest32, Digest32>,
    excluded: HashSet<Digest32>,
}

impl<'a> PoolGraph<'a> {
    /// `seed` and its pooled ancestors not yet in `done`, parents first. A
    /// mandatory walk answers why it cannot be planned (`unavailable` or
    /// `excluded_ancestor`) where an ordinary walk skips the transaction.
    fn ancestry(
        &self,
        seed: Digest32,
        mandatory: bool,
        done: &HashSet<Digest32>,
        scratch: &mut Ancestry<'a>,
    ) -> Result<Result<(), &'static str>, MiningError> {
        let Ancestry {
            ordered,
            planned,
            stack,
            active,
            parents,
        } = scratch;
        ordered.clear();
        planned.clear();
        active.clear();
        stack.clear();
        stack.push((seed, false));
        while let Some((id, expanded)) = stack.pop() {
            if self.excluded.contains(&id) {
                if mandatory {
                    return Ok(Err("excluded_ancestor"));
                }
                continue;
            }
            let Some(entry) = self.entries.get(&id) else {
                if mandatory {
                    return Ok(Err("unavailable"));
                }
                continue;
            };
            if expanded {
                active.remove(&id);
                if planned.insert(id) {
                    ordered.push(*entry);
                }
                continue;
            }
            if done.contains(&id) || planned.contains(&id) {
                continue;
            }
            if !active.insert(id) {
                return Err(MiningError::InvalidConfig(
                    "transaction dependency cycle in block policy".into(),
                ));
            }
            stack.push((id, true));
            parents.clear();
            parents.extend(
                entry
                    .inputs
                    .iter()
                    .filter_map(|id| self.output_owners.get(id).copied()),
            );
            if !self.output_owners.is_empty() {
                parents.extend(
                    data_inputs(entry).filter_map(|id| self.output_owners.get(&id).copied()),
                );
            }
            parents.extend(entry.parents_in_pool.iter().copied());
            parents.sort_unstable_by_key(|id| *id.as_bytes());
            parents.dedup();
            for &parent in parents.iter().rev() {
                if self.entries.contains_key(&parent) {
                    stack.push((parent, false));
                }
            }
        }
        Ok(Ok(()))
    }
}

/// Move the entries `demoted` marks (`Some(true)`) after the rest, keeping the
/// order within each part. An entry `demoted` marks `Some(false)` follows a
/// moved entry it depends on (through an input, a data input or
/// `parents_in_pool`); `None` keeps an entry in front. `ordered` lists parents
/// before children, so one pass finds every dependent.
fn demote_with_dependents(
    ordered: Vec<&Entry>,
    demoted: impl Fn(&Entry) -> Option<bool>,
) -> Vec<&Entry> {
    let mut front = Vec::with_capacity(ordered.len());
    let mut back = Vec::new();
    let mut moved_ids: HashSet<Digest32> = HashSet::new();
    let mut moved_outputs: HashSet<Digest32> = HashSet::new();
    let depends_on_moved =
        |entry: &Entry, moved_ids: &HashSet<Digest32>, moved_outputs: &HashSet<Digest32>| {
            entry.inputs.iter().any(|id| moved_outputs.contains(id))
                || entry
                    .parents_in_pool
                    .iter()
                    .any(|id| moved_ids.contains(id))
                || data_inputs(entry).any(|id| moved_outputs.contains(&id))
        };
    for entry in ordered {
        let moves = match demoted(entry) {
            None => false,
            Some(true) => true,
            Some(false) => {
                !moved_ids.is_empty() && depends_on_moved(entry, &moved_ids, &moved_outputs)
            }
        };
        if moves {
            moved_ids.insert(entry.tx_id);
            moved_outputs.extend(entry.outputs.iter().copied());
            back.push(entry);
        } else {
            front.push(entry);
        }
    }
    front.extend(back);
    front
}

/// Whether a failed validation stopped because `cost` reached `limit`. The
/// init and storage-rent charges report [`ValidationError::CostExceeded`]; a
/// limit reached inside a script is reported as a script error, so the
/// accumulator's highest checked total is what identifies it.
fn stopped_by_cost_limit(error: &ValidationError, cost: &CostAccumulator, limit: JitCost) -> bool {
    matches!(error, ValidationError::CostExceeded { .. }) || cost.checked_peak() > limit
}

/// The pool indexes regular spends but not data reads. For ordinary inputs
/// with empty context extensions we can rule out data reads without parsing
/// any scripts or allocating proofs. This is only a negative test for graph
/// planning. Complex inputs and nonzero data counts use the original full
/// reader, and selection always checks the complete block form.
fn data_inputs(entry: &Entry) -> impl Iterator<Item = Digest32> {
    fn no_data(bytes: &[u8]) -> Result<bool, ergo_primitives::reader::ReadError> {
        let mut r = VlqReader::new(bytes);
        for _ in 0..r.get_u16()? {
            r.get_bytes(32)?; // box id
            let proof_len = r.get_u16()?;
            r.get_bytes(usize::from(proof_len))?;
            if r.get_u8()? != 0 {
                // context extension count
                return Ok(false);
            }
        }
        Ok(r.get_u16()? == 0)
    }
    let mut inputs = Vec::new();
    if !matches!(no_data(&entry.bytes), Ok(true)) {
        let mut r = VlqReader::new(&entry.bytes)
            .with_activated_script_version(ergo_ser::ergo_tree::DEFAULT_ACTIVATED_SCRIPT_VERSION);
        if let Ok(tx) = read_transaction(&mut r) {
            if r.is_empty() {
                inputs = tx.data_inputs;
            }
        }
    }
    inputs.into_iter().map(|input| input.box_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_mempool::pool::Entry;
    use ergo_mempool::types::TxSource;
    use ergo_primitives::digest::ModifierId;
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::input::{ContextExtension, DataInput, Input, SpendingProof};
    use ergo_ser::opcode::{Expr, IrNode, Payload};
    use ergo_ser::register::AdditionalRegisters;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;
    use ergo_ser::transaction::write_transaction;

    thread_local! {
        pub(super) static VALIDATION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Reproducible selection workload; run explicitly with --ignored --nocapture.
    #[test]
    #[ignore = "selection measurement"]
    fn measure_cost_exhausted_snapshot() {
        let boxes: Vec<_> = (0u64..1000)
            .map(|index| {
                let mut b = box_at(1_000_000_000, HEIGHT, 0);
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&index.to_be_bytes());
                b.transaction_id = ModifierId::from_bytes(id);
                b
            })
            .collect();
        let utxo = MapUtxo::new(&boxes);
        let entries: Vec<_> = boxes
            .iter()
            .map(|b| {
                let tx = spend_tx(b, 1_000_000_000, HEIGHT);
                let mut e = wire_entry(&tx, 0, 0);
                e.tx_id = Digest32::from_bytes(*transaction_id(&tx).unwrap().as_bytes());
                e
            })
            .collect();
        let params = ProtocolParams::mainnet_default();
        let probe = MempoolReadSnapshot::from_entries(vec![entries[0].clone()]);
        let budget = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &probe,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap()
        .total_cost
            + 1;
        let snapshot = MempoolReadSnapshot::from_entries(entries);
        const PASSES: usize = 100;
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let start = std::time::Instant::now();
        for _ in 0..PASSES {
            let selected = select_user_txs(
                &mut CandidateOverlay::new(&utxo),
                &snapshot,
                &ctx(),
                &params,
                &[],
                budget,
                u64::MAX,
                None,
            )
            .unwrap();
            assert_eq!(selected.checked.len(), 1);
            assert_eq!(budget - selected.total_cost, 1);
            assert!(selected.suspects.is_empty());
        }
        let elapsed = start.elapsed();
        let calls = VALIDATION_CALLS.with(|calls| calls.get());
        println!("1000 independent valid trivial-script txs; {PASSES} passes; budget={budget}; remaining=1; validation_calls/pass={}; elapsed={elapsed:?}; time/pass={:?}", calls / PASSES, elapsed / PASSES as u32);
    }

    /// A spend of `input` that pays `fees` as so many fee outputs.
    fn fee_paying_tx(input: &ErgoBox, fees: &[u64]) -> Transaction {
        let paid: u64 = fees.iter().sum();
        let mut tx = spend_tx(input, input.candidate.value - paid, HEIGHT);
        let script = ergo_validation::MAINNET_FEE_PROPOSITION_BYTES;
        for fee in fees {
            let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(script)).unwrap();
            let empty = AdditionalRegisters::empty();
            tx.output_candidates
                .push(ErgoBoxCandidate::new(*fee, tree, HEIGHT, vec![], empty).unwrap());
        }
        tx
    }

    /// The validated cost of the transaction that collects the fee outputs of
    /// `txs`, which spend `inputs`.
    fn collecting_cost(inputs: &[ErgoBox], txs: &[Transaction], params: &ProtocolParams) -> u64 {
        let fee_tx = crate::coinbase::build_fee_tx(txs, &MINER_PK, HEIGHT, params)
            .unwrap()
            .unwrap();
        let utxo = MapUtxo::new(inputs);
        let mut overlay = CandidateOverlay::new(&utxo);
        for tx in txs {
            overlay.apply_tx(tx).unwrap();
        }
        let (resolved, data_inputs) = overlay.resolve_tx(&fee_tx).unwrap();
        let ctx = TransactionContext {
            activated_script_version: params.block_version - 1,
            pre_header_version: params.block_version,
            miner_pubkey: MINER_PK,
            ..ctx()
        };
        let mut cost = CostAccumulator::new(JitCost::from_block_cost(8_000_000).unwrap());
        ergo_validation::validate_transaction_parsed(
            fee_tx.clone(),
            &tx_bytes(&fee_tx),
            resolved,
            data_inputs,
            false,
            &mut TxValidationCtx {
                ctx: &ctx,
                params,
                cost: &mut cost,
                last_headers: &[],
                rules: TxValidationRules { reemission: None },
            },
        )
        .unwrap();
        cost.total_block_cost()
    }

    #[test]
    fn the_cost_of_collecting_fees_is_known_before() {
        let input = box_at(100_000_000_000, HEIGHT, 1);
        for (fee_boxes, block_version, input_cost) in [
            (1, 1, 2_000),
            (5, 2, 2_000),
            (1, 3, 2_000),
            (3, 4, 2_407),
            (200, 4, 2_000),
        ] {
            let params = ProtocolParams {
                block_version,
                input_cost,
                ..ProtocolParams::mainnet_default()
            };
            let tx = fee_paying_tx(&input, &vec![1_000_000; fee_boxes]);
            assert_eq!(fee_outputs(&tx), fee_boxes);
            let cost = collecting_cost(std::slice::from_ref(&input), &[tx], &params);
            assert_eq!(fee_collection_cost(fee_boxes, &params), cost + 1);
        }
        assert_eq!(
            fee_collection_cost(0, &ProtocolParams::mainnet_default()),
            0
        );
    }

    #[test]
    fn work_on_transactions_without_room_for_their_fee_is_bounded() {
        let boxes: Vec<_> = (1..=10)
            .map(|seed| box_at(100_000_000_000, HEIGHT, seed))
            .collect();
        let utxo = MapUtxo::new(&boxes);
        // Each fits alone, but not with the transaction that collects its fee.
        let budget = 15_000;
        let params = ProtocolParams {
            max_block_cost: 30_000,
            ..ProtocolParams::mainnet_default()
        };
        for (admission_cost, reason) in [(0, "failed_work_budget"), (20_000, "cost_budget")] {
            let entries = boxes.iter().map(|input| {
                let mut entry = policy_entry(&fee_paying_tx(input, &[1_000_000]), 1_000_000);
                entry.cost = admission_cost;
                entry
            });
            let snapshot = MempoolReadSnapshot::from_entries(entries.collect());
            let (selected, calls) = validations(|| {
                select_user_txs(
                    &mut CandidateOverlay::new(&utxo),
                    &snapshot,
                    &ctx(),
                    &params,
                    &[],
                    budget,
                    u64::MAX,
                    None,
                )
                .unwrap()
            });
            assert!(selected.checked.is_empty() && selected.suspects.is_empty());
            assert_eq!(selected.excluded.len(), 10);
            assert_eq!(calls, 3, "{reason}");
            assert_eq!(selected.excluded[2].reason, "cost_budget");
            assert_eq!(selected.excluded[3].reason, reason);
        }
    }

    #[test]
    fn rolling_back_a_suffix_restores_spends_and_fee_output_order() {
        let params = ProtocolParams::mainnet_default();
        let context = TransactionContext {
            miner_pubkey: MINER_PK,
            activated_script_version: params.block_version - 1,
            pre_header_version: params.block_version,
            ..ctx()
        };
        let input = box_at(1_000_000_000, HEIGHT, 1);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let parent = fee_paying_tx(&input, &[1_000_000, 2_000_000]);
        let change = ErgoBox::new(
            parent.output_candidates[0].clone(),
            transaction_id(&parent).unwrap(),
            0,
        );
        let child = fee_paying_tx(&change, &[3_000_000]);
        let mut txs = vec![parent, child];
        let collect = |txs: &[Transaction]| {
            crate::coinbase::build_fee_tx(txs, &MINER_PK, HEIGHT, &params).unwrap()
        };
        txs.push(collect(&txs).unwrap());
        let mut overlay = CandidateOverlay::new(&utxo);
        let selected = select_prioritized_txs_cancellable(
            &mut overlay,
            &txs,
            &context,
            &params,
            &[],
            params.max_block_cost,
            u64::MAX,
            None,
            &|| false,
        )
        .unwrap();
        assert_eq!(selected.checked.len(), 3, "{:?}", selected.excluded);
        assert_eq!(overlay.unspent_fee_boxes().count(), 0);
        for (index, (checked, _)) in selected.checked.iter().enumerate().rev() {
            overlay.pop_user(checked);
            let mut accepted = Vec::new();
            let actual = crate::coinbase::build_fee_tx_from_boxes(
                overlay.unspent_fee_boxes(),
                &MINER_PK,
                HEIGHT,
                &params,
                |b| accepted.push(b.clone()),
            )
            .unwrap();
            assert_eq!(actual, collect(&txs[..index]));
            if let Some(fee) = actual {
                assert_eq!(accepted, overlay.resolve_inputs(&fee).unwrap());
            } else {
                assert!(accepted.is_empty());
            }
            if index == 1 {
                assert_eq!(
                    overlay.resolve_input(&change.box_id().unwrap()),
                    Some(change.clone())
                );
            }
        }
        assert!(overlay.in_block_outputs.is_empty());
        assert!(overlay.spent_in_block.is_empty());
        assert!(overlay.reader_dependent_outputs.is_empty());
        assert!(overlay.user_fee_ids.is_empty());
        assert_eq!(overlay.resolve_input(&input.box_id().unwrap()), Some(input));
    }

    #[test]
    fn planning_reads_data_dependencies_after_proofs_and_context_extensions() {
        let spend = box_at(1_000_000_000, HEIGHT, 1);
        let data = box_at(1_000_000_000, HEIGHT, 2);
        let mut tx = spend_tx_with_data_input(&spend, &data, spend.candidate.value, HEIGHT);
        tx.inputs.push(tx.inputs[0].clone());
        tx.inputs[0].spending_proof =
            SpendingProof::new(vec![0; 256], ContextExtension::empty()).unwrap();
        let data_id = data.box_id().unwrap();
        for complex in [false, true] {
            if complex {
                let mut extension = ContextExtension::empty();
                extension
                    .values
                    .insert(7, (SigmaType::SShort, SigmaValue::Short(1)));
                tx.inputs[1].spending_proof = SpendingProof::new(vec![9; 127], extension).unwrap();
            }
            tx.data_inputs = vec![DataInput { box_id: data_id }];
            let mut entry = wire_entry(&tx, 0, 3);
            assert_eq!(data_inputs(&entry).collect::<Vec<_>>(), [data_id]);
            let mut bytes = entry.bytes.to_vec();
            bytes.push(0);
            entry.bytes = bytes.into();
            assert_eq!(data_inputs(&entry).count(), 0, "trailing bytes");
            entry.bytes = entry.bytes[..64].into();
            assert_eq!(data_inputs(&entry).count(), 0, "truncated proof");
            tx.data_inputs.clear();
            assert_eq!(data_inputs(&wire_entry(&tx, 0, 3)).count(), 0);
        }
    }

    #[test]
    fn requested_and_pooled_fees_are_collected_once() {
        let boxes: Vec<_> = (1..=20)
            .map(|seed| box_at(100_000_000_000, HEIGHT, seed))
            .collect();
        let utxo = MapUtxo::new(&boxes);
        let txs: Vec<_> = boxes
            .iter()
            .map(|input| fee_paying_tx(input, &[1_000_000]))
            .collect();
        let params = ProtocolParams::mainnet_default();
        let (requested, pooled) = txs.split_at(3);
        let entries = pooled.iter().map(|tx| policy_entry(tx, 1_000_000));
        let snapshot = MempoolReadSnapshot::from_entries(entries.collect());
        for budget in (100_000..200_000).step_by(3_001) {
            let mut overlay = CandidateOverlay::new(&utxo);
            let prefix = select_prioritized_txs_cancellable(
                &mut overlay,
                requested,
                &ctx(),
                &params,
                &[],
                budget,
                u64::MAX,
                None,
                &|| false,
            )
            .unwrap();
            assert_eq!((prefix.checked.len(), prefix.fee_boxes), (3, 3));
            let selected = select_user_txs_after_prefix_cancellable(
                &mut overlay,
                &snapshot,
                &ctx(),
                &params,
                &[],
                budget - prefix.total_cost,
                u64::MAX,
                None,
                &[],
                &BlockPolicy::default(),
                None,
                prefix.fee_boxes,
                &|| false,
            )
            .unwrap();
            let taken: Vec<_> = prefix
                .checked
                .iter()
                .chain(&selected.checked)
                .map(|(checked, _)| checked.transaction().clone())
                .collect();
            let cost =
                prefix.total_cost + selected.total_cost + collecting_cost(&boxes, &taken, &params);
            assert!(cost < budget, "{cost} of {budget}");
            // Nothing smaller than one more transaction with its fee is left.
            assert!(cost + 15_000 > budget, "{cost} of {budget}");
        }
    }

    #[test]
    fn a_selection_leaves_room_to_collect_its_fees() {
        let boxes: Vec<_> = (1..=60)
            .map(|seed| box_at(100_000_000_000, HEIGHT, seed))
            .collect();
        let utxo = MapUtxo::new(&boxes);
        // Every fifth pays its fee in three outputs, every seventh pays none.
        let txs: Vec<_> = boxes
            .iter()
            .enumerate()
            .map(|(at, input)| match at {
                at if at % 7 == 6 => spend_tx(input, input.candidate.value, HEIGHT),
                at if at % 5 == 4 => fee_paying_tx(input, &[1_000_000; 3]),
                _ => fee_paying_tx(input, &[1_000_000]),
            })
            .collect();
        let entries = txs.iter().map(|tx| policy_entry(tx, 1_000_000));
        let snapshot = MempoolReadSnapshot::from_entries(entries.collect());
        let params = ProtocolParams::mainnet_default();
        for budget in (100_000..200_000).step_by(3_001) {
            let selected = select_user_txs(
                &mut CandidateOverlay::new(&utxo),
                &snapshot,
                &ctx(),
                &params,
                &[],
                budget,
                u64::MAX,
                None,
            )
            .unwrap();
            let taken: Vec<_> = selected
                .checked
                .iter()
                .map(|(checked, _)| checked.transaction().clone())
                .collect();
            let cost = selected.total_cost + collecting_cost(&boxes, &taken, &params);
            assert!(cost < budget, "{cost} of {budget}");
            // Nothing smaller than one more transaction with its fee is left.
            assert!(cost + 15_000 > budget, "{cost} of {budget}");
        }
    }

    // ----- helpers -----

    /// A `sigmaProp(true)` proposition — spendable with an empty proof.
    ///
    /// The root must be `SSigmaProp`: a non-SigmaProp root (e.g.
    /// `Const(SBoolean, true)`) fails Scala's
    /// `CheckDeserializedScriptIsSigmaProp` and is soft-fork-wrapped into
    /// `Expr::Unparsed` on re-parse (then unspendable), so it would not
    /// survive the serialize → block-form round-trip this selector performs.
    fn trivial_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(
                    ergo_ser::sigma_value::SigmaBoolean::TrivialProp(true).into(),
                ),
            },
        }
    }

    fn box_at(value: u64, creation_height: u32, tx_seed: u8) -> ErgoBox {
        ErgoBox {
            candidate: ErgoBoxCandidate::new(
                value,
                trivial_tree(),
                creation_height,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap(),
            transaction_id: ModifierId::from_bytes([tx_seed; 32]),
            index: 0,
        }
    }

    /// A tx spending `input` (empty proof; trivial-true → valid) into a
    /// single trivial-true output of `out_value` at `height`.
    fn spend_tx(input: &ErgoBox, out_value: u64, height: u32) -> Transaction {
        Transaction {
            inputs: vec![Input {
                box_id: input.box_id().unwrap(),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::new(
                out_value,
                trivial_tree(),
                height,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        }
    }

    /// Like `spend_tx` but also references `data` as a read-only data input.
    fn spend_tx_with_data_input(
        spend: &ErgoBox,
        data: &ErgoBox,
        out_value: u64,
        height: u32,
    ) -> Transaction {
        Transaction {
            inputs: vec![Input {
                box_id: spend.box_id().unwrap(),
                spending_proof: SpendingProof::new(Vec::new(), ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![DataInput {
                box_id: data.box_id().unwrap(),
            }],
            output_candidates: vec![ErgoBoxCandidate::new(
                out_value,
                trivial_tree(),
                height,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap()],
        }
    }

    fn tx_bytes(tx: &Transaction) -> Vec<u8> {
        let mut w = VlqWriter::new();
        write_transaction(&mut w, tx).unwrap();
        w.result()
    }

    /// A mempool entry wrapping `tx` with the given fee/size for budgeting.
    fn tx_output_ids(tx: &Transaction) -> Vec<Digest32> {
        let tx_id = transaction_id(tx).unwrap();
        (0..tx.output_candidates.len())
            .map(|index| {
                ErgoBox {
                    candidate: tx.output_candidates[index].clone(),
                    transaction_id: tx_id,
                    index: index as u16,
                }
                .box_id()
                .unwrap()
            })
            .collect()
    }

    fn entry(tx: &Transaction, fee: u64, size_bytes: u32, seed: u8) -> Entry {
        let bytes = tx_bytes(tx);
        Entry {
            tx_id: Digest32::from_bytes([seed; 32]),
            bytes: std::sync::Arc::from(bytes.into_boxed_slice()),
            inputs: tx.inputs.iter().map(|i| i.box_id).collect(),
            outputs: tx_output_ids(tx),
            parents_in_pool: Vec::new(),
            fee,
            weight: fee,
            size_bytes,
            cost: 1000,
            created_at: std::time::Instant::now(),
            last_checked_at: std::time::Instant::now(),
            source: TxSource::Api,
            output_boxes: Vec::new().into(),
        }
    }

    struct MapUtxo {
        boxes: HashMap<Digest32, ErgoBox>,
    }
    impl MapUtxo {
        fn new(boxes: &[ErgoBox]) -> Self {
            Self {
                boxes: boxes
                    .iter()
                    .map(|b| (b.box_id().unwrap(), b.clone()))
                    .collect(),
            }
        }
    }
    impl UtxoView for MapUtxo {
        fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
            self.boxes.get(box_id).cloned()
        }
    }

    const HEIGHT: u32 = 100;

    fn ctx() -> TransactionContext {
        TransactionContext {
            height: HEIGHT,
            miner_pubkey: [0u8; 33],
            pre_header_timestamp: 0,
            activated_script_version: 2,
            pre_header_version: 3,
            pre_header_parent_id: [0u8; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0u8; 3].into(),
        }
    }

    #[test]
    fn selection_excludes_an_unparseable_assembled_transaction_and_keeps_later_work() {
        let first = box_at(1_000_000_000, HEIGHT, 1);
        let second = box_at(1_000_000_000, HEIGHT, 2);
        let mut bad = spend_tx(&first, 1_000_000_000, HEIGHT);
        let mut tree = bad.output_candidates[0].ergo_tree().clone();
        tree.version = 5;
        bad.output_candidates[0] = ErgoBoxCandidate::new(
            1_000_000_000,
            tree,
            HEIGHT,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        let good = spend_tx(&second, 1_000_000_000, HEIGHT);
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            wire_entry(&bad, 0, 1),
            wire_entry(&good, 0, 2),
        ]);
        let mut context = ctx();
        context.pre_header_version = 4;
        context.activated_script_version = 1;
        let utxo = MapUtxo::new(&[first.clone(), second]);
        let mut overlay = CandidateOverlay::new(&utxo);
        let selected = select_user_txs(
            &mut overlay,
            &snapshot,
            &context,
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(selected.checked[0].0.transaction(), &good);
        assert!(!overlay.is_spent(&first.box_id().unwrap()));
        assert_eq!(selected.excluded[0].reason, "serialized_form");
    }

    // ----- happy path -----

    #[test]
    fn selects_a_valid_nonconflicting_tx() {
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let tx = spend_tx(&in_box, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&tx, 0, 100, 0xA0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(sel.checked.len(), 1, "a valid mempool tx must be selected");
        assert!(sel.suspects.is_empty(), "a selected tx is not a suspect");
    }

    #[test]
    fn candidate_selection_rejects_script_spends_under_negative_activation() {
        let input = box_at(1_000_000_000, HEIGHT, 1);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let tx = spend_tx(&input, 1_000_000_000, HEIGHT);
        let snapshot = MempoolReadSnapshot::from_entries(vec![entry(&tx, 0, 100, 0xA0)]);
        for block_version in [0, 200] {
            let mut context = ctx();
            context.pre_header_version = block_version;
            context.activated_script_version =
                ergo_validation::derive_activated_script_version(block_version);
            let params = ProtocolParams {
                block_version,
                ..ProtocolParams::mainnet_default()
            };
            let mut overlay = CandidateOverlay::new(&utxo);
            let selected = select_user_txs(
                &mut overlay,
                &snapshot,
                &context,
                &params,
                &[],
                u64::MAX,
                u64::MAX,
                None,
            )
            .unwrap();
            assert!(selected.checked.is_empty(), "block version {block_version}");
            assert_eq!(selected.suspects.len(), 1);
            assert!(!overlay.is_spent(&input.box_id().unwrap()));
        }
    }

    #[test]
    fn parent_change_during_resolution_stops_before_applying_transaction() {
        struct CancelOnRead {
            base: MapUtxo,
            cancelled: std::cell::Cell<bool>,
            reads: std::cell::Cell<usize>,
        }
        impl UtxoView for CancelOnRead {
            fn get_box(&self, id: &Digest32) -> Option<ErgoBox> {
                self.reads.set(self.reads.get() + 1);
                self.cancelled.set(true);
                self.base.get_box(id)
            }
        }
        let input = box_at(1_000_000_000, HEIGHT, 1);
        let next_input = box_at(1_000_000_000, HEIGHT, 2);
        let tx = spend_tx(&input, 1_000_000_000, HEIGHT);
        let next_tx = spend_tx(&next_input, 1_000_000_000, HEIGHT);
        let utxo = CancelOnRead {
            base: MapUtxo::new(&[input.clone(), next_input]),
            cancelled: std::cell::Cell::new(false),
            reads: std::cell::Cell::new(0),
        };
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            entry(&tx, 1, 100, 0xA0),
            entry(&next_tx, 1, 100, 0xB0),
        ]);
        let mut overlay = CandidateOverlay::new(&utxo);
        let result = select_user_txs_cancellable(
            &mut overlay,
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
            &|| utxo.cancelled.get(),
        );
        assert!(matches!(result, Err(MiningError::BuildCancelled)));
        assert_eq!(
            utxo.reads.get(),
            1,
            "the next transaction must not be resolved"
        );
        assert!(!overlay.is_spent(&input.box_id().unwrap()));
        assert!(overlay.in_block_outputs.is_empty());
    }

    // ----- suspect feed (Component B) -----

    #[test]
    fn revalidation_failure_is_collected_as_suspect() {
        // A tx that parses and resolves but FAILS consensus re-validation
        // (output value exceeds input — ERG not conserved) is skipped from the
        // candidate AND recorded in `suspects`, so the node can re-validate it
        // against the live tip and evict it if still invalid. This is the only
        // skip class that maps to a provable invalidity.
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let tx = spend_tx(&in_box, 2_000_000_000, HEIGHT); // out > in: not conserved
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&tx, 0, 100, 0xA0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert!(
            sel.checked.is_empty(),
            "a non-conserving tx must not be selected",
        );
        assert_eq!(
            sel.suspects,
            vec![Digest32::from_bytes([0xA0; 32])],
            "a consensus-revalidation failure is recorded as a suspect",
        );
    }

    /// The fixture's `built-and-chain-111`: its script builds a proposition
    /// deeper than the reader bound. It is valid in a block, but the local
    /// script policy block assembly applies declines it. Returns the UTXO
    /// set, its mempool entry (id `0xA1..`), and the context and parameters
    /// the fixture was blessed under.
    fn script_policy_fixture() -> (MapUtxo, Entry, TransactionContext, ProtocolParams) {
        policy_fixture_in("runtime_sigma_depth_txs.json", "built-and-chain-111")
    }

    fn policy_fixture_in(
        file: &str,
        name: &str,
    ) -> (MapUtxo, Entry, TransactionContext, ProtocolParams) {
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(format!("../test-vectors/ergo-validation/{file}")).unwrap(),
        )
        .unwrap();
        let fixture = doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == name)
            .unwrap();
        let box_bytes = hex::decode(fixture["input_boxes_hex"][0].as_str().unwrap()).unwrap();
        let in_box = ergo_ser::ergo_box::read_ergo_box(&mut VlqReader::new(&box_bytes)).unwrap();
        let tx_bytes = hex::decode(fixture["tx_bytes_hex"].as_str().unwrap()).unwrap();
        let tx = read_transaction(&mut VlqReader::new(&tx_bytes)).unwrap();
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let params = ProtocolParams {
            block_version: 4,
            ..ProtocolParams::mainnet_default()
        };
        // The fixture's outputs are created at this height.
        let ctx = TransactionContext {
            height: 1_950_000,
            activated_script_version: 3,
            pre_header_version: 4,
            ..ctx()
        };
        (utxo, entry(&tx, 1_100_000, 253, 0xA1), ctx, params)
    }

    #[test]
    fn script_policy_decline_is_excluded_without_suspect() {
        for (utxo, declined, ctx, params) in [
            script_policy_fixture(),
            // Verifies a 3,000-level AVL proof.
            policy_fixture_in("avl_deep_proof_txs.json", "avl-deep-3000"),
        ] {
            let snap = MempoolReadSnapshot::from_entries(vec![declined]);
            let mut overlay = CandidateOverlay::new(&utxo);
            let sel = select_user_txs(
                &mut overlay,
                &snap,
                &ctx,
                &params,
                &[],
                u64::MAX,
                u64::MAX,
                None,
            )
            .unwrap();

            assert!(sel.checked.is_empty());
            assert!(sel.suspects.is_empty(), "a policy decline is not a suspect");
            assert_eq!(
                sel.excluded
                    .iter()
                    .map(|e| (e.tx_id, e.reason.as_str()))
                    .collect::<Vec<_>>(),
                vec![(Digest32::from_bytes([0xA1; 32]), "script_policy")],
            );
        }
    }

    /// A spend of a script whose version the network uses and this node does not
    /// know is left out of its blocks. The same script under version 0 is taken.
    #[test]
    fn a_spend_of_an_unknown_script_version_is_left_out() {
        for (script, taken) in [("0008d3", true), ("0c0208d3", false)] {
            let mut stored = hex::decode(format!("8094ebdc03{script}000000")).unwrap();
            stored.extend([9u8; 32]);
            stored.push(0);
            let in_box = ergo_ser::ergo_box::read_stored_ergo_box(&stored).unwrap();
            let mut bytes = vec![1];
            bytes.extend(in_box.box_id().unwrap().as_bytes());
            bytes.extend(hex::decode("00000000018094ebdc0300d191a30402000000").unwrap());
            let tx = read_transaction(&mut VlqReader::new(&bytes)).unwrap();
            let (_, _, mut ctx, mut params) = script_policy_fixture();
            ctx.activated_script_version = 4;
            ctx.pre_header_version = 5;
            params.block_version = 5;
            let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
            let snap =
                MempoolReadSnapshot::from_entries(vec![entry(&tx, 0, bytes.len() as u32, 0xA1)]);
            let mut overlay = CandidateOverlay::new(&utxo);
            let sel = select_user_txs(
                &mut overlay,
                &snap,
                &ctx,
                &params,
                &[],
                u64::MAX,
                u64::MAX,
                None,
            )
            .unwrap();
            assert_eq!(sel.checked.len(), usize::from(taken), "{script}");
            assert!(sel.suspects.is_empty());
            let reasons: Vec<_> = sel.excluded.iter().map(|e| e.reason.as_str()).collect();
            assert_eq!(reasons, ["script_policy"][usize::from(taken)..], "{script}");
        }
    }

    #[test]
    fn a_remembered_script_policy_decline_keeps_its_reason_and_is_no_suspect() {
        let (utxo, declined, ctx, params) = script_policy_fixture();
        let snapshot = MempoolReadSnapshot::from_entries(vec![declined.clone()]);
        let mut memory = CandidateFailures::default();

        let (first, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &ctx, &params, u64::MAX)
        });
        assert_eq!(calls, 1);
        assert!(first.suspects.is_empty());
        assert_eq!(reasons(&first, declined.tx_id), ["script_policy"]);
        assert!(
            memory.take_build_failures().is_empty(),
            "the engine reports no suspect"
        );

        // A later build on the same parent skips it with the same reason.
        let (_, _, mut later, _) = script_policy_fixture();
        later.pre_header_timestamp += 10;
        let (second, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &later, &params, u64::MAX)
        });
        assert_eq!(calls, 0, "not validated again on the same parent");
        assert_eq!(reasons(&second, declined.tx_id), ["script_policy"]);
        assert!(memory.take_build_failures().is_empty());
    }

    // ----- conflict exclusion (the rent-claim core) -----

    #[test]
    fn tx_conflicting_with_a_pinned_input_is_excluded() {
        // The overlay is pre-seeded by applying a "pinned" tx (stand-in for
        // the storage-rent self-claim) that consumes `shared`. A mempool tx
        // spending the same box must be excluded.
        let shared = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&shared));

        let pinned = spend_tx(&shared, 1_000_000_000, HEIGHT);
        let bot_claim = spend_tx(&shared, 1_000_000_000, HEIGHT); // same input
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&bot_claim, 5000, 100, 0xB0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        overlay.apply_tx(&pinned).unwrap(); // seed spent set

        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert!(
            sel.checked.is_empty(),
            "a tx conflicting with a pinned (rent) input must be excluded",
        );
        assert!(
            sel.suspects.is_empty(),
            "a conflict/double-spend skip is an in-block race loss, not tip-invalidity — not a suspect",
        );
    }

    #[test]
    fn second_double_spender_in_mempool_is_excluded() {
        let shared = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&shared));
        let tx_a = spend_tx(&shared, 1_000_000_000, HEIGHT);
        let tx_b = spend_tx(&shared, 999_000_000, HEIGHT); // same input, distinct bytes
        let snap = MempoolReadSnapshot::from_entries(vec![
            entry(&tx_a, 10, 100, 0xA0),
            entry(&tx_b, 10, 100, 0xB0),
        ]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(
            sel.checked.len(),
            1,
            "only one spender of a box may be included"
        );
    }

    // ----- chained txs -----

    #[test]
    fn parent_before_child_includes_both() {
        // tx_parent spends a state box; tx_child spends tx_parent's output.
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let tx_parent = spend_tx(&in_box, 1_000_000_000, HEIGHT);

        let parent_id = transaction_id(&tx_parent).unwrap();
        let parent_out = ErgoBox {
            candidate: tx_parent.output_candidates[0].clone(),
            transaction_id: parent_id,
            index: 0,
        };
        let tx_child = spend_tx(&parent_out, 1_000_000_000, HEIGHT);

        let snap = MempoolReadSnapshot::from_entries(vec![
            entry(&tx_parent, 10, 100, 0xA0),
            entry(&tx_child, 10, 100, 0xB0),
        ]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(sel.checked.len(), 2, "parent then child: both included");
    }

    #[test]
    fn child_listed_before_parent_is_planned_after_it() {
        // Same chain, but the child is listed first. The selection plan puts a
        // pooled parent ahead of its child, so both are included.
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let tx_parent = spend_tx(&in_box, 1_000_000_000, HEIGHT);
        let parent_id = transaction_id(&tx_parent).unwrap();
        let parent_out = ErgoBox {
            candidate: tx_parent.output_candidates[0].clone(),
            transaction_id: parent_id,
            index: 0,
        };
        let tx_child = spend_tx(&parent_out, 1_000_000_000, HEIGHT);

        let snap = MempoolReadSnapshot::from_entries(vec![
            entry(&tx_child, 10, 100, 0xB0),
            entry(&tx_parent, 10, 100, 0xA0),
        ]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(
            sel.checked.len(),
            2,
            "the plan orders the parent before the child",
        );
        assert!(sel.suspects.is_empty());
    }

    #[test]
    fn a_tx_whose_input_no_pooled_parent_can_supply_is_a_suspect() {
        // The input box is in neither the UTXO set nor any pooled tx's
        // outputs: the tx can never resolve, so it is reported for a recheck.
        let missing = box_at(1_000_000_000, HEIGHT, 0x01);
        let other = box_at(1_000_000_000, HEIGHT, 0x02);
        let utxo = MapUtxo::new(std::slice::from_ref(&other));
        let stale = spend_tx(&missing, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&stale, 10, 100, 0xA0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert!(sel.checked.is_empty());
        assert_eq!(sel.suspects, vec![Digest32::from_bytes([0xA0; 32])]);
        assert_eq!(sel.excluded[0].reason, "input_unavailable");
    }

    #[test]
    fn data_input_reader_listed_before_its_pooled_creator_is_planned_after_it() {
        // The child DATA-reads the parent's unconfirmed output and is listed
        // first. The plan treats the data input as a dependency, so the
        // parent goes first and both are included, as Scala's block
        // validation accepts.
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let own_box = box_at(1_000_000_000, HEIGHT, 0x02);
        let utxo = MapUtxo::new(&[in_box.clone(), own_box.clone()]);
        let tx_parent = spend_tx(&in_box, 1_000_000_000, HEIGHT);
        let parent_out = ErgoBox {
            candidate: tx_parent.output_candidates[0].clone(),
            transaction_id: transaction_id(&tx_parent).unwrap(),
            index: 0,
        };
        let tx_child = spend_tx_with_data_input(&own_box, &parent_out, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![
            entry(&tx_child, 10, 100, 0xB0),
            entry(&tx_parent, 10, 100, 0xA0),
        ]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(sel.checked.len(), 2, "the creator is planned first");
        assert!(sel.suspects.is_empty());
    }

    #[test]
    fn a_tx_whose_data_input_nothing_can_supply_is_a_suspect() {
        let missing = box_at(1_000_000_000, HEIGHT, 0x01);
        let own_box = box_at(1_000_000_000, HEIGHT, 0x02);
        let utxo = MapUtxo::new(std::slice::from_ref(&own_box));
        let stale = spend_tx_with_data_input(&own_box, &missing, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&stale, 10, 100, 0xA0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert!(sel.checked.is_empty());
        assert_eq!(sel.suspects, vec![Digest32::from_bytes([0xA0; 32])]);
        assert_eq!(sel.excluded[0].reason, "data_input_unavailable");
    }

    #[test]
    fn family_boosted_parent_selected_before_high_fee_child() {
        // CPFP: a low-fee parent whose family weight was boosted by its
        // high-fee child sorts AHEAD of that child, so the greedy pass takes
        // the parent first and includes the whole family. Without the boost
        // the high-fee child would sort first and be skipped (see
        // `child_before_parent_skips_child`). The snapshot reflects the
        // post-boost pool order: parent weight (own + child) > child weight.
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let tx_parent = spend_tx(&in_box, 1_000_000_000, HEIGHT);
        let parent_id = transaction_id(&tx_parent).unwrap();
        let parent_out = ErgoBox {
            candidate: tx_parent.output_candidates[0].clone(),
            transaction_id: parent_id,
            index: 0,
        };
        let tx_child = spend_tx(&parent_out, 1_000_000_000, HEIGHT);

        // Child's own weight is high (990); the parent, boosted by the child,
        // is 10 + 990 = 1000 and therefore ordered first.
        let snap = MempoolReadSnapshot::from_entries(vec![
            entry(&tx_parent, 1000, 100, 0xA0),
            entry(&tx_child, 990, 100, 0xB0),
        ]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(
            sel.checked.len(),
            2,
            "boosted parent first → whole CPFP family included",
        );
    }

    // ----- budgets -----

    #[test]
    fn size_budget_limits_included_transactions() {
        let boxes: Vec<ErgoBox> = (0..3)
            .map(|i| box_at(1_000_000_000, HEIGHT, i + 1))
            .collect();
        let utxo = MapUtxo::new(&boxes);
        let entries: Vec<Entry> = boxes
            .iter()
            .enumerate()
            .map(|(i, b)| entry(&spend_tx(b, 1_000_000_000, HEIGHT), 10, 100, 0xA0 + i as u8))
            .collect();
        let snap = MempoolReadSnapshot::from_entries(entries);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        // 250-byte budget at 100 bytes each → 2 fit, the 3rd overruns.
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            250,
            None,
        )
        .unwrap();

        assert_eq!(
            sel.checked.len(),
            2,
            "only two transactions fit the size budget"
        );
        assert_eq!(sel.total_size, 200);
    }

    #[test]
    fn zero_cost_budget_selects_nothing() {
        let in_box = box_at(1_000_000_000, HEIGHT, 0x01);
        let utxo = MapUtxo::new(std::slice::from_ref(&in_box));
        let tx = spend_tx(&in_box, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&tx, 0, 100, 0xA0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel =
            select_user_txs(&mut overlay, &snap, &ctx(), &params, &[], 0, u64::MAX, None).unwrap();

        assert!(sel.checked.is_empty(), "a zero cost budget admits nothing");
    }

    /// Three priority-ordered transactions: a large parent, its small child,
    /// and a small independent spend. Sizes are their actual wire lengths.
    fn non_fitting_parent_family() -> (MapUtxo, Transaction, Transaction, Transaction) {
        let parent_input = box_at(1_000_000_000, HEIGHT, 1);
        let independent_input = box_at(1_000_000_000, HEIGHT, 2);
        let mut parent = spend_tx(&parent_input, 250_000_000, HEIGHT);
        parent.output_candidates = vec![parent.output_candidates[0].clone(); 4];
        let parent_output = ErgoBox {
            candidate: parent.output_candidates[0].clone(),
            transaction_id: transaction_id(&parent).unwrap(),
            index: 0,
        };
        let child = spend_tx(&parent_output, 250_000_000, HEIGHT);
        let independent = spend_tx(&independent_input, 1_000_000_000, HEIGHT);
        (
            MapUtxo::new(&[parent_input, independent_input]),
            parent,
            child,
            independent,
        )
    }

    fn wire_entry(tx: &Transaction, fee: u64, seed: u8) -> Entry {
        entry(tx, fee, tx_bytes(tx).len() as u32, seed)
    }

    /// Use the production admission validator so the estimate is observed cost,
    /// in the same units and fresh accumulator used by real mempool admission.
    fn admitted_entry(tx: &Transaction, utxo: &MapUtxo, context: &TransactionContext) -> Entry {
        use ergo_mempool::Validator;
        let params = ProtocolParams::mainnet_default();
        let mut cost = CostAccumulator::new(JitCost::from_block_cost(4_900_000).unwrap());
        let validated = ergo_mempool::ErgoValidator
            .validate(
                &tx_bytes(tx),
                utxo,
                utxo,
                &mut TxValidationCtx {
                    ctx: context,
                    params: &params,
                    cost: &mut cost,
                    last_headers: &[],
                    rules: TxValidationRules { reemission: None },
                },
            )
            .unwrap();
        let mut e = wire_entry(tx, 0, 0);
        e.tx_id = validated.tx_id;
        e.cost = validated.consumed_cost;
        e
    }

    /// Always true, with a short branch at fast_height and extra work elsewhere.
    fn context_cost_box(fast_height: u32) -> ErgoBox {
        let height = || {
            Expr::Op(IrNode {
                opcode: 0xA3,
                payload: Payload::Zero,
            })
        };
        let binary = |opcode, left, right| {
            Expr::Op(IrNode {
                opcode,
                payload: Payload::Two(Box::new(left), Box::new(right)),
            })
        };
        let fast = binary(
            0x93,
            height(),
            Expr::Const {
                tpe: SigmaType::SInt,
                val: SigmaValue::Int(fast_height as i32),
            },
        );
        let mut slow = binary(0x93, height(), height());
        for _ in 0..16 {
            slow = binary(0xED, binary(0x93, height(), height()), slow);
        }
        let mut b = box_at(1_000_000_000, HEIGHT, 1);
        let mut tree = trivial_tree();
        tree.body = Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(Box::new(binary(0xEC, fast, slow))),
        });
        b.candidate = ErgoBoxCandidate::new(
            1_000_000_000,
            tree,
            HEIGHT,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        b
    }

    #[test]
    fn exhausted_cost_skips_remaining_admission_costs_without_validation() {
        let boxes: Vec<_> = (1..=3)
            .map(|seed| box_at(1_000_000_000, HEIGHT, seed))
            .collect();
        let utxo = MapUtxo::new(&boxes);
        let entries: Vec<_> = boxes
            .iter()
            .map(|b| admitted_entry(&spend_tx(b, 1_000_000_000, HEIGHT), &utxo, &ctx()))
            .collect();
        let budget = entries[0].cost + 1;
        assert!(entries.iter().skip(1).all(|e| e.cost > 1));
        let snapshot = MempoolReadSnapshot::from_entries(entries);
        let mut overlay = CandidateOverlay::new(&utxo);
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = select_user_txs(
            &mut overlay,
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(VALIDATION_CALLS.with(|calls| calls.get()), 1);
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(budget - selected.total_cost, 1);
        assert!(selected.suspects.is_empty());
        assert!(!overlay.is_spent(&boxes[1].box_id().unwrap()));
        assert!(!overlay.is_spent(&boxes[2].box_id().unwrap()));
    }

    #[test]
    fn admission_cost_that_fits_still_uses_exact_candidate_cost_check() {
        let b = context_cost_box(HEIGHT);
        let utxo = MapUtxo::new(std::slice::from_ref(&b));
        let tx = spend_tx(&b, 1_000_000_000, HEIGHT);
        let mut candidate_ctx = ctx();
        candidate_ctx.height += 1;
        let e = admitted_entry(&tx, &utxo, &ctx());
        let budget = e.cost;
        assert!(admitted_entry(&tx, &utxo, &candidate_ctx).cost > budget);
        let snapshot = MempoolReadSnapshot::from_entries(vec![e]);
        let mut overlay = CandidateOverlay::new(&utxo);
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = select_user_txs(
            &mut overlay,
            &snapshot,
            &candidate_ctx,
            &ProtocolParams::mainnet_default(),
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(VALIDATION_CALLS.with(|calls| calls.get()), 1);
        assert!(selected.checked.is_empty());
        assert_eq!(selected.total_cost, 0);
        assert!(selected.suspects.is_empty());
        assert!(!overlay.is_spent(&b.box_id().unwrap()));
        assert!(overlay.in_block_outputs.is_empty());
    }

    #[test]
    fn higher_admission_cost_does_not_skip_a_cheaper_candidate_context() {
        let b = context_cost_box(HEIGHT + 1);
        let utxo = MapUtxo::new(std::slice::from_ref(&b));
        let tx = spend_tx(&b, 1_000_000_000, HEIGHT);
        let mut candidate_ctx = ctx();
        candidate_ctx.height += 1;
        let e = admitted_entry(&tx, &utxo, &ctx());
        let budget = admitted_entry(&tx, &utxo, &candidate_ctx).cost;
        assert!(
            e.cost > budget,
            "a raw admission-cost filter would falsely skip"
        );
        let snapshot = MempoolReadSnapshot::from_entries(vec![e]);
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &candidate_ctx,
            &ProtocolParams::mainnet_default(),
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(VALIDATION_CALLS.with(|calls| calls.get()), 1);
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(selected.total_cost, budget);
        assert!(selected.suspects.is_empty());
    }

    #[test]
    fn structural_cost_skip_does_not_validate_and_keeps_later_cheap_entry() {
        let (utxo, expensive, _, cheap) = non_fitting_parent_family();
        let expensive_entry = admitted_entry(&expensive, &utxo, &ctx());
        let cheap_entry = admitted_entry(&cheap, &utxo, &ctx());
        let budget = cheap_entry.cost;
        assert!(expensive_entry.cost > budget);
        let snapshot = MempoolReadSnapshot::from_entries(vec![expensive_entry, cheap_entry]);
        let mut overlay = CandidateOverlay::new(&utxo);
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = select_user_txs(
            &mut overlay,
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(VALIDATION_CALLS.with(|calls| calls.get()), 1);
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(
            selected.checked[0].0.tx_id(),
            transaction_id(&cheap).unwrap().as_bytes()
        );
        assert_eq!(selected.total_cost, budget);
        assert!(selected.suspects.is_empty());
        assert!(!overlay.is_spent(&expensive.inputs[0].box_id));
        assert!(overlay.is_spent(&cheap.inputs[0].box_id));
    }

    #[test]
    fn structural_floor_equality_reaches_exact_check() {
        let b = box_at(1_000_000_000, HEIGHT, 1);
        let utxo = MapUtxo::new(std::slice::from_ref(&b));
        let tx = spend_tx(&b, 1_000_000_000, HEIGHT);
        let e = admitted_entry(&tx, &utxo, &ctx());
        let params = ProtocolParams::mainnet_default();
        let budget = INTERPRETER_INIT_COST + params.input_cost + params.output_cost;
        assert!(e.cost > budget, "script work exceeds the structural floor");
        let snapshot = MempoolReadSnapshot::from_entries(vec![e]);
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &params,
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(VALIDATION_CALLS.with(|calls| calls.get()), 1);
        assert!(selected.checked.is_empty());
        assert!(selected.suspects.is_empty());
    }

    #[test]
    fn cost_floors_use_current_candidate_parameters() {
        let b = box_at(1_000_000_000, HEIGHT, 1);
        let utxo = MapUtxo::new(std::slice::from_ref(&b));
        let tx = spend_tx(&b, 1_000_000_000, HEIGHT);
        let e = admitted_entry(&tx, &utxo, &ctx());
        let admission_cost = e.cost;
        let snapshot = MempoolReadSnapshot::from_entries(vec![e]);
        let mut params = ProtocolParams::mainnet_default();
        params.input_cost = 0;
        params.output_cost = 0;
        let probe = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(probe.checked.len(), 1);
        let budget = probe.total_cost;
        assert!(admission_cost > budget);
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &params,
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(VALIDATION_CALLS.with(|calls| calls.get()), 1);
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(selected.total_cost, budget);
    }

    #[test]
    fn size_skip_keeps_later_small_independent_transaction_and_excludes_descendant() {
        let (utxo, parent, child, independent) = non_fitting_parent_family();
        let budget = tx_bytes(&independent).len() as u64;
        assert!(tx_bytes(&parent).len() as u64 > budget);
        assert!(tx_bytes(&child).len() as u64 <= budget);
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            wire_entry(&parent, 500, 0xA0),
            wire_entry(&child, 400, 0xB0),
            wire_entry(&independent, 100, 0xC0),
        ]);
        let mut overlay = CandidateOverlay::new(&utxo);
        let selected = select_user_txs(
            &mut overlay,
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            budget,
            None,
        )
        .unwrap();
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(
            selected.checked[0].0.tx_id(),
            transaction_id(&independent).unwrap().as_bytes()
        );
        assert_eq!(selected.total_size, budget);
        assert!(selected.suspects.is_empty());
        assert!(!overlay.is_spent(&parent.inputs[0].box_id));
        assert!(overlay.is_spent(&independent.inputs[0].box_id));
    }

    #[test]
    fn cost_skip_keeps_later_cheap_independent_transaction_and_excludes_descendant() {
        let (utxo, parent, child, independent) = non_fitting_parent_family();
        let params = ProtocolParams::mainnet_default();
        let measured_cost = |tx: &Transaction| {
            let mut overlay = CandidateOverlay::new(&utxo);
            let snapshot = MempoolReadSnapshot::from_entries(vec![wire_entry(tx, 0, 0xFF)]);
            let selected = select_user_txs(
                &mut overlay,
                &snapshot,
                &ctx(),
                &params,
                &[],
                u64::MAX,
                u64::MAX,
                None,
            )
            .unwrap();
            assert_eq!(
                selected.checked.len(),
                1,
                "cost probe must fully validate its transaction"
            );
            selected.total_cost
        };
        let budget = measured_cost(&independent);
        assert!(
            measured_cost(&parent) > budget,
            "the first transaction is valid but more expensive"
        );
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            wire_entry(&parent, 500, 0xA0),
            wire_entry(&child, 400, 0xB0),
            wire_entry(&independent, 100, 0xC0),
        ]);
        let mut overlay = CandidateOverlay::new(&utxo);
        let selected = select_user_txs(
            &mut overlay,
            &snapshot,
            &ctx(),
            &params,
            &[],
            budget,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(
            selected.checked[0].0.tx_id(),
            transaction_id(&independent).unwrap().as_bytes()
        );
        assert_eq!(selected.total_cost, budget);
        assert!(
            selected.suspects.is_empty(),
            "fit skips and unresolved descendants remain in the mempool"
        );
        assert!(!overlay.is_spent(&parent.inputs[0].box_id));
        assert!(overlay.is_spent(&independent.inputs[0].box_id));
    }

    // ----- invalid tx skip -----

    #[test]
    fn tx_with_unresolved_input_is_skipped() {
        // The mempool tx spends a box not in the UTXO set (and not created
        // in-block) → unresolved → skipped, not an error.
        let absent = box_at(1_000_000_000, HEIGHT, 0xEE);
        let utxo = MapUtxo::new(&[]); // empty UTXO
        let tx = spend_tx(&absent, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&tx, 10, 100, 0xA0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert!(
            sel.checked.is_empty(),
            "unresolved-input tx must be skipped"
        );
    }

    // ----- data-input parity (validator: surface creates, ignore spends) -----

    #[test]
    fn data_input_on_an_in_block_spent_box_still_resolves() {
        // Validator parity (mainnet block 422179): a DATA input resolves
        // against pre-block UTXO + in-block creates but is NOT filtered by
        // in-block spends. tx1 spends box A; tx2 spends box D and DATA-reads
        // A. Even though A is spent in-block, tx2's data input resolves, so
        // both are selected. (A regular input on A would instead be skipped
        // — see second_double_spender_in_mempool_is_excluded.)
        let box_a = box_at(1_000_000_000, HEIGHT, 0x01);
        let box_d = box_at(1_000_000_000, HEIGHT, 0x02);
        let utxo = MapUtxo::new(&[box_a.clone(), box_d.clone()]);

        let tx1 = spend_tx(&box_a, 1_000_000_000, HEIGHT);
        let tx2 = spend_tx_with_data_input(&box_d, &box_a, 1_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![
            entry(&tx1, 10, 100, 0xA0),
            entry(&tx2, 10, 100, 0xB0),
        ]);

        let mut overlay = CandidateOverlay::new(&utxo);
        let params = ProtocolParams::mainnet_default();
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert_eq!(
            sel.checked.len(),
            2,
            "a data input on an in-block-spent box must still resolve",
        );
    }

    // ----- rent-claim conflict exclusion (feature end-to-end) -----

    /// secp256k1 generator point, compressed — a valid P2PK pubkey.
    const MINER_PK: [u8; 33] = [
        0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87,
        0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16,
        0xF8, 0x17, 0x98,
    ];

    #[test]
    fn pinned_rent_claim_excludes_conflicting_mempool_claim() {
        use crate::storage_rent_claim::build_rent_claim;
        // A real storage-rent self-claim, pinned ahead of selection,
        // excludes a fee-bearing mempool "bot" claim on the same box — the
        // feature's headline requirement, exercised end-to-end over the
        // overlay (build_rent_claim → apply_tx → select_user_txs).
        let mut params = ProtocolParams::mainnet_default();
        params.storage_period = 10; // box at h0, candidate h100 → eligible
        params.storage_fee_factor = 1_250_000;

        let rent_box = box_at(10_000_000_000, 0, 0x55);
        let utxo = MapUtxo::new(std::slice::from_ref(&rent_box));

        let claim = build_rent_claim(
            std::slice::from_ref(&rent_box),
            HEIGHT,
            &params,
            1,
            &MINER_PK,
            None,
        )
        .unwrap()
        .expect("aged box is claimable");

        // A bot's fee-bearing claim spending the SAME box.
        let bot = spend_tx(&rent_box, 9_000_000_000, HEIGHT);
        let snap = MempoolReadSnapshot::from_entries(vec![entry(&bot, 5_000_000, 100, 0xB0)]);

        let mut overlay = CandidateOverlay::new(&utxo);
        overlay.apply_tx(&claim.tx).unwrap(); // pin the rent claim first
        let sel = select_user_txs(
            &mut overlay,
            &snap,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();

        assert!(
            sel.checked.is_empty(),
            "a fee-bearing claim conflicting with the pinned rent claim must be excluded",
        );
    }

    fn policy_entry(tx: &Transaction, fee: u64) -> Entry {
        let mut entry = wire_entry(tx, fee, 0);
        let id = transaction_id(tx).unwrap();
        entry.tx_id = Digest32::from_bytes(*id.as_bytes());
        entry.outputs = tx
            .output_candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                ErgoBox {
                    candidate: candidate.clone(),
                    transaction_id: id,
                    index: index as u16,
                }
                .box_id()
                .unwrap()
            })
            .collect();
        entry
    }

    #[test]
    fn private_transaction_wins_conflict_against_public_fee_transaction() {
        let input = box_at(1_000_000_000, HEIGHT, 0x11);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let private = spend_tx(&input, 1_000_000_000, HEIGHT);
        let mut public = private.clone();
        public.output_candidates[0].creation_height = HEIGHT - 1;
        let private = policy_entry(&private, 0);
        let public = policy_entry(&public, 1_000_000);
        let public_id = public.tx_id;
        let snapshot = MempoolReadSnapshot::from_entries(vec![public]);
        let selected = select_user_txs_with_policy_cancellable(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
            std::slice::from_ref(&private),
            &BlockPolicy::default(),
            None,
            &|| false,
        )
        .unwrap();
        assert_eq!(selected.checked.len(), 1);
        assert_eq!(selected.checked[0].0.tx_id(), private.tx_id.as_bytes());
        assert!(selected
            .excluded
            .iter()
            .any(|e| e.tx_id == public_id && e.reason == "input_conflict"));
        let protection = rent_protection(&snapshot, &[private], &BlockPolicy::default()).unwrap();
        assert!(protection.inputs.contains(&input.box_id().unwrap()));
        assert!(!protection.required_waiting);
    }

    /// Reasons recorded for `id`, in recording order.
    fn reasons(selected: &Selected, id: Digest32) -> Vec<&str> {
        selected
            .excluded
            .iter()
            .filter(|e| e.tx_id == id)
            .map(|e| e.reason.as_str())
            .collect()
    }

    #[test]
    fn mandatory_child_includes_parent_before_it_and_unmet_bundle_is_reported() {
        let input = box_at(1_000_000_000, HEIGHT, 0x12);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let parent_tx = spend_tx(&input, 1_000_000_000, HEIGHT);
        let parent_id = transaction_id(&parent_tx).unwrap();
        let parent_output = ErgoBox {
            candidate: parent_tx.output_candidates[0].clone(),
            transaction_id: parent_id,
            index: 0,
        };
        let child = policy_entry(&spend_tx(&parent_output, 1_000_000_000, HEIGHT), 0);
        let parent = policy_entry(&parent_tx, 0);
        let policy = BlockPolicy {
            required_bundles: vec![vec![hex::encode(child.tx_id.as_bytes())]],
            ..Default::default()
        };
        let snapshot = MempoolReadSnapshot::from_entries(vec![child.clone(), parent.clone()]);
        let selected = select_user_txs_with_policy_cancellable(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
            &[],
            &policy,
            None,
            &|| false,
        )
        .unwrap();
        assert_eq!(selected.checked.len(), 2);
        assert_eq!(selected.checked[0].0.tx_id(), parent.tx_id.as_bytes());
        assert_eq!(selected.checked[1].0.tx_id(), child.tx_id.as_bytes());
        assert_eq!(selected.required.len(), 2);
        assert!(selected.excluded.is_empty());

        // Room for the parent only: the parent is still included and the
        // child is reported instead of failing the whole selection.
        let partial = select_user_txs_with_policy_cancellable(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::from(parent.size_bytes),
            None,
            &[],
            &policy,
            None,
            &|| false,
        )
        .unwrap();
        assert_eq!(partial.checked.len(), 1);
        assert_eq!(partial.checked[0].0.tx_id(), parent.tx_id.as_bytes());
        assert_eq!(reasons(&partial, child.tx_id), ["required_size_budget"]);

        // An excluded ancestor leaves the requirement unmet before selection,
        // and the child is not tried again in its ordinary position.
        let excluded_parent = BlockPolicy {
            excluded_tx_ids: vec![hex::encode(parent.tx_id.as_bytes())],
            ..policy
        };
        let blocked = select_user_txs_with_policy_cancellable(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
            &[],
            &excluded_parent,
            None,
            &|| false,
        )
        .unwrap();
        assert!(blocked.checked.is_empty());
        assert!(blocked.required.is_empty());
        assert_eq!(
            reasons(&blocked, child.tx_id),
            ["required_excluded_ancestor"]
        );
        assert_eq!(reasons(&blocked, parent.tx_id), ["excluded_by_policy"]);
    }

    #[test]
    fn missing_requirement_is_reported_without_failing_selection() {
        let input = box_at(1_000_000_000, HEIGHT, 0x13);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let public = policy_entry(&spend_tx(&input, 1_000_000_000, HEIGHT), 0);
        let missing = Digest32::from_bytes([0xAB; 32]);
        let policy = BlockPolicy {
            required_tx_ids: vec![hex::encode(missing.as_bytes())],
            ..Default::default()
        };
        for (snapshot, cost_budget) in [
            (MempoolReadSnapshot::empty(), u64::MAX),
            (MempoolReadSnapshot::from_entries(vec![public.clone()]), 0),
            (
                MempoolReadSnapshot::from_entries(vec![public.clone()]),
                u64::MAX,
            ),
        ] {
            let selected = select_user_txs_with_policy_cancellable(
                &mut CandidateOverlay::new(&utxo),
                &snapshot,
                &ctx(),
                &ProtocolParams::mainnet_default(),
                &[],
                cost_budget,
                u64::MAX,
                None,
                &[],
                &policy,
                None,
                &|| false,
            )
            .unwrap();
            assert_eq!(reasons(&selected, missing), ["required_unavailable"]);
            assert!(selected.required.is_empty());
            let included = !snapshot.is_empty() && cost_budget > 0;
            assert_eq!(selected.checked.len(), usize::from(included));
        }
    }

    #[test]
    fn failed_requirement_leaves_its_walked_ancestors_unrequired() {
        // The requirement spends the outputs of two pooled parents. The
        // lower-id parent is walked first; the excluded one then fails the
        // walk. The walked parent keeps its ordinary position and protection.
        let output = |seed: u8| Digest32::from_bytes([seed; 32]);
        let pooled = |seed: u8, inputs: Vec<Digest32>, outputs: Vec<Digest32>| {
            let input = box_at(1_000_000_000, HEIGHT, seed);
            let mut entry = entry(&spend_tx(&input, 1_000_000_000, HEIGHT), 0, 100, seed);
            entry.inputs = inputs;
            entry.outputs = outputs;
            entry
        };
        let walked = pooled(0x01, vec![output(0x51)], vec![output(0x61)]);
        let excluded = pooled(0x02, vec![output(0x52)], vec![output(0x62)]);
        let required = pooled(0x03, vec![output(0x61), output(0x62)], vec![]);
        let snapshot =
            MempoolReadSnapshot::from_entries(vec![required.clone(), walked.clone(), excluded]);
        let policy = BlockPolicy {
            required_tx_ids: vec![hex::encode(required.tx_id.as_bytes())],
            excluded_tx_ids: vec![hex::encode([0x02; 32])],
            ..Default::default()
        };
        let plan = selection_plan(&snapshot, &[], &policy).unwrap();
        assert!(plan.required.is_empty());
        assert_eq!(plan.unmet.len(), 1);
        assert_eq!(plan.unmet[0].reason, "required_excluded_ancestor");
        let ordered: Vec<_> = plan.ordered.iter().map(|e| e.tx_id).collect();
        assert_eq!(ordered, [walked.tx_id]);
        let protection = rent_protection(&snapshot, &[], &policy).unwrap();
        assert!(!protection.inputs.contains(&output(0x51)));
        assert!(!protection.required_waiting);
    }

    #[test]
    fn rent_protection_measures_available_requirements_and_ancestors() {
        let output = |seed: u8| Digest32::from_bytes([seed; 32]);
        let pooled = |seed: u8, cost: u64, size: u32, inputs, outputs| {
            let input = box_at(1_000_000_000, HEIGHT, seed);
            let mut entry = entry(&spend_tx(&input, 1_000_000_000, HEIGHT), 0, size, seed);
            entry.cost = cost;
            entry.inputs = inputs;
            entry.outputs = outputs;
            entry
        };
        let parent = pooled(0x01, 30_000, 200, vec![output(0x51)], vec![output(0x61)]);
        let child = pooled(0x02, 20_000, 100, vec![output(0x61)], vec![]);
        let unrelated = pooled(0x03, 90_000, 900, vec![output(0x53)], vec![]);
        let snapshot = MempoolReadSnapshot::from_entries(vec![child.clone(), parent, unrelated]);
        let policy = BlockPolicy {
            required_tx_ids: vec![hex::encode(child.tx_id.as_bytes()), "ab".repeat(32)],
            ..Default::default()
        };
        let protection = rent_protection(&snapshot, &[], &policy).unwrap();
        assert!(protection.required_waiting);
        assert_eq!(protection.required_cost, 50_000);
        assert_eq!(protection.required_size, 300);
        assert!(protection.inputs.contains(&output(0x51)));
        assert!(!protection.inputs.contains(&output(0x53)));
    }

    // ----- candidate-context failures kept across builds -----

    /// `sigmaProp(CONTEXT.minerPubKey == G)`: true under the mempool's
    /// predicted context, which uses the generator point as miner key, and
    /// false under a candidate with any other key.
    fn miner_key_box(seed: u8) -> ErgoBox {
        let mut b = box_at(1_000_000_000, HEIGHT, seed);
        let mut tree = trivial_tree();
        let miner_key_is_generator = Expr::Op(IrNode {
            opcode: 0x93,
            payload: Payload::Two(
                Box::new(Expr::Op(IrNode {
                    opcode: 0xAC,
                    payload: Payload::Zero,
                })),
                Box::new(Expr::Const {
                    tpe: SigmaType::coll(SigmaType::SByte),
                    val: SigmaValue::Coll(ergo_ser::sigma_value::CollValue::Bytes(
                        ergo_ser::sigma_value::SECP256K1_GENERATOR.to_vec(),
                    )),
                }),
            ),
        });
        tree.body = Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(Box::new(miner_key_is_generator)),
        });
        b.candidate = ErgoBoxCandidate::new(
            1_000_000_000,
            tree,
            HEIGHT,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        b
    }

    /// The mempool's predicted next-block context.
    fn mempool_ctx() -> TransactionContext {
        let mut context = ctx();
        context.miner_pubkey = ergo_ser::sigma_value::SECP256K1_GENERATOR;
        context.pre_header_votes = ergo_ser::pre_header::PreHeaderVotes::Empty;
        context
    }

    /// A candidate context on parent `parent` at `height`.
    fn candidate_ctx(height: u32, parent: u8, timestamp: u64) -> TransactionContext {
        let mut context = ctx();
        context.height = height;
        context.pre_header_parent_id = [parent; 32];
        context.pre_header_timestamp = timestamp;
        context
    }

    fn select_remembering(
        memory: &mut CandidateFailures,
        utxo: &MapUtxo,
        snapshot: &MempoolReadSnapshot,
        context: &TransactionContext,
        params: &ProtocolParams,
        cost_budget: u64,
    ) -> Selected {
        select_with_memory(memory, true, utxo, snapshot, context, params, cost_budget)
    }

    fn select_with_memory(
        failures: &mut CandidateFailures,
        whole_budget: bool,
        utxo: &MapUtxo,
        snapshot: &MempoolReadSnapshot,
        context: &TransactionContext,
        params: &ProtocolParams,
        cost_budget: u64,
    ) -> Selected {
        select_user_txs_with_policy_cancellable(
            &mut CandidateOverlay::new(utxo),
            snapshot,
            context,
            params,
            &[],
            cost_budget,
            u64::MAX,
            None,
            &[],
            &BlockPolicy::default(),
            Some(SelectionMemory {
                failures,
                whole_budget,
            }),
            &|| false,
        )
        .unwrap()
    }

    fn validations(run: impl FnOnce() -> Selected) -> (Selected, usize) {
        VALIDATION_CALLS.with(|calls| calls.set(0));
        let selected = run();
        (selected, VALIDATION_CALLS.with(|calls| calls.get()))
    }

    /// `count` admitted miner-key transactions followed by one ordinary one.
    fn failing_then_valid(count: u8) -> (MapUtxo, Vec<Entry>, Entry) {
        let failing_boxes: Vec<_> = (1..=count).map(miner_key_box).collect();
        let valid_box = box_at(1_000_000_000, HEIGHT, 0xF0);
        let mut boxes = failing_boxes.clone();
        boxes.push(valid_box.clone());
        let utxo = MapUtxo::new(&boxes);
        // Each passes admission under the mempool's predicted context.
        let failing = failing_boxes
            .iter()
            .map(|b| admitted_entry(&spend_tx(b, 1_000_000_000, HEIGHT), &utxo, &mempool_ctx()))
            .collect();
        let valid = admitted_entry(
            &spend_tx(&valid_box, 1_000_000_000, HEIGHT),
            &utxo,
            &mempool_ctx(),
        );
        (utxo, failing, valid)
    }

    #[test]
    fn a_candidate_context_failure_is_not_validated_again_on_the_same_parent() {
        let (utxo, failing, valid) = failing_then_valid(1);
        let failing = failing[0].clone();
        let snapshot = MempoolReadSnapshot::from_entries(vec![failing.clone(), valid.clone()]);
        let params = ProtocolParams::mainnet_default();
        let mut memory = CandidateFailures::default();

        let (first, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 10),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 2);
        assert_eq!(first.suspects, vec![failing.tx_id]);
        assert_eq!(first.checked.len(), 1);

        // A later build on the same parent, a moment later.
        let (second, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 20),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 1, "only the ordinary transaction is validated again");
        assert!(second.suspects.is_empty(), "reported once per parent");
        assert_eq!(
            reasons(&second, failing.tx_id),
            ["consensus_validation_failed"]
        );
        assert_eq!(second.checked.len(), 1);
        assert_eq!(second.checked[0].0.tx_id(), valid.tx_id.as_bytes());

        // Another miner key on the same parent is a different context.
        let mut other_key = candidate_ctx(HEIGHT, 1, 30);
        other_key.miner_pubkey = [3u8; 33];
        let (_, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &other_key, &params, u64::MAX)
        });
        assert_eq!(calls, 2);
    }

    #[test]
    fn failures_at_enough_heights_queue_one_eviction_and_valid_work_continues() {
        use crate::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
        let (utxo, failing, valid) = failing_then_valid(1);
        let failing = failing[0].clone();
        let snapshot = MempoolReadSnapshot::from_entries(vec![failing.clone(), valid.clone()]);
        let params = ProtocolParams::mainnet_default();
        let mut memory = CandidateFailures::default();
        for step in 0..CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            assert!(memory.take_evictions().is_empty(), "step {step}");
            for timestamp in [10, 20] {
                let selected = select_remembering(
                    &mut memory,
                    &utxo,
                    &snapshot,
                    &candidate_ctx(HEIGHT + step, step as u8 + 1, timestamp),
                    &params,
                    u64::MAX,
                );
                assert_eq!(
                    selected.checked.len(),
                    1,
                    "the ordinary transaction is selected"
                );
                assert_eq!(
                    reasons(&selected, failing.tx_id),
                    ["consensus_validation_failed"]
                );
            }
        }
        assert_eq!(memory.take_evictions(), vec![failing.tx_id]);
    }

    #[test]
    fn a_failure_is_evicted_even_when_every_candidate_is_full() {
        use crate::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
        let (utxo, failing, valid) = failing_then_valid(1);
        let failing = failing[0].clone();
        let params = ProtocolParams::mainnet_default();
        let minimum = INTERPRETER_INIT_COST + params.input_cost + params.output_cost;
        // The ordinary transaction fills the candidate, leaving less than any
        // transaction needs once it is in.
        let valid_cost = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &MempoolReadSnapshot::from_entries(vec![valid.clone()]),
            &candidate_ctx(HEIGHT, 1, 10),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap()
        .total_cost;
        let budget = valid_cost + minimum - 1;
        let snapshot = MempoolReadSnapshot::from_entries(vec![failing.clone(), valid.clone()]);
        let mut memory = CandidateFailures::default();
        // Usual place: validated and failing. Next height: tried last, so the
        // full candidate never reaches it. It is validated every other height
        // and reaches the eviction count after 2 * K - 1 heights.
        let heights = 2 * CANDIDATE_FAILURE_EVICTION_HEIGHTS - 1;
        for step in 0..heights {
            assert!(memory.take_evictions().is_empty(), "step {step}");
            let (selected, calls) = validations(|| {
                select_remembering(
                    &mut memory,
                    &utxo,
                    &snapshot,
                    &candidate_ctx(HEIGHT + step, step as u8 + 1, 10),
                    &params,
                    budget,
                )
            });
            assert_eq!(selected.checked.len(), 1, "step {step}");
            assert_eq!(selected.checked[0].0.tx_id(), valid.tx_id.as_bytes());
            let (expected_calls, expected_reason) = if step % 2 == 0 {
                (2, "consensus_validation_failed")
            } else {
                (1, "cost_budget")
            };
            assert_eq!(calls, expected_calls, "step {step}");
            assert_eq!(
                reasons(&selected, failing.tx_id),
                [expected_reason],
                "step {step}"
            );
        }
        assert_eq!(memory.take_evictions(), vec![failing.tx_id]);
    }

    #[test]
    fn unavailable_inputs_and_budget_exclusions_do_not_count_towards_eviction() {
        let (utxo, failing, _) = failing_then_valid(1);
        let failing = failing[0].clone();
        // The input is gone: nothing validates it.
        let missing = MapUtxo::new(&[]);
        let snapshot = MempoolReadSnapshot::from_entries(vec![failing.clone()]);
        let params = ProtocolParams::mainnet_default();
        let mut memory = CandidateFailures::default();
        for step in 0..10 {
            let context = candidate_ctx(HEIGHT + step, step as u8 + 1, 10);
            select_remembering(
                &mut memory,
                &missing,
                &snapshot,
                &context,
                &params,
                u64::MAX,
            );
            // Too little cost left to try it.
            select_remembering(&mut memory, &utxo, &snapshot, &context, &params, 1);
        }
        assert!(memory.take_evictions().is_empty());
    }

    #[test]
    fn failed_validations_share_one_block_cost_and_known_failures_go_last() {
        let (utxo, failing, valid) = failing_then_valid(8);
        let mut entries = failing.clone();
        entries.push(valid.clone());
        let snapshot = MempoolReadSnapshot::from_entries(entries);
        let params = ProtocolParams {
            max_block_cost: 50_000,
            ..ProtocolParams::mainnet_default()
        };
        let minimum = INTERPRETER_INIT_COST + params.input_cost + params.output_cost;
        let mut memory = CandidateFailures::default();

        // First build: the budget stops validation after five failures; the
        // rest, including the ordinary transaction, wait for a later build.
        let (first, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 10),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 5);
        assert_eq!(first.suspects.len(), 5);
        assert!(first.checked.is_empty());
        assert!(first.failed_work >= params.max_block_cost);
        assert!(first.failed_work < params.max_block_cost + 2 * minimum);
        assert_eq!(reasons(&first, valid.tx_id), ["failed_work_budget"]);
        for deferred in &failing[5..] {
            assert_eq!(reasons(&first, deferred.tx_id), ["failed_work_budget"]);
        }
        assert!(memory.take_left_work(), "the engine asks for another build");

        // Next build on the same parent skips the five known failures and
        // reaches the ordinary transaction.
        let (second, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 20),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 4);
        assert_eq!(second.checked.len(), 1);
        assert_eq!(second.checked[0].0.tx_id(), valid.tx_id.as_bytes());
        assert!(!memory.take_left_work());

        // On the next parent the earlier failures are tried after it, so the
        // ordinary transaction is in the first build.
        let (third, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT + 1, 2, 30),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 6);
        assert_eq!(third.checked.len(), 1);
        assert_eq!(third.checked[0].0.tx_id(), valid.tx_id.as_bytes());
        assert!(third.failed_work < params.max_block_cost + 2 * minimum);
    }

    #[test]
    fn a_stop_at_the_remaining_cost_is_a_budget_exclusion_not_a_suspect() {
        let b = context_cost_box(HEIGHT + 1);
        let utxo = MapUtxo::new(std::slice::from_ref(&b));
        let tx = spend_tx(&b, 1_000_000_000, HEIGHT);
        let e = admitted_entry(&tx, &utxo, &ctx());
        let cost = e.cost;
        let snapshot = MempoolReadSnapshot::from_entries(vec![e.clone()]);

        // Well within the maximum block cost, but not within what is left:
        // the evaluation stops at the remaining cost instead of running to
        // completion and failing the fit check afterwards.
        let mainnet = ProtocolParams::mainnet_default();
        assert!(cost < mainnet.max_block_cost);
        let remaining = cost - 1;
        let (selected, calls) = validations(|| {
            select_remembering(
                &mut CandidateFailures::default(),
                &utxo,
                &snapshot,
                &ctx(),
                &mainnet,
                remaining,
            )
        });
        assert_eq!(calls, 1);
        assert!(selected.checked.is_empty());
        assert!(selected.suspects.is_empty());
        assert_eq!(reasons(&selected, e.tx_id), ["cost_budget"]);
        assert_eq!(
            selected.failed_work, 0,
            "the admission cost predicted the stop: its own budget"
        );
        assert_eq!(selected.predicted_stop_work, remaining);

        // The same stop when the admission cost said it fits: charged to the
        // failed-work budget, at most the remaining cost, so the evaluation
        // stopped there.
        let mut unpredicted = e.clone();
        unpredicted.cost = 1;
        let selected = select_remembering(
            &mut CandidateFailures::default(),
            &utxo,
            &MempoolReadSnapshot::from_entries(vec![unpredicted]),
            &ctx(),
            &mainnet,
            remaining,
        );
        assert!(selected.suspects.is_empty());
        assert_eq!(reasons(&selected, e.tx_id), ["cost_budget"]);
        assert!(
            selected.failed_work > 0 && selected.failed_work <= remaining,
            "stopped and charged at most the remaining cost: {}",
            selected.failed_work
        );
        assert_eq!(selected.predicted_stop_work, 0);

        // More than the maximum block cost, with even less left in the candidate.
        let params = ProtocolParams {
            max_block_cost: cost - 1,
            ..ProtocolParams::mainnet_default()
        };
        let mut memory = CandidateFailures::default();
        let (selected, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &ctx(), &params, cost - 2)
        });
        assert_eq!(calls, 1);
        assert!(selected.checked.is_empty());
        assert!(
            selected.suspects.is_empty(),
            "a fit decision is not a suspect"
        );
        assert_eq!(reasons(&selected, e.tx_id), ["cost_budget"]);
        assert_eq!(selected.failed_work, 0, "predicted by the admission cost");

        // While no more cost remains, later builds on the parent skip it.
        let (again, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &ctx(), &params, cost - 2)
        });
        assert_eq!(calls, 0);
        assert_eq!(reasons(&again, e.tx_id), ["cost_budget"]);
        assert!(memory.take_evictions().is_empty());

        // Given the whole maximum block cost, exceeding it is a failure.
        let unbounded = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &snapshot,
            &ctx(),
            &params,
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap();
        assert_eq!(unbounded.suspects, vec![e.tx_id]);
        assert_eq!(
            reasons(&unbounded, e.tx_id),
            ["consensus_validation_failed"]
        );
    }

    fn height_expr() -> Expr {
        Expr::Op(IrNode {
            opcode: 0xA3,
            payload: Payload::Zero,
        })
    }

    fn binary_expr(opcode: u8, left: Expr, right: Expr) -> Expr {
        Expr::Op(IrNode {
            opcode,
            payload: Payload::Two(Box::new(left), Box::new(right)),
        })
    }

    /// `HEIGHT == HEIGHT && ...` with `terms` comparisons: true, at a cost
    /// that grows with `terms`.
    fn slow_true(terms: usize) -> Expr {
        let comparison = || binary_expr(0x93, height_expr(), height_expr());
        (1..terms).fold(comparison(), |slow, _| {
            binary_expr(0xED, comparison(), slow)
        })
    }

    /// `CONTEXT.minerPubKey == G`
    fn miner_key_is_generator() -> Expr {
        binary_expr(
            0x93,
            Expr::Op(IrNode {
                opcode: 0xAC,
                payload: Payload::Zero,
            }),
            Expr::Const {
                tpe: SigmaType::coll(SigmaType::SByte),
                val: SigmaValue::Coll(ergo_ser::sigma_value::CollValue::Bytes(
                    ergo_ser::sigma_value::SECP256K1_GENERATOR.to_vec(),
                )),
            },
        )
    }

    /// A box guarded by `sigmaProp(condition)`, distinct for each `seed`.
    fn script_box(seed: u16, condition: Expr) -> ErgoBox {
        let mut tree = trivial_tree();
        tree.body = Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(Box::new(condition)),
        });
        let mut transaction_id = [0xA5u8; 32];
        transaction_id[..2].copy_from_slice(&seed.to_be_bytes());
        ErgoBox {
            candidate: ErgoBoxCandidate::new(
                1_000_000_000,
                tree,
                HEIGHT,
                vec![],
                AdditionalRegisters::empty(),
            )
            .unwrap(),
            transaction_id: ModifierId::from_bytes(transaction_id),
            index: 0,
        }
    }

    fn spend_admitted(b: &ErgoBox, utxo: &MapUtxo) -> Entry {
        admitted_entry(&spend_tx(b, 1_000_000_000, HEIGHT), utxo, &mempool_ctx())
    }

    fn selected_ids(selected: &Selected) -> Vec<Digest32> {
        selected
            .checked
            .iter()
            .map(|(checked, _)| Digest32::from_bytes(*checked.tx_id()))
            .collect()
    }

    /// A small valid transaction S, then T1 and T2, cheap under the mempool's
    /// predicted context (the generator point as miner key) but over the
    /// remaining cost under the candidate context, then an ordinary V. Both
    /// stops are charged to the failed-work budget, which V then finds spent,
    /// so the build notes that it left work and one refresh on the same parent
    /// reaches V. These are stops the admission cost did not predict, so at the
    /// next height T1 and T2 go after other work and V is in the first build;
    /// the candidate is then full before T1 and T2, so the height after puts
    /// them back in their usual place and needs one refresh again.
    #[test]
    fn unpredicted_cost_stops_go_after_other_work_at_the_next_height() {
        let s_box = script_box(1, binary_expr(0x93, height_expr(), height_expr()));
        let t_boxes: Vec<_> = (2..=3)
            .map(|seed| {
                script_box(
                    seed,
                    binary_expr(0xEC, miner_key_is_generator(), slow_true(64)),
                )
            })
            .collect();
        let v_box = script_box(4, binary_expr(0x93, height_expr(), height_expr()));
        let mut boxes = vec![s_box.clone(), v_box.clone()];
        boxes.extend(t_boxes.iter().cloned());
        let utxo = MapUtxo::new(&boxes);
        let s = spend_admitted(&s_box, &utxo);
        let t: Vec<_> = t_boxes.iter().map(|b| spend_admitted(b, &utxo)).collect();
        let v = spend_admitted(&v_box, &utxo);
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            s.clone(),
            t[0].clone(),
            t[1].clone(),
            v.clone(),
        ]);

        // What remains after S is exactly T's admission cost: admission says
        // each T fits, and V fits too.
        let remaining = t[0].cost;
        assert!(v.cost <= remaining);
        // Two stops at the remaining cost spend the failed-work budget.
        let params = ProtocolParams {
            max_block_cost: remaining + 1,
            ..ProtocolParams::mainnet_default()
        };
        let budget = s.cost + remaining;
        let mut memory = CandidateFailures::default();
        for step in 0..3 {
            let context = |timestamp| candidate_ctx(HEIGHT + step, step as u8 + 1, timestamp);
            let (first, calls) = validations(|| {
                select_remembering(&mut memory, &utxo, &snapshot, &context(10), &params, budget)
            });
            assert!(first.suspects.is_empty(), "step {step}");
            if step % 2 == 1 {
                // T1 and T2 go last; the candidate is full before them.
                assert_eq!(calls, 2, "step {step}");
                assert_eq!(selected_ids(&first), vec![s.tx_id, v.tx_id], "step {step}");
                assert!(!memory.take_left_work(), "step {step}");
                continue;
            }
            // Usual place: the stops spend the budget before V.
            assert_eq!(calls, 3, "step {step}");
            assert_eq!(selected_ids(&first), vec![s.tx_id], "step {step}");
            for stopped in &t {
                assert_eq!(reasons(&first, stopped.tx_id), ["cost_budget"]);
            }
            assert_eq!(reasons(&first, v.tx_id), ["failed_work_budget"]);
            assert!(memory.take_left_work(), "step {step}");

            // The refresh skips the remembered stops and reaches V.
            let (refresh, calls) = validations(|| {
                select_remembering(&mut memory, &utxo, &snapshot, &context(20), &params, budget)
            });
            assert_eq!(calls, 2, "step {step}");
            assert_eq!(
                selected_ids(&refresh),
                vec![s.tx_id, v.tx_id],
                "step {step}"
            );
            for stopped in &t {
                assert_eq!(reasons(&refresh, stopped.tx_id), ["cost_budget"]);
            }
            assert!(!memory.take_left_work(), "step {step}");
        }
        assert!(
            memory.take_evictions().is_empty(),
            "stops below the mempool's cost limit are never evicted"
        );
    }

    /// A congested pool: the candidate is nearly full, many valid
    /// transactions after it need more than remains (their admission cost
    /// says so), and a small transaction at the end fits. Those stops do not
    /// spend the failed-work budget. They have a budget of their own; once it
    /// is spent the rest are left out without validation, while the small
    /// transaction, whose admission cost fits, is still validated and
    /// selected.
    #[test]
    fn predicted_cost_stops_have_their_own_budget() {
        const LARGE: u16 = 40;
        let filler_box = script_box(0, binary_expr(0x93, height_expr(), height_expr()));
        let large_boxes: Vec<_> = (1..=LARGE)
            .map(|seed| script_box(seed, slow_true(64)))
            .collect();
        let small_box = script_box(LARGE + 1, binary_expr(0x93, height_expr(), height_expr()));
        let mut boxes = vec![filler_box.clone(), small_box.clone()];
        boxes.extend(large_boxes.iter().cloned());
        let utxo = MapUtxo::new(&boxes);
        let filler = spend_admitted(&filler_box, &utxo);
        let large: Vec<_> = large_boxes
            .iter()
            .map(|b| spend_admitted(b, &utxo))
            .collect();
        let small = spend_admitted(&small_box, &utxo);
        let mut entries = vec![filler.clone()];
        entries.extend(large.iter().cloned());
        entries.push(small.clone());
        let snapshot = MempoolReadSnapshot::from_entries(entries);

        let remaining = small.cost;
        assert!(large.iter().all(|e| e.cost > remaining));
        // Each stop ends at the remaining cost, so ten of them spend the
        // budget for predicted stops.
        let stops = 10;
        let params = ProtocolParams {
            max_block_cost: stops * remaining,
            ..ProtocolParams::mainnet_default()
        };
        let mut memory = CandidateFailures::default();
        let (selected, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 10),
                &params,
                filler.cost + remaining,
            )
        });
        assert_eq!(calls, 2 + stops as usize, "filler, small and the budget");
        assert_eq!(selected_ids(&selected), vec![filler.tx_id, small.tx_id]);
        assert_eq!(selected.failed_work, 0);
        assert_eq!(selected.predicted_stop_work, params.max_block_cost);
        for stopped in &large {
            assert_eq!(reasons(&selected, stopped.tx_id), ["cost_budget"]);
        }
        assert!(selected.suspects.is_empty());
        assert!(
            memory.take_left_work(),
            "a later build skips the remembered stops and reaches the rest"
        );
    }

    /// The budget for predicted stops is spent by transactions that need more
    /// than remains, and X after them has an admission cost over the
    /// remaining cost too, so the build leaves it out without validating it.
    /// Under the candidate context X takes a cheaper branch and fits. The
    /// build notes the left work; the refresh on the same parent skips the
    /// remembered stops and includes X.
    #[test]
    fn a_transaction_left_out_by_the_predicted_stop_budget_is_reached_by_a_refresh() {
        const LARGE: u16 = 10;
        let filler_box = script_box(0, binary_expr(0x93, height_expr(), height_expr()));
        let large_boxes: Vec<_> = (1..=LARGE)
            .map(|seed| script_box(seed, slow_true(64)))
            .collect();
        let x_box = context_cost_box(HEIGHT + 1);
        let mut boxes = vec![filler_box.clone(), x_box.clone()];
        boxes.extend(large_boxes.iter().cloned());
        let utxo = MapUtxo::new(&boxes);
        let filler = spend_admitted(&filler_box, &utxo);
        let large: Vec<_> = large_boxes
            .iter()
            .map(|b| spend_admitted(b, &utxo))
            .collect();
        let x_tx = spend_tx(&x_box, 1_000_000_000, HEIGHT);
        let x = admitted_entry(&x_tx, &utxo, &ctx());
        let context = |timestamp| candidate_ctx(HEIGHT + 1, 1, timestamp);
        let remaining = admitted_entry(&x_tx, &utxo, &context(10)).cost;
        assert!(x.cost > remaining, "admission predicts a stop");
        assert!(large.iter().all(|e| e.cost > remaining));
        let mut entries = vec![filler.clone()];
        entries.extend(large.iter().cloned());
        entries.push(x.clone());
        let snapshot = MempoolReadSnapshot::from_entries(entries);
        // Each stop ends at the remaining cost, so the large ones spend the
        // budget for predicted stops.
        let params = ProtocolParams {
            max_block_cost: u64::from(LARGE) * remaining,
            ..ProtocolParams::mainnet_default()
        };
        let budget = filler.cost + remaining;
        let mut memory = CandidateFailures::default();
        let (first, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &context(10), &params, budget)
        });
        assert_eq!(calls, 1 + usize::from(LARGE), "X is not validated");
        assert_eq!(selected_ids(&first), vec![filler.tx_id]);
        assert_eq!(first.predicted_stop_work, params.max_block_cost);
        assert_eq!(reasons(&first, x.tx_id), ["cost_budget"]);
        assert!(memory.take_left_work(), "the engine asks for a refresh");

        let (refresh, calls) = validations(|| {
            select_remembering(&mut memory, &utxo, &snapshot, &context(20), &params, budget)
        });
        assert_eq!(calls, 2, "the filler and X; the stops are remembered");
        assert_eq!(selected_ids(&refresh), vec![filler.tx_id, x.tx_id]);
        for stopped in &large {
            assert_eq!(reasons(&refresh, stopped.tx_id), ["cost_budget"]);
        }
        assert!(!memory.take_left_work());
    }

    /// Production budgets: the candidate's cost budget is below the maximum
    /// block cost, so every cost-limit hit is a stop. T is cheap under the
    /// mempool's predicted context but needs more than any candidate under
    /// the candidate context. Its stops are not predicted by its admission
    /// cost and come at a remaining cost above the mempool's per-transaction
    /// cost limit, so they count towards eviction without making it a
    /// suspect; V is selected at every height.
    #[test]
    fn a_transaction_over_the_tx_cost_limit_in_candidates_is_evicted() {
        use crate::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
        fn balanced_true(depth: u32) -> Expr {
            if depth == 0 {
                binary_expr(0x93, height_expr(), height_expr())
            } else {
                binary_expr(0xED, balanced_true(depth - 1), balanced_true(depth - 1))
            }
        }
        let t_box = script_box(
            1,
            binary_expr(0xEC, miner_key_is_generator(), balanced_true(12)),
        );
        let v_box = script_box(2, binary_expr(0x93, height_expr(), height_expr()));
        let utxo = MapUtxo::new(&[t_box.clone(), v_box.clone()]);
        let t = spend_admitted(&t_box, &utxo);
        let v = spend_admitted(&v_box, &utxo);
        let candidate_cost = select_user_txs(
            &mut CandidateOverlay::new(&utxo),
            &MempoolReadSnapshot::from_entries(vec![t.clone()]),
            &candidate_ctx(HEIGHT, 1, 10),
            &ProtocolParams::mainnet_default(),
            &[],
            u64::MAX,
            u64::MAX,
            None,
        )
        .unwrap()
        .total_cost;

        // Mainnet's shape: no candidate can hold T, the cost budget keeps a
        // sixteenth of the maximum block cost back, and the mempool's limit
        // is 49/80 of the maximum block cost (4.9M of 8.0M).
        let params = ProtocolParams {
            max_block_cost: candidate_cost - 1,
            ..ProtocolParams::mainnet_default()
        };
        let cost_budget = params.max_block_cost - params.max_block_cost / 16;
        let tx_cost_limit = params.max_block_cost * 49 / 80;
        assert!(t.cost <= tx_cost_limit, "the mempool admitted T");
        assert!(
            cost_budget - v.cost >= tx_cost_limit,
            "T still reaches the limit after V"
        );
        let snapshot = MempoolReadSnapshot::from_entries(vec![t.clone(), v.clone()]);
        let mut memory = CandidateFailures::with_tx_cost_limit(tx_cost_limit);
        for step in 0..CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            assert!(memory.take_evictions().is_empty(), "step {step}");
            let selected = select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT + step, step as u8 + 1, 10),
                &params,
                cost_budget,
            );
            assert_eq!(selected_ids(&selected), vec![v.tx_id], "step {step}");
            assert_eq!(reasons(&selected, t.tx_id), ["cost_budget"], "step {step}");
            assert!(selected.suspects.is_empty(), "not invalid at the tip");
        }
        assert_eq!(memory.take_evictions(), vec![t.tx_id]);

        // Without a known limit the same stops never count.
        let mut memory = CandidateFailures::default();
        for step in 0..2 * CANDIDATE_FAILURE_EVICTION_HEIGHTS {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT + step, step as u8 + 1, 10),
                &params,
                cost_budget,
            );
        }
        assert!(memory.take_evictions().is_empty());
    }

    /// A private transaction, and a pooled ancestor planned with it, keep
    /// their place ahead of public work when a remembered failure would put
    /// them last, as requirements do.
    #[test]
    fn the_private_lane_keeps_its_place_when_demoted() {
        let select = |memory: &mut CandidateFailures,
                      utxo: &MapUtxo,
                      public: Vec<Entry>,
                      private: &[Entry]| {
            select_user_txs_with_policy_cancellable(
                &mut CandidateOverlay::new(utxo),
                &MempoolReadSnapshot::from_entries(public),
                &candidate_ctx(HEIGHT + 1, 2, 10),
                &ProtocolParams::mainnet_default(),
                &[],
                u64::MAX,
                u64::MAX,
                None,
                private,
                &BlockPolicy::default(),
                Some(SelectionMemory {
                    failures: memory,
                    whole_budget: true,
                }),
                &|| false,
            )
            .unwrap()
        };
        let failed_at_previous_height = |ids: &[Digest32]| {
            let mut memory = CandidateFailures::default();
            memory.begin(&candidate_ctx(HEIGHT, 1, 10));
            for id in ids {
                memory.record_failure(*id);
            }
            memory
        };

        // A private transaction and a public one with a higher fee spend the
        // same box.
        let input = box_at(1_000_000_000, HEIGHT, 0x11);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let private = spend_tx(&input, 1_000_000_000, HEIGHT);
        let mut public = private.clone();
        public.output_candidates[0].creation_height = HEIGHT - 1;
        let private = policy_entry(&private, 0);
        let public = policy_entry(&public, 1_000_000);
        let mut memory = failed_at_previous_height(&[private.tx_id]);
        let selected = select(
            &mut memory,
            &utxo,
            vec![public.clone()],
            std::slice::from_ref(&private),
        );
        assert_eq!(selected_ids(&selected), vec![private.tx_id]);
        assert_eq!(reasons(&selected, public.tx_id), ["input_conflict"]);

        // A private transaction spending the output of a pooled parent.
        let input = box_at(1_000_000_000, HEIGHT, 0x12);
        let utxo = MapUtxo::new(std::slice::from_ref(&input));
        let parent_tx = spend_tx(&input, 1_000_000_000, HEIGHT);
        let parent = policy_entry(&parent_tx, 0);
        let parent_output = ErgoBox {
            candidate: parent_tx.output_candidates[0].clone(),
            transaction_id: ModifierId::from_bytes(*parent.tx_id.as_bytes()),
            index: 0,
        };
        let child = policy_entry(&spend_tx(&parent_output, 1_000_000_000, HEIGHT), 0);
        let mut memory = failed_at_previous_height(&[parent.tx_id]);
        let selected = select(
            &mut memory,
            &utxo,
            vec![parent.clone()],
            std::slice::from_ref(&child),
        );
        assert_eq!(selected_ids(&selected), vec![parent.tx_id, child.tx_id]);
    }

    /// A transaction that does not fit an otherwise empty candidate goes after
    /// other work at the next height only when the selection had the whole
    /// user budget. When storage rent or prioritized transactions took a
    /// share, it may fit the next candidate in its usual place.
    #[test]
    fn an_oversize_stop_goes_last_only_with_the_whole_user_budget() {
        let large_box = script_box(1, slow_true(64));
        let utxo = MapUtxo::new(std::slice::from_ref(&large_box));
        let large = spend_admitted(&large_box, &utxo);
        let snapshot = MempoolReadSnapshot::from_entries(vec![large.clone()]);
        let params = ProtocolParams::mainnet_default();
        for whole_budget in [false, true] {
            let mut memory = CandidateFailures::default();
            let selected = select_with_memory(
                &mut memory,
                whole_budget,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 10),
                &params,
                large.cost - 1,
            );
            assert_eq!(reasons(&selected, large.tx_id), ["cost_budget"]);
            assert!(selected.suspects.is_empty());
            assert_eq!(selected.failed_work, 0, "the admission cost predicted it");
            assert!(selected.predicted_stop_work > 0);
            memory.begin(&candidate_ctx(HEIGHT + 1, 2, 10));
            assert_eq!(memory.demoted(&large.tx_id), whole_budget);
        }
    }

    /// Once the failed-work budget is spent, only script validation is left
    /// for later builds: a transaction whose input nothing can supply is still
    /// reported as a suspect with its own reason.
    #[test]
    fn a_spent_failed_work_budget_still_reports_unavailable_inputs() {
        let (utxo, failing, valid) = failing_then_valid(8);
        let missing = box_at(1_000_000_000, HEIGHT, 0xEE);
        let orphan = wire_entry(&spend_tx(&missing, 1_000_000_000, HEIGHT), 0, 0xEF);
        let mut entries = failing;
        entries.push(orphan.clone());
        entries.push(valid.clone());
        let snapshot = MempoolReadSnapshot::from_entries(entries);
        let params = ProtocolParams {
            max_block_cost: 50_000,
            ..ProtocolParams::mainnet_default()
        };
        let selected = select_remembering(
            &mut CandidateFailures::default(),
            &utxo,
            &snapshot,
            &candidate_ctx(HEIGHT, 1, 10),
            &params,
            u64::MAX,
        );
        assert!(selected.failed_work >= params.max_block_cost);
        assert_eq!(reasons(&selected, valid.tx_id), ["failed_work_budget"]);
        assert_eq!(reasons(&selected, orphan.tx_id), ["input_unavailable"]);
        assert!(selected.suspects.contains(&orphan.tx_id));
    }

    /// A public transaction whose pooled parent failed at the previous height
    /// goes after other work with that parent, so when the parent now passes
    /// both are in the candidate.
    #[test]
    fn a_demoted_parent_takes_its_public_children_with_it() {
        let input = box_at(1_000_000_000, HEIGHT, 0x13);
        let independent_input = box_at(1_000_000_000, HEIGHT, 0x14);
        let utxo = MapUtxo::new(&[input.clone(), independent_input.clone()]);
        let parent_tx = spend_tx(&input, 1_000_000_000, HEIGHT);
        let parent = policy_entry(&parent_tx, 0);
        let parent_output = ErgoBox {
            candidate: parent_tx.output_candidates[0].clone(),
            transaction_id: ModifierId::from_bytes(*parent.tx_id.as_bytes()),
            index: 0,
        };
        let child = policy_entry(&spend_tx(&parent_output, 1_000_000_000, HEIGHT), 0);
        let independent = policy_entry(&spend_tx(&independent_input, 1_000_000_000, HEIGHT), 0);
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            parent.clone(),
            child.clone(),
            independent.clone(),
        ]);
        let mut memory = CandidateFailures::default();
        memory.begin(&candidate_ctx(HEIGHT, 1, 10));
        memory.record_failure(parent.tx_id);

        let selected = select_remembering(
            &mut memory,
            &utxo,
            &snapshot,
            &candidate_ctx(HEIGHT + 1, 2, 10),
            &ProtocolParams::mainnet_default(),
            u64::MAX,
        );
        assert_eq!(
            selected_ids(&selected),
            vec![independent.tx_id, parent.tx_id, child.tx_id]
        );
        assert!(selected.excluded.is_empty(), "{:?}", selected.excluded);
    }

    /// A public transaction that only reads a demoted parent's output as a
    /// data input also goes after other work with the parent, so both are in
    /// the candidate, the parent first.
    #[test]
    fn a_demoted_parent_takes_its_public_data_input_readers_with_it() {
        let input = box_at(1_000_000_000, HEIGHT, 0x15);
        let reader_input = box_at(1_000_000_000, HEIGHT, 0x16);
        let independent_input = box_at(1_000_000_000, HEIGHT, 0x17);
        let utxo = MapUtxo::new(&[
            input.clone(),
            reader_input.clone(),
            independent_input.clone(),
        ]);
        let parent_tx = spend_tx(&input, 1_000_000_000, HEIGHT);
        let parent = policy_entry(&parent_tx, 0);
        let parent_output = ErgoBox {
            candidate: parent_tx.output_candidates[0].clone(),
            transaction_id: ModifierId::from_bytes(*parent.tx_id.as_bytes()),
            index: 0,
        };
        let reader = policy_entry(
            &spend_tx_with_data_input(&reader_input, &parent_output, 1_000_000_000, HEIGHT),
            0,
        );
        assert!(reader.parents_in_pool.is_empty());
        assert!(!reader.inputs.iter().any(|id| parent.outputs.contains(id)));
        let independent = policy_entry(&spend_tx(&independent_input, 1_000_000_000, HEIGHT), 0);
        let snapshot = MempoolReadSnapshot::from_entries(vec![
            parent.clone(),
            reader.clone(),
            independent.clone(),
        ]);
        let mut memory = CandidateFailures::default();
        memory.begin(&candidate_ctx(HEIGHT, 1, 10));
        memory.record_failure(parent.tx_id);

        let selected = select_remembering(
            &mut memory,
            &utxo,
            &snapshot,
            &candidate_ctx(HEIGHT + 1, 2, 10),
            &ProtocolParams::mainnet_default(),
            u64::MAX,
        );
        assert_eq!(
            selected_ids(&selected),
            vec![independent.tx_id, parent.tx_id, reader.tx_id]
        );
        assert!(selected.excluded.is_empty(), "{:?}", selected.excluded);
    }

    /// The per-parent memory is full of results for transactions that left
    /// the pool. The selection drops them, keeps its own results, and the
    /// next build on the parent reaches further down the order. A selection
    /// that could keep none of its new results does not ask for another build
    /// (see `CandidateFailures::take_left_work`).
    #[test]
    fn a_full_memory_makes_room_so_left_work_is_reached() {
        use crate::candidate_failures::MAX_REMEMBERED_TRANSACTIONS;
        let (utxo, failing, valid) = failing_then_valid(8);
        let mut entries = failing;
        entries.push(valid.clone());
        let snapshot = MempoolReadSnapshot::from_entries(entries);
        let params = ProtocolParams {
            max_block_cost: 50_000,
            ..ProtocolParams::mainnet_default()
        };
        let mut memory = CandidateFailures::default();
        memory.begin(&candidate_ctx(HEIGHT, 1, 10));
        for n in 0..MAX_REMEMBERED_TRANSACTIONS as u32 {
            let mut bytes = [0xAB; 32];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            memory.record_failure(Digest32::from_bytes(bytes));
        }

        let (first, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 20),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 5);
        assert_eq!(reasons(&first, valid.tx_id), ["failed_work_budget"]);
        assert!(memory.take_left_work(), "the next build can reach new work");

        let (second, calls) = validations(|| {
            select_remembering(
                &mut memory,
                &utxo,
                &snapshot,
                &candidate_ctx(HEIGHT, 1, 30),
                &params,
                u64::MAX,
            )
        });
        assert_eq!(calls, 4);
        assert_eq!(selected_ids(&second), vec![valid.tx_id]);
        assert!(!memory.take_left_work());
    }
}
