use ergo_crypto::merkle::{extension_root, transactions_root};
use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_ser::block_transactions::BlockTransactions;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::extension::Extension;
use ergo_sigma::policy::ScriptPolicyScope;
use rayon::prelude::*;

use crate::context::{TransactionContext, UtxoView};
use crate::error::ValidationError;
use crate::header::CheckedHeader;
use crate::tx::{validate_transaction_in_block, CheckedTransaction};

use super::extension::validate_extension_structural_active;
use super::fork_vote::validate_fork_vote;
use super::interlinks::validate_interlinks_with_context;
use super::layering::{build_tx_layers, TxLayerInput, TxLayerResult, TxLayerSuccess};
use super::overlay::BlockUtxoOverlay;
use super::shared_boxes::SharedBoxValues;
use super::size::check_block_transactions_size;
use super::{BlockValidationContext, BlockValidationError, CheckedBlock};

/// Number of headers the evaluator must expose as `CONTEXT.headers` while
/// validating a block: **9**, not 10.
///
/// Scala `ErgoStateContext.process(header, ext)` stores
/// `newHeaders = header +: lastHeaders.take(LastHeadersInContext - 1)` (10
/// entries, block-under-validation first), then splits it:
/// `sigmaPreHeader = lastHeaders.head` (the block being validated) and
/// `sigmaLastHeaders = lastHeaders.drop(1)` — the remaining 9 ancestors.
/// `CONTEXT.headers(9)` therefore throws
/// `ArrayIndexOutOfBoundsException` and Scala rejects the block.
///
/// The candidate / mempool surface reaches the same nine by another route:
/// `UpcomingStateContext` exposes its whole `lastHeaders` as
/// `sigmaLastHeaders` (the block being built travels separately in
/// `predictedHeader`), and since Scala `681a1842d` (in 6.0.7) `upcoming` and
/// `simplifiedUpcoming` build it from `lastHeaders.take(LastHeadersInContext -
/// 1)`. Before that commit it held all 10. Candidate construction and mempool
/// admission therefore pass the newest
/// [`UPCOMING_LAST_HEADERS`](crate::UPCOMING_LAST_HEADERS) (9). Divergence here is consensus-critical in
/// both directions (`CONTEXT.headers.size` is script-observable): live
/// mainnet incident 2026-08-17/18, heights 1,853,462–1,853,480, where this
/// node accepted 15 poisoned blocks Scala rejected via `headers(9)`
/// fallback scripts (oracle vectors under
/// `test-vectors/mainnet/context_headers_1853478/`).
const HEADERS_IN_BLOCK_SCRIPT_CONTEXT: usize = 9;

/// Extract the evaluator-visible header window from the caller-supplied
/// context window. Callers pass up to 10 tip-first headers starting at the
/// block's parent; only the first
/// [`HEADERS_IN_BLOCK_SCRIPT_CONTEXT`] reach `CONTEXT.headers`.
fn eval_last_headers(ctx_window: &[CheckedHeader]) -> Vec<ergo_ser::header::Header> {
    ctx_window
        .iter()
        .take(HEADERS_IN_BLOCK_SCRIPT_CONTEXT)
        .map(|ch| ch.header().clone())
        .collect()
}

/// Validate a full block: section linkage + tx root + ext root + all txs.
///
/// The header is accepted as a [`CheckedHeader`], constructed either via
/// `validate_header()` (during header sync) or `from_persisted_parts()`
/// (during block processing). PoW/difficulty validation is NOT repeated here.
///
/// Returns a [`CheckedBlock`] whose header and transactions are bound
/// together — state application via `StateStore::apply_block` derives
/// height/header_id/state_root from the embedded header, closing the old
/// hole where caller-supplied height could drift from the validated
/// header.
#[tracing::instrument(
    name = "validate_block",
    level = "debug",
    skip_all,
    fields(
        height = checked_header.height(),
        header_id = %hex::encode(checked_header.header_id()),
        n_txs = block_transactions.transactions.len(),
    ),
)]
// Sequential variant retained for differential / regression
// testing against the parallel path. Production uses
// `validate_full_block_parallel` from `ergo-sync::block_proc`;
// gating this behind `test-helpers` keeps the public surface
// narrow without losing cross-validation coverage in the test
// crates.
#[cfg(any(test, feature = "test-helpers"))]
pub fn validate_full_block(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
) -> Result<CheckedBlock, BlockValidationError> {
    validate_full_block_with_costs(checked_header, block_transactions, extension, ctx)
        .map(|(block, _)| block)
}

/// Sequential validation with observed per-transaction block costs for conformance tests.
#[cfg(any(test, feature = "test-helpers"))]
pub fn validate_full_block_with_costs(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
) -> Result<(CheckedBlock, Vec<(usize, u64)>), BlockValidationError> {
    validate_full_block_sequential_impl(checked_header, block_transactions, extension, ctx)
}

// Also used by the parallel path only when block-unit truncation can hide a
// per-input JIT limit failure.
fn validate_full_block_sequential_impl(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
) -> Result<(CheckedBlock, Vec<(usize, u64)>), BlockValidationError> {
    // Consensus evaluation: no local script policy, whatever this thread has
    // entered further up.
    let _consensus = ScriptPolicyScope::consensus();
    let mut costs = Vec::new();
    let header = checked_header.header();
    let header_id = checked_header.header_id();

    // Checkpoint enforcement (matches Scala mainnet.conf ergo.node.checkpoint).
    // At exactly the configured height, the observed header_id MUST equal
    // the configured block_id — this is the single point of trust that
    // protects every block below the checkpoint from a chain-switch attack.
    let skip_scripts = match ctx.script_validation_checkpoint {
        Some((ckpt_h, ckpt_id)) => {
            if header.height == ckpt_h && header_id != &ckpt_id {
                return Err(BlockValidationError::CheckpointMismatch {
                    height: ckpt_h,
                    expected: ckpt_id,
                    got: *header_id,
                });
            }
            header.height <= ckpt_h
        }
        None => false,
    };

    // 2. Section-to-header linkage
    if block_transactions.header_id.as_bytes() != header_id {
        return Err(BlockValidationError::SectionIdMismatch {
            section: "BlockTransactions",
            expected: *header_id,
            got: *block_transactions.header_id.as_bytes(),
        });
    }
    if extension.header_id.as_bytes() != header_id {
        return Err(BlockValidationError::SectionIdMismatch {
            section: "Extension",
            expected: *header_id,
            got: *extension.header_id.as_bytes(),
        });
    }

    // 2.5. Header vote-known check (Scala rule 215). Fires only on
    // epoch-start headers; off-epoch headers no-op. Skipped entirely
    // when an activated soft-fork has disabled the rule
    // (`ctx.votes_unknown_rule_disabled`) — mainnet did so at v6.0.
    // Block-level because `voting_length` is a chain config carried on
    // the validation context. Wired into
    // `validate_full_block_parallel_impl` too — keep both paths in sync.
    crate::header::check_votes_known_active(
        header,
        ctx.voting_length,
        ctx.votes_unknown_rule_disabled,
    )
    .map_err(BlockValidationError::Header)?;

    // 2.6. Fork-vote prohibited-window check (Scala rule 407).
    // No-op when no soft-fork is in progress (ctx.soft_fork_state
    // is None) OR when the header doesn't cast a SoftFork vote.
    if ctx.is_rule_active(407) {
        validate_fork_vote(header, ctx.soft_fork_state.as_ref())?;
    }

    // 3. Transactions root
    let txs = &block_transactions.transactions;
    let mut tx_ids: Vec<Vec<u8>> = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let bts = ergo_ser::transaction::bytes_to_sign(tx).map_err(|e| {
            BlockValidationError::Transaction {
                index: i,
                error: ValidationError::Deserialization(format!("bytes_to_sign: {e}")),
            }
        })?;
        tx_ids.push(ergo_crypto::autolykos::common::blake2b256(&bts).to_vec());
    }
    let tx_id_refs: Vec<&[u8]> = tx_ids.iter().map(|id| id.as_slice()).collect();

    let witness_data: Vec<Vec<u8>>;
    let witness_refs: Option<Vec<&[u8]>> = if header.commits_to_witnesses() {
        witness_data = txs
            .iter()
            .map(|tx| {
                let mut all_proofs = Vec::new();
                for input in &tx.inputs {
                    all_proofs.extend_from_slice(&input.spending_proof.proof);
                }
                let hash = ergo_crypto::autolykos::common::blake2b256(&all_proofs);
                hash[1..].to_vec() // 31 bytes: drop first byte
            })
            .collect();
        let refs: Vec<&[u8]> = witness_data.iter().map(|w| w.as_slice()).collect();
        Some(refs)
    } else {
        None
    };

    let computed_tx_root = transactions_root(&tx_id_refs, witness_refs.as_deref());
    if computed_tx_root != *header.transactions_root.as_bytes() {
        return Err(BlockValidationError::TransactionsRootMismatch {
            expected: *header.transactions_root.as_bytes(),
            computed: computed_tx_root,
        });
    }

    // 4. Extension root
    let ext_fields: Vec<(&[u8], &[u8])> = extension
        .fields
        .iter()
        .map(|f| (f.key.as_slice(), f.value.as_slice()))
        .collect();
    let computed_ext_root = extension_root(&ext_fields);
    if computed_ext_root != *header.extension_root.as_bytes() {
        return Err(BlockValidationError::ExtensionRootMismatch {
            expected: *header.extension_root.as_bytes(),
            computed: computed_ext_root,
        });
    }

    // 4a. Structural extension checks (rules 400, 404, 405, 406).
    // Runs AFTER the merkle-root recompute so an adversarial unbound
    // extension can't force the O(N²) duplicate scan as a DoS — the
    // root match cryptographically binds the extension to the header
    // before we walk its fields.
    validate_extension_structural_active(extension, header.height, |id| ctx.is_rule_active(id))?;

    // 4a.5. Interlink validation (rules 401, 402). Skipped when the
    // parent extension isn't on the context — that's Scala's
    // `exIlUnableToValidate` recoverable path. Production callers
    // wire `parent_extension` from the store for the consensus-path
    // enforcement; pre-NiPoPoW or genesis paths pass `None`.
    validate_interlinks_with_context(
        extension,
        header,
        Some(ctx.parent.header()),
        ctx.parent_extension,
        |id| ctx.is_rule_active(id),
    )?;

    // 4b. Block-transactions section size (rule 306).
    // Same defensive ordering as 4a: runs AFTER the transactions
    // root recompute so an unbound oversized payload can't force
    // the re-serialize work as a DoS vector. Mirrors Scala's order
    // at `ErgoStateContext.appendFullBlock:308-310` (extension
    // validation → block-tx-size → ex-size).
    if ctx.is_rule_active(306) {
        check_block_transactions_size(
            block_transactions,
            header.version,
            ctx.params
                .block_rule_inputs
                .as_ref()
                .map_or(Some(ctx.rule_306_max_block_size), |parent| {
                    parent.max_block_size
                })
                .ok_or(BlockValidationError::MissingProtocolParameter { id: 3 })?,
        )?;
    }

    // 5. Per-tx validation with intra-block UTXO overlay
    // Scala-parity header window: only the first 9 ancestors reach the
    // evaluator (`sigmaLastHeaders = lastHeaders.drop(1)`); see
    // `HEADERS_IN_BLOCK_SCRIPT_CONTEXT`.
    let raw_last_headers: Vec<ergo_ser::header::Header> = eval_last_headers(ctx.last_headers);
    let tx_ctx = TransactionContext {
        height: header.height,
        miner_pubkey: *header.solution.pk().as_bytes(),
        pre_header_timestamp: header.timestamp,
        // Scala derives this from the target block's parameters
        // (`ErgoContext.activatedScriptVersion = stateContext.blockVersion - 1`,
        // `ErgoStateContext.blockVersion = currentParameters.blockVersion`).
        // `exBlockVersion` ties those parameters to `header.version` only at
        // epoch starts, so a mid-epoch header's version is not a substitute.
        activated_script_version: crate::voting::derive_activated_script_version(
            ctx.params.block_version,
        ),
        pre_header_version: header.version,
        pre_header_parent_id: *header.parent_id.as_bytes(),
        pre_header_n_bits: header.n_bits as u64,
        pre_header_votes: header.votes.into(),
    };

    let mut overlay = BlockUtxoOverlay::new(ctx.utxo, txs);
    let shared = if skip_scripts {
        SharedBoxValues::default()
    } else {
        overlay.shared_box_values(txs)
    };
    let mut checked_txs = Vec::with_capacity(txs.len());
    let mut total_block_cost: u64 = 0;

    for (i, tx) in txs.iter().enumerate() {
        let tx_bytes = {
            let mut w = ergo_primitives::writer::VlqWriter::new();
            ergo_ser::transaction::write_transaction(&mut w, tx).map_err(|e| {
                BlockValidationError::Transaction {
                    index: i,
                    error: ValidationError::Deserialization(e.to_string()),
                }
            })?;
            w.result()
        };

        // Resolve inputs from overlay (respects intra-block spending)
        let resolved_inputs: Vec<ErgoBox> = tx
            .inputs
            .iter()
            .map(|inp| {
                overlay
                    .get_box(&inp.box_id)
                    .ok_or_else(|| BlockValidationError::Transaction {
                        index: i,
                        error: ValidationError::InputBoxNotFound {
                            box_id: hex::encode(inp.box_id.as_bytes()),
                        },
                    })
            })
            .collect::<Result<_, _>>()?;

        // Resolve data inputs through `BlockUtxoOverlay::get_box_from_base`,
        // which returns the union of pre-block UTXO + every output of the
        // block without filtering on `spent_in_block`. See the helper's
        // rustdoc for the Scala rule and mainnet oracle evidence.
        let resolved_data_inputs: Vec<ErgoBox> = tx
            .data_inputs
            .iter()
            .map(|di| {
                overlay.get_box_from_base(&di.box_id).ok_or_else(|| {
                    BlockValidationError::Transaction {
                        index: i,
                        error: ValidationError::DataInputBoxNotFound {
                            box_id: hex::encode(di.box_id.as_bytes()),
                        },
                    }
                })
            })
            .collect::<Result<_, _>>()?;

        let block_cap = JitCost::from_block_cost(ctx.params.max_block_cost).map_err(|e| {
            BlockValidationError::Transaction {
                index: i,
                error: ValidationError::JitCostOverflow(e.to_string()),
            }
        })?;
        let mut cost = CostAccumulator::new(block_cap);
        // ErgoState threads the running block cost into validateStateful;
        // every input checks the remaining budget before JIT truncation.
        // https://github.com/ergoplatform/ergo/blob/v6.0.7/src/main/scala/org/ergoplatform/nodeView/state/ErgoState.scala#L140-L157
        // https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L135-L136
        cost.add(JitCost::from_block_cost(total_block_cost).map_err(|e| {
            BlockValidationError::Transaction {
                index: i,
                error: ValidationError::JitCostOverflow(e.to_string()),
            }
        })?)
        .map_err(|e| BlockValidationError::Transaction {
            index: i,
            error: ValidationError::JitCostOverflow(e.to_string()),
        })?;

        let mut tx_cx = crate::tx::TxValidationCtx {
            ctx: &tx_ctx,
            params: ctx.params,
            cost: &mut cost,
            last_headers: &raw_last_headers,
            // EIP-27 re-emission is enforced inside the tx validator (Scala
            // `validateStateful`), so it covers every caller uniformly.
            rules: crate::tx::TxValidationRules {
                reemission: ctx.reemission,
            },
        };
        let checked = validate_transaction_in_block(
            tx.clone(),
            &tx_bytes,
            None,
            resolved_inputs,
            resolved_data_inputs,
            skip_scripts,
            &shared,
            &mut tx_cx,
        )
        .map_err(|e| BlockValidationError::Transaction { index: i, error: e })?;

        costs.push((i, cost.total_block_cost() - total_block_cost));
        total_block_cost = cost.total_block_cost();
        overlay.apply_tx(i, checked.transaction());
        checked_txs.push(checked);
    }

    if total_block_cost > ctx.params.max_block_cost {
        return Err(BlockValidationError::BlockCostExceeded {
            total: total_block_cost,
            limit: ctx.params.max_block_cost,
        });
    }

    Ok((
        CheckedBlock {
            checked_header,
            checked_transactions: checked_txs,
        },
        costs,
    ))
}

/// Layered parallel block validation. Backward dependencies determine layers;
/// transactions that touch a box of [`SharedBoxValues`] take successive layers, in
/// block order. Resolution is serial within each layer, followed by parallel
/// transaction validation and original-index collection of that layer's
/// results. Successful results are returned in original block order, with
/// summed transaction costs.
///
/// Rejection order is deterministic for a fixed block and context, but differs
/// from the sequential test path: an earlier layer can fail before a lower-index
/// transaction in a later layer; any layer-wide resolution error precedes that
/// layer's script failures. Within the parallel validation results, the lowest
/// failing index in the current layer wins. Double spends are rejected up front.
///
/// Data inputs resolve against every output of the block, independent of
/// layering, as in the sequential path and Scala's `createdOutputs`; a data
/// input naming a later transaction's output is valid. Regular inputs see
/// only outputs committed by lower layers. A forward spend that resolves
/// because its producer happens to sit in a lower layer is still rejected
/// when the block's removals apply before that insertion, as in Scala's
/// ordered `boxChanges`.
fn validate_full_block_parallel_impl(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
    mut costs_out: Option<&mut Vec<(usize, u64)>>,
    // Per-tx group-element points, index-aligned with
    // `block_transactions.transactions`, collected at the block deserialize so
    // the curve-check needn't re-parse each tx. `None` ⇒ each tx re-parses its
    // own bytes to collect them (the backward-compatible path).
    group_elements: Option<&[Vec<[u8; 33]>]>,
) -> Result<CheckedBlock, BlockValidationError> {
    let header = checked_header.header();
    let header_id = checked_header.header_id();

    // The points (when supplied) must be 1:1 with the transactions. The
    // production caller guarantees this (same parse), so a mismatch is a caller
    // bug: assert it in debug, and degrade safely below via `.get(i)` (a missing
    // index falls back to re-parsing that tx's points — correct, just slower —
    // so a wiring error can never bypass or misapply the curve-check).
    debug_assert!(
        group_elements.is_none_or(|ge| ge.len() == block_transactions.transactions.len()),
        "per-tx group_elements must be index-aligned with transactions",
    );

    // Checkpoint enforcement — see validate_full_block for invariant doc.
    let skip_scripts = match ctx.script_validation_checkpoint {
        Some((ckpt_h, ckpt_id)) => {
            if header.height == ckpt_h && header_id != &ckpt_id {
                return Err(BlockValidationError::CheckpointMismatch {
                    height: ckpt_h,
                    expected: ckpt_id,
                    got: *header_id,
                });
            }
            header.height <= ckpt_h
        }
        None => false,
    };

    // Section linkage + merkle roots — identical to sequential path.
    // Kept inline rather than factored so the sequential path is not
    // coupled to the parallel path's later structure.
    if block_transactions.header_id.as_bytes() != header_id {
        return Err(BlockValidationError::SectionIdMismatch {
            section: "BlockTransactions",
            expected: *header_id,
            got: *block_transactions.header_id.as_bytes(),
        });
    }
    if extension.header_id.as_bytes() != header_id {
        return Err(BlockValidationError::SectionIdMismatch {
            section: "Extension",
            expected: *header_id,
            got: *extension.header_id.as_bytes(),
        });
    }

    // 2.5. Header vote-known check (Scala rule 215). Same step as
    // sequential `validate_full_block`; keep both paths in sync. Skipped
    // when an activated soft-fork disabled the rule.
    crate::header::check_votes_known_active(
        header,
        ctx.voting_length,
        ctx.votes_unknown_rule_disabled,
    )
    .map_err(BlockValidationError::Header)?;

    // 2.6. Fork-vote prohibited-window check (Scala rule 407).
    // Mirror of sequential step 2.6.
    if ctx.is_rule_active(407) {
        validate_fork_vote(header, ctx.soft_fork_state.as_ref())?;
    }

    let txs = &block_transactions.transactions;
    let mut tx_ids: Vec<Vec<u8>> = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let bts = ergo_ser::transaction::bytes_to_sign(tx).map_err(|e| {
            BlockValidationError::Transaction {
                index: i,
                error: ValidationError::Deserialization(format!("bytes_to_sign: {e}")),
            }
        })?;
        tx_ids.push(ergo_crypto::autolykos::common::blake2b256(&bts).to_vec());
    }
    let tx_id_refs: Vec<&[u8]> = tx_ids.iter().map(|id| id.as_slice()).collect();

    let witness_data: Vec<Vec<u8>>;
    let witness_refs: Option<Vec<&[u8]>> = if header.commits_to_witnesses() {
        witness_data = txs
            .iter()
            .map(|tx| {
                let mut all_proofs = Vec::new();
                for input in &tx.inputs {
                    all_proofs.extend_from_slice(&input.spending_proof.proof);
                }
                let hash = ergo_crypto::autolykos::common::blake2b256(&all_proofs);
                hash[1..].to_vec()
            })
            .collect();
        let refs: Vec<&[u8]> = witness_data.iter().map(|w| w.as_slice()).collect();
        Some(refs)
    } else {
        None
    };

    let computed_tx_root = transactions_root(&tx_id_refs, witness_refs.as_deref());
    if computed_tx_root != *header.transactions_root.as_bytes() {
        return Err(BlockValidationError::TransactionsRootMismatch {
            expected: *header.transactions_root.as_bytes(),
            computed: computed_tx_root,
        });
    }

    let ext_fields: Vec<(&[u8], &[u8])> = extension
        .fields
        .iter()
        .map(|f| (f.key.as_slice(), f.value.as_slice()))
        .collect();
    let computed_ext_root = extension_root(&ext_fields);
    if computed_ext_root != *header.extension_root.as_bytes() {
        return Err(BlockValidationError::ExtensionRootMismatch {
            expected: *header.extension_root.as_bytes(),
            computed: computed_ext_root,
        });
    }

    // 4a. Structural extension checks (rules 400/404/405/406) +
    // 4a.5. interlink validation (rules 401/402) +
    // 4b. block-transactions section size (rule 306).
    // Mirrors the sequential path's steps 4a/4a.5/4b; both must run
    // here too because production routes can switch between the
    // sequential and parallel impls at any height. Same defensive
    // post-merkle ordering: the root match has cryptographically
    // bound the bytes to the header, so an unbound adversarial
    // payload can't trip the O(N²) duplicate scan / re-serialize
    // walks as a DoS vector.
    validate_extension_structural_active(extension, header.height, |id| ctx.is_rule_active(id))?;
    validate_interlinks_with_context(
        extension,
        header,
        Some(ctx.parent.header()),
        ctx.parent_extension,
        |id| ctx.is_rule_active(id),
    )?;
    if ctx.is_rule_active(306) {
        check_block_transactions_size(
            block_transactions,
            header.version,
            ctx.params
                .block_rule_inputs
                .as_ref()
                .map_or(Some(ctx.rule_306_max_block_size), |parent| {
                    parent.max_block_size
                })
                .ok_or(BlockValidationError::MissingProtocolParameter { id: 3 })?,
        )?;
    }

    // Layered parallel tx validation
    let mut overlay = BlockUtxoOverlay::new(ctx.utxo, txs);
    let shared = if skip_scripts {
        SharedBoxValues::default()
    } else {
        overlay.shared_box_values(txs)
    };
    let layering = build_tx_layers(txs, &shared, &overlay)?;

    // Same Scala-parity truncation as the sequential path above.
    let raw_last_headers: Vec<ergo_ser::header::Header> = eval_last_headers(ctx.last_headers);
    let tx_ctx = TransactionContext {
        height: header.height,
        miner_pubkey: *header.solution.pk().as_bytes(),
        pre_header_timestamp: header.timestamp,
        // Scala derives this from the target block's parameters
        // (`ErgoContext.activatedScriptVersion = stateContext.blockVersion - 1`,
        // `ErgoStateContext.blockVersion = currentParameters.blockVersion`).
        // `exBlockVersion` ties those parameters to `header.version` only at
        // epoch starts, so a mid-epoch header's version is not a substitute.
        activated_script_version: crate::voting::derive_activated_script_version(
            ctx.params.block_version,
        ),
        pre_header_version: header.version,
        pre_header_parent_id: *header.parent_id.as_bytes(),
        pre_header_n_bits: header.n_bits as u64,
        pre_header_votes: header.votes.into(),
    };

    let mut checked_slots: Vec<Option<CheckedTransaction>> = (0..txs.len()).map(|_| None).collect();
    let mut tx_budgets = vec![(0, JitCost::ZERO); txs.len()];

    for layer in &layering.layers {
        // Step 1: resolve inputs + serialize tx_bytes serially. The overlay
        // is mutated between layers, so its lookup must stay single-threaded.
        // Only the CPU-heavy validation (structural/monetary/script eval)
        // is dispatched to rayon.
        let mut per_tx_inputs: Vec<TxLayerInput> = Vec::with_capacity(layer.len());
        for &i in layer {
            let tx = &txs[i];
            let tx_bytes = {
                let mut w = ergo_primitives::writer::VlqWriter::new();
                ergo_ser::transaction::write_transaction(&mut w, tx).map_err(|e| {
                    BlockValidationError::Transaction {
                        index: i,
                        error: ValidationError::Deserialization(e.to_string()),
                    }
                })?;
                w.result()
            };
            let resolved_inputs: Vec<ErgoBox> = tx
                .inputs
                .iter()
                .map(|inp| {
                    overlay
                        .get_box(&inp.box_id)
                        .ok_or_else(|| BlockValidationError::Transaction {
                            index: i,
                            error: ValidationError::InputBoxNotFound {
                                box_id: hex::encode(inp.box_id.as_bytes()),
                            },
                        })
                })
                .collect::<Result<_, _>>()?;
            let resolved_data_inputs: Vec<ErgoBox> = tx
                .data_inputs
                .iter()
                .map(|di| {
                    overlay.get_box_from_base(&di.box_id).ok_or_else(|| {
                        BlockValidationError::Transaction {
                            index: i,
                            error: ValidationError::DataInputBoxNotFound {
                                box_id: hex::encode(di.box_id.as_bytes()),
                            },
                        }
                    })
                })
                .collect::<Result<_, _>>()?;
            per_tx_inputs.push((i, tx_bytes, resolved_inputs, resolved_data_inputs));
        }

        // Step 2: validate_transaction_parsed in parallel. Each closure owns
        // its inputs and runs independently — they cannot reach each other's
        // state. Per-tx CostAccumulator stays local and is folded post-join.
        let max_block_cost = ctx.params.max_block_cost;
        let params = ctx.params;
        let raw_headers_ref = &raw_last_headers;
        let tx_ctx_ref = &tx_ctx;
        let shared_ref = &shared;
        // `Option<&_>` is Copy — capture it into each parallel closure and
        // thread it through the per-tx validator's rule bundle.
        let reemission = ctx.reemission;
        let layer_results: Vec<TxLayerResult> = per_tx_inputs
            .into_par_iter()
            .map(|(i, tx_bytes, inputs, data_inputs)| {
                // A rayon worker can run this while it waits inside other work
                // on the same thread; evaluate under consensus rules alone.
                let _consensus = ScriptPolicyScope::consensus();
                let block_cap = match JitCost::from_block_cost(max_block_cost) {
                    Ok(c) => c,
                    Err(e) => return (i, Err(ValidationError::JitCostOverflow(e.to_string()))),
                };
                let mut cost = CostAccumulator::new(block_cap);
                let mut tx_cx = crate::tx::TxValidationCtx {
                    ctx: tx_ctx_ref,
                    params,
                    cost: &mut cost,
                    last_headers: raw_headers_ref,
                    rules: crate::tx::TxValidationRules { reemission },
                };
                // Pre-collected points (from the block deserialize) skip the
                // per-tx re-parse; borrowed (not cloned) and indexed here.
                // `.get(i)` (not `[i]`) degrades safely to the re-parse path if
                // the slice is missing/mis-sized, rather than panicking.
                let result = validate_transaction_in_block(
                    txs[i].clone(),
                    &tx_bytes,
                    group_elements
                        .and_then(|ge| ge.get(i))
                        .map(|points| points.as_slice()),
                    inputs,
                    data_inputs,
                    skip_scripts,
                    shared_ref,
                    &mut tx_cx,
                );
                match result {
                    Ok(checked) => (
                        i,
                        Ok(TxLayerSuccess {
                            checked,
                            block_cost: cost.total_block_cost(),
                            checked_peak: cost.checked_peak(),
                        }),
                    ),
                    Err(e) => (i, Err(e)),
                }
            })
            .collect();

        // Step 3: deterministic error ordering + commit. Layer members
        // are already sorted ascending by tx index in `build_tx_layers`,
        // and par_iter preserves input order in collect, so iterating
        // `layer_results` is ascending. The first Err in THIS layer wins;
        // earlier resolution/layer errors may precede lower original indices.
        // The owned `ValidationError` is taken directly from
        // the parallel result, not reconstructed by re-running the
        // failing tx through a second validator instance.
        let mut successes = Vec::with_capacity(layer_results.len());
        for (i, outcome) in layer_results {
            match outcome {
                Ok(success) => successes.push((i, success)),
                Err(error) => {
                    return Err(BlockValidationError::Transaction { index: i, error });
                }
            }
        }

        // Step 4: commit successful layer results. Overlay.apply_tx is
        // deterministic — applied in ascending tx index, matching the
        // sequential path's commit order.
        for (i, success) in successes {
            tx_budgets[i] = (success.block_cost, success.checked_peak);
            overlay.apply_tx(i, success.checked.transaction());
            checked_slots[i] = Some(success.checked);
        }
    }

    // Fold in block order, independent of dependency-layer scheduling. The peak
    // includes checks whose charges were later rounded or discarded by the JVM.
    // Most inputs discard at most nine JIT units; pre-A6 deserialization and
    // soft-fork recovery can discard larger charges. Keep those checks deliberately
    // for consensus without changing the returned transaction cost.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/interpreter/Interpreter.scala#L246-L259
    let mut total_block_cost = 0u64;
    let mut needs_recheck = false;
    let cap_jit = ctx.params.max_block_cost.saturating_mul(10);
    for (tx_cost, peak) in &tx_budgets {
        needs_recheck |= peak.value() > cap_jit.saturating_sub(total_block_cost.saturating_mul(10));
        total_block_cost += tx_cost;
    }
    // Only transactions whose checked peak reaches the remaining budget need
    // the sequential path. Blocks above the cap already reject below.
    if !skip_scripts && needs_recheck && total_block_cost <= ctx.params.max_block_cost {
        let (block, costs) = validate_full_block_sequential_impl(
            checked_header,
            block_transactions,
            extension,
            ctx,
        )?;
        if let Some(out) = costs_out {
            out.extend(costs);
        }
        return Ok(block);
    }
    if let Some(ref mut out) = costs_out {
        out.extend(
            tx_budgets
                .into_iter()
                .enumerate()
                .map(|(index, (cost, _))| (index, cost)),
        );
    }

    if total_block_cost > ctx.params.max_block_cost {
        return Err(BlockValidationError::BlockCostExceeded {
            total: total_block_cost,
            limit: ctx.params.max_block_cost,
        });
    }

    let checked_txs: Vec<CheckedTransaction> = checked_slots
        .into_iter()
        .map(|opt| {
            opt.expect("every tx index must have a validated slot after successful layering")
        })
        .collect();

    Ok(CheckedBlock {
        checked_header,
        checked_transactions: checked_txs,
    })
}

/// Parallel variant of [`validate_full_block`]. Per-transaction
/// validation runs across rayon worker threads after the structural
/// (root / linkage / layering) checks have passed; output is the same
/// [`CheckedBlock`] type, so callers can use either entry point
/// interchangeably.
pub fn validate_full_block_parallel(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
) -> Result<CheckedBlock, BlockValidationError> {
    validate_full_block_parallel_impl(
        checked_header,
        block_transactions,
        extension,
        ctx,
        None,
        None,
    )
}

/// Like [`validate_full_block_parallel`], but the caller supplies the per-tx
/// group-element points (collected once at the block deserialize, index-aligned
/// with `block_transactions.transactions`). This lets per-tx validation
/// curve-check group elements without re-deserializing each transaction — the
/// production block-processing entry point. A mis-sized slice degrades to the
/// re-parse path per transaction, so it can never bypass the curve-check.
pub fn validate_full_block_parallel_with_group_elements(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
    group_elements: &[Vec<[u8; 33]>],
) -> Result<CheckedBlock, BlockValidationError> {
    validate_full_block_parallel_impl(
        checked_header,
        block_transactions,
        extension,
        ctx,
        None,
        Some(group_elements),
    )
}

/// Parallel full-block validation returning per-tx costs indexed by tx
/// position. Only available under `test-helpers` for differential testing.
#[cfg(feature = "test-helpers")]
pub fn validate_full_block_parallel_with_costs(
    checked_header: CheckedHeader,
    block_transactions: &BlockTransactions,
    extension: &Extension,
    ctx: &BlockValidationContext<'_>,
) -> Result<(CheckedBlock, Vec<(usize, u64)>), BlockValidationError> {
    let mut costs = Vec::new();
    validate_full_block_parallel_impl(
        checked_header,
        block_transactions,
        extension,
        ctx,
        Some(&mut costs),
        None,
    )
    .map(|block| (block, costs))
}

#[cfg(test)]
mod context_window_tests {
    use super::*;
    use ergo_primitives::digest::{Digest32, ModifierId};
    use ergo_ser::header::Header;

    /// Minimal header — `trust_me` skips validation and
    /// `eval_last_headers` only clones headers out.
    fn test_header(height: u32) -> Header {
        Header {
            version: 2,
            parent_id: ModifierId::from_bytes([0; 32]),
            ad_proofs_root: Digest32::from_bytes([0; 32]),
            transactions_root: Digest32::from_bytes([0; 32]),
            state_root: ergo_primitives::digest::ADDigest::from_bytes([0; 33]),
            timestamp: 0,
            extension_root: Digest32::from_bytes([0; 32]),
            n_bits: 0,
            height,
            votes: [0; 3],
            unparsed_bytes: Vec::new(),
            solution: ergo_ser::autolykos::AutolykosSolution::V2 {
                pk: ergo_primitives::group_element::GroupElement::from_bytes([0x02; 33]),
                nonce: [0; 8],
            },
        }
    }

    #[test]
    fn eval_window_truncates_ten_to_nine_scala_parity() {
        // Production loaders hand us up to 10 tip-first headers
        // ([H-1..H-10]); the evaluator must see exactly the first 9
        // ([H-1..H-9]) per ErgoStateContext drop(1).
        let window: Vec<CheckedHeader> = (0..10u8)
            .map(|i| CheckedHeader::trust_me(test_header(100 - i as u32), [i; 32]))
            .collect();
        let eval = eval_last_headers(&window);
        assert_eq!(eval.len(), HEADERS_IN_BLOCK_SCRIPT_CONTEXT);
        assert_eq!(eval.len(), 9);
        for (i, h) in eval.iter().enumerate() {
            assert_eq!(h.height, 100 - i as u32, "order must stay tip-first");
        }
        // The spurious H-10 entry must not survive.
        assert!(eval.iter().all(|h| h.height > 90));
    }

    #[test]
    fn eval_window_tolerates_shorter_chains() {
        // Near genesis the loader stops early; truncation must not panic.
        let window: Vec<CheckedHeader> = (0..4u8)
            .map(|i| CheckedHeader::trust_me(test_header(10 - i as u32), [i; 32]))
            .collect();
        let eval = eval_last_headers(&window);
        assert_eq!(eval.len(), 4);
        assert_eq!(eval[0].height, 10);
        assert_eq!(eval[3].height, 7);
    }
}
