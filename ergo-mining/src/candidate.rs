//! Block candidate orchestrator.
//!
//! Composes pre-header freeze, transaction selection, coinbase + reemission
//! dispatch, `candidate_dry_run`, parent-id guard, header assembly, and
//! work-message construction.
//!
//! Scope / invariants:
//! - The block carries the coinbase (emission), caller-supplied transactions,
//!   storage-rent claim, mempool transactions, then a single fee-collecting tx.
//!   Selection uses an evolving in-block overlay. A fee
//!   tx is emitted only when an included user tx produces a fee-proposition
//!   output.
//! - Cost and size are enforced at selection so the assembled block stays
//!   under the voted `max_block_cost` / `max_block_size`; the AVL dry-run
//!   computes only the state root + proof and checks neither.
//! - Mainnet post-EIP-27 emission only. Pre-activation and at-activation
//!   paths exist in `reemission` for completeness but mainnet is far past
//!   activation.
//! - Epoch-boundary heights are supported: the candidate runs the SAME
//!   `compute_next_params` the block validator runs, serializes the recomputed
//!   parameter map + cumulative validation settings into the extension, and
//!   uses the recomputed `block_version` in the header — so a peer accepts the
//!   block by construction. The genesis-era first boundary
//!   (`active_params.epoch_start_height == 0`) is the one exception (Scala's
//!   genesis bypass path is not reproduced); a live node is always past it.

use ergo_crypto::difficulty::{
    epoch_length_for_height, get_target, next_n_bits, previous_heights_for_recalculation,
    DifficultyParams,
};
use ergo_crypto::merkle::{extension_root, transactions_root};
use ergo_mempool::{pool::Entry, MempoolReadSnapshot};
use ergo_primitives::digest::{blake2b256, Digest32};
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::block_transactions::{
    block_form, write_block_transactions_with_version, BlockTransactions,
};
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::extension::read_extension;
use ergo_ser::header::{read_header, serialize_header_without_pow, Header};
use ergo_ser::transaction::Transaction;
use ergo_validation::active_params::active_params_to_extension_fields;
use ergo_validation::popow::algos::{is_genesis, unpack_interlinks};
use ergo_validation::voting::validation_settings::validation_settings_update_to_extension_fields;
use ergo_validation::{
    compute_epoch_votes, compute_next_params, validate_transaction_parsed,
    voting::{derive_activated_script_version, select_candidate_votes_seeded},
    ActiveProtocolParameters, ChainHeaderReader, ChainHeaderReaderError, CheckedTransaction,
    CostAccumulator, ErgoValidationSettings, ErgoValidationSettingsUpdate, HeaderView, JitCost,
    ProtocolParams, ReemissionRuleInputs, TransactionContext, TxValidationCtx, TxValidationRules,
    UtxoView, VotingSettings,
};
use num_bigint::BigUint;
use std::collections::{BTreeMap, HashSet};

/// Rule 215 (`hdrVotesUnknown`). When this rule is soft-fork-disabled (mainnet
/// 6.0 carries `rules_to_disable=[215,409]`) an epoch-start header may seed
/// decrease and id-9 votes; while active only `{1..=8, 120}` are accepted.
const RULE_HDR_VOTES_UNKNOWN: u16 = 215;

/// User txs trimmed, at most, when the fee tx fails validation before the
/// candidate is built without fee collection. `build_fee_tx` already keeps
/// the fee box within the box limits, so a failure that survives a few trims
/// does not come from the trimmed txs' fee outputs.
const MAX_FEE_TX_TRIMS: usize = 3;

/// After a fee tx validation failure: `true` to trim the lowest-priority user
/// tx and retry, `false` to build without fee collection. Prioritized txs
/// are never trimmed for this reason.
fn trim_after_fee_tx_failure(user_txs: usize, prioritized: usize, trims_done: usize) -> bool {
    user_txs > prioritized && trims_done < MAX_FEE_TX_TRIMS
}

use crate::candidate_failures::CandidateFailures;
use crate::candidate_proof::upcoming_transactions_proof;
use crate::candidate_selection::{
    rent_protection, select_requested_txs_recording_passes,
    select_user_txs_with_policy_cancellable, CandidateOverlay, SelectionMemory,
};
use crate::coinbase::{build_fee_tx, build_pre_eip27_emission_tx, fee_collection_cost};
use crate::emission_box::lookup_emission_box_from_parent;
use crate::emission_rules::{miners_reward_at_height, MonetarySettings};
use crate::error::{check_build_cancelled, MiningError};
use crate::extension_builder::build_candidate_extension_fields;
use crate::inspection::{CandidateObservation, ExcludedTransaction, TransactionObservation};
use crate::policy::BlockPolicy;
use crate::reemission::{
    build_activation_emission_tx, build_post_eip27_emission_tx, ReemissionSettings,
};
use crate::state_view::CandidateStateView;
use crate::storage_rent_claim::build_budget_bounded_rent_claim_with_policy;
use crate::tx_selection::block_cost_safety_gap;
use crate::work_message::{CandidateMetrics, WorkMessage};
use ergo_validation::pre_header::{
    build_last_block_utxo_root, CandidatePreHeader, CandidateValidationContext,
};

/// Wall-clock cost of the expensive `generate_candidate` phases, measured per
/// build and surfaced on the engine's build-complete log line.
///
/// Setup, rent lookup, assembly, and publication cover work around the named
/// consensus phases; worker dispatch overhead is measured by the coordinator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhaseTimings {
    /// Snapshot/context/extension setup in the engine and candidate builder.
    pub setup: std::time::Duration,
    /// Indexer eligibility paging and committed-snapshot box materialization.
    pub rent_resolve: std::time::Duration,
    /// Assembly work between the explicitly timed phases.
    pub assembly: std::time::Duration,
    /// Atomic template publication and suspect bookkeeping.
    pub publish: std::time::Duration,
    /// The ordered transaction list reused a previously verified state proof.
    pub proof_reused: bool,
    /// Phases 8–9: emission tx build + validation.
    pub emission: std::time::Duration,
    /// Phase 9c: storage-rent claim build (zero when rent disabled/empty).
    pub rent: std::time::Duration,
    /// Phases 9d–9e: mempool selection + per-tx re-validation + fee-tx trim.
    pub select: std::time::Duration,
    /// Phase 10: AVL+ dry-run or verified proof-cache lookup.
    pub dryrun: std::time::Duration,
    /// Phase 12: validated tx-id reuse, witness ids, and Merkle roots.
    pub roots: std::time::Duration,
}

/// What a candidate build includes. `Minimal` is the consensus-complete
/// emission-only template published the instant a new tip lands (forfeits
/// only fees for the seconds until the enriched refresh); `Full` adds the
/// requested transactions, rent self-claim, mempool selection, and the fee tx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode {
    Minimal,
    Full,
}

/// Cached state for a generated candidate. Wraps everything the
/// solution path needs to assemble a `FullBlock`.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Assembled header with placeholder Autolykos solution. The
    /// solution path patches in `(pk, n)` and re-serializes.
    pub header: Header,
    /// Frozen script-visible context. Same `pre_header.*`,
    /// `last_headers`, `last_block_utxo_root` that validated the
    /// candidate's transactions during generation. Stored so the
    /// solution path can re-validate symbolically if needed.
    pub validation_ctx: CandidateValidationContext,
    /// Raw transactions in the candidate's BlockTransactions section.
    /// CheckedTransactions aren't Clone, so we keep the raw form and
    /// re-validate on solution submission if a CheckedBlock is needed.
    pub transactions: Vec<Transaction>,
    /// Raw AVL+ proof bytes captured from the dry-run. Wraps with the
    /// header id at FullBlock-assembly time to produce the ADProofs
    /// section.
    pub ad_proof_bytes: Vec<u8>,
    /// Extension fields (key/value byte pairs), already packed via
    /// `extension_builder`.
    pub extension_fields: Vec<(Vec<u8>, Vec<u8>)>,
    /// `blake2b256(serialize_header_without_pow(header))` — the
    /// external miner hashes this with their nonce.
    pub msg: [u8; 32],
    /// Mining target. The miner's hit must be `< target` to count
    /// as a valid solution.
    pub target: BigUint,
    /// Frozen `chain_state().best_full_block_id` at generation time.
    /// The solution-path API + executor compare this against the live
    /// best-full-block id to reject candidates whose parent the chain
    /// has moved past.
    pub parent_id: [u8; 32],
    /// Frozen operator observations; never exposed by public mempool reads.
    pub observation: crate::inspection::CandidateObservation,
}

/// Build a candidate for the next block. Returns `None` if the chain
/// has not reached a state from which mining is possible (tip below
/// height 10, no transactions available, or a tip-flip caught by the
/// post-dry-run guard).
///
/// **Applied-tip contract:** the caller is expected to have gated on the
/// mining-started latch (`BestTip::synced`) already, and every consensus input
/// here is read from the APPLIED chain (`best_full_block_*`, `CHAIN_INDEX`) —
/// never from the header tip. A header chain that leads the applied tip is
/// therefore not a correctness problem for the candidate; mining before the
/// node has caught up at all (IBD) is, and that is what the latch gates.
///
/// `mempool` supplies the priority-ordered snapshot from which user
/// transactions are selected (placed after the coinbase tx, before the
/// fee-collecting tx).
///
/// `eligible_rent_boxes` are storage-rent-eligible boxes (resolved by the
/// engine driver against the build's committed snapshot, oldest-first,
/// already capped) the miner self-claims with no fee. The claim is pinned
/// ahead of mempool selection so any conflicting fee-bearing claim on the
/// same box is excluded. An empty slice disables rent collection.
#[allow(clippy::too_many_arguments)]
pub fn generate_candidate<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    suspects_out: &mut Vec<Digest32>,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    generate_candidate_cancellable(
        view,
        network,
        mode,
        mempool,
        miner_pk,
        monetary,
        reemission,
        reemission_rules,
        chain_config,
        eligible_rent_boxes,
        voting_targets,
        voting_settings,
        custom_extension_fields,
        suspects_out,
        &|| false,
    )
}

/// Build against a frozen context, stopping between expensive phases when the
/// applied parent changes. Dry-run cancellation waits for the complete AVL
/// operation to return and restore its pristine base; it never interrupts it.
#[allow(clippy::too_many_arguments)]
pub fn generate_candidate_cancellable<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    // EIP-27 re-emission VALIDATION rules (distinct from the emission-curve
    // `reemission` above): threaded into every `TxValidationCtx` this builds so
    // the candidate's emission tx, fee tx, storage-rent claims, and selected
    // mempool txs are all checked against the burning condition — closing the
    // gap where a locally-assembled candidate could carry an EIP-27-invalid tx
    // that block validation later rejects. `None` where EIP-27 is disabled.
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    // Operator-configured custom extension fields (validated at config time via
    // `validate_custom_extension_fields`) — the general merge-mining / commitment
    // hook. Injected into every candidate's extension alongside interlinks; empty
    // when the operator has configured none.
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    // Side-output: ids of pooled txs whose consensus re-validation
    // failed during selection (suspected tip-invalid). Written only on the Full
    // path that runs mempool selection; left untouched for Minimal builds. The
    // engine forwards these to the node, which re-validates each against the live
    // tip and evicts the still-invalid ones. A side-output (not part of the
    // Candidate) because suspects are diagnostic, not consensus artifacts.
    suspects_out: &mut Vec<Digest32>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    generate_candidate_with_policy_cancellable(
        view,
        network,
        mode,
        mempool,
        miner_pk,
        monetary,
        reemission,
        reemission_rules,
        chain_config,
        eligible_rent_boxes,
        voting_targets,
        voting_settings,
        custom_extension_fields,
        suspects_out,
        &[],
        &BlockPolicy::default(),
        0,
        0,
        should_cancel,
    )
}

/// Caller-supplied transactions are validated in order before rent and mempool
/// selection. They use block policy, including zero fees, and membership proofs
/// describe only those that survive final assembly. A requested package always
/// takes the full path so an emission-only preview cannot discard its genesis.
#[allow(clippy::too_many_arguments)]
pub fn generate_candidate_with_transactions<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    prioritized: &[Transaction],
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    suspects_out: &mut Vec<Digest32>,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    generate_candidate_with_transactions_cancellable(
        view,
        network,
        mode,
        mempool,
        prioritized,
        miner_pk,
        monetary,
        reemission,
        reemission_rules,
        chain_config,
        eligible_rent_boxes,
        voting_targets,
        voting_settings,
        custom_extension_fields,
        suspects_out,
        &[],
        &BlockPolicy::default(),
        0,
        0,
        &|| false,
    )
}

/// Cooperatively cancel a supplied-transaction build when its applied parent changes.
#[allow(clippy::too_many_arguments)]
pub fn generate_candidate_with_policy_cancellable<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    // Operator-configured custom extension fields (validated at config time via
    // `validate_custom_extension_fields`) — the general merge-mining / commitment
    // hook. Injected into every candidate's extension alongside interlinks; empty
    // when the operator has configured none.
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    // Side-output: ids of pooled txs whose consensus re-validation
    // failed during selection (suspected tip-invalid). Written only on the Full
    // path that runs mempool selection; left untouched for Minimal builds. The
    // engine forwards these to the node, which re-validates each against the live
    // tip and evicts the still-invalid ones. A side-output (not part of the
    // Candidate) because suspects are diagnostic, not consensus artifacts.
    suspects_out: &mut Vec<Digest32>,
    private_transactions: &[Entry],
    policy: &BlockPolicy,
    policy_revision: u64,
    operator_generation: u64,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    generate_candidate_with_transactions_cancellable(
        view,
        network,
        mode,
        mempool,
        &[],
        miner_pk,
        monetary,
        reemission,
        reemission_rules,
        chain_config,
        eligible_rent_boxes,
        voting_targets,
        voting_settings,
        custom_extension_fields,
        suspects_out,
        private_transactions,
        policy,
        policy_revision,
        operator_generation,
        should_cancel,
    )
}

/// Cooperatively cancel a supplied-transaction build when its applied parent changes.
#[allow(clippy::too_many_arguments)]
pub fn generate_candidate_with_transactions_cancellable<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    prioritized: &[Transaction],
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    // Operator-configured custom extension fields (validated at config time via
    // `validate_custom_extension_fields`) — the general merge-mining / commitment
    // hook. Injected into every candidate's extension alongside interlinks; empty
    // when the operator has configured none.
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    // Side-output: ids of pooled txs whose consensus re-validation
    // failed during selection (suspected tip-invalid). Written only on the Full
    // path that runs mempool selection; left untouched for Minimal builds. The
    // engine forwards these to the node, which re-validates each against the live
    // tip and evicts the still-invalid ones. A side-output (not part of the
    // Candidate) because suspects are diagnostic, not consensus artifacts.
    suspects_out: &mut Vec<Digest32>,
    private_transactions: &[Entry],
    policy: &BlockPolicy,
    policy_revision: u64,
    operator_generation: u64,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    generate_candidate_with_failures_cancellable(
        view,
        network,
        mode,
        mempool,
        prioritized,
        miner_pk,
        monetary,
        reemission,
        reemission_rules,
        chain_config,
        eligible_rent_boxes,
        voting_targets,
        voting_settings,
        custom_extension_fields,
        suspects_out,
        private_transactions,
        policy,
        policy_revision,
        operator_generation,
        None,
        should_cancel,
    )
}

/// [`generate_candidate_with_transactions_cancellable`] with validation
/// results kept across builds: mempool selection reads and updates
/// `failures` (see [`crate::candidate_failures`]). The prioritized
/// (requested) transactions are all validated whatever it remembers, and only
/// their passes are recorded, so a requested transaction that passes is not
/// evicted for earlier failures. The results count towards evicting pooled
/// transactions, so the caller passes `None` for a build whose reward key is
/// not this node's.
#[allow(clippy::too_many_arguments)]
pub fn generate_candidate_with_failures_cancellable<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    prioritized: &[Transaction],
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    suspects_out: &mut Vec<Digest32>,
    private_transactions: &[Entry],
    policy: &BlockPolicy,
    policy_revision: u64,
    operator_generation: u64,
    mut failures: Option<&mut CandidateFailures>,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    let mut left_out = LeftOut::default();
    loop {
        let built = build_candidate(
            view,
            network,
            mode,
            mempool,
            prioritized,
            miner_pk,
            monetary,
            reemission,
            reemission_rules,
            chain_config,
            eligible_rent_boxes,
            voting_targets,
            voting_settings,
            custom_extension_fields,
            suspects_out,
            private_transactions,
            policy,
            policy_revision,
            operator_generation,
            failures.as_deref_mut(),
            &left_out,
            should_cancel,
        );
        let (category, tx_id, named, reason) = match built {
            Err(MiningError::AssembledBlockRefused {
                category,
                tx_id,
                named,
                reason,
            }) => (category, tx_id, named, reason),
            Ok(Some((mut candidate, work, timings))) => {
                candidate.observation.excluded.extend(left_out.excluded);
                return Ok(Some((candidate, work, timings)));
            }
            other => return other,
        };
        tracing::error!(
            height = view.best_full_block_height() + 1,
            category,
            tx = tx_id.map(|id| hex::encode(id.as_bytes())),
            %reason,
            "mining: the assembled block does not pass block validation; \
             building again without the part that failed",
        );
        let refused = || MiningError::AssembledBlockRefused {
            category,
            tx_id,
            named,
            reason: reason.clone(),
        };
        match category {
            "requested" => {
                return Err(MiningError::InvalidRequest(format!(
                    "requested transaction {}: {reason}",
                    tx_id
                        .map(|id| hex::encode(id.as_bytes()))
                        .unwrap_or_default()
                )))
            }
            // Nothing optional is left: what remains cannot be mined.
            _ if left_out.everything_optional && (left_out.emission || category != "emission") => {
                return Err(refused())
            }
            "emission" => left_out.emission = true,
            "rent" => left_out.rent = true,
            "fees" => left_out.fee_collection = true,
            "public" | "private" if left_out.transactions.len() < MAX_ASSEMBLED_BLOCK_DROPS => {
                match tx_id {
                    Some(id) if left_out.transactions.insert(id) => {
                        left_out.excluded.push(ExcludedTransaction::new(
                            id,
                            "assembled_block_refused",
                            policy.required_ids()?.contains(&id),
                        ));
                        // A transaction left out for a failure that names
                        // none has nothing held against it: failures count
                        // towards eviction from the pool.
                        if named {
                            suspects_out.push(id);
                            if let Some(failures) = failures.as_deref_mut() {
                                failures.record_failure(id);
                            }
                        }
                    }
                    // Leaving it out changed nothing.
                    _ => left_out.everything_optional = true,
                }
            }
            _ => left_out.everything_optional = true,
        }
    }
}

/// Pooled and private transactions left out one at a time, at most, before the
/// candidate is built without any optional work. Each one costs a full build.
const MAX_ASSEMBLED_BLOCK_DROPS: usize = 8;

/// What the next build leaves out because an assembled block failed on it.
#[derive(Default)]
struct LeftOut {
    transactions: HashSet<Digest32>,
    excluded: Vec<ExcludedTransaction>,
    emission: bool,
    rent: bool,
    fee_collection: bool,
    /// Rent, pooled and private transactions and fee collection.
    everything_optional: bool,
}

/// One build, ending with [`crate::assembled_block::check_assembled_block`].
#[allow(clippy::too_many_arguments)]
fn build_candidate<V: CandidateStateView>(
    view: &V,
    network: ergo_chain_spec::Network,
    mode: BuildMode,
    mempool: &MempoolReadSnapshot,
    prioritized: &[Transaction],
    miner_pk: &[u8; 33],
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
    reemission_rules: Option<&ReemissionRuleInputs>,
    chain_config: &DifficultyParams,
    eligible_rent_boxes: &[ErgoBox],
    voting_targets: &BTreeMap<u8, i64>,
    voting_settings: &VotingSettings,
    custom_extension_fields: &[([u8; 2], Vec<u8>)],
    suspects_out: &mut Vec<Digest32>,
    private_transactions: &[Entry],
    policy: &BlockPolicy,
    policy_revision: u64,
    operator_generation: u64,
    mut failures: Option<&mut CandidateFailures>,
    left_out: &LeftOut,
    should_cancel: &dyn Fn() -> bool,
) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
    check_build_cancelled(should_cancel)?;
    policy.validate()?;
    let kept = (!left_out.transactions.is_empty() || left_out.everything_optional).then(|| {
        let keep = |entry: &Entry| {
            !left_out.everything_optional && !left_out.transactions.contains(&entry.tx_id)
        };
        (
            mempool.filtered(keep),
            private_transactions
                .iter()
                .filter(|entry| keep(entry))
                .cloned()
                .collect::<Vec<_>>(),
        )
    });
    let (mempool, private_transactions) = kept
        .as_ref()
        .map_or((mempool, private_transactions), |(pool, private)| {
            (pool, private.as_slice())
        });
    let eligible_rent_boxes = if left_out.rent || left_out.everything_optional {
        &[]
    } else {
        eligible_rent_boxes
    };
    let private_ids: HashSet<_> = private_transactions
        .iter()
        .map(|entry| entry.tx_id)
        .collect();
    let mut observation = CandidateObservation {
        mode: if mode == BuildMode::Minimal {
            "initial"
        } else {
            "enriched"
        },
        rent_scanned: eligible_rent_boxes.len(),
        policy_revision,
        operator_generation,
        policy_requires_transactions: policy.has_required_transactions(),
        ..Default::default()
    };
    let mut final_rent_cost = 0;
    let mut final_fee_cost = 0;
    let build_start = std::time::Instant::now();
    let setup_start = std::time::Instant::now();
    // 1. Tip + parent header (all reads via one committed view — see
    //    `CandidateStateView`; the snapshot impl sources them from a single
    //    redb read txn so the whole build is one consistent committed view).
    let parent_id: [u8; 32] = view.best_full_block_id();
    let parent_height = view.best_full_block_height();
    let candidate_height = parent_height + 1;
    let mut timings = PhaseTimings::default();

    let devnet = network == ergo_chain_spec::Network::Devnet;
    let genesis = devnet && parent_height == 0;
    let parent_header = if genesis {
        crate::genesis::parent_header()
    } else {
        let parent_header_bytes = view
            .get_header_bytes(&parent_id)
            .map_err(state_err)?
            .ok_or_else(|| MiningError::StateRead {
                op: "load_parent_header",
                reason: format!(
                    "best_full_block_id {} not in HEADERS",
                    hex::encode(parent_id)
                ),
            })?;
        let mut r = VlqReader::new(&parent_header_bytes);
        read_header(&mut r).map_err(|e| MiningError::Decode {
            op: "parent_header",
            reason: format!("{e:?}"),
        })?
    };

    let (active_params, validation_settings) = view.tip_snapshot_params().map_err(state_err)?;
    // `CONTEXT.headers` for the candidate's transactions: the newest nine, as
    // Scala's `upcoming(...)` gives its candidates and as block validation
    // gives the mined block (`ergo_validation::UPCOMING_LAST_HEADERS`). Ten
    // would let a script that reads `CONTEXT.headers(9)` pass selection and
    // then fail the block this node mined.
    let last_headers = if devnet && parent_height < 10 {
        let heights: Vec<u32> = (1..=parent_height).rev().collect();
        load_epoch_headers(view, &heights, &parent_header)?
    } else {
        view.last_applied_chain_window_10()
            .map_err(state_err)?
            .into_iter()
            .take(ergo_validation::UPCOMING_LAST_HEADERS)
            .collect()
    };

    // 2b. Epoch-boundary recompute. At a voting-epoch start the candidate's
    //     extension must carry the recomputed parameter map + cumulative
    //     validation settings, and its header version is the RECOMPUTED version
    //     (exBlockVersion, rule 410). We run the same `compute_next_params` as
    //     block validation; this establishes the epoch payload relation, while
    //     the remaining block checks still apply. Off-boundary ⇒ `None`.
    //     The target extension takes effect before its transactions execute;
    //     selection below uses the same target parameters and cumulative
    //     script settings as full-block validation.
    let is_epoch_start =
        candidate_height > 0 && candidate_height.is_multiple_of(voting_settings.voting_length);
    let epoch_payload = if is_epoch_start {
        // Mode 2 (UTXO-snapshot) bootstrap: until the first post-snapshot
        // boundary block is APPLIED, the view's cumulative validation settings
        // are still launch defaults (the validator accepts that boundary only
        // via its one-shot trust path). If THIS node were to mine that boundary,
        // it would serialize an empty/partial `0x02` block omitting the real
        // pre-snapshot rules (e.g. mainnet 215/409), which full-history peers
        // reject on `exMatchValidationSettings`. Refuse the candidate ONLY while
        // the settings are genuinely untrusted (sentinel armed AND still
        // launch-empty) — a stale armed sentinel whose settings are already
        // seeded mines correctly. The engine skips this one block; boundary
        // mining resumes once the first boundary apply seeds the real settings.
        let mode2_trust_armed = view.mode2_trust_first_epoch_armed().map_err(state_err)?;
        if mode2_settings_untrusted(mode2_trust_armed, &validation_settings) {
            return Err(MiningError::InvalidConfig(format!(
                "epoch-boundary candidate at h={candidate_height} refused: Mode 2 \
                 snapshot trust is armed and the local cumulative validation settings \
                 are not yet established, so the serialized extension would be rejected \
                 by full-history peers. Boundary mining resumes after the first \
                 post-snapshot boundary block is applied."
            )));
        }
        // Tally the just-finished epoch's votes exactly as the validator does
        // (`compute_epoch_votes` over the same canonical headers), then run the
        // pure recompute.
        let reader = ViewChainHeaderReader { view };
        let epoch_votes =
            compute_epoch_votes(&reader, candidate_height, voting_settings.voting_length).map_err(
                |e| MiningError::StateRead {
                    op: "compute_epoch_votes",
                    reason: e.to_string(),
                },
            )?;
        Some(compute_epoch_payload(
            &active_params,
            &validation_settings,
            &epoch_votes,
            candidate_height,
            voting_settings,
        )?)
    } else {
        None
    };
    let block_version = epoch_payload
        .as_ref()
        .map(|p| p.computed.block_version)
        .unwrap_or(active_params.block_version);

    // 2c. Operator votes. At an epoch start these SEED the new epoch's ballot
    //     (so subsequent in-epoch votes for the same id count); off-boundary
    //     they reinforce an already-seeded id. Votes are selected against the
    //     table that takes effect for the epoch being voted on — the RECOMPUTED
    //     set at an epoch start (`vote_selection_params`), so a target the
    //     just-finished epoch already reached isn't re-voted and a parameter
    //     that becomes votable only now (e.g. subblocksPerBlock at EIP-37
    //     activation) can be seeded. `select_candidate_votes` only ever emits a
    //     triple the header-votes validator accepts; at an epoch start the
    //     suppression of decreases / id 9 follows the live rule-215 status
    //     (disabled by mainnet 6.0). Empty targets ⇒ `[0,0,0]`.
    //     Mid-epoch, only the votes the epoch-start header seeded are cast:
    //     the tally counts nothing else. If that header cannot be read the
    //     selection is unrestricted (still a valid header).
    let rule_215_disabled = validation_settings.is_rule_disabled(RULE_HDR_VOTES_UNKNOWN);
    let epoch_start_height =
        candidate_height - candidate_height % voting_settings.voting_length.max(1);
    let epoch_seed = (!is_epoch_start && epoch_start_height > 0 && !voting_targets.is_empty())
        .then(|| {
            ViewChainHeaderReader { view }
                .header_at(epoch_start_height)
                .ok()
        })
        .flatten()
        .map(|header| header.votes);
    let candidate_votes = select_candidate_votes_seeded(
        vote_selection_params(&active_params, epoch_payload.as_ref()),
        voting_targets,
        is_epoch_start,
        rule_215_disabled,
        epoch_seed.as_ref(),
    );

    check_build_cancelled(should_cancel)?;

    // 3. Difficulty retarget (or parent's nBits when non-recalc)
    let new_n_bits = if genesis {
        parent_header.n_bits
    } else {
        let epoch_len = epoch_length_for_height(candidate_height, chain_config);
        let needed_heights = previous_heights_for_recalculation(candidate_height, epoch_len);
        let epoch_headers = load_epoch_headers(view, &needed_heights, &parent_header)?;
        next_n_bits(candidate_height, &epoch_headers, chain_config).map_err(|e| {
            MiningError::IdComputation {
                op: "difficulty_retarget",
                reason: e.to_string(),
            }
        })?
    };

    // 4. Timestamp: clamped monotonic.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(parent_header.timestamp + 1);
    let timestamp = std::cmp::max(now_ms, parent_header.timestamp + 1);

    // 5. Build pre-header. At an epoch boundary the version is the RECOMPUTED
    //    one (a soft-fork activation bumps it here); off-boundary it equals
    //    `active_params.block_version`.
    let pre_header = CandidatePreHeader {
        version: block_version,
        parent_id,
        height: candidate_height,
        timestamp,
        n_bits: new_n_bits,
        votes: candidate_votes.into(),
        miner_pubkey: *miner_pk,
    };

    // 6. Activated script version + last_block_utxo_root.
    let activated_script_version = derive_activated_script_version(pre_header.version);
    let last_block_utxo_root = build_last_block_utxo_root(parent_header.state_root);

    let validation_ctx = CandidateValidationContext {
        pre_header: pre_header.clone(),
        activated_script_version,
        last_headers: last_headers.clone(),
        last_block_utxo_root,
    };

    // 7. Build extension fields: interlinks always, plus — at an epoch
    //    boundary — the recomputed `0x00` parameter map (with the carried-
    //    forward `proposed_update` at id 124) and the `0x02` cumulative
    //    validation-settings chunks. Both are the exact inverse of the parser
    //    the validator runs, so the serialized extension re-parses to the same
    //    params/settings the validator recomputes.
    let mut parent_extension = None;
    let extension_fields = if genesis {
        crate::extension_builder::validate_custom_extension_fields(custom_extension_fields)?;
        let fields = custom_extension_fields
            .iter()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect();
        // The builder below applies this section cap itself; genesis bypasses it.
        crate::extension_builder::validate_candidate_extension_size(&fields)?;
        fields
    } else {
        let parent_extension_bytes = read_parent_extension_bytes(view, &parent_header)?;
        let parent_interlinks = unpack_interlinks_from_extension(&parent_extension_bytes)?;
        parent_extension = Some(
            read_extension(&mut VlqReader::new(&parent_extension_bytes)).map_err(|e| {
                MiningError::Decode {
                    op: "parent_extension",
                    reason: format!("{e:?}"),
                }
            })?,
        );
        // A non-genesis parent must carry interlinks; an empty set means its stored
        // extension is malformed or missing them. Fail the build with a typed error
        // here rather than panicking the engine task downstream (`update_interlinks`
        // asserts a non-empty interlinks vector for a non-genesis header).
        if !is_genesis(&parent_header) && parent_interlinks.is_empty() {
            return Err(MiningError::Decode {
                op: "parent_interlinks",
                reason: "non-genesis parent extension carries no interlinks fields".into(),
            });
        }
        let epoch_boundary_fields = epoch_payload
            .as_ref()
            .map(|p| p.extension_fields())
            .transpose()?
            .unwrap_or_default();
        build_candidate_extension_fields(
            &parent_header,
            &parent_interlinks,
            candidate_height,
            voting_settings.voting_length,
            &epoch_boundary_fields,
            custom_extension_fields,
        )?
    };

    timings.setup = setup_start.elapsed();
    check_build_cancelled(should_cancel)?;

    // 8. Coinbase: emission tx (regimes in `build_emission_tx`). An emission
    //    tx whose box does not resolve, or that cannot be built or does not
    //    pass validation, is left out and
    //    the candidate is built without it: a block without a coinbase is
    //    valid, and requested, rent, mempool and fee transactions can still be
    //    mined. Nothing is built once the per-block reward is zero.
    let phase_start = std::time::Instant::now();
    let emission_box = if genesis {
        Some(crate::genesis::emission_box(view)?)
    } else {
        match lookup_emission_box_from_parent(view, &parent_id, &parent_header, network, reemission)
        {
            Ok(emission_box) => emission_box,
            // The UTXO set does not resolve the tracked box, so no emission
            // transaction can spend it.
            Err(error @ MiningError::EmissionInvariant { .. }) => {
                warn_emission_omitted(candidate_height, "lookup", &error);
                None
            }
            Err(error) => return Err(error),
        }
    };
    let built_emission = match emission_box.as_ref() {
        None => None,
        Some(_) if left_out.emission => None,
        Some(emission_box) => match build_emission_tx(
            view,
            emission_box,
            miner_pk,
            candidate_height,
            monetary,
            reemission,
        ) {
            Ok(built) => built,
            Err(error) => {
                warn_emission_omitted(candidate_height, "build", &error);
                None
            }
        },
    };

    // 9. Validate the emission (coinbase) tx → CheckedTransaction, using the
    //    target voted parameters and accumulated script statuses, matching
    //    the validator that judges the submitted block.
    let params = ProtocolParams::for_block(
        &active_params,
        epoch_payload.as_ref().map(|payload| &payload.computed),
        &validation_settings,
    );
    let block_cap = JitCost::from_block_cost(params.max_block_cost).map_err(|e| {
        MiningError::IdComputation {
            op: "max_block_cost_to_jit",
            reason: format!("{e:?}"),
        }
    })?;
    observation.rent_storage_fee_factor = Some(params.storage_fee_factor);
    let ctx = TransactionContext {
        height: candidate_height,
        miner_pubkey: *miner_pk,
        pre_header_timestamp: timestamp,
        activated_script_version,
        pre_header_version: pre_header.version,
        pre_header_parent_id: parent_id,
        pre_header_n_bits: new_n_bits as u64,
        pre_header_votes: candidate_votes.into(),
    };

    let validated_emission = match built_emission {
        Some((emission_tx, emission_inputs)) => {
            // Validated in the form the block carries.
            let form = block_form(&emission_tx, pre_header.version);
            let emission_size = form.as_ref().map_or(0, |form| form.bytes.len() as u64);
            let mut emission_cost_acc = CostAccumulator::new(block_cap);
            let mut tx_ctx = TxValidationCtx {
                ctx: &ctx,
                params: &params,
                cost: &mut emission_cost_acc,
                last_headers: last_headers.as_slice(),
                rules: TxValidationRules {
                    reemission: reemission_rules,
                },
            };
            let checked = form.map_err(|e| e.to_string()).and_then(|form| {
                validate_transaction_parsed(
                    form.transaction,
                    &form.bytes,
                    emission_inputs,
                    Vec::new(),
                    false,
                    &mut tx_ctx,
                )
                .map_err(|e| format!("{e:?}"))
            });
            match checked {
                Ok(checked) => Some((
                    checked.transaction().clone(),
                    checked,
                    emission_size,
                    emission_cost_acc,
                )),
                Err(error) => {
                    warn_emission_omitted(candidate_height, "validate", &error);
                    None
                }
            }
        }
        None => None,
    };
    let (emission_tx, checked_emission, emission_size, emission_cost_acc) = match validated_emission
    {
        Some((tx, checked, size, cost)) => (Some(tx), Some(checked), size, cost),
        None => (None, None, 0, CostAccumulator::new(block_cap)),
    };
    let emission_cost = emission_cost_acc.total_block_cost();
    let mut final_validation_cost = emission_cost;
    let mut final_section_size = None;
    timings.emission = phase_start.elapsed();
    check_build_cancelled(should_cancel)?;

    // 9b–9e. Block enrichment — skipped wholesale in a Minimal build: no
    //        overlay, no rent claim, no mempool selection, no fee tx. The
    //        minimal template is the strict [emission] prefix of a full
    //        block — same shape, same consensus pipeline below.
    let mut prioritized_count = 0;
    let emission_only =
        (mode == BuildMode::Minimal || left_out.everything_optional) && prioritized.is_empty();
    let (checked_rent, user_checked, checked_fee) = if emission_only {
        (None, Vec::new(), None)
    } else {
        // 9b. Seed an in-block overlay (over the committed state tip — the same
        //     base view the submit-time validator uses) with the emission tx.
        let base: &dyn UtxoView = view;
        let mut overlay = CandidateOverlay::new(base);
        if let Some(tx) = &checked_emission {
            overlay.apply_checked(tx);
        }

        // 9c. Pinned storage-rent self-claim, sized to FILL the block budget.
        //     Sweep the oldest eligible boxes into a claim bounded by the block
        //     cost/size budget (after the coinbase, reserving ~1/16 of the block
        //     for fee-paying user txs), so the pinned [coinbase, rent] prefix can
        //     never exceed max_block_cost / max_block_size — only the block caps
        //     gate a self-mined tx (no consensus per-tx size limit; per-tx counts
        //     cap at 32_767, far above what fits). The claim is applied to the
        //     overlay BEFORE mempool selection so any conflicting fee-bearing
        //     claim on the same box is excluded. Zero fee; proceeds to the
        //     miner P2PK.
        let max_block_cost = params.max_block_cost;
        let safety_gap = block_cost_safety_gap(max_block_cost);
        // Rule306 prices the serialized section against the parent row,
        // while target epoch parameters price the transaction scripts.
        let max_block_size = active_params.max_block_size as u64;
        let priority = select_requested_txs_recording_passes(
            &mut overlay,
            prioritized,
            &ctx,
            &params,
            last_headers.as_slice(),
            max_block_cost
                .saturating_sub(safety_gap)
                .saturating_sub(emission_cost),
            max_block_size
                .saturating_sub(emission_size)
                .saturating_sub(BLOCK_ASSEMBLY_SIZE_RESERVE),
            reemission_rules,
            policy,
            true,
            failures.as_deref_mut(),
            should_cancel,
        )?;
        prioritized_count = priority.checked.len();
        observation.requested_ids = priority
            .checked
            .iter()
            .map(|(tx, _)| Digest32::from_bytes(*tx.tx_id()))
            .collect();
        // Already included request members satisfy operator requirements and
        // must not reserve rent budget or be selected a second time.
        let remaining = (!priority.checked.is_empty()).then(|| {
            let included: HashSet<_> = priority
                .checked
                .iter()
                .map(|(tx, _)| hex::encode(tx.tx_id()))
                .collect();
            let pending = |id: &String| !included.contains(&id.to_ascii_lowercase());
            let mut remaining_policy = policy.clone();
            remaining_policy.required_tx_ids.retain(pending);
            for bundle in &mut remaining_policy.required_bundles {
                bundle.retain(pending);
            }
            remaining_policy
                .required_bundles
                .retain(|bundle| !bundle.is_empty());
            let pending_entry =
                |entry: &&Entry| !included.contains(&hex::encode(entry.tx_id.as_bytes()));
            (
                mempool.filtered(|entry| pending_entry(&entry)),
                private_transactions
                    .iter()
                    .filter(pending_entry)
                    .cloned()
                    .collect::<Vec<_>>(),
                remaining_policy,
            )
        });
        let (mempool, private_transactions, selection_policy) = remaining.as_ref().map_or(
            (mempool, private_transactions, policy),
            |(pool, private, policy)| (pool, private.as_slice(), policy),
        );
        let phase_start = std::time::Instant::now();
        // Rent is built before user selection, so it must leave room for the
        // operator work selected first: the private reservation while private
        // or required transactions wait, and at least the measured size and
        // admission cost of the available requirements and their ancestors.
        let protection = rent_protection(mempool, private_transactions, selection_policy)?;
        let operator_work_waiting = !private_transactions.is_empty() || protection.required_waiting;
        let rent_cost_ceiling = BlockPolicy::rent_ceiling(
            max_block_cost,
            safety_gap
                .saturating_add(emission_cost)
                .saturating_add(priority.total_cost),
            policy.rent_max_cost_basis_points,
            policy.private_reserved_cost_basis_points,
            operator_work_waiting,
            protection.required_cost,
        );
        let rent_size_ceiling = BlockPolicy::rent_ceiling(
            max_block_size,
            emission_size
                .saturating_add(BLOCK_ASSEMBLY_SIZE_RESERVE)
                .saturating_add(priority.total_size),
            policy.rent_max_size_basis_points,
            policy.private_reserved_size_basis_points,
            operator_work_waiting,
            protection.required_size,
        );
        // A box a pooled transaction spends is left to that transaction: its
        // owner pays a fee to move it, and claiming it first would drop that
        // transaction and its fee.
        let pooled_inputs: HashSet<Digest32> = mempool
            .iter()
            .chain(private_transactions.iter())
            .flat_map(|entry| entry.inputs.iter().copied())
            .collect();
        let rent_boxes: Vec<_> = eligible_rent_boxes
            .iter()
            .filter(|box_| {
                box_.box_id().is_ok_and(|id| {
                    !protection.inputs.contains(&id)
                        && !overlay.is_spent(&id)
                        && !pooled_inputs.contains(&id)
                })
            })
            .cloned()
            .collect();
        // A rent claim is optional: a build error leaves it out, never the
        // whole candidate.
        let (checked_rent, rent_cost, rent_size) = match build_budget_bounded_rent_claim_with_policy(
            &rent_boxes,
            candidate_height,
            &params,
            rent_boxes.len(),
            miner_pk,
            &ctx,
            last_headers.as_slice(),
            rent_cost_ceiling,
            rent_size_ceiling,
            reemission_rules,
            policy.rent_token_policy,
            &mut observation.rent_skipped_preservation,
        ) {
            Ok(Some((checked, cost, size))) => {
                overlay.apply_checked(&checked);
                (Some(checked), cost, size)
            }
            Ok(None) => (None, 0, 0),
            Err(MiningError::BuildCancelled) => return Err(MiningError::BuildCancelled),
            Err(error) => {
                warn_rent_claim_omitted(candidate_height, &error);
                observation.rent_skipped_preservation = 0;
                (None, 0, 0)
            }
        };
        final_rent_cost = rent_cost;
        timings.rent = phase_start.elapsed();
        check_build_cancelled(should_cancel)?;

        // 9d. Select mempool transactions into the budget remaining after the
        //     coinbase + rent claim. The overlay (emission + rent applied)
        //     excludes intra-block double-spends and rent conflicts; the budgets
        //     keep the block under the voted cost/size caps (candidate_dry_run
        //     checks neither).
        let phase_start = std::time::Instant::now();
        let cost_budget = max_block_cost
            .saturating_sub(safety_gap)
            .saturating_sub(emission_cost)
            .saturating_sub(priority.total_cost)
            .saturating_sub(fee_collection_cost(priority.fee_boxes, &params))
            .saturating_sub(rent_cost);
        let size_budget = max_block_size
            .saturating_sub(emission_size)
            .saturating_sub(priority.total_size)
            .saturating_sub(rent_size)
            .saturating_sub(BLOCK_ASSEMBLY_SIZE_RESERVE);

        let selected = select_user_txs_with_policy_cancellable(
            &mut overlay,
            mempool,
            &ctx,
            &params,
            last_headers.as_slice(),
            cost_budget,
            size_budget,
            reemission_rules,
            private_transactions,
            selection_policy,
            failures.map(|failures| SelectionMemory {
                failures,
                whole_budget: priority.total_cost == 0 && rent_cost == 0,
            }),
            should_cancel,
        )?;

        // Forward consensus-revalidation-failure suspects to the
        // caller. Copied (Digest32 is Copy) so `selected` stays intact for the
        // fee-trim below.
        suspects_out.extend(selected.suspects.iter().copied());

        // 9e. Decide the final user set + fee tx. Trim the lowest-priority user
        //     tx (rebuilding the fee tx) until the assembled block fits BOTH the
        //     voted cost cap — emission + rent + user txs + the fee tx's OWN
        //     cost, under a safety gap — and the BlockTransactions size cap
        //     (rule 306). `candidate_dry_run` checks neither. Selection kept the
        //     fee tx's cost free, so there is something to trim only when fee
        //     boxes carry tokens or the section size does not fit. The fee tx is
        //     validated against a FRESH overlay
        //     rebuilt from the kept set, so a trimmed tx never leaves a stale
        //     spend behind. A fee tx that fails validation trims the same way
        //     (reason `fee_collection_invalid`), at most MAX_FEE_TX_TRIMS
        //     times, and then builds without fee collection instead of
        //     failing the build.
        observation.excluded.extend(selected.excluded);
        let required_ids = selected.required;
        let mut user_checked = priority.checked;
        user_checked.extend(selected.checked);
        let cost_ceiling = max_block_cost.saturating_sub(safety_gap);
        // Set once the fee tx fails validation with nothing left to trim, or
        // after MAX_FEE_TX_TRIMS trims did not fix it: the block is then built
        // without fee collection (the fee boxes stay unspent) rather than not
        // at all. The cap keeps a failure that no user tx causes from
        // trimming every optional tx, one full rebuild at a time.
        let mut skip_fee_tx = left_out.fee_collection;
        let mut fee_tx_trims = 0usize;
        let checked_fee = loop {
            check_build_cancelled(should_cancel)?;
            let user_raw: Vec<Transaction> = user_checked
                .iter()
                .map(|(c, _)| c.transaction().clone())
                .collect();
            let fee_tx_opt = if skip_fee_tx {
                None
            } else {
                build_fee_tx(&user_raw, miner_pk, candidate_height, &params)?
            };
            check_build_cancelled(should_cancel)?;

            // Fresh overlay over [emission, rent, kept user txs] so the fee tx's
            // inputs resolve against exactly the block's contents.
            let mut fee_overlay = CandidateOverlay::new(base);
            if let Some(tx) = &checked_emission {
                fee_overlay.apply_checked(tx);
            }
            for (c, _) in user_checked.iter().take(prioritized_count) {
                check_build_cancelled(should_cancel)?;
                fee_overlay.apply_checked(c);
            }
            if let Some(cr) = &checked_rent {
                fee_overlay.apply_checked(cr);
            }
            for (c, _) in user_checked.iter().skip(prioritized_count) {
                check_build_cancelled(should_cancel)?;
                fee_overlay.apply_checked(c);
            }

            let (checked_fee, fee_cost) = match &fee_tx_opt {
                Some(fee_tx) => {
                    let fee_form = block_form(fee_tx, pre_header.version);
                    let (fee_inputs, fee_data_inputs) =
                        fee_overlay.resolve_tx(fee_tx).ok_or_else(|| {
                            MiningError::IdComputation {
                                op: "fee_tx_resolve",
                                reason:
                                    "fee-proposition box not resolvable against in-block overlay"
                                        .into(),
                            }
                        })?;
                    let mut fee_cost_acc = CostAccumulator::new(block_cap);
                    check_build_cancelled(should_cancel)?;
                    let validated = fee_form.map_err(|e| e.to_string()).and_then(|form| {
                        let mut fee_ctx = TxValidationCtx {
                            ctx: &ctx,
                            params: &params,
                            cost: &mut fee_cost_acc,
                            last_headers: last_headers.as_slice(),
                            rules: TxValidationRules {
                                reemission: reemission_rules,
                            },
                        };
                        validate_transaction_parsed(
                            form.transaction,
                            &form.bytes,
                            fee_inputs,
                            fee_data_inputs,
                            false,
                            &mut fee_ctx,
                        )
                        .map_err(|e| e.to_string())
                    });
                    match validated {
                        Ok(cf) => (Some(cf), fee_cost_acc.total_block_cost()),
                        // A fee tx the validator rejects must not cost the
                        // template: drop the lowest-priority user tx (its fee
                        // outputs may be the cause) and retry, at most
                        // MAX_FEE_TX_TRIMS times; then, or with nothing left
                        // to trim, build without fee collection.
                        Err(_) => {
                            if !trim_after_fee_tx_failure(
                                user_checked.len(),
                                prioritized_count,
                                fee_tx_trims,
                            ) {
                                skip_fee_tx = true;
                            } else if let Some((transaction, _)) = user_checked.pop() {
                                fee_tx_trims += 1;
                                let id = Digest32::from_bytes(*transaction.tx_id());
                                observation.excluded.push(ExcludedTransaction::new(
                                    id,
                                    "fee_collection_invalid",
                                    required_ids.contains(&id),
                                ));
                            }
                            continue;
                        }
                    }
                }
                None => (None, 0),
            };

            let user_cost: u64 = user_checked.iter().map(|(_, cost)| *cost).sum();
            let total_cost = emission_cost
                .saturating_add(rent_cost)
                .saturating_add(user_cost)
                .saturating_add(fee_cost);

            let mut probe: Vec<Transaction> = Vec::with_capacity(3 + user_raw.len());
            probe.extend(emission_tx.iter().cloned());
            probe.extend(user_raw.iter().take(prioritized_count).cloned());
            if let Some(cr) = &checked_rent {
                probe.push(cr.transaction().clone());
            }
            probe.extend(user_raw.into_iter().skip(prioritized_count));
            if let Some(ft) = &fee_tx_opt {
                probe.push(ft.clone());
            }
            check_build_cancelled(should_cancel)?;
            let section_size = block_transactions_section_size(&probe, pre_header.version)?;
            check_build_cancelled(should_cancel)?;

            // CandidateGenerator uses a strict cost ceiling.
            // https://github.com/ergoplatform/ergo/blob/v6.0.7/src/main/scala/org/ergoplatform/mining/CandidateGenerator.scala#L925
            if (total_cost < cost_ceiling && section_size <= max_block_size as usize)
                || user_checked.is_empty()
            {
                if total_cost >= cost_ceiling || section_size > max_block_size as usize {
                    return Err(MiningError::IdComputation {
                        op: "candidate_block_budget",
                        reason: "pinned block transactions exceed the block budget".into(),
                    });
                }
                final_fee_cost = fee_cost;
                final_validation_cost = total_cost;
                final_section_size = Some(section_size as u64);
                break checked_fee;
            }
            if user_checked.len() <= prioritized_count {
                return Err(MiningError::InvalidRequest(
                    "requested prefix and final fee transaction exceed the block budget".into(),
                ));
            }
            // Selection ordered requirements first, so a required transaction
            // is trimmed only after every optional one; it is then reported
            // rather than withholding the candidate.
            if let Some((transaction, _)) = user_checked.last() {
                let id = Digest32::from_bytes(*transaction.tx_id());
                observation.excluded.push(ExcludedTransaction::new(
                    id,
                    "final_fee_or_section_budget",
                    required_ids.contains(&id),
                ));
            }
            user_checked.pop();
        };
        timings.select = phase_start.elapsed();

        (checked_rent, user_checked, checked_fee)
    };

    // 9f. Assemble the final tx list in block order:
    //     emission, supplied transactions, rent, mempool transactions, fee.
    let selected_transaction_count = user_checked.len().saturating_sub(prioritized_count) as u32;
    let fees_nano_erg = checked_fee.as_ref().map_or(0, |fee| {
        fee.transaction()
            .output_candidates
            .iter()
            .map(|o| o.value)
            .sum()
    });
    let mut checked: Vec<CheckedTransaction> = Vec::with_capacity(3 + user_checked.len());
    if let Some(emission) = checked_emission {
        observation.transactions.push(TransactionObservation {
            category: "emission",
            validation_cost: emission_cost,
            fee_nano_erg: 0,
            resolved_inputs: emission.resolved_inputs().to_vec(),
        });
        checked.push(emission);
    }
    let mut user_checked = user_checked.into_iter();
    for (c, cost) in user_checked.by_ref().take(prioritized_count) {
        let id = Digest32::from_bytes(*c.tx_id());
        observation.transactions.push(TransactionObservation {
            category: if private_ids.contains(&id) {
                "private"
            } else {
                "requested"
            },
            validation_cost: cost,
            fee_nano_erg: c
                .transaction()
                .output_candidates
                .iter()
                .filter(|output| {
                    output.ergo_tree_bytes()
                        == ergo_mempool::validator::MAINNET_FEE_PROPOSITION_BYTES
                })
                .map(|output| output.value)
                .sum(),
            resolved_inputs: c.resolved_inputs().to_vec(),
        });
        checked.push(c);
    }
    if let Some(cr) = checked_rent {
        observation.transactions.push(TransactionObservation {
            category: "rent",
            validation_cost: final_rent_cost,
            fee_nano_erg: 0,
            resolved_inputs: cr.resolved_inputs().to_vec(),
        });
        checked.push(cr);
    }
    for (c, cost) in user_checked {
        let id = Digest32::from_bytes(*c.tx_id());
        let fee = mempool
            .iter()
            .chain(private_transactions)
            .find(|entry| entry.tx_id == id)
            .map_or(0, |entry| entry.fee);
        observation.transactions.push(TransactionObservation {
            category: if private_ids.contains(&id) {
                "private"
            } else {
                "public"
            },
            validation_cost: cost,
            fee_nano_erg: fee,
            resolved_inputs: Vec::new(),
        });
        checked.push(c);
    }
    if let Some(cf) = checked_fee {
        observation.transactions.push(TransactionObservation {
            category: "fees",
            validation_cost: final_fee_cost,
            fee_nano_erg: 0,
            resolved_inputs: cf.resolved_inputs().to_vec(),
        });
        checked.push(cf);
    }
    // BlockTransactions.scala:42 requires a non-empty section, including after
    // emission ends. Wait for a rent claim or user transaction before mining.
    if checked.is_empty() {
        return Ok(None);
    }
    let raw_txs: Vec<Transaction> = checked.iter().map(|c| c.transaction().clone()).collect();
    // Full builds already measured the final section in the trim loop. Minimal
    // builds measure their emission-only section once, outside the serve path.
    let transactions_size_bytes = match final_section_size {
        Some(size) => size,
        None => block_transactions_section_size(&raw_txs, pre_header.version)? as u64,
    };

    // 10. Dry-run AVL+ to obtain new_state_root + raw_proof_bytes.
    check_build_cancelled(should_cancel)?;
    let phase_start = std::time::Instant::now();
    let (new_state_root, ad_proof_bytes, snapshot_tip_id) =
        view.candidate_dry_run(&checked).map_err(state_err)?;
    timings.dryrun = phase_start.elapsed();
    check_build_cancelled(should_cancel)?;

    // 11. Parent-id guard: best-full advanced during generation.
    if snapshot_tip_id != parent_id {
        return Ok(None);
    }

    // 12. Compute roots.
    let phase_start = std::time::Instant::now();
    let ad_proofs_root = Digest32::from_bytes(*blake2b256(&ad_proof_bytes).as_bytes());

    // Every entry passed consensus validation under this candidate's context.
    // Its id is immutable and already derived from exactly these transaction
    // bytes; reuse it instead of serializing bytes-to-sign again.
    let tx_ids_owned: Vec<[u8; 32]> = checked.iter().map(|tx| *tx.tx_id()).collect();
    let witness_ids_owned: Vec<Vec<u8>> = if pre_header.version >= 2 {
        raw_txs
            .iter()
            .map(|tx| {
                let mut all_proofs = Vec::new();
                for input in &tx.inputs {
                    all_proofs.extend_from_slice(&input.spending_proof.proof);
                }
                blake2b256(&all_proofs).as_bytes()[1..].to_vec()
            })
            .collect()
    } else {
        Vec::new()
    };

    let tx_id_slices: Vec<&[u8]> = tx_ids_owned.iter().map(|id| id.as_slice()).collect();
    let wit_slices: Vec<&[u8]> = witness_ids_owned.iter().map(|w| w.as_slice()).collect();
    let transactions_root_bytes = if pre_header.version >= 2 {
        transactions_root(&tx_id_slices, Some(&wit_slices))
    } else {
        transactions_root(&tx_id_slices, None)
    };

    let extension_field_refs: Vec<(&[u8], &[u8])> = extension_fields
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let extension_root_bytes = extension_root(&extension_field_refs);
    timings.roots = phase_start.elapsed();
    check_build_cancelled(should_cancel)?;

    // 13. Assemble header with placeholder solution.
    let placeholder_solution = AutolykosSolution::V2 {
        pk: ergo_primitives::group_element::GroupElement::from(*miner_pk),
        nonce: [0u8; 8],
    };
    let header = Header {
        version: pre_header.version,
        parent_id: Digest32::from_bytes(parent_id).into(),
        ad_proofs_root,
        transactions_root: Digest32::from_bytes(transactions_root_bytes),
        state_root: new_state_root,
        timestamp,
        extension_root: Digest32::from_bytes(extension_root_bytes),
        n_bits: new_n_bits,
        height: candidate_height,
        votes: candidate_votes,
        unparsed_bytes: Vec::new(),
        solution: placeholder_solution,
    };

    // 13b. Judge the block as a receiving node will, from its own bytes.
    //      Publishing work for a block this node refuses would waste it.
    //      The first block of a devnet has no parent to be judged against and
    //      is applied by a path of its own.
    if !genesis {
        crate::assembled_block::check_assembled_block(
            &header,
            &raw_txs,
            &extension_fields,
            &crate::assembled_block::AssembledBlockContext {
                parent: &parent_header,
                parent_extension: parent_extension.as_ref(),
                last_headers: &last_headers,
                utxo: view,
                params: &params,
                max_block_size: active_params.max_block_size as u32,
                voting_length: voting_settings.voting_length,
                votes_unknown_rule_disabled: rule_215_disabled,
                reemission: reemission_rules,
            },
        )
        .map_err(|fault| {
            // A failure that names no transaction is met by leaving out the
            // lowest-priority optional one.
            let index = fault.transaction.or_else(|| {
                observation
                    .transactions
                    .iter()
                    .rposition(|tx| matches!(tx.category, "public" | "private"))
            });
            MiningError::AssembledBlockRefused {
                category: index.map_or("block", |i| observation.transactions[i].category),
                tx_id: index.map(|i| Digest32::from_bytes(*checked[i].tx_id())),
                named: fault.transaction.is_some(),
                reason: fault.reason,
            }
        })?;
    }
    check_build_cancelled(should_cancel)?;

    // 14. Compute work message + target.
    let header_without_pow_bytes = serialize_header_without_pow(&header)?;
    let msg: [u8; 32] = *blake2b256(&header_without_pow_bytes).as_bytes();
    let target = get_target(new_n_bits);

    // 15. Build the typed work message (JSON marshalling happens at the
    //     node's mining bridge).
    let work_msg = WorkMessage {
        msg,
        target: target.clone(),
        height: candidate_height,
        pk: *miner_pk,
        proof: upcoming_transactions_proof(&header, &raw_txs, prioritized)?,
        metrics: CandidateMetrics {
            transaction_count: raw_txs.len() as u32,
            selected_transaction_count,
            fees_nano_erg,
            transactions_size_bytes,
            max_block_size_bytes: active_params.max_block_size as u64,
            validation_cost: final_validation_cost,
            max_block_cost: params.max_block_cost,
        },
    };

    // 16. Pack the cached candidate.
    let candidate = Candidate {
        header,
        validation_ctx,
        observation,
        transactions: raw_txs,
        ad_proof_bytes,
        extension_fields,
        msg,
        target,
        parent_id,
    };

    let _ = (validation_settings,); // reserved for v2 user-tx validation

    check_build_cancelled(should_cancel)?;
    timings.assembly = build_start.elapsed().saturating_sub(
        timings.setup
            + timings.emission
            + timings.rent
            + timings.select
            + timings.dryrun
            + timings.roots,
    );
    Ok(Some((candidate, work_msg, timings)))
}

// ---- private helpers ----

/// Headroom reserved under `max_block_size` when budgeting mempool
/// selection, leaving room for the fee tx + section framing. The exact
/// `block_transactions_section_size` guard trims the assembly if it still
/// overruns, so this only reduces how often that trim loop runs.
const BLOCK_ASSEMBLY_SIZE_RESERVE: u64 = 32_768;

/// Emission (coinbase) transaction for `candidate_height` and the boxes it
/// spends, or `None` once the per-block reward is zero (end of emission).
/// Regimes, as in Scala `CandidateGenerator.collectRewards`:
/// - EIP-27 configured and `height > activation_height`: one input; the
///   emission box's reemission stash pays the miner's share.
/// - EIP-27 configured and `height == activation_height`: two inputs, the
///   emission box and the configured injection box, whose NFT and token
///   stash move into the new emission box.
/// - otherwise (pre-activation, or no EIP-27 on this network): pre-EIP-27
///   emission tx.
fn build_emission_tx<V: CandidateStateView>(
    view: &V,
    emission_box: &ErgoBox,
    miner_pk: &[u8; 33],
    candidate_height: u32,
    monetary: &MonetarySettings,
    reemission: Option<&ReemissionSettings>,
) -> Result<Option<(Transaction, Vec<ErgoBox>)>, MiningError> {
    if miners_reward_at_height(candidate_height, monetary) == 0 {
        return Ok(None);
    }
    let built = match reemission {
        Some(reem) if candidate_height > reem.activation_height => (
            build_post_eip27_emission_tx(emission_box, miner_pk, candidate_height, monetary, reem)?,
            vec![emission_box.clone()],
        ),
        Some(reem) if candidate_height == reem.activation_height => {
            let injection_box = view.get_box(&reem.injection_box_id).ok_or_else(|| {
                MiningError::EmissionInvariant {
                    op: "injection_box_lookup",
                    reason: format!(
                        "injection box {} is absent from committed UTXO state",
                        hex::encode(reem.injection_box_id.as_bytes())
                    ),
                }
            })?;
            let tx = build_activation_emission_tx(
                emission_box,
                &injection_box,
                miner_pk,
                candidate_height,
                monetary,
                reem,
            )?;
            (tx, vec![emission_box.clone(), injection_box])
        }
        _ => (
            build_pre_eip27_emission_tx(emission_box, miner_pk, candidate_height, monetary)?,
            vec![emission_box.clone()],
        ),
    };
    Ok(Some(built))
}

/// Height of the last candidate whose emission tx was left out, so the
/// warning fires once per height rather than on every same-height rebuild.
static LAST_EMISSION_OMITTED_HEIGHT: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(u32::MAX);

fn warn_emission_omitted(height: u32, stage: &'static str, error: &dyn std::fmt::Debug) {
    let previous = LAST_EMISSION_OMITTED_HEIGHT.swap(height, std::sync::atomic::Ordering::Relaxed);
    if previous != height {
        tracing::warn!(
            height,
            stage,
            error = ?error,
            "mining: emission transaction left out of the candidate",
        );
    }
}

/// Height of the last candidate whose rent claim failed to build.
static LAST_RENT_OMITTED_HEIGHT: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(u32::MAX);

fn warn_rent_claim_omitted(height: u32, error: &MiningError) {
    let previous = LAST_RENT_OMITTED_HEIGHT.swap(height, std::sync::atomic::Ordering::Relaxed);
    if previous != height {
        tracing::warn!(
            height,
            error = %error,
            "mining: storage-rent claim left out of the candidate",
        );
    }
}

/// Serialized length of the `BlockTransactions` section (the rule-306
/// input). Mirrors `ergo-validation::check_block_transactions_size`, which
/// re-serializes via `write_block_transactions_with_version`. The header id
/// is a placeholder — only the byte length matters, and that is independent
/// of the 32-byte id's value.
fn block_transactions_section_size(
    txs: &[Transaction],
    block_version: u8,
) -> Result<usize, MiningError> {
    let bt = BlockTransactions {
        header_id: Digest32::from_bytes([0u8; 32]).into(),
        transactions: txs.to_vec(),
    };
    let mut w = VlqWriter::new();
    write_block_transactions_with_version(&mut w, &bt, block_version).map_err(|e| {
        MiningError::IdComputation {
            op: "block_transactions_size",
            reason: format!("{e:?}"),
        }
    })?;
    Ok(w.result().len())
}

fn state_err(e: ergo_state::store::StateError) -> MiningError {
    MiningError::StateRead {
        op: "candidate_assembly",
        reason: format!("{e:?}"),
    }
}

/// Recomputed data an epoch-boundary candidate must carry: the next-epoch
/// active parameter set (whose serialized `0x00` fields + `block_version` the
/// header uses) and the cumulative validation-settings update (`0x02` fields).
#[derive(Debug)]
struct EpochBoundaryPayload {
    /// Next-epoch active params from `compute_next_params` — the SAME value the
    /// block validator recomputes, so its serialized `0x00` fields satisfy
    /// `exMatchParameters` and its `block_version` satisfies `exBlockVersion`.
    computed: ActiveProtocolParameters,
    /// Cumulative `ErgoValidationSettings.update_from_initial` after applying
    /// this epoch's `activated_update` — its serialized `0x02` chunks satisfy
    /// `exMatchValidationSettings`. Empty on chains/heights with no activated
    /// validation-settings update (e.g. all of mainnet through v3).
    cumulative: ErgoValidationSettingsUpdate,
}

impl EpochBoundaryPayload {
    /// The `0x00` parameter fields + `0x02` validation-settings chunks for the
    /// extension, in a deterministic order (params then settings) so the
    /// off-loop and on-loop builds produce byte-identical extensions.
    fn extension_fields(
        &self,
    ) -> Result<ergo_validation::active_params::ActiveParameterFields, MiningError> {
        let mut fields = active_params_to_extension_fields(&self.computed).map_err(|error| {
            MiningError::Decode {
                op: "epoch_parameters",
                reason: error.to_string(),
            }
        })?;
        fields.extend(validation_settings_update_to_extension_fields(
            &self.cumulative,
        ));
        Ok(fields)
    }
}

/// [`ChainHeaderReader`] over a [`CandidateStateView`]: resolves a height to its
/// canonical applied-chain header and projects the `votes` the epoch tally
/// needs. Used only at an epoch boundary, walking the just-finished epoch.
struct ViewChainHeaderReader<'a, V: CandidateStateView> {
    view: &'a V,
}

impl<V: CandidateStateView> ChainHeaderReader for ViewChainHeaderReader<'_, V> {
    fn header_at(&self, height: u32) -> Result<HeaderView, ChainHeaderReaderError> {
        let backend = |msg: String| ChainHeaderReaderError::Backend {
            height,
            source: Box::new(std::io::Error::other(msg)),
        };
        let id = self
            .view
            .header_id_at_height(height)
            .map_err(|e| backend(format!("header_id_at_height h={height}: {e:?}")))?
            .ok_or(ChainHeaderReaderError::NotFound(height))?;
        let bytes = self
            .view
            .get_header_bytes(&id)
            .map_err(|e| backend(format!("get_header_bytes h={height}: {e:?}")))?
            .ok_or(ChainHeaderReaderError::NotFound(height))?;
        let mut r = VlqReader::new(&bytes);
        let hdr =
            read_header(&mut r).map_err(|e| backend(format!("decode header h={height}: {e:?}")))?;
        Ok(HeaderView { votes: hdr.votes })
    }
}

/// Whether an epoch-boundary candidate must be refused because the local
/// cumulative validation settings are NOT yet trustworthy — the Mode 2
/// (UTXO-snapshot) bootstrap window. This mirrors the validator's trust gate
/// (`validate_epoch_extension` fires its one-shot trust path only when
/// `prev_settings.update_from_initial == empty()`): refuse ONLY when the Mode 2
/// sentinel is armed AND the settings are still launch-empty. A STALE armed
/// sentinel whose settings are already seeded (crash after the trusted boundary
/// applied but before `consume`, or a best-effort persisted-clear that failed)
/// can serialize the real `0x02` block correctly, so it is NOT refused; and
/// legitimately-empty pre-soft-fork settings on a normal node (sentinel not
/// armed) mine normally.
fn mode2_settings_untrusted(
    mode2_trust_armed: bool,
    validation_settings: &ErgoValidationSettings,
) -> bool {
    mode2_trust_armed
        && validation_settings.update_from_initial == ErgoValidationSettingsUpdate::empty()
}

/// The active parameter table the operator's votes are selected against. At an
/// epoch start the votes seed the NEW epoch, whose table is the recomputed
/// `epoch_payload.computed` set — selecting against it avoids re-voting a target
/// the just-finished epoch already reached, and lets a parameter that first
/// becomes present in the new epoch (e.g. `subblocksPerBlock` at EIP-37
/// activation) be seeded in its first active epoch. Off-boundary,
/// `active_params` IS the live table.
fn vote_selection_params<'a>(
    active_params: &'a ActiveProtocolParameters,
    epoch_payload: Option<&'a EpochBoundaryPayload>,
) -> &'a ActiveProtocolParameters {
    epoch_payload.map(|p| &p.computed).unwrap_or(active_params)
}

/// Run the next-epoch recompute for an epoch-boundary candidate, mirroring the
/// block validator (`block_proc.rs` → `validate_epoch_extension` →
/// `compute_next_params`). Pure (the `epoch_votes` tally is supplied by the
/// caller). The miner runs the IDENTICAL computation the validator will, so a
/// peer re-running it accepts the produced block by construction:
///
/// * `epoch_votes` is the just-finished epoch's tally, from the SAME
///   [`compute_epoch_votes`] walk the validator performs over the canonical
///   chain.
/// * `proposed_update` is CARRIED FORWARD from the previous epoch
///   (`active_params.proposed_update`), never reset — resetting would disrupt an
///   in-progress soft-fork vote. This node never casts a soft-fork (120) vote,
///   so `fork_vote` is `false`.
/// * the cumulative validation settings are `prev_settings.updated(activated)`.
///
/// The genesis-era first boundary (`active_params.epoch_start_height == 0`)
/// takes Scala's bypass path, which this does not reproduce; a live node is
/// always far past it, so that case is refused rather than mis-built.
fn compute_epoch_payload(
    active_params: &ActiveProtocolParameters,
    validation_settings: &ErgoValidationSettings,
    epoch_votes: &[(i8, i32)],
    candidate_height: u32,
    voting_settings: &VotingSettings,
) -> Result<EpochBoundaryPayload, MiningError> {
    if active_params.epoch_start_height == 0 {
        return Err(MiningError::InvalidConfig(format!(
            "genesis-era epoch-boundary candidate at h={candidate_height} not supported \
             (the previous epoch starts at genesis; the validator's genesis bypass \
             path is not reproduced here)"
        )));
    }
    // Carry forward the in-flight proposal; never reset to empty.
    let proposed = active_params.proposed_update.clone();
    let (computed, activated_update) = compute_next_params(
        active_params,
        epoch_votes,
        false, // we never emit a soft-fork (120) vote
        &proposed,
        candidate_height,
        voting_settings,
    )
    .map_err(|e| MiningError::IdComputation {
        op: "compute_next_params",
        reason: e.to_string(),
    })?;
    // UpcomingStateContext applies Sigma status updates before building work.
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/nodeView/state/ErgoStateContext.scala#L139
    activated_update
        .validate_sigma_status_ids()
        .map_err(|e| MiningError::IdComputation {
            op: "validation_settings_update",
            reason: e.to_string(),
        })?;
    let cumulative = validation_settings
        .updated(&activated_update)
        .update_from_initial;
    Ok(EpochBoundaryPayload {
        computed,
        cumulative,
    })
}

fn load_epoch_headers<V: CandidateStateView>(
    view: &V,
    needed: &[u32],
    parent_header: &Header,
) -> Result<Vec<Header>, MiningError> {
    let mut out = Vec::with_capacity(needed.len());
    for &h in needed {
        if h == 0 {
            // genesis pseudo-height: Scala's flatMap silently drops
            continue;
        }
        if h == parent_header.height {
            out.push(parent_header.clone());
            continue;
        }
        let id = view
            .header_id_at_height(h)
            .map_err(state_err)?
            .ok_or_else(|| MiningError::StateRead {
                op: "load_epoch_headers",
                reason: format!("no header at height {h}"),
            })?;
        let bytes = view
            .get_header_bytes(&id)
            .map_err(state_err)?
            .ok_or_else(|| MiningError::StateRead {
                op: "load_epoch_headers",
                reason: format!("header bytes missing for id {}", hex::encode(id)),
            })?;
        let mut r = VlqReader::new(&bytes);
        let hdr = read_header(&mut r).map_err(|e| MiningError::Decode {
            op: "epoch_header",
            reason: format!("h={h}: {e:?}"),
        })?;
        out.push(hdr);
    }
    Ok(out)
}

fn read_parent_extension_bytes<V: CandidateStateView>(
    view: &V,
    parent_header: &Header,
) -> Result<Vec<u8>, MiningError> {
    use ergo_ser::modifier_id::{compute_section_id, TYPE_EXTENSION};
    let parent_header_id: [u8; 32] = {
        // header_id is blake2b256 of full serialized header. We have the
        // parent in hand; re-serialize to compute.
        let (_, id) = ergo_ser::header::serialize_header(parent_header)?;
        *id.as_bytes()
    };
    let ext_section_id = compute_section_id(
        TYPE_EXTENSION,
        &parent_header_id,
        parent_header.extension_root.as_bytes(),
    );
    view.block_section(&ext_section_id)
        .map_err(state_err)?
        .ok_or_else(|| MiningError::StateRead {
            op: "load_parent_extension",
            reason: format!(
                "extension section {} not stored",
                hex::encode(ext_section_id)
            ),
        })
}

fn unpack_interlinks_from_extension(
    extension_bytes: &[u8],
) -> Result<Vec<ergo_primitives::digest::ModifierId>, MiningError> {
    // The parent's Extension section is stored in the canonical Scala wire
    // format — `[32-byte header_id][u16 n_fields]` then per field
    // `[2-byte key][u8 val_len][val]` — the exact shape `write_extension`
    // emits and block-apply / peer ingest persist. Decode it with the
    // canonical `read_extension` so the 2-byte keys (and thus the interlinks
    // fields) align with how blocks are actually written; a bespoke parser
    // would mis-frame every field.
    let mut r = VlqReader::new(extension_bytes);
    let ext = ergo_ser::extension::read_extension(&mut r).map_err(|e| MiningError::Decode {
        op: "parent_extension",
        reason: format!("{e:?}"),
    })?;
    // `unpack_interlinks` keeps only the interlinks-prefixed fields and ignores
    // any others (voted params, etc.).
    let pairs: Vec<(Vec<u8>, Vec<u8>)> = ext
        .fields
        .into_iter()
        .map(|f| (f.key.to_vec(), f.value))
        .collect();
    unpack_interlinks(&pairs).map_err(|e| MiningError::Decode {
        op: "interlinks",
        reason: format!("{e:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::ModifierId;
    use ergo_ser::extension::{write_extension, Extension, ExtensionField};
    use ergo_state::store::StateError;
    use ergo_validation::popow::algos::pack_interlinks;
    use serde::Deserialize;

    #[test]
    fn fee_tx_failures_trim_at_most_the_cap_and_never_prioritized_txs() {
        // Ten optional txs behind two prioritized ones: a fee tx that keeps
        // failing trims MAX_FEE_TX_TRIMS of them, then fee collection is
        // skipped and the other seven stay in the block.
        let (mut user_txs, prioritized, mut trims) = (12, 2, 0);
        while trim_after_fee_tx_failure(user_txs, prioritized, trims) {
            user_txs -= 1;
            trims += 1;
        }
        assert_eq!(trims, MAX_FEE_TX_TRIMS);
        assert_eq!(user_txs, 12 - MAX_FEE_TX_TRIMS);
        // Fewer optional txs than the cap: all of them, but no prioritized one.
        assert!(trim_after_fee_tx_failure(3, 2, 0));
        assert!(!trim_after_fee_tx_failure(2, 2, 0));
    }

    // ----- helpers -----

    /// Captured mainnet interlinks corpus entry (subset of fields needed
    /// here). Same JSON the `extension_builder` tests load.
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct InterlinksVector {
        height: u32,
        header_id: String,
        version: u8,
        n_interlinks_fields: usize,
        n_extension_fields_total: usize,
        interlinks_fields: Vec<[String; 2]>,
    }

    fn load_corpus(h: u32) -> InterlinksVector {
        let path = format!(
            "{}/../test-vectors/mining/interlinks_corpus/{}.json",
            env!("CARGO_MANIFEST_DIR"),
            h
        );
        serde_json::from_slice(&std::fs::read(&path).expect("read corpus")).expect("parse corpus")
    }

    /// Serialize an interlinks vector into the canonical Extension section
    /// bytes — `pack_interlinks` into 2-byte-keyed fields, then
    /// `write_extension` — i.e. exactly what `store_mined_sections` / peer
    /// ingest persist for a block's parent. This is the byte form the read
    /// side under test must accept.
    fn canonical_extension_bytes(header_id: [u8; 32], interlinks: &[ModifierId]) -> Vec<u8> {
        let fields = pack_interlinks(interlinks);
        let ext = Extension {
            header_id: ModifierId::from_bytes(header_id),
            fields: fields
                .into_iter()
                .map(|(k, v)| ExtensionField {
                    key: <[u8; 2]>::try_from(k.as_slice()).expect("interlinks key is 2 bytes"),
                    value: v,
                })
                .collect(),
        };
        let mut w = VlqWriter::new();
        write_extension(&mut w, &ext).expect("write extension");
        w.result()
    }

    struct ExhaustedView {
        header: Header,
    }

    impl UtxoView for ExhaustedView {
        fn get_box(&self, _: &Digest32) -> Option<ErgoBox> {
            None
        }
    }

    impl CandidateStateView for ExhaustedView {
        fn emission_identity(&self, _: &[u8; 32]) -> Result<Option<Option<Digest32>>, StateError> {
            Ok(Some(None))
        }
        fn best_full_block_id(&self) -> [u8; 32] {
            [0x12; 32]
        }
        fn best_full_block_height(&self) -> u32 {
            self.header.height
        }
        fn get_header_bytes(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            Ok(Some(
                ergo_ser::header::serialize_header(&self.header).unwrap().0,
            ))
        }
        fn header_id_at_height(&self, _: u32) -> Result<Option<[u8; 32]>, StateError> {
            Ok(Some(self.best_full_block_id()))
        }
        fn block_section(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            Ok(Some(canonical_extension_bytes(
                self.best_full_block_id(),
                &[ModifierId::from_bytes([1; 32])],
            )))
        }
        fn last_applied_chain_window_10(&self) -> Result<[Header; 10], StateError> {
            Ok(std::array::from_fn(|i| {
                let mut h = self.header.clone();
                h.height -= i as u32;
                h
            }))
        }
        fn tip_snapshot_params(
            &self,
        ) -> Result<
            (
                ActiveProtocolParameters,
                ergo_validation::ErgoValidationSettings,
            ),
            StateError,
        > {
            Ok((
                ergo_validation::scala_launch(),
                ergo_validation::ErgoValidationSettings::default(),
            ))
        }
        fn candidate_dry_run(
            &self,
            checked: &[CheckedTransaction],
        ) -> Result<(ergo_primitives::digest::ADDigest, Vec<u8>, [u8; 32]), StateError> {
            assert!(
                checked.is_empty(),
                "exhausted emission must not create a transaction"
            );
            Ok((self.header.state_root, vec![], self.best_full_block_id()))
        }
        fn mode2_trust_first_epoch_armed(&self) -> Result<bool, StateError> {
            Ok(false)
        }
    }

    // ----- happy path -----

    #[test]
    fn candidate_exhausted_emission_without_transactions_returns_none() {
        let mut header = crate::genesis::parent_header();
        header.height = 14;
        header.n_bits = 16_842_752;
        let view = ExhaustedView { header };
        for mode in [BuildMode::Minimal, BuildMode::Full] {
            let candidate = generate_candidate(
                &view,
                ergo_chain_spec::Network::Mainnet,
                mode,
                &MempoolReadSnapshot::empty(),
                &[0x02; 33],
                &MonetarySettings::mainnet(),
                None,
                None,
                &DifficultyParams::mainnet(),
                &[],
                &BTreeMap::new(),
                &VotingSettings::mainnet(),
                &[],
                &mut vec![],
            )
            .unwrap();
            assert!(candidate.is_none());
        }
    }

    fn generate_with_custom_fields(
        view: &ExhaustedView,
        network: ergo_chain_spec::Network,
        custom: &[([u8; 2], Vec<u8>)],
    ) -> Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError> {
        generate_candidate(
            view,
            network,
            BuildMode::Minimal,
            &MempoolReadSnapshot::empty(),
            &[0x02; 33],
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[],
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            custom,
            &mut vec![],
        )
    }

    /// Individually legal custom fields whose complete section, header ID and
    /// count prefix included, is one byte over the 32,768-byte cap.
    fn one_byte_over_section_cap() -> Vec<([u8; 2], Vec<u8>)> {
        let mut fields: Vec<_> = (0..488u16)
            .map(|id| ([3 + (id >> 8) as u8, id as u8], vec![0; 64]))
            .collect();
        fields.push(([5, 0], vec![0; 36]));
        fields
    }

    fn rule_error(
        result: Result<Option<(Candidate, WorkMessage, PhaseTimings)>, MiningError>,
        rule: &str,
    ) {
        match result {
            Err(MiningError::InvalidConfig(message)) if message.contains(rule) => {}
            other => panic!("expected {rule} refusal, got {:?}", other.map(|_| ())),
        }
    }

    // ----- error paths -----

    /// Devnet genesis copies custom fields verbatim instead of running the
    /// extension builder, so it needs its own field rules and section cap.
    #[test]
    fn genesis_candidate_enforces_custom_field_rules_and_section_cap() {
        let view = ExhaustedView {
            header: crate::genesis::parent_header(),
        };
        let devnet = ergo_chain_spec::Network::Devnet;
        rule_error(
            generate_with_custom_fields(&view, devnet, &[([0xAE, 0x00], vec![0; 65])]),
            "rule 404",
        );
        rule_error(
            generate_with_custom_fields(&view, devnet, &one_byte_over_section_cap()),
            "32769 bytes > 32768 (rule 400)",
        );
        // The same fields fit without the extra byte; the build then reaches
        // the shared genesis emission box, which this stub view lacks.
        let mut at_cap = one_byte_over_section_cap();
        at_cap.last_mut().unwrap().1.pop();
        assert!(matches!(
            generate_with_custom_fields(&view, devnet, &at_cap),
            Err(MiningError::EmissionInvariant { .. })
        ));
    }

    /// Ordinary candidates take the cap from the extension builder, which
    /// also counts the interlinks.
    #[test]
    fn ordinary_candidate_enforces_section_cap_through_the_builder() {
        let mut header = crate::genesis::parent_header();
        header.height = 14;
        header.n_bits = 16_842_752;
        let view = ExhaustedView { header };
        rule_error(
            generate_with_custom_fields(
                &view,
                ergo_chain_spec::Network::Mainnet,
                &one_byte_over_section_cap(),
            ),
            "(rule 400)",
        );
    }

    /// Ancestry from a real store after a UTXO-snapshot install; every other
    /// input is the exhausted-emission stub, so a build that clears the
    /// difficulty recalculation returns `None`.
    struct InstalledSnapshotView<'a> {
        snapshot: &'a ergo_state::store::CommittedSnapshot,
        stub: ExhaustedView,
    }

    impl UtxoView for InstalledSnapshotView<'_> {
        fn get_box(&self, _: &Digest32) -> Option<ErgoBox> {
            None
        }
    }

    impl CandidateStateView for InstalledSnapshotView<'_> {
        fn emission_identity(
            &self,
            tip: &[u8; 32],
        ) -> Result<Option<Option<Digest32>>, StateError> {
            self.stub.emission_identity(tip)
        }
        fn best_full_block_id(&self) -> [u8; 32] {
            CandidateStateView::best_full_block_id(self.snapshot)
        }
        fn best_full_block_height(&self) -> u32 {
            CandidateStateView::best_full_block_height(self.snapshot)
        }
        fn get_header_bytes(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            CandidateStateView::get_header_bytes(self.snapshot, id)
        }
        fn header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
            CandidateStateView::header_id_at_height(self.snapshot, height)
        }
        fn block_section(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            self.stub.block_section(id)
        }
        fn last_applied_chain_window_10(&self) -> Result<[Header; 10], StateError> {
            self.stub.last_applied_chain_window_10()
        }
        fn tip_snapshot_params(
            &self,
        ) -> Result<
            (
                ActiveProtocolParameters,
                ergo_validation::ErgoValidationSettings,
            ),
            StateError,
        > {
            self.stub.tip_snapshot_params()
        }
        fn candidate_dry_run(
            &self,
            checked: &[CheckedTransaction],
        ) -> Result<(ergo_primitives::digest::ADDigest, Vec<u8>, [u8; 32]), StateError> {
            self.stub.candidate_dry_run(checked)
        }
        fn mode2_trust_first_epoch_armed(&self) -> Result<bool, StateError> {
            self.stub.mode2_trust_first_epoch_armed()
        }
    }

    #[test]
    fn candidate_retargets_from_ancestors_below_a_utxo_snapshot_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = crate::state_view::ancestry_tests::snapshot_installed_store(dir.path());
        let snapshot = store.committed_snapshot().unwrap().unwrap();
        let tip = CandidateStateView::best_full_block_id(&snapshot);
        let bytes = CandidateStateView::get_header_bytes(&snapshot, &tip)
            .unwrap()
            .unwrap();
        let view = InstalledSnapshotView {
            snapshot: &snapshot,
            stub: ExhaustedView {
                header: read_header(&mut VlqReader::new(&bytes)).unwrap(),
            },
        };
        // Two-block epochs make height 11 a recalculation height whose window
        // reaches below the snapshot anchor at height 8.
        let mut difficulty = DifficultyParams::mainnet();
        difficulty.epoch_length = 2;
        difficulty.eip37_epoch_length = None;
        difficulty.eip37_activation_height = None;
        difficulty.v2_activation = None;
        assert_eq!(
            previous_heights_for_recalculation(11, 2),
            vec![0, 2, 4, 6, 8, 10]
        );
        let candidate = generate_candidate(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Minimal,
            &MempoolReadSnapshot::empty(),
            &[0x02; 33],
            &MonetarySettings::mainnet(),
            None,
            None,
            &difficulty,
            &[],
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
        )
        .unwrap();
        assert!(candidate.is_none());
    }

    /// The first difficulty recalculation above a NiPoPoW proof reads headers
    /// from the proof's sparse prefix, in the live store and in a snapshot.
    #[test]
    fn epoch_headers_below_a_popow_proof_give_the_mainnet_difficulty() {
        const ANCHOR: u32 = 1_821_900;
        const BOUNDARY: u32 = 1_821_952;
        let vectors = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-vectors/mainnet/nipopow"
        );
        let proof = std::fs::read(format!("{vectors}/proof_m6_k10.scala.bin")).unwrap();
        let proof = ergo_ser::popow_proof::deserialize_nipopow_proof(&proof).unwrap();
        let following = format!("{vectors}/headers_after_proof_1821899_1822085.hex");
        let headers: Vec<Header> = std::fs::read_to_string(following)
            .unwrap()
            .lines()
            .map(|line| read_header(&mut VlqReader::new(&hex::decode(line).unwrap())).unwrap())
            .collect();

        let dir = tempfile::tempdir().unwrap();
        let mut store =
            ergo_state::store::StateStore::open(&dir.path().join("state.redb")).unwrap();
        store.apply_popow_proof(&proof).unwrap();
        let (tree, root) = ergo_state::test_helpers::reconstructed_snapshot_fixture(3, 8);
        let mut install = Some(tree);
        for header in headers.iter().filter(|h| h.height <= BOUNDARY) {
            let id = crate::state_view::ancestry_tests::store_best_header(&mut store, header, 1);
            if header.height == ANCHOR {
                let tree = install.take().unwrap();
                store
                    .install_snapshot_state(tree, ANCHOR, id, &root)
                    .unwrap();
            } else if header.height > ANCHOR {
                store
                    .apply_block_unchecked_for_test(header.height, &id, &root, &[])
                    .unwrap();
            }
        }
        let at = |height| headers.iter().find(|h| h.height == height).unwrap();
        let parent = at(BOUNDARY);
        let difficulty = DifficultyParams::mainnet();
        let needed = previous_heights_for_recalculation(
            BOUNDARY + 1,
            epoch_length_for_height(BOUNDARY + 1, &difficulty),
        );
        assert!(needed[0] < proof.suffix_head.header.height - 900);

        let snapshot = store.committed_snapshot().unwrap().unwrap();
        for epoch in [
            load_epoch_headers(&store, &needed, parent).unwrap(),
            load_epoch_headers(&snapshot, &needed, parent).unwrap(),
        ] {
            let heights: Vec<u32> = epoch.iter().map(|h| h.height).collect();
            assert_eq!(heights, needed);
            assert_eq!(
                next_n_bits(BOUNDARY + 1, &epoch, &difficulty).unwrap(),
                at(BOUNDARY + 1).n_bits
            );
        }
        // A height the proof skips stays unknown.
        let skipped = CandidateStateView::header_id_at_height(&store, needed[0] + 1);
        assert_eq!(skipped.unwrap(), None);
    }

    // ----- operator work and the rent prefix -----

    /// The exhausted-emission stub at a height where genesis-era boxes are
    /// storage-rent eligible (launch parameters: a 1,000,000 cost limit),
    /// with a UTXO set for user transactions and a dry run that accepts any
    /// transaction list.
    struct RentView {
        stub: ExhaustedView,
        /// Tracked emission box (must be in `utxo`); `None` = exhausted.
        emission_id: Option<Digest32>,
        /// Absent-parameter bits reported by the tip parameters.
        missing_core_parameters: u16,
        utxo: std::collections::HashMap<Digest32, ErgoBox>,
        /// A box that resolves this many times and is gone afterwards, so
        /// that the assembled block is judged against another UTXO set than
        /// its parts were.
        vanishing: std::cell::Cell<Option<(Digest32, usize)>>,
    }

    impl UtxoView for RentView {
        fn get_box(&self, id: &Digest32) -> Option<ErgoBox> {
            // The boxes the tests offer for rent are unspent boxes.
            static RENT: std::sync::OnceLock<std::collections::HashMap<Digest32, ErgoBox>> =
                std::sync::OnceLock::new();
            if let Some((vanishing, left)) = self.vanishing.get().filter(|v| v.0 == *id) {
                self.vanishing.set(Some((vanishing, left.checked_sub(1)?)));
            }
            self.utxo.get(id).cloned().or_else(|| {
                RENT.get_or_init(|| {
                    (0..600)
                        .map(genesis_era_box)
                        .map(|b| (b.box_id().unwrap(), b))
                        .collect()
                })
                .get(id)
                .cloned()
            })
        }
    }

    impl CandidateStateView for RentView {
        fn emission_identity(&self, _: &[u8; 32]) -> Result<Option<Option<Digest32>>, StateError> {
            Ok(Some(self.emission_id))
        }
        fn best_full_block_id(&self) -> [u8; 32] {
            self.stub.best_full_block_id()
        }
        fn best_full_block_height(&self) -> u32 {
            self.stub.best_full_block_height()
        }
        fn get_header_bytes(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            self.stub.get_header_bytes(id)
        }
        fn header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
            self.stub.header_id_at_height(height)
        }
        fn block_section(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
            self.stub.block_section(id)
        }
        fn last_applied_chain_window_10(&self) -> Result<[Header; 10], StateError> {
            self.stub.last_applied_chain_window_10()
        }
        fn tip_snapshot_params(
            &self,
        ) -> Result<
            (
                ActiveProtocolParameters,
                ergo_validation::ErgoValidationSettings,
            ),
            StateError,
        > {
            let (mut params, settings) = self.stub.tip_snapshot_params()?;
            params.block_version = self.stub.header.version;
            params.missing_core_parameters = self.missing_core_parameters;
            Ok((params, settings))
        }
        fn candidate_dry_run(
            &self,
            _: &[CheckedTransaction],
        ) -> Result<(ergo_primitives::digest::ADDigest, Vec<u8>, [u8; 32]), StateError> {
            Ok((
                self.stub.header.state_root,
                vec![],
                self.best_full_block_id(),
            ))
        }
        fn mode2_trust_first_epoch_armed(&self) -> Result<bool, StateError> {
            self.stub.mode2_trust_first_epoch_armed()
        }
    }

    /// secp256k1 generator, compressed: the rent payout needs a real key.
    const RENT_MINER_PK: [u8; 33] = [
        0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87,
        0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16,
        0xF8, 0x17, 0x98,
    ];

    /// A `sigmaProp(true)` box created at height zero.
    fn genesis_era_box(transaction_seed: u16) -> ErgoBox {
        use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};
        let tree = ergo_ser::ergo_tree::ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: ergo_ser::opcode::Expr::Const {
                tpe: ergo_ser::sigma_type::SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
            },
        };
        let mut transaction_id = [0x40; 32];
        transaction_id[..2].copy_from_slice(&transaction_seed.to_be_bytes());
        ErgoBox {
            candidate: ergo_ser::ergo_box::ErgoBoxCandidate::new(
                1_000_000_000,
                tree,
                0,
                vec![],
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap(),
            transaction_id: ModifierId::from_bytes(transaction_id),
            index: 0,
        }
    }

    fn generate_with_rent(
        view: &RentView,
        mempool: &MempoolReadSnapshot,
        rent_boxes: &[ErgoBox],
        policy: &BlockPolicy,
    ) -> Candidate {
        generate_candidate_with_policy_cancellable(
            view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            mempool,
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            rent_boxes,
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
            &[],
            policy,
            0,
            0,
            &|| false,
        )
        .unwrap()
        .expect("a rent-carrying candidate")
        .0
    }

    #[test]
    fn rent_leaves_room_for_a_required_transaction() {
        // A full rent share and no private reservation: before the required
        // work was measured, rent filled the budget and squeezed it out.
        let mut header = crate::genesis::parent_header();
        // Rent eligible (above one storage period), off every difficulty
        // and voting boundary.
        header.height = 1_100_005;
        header.n_bits = 16_842_752;
        let spendable = genesis_era_box(u16::MAX);
        let view = RentView {
            stub: ExhaustedView { header },
            emission_id: None,
            missing_core_parameters: 0,
            vanishing: Default::default(),
            utxo: std::collections::HashMap::from([(
                spendable.box_id().unwrap(),
                spendable.clone(),
            )]),
        };
        let required = Transaction {
            inputs: vec![ergo_ser::input::Input {
                box_id: spendable.box_id().unwrap(),
                spending_proof: ergo_ser::input::SpendingProof::new(
                    Vec::new(),
                    ergo_ser::input::ContextExtension::empty(),
                )
                .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![spendable.candidate.clone()],
        };
        let id = ergo_ser::transaction::transaction_id(&required).unwrap();
        let bytes = block_form(&required, 4).unwrap().bytes;
        let entry = |cost| {
            ergo_mempool::pool::Entry::new(
                Digest32::from_bytes(*id.as_bytes()),
                bytes.clone().into(),
                vec![spendable.box_id().unwrap()],
                vec![],
                vec![],
                0,
                0,
                bytes.len() as u32,
                cost,
                ergo_mempool::types::TxSource::Api,
            )
        };
        let policy = BlockPolicy {
            rent_max_cost_basis_points: 10_000,
            rent_max_size_basis_points: 10_000,
            private_reserved_cost_basis_points: 0,
            private_reserved_size_basis_points: 0,
            required_tx_ids: vec![hex::encode(id.as_bytes())],
            ..Default::default()
        };
        // Its exact cost in this context, as admission would observe it.
        let alone = generate_with_rent(
            &view,
            &MempoolReadSnapshot::from_entries(vec![entry(1)]),
            &[],
            &policy,
        );
        let cost = alone.observation.transactions[0].validation_cost;
        assert_eq!(alone.observation.transactions[0].category, "public");

        let rent_boxes: Vec<_> = (0..600).map(genesis_era_box).collect();
        let candidate = generate_with_rent(
            &view,
            &MempoolReadSnapshot::from_entries(vec![entry(cost)]),
            &rent_boxes,
            &policy,
        );
        let categories: Vec<_> = candidate
            .observation
            .transactions
            .iter()
            .map(|t| t.category)
            .collect();
        assert_eq!(
            categories,
            ["rent", "public"],
            "{:?}",
            candidate.observation.excluded
        );
        assert!(candidate.transactions.contains(&required));
        // The rent claim still filled everything the requirement left.
        let used: u64 = candidate
            .observation
            .transactions
            .iter()
            .map(|t| t.validation_cost)
            .sum();
        assert!(used + 10_000 > 1_000_000 - block_cost_safety_gap(1_000_000));

        // A waiting requirement also keeps the private reservation free,
        // covering an admission cost that understates the candidate cost.
        let reserved = generate_with_rent(
            &view,
            &MempoolReadSnapshot::from_entries(vec![entry(1)]),
            &rent_boxes,
            &BlockPolicy {
                private_reserved_cost_basis_points: 1_000,
                ..policy
            },
        );
        assert!(
            reserved.transactions.contains(&required),
            "{:?}",
            reserved.observation.excluded
        );
    }

    /// A box under a constant `sigmaProp(spendable)` script.
    fn constant_script_box(
        value: u64,
        spendable: bool,
        tokens: Vec<ergo_ser::token::Token>,
        seed: u8,
    ) -> ErgoBox {
        use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};
        let tree = ergo_ser::ergo_tree::ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: ergo_ser::opcode::Expr::Const {
                tpe: ergo_ser::sigma_type::SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(spendable).into()),
            },
        };
        ErgoBox {
            candidate: ergo_ser::ergo_box::ErgoBoxCandidate::new(
                value,
                tree,
                1,
                tokens,
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap(),
            transaction_id: ModifierId::from_bytes([seed; 32]),
            index: 0,
        }
    }

    /// A view at `parent_height` whose tracked emission box is `emission`,
    /// plus one spendable box and a pooled transaction that spends it.
    fn emission_case(
        parent_height: u32,
        emission: ErgoBox,
        extra: Vec<ErgoBox>,
    ) -> (RentView, MempoolReadSnapshot, Transaction) {
        let mut header = crate::genesis::parent_header();
        header.height = parent_height;
        header.n_bits = 16_842_752;
        let spendable = genesis_era_box(u16::MAX);
        let mut utxo = std::collections::HashMap::from([
            (spendable.box_id().unwrap(), spendable.clone()),
            (emission.box_id().unwrap(), emission.clone()),
        ]);
        for b in extra {
            utxo.insert(b.box_id().unwrap(), b);
        }
        let view = RentView {
            stub: ExhaustedView { header },
            emission_id: Some(emission.box_id().unwrap()),
            missing_core_parameters: 0,
            vanishing: Default::default(),
            utxo,
        };
        let pooled = Transaction {
            inputs: vec![ergo_ser::input::Input {
                box_id: spendable.box_id().unwrap(),
                spending_proof: ergo_ser::input::SpendingProof::new(
                    Vec::new(),
                    ergo_ser::input::ContextExtension::empty(),
                )
                .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![spendable.candidate.clone()],
        };
        let id = ergo_ser::transaction::transaction_id(&pooled).unwrap();
        let bytes = block_form(&pooled, 4).unwrap().bytes;
        let entry = ergo_mempool::pool::Entry::new(
            Digest32::from_bytes(*id.as_bytes()),
            bytes.clone().into(),
            vec![spendable.box_id().unwrap()],
            vec![],
            vec![],
            0,
            0,
            bytes.len() as u32,
            1,
            ergo_mempool::types::TxSource::Api,
        );
        (view, MempoolReadSnapshot::from_entries(vec![entry]), pooled)
    }

    fn generate_emission_case(
        view: &RentView,
        mode: BuildMode,
        mempool: &MempoolReadSnapshot,
        reemission: Option<&ReemissionSettings>,
    ) -> Option<Candidate> {
        generate_candidate_with_policy_cancellable(
            view,
            ergo_chain_spec::Network::Mainnet,
            mode,
            mempool,
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            reemission,
            None,
            &DifficultyParams::mainnet(),
            &[],
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
            &[],
            &BlockPolicy::default(),
            0,
            0,
            &|| false,
        )
        .expect("an unusable emission box never fails the build")
        .map(|(candidate, _, _)| candidate)
    }

    fn categories(candidate: &Candidate) -> Vec<&'static str> {
        candidate
            .observation
            .transactions
            .iter()
            .map(|t| t.category)
            .collect()
    }

    #[test]
    fn candidate_builds_without_emission_when_the_emission_box_cannot_be_spent() {
        // Three unusable emission boxes: too little value to pay the reward
        // (build fails), a script that rejects the spend (validation fails),
        // and the last coins of the emission, whose spend leaves a 0-value
        // emission output (validation fails).
        let last_reward = miners_reward_at_height(2_080_799, &MonetarySettings::mainnet());
        assert!(last_reward > 0);
        let cases = [
            (1_100_005, constant_script_box(1, true, vec![], 0x51)),
            (
                1_100_005,
                constant_script_box(1_000 * 1_000_000_000, false, vec![], 0x52),
            ),
            (
                2_080_798,
                constant_script_box(last_reward, true, vec![], 0x53),
            ),
        ];
        for (parent_height, emission) in cases {
            let (view, mempool, pooled) = emission_case(parent_height, emission, vec![]);
            assert!(
                generate_emission_case(&view, BuildMode::Minimal, &mempool, None).is_none(),
                "an emission-only template without an emission tx is empty"
            );
            let full = generate_emission_case(&view, BuildMode::Full, &mempool, None)
                .expect("the pooled transaction is still mined");
            assert_eq!(categories(&full), ["public"]);
            assert_eq!(full.transactions, vec![pooled]);
        }
    }

    #[test]
    fn candidate_skips_emission_once_the_reward_is_zero() {
        assert_eq!(
            miners_reward_at_height(2_080_801, &MonetarySettings::mainnet()),
            0
        );
        let emission = constant_script_box(3 * 1_000_000_000, true, vec![], 0x54);
        let (view, mempool, pooled) = emission_case(2_080_800, emission, vec![]);
        assert!(generate_emission_case(&view, BuildMode::Minimal, &mempool, None).is_none());
        let full = generate_emission_case(&view, BuildMode::Full, &mempool, None).unwrap();
        assert_eq!(full.transactions, vec![pooled]);
    }

    #[test]
    fn candidate_at_reemission_activation_spends_the_injection_box() {
        let nft = Digest32::from_bytes([0x61; 32]);
        let reemission_token = Digest32::from_bytes([0x62; 32]);
        let stash = 1_000_000 * 1_000_000_000;
        let injection = constant_script_box(
            2 * 1_000_000_000,
            true,
            vec![
                ergo_ser::token::Token {
                    token_id: nft,
                    amount: 1,
                },
                ergo_ser::token::Token {
                    token_id: reemission_token,
                    amount: stash,
                },
            ],
            0x63,
        );
        let emission = constant_script_box(1_000 * 1_000_000_000, true, vec![], 0x64);
        let reemission = ReemissionSettings {
            activation_height: 1_100_006,
            reemission_start_height: 2_080_800,
            emission_nft_id: nft,
            reemission_nft_id: Digest32::from_bytes([0x65; 32]),
            reemission_token_id: reemission_token,
            injection_box_id: injection.box_id().unwrap(),
        };
        let (view, mempool, _) =
            emission_case(1_100_005, emission.clone(), vec![injection.clone()]);
        let candidate =
            generate_emission_case(&view, BuildMode::Minimal, &mempool, Some(&reemission))
                .expect("activation emission tx validates");
        assert_eq!(categories(&candidate), ["emission"]);
        let tx = &candidate.transactions[0];
        let inputs: Vec<_> = tx.inputs.iter().map(|i| i.box_id).collect();
        assert_eq!(
            inputs,
            [emission.box_id().unwrap(), injection.box_id().unwrap()]
        );
        let share = reemission_for_height_at(1_100_006, &reemission);
        assert_eq!(tx.output_candidates[0].tokens[0].token_id, nft);
        assert_eq!(tx.output_candidates[0].tokens[1].amount, stash - share);
        assert_eq!(tx.output_candidates[1].tokens[0].amount, share);

        // Without the injection box in state the candidate still builds, as
        // the pooled transaction alone.
        let (view, mempool, pooled) = emission_case(1_100_005, emission, vec![]);
        let full =
            generate_emission_case(&view, BuildMode::Full, &mempool, Some(&reemission)).unwrap();
        assert_eq!(full.transactions, vec![pooled]);
    }

    /// The exhausted-emission rent view with one rent-eligible box that a
    /// pooled transaction spends.
    fn pooled_rent_case(
        missing_core_parameters: u16,
    ) -> (RentView, MempoolReadSnapshot, Transaction) {
        let (mut view, mempool, pooled) = emission_case(
            1_100_005,
            constant_script_box(1, true, vec![], 0x71),
            vec![],
        );
        view.emission_id = None;
        view.missing_core_parameters = missing_core_parameters;
        (view, mempool, pooled)
    }

    #[test]
    fn mid_epoch_candidate_votes_only_for_seeded_parameters() {
        // The stub serves its one header at every height, so the epoch-start
        // header seeds `+3`. Targets move 1, 2 and 3; mid-epoch only 3 counts.
        let (mut view, mempool, _) = pooled_rent_case(0);
        view.stub.header.votes = [3, 0, 0];
        let targets: BTreeMap<u8, i64> = [(1u8, 2_000_000i64), (2, 9_000), (3, 600_000)]
            .into_iter()
            .collect();
        let candidate = generate_candidate_with_policy_cancellable(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &mempool,
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[],
            &targets,
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
            &[],
            &BlockPolicy::default(),
            0,
            0,
            &|| false,
        )
        .unwrap()
        .unwrap()
        .0;
        assert_eq!(candidate.header.votes, [3, 0, 0]);
    }

    #[test]
    fn a_part_the_assembled_block_fails_on_is_left_out_and_mining_goes_on() {
        // Rent on a box the UTXO set does not hold.
        let (view, mempool, pooled) = pooled_rent_case(0);
        let candidate = generate_with_rent(
            &view,
            &mempool,
            &[genesis_era_box(700)],
            &BlockPolicy::default(),
        );
        assert_eq!(categories(&candidate), ["public"]);
        assert_eq!(candidate.transactions, vec![pooled.clone()]);

        // A pooled transaction whose input is there for selection only.
        let input = pooled.inputs[0].box_id;
        let id = Digest32::from_bytes(
            *ergo_ser::transaction::transaction_id(&pooled)
                .unwrap()
                .as_bytes(),
        );
        for lookups in 1..=6 {
            view.vanishing.set(Some((input, lookups)));
            let rent_boxes: Vec<_> = (0..10).map(genesis_era_box).collect();
            let candidate =
                generate_with_rent(&view, &mempool, &rent_boxes, &BlockPolicy::default());
            if categories(&candidate) == ["rent"]
                && candidate
                    .observation
                    .excluded
                    .iter()
                    .any(|e| e.tx_id == id && e.reason == "assembled_block_refused")
            {
                return;
            }
        }
        panic!("the final check never saw the box missing");
    }

    #[test]
    fn a_failure_that_names_no_transaction_is_not_held_against_one() {
        // Without the block size parameter no block passes validation,
        // whatever it holds.
        let (view, mempool, _) = pooled_rent_case(1 << 2);
        let mut suspects = vec![];
        let mut failures = CandidateFailures::default();
        let built = generate_candidate_with_failures_cancellable(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &mempool,
            &[],
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[genesis_era_box(0)],
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut suspects,
            &[],
            &BlockPolicy::default(),
            0,
            0,
            Some(&mut failures),
            &|| false,
        );
        assert!(matches!(built, Ok(None)), "{built:?}");
        assert!(suspects.is_empty(), "{suspects:?}");
        assert!(failures.take_build_failures().is_empty());
    }

    #[test]
    fn candidate_without_storage_fee_factor_builds_without_rent() {
        let (view, mempool, pooled) = pooled_rent_case(1); // parameter 1 absent
        let rent_boxes: Vec<_> = (0..10).map(genesis_era_box).collect();
        let candidate = generate_with_rent(&view, &mempool, &rent_boxes, &BlockPolicy::default());
        assert_eq!(categories(&candidate), ["public"]);
        assert_eq!(candidate.transactions, vec![pooled]);
    }

    #[test]
    fn rent_claim_leaves_boxes_spent_by_pooled_transactions() {
        let (view, mempool, pooled) = pooled_rent_case(0);
        let spent_by_pool = pooled.inputs[0].box_id;
        let mut rent_boxes: Vec<_> = (0..10).map(genesis_era_box).collect();
        // The pooled transaction's input is itself rent-eligible.
        rent_boxes.insert(0, view.utxo[&spent_by_pool].clone());
        let candidate = generate_with_rent(&view, &mempool, &rent_boxes, &BlockPolicy::default());
        assert_eq!(categories(&candidate), ["rent", "public"]);
        assert!(candidate.transactions.contains(&pooled));
        let rent_inputs: Vec<_> = candidate.transactions[0]
            .inputs
            .iter()
            .map(|i| i.box_id)
            .collect();
        assert_eq!(rent_inputs.len(), 10);
        assert!(!rent_inputs.contains(&spent_by_pool));
    }

    fn reemission_for_height_at(height: u32, reemission: &ReemissionSettings) -> u64 {
        crate::reemission::reemission_for_height(height, &MonetarySettings::mainnet(), reemission)
    }

    #[test]
    fn requested_prefix_precedes_rent_and_satisfies_operator_requirements() {
        let mut header = crate::genesis::parent_header();
        header.height = 1_100_005;
        header.version = 4;
        header.n_bits = 16_842_752;
        let spendable = genesis_era_box(u16::MAX);
        let private_box = genesis_era_box(u16::MAX - 1);
        let view = RentView {
            stub: ExhaustedView { header },
            emission_id: None,
            missing_core_parameters: 0,
            vanishing: Default::default(),
            utxo: std::collections::HashMap::from([
                (spendable.box_id().unwrap(), spendable.clone()),
                (private_box.box_id().unwrap(), private_box.clone()),
            ]),
        };
        let parent = Transaction {
            inputs: vec![ergo_ser::input::Input {
                box_id: spendable.box_id().unwrap(),
                spending_proof: ergo_ser::input::SpendingProof::new(
                    Vec::new(),
                    ergo_ser::input::ContextExtension::empty(),
                )
                .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![spendable.candidate.clone()],
        };
        let parent_id = ergo_ser::transaction::transaction_id(&parent).unwrap();
        let created = ErgoBox {
            candidate: parent.output_candidates[0].clone(),
            transaction_id: parent_id,
            index: 0,
        };
        let mut child = parent.clone();
        child.inputs[0].box_id = created.box_id().unwrap();
        let child_id = ergo_ser::transaction::transaction_id(&child).unwrap();
        let mut private_tx = parent.clone();
        private_tx.inputs[0].box_id = private_box.box_id().unwrap();
        private_tx.output_candidates = vec![private_box.candidate.clone()];
        let private_id = Digest32::from_bytes(
            *ergo_ser::transaction::transaction_id(&private_tx)
                .unwrap()
                .as_bytes(),
        );
        let private_bytes = block_form(&private_tx, 4).unwrap().bytes;
        let private_entry = ergo_mempool::pool::Entry::new(
            private_id,
            private_bytes.clone().into(),
            vec![private_box.box_id().unwrap()],
            vec![],
            vec![],
            0,
            0,
            private_bytes.len() as u32,
            0,
            ergo_mempool::types::TxSource::Api,
        );
        let policy = BlockPolicy {
            rent_max_cost_basis_points: 10_000,
            rent_max_size_basis_points: 10_000,
            required_tx_ids: vec![hex::encode(parent_id.as_bytes())],
            required_bundles: vec![vec![hex::encode(child_id.as_bytes())]],
            ..Default::default()
        };
        let mut rent_boxes: Vec<_> = (0..600).map(genesis_era_box).collect();
        rent_boxes.insert(0, spendable);
        rent_boxes.insert(0, private_box);
        let (mut candidate, work, _) = generate_candidate_with_transactions_cancellable(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &MempoolReadSnapshot::empty(),
            &[parent.clone(), child.clone()],
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &rent_boxes,
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
            &[private_entry],
            &policy,
            7,
            9,
            &|| false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(candidate.transactions[..2], [parent, child]);
        assert_eq!(
            candidate
                .observation
                .transactions
                .iter()
                .map(|t| t.category)
                .collect::<Vec<_>>(),
            ["requested", "requested", "rent", "private"]
        );
        assert!(
            candidate.observation.excluded.is_empty(),
            "{:?}",
            candidate.observation.excluded
        );
        assert_eq!(candidate.observation.policy_revision, 7);
        assert_eq!(candidate.observation.operator_generation, 9);
        let mut writer = VlqWriter::new();
        write_block_transactions_with_version(
            &mut writer,
            &BlockTransactions {
                header_id: ModifierId::from_bytes([0; 32]),
                transactions: candidate.transactions.clone(),
            },
            candidate.header.version,
        )
        .unwrap();
        let bytes = writer.result();
        let mut reader = VlqReader::new(&bytes);
        let parsed = ergo_ser::block_transactions::read_block_transactions(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert_eq!(candidate.header.version, 4);
        assert_eq!(parsed.transactions, candidate.transactions);
        assert_eq!(work.proof.as_ref().unwrap().tx_proofs.len(), 2);
        assert_eq!(work.metrics.selected_transaction_count, 1);
        assert_eq!(
            candidate.observation.transactions.len(),
            candidate.transactions.len()
        );
        // A missing requested observation shifts the private category onto rent,
        // defeating the cancellation/expiry withdrawal guard.
        candidate.observation.policy_revision = 0;
        candidate.observation.operator_generation = 0;
        candidate.observation.operator_owned = true;
        let handle = crate::handle::MiningHandle::mainnet(RENT_MINER_PK);
        let parent = candidate.parent_id;
        handle.set_best_tip(crate::engine::BestTip {
            parent_id: parent,
            chain_seq: 1,
            synced: true,
        });
        let identity = handle
            .publish_if_current(
                candidate,
                work,
                &parent,
                || 1,
                crate::engine::BuildReason::Requested,
            )
            .unwrap();
        let retained = handle
            .inspect_template(None, Some(identity.template_seq))
            .unwrap();
        assert_eq!(retained.template.private_transaction_ids(), [private_id]);
        assert_eq!(
            handle.withdraw_private_transactions(&HashSet::from([private_id]), true),
            1
        );
        assert_eq!(
            handle
                .inspect_template(None, Some(identity.template_seq))
                .unwrap()
                .status,
            "withdrawn"
        );
    }

    #[test]
    fn a_requested_pass_under_the_operator_key_withdraws_its_queued_eviction() {
        use crate::candidate_failures::CANDIDATE_FAILURE_EVICTION_HEIGHTS;
        let mut header = crate::genesis::parent_header();
        header.height = 1_100_005;
        header.version = 4;
        header.n_bits = 16_842_752;
        let spendable = genesis_era_box(u16::MAX);
        let view = RentView {
            stub: ExhaustedView { header },
            emission_id: None,
            missing_core_parameters: 0,
            vanishing: Default::default(),
            utxo: std::collections::HashMap::from([(
                spendable.box_id().unwrap(),
                spendable.clone(),
            )]),
        };
        let parent = Transaction {
            inputs: vec![ergo_ser::input::Input {
                box_id: spendable.box_id().unwrap(),
                spending_proof: ergo_ser::input::SpendingProof::new(
                    Vec::new(),
                    ergo_ser::input::ContextExtension::empty(),
                )
                .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![spendable.candidate.clone()],
        };
        let parent_tx_id = ergo_ser::transaction::transaction_id(&parent).unwrap();
        let mut child = parent.clone();
        child.inputs[0].box_id = ErgoBox {
            candidate: parent.output_candidates[0].clone(),
            transaction_id: parent_tx_id,
            index: 0,
        }
        .box_id()
        .unwrap();
        let id = |tx: &Transaction| {
            Digest32::from_bytes(
                *ergo_ser::transaction::transaction_id(tx)
                    .unwrap()
                    .as_bytes(),
            )
        };
        let (parent_id, child_id) = (id(&parent), id(&child));
        let context_at = |height| TransactionContext {
            height,
            miner_pubkey: RENT_MINER_PK,
            pre_header_timestamp: 0,
            activated_script_version: 3,
            pre_header_version: 4,
            pre_header_parent_id: [height as u8; 32],
            pre_header_n_bits: 16_842_752,
            pre_header_votes: [0u8; 3].into(),
        };
        // Earlier candidates failed the parent at enough heights to queue its
        // eviction, and the child at one height fewer.
        let mut failures = CandidateFailures::default();
        let last_failed = 1_100_005;
        for height in (last_failed + 1 - CANDIDATE_FAILURE_EVICTION_HEIGHTS)..=last_failed {
            failures.begin(&context_at(height));
            failures.record_failure(parent_id);
            if height > last_failed + 1 - CANDIDATE_FAILURE_EVICTION_HEIGHTS {
                failures.record_failure(child_id);
            }
        }
        let handle = crate::handle::MiningHandle::mainnet(RENT_MINER_PK);
        handle.queue_candidate_evictions(failures.take_evictions());
        assert_eq!(handle.queued_candidate_evictions(), [parent_id]);

        // The operator requests both at the next height under its own key;
        // both pass in the requested prefix.
        failures.watch_eviction_queue(handle.candidate_eviction_queue());
        let (candidate, _, _) = generate_candidate_with_failures_cancellable(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &MempoolReadSnapshot::empty(),
            &[parent.clone(), child.clone()],
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[],
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
            &[],
            &BlockPolicy::default(),
            0,
            0,
            Some(&mut failures),
            &|| false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(candidate.transactions[..2], [parent, child]);
        // The pass withdrew the queued eviction, so a drain evicts nothing.
        assert!(handle.queued_candidate_evictions().is_empty());
        assert_eq!(handle.evict_candidates(<[Digest32]>::to_vec), None);
        // The pass also cleared the child's failure count: one more failure
        // is far from an eviction.
        failures.begin(&context_at(last_failed + 2));
        failures.record_failure(child_id);
        assert!(failures.take_evictions().is_empty());
    }

    #[test]
    fn assembled_section_roundtrip_rejects_too_new_output_tree() {
        let box_ = genesis_era_box(0);
        let mut tree = box_.candidate.ergo_tree().clone();
        tree.version = 5;
        let tx = Transaction {
            inputs: vec![],
            data_inputs: vec![],
            output_candidates: vec![ergo_ser::ergo_box::ErgoBoxCandidate::new(
                1_000_000_000,
                tree,
                15,
                vec![],
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap()],
        };
        assert!(block_form(&tx, 3).is_ok());
        assert!(matches!(
            block_form(&tx, 4),
            Err(ergo_ser::block_transactions::BlockFormError::ReadBack(_))
        ));
    }

    #[test]
    fn candidate_skips_a_rent_output_newer_than_the_v4_chain() {
        let mut header = crate::genesis::parent_header();
        header.height = 1_100_005;
        header.version = 4;
        header.n_bits = 16_842_752;
        let mut historical = genesis_era_box(0);
        let mut tree = historical.candidate.ergo_tree().clone();
        tree.version = 5;
        historical.candidate = ergo_ser::ergo_box::ErgoBoxCandidate::new(
            1_000_000_000,
            tree,
            0,
            vec![],
            ergo_ser::register::AdditionalRegisters::empty(),
        )
        .unwrap();
        let view = RentView {
            stub: ExhaustedView { header },
            emission_id: None,
            missing_core_parameters: 0,
            vanishing: Default::default(),
            utxo: std::collections::HashMap::from([(
                historical.box_id().unwrap(),
                historical.clone(),
            )]),
        };
        let result = generate_candidate_with_policy_cancellable(
            &view,
            ergo_chain_spec::Network::Mainnet,
            BuildMode::Full,
            &MempoolReadSnapshot::empty(),
            &RENT_MINER_PK,
            &MonetarySettings::mainnet(),
            None,
            None,
            &DifficultyParams::mainnet(),
            &[historical],
            &BTreeMap::new(),
            &VotingSettings::mainnet(),
            &[],
            &mut vec![],
            &[],
            &BlockPolicy::default(),
            0,
            0,
            &|| false,
        );
        assert!(
            matches!(result, Ok(None)),
            "unparseable rent must be skipped: {result:?}"
        );
    }

    // ----- round-trips -----

    #[test]
    fn unpack_interlinks_from_canonically_written_extension_round_trips() {
        // The read side must consume exactly the bytes the canonical writer
        // emits (the format every applied block persists). Build an interlinks
        // vector with a duplicate run so `pack_interlinks`'s run-length
        // encoding is exercised, write it canonically, and assert the parser
        // recovers the original vector verbatim.
        let genesis = ModifierId::from_bytes([0x00u8; 32]);
        let a = ModifierId::from_bytes([0x11u8; 32]);
        let b = ModifierId::from_bytes([0x22u8; 32]);
        let interlinks = vec![genesis, a, a, a, b];

        let bytes = canonical_extension_bytes([0x9Au8; 32], &interlinks);
        let recovered =
            unpack_interlinks_from_extension(&bytes).expect("canonical extension parses");

        assert_eq!(
            recovered, interlinks,
            "the canonical writer's output must round-trip through the parser, \
             including the run-length-encoded duplicate run",
        );
    }

    #[test]
    fn unpack_interlinks_from_extension_without_interlinks_fields_is_empty() {
        // An extension carrying only non-interlinks 2-byte-key fields (e.g.
        // system-parameter `0x00..`) yields an empty interlinks vector without
        // error — `unpack_interlinks` ignores keys not prefixed with the
        // interlinks marker.
        let ext = Extension {
            header_id: ModifierId::from_bytes([0x7Cu8; 32]),
            fields: vec![
                ExtensionField {
                    key: [0x00, 0x01],
                    value: vec![0xDE, 0xAD],
                },
                ExtensionField {
                    key: [0x00, 0x02],
                    value: vec![0xBE, 0xEF],
                },
            ],
        };
        let mut w = VlqWriter::new();
        write_extension(&mut w, &ext).expect("write extension");
        let bytes = w.result();

        let recovered = unpack_interlinks_from_extension(&bytes)
            .expect("non-interlinks extension parses without error");
        assert!(
            recovered.is_empty(),
            "an extension with no interlinks-prefixed fields yields no interlinks",
        );
    }

    #[test]
    fn unpack_interlinks_from_extension_with_mixed_fields_keeps_only_interlinks() {
        // A real parent extension interleaves interlinks fields with unrelated
        // ones (system parameters at epoch boundaries, miner-defined keys). The
        // parser must keep the interlinks-prefixed fields and ignore the rest,
        // recovering exactly the interlinks vector regardless of where the
        // foreign fields sit relative to the interlinks block.
        let genesis = ModifierId::from_bytes([0x00u8; 32]);
        let a = ModifierId::from_bytes([0x11u8; 32]);
        let b = ModifierId::from_bytes([0x22u8; 32]);
        let interlinks = vec![genesis, a, a, b];

        let mut fields = vec![ExtensionField {
            key: [0x00, 0x01],
            value: vec![0xDE, 0xAD],
        }];
        for (k, v) in pack_interlinks(&interlinks) {
            fields.push(ExtensionField {
                key: <[u8; 2]>::try_from(k.as_slice()).expect("interlinks key is 2 bytes"),
                value: v,
            });
        }
        fields.push(ExtensionField {
            key: [0x02, 0x00],
            value: vec![0xBE, 0xEF],
        });

        let ext = Extension {
            header_id: ModifierId::from_bytes([0x55u8; 32]),
            fields,
        };
        let mut w = VlqWriter::new();
        write_extension(&mut w, &ext).expect("write extension");
        let bytes = w.result();

        let recovered = unpack_interlinks_from_extension(&bytes).expect("mixed extension parses");
        assert_eq!(
            recovered, interlinks,
            "the parser must keep only the interlinks-prefixed fields and ignore \
             unrelated extension fields, in any position",
        );
    }

    // ----- oracle parity -----

    #[test]
    fn unpack_interlinks_from_extension_recovers_real_mainnet_interlinks() {
        // Pin the section-byte parser against REAL captured mainnet interlinks:
        // block 100000 carries 7 interlinks fields with 2-byte keys
        // (0100/0101/0106/010e/010f/0111/0113) and 33-byte values. Build the
        // canonical Extension section from those captured fields, serialize it
        // exactly as an applied block persists, and assert the parser recovers
        // the same interlinks the established `unpack_interlinks` oracle does.
        // The old bespoke `[u8 key_len]` framing would mis-read the 2-byte keys
        // and fail here.
        let v = load_corpus(100_000);
        assert_eq!(v.n_interlinks_fields, v.interlinks_fields.len());

        let real_fields: Vec<(Vec<u8>, Vec<u8>)> = v
            .interlinks_fields
            .iter()
            .map(|p| {
                (
                    hex::decode(&p[0]).expect("hex key"),
                    hex::decode(&p[1]).expect("hex value"),
                )
            })
            .collect();

        let header_id_bytes: [u8; 32] = hex::decode(&v.header_id)
            .expect("hex header id")
            .try_into()
            .expect("header id is 32 bytes");

        let ext = Extension {
            header_id: ModifierId::from_bytes(header_id_bytes),
            fields: real_fields
                .iter()
                .map(|(k, val)| ExtensionField {
                    key: <[u8; 2]>::try_from(k.as_slice()).expect("interlinks key is 2 bytes"),
                    value: val.clone(),
                })
                .collect(),
        };
        let mut w = VlqWriter::new();
        write_extension(&mut w, &ext).expect("write extension");
        let bytes = w.result();

        let recovered =
            unpack_interlinks_from_extension(&bytes).expect("real mainnet extension parses");
        assert!(
            !recovered.is_empty(),
            "a block with 7 captured interlinks fields yields a non-empty vector",
        );

        let oracle = unpack_interlinks(&real_fields).expect("oracle unpack");
        assert_eq!(
            recovered, oracle,
            "section-byte parser must recover the same interlinks the \
             unpack_interlinks oracle derives from the captured mainnet fields",
        );
    }

    // ----- epoch-boundary payload (self-consistency oracle) -----

    /// Build an `Extension` from the payload's `0x00`/`0x02` fields (the parts
    /// `validate_epoch_extension` reads — interlinks `0x01` are irrelevant to
    /// it).
    fn ext_from_payload(payload: &EpochBoundaryPayload) -> Extension {
        Extension {
            header_id: ModifierId::from_bytes([0u8; 32]),
            fields: payload
                .extension_fields()
                .unwrap()
                .into_iter()
                .map(|(key, value)| ExtensionField { key, value })
                .collect(),
        }
    }

    fn boundary_header(height: u32, version: u8, votes: [u8; 3]) -> Header {
        use ergo_primitives::digest::{ADDigest, Digest32};
        use ergo_primitives::group_element::GroupElement;
        use ergo_ser::autolykos::AutolykosSolution;
        Header {
            version,
            parent_id: Digest32::from_bytes([0u8; 32]).into(),
            ad_proofs_root: Digest32::from_bytes([0u8; 32]),
            transactions_root: Digest32::from_bytes([0u8; 32]),
            state_root: ADDigest::from_bytes([0u8; 33]),
            timestamp: 1_700_000_000_000,
            extension_root: Digest32::from_bytes([0u8; 32]),
            n_bits: 0x0123_4567,
            height,
            votes,
            unparsed_bytes: Vec::new(),
            solution: AutolykosSolution::V2 {
                pk: GroupElement::from([0x02u8; 33]),
                nonce: [0u8; 8],
            },
        }
    }

    /// Internal epoch-extension compatibility: fields produced by the miner
    /// must pass `validate_epoch_extension` with the same tally and settings.
    /// Covers a quiet epoch and an approved parameter increase. This does not
    /// run full block/script/PoW validation or an independent Scala peer.
    #[test]
    fn epoch_boundary_payload_passes_validate_epoch_extension() {
        use ergo_validation::active_params::scala_launch;
        use ergo_validation::voting::validate_epoch_extension;

        // Second-epoch boundary: prev epoch started at 1024 (non-genesis), so
        // the recompute path runs (no genesis bypass). Candidate at h=2048.
        let mut prev_active = scala_launch();
        prev_active.epoch_start_height = 1024;
        let prev_settings = ErgoValidationSettings::empty();
        let vs = VotingSettings::mainnet();
        let candidate_height = 2048;

        // (label, tally): quiet epoch, then a MaxBlockSize (+3) increase tallied
        // above the 1024/2 threshold (513+ approves — see recompute tests).
        let cases: [(&str, Vec<(i8, i32)>); 2] =
            [("no votes", vec![]), ("approved +3", vec![(3, 600)])];

        for (label, epoch_votes) in cases {
            let payload = compute_epoch_payload(
                &prev_active,
                &prev_settings,
                &epoch_votes,
                candidate_height,
                &vs,
            )
            .unwrap_or_else(|e| panic!("compute_epoch_payload [{label}]: {e:?}"));

            let ext = ext_from_payload(&payload);
            // Header version = the recomputed block_version (exBlockVersion).
            let header =
                boundary_header(candidate_height, payload.computed.block_version, [0u8; 3]);

            let outcome = validate_epoch_extension(
                &ext,
                &header,
                &prev_active,
                &prev_settings,
                &epoch_votes,
                &vs,
                false,
            )
            .unwrap_or_else(|e| {
                panic!("epoch-extension helper must accept these fields [{label}]: {e:?}")
            });
            // The validator's recompute must equal the miner's — the block's
            // next-epoch params are exactly what we serialized.
            assert_eq!(
                outcome.computed, payload.computed,
                "validator-computed params must equal the miner's [{label}]",
            );
        }
    }

    #[test]
    fn epoch_boundary_approved_increase_moves_the_param() {
        // Sanity that the "approved +3" case is non-trivial: the recomputed
        // MaxBlockSize actually rises one step above the previous epoch's value,
        // so the oracle test above is exercising a real parameter change.
        use ergo_validation::active_params::scala_launch;
        let mut prev_active = scala_launch();
        prev_active.epoch_start_height = 1024;
        let prev_settings = ErgoValidationSettings::empty();
        let vs = VotingSettings::mainnet();
        let payload =
            compute_epoch_payload(&prev_active, &prev_settings, &[(3, 600)], 2048, &vs).unwrap();
        assert!(
            payload.computed.max_block_size > prev_active.max_block_size,
            "an approved +3 tally must raise MaxBlockSize ({} !> {})",
            payload.computed.max_block_size,
            prev_active.max_block_size,
        );
    }

    #[test]
    fn epoch_start_votes_select_against_recomputed_not_stale_params() {
        // codex P2: at an epoch start the seed votes must compare against the
        // RECOMPUTED table (which takes effect for the new epoch), not the stale
        // previous-epoch `active_params`. If the just-finished epoch already
        // moved a configured parameter to its target, selecting against the
        // stale table emits a pointless seed vote; selecting against `computed`
        // correctly emits none.
        use ergo_validation::active_params::scala_launch;
        use ergo_validation::voting::select_candidate_votes;

        let mut active = scala_launch();
        active.epoch_start_height = 1024;
        active.max_block_size = 524_288; // id 3, below the operator's target
        let mut computed = active.clone();
        computed.epoch_start_height = 2048;
        computed.max_block_size = 600_000; // reached the target this recompute
        let payload = EpochBoundaryPayload {
            computed,
            cumulative: ErgoValidationSettingsUpdate::empty(),
        };
        let mut targets = BTreeMap::new();
        targets.insert(3u8, 600_000i64);

        // The wiring picks the recomputed table at an epoch start.
        let chosen = vote_selection_params(&active, Some(&payload));
        assert_eq!(chosen.max_block_size, 600_000, "epoch-start uses computed");
        let votes = select_candidate_votes(chosen, &targets, true, false);
        assert_eq!(
            votes,
            [0, 0, 0],
            "target already reached in the recomputed table ⇒ no stale seed vote",
        );

        // The stale path (the bug codex caught) would re-vote the reached target.
        assert_eq!(
            select_candidate_votes(&active, &targets, true, false),
            [3, 0, 0],
            "selecting against the stale active table would emit a needless +3",
        );

        // Off-boundary, the live active table is used.
        assert_eq!(
            vote_selection_params(&active, None).max_block_size,
            524_288,
            "non-boundary uses active_params",
        );
    }

    #[test]
    fn mode2_boundary_refusal_requires_armed_and_empty_settings() {
        // codex P2: the Mode 2 boundary refusal must mirror the validator's
        // trust gate — refuse ONLY when the sentinel is armed AND the cumulative
        // settings are still launch-empty. A STALE armed sentinel (e.g. a crash
        // after the trusted boundary applied but before `consume`) with settings
        // already seeded must NOT block boundary mining, and legitimately-empty
        // pre-6.0 settings (sentinel not armed) must mine normally.
        let empty = ErgoValidationSettings::empty();
        let seeded = ErgoValidationSettings::empty().updated(&ErgoValidationSettingsUpdate {
            rules_to_disable: vec![215, 409],
            status_updates: vec![],
        });

        // Mode 2 bootstrap, untrusted launch-default settings → refuse.
        assert!(mode2_settings_untrusted(true, &empty));
        // Stale sentinel but settings already seeded → DO NOT refuse.
        assert!(!mode2_settings_untrusted(true, &seeded));
        // Not armed (normal node) → never refuse, regardless of settings.
        assert!(!mode2_settings_untrusted(false, &empty));
        assert!(!mode2_settings_untrusted(false, &seeded));
    }

    #[test]
    fn epoch_boundary_genesis_era_is_refused() {
        // The first-ever boundary (prev epoch starts at genesis, epoch_start=0)
        // takes Scala's bypass path we don't reproduce — refuse, don't mis-build.
        use ergo_validation::active_params::scala_launch;
        let prev_active = scala_launch(); // epoch_start_height == 0
        let prev_settings = ErgoValidationSettings::empty();
        let vs = VotingSettings::mainnet();
        let err = compute_epoch_payload(&prev_active, &prev_settings, &[], 1024, &vs)
            .expect_err("genesis-era boundary must be refused");
        assert!(
            matches!(err, MiningError::InvalidConfig(ref m) if m.contains("genesis-era")),
            "got {err:?}",
        );
    }
}
