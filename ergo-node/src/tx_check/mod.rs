//! The judgement behind `POST /api/v1/transactions/check`.
//!
//! The verdict is that of `ergo-validation`, on the state and in the context
//! pool admission uses. Around it this module collects what else is wrong,
//! input by input and rule by rule, and what the pool's own limits say. It
//! reads a database snapshot and the published pool, and changes nothing.
//!
//! All scripts evaluated for one report share one cost budget, so a report
//! costs no more than one call of `script/execute`.

mod rules;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ergo_api::v1::tx_check::*;
use ergo_indexer::{BoxId, IndexerQuery, IndexerStatus};
use ergo_mempool::types::MempoolConfig;
use ergo_mempool::validator::spends_unknown_script_version;
use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_primitives::digest::{blake2b256, Digest32, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_ser::block_transactions::block_form_of_received;
use ergo_ser::ergo_box::{ErgoBox, MAX_RELAY_DATALESS_ITEMS};
use ergo_ser::header::Header;
use ergo_ser::transaction::{bytes_to_sign, read_transaction, Transaction};
use ergo_sigma::evaluator::explain::{proposition_text, ExplainLimits, Explanation};
use ergo_state::reader::ChainStoreReader;
use ergo_validation::tx::diagnosis::{
    broken_rules, pays_rent, validate_for_diagnosis, EachInput, InputOutcome, Quota,
};
use ergo_validation::{
    compute_tx_init_cost, is_relayable_output, LocalScriptPolicy, ProtocolParams,
    ReemissionRuleInputs, ScriptPolicyScope, TransactionContext, TxValidationCtx,
    TxValidationRules, UtxoView, ValidationError, MAINNET_FEE_PROPOSITION_BYTES,
};
use rules::{of_rule, problem, Place};
use serde_json::json;

use crate::snapshot::{NodeSnapshot, SnapshotHandle};

/// Conditions named for one input.
const MAX_CONDITIONS: usize = 12;
/// Collection elements one explanation looks into.
const MAX_ELEMENTS: usize = 1_000;
/// Inputs whose script is explained.
const MAX_EXPLAINED: usize = 8;
/// Entries of the lists of inputs and of tokens.
const MAX_LISTED: usize = 100;
/// Notes about inputs that the pool creates.
const MAX_POOL_NOTES: usize = 20;
/// Values told for one condition.
const MAX_VALUES: usize = 8;
/// Bytes the pool lets the scripts of a transaction hold.
const POOL_EVAL_BYTES: u64 = LocalScriptPolicy::STANDARD.max_live_bytes as u64;
/// Context variable that names the output of a storage rent claim.
const RENT_VARIABLE: u8 = 127;

/// How long a check waits for the pool to follow a new block.
const POOL_WAIT: Duration = Duration::from_secs(2);
const POOL_POLL: Duration = Duration::from_millis(20);

/// The committed chain a transaction is checked against.
struct Chain {
    ctx: TransactionContext,
    params: ProtocolParams,
    last_headers: Vec<Header>,
    reemission: Option<ReemissionRuleInputs>,
}

/// The pool's transactions by what they spend and create.
#[derive(Default)]
struct Pool {
    outputs: Arc<HashMap<Digest32, ErgoBox>>,
    inputs: Arc<HashMap<Digest32, Digest32>>,
    transactions: Arc<Vec<(Digest32, Arc<[u8]>)>>,
}

/// What the extra index knows about a box.
#[derive(Debug, Clone, PartialEq, Eq)]
enum History {
    SpentBy {
        transaction: String,
        height: i32,
    },
    /// The index has every block and no such box.
    Unheard,
    Unknown,
}

fn history(index: &dyn IndexerQuery, id: &Digest32) -> History {
    match index.box_by_id(&BoxId::from_bytes(*id.as_bytes())) {
        Ok(Some(held)) => match held.spending_tx_id.zip(held.spending_height) {
            Some((spender, height)) => History::SpentBy {
                transaction: hex::encode(spender.as_bytes()),
                height,
            },
            None => History::Unknown,
        },
        Ok(None) if matches!(index.status(), IndexerStatus::CaughtUp) => History::Unheard,
        _ => History::Unknown,
    }
}

/// Checks transactions for the API of a node with a UTXO set.
pub struct TxChecker {
    reader: ChainStoreReader,
    reemission: Option<ReemissionRuleInputs>,
    snapshot: SnapshotHandle,
    config: MempoolConfig,
    indexer: Option<Arc<dyn IndexerQuery>>,
}

impl TxChecker {
    pub fn new(
        reader: ChainStoreReader,
        reemission: Option<ReemissionRuleInputs>,
        snapshot: SnapshotHandle,
        config: MempoolConfig,
        indexer: Option<Arc<dyn IndexerQuery>>,
    ) -> Self {
        Self {
            reader,
            reemission,
            snapshot,
            config,
            indexer,
        }
    }
}

impl NodeTxCheck for TxChecker {
    fn check(&self, request: TxCheckRequest) -> Result<TxCheckReport, TxCheckError> {
        fn failed(error: impl std::fmt::Display) -> TxCheckError {
            tracing::warn!(%error, "transaction check: state read failed");
            TxCheckError::Internal
        }
        let no_block =
            || TxCheckError::Unavailable("the node has not applied a block yet".to_owned());
        let asked = Instant::now();
        let (committed, height, headers, pool) = loop {
            let published = request.use_mempool.then(|| self.snapshot.load_full());
            let committed = self
                .reader
                .committed_snapshot()
                .map_err(failed)?
                .ok_or_else(no_block)?;
            let height = committed.best_full_block_height();
            if height == 0 {
                return Err(no_block());
            }
            let headers = committed
                .last_ancestor_header_window_with_ids()
                .map_err(failed)?;
            let (_, tip_id) = headers.first().ok_or_else(no_block)?;
            // The pool is published after a block, and until then it holds boxes
            // that block spent, or that came with a transaction it ruled out.
            let of_this_block = |published: &NodeSnapshot| {
                published.pool_full_txs.is_empty()
                    || published.tip.best_full_block.header_id == hex::encode(tip_id)
            };
            let pool =
                match published {
                    None => Pool::default(),
                    Some(published) if of_this_block(&published) => Pool {
                        outputs: published.pool_outputs.clone(),
                        inputs: published.pool_inputs.clone(),
                        transactions: published.pool_full_txs.clone(),
                    },
                    Some(_) if asked.elapsed() < POOL_WAIT => {
                        std::thread::sleep(POOL_POLL);
                        continue;
                    }
                    Some(_) => return Err(TxCheckError::Unavailable(
                        "the pool has not taken in the newest block yet; retry in a second, or \
                         check without the pool with ?mempool=false"
                            .to_owned(),
                    )),
                };
            break (committed, height, headers, pool);
        };
        let (tip, tip_id) = headers.first().ok_or_else(no_block)?;
        let params = ProtocolParams::from_active_with_settings(
            &committed.active_params().map_err(failed)?,
            &committed.validation_settings().map_err(failed)?,
        );
        // The context of pool admission, see `node::tip_context`.
        let mut ctx = TransactionContext::mempool_upcoming(tip, tip_id, params.block_version);
        ctx.height = height.saturating_add(1);
        let chain = Chain {
            ctx,
            params,
            last_headers: headers
                .into_iter()
                .take(ergo_validation::UPCOMING_LAST_HEADERS)
                .map(|(header, _)| header)
                .collect(),
            reemission: self.reemission.clone(),
        };
        let behind = committed.best_header_height().saturating_sub(height);
        let mut report = Check {
            chain: &chain,
            utxo: &committed,
            pool: &pool,
            config: &self.config,
            history: &|id| match self.indexer.as_deref() {
                Some(index) => history(index, id),
                None => History::Unknown,
            },
        }
        .run(request)?;
        if behind > 2 {
            report.notes.push(format!(
                "This node is {behind} blocks behind the headers it knows; boxes of newer blocks are missing here."
            ));
        }
        Ok(report)
    }
}

struct Check<'a> {
    chain: &'a Chain,
    utxo: &'a dyn UtxoView,
    pool: &'a Pool,
    config: &'a MempoolConfig,
    history: &'a dyn Fn(&Digest32) -> History,
}

type Resolved = Option<(ErgoBox, TxCheckBoxSource)>;

/// The problems of a report, as many as a [`Quota`] admits, each cut to a
/// bounded size.
#[derive(Default)]
struct Problems {
    listed: Vec<TxCheckProblem>,
    quota: Quota<&'static str>,
    more: bool,
}

impl Problems {
    /// List what `build` gives; it is not called if there is no room.
    /// Returns whether it is listed, then as the last one.
    fn add(&mut self, code: &'static str, build: impl FnOnce() -> TxCheckProblem) -> bool {
        let room = self.quota.take(code);
        if room {
            let mut problem = build();
            problem.cut();
            self.listed.push(problem);
        }
        self.more |= !room;
        room
    }

    fn push(&mut self, problem: TxCheckProblem) {
        self.add(problem.code, || problem);
    }

    fn has(&self, code: &str) -> bool {
        self.listed.iter().any(|problem| problem.code == code)
    }
}

/// What the scripts of the inputs came to, besides their problems.
#[derive(Default)]
struct Scripts {
    /// A limit of this node ended a script.
    declined: bool,
    /// The memory limit of the route ended a script.
    out_of_memory: bool,
    /// Block cost units of the inputs, if all ran to the end.
    cost: Option<u64>,
    out_of_budget: bool,
}

impl Scripts {
    /// The local script policy ended a script, here or in validation.
    fn stopped(
        &mut self,
        error: &ValidationError,
        request: &TxCheckRequest,
        pool_problems: &mut Problems,
    ) {
        // The pool gives a script more memory than this route.
        if error.is_memory_limit() && request.max_eval_bytes < POOL_EVAL_BYTES {
            self.out_of_memory = true;
        } else {
            self.declined = true;
            pool_problems.push(of_rule(error));
        }
    }
}

/// What validation found out about the scripts before it refused the
/// transaction, so that no input is evaluated twice for the same answer.
#[derive(Default)]
struct Validated<'a> {
    /// Inputs `0..passed` are right.
    passed: usize,
    /// Why input `passed` is not, if that is the reason of the refusal.
    refused: Option<&'a ValidationError>,
    /// What that input reduced to, or where its evaluation ended.
    outcome: Option<InputOutcome>,
    /// Block cost units of the inputs evaluated, the refused one included.
    cost: u64,
}

impl<'a> Validated<'a> {
    fn of(
        error: &'a ValidationError,
        used: &CostAccumulator,
        init: u64,
        inputs: usize,
        outcome: Option<InputOutcome>,
    ) -> Self {
        // Nothing is charged before the scripts, and at a limit it is not
        // known how much of the cost is that of the input it ended in.
        if used.total().value() == 0 || error.is_cost_limit() {
            return Self::default();
        }
        let refused = match error {
            ValidationError::ScriptError { index, .. }
            | ValidationError::ScriptPolicy { index, .. }
            | ValidationError::ProofFailed { index } => Some(*index),
            // A rule that comes after all scripts.
            _ => None,
        };
        Self {
            passed: refused.unwrap_or(inputs),
            refused: refused.map(|_| error),
            outcome,
            cost: used.total_block_cost().saturating_sub(init),
        }
    }
}

/// The cost all evaluations for one report may add up to.
struct Budget(CostAccumulator);

impl Budget {
    fn new(block_cost: u64) -> Self {
        let limit = JitCost::from_block_cost(block_cost).unwrap_or(JitCost::from_jit(10));
        Self(CostAccumulator::new(limit))
    }

    /// Block cost units left.
    fn left(&self) -> u64 {
        self.0.remaining().map_or(0, |left| left.to_block_cost())
    }

    fn take(&mut self, used: &CostAccumulator) {
        // At the limit the next evaluation ends at once.
        let _ = self.0.add(used.total());
    }
}

impl Check<'_> {
    fn run(&self, request: TxCheckRequest) -> Result<TxCheckReport, TxCheckError> {
        let Chain { ctx, params, .. } = self.chain;
        let (tx, points) = self.read(&request.bytes)?;
        let message = bytes_to_sign(&tx).map_err(|e| TxCheckError::Unreadable(e.to_string()))?;
        let id = Digest32::from_bytes(*blake2b256(&message).as_bytes());
        let size = request.bytes.len();
        let has_proof = tx
            .inputs
            .iter()
            .any(|input| !input.spending_proof.proof.is_empty());
        let mut notes = Vec::new();
        let signed = request.signed.unwrap_or(has_proof);
        if !signed {
            notes.push(if has_proof {
                "The proofs were not checked, as asked.".to_owned()
            } else {
                "No input has a proof, so the transaction was taken as unsigned: its scripts were evaluated, signatures were not checked. Add ?signed=true to check it as it is.".to_owned()
            });
        }

        let mut problems = Problems::default();
        let mut pool_problems = Problems::default();
        let fee = tx
            .output_candidates
            .iter()
            .filter(|c| c.ergo_tree_bytes() == MAINNET_FEE_PROPOSITION_BYTES)
            .fold(0u64, |sum, c| sum.saturating_add(c.value));
        let too_large = size > params.max_block_size as usize;
        if too_large {
            problems.push(problem(
                "too_large",
                Place::Whole,
                format!(
                    "The transaction has {size} bytes, a whole block at most {}.",
                    params.max_block_size
                ),
                json!({"size": size, "maximum": params.max_block_size}),
            ));
            notes.push(
                "Nothing else was checked, because no block can hold the transaction.".to_owned(),
            );
        }

        // The boxes of a transaction no pool takes are not looked up: their
        // number is only bounded by its size.
        let look_up = !too_large && size <= self.config.max_tx_size_bytes;
        let resolve = |id: &Digest32| {
            if look_up {
                self.resolve(id, &request)
            } else {
                None
            }
        };
        let inputs: Vec<Resolved> = tx.inputs.iter().map(|i| resolve(&i.box_id)).collect();
        let data: Vec<Resolved> = tx.data_inputs.iter().map(|i| resolve(&i.box_id)).collect();

        if look_up {
            self.missing(&tx, &inputs, &data, &mut problems);
        } else if !too_large {
            notes.push("The transaction is larger than this node's pool takes, so its boxes were not looked up and its scripts not evaluated.".to_owned());
        }

        let mut report_inputs: Vec<TxCheckInput> = tx
            .inputs
            .iter()
            .zip(&inputs)
            .take(MAX_LISTED)
            .enumerate()
            .map(|(index, (input, held))| TxCheckInput {
                index,
                box_id: hex::encode(input.box_id.as_bytes()),
                source: held.as_ref().map(|(_, source)| *source),
                value: held.as_ref().map(|(b, _)| b.candidate.value.to_string()),
                status: match held {
                    None if look_up => TxCheckInputStatus::Missing,
                    Some((_, TxCheckBoxSource::Request)) => TxCheckInputStatus::Missing,
                    _ => TxCheckInputStatus::NotChecked,
                },
                needs: None,
            })
            .collect();

        let mut budget = Budget::new(request.max_cost);
        let known: Option<Vec<ErgoBox>> = boxes(&inputs);
        let known_data: Option<Vec<ErgoBox>> = boxes(&data);
        let all_live = inputs
            .iter()
            .chain(&data)
            .all(|held| matches!(held, Some((_, s)) if *s != TxCheckBoxSource::Request));
        let mut undecided = !look_up;
        let mut cost = None;
        // The verdict of validation, where it can judge.
        let mut verdict = None;
        let mut validated = Validated::default();
        let own_limit = budget.left() < params.max_block_cost;
        if let (true, Some(held), Some(held_data)) = (all_live, &known, &known_data) {
            let (result, used, outcome) = self.validate(
                &tx,
                &request.bytes,
                &points,
                held.clone(),
                held_data.clone(),
                !signed,
                budget.left(),
                request.max_eval_bytes,
            );
            budget.take(&used);
            if result.is_ok() && signed {
                cost = Some(used.total_block_cost());
                for (i, input) in report_inputs.iter_mut().enumerate() {
                    input.status = if pays_rent(&tx, i, &held[i], ctx, params) {
                        TxCheckInputStatus::StorageRent
                    } else {
                        TxCheckInputStatus::Ok
                    };
                }
            }
            verdict = Some(result);
            if let (Some(Err(error)), true) = (&verdict, signed) {
                let init = compute_tx_init_cost(&tx, held, params);
                validated = Validated::of(error, &used, init, held.len(), outcome);
            }
        }
        let accepted = matches!(verdict, Some(Ok(())));
        if !(too_large || accepted && signed) {
            let newest_input = inputs
                .iter()
                .flatten()
                .map(|(b, _)| b.candidate.creation_height)
                .max();
            let mut broken = broken_rules(
                &tx,
                &points,
                known.as_deref(),
                newest_input,
                ctx,
                params,
                self.rules(),
            );
            if accepted {
                // Validation without scripts leaves this rule out, and has the
                // last word on the others.
                let unreadable = |error: &ValidationError| {
                    matches!(error, ValidationError::UnreadableOutput { .. })
                };
                broken.errors.retain(unreadable);
            }
            problems.more |= broken.more;
            broken
                .errors
                .iter()
                .for_each(|error| problems.push(of_rule(error)));
        }
        if !(accepted && signed) {
            match (&known, &known_data) {
                (Some(held), Some(held_data)) if !held.is_empty() => {
                    let scripts = self.scripts(
                        &tx,
                        &message,
                        held,
                        held_data,
                        signed,
                        &request,
                        validated,
                        &mut budget,
                        &mut report_inputs,
                        &mut problems,
                        &mut pool_problems,
                    );
                    if let Some(of_scripts) = scripts.cost {
                        let total =
                            compute_tx_init_cost(&tx, held, params).saturating_add(of_scripts);
                        cost = Some(total);
                        if total > params.max_block_cost {
                            problems.push(over_block_cost(Some(total), params.max_block_cost));
                        }
                    }
                    undecided |= scripts.out_of_budget || scripts.out_of_memory || scripts.declined;
                    if scripts.out_of_memory {
                        notes.push(format!(
                            "A script needs more memory than this route gives to one request ({} bytes), so it was not evaluated to its end.",
                            request.max_eval_bytes
                        ));
                    }
                    if scripts.out_of_budget {
                        notes.push(format!(
                            "The scripts cost more than this route spends on one request ({} block cost units), so not all of them were evaluated.",
                            request.max_cost
                        ));
                    }
                }
                _ if look_up && !tx.inputs.is_empty() => {
                    notes.push("Scripts were not evaluated, because they may read any box of the transaction and some are not known. Send the data of a missing box with its input (value, ergoTree, assets, additionalRegisters, creationHeight, transactionId, index) to have them evaluated all the same.".to_owned());
                }
                _ => {}
            }
        }
        if let Some(Err(error)) = &verdict {
            self.reconcile(error, own_limit, &mut problems, &mut undecided);
        }
        let valid = match (problems.listed.is_empty(), undecided) {
            (false, _) => Some(false),
            (true, true) => None,
            (true, false) => Some(true),
        };

        self.pool_rules(
            &tx,
            &id,
            &request.bytes,
            &inputs,
            &data,
            fee,
            cost,
            valid,
            &mut pool_problems,
        );
        let of_pool = inputs
            .iter()
            .enumerate()
            .filter_map(|(i, held)| match held {
                Some((held, TxCheckBoxSource::Pool)) => Some((i, held)),
                _ => None,
            });
        for (i, held) in of_pool.take(MAX_POOL_NOTES) {
            notes.push(format!(
                "Input {i} is an output of pool transaction {}; a block can hold this transaction only after that one.",
                hex::encode(held.transaction_id.as_bytes())
            ));
        }
        let balance = balance(&tx, &inputs);
        let mut truncated = false;
        let mut cut = |more: bool, note: String| {
            if more {
                truncated = true;
                notes.push(note);
            }
        };
        cut(
            problems.more || pool_problems.more,
            "There are more problems than listed. The first of every kind is.".to_owned(),
        );
        let count = tx.inputs.len();
        cut(
            count > report_inputs.len(),
            format!("Only the first {MAX_LISTED} of {count} inputs are listed."),
        );
        let (balance, count) = balance;
        cut(
            count > balance.tokens.len(),
            format!("Only {MAX_LISTED} of {count} tokens are listed."),
        );
        let pool_problems = pool_problems.listed;
        let competes_only = pool_problems.iter().all(|p| p.code == "spent_in_pool");
        let full = request.use_mempool && self.pool_is_full(size);
        if full && valid != Some(false) {
            notes.push("The pool of this node is full: it takes a transaction only if it pays more than another one there.".to_owned());
        }
        let pool = TxCheckPool {
            accepted: match (valid, pool_problems.is_empty()) {
                (Some(false), _) => Some(false),
                (_, false) if !competes_only => Some(false),
                (Some(true), true) if signed && request.use_mempool && !full => Some(true),
                _ => None,
            },
            problems: pool_problems,
        };
        Ok(TxCheckReport {
            valid,
            tx_id: hex::encode(id.as_bytes()),
            signed,
            height: ctx.height,
            size_bytes: size,
            fee: fee.to_string(),
            cost,
            cost_limit: params.max_block_cost,
            balance,
            inputs: report_inputs,
            problems: problems.listed,
            pool,
            notes,
            truncated,
        })
    }

    /// Read the bytes as pool admission does.
    fn read(&self, bytes: &[u8]) -> Result<(Transaction, Vec<[u8; 33]>), TxCheckError> {
        let mut reader = VlqReader::new(bytes)
            .with_activated_script_version(self.chain.ctx.activated_script_version);
        let tx = read_transaction(&mut reader).map_err(|error| {
            let at = bytes.len() - reader.remaining();
            TxCheckError::Unreadable(format!("bytes: near byte {at}: {error}"))
        })?;
        if !reader.is_empty() {
            return Err(TxCheckError::Unreadable(format!(
                "bytes: the transaction ends after {} bytes, {} more follow",
                bytes.len() - reader.remaining(),
                reader.remaining()
            )));
        }
        Ok((tx, reader.take_group_elements()))
    }

    fn rules(&self) -> TxValidationRules<'_> {
        TxValidationRules {
            reemission: self.chain.reemission.as_ref(),
        }
    }

    fn resolve(&self, id: &Digest32, request: &TxCheckRequest) -> Resolved {
        if let Some(held) = self.utxo.get_box(id) {
            return Some((held, TxCheckBoxSource::Utxo));
        }
        if let Some(held) = self.pool.outputs.get(id) {
            return Some((held.clone(), TxCheckBoxSource::Pool));
        }
        let held = request.boxes.get(id.as_bytes())?;
        Some((held.clone(), TxCheckBoxSource::Request))
    }

    /// Boxes that are not there, and where they went.
    fn missing(
        &self,
        tx: &Transaction,
        inputs: &[Resolved],
        data: &[Resolved],
        problems: &mut Problems,
    ) {
        let gone =
            |held: &Resolved| !matches!(held, Some((_, s)) if *s != TxCheckBoxSource::Request);
        let inputs = tx.inputs.iter().zip(inputs).enumerate();
        let data = tx.data_inputs.iter().zip(data).enumerate();
        let missing = inputs
            .filter(|(_, (_, held))| gone(held))
            .map(|(i, (input, _))| (Place::Input(i), input.box_id))
            .chain(
                data.filter(|(_, (_, held))| gone(held))
                    .map(|(i, (input, _))| (Place::DataInput(i), input.box_id)),
            );
        for (place, id) in missing {
            let (code, name) = match place {
                Place::DataInput(i) => ("data_input_missing", format!("Data input {i} reads")),
                Place::Input(i) => ("input_missing", format!("Input {i} spends")),
                _ => continue,
            };
            problems.add(code, || {
                let box_id = hex::encode(id.as_bytes());
                match (self.history)(&id) {
                    History::SpentBy {
                        transaction,
                        height,
                    } => problem(
                        code,
                        place,
                        format!("{name} box {box_id}, which transaction {transaction} spent at height {height}."),
                        json!({"box_id": box_id, "spent_by": transaction, "spent_at_height": height}),
                    ),
                    other => {
                        let reason = if other == History::Unheard {
                            "the extra index knows no such box"
                        } else {
                            "it is not in the UTXO set: it was spent already or never created"
                        };
                        problem(
                            code,
                            place,
                            format!("{name} box {box_id}, which is not there; {reason}."),
                            json!({"box_id": box_id}),
                        )
                    }
                }
            });
        }
    }

    /// Validation itself, with the cost it took. Without scripts the rules of
    /// the transaction are judged and its inputs are left to [`Self::scripts`].
    #[allow(clippy::too_many_arguments)]
    fn validate(
        &self,
        tx: &Transaction,
        bytes: &[u8],
        points: &[[u8; 33]],
        inputs: Vec<ErgoBox>,
        data: Vec<ErgoBox>,
        skip_scripts: bool,
        budget: u64,
        max_eval_bytes: u64,
    ) -> (
        Result<(), ValidationError>,
        CostAccumulator,
        Option<InputOutcome>,
    ) {
        let _policy = script_policy(max_eval_bytes);
        let limit = budget.min(self.chain.params.max_block_cost);
        let mut cost = Budget::new(limit).0;
        let (result, outcome) = validate_for_diagnosis(
            tx.clone(),
            bytes,
            points,
            inputs,
            data,
            skip_scripts,
            &mut TxValidationCtx {
                ctx: &self.chain.ctx,
                params: &self.chain.params,
                cost: &mut cost,
                last_headers: &self.chain.last_headers,
                rules: self.rules(),
            },
        );
        (result, cost, outcome)
    }

    /// Every input on its own, but for those validation came to.
    #[allow(clippy::too_many_arguments)]
    fn scripts(
        &self,
        tx: &Transaction,
        message: &[u8],
        held: &[ErgoBox],
        data: &[ErgoBox],
        signed: bool,
        request: &TxCheckRequest,
        mut validated: Validated<'_>,
        budget: &mut Budget,
        inputs: &mut [TxCheckInput],
        problems: &mut Problems,
        pool_problems: &mut Problems,
    ) -> Scripts {
        let mut scripts = Scripts::default();
        let Chain {
            ctx,
            params,
            last_headers,
            ..
        } = self.chain;
        let each = match EachInput::new(tx, message, held, data, ctx, params, last_headers) {
            Ok(each) => each,
            Err(error) => {
                problems.push(of_rule(&error));
                return scripts;
            }
        };
        let mut total = Some(validated.cost);
        let mut to_explain = Vec::new();
        let policy = script_policy(request.max_eval_bytes);
        for (index, spent) in held.iter().enumerate() {
            if index < validated.passed {
                if let Some(input) = inputs.get_mut(index) {
                    input.status = if pays_rent(tx, index, spent, ctx, params) {
                        TxCheckInputStatus::StorageRent
                    } else {
                        TxCheckInputStatus::Ok
                    };
                }
                continue;
            }
            let refused = validated.refused.take();
            let observed = validated.outcome.take();
            if let Some(error @ ValidationError::ScriptPolicy { .. }) = refused {
                total = None;
                scripts.stopped(error, request, pool_problems);
                continue;
            }
            let (outcome, cost) = if let Some(outcome) = observed {
                // This input was already charged. Even if it spent the last
                // unit, its verdict and the proposition it needs are known.
                (outcome, 0)
            } else {
                if budget.left() == 0 {
                    scripts.out_of_budget = true;
                    total = None;
                    break;
                }
                each.check(index, signed, &mut budget.0)
            };
            total = total.map(|total| total.saturating_add(cost));
            let mut input = inputs.get_mut(index);
            let mut status = |status| {
                // A box that only the request has stays missing.
                match &mut input {
                    Some(input) if input.status != TxCheckInputStatus::Missing => {
                        input.status = status;
                    }
                    _ => {}
                }
            };
            let code = match &outcome {
                InputOutcome::Verified => {
                    status(TxCheckInputStatus::Ok);
                    continue;
                }
                InputOutcome::RentPaid => {
                    status(TxCheckInputStatus::StorageRent);
                    continue;
                }
                InputOutcome::RentRefused => {
                    status(TxCheckInputStatus::StorageRentRefused);
                    problems.add("storage_rent_refused", || {
                        self.refused_rent(tx, index, spent)
                    });
                    continue;
                }
                InputOutcome::ScriptFalse => {
                    status(TxCheckInputStatus::ScriptFalse);
                    "script_false"
                }
                InputOutcome::ProofMissing(left) | InputOutcome::ProofWrong(left) => {
                    let missing = matches!(outcome, InputOutcome::ProofMissing(_));
                    status(match (missing, signed) {
                        (true, false) => TxCheckInputStatus::NeedsSignature,
                        (true, true) => TxCheckInputStatus::ProofMissing,
                        (false, _) => TxCheckInputStatus::ProofWrong,
                    });
                    if let Some(input) = input {
                        input.needs = Some(proposition_text(left));
                    }
                    match missing {
                        true if !signed => continue,
                        true => "proof_missing",
                        false => "proof_wrong",
                    }
                }
                InputOutcome::Failed { error, .. } => {
                    total = None;
                    if error.is_cost_limit() {
                        // The block limit is judged by the sum below.
                        scripts.out_of_budget = true;
                        continue;
                    }
                    if matches!(error, ValidationError::ScriptPolicy { .. }) {
                        scripts.stopped(error, request, pool_problems);
                        continue;
                    }
                    status(TxCheckInputStatus::ScriptError);
                    of_rule(error).code
                }
            };
            if !problems.add(code, || failed_script(code, index, &outcome)) {
                continue;
            }
            let listed = problems.listed.len() - 1;
            if to_explain.len() < MAX_EXPLAINED {
                to_explain.push((listed, index, outcome));
            } else {
                let note =
                    format!("Only the first {MAX_EXPLAINED} inputs that fail are explained.");
                explain(&mut problems.listed[listed], &outcome, Err(note));
            }
        }
        drop(policy);
        // Last, so that they take nothing from the verdict: neither of the
        // budget nor of the work the policy allows to one transaction.
        let _policy = script_policy(request.max_eval_bytes);
        for (listed, index, outcome) in to_explain {
            let limits = ExplainLimits {
                max_conditions: MAX_CONDITIONS,
                max_elements: MAX_ELEMENTS,
                deadline: request.deadline,
            };
            let explanation = each
                .explain(index, &outcome, &mut budget.0, limits)
                .map_err(|reason| format!("The condition cannot be named: {reason}."));
            explain(&mut problems.listed[listed], &outcome, explanation);
        }
        scripts.cost = total;
        scripts
    }

    /// Why a storage rent claim is refused.
    fn refused_rent(&self, tx: &Transaction, index: usize, held: &ErgoBox) -> TxCheckProblem {
        let named = tx.inputs[index]
            .spending_proof
            .extension()
            .values
            .get(&RENT_VARIABLE)
            .and_then(|(_, value)| match value {
                ergo_ser::sigma_value::SigmaValue::Short(i) => usize::try_from(*i).ok(),
                _ => None,
            });
        let out = named.and_then(|i| tx.output_candidates.get(i));
        let size = held.bytes().map_or(0, |bytes| bytes.len());
        let fee = ergo_validation::storage_rent::compute_storage_fee(
            size as i32,
            self.chain.params.storage_fee_factor,
        );
        let old = &held.candidate;
        let least = i128::from(old.value) - i128::from(fee);
        let mut wrong = Vec::new();
        if let Some(out) = out {
            if out.creation_height != self.chain.ctx.height {
                wrong.push(format!(
                    "its creation height is {}, not that of the next block ({})",
                    out.creation_height, self.chain.ctx.height
                ));
            }
            if i128::from(out.value) < least {
                wrong.push(format!(
                    "its value is {}, at least {least} must stay",
                    out.value
                ));
            }
            if out.ergo_tree_bytes() != old.ergo_tree_bytes() {
                wrong.push("its script is another one".to_owned());
            }
            if out.tokens != old.tokens {
                wrong.push("its tokens are not the same".to_owned());
            }
            if out.additional_registers() != old.additional_registers() {
                wrong.push("its registers are not the same".to_owned());
            }
        }
        problem(
            "storage_rent_refused",
            Place::Input(index),
            format!(
                "Input {index} claims storage rent, but output {} does not carry the box on: {}.",
                named.unwrap_or_default(),
                wrong.join(", ")
            ),
            json!({"output": named, "storage_fee": fee.to_string(), "minimum_value": least.to_string(), "wrong": wrong}),
        )
    }

    /// The error of validation is part of the report, whatever was found
    /// besides it.
    fn reconcile(
        &self,
        error: &ValidationError,
        own_limit: bool,
        problems: &mut Problems,
        undecided: &mut bool,
    ) {
        if matches!(error, ValidationError::ScriptPolicy { .. }) {
            *undecided = true;
            return;
        }
        if error.is_cost_limit() {
            let max = self.chain.params.max_block_cost;
            if own_limit {
                // The route's budget ended it, not that of a block.
                *undecided = true;
            } else if !problems.has("cost_limit") {
                problems.push(over_block_cost(None, max));
            }
            return;
        }
        let same = of_rule(error);
        let of_script = matches!(
            error,
            ValidationError::ScriptError { .. } | ValidationError::ProofFailed { .. }
        );
        let reported = problems.listed.iter().any(|p| {
            p.input == same.input && p.output == same.output && (p.code == same.code || of_script)
        });
        if !reported {
            problems.push(same);
        }
    }

    /// Whether the pool has to drop a transaction to take one of `size` bytes. It
    /// does so by weight, which is not published.
    fn pool_is_full(&self, size: usize) -> bool {
        let held = &self.pool.transactions;
        let bytes: usize = held.iter().map(|(_, bytes)| bytes.len()).sum();
        held.len() >= self.config.max_pool_size
            || bytes.saturating_add(size) > self.config.max_pool_bytes
    }

    /// What this node's pool declines beyond the rules of the network.
    #[allow(clippy::too_many_arguments)]
    fn pool_rules(
        &self,
        tx: &Transaction,
        id: &Digest32,
        bytes: &[u8],
        inputs: &[Resolved],
        data: &[Resolved],
        fee: u64,
        cost: Option<u64>,
        valid: Option<bool>,
        problems: &mut Problems,
    ) {
        let declines = if valid == Some(true) {
            "Valid in a block, but this node's pool declines it because"
        } else {
            "Apart from the rules of the network, this node's pool declines it because"
        };
        let config = self.config;
        let mut decline = |code, place, why: String, details| {
            problems.add(code, || {
                problem(code, place, format!("{declines} {why}."), details)
            });
        };
        if !config.enabled {
            let why = "it takes no transactions at all".to_owned();
            decline("pool_disabled", Place::Whole, why, json!({}));
        }
        let (size, max) = (bytes.len(), config.max_tx_size_bytes);
        if size > max {
            decline(
                "too_large_for_pool",
                Place::Whole,
                format!("it has {size} bytes, over the limit of {max}"),
                json!({"size": size, "maximum": max}),
            );
        }
        let min = config.min_relay_fee_nano_erg;
        if fee < min {
            decline(
                "fee_too_low",
                Place::Whole,
                format!("it pays a fee of {fee} nanoERG, less than {min}"),
                json!({"fee": fee.to_string(), "minimum": min.to_string()}),
            );
        }
        if size > max {
            // The rest takes time that grows with the size.
            return;
        }
        if let Some(cost) = cost.filter(|cost| *cost > config.max_tx_cost) {
            let max = config.max_tx_cost;
            decline(
                "too_costly_for_pool",
                Place::Whole,
                format!("its scripts cost {cost}, over the limit of {max}"),
                json!({"cost": cost, "maximum": max}),
            );
        }
        if config.reject_storage_rent_txs {
            if let Some(i) = (0..tx.inputs.len()).find(|i| claims_rent(tx, *i)) {
                let why = format!("input {i} claims storage rent, which is left to miners");
                decline("storage_rent_policy", Place::Input(i), why, json!({}));
            }
        }
        if let Some(rules) = &self.chain.reemission {
            for (i, out) in tx.output_candidates.iter().enumerate() {
                let token = &rules.reemission_token_id;
                if out.tokens.iter().any(|t| t.token_id.as_bytes() == token) {
                    let why = format!("output {i} holds re-emission tokens (EIP-27)");
                    let details = json!({"token_id": hex::encode(token)});
                    decline("reemission_policy", Place::Output(i), why, details);
                }
            }
        }
        let held = || inputs.iter().chain(data).flatten().map(|(b, _)| b);
        let dataless = held().fold(tx.dataless_items(), |sum, b| {
            sum.saturating_add(b.candidate.dataless_items())
        });
        if dataless > MAX_RELAY_DATALESS_ITEMS {
            let why = "its constants hold too many items without data".to_owned();
            decline("script_policy", Place::Whole, why, json!({}));
        }
        let activated = self.chain.ctx.activated_script_version;
        if held().any(|b| spends_unknown_script_version(std::slice::from_ref(b), activated)) {
            let why = "it spends a script of a version this node does not know".to_owned();
            decline("script_policy", Place::Whole, why, json!({}));
        }
        for (i, candidate) in tx.output_candidates.iter().enumerate() {
            let output = ErgoBox {
                candidate: candidate.clone(),
                transaction_id: ModifierId::from_bytes(*id.as_bytes()),
                index: i as u16,
            };
            if !is_relayable_output(&output) {
                let why = format!("output {i} has a script or registers that not every node reads");
                decline("output_policy", Place::Output(i), why, json!({}));
            }
        }
        let ctx = &self.chain.ctx;
        if let Err(error) =
            block_form_of_received(bytes, ctx.activated_script_version, ctx.pre_header_version)
        {
            let why = format!("a block would not carry it as it is written ({error})");
            decline(
                "serialized_form",
                Place::Whole,
                why,
                json!({"reason": error.to_string()}),
            );
        }
        if self.pool.transactions.iter().any(|(known, _)| known == id) {
            problems.push(problem(
                "already_in_pool",
                Place::Whole,
                "The pool holds this transaction already.",
                json!({}),
            ));
            return;
        }
        for (i, input) in tx.inputs.iter().enumerate() {
            if let Some(spender) = self.pool.inputs.get(&input.box_id) {
                problems.add("spent_in_pool", || {
                    let spender = hex::encode(spender.as_bytes());
                    problem(
                        "spent_in_pool",
                        Place::Input(i),
                        format!("Pool transaction {spender} spends the box of input {i} already; the pool replaces it only for a transaction that pays more."),
                        json!({"box_id": hex::encode(input.box_id.as_bytes()), "spent_by": spender}),
                    )
                });
            }
        }
    }
}

/// The problem of an input whose script or proof fails. [`explain`] ends its
/// sentence.
fn failed_script(code: &'static str, index: usize, outcome: &InputOutcome) -> TxCheckProblem {
    let (message, details) = match outcome {
        InputOutcome::ProofMissing(left) => {
            let left = proposition_text(left);
            let message =
                format!("Input {index} has no proof, and its script asks for one of {left}");
            (message, json!({"needs": left}))
        }
        InputOutcome::ProofWrong(left) => {
            let left = proposition_text(left);
            let message =
                format!("The proof of input {index} does not prove {left} for this transaction");
            (message, json!({"needs": left}))
        }
        InputOutcome::Failed { error, .. } => {
            let message = format!("The script of input {index} failed");
            (message, of_rule(error).details)
        }
        _ => (format!("The script of input {index} is false"), json!({})),
    };
    problem(code, Place::Input(index), message, details)
}

fn over_block_cost(cost: Option<u64>, max: u64) -> TxCheckProblem {
    let message = match cost {
        Some(cost) => format!("The transaction costs {cost}, a whole block at most {max}."),
        None => format!("The transaction costs more than a whole block may cost ({max})."),
    };
    let details = json!({"cost": cost, "maximum": max});
    problem("cost_limit", Place::Whole, message, details)
}

/// The limits of the pool for scripts, with the memory of this route.
fn script_policy(max_eval_bytes: u64) -> ScriptPolicyScope {
    ScriptPolicyScope::local(LocalScriptPolicy {
        max_live_bytes: usize::try_from(max_eval_bytes).unwrap_or(usize::MAX),
        ..LocalScriptPolicy::STANDARD
    })
}

fn claims_rent(tx: &Transaction, index: usize) -> bool {
    let proof = &tx.inputs[index].spending_proof;
    proof.proof.is_empty() && proof.extension().values.contains_key(&RENT_VARIABLE)
}

fn boxes(resolved: &[Resolved]) -> Option<Vec<ErgoBox>> {
    resolved
        .iter()
        .map(|held| held.as_ref().map(|(b, _)| b.clone()))
        .collect()
}

/// End the sentence of a problem with the first condition found, and attach
/// all of them.
fn explain(
    problem: &mut TxCheckProblem,
    outcome: &InputOutcome,
    explanation: Result<Explanation, String>,
) {
    end_sentence(problem, outcome, explanation);
    problem.cut();
}

fn end_sentence(
    problem: &mut TxCheckProblem,
    outcome: &InputOutcome,
    explanation: Result<Explanation, String>,
) {
    let of_proof = matches!(
        outcome,
        InputOutcome::ProofMissing(_) | InputOutcome::ProofWrong(_)
    );
    match explanation {
        Ok(found) => {
            if of_proof && found.conditions.is_empty() {
                problem.message.push('.');
                return;
            }
            if let (Some(first), false) = (found.conditions.first(), of_proof) {
                problem.message.push_str(": ");
                problem.message.push_str(&first.sentence());
                if found.conditions.len() > 1 {
                    let more = found.conditions.len() - 1;
                    problem.message.push_str(&format!(" (and {more} more)"));
                }
            }
            problem.message.push('.');
            let note = match (of_proof, found.more) {
                _ if found.whole_script => Some(
                    "The remaining cost budget could not isolate a smaller condition. This is the result of the whole script.".to_owned()
                ),
                (true, _) => Some("The script has other ways to spend the box; these conditions of them are false.".to_owned()),
                (false, true) => Some("There are more; only the first are listed.".to_owned()),
                (false, false) => None,
            };
            problem.explanation = Some(TxCheckExplanation {
                available: true,
                conditions: found
                    .conditions
                    .into_iter()
                    .map(|c| TxCheckCondition {
                        text: c.sentence(),
                        condition: c.text,
                        values: c
                            .values
                            .into_iter()
                            .take(MAX_VALUES)
                            .map(|(expression, value)| TxCheckValue { expression, value })
                            .collect(),
                        path: c.path,
                        error: c.error,
                    })
                    .collect(),
                note,
            });
        }
        Err(note) => {
            if let InputOutcome::Failed {
                script: Some(error),
                ..
            } = outcome
            {
                problem.message.push_str(&format!(": {error}"));
            }
            problem.message.push('.');
            if of_proof {
                return;
            }
            problem.explanation = Some(TxCheckExplanation {
                available: false,
                conditions: Vec::new(),
                note: Some(note),
            });
        }
    }
}

/// The balance, and of how many tokens; [`MAX_LISTED`] are listed.
fn balance(tx: &Transaction, inputs: &[Resolved]) -> (TxCheckBalance, usize) {
    #[derive(Default)]
    struct Sum {
        input: u128,
        output: u128,
    }
    let mut erg = Sum::default();
    let mut tokens: BTreeMap<[u8; 32], Sum> = BTreeMap::new();
    for (held, _) in inputs.iter().flatten() {
        erg.input += u128::from(held.candidate.value);
        for token in &held.candidate.tokens {
            tokens.entry(*token.token_id.as_bytes()).or_default().input += u128::from(token.amount);
        }
    }
    for out in &tx.output_candidates {
        erg.output += u128::from(out.value);
        for token in &out.tokens {
            tokens.entry(*token.token_id.as_bytes()).or_default().output +=
                u128::from(token.amount);
        }
    }
    let new_token = tx.inputs.first().map(|input| *input.box_id.as_bytes());
    let count = tokens.len();
    let (changed, kept): (Vec<_>, Vec<_>) =
        tokens.iter().partition(|(_, sum)| sum.input != sum.output);
    let listed = changed.into_iter().chain(kept).take(MAX_LISTED);
    let balance = TxCheckBalance {
        complete: inputs.iter().all(Option::is_some),
        erg: TxCheckErg {
            input: erg.input.to_string(),
            output: erg.output.to_string(),
        },
        tokens: listed
            .map(|(id, sum)| TxCheckToken {
                token_id: hex::encode(id),
                input: sum.input.to_string(),
                output: sum.output.to_string(),
                minted: if new_token.as_ref() == Some(id) {
                    sum.output.saturating_sub(sum.input).to_string()
                } else {
                    "0".to_owned()
                },
                burned: sum.input.saturating_sub(sum.output).to_string(),
            })
            .collect(),
    };
    (balance, count)
}

#[cfg(test)]
mod tests;
