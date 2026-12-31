//! The answer of `POST /api/v1/transactions/check`.

use std::collections::HashSet;
use std::io;

use serde::Serialize;
use serde_json::Value;
use utoipa::ToSchema;

/// Most bytes of an answer.
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// Most bytes of one text in it. A longer one is cut and ends in `…`.
const MAX_TEXT_BYTES: usize = 1_000;
/// Most items of a list inside a problem.
const MAX_ITEMS: usize = 12;
/// Entries of a list in an answer that is too large with whole ones.
const FEW: usize = 20;

/// What a node found out about one transaction. Amounts are strings.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckReport {
    /// Whether the next block could hold the transaction. `null` when the
    /// check ended on a limit of its own before it could tell.
    pub valid: Option<bool>,
    pub tx_id: String,
    /// `false`: no input has a proof, so the scripts were evaluated and the
    /// signatures were not checked. `valid` then means "valid once signed".
    pub signed: bool,
    /// The height of the block the transaction was checked for: the next one.
    pub height: u32,
    pub size_bytes: usize,
    /// NanoERG paid to the miner's fee contract.
    pub fee: String,
    /// Block cost units; `null` when not every script ran to its end.
    pub cost: Option<u64>,
    /// The most a block may cost.
    pub cost_limit: u64,
    pub balance: TxCheckBalance,
    /// The first 100 inputs.
    pub inputs: Vec<TxCheckInput>,
    /// The rules of the network the transaction breaks, as far as they could
    /// be checked: up to 20 problems of one kind and about 100 in all, and of
    /// every kind the first.
    pub problems: Vec<TxCheckProblem>,
    /// What this node's own pool makes of it.
    pub pool: TxCheckPool,
    /// Remarks that are no problems.
    pub notes: Vec<String>,
    /// `true`: a list was cut to keep the answer short; there are more
    /// problems, inputs or tokens than it has. `valid` and `pool.accepted` are
    /// not affected.
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckBalance {
    /// `false`: some input boxes are not known, and `in` is without them.
    pub complete: bool,
    pub erg: TxCheckErg,
    /// Up to 100 tokens, first those of which `in` and `out` differ.
    pub tokens: Vec<TxCheckToken>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckErg {
    #[serde(rename = "in")]
    pub input: String,
    #[serde(rename = "out")]
    pub output: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckToken {
    pub token_id: String,
    #[serde(rename = "in")]
    pub input: String,
    #[serde(rename = "out")]
    pub output: String,
    pub minted: String,
    pub burned: String,
}

/// How far one input came.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TxCheckInputStatus {
    /// Script and proof are right.
    Ok,
    /// The input pays storage rent instead of running its script.
    StorageRent,
    /// The script holds once the proposition in `needs` is proven.
    NeedsSignature,
    /// The box is not in the UTXO set, nor in the pool where that is used.
    Missing,
    ScriptFalse,
    ScriptError,
    ProofMissing,
    ProofWrong,
    StorageRentRefused,
    /// Its script was not evaluated, or not to its end; see the notes.
    NotChecked,
}

/// Where a box was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TxCheckBoxSource {
    /// The UTXO set.
    Utxo,
    /// An output of a pool transaction.
    Pool,
    /// Only the request has it; its id was checked against its data.
    Request,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckInput {
    pub index: usize,
    pub box_id: String,
    pub source: Option<TxCheckBoxSource>,
    /// NanoERG; `null` for a box that is not known.
    pub value: Option<String>,
    pub status: TxCheckInputStatus,
    /// What has to be proven to spend the box, when that is still open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs: Option<String>,
}

/// One thing that is wrong.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckProblem {
    /// A stable name for the kind of problem.
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_input: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<usize>,
    /// One sentence.
    pub message: String,
    /// The numbers behind the sentence.
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
    /// For a script or a proof: which conditions are false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<TxCheckExplanation>,
}

/// Which conditions of a script are false.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckExplanation {
    /// `false`: the conditions could not be named; `note` says why.
    pub available: bool,
    pub conditions: Vec<TxCheckCondition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckCondition {
    /// The condition and its values in one line.
    pub text: String,
    /// The condition alone.
    pub condition: String,
    /// The parts of it that are not constants.
    pub values: Vec<TxCheckValue>,
    /// How the script came to it: branches taken, alternatives, elements.
    pub path: Vec<String>,
    /// Set when the operation failed instead of giving false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckValue {
    pub expression: String,
    pub value: String,
}

/// The view of this node's pool, which has limits of its own.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckPool {
    /// Whether the pool would take the transaction; `null` when that is open:
    /// it is not signed yet, it competes with a pool transaction, the pool is
    /// full and takes only transactions that pay more than another one there, a
    /// limit of the check came first, or the pool was left out of the check.
    pub accepted: Option<bool>,
    /// Why it would not. None of these make the transaction invalid.
    pub problems: Vec<TxCheckProblem>,
}

// ----- the size of an answer -----

/// Cut `text` to [`MAX_TEXT_BYTES`].
pub(super) fn cut_text(text: &mut String) {
    const MARK: char = '…';
    if text.len() <= MAX_TEXT_BYTES {
        return;
    }
    let mut end = MAX_TEXT_BYTES - MARK.len_utf8();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push(MARK);
    text.shrink_to_fit();
}

fn cut_value(value: &mut Value) {
    match value {
        Value::String(text) => cut_text(text),
        Value::Array(items) => {
            items.truncate(MAX_ITEMS);
            items.iter_mut().for_each(cut_value);
        }
        Value::Object(members) => members.values_mut().for_each(cut_value),
        _ => {}
    }
}

impl TxCheckProblem {
    /// Cut every text and list in the problem to a bounded length. They quote
    /// scripts, registers and errors of the transaction.
    pub fn cut(&mut self) {
        cut_text(&mut self.message);
        cut_value(&mut self.details);
        let Some(explanation) = &mut self.explanation else {
            return;
        };
        explanation.note.as_mut().map(cut_text);
        explanation.conditions.truncate(MAX_ITEMS);
        for condition in &mut explanation.conditions {
            cut_text(&mut condition.text);
            cut_text(&mut condition.condition);
            condition.error.as_mut().map(cut_text);
            condition.path.truncate(MAX_ITEMS);
            condition.path.iter_mut().for_each(cut_text);
            condition.values.truncate(MAX_ITEMS);
            for value in &mut condition.values {
                cut_text(&mut value.expression);
                cut_text(&mut value.value);
            }
        }
    }
}

/// Collects at most `left` more bytes.
struct Bounded {
    bytes: Vec<u8>,
    left: usize,
}

impl io::Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("the answer is too large"))?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TxCheckReport {
    /// The report as JSON of at most [`MAX_ANSWER_BYTES`]. If it is larger, the
    /// lists get shorter, and the first problem of each kind goes last.
    pub fn into_json(mut self) -> Vec<u8> {
        self.notes.iter_mut().for_each(cut_text);
        self.inputs
            .iter_mut()
            .filter_map(|input| input.needs.as_mut())
            .for_each(cut_text);
        let all = self.problems.iter_mut().chain(&mut self.pool.problems);
        all.for_each(TxCheckProblem::cut);

        let steps: [fn(&mut Self); 5] = [
            |report| {
                report.inputs.truncate(FEW);
                report.balance.tokens.truncate(FEW);
            },
            |report| {
                for list in [&mut report.problems, &mut report.pool.problems] {
                    let mut seen = HashSet::new();
                    for problem in list.iter_mut().filter(|p| !seen.insert(p.code)) {
                        problem.explanation = None;
                    }
                }
            },
            |report| {
                report.inputs.clear();
                report.balance.tokens.clear();
                for list in [&mut report.problems, &mut report.pool.problems] {
                    let mut seen = HashSet::new();
                    list.retain(|problem| seen.insert(problem.code));
                }
            },
            |report| {
                let all = report.problems.iter_mut();
                all.chain(&mut report.pool.problems)
                    .for_each(|problem| problem.explanation = None);
            },
            |report| {
                report.notes.truncate(FEW);
                let all = report.problems.iter_mut();
                all.chain(&mut report.pool.problems)
                    .for_each(|problem| problem.details = Value::Null);
            },
        ];
        for step in steps {
            if let Some(json) = self.json() {
                return json;
            }
            self.truncated = true;
            step(&mut self);
        }
        loop {
            if let Some(json) = self.json() {
                return json;
            }
            for list in [&mut self.problems, &mut self.pool.problems] {
                list.truncate(list.len() / 2);
            }
            self.notes.truncate(self.notes.len() / 2);
        }
    }

    fn json(&self) -> Option<Vec<u8>> {
        let mut out = Bounded {
            bytes: Vec::new(),
            left: MAX_ANSWER_BYTES,
        };
        serde_json::to_writer(&mut out, self).ok()?;
        Some(out.bytes)
    }
}
