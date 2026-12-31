//! The answer of `POST /api/v1/transactions/check`.

use serde::Serialize;
use utoipa::ToSchema;

/// What a node found out about one transaction. Amounts are strings.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckReport {
    /// Whether the next block could hold the transaction. `null` when the
    /// check ended on a limit of its own before it could tell.
    pub valid: Option<bool>,
    pub id: String,
    /// `false`: no input has a proof, so the scripts were evaluated and the
    /// signatures were not checked. `valid` then means "valid once signed".
    pub signed: bool,
    /// The height of the block the transaction was checked for: the next one.
    pub height: u32,
    /// Bytes of the transaction.
    pub size: usize,
    /// NanoERG paid to the miner's fee contract.
    pub fee: String,
    /// Block cost units; `null` when not every script ran to its end.
    pub cost: Option<u64>,
    /// The most a block may cost.
    pub cost_limit: u64,
    pub balance: TxCheckBalance,
    pub inputs: Vec<TxCheckInput>,
    /// Every rule of the network the transaction breaks, as far as it could
    /// be checked.
    pub problems: Vec<TxCheckProblem>,
    /// What this node's own pool makes of it.
    pub pool: TxCheckPool,
    /// Remarks that are no problems.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TxCheckBalance {
    /// `false`: some input boxes are not known, and `in` is without them.
    pub complete: bool,
    pub erg: TxCheckErg,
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
    pub id: String,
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
    /// it is not signed yet, it competes with a pool transaction, or the pool
    /// was left out of the check.
    pub accepted: Option<bool>,
    /// Why it would not. None of these make the transaction invalid.
    pub problems: Vec<TxCheckProblem>,
}
