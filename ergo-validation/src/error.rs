use thiserror::Error;

/// Every consensus-relevant rejection reason produced by the
/// transaction / block / header validators.
///
/// Variants are organized into five groups by the failure phase:
/// deserialization, structural (stateless), state-dependent (UTXO
/// resolution), monetary, script, and cost-budget. Each carries the
/// minimum context the API / mempool layers need to map onto
/// Scala-parity error envelopes.
#[derive(Debug, Error)]
pub enum ValidationError {
    // --- Deserialization ---
    /// Bytes failed to parse into the expected wire form.
    #[error("deserialization failed: {0}")]
    Deserialization(String),
    /// Bytes parsed but did not survive a re-serialize round-trip — the
    /// input was non-canonical (e.g. an over-long VLQ).
    #[error("canonical form violated: reserialized bytes differ from input")]
    NonCanonical,

    // --- Structural (stateless) ---
    /// Transaction has zero inputs.
    #[error("transaction has no inputs")]
    NoInputs,
    /// Transaction has zero outputs. Scala `txNoOutputs` (rule 101,
    /// `mayBeDisabled = false`).
    #[error("transaction has no outputs")]
    NoOutputs,
    /// Same `box_id` appears more than once in `inputs`.
    #[error("duplicate input box ID at index {index}")]
    DuplicateInput {
        /// First repeating index.
        index: usize,
    },
    /// Scala `txManyInputs` (rule 102) — input count exceeds
    /// `Short.MaxValue = 32_767`. Wire codec accepts up to
    /// `u16::MAX = 65_535`; validator enforces Scala's tighter cap.
    #[error("transaction has too many inputs: {count} > {max} (rule 102)")]
    TooManyInputs {
        /// Number of inputs the transaction declares.
        count: usize,
        /// Scala-parity cap (`Short.MaxValue`).
        max: usize,
    },
    /// Scala `txManyDataInputs` (rule 103) — data-input count exceeds
    /// `Short.MaxValue`. Same wire-vs-validator gap as
    /// [`Self::TooManyInputs`].
    #[error("transaction has too many data inputs: {count} > {max} (rule 103)")]
    TooManyDataInputs {
        /// Number of data inputs the transaction declares.
        count: usize,
        /// Scala-parity cap (`Short.MaxValue`).
        max: usize,
    },
    /// Scala `txManyOutputs` (rule 104) — output candidate count
    /// exceeds `Short.MaxValue`. Same wire-vs-validator gap as
    /// [`Self::TooManyInputs`].
    #[error("transaction has too many outputs: {count} > {max} (rule 104)")]
    TooManyOutputs {
        /// Number of output candidates the transaction declares.
        count: usize,
        /// Scala-parity cap (`Short.MaxValue`).
        max: usize,
    },
    /// Output `value` is below the per-byte minimum required by
    /// `ProtocolParams::min_value_per_byte`.
    #[error("output {index}: value {value} below minimum {min}")]
    OutputValueTooLow {
        /// Output index inside the transaction.
        index: usize,
        /// Actual value (nanoErg).
        value: u64,
        /// Minimum required (nanoErg).
        min: u64,
    },
    /// Output `value` does not fit a signed 64-bit amount (`> i64::MAX`). The
    /// reference reads box values as `Long`, so such a value is negative there
    /// (`txNegativeOutput`, rule 105).
    #[error("output {index}: value {value} exceeds {max}", max = i64::MAX)]
    OutputValueTooHigh {
        /// Output index inside the transaction.
        index: usize,
        /// Actual value (nanoErg).
        value: u64,
    },
    /// The output values do not sum within a signed 64-bit amount
    /// (`txOutputSum`, rule 106).
    #[error("sum of output values exceeds {max}", max = i64::MAX)]
    OutputSumTooHigh,
    /// The input values do not sum within a signed 64-bit amount
    /// (`txInputsSum`, rule 115).
    #[error("sum of input values exceeds {max}", max = i64::MAX)]
    InputSumTooHigh,
    /// Output carries more tokens than `ProtocolParams::max_tokens_per_box`.
    #[error("output {index}: {count} tokens exceeds maximum {max}")]
    TooManyTokens {
        /// Output index inside the transaction.
        index: usize,
        /// Token count carried.
        count: usize,
        /// Per-box token cap.
        max: u8,
    },
    /// An output register holds a type or value that the reference's
    /// writer cannot serialize when it computes the output's bytes.
    #[error("output {index}: register cannot be written: {reason}")]
    OutputRegisterNotSerializable {
        /// Output index inside the transaction.
        index: usize,
        /// What the writer refused.
        reason: String,
    },
    /// Serialized output box exceeds `ProtocolParams::max_box_size`.
    #[error("output {index}: box size {size} exceeds maximum {max}")]
    BoxTooLarge {
        /// Output index inside the transaction.
        index: usize,
        /// Serialized size in bytes.
        size: usize,
        /// Per-box size cap.
        max: u32,
    },
    /// Scala `txBoxPropositionSize` (rule 121) — output's
    /// `propositionBytes` (serialized `ergo_tree`) exceeds the sigma-
    /// state `MaxPropositionBytes` constant (4_096 bytes).
    #[error("output {index}: proposition size {size} exceeds maximum {max} (rule 121)")]
    PropositionTooLarge {
        /// Output index inside the transaction.
        index: usize,
        /// Serialized ergo_tree length in bytes.
        size: usize,
        /// Sigma-state cap (`MaxPropositionBytes`).
        max: usize,
    },
    /// Scala `txFuture` (rule 112) — output's `creation_height`
    /// exceeds the block being validated. An output cannot claim it
    /// was created at a future height.
    #[error("output {index}: creation_height {creation_height} > block height {block_height} (rule 112)")]
    OutputFromFuture {
        /// Output index inside the transaction.
        index: usize,
        /// Claimed creation height of the output.
        creation_height: u32,
        /// Height of the block being validated.
        block_height: u32,
    },
    /// Scala `txMonotonicHeight` (rule 124) — at block version
    /// `> Header.HardeningVersion (=2)`, every output's
    /// `creation_height` must be at least the maximum
    /// `creation_height` across all spent input boxes. Soft-fork-
    /// gated: v1 and v2 blocks treat this rule as a no-op.
    #[error("output {index}: creation_height {creation_height} < max input creation_height {max_input_height} (rule 124)")]
    OutputCreationHeightBelowInputs {
        /// Output index inside the transaction.
        index: usize,
        /// Claimed creation height of the output.
        creation_height: u32,
        /// Maximum `creation_height` across the spending inputs'
        /// resolved boxes.
        max_input_height: u32,
    },

    /// Scala rule 125: repeated context-extension variable 127 value after activation.
    #[error("repeated storage rent var-127 value at input {index} (rule 125)")]
    DuplicateStorageRentOutput { index: usize },

    /// Scala rule 110: more than one repeated data input after activation.
    #[error("{count} data inputs name only {distinct} distinct boxes; at most one may repeat (rule 110)")]
    DuplicateDataInputs {
        /// Number of data inputs in the transaction.
        count: usize,
        /// Number of distinct data-input box ids.
        distinct: usize,
    },

    /// Scala rule 126: an output does not read from the bytes the UTXO set
    /// stores it as, after activation.
    #[error("output {index} can not be read back from its stored bytes (rule 126)")]
    UnreadableOutput {
        /// Output index inside the transaction.
        index: usize,
    },

    // --- State-dependent (UTXO resolution) ---
    /// A spending input references a box that the UTXO view does not
    /// know about.
    #[error("input box not found in UTXO set: {box_id}")]
    InputBoxNotFound {
        /// Hex-encoded missing `box_id`.
        box_id: String,
    },
    /// A data input references a box that the UTXO view does not know
    /// about.
    #[error("data input box not found in UTXO set: {box_id}")]
    DataInputBoxNotFound {
        /// Hex-encoded missing `box_id`.
        box_id: String,
    },
    /// The number of resolved spending-input boxes does not match the
    /// number of declared inputs (boxes were resolved out-of-band).
    #[error("resolved inputs mismatch: expected {expected} inputs, got {got}")]
    ResolvedInputsMismatch {
        /// Inputs declared by the transaction.
        expected: usize,
        /// Resolved boxes the caller supplied.
        got: usize,
    },
    /// A resolved spending-input box's id doesn't match the declared
    /// input's `box_id`.
    #[error("resolved input {index}: box ID mismatch (expected {expected})")]
    ResolvedInputIdMismatch {
        /// Input index inside the transaction.
        index: usize,
        /// Hex-encoded `box_id` the input declared.
        expected: String,
    },
    /// The number of resolved data-input boxes does not match the
    /// number of declared data inputs.
    #[error("resolved data inputs mismatch: expected {expected} data inputs, got {got}")]
    ResolvedDataInputsMismatch {
        /// Data inputs declared by the transaction.
        expected: usize,
        /// Resolved boxes the caller supplied.
        got: usize,
    },
    /// A resolved data-input box's id doesn't match the declared data
    /// input's `box_id`.
    #[error("resolved data input {index}: box ID mismatch (expected {expected})")]
    ResolvedDataInputIdMismatch {
        /// Data input index inside the transaction.
        index: usize,
        /// Hex-encoded `box_id` the data input declared.
        expected: String,
    },

    // --- Monetary ---
    /// Sum of nanoErg in inputs does not equal sum in outputs.
    #[error("ERG not conserved: inputs={inputs}, outputs={outputs}")]
    ErgNotConserved {
        /// Total input nanoErg.
        inputs: i64,
        /// Total output nanoErg.
        outputs: i64,
    },
    /// A non-minted token's output amount exceeds its input amount.
    #[error("token {token_id}: output amount {output} exceeds input amount {input}")]
    TokenNotConserved {
        /// Hex-encoded token id.
        token_id: String,
        /// Total input amount of this token.
        input: i64,
        /// Total output amount of this token.
        output: i64,
    },
    /// The amounts of a token over the inputs, or over the outputs, do not
    /// add up within an `i64`.
    #[error("token {token_id}: the sum of its amounts is out of range")]
    TokenSumTooHigh {
        /// Hex-encoded token id.
        token_id: String,
    },
    /// A token claims to be newly minted but its id does not equal
    /// `inputs[0].box_id` (the only valid mint source).
    #[error("invalid token minting: {token_id} is not inputs[0].boxId")]
    InvalidMinting {
        /// Hex-encoded mint-claiming token id.
        token_id: String,
    },
    /// An output token amount is not strictly positive. Scala
    /// `txPositiveAssets` (rule 108, `mayBeDisabled = false`):
    /// `outputCandidates.forall(_.additionalTokens.forall(_._2 > 0))`.
    #[error("output {index}: token {token_id} has non-positive amount {amount} (rule 108)")]
    NonPositiveTokenAmount {
        /// Index of the offending output.
        index: usize,
        /// Hex-encoded token id.
        token_id: String,
        /// The non-positive amount.
        amount: i64,
    },

    // --- Re-emission (EIP-27) ---
    /// EIP-27 re-emission spending rules were violated (Scala
    /// `ErgoTransaction.verifyReemissionSpending`): a transaction spending
    /// re-emission tokens from a mining-reward box either carried the
    /// re-emission token on an output instead of burning it, or did not pay
    /// `1` nanoErg per burned token to the pay-to-reemission contract.
    /// Carries a human-readable detail string for logs / API envelopes.
    #[error("EIP-27 re-emission rules violated: {0}")]
    ReemissionRulesViolated(String),

    // --- Script ---
    /// Script evaluation produced an evaluator-level error.
    #[error("input {index}: script evaluation failed: {reason}")]
    ScriptError {
        /// Failing input index.
        index: usize,
        /// Evaluator error message.
        reason: String,
    },
    /// Script evaluation exceeded a limit of the local script policy (see
    /// `ergo_sigma::policy`). Not a consensus verdict: block validation runs
    /// without the policy and can accept the transaction. Mempool admission
    /// and block assembly decline it without penalising the sender.
    #[error("input {index}: script exceeds local policy: {reason}")]
    ScriptPolicy {
        /// Failing input index.
        index: usize,
        /// Policy error message.
        reason: String,
    },
    /// Input verification returned false: the script reduced but the proof
    /// did not verify, or a storage-rent claim failed `checkExpiredBox`
    /// (Scala `Success((false, _))`, rule 119).
    #[error("input {index}: spending proof verification failed")]
    ProofFailed {
        /// Failing input index.
        index: usize,
    },

    // --- Cost (only when enforce == true) ---
    /// Cumulative JIT cost exceeded the per-block / per-transaction limit.
    #[error("cost limit exceeded: {current} > {limit}")]
    CostExceeded {
        /// Cost reached at the moment of rejection (JitCost units).
        current: u64,
        /// Active limit (JitCost units).
        limit: u64,
    },
    /// JitCost arithmetic exceeded the Scala `Int.MaxValue` bound that
    /// JitCost mirrors (see `cost.rs` `SCALA_INT_MAX`). Unreachable for
    /// honest current mainnet input — the protocol cap on
    /// `max_block_cost` is ~45× below the bound (pin test in
    /// `cost.rs` enforces the safety margin) — but the structured error
    /// means consensus rejects offending input cleanly rather than
    /// panicking the node.
    #[error("JitCost arithmetic overflow: {0}")]
    JitCostOverflow(String),

    // --- Internal (validator implementation invariant) ---
    /// A validator-internal invariant was violated. Distinct from
    /// consensus rejection: this signals a bug in the validator itself
    /// (e.g. parallel and sequential paths disagreeing). Returned
    /// rather than panicked so a worker pool failure cannot tank the
    /// node mid-block, but treated as a hard error by callers.
    #[error("internal validator invariant violated: {0}")]
    InternalInvariantViolated(&'static str),
}

impl ValidationError {
    /// Whether the transaction failed because a cost limit was reached. The
    /// cost of the block's earlier transactions counts towards that limit, so
    /// the cause can lie outside the failing transaction. An evaluation that
    /// reaches the limit is reported as [`Self::ScriptError`] and recognised
    /// by its reason.
    pub fn is_cost_limit(&self) -> bool {
        match self {
            Self::CostExceeded { .. } | Self::JitCostOverflow(_) => true,
            Self::ScriptError { reason, .. } => reason.contains("cost limit exceeded"),
            _ => false,
        }
    }

    /// Whether a script held more memory than the local script policy allows.
    /// Told from the other limits of that policy by its reason.
    pub fn is_memory_limit(&self) -> bool {
        matches!(self, Self::ScriptPolicy { reason, .. } if reason.contains("script values exceed"))
    }
}
