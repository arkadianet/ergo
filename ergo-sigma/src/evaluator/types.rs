use ergo_primitives::cost::{CostError, JitCostError};
use ergo_ser::opcode::Expr;
use ergo_ser::register::RegisterValue;
use ergo_ser::sigma_type::SigmaType;

pub use super::prim_coll::PrimColl;
use ergo_ser::sigma_value::{SigmaBoolean, MAX_SIGMA_TREE_DEPTH};
use num_traits::Zero;
use thiserror::Error;

/// Box representation for evaluation — covers both inputs and outputs.
///
/// Registers are stored as raw `RegisterValue` (type + sigma value) and
/// converted to evaluator `Value` lazily on access via `sigma_to_value`.
#[derive(Debug, Clone)]
pub struct EvalBox {
    /// Block height at which the box was created (R3 creationInfo).
    pub creation_height: u32,
    /// Canonical ErgoTree wire bytes of the locking script.
    pub script_bytes: Vec<u8>,
    /// Box value in nanoErg.
    pub value: i64,
    /// 32-byte box identifier: Blake2b256 of the retained wire slice for
    /// data-deserialized boxes, or canonical serialization for context boxes.
    pub id: [u8; 32],
    /// Transaction ID that created this box (for R3 creationInfo).
    pub transaction_id: [u8; 32],
    /// Output index within the creating transaction (for R3 creationInfo).
    pub output_index: u16,
    /// Registers R4-R9. Index 0 = R4, index 5 = R9.
    /// Stored as raw (type, value) pairs; converted lazily on access.
    pub registers: [Option<RegisterValue>; 6],
    /// Token collection: (token_id, amount) pairs.
    pub tokens: Vec<([u8; 32], u64)>,
    /// The box's wire bytes for `ExtractBytes` (0xC3) — Scala `ErgoBox.bytes`.
    /// For a box materialized from the data serializer (SBox constant /
    /// `deserializeTo[Box]`) this is the RETAINED parse slice, so a
    /// non-canonical encoding survives (`00 aa..aa` identity GroupElement) and
    /// `id` hashes those bytes. For context boxes (SELF / INPUTS / OUTPUTS) it
    /// is the canonical serialization. This is NOT what `Global.serialize(SBox)`
    /// emits: `DataSerializer.serialize(SBox)` re-serializes from structure
    /// (`box_canonical_bytes`), never from `bytes`. Empty for test-only boxes.
    pub raw_bytes: Vec<u8>,
    /// Cached register block (count byte + concatenated per-register entries).
    /// Canonical on successful writes, received when a write failure is deferred.
    /// Preserves each register's
    /// node provenance — Constant vs `CreateTuple` (0x86) vs `ConcreteCollection`
    /// (0x83), including stored expression children. `bytesWithNoRef`
    /// (0xC4) re-serializes from these bytes to keep that provenance, matching
    /// Scala's `ErgoBoxCandidate.serializer`. Populated from `ErgoBox` at
    /// construction; empty for test-only boxes (which fall back to a structural
    /// re-encode).
    pub register_bytes: Vec<u8>,
    /// Scala's per-box lazy values. Clones share them across transaction inputs.
    pub lazy_vals: std::sync::Arc<EvalBoxLazyVals>,
}

/// Per-register source carriers cached by the deserialize-substitution path.
pub type DeserializeRegisterByteCache = [[std::sync::OnceLock<Option<Vec<u8>>>; 6]; 2];

/// Values Scala computes once per box in `lazy val`s.
#[derive(Debug, Default)]
pub struct EvalBoxLazyVals {
    /// Structured proposition serialization, when different from script_bytes
    /// or when writing failed. Captured at box materialization, never re-parsed
    /// during evaluation. Proposition/received-byte properties keep their bytes.
    pub serialized_script: Option<Result<Vec<u8>, String>>,
    /// `ErgoBoxCandidate.bytesWithNoRef`: the first reader's VersionContext
    /// fixes the bytes (a constant `Upcast` is stripped below ErgoTree v3).
    pub bytes_without_ref: std::sync::OnceLock<Vec<u8>>,
    /// Materialized source for DeserializeRegister (Some(bytes), or a carrier
    /// whose unchecked JVM byte-array cast fails). Raw byte constants are
    /// borrowed directly. Tuple/ConcreteCollection `.value` is lazy per box.
    /// Indexed by ErgoTree-version class, like registers_materialized.
    /// Allocate the register cache only on the paid substitution path.
    pub deserialize_register_bytes: std::sync::OnceLock<Box<DeserializeRegisterByteCache>>,
    /// Whether every additional register materialized (`CBox.registers`),
    /// indexed by ErgoTree-version class `[pre-v3, v3+]` because the
    /// SHeader/SOption gates differ between them. Only success is recorded:
    /// a failure aborts the script, so a register read never repeats it.
    pub registers_materialized: [std::sync::OnceLock<()>; 2],
}

impl EvalBoxLazyVals {
    /// Preserve the box parser's cached tree write result for SBox serialization.
    pub fn from_candidate(candidate: &ergo_ser::ergo_box::ErgoBoxCandidate) -> Self {
        let serialized_script = match candidate.checked_serialized_ergo_tree_bytes() {
            Ok(bytes) if bytes != candidate.ergo_tree_bytes() => Some(Ok(bytes.to_vec())),
            Err(error) => Some(Err(error.to_string())),
            _ => None,
        };
        Self {
            serialized_script,
            ..Default::default()
        }
    }
}

impl EvalBox {
    /// Test helper — creates a box with zero value and empty fields.
    /// Not valid for consensus (violates min box value).
    pub fn simple(creation_height: u32, script_bytes: Vec<u8>) -> Self {
        Self {
            creation_height,
            script_bytes,
            value: 0,
            id: [0u8; 32],
            transaction_id: [0u8; 32],
            output_index: 0,
            registers: [None, None, None, None, None, None],
            tokens: Vec::new(),
            raw_bytes: Vec::new(),
            register_bytes: Vec::new(),
            lazy_vals: Default::default(),
        }
    }
}

/// secp256k1 generator point in SEC1 compressed form (33 bytes).
/// Used by `0x82 GroupGenerator`, `SGlobal.groupGenerator` method,
/// and the `AutolykosSolution::V2` `pow_onetime_pk` default.
pub const SECP256K1_GENERATOR: [u8; 33] = ergo_ser::sigma_value::SECP256K1_GENERATOR;

/// Header representation for SHeader property access in the evaluator.
///
/// Pre-extracted from `ergo_ser::header::Header` so the evaluator does not
/// depend on serialization internals. V1/V2 solution differences are
/// resolved at construction time.
///
/// Equality compares the id and the fields, never the retained slice (see
/// [`Self::received_bytes`]).
#[derive(Debug, Clone)]
pub struct EvalHeader {
    /// 32-byte header identifier.
    pub id: [u8; 32],
    /// Header layout version.
    pub version: u8,
    /// Identifier of the previous block's header.
    pub parent_id: [u8; 32],
    /// Merkle root over the block's AD proofs section.
    pub ad_proofs_root: [u8; 32],
    /// AVL+ root of the post-block UTXO state (32 hash bytes + 1 height byte).
    pub state_root: [u8; 33],
    /// Merkle root over the block's transactions.
    pub transactions_root: [u8; 32],
    /// Block timestamp, milliseconds since the Unix epoch.
    pub timestamp: u64,
    /// Compact difficulty target (`nBits`).
    pub n_bits: u32,
    /// Block height.
    pub height: u32,
    /// Merkle root over the extension key-value section.
    pub extension_root: [u8; 32],
    /// Miner public key (SEC1-compressed secp256k1 point).
    pub miner_pk: [u8; 33],
    /// Per-block one-time PoW public key (Autolykos v1 `w`; v2 = generator).
    pub pow_onetime_pk: [u8; 33],
    /// 8-byte mining nonce.
    pub pow_nonce: [u8; 8],
    /// PoW distance (Autolykos v1 `d`; v2 = 0). Never negative: `d` is an
    /// unsigned magnitude on the wire (Scala `CHeader.powDistance` wraps the
    /// non-negative `BigInteger` the serializers read).
    pub pow_distance: num_bigint::BigInt,
    /// Three-byte miner vote vector for protocol parameter changes.
    pub votes: [u8; 3],
    /// Forward-compatible trailing bytes between the votes vector
    /// and the PoW solution (header v5+). Empty for v1-v4 per
    /// `ergo_ser::header::check_header_bounds`. Carried here so the
    /// v6 `SHeader.checkPow` method can re-serialize the header
    /// without losing data — `bytesWithoutPow → blake2b256` is the
    /// PoW message hash, and dropping these bytes would diverge
    /// from Scala for any v5+ header.
    pub unparsed_bytes: Vec<u8>,
    /// The slice an `SHeader` data value was read from; `None` for a header
    /// built from fields, such as the chain headers of `CONTEXT.headers`.
    /// Not public: only this crate's value reader sets it, from the same
    /// `SHeader` value as `id`, so `id` always hashes it.
    pub(crate) received_bytes: Option<std::sync::Arc<[u8]>>,
}

/// Scala's `CHeader.equals` compares ids. The node compares the fields too,
/// but not the retained slice: its hash is the id, and a context header
/// (which keeps no slice) equals the same header read from bytes.
impl PartialEq for EvalHeader {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            id,
            version,
            parent_id,
            ad_proofs_root,
            state_root,
            transactions_root,
            timestamp,
            n_bits,
            height,
            extension_root,
            miner_pk,
            pow_onetime_pk,
            pow_nonce,
            pow_distance,
            votes,
            unparsed_bytes,
            received_bytes: _,
        } = self;
        *id == other.id
            && *version == other.version
            && *parent_id == other.parent_id
            && *ad_proofs_root == other.ad_proofs_root
            && *state_root == other.state_root
            && *transactions_root == other.transactions_root
            && *timestamp == other.timestamp
            && *n_bits == other.n_bits
            && *height == other.height
            && *extension_root == other.extension_root
            && *miner_pk == other.miner_pk
            && *pow_onetime_pk == other.pow_onetime_pk
            && *pow_nonce == other.pow_nonce
            && *pow_distance == other.pow_distance
            && *votes == other.votes
            && *unparsed_bytes == other.unparsed_bytes
    }
}

impl EvalHeader {
    /// Build from a serialization-level Header + its computed header ID.
    pub fn from_header(h: &ergo_ser::header::Header, header_id: [u8; 32]) -> Self {
        let (pow_onetime_pk, pow_distance) = match &h.solution {
            ergo_ser::autolykos::AutolykosSolution::V1 { w, d, .. } => {
                let mut pk = [0u8; 33];
                pk.copy_from_slice(w.as_bytes());
                // Both reference serializers read `d` as an unsigned
                // magnitude (`BigIntegers.fromUnsignedByteArray`), so a `d`
                // whose first byte is 0x80 or above stays positive.
                let dist = num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, d);
                (pk, dist)
            }
            ergo_ser::autolykos::AutolykosSolution::V2 { .. } => {
                // V2: powOnetimePk = generator, powDistance = 0
                (SECP256K1_GENERATOR, num_bigint::BigInt::zero())
            }
        };
        let mut miner_pk = [0u8; 33];
        miner_pk.copy_from_slice(h.solution.pk().as_bytes());
        Self {
            id: header_id,
            version: h.version,
            parent_id: *h.parent_id.as_bytes(),
            ad_proofs_root: *h.ad_proofs_root.as_bytes(),
            state_root: *h.state_root.as_bytes(),
            transactions_root: *h.transactions_root.as_bytes(),
            timestamp: h.timestamp,
            n_bits: h.n_bits,
            height: h.height,
            extension_root: *h.extension_root.as_bytes(),
            miner_pk,
            pow_onetime_pk,
            pow_nonce: *h.solution.nonce(),
            pow_distance,
            votes: h.votes,
            unparsed_bytes: h.unparsed_bytes.clone(),
            received_bytes: None,
        }
    }

    /// The slice this header was read from as an `SHeader` data value
    /// (constant, register, context variable, `deserializeTo[Header]` or a
    /// `Coll[Header]` item): Scala's `ErgoHeader.bytes` for a parsed header,
    /// whose Blake2b256 is [`Self::id`]. `None` for a header built from
    /// fields. No verdict, cost or serialization reads it; `Global.serialize`
    /// writes the fields, as Scala does.
    pub fn received_bytes(&self) -> Option<&[u8]> {
        self.received_bytes.as_deref()
    }

    /// Rebuild a serialization-layer [`ergo_ser::header::Header`] — the inverse
    /// of [`Self::from_header`]. The PoW solution variant is chosen by header
    /// version (v1 → Autolykos v1, v2+ → Autolykos v2). Used by
    /// `SHeader.checkPow` (re-hash) and `SGlobal.serialize[SHeader]` (re-emit).
    pub fn to_header(&self) -> ergo_ser::header::Header {
        use ergo_primitives::digest::{ADDigest, Digest32, ModifierId};
        use ergo_primitives::group_element::GroupElement;
        use ergo_ser::autolykos::AutolykosSolution;
        let pk = GroupElement::from_bytes(self.miner_pk);
        let solution = if self.version == 1 {
            AutolykosSolution::V1 {
                pk,
                w: GroupElement::from_bytes(self.pow_onetime_pk),
                nonce: self.pow_nonce,
                // The unsigned magnitude in sigma-state's form (zero is
                // empty), the bytes `ErgoHeader.sigmaSerializer` writes.
                d: ergo_ser::autolykos::sigma_pow_distance_bytes(
                    &self.pow_distance.magnitude().to_bytes_be(),
                )
                .to_vec(),
            }
        } else {
            AutolykosSolution::V2 {
                pk,
                nonce: self.pow_nonce,
            }
        };
        ergo_ser::header::Header {
            version: self.version,
            parent_id: ModifierId::from_bytes(self.parent_id),
            ad_proofs_root: Digest32::from_bytes(self.ad_proofs_root),
            transactions_root: Digest32::from_bytes(self.transactions_root),
            state_root: ADDigest::from_bytes(self.state_root),
            timestamp: self.timestamp,
            extension_root: Digest32::from_bytes(self.extension_root),
            n_bits: self.n_bits,
            height: self.height,
            votes: self.votes,
            unparsed_bytes: self.unparsed_bytes.clone(),
            solution,
        }
    }
}

/// Status supplied by the cumulative activated validation-settings update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleStatus {
    Enabled,
    Disabled,
    Replaced(u16),
    Changed(Vec<u8>),
}

/// Unspecified rules retain their enabled status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigmaValidationSettings(pub std::collections::BTreeMap<u16, RuleStatus>);

impl SigmaValidationSettings {
    /// SigmaValidationSettings.scala:55-66 recognizes replacements except V5
    /// type/method rules after A6. currentSettings registers 1000..=1016 and
    /// 1019 across its two versions, but never 1017/1018 (org/.../ValidationRules
    /// .scala:223-252). Disabled alone is false (SoftForkChecker.scala:12).
    /// Changed code sets follow SoftForkChecker.scala:35; method pairs follow
    /// org/.../ValidationRules.scala:122-131. Rule 1019 throws a single SType,
    /// which cannot match its MethodsContainer/method-pair Changed override.
    pub fn is_soft_fork(&self, rule_id: u16, args: &[u8], activated_version: u8) -> bool {
        // Deliberately match the node's omission for consensus: rule 1020 is
        // in coreSettings V5/V6, but absent from org.ergoplatform's currentSettings.
        // SigmaValidationSettings.isSoftFork returns false for an absent rule,
        // including a replaced status received by this Rust settings map.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/validation/ValidationRules.scala#L207-L249
        matches!(rule_id, 1000..=1016 | 1019)
            && match self.0.get(&rule_id) {
                Some(RuleStatus::Replaced(_)) => {
                    !((activated_version as i8) >= 3 && matches!(rule_id, 1007 | 1008 | 1011))
                }
                // SoftForkChecker.scala:35: the exact failed type byte
                // must occur in the activated ChangedRule payload.
                Some(RuleStatus::Changed(codes))
                    if matches!(rule_id, 1002 | 1007 | 1008 | 1010) =>
                {
                    matches!(args, [code] if codes.contains(code))
                }
                Some(RuleStatus::Changed(codes)) if matches!(rule_id, 1011 | 1016 | 1019) => {
                    args.len() == 2 && codes.chunks(2).any(|key| key == args)
                }
                _ => false,
            }
    }
}

pub use ergo_ser::pre_header::PreHeaderVotes;

/// Evaluation context — borrows transaction-scoped box data.
///
/// All box collections are borrowed slices, not owned vectors.
/// This eliminates per-input cloning during script validation.
pub struct ReductionContext<'a> {
    /// Cumulative activated Sigma rule statuses; absent rules are enabled.
    pub validation_settings: SigmaValidationSettings,
    /// Current block height (CONTEXT.HEIGHT).
    pub height: u32,
    /// The input box being spent — `None` only for non-spending evaluations.
    pub self_box: Option<&'a EvalBox>,
    /// `creation_height` of the box being spent. Carried separately
    /// because some scripts read it without otherwise referencing
    /// `self_box`.
    pub self_creation_height: u32,
    /// Outputs of the spending transaction (CONTEXT.OUTPUTS).
    pub outputs: &'a [EvalBox],
    /// All inputs of the spending transaction (CONTEXT.INPUTS).
    pub inputs: &'a [EvalBox],
    /// Read-only data inputs of the spending transaction (CONTEXT.dataInputs).
    pub data_inputs: &'a [EvalBox],
    /// SEC1-compressed miner public key for the containing block.
    pub miner_pubkey: [u8; 33],
    /// Pre-header timestamp (SPreHeader.timestamp).
    pub pre_header_timestamp: u64,
    /// Block version byte (SPreHeader.version).
    pub pre_header_version: u8,
    /// Parent block header ID (SPreHeader.parentId).
    pub pre_header_parent_id: [u8; 32],
    /// Encoded difficulty (SPreHeader.nBits).
    pub pre_header_n_bits: u64,
    /// Miner votes (SPreHeader.votes).
    pub pre_header_votes: PreHeaderVotes,
    /// Context extension variables from the SELF input's spending
    /// proof. Keys are variable indices (0-255), values are typed
    /// Sigma constants. Backs `0xE3 GetVar` and the v6 method-call
    /// `SContext.getVar[T]`.
    pub extension: indexmap::IndexMap<
        u8,
        (
            ergo_ser::sigma_type::SigmaType,
            ergo_ser::sigma_value::SigmaValue,
        ),
    >,
    /// Extensions for every input of the spending transaction,
    /// indexed by input position. `input_extensions[i]` is the
    /// extension map carried by `tx.inputs[i].spending_proof`.
    /// Empty slice when not populated — the v6
    /// `SContext.getVarFromInput[T]` method falls back to
    /// `Opt(None)` in that case (preserves consensus correctness
    /// for synthetic test contexts that don't supply the data).
    pub input_extensions: &'a [indexmap::IndexMap<
        u8,
        (
            ergo_ser::sigma_type::SigmaType,
            ergo_ser::sigma_value::SigmaValue,
        ),
    >],
    /// Last 10 block headers for CONTEXT.headers (protocol-defined).
    /// Converted from serialization headers at the validation boundary.
    pub last_headers: &'a [EvalHeader],
    /// Pre-block UTXO state tree (CONTEXT.LastBlockUtxoRootHash, 0xA6).
    /// Scala `ErgoLikeContext` carries this as a first-class `AvlTreeData`
    /// (ErgoLikeContext.scala:48), populated at block-apply time via
    /// `ErgoInterpreter.avlTreeFromDigest(stateContext.previousStateDigest)`
    /// — digest from the prior block header, plus
    /// `AvlTreeFlags.AllOperationsAllowed`, `keyLength = 32`, no value
    /// length constraint. Metadata is NOT derivable from `last_headers`
    /// alone (the invariant only guarantees digest equality); populating
    /// a dedicated field matches mainnet behavior when scripts observe
    /// `enabledOperations`, `keyLength`, or `valueLengthOpt` on this tree.
    pub last_block_utxo_root: Option<ergo_ser::sigma_value::AvlTreeData>,
    /// Activated script version: block.headerVersion - 1.
    /// Controls consensus-preserving behavior differences across protocol versions.
    /// Pre-JIT (< 2): selfBoxIndex returns -1 (known bug preserved as consensus).
    /// Stored as byte bits; activation comparisons use `as i8` deliberately,
    /// matching Scala's `VersionContext` signed byte for consensus.
    /// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/VersionContext.scala#L17-L34>
    pub activated_script_version: u8,
    /// ErgoTree HEADER version of the script under evaluation (the low 3 bits
    /// of the tree's header byte), NOT the activated/block version. Scala's
    /// `VersionContext.isV3OrLaterErgoTreeVersion` keys several v6 behaviors on
    /// THIS value, not on `activatedScriptVersion` — notably
    /// `DataSerializer.{de,}serialize(SHeader)`. Distinct because a legacy
    /// (version < 3) tree can be spent in a block whose activated version is
    /// already >= 3, and those two versions then disagree.
    pub ergo_tree_version: u8,
}

impl<'a> ReductionContext<'a> {
    /// Minimal context for scripts that only need HEIGHT and SELF.
    pub fn minimal(height: u32, self_creation_height: u32) -> Self {
        Self {
            validation_settings: Default::default(),
            height,
            self_box: None,
            self_creation_height,
            outputs: &[],
            inputs: &[],
            data_inputs: &[],
            miner_pubkey: [0u8; 33],
            pre_header_timestamp: 0,
            pre_header_version: 0,
            pre_header_parent_id: [0u8; 32],
            pre_header_n_bits: 0,
            pre_header_votes: PreHeaderVotes::Bytes([0u8; 3]),
            extension: indexmap::IndexMap::new(),
            input_extensions: &[],
            last_headers: &[],
            last_block_utxo_root: None,
            // Default to EIP-50 / Sigma 6.0 activated (block-header version 4).
            // This is current mainnet reality and lets v6 MethodCall arms
            // dispatch in unit tests without per-test ceremony. Tests that
            // pin pre-JIT (< 2) or pre-EIP-50 (2) behavior hand-build the
            // context with the explicit version.
            activated_script_version: 3,
            // Default to a v6 ErgoTree (version 3) so v6 type-gated paths
            // (e.g. deserializeTo[SHeader]) work in unit tests without
            // per-test ceremony; tests pinning legacy behavior set it
            // explicitly.
            ergo_tree_version: 3,
        }
    }

    /// Whether the script under evaluation is a v6 (version >= 3) ErgoTree —
    /// Scala's `VersionContext.isV3OrLaterErgoTreeVersion`. Gates the v6 SHeader
    /// data-serialization paths.
    pub fn is_v3_ergo_tree(&self) -> bool {
        self.ergo_tree_version >= 3
    }

    /// Like [`Self::minimal`], but activated at EIP-50 / Sigma 6.0 (block
    /// header version 4, `activatedScriptVersion = 3`). Used by tests
    /// that exercise v6 MethodCall arms; the activation gate in those
    /// arms rejects when `activated_script_version < 3`.
    pub fn minimal_v6(height: u32, self_creation_height: u32) -> Self {
        Self {
            activated_script_version: 3,
            ..Self::minimal(height, self_creation_height)
        }
    }

    /// Reject the current method invocation if `activated_script_version`
    /// is below `required`. Scala parity: every method-call goes through
    /// `MethodCall.evaluate`, which compares `method.methodVersion`
    /// (declared in `_v6Methods` etc.) against
    /// `context.activatedScriptVersion` and throws on mismatch. We
    /// surface this as a typed error so the validation layer can
    /// distinguish a *soft-fork* rejection from a generic script error.
    pub fn require_method_version(
        &self,
        type_id: u8,
        method_id: u8,
        required: u8,
    ) -> Result<(), EvalError> {
        if (self.activated_script_version as i8) < required as i8 {
            Err(EvalError::SoftForkNotActivated {
                type_id,
                method_id,
                required,
                got: self.activated_script_version as i8,
            })
        } else {
            Ok(())
        }
    }
}

/// Tag identifying which transaction-scoped box collection a `BoxRef`
/// points into. Carried alongside the index so `BoxRef { source, idx }`
/// can resolve to a real `EvalBox` against the active
/// [`ReductionContext`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BoxSource {
    /// Index resolves into [`ReductionContext::outputs`].
    Outputs,
    /// Index resolves into [`ReductionContext::inputs`].
    Inputs,
    /// Index resolves into [`ReductionContext::data_inputs`].
    DataInputs,
}

/// Runtime value produced during expression evaluation.
#[derive(Debug, Clone)]
pub enum Value {
    /// SUnit — the `()` literal. Zero serialization bytes.
    Unit,
    /// SByte — signed 8-bit integer. Produced by `Downcast[Byte]`,
    /// `SHeader.version`, `SPreHeader.version`, `SAvlTree.enabledOperations`,
    /// `ByIndex` on `Coll[Byte]`, and register lowering. Arithmetic uses
    /// `checked_*` and reports overflow as `EvalError::RuntimeException`
    /// (Scala `ByteIsExactIntegral` throws).
    Byte(i8),
    /// SShort — signed 16-bit integer. Same overflow-checked discipline as Byte.
    Short(i16),
    Int(i32),
    Long(i64),
    BigInt(num_bigint::BigInt),
    /// SUnsignedBigInt — Sigma 6.0 / v3 type. The wrapped `BigInt`
    /// must satisfy `0 <= n < 2^256`. The carrier type stays
    /// `num_bigint::BigInt` (not `BigUint`) so unsigned ↔ signed
    /// conversions (`toSigned`, `toUnsigned`) stay shape-compatible
    /// with the existing `Value::BigInt` arithmetic plumbing — only
    /// the semantic guarantees (non-negative, 256-bit upper bound,
    /// modular wrap on overflow) diverge.
    ///
    /// Distinct from `Value::BigInt` because Scala has separate
    /// `CBigInt` / `CUnsignedBigInt` runtime semantics
    /// (`core/.../sigma/data/CUnsignedBigInt.scala:13`): negative
    /// values can't reach this variant, and method dispatch like
    /// `multiplyMod`, `plusMod`, `modInverse` is only valid on this
    /// variant. Aliasing through `Value::BigInt` would silently
    /// accept negatives and miss the v6 method table.
    UnsignedBigInt(num_bigint::BigInt),
    Bool(bool),
    /// SString — UTF-8 string. Rare in scripts (mostly compile-time), but
    /// kept as a distinct carrier rather than lowered to `Coll[Byte]` so
    /// its type survives the value layer. This is load-bearing for
    /// `SGlobal.serialize`, whose Scala cost model charges SString (length
    /// via putUInt-no-info, 0 cost) strictly less than `Coll[Byte]` (length
    /// via putUShort, 3 cost); aliasing to `Coll[Byte]` would over-charge.
    Str(String),
    SigmaProp(SigmaBoolean),
    /// Real fixed-arity heterogeneous tuple from `STuple` types.
    /// A pair is a `Tuple2` in the reference and no collection; every
    /// other arity is a `Coll[Any]` there, so collection operations
    /// accept it (see `helpers::tuple_is_runtime_coll`).
    /// Constructed by `binding.rs` (`Tuple` opcode) and by
    /// `helpers.rs::sigma_to_value`'s `STuple` arm. NEVER use for
    /// "boxed-element `Coll[X]`"; use `CollGeneric` for that.
    Tuple(Vec<Value>),
    /// Boxed-element `Coll[X]` for non-primitive element types
    /// (Coll of tuple, Coll of Box-like via `CollBox`, etc.). The
    /// element variants inside `Vec<Value>` carry their own runtime
    /// shape, and the second field carries the static element
    /// `SigmaType` the IR's type system pinned at script-load time.
    /// Holding `elem_type` lets the carrier survive empty cases —
    /// without it, an empty `Coll[Tuple]` would be indistinguishable
    /// from an empty `Coll[Header]`, breaking `SGlobal.serialize`
    /// byte parity and the `Coll.updated` type-check.
    ///
    /// Read paths: emitted by `helpers::sigma_to_value` for
    /// `SColl(non-primitive)` constants and by every collection
    /// method that produces a boxed-element result (zip, reverse,
    /// distinct, flatMap, AVL batch entries).
    /// Write paths: accepted by `Coll.updated` (generic over the
    /// element type — check uses `elem_type` directly) and
    /// serialized back by `value_to_typed_sigma` (inverse of the
    /// `sigma_to_value` `SColl(non-primitive)` fallback).
    CollGeneric(CollItems, Box<SigmaType>),
    /// Pre-JIT pair representation: visible zipped items and element type,
    /// plus untruncated columns for PairOfCols. None denotes a mapped Tuple2
    /// array, whose nonempty append fails in concatArrays_v4.
    CollLegacyPair(CollItems, Box<SigmaType>, Option<Box<(Value, Value)>>),
    CollBool(PrimColl<bool>),
    CollBytes(PrimColl<u8>),
    /// Token collection: Vec<(token_id_bytes, amount)> — opaque, only supports EQ
    Tokens(Vec<([u8; 32], u64)>),
    CollInt(PrimColl<i32>),
    CollLong(PrimColl<i64>),
    /// Typed `Coll[Short]` carrier. Previously `SColl(SShort)` fell through
    /// to `Value::Tuple`, losing element kind at runtime.
    CollShort(PrimColl<i16>),
    CollSigmaProp(Vec<SigmaBoolean>),
    /// Typed Coll[Box] — preserves element type even when empty.
    /// Elements are BoxRef or SelfBox values.
    CollBox(Vec<Value>),
    GroupElement([u8; 33]),
    Opt(Option<Box<Value>>),
    SelfBox,
    BoxRef {
        source: BoxSource,
        index: usize,
    },
    BoxCollection(BoxSource),
    /// SGlobal singleton — marker for Global method dispatch.
    Global,
    /// The executing Context, distinct from its SELF box. Reflection requires
    /// the actual receiver type even when the context is stored in a variable.
    Context,
    /// SPreHeader — carrier for PreHeader field access.
    PreHeader,
    /// Inline box constant — parsed from OpaqueBoxBytes in SBox constants.
    InlineBox(Box<EvalBox>),
    /// AvlTree constant — opaque data for register/constant storage.
    AvlTree(ergo_ser::sigma_value::AvlTreeData),
    /// An AvlTree whose digest is not a `Coll[Byte]`. `updateDigest` stores
    /// its argument unread (`CAvlTree.updateDigest`), so the reference's tree
    /// can hold any collection there. The tree's other fields are read as
    /// usual and `.digest` returns the stored collection; every operation that
    /// needs the digest as bytes fails, as the reference's cast does. The
    /// tree's own `digest` field is unused.
    AvlTreeAnyDigest(Box<(ergo_ser::sigma_value::AvlTreeData, Value)>),
    /// SHeader — block header for CONTEXT.headers property access.
    Header(Box<EvalHeader>),
    /// `Coll[Header]` — typed collection of headers.
    CollHeader(Vec<EvalHeader>),
    /// Function closure — captured environment + parameter IDs/types + body.
    /// Not comparable (Ergo does not support function equality).
    /// Uses Rc for cheap cloning in collection operations.
    Func {
        captured_env: std::rc::Rc<Env>,
        params: Vec<u32>,
        /// Parameter types from FuncValue IR (used for type inference on empty maps).
        param_types: Vec<(u32, Option<SigmaType>)>,
        body: std::rc::Rc<Expr>,
    },
}

/// The items of a boxed-element collection (`CollGeneric`, `CollLegacyPair`).
///
/// A JIT `zip` result keeps its two columns, as the reference's `PairOfCols`
/// does, and builds the `(a, b)` tuples only when they are read:
/// [`CollItems::len`], [`CollItems::item`] and [`CollItems::slice`] work on
/// the columns, and every other read (`Deref` to `Vec<Value>`) materializes
/// the tuples once. The materialized items are exactly those of
/// `collection_to_values(left)` zipped with `collection_to_values(right)`,
/// so element shapes and every result are unchanged; only the work done
/// for a zip that is merely sized, indexed or sliced shrinks.
pub struct CollItems {
    /// Shared, so a clone of a materialized collection costs a reference
    /// count; a write through `DerefMut` copies the items first when they
    /// are shared.
    items: std::cell::OnceCell<std::rc::Rc<Vec<Value>>>,
    /// Set while the items are the pairs of two columns; `items` is then a
    /// cache. `None` means `items` is always initialized.
    zip: Option<ZipView>,
    /// Pairs the reference holds in one array of `Tuple2` (the result of
    /// `map`) rather than in two columns (`PairOfCols`).
    one_array: bool,
    /// The pair type such a collection was built at (the mapper's declared
    /// result type), when it is known exactly. The reference checks each
    /// component against it when it splits the pairs into two columns.
    declared_pair: Option<std::rc::Rc<SigmaType>>,
}

/// Rows `from..from + len` of two collection columns (each a carrier
/// `fast_len` accepts and at least `from + len` long).
#[derive(Clone)]
struct ZipView {
    columns: std::rc::Rc<(Value, Value)>,
    from: usize,
    len: usize,
}

impl ZipView {
    fn item(&self, i: usize) -> Option<Value> {
        if i >= self.len {
            return None;
        }
        let (left, right) = &*self.columns;
        let row = self.from + i;
        let a = crate::evaluator::helpers::fast_element(left, row)?;
        let b = crate::evaluator::helpers::fast_element(right, row)?;
        Some(Value::Tuple(vec![a, b]))
    }

    fn materialize(&self) -> Vec<Value> {
        (0..self.len)
            .map(|i| self.item(i).expect("zip columns cover every row"))
            .collect()
    }
}

impl CollItems {
    /// Items held as a vector.
    pub fn new(items: Vec<Value>) -> Self {
        Self {
            items: std::cell::OnceCell::from(std::rc::Rc::new(items)),
            zip: None,
            one_array: false,
            declared_pair: None,
        }
    }

    /// The pairs of the first `len` rows of `left` and `right`, built on
    /// demand. Both must be carriers `fast_len` accepts, at least `len`
    /// long.
    pub(crate) fn zip(left: Value, right: Value, len: usize) -> Self {
        debug_assert!(crate::evaluator::helpers::fast_len(&left).is_some_and(|n| n >= len));
        debug_assert!(crate::evaluator::helpers::fast_len(&right).is_some_and(|n| n >= len));
        Self {
            items: std::cell::OnceCell::new(),
            zip: Some(ZipView {
                columns: std::rc::Rc::new((left, right)),
                from: 0,
                len,
            }),
            one_array: false,
            declared_pair: None,
        }
    }

    /// Number of items, without materializing a zip.
    pub fn len(&self) -> usize {
        match (&self.zip, self.items.get()) {
            (_, Some(items)) => items.len(),
            (Some(zip), None) => zip.len,
            (None, None) => unreachable!("CollItems without items or columns"),
        }
    }

    /// Whether there are no items, without materializing a zip.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Item `i` (a clone), without materializing a zip.
    pub fn item(&self, i: usize) -> Option<Value> {
        match (&self.zip, self.items.get()) {
            (_, Some(items)) => items.get(i).cloned(),
            (Some(zip), None) => zip.item(i),
            (None, None) => unreachable!("CollItems without items or columns"),
        }
    }

    /// Items `from..until` (clamped, `from <= until`); a zip stays a view of
    /// its columns.
    pub fn slice(&self, from: usize, until: usize) -> Self {
        let len = self.len();
        let from = from.min(len);
        let until = until.min(len).max(from);
        match (&self.zip, self.items.get()) {
            (Some(zip), None) => Self {
                items: std::cell::OnceCell::new(),
                zip: Some(ZipView {
                    columns: zip.columns.clone(),
                    from: zip.from + from,
                    len: until - from,
                }),
                one_array: self.one_array,
                declared_pair: self.declared_pair.clone(),
            },
            _ => Self {
                one_array: self.one_array,
                declared_pair: self.declared_pair.clone(),
                ..Self::new(self[from..until].to_vec())
            },
        }
    }

    /// The same items, held in one array of pairs.
    pub(crate) fn in_one_array(mut self) -> Self {
        self.one_array = true;
        self
    }

    /// Whether the reference holds these pairs in one array.
    pub(crate) fn is_one_array(&self) -> bool {
        self.one_array
    }

    /// Record the pair type these one-array pairs were built at.
    pub(crate) fn with_declared_pair(mut self, tpe: SigmaType) -> Self {
        self.declared_pair = Some(std::rc::Rc::new(tpe));
        self
    }

    /// The pair type these one-array pairs were built at, when known.
    pub(crate) fn declared_pair(&self) -> Option<&SigmaType> {
        self.declared_pair.as_deref().filter(|_| self.one_array)
    }

    /// The same items, held as two columns again (the reference's rebuild of
    /// one-array pairs is a `PairOfCols`).
    pub(crate) fn in_columns(mut self) -> Self {
        self.one_array = false;
        self.declared_pair = None;
        self
    }

    /// The two columns these pairs were zipped from, when they are still
    /// held that way.
    pub(crate) fn columns(&self) -> Option<(&Value, &Value)> {
        self.zip.as_ref().map(|z| (&z.columns.0, &z.columns.1))
    }

    /// Whether the items exist as a vector (always, except for a zip that
    /// has not been read element by element).
    #[cfg(test)]
    pub(crate) fn is_materialized(&self) -> bool {
        self.items.get().is_some()
    }

    /// The items as a vector, materializing a zip.
    pub fn into_vec(mut self) -> Vec<Value> {
        let zip = self.zip.take();
        match self.items.take() {
            Some(items) => {
                std::rc::Rc::try_unwrap(items).unwrap_or_else(|shared| (*shared).clone())
            }
            None => zip
                .expect("CollItems without items or columns")
                .materialize(),
        }
    }
}

impl std::ops::Deref for CollItems {
    type Target = Vec<Value>;
    fn deref(&self) -> &Vec<Value> {
        self.items.get_or_init(|| {
            std::rc::Rc::new(
                self.zip
                    .as_ref()
                    .expect("CollItems without items or columns")
                    .materialize(),
            )
        })
    }
}

impl std::ops::DerefMut for CollItems {
    fn deref_mut(&mut self) -> &mut Vec<Value> {
        if let Some(zip) = self.zip.take() {
            if self.items.get().is_none() {
                let _ = self.items.set(std::rc::Rc::new(zip.materialize()));
            }
        }
        std::rc::Rc::make_mut(
            self.items
                .get_mut()
                .expect("CollItems without items or columns"),
        )
    }
}

impl Clone for CollItems {
    fn clone(&self) -> Self {
        match &self.zip {
            // A zip clones its column handle, not the materialized pairs.
            Some(zip) => Self {
                items: std::cell::OnceCell::new(),
                zip: Some(zip.clone()),
                one_array: self.one_array,
                declared_pair: self.declared_pair.clone(),
            },
            // Materialized items are shared with the clone.
            None => Self {
                items: self.items.clone(),
                zip: None,
                one_array: self.one_array,
                declared_pair: self.declared_pair.clone(),
            },
        }
    }
}

impl std::fmt::Debug for CollItems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::prim_coll::fmt_bounded(self, f)
    }
}

impl PartialEq for CollItems {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl From<Vec<Value>> for CollItems {
    fn from(items: Vec<Value>) -> Self {
        Self::new(items)
    }
}

impl FromIterator<Value> for CollItems {
    fn from_iter<I: IntoIterator<Item = Value>>(iter: I) -> Self {
        Self::new(iter.into_iter().collect())
    }
}

impl IntoIterator for CollItems {
    type Item = Value;
    type IntoIter = std::vec::IntoIter<Value>;
    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

impl<'a> IntoIterator for &'a CollItems {
    type Item = &'a Value;
    type IntoIter = std::slice::Iter<'a, Value>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Value {
    /// The same collection in the reference's generic collection class, as a
    /// collection built at an abstract element type is
    /// ([`PrimColl::generic`]). Other values are unchanged.
    pub(crate) fn into_generic_array(self) -> Value {
        match self {
            Value::CollBytes(c) => Value::CollBytes(PrimColl::generic(c.into_vec())),
            Value::CollShort(c) => Value::CollShort(PrimColl::generic(c.into_vec())),
            Value::CollInt(c) => Value::CollInt(PrimColl::generic(c.into_vec())),
            Value::CollLong(c) => Value::CollLong(PrimColl::generic(c.into_vec())),
            Value::CollBool(c) => Value::CollBool(PrimColl::generic(c.into_vec())),
            other => other,
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Unit, Value::Unit) => true,
            (Value::Byte(a), Value::Byte(b)) => a == b,
            (Value::Short(a), Value::Short(b)) => a == b,
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Long(a), Value::Long(b)) => a == b,
            (Value::BigInt(a), Value::BigInt(b)) => a == b,
            // `Value::UnsignedBigInt` is a *distinct* carrier from
            // `BigInt` (see `evaluator::types::Value` enum doc).
            // Omitting this arm makes every Scala-equivalent
            // `SUnsignedBigInt == SUnsignedBigInt` reduce to `false`
            // because the fall-through `_ => false` below catches it.
            // Real-world manifestation: testnet h=250,628 tx[1] input 0
            // — a v3 script that compares two `UnsignedBigInt` values
            // (computed via the EIP-50 modular-arithmetic methods) and
            // reduces to `TrivialProp(false)`, whose proof can never
            // verify.
            (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::CollShort(a), Value::CollShort(b)) => a == b,
            (Value::SigmaProp(a), Value::SigmaProp(b)) => a == b,
            (Value::Tuple(a), Value::Tuple(b)) => a == b,
            (Value::CollBool(a), Value::CollBool(b)) => a == b,
            (Value::CollBytes(a), Value::CollBytes(b)) => a == b,
            // Cross-type CollBytes == CollInt equality is intentionally
            // not handled here. Scala's DataValueComparer is type-strict;
            // a convenience arm here would mask missed byte-erasure
            // sites. With Value::Byte produced at Coll[Byte] element
            // boundaries, map/filter over Coll[Byte] stays as CollBytes
            // through the identity path, and any genuine cross-type
            // compare is a legitimate type error.
            (Value::Tokens(a), Value::Tokens(b)) => a == b,
            // Element-type field is intentionally NOT compared:
            // semantic equality is by elements, so two CollGenerics
            // tagged with structurally-different but elementwise-
            // compatible types (e.g. an empty `Coll[Tuple]` carrier
            // built two different ways) still compare equal when
            // their `items` match.
            (
                Value::CollGeneric(a, _) | Value::CollLegacyPair(a, _, _),
                Value::CollGeneric(b, _) | Value::CollLegacyPair(b, _, _),
            ) => a == b,
            // Cross-representation: Tokens ↔ CollGeneric of (CollBytes, Long) pairs.
            // Slice/Filter/Map on Tokens produces CollGeneric of Tuple pairs via
            // values_to_collection, but SBox.tokens returns Value::Tokens.
            // Scala sees both as Coll[(Coll[Byte], Long)].
            (
                Value::Tokens(tokens),
                Value::CollGeneric(tuples, _) | Value::CollLegacyPair(tuples, _, _),
            )
            | (
                Value::CollGeneric(tuples, _) | Value::CollLegacyPair(tuples, _, _),
                Value::Tokens(tokens),
            ) => {
                tokens.len() == tuples.len()
                    && tokens.iter().zip(tuples.iter()).all(|((id, amt), t)| {
                        matches!(t, Value::Tuple(inner) if inner.len() == 2
                        && inner[0] == Value::CollBytes(id.to_vec().into())
                        && inner[1] == Value::Long(*amt as i64))
                    })
            }
            (Value::CollInt(a), Value::CollInt(b)) => a == b,
            (Value::CollLong(a), Value::CollLong(b)) => a == b,
            (Value::CollSigmaProp(a), Value::CollSigmaProp(b)) => a == b,
            (Value::CollBox(a), Value::CollBox(b)) => a == b,
            (Value::GroupElement(a), Value::GroupElement(b)) => a == b,
            (Value::Opt(a), Value::Opt(b)) => a == b,
            (Value::InlineBox(a), Value::InlineBox(b)) => a.id == b.id,
            (Value::AvlTree(a), Value::AvlTree(b)) => a == b,
            (Value::AvlTreeAnyDigest(a), Value::AvlTreeAnyDigest(b)) => {
                same_avl_fields(&a.0, &b.0) && same_digest(&a.1, &b.1)
            }
            (Value::AvlTree(a), Value::AvlTreeAnyDigest(b))
            | (Value::AvlTreeAnyDigest(b), Value::AvlTree(a)) => {
                same_avl_fields(a, &b.0) && Value::CollBytes(a.digest.clone().into()) == b.1
            }
            (Value::Header(a), Value::Header(b)) => a == b,
            (Value::CollHeader(a), Value::CollHeader(b)) => a == b,
            // Carrier types and functions: structural identity only
            (Value::SelfBox, Value::SelfBox) => true,
            (Value::Global, Value::Global) => true,
            (Value::Context, Value::Context) => true,
            (Value::PreHeader, Value::PreHeader) => true,
            (
                Value::BoxRef {
                    source: s1,
                    index: i1,
                },
                Value::BoxRef {
                    source: s2,
                    index: i2,
                },
            ) => s1 == s2 && i1 == i2,
            (Value::BoxCollection(a), Value::BoxCollection(b)) => a == b,
            // Func is never equal (Ergo has no function equality)
            (Value::Func { .. }, _) | (_, Value::Func { .. }) => false,
            // Different variants
            _ => false,
        }
    }
}

#[derive(Debug, Error)]
pub enum EvalError {
    #[error("unsupported opcode: 0x{0:02X}")]
    UnsupportedOpcode(u8),
    #[error("type error: expected {expected}, got {got}")]
    TypeError { expected: &'static str, got: String },
    #[error("constant index {0} out of bounds")]
    ConstantOutOfBounds(u32),
    #[error("unsupported constant type: {0:?}")]
    UnsupportedConstant(SigmaType),
    #[error("evaluation depth limit exceeded ({0})")]
    DepthLimitExceeded(usize),
    #[error("arity mismatch: function expects {expected} args, got {got}")]
    ArityMismatch { expected: usize, got: usize },
    #[error("cost limit exceeded: {0}")]
    CostExceeded(String),
    /// The evaluation materialised more collection bytes than the
    /// thread's [`crate::evaluator::EvalMemoryBudget`] allows. Only
    /// raised when a caller installed a budget (the API script
    /// playground); consensus and mempool validation never install one.
    #[error("evaluation memory budget exceeded: {used} > {limit} bytes")]
    MemoryBudgetExceeded { used: u64, limit: u64 },
    /// `JitCost` arithmetic overflowed the Scala `Int.MaxValue` bound
    /// (see `ergo_primitives::cost::SCALA_INT_MAX`). Held typed so the
    /// validation boundary can route it to
    /// `ValidationError::JitCostOverflow` rather than collapsing it into
    /// a generic script error.
    #[error("JitCost arithmetic overflow: {0}")]
    JitCostOverflow(JitCostError),
    /// Opcode is registered in Scala's serializer for round-trip parity but
    /// has no executable path (e.g., `BitInversion` at `trees.scala:906`).
    #[error("opcode 0x{0:02X} ({1}) is not executable in the reference interpreter")]
    NotExecutable(u8, &'static str),
    /// Opcode is deprecated; serializer exists for deserialization parity only
    /// (e.g., `ModQ` family at `ValueSerializer.scala:138-144`).
    #[error("opcode 0x{0:02X} is deprecated and serializer-only")]
    DeprecatedOpcode(u8),
    /// Opcode is internal to the reducer pipeline and must not appear in
    /// user-level ErgoTree (e.g., `SigmaPropIsProven`).
    #[error("opcode 0x{0:02X} ({1}) is internal and must not appear in user trees")]
    InternalOpcode(u8, &'static str),
    /// Runtime pre-condition failed inside an opcode (shift out of range,
    /// byte-array length mismatch, arithmetic overflow on Byte/Short, …).
    /// Mirrors Scala's `ArithmeticException` / `IllegalArgumentException`
    /// raised inside `ExactIntegral` / `BigIntegerOps`.
    #[error("runtime exception: {0}")]
    RuntimeException(&'static str),
    /// Runtime failure inside a Scala reflection-invoked method.
    #[error("invocation target exception: {0}")]
    InvocationTargetException(&'static str),
    /// `ctx.last_headers` was empty when an opcode (e.g., `LastBlockUtxoRootHash`)
    /// required the parent header. Indicates a context-construction invariant
    /// was violated upstream — the caller is responsible for populating the
    /// header window before invoking opcodes that depend on it.
    #[error("header window is empty; LastBlockUtxoRootHash unavailable")]
    EmptyHeaderWindow,
    /// A soft-fork-gated method was invoked at an `activatedScriptVersion`
    /// below its activation threshold. EIP-50 / Sigma 6.0 methods
    /// require `activatedScriptVersion >= 3` (block-header version 4).
    /// Scala parity: `MethodCall.evaluate` checks `method.methodVersion
    /// <= activatedScriptVersion` and throws `InterpreterException`
    /// otherwise; we surface it as a typed error so the validation
    /// boundary can route soft-fork rejections distinctly from generic
    /// script errors.
    #[error(
        "MethodCall ({type_id}, {method_id}) requires activatedScriptVersion >= {required}, got {got}"
    )]
    SoftForkNotActivated {
        type_id: u8,
        method_id: u8,
        required: u8,
        got: i8,
    },
    /// A v6/EIP-50 method (`ergo_ser::opcode::is_v3_only_method`) appears in a
    /// real pre-v3 (tree-header version < 3) ErgoTree. Scala's
    /// `deserializeErgoTree` resolves the method table against the TREE-HEADER
    /// version and throws a `ValidationException` for a v3-only method id in a
    /// v0/v1/v2 tree — eagerly over the whole AST, so even a dead `If`-branch
    /// method rejects. Distinct from [`Self::SoftForkNotActivated`], which gates on
    /// the *activated* script version, not the tree-header version.
    #[error(
        "method ({type_id}, {method_id}) requires ErgoTree version >= 3, got tree version {tree_version}"
    )]
    PreV3V6Method {
        type_id: u8,
        method_id: u8,
        tree_version: u8,
    },
    /// Evaluation reached an UNPARSED (soft-fork-wrapped) ErgoTree body —
    /// Scala's `Left(UnparsedErgoTree(_, error))`. `propositionFromErgoTree`
    /// (`Interpreter.scala`) throws an `InterpreterException` for such a tree
    /// unless its wrapping error is an *active* soft-fork (`isSoftFork`, default
    /// `false` — no soft-forked validation rule is currently activated, and this
    /// node does not model that activation). So a box whose script could not be
    /// parsed is UNSPENDABLE, not trivially spendable — the box-script readers
    /// preserve the verbatim bytes and this surfaces the reject at evaluation.
    #[error("cannot evaluate an unparsed (soft-fork-wrapped) ErgoTree")]
    UnparsedErgoTree,
    /// A recognized Sigma deserialization validation rule failed.
    #[error("Sigma validation rule {rule_id} failed")]
    SigmaValidation { rule_id: u16, args: Vec<u8> },
    /// A validation exception thrown during evaluation, outside Scala's
    /// substitution-only soft-fork catch.
    #[error("evaluation validation rule {rule_id} failed")]
    EvaluationValidation { rule_id: u16, args: Vec<u8> },
    /// Scala `Interpreter.checkSoftForkCondition` (`Interpreter.scala:325-328`),
    /// run by `verify` BEFORE any reduction (`:362-365`): with the activated
    /// script version within this interpreter's range, a tree whose header
    /// version exceeds it is an `InterpreterException` — "ErgoTree version N is
    /// higher than activated M". The box itself may be legal (created under an
    /// earlier context whose `VersionContext` require was inert, see
    /// `ergo_ser::ergo_tree::check_tree_version_supported`); it is the SPEND at
    /// this activated version that is refused.
    #[error("ErgoTree version {tree_version} is higher than activated {activated_script_version}")]
    TreeVersionAboveActivated {
        tree_version: u8,
        activated_script_version: i8,
    },
    /// A RUNTIME-constructed `SigmaBoolean` grew past the consensus depth bound
    /// (`MAX_SIGMA_TREE_DEPTH` = Scala `SigmaConstants.MaxTreeDepth` = 110).
    /// Mirrors Scala's `SigmaTreeDepthExceeded`: a `Fold`/`And`/`Or` over a
    /// long runtime collection can build a `CAND`/`COR` chain as deep as the
    /// collection, unbounded by the parser limit that caps only PARSED trees.
    /// Scala throws it from `CAND.normalized` / `COR.normalized` /
    /// `AtLeast.reduce` / `fullReduction`; the exception is caught by the
    /// interpreter's `Try` → an invalid input.
    #[error("SigmaBoolean tree depth {depth} exceeds allowed maximum {max}")]
    SigmaTreeDepthExceeded { depth: usize, max: usize },
}

/// Reject a runtime-constructed `SigmaBoolean` deeper than the consensus bound
/// (`MAX_SIGMA_TREE_DEPTH`). Depth is cached on the shared children graph, so
/// this is O(1) and stack-safe regardless of tree shape.
pub fn check_sigma_tree_depth(sb: &SigmaBoolean) -> Result<(), EvalError> {
    if sb.depth() > MAX_SIGMA_TREE_DEPTH {
        return Err(EvalError::SigmaTreeDepthExceeded {
            depth: sb.depth(),
            max: MAX_SIGMA_TREE_DEPTH,
        });
    }
    Ok(())
}

// `?` propagation for the cost API. Both impls preserve the typed
// JitCost overflow as `EvalError::JitCostOverflow` so the validation
// boundary can route it to `ValidationError::JitCostOverflow` instead
// of collapsing it into a generic script error.
impl From<JitCostError> for EvalError {
    fn from(e: JitCostError) -> Self {
        EvalError::JitCostOverflow(e)
    }
}

impl From<CostError> for EvalError {
    fn from(e: CostError) -> Self {
        match e {
            CostError::LimitExceeded { current, limit } => {
                EvalError::CostExceeded(format!("{current} > {limit} (JitCost units)"))
            }
            CostError::Overflow(je) => EvalError::JitCostOverflow(je),
        }
    }
}

/// Runtime evaluation-depth backstop. Set to the PARSER bound
/// (`ergo_ser` `MAX_EXPR_DEPTH` = Scala `SigmaConstants.MaxTreeDepth` = 110),
/// NOT below it: a tree that successfully parsed is at most 110 levels deep, so
/// this guard never fires for a parser-accepted tree — it only backstops
/// AST-constructed or deserialize-extended inputs against stack overflow. A
/// lower value would reject trees the parser (= Scala, which has no runtime
/// eval-depth limit, only cost) accepts → reject-valid. Scala's deserialize-time
/// `DeserializeCallDepthExceeded` (also 110) is the analog; keep the guard.
pub(crate) const MAX_EVAL_DEPTH: usize = 110;

/// Variable environment for let-bindings (ValDef/ValUse).
pub(crate) type Env = std::collections::HashMap<u32, Value>;

/// Equality of two digests of any collection class. A non-pair tuple is the
/// same `Coll[Any]` as a generic collection of its items (a slice of it, say).
fn same_digest(a: &Value, b: &Value) -> bool {
    fn any_items(v: &Value) -> Option<&[Value]> {
        match v {
            Value::Tuple(items) if items.len() != 2 => Some(items),
            Value::CollGeneric(items, t) if **t == SigmaType::SAny => Some(items),
            _ => None,
        }
    }
    match (any_items(a), any_items(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// AvlTree equality on every field except the digest.
fn same_avl_fields(
    a: &ergo_ser::sigma_value::AvlTreeData,
    b: &ergo_ser::sigma_value::AvlTreeData,
) -> bool {
    a.insert_allowed == b.insert_allowed
        && a.update_allowed == b.update_allowed
        && a.remove_allowed == b.remove_allowed
        && a.key_length == b.key_length
        && a.value_length_opt == b.value_length_opt
}
