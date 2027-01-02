//! Scan tracking-rule predicates (`/scan/*` subsystem).
//!
//! Mirrors Scala `org.ergoplatform.nodeView.wallet.scanning.ScanningPredicate`
//! and its JSON codec: a tracking rule is a predicate tree over a box, and the
//! wallet's apply-hook runs every registered scan's rule over each output box
//! to decide what to track. The registry in
//! [`super::registry`] compiles rules once for repeated matching.
//!
//! Verification note: the `/scan` family is auth-gated, so — unlike the other
//! Scala-compat surfaces — this is grounded against the Scala node source + the
//! published swagger rather than captured from a live oracle. The byte forms it
//! compares lean on `ergo-ser`'s already-oracle-tested constant serialization.
//!
//! ## Wire shape (Scala `ScanningPredicateJsonCodecs`)
//!
//! ```json
//! {"predicate":"containsAsset","assetId":"<32-byte token id hex>"}
//! {"predicate":"contains","register":"R4","value":"<serialized constant hex>"}
//! {"predicate":"equals","register":"R1","value":"<serialized constant hex>"}
//! {"predicate":"and","args":[ ... ]}
//! {"predicate":"or","args":[ ... ]}
//! ```
//!
//! `register` is optional and defaults to **R1** (the box's propositionBytes),
//! matching Scala's `register.getOrElse(ErgoBox.R1)`. The `value` field is a
//! serialized `EvaluatedValue` (a typed constant). This module evaluates
//! `register` R0 (the value of the box), R1 and the additional registers R4-R9.
//! R2 and R3 (tokens and creation info) parse and round-trip but never match:
//! no supported constant has their type.

use ergo_primitives::reader::VlqReader;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::register::RegisterId;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{read_constant, CollValue, SigmaValue};
use serde::{Deserialize, Serialize};

/// The box register a `Contains` / `Equals` predicate addresses. Serialized as
/// `"R0".."R9"`; absent in JSON means [`ScanRegister::R1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanRegister {
    R0,
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    R8,
    R9,
}

impl Default for ScanRegister {
    /// Scala `register.getOrElse(ErgoBox.R1)`.
    fn default() -> Self {
        ScanRegister::R1
    }
}

impl ScanRegister {
    /// Map to a non-mandatory [`RegisterId`] (R4-R9), or `None` for the
    /// mandatory registers R0-R3.
    fn additional(self) -> Option<RegisterId> {
        match self {
            ScanRegister::R4 => Some(RegisterId::R4),
            ScanRegister::R5 => Some(RegisterId::R5),
            ScanRegister::R6 => Some(RegisterId::R6),
            ScanRegister::R7 => Some(RegisterId::R7),
            ScanRegister::R8 => Some(RegisterId::R8),
            ScanRegister::R9 => Some(RegisterId::R9),
            _ => None,
        }
    }
}

/// A scan tracking rule: the predicate tree Scala evaluates against each box.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "predicate", rename_all = "camelCase")]
pub enum ScanningPredicate {
    /// The register's value, as bytes, contains `value`'s bytes as a
    /// contiguous slice (Scala `containsSlice`). Scala
    /// `ContainsScanningPredicate.filter` supports **only** `Coll[Byte]`: both
    /// the predicate value and the register value must be byte arrays, else the
    /// box does not match.
    Contains {
        #[serde(default, deserialize_with = "de_register_or_default")]
        register: ScanRegister,
        // Wire key is `value`: the serialized `EvaluatedValue` hex, per EIP-1
        // and Scala `ScanningPredicateJsonCodecs` (encoder emits `value`,
        // decoder reads `downField("value")`). The Scala swagger doc's `bytes`
        // is a drift from its own codec — `value` is what nodes accept/emit.
        #[serde(rename = "value", with = "hex_bytes")]
        value: Vec<u8>,
    },
    /// The register's evaluated value equals `value`. Scala
    /// `EqualsScanningPredicate.filter` is type-restricted, not a generic value
    /// equality: it matches **only** `Coll[Byte]`, `GroupElement`, `Boolean`,
    /// `Short`, `Int`, and `Long` values (and returns false for any other type, e.g.
    /// tuples / `BigInt`).
    Equals {
        #[serde(default, deserialize_with = "de_register_or_default")]
        register: ScanRegister,
        // Wire key is `value` (see `Contains` above): serialized
        // `EvaluatedValue` hex, per EIP-1 / Scala `ScanningPredicateJsonCodecs`.
        #[serde(rename = "value", with = "hex_bytes")]
        value: Vec<u8>,
    },
    /// The box carries a token with this id.
    ContainsAsset {
        #[serde(rename = "assetId", with = "hex_32")]
        asset_id: [u8; 32],
    },
    /// All sub-predicates match.
    And { args: Vec<ScanningPredicate> },
    /// At least one sub-predicate matches.
    Or { args: Vec<ScanningPredicate> },
}

impl ScanningPredicate {
    /// Whether `b` satisfies this tracking rule (Scala
    /// `ScanningPredicate.filter(box)`).
    pub fn matches(&self, b: &ErgoBox) -> bool {
        match self {
            Self::And { args } => args.iter().all(|p| p.matches(b)),
            Self::Or { args } => args.iter().any(|p| p.matches(b)),
            _ => CompiledPredicate::new(self).matches(b),
        }
    }

    /// Validate the rule at registration time, mirroring Scala's decode-time
    /// check: `ScanningPredicateJsonCodecs` decodes each `contains`/`equals`
    /// `value` via `ValueSerializer`, so a `value` that is valid hex but not a
    /// well-formed serialized constant is rejected as a bad request before the
    /// scan is stored. Our wire decode only hex-decodes into bytes, so we apply
    /// the same constant check here. Returns the offending kind on failure.
    ///
    /// (This is the registration-boundary rejection; without it a malformed
    /// value would persist and silently never match.)
    ///
    /// Note: `parse_constant` requires the whole `value` slice to be consumed,
    /// so a valid constant followed by trailing bytes is rejected here. Scala's
    /// registration decode parses a prefix and re-encodes the canonical form, so
    /// it would accept such input. We are deliberately stricter on this
    /// degenerate case (real clients never append trailing bytes): accepting it
    /// without canonicalizing would store a value the full-consumption matcher
    /// could never match — a silent no-match we prefer to reject up front.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            ScanningPredicate::Contains { value, .. } => parse_constant(value)
                .map(|_| ())
                .ok_or("contains value is not a serialized constant"),
            ScanningPredicate::Equals { value, .. } => parse_constant(value)
                .map(|_| ())
                .ok_or("equals value is not a serialized constant"),
            ScanningPredicate::ContainsAsset { .. } => Ok(()),
            ScanningPredicate::And { args } | ScanningPredicate::Or { args } => {
                args.iter().try_for_each(|p| p.validate())
            }
        }
    }
}

impl ScanningPredicate {
    /// The ErgoTree bytes this rule names exactly: the `Coll[Byte]` values of
    /// its `equals` predicates on `R1` (the box's script), anywhere in the
    /// rule. A box the rule matches through another predicate, such as a token
    /// test under an `or`, need not carry one of them.
    pub fn exact_trees(&self) -> Vec<Vec<u8>> {
        let mut trees = Vec::new();
        self.collect_exact_trees(&mut trees);
        trees
    }

    fn collect_exact_trees(&self, trees: &mut Vec<Vec<u8>>) {
        match self {
            ScanningPredicate::Equals {
                register: ScanRegister::R1,
                value,
            } => {
                if let Some((SigmaType::SColl(elem), SigmaValue::Coll(CollValue::Bytes(bytes)))) =
                    parse_constant(value)
                {
                    if *elem == SigmaType::SByte {
                        trees.push(bytes);
                    }
                }
            }
            ScanningPredicate::And { args } | ScanningPredicate::Or { args } => {
                for arg in args {
                    arg.collect_exact_trees(trees);
                }
            }
            ScanningPredicate::Equals { .. }
            | ScanningPredicate::Contains { .. }
            | ScanningPredicate::ContainsAsset { .. } => {}
        }
    }
}

/// Decoded once per registry snapshot. Keep the wire predicate separate so
/// listing and persisting a scan always returns its original constant bytes.
#[derive(Clone, Debug)]
pub(super) enum CompiledPredicate {
    Never,
    Contains(ScanRegister, Vec<u8>),
    Equals(ScanRegister, SigmaValue),
    ContainsAsset([u8; 32]),
    And(Vec<Self>),
    Or(Vec<Self>),
}

impl CompiledPredicate {
    pub(super) fn new(rule: &ScanningPredicate) -> Self {
        match rule {
            ScanningPredicate::ContainsAsset { asset_id } => Self::ContainsAsset(*asset_id),
            ScanningPredicate::And { args } => Self::And(args.iter().map(Self::new).collect()),
            ScanningPredicate::Or { args } => Self::Or(args.iter().map(Self::new).collect()),
            ScanningPredicate::Contains { register, value } => match parse_constant(value) {
                Some((_, SigmaValue::Coll(CollValue::Bytes(bytes)))) => {
                    Self::Contains(*register, bytes)
                }
                _ => Self::Never,
            },
            // Scala EqualsScanningPredicate compares only these six kinds.
            // Unsupported constants remain valid registrations but cannot match.
            ScanningPredicate::Equals { register, value } => match parse_constant(value) {
                Some((SigmaType::SColl(elem), v @ SigmaValue::Coll(CollValue::Bytes(_))))
                    if *elem == SigmaType::SByte =>
                {
                    Self::Equals(*register, v)
                }
                Some((SigmaType::SGroupElement, v @ SigmaValue::GroupElement(_)))
                | Some((SigmaType::SBoolean, v @ SigmaValue::Boolean(_)))
                | Some((SigmaType::SInt, v @ SigmaValue::Int(_)))
                | Some((SigmaType::SShort, v @ SigmaValue::Short(_)))
                | Some((SigmaType::SLong, v @ SigmaValue::Long(_))) => Self::Equals(*register, v),
                _ => Self::Never,
            },
        }
    }

    pub(super) fn matches(&self, b: &ErgoBox) -> bool {
        match self {
            Self::Never => false,
            Self::ContainsAsset(id) => b
                .candidate
                .tokens
                .iter()
                .any(|t| t.token_id.as_bytes() == id),
            Self::And(args) => args.iter().all(|p| p.matches(b)),
            Self::Or(args) => args.iter().any(|p| p.matches(b)),
            Self::Contains(register, needle) => {
                register_coll_bytes(*register, b).is_some_and(|bytes| contains_slice(bytes, needle))
            }
            Self::Equals(ScanRegister::R0, value) => {
                matches!(value, SigmaValue::Long(n) if i64::try_from(b.candidate.value) == Ok(*n))
            }
            Self::Equals(ScanRegister::R1, value) => {
                matches!(value, SigmaValue::Coll(CollValue::Bytes(bytes)) if bytes == b.candidate.ergo_tree_bytes())
            }
            Self::Equals(register, value) => {
                let Some(rv) = register
                    .additional()
                    .and_then(|r| b.candidate.additional_registers().get(r))
                else {
                    return false;
                };
                // Scala also checks the register type for byte-array equality.
                if matches!(value, SigmaValue::Coll(_))
                    && !matches!(&rv.tpe, SigmaType::SColl(elem) if **elem == SigmaType::SByte)
                {
                    return false;
                }
                &rv.value == value
            }
        }
    }
}

/// Decode a serialized constant (`EvaluatedValue` in plain constant form) to
/// `(type, value)`, requiring the whole byte slice to be consumed.
///
/// Every value type Scala's contains/equals predicates support (`Coll[Byte]`,
/// `GroupElement`, `Boolean`, `Int`, `Long`) is a plain constant, so
/// `read_constant` decodes all of them. Tuple / generic-collection values
/// (`CreateTuple` / `ConcreteCollection` expression form) are not supported by
/// those predicates — Scala returns false for them — so failing to decode them
/// here produces the same no-match result.
///
/// `None` means the bytes are not a well-formed constant; the matcher treats
/// that as "no match". Scala rejects a malformed `value` at its `/scan`
/// registration codec; once this node's registration endpoint applies the
/// equivalent reject-at-decode check, a malformed rule never reaches the
/// matcher in practice.
fn parse_constant(bytes: &[u8]) -> Option<(SigmaType, SigmaValue)> {
    let mut r = VlqReader::new(bytes);
    let parsed = read_constant(&mut r).ok()?;
    // Trailing bytes mean a malformed predicate value; reject rather than match
    // on a partial decode.
    if r.position() == bytes.len() {
        Some(parsed)
    } else {
        None
    }
}

/// Deserialize the optional `register` field, treating both an absent field and
/// an explicit JSON `null` as the default (R1) — matching Scala's
/// `cursor.downField("register").as[Option[RegisterId]]`, where missing and
/// `null` both decode to `None` and fall back to `ErgoBox.R1`.
fn de_register_or_default<'de, D>(d: D) -> Result<ScanRegister, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<ScanRegister>::deserialize(d)?.unwrap_or_default())
}

/// Borrow proposition bytes and register arrays without allocating a SigmaValue.
fn register_coll_bytes(register: ScanRegister, b: &ErgoBox) -> Option<&[u8]> {
    if register == ScanRegister::R1 {
        return Some(b.candidate.ergo_tree_bytes());
    }
    let rv = b
        .candidate
        .additional_registers()
        .get(register.additional()?)?;
    match &rv.value {
        SigmaValue::Coll(CollValue::Bytes(bytes)) => Some(bytes),
        _ => None,
    }
}

/// Scala `Coll.containsSlice`: is `needle` a contiguous sub-slice of `haystack`?
/// An empty needle is contained by everything.
fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Hex (de)serialization for the `value` byte field — Scala emits the
/// serialized constant as a hex string.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Hex (de)serialization for the 32-byte `assetId` token id.
mod hex_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(&s).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("assetId must be 32 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::ModifierId;
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::opcode::Expr;
    use ergo_ser::register::{AdditionalRegisters, RegisterValue};
    use ergo_ser::sigma_value::write_constant;
    use ergo_ser::token::{Token, TokenId};

    // ----- helpers -----

    /// Serialize a `Coll[Byte]` constant exactly as Scala does — type code
    /// `0x0e`, VLQ length, then the bytes (the form a scanning `value` field
    /// carries for a byte-array predicate).
    fn coll_byte_const(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![0x0e];
        ergo_primitives::vlq::encode_vlq_into(bytes.len() as u64, &mut out);
        out.extend_from_slice(bytes);
        out
    }

    fn trivial_tree() -> ErgoTree {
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

    fn box_with(tokens: Vec<Token>, registers: AdditionalRegisters) -> ErgoBox {
        let cand = ErgoBoxCandidate::new(1_000_000, trivial_tree(), 1, tokens, registers).unwrap();
        ErgoBox {
            candidate: cand,
            transaction_id: ModifierId::from_bytes([7u8; 32]),
            index: 0,
        }
    }

    fn token(fill: u8) -> Token {
        Token {
            token_id: TokenId::from_bytes([fill; 32]),
            amount: 1,
        }
    }

    fn coll_byte_register(bytes: &[u8]) -> AdditionalRegisters {
        AdditionalRegisters {
            registers: vec![RegisterValue {
                tpe: SigmaType::coll(SigmaType::SByte),
                value: SigmaValue::Coll(CollValue::Bytes(bytes.to_vec())),
            }],
        }
    }

    /// Serialize a `(type, value)` as a plain constant (`ConstantSerializer`
    /// form) — the byte form a scan-predicate `value` field carries for the
    /// scalar types Scala's predicates support.
    fn const_bytes(tpe: &SigmaType, val: &SigmaValue) -> Vec<u8> {
        let mut w = VlqWriter::new();
        write_constant(&mut w, tpe, val).expect("serializable constant");
        w.result()
    }

    /// A pair `(SInt, SInt)` constant — a value type Scala's `equals` does NOT
    /// support (so it must never match, even against an identical register).
    fn int_pair(a: i32, c: i32) -> (SigmaType, SigmaValue) {
        (
            SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SInt]),
            SigmaValue::Tuple(vec![SigmaValue::Int(a), SigmaValue::Int(c)].into()),
        )
    }

    /// An R4 register holding the given `(type, value)` constant.
    fn r4_register(tpe: SigmaType, value: SigmaValue) -> AdditionalRegisters {
        AdditionalRegisters {
            registers: vec![RegisterValue { tpe, value }],
        }
    }

    fn parse(json: &str) -> ScanningPredicate {
        serde_json::from_str(json).expect("valid predicate JSON")
    }

    // ----- JSON wire parity -----

    #[test]
    fn parses_contains_asset() {
        let p = parse(
            r#"{"predicate":"containsAsset","assetId":"1111111111111111111111111111111111111111111111111111111111111111"}"#,
        );
        assert_eq!(
            p,
            ScanningPredicate::ContainsAsset {
                asset_id: [0x11; 32]
            }
        );
        // round-trips back to the same shape
        assert_eq!(
            serde_json::from_str::<ScanningPredicate>(&serde_json::to_string(&p).unwrap()).unwrap(),
            p
        );
    }

    #[test]
    fn contains_register_defaults_to_r1() {
        // `register` absent -> R1 (Scala `register.getOrElse(ErgoBox.R1)`).
        // Wire key is `value` (EIP-1 + Scala `ScanningPredicateJsonCodecs`),
        // NOT `bytes` (which is a drifted key in the Scala swagger doc).
        let p = parse(r#"{"predicate":"contains","value":"0e020102"}"#);
        assert_eq!(
            p,
            ScanningPredicate::Contains {
                register: ScanRegister::R1,
                value: vec![0x0e, 0x02, 0x01, 0x02],
            }
        );
        // Serialize-direction: a real Scala node decodes `downField("value")`,
        // so we MUST emit `value` (and never `bytes`) for interop.
        let out = serde_json::to_string(&p).unwrap();
        assert!(
            out.contains(r#""value":"0e020102""#),
            "emits `value` key: {out}"
        );
        assert!(
            !out.contains("bytes"),
            "never emits the drifted `bytes` key: {out}"
        );
    }

    #[test]
    fn parses_equals_with_explicit_register_and_and_or() {
        let p = parse(
            r#"{"predicate":"and","args":[
                {"predicate":"equals","register":"R4","value":"0e020102"},
                {"predicate":"or","args":[{"predicate":"containsAsset","assetId":"2222222222222222222222222222222222222222222222222222222222222222"}]}
            ]}"#,
        );
        match p {
            ScanningPredicate::And { args } => {
                assert_eq!(args.len(), 2);
                assert!(matches!(
                    args[0],
                    ScanningPredicate::Equals {
                        register: ScanRegister::R4,
                        ..
                    }
                ));
                assert!(matches!(args[1], ScanningPredicate::Or { .. }));
            }
            other => panic!("expected And, got {other:?}"),
        }
    }

    // ----- matching semantics -----

    #[test]
    fn contains_asset_matches_only_held_tokens() {
        let b = box_with(vec![token(0x11)], AdditionalRegisters::empty());
        assert!(ScanningPredicate::ContainsAsset {
            asset_id: [0x11; 32]
        }
        .matches(&b));
        assert!(!ScanningPredicate::ContainsAsset {
            asset_id: [0x22; 32]
        }
        .matches(&b));
    }

    #[test]
    fn contains_r1_tests_proposition_bytes_subsequence() {
        let b = box_with(vec![], AdditionalRegisters::empty());
        let tree = b.candidate.ergo_tree_bytes().to_vec();
        // A genuine sub-slice of the propositionBytes matches; foreign bytes do not.
        let needle = &tree[1..3];
        assert!(ScanningPredicate::Contains {
            register: ScanRegister::R1,
            value: coll_byte_const(needle),
        }
        .matches(&b));
        assert!(!ScanningPredicate::Contains {
            register: ScanRegister::R1,
            value: coll_byte_const(&[0xFE, 0xFF, 0xFE, 0xFF]),
        }
        .matches(&b));
    }

    #[test]
    fn exact_trees_are_the_r1_byte_values_of_equals_predicates() {
        let tree = box_with(vec![], AdditionalRegisters::empty())
            .candidate
            .ergo_tree_bytes()
            .to_vec();
        let rule = ScanningPredicate::Or {
            args: vec![
                ScanningPredicate::Equals {
                    register: ScanRegister::R1,
                    value: coll_byte_const(&tree),
                },
                ScanningPredicate::And {
                    args: vec![
                        ScanningPredicate::ContainsAsset {
                            asset_id: [0x11; 32],
                        },
                        ScanningPredicate::Equals {
                            register: ScanRegister::R1,
                            value: coll_byte_const(&[0x10, 0x01]),
                        },
                    ],
                },
                // Not exact trees: another register, a slice, a non-byte value.
                ScanningPredicate::Equals {
                    register: ScanRegister::R4,
                    value: coll_byte_const(&[0x20]),
                },
                ScanningPredicate::Contains {
                    register: ScanRegister::R1,
                    value: coll_byte_const(&tree[1..3]),
                },
                ScanningPredicate::Equals {
                    register: ScanRegister::R1,
                    value: const_bytes(&SigmaType::SInt, &SigmaValue::Int(1)),
                },
            ],
        };
        assert_eq!(rule.exact_trees(), vec![tree, vec![0x10, 0x01]]);
        assert!(ScanningPredicate::ContainsAsset {
            asset_id: [0x11; 32]
        }
        .exact_trees()
        .is_empty());
    }

    #[test]
    fn equals_r1_matches_exact_proposition_bytes_only() {
        let b = box_with(vec![], AdditionalRegisters::empty());
        let tree = b.candidate.ergo_tree_bytes().to_vec();
        assert!(ScanningPredicate::Equals {
            register: ScanRegister::R1,
            value: coll_byte_const(&tree),
        }
        .matches(&b));
        // A sub-slice is "contained" but not "equal".
        assert!(!ScanningPredicate::Equals {
            register: ScanRegister::R1,
            value: coll_byte_const(&tree[1..3]),
        }
        .matches(&b));
    }

    #[test]
    fn contains_and_equals_over_additional_register_r4() {
        let payload = [0xDE, 0xAD, 0xBE, 0xEF];
        let b = box_with(vec![], coll_byte_register(&payload));
        // contains a sub-slice
        assert!(ScanningPredicate::Contains {
            register: ScanRegister::R4,
            value: coll_byte_const(&[0xAD, 0xBE]),
        }
        .matches(&b));
        // equals the whole value
        assert!(ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: coll_byte_const(&payload),
        }
        .matches(&b));
        // a box without R4 cannot match
        let empty = box_with(vec![], AdditionalRegisters::empty());
        assert!(!ScanningPredicate::Contains {
            register: ScanRegister::R4,
            value: coll_byte_const(&[0xAD, 0xBE]),
        }
        .matches(&empty));
    }

    #[test]
    fn and_requires_all_or_requires_any() {
        let b = box_with(vec![token(0x11)], coll_byte_register(&[0x01, 0x02, 0x03]));
        let asset_hit = ScanningPredicate::ContainsAsset {
            asset_id: [0x11; 32],
        };
        let asset_miss = ScanningPredicate::ContainsAsset {
            asset_id: [0x99; 32],
        };
        let reg_hit = ScanningPredicate::Contains {
            register: ScanRegister::R4,
            value: coll_byte_const(&[0x02, 0x03]),
        };
        assert!(ScanningPredicate::And {
            args: vec![asset_hit.clone(), reg_hit.clone()]
        }
        .matches(&b));
        assert!(!ScanningPredicate::And {
            args: vec![asset_miss.clone(), reg_hit.clone()]
        }
        .matches(&b));
        assert!(ScanningPredicate::Or {
            args: vec![asset_miss, reg_hit]
        }
        .matches(&b));
    }

    #[test]
    fn tokens_and_creation_info_registers_never_match() {
        let b = box_with(vec![], AdditionalRegisters::empty());
        for register in [ScanRegister::R2, ScanRegister::R3] {
            assert!(!ScanningPredicate::Equals {
                register,
                value: coll_byte_const(&[0x00]),
            }
            .matches(&b));
        }
    }

    #[test]
    fn equals_supported_scalars_int_and_boolean() {
        // Scala `EqualsScanningPredicate.filter` supports Int and Boolean with
        // exact equality against a same-typed register.
        let bi = box_with(vec![], r4_register(SigmaType::SInt, SigmaValue::Int(7)));
        assert!(ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: const_bytes(&SigmaType::SInt, &SigmaValue::Int(7)),
        }
        .matches(&bi));
        assert!(!ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: const_bytes(&SigmaType::SInt, &SigmaValue::Int(8)),
        }
        .matches(&bi));

        let bb = box_with(
            vec![],
            r4_register(SigmaType::SBoolean, SigmaValue::Boolean(true)),
        );
        assert!(ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: const_bytes(&SigmaType::SBoolean, &SigmaValue::Boolean(true)),
        }
        .matches(&bb));
        assert!(!ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: const_bytes(&SigmaType::SBoolean, &SigmaValue::Boolean(false)),
        }
        .matches(&bb));
    }

    /// The cases of `ScanningPredicateSpecification` in ergo 6.0.9: a value
    /// matches a register of its own type only.
    #[test]
    fn equals_compares_short_int_and_long_within_their_type() {
        let short = |n: i16| (SigmaType::SShort, SigmaValue::Short(n));
        let int = |n: i32| (SigmaType::SInt, SigmaValue::Int(n));
        let long = |n: i64| (SigmaType::SLong, SigmaValue::Long(n));
        let above_int = i64::from(i32::MAX) + 1;
        for (value, matching, others) in [
            (short(42), short(42), [short(43), int(42), long(42)]),
            (
                short(i16::MIN),
                short(i16::MIN),
                [short(0), short(i16::MAX), int(i16::MIN.into())],
            ),
            (int(42), int(42), [int(43), short(42), long(42)]),
            (long(42), long(42), [long(43), int(42), short(42)]),
            (
                long(above_int),
                long(above_int),
                [long(i64::MIN), long(i64::MAX), int(i32::MIN)],
            ),
        ] {
            let rule = ScanningPredicate::Equals {
                register: ScanRegister::R4,
                value: const_bytes(&value.0, &value.1),
            };
            let holds = |(tpe, val): (SigmaType, SigmaValue)| {
                rule.matches(&box_with(vec![], r4_register(tpe, val)))
            };
            assert!(holds(matching), "{value:?}");
            for other in others {
                assert!(!holds(other.clone()), "{value:?} and {other:?}");
            }
            assert!(!rule.matches(&box_with(vec![], AdditionalRegisters::empty())));
        }
    }

    #[test]
    fn equals_on_r0_compares_the_value_of_the_box() {
        let b = box_with(vec![], AdditionalRegisters::empty());
        let value = i64::try_from(b.candidate.value).unwrap();
        for (constant, expected) in [
            ((SigmaType::SLong, SigmaValue::Long(value)), true),
            ((SigmaType::SLong, SigmaValue::Long(value + 1)), false),
            ((SigmaType::SInt, SigmaValue::Int(value as i32)), false),
        ] {
            let rule = ScanningPredicate::Equals {
                register: ScanRegister::R0,
                value: const_bytes(&constant.0, &constant.1),
            };
            assert_eq!(rule.matches(&b), expected, "{constant:?}");
        }
    }

    #[test]
    fn equals_rejects_unsupported_value_types() {
        // Scala's equals handles only ByteArray/GroupElement/Boolean/Short/Int/
        // Long and returns false for everything else — even when the register holds
        // the identical value. A tuple is the canonical unsupported type.
        let (tpe, val) = int_pair(1, 2);
        let b = box_with(vec![], r4_register(tpe.clone(), val.clone()));
        // The predicate value decodes fine (a Constant[(Int,Int)]), but the
        // type is unsupported, so the box must NOT match.
        assert!(
            !ScanningPredicate::Equals {
                register: ScanRegister::R4,
                value: const_bytes(&tpe, &val),
            }
            .matches(&b),
            "equals must not match an unsupported (tuple) value type"
        );
    }

    #[test]
    fn register_null_deserializes_to_default_r1() {
        // Scala decodes `register` via `as[Option[RegisterId]]`: both a missing
        // field and explicit `null` mean `None` -> R1. `#[serde(default)]`
        // alone only covers the missing case, so an explicit null must be
        // handled by the custom deserializer.
        let p = parse(r#"{"predicate":"equals","register":null,"value":"0e020102"}"#);
        assert!(matches!(
            p,
            ScanningPredicate::Equals {
                register: ScanRegister::R1,
                ..
            }
        ));
        // An invalid register string is still rejected (not silently defaulted).
        assert!(
            serde_json::from_str::<ScanningPredicate>(
                r#"{"predicate":"equals","register":"R99","value":"0e020102"}"#,
            )
            .is_err(),
            "an invalid register name must be a decode error"
        );
    }

    #[test]
    fn malformed_predicate_value_never_matches() {
        // A `value` that is not a well-formed serialized value yields no match
        // (parse fails -> false), never a spurious hit. Such a value is rejected
        // earlier, at registration (see `validate` + the `/scan/register`
        // handler); this pins the matcher's defensive no-match as a backstop.
        let b = box_with(vec![], coll_byte_register(&[0x01, 0x02, 0x03]));
        // 0xFF is neither a valid type code (<=0x70) nor a valid opcode.
        let garbage = vec![0xFF, 0xFF, 0xFF];
        assert!(!ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: garbage.clone(),
        }
        .matches(&b));
        assert!(!ScanningPredicate::Contains {
            register: ScanRegister::R4,
            value: garbage,
        }
        .matches(&b));
    }

    #[test]
    fn validate_rejects_malformed_constant_values() {
        // Well-formed Coll[Byte] constants validate.
        assert!(ScanningPredicate::Contains {
            register: ScanRegister::R4,
            value: coll_byte_const(&[0x01, 0x02]),
        }
        .validate()
        .is_ok());
        assert!(ScanningPredicate::ContainsAsset {
            asset_id: [0x11; 32]
        }
        .validate()
        .is_ok());

        // A value that is valid hex but not a serialized constant is rejected
        // (Scala rejects it at the registration codec).
        assert!(ScanningPredicate::Equals {
            register: ScanRegister::R4,
            value: vec![0x00], // 0x00 is not a valid type code
        }
        .validate()
        .is_err());

        // Nested malformed value inside and/or is rejected (recursion).
        let nested = ScanningPredicate::And {
            args: vec![
                ScanningPredicate::ContainsAsset {
                    asset_id: [0x11; 32],
                },
                ScanningPredicate::Or {
                    args: vec![ScanningPredicate::Contains {
                        register: ScanRegister::R4,
                        value: vec![0xFF, 0xFF],
                    }],
                },
            ],
        };
        assert!(nested.validate().is_err());
    }
}
