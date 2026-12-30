//! Sigma value (constant data) wire codecs.
//!
//! `mod.rs` holds the data types ([`SigmaBoolean`], [`AvlTreeData`],
//! [`SigmaValue`], [`CollValue`]) and the central `write_constant` /
//! `read_constant` / `write_value` / `read_value(_at_depth)` dispatch pair
//! — kept whole as one exhaustive match over every [`SigmaValue`] variant.
//! Per-concern codecs live in the submodules: `bigint` (BigInt /
//! UnsignedBigInt), `boxed` (nested `SBox` skip logic — the crate's
//! circular-dependency point back into [`crate::ergo_tree`]),
//! `sigma_boolean` (SigmaBoolean tree), `coll` (collections /
//! bit-packing / Option), and `avl_tree` (AvlTree).

use ergo_primitives::group_element::{read_group_element, GroupElement};
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use crate::error::WriteError;
use crate::sigma_type::{read_type, write_type_versioned, SigmaType};

mod avl_tree;
mod bigint;
mod boxed;
mod coll;
mod shared;
mod sigma_boolean;
mod tuple;

pub use shared::{SigmaChildren, SigmaChildrenIntoIter, SigmaChildrenIter};
pub use sigma_boolean::{
    write_sigma_boolean, write_sigma_boolean_bounded, MAX_SIGMA_PROP_NODES, MAX_SIGMA_TREE_DEPTH,
};
pub use tuple::{TupleIter, TupleValues};

use avl_tree::{read_avl_tree, write_avl_tree};
use bigint::{
    read_bigint_value, read_unsigned_bigint_value, write_bigint_value, write_unsigned_bigint_value,
};
pub use boxed::box_index_writable;
pub(crate) use boxed::holds_unevaluated;
use boxed::read_opaque_box;
pub use coll::{
    collection_node_has_value, has_runtime_type, is_zero_width, pairs_nest_deeper_than,
    MAX_PAIR_DEPTH,
};
use coll::{read_coll, read_option, write_coll, write_option};
use sigma_boolean::read_sigma_boolean_at_depth;

/// Sigma-protocol boolean proposition tree. Leaves are the cryptographic
/// atoms (`ProveDlog`, `ProveDHTuple`); inner nodes (`Cand`, `Cor`,
/// `Cthreshold`) compose them into the conjunctions / disjunctions /
/// k-of-n thresholds that an [`super::ergo_tree::ErgoTree`] reduces to.
#[derive(Clone)]
pub enum SigmaBoolean {
    /// Statically-known proposition that always evaluates to the wrapped
    /// boolean — used when reduction collapses the tree to a constant.
    TrivialProp(bool),
    /// "I know the discrete log of `ge`" — the canonical Schnorr-style
    /// proof of knowledge. `ge` is the public key `g^x`.
    ProveDlog(GroupElement),
    /// "I know `x` such that `u = g^x` and `v = h^x`" — Diffie-Hellman
    /// tuple proof of equal exponents.
    ProveDHTuple {
        /// First base.
        g: GroupElement,
        /// Second base.
        h: GroupElement,
        /// `g^x`.
        u: GroupElement,
        /// `h^x`.
        v: GroupElement,
    },
    /// Conjunction — every child must be satisfied.
    Cand(SigmaChildren),
    /// Disjunction — at least one child must be satisfied.
    Cor(SigmaChildren),
    /// `k`-of-n threshold — at least `k` of the `children` must be
    /// satisfied.
    Cthreshold {
        /// Minimum number of satisfied children required. `u16` because the
        /// wire form encodes `k` as a `getUShort` (Scala) — a threshold above
        /// 255 must not be truncated to a `u8`.
        k: u16,
        /// Candidate sub-propositions.
        children: SigmaChildren,
    },
}

pub const MAX_CTHRESHOLD_CHILDREN: usize = 255;

pub fn is_valid_cthreshold_shape(k: u16, n: usize) -> bool {
    usize::from(k) <= n && n <= MAX_CTHRESHOLD_CHILDREN
}

/// On-chain AVL+ tree handle: the authenticated digest plus the tree's
/// mutability flags and key/value shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvlTreeData {
    /// AVL+ root digest. 33 bytes on the wire / from deserialization
    /// (32-byte digest + 1-byte tree height), but may hold a
    /// variable-length value at runtime after `SAvlTree.updateDigest`
    /// (Scala `CAvlTree.updateDigest` stores the new digest verbatim with
    /// no length check — 3-byte, empty, and over-length digests are all
    /// accepted). Hence `Vec<u8>`, not a fixed `ADDigest`.
    pub digest: Vec<u8>,
    /// Whether new keys may be inserted into the tree.
    pub insert_allowed: bool,
    /// Whether existing values may be updated.
    pub update_allowed: bool,
    /// Whether existing keys may be removed.
    pub remove_allowed: bool,
    /// Required length of every key, in bytes. Signed `i32` to match Scala
    /// `AvlTreeData.keyLength: Int`: the wire reader (`getUInt().toInt`)
    /// wraps a length above `i32::MAX` to a NEGATIVE value rather than
    /// rejecting it — "the deserializer succeeds with invalid AvlTreeData".
    /// A non-positive `keyLength` is invalid metadata (scrypto
    /// `require(keyLength > 0)`), surfaced as a graceful op failure downstream.
    pub key_length: i32,
    /// Optional fixed value length; `None` means values are variable-sized.
    /// Signed `i32` for the same wrapping-on-deserialize reason as
    /// `key_length` (Scala `valueLengthOpt: Option[Int]`).
    pub value_length_opt: Option<i32>,
}

/// What reading an `SBox` value found, kept only where a later read of the
/// box's bytes alone would not find the same.
///
/// sigma-state keeps the `ErgoBox` it parsed and never reads its bytes again.
/// The evaluator rebuilds a box from its bytes, so it needs this where that
/// read would differ:
/// - A box with a tree kept unparsed while the box was read (its script, or one
///   nested in it or in its registers) is kept as parsed.
/// - A register holding an item that is not an evaluated value (a tuple or
///   collection item kept as an expression: a placeholder, a cast, ...,
///   directly or in a box value nested in a register) was typed by the
///   constant store current where the box starts. A store that a script kept
///   unparsed left, or that the enclosing script named, is kept for the
///   later read, also where such a register is in a box value the script of
///   the box holds. The item also reads under the script version current
///   where the box starts, which is kept with it.
///
/// A register of the box itself that holds such an item matters to the reader
/// too: printing the box
/// (`CBox.toString`) evaluates its registers, and `Tuple.value` /
/// `ConcreteCollection.value` throw `AssertionError` on such an item. Rule
/// 1001 prints the root it refuses, so a script whose root holds such a box
/// is rejected rather than kept unparsed.
///
/// It is read context, not part of the value: two box values compare by
/// their bytes, whatever was found reading them.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ConstantPlaceholderSerializer.scala#L15-L25>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CBox.scala#L77-L94>
#[derive(Clone, Debug, Default)]
pub struct BoxReadStore(Option<Box<BoxRead>>);

#[derive(Clone, Debug)]
struct BoxRead {
    unevaluated_registers: bool,
    version: u8,
    store: Option<ergo_primitives::reader::ConstantStore>,
    parsed: Option<crate::ergo_box::ErgoBox>,
}

impl BoxReadStore {
    /// What a box read under script version `version` found: whether its
    /// registers hold an item that is not an evaluated value; the store to
    /// keep for a later read (`None` where a fresh reader reproduces the first
    /// read); and the box as parsed, where a later read of its bytes could end
    /// differently.
    pub fn new(
        unevaluated_registers: bool,
        version: u8,
        store: Option<ergo_primitives::reader::ConstantStore>,
        parsed: Option<crate::ergo_box::ErgoBox>,
    ) -> Self {
        let differs = unevaluated_registers || store.is_some() || parsed.is_some();
        Self(differs.then(|| {
            Box::new(BoxRead {
                unevaluated_registers,
                version,
                store,
                parsed,
            })
        }))
    }

    /// The store to install on a reader that reads the box again.
    pub fn store(&self) -> Option<&ergo_primitives::reader::ConstantStore> {
        self.0.as_deref().and_then(|read| read.store.as_ref())
    }

    /// Whether a register holds an item that is not an evaluated value,
    /// directly or in a nested box value.
    pub fn registers_hold_unevaluated(&self) -> bool {
        self.0
            .as_deref()
            .is_some_and(|read| read.unevaluated_registers)
    }

    /// The script version to read the box again under, where its registers
    /// hold an item that is not an evaluated value.
    pub fn version(&self) -> Option<u8> {
        let read = self.0.as_deref()?;
        read.unevaluated_registers.then_some(read.version)
    }

    /// The box as first parsed, kept where reading its bytes again could end
    /// differently; use it instead of reading them.
    pub fn parsed_box(&self) -> Option<&crate::ergo_box::ErgoBox> {
        self.0.as_deref().and_then(|read| read.parsed.as_ref())
    }

    /// Bytes this read context allocates for itself (not counting the
    /// constants it shares, see [`Self::kept_constants`], or what the parsed
    /// box holds, see [`Self::parsed_box`]).
    pub fn own_allocation(&self) -> usize {
        self.0
            .as_ref()
            .map_or(0, |_| std::mem::size_of::<BoxRead>())
    }

    /// The constants of the kept store, with an id equal for every box that
    /// shares them, so a memory estimate can count them once.
    pub fn kept_constants(&self) -> Option<(usize, &[(crate::sigma_type::SigmaType, SigmaValue)])> {
        match self.store()? {
            ergo_primitives::reader::ConstantStore::Unrestored(store) => Some((
                store.allocation_id(),
                crate::ergo_tree::stored_constants(self.store()),
            )),
            ergo_primitives::reader::ConstantStore::Own(_) => None,
        }
    }
}

impl PartialEq for BoxReadStore {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// A typed sigma value — the runtime form of every constant the wire
/// protocol can carry. The discriminant always matches a [`SigmaType`]
/// variant (`SInt` ↔ `Int`, `SColl(_)` ↔ `Coll`, etc).
#[derive(Debug, Clone, PartialEq)]
pub enum SigmaValue {
    /// The unit value (zero-information).
    Unit,
    /// Boolean.
    Boolean(bool),
    /// Signed 8-bit integer.
    Byte(i8),
    /// UTF-8 string, serialized as VLQ length + raw bytes.
    Str(String),
    /// Signed 16-bit integer.
    Short(i16),
    /// Signed 32-bit integer.
    Int(i32),
    /// Signed 64-bit integer.
    Long(i64),
    /// Arbitrary-precision signed integer.
    BigInt(num_bigint::BigInt),
    /// secp256k1 group element (SEC1-compressed 33 bytes).
    GroupElement(GroupElement),
    /// The `GroupGenerator` NODE (`0x82`) appearing as a stored evaluated
    /// value in a box register or a ContextExtension entry.
    ///
    /// Scala's `GroupGenerator` is a `case object` extending
    /// `EvaluatedValue[SGroupElement.type]` (`sigma/ast/values.scala:709-712`),
    /// so `ValueSerializer` writes it as its bare one-byte opcode and both
    /// `ErgoBoxCandidate.serializer` and `ContextExtension.serializer` store
    /// the node itself. Its `value` is
    /// `SigmaDsl.GroupElement(CryptoConstants.dlogGroup.generator)` — exactly
    /// the same point a `Constant[SGroupElement]` of the generator holds, and
    /// the JVM reduces the two identically (oracle: both cost 272 for
    /// `SELF.R4[GroupElement].get == groupGenerator`).
    ///
    /// It is a distinct variant only because the WIRE forms differ — one byte
    /// (`82`) versus thirty-four (`07` + the compressed point) — and a box id
    /// is `blake2b256` of the structurally re-serialized box bytes. Collapsing
    /// the node into [`SigmaValue::GroupElement`] would re-emit the constant
    /// form and compute a different box id for a box the Scala node accepts.
    GroupGenerator,
    /// A `ConcreteCollection` NODE (`0x83`, or `0x85` for the packed
    /// all-boolean form) stored as an evaluated value in a box register or a
    /// ContextExtension entry.
    ///
    /// `ConcreteCollection` is an `EvaluatedCollection`
    /// (`sigma/ast/values.scala:589`, itself an `EvaluatedValue`), so
    /// `ValueSerializer` writes the node and both the box-candidate and the
    /// ContextExtension parsers store it. Its `value` is an ordinary
    /// collection of the item values — semantically identical to a
    /// `Constant[SCollection]` of the same items — but the WIRE forms differ
    /// (`83`/`85` + items versus a type code + packed data), and a box id is
    /// `blake2b256` of the structurally re-serialized box bytes. Kept as its
    /// own variant so the node form survives re-serialization instead of being
    /// canonicalized into [`SigmaValue::Coll`], which would compute a
    /// different box id (and a different `bytes_to_sign`) for a transaction
    /// the Scala node accepts.
    ///
    /// `elem_type` is the node's `elementType`; `items` are the item values in
    /// wire order.
    ConcreteCollection {
        /// Declared element type of the collection node.
        elem_type: Box<crate::sigma_type::SigmaType>,
        /// Item values, in wire order.
        items: Vec<SigmaValue>,
    },
    /// Unevaluated child of a stored Tuple or ConcreteCollection node.
    /// The outer node is an EvaluatedValue; its children need not be.
    /// Kept as an expression for serialization, never executed by `.value`.
    Unevaluated(Box<crate::opcode::Expr>),
    /// Sigma-protocol proposition.
    SigmaProp(Box<SigmaBoolean>),
    /// AVL+ tree handle.
    AvlTree(AvlTreeData),
    /// Homogeneous collection — see [`CollValue`] for the layout.
    Coll(CollValue),
    /// Optional value.
    Opt(Option<Box<SigmaValue>>),
    /// Heterogeneous tuple.
    Tuple(TupleValues),
    /// Opaque serialized box bytes (used for SBox inline constants).
    /// Preserved verbatim for roundtrip; full structural parsing happens
    /// at the ergo_box layer.
    OpaqueBoxBytes(Vec<u8>),
    /// An accepted box whose structured serialization differs from its received
    /// bytes. Cache the writer form once; identity and proposition reads retain
    /// the received form. Both byte forms are independent of later accesses.
    CanonicalBoxBytes {
        /// Received box bytes, which determine the parsed box identity.
        bytes: Vec<u8>,
        /// Bytes emitted when serializing this box as a data value.
        written: Box<WrittenBox>,
        /// Whether the registers hold an item that is not an evaluated value,
        /// and the constant store they were read under. See [`BoxReadStore`].
        read_store: BoxReadStore,
    },
    /// Block header (`SHeader`) value — the full parsed header plus the
    /// Blake2b256 id of the RETAINED wire slice it was read from (Scala
    /// `ErgoHeader.serializedId`, `ErgoHeader.scala:132-140,167-180`). The id is
    /// over the input bytes, not a re-serialization, so a header whose
    /// non-canonical field encoding canonicalizes on re-serialize still keeps
    /// the reference's identity basis (`CHeader.equals`/`hashCode` are
    /// id-based). (De)serialized via `read_sigma_header`/`write_sigma_header`
    /// (sigma-state's codec, which bounds and writes a v1 PoW distance
    /// differently from the node's header codec). Only
    /// reachable on v6 (ErgoTree v3+) trees: Scala gates
    /// `DataSerializer.{de,}serialize(SHeader)` on `isV3OrLaterErgoTreeVersion`,
    /// enforced by the evaluator at the value-materialization boundary.
    ///
    /// The third field is the retained slice itself (Scala `ErgoHeader.bytes`
    /// of a parsed header), `Some` for every header [`read_value`] returns and
    /// `None` for one built from fields. No verdict, id, cost or write reads
    /// it: writes emit the fields (`DataSerializer.serialize(SHeader)` does
    /// too, so a non-canonical slice canonicalizes on write) and the id
    /// already carries the slice's identity. It is kept for callers that need
    /// the value as the reference holds it.
    Header(
        Box<crate::header::Header>,
        Box<[u8; 32]>,
        Option<std::sync::Arc<[u8]>>,
    ),
}

/// The bytes a [`SigmaValue::CanonicalBoxBytes`] is written as.
#[derive(Debug, Clone, PartialEq)]
pub struct WrittenBox {
    /// The writer form.
    pub canonical_bytes: Result<Vec<u8>, WriteError>,
    /// Pre-v3 writer form, only when it differs from the v3 form.
    pub legacy_bytes: Option<Result<Vec<u8>, WriteError>>,
}

impl SigmaValue {
    /// The items of a collection, tuple or option, or none for any other
    /// value. Tuple items that carry no data (`Unit`, and tuples of nothing
    /// else) are left out, so this serves a search for something they cannot
    /// hold, not a rendering of the value.
    pub fn children(&self) -> &[SigmaValue] {
        match self {
            SigmaValue::Coll(CollValue::Values(items))
            | SigmaValue::ConcreteCollection { items, .. } => items,
            SigmaValue::Tuple(items) => items.with_data(),
            SigmaValue::Opt(Some(inner)) => std::slice::from_ref(&**inner),
            _ => &[],
        }
    }

    /// Items without data in the value ([`SigmaType::carries_no_data`]).
    /// Saturates.
    pub fn dataless_items(&self) -> u64 {
        let own = match self {
            SigmaValue::Tuple(items) => items.left_out(),
            _ => 0,
        };
        self.children()
            .iter()
            .fold(own, |sum, item| sum.saturating_add(item.dataless_items()))
    }

    /// `true` if an actual `Header` value appears anywhere in this value tree.
    /// Scala gates `SHeader` (de)serialization on `isV3OrLaterErgoTreeVersion`
    /// PER MATERIALIZED VALUE (`DataSerializer.deserialize(SHeader)`), not per
    /// static type — so an EMPTY `Coll[Header]` (which materializes no header)
    /// is NOT gated. Callers gate on this, not on the type containing SHeader.
    pub fn contains_header(&self) -> bool {
        match self {
            SigmaValue::Header(..) => true,
            SigmaValue::Coll(CollValue::Values(vs)) => vs.iter().any(SigmaValue::contains_header),
            SigmaValue::Tuple(vs) => vs.with_data().iter().any(SigmaValue::contains_header),
            SigmaValue::Opt(Some(inner)) => inner.contains_header(),
            _ => false,
        }
    }

    /// Whether this value materializes an `Option` anywhere within it. Scala
    /// gates `SOption` data (de)serialization on `isV3OrLaterErgoTreeVersion`
    /// (`CoreDataSerializer` → `CheckSerializableTypeCode` throws on
    /// `SOption.OptionTypeCode` pre-v3) — for BOTH `Some` and `None`. So a
    /// materialized `Option` constant (either variant) is rejected on a pre-v3
    /// tree; an empty `Coll[Option[T]]` materializes none and is accepted. Used
    /// by the pre-v3 constant gates alongside [`Self::contains_header`].
    pub fn contains_option(&self) -> bool {
        match self {
            SigmaValue::Opt(_) => true,
            SigmaValue::Coll(CollValue::Values(vs)) => vs.iter().any(SigmaValue::contains_option),
            SigmaValue::Tuple(vs) => vs.with_data().iter().any(SigmaValue::contains_option),
            _ => false,
        }
    }
}

/// Element-type-specialised collection storage. The bool and byte
/// variants pack their elements densely so the wire form matches Scala's
/// `BoolBits` / `Bytes` specializations; everything else goes through
/// the generic `Values` path.
#[derive(Debug, Clone, PartialEq)]
pub enum CollValue {
    /// `Coll[Boolean]` packed as one bit per element.
    BoolBits(Vec<bool>),
    /// `Coll[Byte]` stored as raw bytes.
    Bytes(Vec<u8>),
    /// Generic collection — one full [`SigmaValue`] per slot.
    Values(Vec<SigmaValue>),
}

/// secp256k1 generator point in SEC1-compressed form — the value Scala's
/// `GroupGenerator` node carries
/// (`SigmaDsl.GroupElement(CryptoConstants.dlogGroup.generator)`,
/// `sigma/ast/values.scala:715`). Materialized whenever a
/// [`SigmaValue::GroupGenerator`] is read as a group element.
pub const SECP256K1_GENERATOR: [u8; 33] = [
    0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B,
    0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17,
    0x98,
];

// -- Constant (type + value) serialization --

/// Write a Constant: type descriptor followed by value data.
pub fn write_constant(
    w: &mut VlqWriter,
    tpe: &SigmaType,
    val: &SigmaValue,
) -> Result<(), WriteError> {
    write_constant_versioned(w, tpe, val, 3)
}

/// Write constant data under the ambient ErgoTree serialization version.
pub fn write_constant_versioned(
    w: &mut VlqWriter,
    tpe: &SigmaType,
    val: &SigmaValue,
    version: u8,
) -> Result<(), WriteError> {
    write_type_versioned(w, tpe, version)?;
    write_value_versioned(w, tpe, val, version)
}

/// Read a Constant: type descriptor followed by value data.
pub fn read_constant(r: &mut VlqReader) -> Result<(SigmaType, SigmaValue), ReadError> {
    let tpe = read_type(r)?;
    let val = read_value(r, &tpe)?;
    Ok((tpe, val))
}

/// A constant reached through Scala's `r.getValue()` (registers/extensions),
/// which enters ValueSerializer before ConstantSerializer/DataSerializer.
pub(crate) fn read_constant_as_expr(
    r: &mut VlqReader,
) -> Result<(SigmaType, SigmaValue), ReadError> {
    if r.depth_floor() >= crate::opcode::MAX_EXPR_DEPTH {
        return Err(ReadError::DepthLimitExceeded {
            max: crate::opcode::MAX_EXPR_DEPTH,
        });
    }
    // The `ValueSerializer.deserialize` frame `getValue` enters.
    r.enter_level();
    let tpe = read_type(r)?;
    let val = read_value_at_depth(r, &tpe, 1)?;
    r.exit_level();
    Ok((tpe, val))
}

// -- Value-only serialization --

/// Write value data for a known type. The caller is responsible for ensuring
/// that `val` matches `tpe`.
pub fn write_value(w: &mut VlqWriter, tpe: &SigmaType, val: &SigmaValue) -> Result<(), WriteError> {
    write_value_versioned(w, tpe, val, 3)
}

/// Write value data under the ambient ErgoTree serialization version, as
/// sigma-state's `CoreDataSerializer` and `DataSerializer`.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/serialization/CoreDataSerializer.scala#L39-L91>
pub fn write_value_versioned(
    w: &mut VlqWriter,
    tpe: &SigmaType,
    val: &SigmaValue,
    version: u8,
) -> Result<(), WriteError> {
    if (version as i8) < 3
        && matches!(
            tpe,
            SigmaType::SOption(_) | SigmaType::SHeader | SigmaType::SUnsignedBigInt
        )
    {
        return Err(WriteError::InvalidData(format!(
            "{tpe:?} value requires ErgoTree version >= 3"
        )));
    }
    match (tpe, val) {
        (SigmaType::SUnit, SigmaValue::Unit) => {}
        (SigmaType::SFunc { .. }, _) => {
            return Err(WriteError::InvalidData(
                "SFunc value serialization not supported".into(),
            ));
        }
        (SigmaType::SBox, SigmaValue::OpaqueBoxBytes(bytes)) => {
            w.put_bytes(bytes);
        }
        (SigmaType::SBox, SigmaValue::CanonicalBoxBytes { written, .. }) => {
            let WrittenBox {
                canonical_bytes,
                legacy_bytes,
            } = &**written;
            let bytes = if (version as i8) < 3 {
                legacy_bytes.as_ref().unwrap_or(canonical_bytes)
            } else {
                canonical_bytes
            };
            w.put_bytes(bytes.as_ref().map_err(Clone::clone)?);
        }
        // SHeader: full block-header data format (Scala DataSerializer ->
        // ErgoHeader.sigmaSerializer). The v3+ gate is enforced by the
        // evaluator before this point. A v1 PoW distance of zero is written as
        // an empty field here, where the node's header codec writes `0x00`.
        (SigmaType::SHeader, SigmaValue::Header(h, ..)) => {
            crate::header::write_sigma_header(w, h)?;
        }
        (SigmaType::SString, SigmaValue::Str(s)) => {
            w.put_u32(s.len() as u32);
            w.put_bytes(s.as_bytes());
        }
        (SigmaType::SUnsignedBigInt, SigmaValue::BigInt(v)) => {
            write_unsigned_bigint_value(w, v)?;
        }
        (SigmaType::SReserved10, _) | (SigmaType::SReserved11, _) => {
            return Err(WriteError::InvalidData(
                "reserved type value serialization not supported".into(),
            ));
        }
        (SigmaType::SBoolean, SigmaValue::Boolean(b)) => {
            w.put_u8(if *b { 0x01 } else { 0x00 });
        }
        (SigmaType::SByte, SigmaValue::Byte(v)) => {
            w.put_u8(*v as u8);
        }
        (SigmaType::SShort, SigmaValue::Short(v)) => {
            w.put_i32(*v as i32);
        }
        (SigmaType::SInt, SigmaValue::Int(v)) => {
            w.put_i32(*v);
        }
        (SigmaType::SLong, SigmaValue::Long(v)) => {
            w.put_i64(*v);
        }
        (SigmaType::SBigInt, SigmaValue::BigInt(v)) => {
            write_bigint_value(w, v)?;
        }
        (SigmaType::SGroupElement, SigmaValue::GroupElement(ge)) => {
            // Scala writes the identity as 33 zeroes and every other point
            // re-encoded from its affine coordinates
            // (`GroupElementSerializer.scala:20-33`), so a `0x00`-lead
            // encoding never survives a round-trip with its trailing bytes
            // intact. The reader already normalizes; this keeps the writer
            // independently faithful for programmatically built values.
            w.put_bytes(&ergo_primitives::group_element::canonical_encoding(
                *ge.as_bytes(),
            ));
        }
        (SigmaType::SSigmaProp, SigmaValue::SigmaProp(sb)) => {
            write_sigma_boolean(w, sb)?;
        }
        (SigmaType::SAvlTree, SigmaValue::AvlTree(avl)) => {
            write_avl_tree(w, avl)?;
        }
        (SigmaType::SColl(elem_type), SigmaValue::Coll(coll)) => {
            write_coll(w, elem_type, coll, version)?;
        }
        (SigmaType::SOption(elem_type), SigmaValue::Opt(opt)) => {
            write_option(w, elem_type, opt, version)?;
        }
        (SigmaType::STuple(elem_types), SigmaValue::Tuple(vals)) => {
            if elem_types.len() != vals.len() {
                return Err(WriteError::InvalidData(format!(
                    "tuple arity mismatch: type has {} element(s), value has {}",
                    elem_types.len(),
                    vals.len()
                )));
            }
            // An item without data writes nothing.
            if let Some(stored) = vals.stored_at(elem_types) {
                for (t, v) in stored {
                    write_value_versioned(w, t, v, version)?;
                }
                return Ok(());
            }
            for (t, v) in elem_types.iter().zip(vals.iter()) {
                write_value_versioned(w, t, v, version)?;
            }
        }
        _ => {
            return Err(WriteError::InvalidData(format!(
                "type/value mismatch: type={tpe:?}, value discriminant does not match"
            )));
        }
    }
    Ok(())
}

/// Read value data for a known type.
pub fn read_value(r: &mut VlqReader, tpe: &SigmaType) -> Result<SigmaValue, ReadError> {
    read_value_at_depth(r, tpe, 0)
}

/// Depth-threaded [`read_value`]. `depth` is the shared reader-level budget
/// (Scala `CoreByteReader.level`): it is carried in from `parse_expr` so a
/// `SigmaProp` constant nested inside a deep ErgoTree expression continues the
/// SAME MaxTreeDepth (110) budget rather than restarting at 0. Composite values
/// (Coll/Option/Tuple elements) recurse at `depth + 1`, mirroring Scala's
/// per-nested-value level increment.
pub(crate) fn read_value_at_depth(
    r: &mut VlqReader,
    tpe: &SigmaType,
    depth: usize,
) -> Result<SigmaValue, ReadError> {
    // DataSerializer increments the same reader level as ValueSerializer.
    // This includes primitive values and every composite-value child.
    if r.depth_floor().saturating_add(depth) >= crate::opcode::MAX_EXPR_DEPTH {
        return Err(ReadError::DepthLimitExceeded {
            max: crate::opcode::MAX_EXPR_DEPTH,
        });
    }
    // `CoreDataSerializer.deserialize` (and `DataSerializer`'s `SBox` /
    // `SHeader` arm, which replaces it) holds one reader level for the value
    // and gives it back only when the value reads.
    r.enter_level();
    let value = read_value_in_frame(r, tpe, depth)?;
    r.exit_level();
    Ok(value)
}

fn read_value_in_frame(
    r: &mut VlqReader,
    tpe: &SigmaType,
    depth: usize,
) -> Result<SigmaValue, ReadError> {
    match tpe {
        SigmaType::SBoolean => {
            let b = r.get_u8()?;
            Ok(SigmaValue::Boolean(b != 0))
        }
        SigmaType::SByte => {
            let b = r.get_u8()?;
            Ok(SigmaValue::Byte(b as i8))
        }
        SigmaType::SShort => {
            let v = r.get_i32()?;
            Ok(SigmaValue::Short(v as i16))
        }
        SigmaType::SInt => {
            let v = r.get_i32()?;
            Ok(SigmaValue::Int(v))
        }
        SigmaType::SLong => {
            let v = r.get_i64()?;
            Ok(SigmaValue::Long(v))
        }
        SigmaType::SBigInt => {
            let v = read_bigint_value(r)?;
            Ok(SigmaValue::BigInt(v))
        }
        SigmaType::SGroupElement => Ok(SigmaValue::GroupElement(read_group_element(r)?)),
        SigmaType::SSigmaProp => {
            // Continue the shared depth budget into the SigmaBoolean tree.
            let sb = read_sigma_boolean_at_depth(r, depth + 1)?;
            Ok(SigmaValue::SigmaProp(sb.into()))
        }
        SigmaType::SAvlTree => {
            let avl = read_avl_tree(r)?;
            Ok(SigmaValue::AvlTree(avl))
        }
        SigmaType::SColl(elem_type) => {
            let coll = read_coll(r, elem_type, depth)?;
            Ok(SigmaValue::Coll(coll))
        }
        SigmaType::SOption(elem_type) => {
            // Inside a pre-v3 tree `CoreDataSerializer` has no `SOption` case
            // (`CoreDataSerializer.scala:140`): its fallback runs
            // `CheckSerializableTypeCode` on code 36, a `ValidationException`
            // (rule 1009) thrown before the option's tag or content is read.
            if r.ergo_tree_version().is_some_and(|v| v < 3) {
                return Err(ReadError::SigmaValidation {
                    rule_id: 1009,
                    args: vec![36],
                    message: "SOption value requires ErgoTree version >= 3".into(),
                });
            }
            let opt = read_option(r, elem_type, depth)?;
            Ok(SigmaValue::Opt(opt))
        }
        SigmaType::STuple(elem_types) if elem_types.has_dataless_items() => {
            // An item without data reads no bytes and only takes and gives
            // back a reader level for each level of its type. Leave those out
            // unless one would pass the level limit, which the item by item
            // read below reports where the reference does.
            let deepest = elem_types
                .iter()
                .filter(|t| t.carries_no_data())
                .map(SigmaType::depth)
                .max()
                .unwrap_or(0);
            let levels = r
                .depth_floor()
                .saturating_add(depth)
                .saturating_add(deepest as usize);
            if levels >= crate::opcode::MAX_EXPR_DEPTH {
                return read_tuple_item_by_item(r, elem_types, depth);
            }
            let stored = elem_types.items_with_data();
            let mut vals = Vec::with_capacity(stored.len());
            for i in stored {
                vals.push(read_value_at_depth(r, &elem_types[*i as usize], depth + 1)?);
            }
            Ok(SigmaValue::Tuple(TupleValues::compact(elem_types, vals)))
        }
        SigmaType::STuple(elem_types) => read_tuple_item_by_item(r, elem_types, depth),
        SigmaType::SUnit => Ok(SigmaValue::Unit),
        SigmaType::SString => {
            // `getUIntExact`, then `getBytes(size)` (CoreDataSerializer.scala:
            // 104-110): no length cap of its own. A read that begins inside the
            // position limit reads the whole string; a string longer than the
            // input fails the reader's `require` (hard).
            let len = r.get_u32_exact()? as usize;
            let bytes = r.get_bytes(len)?;
            // Scala CoreDataSerializer.scala:104-110 decodes SString values
            // with `new String(bytes, UTF_8)` (lossy). The decoded value is
            // EQ-compared and length-costed at eval, so it must match the JVM
            // codepoint for codepoint — a strict `from_utf8` would both
            // reject Scala-accepted values AND, if relaxed naively, diverge on
            // the replacement count. See [`crate::jvm_utf8`].
            Ok(SigmaValue::Str(crate::jvm_utf8::decode(bytes)))
        }
        SigmaType::SUnsignedBigInt => {
            let v = read_unsigned_bigint_value(r)?;
            Ok(SigmaValue::BigInt(v))
        }
        // Carry the shared budget into the box's script: Scala's reader level
        // does not reset when `DataSerializer` parses an SBox, so a box<->tree
        // nesting chain is bounded by MaxTreeDepth there and must be here too.
        SigmaType::SBox => read_opaque_box(r, depth),
        // SHeader: full block-header data format (Scala DataSerializer ->
        // ErgoHeader.sigmaSerializer.parse). This decoder is version-agnostic;
        // the v3+ (isV3OrLaterErgoTreeVersion) gate is applied by the callers
        // that have the ErgoTree version (the evaluator's value-materialization
        // boundary and the tree-constant parser), NOT here, so a stray
        // pre-v3 SHeader constant cannot slip through ungated.
        //
        // Parse failures here are HARD rejections: Scala's SHeader arm catches
        // the underlying decode error (e.g. GroupElementSerializer's
        // IllegalArgumentException on a malformed autolykos pk) and re-raises
        // it as a SerializerException, which `deserializeErgoTree`'s catch
        // (ValidationException / IllegalArgumentException /
        // ReaderPositionLimitExceeded) does NOT cover — the tree is rejected,
        // never wrapped. SANTA wire/v6
        // `ErgoTree.sheader_constant_v3_malformed_pk_reject`: the JVM rejects
        // a v3 SHeader constant whose pk carries an invalid SEC1 prefix; we
        // accepted while this surfaced as a wrap-able InvalidData. The same
        // holds for a v1 PoW distance at or above 2^255: sigma-state's
        // `toSignedBigIntValueExact` throws an ArithmeticException, which no
        // catch on the tree path covers either.
        SigmaType::SHeader => {
            // Inside a pre-v3 tree `DataSerializer`'s `SHeader` case is gated
            // off (`DataSerializer.scala:39`) and the fallback's
            // `CheckSerializableTypeCode` passes code 104, so it throws a
            // `SerializerException` before the header is read: a hard reject.
            if r.ergo_tree_version().is_some_and(|v| v < 3) {
                return Err(ReadError::HardReject(
                    "SHeader value requires ErgoTree version >= 3 (Scala SerializerException)"
                        .into(),
                ));
            }
            let start = r.position();
            let h = crate::header::read_sigma_header(r)
                .map_err(|e| ReadError::HardReject(format!("SHeader value: {e}")))?;
            let end = r.position();
            // Scala `ErgoHeader.sigmaSerializer.parse` captures the exact input
            // slice as `_bytes` and derives `serializedId = Blake2b256(bytes)`
            // (`ErgoHeader.scala:132-140,167-180`); `CHeader.equals`/`hashCode`
            // are id-based. Hash the retained slice, not a re-serialization —
            // the two differ whenever a non-canonical field encoding
            // canonicalizes on write (e.g. a `0x00`-lead identity pk with
            // garbage trailing bytes). The slice is kept as well, as Scala
            // keeps it as `ErgoHeader.bytes`.
            let slice = r.data_slice(start, end);
            let id = *ergo_primitives::digest::blake2b256(slice).as_bytes();
            Ok(SigmaValue::Header(
                Box::new(h),
                id.into(),
                Some(slice.into()),
            ))
        }
        SigmaType::SFunc { .. } => Err(ReadError::SigmaValidation {
            rule_id: 1009,
            args: vec![112],
            message: "SFunc value deserialization is not supported".into(),
        }),
        SigmaType::NoType => Err(ReadError::InvalidData(
            "NoType has no data representation".into(),
        )),
        SigmaType::SReserved10 | SigmaType::SReserved11 => Err(ReadError::InvalidData(format!(
            "reserved type value deserialization not supported: {tpe:?}"
        ))),
        // `CoreDataSerializer.deserialize`'s fallback (`CoreDataSerializer.scala:
        // 144-146`) runs `CheckSerializableTypeCode`, which passes every code up
        // to `LastDataType` (111), and then throws a `SerializerException`
        // ("Not defined DataSerializer"). These codes (97..=106) pass the rule,
        // so the refusal is hard: a size-delimited tree does not degrade on it.
        // `SFunc` (112) fails the rule itself, a `ValidationException`, above.
        SigmaType::SAny
        | SigmaType::SContext
        | SigmaType::SPreHeader
        | SigmaType::SGlobal
        | SigmaType::STypeVar(_) => Err(ReadError::HardReject(format!(
            "Not defined DataSerializer for type {tpe:?} (Scala SerializerException)"
        ))),
    }
}

fn read_tuple_item_by_item(
    r: &mut VlqReader,
    elem_types: &[SigmaType],
    depth: usize,
) -> Result<SigmaValue, ReadError> {
    let mut vals = Vec::with_capacity(elem_types.len());
    for t in elem_types {
        vals.push(read_value_at_depth(r, t, depth + 1)?);
    }
    Ok(SigmaValue::Tuple(vals.into()))
}

/// Decode a standalone SigmaBoolean with the reference recursion bound.
pub fn read_sigma_boolean(r: &mut VlqReader) -> Result<SigmaBoolean, ReadError> {
    read_sigma_boolean_at_depth(r, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigInt;

    // ----- helpers -----

    fn roundtrip_value(tpe: &SigmaType, val: &SigmaValue) {
        let mut w = VlqWriter::new();
        write_value(&mut w, tpe, val).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_value(&mut r, tpe).unwrap();
        assert!(r.is_empty(), "leftover bytes for {tpe:?}");
        assert_eq!(&decoded, val);
    }

    fn roundtrip_constant(tpe: &SigmaType, val: &SigmaValue) {
        let mut w = VlqWriter::new();
        write_constant(&mut w, tpe, val).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let (dec_tpe, dec_val) = read_constant(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes for constant {tpe:?}");
        assert_eq!(&dec_tpe, tpe);
        assert_eq!(&dec_val, val);
    }

    // -- Helper: fake group element --
    fn fake_ge(prefix: u8) -> GroupElement {
        let mut bytes = [prefix; 33];
        bytes[0] = 0x02; // valid SEC1 compressed prefix
        GroupElement::from_bytes(bytes)
    }

    // ===== 1. Primitive roundtrips =====

    // ----- round-trips -----

    #[test]
    fn roundtrip_boolean() {
        roundtrip_value(&SigmaType::SBoolean, &SigmaValue::Boolean(true));
        roundtrip_value(&SigmaType::SBoolean, &SigmaValue::Boolean(false));
    }

    #[test]
    fn roundtrip_byte() {
        roundtrip_value(&SigmaType::SByte, &SigmaValue::Byte(0));
        roundtrip_value(&SigmaType::SByte, &SigmaValue::Byte(127));
        roundtrip_value(&SigmaType::SByte, &SigmaValue::Byte(-128));
    }

    #[test]
    fn roundtrip_short() {
        roundtrip_value(&SigmaType::SShort, &SigmaValue::Short(0));
        roundtrip_value(&SigmaType::SShort, &SigmaValue::Short(1234));
        roundtrip_value(&SigmaType::SShort, &SigmaValue::Short(-1234));
        roundtrip_value(&SigmaType::SShort, &SigmaValue::Short(i16::MAX));
        roundtrip_value(&SigmaType::SShort, &SigmaValue::Short(i16::MIN));
    }

    #[test]
    fn roundtrip_int() {
        roundtrip_value(&SigmaType::SInt, &SigmaValue::Int(0));
        roundtrip_value(&SigmaType::SInt, &SigmaValue::Int(i32::MAX));
        roundtrip_value(&SigmaType::SInt, &SigmaValue::Int(i32::MIN));
        roundtrip_value(&SigmaType::SInt, &SigmaValue::Int(-42));
    }

    #[test]
    fn roundtrip_long() {
        roundtrip_value(&SigmaType::SLong, &SigmaValue::Long(0));
        roundtrip_value(&SigmaType::SLong, &SigmaValue::Long(i64::MAX));
        roundtrip_value(&SigmaType::SLong, &SigmaValue::Long(i64::MIN));
        roundtrip_value(&SigmaType::SLong, &SigmaValue::Long(-999_999));
    }

    #[test]
    fn roundtrip_group_element() {
        roundtrip_value(
            &SigmaType::SGroupElement,
            &SigmaValue::GroupElement(fake_ge(0xAA)),
        );
    }

    #[test]
    fn roundtrip_tuple_int_long() {
        let tpe = SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SLong]);
        let val = SigmaValue::Tuple(vec![SigmaValue::Int(42), SigmaValue::Long(-1)].into());
        roundtrip_value(&tpe, &val);
    }

    #[test]
    fn write_value_tuple_arity_mismatch_errors_without_writing() {
        // Type declares a 3-tuple but the value carries 2 elements. A
        // bare `zip` would silently truncate to the shorter side and
        // emit a malformed 2-element encoding; the arity guard must
        // reject it, and reject it before writing any bytes.
        let tpe = SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SLong, SigmaType::SByte]);
        let val = SigmaValue::Tuple(vec![SigmaValue::Int(1), SigmaValue::Long(2)].into());
        let mut w = VlqWriter::new();
        let err = write_value(&mut w, &tpe, &val).unwrap_err();
        assert!(
            matches!(err, WriteError::InvalidData(_)),
            "expected InvalidData, got {err:?}"
        );
        assert!(
            w.result().is_empty(),
            "guard must reject before writing any bytes"
        );
    }

    // ===== 6. Constant roundtrips =====

    #[test]
    fn constant_roundtrip_int() {
        roundtrip_constant(&SigmaType::SInt, &SigmaValue::Int(12345));
    }

    #[test]
    fn constant_roundtrip_coll_byte() {
        let tpe = SigmaType::coll(SigmaType::SByte);
        let val = SigmaValue::Coll(CollValue::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]));
        roundtrip_constant(&tpe, &val);
    }

    #[test]
    fn constant_roundtrip_sigma_prop() {
        let tpe = SigmaType::SSigmaProp;
        let val = SigmaValue::SigmaProp(SigmaBoolean::ProveDlog(fake_ge(0x55)).into());
        roundtrip_constant(&tpe, &val);
    }

    #[test]
    fn constant_roundtrip_option_long() {
        let tpe = SigmaType::option(SigmaType::SLong);
        let val = SigmaValue::Opt(Some(Box::new(SigmaValue::Long(i64::MAX))));
        roundtrip_constant(&tpe, &val);
    }

    #[test]
    fn constant_roundtrip_tuple() {
        let tpe = SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SLong]);
        let val = SigmaValue::Tuple(vec![SigmaValue::Int(-1), SigmaValue::Long(999)].into());
        roundtrip_constant(&tpe, &val);
    }

    #[test]
    fn constant_roundtrip_avl_tree() {
        let tpe = SigmaType::SAvlTree;
        let avl = AvlTreeData {
            digest: vec![0x01; 33],
            insert_allowed: true,
            update_allowed: true,
            remove_allowed: true,
            key_length: 32,
            value_length_opt: Some(256),
        };
        roundtrip_constant(&tpe, &SigmaValue::AvlTree(avl));
    }

    #[test]
    fn constant_roundtrip_bigint() {
        let tpe = SigmaType::SBigInt;
        let big = BigInt::parse_bytes(b"-99999999999999999999", 10).unwrap();
        roundtrip_constant(&tpe, &SigmaValue::BigInt(big));
    }

    #[test]
    fn constant_roundtrip_coll_boolean() {
        let tpe = SigmaType::coll(SigmaType::SBoolean);
        let val = SigmaValue::Coll(CollValue::BoolBits(vec![true, false, true]));
        roundtrip_constant(&tpe, &val);
    }

    // ----- oracle parity (golden byte tests for specific encodings) -----

    /// SString values with ill-formed UTF-8 must decode like the Scala node's
    /// `new String(bytes, UTF_8)` (CoreDataSerializer.scala:104-110) — lossy,
    /// not a strict `from_utf8` reject. The decoded value is EQ-compared at
    /// eval, so it must match the JVM codepoint for codepoint. Expected
    /// strings are the JVM (Corretto 17) decode of each byte sequence; the
    /// surrogate case `ed a0 80` is the JVM/Rust-lossy divergence (1 vs 3
    /// U+FFFD) that pins why `jvm_utf8::decode` is required here.
    #[test]
    fn sstring_value_illformed_utf8_decodes_like_jvm() {
        for (name_bytes, expected) in [
            (vec![0xffu8], "\u{FFFD}"),
            (vec![0xed, 0xa0, 0x80], "\u{FFFD}"),
            (vec![0xc0, 0x80], "\u{FFFD}\u{FFFD}"),
            (vec![0x61, 0xff, 0x62], "a\u{FFFD}b"),
        ] {
            let mut w = VlqWriter::new();
            w.put_u32(name_bytes.len() as u32);
            w.put_bytes(&name_bytes);
            let data = w.result();
            let mut r = VlqReader::new(&data);
            let v = read_value(&mut r, &SigmaType::SString)
                .unwrap_or_else(|e| panic!("expected lossy accept for {name_bytes:?}, got {e:?}"));
            assert_eq!(
                v,
                SigmaValue::Str(expected.to_string()),
                "for {name_bytes:?}"
            );
        }
    }

    #[test]
    fn golden_boolean_bytes() {
        let mut w = VlqWriter::new();
        write_value(&mut w, &SigmaType::SBoolean, &SigmaValue::Boolean(true)).unwrap();
        assert_eq!(w.result(), [0x01]);

        let mut w = VlqWriter::new();
        write_value(&mut w, &SigmaType::SBoolean, &SigmaValue::Boolean(false)).unwrap();
        assert_eq!(w.result(), [0x00]);
    }

    #[test]
    fn golden_byte_value() {
        let mut w = VlqWriter::new();
        write_value(&mut w, &SigmaType::SByte, &SigmaValue::Byte(-1)).unwrap();
        assert_eq!(w.result(), [0xFF]); // -1 as u8
    }

    /// An `SHeader` value keeps the exact slice it was read from (Scala's
    /// `ErgoHeader.bytes`), alone and as a `Coll[Header]` item, and its id is
    /// that slice's Blake2b256. The write is unchanged: it emits the fields in
    /// sigma-state's form, so a v1 `d` received as `01 00` (zero in one byte)
    /// or with a leading zero byte comes back canonical.
    #[test]
    fn sheader_value_keeps_its_received_slice() {
        use crate::autolykos::AutolykosSolution;
        use crate::header::Header;
        use ergo_primitives::digest::{blake2b256, ADDigest, Digest32, ModifierId};

        let header = |d: Vec<u8>| Header {
            version: 1,
            parent_id: ModifierId::from_bytes([0x01; 32]),
            ad_proofs_root: Digest32::from_bytes([0x02; 32]),
            transactions_root: Digest32::from_bytes([0x03; 32]),
            state_root: ADDigest::from_bytes([0x04; 33]),
            timestamp: 1_672_531_200_000,
            extension_root: Digest32::from_bytes([0x05; 32]),
            n_bits: 0x1a01_7660,
            height: 100_000,
            votes: [0, 0, 0],
            unparsed_bytes: Vec::new(),
            solution: AutolykosSolution::V1 {
                pk: GroupElement::from_bytes(SECP256K1_GENERATOR),
                w: GroupElement::from_bytes(SECP256K1_GENERATOR),
                nonce: [0xBB; 8],
                d,
            },
        };
        let write = |h: &Header| {
            let mut w = VlqWriter::new();
            write_value(
                &mut w,
                &SigmaType::SHeader,
                &SigmaValue::Header(Box::new(h.clone()), ([0; 32]).into(), None),
            )
            .unwrap();
            w.result()
        };
        // Everything up to the d length byte, then the received d.
        let with_d = |canonical: &[u8], d_len: usize, received_d: &[u8]| {
            let mut bytes = canonical[..canonical.len() - 1 - d_len].to_vec();
            bytes.push(received_d.len() as u8);
            bytes.extend_from_slice(received_d);
            bytes
        };
        let max = [&[0x7f][..], &[0xff; 31]].concat();
        let zero = write(&header(Vec::new()));
        let top = write(&header(max.clone()));
        let cases = [
            (zero.clone(), zero.clone()),
            (with_d(&zero, 0, &[0x00]), zero.clone()),
            (with_d(&top, 32, &[&[0x00][..], &max].concat()), top.clone()),
        ];
        for (received, canonical) in &cases {
            let mut r = VlqReader::new(received);
            let value = read_value(&mut r, &SigmaType::SHeader).unwrap();
            assert!(r.is_empty());
            let SigmaValue::Header(_, id, Some(slice)) = &value else {
                panic!("expected a header with its slice, got {value:?}");
            };
            assert_eq!(&slice[..], &received[..]);
            assert_eq!(*id, (*blake2b256(received).as_bytes()).into());
            let mut w = VlqWriter::new();
            write_value(&mut w, &SigmaType::SHeader, &value).unwrap();
            assert_eq!(&w.result(), canonical);
        }

        let mut coll = vec![cases.len() as u8];
        for (received, _) in &cases {
            coll.extend_from_slice(received);
        }
        let mut r = VlqReader::new(&coll);
        let value = read_value(&mut r, &SigmaType::coll(SigmaType::SHeader)).unwrap();
        assert!(r.is_empty());
        let SigmaValue::Coll(CollValue::Values(items)) = value else {
            panic!("expected a Coll of values, got {value:?}");
        };
        assert_eq!(items.len(), cases.len());
        for (item, (received, _)) in items.iter().zip(&cases) {
            let SigmaValue::Header(_, _, Some(slice)) = item else {
                panic!("expected a header with its slice, got {item:?}");
            };
            assert_eq!(&slice[..], &received[..]);
        }
    }
}
