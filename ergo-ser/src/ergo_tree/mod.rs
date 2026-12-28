//! ErgoTree wire codec.
//!
//! Split by concern (deserialization dominates; writing is trivial):
//!
//! * `mod.rs` — the [`ErgoTree`] struct, [`write_ergo_tree`] /
//!   `write_ergo_tree_body`, and the header/limit constants shared by the
//!   submodules.
//! * `gates.rs` — consensus reject-gate functions the box-script readers
//!   apply after the lenient parse.
//! * `root_type.rs` — the rule-1001 definite non-SigmaProp judgment.
//! * `type_infer.rs` — exact static typing for embedded substitution.
//! * `read.rs` — [`read_ergo_tree`] and the soft-fork wrap machinery
//!   (one continuous decision tree mirroring Scala's `deserializeErgoTree`).
//! * `hash.rs` — indexer-facing tree-hash / template-hash utilities.

use std::sync::Arc;

use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;

use crate::error::WriteError;
use crate::opcode::{self, Body};
use crate::sigma_type::SigmaType;
use crate::sigma_value::{write_constant_versioned, SigmaValue};

mod gates;
mod hash;
mod read;
pub(crate) mod root_type;
impl ErgoTree {
    /// Total size of the static types of the body's nodes, each written out in
    /// full at every place it occurs. Saturates.
    pub fn written_type_size(&self) -> u64 {
        // A body without bindings has no type a later node could repeat.
        if !matches!(&self.body, crate::opcode::Expr::Op(_)) {
            return 1;
        }
        let mut types = std::collections::HashMap::new();
        record_evaluation_node_types(
            &self.body,
            &self.constants,
            &Default::default(),
            &Default::default(),
            &mut types,
        );
        types
            .values()
            .fold(0u64, |sum, tpe| sum.saturating_add(tpe.written_size()))
    }

    /// Items without data in the constants of the script
    /// ([`SigmaValue::dataless_items`]). Saturates.
    pub fn dataless_items(&self) -> u64 {
        let inline = crate::opcode::preorder(&self.body).map(|(_, node)| match node {
            crate::opcode::Expr::Const { val, .. } => val.dataless_items(),
            _ => 0,
        });
        self.constants
            .iter()
            .map(|(_, val)| val.dataless_items())
            .chain(inline)
            .fold(0, u64::saturating_add)
    }
}

#[cfg(test)]
mod tests;
pub(crate) mod type_infer;

pub(crate) use gates::check_tree_version_value_supported;
pub use gates::{
    check_header_size_bit, check_resolvable_methods, check_sigma_prop_root,
    check_tree_version_supported,
};
pub use hash::{
    template_bytes, template_hash, template_hash_from_bytes, tree_hash_from_bytes,
    TemplateHashError, TreeHashError,
};
pub use read::{read_ergo_tree, read_ergo_tree_with_activated_version};
pub(crate) use read::{read_ergo_tree_tracking_wrap, unread_tree};
pub use root_type::determinable_root_type_of;
pub use type_infer::{
    exact_type_of, node_key, record_evaluation_node_types, record_node_types, substitution_type_of,
};

const VERSION_MASK: u8 = 0x07;
pub(crate) const SIZE_FLAG: u8 = 0x08;
const CONSTANT_SEGREGATION_FLAG: u8 = 0x10;
pub(crate) const RESERVED_HEADER_MASK: u8 = 0xE0;

/// Soft initial reservation cap for an ErgoTree's segregated constants.
/// The reference count is `getUInt().toInt`: Rust reads its wrapped signed
/// value with `get_uint_to_i32`, then enforces the reader array-size gate. A
/// large accepted count must not reserve the entire list before the first
/// constant is decoded. Growth on `push` preserves wire acceptance; this is
/// only an allocation policy, not a count limit.
const CONSTANTS_VEC_SOFT_CAP: usize = 4096;

/// Scala `SigmaSerializer.MaxPropositionSize` (`SigmaConstants.MaxPropositionBytes`
/// = 4096). `deserializeErgoTree` bounds the body parse by this position limit,
/// and that of a tree with a declared size by the size as well if it is less.
pub(crate) const MAX_PROPOSITION_BYTES: usize = 4096;

/// The segregated constants of a tree kept unparsed, as the parser leaves
/// them on the reader ([`ergo_primitives::reader::UnrestoredConstantStore`]).
pub(crate) type StoredConstants = Vec<(SigmaType, SigmaValue)>;

/// The constants a reader's store holds where the parser can name them: a
/// store a script left behind, or one the parser named while reading a box
/// value inside a script body. Empty for no store or an unnamed own store.
pub(crate) fn stored_constants(
    store: Option<&ergo_primitives::reader::ConstantStore>,
) -> &[(SigmaType, SigmaValue)] {
    match store {
        Some(ergo_primitives::reader::ConstantStore::Unrestored(store)) => {
            store.get::<StoredConstants>().map_or(&[], Vec::as_slice)
        }
        _ => &[],
    }
}

/// Parsed ErgoTree: header byte + optional constants table + parsed
/// body expression.
///
/// The `version` / `has_size` / `constant_segregation` triple and
/// `reserved_header_bits` decompose the on-wire header byte:
/// `header = (version & 0x07) | (has_size ? 0x08 : 0) | (cseg ? 0x10 : 0)
///         | reserved_header_bits`.
#[derive(Debug, Clone, PartialEq)]
pub struct ErgoTree {
    /// ErgoTree layout version (low 3 bits of the header byte).
    pub version: u8,
    /// `true` when the header carries a VLQ-`u32` size field that
    /// length-prefixes the body — required for the soft-fork-friendly
    /// path that lets unknown bodies round-trip verbatim.
    pub has_size: bool,
    /// `true` when constants are pulled out into a separate table
    /// referenced by `ConstPlaceholder` opcodes inside the body.
    pub constant_segregation: bool,
    /// Header bits `0xE0`. They carry no meaning, but Scala keeps the whole
    /// header byte and writes it back, so they must round-trip.
    pub reserved_header_bits: u8,
    /// Whether reading the tree met a deserialize node; see [`HasDeserialize`].
    pub has_deserialize: HasDeserialize,
    /// Types the read gave variables and placeholders of the body that the
    /// body alone does not determine; see [`ReadTypes`].
    pub read_types: ReadTypes,
    /// Constants table — only populated when `constant_segregation` is set.
    pub constants: Vec<(SigmaType, SigmaValue)>,
    /// Root body expression.
    pub body: Body,
}

/// Scala's `ErgoTree.hasDeserialize` as the reader left it: the reader's
/// `wasDeserialize` flag once the body was read. Every `DeserializeContext` or
/// `DeserializeRegister` node read on the reader sets the flag, including one
/// in the registers of a box value in the body, and a box script in the body
/// that is kept unparsed does not put the flag back, so the flag can disagree
/// with the nodes the body holds. Unknown (`None`) for a tree built in memory
/// or kept unparsed, where Scala looks at the root instead. It is not part of
/// the tree's value: trees compare equal whatever it holds.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/ErgoTree.scala#L136-L149>
#[derive(Debug, Clone, Copy, Default)]
pub struct HasDeserialize(Option<bool>);

impl HasDeserialize {
    /// The flag a read of the tree left.
    pub const fn read(value: bool) -> Self {
        Self(Some(value))
    }

    /// The flag the read left, or `None` for a tree that was not read.
    pub const fn get(self) -> Option<bool> {
        self.0
    }
}

impl PartialEq for HasDeserialize {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// The types a read of the tree gave the `ValUse` and `ConstantPlaceholder`
/// nodes of its body where a typer over the parsed body cannot reproduce
/// them, by the node's [`preorder`](crate::opcode::preorder) id. sigma-state
/// keeps the type each such node was read with (`ValUse.tpe`,
/// `ConstantPlaceholder.tpe`), and the type checks of evaluation use it:
///
/// - A placeholder read after a box value takes its type from the constants
///   installed at that point, which a box script kept unparsed can leave
///   installed in place of the tree's own.
/// - A variable takes the type of the latest binding of its id on the
///   reader, which a box value's scripts can rebind.
///
/// Empty for a tree built in memory, and where the read met neither case.
/// Not part of the tree's value: trees compare equal whatever it holds.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ConstantPlaceholderSerializer.scala#L15-L25>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValUseSerializer.scala#L14-L18>
#[derive(Debug, Clone, Default)]
pub struct ReadTypes(Option<Arc<[(u64, SigmaType)]>>);

impl ReadTypes {
    pub(crate) fn new(types: Vec<(u64, SigmaType)>) -> Self {
        Self((!types.is_empty()).then(|| types.into()))
    }

    /// The recorded types, by ascending preorder id.
    pub fn get(&self) -> &[(u64, SigmaType)] {
        self.0.as_deref().unwrap_or_default()
    }
}

impl PartialEq for ReadTypes {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// Serialize an ErgoTree to bytes.
pub fn write_ergo_tree(w: &mut VlqWriter, tree: &ErgoTree) -> Result<(), WriteError> {
    // A soft-fork-wrapped (unparsed) tree re-emits its preserved original bytes
    // verbatim — header + size + body, byte-identical to the wire form — exactly
    // as Scala re-serializes an `UnparsedErgoTree` from its kept `propositionBytes`.
    //
    // Refuse propositionBytes that are not self-delimiting on re-parse (empty
    // `numBytes == 0` regions, or mid-VLQ truncations from negative declared
    // size). Emitting those makes the next decode fail with `UnexpectedEnd`.
    // Callers / difftest treat this as `WriteRejected`, not a codec Bug.
    // Box writers do NOT go through this path for Unparsed trees — they emit
    // preserved `ergo_tree_bytes` verbatim for Scala id-parity.
    if let crate::opcode::Expr::Unparsed(raw) = &tree.body {
        if !unparsed_proposition_bytes_self_delimiting(&raw.bytes) {
            return Err(WriteError::InvalidData(
                "UnparsedErgoTree propositionBytes are not self-delimiting on re-parse".into(),
            ));
        }
        w.put_bytes(&raw.bytes);
        return Ok(());
    }
    let header = (tree.version & VERSION_MASK)
        | if tree.has_size { SIZE_FLAG } else { 0 }
        | if tree.constant_segregation {
            CONSTANT_SEGREGATION_FLAG
        } else {
            0
        }
        | (tree.reserved_header_bits & RESERVED_HEADER_MASK);
    w.put_u8(header);

    if tree.has_size {
        let mut inner = VlqWriter::new();
        write_ergo_tree_body(&mut inner, tree)?;
        let inner_bytes = inner.result();
        w.put_u32(inner_bytes.len() as u32);
        w.put_bytes(&inner_bytes);
    } else {
        write_ergo_tree_body(w, tree)?;
    }
    Ok(())
}

/// `true` when `raw` re-parses as an ErgoTree that consumes every byte.
/// Empty slices and mid-VLQ truncations return `false`.
fn unparsed_proposition_bytes_self_delimiting(raw: &[u8]) -> bool {
    if raw.is_empty() {
        return false;
    }
    let mut r = ergo_primitives::reader::VlqReader::new(raw);
    match read_ergo_tree(&mut r) {
        Ok(_) => r.is_empty(),
        Err(_) => false,
    }
}

fn write_ergo_tree_body(w: &mut VlqWriter, tree: &ErgoTree) -> Result<(), WriteError> {
    if tree.constant_segregation {
        w.put_u32(tree.constants.len() as u32);
        for (tpe, val) in &tree.constants {
            write_constant_versioned(w, tpe, val, tree.version)?;
        }
    }
    opcode::write_expr_versioned(w, &tree.body, tree.version)?;
    Ok(())
}

/// Maximum ErgoTree version we can fully parse and evaluate.
/// Trees with higher versions are accepted without body parsing (soft-fork).
/// Matches Scala's VersionContext.MaxSupportedScriptVersion = 3.
const MAX_SUPPORTED_TREE_VERSION: u8 = 3;

/// Scala `VersionContext._defaultContext.activatedVersion` (`VersionContext.scala:58`):
/// the activated script version every parse runs under when no
/// `VersionContext.withVersions` scope is active. The reference parses stored
/// boxes and the transactions of every pre-6.0 block section (header version
/// < 4) under this default, so it is what a [`VlqReader`] without an explicit
/// [`activated_script_version`](VlqReader::activated_script_version) means.
pub const DEFAULT_ACTIVATED_SCRIPT_VERSION: u8 = 1;

/// Scala `VersionContext.JitActivationVersion` (`VersionContext.scala:51`): the
/// activated script version from which `VersionContext` starts requiring
/// `ergoTreeVersion <= activatedVersion` (the check "added in 5.0").
pub const JIT_ACTIVATION_VERSION: u8 = 2;

/// The activated script version a reader's parse runs under: the explicit
/// [`VlqReader::activated_script_version`] when a caller scoped one, else Scala's
/// default context ([`DEFAULT_ACTIVATED_SCRIPT_VERSION`]).
pub fn reader_activated_script_version(r: &VlqReader) -> u8 {
    r.activated_script_version()
        .unwrap_or(DEFAULT_ACTIVATED_SCRIPT_VERSION)
}
