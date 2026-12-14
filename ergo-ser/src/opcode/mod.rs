//! ErgoTree opcode dispatch: types and dispatch tables, plus matching
//! reader and writer. Split into three submodules so each piece can be
//! audited in isolation:
//!
//! * `types` — the [`Expr`] / [`IrNode`] / [`Payload`] AST nodes, the
//!   private `ArgPattern` enum, and the `opcode_pattern` / [`opcode_name`]
//!   dispatch tables that both reader and writer consume.
//! * `parse` — [`parse_body`] / [`parse_expr`]: bytes → AST.
//! * `write` — [`write_body`] / [`write_expr`]: AST → bytes.
//!
//! `parse` and `write` share `types` but do not depend on each other —
//! the dispatch table is the consensus contract; the read and write
//! sides each consume it independently.

mod constructor;
mod parse;
mod types;
mod walk;
mod write;

#[cfg(test)]
mod tests;

pub use constructor::{
    check_rebuilt_constructor, ConstructorError, ConstructorType, ConstructorTypes,
};
pub use parse::{parse_body, parse_body_for_substitution, parse_expr};
pub use types::{
    find_unresolved_v5_method, find_v3_only_method, is_known_method, is_v3_only_method,
    is_v5_method, is_v6_method, method_explicit_type_args_count, opcode_name, Body, Expr, IrNode,
    Payload, UnparsedErgoTree,
};
pub use walk::{children, node_opcode, preorder};
#[cfg(feature = "difftest")]
pub(crate) use write::generic_relation2_operands;
#[cfg(feature = "difftest")]
pub use write::with_generic_relation2_operands;
pub use write::{
    boolean_leaf, concrete_bool_collection, is_relation2, relation2_bool_pair, serializable_expr,
    write_body, write_expr, write_expr_segregating, write_expr_versioned, written_opcode,
    ConstantSink,
};

pub(crate) use parse::{
    parse_body_with_constants, parse_value_expr, BoundTypes, ParsedRoot, ValueTypes,
};
pub(crate) use types::{check_array_length, MAX_EXPR_DEPTH};
