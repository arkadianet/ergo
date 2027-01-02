//! Static node types for the reference's runtime `Value.checkType` calls.
//!
//! Scala keeps a `tpe` on every ErgoTree node and, at fixed evaluation sites
//! (ValUse, BlockValue items and result, lambda argument and body, Tuple and
//! ConcreteCollection items, Fold zero, ByIndex and OptionGetOrElse defaults,
//! `==`/`!=` operands, If branches, `Coll.getOrElse`'s default), compares the
//! evaluated value's class with that type, failing the script on a mismatch.
//! Our IR carries no per-node type, so the types are computed once per
//! evaluated tree by the parse-order typer
//! ([`ergo_ser::ergo_tree::record_evaluation_node_types`]) and looked up by
//! node address.
//!
//! The table lives for one script evaluation (a [`Scope`] at the evaluation
//! root). Every tree it describes stays alive and unmoved for that time: the
//! evaluated tree is borrowed by the root call, including lambda bodies used
//! directly by collection operations. For closures that need an owned body
//! the table keeps one reference-counted copy with the original node types.
//! <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L251-L260>

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use ergo_ser::opcode::{Expr, IrNode};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;

use super::helpers::check_value_type;
use super::types::{EvalError, Value};

/// The opcode of a `ValUse`.
const VAL_USE: u8 = 0x72;

/// A lambda's parameters with their declared types, and its body.
pub(crate) type FuncParts = (Rc<[(u32, Option<SigmaType>)]>, Rc<Expr>);

#[derive(Default)]
struct Table {
    /// Node address -> static type, for every node the typer determines.
    types: HashMap<usize, SigmaType>,
    in_loop: bool,
    /// Original lambda body address -> the lambda's stable per-evaluation
    /// copy.
    funcs: HashMap<usize, FuncParts>,
    /// Addresses of substituted runtime-deserialized expressions.
    fresh_roots: HashSet<usize>,
    /// Node key -> the type the read gave the node, where the typer cannot
    /// derive it ([`ergo_ser::ergo_tree::ReadTypes`]).
    read_types: HashMap<usize, SigmaType>,
    /// See [`note_retyped`].
    retyped: bool,
    /// Nesting count of open scopes.
    depth: usize,
}

fn addr(expr: &Expr) -> usize {
    expr as *const Expr as usize
}

/// Record that `expr` is a substituted runtime-deserialized expression.
pub(crate) fn mark_fresh_root(expr: &Expr) {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            table.fresh_roots.insert(addr(expr));
        }
    });
}

/// Whether `expr` was recorded by [`mark_fresh_root`]; the record is removed.
pub(crate) fn take_fresh_root(expr: &Expr) -> bool {
    TABLE.with(|t| {
        t.borrow_mut()
            .as_mut()
            .is_some_and(|table| table.fresh_roots.remove(&addr(expr)))
    })
}

/// Record the types the read gave nodes of `body` ([`ReadTypes`]), for
/// [`annotate`]. `body` must stay alive and unmoved while they are used.
///
/// [`ReadTypes`]: ergo_ser::ergo_tree::ReadTypes
pub(crate) fn note_read_types(body: &Expr, read: &ergo_ser::ergo_tree::ReadTypes) {
    let read = read.get();
    if read.is_empty() {
        return;
    }
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            let mut read = read.iter().peekable();
            for (id, node) in ergo_ser::opcode::preorder(body) {
                let Some((_, tpe)) = read.next_if(|(read_id, _)| *read_id == id) else {
                    continue;
                };
                table
                    .read_types
                    .insert(ergo_ser::ergo_tree::node_key(node), tpe.clone());
                if read.peek().is_none() {
                    break;
                }
            }
        }
    });
}

/// Give the nodes of `copy` the read types of the same nodes of `original`,
/// where both are the same kind of node: a placeholder replaced by its
/// constant is typed by the constant, as in sigma-state's substitution.
pub(crate) fn copy_read_types(original: &Expr, copy: &Expr) {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            if table.read_types.is_empty() {
                return;
            }
            for ((_, o), (_, c)) in
                ergo_ser::opcode::preorder(original).zip(ergo_ser::opcode::preorder(copy))
            {
                if ergo_ser::opcode::node_opcode(o) != ergo_ser::opcode::node_opcode(c) {
                    continue;
                }
                if let Some(tpe) = table.read_types.get(&ergo_ser::ergo_tree::node_key(o)) {
                    let tpe = tpe.clone();
                    table
                        .read_types
                        .insert(ergo_ser::ergo_tree::node_key(c), tpe);
                }
            }
        }
    });
}

/// Give the variables of `copy`, which holds the `constants` of `original` in
/// place of the placeholders, the types they were read with, where the typer
/// cannot find them in the substituted tree.
///
/// `ValUse.tpe` is a field of the node, which a substitution leaves alone.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L982-L993>
pub(crate) fn keep_variable_types(
    original: &Expr,
    constants: &[(SigmaType, SigmaValue)],
    copy: &Expr,
) {
    let has_default = |e: &Expr| {
        matches!(
            e,
            Expr::Op(IrNode {
                payload: ergo_ser::opcode::Payload::DeserializeRegister {
                    default: Some(_),
                    ..
                },
                ..
            })
        )
    };
    if !constants.iter().any(|(tpe, _)| tpe.holds_box())
        && !ergo_ser::opcode::preorder(original).any(|(_, e)| has_default(e))
    {
        return;
    }
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            let mut types = HashMap::new();
            ergo_ser::ergo_tree::record_evaluation_node_types(
                original,
                constants,
                &HashSet::new(),
                &table.read_types,
                &mut types,
            );
            for ((_, o), (_, c)) in
                ergo_ser::opcode::preorder(original).zip(ergo_ser::opcode::preorder(copy))
            {
                if ergo_ser::opcode::node_opcode(o) != VAL_USE {
                    continue;
                }
                if let Some(tpe) = types.remove(&ergo_ser::ergo_tree::node_key(o)) {
                    table
                        .read_types
                        .insert(ergo_ser::ergo_tree::node_key(c), tpe);
                }
            }
        }
    });
}

/// Remove what is recorded for `expr` and its descendants, before they are
/// dropped: a node allocated later at the same address is another node.
pub(crate) fn forget_nodes(expr: &Expr) {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            if table.read_types.is_empty() && table.fresh_roots.is_empty() {
                return;
            }
            for (_, e) in ergo_ser::opcode::preorder(expr) {
                table.read_types.remove(&ergo_ser::ergo_tree::node_key(e));
                table.fresh_roots.remove(&addr(e));
            }
        }
    });
}

/// Remove and return the read type recorded for `expr` itself, before it is
/// moved (its descendants stay where they are).
pub(crate) fn take_read_type(expr: &Expr) -> Option<SigmaType> {
    TABLE.with(|t| {
        t.borrow_mut()
            .as_mut()?
            .read_types
            .remove(&ergo_ser::ergo_tree::node_key(expr))
    })
}

/// Record `tpe` as the read type of `expr` (one moved into place after
/// [`take_read_type`]).
pub(crate) fn put_read_type(expr: &Expr, tpe: Option<SigmaType>) {
    if let Some(tpe) = tpe {
        TABLE.with(|t| {
            if let Some(table) = t.borrow_mut().as_mut() {
                table
                    .read_types
                    .insert(ergo_ser::ergo_tree::node_key(expr), tpe);
            }
        });
    }
}

/// Record that a substitution changed the type of a node.
pub(crate) fn note_retyped() {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            table.retyped = true;
        }
    });
}

/// Whether [`note_retyped`] was called for the script being evaluated.
pub(crate) fn retyped() -> bool {
    TABLE.with(|t| t.borrow().as_ref().is_some_and(|table| table.retyped))
}

/// The type the read gave `node`, where one is recorded.
pub(crate) fn read_type(node: &IrNode) -> Option<SigmaType> {
    TABLE.with(|t| {
        let table = t.borrow();
        let key = node as *const IrNode as usize;
        table.as_ref()?.read_types.get(&key).cloned()
    })
}

/// Record `tpe` as the read type of `node`, unless the read recorded one.
pub(crate) fn keep_read_type(node: &IrNode, tpe: &SigmaType) {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            table
                .read_types
                .entry(node as *const IrNode as usize)
                .or_insert_with(|| tpe.clone());
        }
    });
}

type Recent = Option<(usize, SigmaType)>;
const RECENT_COUNT: usize = 32;
thread_local! {
    static RECENT: RefCell<[Recent; RECENT_COUNT]> =
        const { RefCell::new([const { None }; RECENT_COUNT]) };
    static TABLE: RefCell<Option<Table>> = const { RefCell::new(None) };
    // Reuse the ordinary script's type table allocation. No address or type
    // survives the outer scope, and a large tree cannot pin its table here.
    static SPARE_TYPES: Cell<Option<HashMap<usize, SigmaType>>> = const { Cell::new(None) };
}

/// Repeated invocations look up the same nodes. Keep a small set of
/// recent types once a loop actually repeats, until the next annotation or
/// the end of the evaluation. Copies made by func_parts only add new keys.
pub(crate) fn repeated_call() {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            table.in_loop = true;
        }
    });
}

impl Table {
    fn clear_recent(&mut self) {
        if self.in_loop {
            self.in_loop = false;
            RECENT.with(|recent| recent.borrow_mut().fill(None));
        }
    }
}

/// Keeps the type table alive for one evaluation. Nested scopes share it; the
/// outermost drop clears it.
pub(crate) struct Scope {
    /// Results of comparisons are kept as long as the evaluation.
    _comparisons: super::helpers::memo::Use,
}

impl Scope {
    pub(crate) fn enter() -> Self {
        TABLE.with(|t| {
            let mut t = t.borrow_mut();
            t.get_or_insert_with(|| {
                super::lowered::begin();
                Table {
                    types: SPARE_TYPES.take().unwrap_or_default(),
                    ..Table::default()
                }
            })
            .depth += 1;
        });
        Scope {
            _comparisons: super::helpers::memo::Use::enter(),
        }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        // The table owns lambda body copies; drop them outside the borrow.
        let finished = TABLE.with(|t| {
            let mut t = t.borrow_mut();
            let done = match t.as_mut() {
                Some(table) => {
                    table.depth = table.depth.saturating_sub(1);
                    table.depth == 0
                }
                None => false,
            };
            if done {
                t.take()
            } else {
                None
            }
        });
        if let Some(mut table) = finished {
            table.clear_recent();
            super::lowered::end();
            if table.types.capacity() <= 512 {
                table.types.clear();
                SPARE_TYPES.set(Some(table.types));
            }
        }
    }
}

/// Apply the local script policy's bound, if one is in force on this thread,
/// to the types [`annotate`] recorded.
pub(crate) fn check_type_size_policy() -> Result<(), EvalError> {
    let Some(policy) = crate::policy::active() else {
        return Ok(());
    };
    let size = TABLE.with(|t| {
        t.borrow().as_ref().map_or(0, |table| {
            table
                .types
                .values()
                .fold(0u64, |sum, tpe| sum.saturating_add(tpe.written_size()))
        })
    });
    let max = policy.max_written_types;
    if size > max {
        return Err(EvalError::TypeSizePolicy { size, max });
    }
    Ok(())
}

/// Type every node of an evaluated tree. The recorded fresh roots (substituted
/// runtime-deserialized expressions) are typed as Scala typed them, each on
/// its own reader.
pub(crate) fn annotate(expr: &Expr, constants: &[(SigmaType, SigmaValue)]) {
    TABLE.with(|t| {
        if let Some(table) = t.borrow_mut().as_mut() {
            let fresh = std::mem::take(&mut table.fresh_roots);
            debug_assert!(
                {
                    let nodes: HashSet<_> = ergo_ser::opcode::preorder(expr)
                        .map(|(_, e)| addr(e))
                        .collect();
                    fresh.is_subset(&nodes)
                },
                "a script read at run time that is no part of the tree"
            );
            table.clear_recent();
            ergo_ser::ergo_tree::record_evaluation_node_types(
                expr,
                constants,
                &fresh,
                &table.read_types,
                &mut table.types,
            );
        }
    });
}

/// The static type of `expr`, when the typer determined it.
pub(crate) fn node_type(expr: &Expr) -> Option<SigmaType> {
    with_node_type(expr, SigmaType::clone)
}

/// Inspect a recorded type in place. The callback must not look up another
/// type or evaluate another expression while the cache is borrowed.
pub(crate) fn with_node_type<R>(expr: &Expr, f: impl FnOnce(&SigmaType) -> R) -> Option<R> {
    lookup(ergo_ser::ergo_tree::node_key(expr), f)
}

/// The static type of an operation node.
pub(crate) fn op_type(node: &IrNode) -> Option<SigmaType> {
    lookup(node as *const IrNode as usize, SigmaType::clone)
}

fn lookup<R>(key: usize, f: impl FnOnce(&SigmaType) -> R) -> Option<R> {
    TABLE.with(|t| {
        let t = t.borrow();
        let table = t.as_ref()?;
        if !table.in_loop {
            return table.types.get(&key).map(f);
        }
        RECENT.with(|recent| {
            let mut recent = recent.borrow_mut();
            // Mix two parts of the aligned address. A collision only
            // replaces the entry after the full key has been checked.
            let slot = &mut recent[((key >> 4) ^ (key >> 10)) % RECENT_COUNT];
            if let Some((address, ty)) = slot {
                if *address == key {
                    return Some(f(ty));
                }
            }
            let ty = table.types.get(&key)?;
            *slot = Some((key, ty.clone()));
            Some(f(ty))
        })
    })
}

/// The parameters and body of a lambda for its closures: one copy per
/// evaluation, the body carrying the original nodes' static types.
pub(crate) fn func_parts(args: &[(u32, Option<SigmaType>)], body: &Expr) -> FuncParts {
    let key = addr(body);
    TABLE.with(|t| {
        let mut t = t.borrow_mut();
        let Some(table) = t.as_mut() else {
            return (args.into(), Rc::new(body.clone()));
        };
        if let Some(copy) = table.funcs.get(&key) {
            return copy.clone();
        }
        let copy = Rc::new(body.clone());
        for ((_, original), (_, copied)) in
            ergo_ser::opcode::preorder(body).zip(ergo_ser::opcode::preorder(&copy))
        {
            let key = ergo_ser::ergo_tree::node_key(original);
            if let Some(tpe) = table.types.get(&key).cloned() {
                table
                    .types
                    .insert(ergo_ser::ergo_tree::node_key(copied), tpe);
            }
        }
        let parts: FuncParts = (args.into(), copy);
        table.funcs.insert(key, parts.clone());
        parts
    })
}

/// Scala `Value.checkType(node, value)`. A node whose type is unknown is not
/// checked. The recorded table is the precise typer's, where `SAny` is the
/// reference's own `Any` (an item of a non-pair tuple), and the reference's
/// check throws for it whatever the value.
pub(crate) fn check_node(expr: &Expr, value: &Value, v3_tree: bool) -> Result<(), EvalError> {
    check_typed(ergo_ser::ergo_tree::node_key(expr), value, v3_tree)
}

/// [`check_node`] for an operation node.
pub(crate) fn check_op(node: &IrNode, value: &Value, v3_tree: bool) -> Result<(), EvalError> {
    check_typed(node as *const IrNode as usize, value, v3_tree)
}

fn check_typed(key: usize, value: &Value, v3_tree: bool) -> Result<(), EvalError> {
    lookup(key, |tpe| check_value_type(tpe, value, v3_tree)).unwrap_or(Ok(()))
}
