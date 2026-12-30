//! Comparison-only Scala parity views. Never feed these views to a codec.
use ergo_primitives::{
    reader::{ReadError, VlqReader},
    writer::VlqWriter,
};
use ergo_ser::{
    ad_proofs::ADProofs,
    autolykos::AutolykosSolution,
    block_transactions::BlockTransactions,
    ergo_box::{ErgoBox, ErgoBoxCandidate},
    ergo_tree::ErgoTree,
    extension::Extension,
    header::Header,
    input::{ContextExtension, Input, SpendingProof, UnsignedInput},
    opcode::{Expr, IrNode, Payload},
    popow_header::PoPowHeader,
    popow_proof::NipopowProof,
    register::{AdditionalRegisters, RegisterValue},
    sigma_type::SigmaType,
    sigma_value::{CollValue, SigmaValue},
    token::Token,
    transaction::{Transaction, UnsignedTransaction},
};

/// An SHeader value read from the wire: its fields, its id, and the received
/// slice it keeps.
pub(super) type HeaderValue<'a> = (&'a Header, [u8; 32], Option<&'a [u8]>);

pub(super) trait ParityNormalize {
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq;

    /// Standalone trees and box candidates start a 4096-byte reader window.
    /// Compact type descriptors can expand beyond it, including in Scala.
    fn wire_position_limit(&self) -> Option<usize> {
        None
    }

    fn is_position_limit_wrap(&self, _bytes: &[u8]) -> bool {
        false
    }

    /// Whether an output this value holds is written past its size window.
    fn has_box_past_window(&self) -> bool {
        false
    }

    /// Whether a type this value holds, nested box scripts and registers
    /// included, is written with more nested reads than the 8 a reader makes:
    /// a compact descriptor names two layers in one.
    fn has_type_depth_expansion(&self) -> bool {
        false
    }

    /// A node at the deepest expression level reads one level deeper once
    /// written: a Boolean leaf, or a pre-v3 constant under a builder Upcast.
    /// The value is taken to be read at reader level `floor`.
    fn has_depth_expanding_write(&self, _floor: usize) -> bool {
        false
    }

    fn header_values(&self) -> Vec<HeaderValue<'_>> {
        Vec::new()
    }

    // Box readers cache a canonical tree serialization, so containing
    // boxes/transactions/blocks must also follow its one-level cast stripping.
    fn has_pending_upcast_strip(&self) -> bool {
        false
    }
}

macro_rules! unchanged {
    ($($ty:ty),* $(,)?) => {$ (
        impl ParityNormalize for $ty {
            fn parity_normalized(&self, _after_write: bool) -> impl PartialEq { self.clone() }
        }
    )*};
}
unchanged!(u8, u32, ADProofs, Token, Extension);

/// The Autolykos v1 `d` a writer puts: the node writes BouncyCastle's form
/// (zero as one `0x00` byte), the SHeader value writer sigma-state's (zero as
/// an empty field), and both drop leading zero bytes. Received `d` bytes are
/// kept as read, so a re-read of written bytes sees this form.
fn written_solution(
    solution: &AutolykosSolution,
    after_write: bool,
    form: fn(&[u8]) -> &[u8],
) -> AutolykosSolution {
    let mut solution = solution.clone();
    if let (true, AutolykosSolution::V1 { d, .. }) = (after_write, &mut solution) {
        *d = form(d).to_vec();
    }
    solution
}

fn written_header(header: &Header, after_write: bool, form: fn(&[u8]) -> &[u8]) -> Header {
    Header {
        solution: written_solution(&header.solution, after_write, form),
        ..header.clone()
    }
}

fn node_written_header(header: &Header, after_write: bool) -> Header {
    written_header(
        header,
        after_write,
        ergo_ser::autolykos::node_pow_distance_bytes,
    )
}

fn node_written_popow_header(header: &PoPowHeader, after_write: bool) -> PoPowHeader {
    PoPowHeader {
        header: node_written_header(&header.header, after_write),
        ..header.clone()
    }
}

impl ParityNormalize for AutolykosSolution {
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        written_solution(
            self,
            after_write,
            ergo_ser::autolykos::node_pow_distance_bytes,
        )
    }
}

impl ParityNormalize for Header {
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        node_written_header(self, after_write)
    }
}

impl ParityNormalize for PoPowHeader {
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        node_written_popow_header(self, after_write)
    }
}

impl ParityNormalize for NipopowProof {
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        NipopowProof {
            prefix: self
                .prefix
                .iter()
                .map(|h| node_written_popow_header(h, after_write))
                .collect(),
            suffix_head: node_written_popow_header(&self.suffix_head, after_write),
            suffix_tail: self
                .suffix_tail
                .iter()
                .map(|h| node_written_header(h, after_write))
                .collect(),
            ..self.clone()
        }
    }
}

// Diagnostics only: use the actual type writer and reader, so the exception
// requires an existing parsed type whose canonical bytes exceed the JVM limit.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/serialization/TypeSerializer.scala#L134-L137
impl ParityNormalize for SigmaType {
    fn parity_normalized(&self, _after_write: bool) -> impl PartialEq {
        self.clone()
    }
    fn has_type_depth_expansion(&self) -> bool {
        let mut w = VlqWriter::new();
        if ergo_ser::sigma_type::write_type(&mut w, self).is_err() {
            return false;
        }
        let bytes = w.result();
        let mut r = VlqReader::new(&bytes);
        r.set_ergo_tree_version(Some(3));
        matches!(
            ergo_ser::sigma_type::read_type(&mut r),
            Err(ReadError::DepthLimitExceeded { max: 8 })
        )
    }
}

fn expr_has_type_depth_expansion(expr: &Expr) -> bool {
    for (_, node) in ergo_ser::opcode::preorder(expr) {
        let found = match node {
            Expr::Const { tpe, val } => {
                tpe.has_type_depth_expansion() || val.has_type_depth_expansion()
            }
            Expr::Op(IrNode { payload, .. }) => match payload {
                Payload::TaggedVar { tpe, .. } => {
                    tpe.as_ref().is_some_and(|x| x.has_type_depth_expansion())
                }
                Payload::ExtractRegisterAs { tpe, .. }
                | Payload::GetVar { tpe, .. }
                | Payload::DeserializeContext { tpe, .. }
                | Payload::DeserializeRegister { tpe, .. }
                | Payload::NoneValue { tpe }
                | Payload::NumericCast { tpe, .. } => tpe.has_type_depth_expansion(),
                Payload::ConcreteCollection { elem_type, .. } => {
                    elem_type.has_type_depth_expansion()
                }
                Payload::MethodCall { type_args, .. } => type_args.has_type_depth_expansion(),
                Payload::FuncValue { args, .. } => args
                    .iter()
                    .any(|(_, t)| t.as_ref().is_some_and(|x| x.has_type_depth_expansion())),
                Payload::FunDef { tpe_args, .. } => tpe_args.has_type_depth_expansion(),
                _ => false,
            },
            Expr::Unparsed(_) => false,
        };
        if found {
            return true;
        }
    }
    false
}

impl<A: ParityNormalize, B: ParityNormalize> ParityNormalize for (A, B) {
    fn has_type_depth_expansion(&self) -> bool {
        self.0.has_type_depth_expansion() || self.1.has_type_depth_expansion()
    }
    fn has_pending_upcast_strip(&self) -> bool {
        self.0.has_pending_upcast_strip() || self.1.has_pending_upcast_strip()
    }
    fn has_depth_expanding_write(&self, floor: usize) -> bool {
        self.0.has_depth_expanding_write(floor) || self.1.has_depth_expanding_write(floor)
    }
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        (
            self.0.parity_normalized(after_write),
            self.1.parity_normalized(after_write),
        )
    }
    fn header_values(&self) -> Vec<HeaderValue<'_>> {
        let mut headers = self.0.header_values();
        headers.extend(self.1.header_values());
        headers
    }
}
impl<T: ParityNormalize> ParityNormalize for Vec<T> {
    fn has_type_depth_expansion(&self) -> bool {
        self.iter().any(|x| x.has_type_depth_expansion())
    }
    fn has_pending_upcast_strip(&self) -> bool {
        self.iter().any(ParityNormalize::has_pending_upcast_strip)
    }
    fn has_depth_expanding_write(&self, floor: usize) -> bool {
        self.iter().any(|x| x.has_depth_expanding_write(floor))
    }
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        self.iter()
            .map(|v| v.parity_normalized(after_write))
            .collect::<Vec<_>>()
    }
    fn header_values(&self) -> Vec<HeaderValue<'_>> {
        self.iter()
            .flat_map(ParityNormalize::header_values)
            .collect()
    }
}

fn normalize_value(value: &mut SigmaValue, version: u8, after_write: bool) {
    match value {
        SigmaValue::Header(header, id, received) => {
            **header = written_header(
                header,
                after_write,
                ergo_ser::autolykos::sigma_pow_distance_bytes,
            );
            // The id and the retained slice it hashes are checked against
            // the wire separately (`header_ids_match_wire`).
            **id = [0; 32];
            *received = None;
        }
        SigmaValue::CanonicalBoxBytes {
            bytes,
            written: forms,
            ..
        } => {
            let (canonical_bytes, legacy_bytes) = (&forms.canonical_bytes, &forms.legacy_bytes);
            // The JVM structured writer canonicalizes the nested box while
            // its received identity remains cached until the next read.
            // Compare that one documented write effect, preserving all others.
            let canonical = if version < 3 {
                legacy_bytes.as_ref().unwrap_or(canonical_bytes)
            } else {
                canonical_bytes
            };
            let received = if after_write {
                canonical.as_ref().unwrap_or(bytes)
            } else {
                bytes
            };
            *value = SigmaValue::OpaqueBoxBytes(received.clone());
        }
        SigmaValue::Tuple(items) => {
            items
                .with_data_mut()
                .iter_mut()
                .for_each(|x| normalize_value(x, version, after_write));
        }
        SigmaValue::Coll(CollValue::Values(items))
        | SigmaValue::ConcreteCollection { items, .. } => {
            items
                .iter_mut()
                .for_each(|x| normalize_value(x, version, after_write));
        }
        SigmaValue::Opt(Some(inner)) => normalize_value(inner, version, after_write),
        SigmaValue::Unevaluated(expr) => {
            let types =
                OperandTypes::strip_and_type(expr, &[], version, after_write, &Default::default());
            normalize_expr(expr, version, after_write, &types)
        }
        _ => {}
    }
}
impl ParityNormalize for SigmaValue {
    /// Only the scripts of box values have casts the writer strips: it writes
    /// a register or extension value as a version 3 script does.
    fn has_pending_upcast_strip(&self) -> bool {
        match self {
            SigmaValue::CanonicalBoxBytes { bytes, .. } => {
                let mut r = VlqReader::new(bytes).with_activated_script_version(3);
                ergo_ser::ergo_box::read_accepted_ergo_box(&mut r)
                    .is_ok_and(|b| b.has_pending_upcast_strip())
            }
            SigmaValue::Opt(Some(inner)) => inner.has_pending_upcast_strip(),
            SigmaValue::Unevaluated(expr) => expr_boxes_have_pending_strip(expr),
            SigmaValue::Coll(_) | SigmaValue::Tuple(_) | SigmaValue::ConcreteCollection { .. } => {
                self.children().iter().any(|v| v.has_pending_upcast_strip())
            }
            _ => false,
        }
    }
    fn has_type_depth_expansion(&self) -> bool {
        match self {
            SigmaValue::OpaqueBoxBytes(bytes) | SigmaValue::CanonicalBoxBytes { bytes, .. } => {
                let mut r = VlqReader::new(bytes).with_activated_script_version(3);
                ergo_ser::ergo_box::read_ergo_box(&mut r)
                    .is_ok_and(|b| b.has_type_depth_expansion())
            }
            SigmaValue::Coll(_) | SigmaValue::Tuple(_) => self
                .children()
                .iter()
                .any(|item| item.has_type_depth_expansion()),
            SigmaValue::ConcreteCollection { elem_type, items } => {
                elem_type.has_type_depth_expansion() || items.has_type_depth_expansion()
            }
            SigmaValue::Opt(Some(inner)) => inner.has_type_depth_expansion(),
            SigmaValue::Unevaluated(expr) => expr_has_type_depth_expansion(expr),
            _ => false,
        }
    }
    /// A box in a standalone constant whose script, as the box is written,
    /// no longer reads within the limit at the box's level (see
    /// [`box_write_exceeds_depth`]). `write_constant` writes at version 3.
    fn has_depth_expanding_write(&self, floor: usize) -> bool {
        box_write_exceeds_depth(self, floor, 3)
    }
    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        let mut value = self.clone();
        normalize_value(&mut value, 3, after_write);
        value
    }
    fn header_values(&self) -> Vec<HeaderValue<'_>> {
        match self {
            SigmaValue::Header(header, id, received) => vec![(header, **id, received.as_deref())],
            SigmaValue::Coll(_) | SigmaValue::Tuple(_) | SigmaValue::ConcreteCollection { .. } => {
                self.children()
                    .iter()
                    .flat_map(|item| item.header_values())
                    .collect()
            }
            SigmaValue::Opt(Some(inner)) => inner.header_values(),
            _ => Vec::new(),
        }
    }
}

/// What the Upcast reinsertion below needs to type an operand as the parser does.
struct OperandTypes<'a> {
    constants: &'a [(SigmaType, SigmaValue)],
    /// The types the re-read gives the body's nodes, keyed by
    /// [`ergo_ser::ergo_tree::node_key`]: the evaluation typer over the body
    /// with the writer's casts stripped, so a `ValUse` has the type of its
    /// latest binding as written, also across a box value whose parse binds
    /// nothing. Built only where the reinsertion is modelled; the keys hold
    /// while the body is mutated in place.
    after_strip: std::collections::HashMap<usize, SigmaType>,
}

impl<'a> OperandTypes<'a> {
    /// Strip from `body`, in place, each cast the writer strips (before v3,
    /// after a write), and type the result as the re-read does.
    ///
    /// `read` holds the types the read gave variables and placeholders. One is
    /// taken only where the walk cannot type the node (after a box value whose
    /// nested parse may bind, as it shares the reader's bindings), and never
    /// for a variable whose binding lost a cast in this write: the re-read
    /// binds it to the type of what was written, not to the type it was read
    /// with.
    fn strip_and_type(
        body: &mut Expr,
        constants: &'a [(SigmaType, SigmaValue)],
        version: u8,
        after_write: bool,
        read: &ergo_ser::ergo_tree::ReadTypes,
    ) -> Self {
        let mut after_strip = std::collections::HashMap::new();
        if !(after_write && version < 3) {
            return Self {
                constants,
                after_strip,
            };
        }
        // Map the read types to nodes while the body is as read: their ids
        // count nodes in preorder, and the strip removes nodes. The nodes they
        // type are leaves the strip never moves, so their keys hold.
        let mut read_types = Vec::new();
        let mut ids = read.get().iter().peekable();
        for (id, node) in ergo_ser::opcode::preorder(body) {
            if let Some((_, tpe)) = ids.next_if(|(read_id, _)| *read_id == id) {
                let binding = match node {
                    Expr::Op(IrNode {
                        payload: Payload::ValUse { id, .. },
                        ..
                    }) => Some(*id),
                    _ => None,
                };
                read_types.push((ergo_ser::ergo_tree::node_key(node), binding, tpe.clone()));
            }
        }
        let mut rebound = std::collections::HashSet::new();
        strip_written_casts(body, &mut rebound);
        let no_fresh_roots = std::collections::HashSet::new();
        let mut derived = std::collections::HashMap::new();
        ergo_ser::ergo_tree::record_evaluation_node_types(
            body,
            constants,
            &no_fresh_roots,
            &std::collections::HashMap::new(),
            &mut derived,
        );
        let mut seeds: std::collections::HashMap<usize, SigmaType> = read_types
            .into_iter()
            .filter(|(key, binding, _)| {
                !derived.contains_key(key) && binding.is_none_or(|id| !rebound.contains(&id))
            })
            .map(|(key, _, tpe)| (key, tpe))
            .collect();
        // The re-read casts the narrower operand of an arithmetic node up, so
        // the node has the type of the wider one, and so do the variables
        // bound to it. Each round can type operands of the nodes above.
        loop {
            after_strip.clear();
            ergo_ser::ergo_tree::record_evaluation_node_types(
                body,
                constants,
                &no_fresh_roots,
                &seeds,
                &mut after_strip,
            );
            let mut changed = false;
            for (_, node) in ergo_ser::opcode::preorder(body) {
                let Some(tpe) = widened_arithmetic_type(node, &after_strip) else {
                    continue;
                };
                let key = ergo_ser::ergo_tree::node_key(node);
                if after_strip.get(&key) != Some(&tpe) {
                    // Never narrower than before, so the rounds end.
                    seeds.insert(key, tpe);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Self {
            constants,
            after_strip,
        }
    }
}

/// The writer's strip of a pre-v3 `Upcast` whose input is a constant, in
/// place. Each node is tested before descending: Scala strips one level per
/// pass, and collapsing chains to their fixed point would hide lost cast
/// targets or a writer that removes several levels in one pass. Collects in
/// `rebound` the ids of bindings whose right-hand side lost a cast that can
/// change its type; returns whether `expr` lost one. The cast on a `ByIndex`
/// index cannot: the type of `ByIndex` is its collection's item type.
fn strip_written_casts(expr: &mut Expr, rebound: &mut std::collections::HashSet<u32>) -> bool {
    let mut stripped = false;
    if let Expr::Op(IrNode {
        opcode: 0x7e,
        payload: Payload::NumericCast { input, .. },
    }) = expr
    {
        if matches!(input.as_ref(), Expr::Const { .. }) {
            *expr = *input.clone();
            stripped = true;
        }
    }
    let Expr::Op(node) = expr else {
        return stripped;
    };
    let binding = match &node.payload {
        Payload::ValDef { id, .. } | Payload::FunDef { id, .. } => Some(*id),
        _ => None,
    };
    // `children_mut` gives a `ByIndex` input, index and default, in order.
    let index_at = matches!(node.payload, Payload::ByIndex { .. }).then_some(1);
    let mut below = false;
    for (at, child) in children_mut(node).into_iter().enumerate() {
        below |= strip_written_casts(child, rebound) && Some(at) != index_at;
    }
    if below {
        rebound.extend(binding);
    }
    stripped || below
}

fn children_mut(node: &mut IrNode) -> Vec<&mut Expr> {
    match &mut node.payload {
        Payload::One(a) => vec![a],
        Payload::Two(a, b) => vec![a, b],
        Payload::Three(a, b, c) => vec![a, b, c],
        Payload::Four(a, b, c, d) => vec![a, b, c, d],
        Payload::ValDef { rhs, .. } | Payload::FunDef { rhs, .. } => vec![rhs],
        Payload::BlockValue { items, result } => {
            let mut children: Vec<&mut Expr> = items.iter_mut().collect();
            children.push(result);
            children
        }
        Payload::FuncValue { body, .. } => vec![body],
        Payload::MethodCall { obj, args, .. } => {
            let mut children = vec![obj.as_mut()];
            children.extend(args.iter_mut());
            children
        }
        Payload::ConcreteCollection { items, .. }
        | Payload::Tuple { items }
        | Payload::SigmaCollection { items } => items.iter_mut().collect(),
        Payload::SelectField { input, .. }
        | Payload::ExtractRegisterAs { input, .. }
        | Payload::NumericCast { input, .. } => vec![input],
        Payload::DeserializeRegister { default, .. } => {
            default.as_deref_mut().into_iter().collect()
        }
        Payload::ByIndex {
            input,
            index,
            default,
        } => {
            let mut children = vec![input.as_mut(), index.as_mut()];
            children.extend(default.as_deref_mut());
            children
        }
        Payload::FuncApply { func, args } => {
            let mut children = vec![func.as_mut()];
            children.extend(args.iter_mut());
            children
        }
        Payload::Zero
        | Payload::ValUse { .. }
        | Payload::ConstPlaceholder { .. }
        | Payload::TaggedVar { .. }
        | Payload::BoolCollection { .. }
        | Payload::GetVar { .. }
        | Payload::DeserializeContext { .. }
        | Payload::NoneValue { .. } => vec![],
    }
}

/// Normalize `expr` as the re-read gives it. Before v3 and after a write, the
/// caller has stripped the writer's casts ([`OperandTypes::strip_and_type`]).
fn normalize_expr(expr: &mut Expr, version: u8, after_write: bool, types: &OperandTypes) {
    let node = match expr {
        Expr::Const { val, .. } => {
            normalize_value(val, version, after_write);
            return;
        }
        Expr::Unparsed(opaque) => {
            opaque.validation_error = None;
            return;
        }
        Expr::Op(node) => node,
    };
    for child in children_mut(node) {
        normalize_expr(child, version, after_write, types);
    }
    // MethodCall.companion chooses PropertyCall for an empty argument list.
    if after_write && matches!(&node.payload, Payload::MethodCall { args, .. } if args.is_empty()) {
        node.opcode = 0xdb;
    }
    // ValDef.companion likewise chooses ValDef for a FunDef without type
    // arguments, so the writer writes it as one (opcode 0xD6, no count byte).
    if after_write
        && matches!(&node.payload, Payload::FunDef { tpe_args, .. } if tpe_args.is_empty())
    {
        if let Payload::FunDef { id, tpe, rhs, .. } =
            std::mem::replace(&mut node.payload, Payload::Zero)
        {
            node.opcode = 0xd6;
            node.payload = Payload::ValDef { id, tpe, rhs };
        }
    }
    // Relations (0x8F-0x94) and arithmetic (Minus, Plus, Multiply, Division,
    // Modulo, Min, Max) in trees below v3 reinsert the builder's Upcast on the
    // narrower operand when the operand types differ. The writer's one-level
    // strip can turn an Upcast(Const) operand back into a bare constant, so
    // model that reinsertion when both operand types are known.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/SigmaBuilder.scala#L674-L711
    if after_write
        && version < 3
        && matches!(node.opcode, 0x8f..=0x94 | 0x99..=0x9a | 0x9c..=0x9e | 0xa1..=0xa2)
    {
        if let Payload::Two(a, b) = &mut node.payload {
            reinsert_operand_upcast(a, b, types);
        }
    }
    // ByIndexSerializer.parse reinserts an Int Upcast for a byte/short index
    // before v3. Model that context after the writer's one-level stripping.
    if after_write && version < 3 {
        if let Payload::ByIndex { index, .. } = &mut node.payload {
            if matches!(
                index.as_ref(),
                Expr::Const {
                    tpe: SigmaType::SByte | SigmaType::SShort,
                    ..
                }
            ) {
                **index = Expr::Op(IrNode {
                    opcode: 0x7e,
                    payload: Payload::NumericCast {
                        input: index.clone(),
                        tpe: SigmaType::SInt,
                    },
                });
            }
        }
    }
}

/// Numeric type of a binary-operator operand: explicit in the IR for a constant or a
/// numeric cast, otherwise the parser's precise typer on the operand as
/// normalized so far, whose own casts may have been stripped. An operand it
/// cannot type alone (one reading an outer binding) takes the type the re-read
/// gives it ([`OperandTypes`]).
/// The lenient root-type typer would leave e.g. `Negation` untyped and miss a
/// reinsertion the parser makes. `None` when unknown.
fn operand_numeric_type(expr: &Expr, types: &OperandTypes) -> Option<SigmaType> {
    let tpe = match expr {
        Expr::Const { tpe, .. } => tpe.clone(),
        Expr::Op(IrNode {
            payload: Payload::NumericCast { tpe, .. },
            ..
        }) => tpe.clone(),
        _ => ergo_ser::ergo_tree::exact_type_of(expr, types.constants).or_else(|| {
            types
                .after_strip
                .get(&ergo_ser::ergo_tree::node_key(expr))
                .cloned()
        })?,
    };
    numeric_rank(&tpe).map(|_| tpe)
}

/// The type an arithmetic node over operands of two numeric types has once
/// the builder has cast the narrower one up; `None` for any other node.
fn widened_arithmetic_type(
    node: &Expr,
    types: &std::collections::HashMap<usize, SigmaType>,
) -> Option<SigmaType> {
    let Expr::Op(IrNode {
        opcode: 0x99..=0x9a | 0x9c..=0x9e | 0xa1..=0xa2,
        payload: Payload::Two(a, b),
    }) = node
    else {
        return None;
    };
    let [a, b] = [a, b].map(|operand| types.get(&ergo_ser::ergo_tree::node_key(operand)));
    let (a, b) = (a?, b?);
    match numeric_rank(a)?.cmp(&numeric_rank(b)?) {
        std::cmp::Ordering::Equal => None,
        std::cmp::Ordering::Less => Some(b.clone()),
        std::cmp::Ordering::Greater => Some(a.clone()),
    }
}

fn numeric_rank(tpe: &SigmaType) -> Option<u8> {
    match tpe {
        SigmaType::SByte => Some(1),
        SigmaType::SShort => Some(2),
        SigmaType::SInt => Some(3),
        SigmaType::SLong => Some(4),
        SigmaType::SBigInt => Some(5),
        SigmaType::SUnsignedBigInt => Some(6),
        _ => None,
    }
}

/// The parser's pre-v3 binary-operator Upcast: wrap the narrower of two numeric
/// operands of known type in an Upcast to the wider type.
fn reinsert_operand_upcast(a: &mut Expr, b: &mut Expr, types: &OperandTypes) {
    let (Some(ta), Some(tb)) = (
        operand_numeric_type(a, types),
        operand_numeric_type(b, types),
    ) else {
        return;
    };
    if ta == tb {
        return;
    }
    let (narrow, target) = if numeric_rank(&ta) < numeric_rank(&tb) {
        (a, tb)
    } else {
        (b, ta)
    };
    *narrow = Expr::Op(IrNode {
        opcode: 0x7e,
        payload: Payload::NumericCast {
            input: Box::new(narrow.clone()),
            tpe: target,
        },
    });
}

/// Whether a box value in a constant of `expr` holds a script with a cast the
/// writer strips.
fn expr_boxes_have_pending_strip(expr: &Expr) -> bool {
    ergo_ser::opcode::preorder(expr)
        .any(|(_, node)| matches!(node, Expr::Const { val, .. } if val.has_pending_upcast_strip()))
}

fn has_pending_strip(expr: &Expr) -> bool {
    let Expr::Op(node) = expr else {
        return false; // Never inspect retained Expr::Unparsed bytes.
    };
    // Exactly the direct-input predicate in ergo-ser opcode/write.rs:183-190.
    if let IrNode {
        opcode: 0x7e,
        payload: Payload::NumericCast { input, .. },
    } = node
    {
        if matches!(input.as_ref(), Expr::Const { .. }) {
            return true;
        }
    }
    let children: Vec<&Expr> = match &node.payload {
        Payload::One(a) => vec![a],
        Payload::Two(a, b) => vec![a, b],
        Payload::Three(a, b, c) => vec![a, b, c],
        Payload::Four(a, b, c, d) => vec![a, b, c, d],
        Payload::ValDef { rhs, .. } | Payload::FunDef { rhs, .. } => vec![rhs],
        Payload::BlockValue { items, result } => {
            let mut children: Vec<&Expr> = items.iter().collect();
            children.push(result);
            children
        }
        Payload::FuncValue { body, .. } => vec![body],
        Payload::MethodCall { obj, args, .. } => {
            let mut children = vec![obj.as_ref()];
            children.extend(args.iter());
            children
        }
        Payload::ConcreteCollection { items, .. }
        | Payload::Tuple { items }
        | Payload::SigmaCollection { items } => items.iter().collect(),
        Payload::SelectField { input, .. }
        | Payload::ExtractRegisterAs { input, .. }
        | Payload::NumericCast { input, .. } => vec![input],
        Payload::DeserializeRegister { default, .. } => default.as_deref().into_iter().collect(),
        Payload::ByIndex {
            input,
            index,
            default,
        } => {
            let mut children = vec![input.as_ref(), index.as_ref()];
            children.extend(default.as_deref());
            children
        }
        Payload::FuncApply { func, args } => {
            let mut children = vec![func.as_ref()];
            children.extend(args.iter());
            children
        }
        Payload::Zero
        | Payload::ValUse { .. }
        | Payload::ConstPlaceholder { .. }
        | Payload::TaggedVar { .. }
        | Payload::BoolCollection { .. }
        | Payload::GetVar { .. }
        | Payload::DeserializeContext { .. }
        | Payload::NoneValue { .. } => vec![],
    };
    children.into_iter().any(has_pending_strip)
}
impl ParityNormalize for ErgoTree {
    fn has_type_depth_expansion(&self) -> bool {
        self.constants.has_type_depth_expansion() || expr_has_type_depth_expansion(&self.body)
    }
    fn wire_position_limit(&self) -> Option<usize> {
        Some(4096)
    }

    fn is_position_limit_wrap(&self, bytes: &[u8]) -> bool {
        matches!(&self.body, Expr::Unparsed(raw)
            if matches!(raw.validation_error, Some((1014, _))) && raw.bytes == bytes)
    }

    /// Both writers emit a node that the next read takes past the 110 limit:
    /// - a Boolean leaf at depth 109, written as a constant whose data read
    ///   adds a level;
    /// - below tree v3, a node under an `Upcast` that does not read back at its
    ///   own depth once written. The builder inserts such casts without reading
    ///   them; written out, the cast is read as well. If every cast above the
    ///   node had been read, the input itself would have failed, so at least
    ///   one was inserted. sigma-state 6.0.6 writes the same bytes and rejects
    ///   them (nightly_roundtrip_2026_12_04.tsv).
    /// - a box held in a constant whose script, in the form this tree writes
    ///   the box, no longer reads within the limit at the box's level.
    fn has_depth_expanding_write(&self, floor: usize) -> bool {
        // Segregated constants are read before the body, at the same level.
        self.constants
            .iter()
            .any(|(_, value)| box_write_exceeds_depth(value, floor, self.version))
            || expr_write_exceeds_depth(&self.body, floor, self.version)
    }

    fn has_pending_upcast_strip(&self) -> bool {
        (self.version < 3 && has_pending_strip(&self.body))
            || self
                .constants
                .iter()
                .any(|(_, v)| v.has_pending_upcast_strip())
            || expr_boxes_have_pending_strip(&self.body)
    }

    fn parity_normalized(&self, after_write: bool) -> impl PartialEq {
        normalized_tree(self, after_write)
    }
    fn header_values(&self) -> Vec<HeaderValue<'_>> {
        let mut headers = self.constants.header_values();
        for (_, expr) in ergo_ser::opcode::preorder(&self.body) {
            if let Expr::Const { val, .. } = expr {
                headers.extend(val.header_values());
            }
        }
        headers
    }
}

/// `has_depth_expanding_write` for an expression read at `depth` under tree
/// version `version`.
fn expr_write_exceeds_depth(expr: &Expr, depth: usize, version: u8) -> bool {
    let mut stack = vec![(expr, depth, false)];
    while let Some((expr, depth, under_cast)) = stack.pop() {
        match expr {
            Expr::Const {
                tpe: SigmaType::SBoolean,
                ..
            } if depth == 109 => return true,
            // A constant node's value is read one level below the node.
            Expr::Const { val, .. } if box_write_exceeds_depth(val, depth + 1, version) => {
                return true;
            }
            _ if version < 3 && under_cast && exceeds_depth(expr, depth, version) => {
                return true;
            }
            _ => {}
        }
        // Packed as bits, so these leaves are not written one by one.
        let packed = matches!(expr, Expr::Op(node)
            if ergo_ser::opcode::concrete_bool_collection(node).is_some()
                || matches!(&node.payload, Payload::Two(a, b)
                    if ergo_ser::opcode::relation2_bool_pair(node.opcode, a, b).is_some()));
        if packed {
            continue;
        }
        let is_cast = matches!(expr, Expr::Op(IrNode { opcode: 0x7e, .. }));
        stack.extend(
            ergo_ser::opcode::children(expr)
                .into_iter()
                .map(|c| (c, depth + 1, under_cast || is_cast)),
        );
    }
    false
}

/// Whether `expr`, written as this tree version writes it and read back as an
/// expression at `depth`, fails the expression depth limit. The reader itself
/// decides, so its per-node level rules are not copied here.
fn exceeds_depth(expr: &Expr, depth: usize, tree_version: u8) -> bool {
    let mut w = VlqWriter::new();
    if ergo_ser::opcode::write_expr_versioned(&mut w, expr, tree_version).is_err() {
        return false;
    }
    let bytes = w.result();
    let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
    matches!(
        ergo_ser::opcode::parse_expr(&mut r, depth, tree_version),
        Err(ReadError::DepthLimitExceeded { max: 110 })
    )
}

/// Whether a box held in `value`, a data value read at reader level `level`,
/// reads within the depth limit as received but not in the form a tree of
/// `tree_version` writes it: its script, rewritten, is read deeper (a Boolean
/// leaf written as a constant, as above, or a builder cast written out). The
/// reader decides at the box's own level. sigma-state 6.0.6 writes the same bytes and
/// rejects them (nightly_roundtrip_2026_12_04.tsv).
fn box_write_exceeds_depth(value: &SigmaValue, level: usize, tree_version: u8) -> bool {
    match value {
        SigmaValue::CanonicalBoxBytes {
            bytes,
            written: forms,
            ..
        } => {
            let (canonical_bytes, legacy_bytes) = (&forms.canonical_bytes, &forms.legacy_bytes);
            let written = if tree_version < 3 {
                legacy_bytes.as_ref().unwrap_or(canonical_bytes)
            } else {
                canonical_bytes
            };
            let Ok(written) = written else {
                return false;
            };
            let read = |bytes: &[u8]| {
                let mut r = VlqReader::new(bytes).with_activated_script_version(3);
                r.set_nesting_depth_base(level);
                r.set_ergo_tree_version(Some(tree_version));
                ergo_ser::sigma_value::read_value(&mut r, &SigmaType::SBox)
            };
            read(bytes).is_ok()
                && matches!(
                    read(written),
                    Err(ReadError::DepthLimitExceeded { max: 110 })
                )
        }
        // Collection, tuple and option items are read one level deeper.
        SigmaValue::Coll(_) | SigmaValue::Tuple(_) | SigmaValue::ConcreteCollection { .. } => value
            .children()
            .iter()
            .any(|item| box_write_exceeds_depth(item, level + 1, tree_version)),
        SigmaValue::Opt(Some(inner)) => box_write_exceeds_depth(inner, level + 1, tree_version),
        _ => false,
    }
}

/// The same for a register or extension value of type `tpe`. Items of a tuple
/// or collection node are expressions one level deeper, written as those of a
/// version 3 script; any other value is a constant.
fn value_write_exceeds_depth(tpe: &SigmaType, value: &SigmaValue, depth: usize) -> bool {
    match (tpe, value) {
        (_, SigmaValue::Unevaluated(expr)) => expr_write_exceeds_depth(expr, depth, 3),
        (SigmaType::STuple(types), SigmaValue::Coll(CollValue::Values(items))) => types
            .iter()
            .zip(items)
            .any(|(tpe, item)| value_write_exceeds_depth(tpe, item, depth + 1)),
        (_, SigmaValue::ConcreteCollection { elem_type, items }) => items
            .iter()
            .any(|item| value_write_exceeds_depth(elem_type, item, depth + 1)),
        // A constant node's value is read one level below the node.
        _ => box_write_exceeds_depth(value, depth + 1, 3),
    }
}

/// The register block that `registers`, read from bytes the writer made, were
/// read from: those bytes are what it writes, but for box values, which it
/// keeps as received.
fn received_registers(registers: &AdditionalRegisters) -> Vec<u8> {
    let mut registers = registers.clone();
    for register in &mut registers.registers {
        normalize_value(&mut register.value, 3, false);
    }
    let mut w = VlqWriter::new();
    match ergo_ser::register::write_registers(&mut w, &registers) {
        Ok(()) => w.result(),
        Err(_) => Vec::new(),
    }
}

/// The same for the values of an extension.
fn received_extension(extension: &ContextExtension) -> Vec<u8> {
    let mut extension = extension.clone();
    for (_, value) in extension.values.values_mut() {
        normalize_value(value, 3, false);
    }
    let mut w = VlqWriter::new();
    match ergo_ser::input::write_context_extension(&mut w, &extension) {
        Ok(()) => w.result(),
        Err(_) => Vec::new(),
    }
}

/// Whether an output is written past its size window. A transaction holds one
/// index byte (at least) for each 32-byte token id.
fn output_past_window(output: &ErgoBoxCandidate) -> bool {
    let mut w = VlqWriter::new();
    ergo_ser::ergo_box::write_ergo_box_candidate(&mut w, output).is_ok()
        && w.result().len() - 31 * output.tokens.len() > 4096
}

/// The levels that reading `bytes` with `read` leaves open
/// ([`VlqReader::leaked_levels`]).
fn levels_left_open<T>(
    bytes: &[u8],
    read: impl Fn(&mut VlqReader) -> Result<T, ReadError>,
) -> usize {
    let mut r = VlqReader::new(bytes).with_activated_script_version(3);
    let _ = read(&mut r);
    r.leaked_levels()
}

/// [`value_write_exceeds_depth`] for register or extension values that one
/// reader reads one after the other from reader level `floor` on.
fn values_write_exceeds_depth<'a>(
    values: impl Iterator<Item = (&'a SigmaType, &'a SigmaValue)>,
    mut floor: usize,
) -> bool {
    for (tpe, value) in values {
        if value_write_exceeds_depth(tpe, value, floor) {
            return true;
        }
        floor += value_levels_left_open(tpe, value);
    }
    false
}

fn value_levels_left_open(tpe: &SigmaType, value: &SigmaValue) -> usize {
    let register = AdditionalRegisters {
        registers: vec![RegisterValue {
            tpe: tpe.clone(),
            value: value.clone(),
        }],
    };
    let mut w = VlqWriter::new();
    match ergo_ser::register::write_registers(&mut w, &register) {
        Ok(()) => levels_left_open(&w.result(), ergo_ser::register::read_registers),
        Err(_) => 0,
    }
}

fn extension_levels_left_open(extension: &ContextExtension) -> usize {
    let values = extension.values.values();
    values.map(|(tpe, v)| value_levels_left_open(tpe, v)).sum()
}

fn script_levels_left_open(output: &ErgoBoxCandidate) -> usize {
    levels_left_open(
        output.ergo_tree_bytes(),
        ergo_ser::ergo_tree::read_ergo_tree,
    )
}

/// The same for the extensions and outputs of a transaction.
fn transaction_write_exceeds_depth<'a>(
    extensions: impl Iterator<Item = &'a ContextExtension>,
    outputs: &[ErgoBoxCandidate],
    mut floor: usize,
) -> bool {
    for extension in extensions {
        if extension.has_depth_expanding_write(floor) {
            return true;
        }
        floor += extension_levels_left_open(extension);
    }
    for output in outputs {
        if output.has_depth_expanding_write(floor) {
            return true;
        }
        let registers = output.additional_registers().registers.iter();
        floor += script_levels_left_open(output)
            + registers
                .map(|reg| value_levels_left_open(&reg.tpe, &reg.value))
                .sum::<usize>();
    }
    false
}

// Explicit views preserve every other field, including private wire caches.
// No rebuilding via serializers: doing so would hide codec bugs.
macro_rules! view {
    ($ty:ty, $v:ident, $after_write:ident, $body:expr, $headers:expr, $pending:expr, $limit:expr, $bools:expr, $types:expr $(, $past_window:expr)?) => {
        impl ParityNormalize for $ty {
            $(fn has_box_past_window(&self) -> bool {
                let $v = self;
                $past_window
            })?
            fn has_type_depth_expansion(&self) -> bool {
                let $v = self;
                $types
            }
            fn wire_position_limit(&self) -> Option<usize> {
                $limit
            }
            fn parity_normalized(&self, $after_write: bool) -> impl PartialEq {
                let $v = self;
                $body
            }
            fn has_pending_upcast_strip(&self) -> bool {
                let $v = self;
                let _ = $v;
                $pending
            }
            fn has_depth_expanding_write(&self, floor: usize) -> bool {
                let $v = self;
                let _ = $v;
                let exceeds: &dyn Fn(usize) -> bool = &$bools;
                exceeds(floor)
            }
            fn header_values(&self) -> Vec<HeaderValue<'_>> {
                let $v = self;
                $headers
            }
        }
    };
}
view!(
    RegisterValue,
    v,
    after_write,
    (v.tpe.clone(), v.value.parity_normalized(after_write)),
    v.value.header_values(),
    v.value.has_pending_upcast_strip(),
    None,
    |floor| value_write_exceeds_depth(&v.tpe, &v.value, floor),
    v.tpe.has_type_depth_expansion() || v.value.has_type_depth_expansion()
);
view!(
    AdditionalRegisters,
    v,
    after_write,
    v.registers.parity_normalized(after_write),
    v.registers.header_values(),
    v.registers.has_pending_upcast_strip(),
    None,
    |floor| values_write_exceeds_depth(v.registers.iter().map(|reg| (&reg.tpe, &reg.value)), floor),
    v.registers.has_type_depth_expansion()
);
view!(
    ContextExtension,
    v,
    after_write,
    {
        // IndexMap equality is key/value equality, independent of insertion order.
        let mut entries = v
            .values
            .iter()
            .map(|(key, value)| (*key, value.parity_normalized(after_write)))
            .collect::<Vec<_>>();
        entries.sort_by_key(|(key, _)| *key);
        entries
    },
    v.values
        .values()
        .flat_map(ParityNormalize::header_values)
        .collect(),
    v.values
        .values()
        .any(|(_, value)| value.has_pending_upcast_strip()),
    None,
    |floor| values_write_exceeds_depth(v.values.values().map(|(tpe, value)| (tpe, value)), floor),
    v.values
        .values()
        .any(ParityNormalize::has_type_depth_expansion)
);
view!(
    SpendingProof,
    v,
    after_write,
    (
        v.proof.clone(),
        v.extension().parity_normalized(after_write),
        if after_write {
            v.extension_bytes().to_vec()
        } else {
            received_extension(v.extension())
        }
    ),
    v.extension().header_values(),
    v.extension().has_pending_upcast_strip(),
    None,
    |floor| v.extension().has_depth_expanding_write(floor),
    v.extension().has_type_depth_expansion()
);
view!(
    Input,
    v,
    after_write,
    (v.box_id, v.spending_proof.parity_normalized(after_write)),
    v.spending_proof.header_values(),
    v.spending_proof.has_pending_upcast_strip(),
    None,
    |floor| v.spending_proof.has_depth_expanding_write(floor),
    v.spending_proof.has_type_depth_expansion()
);
view!(
    UnsignedInput,
    v,
    after_write,
    (v.box_id, v.extension.parity_normalized(after_write)),
    v.extension.header_values(),
    v.extension.has_pending_upcast_strip(),
    None,
    |floor| v.extension.has_depth_expanding_write(floor),
    v.extension.has_type_depth_expansion()
);
view!(
    ErgoBoxCandidate,
    v,
    after_write,
    (
        v.value,
        v.ergo_tree().parity_normalized(after_write),
        // Compare the first writer's cache with the second reader's retained
        // bytes. Its new canonical cache may strip the NEXT cast level.
        if after_write {
            v.serialized_ergo_tree_bytes()
        } else {
            v.ergo_tree_bytes()
        }
        .to_vec(),
        v.creation_height,
        v.tokens.clone(),
        v.additional_registers().parity_normalized(after_write),
        // Likewise the registers.
        if after_write {
            v.register_bytes().to_vec()
        } else {
            received_registers(v.additional_registers())
        }
    ),
    {
        let mut headers = v.ergo_tree().header_values();
        headers.extend(v.additional_registers().header_values());
        headers
    },
    v.ergo_tree().has_pending_upcast_strip() || v.additional_registers().has_pending_upcast_strip(),
    Some(4096),
    |floor| v.ergo_tree().has_depth_expanding_write(floor)
        || v.additional_registers()
            .has_depth_expanding_write(floor + script_levels_left_open(v)),
    v.ergo_tree().has_type_depth_expansion() || v.additional_registers().has_type_depth_expansion()
);
view!(
    ErgoBox,
    v,
    after_write,
    (
        v.candidate.parity_normalized(after_write),
        v.transaction_id,
        v.index
    ),
    v.candidate.header_values(),
    v.candidate.has_pending_upcast_strip(),
    None,
    |floor| v.candidate.has_depth_expanding_write(floor),
    v.candidate.has_type_depth_expansion(),
    output_past_window(&v.candidate)
);
view!(
    Transaction,
    v,
    after_write,
    (
        v.inputs.parity_normalized(after_write),
        v.data_inputs.clone(),
        v.output_candidates.parity_normalized(after_write)
    ),
    {
        let mut headers = v.inputs.header_values();
        headers.extend(v.output_candidates.header_values());
        headers
    },
    v.inputs.has_pending_upcast_strip() || v.output_candidates.has_pending_upcast_strip(),
    None,
    |floor| transaction_write_exceeds_depth(
        v.inputs
            .iter()
            .map(|input| input.spending_proof.extension()),
        &v.output_candidates,
        floor
    ),
    v.inputs.has_type_depth_expansion() || v.output_candidates.has_type_depth_expansion(),
    v.output_candidates.iter().any(output_past_window)
);
view!(
    UnsignedTransaction,
    v,
    after_write,
    (
        v.inputs.parity_normalized(after_write),
        v.data_inputs.clone(),
        v.output_candidates.parity_normalized(after_write)
    ),
    {
        let mut headers = v.inputs.header_values();
        headers.extend(v.output_candidates.header_values());
        headers
    },
    v.inputs.has_pending_upcast_strip() || v.output_candidates.has_pending_upcast_strip(),
    None,
    |floor| transaction_write_exceeds_depth(
        v.inputs.iter().map(|input| &input.extension),
        &v.output_candidates,
        floor
    ),
    v.inputs.has_type_depth_expansion() || v.output_candidates.has_type_depth_expansion(),
    v.output_candidates.iter().any(output_past_window)
);
view!(
    BlockTransactions,
    v,
    after_write,
    (v.header_id, v.transactions.parity_normalized(after_write)),
    v.transactions.header_values(),
    v.transactions.has_pending_upcast_strip(),
    None,
    |floor| v.transactions.has_depth_expanding_write(floor),
    v.transactions.has_type_depth_expansion(),
    v.transactions.iter().any(|tx| tx.has_box_past_window())
);

pub(super) fn normalized_tree(tree: &ErgoTree, after_write: bool) -> ErgoTree {
    let mut tree = tree.clone();
    for (_, value) in &mut tree.constants {
        normalize_value(value, tree.version, after_write);
    }
    let types = OperandTypes::strip_and_type(
        &mut tree.body,
        &tree.constants,
        tree.version,
        after_write,
        &tree.read_types,
    );
    normalize_expr(&mut tree.body, tree.version, after_write, &types);
    tree
}

/// Verify IDs from independent header-parser boundaries, not re-serialized
/// bytes or the SHeader decoder's own hash calculation. Equal header fields can
/// legitimately occur with different wire hashes: Scala hashes each header's
/// own input slice, so a non-canonical encoding gives the same fields a new
/// ID. Values and spans both arrive in wire order, so within each group of
/// equal headers the value IDs must follow the observed wire hashes in order
/// (a span may back several values). A swapped or invented ID still fails;
/// spans without a value (a header read inside retained box bytes) are
/// skipped.
pub(super) fn header_ids_match_wire(
    value: &impl ParityNormalize,
    reader: &ergo_primitives::reader::VlqReader,
) -> bool {
    let values = value.header_values();
    if values.is_empty() {
        return true;
    }
    let observations: Vec<_> = reader
        .header_spans()
        .iter()
        .filter_map(|&(start, end)| {
            let bytes = reader.data_slice(start, end);
            let mut r = VlqReader::new(bytes);
            let header = ergo_ser::header::read_header(&mut r).ok()?;
            if !r.is_empty() {
                return None;
            }
            Some((
                header,
                *ergo_primitives::digest::blake2b256(bytes).as_bytes(),
            ))
        })
        .collect();
    // One span may back several values (a value cloned into a collection
    // and an option), so the cursor stays on the matched span.
    let mut group_cursor: Vec<(&Header, usize)> = Vec::new();
    values.into_iter().all(|(header, id, received)| {
        // A kept slice is the bytes the id hashes, so the span the id matches
        // below is that slice.
        if received
            .is_some_and(|bytes| *ergo_primitives::digest::blake2b256(bytes).as_bytes() != id)
        {
            return false;
        }
        let start = group_cursor
            .iter()
            .rev()
            .find(|(h, _)| *h == header)
            .map_or(0, |&(_, at)| at);
        let found = (start..observations.len())
            .find(|&k| observations[k].0 == *header && observations[k].1 == id);
        match found {
            Some(k) => {
                group_cursor.push((header, k));
                true
            }
            None => false,
        }
    })
}
