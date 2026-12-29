//! ErgoTree assembly + the public end-to-end [`compile`] API.
//!
//! Wires the full pipeline source → bytes → address: parse → bind →
//! typecheck ([`crate::typecheck_with_network`]) → root coercion → emit
//! ([`fn@crate::emit`]) → `build_tree` → wire write → P2S/P2SH address
//! construction. Mirrors the node's compile surface,
//! `ScriptApiRoute.compileSource`
//! (`ergo/src/main/scala/org/ergoplatform/http/api/ScriptApiRoute.scala:56-67`).
//!
//! This module keeps `graph_build` and [`compile`] centralized — the pass
//! ordering rationale for the nine-pass `graph_build` pipeline is dense and
//! interdependent, so it stays attached to that one function rather than
//! scattered across files. The rest is split across submodules:
//! - `assemble` — [`CompileResult`], `build_tree`, and constant
//!   segregation.
//! - `v0_gate` — the walker for constant DATA a pre-v3 header cannot carry.
//! - `lambda_gate` — the GraphBuilding lambda/application verdict-parity
//!   reject gate.
//! - `walk` — `push_children`, the `Payload` child-walker shared by both
//!   gates (and by a test helper).
//! - `cast_fold` — the direct-constant-cast folding subsystem.

use ergo_primitives::writer::VlqWriter;
use ergo_ser::address::{encode_p2s, encode_p2sh, NetworkPrefix};
use ergo_ser::ergo_tree::write_ergo_tree;

use crate::source_map::SourceMap;
use ergo_ser::opcode::{write_expr, Expr, IrNode, Payload};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::CollValue;

use crate::emit::emit_with_version;
use crate::env::ScriptEnv;
use crate::stype::SType;
use crate::typecheck::{typecheck_with_network, CompileError};
use crate::typed::node_tpe;
use crate::typed_print::to_term_string;

mod assemble;
mod cast_fold;
mod lambda_gate;
mod p2sh;
mod v0_gate;
mod walk;
pub(crate) use assemble::build_tree;
pub use assemble::CompileResult;
pub(crate) use cast_fold::*;
pub(crate) use lambda_gate::*;
pub use p2sh::p2sh_address_of_tree;
pub(crate) use v0_gate::*;
pub(crate) use walk::*;

/// The GraphBuilding pipeline shared by [`compile`] and the M7 contract-template
/// assembler (`crate::contract_template`). Runs every fold, lowering,
/// isProven-fusion, multi-arg-tupling and CSE pass that Scala's `IR.buildGraph`
/// then `IR.buildTree` run, in the oracle-pinned order. Takes the emitted (and
/// `toSigmaProp`-wrapped) root and returns the fully graph-built root — the exact
/// tree Scala serialises as `expressionTree` or segregates into an `ErgoTree`.
/// Extracted verbatim from `compile` so both surfaces stay byte-identical; the
/// only difference between the two callers is whether the emitted root carried
/// `ConstantPlaceholder` nodes for named params.
///
/// `env_nodes` are the env values `buildGraph` builds at the root before the
/// body (`GraphBuilding.scala:416-422`): [`compile`] passes its lifted env
/// constants, the contract-template assembler one `ConstantPlaceholder` per
/// parameter. Only CSE reads them (see `crate::cse`'s module docs).
///
/// `header_version` is the ErgoTree header version the result will be
/// serialized under; it only decides whether the v0-header data gate below
/// runs (it does iff `header_version < 3`). [`compile`] passes its
/// `tree_version` (the header it writes); the contract-template assembler,
/// whose `expressionTree` carries no header, passes 0.
pub(crate) fn graph_build(
    root: Expr,
    env_nodes: &[Expr],
    header_version: u8,
) -> Result<Expr, CompileError> {
    // GraphBuilding verdict-parity gates (ergo-compiler/docs/compiler-design-ledger.md D-C5): reject the emitted
    // shapes Scala's full compiler rejects — lambda/application rules first.
    if let Some(e) = graph_building_lambda_reject(&root) {
        return Err(CompileError::Emit(e));
    }

    // Explicit-cast folds, BOTH directions (ergo-compiler/docs/compiler-design-ledger.md D-C7 cast bullet): fold
    // `Downcast`/`Upcast` of a DIRECT constant (range-checked), while leaving
    // a cast-of-cast CHAIN's outer casts unfolded, exactly like Scala. MUST
    // run BEFORE `crate::fold::fold` below: a direct-constant `Upcast` (e.g.
    // the typer's mixed-width widening in `9223372036854775807L + 1`) needs
    // to already BE a plain `Const` by the time the arithmetic fold looks at
    // it, or that pass's `Expr::Const` fast path never sees a value to
    // propagate into the parent `+`/`-`/`*`/`min`/`max` (the overflow would
    // silently go undetected). It also runs before the generic fold's
    // `SizeOf`-literal rule — see `fold_direct_const_casts`'s docs for the
    // `.size.toLong` regression that position protects.
    let root = fold_direct_const_casts(root).map_err(CompileError::Emit)?;

    // isProven→isValid fusion (D-C3; `crate::isproven`):
    // `SigmaPropIsProven(BoolToSigmaProp(x)) → x` and its dual
    // `BoolToSigmaProp(SigmaPropIsProven(p)) → p`. This first placement is
    // the fixpoint fusion (`GraphBuilding.scala:188-189`) — it must run
    // BEFORE the generic fold so a fusion-exposed Boolean feeds the fold
    // (e.g. `sigmaProp(true) ^ (1 == 1)` → `BinXor(true, true)` → `false`).
    // The second placement is AFTER the lowering block (the top-level
    // `removeIsProven`, over the coercion adjacency the unwrap/D-C2 fold
    // expose) — see below.
    let root = crate::isproven::eliminate_isproven(root);

    // `val` inlining is subsumed by `crate::cse::cse` below, the sole
    // subexpression-sharing pass (a use-count-1 symbol is not hoisted, so
    // its one use inlines at materialization; a constant-valued `val` is
    // P4-suppressed and inlines per-use). A syntactic clone-based inliner
    // cannot substitute for CSE here: cloning a shared `def`'s rhs into each
    // use site makes two uses in sibling `If`/`&&` thunks sibling-distinct
    // symbols that a scope-chain hash-cons could never re-share. CSE instead
    // threads the shared graph node (`intern` gives every `ValUse` of a
    // `ValDef` the same symbol), matching Scala's `buildGraph`. The
    // overflow-reject-in-dead-`val` behaviour
    // (`{ val unused = 2147483647 + 1; ... }` → reject) holds regardless: the
    // fold below still traverses every `ValDef` rhs (dead or live) and
    // `prune_dead_vals` runs AFTER it, so the eager `buildNode` overflow
    // still fires.

    // Generic constant fold (`crate::fold`) — the GraphBuilding-exact
    // `rewriteDef` cascade as one bottom-up fixpoint pass. The overflow check
    // is the fold's reject arm (a both-`Const` `+`/`-`/`*` that overflows its
    // width is Scala's `ArithmeticException` → compile reject), and the
    // `SizeOf(<coll literal>)` element-count fold is one rule among many.
    // Runs AFTER `fold_direct_const_casts` (casts fold their immediate-`Const`
    // children BEFORE arith sees them, and this pass never re-folds a cast —
    // mirroring Scala's build-time cast interception vs the `rewriteDef`
    // fixpoint) and BEFORE the v0 data gate below — so a fold that erases
    // v3-only constant DATA (a `Coll[UnsignedBigInt]().size` collapsing to
    // `Int`, or an `unsignedBigInt == unsignedBigInt` closure) never puts
    // that data on the wire.
    let root = crate::fold::fold(root).map_err(CompileError::Emit)?;

    // Dead-`val` pruning (`crate::inline`). Removes every `val` unreachable
    // from its block result — Scala's schedule DFS
    // (`ProgramGraphs.scala:35-64`) never visits it, so it is absent from the
    // final tree. Runs AFTER `crate::fold::fold` (so any overflow in a dead
    // `val`'s rhs has already rejected, matching the eager `buildNode`) and
    // recomputes reachability, so a `val` that a fold turned dead (its sole
    // use erased by `x * 0 -> 0`) is dropped too. Runs BEFORE the v0-data
    // gate so a dead `val` holding v3-only data
    // (`{ val unused = Coll[BigInt](); ... }`) is gone before the gate scans
    // — the oracle accepts it (the schedule prunes it), and the gate must
    // too. Required pre-CSE: a dead `val`'s rhs must not be interned, else
    // its `ValUse` refs would inflate `crate::cse`'s flat usage count and
    // wrongly hoist a used-only-in-dead-code subexpression.
    let root = crate::inline::prune_dead_vals(root);

    // Pre-v3-header data gate — Scala cannot serialize v6-only constant DATA
    // under a header below v3: `ErgoTreeSerializer.serializeErgoTree` re-pins
    // `VersionContext.withVersions(_, treeVersion = ergoTree.version)`
    // (`data/.../ErgoTreeSerializer.scala:105-112`), and the route's header is
    // `defaultHeaderWithVersion(treeVersion)` (`ScriptApiRoute.scala:58`). So
    // under a header version < 3, `CoreDataSerializer.serialize`'s v3-gated
    // arms (`SUnsignedBigInt` at :39, `SOption` at :78) fall through to the
    // :86 catch-all `SerializerException`. Mirror the reject (oracle, header
    // v0: `cc unsignedBigInt("5") > unsignedBigInt("3")` → `REJECT 0:0
    // SerializerException`). Our wire layer is deliberately
    // version-independent (ergo-ser stays consensus-lenient), so the gate
    // lives here in the compile surface, keyed on the emitted header version.
    if header_version < 3 {
        if let Some(what) = find_v0_unserializable(&root) {
            return Err(CompileError::Serializer {
                what: format!("{what} (ErgoTree header version {header_version} < 3)"),
            });
        }
    }

    // Lowering block: AFTER every gate/fold above, BEFORE constant
    // segregation. D-C2 (`CreateProveDlog(Const)` / `CreateProveDHTuple(Const
    // ×4)` → bare `SigmaPropConstant`) + the single-element
    // `anyOf`/`allOf`/`allZK`/`anyZK` unwrap (`crate::lower`). Must run before
    // the P2SH proposition bytes below are computed, so the folded/unwrapped
    // shape is what both the proposition hash and `build_tree`'s bare-root
    // check see.
    let root = crate::lower::lower(root);

    // Re-fold after lowering (mirrors the double-`isProven` pattern in this
    // pipeline). Scala runs `proveDlog(const)` / `proveDHTuple(const×4)`
    // folding and the `Equals` equal-operand fold in the SAME `rewriteDef`
    // FIXPOINT, so `proveDlog(g1) == proveDlog(g1)` folds to `true` in one
    // cascade: the D-C2 fold makes both operands identical
    // `SigmaPropConstant`s, and the still-live `Equals` rule then collapses
    // them. Our `crate::fold::fold` runs ONCE, BEFORE `crate::lower` — at
    // which point the operands are still `CreateProveDlog` nodes, not
    // `Const`, so the `Const`-restricted `Equals` rule correctly declines.
    // `crate::lower` then exposes the identical-`Const` pair, but nothing
    // re-examines it. Presenting the lowered tree to the fold a second time
    // closes exactly that ordering-dependent gap. Idempotence: `fold`
    // rewrites each node to its per-node fixpoint, so the first pass
    // saturated every shape it could see — the second pass can only act on
    // nodes `lower` newly exposed (the D-C2-created `Const == Const` /
    // `Const != Const` pairs); everything else is already at its fixpoint
    // and passes through unchanged.
    let root = crate::fold::fold(root).map_err(CompileError::Emit)?;

    // Top-level `removeIsProven` (D-C3; `GraphBuilding.scala:245-252`, applied
    // at `:418` AFTER buildGraph). The lowering block above (D-C2
    // `proveDlog(const)` fold + single-element `AllOf`/`AnyOf` unwrap) is what
    // makes the `BoolToSigmaProp`/`SigmaPropIsProven` adjacency appear:
    // `allOf(Coll(proveDlog(g1)))` lowers to
    // `BoolToSigmaProp(SigmaPropIsProven(Const{SigmaProp}))`, which this
    // strips to the bare `SigmaPropConstant` root (header `0x00`, matching
    // PK). The `false`-XOR / `BinAnd` forms were already fused+folded
    // pre-fold above, so this second pass is a no-op for them.
    let root = crate::isproven::eliminate_isproven(root);

    // Multi-arg lambda TUPLING (D-C4; `crate::tuple`): a fold-slot lambda
    // `{(a, b) => ...}` emits as a 2-arg `FuncValue`, which is wire-legal but
    // unevaluable — the reference JIT hard-errors on any non-1-arg function
    // (`values.scala:1042-1056`). Scala's IR pipeline lowers it to the
    // tupled 1-arg form `FuncValue([(id, STuple(t_a, t_b))],
    // body[a := SelectField(ValUse(id),1), b := SelectField(ValUse(id),2)])`
    // (`GraphBuilding.scala:917-924` + `TreeBuilding.scala:185-190/454-457`)
    // — the only shape real `Fold` trees carry on-chain. Runs AFTER
    // `graph_building_lambda_reject` above (which has already rejected the
    // non-1-arg *applications* Scala refuses; every multi-arg *definition*
    // surviving to here is the D-C4 both-accept class — fold-slot and
    // un-applied lambdas both compilers accept) and is a no-op for every
    // 1-arg lambda. The tuple param reuses the first arg's id, matching
    // Scala's `varId = defId + 1` for the non-CSE case.
    let root = crate::tuple::tuple_lambdas(root);

    // CSE / ValDef materialization (`crate::cse`) — the sole
    // subexpression-sharing pass. A scope-chain hash-cons decides identity
    // by FIRST-BUILD scope (both `If` branches / `&&`/`||` right arm /
    // `getOrElse` default push a scope; siblings never share), a flat global
    // usage count + the 4-predicate gate (`has_many && !IsContextProperty &&
    // !IsInternalDef && !IsConstantDef`) decides which symbols become
    // `ValDef`s, and dense ids are threaded assign-once top-down. Runs AFTER
    // every fold/lowering/tupling (so it sees the final lowered shape) and
    // BEFORE constant segregation / `write_ergo_tree`. Its input is
    // `prune_dead_vals`-cleaned (above) so dead-code refs do not inflate the
    // usage count. The env nodes are interned at the root first, as
    // `buildGraph` builds them before the body.
    let root = crate::cse::cse(root, env_nodes);

    // Re-fold after CSE (mirrors the post-`lower` re-fold above). Scala folds
    // continuously in `rewriteDef` AS the graph is built, so a constant
    // threaded through a `val` (`{ val x = 1 + 1; sigmaProp(x > 0 && x < 3)
    // }`) is already folded through its uses before the comparison nodes
    // exist. Our fold ran BEFORE CSE, where `x`'s uses were still `ValUse`
    // nodes it cannot fold through; CSE then P4-inlines the constant `2` at
    // each use, newly exposing `2 > 0` / `2 < 3` as `Const`-adjacent. This
    // pass collapses exactly those CSE-exposed constant adjacencies (oracle:
    // the source above → `1000d1ed8503`, ZERO constants, ZERO ValDefs —
    // identical to `sigmaProp(1 > 0 && 1 < 3)`). It never touches a hoisted
    // `ValDef`/`ValUse` (fold does not propagate through `ValUse`), so it
    // cannot disturb CSE's placement or ids; idempotence guarantees it only
    // acts on the newly-inlined-constant shapes.
    let root = crate::fold::fold(root).map_err(CompileError::Emit)?;

    // Third `removeIsProven` (D-C3), after CSE. A `val` block puts a
    // `BlockValue` between the root coercion's `BoolToSigmaProp` and the
    // `SigmaPropIsProven` a reconstructed `SigmaAnd`/`SigmaOr` carries, so the
    // post-`lower` pass above cannot see the pair; CSE then inlines the
    // single-use `val`s (or keeps the block with the coercion as its result),
    // leaving `0xD1(0xCF(sigma))` adjacent. Scala's graph has no blocks, so its
    // `sigmaProp(p.isValid) → p` always fires: `{ val owner =
    // SELF.R4[SigmaProp].get; owner && HEIGHT > 1 }` is a bare `SigmaAnd`
    // there, while a residual 0xCF is refused by both evaluators.
    let root = crate::isproven::eliminate_isproven(root);
    Ok(root)
}

/// Compile ErgoScript `source` end-to-end: typecheck, lower to opcode IR,
/// assemble the ErgoTree, serialize, and derive the P2S/P2SH addresses.
///
/// Pipeline: parse → bind → typecheck → root-coerce → emit → `build_tree` →
/// `write_ergo_tree` → addresses. Mirrors `ScriptApiRoute.compileSource`
/// (`ScriptApiRoute.scala:56-67`).
///
/// # The three version axes
///
/// 1. **`tree_version` (axis 1, frontend gate ONLY):** threads the v5/v6
///    method-table + predef visibility gate through parse/bind/typecheck
///    (`tree_version >= 3` ⇔ `VersionContext.isV3OrLaterErgoTreeVersion`).
///    Scala's route forwards the same `treeVersion` param into
///    `VersionContext.withVersions` AND into the tree header (axis 2).
/// 2. **Wire header version (axis 2):** equals `tree_version`, with the size
///    bit set iff `tree_version > 0` — the route's
///    `ErgoTree.defaultHeaderWithVersion(treeVersion)`
///    (`ScriptApiRoute.scala:58`, ergo 6.0.7/6.0.8; `ScriptApiRouteSpec`
///    asserts header `0x10` at v0 and `0x19` at v1). `tree_version = 0`
///    keeps the `0x00`/`0x10` headers. See `build_tree`.
/// 3. **Activated script version (axis 3):** the EVALUATOR's
///    block-consensus version; a compile-time no-op here — it decides how a
///    node executes the tree, not what bytes we produce.
///
/// # Root coercion
///
/// Mirrors the route's dispatch (`ScriptApiRoute.scala:60-65`): a
/// `SigmaProp`-typed root passes through; a `Boolean`-typed root is wrapped
/// in `BoolToSigmaProp` (opcode `0xD1`, Scala `script.toSigmaProp`); any
/// other root type is [`CompileError::Root`] (the route's bare
/// `new Exception(...)`; oracle: `cc HEIGHT` → `REJECT 0:0 Exception`).
///
/// # P2SH contract
///
/// The P2SH content hash covers the PROPOSITION bytes — the serialized root
/// expression WITHOUT the ErgoTree header/constants wrapper
/// (`Pay2SHAddress.apply(prop)`, `ErgoAddress.scala:210-218`). Scala hashes
/// `toProposition(replaceConstants = isConstantSegregation)`
/// (`ErgoAddress.scala:201-204`) — i.e. it re-INLINES placeholders before
/// hashing. We hash the PRE-segregation `root` (still fully inline) directly,
/// which is byte-equal to that re-inlined proposition and cheaper. This is why
/// P2SH is SEGREGATION-invariant (the D-C1 flip never moves it; D-C7 covers the
/// residual IR-shape divergences that DO move it).
///
/// # Semantic-parity verdict gates
///
/// Verdict divergences against the full Scala compiler are adjudicated by
/// `tests/compile_semantic_parity.rs` against
/// `test-vectors/ergoscript/compile/compile_seed.json`:
/// - Postfix method-call residuals (e.g. `arr1 size`): the UNWRAPPED forms
///   have non-`Boolean`/`SigmaProp` roots, so the route's root dispatch
///   rejects them; the WRAPPED forms (`sigmaProp((arr1 size) > 0)`) are
///   rejected by the `%SCollection.size` gate in `emit_method_call` (lib.rs
///   D-C5, exact `GraphBuildingException` class).
/// - `xorOf` over `Coll[SigmaProp]`: rejected in `emit` (Scala GraphBuilding
///   `AssertionError`; see the `XorOf` arm).
/// - v6-only constant data under a header below v3 (`unsignedBigInt(..)`
///   comparisons at `tree_version < 3`): rejected by the data gate in
///   `graph_build`
///   ([`CompileError::Serializer`], mirroring Scala's
///   `SerializerException`).
/// - Residual `SigmaPropIsProven` in mixed `Bool`/`SigmaProp` logical
///   contexts: coercion-cancellation (ergo-compiler/docs/compiler-design-ledger.md D-C3) —
///   `crate::isproven` cancels the `BoolToSigmaProp`/`SigmaPropIsProven`
///   round trips before the fold and after the lowering block. The
///   surviving-sigma `HasSigmas` `SigmaAnd`/`SigmaOr` reconstruction (a
///   residual `0xCF` in some corpus outputs) stays open.
/// - The GraphBuilding reject-gate family (ergo-compiler/docs/compiler-design-ledger.md D-C5): bit ops,
///   zero-arg/non-1-arg lambda applications, SFunc-typed lambda params,
///   postfix `size`, out-of-range `getReg` literals, pre-v3 SNumericType
///   methods, and the constant-fold overflow check
///   (`graph_building_lambda_reject` below + `crate::fold`'s
///   arithmetic-overflow reject arm + the emit-arm gates).
///
/// # Examples
///
/// ```
/// use ergo_compiler::{compile, NetworkPrefix, ScriptEnv};
///
/// let r = compile(&ScriptEnv::new(), "sigmaProp(HEIGHT > 100)", 0, NetworkPrefix::Mainnet)
///     .unwrap();
/// // A non-bare root segregates: header byte 0x10 (constant-segregation bit).
/// assert_eq!(r.tree_bytes[0], 0x10);
/// ```
pub fn compile(
    env: &ScriptEnv,
    source: &str,
    tree_version: u8,
    network: NetworkPrefix,
) -> Result<CompileResult, CompileError> {
    compile_inner(env, source, tree_version, network, false).map(|(r, _)| r)
}

/// [`compile`] plus a P5-B [`SourceMap`] over the compiled tree body
/// (`ergo-compiler/docs/ergoscript-compiler-source-map-design.md`). Bytes and addresses are
/// identical to [`compile`]'s: the map is side data, recorded at emit and
/// resolved against the final tree.
pub fn compile_with_source_map(
    env: &ScriptEnv,
    source: &str,
    tree_version: u8,
    network: NetworkPrefix,
) -> Result<(CompileResult, SourceMap), CompileError> {
    compile_inner(env, source, tree_version, network, true)
        .map(|(r, m)| (r, m.expect("tracking requested")))
}

fn compile_inner(
    env: &ScriptEnv,
    source: &str,
    tree_version: u8,
    network: NetworkPrefix,
    track_origins: bool,
) -> Result<(CompileResult, Option<SourceMap>), CompileError> {
    let typed = typecheck_with_network(env, source, tree_version, network)?;

    // Root dispatch — ScriptApiRoute.scala:60-65. Emit under the requested
    // `tree_version` so the GraphBuilding-parity gates reject V6-only constructs
    // (e.g. the bare `fromBigEndianBytes` predef) under a v5 target.
    let (emitted, origins) = if track_origins {
        let (e, o) = crate::emit::emit_with_version_tracked(&typed, tree_version)?;
        (e, Some(o))
    } else {
        (emit_with_version(&typed, tree_version)?, None)
    };
    let root = match node_tpe(&typed) {
        SType::SSigmaProp => emitted,
        SType::SBoolean => Expr::Op(IrNode {
            // BoolToSigmaProp — Scala `script.toSigmaProp` (values.scala:58).
            opcode: 0xD1,
            payload: Payload::One(Box::new(emitted)),
        }),
        other => {
            return Err(CompileError::Root {
                tpe: to_term_string(other),
            })
        }
    };

    // The emit-time tree, kept for the source map's alignment against the
    // final tree (see `crate::source_map`).
    let emit_root = origins.as_ref().map(|_| root.clone());
    let root = graph_build(root, &env_nodes(env, tree_version), tree_version)?;
    let pre_segregation_root = origins.as_ref().map(|_| root.clone());

    // P2SH proposition bytes — Scala's `Pay2SHAddress.apply(script: ErgoTree)`
    // hashes `toProposition(replaceConstants = isConstantSegregation)`
    // (`ErgoAddress.scala:201-204`), i.e. the constant-INLINED proposition. The
    // pre-segregation `root` already IS that inlined body (every constant is
    // still inline here, no placeholders yet), so hashing it is byte-equal to
    // Scala's re-inlining step AND cheaper than segregating then substituting
    // back. For a bare-constant root this is the body itself — equivalent. This
    // is why segregation leaves the P2SH address INVARIANT (ergo-compiler/docs/compiler-design-ledger.md D-C1/D-C7).
    let mut pw = VlqWriter::new();
    write_expr(&mut pw, &root, false)?;
    let proposition_bytes = pw.result();

    let ergo_tree = build_tree(root, tree_version)?;
    let source_map = match (&origins, &emit_root, &pre_segregation_root) {
        (Some(o), Some(emitted), Some(pre)) => {
            Some(crate::source_map::resolve(emitted, pre, &ergo_tree.body, o))
        }
        _ => None,
    };

    let mut w = VlqWriter::new();
    write_ergo_tree(&mut w, &ergo_tree)?;
    let tree_bytes = w.result();

    check_reads_back(&tree_bytes, tree_version)?;

    let p2s_address = encode_p2s(network, &tree_bytes);
    let p2sh_address = encode_p2sh(network, &proposition_bytes);

    Ok((
        CompileResult {
            tree_bytes,
            ergo_tree,
            p2s_address,
            p2sh_address,
            p2sh_unspendable: p2sh::unspendable_reason(&proposition_bytes),
        },
        source_map,
    ))
}

/// Self-check on the EMITTED bytes (header version = `tree_version`): reject
/// outputs our header-scoped reader refuses before deriving addresses. Under a
/// v0 header the reader's type table refuses v6-only type codes (e.g.
/// `SUnsignedBigInt`, code 9) even when the frontend allowed them — Scala's own
/// reader refuses those v0-header bytes too (compiled-reader cases). Under the
/// v3 header Scala writes for `tree_version = 3`, the same tree re-reads
/// cleanly. A tree the reader keeps without parsing it counts as refused. Only
/// bytes that pass here get a P2S address. A local successful parse is not a
/// proof of arbitrary spendability.
fn check_reads_back(tree_bytes: &[u8], tree_version: u8) -> Result<(), CompileError> {
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::ergo_tree::read_ergo_tree_with_activated_version;
    let refused = |what: String| Err(CompileError::Serializer { what });
    let mut r = VlqReader::new(tree_bytes);
    match read_ergo_tree_with_activated_version(&mut r, tree_version) {
        Err(e) => refused(format!(
            "emitted tree is not self-readable ({e:?}): refusing to derive an \
             address for a locally unreadable script"
        )),
        Ok(tree) if matches!(tree.body, Expr::Unparsed(_)) => {
            refused("emitted tree does not parse: refusing to derive an address for it".into())
        }
        Ok(_) if !r.is_empty() => {
            refused("emitted tree has trailing bytes after re-read".to_string())
        }
        Ok(_) => Ok(()),
    }
}

/// The env values `buildGraph` builds at the root before the body
/// (`GraphBuilding.scala:416-422`), each lifted and emitted exactly as the
/// binder's substitution of a referenced name is. A value that fails to lift or
/// emit is skipped: the source cannot reference it without the same failure
/// rejecting the compile first, and an unreferenced node never reaches the tree.
fn env_nodes(env: &ScriptEnv, tree_version: u8) -> Vec<Expr> {
    env.iter()
        .filter_map(|(_, value)| {
            let lifted = crate::env::lift(value).ok()?;
            emit_with_version(&lifted, tree_version).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvValue;
    use ergo_primitives::group_element::GroupElement;
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::ergo_tree::{read_ergo_tree, ErgoTree};
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::{SigmaBoolean, SigmaValue};

    #[test]
    fn only_bytes_that_parse_completely_pass_the_self_check() {
        // `sigmaProp(true)`, and under a header of version 3 with a size.
        for (tree, version) in [("0008d3", 0), ("0b0208d3", 3)] {
            check_reads_back(&hex::decode(tree).unwrap(), version).unwrap();
        }
        for (tree, version, what) in [
            // An `Int` root: the reader keeps the sized tree without a body.
            ("0b020402", 3, "does not parse"),
            ("0008d300", 0, "trailing bytes"),
            ("0008", 0, "not self-readable"),
        ] {
            let error = check_reads_back(&hex::decode(tree).unwrap(), version).unwrap_err();
            assert!(error.to_string().contains(what), "{tree}: {error}");
        }
    }

    // ----- helpers -----

    /// secp256k1 generator, SEC1-compressed. The PK test address
    /// `3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN` decodes to
    /// ProveDlog of exactly this point (the well-known "secret = 1" testnet
    /// address), and the oracle env's `g1` is bound to it too.
    const GENERATOR_HEX: &str =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// Oracle capture, VERBATIM (TyperOracle.scala `cc` verb, sigma-state
    /// 6.0.2 SigmaCompiler + ErgoTreeSerializer + Pay2S/Pay2SHAddress,
    /// ORACLE_NETWORK=testnet):
    ///
    ///   cc PK("3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN")
    ///   → OK <ORACLE_PK_TREE_HEX> <ORACLE_PK_P2S> <ORACLE_PK_P2SH>
    const ORACLE_PK_TREE_HEX: &str =
        "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const ORACLE_PK_P2S: &str = "5AgXz2KadZrAXE86MMjVQ7UAWeRFbhBZcQms4j2RgBuHNrVRwY7xvp2S";
    const ORACLE_PK_P2SH: &str = "qETVgcEctaXurNbFRgGUcZEGg4EKa8R4a5UNHY7";

    /// Same capture, line 1:
    ///
    ///   cc sigmaProp(HEIGHT > 100)
    ///   → OK 100104c801d191a37300 Xw4DF8oEhUcUi3f7LAHt
    ///        qT5wgrLU3mrxjSQ8FLdaxK3TYcHcHsSLizxPe4S
    ///
    /// The oracle tree is SEGREGATED (header 0x10, constants table
    /// `01 04c801`, body `d191a37300` with placeholder `7300`); its
    /// constant-INLINED proposition — what Pay2SHAddress hashes — is
    /// `d191a304c801`.
    const ORACLE_HGT_P2S: &str = "Xw4DF8oEhUcUi3f7LAHt";
    const ORACLE_HGT_P2SH: &str = "qT5wgrLU3mrxjSQ8FLdaxK3TYcHcHsSLizxPe4S";

    fn compile_testnet(env: &ScriptEnv, source: &str) -> Result<CompileResult, CompileError> {
        // tree_version 0 = the route default (header 0x00/0x10, no size
        // field); none of these sources touch the v6 method tables.
        compile(env, source, 0, NetworkPrefix::Testnet)
    }

    fn ct(source: &str) -> Result<CompileResult, CompileError> {
        compile_testnet(&ScriptEnv::new(), source)
    }

    /// Re-express a v0-header tree hex (header `0x00`/`0x10`, no size field)
    /// in the header Scala's compile route writes for `tree_version`:
    /// `defaultHeaderWithVersion(tree_version)` — version bits plus the size
    /// bit for version > 0, then the VLQ body length (`ScriptApiRoute.scala:58`,
    /// `ErgoTree.setRequiredBits`, `ErgoTreeSerializer.serializeErgoTree`).
    ///
    /// Several oracle captures below were taken with a harness that attached
    /// `defaultHeaderWithVersion(0)` regardless of the frontend version; the
    /// body bytes they pin are header-independent, so they stay the source of
    /// truth and this helper supplies the real route header. The helper itself
    /// is pinned against Scala's own header-3 bytes (`compile_ubi_*`,
    /// `compile_bi_*`, and the compiled-reader `header3_control_hex` cases).
    fn at_route_header(tree_version: u8, v0_hex: &str) -> String {
        let v0 = hex::decode(v0_hex).expect("hex");
        assert_eq!(v0[0] & 0x0f, 0, "input must be a v0 header without size");
        if tree_version == 0 {
            return v0_hex.to_string();
        }
        let mut w = VlqWriter::new();
        w.put_u8(v0[0] | 0x08 | tree_version);
        w.put_u32((v0.len() - 1) as u32);
        w.put_bytes(&v0[1..]);
        hex::encode(w.result())
    }

    /// The [`fold_direct_const_casts`] output BEFORE `build_tree`/
    /// segregation — needed to inspect a cast-fold's shape directly, since
    /// `CompileResult::ergo_tree.body` replaces every folded constant with
    /// a `ConstPlaceholder` once segregation runs.
    fn folded_root(source: &str) -> Expr {
        let typed = typecheck_with_network(&ScriptEnv::new(), source, 0, NetworkPrefix::Testnet)
            .expect("typecheck");
        let root = emit_with_version(&typed, 0).expect("emit");
        fold_direct_const_casts(root).expect("fold_direct_const_casts")
    }

    /// Depth-first search for the first `FuncValue` payload in `expr`
    /// (test-only tree introspection — reuses [`push_children`]).
    fn find_func_value(expr: &Expr) -> Option<&Payload> {
        let mut stack = vec![expr];
        while let Some(e) = stack.pop() {
            if let Expr::Op(IrNode { payload, .. }) = e {
                if matches!(payload, Payload::FuncValue { .. }) {
                    return Some(payload);
                }
                push_children(payload, &mut stack);
            }
        }
        None
    }

    fn generator_env() -> ScriptEnv {
        let bytes: [u8; 33] = hex::decode(GENERATOR_HEX).unwrap().try_into().unwrap();
        let mut env = ScriptEnv::new();
        env.insert(
            "g1",
            EnvValue::GroupElement(GroupElement::from_bytes(bytes)),
        );
        env
    }

    fn reparse(bytes: &[u8]) -> ErgoTree {
        let mut r = VlqReader::new(bytes);
        read_ergo_tree(&mut r).expect("compiled tree must reparse")
    }

    /// [`reparse`] with activated script version 3, for v3-header trees.
    fn reparse_v3(bytes: &[u8]) -> ErgoTree {
        let mut r = VlqReader::new(bytes);
        let t = ergo_ser::ergo_tree::read_ergo_tree_with_activated_version(&mut r, 3)
            .expect("compiled v3 tree must reparse");
        assert!(r.is_empty(), "trailing bytes after v3 re-read");
        t
    }

    // ----- happy path -----

    #[test]
    fn compile_bool_root_wraps_in_bool_to_sigma_prop() {
        // `HEIGHT > 100` types SBoolean → route coercion wraps in 0xD1
        // (ScriptApiRoute.scala:62-63 `script.toSigmaProp`), producing the
        // SAME tree as the explicit `sigmaProp(...)` form.
        let bare = ct("HEIGHT > 100").expect("compile");
        let explicit = ct("sigmaProp(HEIGHT > 100)").expect("compile");
        assert!(
            matches!(&bare.ergo_tree.body, Expr::Op(IrNode { opcode: 0xD1, .. })),
            "bool root must be wrapped in BoolToSigmaProp"
        );
        assert_eq!(bare.tree_bytes, explicit.tree_bytes);
        assert_eq!(bare.p2s_address, explicit.p2s_address);
        assert_eq!(bare.p2sh_address, explicit.p2sh_address);
    }

    #[test]
    fn compile_pk_bare_const_header_zero_and_shape() {
        // PK(...) compiles straight to a bare SigmaPropConstant — the
        // fromProposition `SigmaPropConstant(_)` branch (withoutSegregation):
        // header 0x00, empty constants, body = the constant itself (the
        // exact `detect_p2pk` shape in ergo-ser).
        let r = compile_testnet(
            &ScriptEnv::new(),
            r#"PK("3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN")"#,
        )
        .expect("compile");
        assert_eq!(r.tree_bytes[0], 0x00, "non-segregated v0 header");
        assert!(r.ergo_tree.constants.is_empty());
        assert!(matches!(
            &r.ergo_tree.body,
            Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(prop),
            } if matches!(**prop, SigmaBoolean::ProveDlog(_))
        ));
    }

    #[test]
    fn compile_sigmaprop_height_segregated_matches_oracle_bytes() {
        // The D-C1 flip: a non-bare root segregates. Scala's
        // `withSegregation` header 0x10, constants table `01 04c801` (one SInt
        // constant, value 100), body `d191a37300` = BoolToSigmaProp(GT(HEIGHT,
        // ConstPlaceholder(0))). Oracle capture (sigma-state 6.0.2, testnet):
        // `cc sigmaProp(HEIGHT > 100)` → `100104c801d191a37300`.
        let r = ct("sigmaProp(HEIGHT > 100)").expect("compile");
        assert_eq!(r.tree_bytes[0], 0x10, "constant-segregation header");
        assert!(r.ergo_tree.constant_segregation);
        assert_eq!(
            r.ergo_tree.constants,
            vec![(SigmaType::SInt, SigmaValue::Int(100))],
            "one segregated constant, first-write slot"
        );
        assert_eq!(hex::encode(&r.tree_bytes), "100104c801d191a37300");
    }

    #[test]
    fn compile_bool_pair_compaction_survives_segregation_zero_constants() {
        // The Relation2 `0x85` bool-pair compaction is bypassed by the
        // constant sink (it never reaches the Expr::Const arm), so a script
        // whose only literal constants are a compacted bool pair segregates to
        // a header-0x10 tree with a ZERO-entry constants table. Oracle:
        // `cc c1 && c2` (env booleans → literals → compacted) → `1000d1ed8501`.
        let mut env = ScriptEnv::new();
        env.insert("c1", EnvValue::Bool(true));
        env.insert("c2", EnvValue::Bool(false));
        let r = compile_testnet(&env, "c1 && c2").expect("compile");
        assert_eq!(r.tree_bytes[0], 0x10, "segregated header");
        assert!(
            r.ergo_tree.constants.is_empty(),
            "the compacted bool pair must NOT segregate"
        );
        assert_eq!(hex::encode(&r.tree_bytes), "1000d1ed8501");
    }

    #[test]
    fn compile_single_use_val_inlines_matching_oracle_bytes() {
        // `{ val x = HEIGHT; x > 5 }`
        // inlines the single-use `val x` and flattens the block to the bare
        // `GT(Height, 5)` — no `BlockValue`/`ValDef`/`ValUse` survives. Oracle
        // (`cc`, sigma-state 6.0.2, testnet): `1001040ad191a37300` (header 0x10,
        // one segregated SInt constant `5`, body `d191a37300` =
        // BoolToSigmaProp(GT(Height, ConstPlaceholder(0)))).
        let r = ct("{ val x = HEIGHT; x > 5 }").expect("compile");
        assert_eq!(hex::encode(&r.tree_bytes), "1001040ad191a37300");
    }

    #[test]
    fn compile_lsp_test_contract_val_inlines_matching_oracle_bytes() {
        // `{ val deadline = SELF.R4[Int].get; sigmaProp(HEIGHT > deadline) }`
        // inlines `deadline` (single use) to `GT(Height, SELF.R4[Int].get)` with
        // no block and ZERO constants. Oracle (`cc`, testnet):
        // `1000d191a3e4c6a70404` (header 0x10, empty constants table, body
        // `d191a3e4c6a70404` = BoolToSigmaProp(GT(Height,
        // ExtractRegisterAs(Self, R4, SInt).get))).
        let r = ct("{ val deadline = SELF.R4[Int].get; sigmaProp(HEIGHT > deadline) }")
            .expect("compile");
        assert!(r.ergo_tree.constants.is_empty(), "no literal constants");
        assert_eq!(hex::encode(&r.tree_bytes), "1000d191a3e4c6a70404");
    }

    #[test]
    fn compile_lambda_arg_id_densifies_after_val_inline_matching_oracle_bytes() {
        // `{ val t = HEIGHT + 1;
        // sigmaProp(OUTPUTS.exists({(b: Box) => b.creationInfo._1 < t})) }`
        // inlines the single-use `val t` into the lambda body (cross-lambda
        // inline). `crate::inline::renumber_dense` then densifies ids so the
        // lambda arg `b` gets id **1**, matching Scala's post-inline schedule
        // rather than leaving a gap where `t`'s inlined id would have been.
        // Oracle (`cc`, sigma-state 6.0.2, testnet,
        // `test-vectors/ergoscript/compile/compile_seed.json`):
        // `10010402d1aea5d90101638f8cc77201019aa37300` — `d90101` is
        // FuncValue, one arg, id **1**.
        let r = ct(
            "{ val t = HEIGHT + 1; sigmaProp(OUTPUTS.exists({(b: Box) => b.creationInfo._1 < t})) }",
        )
        .expect("compile");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            "10010402d1aea5d90101638f8cc77201019aa37300"
        );
        assert_eq!(r.p2s_address, "arcTuUnjRPq95jiYnHq6eU4AJyr8XCH9HoN");
        assert_eq!(r.p2sh_address, "rk4vxuStzvtBhd694dpg7jJYeBp22aBZue4jw6Q");
    }

    #[test]
    fn compile_inline_then_fold_reaches_sigmaprop_true() {
        // The constant-through-`val` fold comes from CSE + the post-CSE re-fold.
        // `{ val x = 2; sigmaProp(x + 1 == 3) }`: the pre-CSE fold cannot fold
        // `ValUse(x) + 1`, CSE P4-inlines the constant `2` at its use, and the
        // re-fold then collapses `2 + 1 == 3` → `true`. Oracle (`cc`, testnet):
        // `10010101d17300` (one SBoolean constant `true`, body
        // BoolToSigmaProp(ConstPlaceholder(0))).
        let r = ct("{ val x = 2; sigmaProp(x + 1 == 3) }").expect("compile");
        assert_eq!(hex::encode(&r.tree_bytes), "10010101d17300");
    }

    #[test]
    fn compile_const_through_multiuse_val_folds_after_cse_matching_oracle() {
        // The keystone probe for "does fold run before or after CSE": a
        // MULTI-use constant `val`. Scala
        // folds `1 + 1` → `2` and threads it through the env so both comparisons
        // are `Const`-adjacent and fold at build time — the whole thing collapses
        // to `true && true` with ZERO constants and ZERO ValDefs. Our pipeline
        // reproduces this ONLY because a `crate::fold::fold` runs AFTER CSE: the
        // pre-CSE fold folds `1 + 1` inside the `ValDef` rhs but cannot fold
        // `ValUse(x) > 0`; CSE then P4-inlines the constant `2` at each use,
        // newly exposing `2 > 0` / `2 < 3`; the post-CSE fold collapses them. If
        // fold ran ONLY before CSE this would wrongly emit `2 > 0 && 2 < 3` with
        // four segregated constants. Oracle (`cc`, testnet, decoded live):
        // `1000d1ed8503` — header 0x10, EMPTY constants table, body
        // `d1 ed 8503` (BoolToSigmaProp(BinAnd(compacted-bool-pair[true,true]))),
        // byte-identical to `sigmaProp(1 > 0 && 1 < 3)`.
        let r = ct("{ val x = 1 + 1; sigmaProp(x > 0 && x < 3) }").expect("compile");
        assert!(r.ergo_tree.constants.is_empty(), "no surviving constants");
        assert_eq!(hex::encode(&r.tree_bytes), "1000d1ed8503");
    }

    #[test]
    fn compile_cast_over_inlined_val_stays_unfolded() {
        // `fold_direct_const_casts` runs BEFORE
        // inline, and Scala's `Downcast(Constant)` fold is an AST-pattern match
        // that never fires over a `ValUse`, so a cast over an inlined `val` keeps
        // its `Downcast` node. `{ val x = 2; sigmaProp(x.toByte < 0.toByte) }`
        // keeps `Downcast(2, Byte)`. Oracle (`cc`, testnet):
        // `100204040200d18f7d7300027301`.
        let r = ct("{ val x = 2; sigmaProp(x.toByte < 0.toByte) }").expect("compile");
        assert_eq!(hex::encode(&r.tree_bytes), "100204040200d18f7d7300027301");
    }

    #[test]
    fn compile_overflow_in_dead_val_still_rejects() {
        // A dead `val`'s rhs is folded by the
        // fold pass BEFORE pruning (mirroring Scala's eager `buildNode`), so an
        // overflow in an unused `val` still rejects. Oracle (`cc`, testnet):
        // `{ val unused = 300.toByte; sigmaProp(true) }` → REJECT
        // ArithmeticException.
        assert!(matches!(
            ct("{ val unused = 300.toByte; sigmaProp(true) }"),
            Err(CompileError::Emit(_))
        ));
    }

    #[test]
    fn compile_nested_sfunc_in_dead_val_accepts_nf2() {
        // A higher-order (`SFunc`-param) lambda NESTED inside an unreachable
        // `val`'s rhs is pruned by Scala's schedule before the lowering that
        // `MatchError`s → oracle ACCEPTs.
        let r = ct("{ val unused = Coll({(f: Int => Int) => 1}); sigmaProp(true) }")
            .expect("nested SFunc-param lambda in a dead val must compile");
        assert_eq!(hex::encode(&r.tree_bytes), "10010101d17300");
    }

    // ----- round-trips -----

    #[test]
    fn compile_output_reparses_to_same_tree() {
        for src in [
            r#"PK("3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN")"#,
            "sigmaProp(HEIGHT > 100)",
            "HEIGHT > 100",
        ] {
            let r = compile_testnet(&ScriptEnv::new(), src).expect("compile");
            assert_eq!(reparse(&r.tree_bytes), r.ergo_tree, "src = {src}");
        }
        let r = compile_testnet(&generator_env(), "proveDlog(g1)").expect("compile");
        assert_eq!(reparse(&r.tree_bytes), r.ergo_tree);
    }

    #[test]
    fn val_bound_unsigned_collection_folds_to_header0_readable_output() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/ergoscript/compiled-reader/scala-folded.stdout"
        ))
        .unwrap();
        let source = fixture["source"].as_str().unwrap();
        let compiled = compile(&ScriptEnv::new(), source, 3, NetworkPrefix::Testnet).unwrap();
        // The fixture's `tree_hex` was captured under a v0 header; the folded
        // body is header-independent, and the route writes header v3 here.
        assert_eq!(
            hex::encode(&compiled.tree_bytes),
            at_route_header(3, fixture["tree_hex"].as_str().unwrap())
        );
        assert_eq!(compiled.ergo_tree.version, 3);
        let mut reader = VlqReader::new(&compiled.tree_bytes);
        let parsed =
            ergo_ser::ergo_tree::read_ergo_tree_with_activated_version(&mut reader, 3).unwrap();
        assert!(reader.is_empty());
        assert_eq!(parsed, compiled.ergo_tree);
        // The same source at tree_version 0 is not possible (the v6 type is
        // frontend-gated), so the fixture's own header-0 bytes are checked
        // directly against the activated-1..3 reader results it records.
        let fixture_bytes = hex::decode(fixture["tree_hex"].as_str().unwrap()).unwrap();
        for activation in 1..=3 {
            let mut reader = VlqReader::new(&fixture_bytes);
            ergo_ser::ergo_tree::read_ergo_tree_with_activated_version(&mut reader, activation)
                .unwrap();
            assert!(reader.is_empty());
        }
    }

    // ----- route header (ISSUE-669) -----

    const UBI_SRC: &str = "{\n  val u = Global.fromBigEndianBytes[UnsignedBigInt](SELF.id)\n  sigmaProp(u.toBytes.size > 0)\n}";
    const BI_SRC: &str = "{\n  val b = Global.fromBigEndianBytes[BigInt](SELF.id)\n  sigmaProp(b.toBytes.size > 0)\n}";

    #[test]
    fn compile_ubi_at_tree_version_3_matches_scala_header3_bytes() {
        // ISSUE-669 reproducer. Scala 6.0.8 / sigma-state 6.0.7 under
        // `VersionContext.withVersions(3, 3)` with header v3 emits exactly
        // these bytes; the type code 9 in the body needs header >= 3.
        let r = compile(&ScriptEnv::new(), UBI_SRC, 3, NetworkPrefix::Mainnet)
            .expect("ubi.es must compile at tree_version 3");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            "1b13010400d191b1db0906dc6a05dd01c5a7097300"
        );
        assert_eq!(r.ergo_tree.version, 3);
        assert!(r.ergo_tree.has_size);
        assert!(r.ergo_tree.constant_segregation);
        assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree);
        assert_eq!(
            r.p2s_address,
            encode_p2s(NetworkPrefix::Mainnet, &r.tree_bytes)
        );
    }

    #[test]
    fn compile_bi_at_tree_version_3_matches_scala_header3_bytes() {
        // ISSUE-669 control: Scala's header-v3 bytes for the BigInt script.
        let r = compile(&ScriptEnv::new(), BI_SRC, 3, NetworkPrefix::Mainnet)
            .expect("bi.es must compile at tree_version 3");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            "1b13010400d191b1db0606dc6a05dd01c5a7067300"
        );
        assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree);
    }

    #[test]
    fn compile_ubi_at_tree_version_0_is_refused() {
        // The dotted v6 method is not in the v5 SGlobal table, so the
        // frontend refuses it; no address is derived.
        compile(&ScriptEnv::new(), UBI_SRC, 0, NetworkPrefix::Mainnet)
            .expect_err("ubi.es must be refused at tree_version 0");
    }

    #[test]
    fn compile_header_follows_tree_version_like_scala_route_spec() {
        // `ScriptApiRouteSpec`: a trivial non-constant script has header
        // 0x10 at treeVersion 0 and 0x19 at treeVersion 1. The P2SH address
        // hashes the proposition, so it does not move with the header.
        let src = "sigmaProp(HEIGHT > 100)";
        let v0 = compile(&ScriptEnv::new(), src, 0, NetworkPrefix::Testnet).unwrap();
        let v1 = compile(&ScriptEnv::new(), src, 1, NetworkPrefix::Testnet).unwrap();
        let v2 = compile(&ScriptEnv::new(), src, 2, NetworkPrefix::Testnet).unwrap();
        let v3 = compile(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet).unwrap();
        assert_eq!(hex::encode(&v0.tree_bytes), "100104c801d191a37300");
        assert_eq!(v0.p2s_address, ORACLE_HGT_P2S);
        assert_eq!(v1.tree_bytes[0], 0x19);
        assert_eq!(v2.tree_bytes[0], 0x1a);
        assert_eq!(v3.tree_bytes[0], 0x1b);
        assert_eq!(
            hex::encode(&v1.tree_bytes),
            at_route_header(1, "100104c801d191a37300")
        );
        assert_ne!(v0.p2s_address, v1.p2s_address);
        for r in [&v1, &v2, &v3] {
            assert_eq!(r.p2sh_address, ORACLE_HGT_P2SH);
            assert!(r.ergo_tree.has_size);
        }
        assert!(!v0.ergo_tree.has_size);
    }

    #[test]
    fn compile_bare_constant_at_tree_version_3_has_header_0b() {
        // Bare `SigmaPropConstant` root: `withoutSegregation`, so only the
        // version bits and the size bit — 0x0B at v3.
        let r = compile(
            &ScriptEnv::new(),
            r#"PK("3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN")"#,
            3,
            NetworkPrefix::Testnet,
        )
        .unwrap();
        assert_eq!(r.tree_bytes[0], 0x0b);
        assert!(!r.ergo_tree.constant_segregation);
        assert!(r.ergo_tree.constants.is_empty());
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(3, ORACLE_PK_TREE_HEX)
        );
        assert_eq!(r.p2sh_address, ORACLE_PK_P2SH);
        assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree);
    }

    #[test]
    fn compile_tree_version_above_7_is_refused() {
        // Scala `setVersionBits` requires version < 8.
        let err = compile(
            &ScriptEnv::new(),
            "sigmaProp(HEIGHT > 100)",
            8,
            NetworkPrefix::Testnet,
        )
        .expect_err("tree_version 8 does not fit the header");
        assert!(matches!(err, CompileError::Write(_)), "{err:?}");
    }

    // ----- error paths -----

    #[test]
    fn compile_int_root_rejects_with_exception_class() {
        // Route :64-65: neither Bool nor SigmaProp root → bare Exception.
        let err = ct("1 + 1").expect_err("Int root must reject");
        assert!(matches!(&err, CompileError::Root { tpe } if tpe == "Int"));
        assert_eq!(err.class(), "Exception");
        assert_eq!(err.pos(), 0);
    }

    #[test]
    fn compile_height_root_rejects_matching_oracle_probe() {
        // Oracle: `cc HEIGHT` → `REJECT 0:0 Exception`.
        let err = ct("HEIGHT").expect_err("Int root must reject");
        assert_eq!(err.class(), "Exception");
        assert_eq!(err.pos(), 0);
    }

    #[test]
    fn compile_parse_error_propagates_as_parse_phase() {
        let err = ct(")(").expect_err("parse must fail");
        assert!(matches!(err, CompileError::Parse(_)));
    }

    #[test]
    fn compile_unsigned_bigint_constant_accepts_under_v3_header() {
        // The route writes header v3 at tree_version 3
        // (`defaultHeaderWithVersion(treeVersion)`, `ScriptApiRoute.scala:58`),
        // and `CoreDataSerializer` serializes UnsignedBigInt DATA under a v3
        // tree version, so the pre-v3 data gate does not run.
        //
        // NOTE: compile_seed.json's `REJECT 0:0 SerializerException` for these
        // sources was captured with a harness that attached a v0 header at
        // ORACLE_TREE_VERSION=3; that verdict is the v0-header behaviour, not
        // the route's. These bytes are a self-pin (not oracle-captured).
        for src in [
            r#"unsignedBigInt("5") == unsignedBigInt("3")"#,
            r#"unsignedBigInt("5") > unsignedBigInt("3")"#,
        ] {
            let r = compile(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet)
                .unwrap_or_else(|e| panic!("{src}: {e:?}"));
            assert_eq!(r.tree_bytes[0], 0x1b, "{src}");
            assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree, "{src}");
            assert!(
                r.ergo_tree
                    .constants
                    .iter()
                    .any(|(t, _)| *t == SigmaType::SUnsignedBigInt),
                "{src}: UBI data is on the wire"
            );
        }
    }

    #[test]
    fn compile_v0_data_gate_runs_before_segregation() {
        // D-C6 pipeline-order invariant (locked decision 1): the
        // v0-unserializable-data gate runs on the PRE-segregation root (every
        // constant still inline), so the D-C1 flip does not change what it
        // catches — a UnsignedBigInt-data source (a NON-bare root that WOULD
        // otherwise segregate its UBI constant into the table) still rejects
        // identically, BEFORE `build_tree`/`segregate` ever runs. This pins
        // that the gate never needs to walk the post-segregation constants
        // table instead.
        //
        // The gate runs only when the emitted header version is < 3, so it is
        // driven through `graph_build` with header version 0 directly: no
        // source can reach UBI data at a tree_version < 3 (the v6 predef is
        // frontend-gated), and at tree_version 3 the header is v3.
        let src = r#"unsignedBigInt("5") == unsignedBigInt("3")"#;
        let typed =
            typecheck_with_network(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet).unwrap();
        let emitted = emit_with_version(&typed, 3).unwrap();
        let root = Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(Box::new(emitted)),
        });
        for header_version in [0u8, 1, 2] {
            let err = graph_build(root.clone(), &[], header_version)
                .expect_err("UBI data must reject at the pre-segregation pre-v3 gate");
            assert!(matches!(&err, CompileError::Serializer { .. }), "{err:?}");
            assert_eq!(err.class(), "SerializerException");
        }
        graph_build(root, &[], 3).expect("the gate is off under a v3 header");
    }

    // ----- error paths -----

    #[test]
    fn serialize_mismatched_if_branches_rejects_assertion_error() {
        // compile_seed.json (6.0.6): REJECT 0:0 AssertionError.
        let err = compile(
            &ScriptEnv::new(),
            "serialize(if (HEIGHT > 5) SELF.value else SELF.id)",
            3,
            NetworkPrefix::Testnet,
        )
        .unwrap_err();
        assert_eq!(err.class(), "AssertionError");
        assert_eq!(err.pos(), 0);
    }

    #[test]
    fn graph_building_missing_method_reports_selector_position() {
        // compile_seed.json (6.0.6): the graph phase inherits Select's context.
        for (src, version, col) in [
            ("Coll(1, 2, 3).map", 3, 15),
            ("sigmaProp(1.toBytes.size == 1)", 2, 13),
        ] {
            let err = compile(&ScriptEnv::new(), src, version, NetworkPrefix::Testnet).unwrap_err();
            assert_eq!(err.class(), "GraphBuildingException", "{src}");
            assert_eq!(crate::span::line_col(src, err.pos()), (1, col), "{src}");
        }
    }

    // ----- error paths: GraphBuilding parity gates (ergo-compiler/docs/compiler-design-ledger.md D-C5) -----
    // Every oracle fact below: captured 2026-07-07, 3 identical runs,
    // committed as compile_seed.json vectors (except the ACCEPT boundaries
    // that byte-mismatch pending val-inline/pruning — the unused/aliased
    // multi-arg-definition boundaries — which are pinned here verdict-only;
    // the D-C4 fold-slot class is now tupled+committed, see the smoke vector).

    #[test]
    fn compile_bit_op_wrapped_in_sigmaprop_rejects_graph_building_class() {
        // Oracle: `cc sigmaProp((1 | 2) == 3)` → `REJECT 1:12
        // GraphBuildingException` (all of |,&,^,<<,>>,>>>,~ — the emit
        // BitOp/BitInversion arms; width matrix pinned in emit.rs tests).
        for src in ["sigmaProp((1 | 2) == 3)", "sigmaProp((~1) == -2)"] {
            let err = ct(src).expect_err(src);
            assert_eq!(err.class(), "GraphBuildingException", "{src}");
        }
        // Boolean ^ is BinXor, not a BitOp — still compiles.
        ct("sigmaProp((HEIGHT > 1) ^ (HEIGHT < 5))").expect("BinXor untouched");
    }

    #[test]
    fn compile_zero_arg_lambda_rejects_even_unused() {
        // Oracle: `cc { val f = {() => 1}; sigmaProp(f() == 1) }` → `REJECT
        // 1:12 GraphBuildingException`; the UNUSED variant rejects too
        // (`REJECT 1:17`) — the definition itself crashes Scala's graph
        // construction, before dead-code elimination.
        for src in [
            "{ val f = {() => 1}; sigmaProp(f() == 1) }",
            "{ val unused = {() => 1}; sigmaProp(true) }",
        ] {
            let err = ct(src).expect_err(src);
            assert_eq!(err.class(), "GraphBuildingException", "{src}");
        }
    }

    #[test]
    fn compile_multi_arg_application_rejects_definitions_and_hof_slots_accept() {
        // Rejects: every non-1-arg APPLICATION (direct, aliased, inline) —
        // oracle `REJECT GraphBuildingException` on all four.
        for src in [
            "{ val f = {(x: Int, y: Int) => x + y}; sigmaProp(f(1, 2) == 3) }",
            "{ val f = {(x: Int, y: Int, z: Int) => x + y + z}; sigmaProp(f(1, 2, 3) == 6) }",
            "{ val f = {(x: Int, y: Int) => x + y}; val g = f; sigmaProp(g(1, 2) == 3) }",
            "sigmaProp({(x: Int, y: Int) => x + y}(1, 2) == 3)",
        ] {
            let err = ct(src).expect_err(src);
            assert_eq!(err.class(), "GraphBuildingException", "{src}");
        }
        // Accepts (oracle OK): the multi-arg DEFINITION is fine — unused
        // val, un-applied alias, and both fold-callback forms (direct and
        // val-bound = the D-C4 both-accept class; our trees for these now
        // TUPLE to the evaluable 1-arg form, ledger D-C4/D-C5).
        for src in [
            "{ val unused = {(x: Int, y: Int) => x + y}; sigmaProp(true) }",
            "{ val f = {(x: Int, y: Int) => x + y}; val g = f; sigmaProp(true) }",
            "{ val f = {(a: Long, b: Long) => a + b}; sigmaProp(Coll(1L, 2L).fold(0L, f) == 3L) }",
            "sigmaProp(Coll(1L, 2L).fold(0L, {(a: Long, b: Long) => a + b}) == 3L)",
        ] {
            ct(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        }
    }

    #[test]
    fn compile_fold_slot_multi_arg_lambda_tuples_to_one_arg_funcvalue() {
        // D-C4: the fold's 2-arg lambda must reach `build_tree` as
        // a TUPLED 1-arg `FuncValue(STuple)` — the only on-chain-valid shape.
        // (The context-free smoke also byte-matches the oracle in
        // compile_semantic_parity via compile_seed.json; this pins the shape
        // through the full pipeline.)
        let r = ct("sigmaProp(Coll(1, 2).fold(0, {(a: Int, b: Int) => a + b}) == 3)")
            .expect("fold with a 2-arg lambda compiles");
        let fv = find_func_value(&r.ergo_tree.body).expect("a FuncValue in the fold op slot");
        let Payload::FuncValue { args, .. } = fv else {
            unreachable!()
        };
        assert_eq!(args.len(), 1, "multi-arg lambda tupled to a single arg");
        assert!(
            matches!(&args[0].1, Some(SigmaType::STuple(ts)) if ts.len() == 2),
            "the single arg is a 2-tuple, got {:?}",
            args[0].1
        );
    }

    #[test]
    fn compile_function_typed_lambda_param_rejects_match_error_class() {
        // Oracle: `REJECT 0:0 MatchError` — even when the parameter is never
        // applied in the body; the exemption is an UNUSED val binding
        // (pruned before the lowering that dies — fresh boundary capture).
        for src in [
            "{ val h = {(f: Int => Int) => f(10)}; sigmaProp(h({(x: Int) => x + 1}) == 11) }",
            "{ val h = {(f: Int => Int) => 1}; sigmaProp(h({(x: Int) => x}) == 1) }",
        ] {
            let err = ct(src).expect_err(src);
            assert_eq!(err.class(), "MatchError", "{src}");
        }
        // Oracle OK: unused val-bound SFunc-param lambda (pruned)...
        ct("{ val unused = {(f: Int => Int) => 1}; sigmaProp(true) }")
            .expect("unused SFunc-param lambda is pruned by Scala — must accept");
        // ...and a lambda RETURNING a lambda (curried) is not a
        // function-typed PARAMETER — accepted on both sides.
        ct("{ val f = {(x: Int) => {(y: Int) => x + y}}; sigmaProp(f(1)(2) == 3) }")
            .expect("curried lambda accepts");
    }

    #[test]
    fn compile_postfix_size_and_get_reg_range_reject_with_oracle_classes() {
        // Postfix residual `size` (emit gate; oracle `cc sigmaProp((OUTPUTS
        // size) >= 0)` → `REJECT 1:12 GraphBuildingException`).
        let err = ct("sigmaProp((OUTPUTS size) >= 0)").expect_err("postfix size");
        assert_eq!(err.class(), "GraphBuildingException");
        // getReg out-of-range literal (emit gate; oracle `REJECT 0:0
        // ArrayIndexOutOfBoundsException`); v6 method → tree_version 3.
        let err = compile(
            &ScriptEnv::new(),
            "sigmaProp(SELF.getReg[Int](100).isDefined)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect_err("out-of-range getReg");
        assert_eq!(err.class(), "ArrayIndexOutOfBoundsException");
        assert_eq!(err.pos(), 0);
    }

    #[test]
    fn compile_allzk_anyzk_reject_staging_exception_full_pipeline() {
        // D-C8: `allZK`/`anyZK` typecheck fine (the
        // typer's `predefined_env` has both names) but Scala's
        // `SigmaPredef.AllZKFunc`/`AnyZKFunc` register `PredefFuncInfo(
        // undefined)` as their irBuilder — genuinely unimplemented upstream,
        // not a porting gap. The typed tree
        // keeps the raw `Apply(Ident, args)` shape (byte-identical to the
        // oracle's `tce` residual), and `compiler.compile`'s GraphBuilding
        // stage throws `StagingException` reaching that unbound `Ident` —
        // live-probed 2026-07-07, ×3 identical runs: literal single-element,
        // literal multi-element, AND a val-bound `Coll` ALL reject
        // identically for both names. There is NO accepting form — the
        // "literal Coll unwraps to SigmaAnd/SigmaOr" shape this port used to
        // assume never fires for the direct function-call route (that
        // unwrap only applies to typed `SigmaAnd`/`SigmaOr` nodes built by
        // the `&&`/`||` OPERATORS, a disjoint code path).
        for src in [
            "allZK(Coll(proveDlog(g1)))",
            "anyZK(Coll(proveDlog(g1)))",
            "{ val c = Coll(proveDlog(g1)); allZK(c) }",
        ] {
            let err = compile_testnet(&generator_env(), src).expect_err(src);
            assert_eq!(err.class(), "StagingException", "{src}");
        }
    }

    /// Issue #332 (D-C8 generalized): a predef whose Scala irBuilder is a
    /// literal-only partial function, applied to EXPRESSION arguments,
    /// typechecks on both sides into a residual `Apply(Ident, args)` and is
    /// rejected by Scala's GraphBuilding stage — with the class fixed by the
    /// residual's arity (`GraphBuilding.scala:729-732` has one function-Apply
    /// rule, for exactly one argument). Oracle, 2026-09-07 (sigma-state
    /// 6.0.2, V=3): the two-id `getVarFromInput` forms `REJECT 1:11/1:85
    /// GraphBuildingException`; the one-argument forms `REJECT 0:0
    /// StagingException`. Before the fix every one of these surfaced as the
    /// internal `InvalidShape("Ident not bound ...")` message the issue was
    /// filed on. The method form with expression ids is the accepted door and
    /// is byte-exact against the oracle (compile_seed.json, golden_seed §27).
    #[test]
    fn compile_unlowered_predef_apply_rejects_with_scala_graph_building_class() {
        let env = ScriptEnv::new();
        // V=3: `getVarFromInput` is a V6 (EIP-50) surface on both the predef
        // and the `Context` method table.
        let compile_v3 = |src: &str| compile(&env, src, 3, NetworkPrefix::Testnet);
        // (source, oracle class, oracle `line:col`) — the GraphBuildingException
        // door cites the application's SourceContext (`throwError`, :457-458);
        // the StagingException door (`!!!`) carries none, oracle `0:0`.
        for (src, class, oracle_pos) in [
            (
                "{ val sib = INPUTS.indices.filter { (i: Int) => INPUTS(i).value > 0 }(0); \
                 sigmaProp(getVarFromInput[GroupElement](sib.toShort, 0.toByte).isDefined) }",
                "GraphBuildingException",
                (1, 85),
            ),
            (
                "sigmaProp(getVarFromInput[Int](0.toShort, 0.toByte).get == 7)",
                "GraphBuildingException",
                (1, 11),
            ),
            (
                "{ val i = INPUTS.size.toByte; sigmaProp(getVar[Int](i).isDefined) }",
                "StagingException",
                (0, 0),
            ),
            (
                "sigmaProp(getVar[Int](0.toByte).isDefined)",
                "StagingException",
                (0, 0),
            ),
            (
                "{ val i = INPUTS.size.toByte; executeFromVar[SigmaProp](i) }",
                "StagingException",
                (0, 0),
            ),
            (
                "sigmaProp(executeFromSelfReg[Boolean](INPUTS.size))",
                "StagingException",
                (0, 0),
            ),
            (
                "{ val s = \"abc\"; sigmaProp(fromBase16(s).size == 1) }",
                "StagingException",
                (0, 0),
            ),
            (
                "{ val s = \"5\"; sigmaProp(bigInt(s) > 0.toBigInt) }",
                "StagingException",
                (0, 0),
            ),
        ] {
            let err = compile_v3(src).expect_err(src);
            assert_eq!(err.class(), class, "{src}: {err}");
            let got = if err.pos() == 0 && oracle_pos == (0, 0) {
                (0, 0)
            } else {
                crate::span::line_col(src, err.pos())
            };
            assert_eq!(got, oracle_pos, "{src}: reject position vs oracle");
            assert!(
                !err.to_string().contains("invalid shape"),
                "{src}: user-reachable reject framed as a pipeline bug: {err}"
            );
        }
        // The literal-id form and the method form both compile (byte-exact
        // against the oracle: compile_seed.json).
        for src in [
            "sigmaProp(getVarFromInput[Int](0, 0).get == 7)",
            "{ val sib = INPUTS.indices.filter { (i: Int) => INPUTS(i).value > 0 }(0); \
             sigmaProp(CONTEXT.getVarFromInput[GroupElement](sib.toShort, 0.toByte).isDefined) }",
        ] {
            compile_v3(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        }
    }

    #[test]
    fn compile_constant_fold_overflow_rejects_arithmetic_exception_class() {
        // Oracle: `REJECT 0:0 ArithmeticException` on the whole family
        // (compile-time exact fold of constant +,-,* and casts-of-literals;
        // the fold runs in unused-val rhs and lambda bodies too).
        for src in [
            "sigmaProp(300.toByte < 0.toByte)",
            "sigmaProp(2147483647.toShort > 0.toShort)",
            "sigmaProp((2147483647 + 1) < 0)",
            "sigmaProp((9223372036854775807L + 1L) < 0L)",
            "sigmaProp((9223372036854775807L + 1) < 0L)", // folded Upcast(1) feeds the +
            "sigmaProp(9223372036854775807L * 2L > 0L)",
            "sigmaProp((127.toByte + 1.toByte) < 0.toByte)",
            "sigmaProp(-2147483647 - 2 < 0)",
            "sigmaProp((-(2147483647) - 2) < 0)", // parser folds -(<lit>) → the `-` fold fires
            "{ val unused = 2147483647 + 1; sigmaProp(true) }",
            "sigmaProp(Coll(1).map({(t: Int) => 2147483647 + 1})(0) < 0)",
            // folded arith chains INTO a parent fold (review follow-up probe)
            "sigmaProp(((2147483646 + 1) + 1) < 0)",
            // min/max propagate their folded constant into the parent check
            "sigmaProp((min(2147483647, 1) + 2147483647) < 0)",
            "sigmaProp((max(2147483647, 1) + 2147483647) < 0)",
            // mixed-width min: the typer's Upcast(1, SLong) folds first
            "sigmaProp((min(1, 9223372036854775807L) + 9223372036854775807L) < 0L)",
        ] {
            let err = ct(src).expect_err(src);
            assert_eq!(err.class(), "ArithmeticException", "{src}");
            assert_eq!(err.pos(), 0, "{src}");
        }
    }

    #[test]
    fn compile_fold_boundary_controls_still_accept() {
        // Oracle ACCEPT controls pinning what Scala does NOT compile-fold:
        // division (`1 / 0` compiles!), in-range folds, non-constant
        // operands, exactly-representable boundaries.
        for src in [
            "sigmaProp(1 / 0 == 0)",
            "sigmaProp((2147483647 + 0) < 0)",
            "sigmaProp((2147483646 + 1) < 0)",
            "sigmaProp((-9223372036854775807L - 1L) < 0L)", // exactly Long.MIN
            "sigmaProp((HEIGHT + 2147483647) > 0)",
            // min/max fold-through NON-overflow controls (oracle OK)
            "sigmaProp((min(1, 2) + 1) == 2)",
            "sigmaProp((max(1, 2) + 1) == 3)",
            // a non-constant min operand breaks the chain — no fold, no reject
            "sigmaProp((min(HEIGHT, 1) + 2147483647) > 0)",
            // Negation over a NON-literal folded constant stays unfolded on
            // both sides (probe-confirmed: oracle tree keeps the 0xF0 node)
            "sigmaProp((-(0 + 2147483647) - 2) < 0)",
        ] {
            ct(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        }
        // A cast of a NON-direct-constant subexpression is not folded even
        // when the subtree folds (oracle: `ccs sigmaProp((x * 100).toByte >
        // 0.toByte)` → OK, residual Downcast; x is the env constant 10).
        let mut env = ScriptEnv::new();
        env.insert("x", EnvValue::Int(10));
        compile(
            &env,
            "sigmaProp((x * 100).toByte > 0.toByte)",
            0,
            NetworkPrefix::Testnet,
        )
        .expect("cast of folded-but-not-direct constant stays unfolded — must accept");
    }

    #[test]
    fn compile_xorof_sigmaprop_coll_rejects_matching_oracle_verdict() {
        // Oracle: `cc xorOf(Coll(sigmaProp(true)))` → `REJECT 0:0
        // AssertionError` (GraphBuilding.scala:855-862 force-casts the input
        // to Coll[Boolean] and dies; see the emit XorOf arm). The class is
        // advisory — Java's AssertionError has no Rust analog — the REJECT
        // verdict is the parity fact.
        let err = ct("xorOf(Coll(sigmaProp(true)))").expect_err("must reject");
        assert!(matches!(&err, CompileError::Emit(_)), "{err:?}");
        // Boolean-element xorOf is untouched by the gate.
        ct("xorOf(Coll(true, false))").expect("boolean xorOf still compiles");
    }

    // ----- oracle parity -----

    #[test]
    fn compile_pk_bytes_and_addresses_match_oracle() {
        // The ONE byte-gated class at M3: a bare-constant root takes the
        // withoutSegregation branch on BOTH sides, so bytes AND both
        // addresses must match the oracle verbatim (capture provenance on
        // the ORACLE_PK_* consts above; testnet capture → testnet compile).
        let r = compile_testnet(
            &ScriptEnv::new(),
            r#"PK("3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN")"#,
        )
        .expect("compile");
        assert_eq!(hex::encode(&r.tree_bytes), ORACLE_PK_TREE_HEX);
        assert_eq!(r.p2s_address, ORACLE_PK_P2S);
        assert_eq!(r.p2sh_address, ORACLE_PK_P2SH);
        // The oracle P2S reply doubles as the forced-P2S pin: Scala's
        // Pay2SAddress answers P2S even for a bare ProveDlog constant, and
        // matching it proves we did not route through encode_address (which
        // would detect_p2pk this exact body and emit a P2PK address).
        // Belt-and-braces: the raw prefix byte is testnet|P2S = 0x13.
        let raw = bs58::decode(&r.p2s_address).into_vec().unwrap();
        assert_eq!(raw[0], 0x13, "testnet P2S prefix, not P2PK (0x11)");
    }

    /// A second bare-const pin beyond the PK class — and the oracle
    /// authority for the SigmaTyperTest env's `g2 = 2·G` value. The oracle
    /// constant-folds `proveDlog(g2)` into a bare `SigmaPropConstant`
    /// carrying the NORMALIZED compressed point, so its tree hex is a
    /// byte-level pin of the 2·G bytes the twin envs must bind.
    ///
    /// Oracle: `ccs proveDlog(g2)` →
    /// `OK 0008cd02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5
    ///  5AgXz2LADsxyCxEWvvHHpM9vKJsKbCwMjhXmVVrjH1dFtMgEupoAtSQd
    ///  rnwHaWHeaqaP7sCPFCF8VdN2Mxe72y4oLt8XKAt`
    /// (sigma-state 6.0.2, ORACLE_NETWORK=testnet). The D-C2 fold
    /// (`crate::lower`) collapses our `CreateProveDlog(Const)` into the SAME
    /// bare `SigmaPropConstant` the oracle emits — full tree bytes AND both
    /// addresses match, not just the 33-byte point inside the constant.
    #[test]
    fn compile_provedlog_two_g_point_bytes_match_oracle_fold() {
        let mut env = ScriptEnv::new();
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        let x = hex::decode("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
            .expect("valid hex");
        bytes[1..].copy_from_slice(&x);
        env.insert(
            "g2",
            EnvValue::GroupElement(GroupElement::from_bytes(bytes)),
        );
        let r = compile_testnet(&env, "proveDlog(g2)").expect("compile");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            "0008cd02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        );
        assert_eq!(
            r.p2s_address,
            "5AgXz2LADsxyCxEWvvHHpM9vKJsKbCwMjhXmVVrjH1dFtMgEupoAtSQd"
        );
        assert_eq!(r.p2sh_address, "rnwHaWHeaqaP7sCPFCF8VdN2Mxe72y4oLt8XKAt");
    }

    #[test]
    fn compile_sigmaprop_height_p2s_and_p2sh_match_oracle_after_segregation() {
        // Post-D-C1: the oracle tree `100104c801d191a37300`
        // (header 0x10) and ours are byte-identical, so the P2S address
        // MATCHES the oracle capture.
        let r = ct("sigmaProp(HEIGHT > 100)").expect("compile");
        assert_eq!(r.p2s_address, ORACLE_HGT_P2S);
        // The P2SH address hashes the constant-INLINED proposition
        // (`d191a304c801`) — segregation-invariant, so it matches regardless
        // of the D-C1 flip. Wherever Scala's IR reshapes the proposition
        // itself, the P2SH diverges (ergo-compiler/docs/compiler-design-ledger.md D-C7).
        assert_eq!(r.p2sh_address, ORACLE_HGT_P2SH);
    }

    // ----- oracle parity: lowerings/folds (ergo-compiler/docs/compiler-design-ledger.md D-C6) -----
    // Every oracle fact below: TyperOracle cc/ccs verbs, sigma-state 6.0.2,
    // ORACLE_TREE_VERSION=3, ORACLE_NETWORK=testnet
    // (committed as compile_seed.json vectors).
    // Our trees stay non-segregated (D-C1), so the ORACLE-comparable byte
    // surface is the P2SH address — it hashes the constant-inlined
    // PROPOSITION, which must be node-for-node identical after the fixes.

    #[test]
    fn compile_get_reg_literal_lowers_to_r5_bytes_and_oracle_p2sh() {
        // Oracle: `cc sigmaProp(SELF.getReg[Int](5).isDefined)` and
        // `cc sigmaProp(SELF.R5[Int].isDefined)` reply IDENTICALLY:
        // `1000d1e6c6a70504 2b6DJR5QoSgM31MUQ6 qzYN3szTjLnSbqXUA55vyCopdNpu88qJuPzmoks`.
        let get_reg = compile(
            &ScriptEnv::new(),
            "sigmaProp(SELF.getReg[Int](5).isDefined)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        let r5 = compile(
            &ScriptEnv::new(),
            "sigmaProp(SELF.R5[Int].isDefined)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        assert_eq!(get_reg.tree_bytes, r5.tree_bytes);
        // Segregated header 0x10, zero-entry table (no literal constant in
        // this register-accessor body) — byte-identical to the oracle capture.
        assert_eq!(
            hex::encode(&get_reg.tree_bytes),
            at_route_header(3, "1000d1e6c6a70504")
        );
        assert_eq!(
            get_reg.p2sh_address,
            "qzYN3szTjLnSbqXUA55vyCopdNpu88qJuPzmoks"
        );
        // Dynamic index keeps the MethodCall on BOTH sides (oracle:
        // `1000d1e6dc6313a701a304 … q1RuFk3PeKdvEbAb6dUZqVxYDZ5i8QdWg4DkK4Z`).
        let dynamic = compile(
            &ScriptEnv::new(),
            "sigmaProp(SELF.getReg[Int](HEIGHT).isDefined)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        assert_eq!(
            hex::encode(&dynamic.tree_bytes),
            at_route_header(3, "1000d1e6dc6313a701a304")
        );
        assert_eq!(
            dynamic.p2sh_address,
            "q1RuFk3PeKdvEbAb6dUZqVxYDZ5i8QdWg4DkK4Z"
        );
    }

    #[test]
    fn compile_val_bound_get_reg_index_stays_residual_method_call() {
        // getReg dynamic→static lowering residual, pinned verdict-only (NOT a
        // committed vector). `val` inlining (`crate::inline`) DOES eliminate
        // `val i`, so the index
        // becomes the inlined constant `4` — matching Scala's const-propagation
        // this far. What still diverges is the SECOND half: Scala lowers
        // `getReg[Int](4)` (a now-constant index) to the STATIC
        // `ExtractRegisterAs(Self, R4, Int)` (`cc { val i = 4;
        // sigmaProp(SELF.getReg[Int](i).isDefined) }` → `1000d1e6c6a70404`, zero
        // constants), whereas our emit fixed the getReg static-vs-dynamic shape
        // in the TYPED AST (where `i` was still a `ValUse`), so it stays a
        // dynamic `getReg` MethodCall with the inlined `4` as a
        // ConstPlaceholder. BOTH sides accept; the residual is the getReg
        // static lowering, no longer `val` inlining.
        let r = compile(
            &ScriptEnv::new(),
            "{ val i = 4; sigmaProp(SELF.getReg[Int](i).isDefined) }",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("both-accept residual must still compile");
        // Self-pin (NOT an oracle vector): route header v3, one SInt(4) constant
        // slot, dynamic getReg MethodCall over ConstPlaceholder(0) — differs
        // from the oracle's static `1000d1e6c6a70404` on the getReg lowering
        // only. A regression guard on our own deterministic output.
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(3, "10010408d1e6dc6313a701730004")
        );
    }

    #[test]
    fn compile_slice_explicit_type_arg_matches_unannotated_and_oracle_p2sh() {
        // Oracle: the annotated and un-annotated forms reply IDENTICALLY
        // (`ccs sigmaProp(arr1.slice[Byte](0, 1).size == 1)` =
        //  `ccs sigmaProp(arr1.slice(0, 1).size == 1)` →
        // `10040e020102040004020402d193b1b47300730173027303 …
        //  rgwBvuzJFRePZZ1FJp4qddZq8KXpjkdA5a8hfbJ`).
        let mut env = ScriptEnv::new();
        env.insert("arr1", EnvValue::ByteArray(vec![1, 2]));
        let annotated = compile(
            &env,
            "sigmaProp(arr1.slice[Byte](0, 1).size == 1)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        let plain = compile(
            &env,
            "sigmaProp(arr1.slice(0, 1).size == 1)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        assert_eq!(annotated.tree_bytes, plain.tree_bytes);
        // Segregated, byte-identical to the oracle capture above.
        assert_eq!(
            hex::encode(&annotated.tree_bytes),
            at_route_header(3, "10040e020102040004020402d193b1b47300730173027303")
        );
        assert_eq!(
            annotated.p2sh_address,
            "rgwBvuzJFRePZZ1FJp4qddZq8KXpjkdA5a8hfbJ"
        );
    }

    #[test]
    fn compile_numeric_const_fold_matches_oracle_p2sh() {
        // Oracle: `ccs sigmaProp(x.toBytes.size == 4)` →
        // `10020e040000000a0408d193b173007301 … qApjfu2kT7Lr8bYG7c4UMKgYJSPD32SkbBDAQMD`
        // (x = 10; the folded big-endian Coll[Byte] constant), and
        // `ccs sigmaProp(x.toBits.size == 32)` →
        // `10020d20000000500440d193b173007301 … qse65TyiDnutjxRzCP1mnCttRKWZqPrhnsvG7cg`.
        let mut env = ScriptEnv::new();
        env.insert("x", EnvValue::Int(10));
        let bytes = compile(
            &env,
            "sigmaProp(x.toBytes.size == 4)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        assert_eq!(
            hex::encode(&bytes.tree_bytes),
            at_route_header(3, "10020e040000000a0408d193b173007301")
        );
        assert_eq!(
            bytes.p2sh_address,
            "qApjfu2kT7Lr8bYG7c4UMKgYJSPD32SkbBDAQMD"
        );
        let bits = compile(
            &env,
            "sigmaProp(x.toBits.size == 32)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        assert_eq!(
            hex::encode(&bits.tree_bytes),
            at_route_header(3, "10020d20000000500440d193b173007301")
        );
        assert_eq!(bits.p2sh_address, "qse65TyiDnutjxRzCP1mnCttRKWZqPrhnsvG7cg");
    }

    #[test]
    fn compile_bitwise_or_xor_fold_values_pinned() {
        // Value-distinguishing forms of the bitwise folds: the whole equality
        // folds to `sigmaProp(true)` ONLY if the folded byte VALUE is right
        // (`5 | 3 = 7`, `5 ^ 3 = 6`) — a wrong value would leave a residual
        // `Eq(<byte>, <byte>)` (or fold to `false`), so this pins the value.
        //
        // With the cast fold (`5.toByte`, `3.toByte`,
        // `7.toByte`/`6.toByte` all fold to bare Byte constants) AND the
        // bitwiseOr/Xor-of-constants fold feeding two equal Byte
        // constants into the `Eq`, the generic engine's `Const == Const →
        // true` closes it: byte-identical to the oracle (`10010101d17300`).
        let env = ScriptEnv::new();
        let cv3 = |src| compile(&env, src, 3, NetworkPrefix::Testnet);
        let or = cv3("sigmaProp((5.toByte.bitwiseOr(3.toByte)) == 7.toByte)").expect("compile");
        let folded_true = at_route_header(3, "10010101d17300");
        assert_eq!(hex::encode(&or.tree_bytes), folded_true);
        let xor = cv3("sigmaProp((5.toByte.bitwiseXor(3.toByte)) == 6.toByte)").expect("compile");
        assert_eq!(hex::encode(&xor.tree_bytes), folded_true);
    }

    #[test]
    fn compile_cast_chain_keeps_only_innermost_fold_matching_oracle_probe_34() {
        // A literal cast CHAIN folds ONLY the cast immediately adjacent to the literal —
        // `1.toByte` folds to a bare `Const(Byte, 1)`, but the two outer
        // `.toLong`/`.toBigInt` casts stay real `Upcast` nodes wrapping it,
        // exactly like Scala's `GraphBuilding.scala:514-518` (a
        // non-recursive structural match against the untouched AST child).
        // Byte-exact vs. the oracle capture — NOT a self-oracle: this is
        // the live-recaptured, committed `p2sh_address`
        // (`rnuja5Bnkuz4BzMETLRwybfPAo6VBt4eC4dP3CL`) too.
        let r = ct("sigmaProp(1.toByte.toLong.toBigInt > 0.toBigInt)").expect("compile");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            "10020201060100d1917e7e730005067301"
        );
        assert_eq!(r.p2sh_address, "rnuja5Bnkuz4BzMETLRwybfPAo6VBt4eC4dP3CL");
        // Structural pin, same invariant from the AST side: exactly TWO
        // real `Upcast` (0x7E) nodes remain over a folded `Const(Byte, 1)`
        // — a cascade-fold bug would collapse both into a single
        // `Const(BigInt, 1)` and this match would fail to find any cast
        // node at all. Inspected on the PRE-segregation tree (`emit` +
        // `fold_direct_const_casts` directly): `r.ergo_tree.body` has
        // already been segregated into a `ConstPlaceholder`, which would
        // hide the very shape this test pins.
        let folded = folded_root("sigmaProp(1.toByte.toLong.toBigInt > 0.toBigInt)");
        let Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(gt),
        }) = &folded
        else {
            panic!("root must be BoolToSigmaProp: {folded:?}");
        };
        let Expr::Op(IrNode {
            opcode: 0x91,
            payload: Payload::Two(lhs, _rhs),
        }) = gt.as_ref()
        else {
            panic!("expected GT: {gt:?}");
        };
        let Expr::Op(IrNode {
            opcode: 0x7E,
            payload: Payload::NumericCast { input: inner1, .. },
        }) = lhs.as_ref()
        else {
            panic!("expected outer Upcast (toBigInt): {lhs:?}");
        };
        let Expr::Op(IrNode {
            opcode: 0x7E,
            payload: Payload::NumericCast { input: inner2, .. },
        }) = inner1.as_ref()
        else {
            panic!("expected middle Upcast (toLong): {inner1:?}");
        };
        assert!(
            matches!(
                inner2.as_ref(),
                Expr::Const {
                    tpe: SigmaType::SByte,
                    val: SigmaValue::Byte(1),
                }
            ),
            "innermost cast must have folded to a bare Const(Byte, 1): {inner2:?}"
        );
    }

    #[test]
    fn compile_cast_chain_depth_three_nested_under_gt_keeps_all_outer_casts() {
        // Generalizes the probe-34 invariant one nesting level deeper
        // (`1.toByte.toShort.toLong.toBigInt`, 4 casts total): the
        // anti-cascade rule Scala's structural match implements
        // (GraphBuilding.scala:514-518, depth-independent by construction —
        // it only ever inspects ONE node's immediate, untouched child) must
        // leave THREE real `Upcast` nodes over the folded innermost
        // constant, not just the two probe-34 pins. This is a
        // self-consistency shape check on OUR OWN non-cascading discipline
        // (not an independent oracle round-trip — the underlying rule is
        // already oracle-verified at depth 2 above; this extends it
        // structurally to depth 3, which the fold's node-local recursion
        // makes mechanically identical).
        let r = ct("sigmaProp(1.toByte.toShort.toLong.toBigInt > 0.toBigInt)").expect("compile");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            "10020201060100d1917e7e7e73000305067301"
        );
        fn cast_depth_over_byte_const(e: &Expr) -> usize {
            match e {
                Expr::Op(IrNode {
                    opcode: 0x7E,
                    payload: Payload::NumericCast { input, .. },
                }) => 1 + cast_depth_over_byte_const(input),
                Expr::Const {
                    tpe: SigmaType::SByte,
                    val: SigmaValue::Byte(1),
                } => 0,
                other => panic!("expected an Upcast chain over Const(Byte, 1): {other:?}"),
            }
        }
        // Inspected on the PRE-segregation tree — see `folded_root`'s docs.
        let folded = folded_root("sigmaProp(1.toByte.toShort.toLong.toBigInt > 0.toBigInt)");
        let Expr::Op(IrNode {
            opcode: 0xD1,
            payload: Payload::One(gt),
        }) = &folded
        else {
            panic!("root must be BoolToSigmaProp: {folded:?}");
        };
        let Expr::Op(IrNode {
            opcode: 0x91,
            payload: Payload::Two(lhs, _rhs),
        }) = gt.as_ref()
        else {
            panic!("expected GT: {gt:?}");
        };
        assert_eq!(
            cast_depth_over_byte_const(lhs),
            3,
            "depth-3 chain must keep exactly 3 real Upcast nodes, not cascade-fold"
        );
    }

    #[test]
    fn compile_sizeof_coll_literal_folds_to_clean_v0_bytes() {
        // An empty `Coll[UnsignedBigInt]()` literal's element TYPE code is
        // v3-only and cannot appear on the v0 wire — bytes our own
        // `read_ergo_tree` refuses (a stranded-funds P2S). The SizeOf fold
        // keeps it off the wire, matching Scala's
        // GraphBuilding fold (oracle: `.size == 0` → the fully-folded
        // `10010101d17300`; `.size.toLong == SELF.value` →
        // `10010400d1937e730005c1a7 … pvyEFnLjY1hb7ebaccofdS88Z9v1WwKxUzUB4y9`
        // — the `.size` folds to Int 0 even when the surrounding expression
        // cannot fold).
        let r = compile(
            &ScriptEnv::new(),
            "sigmaProp(Coll[UnsignedBigInt]().size == 0)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        // The generic const fold folds `.size` → Int 0 AND the
        // enclosing `0 == 0` → `sigmaProp(true)`, byte-identical to the oracle
        // (`10010101d17300`). The SizeOf fold erases the empty
        // `Coll[UnsignedBigInt]()` BEFORE the v0-data gate, so the
        // stranded-funds invariant above holds here too.
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(3, "10010101d17300")
        );
        assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree);
        let r = compile(
            &ScriptEnv::new(),
            "sigmaProp(Coll[UnsignedBigInt]().size.toLong == SELF.value)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        // Shape-identical to the oracle here (the `.size` fold matches Scala,
        // the surrounding expression is un-foldable on BOTH sides) — so our
        // segregated bytes are byte-identical to the oracle capture.
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(3, "10010400d1937e730005c1a7")
        );
        assert_eq!(r.p2sh_address, "pvyEFnLjY1hb7ebaccofdS88Z9v1WwKxUzUB4y9");
        // The `.size` fold covers NON-constant elements too (a `Coll(HEIGHT)`
        // literal folds to Int 1 regardless of item constancy); the generic
        // `Const == Const → true` fold then closes the equality,
        // byte-identical to the oracle (`10010101d17300`).
        let r = ct("sigmaProp(Coll(HEIGHT).size == 1)").expect("compile");
        assert_eq!(hex::encode(&r.tree_bytes), "10010101d17300");
        // Discarded elements are still verdict-checked: children fold BEFORE a
        // parent's SizeOf, so the overflow in the dropped item still rejects
        // (oracle rejects this too).
        let err = ct("sigmaProp(Coll(2147483647 + 1).size == 1)").expect_err("overflow");
        assert_eq!(err.class(), "ArithmeticException");
    }

    #[test]
    fn compiled_v6_type_outputs_carry_scala_header3_bytes() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/ergoscript/compiled-reader/cases.json"
        ))
        .unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        for case in cases {
            assert_eq!(case["compile_outcome"], "COMPILE_ACCEPT");
            for result in case["reader_results"].as_array().unwrap() {
                assert_eq!(result["outcome"], "READ_ERROR");
            }
            // The fixture's v0-header bytes are what the pinned reader
            // refuses; the route writes header v3 at tree_version 3, and those
            // bytes are the fixture's Scala-captured `header3_control_hex`.
            let source = case["source"].as_str().unwrap();
            let r = compile(&ScriptEnv::new(), source, 3, NetworkPrefix::Testnet)
                .unwrap_or_else(|e| panic!("{}: {e:?}", case["id"]));
            assert_eq!(
                hex::encode(&r.tree_bytes),
                case["header3_control_hex"].as_str().unwrap(),
                "{}",
                case["id"]
            );
            assert_eq!(case["header3_control_result"]["outcome"], "READ_RIGHT");
            assert_eq!(
                at_route_header(3, case["tree_hex"].as_str().unwrap()),
                case["header3_control_hex"].as_str().unwrap(),
                "{}: helper vs Scala header-3 bytes",
                case["id"]
            );
            assert_eq!(
                r.p2s_address,
                encode_p2s(NetworkPrefix::Testnet, &r.tree_bytes),
                "{}",
                case["id"]
            );
        }
    }

    #[test]
    fn compile_bare_from_big_endian_bytes_rejects_below_tv3_matching_oracle() {
        // the BARE `fromBigEndianBytes[T]` predef (typer/predef_ir
        // `global_deserialize`) builds `MethodCall(Global, m)` DIRECTLY, bypassing
        // the version-scoped SGlobal method table the dotted `Global.<m>` form
        // resolves against. Scala exposes `fromBigEndianBytes` on `SGlobal` ONLY at
        // `isV3OrLaterErgoTreeVersion` (`SGlobalMethods.getMethods`,
        // methods.scala:2001-2021, pinned v6.0.2 — the v5 SGlobal set is just
        // {groupGenerator, xor}); GraphBuilding throws `GraphBuildingException` on
        // the residual MethodCall under v5 activation. The emit-time
        // GraphBuilding-parity gate rejects it — class-exact vs the oracle
        // (ORACLE_TREE_VERSION=0/1/2:
        // `REJECT 0:0 GraphBuildingException`); at tv=3 both accept, byte-identical.
        let src = "sigmaProp(fromBigEndianBytes[Int](Coll[Byte](0.toByte)) > 0)";
        for tv in [0u8, 1, 2] {
            let err = compile(&ScriptEnv::new(), src, tv, NetworkPrefix::Testnet)
                .expect_err(&format!("tv={tv}: bare fromBigEndianBytes must reject"));
            assert!(matches!(&err, CompileError::Emit(_)), "tv={tv}: {err:?}");
            assert_eq!(err.class(), "GraphBuildingException", "tv={tv}");
        }
        // tv=3: accepts; body byte-identical to the oracle capture, under
        // the route's v3 header.
        let r = compile(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet)
            .expect("bare fromBigEndianBytes accepts at tv=3");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(3, "100202000400d191dc6a05dd018301027300047301")
        );
        // The dotted `Global.fromBigEndianBytes` form stays typer-rejected at
        // tv<3 (method not in the v5 SGlobal table) — the leak was bare-only.
        let dotted = compile(
            &ScriptEnv::new(),
            "sigmaProp(Global.fromBigEndianBytes[Int](Coll[Byte](0.toByte)) > 0)",
            0,
            NetworkPrefix::Testnet,
        )
        .expect_err("dotted form must reject at tv=0");
        assert!(matches!(&dotted, CompileError::Type(_)), "{dotted:?}");
    }

    #[test]
    fn compile_prove_dlog_generator_folds_to_bare_const_matching_pk_oracle() {
        // Oracle capture, line 3: `cce proveDlog(g1)` → the SAME reply as
        // the PK line (tree `0008cd0279be...`, both addresses identical):
        // Scala's IR pipeline constant-folds CreateProveDlog(const) →
        // SigmaPropConstant at the GraphBuilding stage (g1 = the generator =
        // the PK test key).
        //
        // `crate::lower`'s D-C2 fold runs BEFORE
        // `build_tree`, so our `CreateProveDlog(Const)` folds to the SAME
        // bare `SigmaPropConstant` the oracle emits — the root is bare, so
        // it takes `withoutSegregation` (header `0x00`, empty constants
        // table) exactly like the PK vector, and every byte/address matches
        // the oracle verbatim.
        let r = compile_testnet(&generator_env(), "proveDlog(g1)").expect("compile");
        assert_eq!(r.tree_bytes[0], 0x00, "folded bare root, no segregation");
        assert!(r.ergo_tree.constants.is_empty());
        assert!(matches!(
            &r.ergo_tree.body,
            Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(prop),
            } if matches!(**prop, SigmaBoolean::ProveDlog(_))
        ));
        assert_eq!(hex::encode(&r.tree_bytes), ORACLE_PK_TREE_HEX);
        assert_eq!(r.p2s_address, ORACLE_PK_P2S);
        assert_eq!(r.p2sh_address, ORACLE_PK_P2SH);
    }

    #[test]
    fn compile_isproven_bool_and_reconstructs_binand_matching_oracle() {
        // D-C3: `sigmaProp(true) && (1 == 1)` — the SigmaProp
        // operand's `.isProven` fuses (`SigmaPropIsProven(BoolToSigmaProp(true))
        // → true`) BEFORE the fold, exposing `BinAnd(true, EQ(1,1))`. The fold
        // reduces `EQ(1,1) → true` but keeps `BinAnd` (lazy, never const-folded),
        // and the Boolean root re-wraps in `BoolToSigmaProp` — byte-identical to
        // the oracle `BoolToSigmaProp(BinAnd(true, true))` (`1000d1ed8503`; the
        // `85` bool-pair compaction extracts ZERO constants, header `0x10`/`00`).
        for src in ["sigmaProp(true) && (1 == 1)", "(1 == 1) && sigmaProp(true)"] {
            let r = compile(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet).expect(src);
            assert_eq!(
                hex::encode(&r.tree_bytes),
                at_route_header(3, "1000d1ed8503"),
                "{src}"
            );
            assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree, "{src}");
        }
    }

    #[test]
    fn compile_isproven_bool_xor_folds_to_false_matching_oracle() {
        // D-C3: `sigmaProp(true) ^ (1 == 1)` — same isProven fusion
        // exposes `BinXor(true, EQ(1,1))`; unlike BinAnd, BinXor IS eagerly
        // const-folded (`true ^ true → false`), so the whole XOR collapses to a
        // `false` constant. Segregation extracts it into the constants table
        // (`0100` = SBoolean/false) with a placeholder body — byte-identical to
        // the oracle `BoolToSigmaProp(placeholder0=false)` (`10010100d17300`).
        for src in ["sigmaProp(true) ^ (1 == 1)", "(1 == 1) ^ sigmaProp(true)"] {
            let r = compile(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet).expect(src);
            assert_eq!(
                hex::encode(&r.tree_bytes),
                at_route_header(3, "10010100d17300"),
                "{src}"
            );
            assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree, "{src}");
        }
    }

    #[test]
    fn compile_allof_singleton_provedlog_strips_isproven_to_bare_const() {
        // D-C3: `allOf(Coll(proveDlog(g1)))` — the lowering block
        // (D-C2 `CreateProveDlog(const)` fold + single-element `AllOf` unwrap)
        // exposes `BoolToSigmaProp(SigmaPropIsProven(Const{SigmaProp}))`, which
        // the post-lower top-level `removeIsProven` strips to the bare
        // `SigmaPropConstant` root. Bare root → `withoutSegregation` (header
        // `0x00`), byte-identical to the oracle `0008cd0279be…` — the SAME tree
        // as `proveDlog(g1)`/PK.
        let r = compile(
            &generator_env(),
            "allOf(Coll(proveDlog(g1)))",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        // Route header v3 for a bare root: 0x0B (version 3 + size bit, no
        // segregation bit).
        assert_eq!(r.tree_bytes[0], 0x0b, "bare root, no segregation");
        assert!(matches!(
            &r.ergo_tree.body,
            Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(prop),
            } if matches!(**prop, SigmaBoolean::ProveDlog(_))
        ));
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(
                3,
                "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            )
        );
        assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree);
    }

    #[test]
    fn compile_bare_singleton_lowering_matches_oracle_property_call() {
        // D-C7: bare `LastBlockUtxoRootHash` and bare `groupGenerator` are NOT
        // `IsContextProperty` primitives on the Scala side — both re-emit as
        // `PropertyCall`s. Oracle-confirmed 2026-07-07, `ORACLE_TREE_VERSION=3`:
        for (src, oracle_hex) in [
            (
                "sigmaProp(LastBlockUtxoRootHash.digest.size > 0)",
                "10010400d191b1db6401db6509fe7300",
            ),
            (
                "sigmaProp(groupGenerator.getEncoded.size > 0)",
                "10010400d191b1db0702db6a01dd7300",
            ),
        ] {
            let r = compile(&ScriptEnv::new(), src, 3, NetworkPrefix::Testnet).expect(src);
            assert_eq!(
                hex::encode(&r.tree_bytes),
                at_route_header(3, oracle_hex),
                "{src}"
            );
            assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree, "{src}");
        }
    }

    #[test]
    fn compile_deserialize_constant_matches_oracle() {
        // D-T2: `deserialize[Int]("Jq")` decodes
        // (Base58) to bytes `04 0a` — `IntConstant(5)` — and folds through the
        // generic constant fold (`5 == 5` → `true`) exactly like the oracle.
        // Oracle-confirmed 2026-07-07: `sigmaProp(deserialize[Int]("Jq") == 5)`
        // → `10010101d17300`.
        let r = compile(
            &ScriptEnv::new(),
            "sigmaProp(deserialize[Int](\"Jq\") == 5)",
            3,
            NetworkPrefix::Testnet,
        )
        .expect("compile");
        assert_eq!(
            hex::encode(&r.tree_bytes),
            at_route_header(3, "10010101d17300")
        );
        assert_eq!(reparse_v3(&r.tree_bytes), r.ergo_tree);
    }
}
