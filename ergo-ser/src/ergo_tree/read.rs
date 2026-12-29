//! ErgoTree deserialization: the lenient consensus reader with Scala's
//! soft-fork wrap semantics (`UnparsedErgoTree`), declared-size handling,
//! version scoping, and the shared depth/position budgets.
//! Oracle: test-vectors/scala/const_placeholder_bounds.json

use std::sync::Arc;

use ergo_primitives::reader::{
    ConstantStore, ReadError, UnresolvedMethodCheckpoint, UnrestoredConstantStore, VlqReader,
};

use crate::opcode::{self, ParsedRoot};
use crate::sigma_value::read_constant;

use super::{
    ErgoTree, CONSTANTS_VEC_SOFT_CAP, CONSTANT_SEGREGATION_FLAG, MAX_PROPOSITION_BYTES,
    MAX_SUPPORTED_TREE_VERSION, RESERVED_HEADER_MASK, SIZE_FLAG, VERSION_MASK,
};

/// Deserialize an ErgoTree from bytes.
///
/// A successfully parsed tree consumes its constants and one opcode expression,
/// leaving following fields available. Size-delimited soft-fork trees retain the
/// declared byte region as an opaque tree; their boundary follows Scala's wrap
/// semantics. Parsing and box/script acceptance are separate gates.
pub fn read_ergo_tree(r: &mut VlqReader) -> Result<ErgoTree, ReadError> {
    let (tree, _was_wrapped) = read_ergo_tree_tracking_wrap(r)?;
    Ok(tree)
}

/// Read an ErgoTree under an explicit activated script version.
///
/// Activation and the emitted header remain separate: Scala selects validation
/// rules using activation, but `TypeSerializer.embeddableIdToType` selects its
/// table using the tree's version. This helper preserves header-based membership
/// and temporarily clears the low-level type-table override. It restores both
/// reader settings on success or failure. Parsing remains the lenient tree
/// reader; box/script acceptance gates are separate.
pub fn read_ergo_tree_with_activated_version(
    r: &mut VlqReader,
    activated_version: u8,
) -> Result<ErgoTree, ReadError> {
    let saved_activation = r.set_activated_script_version(Some(activated_version));
    let saved_table = r.embeddable_activated_version();
    r.set_embeddable_activated_version(None);
    let result = read_ergo_tree_tracking_wrap(r);
    r.set_embeddable_activated_version(saved_table);
    r.set_activated_script_version(saved_activation);
    result.map(|(tree, _was_wrapped)| tree)
}

/// The size a tree declares for the bytes after its size field.
/// `ErgoTreeSerializer.deserializeErgoTree` refuses one that is negative (it is
/// read with `getUInt().toInt`) or whose end does not fit an `Int`, bounds the
/// reads of the tree by it, and refuses a tree that does not end exactly there,
/// or one it would keep unparsed after reading past it. Each of these is a
/// `SerializerException`, which no enclosing tree is kept unparsed for.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L141-L239>
#[derive(Clone, Copy)]
struct DeclaredSize(usize);

impl DeclaredSize {
    fn read(r: &mut VlqReader) -> Result<Self, ReadError> {
        let size = r.get_uint_to_i32()?;
        match usize::try_from(size) {
            Ok(size) if r.position().saturating_add(size) <= i32::MAX as usize => Ok(Self(size)),
            _ => Err(ReadError::HardReject(format!(
                "invalid declared ErgoTree size {size}"
            ))),
        }
    }

    /// A tree whose root is a SigmaProp ends where it declares to.
    fn check_end(self, body_len: usize) -> Result<(), ReadError> {
        if body_len == self.0 {
            return Ok(());
        }
        Err(ReadError::HardReject(format!(
            "ErgoTree parsed size {body_len} does not match declared size {}",
            self.0
        )))
    }

    /// The bytes of a tree to keep unparsed, from its header on, with `r`
    /// moved from the body's start to the declared end. `body_read` is how far
    /// into the body the reader was when the validation rule failed.
    fn take_unparsed(
        self,
        r: &mut VlqReader,
        tree_start: usize,
        body_read: usize,
    ) -> Result<Vec<u8>, ReadError> {
        if body_read > self.0 {
            return Err(ReadError::HardReject(format!(
                "ErgoTree exceeds declared size {}",
                self.0
            )));
        }
        let end = r.position().saturating_add(self.0);
        if self.0 > r.remaining() {
            return Err(ReadError::HardReject(format!(
                "ErgoTree declared size {} is past the end of the input",
                self.0
            )));
        }
        r.set_position(end);
        Ok(r.data_slice(tree_start, end).to_vec())
    }
}

/// Also reports local soft-fork wrapping. Wrapped trees establish no parsed
/// expression boundary; see [`wrapped_tree_template`] for their template.
pub(crate) fn read_ergo_tree_tracking_wrap(
    r: &mut VlqReader,
) -> Result<(ErgoTree, bool), ReadError> {
    read_ergo_tree_tracking_template(r).map(|(tree, wrapped, _)| (tree, wrapped))
}

/// Record the original expression slice while parsing. Scala's cached
/// `ErgoTree.template` strips the received header and constants, rather than
/// serializing the normalized expression again. Wrapped trees have no parsed
/// template range; [`wrapped_tree_template`] re-reads their retained bytes.
pub(super) fn read_ergo_tree_tracking_template(
    r: &mut VlqReader,
) -> Result<(ErgoTree, bool, Option<std::ops::Range<usize>>), ReadError> {
    let tree_start = r.position();
    // A tree that starts a fresh top-level reader starts Scala's reader too, so
    // its `valDefTypeStore` is empty and unbound uses are decidable.
    if tree_start == 0 && r.nesting_depth_base() == 0 {
        r.track_val_bindings();
    }
    let header = r.get_u8()?;
    let version = header & VERSION_MASK;
    let has_size = header & SIZE_FLAG != 0;
    let constant_segregation = header & CONSTANT_SEGREGATION_FLAG != 0;

    if has_size {
        let declared_size = DeclaredSize::read(r)?;
        let body_start = r.position();

        // From activated 2 on, a future-version tree is wrapped LENIENTLY here
        // without looking at its body (the conformance hook feeds size-stripped
        // trees, template-hashing relies on the wrap); the box-script layer then
        // hard-rejects it via `check_tree_version_supported`, as Scala's
        // `VersionContext.withVersions` throws when treeVersion > activated. The
        // reader advances to the declared-size end, as on every wrap path.
        // Below JIT activation the VersionContext require is inert, so the
        // reference parses a future-version body with that tree version: a
        // ValidationException wraps, any other failure is a hard reject, and a
        // successful parse yields a tree that re-serializes from its AST. Take
        // the ordinary parse path there; only from activation 2 on is the body
        // never looked at. An unset scope is the reference default, activated 1.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L141-L209
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/VersionContext.scala#L17-L21
        if version > MAX_SUPPORTED_TREE_VERSION
            && (super::reader_activated_script_version(r) as i8)
                >= super::JIT_ACTIVATION_VERSION as i8
        {
            let full = declared_size.take_unparsed(r, tree_start, 0)?;
            r.note_degraded_tree();
            return Ok((
                unparsed_soft_fork_tree(version, has_size, constant_segregation, full, None),
                true,
                None,
            ));
        }

        // Parse the body on a view of all remaining bytes WITHOUT advancing `r`,
        // bounded by a POSITION LIMIT. `parse_body` is structure-delimited — it
        // reads exactly the root expression — so `inner.position()` is the true
        // body length. A body that passes the limit fails the parse with the
        // `ValidationException` of `CheckPositionLimit` (rule 1014), as in Scala.
        //
        // The limit is the smaller of `startPos + MaxPropositionSize` (set BEFORE
        // the header + size are read) and the declared end. It is checked as
        // `position > positionLimit` BEFORE each read, so a final read that
        // BEGINS exactly at the limit still proceeds and can run over it. The
        // reader's `position_limit` mirrors that begin-check precisely; using it
        // (rather than truncating the view) matches Scala's boundary
        // byte-for-byte. It is relative to the inner view that starts at
        // `body_start`.
        let body_budget = MAX_PROPOSITION_BYTES
            .saturating_sub(body_start - tree_start)
            .min(declared_size.0);
        // The body's reader level starts where `r`'s is; the frames it leaves
        // open at a throw that degrades the tree are counted below.
        let entry_level = r.scala_level();
        let (
            parsed,
            unresolved_checkpoint,
            body_consumed,
            inner_ges,
            header_spans,
            (level_after, leaked_after),
        ) = {
            let body_view = r.data_slice(body_start, body_start + r.remaining());
            let mut inner = VlqReader::new(body_view);
            if r.collects_header_spans() {
                inner.enable_header_spans();
            }
            inner.set_position_limit(Some(body_budget));
            // Propagate trust into the body sub-reader so a high-version tree
            // nested in this size-delimited tree's body / segregated constants
            // (an `SBox` constant reached via `skip_ergo_tree`) stays lenient when
            // the outer reader is decoding a trusted stored box. No effect on the
            // (default, untrusted) consensus path.
            inner.set_trusted(r.is_trusted());
            // This tree catches a method-resolution failure in its body and
            // constants, and anything nested in them that no tree in between
            // catches first, and keeps itself unparsed.
            inner.set_defers_unresolved_methods(true);
            // Likewise the activated-version scope: Scala's `VersionContext` is
            // ambient to the whole nested parse, so a nested box script inside
            // this body is gated against the same activated version as the
            // outer reader (`check_tree_version_supported`).
            inner.set_activated_script_version(r.activated_script_version());
            // Gate embeddable type codes (e.g. SUnsignedBigInt, v6-only) against
            // this tree's header version, like Scala's version-scoped
            // `getEmbeddableType`. Covers segregated constants + the body.
            inner.set_ergo_tree_version(Some(version));
            // Preserve a caller's low-level type-table override. The public
            // whole-tree activated helper clears it before entering this path;
            // ordinary tree parsing selects membership from the header.
            inner.set_embeddable_activated_version(r.embeddable_activated_version());
            // Scala parses this body on the SAME reader, so its nesting level
            // (`CoreByteReader.lvl`) keeps climbing across the boundary. This
            // view is a separate reader, so carry the level base over by hand:
            // otherwise a size-delimited tree nested inside an `SBox` constant
            // restarts the MaxTreeDepth budget at 0 and the
            // box -> tree -> constant -> box cycle recurses until the native
            // stack overflows. Inert for a top-level tree, where the base is 0.
            inner.set_nesting_depth_base(r.nesting_depth_base());
            inner.set_scala_level(entry_level);
            inner.set_leaked_levels(r.leaked_levels());
            // The body shares Scala's reader, and with it the binding store,
            // including bindings made before a failure that is then wrapped.
            inner.set_val_bindings(r.val_bindings().cloned());
            inner.set_binding_types(r.binding_types().cloned());
            // It also shares the constant store: until `parse_body` installs
            // this tree's own, the store `r` holds is current, both for
            // placeholders in this tree's segregated constants (a box register
            // value) and for a failure before them, which leaves it in place.
            inner.replace_constant_store(r.constant_store().cloned());
            // And the `wasDeserialize` flag, which the body may leave set.
            inner.replace_was_deserialize(r.was_deserialize());
            let parsed = parse_body(&mut inner, header, has_size, constant_segregation);
            // Past a method that does not resolve, Scala has thrown: the
            // bindings the parse made after it are not on its reader.
            let (bindings, types, writes) = match inner.unresolved_method_checkpoint() {
                Some(checkpoint) => (
                    checkpoint.val_bindings.clone(),
                    checkpoint.binding_types.clone(),
                    checkpoint.binding_writes,
                ),
                None => (
                    inner.val_bindings().cloned(),
                    inner.binding_types().cloned(),
                    inner.binding_writes(),
                ),
            };
            r.set_val_bindings(bindings);
            r.set_binding_types(types);
            r.add_binding_writes(writes);
            r.replace_was_deserialize(inner.was_deserialize());
            // Trees nested in the body that were kept unparsed.
            r.add_degraded_trees(inner.degraded_trees());
            r.add_left_store_reads(inner.left_store_reads());
            r.add_outer_binding_reads(inner.outer_binding_reads());
            // The body shares Scala's reader. A parse that fails leaves the
            // constant store installed at the throw there (see `parse_body`),
            // or the one `r` holds when it fails before installing its own.
            // One that succeeds puts back the store current after its
            // segregated constants were read (`previousConstantStore` is taken
            // after `deserializeConstants`): the one `r` holds, or one a box
            // script among those constants left when it was kept unparsed.
            // The wrap paths below replace it with the store Scala keeps there.
            r.replace_constant_store(inner.replace_constant_store(None));
            (
                parsed,
                inner.take_unresolved_method_checkpoint(),
                inner.position(),
                inner.take_group_elements(),
                inner.header_spans().to_vec(),
                (inner.scala_level(), inner.leaked_levels()),
            )
        };
        for (start, end) in header_spans {
            r.record_header_span(body_start + start, body_start + end);
        }
        // A size-delimited tree carrying a method the tree's registry cannot resolve
        // is wrapped by Scala as `UnparsedErgoTree`: `MethodCallSerializer.parse`
        // throws a method-resolution `ValidationException`, caught under has_size.
        // The parser keyed that on the tree-header version (v6-only method in a
        // pre-v3 tree, or a genuinely unknown id at any version) and recorded the
        // group-element sideband length and the reader level at the exact throw
        // point (after the method's receiver + value args).
        let unresolved_method_wrap = unresolved_checkpoint.is_some();
        // The parse of a tree degraded below may have succeeded, and so put
        // back the store Scala keeps: the one installed where Scala threw.
        // Name its own constants when the method was passed in its body; one
        // passed in its segregated constants kept the store current there.
        let unrestored_store =
            |store: Option<ConstantStore>,
             parsed: &mut Result<(ErgoTree, usize, BodyOutcome), ReadError>| {
                match (store, parsed) {
                    (Some(ConstantStore::Own(len)), Ok((tree, _, outcome)))
                        if outcome.checkpoint_in_body =>
                    {
                        Some(store_constants(len, std::mem::take(&mut tree.constants)))
                    }
                    (store, _) => store,
                }
            };
        let mut parsed = parsed;

        // Forward the group elements the inner parse collected onto `r` — EVEN when
        // about to wrap (Scala curve-checks them while deserializing, before
        // producing its UnparsedErgoTree). For the unresolved-method wrap, forward
        // ONLY the prefix Scala reached before it threw at the method; points after
        // it are never deserialized, hence never curve-checked.
        let forward_upto = if unresolved_method_wrap {
            unresolved_checkpoint
                .as_ref()
                .unwrap()
                .group_elements
                .min(inner_ges.len())
        } else {
            inner_ges.len()
        };
        for ge in &inner_ges[..forward_upto] {
            r.record_group_element(*ge);
        }

        // Once the parser has passed a method the registry cannot resolve, Scala has
        // already thrown the method-resolution `ValidationException` — right after the
        // method's receiver + value args (oracle-confirmed: the obj/args, including any
        // group elements, ARE decoded first; resolution is the next step) — and, under
        // has_size, caught it and wrapped WITHOUT reading the rest of the body. So the
        // outcome is a wrap REGARDLESS of whether the trailing bytes then parsed cleanly
        // OR hit a hard error (depth / overflow / nested HardReject) Scala never reaches.
        // Checked BEFORE the `parsed` match so such a later hard error cannot override it.
        if let Some(mut checkpoint) = unresolved_checkpoint {
            leave_levels_open(
                r,
                entry_level,
                checkpoint.scala_level,
                checkpoint.leaked_levels,
            );
            r.replace_constant_store(unrestored_store(
                checkpoint.constant_store.take(),
                &mut parsed,
            ));
            r.replace_was_deserialize(checkpoint.was_deserialize);
            let full = declared_size.take_unparsed(r, tree_start, checkpoint.position)?;
            r.note_degraded_tree();
            return Ok((
                unparsed_soft_fork_tree(
                    version,
                    has_size,
                    constant_segregation,
                    full,
                    Some(method_validation_rule(
                        checkpoint,
                        version,
                        r.activated_script_version().unwrap_or(1),
                    )),
                ),
                true,
                None,
            ));
        }

        match parsed {
            Ok((mut tree, template_start, outcome)) => {
                // Every frame the body entered returned: only degrades nested
                // in it (a size-delimited box script) left levels open.
                debug_assert_eq!(level_after, entry_level, "unbalanced reader level");
                r.set_scala_level(level_after);
                r.set_leaked_levels(leaked_after);
                // Scala wraps any non-SigmaProp root
                // (`CheckDeserializedScriptIsSigmaProp`) as `UnparsedErgoTree`.
                // `determinable_root_type` is the rule-1001 typer — it covers inline
                // `Const`/`ConstPlaceholder`, the zero-arg + operator + binding +
                // MethodCall roots — and returns `None` (taken for a SigmaProp)
                // only for a shape it cannot type. The wrap path advances to the
                // declared-size end.
                if outcome
                    .root
                    .rule_1001_type(&tree.body, &tree.constants)
                    .is_some_and(|tpe| tpe != crate::sigma_type::SigmaType::SSigmaProp)
                {
                    // Rule 1001 prints the root into its exception; a box in
                    // it whose registers hold an item that is not an
                    // evaluated value throws `AssertionError` there, which no
                    // tree reader catches.
                    if outcome.root.box_with_unevaluated_register && !r.is_trusted() {
                        return Err(ReadError::HardReject(
                            "ErgoTree root refused by rule 1001 holds a box whose register \
                             holds an item that is not an evaluated value (AssertionError \
                             printing the root)"
                                .into(),
                        ));
                    }
                    // Rule 1001 throws before the previous store is put back.
                    let store = match outcome.store_at_end {
                        Some(ConstantStore::Own(len)) => {
                            Some(store_constants(len, std::mem::take(&mut tree.constants)))
                        }
                        store => store,
                    };
                    r.replace_constant_store(store);
                    // Before the length is compared: a root of another type
                    // that ends short of the declared size keeps the tree
                    // unparsed.
                    let full = declared_size.take_unparsed(r, tree_start, body_consumed)?;
                    r.note_degraded_tree();
                    return Ok((
                        unparsed_soft_fork_tree(
                            version,
                            has_size,
                            constant_segregation,
                            full,
                            Some((1001, vec![])),
                        ),
                        true,
                        None,
                    ));
                }
                declared_size.check_end(body_consumed)?;
                r.set_position(body_start + body_consumed);
                Ok((tree, false, Some(body_start + template_start..r.position())))
            }
            // Reached only when NO unresolved method preceded the error (that
            // case wrapped above), so this error is the FIRST thing Scala hits
            // too. Only a `ValidationException` degrades a size-delimited tree:
            // `ErgoTreeSerializer.deserializeErgoTree` (`ErgoTreeSerializer.scala:
            // 141-215`) wraps on `case ve: ValidationException` alone, turns a
            // `ReaderPositionLimitExceeded` into one (rule 1014) and rethrows an
            // `IllegalArgumentException` as a `SerializerException`. Every other
            // throw inside the body is a hard reject: running out of input
            // (`BufferUnderflowException`, or the reader's `require`), a failed
            // `require`, a `ClassCastException` / `MatchError` /
            // `NegativeArraySizeException` / `ArrayIndexOutOfBoundsException`
            // from building a node, `safeNewArray` past 100,000 items, a
            // `DeserializeCallDepthExceeded` or any other `SerializerException`,
            // including one a nested box script re-raises. The body parser
            // reports exactly the `ValidationException` sites as
            // `SigmaValidation` (a validation rule id), so that is the only
            // error the wrap takes.
            Err(error) => {
                let ReadError::SigmaValidation { rule_id, args, .. } = error else {
                    return Err(error);
                };
                let validation_error = Some((
                    validation_rule_version(rule_id, r.activated_script_version().unwrap_or(1)),
                    args,
                ));
                leave_levels_open(r, entry_level, level_after, leaked_after);
                let full = declared_size.take_unparsed(r, tree_start, body_consumed)?;
                r.note_degraded_tree();
                Ok((
                    unparsed_soft_fork_tree(
                        version,
                        has_size,
                        constant_segregation,
                        full,
                        validation_error,
                    ),
                    true,
                    None,
                ))
            }
        }
    } else {
        // Sizeless body parses directly on `r`; scope the version gate to the body
        // and restore it so subsequent reads (box fields, an enclosing tree) are
        // unaffected. A v6-only embeddable type in a sizeless v<3 tree errors
        // (`InvalidData`); the box-script readers propagate it as a reject, matching
        // Scala re-raising the uncaught `ValidationException` as a hard reject.
        //
        // `deserializeErgoTree` bounds the whole tree, sized or not, to a
        // window of `MaxPropositionSize` from its start
        // (ErgoTreeSerializer.scala:143-144), replacing any enclosing window
        // (a box's) and restoring it afterwards. A sizeless tree cannot
        // degrade, so a read that begins past it rejects the tree.
        let saved_v = r.ergo_tree_version();
        let saved_limit = r.position_limit();
        r.set_ergo_tree_version(Some(version));
        r.set_position_limit(Some(tree_start + MAX_PROPOSITION_BYTES));
        // Without a size bit, a method-resolution failure anywhere in the tree
        // rejects it, even inside an enclosing size-delimited tree.
        let saved_defer = r.set_defers_unresolved_methods(false);
        let parsed = parse_body(r, header, has_size, constant_segregation);
        r.set_defers_unresolved_methods(saved_defer);
        r.set_position_limit(saved_limit);
        r.set_ergo_tree_version(saved_v);
        // Rule 1001 for a root only the parser can judge. Without a size bit
        // the `ValidationException` is rethrown as a `SerializerException`.
        // Other roots are judged by the box-script gate
        // (`check_sigma_prop_root`).
        if let Ok((tree, _, outcome)) = &parsed {
            if !r.is_trusted() {
                if let Some(tpe) = outcome
                    .root
                    .refused_by_parser_only(&tree.body, &tree.constants)
                {
                    return Err(ReadError::HardReject(format!(
                        "sizeless ErgoTree root has type {tpe:?}, expected SigmaProp \
                         (CheckDeserializedScriptIsSigmaProp, rule 1001)"
                    )));
                }
            }
        }
        // Rule 1020 is caught at this tree's boundary. A sizeless tree
        // rethrows it as SerializerException, so an enclosing sized tree must
        // not mistake it for its own soft-forkable ValidationException.
        // Deliberately match the JVM's exception translation for consensus.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L194-L215
        parsed
            .map_err(|error| match error {
                ReadError::SigmaValidation {
                    rule_id: 1020,
                    message,
                    ..
                } => ReadError::HardReject(message),
                other => other,
            })
            .map(|(tree, template_start, _)| (tree, false, Some(template_start..r.position())))
    }
}

/// Scala's `ErgoTree.template` of a soft-fork-wrapped tree, as a range of its
/// retained bytes. `deserializeHeaderWithTreeBytes` re-reads the header, size
/// and segregated constants, then keeps everything after them; it never looks
/// at the root, so a wrapped root does not throw. `hashTreeTemplate` runs it
/// under `VersionContext.withVersions(3, 3)`, so constants decode with the v3
/// type table whatever the header version. `None` where that re-read throws
/// (e.g. a constant given up at its type code, which the v3 table has, with
/// no value after it), where Scala hashes the whole tree bytes instead.
/// Constant group elements are not curve-checked here (this crate is
/// crypto-free), unlike Scala's re-read.
pub(super) fn wrapped_tree_template(bytes: &[u8]) -> Option<std::ops::Range<usize>> {
    let mut r = VlqReader::new(bytes);
    r.set_activated_script_version(Some(MAX_SUPPORTED_TREE_VERSION));
    r.set_ergo_tree_version(Some(MAX_SUPPORTED_TREE_VERSION));
    let header = r.get_u8().ok()?;
    // A wrapped tree always carries the size bit, so `CheckHeaderSizeBit` holds.
    if header & SIZE_FLAG != 0 {
        r.get_uint_to_i32().ok()?;
    }
    if header & CONSTANT_SEGREGATION_FLAG != 0 {
        // Same `getUInt().toInt` count and `safeNewArray` bound as `parse_body`.
        let count = r.get_uint_to_i32().ok()?.max(0) as usize;
        crate::opcode::check_array_length(count, "segregated constants").ok()?;
        for _ in 0..count {
            read_constant(&mut r).ok()?;
        }
    }
    Some(r.position()..bytes.len())
}

/// A size-delimited tree degraded: Scala's `deserializeErgoTree` catches the
/// `ValidationException` and restores only the position limit
/// (ErgoTreeSerializer.scala:209-211), so every frame the throw unwound keeps
/// its reader level for the rest of the reader. Count those frames, the
/// levels between the tree's entry and the throw, as leaked, together with
/// the levels already leaked when it threw.
fn leave_levels_open(
    r: &mut VlqReader,
    entry_level: usize,
    level_at_throw: usize,
    leaked_at_throw: usize,
) {
    let open = level_at_throw.saturating_sub(entry_level);
    r.set_leaked_levels(leaked_at_throw.saturating_add(open));
    r.set_scala_level(entry_level);
}

/// Construct a soft-fork-accepted ErgoTree (Scala's
/// `Left(UnparsedErgoTree(bytes, error))`): the outer flags are preserved and
/// the body holds the FULL original tree bytes verbatim
/// ([`crate::opcode::Expr::Unparsed`]), so re-serialization is byte-identical to
/// the wire form (matching Scala's preserved `propositionBytes`) and evaluation
/// hard-errors (Scala throws on an unparsed tree unless its error is an active
/// soft-fork). Used for:
/// - trees whose `version > MAX_SUPPORTED_TREE_VERSION` (version-based soft-fork)
/// - trees with `has_size` whose body fails to parse OR has a non-`SigmaProp`
///   constant root (validation-triggered soft-fork, matches Scala's
///   `UnparsedErgoTree` path)
fn unparsed_soft_fork_tree(
    version: u8,
    has_size: bool,
    constant_segregation: bool,
    full_tree_bytes: Vec<u8>,
    validation_error: Option<(u16, Vec<u8>)>,
) -> ErgoTree {
    ErgoTree {
        version,
        has_size,
        constant_segregation,
        reserved_header_bits: full_tree_bytes
            .first()
            .map_or(0, |h| h & RESERVED_HEADER_MASK),
        has_deserialize: Default::default(),
        read_types: Default::default(),
        constants: vec![],
        body: crate::opcode::Expr::Unparsed(crate::opcode::UnparsedErgoTree {
            bytes: full_tree_bytes,
            validation_error,
        }),
    }
}

/// A tree with a declared size, given as its bytes and kept unparsed.
pub(crate) fn unread_tree(bytes: &[u8]) -> ErgoTree {
    let header = bytes.first().copied().unwrap_or_default();
    unparsed_soft_fork_tree(
        header & VERSION_MASK,
        header & SIZE_FLAG != 0,
        header & CONSTANT_SEGREGATION_FLAG != 0,
        bytes.to_vec(),
        None,
    )
}

// Rule identity follows activation, independent of the tree's method registry.
fn validation_rule_version(rule_id: u16, activated_version: u8) -> u16 {
    match (rule_id, (activated_version as i8) >= 3) {
        (1007, true) => 1017,
        (1008, true) => 1018,
        (1011, true) => 1016,
        _ => rule_id,
    }
}

// MethodsContainer.methodsV5/V6 and CheckAndGetMethodTemplate distinguish
// unknown containers from unknown methods after reading the receiver and args.
fn method_validation_rule(
    UnresolvedMethodCheckpoint {
        type_id, method_id, ..
    }: UnresolvedMethodCheckpoint,
    version: u8,
    activated_version: u8,
) -> (u16, Vec<u8>) {
    if matches!(type_id, 1..=8 | 12 | 36 | 96..=102 | 104..=106) || type_id == 9 && version >= 3 {
        (
            validation_rule_version(1011, activated_version),
            vec![type_id, method_id],
        )
    } else {
        (1010, vec![type_id])
    }
}

/// What a successful body parse leaves besides the tree.
struct BodyOutcome {
    root: ParsedRoot,
    /// The constant store when the root was read, before the previous one
    /// was put back: what Scala keeps if rule 1001 then throws.
    store_at_end: Option<ConstantStore>,
    /// The reader's first unresolved method was passed in this body, so the
    /// store kept with it is this tree's own (or one a script in the body
    /// left). One passed earlier, such as in a box register among this
    /// tree's segregated constants, kept the store current there.
    checkpoint_in_body: bool,
}

/// Name a tree's own constants as the store its failed parse leaves.
fn store_constants(len: usize, constants: super::StoredConstants) -> ConstantStore {
    debug_assert_eq!(len, constants.len(), "own store of another tree");
    ConstantStore::Unrestored(UnrestoredConstantStore::new(
        constants.len(),
        Arc::new(constants),
    ))
}

/// Parse the segregated constants and the body. Like Scala's
/// `deserializeErgoTree`, the tree's constant store is installed after its
/// constants are read and the previous store put back only when the body
/// parses; a failure leaves the store installed at the throw on `r` (and in
/// an unresolved-method checkpoint set in the body), naming this tree's
/// constants.
fn parse_body(
    r: &mut VlqReader,
    header: u8,
    has_size: bool,
    constant_segregation: bool,
) -> Result<(ErgoTree, usize, BodyOutcome), ReadError> {
    let version = header & VERSION_MASK;
    let constants = if constant_segregation {
        // Scala `deserializeConstants` reads the count via `getUInt().toInt`
        // (ErgoTreeSerializer.scala:248) — NOT `getUIntExact`. A value past
        // i32::MAX wraps to a negative `Int`, and the `cfor(0)(_ < nConsts)` loop
        // then yields ZERO constants rather than overflowing. Match that: read
        // non-exact and treat a negative count as 0 (an overflowed count is a
        // valid empty-constants tree in Scala, not a hard rejection).
        let count = r.get_uint_to_i32()?.max(0) as usize;
        // `safeNewArray[Constant](nConsts)` (ErgoTreeSerializer.scala:254).
        crate::opcode::check_array_length(count, "segregated constants")?;
        let mut consts = Vec::with_capacity(count.min(CONSTANTS_VEC_SOFT_CAP));
        for _ in 0..count {
            let (tpe, val) = read_constant(r)?;
            // The pre-v3 `SHeader` / `SOption` data gates fire inside
            // `read_constant`, at the point Scala throws: the reader carries
            // this tree's version.
            consts.push((tpe, val));
        }
        consts
    } else {
        vec![]
    };

    let template_start = r.position();
    // A method passed before this point threw before the tree installed its
    // store, so the store kept with it is not this tree's.
    let checkpoint_before_body = r.unresolved_method_checkpoint().is_some();
    let saved_store = r.replace_constant_store(Some(ConstantStore::Own(constants.len())));
    // Scala saves and clears `wasDeserialize` here and puts it back only when
    // the body parses: a failure leaves the flag as the body left it.
    let saved_deserialize = r.replace_was_deserialize(false);
    let (body, mut root) = match opcode::parse_body_with_constants(r, version, &constants) {
        Ok(parsed) => parsed,
        Err(error) => {
            // Both stores may be this tree's own: name its constants once.
            let own = constants.len();
            let stored = Arc::new(constants);
            let name_own = |store: Option<ConstantStore>| match store {
                Some(ConstantStore::Own(len)) => {
                    debug_assert_eq!(len, own, "own store of another tree");
                    Some(ConstantStore::Unrestored(UnrestoredConstantStore::new(
                        own,
                        Arc::clone(&stored),
                    )))
                }
                store => store,
            };
            let store = name_own(r.replace_constant_store(None));
            r.replace_constant_store(store);
            if !checkpoint_before_body {
                if let Some(mut checkpoint) = r.take_unresolved_method_checkpoint() {
                    checkpoint.constant_store = name_own(checkpoint.constant_store.take());
                    r.restore_unresolved_method_checkpoint(Some(checkpoint));
                }
            }
            return Err(error);
        }
    };
    let store_at_end = r.replace_constant_store(saved_store);
    let has_deserialize = r.replace_was_deserialize(saved_deserialize);
    let checkpoint_in_body = !checkpoint_before_body && r.unresolved_method_checkpoint().is_some();

    Ok((
        ErgoTree {
            version,
            has_size,
            constant_segregation,
            reserved_header_bits: header & RESERVED_HEADER_MASK,
            has_deserialize: super::HasDeserialize::read(has_deserialize),
            read_types: std::mem::take(&mut root.read_types),
            constants,
            body,
        },
        template_start,
        BodyOutcome {
            root,
            store_at_end,
            checkpoint_in_body,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- oracle parity -----

    #[test]
    fn activated_tree_reader_preserves_pinned_header_type_table_and_reader_scope() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/ergoscript/compiled-reader/cases.json"
        ))
        .unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        for case in cases {
            let bytes = hex::decode(case["tree_hex"].as_str().unwrap()).unwrap();
            for reference in case["reader_results"].as_array().unwrap() {
                assert_eq!(reference["outcome"], "READ_ERROR");
                let activation = reference["activated_version"].as_u64().unwrap() as u8;
                let mut reader = VlqReader::new(&bytes).with_activated_script_version(2);
                reader.set_embeddable_activated_version(Some(3));
                let result = read_ergo_tree_with_activated_version(&mut reader, activation);
                assert!(result.is_err(), "{} activation {activation}", case["id"]);
                assert_eq!(reader.activated_script_version(), Some(2));
                assert_eq!(reader.embeddable_activated_version(), Some(3));
            }
            let control = hex::decode(case["header3_control_hex"].as_str().unwrap()).unwrap();
            assert_eq!(case["header3_control_result"]["outcome"], "READ_RIGHT");
            let mut reader = VlqReader::new(&control);
            let tree = read_ergo_tree_with_activated_version(&mut reader, 3).unwrap();
            assert_eq!(tree.version, 3);
            assert!(!matches!(tree.body, opcode::Expr::Unparsed(_)));
            assert!(reader.is_empty());
            assert_eq!(reader.activated_script_version(), None);
            assert_eq!(reader.embeddable_activated_version(), None);
        }
    }

    // ----- constant store kept on the reader -----

    fn stored_types(r: &VlqReader) -> Option<Vec<crate::sigma_type::SigmaType>> {
        match r.constant_store()? {
            ConstantStore::Unrestored(store) => Some(
                store
                    .get::<super::super::StoredConstants>()?
                    .iter()
                    .map(|(tpe, _)| tpe.clone())
                    .collect(),
            ),
            ConstantStore::Own(_) => None,
        }
    }

    #[test]
    fn parsed_tree_puts_the_previous_constant_store_back() {
        // Sized and sizeless SigmaProp-rooted trees with one constant.
        let pk = "08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        for hex_tree in [format!("1001{pk}7300"), format!("182601{pk}7300")] {
            let bytes = hex::decode(&hex_tree).unwrap();
            let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
            r.set_constant_pool_len(Some(7));
            let tree = read_ergo_tree(&mut r).unwrap();
            assert!(
                !matches!(tree.body, opcode::Expr::Unparsed(_)),
                "{hex_tree}"
            );
            assert_eq!(
                r.constant_store(),
                Some(&ConstantStore::Own(7)),
                "{hex_tree}"
            );
        }
    }

    #[test]
    fn wrapped_tree_leaves_its_constant_store() {
        use crate::sigma_type::SigmaType;
        // Rule 1001 (root Int) and an unknown method (container 12, method
        // 127), each in a sized tree whose one constant is an Int.
        for hex_tree in ["18050104007300", "1808010400db0c7f7300"] {
            let bytes = hex::decode(hex_tree).unwrap();
            let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
            r.set_constant_pool_len(Some(7));
            let tree = read_ergo_tree(&mut r).unwrap();
            assert!(matches!(tree.body, opcode::Expr::Unparsed(_)), "{hex_tree}");
            assert!(r.is_empty(), "{hex_tree}");
            assert_eq!(stored_types(&r), Some(vec![SigmaType::SInt]), "{hex_tree}");
        }
    }

    #[test]
    fn transaction_parse_keeps_its_constant_store_to_itself() {
        // One input, no extension, one output with a sized script kept
        // unparsed: the store it leaves stays inside the transaction parse.
        let tx = format!("01{}00000000010118050104007300000000", "00".repeat(32));
        let bytes = hex::decode(tx).unwrap();
        let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
        r.set_constant_pool_len(Some(7));
        let tx = crate::transaction::read_transaction(&mut r).unwrap();
        assert!(matches!(
            tx.output_candidates[0].ergo_tree().body,
            opcode::Expr::Unparsed(_)
        ));
        assert!(r.is_empty());
        assert_eq!(r.constant_store(), Some(&ConstantStore::Own(7)));
    }

    // ledger: ORDER-constplaceholder
    #[test]
    fn constant_placeholder_bounds_jvm_verdicts_match() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/scala/const_placeholder_bounds.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let bytes = hex::decode(case["tree_hex"].as_str().unwrap()).unwrap();
            let mut reader = VlqReader::new(&bytes);
            let result = read_ergo_tree(&mut reader);
            match case["jvm"].as_str().unwrap() {
                "Reject" => assert!(
                    matches!(result, Err(ReadError::HardReject(_))),
                    "{}: {result:?}",
                    case["name"]
                ),
                "Accept" => {
                    let tree = result.unwrap();
                    assert!(
                        !matches!(tree.body, opcode::Expr::Unparsed(_)),
                        "{}",
                        case["name"]
                    );
                    assert_eq!(reader.position(), bytes.len(), "{}", case["name"]);
                    // A parsed tree puts the previous store back.
                    assert_eq!(reader.constant_pool_len(), None);
                }
                verdict => panic!("unexpected JVM verdict {verdict}"),
            }
        }
    }
}
