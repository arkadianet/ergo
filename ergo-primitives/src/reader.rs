use crate::vlq::{self, VlqError};
use crate::zigzag;

/// Deserialization reader consuming bytes using Scorex VLQ encoding.
///
/// The box readers share one parsed script between boxes whose readers agree
/// on the fields a script parse depends on (`ergo-ser`, `ergo_box::script`).
/// A new field that changes how a script parses, or that a parse changes,
/// must be accounted for there.
pub struct VlqReader<'a> {
    data: &'a [u8],
    pos: usize,
    /// Optional absolute byte position the reader must not begin a read past.
    /// `None` (the default) means unbounded. Mirrors Scala's
    /// `Reader.positionLimit` + `CheckPositionLimit` (validation rule 1014):
    /// each consuming read checks `position <= positionLimit` BEFORE advancing,
    /// so a single read may overrun the limit but the NEXT read past it fails.
    /// Set only for scoped sub-parses (e.g. an SBox candidate body bounded to
    /// `start + MaxBoxSize`); leaves all other parsing unaffected.
    position_limit: Option<usize>,
    /// Depth already consumed by ENCLOSING nested-value parses, i.e. the base
    /// the current expression's 0-based depth counts from. Mirrors Scala's
    /// `CoreByteReader.lvl`, which lives on the READER and is therefore shared
    /// across every serializer that parse reaches through the same reader —
    /// including an `SBox` constant whose box carries another ErgoTree, whose
    /// body can carry another `SBox` constant (`DataSerializer` SBox ->
    /// `ErgoBoxCandidate.parse` -> `ErgoTreeSerializer.deserializeErgoTree(r, _)`
    /// -> `ValueSerializer.deserialize(r)`, all on ONE reader). Without this
    /// base, each nested box would restart the `MaxTreeDepth` budget at 0 and
    /// the box<->tree cycle would recurse until the native stack overflowed.
    /// Saved and restored around a scoped sub-parse like `position_limit`.
    nesting_depth_base: usize,
    /// Sideband: every group-element encoding (raw 33 bytes) seen during the
    /// parse. Crypto-free — just bytes. The Scala reference curve-checks each
    /// group element while deserializing; this crate is crypto-free, so the
    /// higher layer (`ergo-validation` via `ergo-sigma`) drains and validates
    /// these after parsing. Collected here rather than by walking the parsed
    /// AST so that soft-fork-wrapped trees and opaque SBox bodies — which lose
    /// the points in the AST — are still covered. See
    /// [`record_group_element`](Self::record_group_element).
    group_elements: Vec<[u8; 33]>,
    /// Sideband: the [`group_elements`](Self::group_elements) count at the moment
    /// the parser hit the FIRST method that does not resolve in the tree's method
    /// registry (after that method's receiver + value args, before its type args —
    /// the exact point Scala's `MethodCallSerializer.parse` throws a method-resolution
    /// `ValidationException`). `None` until the first such method is seen. The
    /// version-vs-registry decision is made by the caller (the parser knows the
    /// tree-header version); this only records WHERE the throw lands. Used to forward
    /// exactly the group elements Scala curve-checked before it wrapped a size-delimited
    /// tree as `UnparsedErgoTree` — the points AFTER that method are never reached by
    /// Scala and must not be curve-checked here.
    unresolved_method_checkpoint: Option<UnresolvedMethodCheckpoint>,
    /// Shadow of Scala's `CoreByteReader.lvl` as it moves, not as it is
    /// bounded: one level per `ValueSerializer.deserialize`,
    /// `CoreDataSerializer.deserialize` (or `DataSerializer`'s `SBox` /
    /// `SHeader` arm) and `SigmaBoolean` parse entered, given back only when
    /// that frame returns normally. A frame a `ValidationException` unwinds
    /// never gives its level back, so a size-delimited tree that degrades
    /// leaves the levels open at the throw on the reader. Only differences of
    /// this count are meaningful; see [`enter_level`](Self::enter_level).
    scala_level: usize,
    /// Levels left open by degraded trees earlier on this reader. Scala's
    /// depth bound counts them for every later read, so every depth check
    /// adds them to its own depth. See
    /// [`leaked_levels`](Self::leaked_levels).
    leaked_levels: usize,
    /// The ErgoTree header version of the body currently being parsed, or `None`
    /// for a headerless context (register / context-var values, which deserialize
    /// under the activated version, not a tree-header version). Read by the type
    /// decoder to version-gate embeddable type codes exactly as Scala's
    /// `TypeSerializer.getEmbeddableType` selects `embeddableV5` vs `embeddableV6`
    /// by `isV3OrLaterErgoTreeVersion`. Set by the ErgoTree body parser around the
    /// body (and segregated constants); `None` defaults to the v6/activated set.
    ergo_tree_version: Option<u8>,
    /// Scala's `SigmaByteReader.constantStore` while an ErgoTree body is
    /// read: the store a `ConstantPlaceholder` takes its type and index bound
    /// from. `None` outside any tree body. See [`ConstantStore`].
    constant_store: Option<ConstantStore>,
    /// Variable ids bound so far on this logical reader, mirroring Scala's
    /// per-reader `valDefTypeStore`, which is never reset: a binding in one
    /// tree stays visible to every later tree on the same reader. `None`
    /// means the reader may be partway through a Scala reader whose earlier
    /// bindings it never saw, so absence proves nothing.
    val_bindings: Option<std::collections::BTreeSet<u32>>,
    /// The type each binding on this reader was given, as Scala's
    /// `valDefTypeStore` holds it: the last write for each id wins. Kept
    /// whether or not [`val_bindings`](Self::val_bindings) is tracked, and
    /// held for the parser, which knows the type (see [`BindingTypes`]).
    binding_types: Option<BindingTypes>,
    /// Low-level override for embeddable type-table membership. Ordinary trees
    /// select the table from their header; headerless typed-expression contexts
    /// may explicitly select another table. This does not certify whole-tree
    /// acceptance. The public activated ErgoTree helper clears and restores it.
    embeddable_activated_version: Option<u8>,
    /// Trusted (already-validated) source: when `true`, the box-script ACCEPTANCE
    /// gates (ErgoTree version cap / size-bit / method-resolution / sigma-root) are
    /// skipped — for the TOP-LEVEL box tree and for any tree NESTED in a register,
    /// `SBox` constant, or context-extension constant reached through this reader.
    /// `false` (the default) is strict consensus parsing of untrusted bytes.
    ///
    /// Set ONLY when re-reading the node's OWN already-validated stored data (the
    /// derived indexer's `INDEXED_BOX` rows, via `deserialize_indexed_box`): a
    /// legacy row can carry a high-version size-delimited (opaque) tree that the
    /// consensus reader hard-rejects, and re-validating consensus while reading
    /// stored data makes the row — and the rebuild that scans it — unreadable.
    /// The structural parse is unchanged; only the acceptance checks are gated.
    /// NEVER set this on a reader fed untrusted block/transaction bytes.
    trusted: bool,
    /// The ACTIVATED script version this parse runs under — the Rust twin of
    /// Scala's ambient `VersionContext.current.activatedVersion`, which
    /// `ErgoTreeSerializer.deserializeErgoTree` reads to decide whether a box
    /// script's header version is acceptable (`VersionContext.scala:20`:
    /// `require(activatedVersion < JitActivationVersion || ergoTreeVersion <=
    /// activatedVersion)`). `None` (the default) is Scala's default context
    /// (`VersionContext._defaultContext`, activated version 1), under which the
    /// reference parses everything it does not explicitly scope — stored boxes,
    /// and the transactions of every pre-6.0 (header version < 4) block
    /// section. `ergo-ser` resolves `None` to that default; callers that model a
    /// Scala `VersionContext.withVersions(activated, …)` scope set it explicitly:
    /// the block-transactions reader from the wire block version (header
    /// version >= 4 only, `BlockTransactionsSerializer.parse`), and the
    /// mempool / P2P transaction parse from the tip's activated version.
    /// Stored as byte bits; activation comparisons must use `as i8` to match
    /// Scala's signed `VersionContext` byte, including synthetic negatives.
    activated_script_version: Option<u8>,
    strict_method_resolution: bool,
    /// Whether an unresolved method only marks the
    /// [`unresolved_method_checkpoint`](Self::unresolved_method_checkpoint)
    /// rather than failing the read. Set only while the innermost tree being
    /// read is size-delimited: Scala's `deserializeErgoTree` catches the
    /// method-resolution `ValidationException` there and keeps the tree
    /// unparsed. A tree without the size bit rethrows it as a
    /// `SerializerException`, and outside any tree (a register or
    /// context-extension value, a data value) nothing catches it.
    /// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L194-L215>
    defers_unresolved_methods: bool,
    /// Opt-in header byte ranges for codec diagnostics; absent in node readers.
    header_spans: Option<Vec<(usize, usize)>>,
    /// Trees kept unparsed (soft-fork wraps) so far on this reader, nested
    /// ones included. See [`degraded_trees`](Self::degraded_trees).
    degraded_trees: usize,
    /// See [`left_store_reads`](Self::left_store_reads).
    left_store_reads: usize,
    /// See [`outer_binding_reads`](Self::outer_binding_reads).
    outer_binding_reads: usize,
    /// Scala's `SigmaByteReader.wasDeserialize`; see
    /// [`was_deserialize`](Self::was_deserialize).
    was_deserialize: bool,
    /// Bindings recorded so far on this reader; see
    /// [`binding_writes`](Self::binding_writes).
    binding_writes: usize,
}

/// A [`VlqReader`]'s whole state at one point of its input, to return to with
/// [`VlqReader::rewind`].
#[derive(Debug, Clone)]
pub struct ReaderMark {
    pos: usize,
    position_limit: Option<usize>,
    nesting_depth_base: usize,
    group_elements: usize,
    unresolved_method_checkpoint: Option<UnresolvedMethodCheckpoint>,
    scala_level: usize,
    leaked_levels: usize,
    ergo_tree_version: Option<u8>,
    constant_store: Option<ConstantStore>,
    val_bindings: Option<std::collections::BTreeSet<u32>>,
    binding_types: Option<BindingTypes>,
    embeddable_activated_version: Option<u8>,
    trusted: bool,
    activated_script_version: Option<u8>,
    strict_method_resolution: bool,
    defers_unresolved_methods: bool,
    header_spans: Option<usize>,
    degraded_trees: usize,
    left_store_reads: usize,
    outer_binding_reads: usize,
    was_deserialize: bool,
    binding_writes: usize,
}

/// Errors produced while decoding a Scorex-style byte stream.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The reader needed more bytes than were present.
    #[error("unexpected end of input at position {pos}, needed {needed} bytes")]
    UnexpectedEnd { pos: usize, needed: usize },
    /// The underlying VLQ decoder rejected the bytes (overflow or truncation).
    #[error("VLQ decoding error: {0}")]
    Vlq(#[from] VlqError),
    /// VLQ decoded successfully but the value does not fit in the
    /// caller-requested integer width. Mirrors Scala's range checks:
    /// `getUIntExact` (`toIntExact` throws `ArithmeticException`) and
    /// `getUShort` (`require(0 <= x && x <= 0xFFFF)` on the value narrowed
    /// to 32 bits).
    #[error("VLQ value {got} too large for {type_name}")]
    ValueTooLarge {
        /// Name of the requested integer type (`"u32"` / `"u16"`).
        type_name: &'static str,
        /// The decoded `u64` that failed the narrowing check.
        got: u64,
    },
    /// Bytes were structurally readable but semantically invalid for the
    /// caller's wire format — supply a short context string.
    #[error("invalid data: {0}")]
    InvalidData(String),
    /// A Sigma validation rule failed while reading an embedded expression.
    #[error("invalid data: {message}")]
    SigmaValidation {
        rule_id: u16,
        args: Vec<u8>,
        message: String,
    },
    /// Deserialization exceeded the value/expression or type recursion bound
    /// (Scala `SigmaConstants.MaxTreeDepth` or `MaxTypeDepth`). Scala raises this as a
    /// `SerializerException` (`DeserializeCallDepthExceeded`), which is NOT in
    /// the set its `ErgoTreeSerializer.deserializeErgoTree` catches, so it is
    /// never wrapped into an `UnparsedErgoTree` (soft fork) even for
    /// size-delimited trees — it must propagate as a HARD rejection.
    #[error("deserialization depth exceeds maximum ({max})")]
    DepthLimitExceeded {
        /// The depth bound that was exceeded.
        max: usize,
    },
    /// A direct JVM ClassCastException. Hard at the wire boundary, but the
    /// deserialize-substitution rewrite rule deliberately swallows this class.
    /// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/kiama/rewriting/Rewriter.scala#L180-L191>
    #[error("deserialization class cast: {0}")]
    ClassCast(String),
    /// A hard, NON-soft-forkable deserialization rejection that must propagate
    /// even out of a size-delimited tree — the Rust analog of a Scala
    /// `SerializerException` (as opposed to a soft-forkable `ValidationException`,
    /// which `ErgoTreeSerializer.deserializeErgoTree` catches and turns into an
    /// `UnparsedErgoTree`). Used for rejections that occur while deserializing a
    /// NESTED box script (an `SBox` constant's inner ErgoTree): a sizeless
    /// pre-v3 tree carrying a v6/EIP-50 method, or a `version != 0` tree with no
    /// size bit (`CheckHeaderSizeBit`, rule 1012). Scala re-raises these as
    /// `SerializerException`, which the enclosing tree's deserialize does NOT
    /// catch, so the whole (outer) tree is rejected rather than wrapped.
    /// [`read_ergo_tree_tracking_wrap`](crate) must re-raise it like
    /// [`Self::DepthLimitExceeded`], never soft-fork-wrap it.
    #[error("hard deserialization rejection: {0}")]
    HardReject(String),
}

/// Where the parser passed the first method its tree's registry cannot
/// resolve (after the method's receiver and value args): the point Scala's
/// `MethodCallSerializer.parse` throws a method-resolution
/// `ValidationException`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedMethodCheckpoint {
    /// The reader's position at the throw: after the receiver and the value
    /// arguments, whatever the parser reads from there on.
    pub position: usize,
    /// Group elements recorded before the throw.
    pub group_elements: usize,
    /// Container (type) code of the method.
    pub type_id: u8,
    /// Method code.
    pub method_id: u8,
    /// Shadow reader level at the throw ([`VlqReader::scala_level`]).
    pub scala_level: usize,
    /// Levels already leaked at the throw ([`VlqReader::leaked_levels`]).
    pub leaked_levels: usize,
    /// The constant store at the throw ([`VlqReader::constant_store`]), which
    /// Scala's reader keeps when the tree is then kept unparsed.
    pub constant_store: Option<ConstantStore>,
    /// [`VlqReader::was_deserialize`] at the throw, which Scala's reader
    /// keeps likewise.
    pub was_deserialize: bool,
    /// The bindings at the throw ([`VlqReader::val_bindings`]), their types
    /// ([`VlqReader::binding_types`]) and the bindings recorded so far
    /// ([`VlqReader::binding_writes`]). Scala's `valDefTypeStore` keeps the
    /// bindings made before the throw, and the parse makes none after it.
    pub val_bindings: Option<std::collections::BTreeSet<u32>>,
    /// See [`Self::val_bindings`].
    pub binding_types: Option<BindingTypes>,
    /// See [`Self::val_bindings`].
    pub binding_writes: usize,
}

/// Scala's `SigmaByteReader.constantStore` as the ErgoTree reader tracks it.
///
/// `ErgoTreeSerializer.deserializeErgoTree` installs a store of the tree's
/// segregated constants after reading them and puts the previous store back
/// only when the tree parses. When a size-delimited tree is kept unparsed
/// (`UnparsedErgoTree`) the store installed at the throw stays on the reader,
/// and the placeholders the enclosing tree reads afterwards take their type
/// and index bound from it.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L141-L214>
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstantStore {
    /// The segregated constants of the tree whose body is being read; the
    /// tree's parser holds them. The value is their number.
    Own(usize),
    /// The constants of a tree that was kept unparsed, left on the reader.
    Unrestored(UnrestoredConstantStore),
}

impl ConstantStore {
    /// The number of constants in the store.
    pub fn len(&self) -> usize {
        match self {
            Self::Own(len) => *len,
            Self::Unrestored(store) => store.len,
        }
    }

    /// Whether the store holds no constants.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The types of the bindings on a reader, held for the parser that knows
/// the type ([`VlqReader::binding_types`]). Cloning shares them; a write
/// through [`VlqReader::binding_types_mut`] copies them first if shared.
#[derive(Clone)]
pub struct BindingTypes(std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl BindingTypes {
    /// The types, if they are held as a `T`.
    pub fn get<T: std::any::Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

/// The same types: shared, not copied since.
impl PartialEq for BindingTypes {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for BindingTypes {}

impl std::fmt::Debug for BindingTypes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BindingTypes")
    }
}

/// The constants of a tree kept unparsed, as its parser left them. The reader
/// crate does not know their type; the parser that stored them reads them
/// back with [`UnrestoredConstantStore::get`].
#[derive(Clone)]
pub struct UnrestoredConstantStore {
    len: usize,
    constants: std::sync::Arc<dyn std::any::Any + Send + Sync>,
}

impl UnrestoredConstantStore {
    /// Keep `len` constants held in `constants`.
    pub fn new<T: std::any::Any + Send + Sync>(len: usize, constants: std::sync::Arc<T>) -> Self {
        Self { len, constants }
    }

    /// The constants, if they were stored as a `T`.
    pub fn get<T: std::any::Any>(&self) -> Option<&T> {
        self.constants.downcast_ref()
    }

    /// The same for every clone of this store, so a memory estimate can
    /// count shared constants once.
    pub fn allocation_id(&self) -> usize {
        std::sync::Arc::as_ptr(&self.constants) as *const () as usize
    }
}

impl std::fmt::Debug for UnrestoredConstantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnrestoredConstantStore")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// Two stores are equal when they are the same stored constants.
impl PartialEq for UnrestoredConstantStore {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && std::sync::Arc::ptr_eq(&self.constants, &other.constants)
    }
}

impl Eq for UnrestoredConstantStore {}

impl<'a> VlqReader<'a> {
    /// Wrap a byte slice for sequential decoding. The reader borrows `data`
    /// for its full lifetime.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            position_limit: None,
            nesting_depth_base: 0,
            header_spans: None,
            group_elements: Vec::new(),
            unresolved_method_checkpoint: None,
            scala_level: 0,
            leaked_levels: 0,
            ergo_tree_version: None,
            constant_store: None,
            val_bindings: None,
            binding_types: None,
            embeddable_activated_version: None,
            trusted: false,
            activated_script_version: None,
            strict_method_resolution: false,
            defers_unresolved_methods: false,
            degraded_trees: 0,
            left_store_reads: 0,
            outer_binding_reads: 0,
            was_deserialize: false,
            binding_writes: 0,
        }
    }

    /// The reader's state here, for [`rewind`](Self::rewind).
    pub fn mark(&self) -> ReaderMark {
        // Every field is named, so a new one cannot be left out.
        let Self {
            data: _,
            pos,
            position_limit,
            nesting_depth_base,
            group_elements,
            unresolved_method_checkpoint,
            scala_level,
            leaked_levels,
            ergo_tree_version,
            constant_store,
            val_bindings,
            binding_types,
            embeddable_activated_version,
            trusted,
            activated_script_version,
            strict_method_resolution,
            defers_unresolved_methods,
            header_spans,
            degraded_trees,
            left_store_reads,
            outer_binding_reads,
            was_deserialize,
            binding_writes,
        } = self;
        ReaderMark {
            pos: *pos,
            position_limit: *position_limit,
            nesting_depth_base: *nesting_depth_base,
            group_elements: group_elements.len(),
            unresolved_method_checkpoint: unresolved_method_checkpoint.clone(),
            scala_level: *scala_level,
            leaked_levels: *leaked_levels,
            ergo_tree_version: *ergo_tree_version,
            constant_store: constant_store.clone(),
            val_bindings: val_bindings.clone(),
            binding_types: binding_types.clone(),
            embeddable_activated_version: *embeddable_activated_version,
            trusted: *trusted,
            activated_script_version: *activated_script_version,
            strict_method_resolution: *strict_method_resolution,
            defers_unresolved_methods: *defers_unresolved_methods,
            header_spans: header_spans.as_ref().map(Vec::len),
            degraded_trees: *degraded_trees,
            left_store_reads: *left_store_reads,
            outer_binding_reads: *outer_binding_reads,
            was_deserialize: *was_deserialize,
            binding_writes: *binding_writes,
        }
    }

    /// Return to a [`mark`](Self::mark) taken earlier on this reader, undoing
    /// every read since: the position, each setting, and what the reads
    /// recorded (group elements, bindings, header spans, levels).
    pub fn rewind(&mut self, mark: ReaderMark) {
        let Self {
            data: _,
            pos,
            position_limit,
            nesting_depth_base,
            group_elements,
            unresolved_method_checkpoint,
            scala_level,
            leaked_levels,
            ergo_tree_version,
            constant_store,
            val_bindings,
            binding_types,
            embeddable_activated_version,
            trusted,
            activated_script_version,
            strict_method_resolution,
            defers_unresolved_methods,
            header_spans,
            degraded_trees,
            left_store_reads,
            outer_binding_reads,
            was_deserialize,
            binding_writes,
        } = self;
        *pos = mark.pos;
        *position_limit = mark.position_limit;
        *nesting_depth_base = mark.nesting_depth_base;
        group_elements.truncate(mark.group_elements);
        *unresolved_method_checkpoint = mark.unresolved_method_checkpoint;
        *scala_level = mark.scala_level;
        *leaked_levels = mark.leaked_levels;
        *ergo_tree_version = mark.ergo_tree_version;
        *constant_store = mark.constant_store;
        *val_bindings = mark.val_bindings;
        *binding_types = mark.binding_types;
        *embeddable_activated_version = mark.embeddable_activated_version;
        *trusted = mark.trusted;
        *activated_script_version = mark.activated_script_version;
        *strict_method_resolution = mark.strict_method_resolution;
        *defers_unresolved_methods = mark.defers_unresolved_methods;
        match (header_spans.as_mut(), mark.header_spans) {
            (Some(spans), Some(len)) => spans.truncate(len),
            (_, None) => *header_spans = None,
            (None, Some(_)) => {}
        }
        *degraded_trees = mark.degraded_trees;
        *left_store_reads = mark.left_store_reads;
        *outer_binding_reads = mark.outer_binding_reads;
        *was_deserialize = mark.was_deserialize;
        *binding_writes = mark.binding_writes;
    }

    /// Record a tree kept unparsed; see [`degraded_trees`](Self::degraded_trees).
    pub fn note_degraded_tree(&mut self) {
        self.degraded_trees += 1;
    }

    /// Carry over the trees a sub-reader standing for this one kept unparsed.
    pub fn add_degraded_trees(&mut self, count: usize) {
        self.degraded_trees += count;
    }

    /// Trees kept unparsed so far on this reader, nested ones included. Only
    /// a difference of two readings is meaningful: zero means that every
    /// tree read in between was parsed from exactly the bytes it consumed.
    pub fn degraded_trees(&self) -> usize {
        self.degraded_trees
    }

    /// Record `count` placeholders typed by a store that is not the one of
    /// the tree they are in; see [`left_store_reads`](Self::left_store_reads).
    pub fn add_left_store_reads(&mut self, count: usize) {
        self.left_store_reads += count;
    }

    /// Placeholders read so far on this reader whose type came from a
    /// [`ConstantStore::Unrestored`]. Only a difference of two readings is
    /// meaningful.
    pub fn left_store_reads(&self) -> usize {
        self.left_store_reads
    }

    /// See [`outer_binding_reads`](Self::outer_binding_reads).
    pub fn add_outer_binding_reads(&mut self, count: usize) {
        self.outer_binding_reads += count;
    }

    /// Times a script read on this reader took the type of a variable from a
    /// binding of its own reader. Only a difference of two readings is
    /// meaningful.
    pub fn outer_binding_reads(&self) -> usize {
        self.outer_binding_reads
    }

    /// Scala's `SigmaByteReader.wasDeserialize`: set by every
    /// `DeserializeContext` or `DeserializeRegister` node read, and taken by
    /// the ErgoTree reader as the tree's `hasDeserialize`. The reader saves
    /// and clears it before a tree's body and puts it back only when the body
    /// parses, so a body given up leaves the flag as it was at the throw.
    /// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L160-L168>
    pub fn was_deserialize(&self) -> bool {
        self.was_deserialize
    }

    /// Record a `DeserializeContext` or `DeserializeRegister` node read.
    pub fn note_deserialize_node(&mut self) {
        self.was_deserialize = true;
    }

    /// Set [`was_deserialize`](Self::was_deserialize), returning the old value.
    pub fn replace_was_deserialize(&mut self, value: bool) -> bool {
        std::mem::replace(&mut self.was_deserialize, value)
    }

    /// Resolve embedded-expression methods eagerly, at Scala's serializer boundary.
    pub fn set_strict_method_resolution(&mut self) {
        self.strict_method_resolution = true;
    }

    /// Whether unresolved methods must fail before parsing continues.
    pub fn strict_method_resolution(&self) -> bool {
        self.strict_method_resolution
    }

    /// Set whether an unresolved method only marks the checkpoint (see the
    /// field), returning the previous value so a tree reader can scope it.
    pub fn set_defers_unresolved_methods(&mut self, defers: bool) -> bool {
        std::mem::replace(&mut self.defers_unresolved_methods, defers)
    }

    /// Whether the innermost tree being read is size-delimited (see the field).
    pub fn defers_unresolved_methods(&self) -> bool {
        self.defers_unresolved_methods
    }

    /// Whether an unresolved method fails the read where it is found: on a
    /// reader that knows the activated script version it reads under, unless
    /// it is a trusted source (stored history) or inside a size-delimited
    /// tree, which keeps the tree unparsed instead; and always on a strict
    /// reader. A reader without an activated version (a re-read for a
    /// transaction id, a fee or an API view) does not know the registry a
    /// register resolves against, so it only marks the method.
    pub fn rejects_unresolved_methods(&self) -> bool {
        self.strict_method_resolution
            || (self.activated_script_version.is_some()
                && !(self.defers_unresolved_methods || self.trusted))
    }

    /// Set the activated script version this reader parses under (see the
    /// [`activated_script_version`](Self::activated_script_version) field).
    /// Returns `self` for use at construction
    /// (`VlqReader::new(bytes).with_activated_script_version(v)`).
    #[must_use]
    pub fn with_activated_script_version(mut self, version: u8) -> Self {
        self.activated_script_version = Some(version);
        self
    }

    /// Set (or clear) the activated script version on an already-constructed
    /// reader, returning the previous value so a caller can scope the change
    /// exactly like Scala's `VersionContext.withVersions { … }` and restore it
    /// afterwards.
    pub fn set_activated_script_version(&mut self, version: Option<u8>) -> Option<u8> {
        std::mem::replace(&mut self.activated_script_version, version)
    }

    /// The activated script version this reader parses under, or `None` for
    /// Scala's default context.
    pub fn activated_script_version(&self) -> Option<u8> {
        self.activated_script_version
    }

    /// Mark this reader as decoding a TRUSTED, already-validated source (see the
    /// [`trusted`](Self::trusted) field). The flag rides on the reader, so it
    /// applies to every nested parse driven by this same reader. Returns `self`
    /// for use at construction (`VlqReader::new(bytes).trusted()`).
    #[must_use]
    pub fn trusted(mut self) -> Self {
        self.trusted = true;
        self
    }

    /// Set the trusted flag on an already-constructed reader. Used to PROPAGATE
    /// trust into a mid-parse sub-reader (e.g. the size-delimited ErgoTree body
    /// view), so the whole nested parse of a trusted stored box stays lenient.
    pub fn set_trusted(&mut self, trusted: bool) {
        self.trusted = trusted;
    }

    /// Whether this reader is decoding a trusted, already-validated source.
    pub fn is_trusted(&self) -> bool {
        self.trusted
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    /// Enable retained header-slice observations for differential checks.
    pub fn enable_header_spans(&mut self) {
        self.header_spans = Some(Vec::new());
    }

    /// Whether nested readers should collect the same diagnostic observations.
    pub fn collects_header_spans(&self) -> bool {
        self.header_spans.is_some()
    }

    /// Observe a successfully parsed header independently of SHeader ID hashing.
    pub fn record_header_span(&mut self, start: usize, end: usize) {
        if let Some(spans) = &mut self.header_spans {
            spans.push((start, end));
        }
    }

    /// Observed header boundaries in this reader's input coordinate space.
    pub fn header_spans(&self) -> &[(usize, usize)] {
        self.header_spans.as_deref().unwrap_or(&[])
    }

    /// Record a parsed group-element encoding for deferred curve validation.
    /// The group reader normalizes every zero-prefix identity to 33 zero bytes;
    /// this sideband is not the original wire slice. Use `data_slice` with
    /// recorded positions when original bytes are required.
    pub fn record_group_element(&mut self, ge: [u8; 33]) {
        self.group_elements.push(ge);
    }

    /// All parsed/normalized group-element encodings recorded so far.
    pub fn group_elements(&self) -> &[[u8; 33]] {
        &self.group_elements
    }

    /// Take the recorded group elements, leaving the sideband empty (and
    /// clearing the unresolved-method checkpoint, which indexes into the drained
    /// list).
    pub fn take_group_elements(&mut self) -> Vec<[u8; 33]> {
        self.unresolved_method_checkpoint = None;
        std::mem::take(&mut self.group_elements)
    }

    /// Record that the parser just passed a method that does not resolve in the
    /// tree's registry (after its receiver + value args). Captures the current
    /// group-element count the FIRST time only — Scala throws at the first such
    /// method, so later ones are irrelevant. See
    /// [`unresolved_method_checkpoint`](Self::unresolved_method_checkpoint).
    pub fn mark_unresolved_method_checkpoint(&mut self, type_id: u8, method_id: u8) {
        if self.unresolved_method_checkpoint.is_none() {
            self.unresolved_method_checkpoint = Some(UnresolvedMethodCheckpoint {
                position: self.pos,
                group_elements: self.group_elements.len(),
                type_id,
                method_id,
                scala_level: self.scala_level,
                leaked_levels: self.leaked_levels,
                constant_store: self.constant_store.clone(),
                was_deserialize: self.was_deserialize,
                val_bindings: self.val_bindings.clone(),
                binding_types: self.binding_types.clone(),
                binding_writes: self.binding_writes,
            });
        }
    }

    /// The reader's state at the first unresolved method, or `None` if every
    /// method in the body resolved.
    pub fn unresolved_method_checkpoint(&self) -> Option<&UnresolvedMethodCheckpoint> {
        self.unresolved_method_checkpoint.as_ref()
    }

    /// Take the unresolved-method checkpoint, leaving none.
    pub fn take_unresolved_method_checkpoint(&mut self) -> Option<UnresolvedMethodCheckpoint> {
        self.unresolved_method_checkpoint.take()
    }

    /// Restore the unresolved-method checkpoint to a previously saved value. Scopes
    /// the checkpoint to ONE tree body: a nested box-constant script is its own
    /// deserialization scope (hard-rejected on its own when sizeless, never folded
    /// into the enclosing tree's soft-fork wrap), so an unresolved method inside it
    /// must NOT mark the outer tree's checkpoint. Save before parsing the nested
    /// body, restore after.
    pub fn restore_unresolved_method_checkpoint(
        &mut self,
        saved: Option<UnresolvedMethodCheckpoint>,
    ) {
        self.unresolved_method_checkpoint = saved;
    }

    /// Start tracking variable bindings: call only where Scala starts a fresh
    /// reader, so its `valDefTypeStore` is empty. No-op if already tracking.
    pub fn track_val_bindings(&mut self) {
        self.val_bindings.get_or_insert_with(Default::default);
    }

    /// Whether this reader knows every binding Scala's store would hold.
    pub fn tracks_val_bindings(&self) -> bool {
        self.val_bindings.is_some()
    }

    /// Record a `ValDef` / `FunDef` / `FuncValue` argument binding.
    pub fn bind_val(&mut self, id: u32) {
        self.binding_writes += 1;
        if let Some(bindings) = &mut self.val_bindings {
            bindings.insert(id);
        }
    }

    /// Record the bindings a parse of the same bytes made elsewhere: the ids
    /// it bound and how many bindings it recorded.
    pub fn replay_bindings(&mut self, ids: &[u32], writes: usize) {
        self.binding_writes += writes;
        if let Some(bindings) = &mut self.val_bindings {
            bindings.extend(ids.iter().copied());
        }
    }

    /// Carry over the bindings a sub-reader standing for this one recorded.
    pub fn add_binding_writes(&mut self, writes: usize) {
        self.binding_writes += writes;
    }

    /// Bindings recorded so far on this reader, whether or not it tracks
    /// their ids. Scala's `valDefTypeStore` is written by exactly these
    /// nodes, so only a difference of two readings is meaningful: zero means
    /// the parse in between left the store as it was.
    pub fn binding_writes(&self) -> usize {
        self.binding_writes
    }

    /// Whether `id` was bound earlier on this reader.
    pub fn is_val_bound(&self, id: u32) -> bool {
        self.val_bindings
            .as_ref()
            .is_some_and(|bindings| bindings.contains(&id))
    }

    /// The tracked bindings, for carrying into and out of a sub-reader that
    /// Scala would read on the same reader.
    pub fn val_bindings(&self) -> Option<&std::collections::BTreeSet<u32>> {
        self.val_bindings.as_ref()
    }

    /// Replace the tracked bindings (see [`Self::val_bindings`]).
    pub fn set_val_bindings(&mut self, bindings: Option<std::collections::BTreeSet<u32>>) {
        self.val_bindings = bindings;
    }

    /// The types of the bindings made on this reader, if any was recorded.
    pub fn binding_types(&self) -> Option<&BindingTypes> {
        self.binding_types.as_ref()
    }

    /// Replace the binding types, for carrying them into and out of a
    /// sub-reader that Scala would read on the same reader.
    pub fn set_binding_types(&mut self, types: Option<BindingTypes>) {
        self.binding_types = types;
    }

    /// The binding types as a `T` to write to, created empty if there are
    /// none (or they are held as another type). Copied first if a mark or a
    /// sub-reader shares them.
    pub fn binding_types_mut<T: std::any::Any + Clone + Default + Send + Sync>(
        &mut self,
    ) -> &mut T {
        let types = self
            .binding_types
            .get_or_insert_with(|| BindingTypes(std::sync::Arc::new(T::default())));
        if std::sync::Arc::get_mut(&mut types.0).is_none() || types.get::<T>().is_none() {
            let own = types.get::<T>().cloned().unwrap_or_default();
            types.0 = std::sync::Arc::new(own);
        }
        std::sync::Arc::get_mut(&mut types.0)
            .and_then(|types| types.downcast_mut())
            .expect("binding types were just made unshared and of this type")
    }

    /// The number of constants in the current constant store, absent outside
    /// any tree body.
    pub fn constant_pool_len(&self) -> Option<usize> {
        self.constant_store.as_ref().map(ConstantStore::len)
    }

    /// Install a store of `len` constants held by the tree's own parser, or
    /// none. See [`ConstantStore`].
    pub fn set_constant_pool_len(&mut self, len: Option<usize>) {
        self.constant_store = len.map(ConstantStore::Own);
    }

    /// The current constant store. See [`ConstantStore`].
    pub fn constant_store(&self) -> Option<&ConstantStore> {
        self.constant_store.as_ref()
    }

    /// Replace the current constant store, returning the previous one.
    pub fn replace_constant_store(
        &mut self,
        store: Option<ConstantStore>,
    ) -> Option<ConstantStore> {
        std::mem::replace(&mut self.constant_store, store)
    }

    /// The ErgoTree header version of the body being parsed (`None` = headerless
    /// context → activated/v6 type set). Read by the type decoder to gate
    /// embeddable type codes per version. See [`ergo_tree_version`](Self::ergo_tree_version).
    pub fn ergo_tree_version(&self) -> Option<u8> {
        self.ergo_tree_version
    }

    /// Set the ErgoTree header version for the body about to be parsed. Save the
    /// prior value and restore it afterwards when the reader continues past the
    /// tree (a box reader parses the tree then headerless register values).
    pub fn set_ergo_tree_version(&mut self, version: Option<u8>) {
        self.ergo_tree_version = version;
    }

    /// The activated-version override for V6-embeddable TYPE-code gating
    /// (`None` = gate on the header version, the consensus default). See
    /// [`embeddable_activated_version`](Self::embeddable_activated_version).
    pub fn embeddable_activated_version(&self) -> Option<u8> {
        self.embeddable_activated_version
    }

    /// Set the low-level embeddable type-table override. `None` restores
    /// header-based membership. Prefer whole-tree parsing for acceptance checks;
    /// an explicit override can admit types the emitted header does not support.
    pub fn set_embeddable_activated_version(&mut self, version: Option<u8>) {
        self.embeddable_activated_version = version;
    }

    /// Depth consumed by enclosing nested-value parses (Scala
    /// `CoreByteReader.level` at the point the current parse started). Save
    /// before setting a scoped base so it can be restored afterwards.
    pub fn nesting_depth_base(&self) -> usize {
        self.nesting_depth_base
    }

    /// Set the base the current expression's 0-based depth counts from. Set only
    /// when crossing into a nested value that re-enters the expression parser on
    /// this reader (an `SBox` constant's box script); `0` is the default for a
    /// top-level parse and leaves depth accounting exactly as it was.
    pub fn set_nesting_depth_base(&mut self, base: usize) {
        self.nesting_depth_base = base;
    }

    /// The level a depth check counts its own depth from: the enclosing
    /// nested-value base plus the levels degraded trees leaked on this
    /// reader.
    pub fn depth_floor(&self) -> usize {
        self.nesting_depth_base.saturating_add(self.leaked_levels)
    }

    /// Enter a frame that raises Scala's reader level. Call once the frame's
    /// depth check has passed, and pair it with [`exit_level`](Self::exit_level)
    /// on the frame's success path only: an error return keeps the level, as
    /// Scala's relative `r.level = r.level - 1` never runs for a frame an
    /// exception unwinds.
    pub fn enter_level(&mut self) {
        self.scala_level += 1;
    }

    /// Leave a frame entered with [`enter_level`](Self::enter_level) that
    /// returned normally.
    pub fn exit_level(&mut self) {
        self.scala_level = self.scala_level.saturating_sub(1);
    }

    /// The shadow level (see [`enter_level`](Self::enter_level)). Compare two
    /// readings to count the frames entered and not left in between.
    pub fn scala_level(&self) -> usize {
        self.scala_level
    }

    /// Set the shadow level, to carry it into or out of a sub-reader that
    /// stands for the same Scala reader.
    pub fn set_scala_level(&mut self, level: usize) {
        self.scala_level = level;
    }

    /// Levels left open on this reader by size-delimited trees that degraded
    /// to `UnparsedErgoTree` (Scala keeps them: `deserializeErgoTree` restores
    /// only the position limit). Every depth check counts them.
    pub fn leaked_levels(&self) -> usize {
        self.leaked_levels
    }

    /// Set the leaked levels: to carry them across a sub-reader, or to start
    /// the fresh level of a new Scala reader.
    pub fn set_leaked_levels(&mut self, levels: usize) {
        self.leaked_levels = levels;
    }

    /// Current position limit (`None` = unbounded). Save before setting a scoped
    /// limit so it can be restored afterwards (Scala `previousPositionLimit`).
    pub fn position_limit(&self) -> Option<usize> {
        self.position_limit
    }

    /// Set (or clear with `None`) the absolute position limit. Each consuming
    /// read then errors if it would BEGIN past this position.
    pub fn set_position_limit(&mut self, limit: Option<usize>) {
        self.position_limit = limit;
    }

    /// Scala `CheckPositionLimit`: error if the cursor is already past the
    /// limit before a read begins (strict `>`; a read starting exactly at the
    /// limit is allowed and may overrun it).
    #[inline]
    fn check_position_limit(&self) -> Result<(), ReadError> {
        if let Some(limit) = self.position_limit {
            if self.pos > limit {
                return Err(ReadError::SigmaValidation {
                    rule_id: 1014,
                    args: vec![],
                    message: format!(
                        "position {} exceeds limit {limit} (CheckPositionLimit, rule 1014)",
                        self.pos
                    ),
                });
            }
        }
        Ok(())
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Set the reader position. Panics if pos > data.len().
    pub fn set_position(&mut self, pos: usize) {
        assert!(pos <= self.data.len(), "position out of bounds");
        self.pos = pos;
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn peek_u8(&self) -> Result<u8, ReadError> {
        if self.pos >= self.data.len() {
            return Err(ReadError::UnexpectedEnd {
                pos: self.pos,
                needed: 1,
            });
        }
        Ok(self.data[self.pos])
    }

    pub fn get_u8(&mut self) -> Result<u8, ReadError> {
        self.check_position_limit()?;
        if self.pos >= self.data.len() {
            return Err(ReadError::UnexpectedEnd {
                pos: self.pos,
                needed: 1,
            });
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Consume `n` raw bytes and return them as a borrowed slice.
    pub fn get_bytes(&mut self, n: usize) -> Result<&'a [u8], ReadError> {
        self.check_position_limit()?;
        let end = self.pos.checked_add(n).ok_or(ReadError::UnexpectedEnd {
            pos: self.pos,
            needed: n,
        })?;
        if end > self.data.len() {
            return Err(ReadError::UnexpectedEnd {
                pos: self.pos,
                needed: n,
            });
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Consume `N` raw bytes and return them as a fixed-size array.
    ///
    /// Typed wrapper around [`Self::get_bytes`] for the very common
    /// "read a digest / pubkey / nonce of compile-time-known length"
    /// pattern. Failure semantics are identical: returns
    /// [`ReadError::UnexpectedEnd`] without advancing the cursor when
    /// fewer than `N` bytes remain, so upstream framing recovery is
    /// unchanged.
    pub fn get_array<const N: usize>(&mut self) -> Result<[u8; N], ReadError> {
        // Length is fixed by `get_bytes(N)?`, so the conversion cannot fail.
        Ok(self
            .get_bytes(N)?
            .try_into()
            .expect("get_bytes(N) returned slice of length N"))
    }

    /// Decode a VLQ-encoded `u32` using Scala `getUIntExact`
    /// semantics: VLQ-decode as `u64`, then narrow to `Int` via
    /// `toIntExact` (rejects any value above `i32::MAX`). The
    /// `_exact` suffix mirrors Scala's name so the i32-narrowing
    /// is visible at every callsite.
    ///
    /// **Bound:** `[0, i32::MAX]` (= `[0, 0x7FFF_FFFF]`). Stricter
    /// than `u32::try_from(u64)` (which accepts up to `u32::MAX`);
    /// matches Scala because that is the bound the reference node
    /// actually enforces at this codec position.
    ///
    /// If a caller genuinely needs values up to `u64::MAX`
    /// (mirroring Scala's `getUInt -> Long`), call [`Self::get_u64`]
    /// directly and keep the value at the wider type.
    pub fn get_u32_exact(&mut self) -> Result<u32, ReadError> {
        self.check_position_limit()?;
        let (val, consumed) = vlq::decode_vlq(&self.data[self.pos..])?;
        if val > i32::MAX as u64 {
            return Err(ReadError::ValueTooLarge {
                type_name: "u32 (Scala getUIntExact bound, i32::MAX)",
                got: val,
            });
        }
        self.pos += consumed;
        Ok(val as u32)
    }

    /// Decode a VLQ-encoded unsigned int with Scala `getUInt().toInt`
    /// semantics: VLQ-decode bounded to the full `u32` range
    /// (`[0, 0xFFFF_FFFF]`, matching `getUInt`'s `Long` range), then narrow
    /// to `i32` with two's-complement WRAP (Scala `.toInt`). A value above
    /// `i32::MAX` becomes negative (e.g. `0x8000_0000` -> `i32::MIN`).
    ///
    /// Unlike [`Self::get_u32_exact`] this does NOT reject values in
    /// `(i32::MAX, u32::MAX]` — it wraps them, exactly as the reference node
    /// does for `AvlTreeData.{keyLength, valueLengthOpt}` ("the deserializer
    /// succeeds with invalid AvlTreeData" when those wrap negative).
    pub fn get_uint_to_i32(&mut self) -> Result<i32, ReadError> {
        self.check_position_limit()?;
        let (val, consumed) = vlq::decode_vlq(&self.data[self.pos..])?;
        if val > u32::MAX as u64 {
            return Err(ReadError::ValueTooLarge {
                type_name: "u32 (Scala getUInt bound, u32::MAX)",
                got: val,
            });
        }
        self.pos += consumed;
        Ok(val as u32 as i32)
    }

    pub fn get_u64(&mut self) -> Result<u64, ReadError> {
        self.check_position_limit()?;
        let (val, consumed) = vlq::decode_vlq(&self.data[self.pos..])?;
        self.pos += consumed;
        Ok(val)
    }

    pub fn get_i32(&mut self) -> Result<i32, ReadError> {
        self.check_position_limit()?;
        let (val, consumed) = zigzag::decode_signed_i32(&self.data[self.pos..])?;
        self.pos += consumed;
        Ok(val)
    }

    pub fn get_i64(&mut self) -> Result<i64, ReadError> {
        self.check_position_limit()?;
        let (val, consumed) = zigzag::decode_signed_i64(&self.data[self.pos..])?;
        self.pos += consumed;
        Ok(val)
    }

    /// Decode a VLQ-encoded unsigned short with Scala's `getUShort`
    /// semantics (scorex-util 0.2.1 `VLQReader.getUShort`): read a full
    /// `getULong`, narrow it with `.toInt` (keep the low 32 bits, two's
    /// complement), and only then require `0..=0xFFFF`. So `2^32 + 1` reads
    /// as 1, while `2^32 + 2^16` narrows to 65536 and is refused with
    /// [`ReadError::ValueTooLarge`]. Every count, length and index the
    /// reference reads with `getUShort` goes through here: transaction
    /// input / data-input / output counts, box index, proof length,
    /// collection and BigInt sizes, SigmaBoolean child counts.
    pub fn get_u16(&mut self) -> Result<u16, ReadError> {
        self.check_position_limit()?;
        let (val, consumed) = vlq::decode_vlq(&self.data[self.pos..])?;
        let narrowed = u16::try_from(val as u32 as i32).map_err(|_| ReadError::ValueTooLarge {
            type_name: "u16",
            got: val,
        })?;
        self.pos += consumed;
        Ok(narrowed)
    }

    /// Read a raw 2-byte big-endian `u16` (non-VLQ). Mirrors Scala's
    /// `putBytes(short.toByteArray)` style fixed-width writes used in
    /// header fields.
    ///
    /// **Not the same as [`Self::get_u16`]**, which is VLQ-decoded
    /// (Scala-parity with `getUShort`). A caller reaching for raw
    /// BE here when they wanted VLQ — or vice versa — silently
    /// corrupts the wire format.
    ///
    /// Bounds-check delegates to [`Self::get_array`]: on a truncated
    /// slice this returns `ReadError::UnexpectedEnd { pos: <start>,
    /// needed: 2 }` without advancing the cursor, so upstream framing
    /// recovery is preserved.
    pub fn get_short_be(&mut self) -> Result<u16, ReadError> {
        Ok(u16::from_be_bytes(self.get_array::<2>()?))
    }

    /// Return a view of the original data between two byte positions.
    /// Useful for capturing raw bytes after structurally advancing the reader.
    pub fn data_slice(&self, from: usize, to: usize) -> &'a [u8] {
        &self.data[from..to]
    }

    /// Decode a VLQ-`u32` length followed by that many raw bytes.
    pub fn get_length_prefixed_bytes(&mut self) -> Result<&'a [u8], ReadError> {
        let len = self.get_u32_exact()? as usize;
        self.get_bytes(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vlq::encode_vlq;
    use crate::writer::VlqWriter;

    // ----- helpers -----

    /// Encode a u64 as VLQ bytes, useful for crafting payloads larger than
    /// the typed reader (`get_u32`/`get_u16`) accepts.
    fn vlq(v: u64) -> Vec<u8> {
        encode_vlq(v)
    }

    // ----- happy path -----

    #[test]
    fn get_short_be_decodes_big_endian_byte_order() {
        // [0x12, 0x34] is unambiguously 0x1234 in big-endian.
        // Pin against a regression to little-endian (which would yield 0x3412).
        let mut r = VlqReader::new(&[0x12, 0x34]);
        assert_eq!(r.get_short_be().unwrap(), 0x1234);
        assert!(r.is_empty());
    }

    #[test]
    fn get_short_be_truncated_input_unexpected_end_no_advance() {
        // Pin the delegated get_array<2>() failure contract: truncated input
        // must not advance the cursor.
        let mut r = VlqReader::new(&[0xAA]);
        let pre = r.position();
        match r.get_short_be() {
            Err(ReadError::UnexpectedEnd { pos, needed }) => {
                assert_eq!(pos, 0);
                assert_eq!(needed, 2);
            }
            other => panic!("expected UnexpectedEnd, got {other:?}"),
        }
        assert_eq!(
            r.position(),
            pre,
            "failed get_short_be must not advance the cursor"
        );
    }

    #[test]
    fn get_bytes_zero_length_returns_empty_no_advance() {
        let mut r = VlqReader::new(&[0xAA, 0xBB]);
        let pre = r.position();
        let slice = r.get_bytes(0).unwrap();
        assert!(slice.is_empty());
        assert_eq!(
            r.position(),
            pre,
            "zero-length read must not advance cursor"
        );
    }

    #[test]
    fn get_array_reads_fixed_size_into_array_and_advances() {
        let mut r = VlqReader::new(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let arr: [u8; 4] = r.get_array().unwrap();
        assert_eq!(arr, [0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(r.is_empty(), "cursor must advance past the consumed array");
    }

    #[test]
    fn position_advances_correctly_across_mixed_reads() {
        let mut w = VlqWriter::new();
        w.put_u8(0x01); // 1 byte
        w.put_u32(128); // VLQ → 2 bytes (0x80, 0x01)
        w.put_bytes(&[0xAA, 0xBB, 0xCC]); // 3 bytes
        let data = w.result();
        let total = data.len();

        let mut r = VlqReader::new(&data);
        assert_eq!(r.position(), 0);
        r.get_u8().unwrap();
        assert_eq!(r.position(), 1);
        r.get_u32_exact().unwrap();
        assert_eq!(r.position(), 3);
        r.get_bytes(3).unwrap();
        assert_eq!(r.position(), total);
        assert!(r.is_empty());
    }

    #[test]
    fn peek_u8_does_not_advance_position() {
        let mut r = VlqReader::new(&[0xAA, 0xBB]);
        let pre = r.position();
        let peeked = r.peek_u8().unwrap();
        assert_eq!(peeked, 0xAA);
        assert_eq!(r.position(), pre, "peek must not advance");
        // Subsequent get_u8 must still see byte 0.
        assert_eq!(r.get_u8().unwrap(), 0xAA);
    }

    #[test]
    fn set_position_at_len_is_valid() {
        let mut r = VlqReader::new(&[0xAA, 0xBB]);
        r.set_position(2);
        assert!(
            r.is_empty(),
            "position == len is the well-defined end-of-stream cursor"
        );
    }

    #[test]
    #[should_panic(expected = "position out of bounds")]
    fn set_position_beyond_len_panics() {
        let mut r = VlqReader::new(&[0xAA, 0xBB]);
        r.set_position(3);
    }

    // ----- Scala-parity rejection boundaries -----

    #[test]
    fn vlq_u32_above_i32_max_through_u32_max_is_rejected() {
        // Scala-parity boundary cases: values that fit in u32 but
        // exceed i32::MAX (the JVM Int.MaxValue) must be rejected to
        // match Scala getUIntExact.
        for &v in &[(i32::MAX as u32) + 1, u32::MAX] {
            let mut w = VlqWriter::new();
            w.put_u32(v);
            let mut r = VlqReader::new(w.as_slice());
            assert!(
                matches!(r.get_u32_exact(), Err(ReadError::ValueTooLarge { .. })),
                "u32 value {v} (above i32::MAX) must be rejected"
            );
        }
    }

    // ----- error paths -----

    #[test]
    fn get_u8_empty_buffer_returns_unexpected_end() {
        let mut r = VlqReader::new(&[]);
        match r.get_u8() {
            Err(ReadError::UnexpectedEnd { pos, needed }) => {
                assert_eq!(pos, 0);
                assert_eq!(needed, 1);
            }
            other => panic!("expected UnexpectedEnd, got {other:?}"),
        }
        assert_eq!(r.position(), 0, "failed read must not advance cursor");
    }

    #[test]
    fn get_bytes_oversized_request_returns_unexpected_end_no_advance() {
        let mut r = VlqReader::new(&[0xAA]);
        let pre = r.position();
        assert!(r.get_bytes(2).is_err());
        assert_eq!(r.position(), pre, "failed read must not advance cursor");
    }

    #[test]
    fn get_array_truncated_input_returns_unexpected_end_no_advance() {
        let mut r = VlqReader::new(&[0xAA]);
        let pre = r.position();
        let res: Result<[u8; 3], _> = r.get_array();
        match res {
            Err(ReadError::UnexpectedEnd { pos, needed }) => {
                assert_eq!(pos, pre);
                assert_eq!(needed, 3);
            }
            other => panic!("expected UnexpectedEnd, got {other:?}"),
        }
        assert_eq!(
            r.position(),
            pre,
            "failed get_array must not advance cursor"
        );
    }

    #[test]
    fn get_length_prefixed_bytes_oversized_length_errors() {
        // VLQ-encode length=99, but supply only 3 trailing bytes.
        let mut payload = encode_vlq(99);
        payload.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let mut r = VlqReader::new(&payload);
        assert!(r.get_length_prefixed_bytes().is_err());
    }

    #[test]
    fn truncated_vlq_continuation_errors_and_does_not_advance() {
        // [0x80] sets the continuation bit but provides no follow-up byte.
        // get_u32 must return an error and the cursor must NOT have advanced
        // past the bad byte (a partial advance would corrupt downstream
        // recovery — e.g. the demoted-to-revalidation path).
        let mut r = VlqReader::new(&[0x80]);
        let pre = r.position();
        assert!(r.get_u32_exact().is_err());
        assert_eq!(
            r.position(),
            pre,
            "truncated VLQ must leave cursor at start so upstream can recover"
        );
    }

    #[test]
    fn vlq_overflow_10_byte_continuation_errors_and_does_not_advance() {
        // 10 continuation bytes — value would not fit in u64.
        let bad = [0x80u8; 10];
        let mut r = VlqReader::new(&bad);
        let pre = r.position();
        assert!(r.get_u64().is_err());
        assert_eq!(r.position(), pre, "VLQ overflow must not partially advance");
    }

    // Universal cursor-recovery property for **single-step** typed reads.
    // `get_length_prefixed_bytes` is deliberately **excluded** because it
    // is a two-step composite (length-prefix decode followed by payload
    // read) whose mid-step partial-advance behavior is distinct — that
    // contract is pinned separately by
    // `get_length_prefixed_bytes_two_phase_cursor_contract` below.
    //
    // This proptest complements (does not replace) the named point
    // pins above: it catches failure-cursor regressions on inputs the
    // named tests don't enumerate. The named pins remain the
    // human-readable contract documentation.
    proptest::proptest! {
        #[test]
        fn proptest_cursor_does_not_advance_on_failed_typed_read(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..16),
            op_idx in 0u8..9,
        ) {
            let mut r = VlqReader::new(&data);
            let pre = r.position();
            let failed = match op_idx {
                0 => r.get_u8().is_err(),
                1 => r.get_bytes(5).is_err(),
                2 => r.get_array::<5>().is_err(),
                3 => r.get_u32_exact().is_err(),
                4 => r.get_u16().is_err(),
                5 => r.get_u64().is_err(),
                6 => r.get_i32().is_err(),
                7 => r.get_i64().is_err(),
                8 => r.get_short_be().is_err(),
                _ => unreachable!(),
            };
            if failed {
                proptest::prop_assert_eq!(
                    r.position(),
                    pre,
                    "failed typed read advanced cursor (op_idx={})",
                    op_idx
                );
            }
        }
    }

    /// `get_length_prefixed_bytes` is a two-step read (VLQ length decode
    /// → raw byte read) with two distinct failure modes and matching
    /// cursor contracts:
    ///
    /// **Phase-1 failure** (VLQ length decode fails): cursor must remain
    /// at its starting position — same all-or-nothing contract as the
    /// single-step reads.
    ///
    /// **Phase-2 failure** (length decodes successfully but the payload
    /// is truncated): cursor advances **exactly past the length-prefix
    /// bytes** and stops — it does NOT advance into the partial
    /// payload. Callers that recover from framing errors downstream can
    /// rely on `position()` being the offset of the byte just after the
    /// length prefix in this case.
    #[test]
    fn get_length_prefixed_bytes_two_phase_cursor_contract() {
        // Phase 1: VLQ length decode fails (truncated continuation byte).
        // No advance.
        let mut r = VlqReader::new(&[0x80]);
        assert!(r.get_length_prefixed_bytes().is_err());
        assert_eq!(
            r.position(),
            0,
            "Phase-1 failure (VLQ decode) must leave cursor at start"
        );

        // Phase 2: VLQ length decodes successfully (encodes 99) but the
        // payload supplies only 3 bytes. Cursor advances past the
        // length-prefix bytes (and only that far).
        let prefix = encode_vlq(99);
        let prefix_len = prefix.len();
        let mut payload = prefix;
        payload.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let mut r = VlqReader::new(&payload);
        assert!(r.get_length_prefixed_bytes().is_err());
        assert_eq!(
            r.position(),
            prefix_len,
            "Phase-2 failure (payload truncation) must leave cursor exactly past the length prefix"
        );
    }

    // ----- oracle parity (Scala getUIntExact / getUShort) -----

    /// Scala `getUShort` narrows the full `getULong` to 32 bits BEFORE its
    /// `0..=0xFFFF` check. JVM (`ErgoSerdeOracle.scala`, sigma-state 6.0.6,
    /// `constant` surface, a `Coll[Byte]` whose length is the VLQ):
    /// `0e 8180808010 ab` (2^32 + 1) -> `ACCEPT 0e01ab`; `0e 8100 ab`
    /// (over-long 1) -> `ACCEPT 0e01ab`; `0e 81808080808080808002 ab`
    /// (a tenth byte `02`) -> `ACCEPT 0e01ab`; `0e 8080808080808080807f`
    /// (only bit 63 set) -> `ACCEPT 0e00`.
    #[test]
    fn get_u16_narrows_to_32_bits_before_the_range_check() {
        let cases: [(Vec<u8>, u16); 7] = [
            (vlq((1 << 32) | 1), 1),
            (vlq(1 << 32), 0),
            (vlq((1 << 32) | 0xFFFF), 0xFFFF),
            (vlq(0xFFFF), 0xFFFF),
            (vec![0x81, 0x00], 1),
            (
                vec![0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
                1,
            ),
            (
                vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f],
                0,
            ),
        ];
        for (bytes, want) in cases {
            let mut r = VlqReader::new(&bytes);
            assert_eq!(r.get_u16().unwrap(), want, "{bytes:02x?}");
            assert!(r.is_empty(), "{bytes:02x?}: the whole VLQ is consumed");
        }
    }

    /// The narrowed value must still be an unsigned short. JVM (as above):
    /// `0e 8080848010` (2^32 + 2^16, narrowing to 65536) -> `REJECT
    /// IllegalArgumentException`. 2^31 narrows to a negative `Int` and is
    /// refused the same way.
    #[test]
    fn get_u16_narrowed_value_out_of_range_errors() {
        for v in [(1u64 << 32) | (1 << 16), 1 << 16, 1 << 31, u32::MAX as u64] {
            let bytes = vlq(v);
            let mut r = VlqReader::new(&bytes);
            assert!(
                matches!(r.get_u16(), Err(ReadError::ValueTooLarge { got, .. }) if got == v),
                "{v:#x}"
            );
            assert_eq!(r.position(), 0, "{v:#x}: a failed read must not advance");
        }
    }

    #[test]
    fn get_u32_above_i32_max_returns_value_too_large_no_advance() {
        // Smallest value above the Scala getUIntExact bound. Must
        // reject and leave the cursor untouched so framing recovery
        // upstream can rewind correctly.
        let oversize: u64 = (i32::MAX as u64) + 1; // 0x8000_0000
        let bytes = vlq(oversize);
        let mut r = VlqReader::new(&bytes);
        let pre = r.position();
        match r.get_u32_exact() {
            Err(ReadError::ValueTooLarge { type_name, got }) => {
                assert!(
                    type_name.starts_with("u32"),
                    "expected u32 type tag, got {type_name}"
                );
                assert_eq!(got, oversize);
            }
            other => panic!("expected ValueTooLarge, got {other:?}"),
        }
        assert_eq!(
            r.position(),
            pre,
            "failed get_u32 must not advance cursor (so upstream framing recovers)"
        );
    }

    #[test]
    fn get_u32_far_above_u32_max_also_rejected() {
        // Defense-in-depth: catches any future regression that would
        // accept "anything that fits in u32 after truncation".
        let oversize: u64 = (u32::MAX as u64) + 1; // 0x1_0000_0000
        let bytes = vlq(oversize);
        let mut r = VlqReader::new(&bytes);
        let pre = r.position();
        assert!(matches!(
            r.get_u32_exact(),
            Err(ReadError::ValueTooLarge { .. })
        ));
        assert_eq!(r.position(), pre);
    }

    #[test]
    fn get_u16_oversize_vlq_returns_value_too_large_error() {
        let oversize: u64 = (u16::MAX as u64) + 1; // 0x1_0000
        let bytes = vlq(oversize);
        let mut r = VlqReader::new(&bytes);
        let pre = r.position();
        match r.get_u16() {
            Err(ReadError::ValueTooLarge { type_name, got }) => {
                assert_eq!(type_name, "u16");
                assert_eq!(got, oversize);
            }
            other => panic!("expected ValueTooLarge, got {other:?}"),
        }
        assert_eq!(r.position(), pre, "failed get_u16 must not advance cursor");
    }

    #[test]
    fn put_u32_then_get_u32_asymmetry_documented() {
        // The writer accepts the full u32 range (mirroring Scala
        // `putUInt(v: Long)`); the reader applies `getUIntExact`
        // semantics and rejects values above `i32::MAX`. Bytes a
        // Rust caller could write via `put_u32` for `v > i32::MAX`
        // are NOT round-trippable through `get_u32` — they must be
        // read with `get_u64`. Pin the asymmetry so any future
        // caller surprised by it can find the documented contract
        // through this test.
        let mut w = VlqWriter::new();
        w.put_u32(0x8000_0000); // exactly i32::MAX + 1
        let bytes = w.result();

        // get_u32 rejects.
        let mut r = VlqReader::new(&bytes);
        assert!(matches!(
            r.get_u32_exact(),
            Err(ReadError::ValueTooLarge { .. })
        ));

        // get_u64 accepts and returns the original value.
        let mut r2 = VlqReader::new(&bytes);
        assert_eq!(r2.get_u64().unwrap(), 0x8000_0000);
    }

    /// Every binding counts, tracked or not; a rewind takes the count back
    /// and a replay adds the writes of the parse it stands for.
    #[test]
    fn binding_writes_count_every_binding() {
        let mut r = VlqReader::new(&[]);
        r.bind_val(1);
        assert_eq!(r.binding_writes(), 1);
        let mark = r.mark();
        r.track_val_bindings();
        r.bind_val(1);
        r.bind_val(2);
        assert_eq!(r.binding_writes(), 3);
        r.rewind(mark);
        assert_eq!(r.binding_writes(), 1);
        r.track_val_bindings();
        r.replay_bindings(&[4], 2);
        assert_eq!(r.binding_writes(), 3);
        assert!(r.is_val_bound(4));
    }

    #[test]
    fn binding_types_are_copied_before_a_write_and_rewound_with_a_mark() {
        type Types = std::collections::HashMap<u32, u8>;
        let mut r = VlqReader::new(&[]);
        assert!(r.binding_types().is_none());
        r.binding_types_mut::<Types>().insert(1, 10);
        let mark = r.mark();
        let shared = r.binding_types().cloned();
        r.binding_types_mut::<Types>().insert(1, 11);
        r.binding_types_mut::<Types>().insert(2, 20);
        // The mark and the clone kept the types as they were.
        assert_eq!(shared.unwrap().get::<Types>().unwrap().get(&1), Some(&10));
        r.rewind(mark);
        let types = r.binding_types().unwrap().get::<Types>().unwrap();
        assert_eq!(types.get(&1), Some(&10));
        assert_eq!(types.get(&2), None);
        // Types held as another type are replaced by an empty store.
        assert!(r.binding_types_mut::<Vec<u8>>().is_empty());
    }

    #[test]
    fn unresolved_methods_fail_only_where_the_activated_version_is_known() {
        let mut r = VlqReader::new(&[]);
        assert!(!r.rejects_unresolved_methods());
        r.set_activated_script_version(Some(3));
        assert!(r.rejects_unresolved_methods());
        let saved = r.set_defers_unresolved_methods(true);
        assert!(!r.rejects_unresolved_methods());
        r.set_defers_unresolved_methods(saved);
        r.set_trusted(true);
        assert!(!r.rejects_unresolved_methods());
        let mut strict = VlqReader::new(&[]);
        strict.set_strict_method_resolution();
        assert!(strict.rejects_unresolved_methods());
    }

    #[test]
    fn unresolved_method_checkpoint_records_the_bindings() {
        type Types = std::collections::HashMap<u32, u8>;
        let mut r = VlqReader::new(&[]);
        r.track_val_bindings();
        r.bind_val(1);
        r.binding_types_mut::<Types>().insert(1, 10);
        r.mark_unresolved_method_checkpoint(4, 127);
        r.bind_val(2);
        r.binding_types_mut::<Types>().insert(1, 11);
        let checkpoint = r.take_unresolved_method_checkpoint().unwrap();
        assert_eq!(checkpoint.binding_writes, 1);
        assert_eq!(checkpoint.val_bindings, Some([1].into()));
        let types = checkpoint.binding_types.unwrap();
        assert_eq!(types.get::<Types>().unwrap().get(&1), Some(&10));
    }

    #[test]
    fn unresolved_method_checkpoint_records_the_constant_store() {
        let stored = std::sync::Arc::new(vec![1u8, 2, 3]);
        let store = ConstantStore::Unrestored(UnrestoredConstantStore::new(3, stored.clone()));
        let mut r = VlqReader::new(&[]);
        r.set_constant_pool_len(Some(2));
        let own = r.replace_constant_store(Some(store.clone()));
        assert_eq!(own, Some(ConstantStore::Own(2)));
        assert_eq!(r.constant_pool_len(), Some(3));
        r.mark_unresolved_method_checkpoint(12, 127);
        // Only the first unresolved method counts.
        r.set_constant_pool_len(Some(9));
        r.mark_unresolved_method_checkpoint(12, 126);
        let checkpoint = r.take_unresolved_method_checkpoint().unwrap();
        assert_eq!(checkpoint.constant_store, Some(store));
        let Some(ConstantStore::Unrestored(kept)) = checkpoint.constant_store else {
            unreachable!()
        };
        assert_eq!(kept.get::<Vec<u8>>(), Some(&vec![1, 2, 3]));
        assert_eq!(kept.get::<Vec<u16>>(), None);
        assert!(r.unresolved_method_checkpoint().is_none());
    }

    #[test]
    fn rewind_returns_a_reader_to_its_mark() {
        let data = [7u8; 64];
        let mut r = VlqReader::new(&data).with_activated_script_version(3);
        r.track_val_bindings();
        r.bind_val(1);
        r.record_group_element([2; 33]);
        r.get_u8().unwrap();
        let mark = r.mark();

        r.get_bytes(20).unwrap();
        r.set_position_limit(Some(40));
        r.set_nesting_depth_base(3);
        r.record_group_element([3; 33]);
        r.mark_unresolved_method_checkpoint(1, 2);
        r.enter_level();
        r.set_leaked_levels(2);
        r.set_ergo_tree_version(Some(1));
        r.set_constant_pool_len(Some(4));
        r.bind_val(9);
        r.set_embeddable_activated_version(Some(2));
        r.set_trusted(true);
        r.set_activated_script_version(None);
        r.set_strict_method_resolution();
        r.note_degraded_tree();

        r.rewind(mark);
        assert_eq!(r.position(), 1);
        assert_eq!(r.position_limit(), None);
        assert_eq!(r.nesting_depth_base(), 0);
        assert_eq!(r.group_elements(), &[[2; 33]]);
        assert!(r.unresolved_method_checkpoint().is_none());
        assert_eq!(r.scala_level(), 0);
        assert_eq!(r.leaked_levels(), 0);
        assert_eq!(r.ergo_tree_version(), None);
        assert_eq!(r.constant_pool_len(), None);
        assert!(r.is_val_bound(1) && !r.is_val_bound(9));
        assert_eq!(r.embeddable_activated_version(), None);
        assert!(!r.is_trusted());
        assert_eq!(r.activated_script_version(), Some(3));
        assert!(!r.strict_method_resolution());
        assert_eq!(r.degraded_trees(), 0);
    }
}
