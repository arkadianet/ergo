//! A box's script: parsed once, then shared by every box carrying the same
//! bytes.
//!
//! A few hundred scripts guard nearly every box on the chain, so the box
//! readers keep the scripts they parsed and hand the same parsed tree to the
//! next box that starts with the same bytes under the same reader settings.
//! A shared script skips the parse, the acceptance gates and the canonical
//! re-serialization, and allocates nothing for the tree or its bytes.
//!
//! On an exact miss, eligible scripts may reuse a parsed expression with
//! freshly read constants of the same types (see [`template`]).
//!
//! A script is kept only when its parse depended on
//! nothing but its own bytes and the reader's settings, so that equal leading
//! bytes under equal settings give an equal parse:
//!
//! - It was read at the top level of its reader (`Settings::of`).
//! - It was parsed against no earlier variable bindings, so every variable it
//!   uses is one it binds itself (`read_script`).
//! - No tree was kept unparsed during the parse, neither the script nor one
//!   nested in a box it holds (`Before::finish`): such a tree leaves reader
//!   levels open and its constants on the reader.
//!
//! What a parse leaves on the reader besides the position (the group elements
//! it recorded and the variable ids it bound) is kept with the script and put
//! back on the reader each time it is shared.

mod template;
mod types;

pub(crate) use types::with_shared_types;

use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use ergo_primitives::reader::{BindingTypes, ReadError, VlqReader};

use crate::ergo_tree::{ErgoTree, DEFAULT_ACTIVATED_SCRIPT_VERSION};
use crate::error::WriteError;
use crate::opcode::BoundTypes;

/// A box's script as the box readers keep it.
pub(super) struct BoxScript {
    pub(super) tree: Arc<ErgoTree>,
    /// The bytes the script was read from.
    pub(super) bytes: Arc<[u8]>,
    /// See [`super::canonical_tree_bytes`].
    pub(super) canonical_bytes: Result<Option<Vec<u8>>, WriteError>,
}

/// How the box readers use the shared scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptSharing {
    /// Share parsed scripts between boxes. The default.
    On,
    /// Parse every script.
    Off,
    /// Parse every script and compare each parse with the shared script the
    /// reader would have used. Differences are counted in
    /// [`script_sharing_report`]. For checking the sharing itself.
    Verify,
}

/// The outcome of [`ScriptSharing::Verify`] so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptSharingReport {
    /// Parses that were compared with a shared script.
    pub compared: u64,
    /// Comparisons that differed.
    pub differences: u64,
    /// The first difference found.
    pub first_difference: Option<String>,
}

static MODE: AtomicU8 = AtomicU8::new(0);
static COMPARED: AtomicU64 = AtomicU64::new(0);
static DIFFERENCES: AtomicU64 = AtomicU64::new(0);
static FIRST_DIFFERENCE: Mutex<Option<String>> = Mutex::new(None);

/// Choose how the box readers of this process use shared scripts.
pub fn set_script_sharing(mode: ScriptSharing) {
    let value = match mode {
        ScriptSharing::On => 0,
        ScriptSharing::Off => 1,
        ScriptSharing::Verify => 2,
    };
    MODE.store(value, Ordering::Relaxed);
}

fn script_sharing() -> ScriptSharing {
    match MODE.load(Ordering::Relaxed) {
        0 => ScriptSharing::On,
        1 => ScriptSharing::Off,
        _ => ScriptSharing::Verify,
    }
}

/// What [`ScriptSharing::Verify`] has found in this process.
pub fn script_sharing_report() -> ScriptSharingReport {
    ScriptSharingReport {
        compared: COMPARED.load(Ordering::Relaxed),
        differences: DIFFERENCES.load(Ordering::Relaxed),
        first_difference: FIRST_DIFFERENCE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone(),
    }
}

/// Read the script of a box at the reader's position: the parse, the
/// acceptance gates of an untrusted reader, and the canonical bytes.
pub(super) fn read_box_script(r: &mut VlqReader) -> Result<BoxScript, ReadError> {
    read_script(script_sharing(), kept(), r, Scope::Box)
}

/// Only transaction outputs use the indexed token table. A tree version
/// on this reader can come from the block section's ambient context.
pub(super) fn read_indexed_box_script(r: &mut VlqReader) -> Result<BoxScript, ReadError> {
    read_script(script_sharing(), kept(), r, Scope::IndexedOutput)
}

#[derive(Clone, Copy)]
enum Scope {
    Box,
    IndexedOutput,
}

fn read_script(
    mode: ScriptSharing,
    kept: &Kept,
    r: &mut VlqReader,
    scope: Scope,
) -> Result<BoxScript, ReadError> {
    let settings = match mode {
        ScriptSharing::Off => None,
        ScriptSharing::On | ScriptSharing::Verify => Settings::of(r, scope),
    };
    let Some(settings) = settings else {
        return parse_box_script(r).map(|(script, _)| script);
    };
    let start = r.position();
    let rest = r.data_slice(start, start + r.remaining());
    if rest.starts_with(&P2PK_HEAD) {
        // Only the canonical compressed-key encoding has this shortcut.
        // Identities (including noncanonical ones), invalid leads and
        // truncated scripts retain the full reader's behavior.
        if let Some(bytes) = rest.first_chunk::<36>() {
            if matches!(bytes[3], 2 | 3) {
                return read_p2pk(r, bytes, settings, mode);
            }
        }
        return parse_box_script(r).map(|(script, _)| script);
    }
    let mut shared = kept.lookup(&settings, rest);
    let mut pool = None;
    if shared.is_none() {
        pool = template::Pool::read(kept, &settings, rest);
        if let Some(pool) = &mut pool {
            shared = pool.instantiate(kept, settings, rest);
            if let (ScriptSharing::On, Some(instance)) = (mode, &shared) {
                pool.keep_instance(kept, instance);
            }
        }
    }
    if mode == ScriptSharing::On {
        if let Some(shared) = shared {
            shared.put_on(r, start);
            return Ok(shared.script());
        }
    }

    let before = Before::of(r, mode == ScriptSharing::Verify);
    // A reader that has bound variables reads the script against none: a
    // script that parses so uses only variables it binds itself, and parses
    // the same after any other script. The earlier bindings go back after it.
    let earlier = r
        .val_bindings()
        .filter(|bound| !bound.is_empty())
        .cloned()
        .map(|bound| (r.mark(), bound, r.binding_types().cloned()));
    if earlier.is_some() {
        r.set_val_bindings(Some(Default::default()));
        r.set_binding_types(None);
    }
    let (script, wrapped) = match (parse_box_script(r), earlier.as_ref()) {
        (Ok(parsed), _) => parsed,
        (Err(error), None) => {
            // Only `Verify` parses a script it could have shared.
            if let Some(shared) = shared {
                COMPARED.fetch_add(1, Ordering::Relaxed);
                differs(&shared, "the parse failed");
            }
            return Err(error);
        }
        (Err(_), Some((mark, _, _))) => {
            // It may use a variable an earlier script bound: read it as the
            // reader stood. Such a script is not kept.
            if let Some(shared) = shared {
                COMPARED.fetch_add(1, Ordering::Relaxed);
                differs(&shared, "the parse failed against no earlier bindings");
            }
            r.rewind(mark.clone());
            return parse_box_script(r).map(|(script, _)| script);
        }
    };
    let parsed = before.finish(r, &script, wrapped);
    if let Some((mark, mut bound, types)) = earlier {
        // The mark shares the earlier types; written over below, they would
        // be copied for it.
        drop(mark);
        bound.extend(r.val_bindings().into_iter().flatten().copied());
        r.set_val_bindings(Some(bound));
        // The script's bindings are written over the earlier ones.
        let written = r.binding_types().cloned();
        r.set_binding_types(types);
        add_types(r, written.as_ref());
    }
    if let Some(shared) = shared {
        compare(&shared, &script, &before, r, start);
    } else if let Some(parsed) = parsed {
        let script = kept.keep(settings, parsed);
        if let Some(pool) = pool {
            pool.remember(kept, &script);
        }
    }
    Ok(script)
}

/// The whole of a box script read, as every box reader did it before scripts
/// were shared. Also reports whether the tree was kept unparsed.
fn parse_box_script(r: &mut VlqReader) -> Result<(BoxScript, bool), ReadError> {
    let start = r.position();
    let (tree, wrapped) = crate::ergo_tree::read_ergo_tree_tracking_wrap(r)?;
    // Box-script ACCEPTANCE gates. Skipped only when the reader is decoding a
    // TRUSTED, already-validated source (`VlqReader::trusted`): the node's own
    // persisted block sections and indexer rows. A stored row can carry a
    // high-version size-delimited (opaque) ErgoTree that a reader scoped to
    // activated >= 2 hard-rejects; re-running consensus acceptance on data the
    // node already accepted makes that row, and the block or rebuild that
    // reads it, unreadable. The structural parse above still runs, so the
    // script bytes and every identifier derived from them are the same either
    // way. Untrusted block and transaction bytes keep the reader untrusted and
    // run every gate; the tree-version gate is keyed to the activated script
    // version the reader is scoped to (`check_tree_version_supported`):
    // mainnet block 545,684 tx[1] output[0] holds the size-delimited
    // `cd07021a8e6f59fd4a` (header version 5), accepted at a height whose
    // activated version was below `VersionContext.JitActivationVersion`,
    // where Scala's `require(ergoTreeVersion <= activatedVersion)` is inert.
    if !r.is_trusted() {
        crate::ergo_tree::check_tree_version_supported(
            &tree,
            crate::ergo_tree::reader_activated_script_version(r),
        )?;
        crate::ergo_tree::check_header_size_bit(&tree)?;
        crate::ergo_tree::check_resolvable_methods(&tree)?;
        crate::ergo_tree::check_sigma_prop_root(&tree)?;
    }
    let bytes: Arc<[u8]> = r.data_slice(start, r.position()).into();
    let canonical_bytes = super::canonical_tree_bytes(&tree, &bytes);
    Ok((
        BoxScript {
            tree: Arc::new(tree),
            bytes,
            canonical_bytes,
        },
        wrapped,
    ))
}

/// The reader settings a script parse depends on. A script is shared only
/// between readers whose settings are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Settings {
    activated_script_version: Option<u8>,
    ambient_tree_version: Option<u8>,
    embeddable_activated_version: Option<u8>,
    trusted: bool,
    strict_method_resolution: bool,
    defers_unresolved_methods: bool,
    /// Whether the reader tracks variable bindings. One that does rejects a
    /// variable used without a binding; one that does not accepts it, so a
    /// script it parsed is no evidence for a reader that tracks.
    tracks_bindings: bool,
}

/// Shorter scripts are cheap to parse and are not shared.
const PREFIX_BYTES: usize = 16;

/// The reads a script parse makes under the window of its box, before it sets
/// its own: the header byte and the declared size, both within this many
/// bytes of the script's start.
const HEADER_BYTES: usize = 8;

impl Settings {
    /// The reader's settings, where the script at its position may be shared.
    ///
    /// `None` where the parse can depend on more than the settings and the
    /// script's own bytes: inside another script (a box held in a constant),
    /// after a script on the same reader was kept unparsed and left reader
    /// levels open, or with too little of the box window left for the
    /// script's header.
    fn of(r: &VlqReader, scope: Scope) -> Option<Self> {
        // For v1-v3 blocks, enter_block_scope sets both versions to 1.
        // The output's own header scopes its script, then the reader must
        // still use the ambient version for registers. Keep this context
        // distinct in the key and never relax the nested-box guard.
        let ambient = Some(DEFAULT_ACTIVATED_SCRIPT_VERSION);
        let block_output = matches!(scope, Scope::IndexedOutput)
            && r.ergo_tree_version() == ambient
            && r.activated_script_version() == ambient
            && r.tracks_val_bindings()
            && r.scala_level() == 0;
        let top_level = r.nesting_depth_base() == 0
            && r.leaked_levels() == 0
            && r.unresolved_method_checkpoint().is_none()
            && (r.ergo_tree_version().is_none() || block_output)
            && r.constant_pool_len().is_none()
            // A reader that does not track its bindings cannot read a script
            // against none of them; the types of earlier ones can shape it.
            && (r.tracks_val_bindings() || r.binding_types().is_none());
        let header_fits = r
            .position_limit()
            .is_none_or(|limit| r.position().saturating_add(HEADER_BYTES) <= limit);
        if !top_level || !header_fits || r.collects_header_spans() || r.remaining() < PREFIX_BYTES {
            return None;
        }
        Some(Self {
            activated_script_version: r.activated_script_version(),
            ambient_tree_version: r.ergo_tree_version(),
            embeddable_activated_version: r.embeddable_activated_version(),
            trusted: r.is_trusted(),
            strict_method_resolution: r.strict_method_resolution(),
            defers_unresolved_methods: r.defers_unresolved_methods(),
            tracks_bindings: r.tracks_val_bindings(),
        })
    }
}

/// A parsed script with what its parse left on the reader.
struct Shared {
    settings: Settings,
    bytes: Arc<[u8]>,
    tree: Arc<ErgoTree>,
    canonical_bytes: Result<Option<Vec<u8>>, WriteError>,
    /// Group elements the parse recorded, in order.
    group_elements: Box<[[u8; 33]]>,
    /// Variable ids the parse bound.
    bound: Box<[u32]>,
    /// The types it gave them ([`VlqReader::binding_types`]).
    bound_types: Option<BindingTypes>,
    /// Bindings the parse recorded ([`VlqReader::binding_writes`]).
    binding_writes: usize,
    /// Set by a use; cleared when the script is passed over for removal.
    used: AtomicBool,
    /// The types of this exact, immutable tree, populated on first evaluation.
    types: OnceLock<types::Types>,
}

impl Shared {
    fn script(&self) -> BoxScript {
        BoxScript {
            tree: Arc::clone(&self.tree),
            bytes: Arc::clone(&self.bytes),
            canonical_bytes: self.canonical_bytes.clone(),
        }
    }

    /// Leave the reader as the parse of this script from `start` left it.
    fn put_on(&self, r: &mut VlqReader, start: usize) {
        r.set_position(start + self.bytes.len());
        for element in self.group_elements.iter() {
            r.record_group_element(*element);
        }
        r.replay_bindings(&self.bound, self.binding_writes);
        add_types(r, self.bound_types.as_ref());
    }
}

/// The reader's binding types, empty where it recorded none.
fn reader_types(r: &VlqReader) -> BoundTypes {
    r.binding_types()
        .and_then(BindingTypes::get::<BoundTypes>)
        .cloned()
        .unwrap_or_default()
}

/// Write `types` over the reader's binding types. A reader without types of
/// its own shares them (a later write copies them first), and the same types
/// written over themselves leave them as they are.
fn add_types(r: &mut VlqReader, types: Option<&BindingTypes>) {
    let Some((shared, added)) =
        types.and_then(|shared| Some((shared, shared.get::<BoundTypes>()?)))
    else {
        return;
    };
    if added.is_empty() {
        return;
    }
    match r.binding_types() {
        Some(own) if own == shared => return,
        Some(own) if !own.get::<BoundTypes>().is_none_or(BoundTypes::is_empty) => {}
        _ => {
            r.set_binding_types(Some(shared.clone()));
            return;
        }
    }
    let store = r.binding_types_mut::<BoundTypes>();
    store.extend(added.iter().map(|(id, tpe)| (*id, tpe.clone())));
}

/// The reader state a parse can change, taken before it.
struct Before {
    group_elements: usize,
    level: usize,
    /// Trees kept unparsed before the parse.
    degraded: usize,
    /// The ids bound before the parse; taken only to verify.
    bound: Option<std::collections::BTreeSet<u32>>,
    /// Their types; taken only to verify.
    bound_types: Option<BoundTypes>,
    /// Bindings recorded before the parse.
    binding_writes: usize,
}

/// A parse that may be shared: it ran to the end of a parsed tree, kept no
/// tree unparsed on the way, and left nothing on the reader but its group
/// elements and bindings.
struct Parsed {
    bytes: Arc<[u8]>,
    tree: Arc<ErgoTree>,
    canonical_bytes: Result<Option<Vec<u8>>, WriteError>,
    group_elements: Box<[[u8; 33]]>,
    bound: Box<[u32]>,
    bound_types: Option<BindingTypes>,
    binding_writes: usize,
}

impl Before {
    fn of(r: &VlqReader, verify: bool) -> Self {
        Self {
            group_elements: r.group_elements().len(),
            level: r.scala_level(),
            degraded: r.degraded_trees(),
            bound: verify.then(|| r.val_bindings().cloned().unwrap_or_default()),
            bound_types: verify.then(|| reader_types(r)),
            binding_writes: r.binding_writes(),
        }
    }

    /// The parse just made on `r` against no earlier bindings, if it may be
    /// shared: every id the reader holds is then one the script bound.
    fn finish(&self, r: &VlqReader, script: &BoxScript, wrapped: bool) -> Option<Parsed> {
        let clean = !wrapped
            && r.degraded_trees() == self.degraded
            && r.leaked_levels() == 0
            && r.scala_level() == self.level
            && r.unresolved_method_checkpoint().is_none();
        if !clean || script.bytes.len() < PREFIX_BYTES || is_p2pk(&script.bytes) {
            return None;
        }
        Some(Parsed {
            bytes: Arc::clone(&script.bytes),
            tree: Arc::clone(&script.tree),
            canonical_bytes: script.canonical_bytes.clone(),
            group_elements: r.group_elements()[self.group_elements..].into(),
            bound: r
                .val_bindings()
                .map(|bound| bound.iter().copied().collect())
                .unwrap_or_default(),
            bound_types: r.binding_types().cloned(),
            binding_writes: r.binding_writes() - self.binding_writes,
        })
    }
}

/// How a pay-to-public-key script starts; a 33-byte key follows.
const P2PK_HEAD: [u8; 3] = [0x00, 0x08, 0xcd];

/// A pay-to-public-key script. There are as many as there are addresses, and
/// each is cheap to parse.
fn is_p2pk(bytes: &[u8]) -> bool {
    bytes.len() == 36 && bytes.starts_with(&P2PK_HEAD)
}

/// The fixed P2PK template is a v0 tree with one inline SigmaProp, no
/// methods or bindings, and no normalization for a compressed point. Read
/// the point through the ordinary codec so deferred validation sees it.
/// Never retain the address in the script cache.
fn read_p2pk(
    r: &mut VlqReader,
    bytes: &[u8; 36],
    settings: Settings,
    mode: ScriptSharing,
) -> Result<BoxScript, ReadError> {
    use crate::ergo_tree::HasDeserialize;
    use crate::opcode::Expr;
    use crate::sigma_type::SigmaType;
    use crate::sigma_value::{SigmaBoolean, SigmaValue};

    let mark = (mode == ScriptSharing::Verify).then(|| r.mark());
    let start = r.position();
    r.set_position(start + P2PK_HEAD.len());
    let pk = ergo_primitives::group_element::read_group_element(r)?;
    let script = BoxScript {
        bytes: Arc::from(bytes.as_slice()),
        tree: Arc::new(ErgoTree {
            version: 0,
            has_size: false,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: HasDeserialize::read(false),
            read_types: Default::default(),
            constants: Vec::new(),
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(SigmaBoolean::ProveDlog(pk).into()),
            },
        }),
        canonical_bytes: Ok(None),
    };
    let Some(mark) = mark else { return Ok(script) };

    // Verify mode returns the ordinary parse, including all reader effects.
    r.rewind(mark);
    let before = Before::of(r, true);
    let expected = Shared {
        settings,
        bytes: script.bytes,
        tree: script.tree,
        canonical_bytes: script.canonical_bytes,
        group_elements: Box::new([*pk.as_bytes()]),
        bound: Box::new([]),
        bound_types: None,
        binding_writes: 0,
        used: AtomicBool::new(false),
        types: OnceLock::new(),
    };
    match parse_box_script(r) {
        Ok((parsed, _)) => {
            compare(&expected, &parsed, &before, r, start);
            Ok(parsed)
        }
        Err(error) => {
            COMPARED.fetch_add(1, Ordering::Relaxed);
            differs(&expected, "the P2PK parse failed");
            Err(error)
        }
    }
}

/// Record what a verifying parse found where a shared script exists.
fn compare(shared: &Shared, script: &BoxScript, before: &Before, r: &VlqReader, start: usize) {
    COMPARED.fetch_add(1, Ordering::Relaxed);
    let group_elements = &r.group_elements()[before.group_elements..];
    // What the shared script would leave bound; nothing on a reader that
    // tracks no bindings.
    let expected_bound = r.tracks_val_bindings().then(|| {
        let mut bound = before.bound.clone().unwrap_or_default();
        bound.extend(shared.bound.iter().copied());
        bound
    });
    let mut expected_types = before.bound_types.clone().unwrap_or_default();
    if let Some(types) = shared
        .bound_types
        .as_ref()
        .and_then(BindingTypes::get::<BoundTypes>)
    {
        expected_types.extend(types.iter().map(|(id, tpe)| (*id, tpe.clone())));
    }
    let difference = if r.position() != start + shared.bytes.len() {
        "the parse ended elsewhere"
    } else if script.bytes != shared.bytes {
        "the script bytes differ"
    } else if script.tree != shared.tree {
        "the parsed tree differs"
    } else if script.canonical_bytes != shared.canonical_bytes {
        "the canonical bytes differ"
    } else if script.tree.has_deserialize.get() != shared.tree.has_deserialize.get()
        || script.tree.read_types.get() != shared.tree.read_types.get()
    {
        "the reader metadata differs"
    } else if group_elements != &shared.group_elements[..] {
        "the recorded group elements differ"
    } else if r.val_bindings() != expected_bound.as_ref() {
        "the bound variables differ"
    } else if reader_types(r) != expected_types {
        "the binding types differ"
    } else if r.binding_writes() - before.binding_writes != shared.binding_writes {
        "the recorded bindings differ"
    } else if r.degraded_trees() != before.degraded
        || r.leaked_levels() != 0
        || r.scala_level() != before.level
        || r.unresolved_method_checkpoint().is_some()
    {
        "the parse kept a tree unparsed or left reader levels behind"
    } else {
        return;
    };
    differs(shared, difference);
}

/// Count a difference between a parse and the shared script, and keep the
/// first for the report.
fn differs(shared: &Shared, difference: &str) {
    DIFFERENCES.fetch_add(1, Ordering::Relaxed);
    let mut first = FIRST_DIFFERENCE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if first.is_none() {
        let script: String = shared.bytes.iter().map(|b| format!("{b:02x}")).collect();
        *first = Some(format!(
            "{difference}: script {script} under {:?}",
            shared.settings
        ));
    }
}

// ----- the kept scripts -----

/// Kept scripts are spread over this many independently locked parts.
const PARTS: usize = 16;
/// Scripts kept per part.
const PART_SCRIPTS: usize = 64;
/// Script bytes kept per part. With [`PART_SCRIPTS`] this bounds the memory
/// of the parsed trees whatever scripts a peer sends.
const PART_BYTES: usize = 64 * 1024;
/// Scripts kept under one leading [`PREFIX_BYTES`]: the instances of one
/// contract differ only in later constants and are told apart by a full
/// comparison.
const PREFIX_SCRIPTS: usize = 16;

/// Passes a hash computed once through to the map.
#[derive(Default)]
struct HashPassThrough(u64);

impl Hasher for HashPassThrough {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 hashes are stored");
    }
    fn write_u64(&mut self, hash: u64) {
        self.0 = hash;
    }
}

#[derive(Default)]
struct Part {
    /// Scripts by the hash of their settings and leading bytes.
    by_prefix: HashMap<u64, Vec<Arc<Shared>>, BuildHasherDefault<HashPassThrough>>,
    scripts: usize,
    bytes: usize,
}

struct Kept {
    /// Keyed per process, so no peer can choose scripts that collide.
    hasher: RandomState,
    parts: [RwLock<Part>; PARTS],
    templates: template::Templates,
    types: types::TypeIndex,
}

static KEPT: OnceLock<Kept> = OnceLock::new();

fn kept() -> &'static Kept {
    KEPT.get_or_init(Kept::new)
}

impl Kept {
    fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            parts: std::array::from_fn(|_| RwLock::new(Part::default())),
            templates: template::Templates::new(),
            types: types::TypeIndex::new(),
        }
    }

    fn hash(&self, settings: &Settings, prefix: &[u8]) -> u64 {
        self.hasher.hash_one((settings, prefix))
    }

    fn part(&self, hash: u64) -> &RwLock<Part> {
        // The map uses the low bits.
        &self.parts[(hash >> 48) as usize % PARTS]
    }

    /// The kept script that `rest` starts with, under these settings.
    fn lookup(&self, settings: &Settings, rest: &[u8]) -> Option<Arc<Shared>> {
        let prefix = rest.get(..PREFIX_BYTES)?;
        let hash = self.hash(settings, prefix);
        let part = self
            .part(hash)
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let shared = part
            .by_prefix
            .get(&hash)?
            .iter()
            .find(|shared| shared.settings == *settings && rest.starts_with(&shared.bytes))?;
        // Written only on the first use after a removal pass, so scripts in
        // steady use are only read here.
        if !shared.used.load(Ordering::Relaxed) {
            shared.used.store(true, Ordering::Relaxed);
        }
        Some(Arc::clone(shared))
    }

    /// Keep a parsed script for the boxes that follow.
    fn keep(&self, settings: Settings, parsed: Parsed) -> Arc<Shared> {
        let script = Arc::new(Shared {
            settings,
            bytes: parsed.bytes,
            tree: parsed.tree,
            canonical_bytes: parsed.canonical_bytes,
            group_elements: parsed.group_elements,
            bound: parsed.bound,
            bound_types: parsed.bound_types,
            binding_writes: parsed.binding_writes,
            used: AtomicBool::new(false),
            types: OnceLock::new(),
        });
        self.keep_shared(&script);
        script
    }

    fn keep_shared(&self, script: &Arc<Shared>) {
        let settings = script.settings;
        if !(PREFIX_BYTES..=PART_BYTES).contains(&script.bytes.len()) {
            return;
        }
        let hash = self.hash(&settings, &script.bytes[..PREFIX_BYTES]);
        let mut part = self
            .part(hash)
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let part = &mut *part;
        let same_prefix = part.by_prefix.entry(hash).or_default();
        if same_prefix
            .iter()
            .any(|shared| shared.settings == settings && shared.bytes == script.bytes)
        {
            return;
        }
        if same_prefix.len() >= PREFIX_SCRIPTS {
            // The first not used since it was kept or last passed over; where
            // all were used, the oldest, and the rest start over.
            let unused = same_prefix
                .iter()
                .position(|shared| !shared.used.load(Ordering::Relaxed));
            if unused.is_none() {
                for shared in same_prefix.iter() {
                    shared.used.store(false, Ordering::Relaxed);
                }
            }
            let removed = same_prefix.remove(unused.unwrap_or(0));
            part.scripts -= 1;
            part.bytes -= removed.bytes.len();
        }
        part.scripts += 1;
        part.bytes += script.bytes.len();
        same_prefix.push(Arc::clone(script));
        self.types.register(script);
        // Sweep the whole part under pressure. Stopping after the first
        // eviction leaves scripts late in hash order untouched indefinitely,
        // even after the chain moves on to a different script version.
        // Give recently used entries a second chance. If they alone exceed
        // the bounds, remove only as many as necessary on the second pass.
        for sweep_unused in [true, false] {
            if part.scripts <= PART_SCRIPTS && part.bytes <= PART_BYTES {
                break;
            }
            let (mut scripts, mut bytes) = (part.scripts, part.bytes);
            part.by_prefix.retain(|_, same_prefix| {
                same_prefix.retain(|shared| {
                    if Arc::ptr_eq(shared, script) {
                        return true;
                    }
                    let keep = if sweep_unused {
                        shared.used.swap(false, Ordering::Relaxed)
                    } else {
                        scripts <= PART_SCRIPTS && bytes <= PART_BYTES
                    };
                    if keep {
                        return true;
                    }
                    scripts -= 1;
                    bytes -= shared.bytes.len();
                    false
                });
                !same_prefix.is_empty()
            });
            part.scripts = scripts;
            part.bytes = bytes;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- helpers -----

    /// `{ val v = <key>; v }` over a constant public key: a script that
    /// records a group element and binds a variable. `tag` goes into a second,
    /// unused constant so each test reads a script of its own.
    fn binding_script(tag: u8) -> Vec<u8> {
        let mut script = vec![0x10, 0x02, 0x08, 0xcd];
        script.extend_from_slice(&KEY);
        script.extend_from_slice(&[0x02, tag & 0x7f]); // SByte constant
        script.extend_from_slice(&[0xd8, 0x01, 0xd6, 0x01, 0x73, 0x00, 0x72, 0x01]);
        script
    }

    /// The secp256k1 generator.
    const KEY: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];

    /// A box candidate: value, script, creation height 0, no tokens, no registers.
    fn candidate_bytes(value: u8, script: &[u8]) -> Vec<u8> {
        let mut bytes = vec![value & 0x7f];
        bytes.extend_from_slice(script);
        bytes.extend_from_slice(&[0x00, 0x00, 0x00]);
        bytes
    }

    /// A reader at the script of `candidate`, tracking bindings as the box
    /// readers do.
    fn at_script(candidate: &[u8]) -> VlqReader<'_> {
        let mut r = VlqReader::new(candidate);
        r.track_val_bindings();
        r.get_u8().unwrap();
        r
    }

    fn read_box_script_in(
        mode: ScriptSharing,
        kept: &Kept,
        r: &mut VlqReader,
    ) -> Result<BoxScript, ReadError> {
        read_script(mode, kept, r, Scope::Box)
    }

    fn read(mode: ScriptSharing, kept: &Kept, r: &mut VlqReader) -> BoxScript {
        read_box_script_in(mode, kept, r).unwrap()
    }

    fn settings() -> Settings {
        Settings {
            activated_script_version: None,
            ambient_tree_version: None,
            embeddable_activated_version: None,
            trusted: false,
            strict_method_resolution: false,
            defers_unresolved_methods: false,
            tracks_bindings: true,
        }
    }

    /// A parse to keep, without a parser: `bytes` stand for the script.
    fn parsed(bytes: Vec<u8>) -> Parsed {
        let tree = read_box_script_in(
            ScriptSharing::Off,
            &Kept::new(),
            &mut at_script(&candidate_bytes(1, &binding_script(0))),
        )
        .unwrap()
        .tree;
        Parsed {
            bytes: bytes.into(),
            tree,
            canonical_bytes: Ok(None),
            group_elements: Box::new([]),
            bound: Box::new([]),
            bound_types: None,
            binding_writes: 0,
        }
    }

    // A v0 mining reward contract. The delay and public key are the two
    // constants. The expression compares HEIGHT with SELF's creation height.
    fn reward(delay: i32, key: &[u8; 33]) -> Vec<u8> {
        let mut script = ergo_primitives::writer::VlqWriter::new();
        script.put_bytes(&[0x10, 0x02, 0x04]);
        script.put_i32(delay);
        script.put_bytes(&[0x08, 0xcd]);
        script.put_bytes(key);
        script.put_bytes(&hex::decode("ea02d192a39a8cc7a70173007301").unwrap());
        script.result()
    }

    fn template_hit(kept: &Kept, script: &[u8], settings: Settings) -> bool {
        template::Pool::read(kept, &settings, script)
            .and_then(|mut pool| pool.instantiate(kept, settings, script))
            .is_some()
    }

    fn compare_reads(kept: &Kept, script: &[u8]) -> BoxScript {
        let candidate = candidate_bytes(1, script);
        let reader = || {
            let mut r = at_script(&candidate);
            r.bind_val(77);
            r.record_group_element(KEY);
            r.replace_was_deserialize(true);
            r
        };
        let mut parsing = reader();
        let exact = read(ScriptSharing::Off, kept, &mut parsing);
        let mut sharing = reader();
        let reused = read(ScriptSharing::On, kept, &mut sharing);
        assert_eq!(reused.bytes.as_ref(), script);
        assert_eq!(reused.tree, exact.tree);
        assert_eq!(
            reused.tree.has_deserialize.get(),
            exact.tree.has_deserialize.get()
        );
        assert_eq!(reused.tree.read_types.get(), exact.tree.read_types.get());
        assert_eq!(reused.canonical_bytes, exact.canonical_bytes);
        assert_eq!(sharing.position(), parsing.position());
        assert_eq!(sharing.group_elements(), parsing.group_elements());
        assert_eq!(sharing.val_bindings(), parsing.val_bindings());
        assert_eq!(reader_types(&sharing), reader_types(&parsing));
        assert_eq!(sharing.binding_writes(), parsing.binding_writes());
        assert_eq!(sharing.scala_level(), parsing.scala_level());
        assert_eq!(
            sharing.replace_was_deserialize(false),
            parsing.replace_was_deserialize(false)
        );
        assert_eq!(sharing.get_u32_exact().unwrap(), 0);
        reused
    }

    #[test]
    fn shared_types_require_the_live_tree_and_its_exact_pool() {
        use crate::ergo_tree::{node_key, record_evaluation_node_types};
        use crate::sigma_type::SigmaType;

        let kept = Kept::new();
        let script = compare_reads(&kept, &reward(720, &KEY));
        let tree = &script.tree;
        let owner = kept.types.owner(&tree.body, &tree.constants).unwrap();
        let copy = tree.as_ref().clone();
        assert!(kept.types.owner(&copy.body, &tree.constants).is_none());
        assert!(kept.types.owner(&tree.body, &copy.constants).is_none());
        assert!(kept.types.owner(&tree.body, &tree.constants[..1]).is_none());

        let infer = |out: &mut types::Types| {
            record_evaluation_node_types(
                &tree.body,
                &tree.constants,
                &Default::default(),
                &Default::default(),
                out,
            );
        };
        let mut expected = HashMap::new();
        infer(&mut expected);
        let mut first = HashMap::new();
        owner.record_types(&mut first, infer);
        assert_eq!(first, expected);
        first.insert(node_key(&tree.body), SigmaType::SInt);
        let mut second = HashMap::new();
        owner.record_types(&mut second, |_| {
            panic!("the immutable table was already populated")
        });
        assert_eq!(second, expected);

        // Evict the entry while the box still borrows the tree. The type
        // index must neither keep it alive nor serve a dangling map.
        drop(owner);
        for part in &kept.parts {
            *part.write().unwrap() = Part::default();
        }
        assert!(kept.types.owner(&tree.body, &tree.constants).is_none());
    }

    #[test]
    fn an_oversized_type_table_is_not_retained() {
        use crate::sigma_type::SigmaType;
        let kept = Kept::new();
        let script = compare_reads(&kept, &reward(720, &KEY));
        let tree = &script.tree;
        let owner = kept.types.owner(&tree.body, &tree.constants).unwrap();
        let mut out = HashMap::new();
        owner.record_types(&mut out, |out| {
            out.extend((0..1_000).map(|id| (id, SigmaType::SInt)));
        });
        assert_eq!(out.len(), 1_000);
        assert!(owner.types.get().is_none());
    }

    #[test]
    fn dynamic_and_overridden_types_are_evaluated_for_each_call() {
        use crate::ergo_tree::{node_key, record_evaluation_node_types};
        use crate::sigma_type::SigmaType;

        let bytes = candidate_bytes(1, &reward(720, &KEY));
        let script = read(ScriptSharing::On, kept(), &mut at_script(&bytes));
        let tree = &script.tree;
        let infer = |fresh, overrides| {
            let mut out = HashMap::new();
            record_evaluation_node_types(&tree.body, &tree.constants, &fresh, &overrides, &mut out);
            out
        };
        let original = infer(Default::default(), HashMap::new());
        let key = node_key(&tree.body);
        assert_eq!(original[&key], SigmaType::SSigmaProp);
        let overridden = infer(
            Default::default(),
            HashMap::from([(key, SigmaType::SBoolean)]),
        );
        assert_eq!(overridden[&key], SigmaType::SBoolean);
        // A runtime root types its placeholders against an empty store.
        let fresh = [std::ptr::from_ref(&tree.body) as usize].into();
        assert_ne!(infer(fresh, HashMap::new()), original);
        assert_eq!(infer(Default::default(), HashMap::new()), original);
    }

    #[test]
    fn concurrent_evaluations_cannot_mutate_the_shared_type_table() {
        use crate::ergo_tree::{node_key, record_evaluation_node_types};
        use crate::sigma_type::SigmaType;
        let bytes = candidate_bytes(1, &reward(721, &KEY));
        let script = read(ScriptSharing::On, kept(), &mut at_script(&bytes));
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let tree = &script.tree;
                    for _ in 0..64 {
                        let mut types = HashMap::new();
                        record_evaluation_node_types(
                            &tree.body,
                            &tree.constants,
                            &Default::default(),
                            &Default::default(),
                            &mut types,
                        );
                        assert_eq!(
                            types.remove(&node_key(&tree.body)),
                            Some(SigmaType::SSigmaProp)
                        );
                    }
                });
            }
        });
    }

    #[test]
    fn changing_constants_reuses_the_expression_and_only_the_current_points() {
        let kept = Kept::new();
        let a = compare_reads(&kept, &reward(720, &KEY));
        let mut opposite_key = KEY;
        opposite_key[0] = 3;
        let b = reward(1, &opposite_key);
        // The VLQ shrank by a byte and the new key has the opposite parity.
        assert_eq!(a.bytes.len(), b.len() + 1);
        assert!(kept.lookup(&settings(), &b).is_none());
        assert!(template_hit(&kept, &b, settings()));
        let compared = script_sharing_report().compared;
        read(
            ScriptSharing::Verify,
            &kept,
            &mut at_script(&candidate_bytes(1, &b)),
        );
        let report = script_sharing_report();
        assert!(report.compared > compared);
        assert_eq!(report.differences, 0, "{:?}", report.first_difference);

        let instance = compare_reads(&kept, &b);
        assert_eq!(a.tree.body, instance.tree.body);
        assert_ne!(a.tree.constants, instance.tree.constants);
        let exact = kept.lookup(&settings(), &b).unwrap();
        assert_eq!(&*exact.group_elements, &[opposite_key]);
        assert!(Arc::ptr_eq(&exact.tree, &instance.tree));
        assert_eq!(
            a.tree.constants[0].1,
            crate::sigma_value::SigmaValue::Int(720)
        );
    }

    #[test]
    fn pooled_and_inline_points_and_bindings_survive_many_instances() {
        let kept = Kept::new();
        // { val v1 = proveDlog(inlineKey); sigmaAnd(v1, placeholder1) }
        let mut script = vec![0x10, 2, 0x0e, 32];
        script.extend_from_slice(&[0; 32]);
        script.extend_from_slice(&[0x08, 0xcd]);
        script.extend_from_slice(&KEY);
        script.extend_from_slice(&[0xd8, 1, 0xd6, 1, 0x08, 0xcd]);
        script.extend_from_slice(&KEY);
        script.extend_from_slice(&[0xea, 2, 0x72, 1, 0x73, 1]);

        for tag in 0..64 {
            script[20] = tag;
            script[38] = 2 + (tag & 1);
            if tag != 0 {
                assert!(template_hit(&kept, &script, settings()));
            }
            compare_reads(&kept, &script);
            let exact = kept.lookup(&settings(), &script).unwrap();
            assert_eq!(&*exact.bound, &[1]);
            assert_eq!(exact.group_elements[0], script[38..71]);
            assert_eq!(exact.group_elements[1], KEY);
        }
    }

    #[test]
    fn template_requires_full_body_types_settings_and_canonical_pool() {
        let kept = Kept::new();
        let base = reward(720, &KEY);
        compare_reads(&kept, &base);
        let changed = reward(719, &KEY);
        assert!(template_hit(&kept, &changed, settings()));
        assert!(!template_hit(
            &kept,
            &changed,
            Settings {
                trusted: true,
                ..settings()
            }
        ));
        assert!(!template_hit(
            &kept,
            &changed,
            Settings {
                activated_script_version: Some(3),
                ..settings()
            }
        ));

        let mut wrong_type = changed.clone();
        wrong_type[2] = 5; // SLong with the same value bytes
        assert!(!template_hit(&kept, &wrong_type, settings()));
        let mut wrong_body = changed.clone();
        *wrong_body.last_mut().unwrap() = 2; // same prefix but missing placeholder
        assert!(!template_hit(&kept, &wrong_body, settings()));
        let mut bad_key = changed.clone();
        bad_key[7] = 5;
        assert!(!template_hit(&kept, &bad_key, settings()));
        for script in [&wrong_body, &bad_key] {
            let bytes = candidate_bytes(1, script);
            for mode in [ScriptSharing::Off, ScriptSharing::On] {
                assert!(read_box_script_in(mode, &kept, &mut at_script(&bytes)).is_err());
            }
        }
        for end in 0..changed.len() {
            assert!(!template_hit(&kept, &changed[..end], settings()));
        }
        let mut noncanonical = changed.clone();
        noncanonical[7] = 0; // identity with a nonzero tail
        assert!(!template_hit(&kept, &noncanonical, settings()));
        assert!(compare_reads(&kept, &noncanonical)
            .canonical_bytes
            .unwrap()
            .is_some());
        let mut overlong = reward(1, &KEY);
        overlong.splice(3..4, [0x82, 0x00]);
        assert!(!template_hit(&kept, &overlong, settings()));
        assert!(compare_reads(&kept, &overlong)
            .canonical_bytes
            .unwrap()
            .is_some());
    }

    // ----- happy path -----

    #[test]
    fn boxes_with_the_same_script_share_one_parsed_tree() {
        let kept = Kept::new();
        let script = binding_script(1);
        let first = candidate_bytes(1, &script);
        let second = candidate_bytes(2, &script);
        let a = read(ScriptSharing::On, &kept, &mut at_script(&first));
        let b = read(ScriptSharing::On, &kept, &mut at_script(&second));
        assert!(Arc::ptr_eq(&a.tree, &b.tree));
        assert!(Arc::ptr_eq(&a.bytes, &b.bytes));
        assert_eq!(&a.bytes[..], &script[..]);
        assert_eq!(a.canonical_bytes, Ok(None));
    }

    #[test]
    fn a_shared_script_leaves_the_reader_as_its_parse_did() {
        let kept = Kept::new();
        let script = binding_script(2);
        let candidate = candidate_bytes(1, &script);

        let mut parsing = at_script(&candidate);
        let unshared = read(ScriptSharing::Off, &kept, &mut parsing);
        assert_eq!(parsing.group_elements(), &[KEY]);
        assert!(parsing.is_val_bound(1));

        read(ScriptSharing::On, &kept, &mut at_script(&candidate));
        let mut sharing = at_script(&candidate);
        let shared = read(ScriptSharing::On, &kept, &mut sharing);
        assert!(!Arc::ptr_eq(&unshared.tree, &shared.tree));
        assert_eq!(unshared.tree, shared.tree);
        assert_eq!(sharing.position(), parsing.position());
        assert_eq!(sharing.group_elements(), parsing.group_elements());
        assert_eq!(sharing.val_bindings(), parsing.val_bindings());
        assert_eq!(sharing.scala_level(), parsing.scala_level());
        // The fields after the script read on.
        assert_eq!(sharing.get_u32_exact().unwrap(), 0);
    }

    #[test]
    fn a_script_is_shared_after_another_script_bound_variables() {
        let kept = Kept::new();
        let script = binding_script(3);
        let candidate = candidate_bytes(1, &script);
        let first = read(ScriptSharing::On, &kept, &mut at_script(&candidate));

        let mut later = at_script(&candidate);
        later.bind_val(7);
        let shared = read(ScriptSharing::On, &kept, &mut later);
        assert!(Arc::ptr_eq(&first.tree, &shared.tree));
        assert!(later.is_val_bound(7) && later.is_val_bound(1));
    }

    #[test]
    fn verify_parses_and_finds_no_difference_from_the_shared_script() {
        let kept = Kept::new();
        let script = binding_script(4);
        let candidate = candidate_bytes(1, &script);
        let first = read(ScriptSharing::Verify, &kept, &mut at_script(&candidate));
        let compared = script_sharing_report().compared;

        let mut later = at_script(&candidate);
        later.bind_val(7);
        let verified = read(ScriptSharing::Verify, &kept, &mut later);
        assert!(!Arc::ptr_eq(&first.tree, &verified.tree));
        let report = script_sharing_report();
        assert!(report.compared > compared);
        assert_eq!(report.differences, 0, "{:?}", report.first_difference);
    }

    #[test]
    fn the_kept_scripts_stay_within_their_bounds() {
        let kept = Kept::new();
        for n in 0..5_000u32 {
            let mut bytes = n.to_be_bytes().repeat(4);
            bytes.resize(16 + (n as usize % 3_000), 0xaa);
            kept.keep(settings(), parsed(bytes));
        }
        let mut scripts = 0;
        for part in &kept.parts {
            let part = part.read().unwrap();
            let held: usize = part.by_prefix.values().map(Vec::len).sum();
            let bytes: usize = part
                .by_prefix
                .values()
                .flatten()
                .map(|shared| shared.bytes.len())
                .sum();
            assert_eq!((held, bytes), (part.scripts, part.bytes));
            assert!(held <= PART_SCRIPTS && bytes <= PART_BYTES);
            scripts += held;
        }
        assert!(scripts > 0);
        // The script kept last is still there.
        let mut last = 4_999u32.to_be_bytes().repeat(4);
        last.resize(16 + 4_999 % 3_000, 0xaa);
        assert!(kept.lookup(&settings(), &last).is_some());
    }

    #[test]
    fn a_script_in_use_outlasts_the_others_of_its_contract() {
        let kept = Kept::new();
        let instance = |n: u8| {
            let mut bytes = vec![0x5a; PREFIX_BYTES];
            bytes.push(n);
            bytes
        };
        kept.keep(settings(), parsed(instance(0)));
        for n in 1..=3 * PREFIX_SCRIPTS as u8 {
            assert!(kept.lookup(&settings(), &instance(0)).is_some());
            kept.keep(settings(), parsed(instance(n)));
        }
        assert!(kept.lookup(&settings(), &instance(0)).is_some());
        assert!(kept.lookup(&settings(), &instance(1)).is_none());
    }

    #[test]
    fn a_full_part_releases_unused_scripts_in_any_hash_order() {
        for active in [1, PART_SCRIPTS] {
            let kept = Kept::new();
            let part = &kept.parts[0];
            let mut scripts = (0u32..)
                .map(|n| n.to_be_bytes().repeat(PREFIX_BYTES / 4))
                .filter(|b| std::ptr::eq(part, kept.part(kept.hash(&settings(), b))));
            let mut previous = Vec::new();
            for i in 0..PART_SCRIPTS {
                let bytes = scripts.next().unwrap();
                kept.keep(settings(), parsed(bytes.clone()));
                if i < active {
                    assert!(kept.lookup(&settings(), &bytes).is_some());
                }
                previous.push(bytes);
            }
            let newest = scripts.next().unwrap();
            kept.keep(settings(), parsed(newest.clone()));
            assert!(kept.lookup(&settings(), &newest).is_some());
            if active == 1 {
                assert!(kept.lookup(&settings(), &previous[0]).is_some());
                assert!(previous[1..]
                    .iter()
                    .all(|b| kept.lookup(&settings(), b).is_none()));
            }
            assert_eq!(part.read().unwrap().scripts, (active + 1).min(PART_SCRIPTS));
        }
    }

    // ----- error paths -----

    #[test]
    fn a_script_read_after_another_bound_variables_is_kept() {
        let kept = Kept::new();
        let script = binding_script(5);
        let candidate = candidate_bytes(1, &script);
        let mut later = at_script(&candidate);
        later.bind_val(7);
        read(ScriptSharing::On, &kept, &mut later);
        assert!(later.is_val_bound(7) && later.is_val_bound(1));
        // Kept with its own binding only.
        let shared = kept.lookup(&settings(), &script).unwrap();
        assert_eq!(&shared.bound[..], &[1]);
    }

    #[test]
    fn a_script_using_an_earlier_scripts_variable_is_read_and_not_kept() {
        let kept = Kept::new();
        // `{ v1 }` over two unused constants: variable 1 is never bound here.
        let mut script = vec![0x10, 0x02, 0x08, 0xcd];
        script.extend_from_slice(&KEY);
        script.extend_from_slice(&[0x02, 0x09, 0x72, 0x01]);
        let candidate = candidate_bytes(1, &script);

        let mut alone = at_script(&candidate);
        assert!(read_box_script_in(ScriptSharing::On, &kept, &mut alone).is_err());

        let mut unshared = at_script(&candidate);
        unshared.bind_val(1);
        let expected = read(ScriptSharing::Off, &kept, &mut unshared);
        for _ in 0..2 {
            let mut later = at_script(&candidate);
            later.bind_val(1);
            let read = read(ScriptSharing::On, &kept, &mut later);
            assert_eq!(read.tree, expected.tree);
            assert_eq!(later.position(), unshared.position());
            assert_eq!(later.group_elements(), unshared.group_elements());
            assert_eq!(later.val_bindings(), unshared.val_bindings());
            assert_eq!(later.position_limit(), unshared.position_limit());
            assert!(kept.lookup(&settings(), &script).is_none());
        }
    }

    #[test]
    fn a_script_holding_a_box_whose_script_is_kept_unparsed_is_not_kept() {
        let kept = Kept::new();
        // Constants: a box and a key; the body is the key. The box's script
        // is size-delimited with a Long root, so it is kept as its bytes
        // (rule 1001) after its body was parsed on the bytes that follow.
        let mut script = vec![0x10, 0x02, 0x63];
        script.push(0x01); // box value
        script.extend_from_slice(&[0x08, 0x02, 0x05, 0x01]); // box script
        script.extend_from_slice(&[0x00, 0x00, 0x00]); // height, tokens, registers
        script.extend_from_slice(&[0x11; 32]); // transaction id
        script.push(0x00); // output index
        script.extend_from_slice(&[0x08, 0xcd]);
        script.extend_from_slice(&KEY);
        script.extend_from_slice(&[0x73, 0x01]);
        let candidate = candidate_bytes(1, &script);
        let mut r = at_script(&candidate);
        let read = read(ScriptSharing::On, &kept, &mut r);
        assert!(!matches!(read.tree.body, crate::opcode::Expr::Unparsed(_)));
        assert_eq!(&read.bytes[..], &script[..]);
        assert_eq!(r.degraded_trees(), 1);
        assert!(kept.lookup(&settings(), &script).is_none());
    }

    #[test]
    fn readers_with_other_settings_do_not_share() {
        let kept = Kept::new();
        let script = binding_script(6);
        let candidate = candidate_bytes(1, &script);
        let untrusted = read(ScriptSharing::On, &kept, &mut at_script(&candidate));
        let mut trusted_reader = at_script(&candidate);
        trusted_reader.set_trusted(true);
        let trusted = read(ScriptSharing::On, &kept, &mut trusted_reader);
        let mut activated_reader = at_script(&candidate);
        activated_reader.set_activated_script_version(Some(3));
        let activated = read(ScriptSharing::On, &kept, &mut activated_reader);
        assert!(!Arc::ptr_eq(&untrusted.tree, &trusted.tree));
        assert!(!Arc::ptr_eq(&untrusted.tree, &activated.tree));
        assert!(!Arc::ptr_eq(&trusted.tree, &activated.tree));
    }

    #[test]
    fn a_reader_that_tracks_no_bindings_shares_only_with_its_like() {
        let kept = Kept::new();
        // `{ v }`: a variable used and never bound. A reader that tracks
        // bindings rejects it, one that does not reads it.
        let mut script = vec![0x10, 0x02, 0x08, 0xcd];
        script.extend_from_slice(&KEY);
        script.extend_from_slice(&[0x02, 0x08, 0x72, 0x01]);
        let candidate = candidate_bytes(1, &script);
        let untracked = |candidate| {
            let mut r = at_script(candidate);
            r.set_val_bindings(None);
            r
        };
        let first = read(ScriptSharing::On, &kept, &mut untracked(&candidate));
        let mut again = untracked(&candidate);
        let second = read(ScriptSharing::On, &kept, &mut again);
        assert!(Arc::ptr_eq(&first.tree, &second.tree));
        assert!(!again.tracks_val_bindings());
        assert!(read_box_script_in(ScriptSharing::On, &kept, &mut at_script(&candidate)).is_err());
    }

    #[test]
    fn p2pk_template_matches_the_parser_and_keeps_current_key_only() {
        let kept = Kept::new();
        for lead in [2, 3, 0] {
            let mut script = P2PK_HEAD.to_vec();
            script.extend_from_slice(&KEY);
            script[3] = lead;
            let result = compare_reads(&kept, &script);
            assert_eq!(result.canonical_bytes.unwrap().is_some(), lead == 0);
            let candidate = candidate_bytes(1, &script);
            let mut reader = at_script(&candidate);
            reader.bind_val(42);
            let compared = script_sharing_report().compared;
            read(ScriptSharing::Verify, &kept, &mut reader);
            let report = script_sharing_report();
            if lead != 0 {
                assert!(report.compared > compared);
            }
            assert_eq!(report.differences, 0, "{:?}", report.first_difference);
            assert_eq!(reader.group_elements().len(), 1);
            assert!(kept.lookup(&settings(), &script).is_none());
        }
    }

    #[test]
    fn malformed_p2pk_scripts_leave_the_same_error_and_position() {
        let kept = Kept::new();
        let mut script = P2PK_HEAD.to_vec();
        script.extend_from_slice(&KEY);
        let mut truncated = vec![1];
        truncated.extend_from_slice(&script[..35]);
        script[3] = 5;
        for input in [truncated, candidate_bytes(1, &script)] {
            let parse = |mode| {
                let mut r = at_script(&input);
                let error = read_box_script_in(mode, &kept, &mut r).err().unwrap();
                (error.to_string(), r.position(), r.group_elements().to_vec())
            };
            assert_eq!(parse(ScriptSharing::On), parse(ScriptSharing::Off));
        }
    }

    #[test]
    fn public_key_scripts_and_short_scripts_are_not_kept() {
        let kept = Kept::new();
        let mut p2pk = vec![0x00, 0x08, 0xcd];
        p2pk.extend_from_slice(&KEY);
        let short = [0x00, 0x08, 0xd3];
        for script in [&p2pk[..], &short[..]] {
            // Padded so the reader has a full prefix after a short script.
            let mut candidate = candidate_bytes(1, script);
            candidate.resize(64, 0);
            read(ScriptSharing::On, &kept, &mut at_script(&candidate));
            assert!(kept.lookup(&settings(), &candidate[1..]).is_none());
        }
    }

    #[test]
    fn a_script_kept_unparsed_is_not_kept() {
        let kept = Kept::new();
        // Size-delimited, 20 bytes declared; the root `05 01` is a Long, so
        // the tree is kept as its bytes (rule 1001).
        let mut script = vec![0x08, 20, 0x05, 0x01];
        script.resize(22, 0);
        let candidate = candidate_bytes(1, &script);
        let mut r = at_script(&candidate);
        r.set_trusted(true);
        let read = read(ScriptSharing::On, &kept, &mut r);
        assert!(matches!(read.tree.body, crate::opcode::Expr::Unparsed(_)));
        let trusted = Settings {
            trusted: true,
            ..settings()
        };
        assert!(kept.lookup(&trusted, &script).is_none());
    }

    #[test]
    fn early_block_outputs_share_without_changing_the_register_context() {
        let kept = Kept::new();
        let script = reward(720, &KEY);
        let candidate = candidate_bytes(1, &script);
        let block_reader = || {
            let mut r = at_script(&candidate);
            r.set_activated_script_version(Some(1));
            r.set_ergo_tree_version(Some(1));
            r
        };
        let mut first = block_reader();
        let settings = Settings::of(&first, Scope::IndexedOutput).unwrap();
        assert!(Settings::of(&first, Scope::Box).is_none());
        let parse = |r: &mut VlqReader| {
            read_script(ScriptSharing::On, &kept, r, Scope::IndexedOutput).unwrap()
        };
        let original = parse(&mut first);
        let mut again = block_reader();
        let shared = parse(&mut again);
        assert!(Arc::ptr_eq(&original.tree, &shared.tree));
        assert_eq!(again.ergo_tree_version(), Some(1));
        assert_eq!(again.activated_script_version(), Some(1));
        assert_eq!(again.position(), first.position());
        assert_eq!(again.group_elements(), first.group_elements());
        assert!(template_hit(&kept, &reward(721, &KEY), settings));

        let mut other = block_reader();
        other.set_ergo_tree_version(None);
        assert!(!Arc::ptr_eq(&original.tree, &parse(&mut other).tree));
        for change in [
            |r: &mut VlqReader| r.set_scala_level(1),
            |r: &mut VlqReader| r.set_nesting_depth_base(1),
            |r: &mut VlqReader| r.set_constant_pool_len(Some(0)),
            |r: &mut VlqReader| r.set_val_bindings(None),
            |r: &mut VlqReader| r.set_ergo_tree_version(Some(2)),
        ] {
            let mut r = block_reader();
            change(&mut r);
            assert!(Settings::of(&r, Scope::IndexedOutput).is_none());
        }
    }

    #[test]
    fn a_script_inside_another_is_not_shared() {
        let kept = Kept::new();
        let script = binding_script(7);
        let candidate = candidate_bytes(1, &script);
        read(ScriptSharing::On, &kept, &mut at_script(&candidate));
        for nest in [
            |r: &mut VlqReader| r.set_nesting_depth_base(1),
            |r: &mut VlqReader| r.set_leaked_levels(1),
            |r: &mut VlqReader| r.set_ergo_tree_version(Some(0)),
            |r: &mut VlqReader| r.set_constant_pool_len(Some(0)),
            |r: &mut VlqReader| r.set_position_limit(Some(2)),
        ] {
            let mut r = at_script(&candidate);
            nest(&mut r);
            assert!(Settings::of(&r, Scope::Box).is_none());
            assert!(Settings::of(&r, Scope::IndexedOutput).is_none());
        }
        assert!(Settings::of(&at_script(&candidate), Scope::Box).is_some());
    }
}
