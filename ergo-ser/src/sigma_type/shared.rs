//! Shared, immutable parts of compound types.
//!
//! sigma-state keeps every type as an object and copies only references to
//! it. The parts here are shared the same way, and every operation works on
//! the distinct parts, not on the type as it would be written out.
//!
//! Each shared part carries a [`Summary`] of what it holds, computed once
//! when it is built. Questions such as "does this type name a type variable"
//! are answered from it, and equality uses it to tell most different types
//! apart without looking inside.

use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, OnceLock};

use super::SigmaType;
use crate::sigma_value::{SigmaValue, TupleValues};

/// Facts about a type, combined from its parts when it is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Summary {
    /// Types written out, counting every occurrence. Saturates.
    size: u64,
    /// Longest chain of nested types; a type without parts has depth 1.
    depth: u32,
    /// `SType.typeDepth`: constructors on the longest chain, an empty tuple
    /// included. A type that is no constructor has 0. Saturates.
    nesting: u8,
    /// Structural hash: equal types have equal hashes.
    hash: u64,
    /// Kinds of type that occur, one bit each ([`kind_bit`]).
    kinds: u32,
    /// The kinds that occur outside function types (a function type counts as
    /// itself, not as what it takes and returns).
    outer_kinds: u32,
    zero_width: bool,
    runtime_type: bool,
    /// Every function type in it takes one argument and no type parameters.
    unary: bool,
}

fn mix(hash: u64, word: u64) -> u64 {
    // The 64-bit finalizer of MurmurHash3 over an odd-multiplied state.
    let mut h = hash.rotate_left(23).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ word;
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^ (h >> 33)
}

const TYPE_VAR: u32 = 1 << 17;
const ANY: u32 = 1 << 11;
const FUNC: u32 = 1 << 24;
const UNSIGNED_BIG_INT: u32 = 1 << 8;
const OPTION: u32 = 1 << 22;
const HEADER: u32 = 1 << 18;
const BOX: u32 = 1 << 13;
const UNIT: u32 = 1 << 12;
const TUPLE: u32 = 1 << 23;

/// The bit of a type's own constructor in [`Summary::kinds`].
fn kind_bit(t: &SigmaType) -> u32 {
    match t {
        SigmaType::SBoolean => 1,
        SigmaType::SByte => 1 << 1,
        SigmaType::SShort => 1 << 2,
        SigmaType::SInt => 1 << 3,
        SigmaType::SLong => 1 << 4,
        SigmaType::SBigInt => 1 << 5,
        SigmaType::SGroupElement => 1 << 6,
        SigmaType::SSigmaProp => 1 << 7,
        SigmaType::SUnsignedBigInt => UNSIGNED_BIG_INT,
        SigmaType::SReserved10 => 1 << 9,
        SigmaType::SReserved11 => 1 << 10,
        SigmaType::SAny => ANY,
        SigmaType::SUnit => UNIT,
        SigmaType::SBox => BOX,
        SigmaType::SAvlTree => 1 << 14,
        SigmaType::SContext => 1 << 15,
        SigmaType::SString => 1 << 16,
        SigmaType::STypeVar(_) => TYPE_VAR,
        SigmaType::SHeader => HEADER,
        SigmaType::SPreHeader => 1 << 19,
        SigmaType::SGlobal => 1 << 20,
        SigmaType::SColl(_) => 1 << 21,
        SigmaType::SOption(_) => OPTION,
        SigmaType::STuple(_) => TUPLE,
        SigmaType::SFunc { .. } => FUNC,
        SigmaType::NoType => 1 << 25,
    }
}

impl Summary {
    /// The summary of one type, from the summaries its parts already carry.
    pub(super) fn of(t: &SigmaType) -> Self {
        let kind = kind_bit(t);
        let own = mix(0, u64::from(kind));
        let leaf = |hash, zero_width, runtime_type| Self {
            size: 1,
            depth: 1,
            nesting: 0,
            hash,
            kinds: kind,
            outer_kinds: kind,
            zero_width,
            runtime_type,
            unary: true,
        };
        let over = |parts: &[&Self], zero_width, runtime_type, unary: bool| Self {
            size: parts
                .iter()
                .fold(1u64, |sum, part| sum.saturating_add(part.size)),
            depth: parts
                .iter()
                .fold(0, |deepest, part| part.depth.max(deepest))
                .saturating_add(1),
            nesting: parts
                .iter()
                .fold(0u8, |deepest, part| part.nesting.max(deepest))
                .saturating_add(1),
            hash: parts.iter().fold(own, |hash, part| mix(hash, part.hash)),
            kinds: parts.iter().fold(kind, |kinds, part| kinds | part.kinds),
            outer_kinds: if kind == FUNC {
                kind
            } else {
                parts
                    .iter()
                    .fold(kind, |kinds, part| kinds | part.outer_kinds)
            },
            zero_width,
            runtime_type,
            unary: unary && parts.iter().all(|part| part.unary),
        };
        match t {
            SigmaType::SUnit => leaf(own, true, true),
            SigmaType::STypeVar(name) => {
                let hash = name
                    .as_bytes()
                    .iter()
                    .fold(mix(own, name.len() as u64), |h, b| mix(h, u64::from(*b)));
                leaf(hash, false, false)
            }
            SigmaType::NoType | SigmaType::SReserved10 | SigmaType::SReserved11 => {
                leaf(own, false, false)
            }
            SigmaType::SColl(e) => {
                let e = e.summary();
                over(&[e], e.zero_width, e.runtime_type, true)
            }
            SigmaType::SOption(e) => {
                let e = e.summary();
                over(&[e], false, e.runtime_type, true)
            }
            SigmaType::STuple(items) => {
                let items = items.summary();
                over(&[&items], items.zero_width, items.runtime_type, true)
            }
            SigmaType::SFunc {
                t_dom,
                t_range,
                tpe_params,
            } => {
                let dom = t_dom.summary();
                let params = tpe_params.summary();
                let range = t_range.summary();
                let unary = t_dom.len() == 1 && tpe_params.is_empty();
                over(
                    &[&dom, range, &params],
                    false,
                    unary && dom.runtime_type && range.runtime_type,
                    unary,
                )
            }
            _ => leaf(own, false, true),
        }
    }

    /// The summary of a list of types (not itself a type: its size and depth
    /// are those of the items alone).
    fn of_list(items: &[SigmaType]) -> Self {
        items
            .iter()
            .map(Self::of)
            .fold(Self::empty_list(items.len()), |list, item| Self {
                size: list.size.saturating_add(item.size),
                depth: list.depth.max(item.depth),
                nesting: list.nesting.max(item.nesting),
                hash: mix(list.hash, item.hash),
                kinds: list.kinds | item.kinds,
                outer_kinds: list.outer_kinds | item.outer_kinds,
                zero_width: list.zero_width && item.zero_width,
                runtime_type: list.runtime_type && item.runtime_type,
                unary: list.unary && item.unary,
            })
    }

    fn empty_list(len: usize) -> Self {
        Self {
            size: 0,
            depth: 0,
            nesting: 0,
            hash: mix(0x6C69_7374, len as u64),
            kinds: 0,
            outer_kinds: 0,
            zero_width: true,
            runtime_type: true,
            unary: true,
        }
    }
}

struct One {
    item: SigmaType,
    summary: Summary,
}

struct Many {
    items: Vec<SigmaType>,
    summary: Summary,
    /// Whether some item [carries no data](SigmaType::carries_no_data).
    dataless: bool,
    /// Filled in only for a list with such items, when a value is read or
    /// taken apart at it.
    layout: OnceLock<Box<[u32]>>,
    dataless_values: OnceLock<Box<[SigmaValue]>>,
}

/// The one part of a collection, option or function range. Cloning shares it.
#[derive(Clone)]
pub struct TypeRef {
    // `None` only while a value is being taken apart in `Drop`.
    inner: Option<Arc<One>>,
}

/// The parts of a tuple, or a function's domain or type parameters. Cloning
/// shares them. Build one from a `Vec<SigmaType>` with `into()`.
#[derive(Clone)]
pub struct TypeList {
    // `None` for the empty list, and while a value is being taken apart in
    // `Drop`.
    inner: Option<Arc<Many>>,
}

impl TypeRef {
    /// Share `item` as a part of larger types.
    pub fn new(item: SigmaType) -> Self {
        let summary = Summary::of(&item);
        Self {
            inner: Some(Arc::new(One { item, summary })),
        }
    }

    /// The type itself (its own parts stay shared).
    pub fn into_type(self) -> SigmaType {
        (*self).clone()
    }

    fn one(&self) -> &Arc<One> {
        self.inner.as_ref().expect("a live type part")
    }

    pub(super) fn summary(&self) -> &Summary {
        &self.one().summary
    }

    /// An address equal for every clone of this part, for tables of parts
    /// already visited. Valid while a clone is alive.
    pub fn address(&self) -> usize {
        Arc::as_ptr(self.one()) as usize
    }
}

impl TypeList {
    pub(super) fn summary(&self) -> Summary {
        match &self.inner {
            Some(many) => many.summary,
            None => Summary::empty_list(0),
        }
    }

    /// An address equal for every clone of this list, or 0 for the empty
    /// list. Valid while a clone is alive.
    pub fn address(&self) -> usize {
        self.inner
            .as_ref()
            .map_or(0, |many| Arc::as_ptr(many) as usize)
    }

    /// The items' [`SigmaType::written_size`] together. Saturates.
    pub fn written_size(&self) -> u64 {
        self.summary().size
    }

    /// Whether some item [carries no data](SigmaType::carries_no_data).
    pub fn has_dataless_items(&self) -> bool {
        self.inner.as_ref().is_some_and(|many| many.dataless)
    }

    /// The positions of the items that carry data, in order.
    pub fn items_with_data(&self) -> &[u32] {
        let Some(many) = &self.inner else {
            return &[];
        };
        many.layout.get_or_init(|| {
            (0u32..)
                .zip(&many.items)
                .filter(|(_, t)| !t.carries_no_data())
                .map(|(i, _)| i)
                .collect()
        })
    }

    /// The value of each item that carries no data, and `Unit` in place of
    /// each one that does.
    pub(crate) fn dataless_values(&self) -> &[SigmaValue] {
        let Some(many) = &self.inner else {
            return &[];
        };
        many.dataless_values.get_or_init(|| {
            many.items
                .iter()
                .map(|t| {
                    if t.carries_no_data() {
                        TupleValues::dataless(t)
                    } else {
                        SigmaValue::Unit
                    }
                })
                .collect()
        })
    }
}

impl Default for TypeList {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl Deref for TypeRef {
    type Target = SigmaType;
    fn deref(&self) -> &SigmaType {
        &self.one().item
    }
}

impl Deref for TypeList {
    type Target = [SigmaType];
    fn deref(&self) -> &[SigmaType] {
        self.inner.as_ref().map_or(&[], |many| &many.items)
    }
}

impl AsRef<SigmaType> for TypeRef {
    fn as_ref(&self) -> &SigmaType {
        self
    }
}

impl From<SigmaType> for TypeRef {
    fn from(item: SigmaType) -> Self {
        Self::new(item)
    }
}

impl From<Vec<SigmaType>> for TypeList {
    fn from(items: Vec<SigmaType>) -> Self {
        if items.is_empty() {
            return Self { inner: None };
        }
        let summary = Summary::of_list(&items);
        Self {
            inner: Some(Arc::new(Many {
                dataless: items.iter().any(SigmaType::carries_no_data),
                items,
                summary,
                layout: OnceLock::new(),
                dataless_values: OnceLock::new(),
            })),
        }
    }
}

impl FromIterator<SigmaType> for TypeList {
    fn from_iter<I: IntoIterator<Item = SigmaType>>(iter: I) -> Self {
        iter.into_iter().collect::<Vec<_>>().into()
    }
}

impl<'a> IntoIterator for &'a TypeList {
    type Item = &'a SigmaType;
    type IntoIter = std::slice::Iter<'a, SigmaType>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Nested parts are dropped one by one by a plain recursive drop up to this
/// depth, and from a list above it.
const RECURSIVE_DROP_DEPTH: u32 = 64;

/// The parts `t` holds, left in place of them empty lists and dead parts.
fn take_parts(t: &mut SigmaType, pending: &mut Vec<Part>) {
    match t {
        SigmaType::SColl(e) | SigmaType::SOption(e) => {
            pending.extend(e.inner.take().map(Part::One))
        }
        SigmaType::STuple(items) => pending.extend(items.inner.take().map(Part::Many)),
        SigmaType::SFunc {
            t_dom,
            t_range,
            tpe_params,
        } => {
            pending.extend(t_dom.inner.take().map(Part::Many));
            pending.extend(t_range.inner.take().map(Part::One));
            pending.extend(tpe_params.inner.take().map(Part::Many));
        }
        _ => {}
    }
}

enum Part {
    One(Arc<One>),
    Many(Arc<Many>),
}

/// Release a deep part without recursing on the native stack. `into_inner`
/// leaves exactly one owner responsible even when two threads drop the last
/// two clones at once.
fn drop_parts(first: Part) {
    let mut pending = vec![first];
    while let Some(part) = pending.pop() {
        match part {
            Part::One(one) => {
                if let Some(mut one) = Arc::into_inner(one) {
                    take_parts(&mut one.item, &mut pending);
                }
            }
            Part::Many(many) => {
                if let Some(mut many) = Arc::into_inner(many) {
                    for item in &mut many.items {
                        take_parts(item, &mut pending);
                    }
                }
            }
        }
    }
}

impl Drop for TypeRef {
    fn drop(&mut self) {
        if self
            .inner
            .as_ref()
            .is_some_and(|one| one.summary.depth > RECURSIVE_DROP_DEPTH)
        {
            if let Some(one) = self.inner.take() {
                drop_parts(Part::One(one));
            }
        }
    }
}

impl Drop for TypeList {
    fn drop(&mut self) {
        if self
            .inner
            .as_ref()
            .is_some_and(|many| many.summary.depth > RECURSIVE_DROP_DEPTH)
        {
            if let Some(many) = self.inner.take() {
                drop_parts(Part::Many(many));
            }
        }
    }
}

/// Types up to this written-out size are compared by plain recursion.
const PLAIN_EQ_SIZE: u64 = 64;

/// Sets of parts already found (or assumed, while the comparison runs) to be
/// equal, joined pair by pair. Joining `a` and `b` when they are first met
/// means a later meeting of any two members of the same set is skipped, so a
/// comparison looks inside at most as many pairs as there are distinct parts.
/// Assuming equality is sound: if any pair differs, the whole comparison is
/// `false`.
#[derive(Default)]
struct EqualSets(HashMap<usize, usize>);

impl EqualSets {
    fn root(&mut self, mut x: usize) -> usize {
        while let Some(&parent) = self.0.get(&x) {
            if parent == x {
                break;
            }
            // Halve the path as it is walked.
            let grandparent = self.0.get(&parent).copied().unwrap_or(parent);
            self.0.insert(x, grandparent);
            x = parent;
        }
        x
    }

    /// Join the sets of `a` and `b`; `false` when they were already one.
    fn join(&mut self, a: usize, b: usize) -> bool {
        let (a, b) = (self.root(a), self.root(b));
        if a == b {
            return false;
        }
        self.0.insert(a, b);
        true
    }
}

fn parts_equal(first: (&[SigmaType], &[SigmaType])) -> bool {
    let mut sets = EqualSets::default();
    let mut pending: Vec<(&[SigmaType], &[SigmaType])> = vec![first];
    while let Some((a, b)) = pending.pop() {
        if a.len() != b.len() {
            return false;
        }
        for (a, b) in a.iter().zip(b) {
            let mut one = |a: &'_ TypeRef, b: &'_ TypeRef| -> Option<bool> {
                if a.address() == b.address() {
                    return Some(false);
                }
                if a.summary() != b.summary() {
                    return None;
                }
                Some(sets.join(a.address(), b.address()))
            };
            match (a, b) {
                (SigmaType::SColl(x), SigmaType::SColl(y))
                | (SigmaType::SOption(x), SigmaType::SOption(y)) => match one(x, y) {
                    None => return false,
                    Some(false) => {}
                    Some(true) => {
                        pending.push((std::slice::from_ref(&**x), std::slice::from_ref(&**y)))
                    }
                },
                (SigmaType::STuple(x), SigmaType::STuple(y)) => match list_step(x, y, &mut sets) {
                    None => return false,
                    Some(false) => {}
                    Some(true) => pending.push((x, y)),
                },
                (
                    SigmaType::SFunc {
                        t_dom: ad,
                        t_range: ar,
                        tpe_params: ap,
                    },
                    SigmaType::SFunc {
                        t_dom: bd,
                        t_range: br,
                        tpe_params: bp,
                    },
                ) => {
                    match one(ar, br) {
                        None => return false,
                        Some(false) => {}
                        Some(true) => {
                            pending.push((std::slice::from_ref(&**ar), std::slice::from_ref(&**br)))
                        }
                    }
                    for (x, y) in [(ad, bd), (ap, bp)] {
                        match list_step(x, y, &mut sets) {
                            None => return false,
                            Some(false) => {}
                            Some(true) => pending.push((x, y)),
                        }
                    }
                }
                (SigmaType::STypeVar(x), SigmaType::STypeVar(y)) => {
                    if x != y {
                        return false;
                    }
                }
                _ => {
                    if kind_bit(a) != kind_bit(b) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Two lists met in a comparison: `None` when they differ at sight,
/// `Some(true)` when their items must be compared.
fn list_step(a: &TypeList, b: &TypeList, sets: &mut EqualSets) -> Option<bool> {
    if a.address() == b.address() {
        return Some(false);
    }
    if a.summary() != b.summary() {
        return None;
    }
    Some(sets.join(a.address(), b.address()))
}

impl PartialEq for TypeRef {
    fn eq(&self, other: &Self) -> bool {
        if self.address() == other.address() {
            return true;
        }
        let summary = self.summary();
        if summary != other.summary() {
            return false;
        }
        if summary.size <= PLAIN_EQ_SIZE {
            return **self == **other;
        }
        parts_equal((
            std::slice::from_ref(&**self),
            std::slice::from_ref(&**other),
        ))
    }
}

impl Eq for TypeRef {}

impl PartialEq for TypeList {
    fn eq(&self, other: &Self) -> bool {
        if self.address() == other.address() {
            return true;
        }
        let summary = self.summary();
        if summary != other.summary() {
            return false;
        }
        if summary.size <= PLAIN_EQ_SIZE {
            return **self == **other;
        }
        parts_equal((self, other))
    }
}

impl Eq for TypeList {}

impl fmt::Debug for TypeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl fmt::Debug for TypeList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Types printed by one `Debug` rendering before it is cut short with `…`.
const DEBUG_TYPES: usize = 256;

thread_local! {
    /// Types the rendering in progress may still print; `None` outside one.
    static DEBUG_BUDGET: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Prints as a derived `Debug` would, cut after 256 types.
impl fmt::Debug for SigmaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let left = DEBUG_BUDGET.with(|b| b.get());
        let outermost = left.is_none();
        let left = left.unwrap_or(DEBUG_TYPES);
        if left == 0 {
            return f.write_str("…");
        }
        DEBUG_BUDGET.with(|b| b.set(Some(left - 1)));
        let result = match self {
            SigmaType::SBoolean => f.write_str("SBoolean"),
            SigmaType::SByte => f.write_str("SByte"),
            SigmaType::SShort => f.write_str("SShort"),
            SigmaType::SInt => f.write_str("SInt"),
            SigmaType::SLong => f.write_str("SLong"),
            SigmaType::SBigInt => f.write_str("SBigInt"),
            SigmaType::SGroupElement => f.write_str("SGroupElement"),
            SigmaType::SSigmaProp => f.write_str("SSigmaProp"),
            SigmaType::SUnsignedBigInt => f.write_str("SUnsignedBigInt"),
            SigmaType::SReserved10 => f.write_str("SReserved10"),
            SigmaType::SReserved11 => f.write_str("SReserved11"),
            SigmaType::SAny => f.write_str("SAny"),
            SigmaType::SUnit => f.write_str("SUnit"),
            SigmaType::SBox => f.write_str("SBox"),
            SigmaType::SAvlTree => f.write_str("SAvlTree"),
            SigmaType::SContext => f.write_str("SContext"),
            SigmaType::SString => f.write_str("SString"),
            SigmaType::STypeVar(name) => f.debug_tuple("STypeVar").field(name).finish(),
            SigmaType::SHeader => f.write_str("SHeader"),
            SigmaType::SPreHeader => f.write_str("SPreHeader"),
            SigmaType::SGlobal => f.write_str("SGlobal"),
            SigmaType::SColl(e) => f.debug_tuple("SColl").field(e).finish(),
            SigmaType::SOption(e) => f.debug_tuple("SOption").field(e).finish(),
            SigmaType::STuple(items) => f.debug_tuple("STuple").field(items).finish(),
            SigmaType::NoType => f.write_str("NoType"),
            SigmaType::SFunc {
                t_dom,
                t_range,
                tpe_params,
            } => f
                .debug_struct("SFunc")
                .field("t_dom", t_dom)
                .field("t_range", t_range)
                .field("tpe_params", tpe_params)
                .finish(),
        };
        if outermost {
            DEBUG_BUDGET.with(|b| b.set(None));
        }
        result
    }
}

impl SigmaType {
    /// `Coll[elem]`.
    pub fn coll(elem: SigmaType) -> Self {
        Self::SColl(TypeRef::new(elem))
    }

    /// `Option[elem]`.
    pub fn option(elem: SigmaType) -> Self {
        Self::SOption(TypeRef::new(elem))
    }

    /// The tuple of `items`.
    pub fn tuple(items: Vec<SigmaType>) -> Self {
        Self::STuple(items.into())
    }

    fn kinds(&self) -> u32 {
        match self {
            Self::SColl(e) | Self::SOption(e) => e.summary().kinds | kind_bit(self),
            Self::STuple(items) => items.summary().kinds | kind_bit(self),
            Self::SFunc {
                t_dom,
                t_range,
                tpe_params,
            } => {
                kind_bit(self)
                    | t_dom.summary().kinds
                    | t_range.summary().kinds
                    | tpe_params.summary().kinds
            }
            _ => kind_bit(self),
        }
    }

    /// Whether a type variable occurs anywhere in the type.
    pub fn has_type_var(&self) -> bool {
        self.kinds() & TYPE_VAR != 0
    }

    /// Whether `SAny` occurs anywhere in the type.
    pub fn has_any(&self) -> bool {
        self.kinds() & ANY != 0
    }

    /// Whether a function type occurs anywhere in the type.
    pub fn has_func(&self) -> bool {
        self.kinds() & FUNC != 0
    }

    /// Whether `SAny` occurs outside function types.
    pub fn has_any_outside_functions(&self) -> bool {
        Summary::of(self).outer_kinds & ANY != 0
    }

    /// Whether every function type in the type takes one argument and has no
    /// type parameters.
    pub fn functions_are_unary(&self) -> bool {
        Summary::of(self).unary
    }

    /// Whether a box type occurs outside function types.
    pub fn holds_box(&self) -> bool {
        Summary::of(self).outer_kinds & BOX != 0
    }

    /// Whether an option, `SHeader` or `SUnsignedBigInt` occurs outside
    /// function types.
    pub(crate) fn has_v6_only_type(&self) -> bool {
        Summary::of(self).outer_kinds & (OPTION | HEADER | UNSIGNED_BIG_INT) != 0
    }

    /// Types written out in full, counting a shared part at every place it
    /// occurs. Saturates; the storage is proportional to the distinct parts.
    pub fn written_size(&self) -> u64 {
        Summary::of(self).size
    }

    /// Longest chain of nested types (1 for a type without parts).
    pub fn depth(&self) -> u32 {
        Summary::of(self).depth
    }

    /// `SType.typeDepth` and `SType.typeSize`, what rule 1021 looks at.
    pub(crate) fn extent(&self) -> TypeExtent {
        let summary = Summary::of(self);
        TypeExtent {
            size: summary.size,
            nesting: summary.nesting,
        }
    }

    /// Rule 1021 (`CheckTypeLimits`), which every collection, option, tuple
    /// and function type passes when it is built: at most
    /// [`MAX_CONSTRUCTED_TYPE_DEPTH`] constructors deep and at most
    /// [`MAX_TYPE_SIZE`] types written out in full. A type is never smaller
    /// than its parts, so one that passes has parts that pass.
    /// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/core/shared/src/main/scala/sigma/validation/ValidationRules.scala#L214-L232>
    pub fn is_within_limits(&self) -> bool {
        self.extent().is_within_limits()
    }

    /// Whether a value of this type is known from the type alone: `Unit`, or a
    /// tuple of nothing but such items.
    pub fn carries_no_data(&self) -> bool {
        self.kinds() & !(UNIT | TUPLE) == 0
    }

    pub(crate) fn is_zero_width(&self) -> bool {
        Summary::of(self).zero_width
    }

    pub(crate) fn has_runtime_type(&self) -> bool {
        Summary::of(self).runtime_type
    }
}

/// `SigmaConstants.MaxConstructedTypeDepth`.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/core/shared/src/main/scala/sigma/data/SigmaConstants.scala#L85-L95>
pub const MAX_CONSTRUCTED_TYPE_DEPTH: u8 = 10;

/// `SigmaConstants.MaxTypeSize`.
pub const MAX_TYPE_SIZE: u64 = 128;

/// The depth and the written-out size of a type, without the type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TypeExtent {
    size: u64,
    nesting: u8,
}

impl TypeExtent {
    /// A type that is no constructor.
    pub(crate) const LEAF: Self = Self {
        size: 1,
        nesting: 0,
    };

    /// The type one constructor makes of `parts`.
    pub(crate) fn over(parts: &[Self]) -> Self {
        Self {
            size: parts
                .iter()
                .fold(1u64, |sum, part| sum.saturating_add(part.size)),
            nesting: parts
                .iter()
                .fold(0u8, |deepest, part| part.nesting.max(deepest))
                .saturating_add(1),
        }
    }

    /// See [`SigmaType::is_within_limits`].
    pub(crate) fn is_within_limits(self) -> bool {
        self.nesting <= MAX_CONSTRUCTED_TYPE_DEPTH && self.size <= MAX_TYPE_SIZE
    }
}

/// How [`rewrite_type`] treats what it meets.
pub(crate) trait TypeRewrite {
    type Error;
    /// The type a type variable is replaced with, `None` to keep it.
    fn variable(&self, name: &str) -> Option<SigmaType>;
    /// The type parameters of a rewritten function type. `outer` is set for a
    /// function type reached from the root through function types only.
    fn params(&self, params: &TypeList, outer: bool) -> Result<TypeList, Self::Error>;
}

/// `t` with its type variables replaced, bottom-up. Each distinct part is
/// rewritten once, and one that names no variable is shared as it is, so the
/// work and the result are proportional to the distinct parts of `t`.
pub(crate) fn rewrite_type<R: TypeRewrite>(t: &SigmaType, rule: &R) -> Result<SigmaType, R::Error> {
    /// A part and whether it is reached through function types only.
    #[derive(Clone, Copy)]
    enum Step<'a> {
        One(&'a TypeRef, bool),
        Many(&'a TypeList, bool),
    }
    impl<'a> Step<'a> {
        fn key(self) -> (usize, bool) {
            match self {
                Self::One(part, outer) => (part.address(), outer),
                Self::Many(part, outer) => (part.address(), outer),
            }
        }
        fn items(self) -> (&'a [SigmaType], bool) {
            match self {
                Self::One(part, outer) => (std::slice::from_ref(&**part), outer),
                Self::Many(part, outer) => (part, outer),
            }
        }
    }
    fn steps<'a>(t: &'a SigmaType, outer: bool, visit: &mut impl FnMut(Step<'a>)) {
        let mut one = |part: &'a TypeRef, outer| {
            if part.summary().kinds & TYPE_VAR != 0 {
                visit(Step::One(part, outer));
            }
        };
        match t {
            SigmaType::SColl(e) | SigmaType::SOption(e) => one(e, false),
            SigmaType::STuple(items) if items.summary().kinds & TYPE_VAR != 0 => {
                visit(Step::Many(items, false))
            }
            SigmaType::SFunc { t_dom, t_range, .. } => {
                one(t_range, outer);
                if t_dom.summary().kinds & TYPE_VAR != 0 {
                    visit(Step::Many(t_dom, outer));
                }
            }
            _ => {}
        }
    }
    #[derive(Default)]
    struct Done {
        one: HashMap<(usize, bool), TypeRef>,
        many: HashMap<(usize, bool), TypeList>,
    }
    impl Done {
        fn has(&self, step: Step<'_>) -> bool {
            match step {
                Step::One(..) => self.one.contains_key(&step.key()),
                Step::Many(..) => self.many.contains_key(&step.key()),
            }
        }
        // A part without type variables was never visited: share it.
        fn one(&self, part: &TypeRef, outer: bool) -> TypeRef {
            let done = self.one.get(&(part.address(), outer));
            done.unwrap_or(part).clone()
        }
        fn many(&self, part: &TypeList, outer: bool) -> TypeList {
            let done = self.many.get(&(part.address(), outer));
            done.unwrap_or(part).clone()
        }
    }
    fn rebuild<R: TypeRewrite>(
        t: &SigmaType,
        outer: bool,
        done: &Done,
        rule: &R,
    ) -> Result<SigmaType, R::Error> {
        Ok(match t {
            SigmaType::STypeVar(name) => rule.variable(name).unwrap_or_else(|| t.clone()),
            SigmaType::SColl(e) => SigmaType::SColl(done.one(e, false)),
            SigmaType::SOption(e) => SigmaType::SOption(done.one(e, false)),
            SigmaType::STuple(items) => SigmaType::STuple(done.many(items, false)),
            SigmaType::SFunc {
                t_dom,
                t_range,
                tpe_params,
            } => SigmaType::SFunc {
                t_dom: done.many(t_dom, outer),
                t_range: done.one(t_range, outer),
                tpe_params: rule.params(tpe_params, outer)?,
            },
            _ => t.clone(),
        })
    }
    if !t.has_type_var() {
        return Ok(t.clone());
    }
    let mut done = Done::default();
    let mut pending = Vec::new();
    steps(t, true, &mut |step| pending.push(step));
    while let Some(&step) = pending.last() {
        if done.has(step) {
            pending.pop();
            continue;
        }
        let (items, outer) = step.items();
        let waiting = pending.len();
        for item in items {
            steps(item, outer, &mut |child| {
                if !done.has(child) {
                    pending.push(child);
                }
            });
        }
        if pending.len() > waiting {
            continue;
        }
        pending.pop();
        match step {
            Step::One(part, _) => {
                let new = rebuild(part, outer, &done, rule)?;
                done.one.insert(step.key(), TypeRef::new(new));
            }
            Step::Many(..) => {
                let new = items
                    .iter()
                    .map(|item| rebuild(item, outer, &done, rule))
                    .collect::<Result<Vec<_>, _>>()?;
                done.many.insert(step.key(), new.into());
            }
        }
    }
    rebuild(t, true, &done, rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- happy path -----

    #[test]
    fn equality_tells_constructors_names_and_arity_apart() {
        let var = |n: &str| SigmaType::STypeVar(n.into());
        assert_ne!(SigmaType::coll(var("A")), SigmaType::coll(var("B")));
        assert_ne!(
            SigmaType::coll(SigmaType::SInt),
            SigmaType::option(SigmaType::SInt)
        );
        assert_ne!(
            SigmaType::tuple(vec![SigmaType::SInt]),
            SigmaType::tuple(vec![SigmaType::SInt, SigmaType::SInt])
        );
        let func = |dom: Vec<SigmaType>, params: Vec<SigmaType>| SigmaType::SFunc {
            t_dom: dom.into(),
            t_range: TypeRef::new(SigmaType::SInt),
            tpe_params: params.into(),
        };
        assert_ne!(func(vec![var("T")], vec![]), func(vec![], vec![var("T")]));
        assert_eq!(
            func(vec![var("T")], vec![var("T")]),
            func(vec![var("T")], vec![var("T")])
        );
    }
}
