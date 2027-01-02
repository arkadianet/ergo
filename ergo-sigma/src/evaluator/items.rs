//! Shared storage of boxed values: the items of a tuple, an option or a
//! boxed-element collection.
//!
//! The reference holds these by reference. [`Items`] does the same: a clone
//! costs a reference count. What a walk over the whole value would answer is
//! computed once, when the storage is built ([`Summary`]), and storage is
//! released without recursion.
//!
//! An item that carries no data (`Unit`, or a tuple of nothing else) is known
//! from its type. A tuple read from bytes keeps its type's item list, shared
//! by every value read at that type, and holds only the other items
//! ([`Items::compact`]).

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use ergo_ser::sigma_type::{SigmaType, TypeList};

use super::types::Value;

/// What is known of a value without walking it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Summary {
    /// Nesting levels of shared storage below and including this one.
    pub(crate) depth: u32,
    /// Items of the value written out in full (saturating).
    pub(crate) weight: u64,
    /// No function occurs anywhere inside.
    pub(crate) comparable: bool,
    /// The value equals itself: nothing inside is a function or needs the
    /// context to be compared.
    pub(crate) reflexive: bool,
}

impl Summary {
    const LEAF: Self = Self {
        depth: 0,
        weight: 1,
        comparable: true,
        reflexive: true,
    };

    /// The summary of a value, read from its storage.
    pub(crate) fn of(value: &Value) -> Self {
        let len = |n: usize| Self {
            weight: n as u64 + 1,
            ..Self::LEAF
        };
        match value {
            Value::Tuple(items) => items.summary(),
            Value::Opt(Some(inner)) => inner.0.summary(),
            Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => items.summary(),
            Value::Func(_) => Self {
                comparable: false,
                reflexive: false,
                ..Self::LEAF
            },
            Value::SelfBox | Value::BoxRef { .. } | Value::BoxCollection(_) => Self {
                reflexive: false,
                ..Self::LEAF
            },
            Value::CollBox(boxes) => Self {
                reflexive: false,
                ..len(boxes.len())
            },
            Value::AvlTreeAnyDigest(tree) => {
                let digest = Self::of(&tree.1);
                Self {
                    depth: digest.depth.saturating_add(1),
                    weight: digest.weight.saturating_add(1),
                    comparable: true,
                    reflexive: false,
                }
            }
            Value::CollBytes(v) => len(v.len()),
            Value::CollBool(v) => len(v.len()),
            Value::CollShort(v) => len(v.len()),
            Value::CollInt(v) => len(v.len()),
            Value::CollLong(v) => len(v.len()),
            Value::CollSigmaProp(v) => len(v.len()),
            Value::CollHeader(v) => len(v.len()),
            Value::Tokens(v) => len(v.len()),
            _ => Self::LEAF,
        }
    }

    /// The summary of storage holding `items`.
    fn over(items: &[Value]) -> Self {
        let mut all = Self::LEAF;
        for item in items {
            all.include(Self::of(item));
        }
        all.depth = all.depth.saturating_add(1);
        all
    }

    fn include(&mut self, item: Self) {
        self.depth = self.depth.max(item.depth);
        self.weight = self.weight.saturating_add(item.weight);
        self.comparable &= item.comparable;
        self.reflexive &= item.reflexive;
    }
}

/// How the values of a [`Node`] are read as items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// The values are the items.
    List,
    /// Two collections; item `i` is the pair of their items `i`. The reference
    /// holds such pairs in two columns too (`PairOfCols`), so its operations
    /// can see them.
    Columns,
    /// As [`Self::Columns`], for pairs the reference holds in columns that are
    /// not the ones it was given: only the storage, never visible.
    PackedColumns,
}

/// One or two values are stored in place: options and pairs are the most
/// common values a script builds.
enum Store {
    One([Value; 1]),
    Two([Value; 2]),
    Many(Vec<Value>),
    Picked(Picked),
}

/// Items of other lists, by their places there. The reference builds such a
/// list (`reverse`, `append`, `patch`, ..) as a new array of references; a
/// place takes no more than one of those, where a copied value takes many
/// times that.
pub(crate) struct Picked {
    /// The lists. None of them is picked itself.
    sources: Box<[Items]>,
    /// For each list, the number of its items and those of the lists before.
    ends: Box<[u32]>,
    /// The place of each item in the lists taken together.
    rows: Box<[u32]>,
}

impl Picked {
    fn get(&self, i: usize) -> Option<&Value> {
        let at = *self.rows.get(i)?;
        let source = self.ends.partition_point(|end| *end <= at);
        let before = source.checked_sub(1).map_or(0, |j| self.ends[j]);
        self.sources[source].stored().get((at - before) as usize)
    }

    /// Whether `summary` of a list says that each item is one item, comparable
    /// and equal to itself.
    fn plain(&self) -> bool {
        self.sources.iter().all(|list| {
            let summary = list.summary();
            let flat = Summary {
                weight: list.len() as u64 + Summary::LEAF.weight,
                depth: 1,
                ..Summary::LEAF
            };
            summary == flat
        })
    }

    fn summary(&self) -> Summary {
        let mut all = Summary::LEAF;
        if self.plain() {
            all.weight = all.weight.saturating_add(self.rows.len() as u64);
        } else {
            for item in (0..self.rows.len()).filter_map(|i| self.get(i)) {
                all.include(Summary::of(item));
            }
        }
        all.depth = all.depth.saturating_add(1);
        all
    }
}

/// Collects the places of the items of a new list.
#[derive(Default)]
pub(crate) struct Picking {
    sources: Vec<Items>,
    ends: Vec<u32>,
    rows: Vec<u32>,
}

/// Lists a picked one refers to at most.
const MAX_SOURCES: usize = 64;

/// Fewer items than this are copied.
const MIN_PICKED: usize = 16;

/// Where the items of one part of a new list are.
enum Places<'a> {
    /// In one list, from this place on.
    From(u32),
    /// At the rows of a picked list, moved by the distance given for each of
    /// its sources.
    Rows(&'a Picked, &'a [u32], Vec<u32>),
}

impl Places<'_> {
    fn of(&self, i: usize) -> u32 {
        match self {
            Self::From(start) => start + i as u32,
            Self::Rows(picked, rows, moved) => {
                let source = picked.ends.partition_point(|end| *end <= rows[i]);
                rows[i].wrapping_add(moved[source])
            }
        }
    }
}

impl Picking {
    /// The place of the first item of `list`.
    fn start_of(&mut self, list: &Items) -> Option<u32> {
        let start_at = |i: usize| i.checked_sub(1).map_or(0, |j| self.ends[j]);
        if let Some(i) = self.sources.iter().position(|s| s.same(list)) {
            return Some(start_at(i));
        }
        if self.sources.len() >= MAX_SOURCES {
            return None;
        }
        let start = start_at(self.sources.len());
        self.ends.push(start.checked_add(list.len() as u32)?);
        self.sources.push(list.clone());
        Some(start)
    }

    /// Add the lists behind a part of the new list. `None` where its items are
    /// not all stored.
    fn places_of<'a>(&mut self, store: &'a Items, from: usize, len: usize) -> Option<Places<'a>> {
        if store.0.types.is_some() || store.layout() != Layout::List {
            return None;
        }
        let Store::Picked(picked) = &store.0.values else {
            return Some(Places::From(self.start_of(store)? + from as u32));
        };
        let mut before = 0;
        let mut moved = Vec::with_capacity(picked.sources.len());
        for (list, end) in picked.sources.iter().zip(&picked.ends) {
            moved.push(self.start_of(list)?.wrapping_sub(before));
            before = *end;
        }
        Some(Places::Rows(picked, &picked.rows[from..from + len], moved))
    }

    /// The items of `parts` one after the other, or those at `rows` of them, as
    /// a picked list. Each part is a list, the first item of it to take and the
    /// number of items. `None` where they are few, or in too many lists: the
    /// items are copied then.
    pub(crate) fn list(parts: &[(&Items, usize, usize)], rows: Option<&[u32]>) -> Option<Items> {
        let all: usize = parts.iter().map(|part| part.2).sum();
        let len = rows.map_or(all, <[u32]>::len);
        if len < MIN_PICKED {
            return None;
        }
        let mut picking = Self::default();
        let mut places = Vec::with_capacity(parts.len());
        let mut ends = Vec::with_capacity(parts.len());
        for (store, from, len) in parts.iter().filter(|part| part.2 > 0) {
            places.push(picking.places_of(store, *from, *len)?);
            ends.push(ends.last().copied().unwrap_or(0) + len);
        }
        picking.rows.reserve_exact(len);
        match (rows, &places[..]) {
            (None, _) => {
                let mut start = 0;
                for (part, end) in places.iter().zip(&ends) {
                    match part {
                        Places::From(at) => {
                            let until = at + (end - start) as u32;
                            picking.rows.extend(*at..until);
                        }
                        part => (0..end - start).for_each(|i| picking.rows.push(part.of(i))),
                    }
                    start = *end;
                }
            }
            (Some(rows), [only]) => {
                picking
                    .rows
                    .extend(rows.iter().map(|i| only.of(*i as usize)));
            }
            (Some(rows), _) => picking.rows.extend(rows.iter().map(|i| {
                let i = *i as usize;
                let part = ends.partition_point(|end| *end <= i);
                places[part].of(i - part.checked_sub(1).map_or(0, |j| ends[j]))
            })),
        }
        let picked = Picked {
            sources: picking.sources.into(),
            ends: picking.ends.into(),
            rows: picking.rows.into(),
        };
        let summary = picked.summary();
        Some(Items::build(Store::Picked(picked), Layout::List, summary))
    }
}

impl Store {
    fn as_slice(&self) -> &[Value] {
        match self {
            Self::One(v) => v,
            Self::Two(v) => v,
            Self::Many(v) => v,
            Self::Picked(_) => &[],
        }
    }

    fn take(&mut self) -> Vec<Value> {
        match std::mem::replace(self, Self::Many(Vec::new())) {
            Self::One(v) => v.into(),
            Self::Two(v) => v.into(),
            Self::Many(v) => v,
            // Its lists are released one by one.
            Self::Picked(_) => Vec::new(),
        }
    }
}

pub(crate) struct Node {
    /// The items, less those `types` says carry no data.
    values: Store,
    layout: Layout,
    /// The item types of a tuple, set only where some items are left out.
    types: Option<TypeList>,
    summary: Summary,
    /// Bytes counted for this node (see `crate::policy`).
    held: i64,
    /// The pairs of two columns, the items of a picked list, or every item of a
    /// tuple that leaves some out, once something needed them as a slice.
    rows: OnceCell<Items>,
    /// The type of the tuple or option that holds these items, once derived.
    holder_type: OnceCell<SigmaType>,
}

thread_local! {
    /// Values of released nodes waiting to be dropped; `None` while no node
    /// is being released on this thread.
    static RELEASED: RefCell<Option<Vec<Vec<Value>>>> = const { RefCell::new(None) };
}

/// Drop `values` without recursion into the values nested in them: the outermost
/// release on a thread drops what the inner ones hand it.
pub(crate) fn release(values: Vec<Value>) {
    let mut own = Some(values);
    // `try_with`: a value dropped while the thread ends is dropped plainly.
    let outermost = RELEASED
        .try_with(|r| {
            let mut r = r.borrow_mut();
            match r.as_mut() {
                Some(waiting) => {
                    waiting.extend(own.take());
                    false
                }
                None => {
                    *r = Some(Vec::new());
                    true
                }
            }
        })
        .unwrap_or(false);
    drop(own);
    if outermost {
        while let Some(next) =
            RELEASED.with(|r| r.borrow_mut().as_mut().and_then(|waiting| waiting.pop()))
        {
            drop(next);
        }
        RELEASED.with(|r| *r.borrow_mut() = None);
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        crate::policy::hold(-self.held);
        // Leaves only: nothing to recurse into. The variables a function
        // captured are released by `Env`.
        if self.summary.depth > 1 {
            let mut values = self.values.take();
            if let Some(rows) = self.rows.take() {
                values.push(Value::Tuple(rows));
            }
            release(values);
        }
    }
}

/// Values shared by every holder. Reads as a slice.
#[derive(Clone)]
pub struct Items(Rc<Node>);

impl Items {
    fn build(values: Store, layout: Layout, summary: Summary) -> Self {
        Self::build_at(values, layout, summary, None)
    }

    fn build_at(values: Store, layout: Layout, summary: Summary, types: Option<TypeList>) -> Self {
        let own = match &values {
            Store::Many(values) => std::mem::size_of_val(&values[..]),
            Store::Picked(picked) => {
                std::mem::size_of_val(&picked.rows[..])
                    + std::mem::size_of_val(&picked.sources[..])
                    + std::mem::size_of_val(&picked.ends[..])
            }
            Store::One(_) | Store::Two(_) => 0,
        };
        let held = (own + std::mem::size_of::<Node>()) as i64;
        crate::policy::hold(held);
        Self(Rc::new(Node {
            held,
            values,
            layout,
            types,
            summary,
            rows: OnceCell::new(),
            holder_type: OnceCell::new(),
        }))
    }

    /// The columns of a collection of pairs.
    pub(crate) fn columns(left: Value, right: Value, layout: Layout) -> Self {
        let values = [left, right];
        let mut summary = Summary::over(&values);
        // The pairs are one more level than the two collections.
        summary.depth = summary.depth.saturating_add(1);
        Self::build(Store::Two(values), layout, summary)
    }

    /// The tuple of `types` whose items that carry data are `items`, one for
    /// each of [`TypeList::items_with_data`].
    pub(crate) fn compact(types: &TypeList, items: Vec<Value>) -> Self {
        debug_assert_eq!(items.len(), types.items_with_data().len());
        let mut summary = Summary::over(&items);
        let left_out = types.len().saturating_sub(items.len()) as u64;
        summary.weight = summary.weight.saturating_add(left_out);
        let types = Some(types.clone());
        Self::build_at(Store::Many(items), Layout::List, summary, types)
    }

    /// The item types, where items without data are left out.
    pub(crate) fn compact_types(&self) -> Option<&TypeList> {
        self.0.types.as_ref()
    }

    fn picked(&self) -> Option<&Picked> {
        match &self.0.values {
            Store::Picked(picked) => Some(picked),
            _ => None,
        }
    }

    /// Whether the items are places in other lists.
    pub(crate) fn is_picked(&self) -> bool {
        self.picked().is_some()
    }

    /// The items as they are stored: all of them, or, where the tuple leaves
    /// items without data out, the others. None for a picked list, which is
    /// always one of a collection.
    pub(crate) fn stored(&self) -> &[Value] {
        self.0.values.as_slice()
    }

    /// Number of items, without building the ones left out.
    pub fn len(&self) -> usize {
        match &self.0.types {
            Some(types) => types.len(),
            None => self
                .picked()
                .map_or(self.stored().len(), |picked| picked.rows.len()),
        }
    }

    /// Whether there are no items.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Item `i` (a clone), without building the ones left out.
    pub(crate) fn item(&self, i: usize) -> Option<Value> {
        self.peek(i).map(Cow::into_owned)
    }

    /// Item `i`, borrowed where it is stored.
    pub(crate) fn peek(&self, i: usize) -> Option<Cow<'_, Value>> {
        let Some(types) = &self.0.types else {
            let item = match self.picked() {
                Some(picked) => picked.get(i),
                None => self.stored().get(i),
            };
            return item.map(Cow::Borrowed);
        };
        match types.get(i)? {
            SigmaType::SUnit => Some(Cow::Borrowed(&Value::Unit)),
            tpe if tpe.carries_no_data() => Some(Cow::Owned(dataless(tpe))),
            _ => {
                let position = types.items_with_data().binary_search(&(i as u32)).ok()?;
                self.stored().get(position).map(Cow::Borrowed)
            }
        }
    }

    /// The two items of a pair.
    pub fn pair(left: Value, right: Value) -> Self {
        let values = [left, right];
        let summary = Summary::over(&values);
        Self::build(Store::Two(values), Layout::List, summary)
    }

    /// Reuse a fold argument only when its storage has no other readers.
    /// Nested items still go through Node's non-recursive release path.
    pub(crate) fn replace_pair(mut self, left: Value, right: Value) -> Self {
        if let Some(node) = Rc::get_mut(&mut self.0) {
            if node.layout == Layout::List && node.summary.depth == 1 {
                if let Store::Two(pair) = &mut node.values {
                    debug_assert!(node.types.is_none() && node.rows.get().is_none());
                    *pair = [left, right];
                    node.summary = Summary::over(pair);
                    node.holder_type.take();
                    return self;
                }
            }
        }
        Self::pair(left, right)
    }

    pub(crate) fn summary(&self) -> Summary {
        self.0.summary
    }

    pub(crate) fn layout(&self) -> Layout {
        self.0.layout
    }

    /// Whether both are the same storage.
    pub(crate) fn same(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }

    /// Whether another holder can present this storage again.
    pub(crate) fn is_shared(&self) -> bool {
        Rc::strong_count(&self.0) > 1
    }

    pub(crate) fn addr(&self) -> usize {
        Rc::as_ptr(&self.0) as *const () as usize
    }

    /// Identity of the storage, unlike that of any collection it may also hold.
    pub(crate) fn view(&self) -> (usize, u32, u32) {
        (self.addr(), 0, u32::MAX)
    }

    pub(crate) fn weak(&self) -> Weak<Node> {
        Rc::downgrade(&self.0)
    }

    /// The pairs of two columns as a slice, built once by `build`.
    pub(crate) fn rows(&self, build: impl FnOnce() -> Vec<Value>) -> &[Value] {
        self.0.rows.get_or_init(|| build().into())
    }

    #[cfg(test)]
    pub(crate) fn has_rows(&self) -> bool {
        self.0.rows.get().is_some()
    }

    /// The type of the tuple or option that holds these items, derived once by
    /// `build`.
    pub(crate) fn holder_type(&self, build: impl FnOnce() -> SigmaType) -> SigmaType {
        self.0.holder_type.get_or_init(build).clone()
    }

    /// The type [`Self::holder_type`] keeps, if it was already derived.
    pub(crate) fn known_type(&self) -> Option<&SigmaType> {
        self.0.holder_type.get()
    }

    /// The values as a vector, without a copy when nothing else holds them.
    pub fn into_vec(self) -> Vec<Value> {
        if self.0.types.is_some() || self.is_picked() {
            return (0..self.len()).filter_map(|i| self.item(i)).collect();
        }
        match Rc::try_unwrap(self.0) {
            Ok(mut node) => node.values.take(),
            Err(shared) => shared.values.as_slice().to_vec(),
        }
    }
}

/// The value of an item type that carries no data.
fn dataless(tpe: &SigmaType) -> Value {
    match tpe {
        SigmaType::STuple(types) if types.has_dataless_items() => {
            Value::Tuple(Items::compact(types, Vec::new()))
        }
        SigmaType::STuple(_) => Value::Tuple(Vec::new().into()),
        _ => Value::Unit,
    }
}

impl From<Vec<Value>> for Items {
    fn from(values: Vec<Value>) -> Self {
        let summary = Summary::over(&values);
        Self::build(Store::Many(values), Layout::List, summary)
    }
}

impl std::ops::Deref for Items {
    type Target = [Value];
    fn deref(&self) -> &[Value] {
        if self.0.types.is_none() && !self.is_picked() {
            return self.stored();
        }
        self.rows(|| {
            (0..self.len())
                .map(|i| self.item(i).expect("every item in range"))
                .collect()
        })
    }
}

impl<'a> IntoIterator for &'a Items {
    type Item = &'a Value;
    type IntoIter = std::slice::Iter<'a, Value>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for Items {
    fn eq(&self, other: &Self) -> bool {
        Value::Tuple(self.clone()) == Value::Tuple(other.clone())
    }
}

impl std::fmt::Debug for Items {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::prim_coll::fmt_bounded(self, f)
    }
}

/// Item type lists already compared, by address: the items of a collection
/// share one. Keeps the lists.
#[derive(Default)]
pub(crate) struct ComparedTypes(HashMap<(usize, usize), (bool, TypeList, TypeList)>);

impl ComparedTypes {
    pub(crate) fn equal(&mut self, a: &TypeList, b: &TypeList) -> bool {
        let key = (a.address(), b.address());
        key.0 == key.1
            || self
                .0
                .entry(key)
                .or_insert_with(|| (a == b, a.clone(), b.clone()))
                .0
    }
}

/// One shared value: the content of an option.
#[derive(Clone)]
pub struct Boxed(pub(crate) Items);

impl Boxed {
    pub fn into_value(self) -> Value {
        // A clone costs at most a reference count.
        (*self).clone()
    }
}

impl From<Value> for Boxed {
    fn from(value: Value) -> Self {
        let values = [value];
        let summary = Summary::over(&values);
        Self(Items::build(Store::One(values), Layout::List, summary))
    }
}

impl std::ops::Deref for Boxed {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0[0]
    }
}

impl PartialEq for Boxed {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl std::fmt::Debug for Boxed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::prim_coll::fmt_bounded_one(&**self, f)
    }
}
