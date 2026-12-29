//! Value comparison: deep structural equality (`values_equal`) and
//! `resolve_box` (needed by `values_equal`).

use std::borrow::Cow;

use super::*;
use crate::evaluator::items::ComparedTypes;
use crate::evaluator::types::*;

/// Scala `SType.isValueOfType` has no SString case. Validation is shallow:
/// strings inside pairs, collections and options remain valid carriers.
pub(crate) fn reject_sstring(value: Value) -> Result<Value, EvalError> {
    if matches!(value, Value::Str(_)) {
        Err(EvalError::RuntimeException("Unknown type SString"))
    } else {
        Ok(value)
    }
}

/// Reflection wraps failures thrown inside a method, after argument evaluation.
pub(crate) fn reflect_sstring_error(error: EvalError) -> EvalError {
    match error {
        EvalError::RuntimeException("Unknown type SString") => {
            EvalError::InvocationTargetException("Unknown type SString")
        }
        other => other,
    }
}

/// A function has no equality in the reference.
pub(crate) fn not_comparable(function: &Value) -> EvalError {
    EvalError::TypeError {
        expected: "comparable value (not function)",
        got: format!("{function:?}"),
    }
}

/// How the items of two values are compared.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Mode {
    /// `DataValueComparer` without costs: element types must agree.
    Strict,
    /// The boxed-item `==` of `indexOf`, `startsWith` and `endsWith`: two
    /// integers compare by value whatever their widths, also inside a pair or
    /// an option. Anything else compares as in [`Mode::Strict`].
    Loose,
    /// `PartialEq` of the evaluator's own representation.
    Structural,
}

/// Compare two Values for equality, recursively resolving box references
/// through the context at every level.
///
/// Matches Scala's DataValueComparer.equalDataValues which recurses through
/// tuples, options, and collections, comparing Box values (not carrier
/// representations) at every depth.
///
/// Values share storage, so the result for a pair of parts is remembered.
/// Nested values are compared from a list.
pub(crate) fn values_equal(
    l: &Value,
    r: &Value,
    ctx: &ReductionContext<'_>,
) -> Result<bool, EvalError> {
    equal(l, r, Mode::Strict, Some(ctx))
}

/// Item equality of `indexOf`, `startsWith` and `endsWith`: the reference
/// compares boxed items with `==`, which compares two integers by value
/// whatever their widths, and an option or a pair compares its contents the
/// same way. The other components go through the contextual comparison, which
/// resolves box references.
pub(crate) fn boxed_items_equal(
    l: &Value,
    r: &Value,
    ctx: &ReductionContext<'_>,
) -> Result<bool, EvalError> {
    equal(l, r, Mode::Loose, Some(ctx))
}

/// Whether `indexOf` finds `r` at an item `l` that the ordinary comparison
/// calls unequal.
pub(crate) fn equal_by_integers(
    l: &Value,
    r: &Value,
    ctx: &ReductionContext<'_>,
) -> Result<bool, EvalError> {
    Ok(boxed_items_equal(l, r, ctx)? && compares_integers(l, r))
}

/// Whether the boxed comparison of two equal values reaches two integers. Each
/// piece of storage is looked at once.
fn compares_integers(l: &Value, r: &Value) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut waiting = vec![(l.clone(), r.clone())];
    while let Some((l, r)) = waiting.pop() {
        let (a, b) = match (&l, &r) {
            (Value::Opt(Some(a)), Value::Opt(Some(b))) => (&a.0, &b.0),
            (Value::Tuple(a), Value::Tuple(b)) if a.len() == 2 && b.len() == 2 => (a, b),
            _ if integral(&l).is_some() && integral(&r).is_some() => return true,
            _ => continue,
        };
        if seen.insert((a.addr(), b.addr())) {
            waiting.extend(a.iter().cloned().zip(b.iter().cloned()));
        }
    }
    false
}

/// Whether the items `offset..` of the collection `all` start with those of
/// `part`, compared as [`boxed_items_equal`] does. `None` when a carrier
/// cannot be read in place.
pub(crate) fn part_equals(
    all: &Value,
    offset: usize,
    part: &Value,
    ctx: &ReductionContext<'_>,
) -> Option<Result<bool, EvalError>> {
    let len = fast_len(part)?;
    if fast_len(all)? < offset + len {
        return Some(Ok(false));
    }
    let mut walk = Walk::new(Some(ctx));
    let ranges = walk.ranges((all, offset), (part, 0), len, Mode::Loose);
    Some(ranges.and_then(|so_far| Ok(so_far && walk.run()?)))
}

/// `PartialEq` of two values that hold others.
pub(crate) fn structurally_equal(l: &Value, r: &Value) -> bool {
    equal(l, r, Mode::Structural, None).unwrap_or(false)
}

/// The value of a primitive integer of any width.
pub(crate) fn integral(v: &Value) -> Option<i64> {
    match v {
        Value::Byte(n) => Some(i64::from(*n)),
        Value::Short(n) => Some(i64::from(*n)),
        Value::Int(n) => Some(i64::from(*n)),
        Value::Long(n) => Some(*n),
        _ => None,
    }
}

fn equal(
    l: &Value,
    r: &Value,
    mode: Mode,
    ctx: Option<&ReductionContext<'_>>,
) -> Result<bool, EvalError> {
    let single = |v: &Value| {
        matches!(
            v,
            Value::Unit
                | Value::Bool(_)
                | Value::Byte(_)
                | Value::Short(_)
                | Value::Int(_)
                | Value::Long(_)
                | Value::BigInt(_)
                | Value::UnsignedBigInt(_)
                | Value::GroupElement(_)
        )
    };
    if single(l) && single(r) {
        if mode == Mode::Loose {
            if let (Some(a), Some(b)) = (integral(l), integral(r)) {
                return Ok(a == b);
            }
        }
        return Ok(l.same_leaf(r));
    }
    let mut walk = Walk::new(ctx);
    Ok(walk.values(l, r, mode)? && walk.run()?)
}

/// Something a comparison still has to look at.
enum Task {
    /// Two lists of values, from the given index on.
    Lists(Listed, Listed, usize, Mode),
    /// Items of two collections [`fast_len`] accepts, read one by one: the
    /// first of each, their number and how many were compared.
    Ranges(Value, usize, Value, usize, usize, usize, Mode),
    /// Rows of two pairs of columns; the left columns are done.
    RightColumns(CollItems, CollItems, Mode),
    /// Everything of two shared parts was found equal once this is reached.
    Remember(memo::Entry),
}

/// Values held by shared storage, less the items without data where the two
/// lists compared leave out the same ones.
#[derive(Clone)]
pub(crate) enum Listed {
    Stored(Items),
    Items(Items),
    Coll(CollItems),
}

impl Listed {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Stored(items) => items.stored().len(),
            Self::Items(items) => items.len(),
            Self::Coll(items) => items.len(),
        }
    }

    /// Identity of the storage and the items shown of it.
    pub(crate) fn view(&self) -> (usize, u32, u32) {
        match self {
            Self::Stored(items) | Self::Items(items) => items.view(),
            Self::Coll(items) => items.view(),
        }
    }

    pub(crate) fn get(&self, i: usize) -> Option<Cow<'_, Value>> {
        match self {
            Self::Stored(items) => items.stored().get(i).map(Cow::Borrowed),
            Self::Items(items) => items.peek(i),
            Self::Coll(items) => items.peek(i),
        }
    }
}

/// One comparison. The parts of the two values must all be equal, so it ends
/// at the first two that are not.
struct Walk<'a, 'c> {
    ctx: Option<&'a ReductionContext<'c>>,
    tasks: Vec<Task>,
    /// Item type lists already compared; the values that hold them outlive
    /// the walk, or the task that reads them.
    types: ComparedTypes,
    _memo: memo::Use,
}

impl<'a, 'c> Walk<'a, 'c> {
    fn new(ctx: Option<&'a ReductionContext<'c>>) -> Self {
        Self {
            ctx,
            tasks: Vec::new(),
            types: ComparedTypes::default(),
            _memo: memo::Use::enter(),
        }
    }

    /// Compare what is left.
    fn run(&mut self) -> Result<bool, EvalError> {
        while let Some(task) = self.tasks.pop() {
            let equal = match task {
                Task::Lists(a, b, from, mode) => self.lists(a, b, from, mode)?,
                Task::Ranges(a, i, b, j, len, done, mode) => {
                    self.items(a, i, b, j, len, done, mode)?
                }
                Task::RightColumns(a, b, mode) => self.columns(&a, &b, mode, 1)?,
                Task::Remember(entry) => {
                    memo::remember(entry, true);
                    true
                }
            };
            if !equal {
                // Whatever holds the two parts is unequal too.
                for task in self.tasks.drain(..) {
                    if let Task::Remember(entry) = task {
                        memo::remember(entry, false);
                    }
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Compare two values as far as that takes no look at the values they
    /// hold, and note the rest.
    #[inline]
    fn values(&mut self, l: &Value, r: &Value, mode: Mode) -> Result<bool, EvalError> {
        let mode = match (mode, l, r) {
            (Mode::Loose, Value::Opt(Some(_)), Value::Opt(Some(_))) => Mode::Loose,
            (Mode::Loose, Value::Tuple(a), Value::Tuple(b)) if a.len() == 2 && b.len() == 2 => {
                Mode::Loose
            }
            (Mode::Loose, _, _) => match (integral(l), integral(r)) {
                (Some(a), Some(b)) => return Ok(a == b),
                _ => Mode::Strict,
            },
            (other, _, _) => other,
        };
        match (l, r) {
            // CollGeneric — boxed-element coll, compared element-wise.
            // Element-type tag is intentionally not compared (semantic
            // equality is element-wise).
            (
                Value::CollGeneric(a, _) | Value::CollLegacyPair(a, _, _),
                Value::CollGeneric(b, _) | Value::CollLegacyPair(b, _, _),
            ) => self.collections(a, b, mode),
            // Tuple — element-wise (may contain box refs at any depth)
            (Value::Tuple(a), Value::Tuple(b)) => self.shared(a, b, mode),
            // Option — the inner value
            (Value::Opt(a), Value::Opt(b)) => match (a, b) {
                (None, None) => Ok(true),
                (Some(a), Some(b)) => self.shared(&a.0, &b.0, mode),
                _ => Ok(false),
            },
            (Value::CollBytes(a), Value::CollBytes(b)) => array_equal(a, b),
            (Value::CollBool(a), Value::CollBool(b)) => array_equal(a, b),
            (Value::CollShort(a), Value::CollShort(b)) => array_equal(a, b),
            (Value::CollInt(a), Value::CollInt(b)) => array_equal(a, b),
            (Value::CollLong(a), Value::CollLong(b)) => array_equal(a, b),
            (Value::AvlTreeAnyDigest(a), Value::AvlTreeAnyDigest(b)) => {
                if !same_avl_fields(&a.0, &b.0) {
                    return Ok(false);
                }
                match (any_digest_items(&a.1), any_digest_items(&b.1)) {
                    (Some(a), Some(b)) => self.collections(&a, &b, Mode::Structural),
                    _ => self.values(&a.1, &b.1, Mode::Structural),
                }
            }
            _ => match self.ctx {
                Some(ctx) if mode != Mode::Structural => other_values_equal(l, r, ctx),
                _ => Ok(l.same_leaf(r)),
            },
        }
    }

    /// The items of two tuples or options.
    fn shared(&mut self, a: &Items, b: &Items, mode: Mode) -> Result<bool, EvalError> {
        if a.len() != b.len() {
            return Ok(false);
        }
        if a.same(b) && a.summary().reflexive {
            return Ok(true);
        }
        let entry = memo::items(mode, a, b);
        self.noted(entry, |walk| walk.stores(a, b, mode))
    }

    fn stores(&mut self, a: &Items, b: &Items, mode: Mode) -> Result<bool, EvalError> {
        let same_left_out = match (a.compact_types(), b.compact_types()) {
            (None, None) => true,
            (Some(a), Some(b)) => self.types.equal(a, b),
            _ => false,
        };
        let list = |items: &Items| match same_left_out {
            true => Listed::Stored(items.clone()),
            false => Listed::Items(items.clone()),
        };
        self.lists(list(a), list(b), 0, mode)
    }

    fn collections(&mut self, a: &CollItems, b: &CollItems, mode: Mode) -> Result<bool, EvalError> {
        if a.len() != b.len() {
            return Ok(false);
        }
        if a.view() == b.view() && a.summary().reflexive {
            return Ok(true);
        }
        let entry = memo::coll(mode, a, b);
        self.noted(entry, |walk| {
            if a.stored_columns().is_some() && b.stored_columns().is_some() {
                // Pairs are equal when both sides are.
                return walk.columns(a, b, mode, 0);
            }
            if let (Some(a), Some(b)) = (a.whole_store(), b.whole_store()) {
                return walk.stores(a, b, mode);
            }
            walk.lists(Listed::Coll(a.clone()), Listed::Coll(b.clone()), 0, mode)
        })
    }

    /// Compare two shared parts with `compare`, unless the result is known,
    /// and remember it.
    fn noted(
        &mut self,
        entry: Option<memo::Entry>,
        compare: impl FnOnce(&mut Self) -> Result<bool, EvalError>,
    ) -> Result<bool, EvalError> {
        let Some(entry) = entry else {
            return compare(self);
        };
        if let Some(known) = memo::known(&entry) {
            return Ok(known);
        }
        // What `compare` leaves to do goes on top of it.
        self.tasks.push(Task::Remember(entry));
        compare(self)
    }

    fn lists(&mut self, a: Listed, b: Listed, from: usize, mode: Mode) -> Result<bool, EvalError> {
        // A run of one pair of shared items is compared once. The pair is kept:
        // a row of two columns is built for the look at it, and the next one
        // could be at the same address.
        let mut last: Option<(Value, Value)> = None;
        for i in from..a.len() {
            let (Some(x), Some(y)) = (a.get(i), b.get(i)) else {
                return Ok(false);
            };
            // Counted as it goes: one comparison can reach any number of items.
            crate::policy::spend(1)?;
            if last.as_ref().is_some_and(|(a, b)| {
                let pair = view_of(&x).zip(view_of(&y));
                pair.is_some() && pair == view_of(a).zip(view_of(b))
            }) {
                continue;
            }
            let waiting = self.tasks.len();
            if !self.values(&x, &y, mode)? {
                return Ok(false);
            }
            let shared = view_of(&x).is_some() && view_of(&y).is_some();
            let pair = shared.then(|| (x.into_owned(), y.into_owned()));
            if self.tasks.len() > waiting {
                // The items of these two come before the rest of the lists.
                if i + 1 < a.len() {
                    self.tasks.insert(waiting, Task::Lists(a, b, i + 1, mode));
                }
                return Ok(true);
            }
            last = pair;
        }
        Ok(true)
    }

    /// The left (0) or right (1) columns of two collections of pairs.
    fn columns(
        &mut self,
        a: &CollItems,
        b: &CollItems,
        mode: Mode,
        side: usize,
    ) -> Result<bool, EvalError> {
        let (Some((al, ar, i)), Some((bl, br, j))) = (a.stored_columns(), b.stored_columns())
        else {
            return Ok(false);
        };
        if side == 0 {
            self.tasks
                .push(Task::RightColumns(a.clone(), b.clone(), mode));
            self.ranges((al, i), (bl, j), a.len(), mode)
        } else {
            self.ranges((ar, i), (br, j), a.len(), mode)
        }
    }

    /// `len` items of two collections [`fast_len`] accepts, from the given
    /// ones on.
    fn ranges(
        &mut self,
        (a, i): (&Value, usize),
        (b, j): (&Value, usize),
        len: usize,
        mode: Mode,
    ) -> Result<bool, EvalError> {
        macro_rules! arrays {
            ($($carrier:ident)*) => {
                match (a, b) {
                    $((Value::$carrier(a), Value::$carrier(b)) => {
                        return array_equal(&a.slice(i, i + len), &b.slice(j, j + len));
                    })*
                    (
                        Value::CollGeneric(a, _) | Value::CollLegacyPair(a, _, _),
                        Value::CollGeneric(b, _) | Value::CollLegacyPair(b, _, _),
                    ) => {
                        let (a, b) = (a.slice(i, i + len), b.slice(j, j + len));
                        return self.collections(&a, &b, mode);
                    }
                    _ => {}
                }
            };
        }
        arrays!(CollBytes CollBool CollShort CollInt CollLong);
        self.items(a.clone(), i, b.clone(), j, len, 0, mode)
    }

    #[allow(clippy::too_many_arguments)]
    fn items(
        &mut self,
        a: Value,
        i: usize,
        b: Value,
        j: usize,
        len: usize,
        done: usize,
        mode: Mode,
    ) -> Result<bool, EvalError> {
        for k in done..len {
            crate::policy::spend(4)?;
            let (Some(x), Some(y)) = (fast_element(&a, i + k), fast_element(&b, j + k)) else {
                return Ok(false);
            };
            let waiting = self.tasks.len();
            if !self.values(&x, &y, mode)? {
                return Ok(false);
            }
            if self.tasks.len() > waiting {
                if k + 1 < len {
                    let rest = Task::Ranges(a, i, b, j, len, k + 1, mode);
                    self.tasks.insert(waiting, rest);
                }
                return Ok(true);
            }
        }
        Ok(true)
    }
}

/// Values that hold no other compared value, and collections of boxes.
#[inline(never)]
fn other_values_equal(l: &Value, r: &Value, ctx: &ReductionContext<'_>) -> Result<bool, EvalError> {
    match (l, r) {
        // Box values — resolve and compare by box ID
        (
            Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_),
            Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_),
        ) => {
            let lb = resolve_box(l, ctx)?;
            let rb = resolve_box(r, ctx)?;
            Ok(lb.id == rb.id)
        }
        // PreHeader is a singleton per block
        (Value::PreHeader, Value::PreHeader) => Ok(true),
        // The same source is definitely equal.
        (Value::BoxCollection(a), Value::BoxCollection(b)) if a == b => Ok(true),
        // Cross-representation Coll[Box]: BoxCollection ↔ CollBox ↔
        // CollGeneric. CollGeneric is the boxed-element collection
        // carrier (post Coll[Tuple] disambiguation); a real
        // `Value::Tuple` here would be a type error, not a Coll[Box]
        // alias.
        (
            Value::BoxCollection(_) | Value::CollBox(_),
            Value::BoxCollection(_)
            | Value::CollBox(_)
            | Value::CollGeneric(..)
            | Value::CollLegacyPair(..),
        )
        | (
            Value::CollGeneric(..) | Value::CollLegacyPair(..),
            Value::BoxCollection(_) | Value::CollBox(_),
        ) => {
            let len = crate::evaluator::cost::collection_len(l, ctx);
            if len != crate::evaluator::cost::collection_len(r, ctx) {
                return Ok(false);
            }
            let item = |v: &Value, index: usize| match v {
                Value::BoxCollection(source) => Some(Value::BoxRef {
                    source: *source,
                    index,
                }),
                other => fast_element(other, index),
            };
            for i in 0..len {
                let (Some(a), Some(b)) = (item(l, i), item(r, i)) else {
                    return Ok(false);
                };
                // A box is a leaf; anything else is unequal to one.
                let same = match (&a, &b) {
                    (
                        Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_),
                        Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_),
                    ) => resolve_box(&a, ctx)?.id == resolve_box(&b, ctx)?.id,
                    _ => a == b,
                };
                if !same {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        // NOTE: SigmaProp / Coll[SigmaProp] are handled by the catch-all
        // `l == r` (structural PartialEq) — NOT the throwing equalSigmaBoolean.
        // `values_equal` is the plain-equality authority used by
        // `SColl.startsWith`/`endsWith`, whose Scala impls (`xs.startsWith(ys)`)
        // use normal element `==` and return `false` on a constructor mismatch.
        // Only the DataValueComparer paths (`==`/`!=`/`indexOf`, via
        // `eq_with_cost`) get the throwing conjecture-mismatch semantics.
        // Cross-type CollBytes ↔ CollInt is intentionally not bridged here —
        // see the PartialEq impl for the type-strictness rationale.
        _ => Ok(l == r),
    }
}

/// Two arrays of a primitive type.
fn array_equal<T: PartialEq + 'static>(
    a: &PrimColl<T>,
    b: &PrimColl<T>,
) -> Result<bool, EvalError> {
    if a.len() != b.len() {
        return Ok(false);
    }
    if a.view() == b.view() {
        return Ok(true);
    }
    memo::once(memo::array(a, b), || {
        crate::policy::spend(1 + std::mem::size_of_val(&a[..]) as u64 / 128)?;
        Ok(a[..] == b[..])
    })
}

/// Identity of the storage a value shows, for values that have one.
fn view_of(v: &Value) -> Option<(usize, u32, u32)> {
    match v {
        Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => Some(items.view()),
        Value::Tuple(items) => Some(items.view()),
        Value::Opt(Some(inner)) => Some(inner.0.view()),
        Value::CollBytes(v) => Some(v.view()),
        Value::CollBool(v) => Some(v.view()),
        Value::CollShort(v) => Some(v.view()),
        Value::CollInt(v) => Some(v.view()),
        Value::CollLong(v) => Some(v.view()),
        _ => None,
    }
}

/// Results of comparisons between two pieces of shared storage.
pub(crate) mod memo {
    use std::any::Any;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::hash::{BuildHasherDefault, Hasher};
    use std::rc::Weak;

    use super::Mode;
    use crate::evaluator::types::{CollItems, EvalError, Items, PrimColl, Value};
    use ergo_ser::sigma_type::SigmaType;

    /// Items from which a pair is worth remembering.
    const MIN_WEIGHT: u64 = 64;

    /// Results kept at most.
    const MAX_ENTRIES: usize = 1 << 18;

    /// Collections and element types kept for [`fits`].
    const MAX_FITTING: usize = 1 << 10;
    const MAX_FITTING_TYPES: usize = 16;

    type View = (usize, u32, u32);

    #[derive(PartialEq, Eq, Hash)]
    pub(crate) struct Key(Mode, View, View);

    /// The storage a key names. A weak reference keeps the address from being
    /// used again, so an entry can never describe other values, and leaves the
    /// values themselves free to go. Shared storage is never written to.
    type Guard = Weak<dyn Any>;

    /// Mixes the few words of a [`Key`]; addresses are not chosen by a script.
    #[derive(Default)]
    pub(super) struct WordHasher(u64);

    impl Hasher for WordHasher {
        fn finish(&self) -> u64 {
            self.0
        }
        fn write(&mut self, bytes: &[u8]) {
            for b in bytes {
                self.write_u64(u64::from(*b));
            }
        }
        fn write_u32(&mut self, n: u32) {
            self.write_u64(u64::from(n));
        }
        fn write_usize(&mut self, n: usize) {
            self.write_u64(n as u64);
        }
        fn write_u64(&mut self, n: u64) {
            self.0 = (self.0 ^ n)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(29);
        }
    }

    #[derive(Default)]
    struct Memo {
        results: HashMap<Key, (bool, Guard, Guard), BuildHasherDefault<WordHasher>>,
        /// Element types an array of which takes every item of a collection.
        fitting: HashMap<View, (Vec<SigmaType>, Guard)>,
        /// Comparisons and evaluations in progress on this thread.
        users: usize,
    }

    thread_local! {
        static MEMO: RefCell<Memo> = RefCell::new(Memo::default());
    }

    /// Keeps the results until the outermost use ends: one script evaluation,
    /// or one comparison outside any.
    pub(crate) struct Use(());

    impl Use {
        pub(crate) fn enter() -> Self {
            MEMO.with(|m| m.borrow_mut().users += 1);
            Self(())
        }
    }

    impl Drop for Use {
        fn drop(&mut self) {
            let _ = MEMO.try_with(|m| {
                let mut m = m.borrow_mut();
                m.users -= 1;
                if m.users == 0 {
                    if m.results.capacity() > 0 {
                        m.results = HashMap::default();
                    }
                    if m.fitting.capacity() > 0 {
                        m.fitting = HashMap::default();
                    }
                }
            });
        }
    }

    pub(crate) type Entry = (Key, Guard, Guard);

    /// The entry for two lists of items, if it is worth one: storage only one
    /// holder has is not met again.
    pub(super) fn items(mode: Mode, a: &Items, b: &Items) -> Option<Entry> {
        let worth = a.summary().weight >= MIN_WEIGHT && a.is_shared() && b.is_shared();
        worth.then(|| {
            let key = Key(mode, a.view(), b.view());
            (key, a.weak() as Guard, b.weak() as Guard)
        })
    }

    pub(super) fn coll(mode: Mode, a: &CollItems, b: &CollItems) -> Option<Entry> {
        let worth =
            a.summary().weight >= MIN_WEIGHT && a.store().is_shared() && b.store().is_shared();
        worth.then(|| {
            let key = Key(mode, a.view(), b.view());
            (key, a.store().weak() as Guard, b.store().weak() as Guard)
        })
    }

    pub(super) fn array<T: 'static>(a: &PrimColl<T>, b: &PrimColl<T>) -> Option<Entry> {
        let worth = a.len() as u64 >= MIN_WEIGHT && a.is_shared() && b.is_shared();
        worth.then(|| {
            let key = Key(Mode::Strict, a.view(), b.view());
            (key, a.guard(), b.guard())
        })
    }

    /// The remembered result for the two parts of `entry`.
    pub(super) fn known(entry: &Entry) -> Option<bool> {
        MEMO.with(|m| m.borrow().results.get(&entry.0).map(|(equal, ..)| *equal))
    }

    /// Remember the result for the two parts of an entry.
    pub(super) fn remember((key, a, b): Entry, equal: bool) {
        MEMO.with(|m| {
            let mut m = m.borrow_mut();
            if m.results.len() >= MAX_ENTRIES {
                m.results.clear();
            }
            m.results.insert(key, (equal, a, b));
        });
    }

    /// The remembered result of `entry`, or that of `compare`, remembered.
    pub(super) fn once(
        entry: Option<Entry>,
        compare: impl FnOnce() -> Result<bool, EvalError>,
    ) -> Result<bool, EvalError> {
        let Some(entry) = entry else {
            return compare();
        };
        if let Some(known) = known(&entry) {
            return Ok(known);
        }
        let equal = compare()?;
        remember(entry, equal);
        Ok(equal)
    }

    /// Whether every item of `values` fits an array of `elem`, which `check`
    /// finds out. A positive answer is remembered during an evaluation.
    pub(crate) fn fits(elem: &SigmaType, values: &Value, check: impl FnOnce() -> bool) -> bool {
        let items = match values {
            Value::CollGeneric(items, _) if items.len() as u64 >= MIN_WEIGHT => items,
            _ => return check(),
        };
        let view = items.view();
        let known = MEMO.with(|m| {
            let m = m.borrow();
            m.fitting
                .get(&view)
                .is_some_and(|(types, _)| types.contains(elem))
        });
        if known {
            return true;
        }
        let fits = check();
        if fits {
            MEMO.with(|m| {
                let mut m = m.borrow_mut();
                // Outside an evaluation nothing would clear the entry.
                if m.users == 0 {
                    return;
                }
                if m.fitting.len() >= MAX_FITTING {
                    m.fitting.clear();
                }
                let guard = items.store().weak() as Guard;
                let (types, _) = m.fitting.entry(view).or_insert((Vec::new(), guard));
                if types.len() >= MAX_FITTING_TYPES {
                    types.clear();
                }
                types.push(elem.clone());
            });
        }
        fits
    }
}

/// Resolve a Value to a reference to an EvalBox.
pub(crate) fn resolve_box<'a>(
    val: &'a Value,
    ctx: &'a ReductionContext<'_>,
) -> Result<&'a EvalBox, EvalError> {
    match val {
        Value::SelfBox => ctx.self_box.ok_or(EvalError::TypeError {
            expected: "SELF box in context",
            got: "no self_box".into(),
        }),
        Value::BoxRef { source, index } => {
            let collection = match source {
                BoxSource::Outputs => ctx.outputs,
                BoxSource::Inputs => ctx.inputs,
                BoxSource::DataInputs => ctx.data_inputs,
            };
            collection.get(*index).ok_or_else(|| EvalError::TypeError {
                expected: "valid box index",
                got: format!("{source:?}[{index}]"),
            })
        }
        Value::InlineBox(b) => Ok(b.as_ref()),
        _ => Err(EvalError::TypeError {
            expected: "Box",
            got: format!("{val:?}"),
        }),
    }
}
