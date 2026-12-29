//! Items of a collection of a primitive element type, and whether the
//! reference holds them in its specialised collection class.
//!
//! The reference builds most collections of bytes and booleans through its
//! specialised class (constants, hashes, `propositionBytes`, ...), which casts
//! any collection or item handed to it to its own element class. A collection
//! built at an abstract element type is the generic class instead, which only
//! stores or compares items one at a time: a collection literal, the result of
//! `map`, a collection expression stored in a register or context variable, a
//! register read of `R1` or `R3`, `creationInfo`'s bytes, the pre-header's
//! `parentId` and `votes`, and the fixed-width numerics' `toBytes`. Reading
//! items is the same for both; `patch`, `startsWith`, `endsWith` and
//! `getOrElse` tell them apart. Collections of other primitive types are
//! always the generic class.

use std::ops::Deref;

/// Items of a collection held in one typed array; `generic` marks the
/// reference's generic collection class. Equality compares the items only.
/// Also the storage of the other typed carriers (boxes, headers, tokens,
/// propositions), which have no class to mark.
pub struct PrimColl<T> {
    /// Shared, so a clone costs a reference count and a collection held by
    /// many others is stored once.
    store: std::rc::Rc<Storage<T>>,
    /// The items are `store[from..from + len]`: a slice shares its source.
    from: u32,
    len: u32,
    generic: bool,
    specialised: bool,
}

/// Items of a collection and the bytes counted for them (see
/// `crate::policy`).
struct Storage<T> {
    items: Vec<T>,
    held: i64,
}

impl<T> Storage<T> {
    fn new(items: Vec<T>) -> Self {
        let mut storage = Self { items, held: 0 };
        storage.count();
        storage
    }

    /// Count the items as they are now.
    fn count(&mut self) {
        let held = (std::mem::size_of_val(&self.items[..]) + std::mem::size_of::<Self>()) as i64;
        crate::policy::hold(held - self.held);
        self.held = held;
    }
}

impl<T> Drop for Storage<T> {
    fn drop(&mut self) {
        crate::policy::hold(-self.held);
    }
}

impl<T> Clone for PrimColl<T> {
    fn clone(&self) -> Self {
        Self {
            store: std::rc::Rc::clone(&self.store),
            ..*self
        }
    }
}

impl<T> Default for PrimColl<T> {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

/// A slice this short is copied, so that it does not keep its source: the copy
/// is hardly larger than the handle of a view.
const COPIED_SLICE_BYTES: usize = 64;

impl<T> PrimColl<T> {
    fn build(items: Vec<T>, generic: bool, specialised: bool) -> Self {
        Self {
            len: u32::try_from(items.len()).expect("a collection holds fewer than 2^32 items"),
            store: std::rc::Rc::new(Storage::new(items)),
            from: 0,
            generic,
            specialised,
        }
    }

    /// Items in the specialised class, as most producers build them.
    pub fn new(items: Vec<T>) -> Self {
        Self::build(items, false, false)
    }

    /// Items of a wider primitive type in the specialised class, as `indices`
    /// builds its result. Collections of bytes and booleans are specialised
    /// unless marked generic.
    pub fn specialised(items: Vec<T>) -> Self {
        Self::build(items, false, true)
    }

    /// Whether these items were built by [`Self::specialised`].
    pub fn is_specialised(&self) -> bool {
        self.specialised
    }

    /// Items in the generic class, as a collection built at an abstract
    /// element type holds them.
    pub fn generic(items: Vec<T>) -> Self {
        Self::build(items, true, false)
    }

    /// The same items in the generic class.
    pub fn into_generic(self) -> Self {
        Self {
            generic: true,
            specialised: false,
            ..self
        }
    }

    /// Whether the reference holds these items in its generic class.
    pub fn is_generic(&self) -> bool {
        self.generic
    }

    /// Items `from..until` (clamped) in the same class, sharing the storage.
    pub fn slice(&self, from: usize, until: usize) -> Self
    where
        T: Clone,
    {
        let from = from.min(self.len());
        let until = until.min(self.len()).max(from);
        let len = until - from;
        if len < self.len() && len.saturating_mul(std::mem::size_of::<T>()) <= COPIED_SLICE_BYTES {
            return Self::build(self[from..until].to_vec(), self.generic, self.specialised);
        }
        Self {
            store: std::rc::Rc::clone(&self.store),
            from: self.from + from as u32,
            len: len as u32,
            ..*self
        }
    }

    /// `other`'s items in this collection's class.
    pub fn in_class_of<U>(other: PrimColl<T>, class: &PrimColl<U>) -> Self {
        Self {
            generic: class.generic,
            specialised: class.specialised,
            ..other
        }
    }

    pub fn into_vec(self) -> Vec<T>
    where
        T: Clone,
    {
        if self.len() < self.store.items.len() {
            return self.to_vec();
        }
        match std::rc::Rc::try_unwrap(self.store) {
            Ok(mut own) => std::mem::take(&mut own.items),
            Err(shared) => shared.items.clone(),
        }
    }

    /// Change the items, with room for `more`. They are copied first unless
    /// nothing else holds them.
    fn edit(&mut self, more: usize, change: impl FnOnce(&mut Vec<T>))
    where
        T: Clone,
    {
        let whole = self.len() == self.store.items.len();
        if !whole || std::rc::Rc::get_mut(&mut self.store).is_none() {
            let mut own = Vec::with_capacity(self.len() + more);
            own.extend_from_slice(self);
            self.store = std::rc::Rc::new(Storage::new(own));
            self.from = 0;
        }
        let store = std::rc::Rc::get_mut(&mut self.store).expect("the items are held once");
        change(&mut store.items);
        store.count();
        self.len = u32::try_from(store.items.len()).expect("fewer than 2^32 items");
    }

    /// Append `items`.
    pub fn extend_from_slice(&mut self, items: &[T])
    where
        T: Clone,
    {
        self.edit(items.len(), |own| own.extend_from_slice(items));
    }

    /// Replace item `index`, which must exist.
    pub fn set(&mut self, index: usize, item: T)
    where
        T: Clone,
    {
        self.edit(0, |own| own[index] = item);
    }

    /// The items in reverse order, in the same class.
    pub fn reversed(mut self) -> Self
    where
        T: Clone,
    {
        self.edit(0, |own| own.reverse());
        self
    }

    /// Identity of the storage and the items shown of it.
    pub(crate) fn view(&self) -> (usize, u32, u32) {
        let addr = std::rc::Rc::as_ptr(&self.store) as *const () as usize;
        (addr, self.from, self.len)
    }

    /// Keeps the storage's address from being used again.
    pub(crate) fn guard(&self) -> std::rc::Weak<dyn std::any::Any>
    where
        T: 'static,
    {
        let weak: std::rc::Weak<Storage<T>> = std::rc::Rc::downgrade(&self.store);
        weak
    }

    /// Whether another holder can present this storage again.
    pub(crate) fn is_shared(&self) -> bool {
        std::rc::Rc::strong_count(&self.store) > 1
    }
}

/// Prints the items alone, as the plain vector did.
impl<T: std::fmt::Debug> std::fmt::Debug for PrimColl<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_bounded(self, f)
    }
}

/// Items printed for a collection in a `Debug` rendering. An error that names
/// a value must not cost what the value's items add up to: collections share
/// their storage, so a small tree can hold a value far larger than itself.
pub(crate) const DEBUG_ITEMS: usize = 32;

/// Items printed in all by one `Debug` rendering, through every level of
/// nesting.
pub(crate) const DEBUG_TOTAL_ITEMS: usize = 256;

thread_local! {
    /// Items the rendering in progress may still print; `None` outside one.
    static DEBUG_BUDGET: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// `items` as a list, cut after [`DEBUG_ITEMS`] (or where the rendering's
/// total runs out) with the collection's length.
pub(crate) fn fmt_bounded<T: std::fmt::Debug>(
    items: &[T],
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    let outermost = DEBUG_BUDGET.with(|b| b.get().is_none());
    if outermost {
        DEBUG_BUDGET.with(|b| b.set(Some(DEBUG_TOTAL_ITEMS)));
    }
    let mut list = f.debug_list();
    let mut printed = 0usize;
    for item in items.iter().take(DEBUG_ITEMS) {
        let left = DEBUG_BUDGET.with(|b| b.get().unwrap_or(0));
        if left == 0 {
            break;
        }
        DEBUG_BUDGET.with(|b| b.set(Some(left - 1)));
        list.entry(item);
        printed += 1;
    }
    if printed < items.len() {
        list.entry(&format_args!("... {} items", items.len()));
    }
    let result = list.finish();
    if outermost {
        DEBUG_BUDGET.with(|b| b.set(None));
    }
    result
}

/// One value printed as itself, or cut where the rendering's total runs out.
pub(crate) fn fmt_bounded_one<T: std::fmt::Debug>(
    item: &T,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    let left = DEBUG_BUDGET.with(|b| b.get());
    if left == Some(0) {
        return f.write_str("...");
    }
    DEBUG_BUDGET.with(|b| b.set(Some(left.unwrap_or(DEBUG_TOTAL_ITEMS) - 1)));
    let result = item.fmt(f);
    if left.is_none() {
        DEBUG_BUDGET.with(|b| b.set(None));
    }
    result
}

impl<T> From<Vec<T>> for PrimColl<T> {
    fn from(items: Vec<T>) -> Self {
        Self::new(items)
    }
}

impl<T: Clone> From<PrimColl<T>> for Vec<T> {
    fn from(c: PrimColl<T>) -> Self {
        c.into_vec()
    }
}

impl<T> Deref for PrimColl<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        let from = self.from as usize;
        &self.store.items[from..from + self.len as usize]
    }
}

impl<T: PartialEq> PartialEq for PrimColl<T> {
    fn eq(&self, other: &Self) -> bool {
        self.view() == other.view() || self[..] == other[..]
    }
}

impl<T: PartialEq> PartialEq<Vec<T>> for PrimColl<T> {
    fn eq(&self, other: &Vec<T>) -> bool {
        self[..] == other[..]
    }
}

impl<T: Clone> IntoIterator for PrimColl<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

impl<'a, T> IntoIterator for &'a PrimColl<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T> FromIterator<T> for PrimColl<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::new(iter.into_iter().collect())
    }
}

impl<T: PartialEq> PartialEq<PrimColl<T>> for Vec<T> {
    fn eq(&self, other: &PrimColl<T>) -> bool {
        self[..] == other[..]
    }
}

impl<T> AsRef<[T]> for PrimColl<T> {
    fn as_ref(&self) -> &[T] {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- happy path -----

    #[test]
    fn a_clone_shares_its_items_until_one_side_writes() {
        let original = PrimColl::new(vec![1u8, 2, 3]);
        let mut copy = original.clone();
        assert_eq!(original.view(), copy.view());
        copy.extend_from_slice(&[4]);
        copy.set(0, 9);
        assert_eq!(original, vec![1, 2, 3]);
        assert_eq!(copy, vec![9, 2, 3, 4]);
    }

    #[test]
    fn a_slice_shares_its_source_unless_it_is_short() {
        let source = PrimColl::generic((0..1000i64).collect());
        let slice = source.slice(100, 900).slice(50, 5000);
        assert_eq!(slice.view().0, source.view().0);
        assert_eq!(slice, (150..900i64).collect::<Vec<_>>());
        assert!(slice.is_generic());
        // Writing to the slice leaves the source alone.
        let mut written = slice.clone();
        written.set(0, -1);
        assert_eq!((written[0], slice[0], source[150]), (-1, 150, 150));
        assert_eq!(slice.clone().into_vec().len(), 750);

        let short = source.slice(10, 12);
        assert_ne!(short.view().0, source.view().0);
        assert_eq!(short, vec![10, 11]);
        assert!(source.slice(900, 100).is_empty());
        assert!(source.slice(2000, 3000).is_empty());
    }

    #[test]
    fn a_clone_keeps_its_class() {
        let generic = PrimColl::generic(vec![1u8]).clone();
        assert!(generic.is_generic());
        let specialised = PrimColl::specialised(vec![1i32]).clone();
        assert!(specialised.is_specialised());
    }

    #[test]
    fn debug_prints_a_short_collection_in_full() {
        assert_eq!(format!("{:?}", PrimColl::new(vec![1u8, 2, 3])), "[1, 2, 3]");
    }

    // ----- error paths -----

    #[test]
    fn debug_cuts_a_long_collection_and_states_its_length() {
        let text = format!("{:?}", PrimColl::new((0..1000i32).collect::<Vec<_>>()));
        assert!(text.ends_with("... 1000 items]"), "{text}");
        assert!(text.len() < 400, "{}", text.len());
    }

    #[test]
    fn debug_output_is_bounded_through_nesting() {
        // 40 collections of 40 collections of 40 items: 64,000 leaves.
        let leaf = PrimColl::new((0..40i32).collect::<Vec<_>>());
        let middle: Vec<PrimColl<i32>> = vec![leaf; 40];
        let outer: Vec<Vec<PrimColl<i32>>> = vec![middle; 40];
        struct Nested<'a>(&'a [Vec<PrimColl<i32>>]);
        impl std::fmt::Debug for Nested<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                struct Inner<'a>(&'a [PrimColl<i32>]);
                impl std::fmt::Debug for Inner<'_> {
                    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        fmt_bounded(self.0, f)
                    }
                }
                let rows: Vec<Inner<'_>> = self.0.iter().map(|row| Inner(row)).collect();
                fmt_bounded(&rows, f)
            }
        }
        let text = format!("{:?}", Nested(&outer));
        assert!(text.len() < 8 * DEBUG_TOTAL_ITEMS + 2_000, "{}", text.len());
        // The budget is released when the rendering ends.
        assert_eq!(format!("{:?}", PrimColl::new(vec![1u8, 2])), "[1, 2]");
    }
}
