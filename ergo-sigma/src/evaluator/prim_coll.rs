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

use std::ops::{Deref, DerefMut};

/// Items of a primitive-element collection; `generic` marks the reference's
/// generic collection class. Equality compares the items only.
#[derive(Clone, Default)]
pub struct PrimColl<T> {
    /// Shared, so a clone costs a reference count and a collection held by
    /// many others is stored once. A write through `DerefMut` copies the
    /// items first when they are shared.
    items: std::rc::Rc<Vec<T>>,
    generic: bool,
    specialised: bool,
}

impl<T> PrimColl<T> {
    /// Items in the specialised class, as most producers build them.
    pub fn new(items: Vec<T>) -> Self {
        Self {
            items: std::rc::Rc::new(items),
            generic: false,
            specialised: false,
        }
    }

    /// Items of a wider primitive type in the specialised class, as `indices`
    /// builds its result. Collections of bytes and booleans are specialised
    /// unless marked generic.
    pub fn specialised(items: Vec<T>) -> Self {
        Self {
            items: std::rc::Rc::new(items),
            generic: false,
            specialised: true,
        }
    }

    /// Whether these items were built by [`Self::specialised`].
    pub fn is_specialised(&self) -> bool {
        self.specialised
    }

    /// Items in the generic class, as a collection built at an abstract
    /// element type holds them.
    pub fn generic(items: Vec<T>) -> Self {
        Self {
            items: std::rc::Rc::new(items),
            generic: true,
            specialised: false,
        }
    }

    /// Whether the reference holds these items in its generic class.
    pub fn is_generic(&self) -> bool {
        self.generic
    }

    /// The same class with other items, for operations that keep it
    /// (`slice`).
    pub fn with_items(&self, items: Vec<T>) -> Self {
        Self {
            items: std::rc::Rc::new(items),
            generic: self.generic,
            specialised: self.specialised,
        }
    }

    /// `other`'s items in this collection's class.
    pub fn in_class_of<U>(other: PrimColl<T>, class: &PrimColl<U>) -> Self {
        Self {
            items: other.items,
            generic: class.generic,
            specialised: class.specialised,
        }
    }

    pub fn into_vec(self) -> Vec<T>
    where
        T: Clone,
    {
        std::rc::Rc::try_unwrap(self.items).unwrap_or_else(|shared| (*shared).clone())
    }
}

/// Prints the items alone, as the plain vector did.
impl<T: std::fmt::Debug> std::fmt::Debug for PrimColl<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_bounded(&self.items, f)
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
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.items
    }
}

impl<T: Clone> DerefMut for PrimColl<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        std::rc::Rc::make_mut(&mut self.items)
    }
}

impl<T: PartialEq> PartialEq for PrimColl<T> {
    fn eq(&self, other: &Self) -> bool {
        std::rc::Rc::ptr_eq(&self.items, &other.items) || *self.items == *other.items
    }
}

impl<T: PartialEq> PartialEq<Vec<T>> for PrimColl<T> {
    fn eq(&self, other: &Vec<T>) -> bool {
        &*self.items == other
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
        self.items.iter()
    }
}

impl<T> FromIterator<T> for PrimColl<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::new(iter.into_iter().collect())
    }
}

impl<T: PartialEq> PartialEq<PrimColl<T>> for Vec<T> {
    fn eq(&self, other: &PrimColl<T>) -> bool {
        self == &*other.items
    }
}

impl<T> AsRef<[T]> for PrimColl<T> {
    fn as_ref(&self) -> &[T] {
        &self.items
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
        assert!(std::rc::Rc::ptr_eq(&original.items, &copy.items));
        copy.push(4);
        assert_eq!(*original, vec![1, 2, 3]);
        assert_eq!(*copy, vec![1, 2, 3, 4]);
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
