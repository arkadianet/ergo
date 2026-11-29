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
    items: Vec<T>,
    generic: bool,
    specialised: bool,
}

impl<T> PrimColl<T> {
    /// Items in the specialised class, as most producers build them.
    pub fn new(items: Vec<T>) -> Self {
        Self {
            items,
            generic: false,
            specialised: false,
        }
    }

    /// Items of a wider primitive type in the specialised class, as `indices`
    /// builds its result. Collections of bytes and booleans are specialised
    /// unless marked generic.
    pub fn specialised(items: Vec<T>) -> Self {
        Self {
            items,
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
            items,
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
            items,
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

    pub fn into_vec(self) -> Vec<T> {
        self.items
    }
}

/// Prints the items alone, as the plain vector did.
impl<T: std::fmt::Debug> std::fmt::Debug for PrimColl<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.items.fmt(f)
    }
}

impl<T> From<Vec<T>> for PrimColl<T> {
    fn from(items: Vec<T>) -> Self {
        Self::new(items)
    }
}

impl<T> From<PrimColl<T>> for Vec<T> {
    fn from(c: PrimColl<T>) -> Self {
        c.items
    }
}

impl<T> Deref for PrimColl<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.items
    }
}

impl<T> DerefMut for PrimColl<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.items
    }
}

impl<T: PartialEq> PartialEq for PrimColl<T> {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
    }
}

impl<T: PartialEq> PartialEq<Vec<T>> for PrimColl<T> {
    fn eq(&self, other: &Vec<T>) -> bool {
        &self.items == other
    }
}

impl<T> IntoIterator for PrimColl<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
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
        self == &other.items
    }
}

impl<T> AsRef<[T]> for PrimColl<T> {
    fn as_ref(&self) -> &[T] {
        &self.items
    }
}
