//! Items of a tuple value, stored without the ones that carry no data.
//!
//! What such an item holds is known from its type alone. A tuple read from the
//! wire keeps its type's item list, shared by every value read at that type,
//! and stores the other items.

use std::fmt;

use super::SigmaValue;
use crate::sigma_type::{SigmaType, TypeList};

/// The items of a [`SigmaValue::Tuple`]. Build one from a `Vec<SigmaValue>`
/// with `into()`; reading gives the compact form. Both behave the same.
#[derive(Clone)]
pub struct TupleValues {
    /// The items in order, less those `types` says carry no data.
    items: Vec<SigmaValue>,
    /// The item types, set only where some items are left out.
    types: Option<TypeList>,
}

static UNIT: SigmaValue = SigmaValue::Unit;

impl TupleValues {
    /// The tuple of `types` whose items that carry data are `items`, one for
    /// each of [`TypeList::items_with_data`].
    pub fn compact(types: &TypeList, items: Vec<SigmaValue>) -> Self {
        assert_eq!(items.len(), types.items_with_data().len());
        Self {
            items,
            types: Some(types.clone()),
        }
    }

    /// The value of an item type that carries no data.
    pub(crate) fn dataless(tpe: &SigmaType) -> SigmaValue {
        match tpe {
            SigmaType::STuple(types) if types.has_dataless_items() => {
                SigmaValue::Tuple(Self::compact(types, Vec::new()))
            }
            SigmaType::STuple(_) => SigmaValue::Tuple(Vec::new().into()),
            _ => SigmaValue::Unit,
        }
    }

    /// Number of items.
    pub fn len(&self) -> usize {
        self.types.as_ref().map_or(self.items.len(), |t| t.len())
    }

    /// Whether the tuple has no items.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The items that carry data, with their positions left out. Enough for a
    /// search for something only such an item can hold.
    pub fn with_data(&self) -> &[SigmaValue] {
        &self.items
    }

    /// [`Self::with_data`], to change the items in place.
    pub fn with_data_mut(&mut self) -> &mut [SigmaValue] {
        &mut self.items
    }

    /// Item `i`.
    pub fn get(&self, i: usize) -> Option<&SigmaValue> {
        let Some(types) = &self.types else {
            return self.items.get(i);
        };
        let tpe = types.get(i)?;
        if tpe.carries_no_data() {
            return Some(dataless_item(types, i));
        }
        let position = types.items_with_data().binary_search(&(i as u32)).ok()?;
        self.items.get(position)
    }

    /// The items in order.
    pub fn iter(&self) -> TupleIter<'_> {
        TupleIter {
            tuple: self,
            next: 0,
            stored: 0,
        }
    }

    /// Where the tuple leaves out items without data and was read at the item
    /// types `types`: the types of the items it stores, with those items.
    pub fn stored_at<'a>(
        &'a self,
        types: &'a TypeList,
    ) -> Option<impl Iterator<Item = (&'a SigmaType, &'a SigmaValue)>> {
        let own = self.types.as_ref()?;
        (own == types).then(|| {
            types
                .items_with_data()
                .iter()
                .map(|i| &types[*i as usize])
                .zip(&self.items)
        })
    }

    /// The item types, where items without data are left out.
    pub fn compact_types(&self) -> Option<&TypeList> {
        self.types.as_ref()
    }

    /// How many items without data are left out here, those nested in them
    /// included.
    pub(crate) fn left_out(&self) -> u64 {
        let Some(types) = &self.types else {
            return 0;
        };
        let kept = types.items_with_data().iter().fold(0u64, |sum, i| {
            sum.saturating_add(types[*i as usize].written_size())
        });
        types.written_size().saturating_sub(kept)
    }

    /// The items as a vector, items without data included.
    pub fn into_vec(self) -> Vec<SigmaValue> {
        if self.types.is_none() {
            return self.items;
        }
        self.iter().cloned().collect()
    }

    /// Bytes allocated for the stored items themselves.
    pub fn allocated(&self) -> usize {
        self.items
            .capacity()
            .saturating_mul(std::mem::size_of::<SigmaValue>())
    }
}

/// Item `i` of `types`, which carries no data.
fn dataless_item(types: &TypeList, i: usize) -> &SigmaValue {
    match &types[i] {
        SigmaType::STuple(_) => &types.dataless_values()[i],
        _ => &UNIT,
    }
}

/// The items of a tuple in order.
pub struct TupleIter<'a> {
    tuple: &'a TupleValues,
    next: usize,
    stored: usize,
}

impl<'a> Iterator for TupleIter<'a> {
    type Item = &'a SigmaValue;

    fn next(&mut self) -> Option<&'a SigmaValue> {
        let i = self.next;
        if i >= self.tuple.len() {
            return None;
        }
        self.next += 1;
        if let Some(types) = &self.tuple.types {
            if types[i].carries_no_data() {
                return Some(dataless_item(types, i));
            }
        }
        self.stored += 1;
        self.tuple.items.get(self.stored - 1)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.tuple.len() - self.next;
        (left, Some(left))
    }
}

impl ExactSizeIterator for TupleIter<'_> {}

impl<'a> IntoIterator for &'a TupleValues {
    type Item = &'a SigmaValue;
    type IntoIter = TupleIter<'a>;
    fn into_iter(self) -> TupleIter<'a> {
        self.iter()
    }
}

impl From<Vec<SigmaValue>> for TupleValues {
    fn from(items: Vec<SigmaValue>) -> Self {
        Self { items, types: None }
    }
}

impl FromIterator<SigmaValue> for TupleValues {
    fn from_iter<I: IntoIterator<Item = SigmaValue>>(iter: I) -> Self {
        iter.into_iter().collect::<Vec<_>>().into()
    }
}

impl PartialEq for TupleValues {
    fn eq(&self, other: &Self) -> bool {
        match (&self.types, &other.types) {
            (None, None) => self.items == other.items,
            (Some(a), Some(b)) if a == b => self.items == other.items,
            _ => self.len() == other.len() && self.iter().eq(other.iter()),
        }
    }
}

/// Items printed for a tuple before it is cut short.
const DEBUG_ITEMS: usize = 32;

impl fmt::Debug for TupleValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        list.entries(self.iter().take(DEBUG_ITEMS));
        if self.len() > DEBUG_ITEMS {
            list.entry(&format_args!("... {} items", self.len()));
        }
        list.finish()
    }
}
