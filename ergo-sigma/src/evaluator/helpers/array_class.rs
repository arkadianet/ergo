//! The arrays the reference holds a collection in, and which other collection
//! an operation on them takes.
//!
//! A collection is one array of its item type's class (`CollOverArray`), or for
//! pairs two collections, one per side (`PairOfCols`). A side of pairs is held
//! in two collections again, so an operation goes down side by side and casts
//! or copies only where it meets an array.
//! <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/core/shared/src/main/scala/sigma/data/CollsOverArrays.scala>

use ergo_ser::sigma_type::{SigmaType, TypeList};
use ergo_ser::sigma_value::{pairs_nest_deeper_than, MAX_PAIR_DEPTH};

use super::{coll_elem_type, strict_class, StrictClass};
use crate::evaluator::types::{EvalError, Value};

/// Refuse a collection an operation has built where its pairs nest deeper than
/// the reference builds any. Pairs in one array count as no level, whatever
/// their type; they are split when a new collection is built of them.
///
/// Every collection an operation starts from has passed this check or the
/// reader's, so what is looked at is small: seven levels of two sides at most.
pub(crate) fn check_pair_depth(built: &Value) -> Result<(), EvalError> {
    fn deeper_than(value: &Value, levels: usize) -> bool {
        let (elem, columns) = match value {
            Value::CollGeneric(items, elem) if !items.is_one_array() => (elem, items.columns()),
            Value::CollLegacyPair(_, elem, Some(columns)) => (elem, Some((&columns.0, &columns.1))),
            _ => return false,
        };
        let Some((left, right)) = columns else {
            return pairs_nest_deeper_than(elem, levels);
        };
        levels == 0
            || [left, right]
                .iter()
                .any(|side| deeper_than(side, levels - 1))
    }
    if deeper_than(built, MAX_PAIR_DEPTH) {
        return Err(pairs_nest_too_deeply());
    }
    Ok(())
}

/// [`check_pair_depth`] for a collection built of an array of items of `elem`.
pub(crate) fn check_item_pair_depth(elem: &SigmaType) -> Result<(), EvalError> {
    if pairs_nest_deeper_than(elem, MAX_PAIR_DEPTH) {
        return Err(pairs_nest_too_deeply());
    }
    Ok(())
}

fn pairs_nest_too_deeply() -> EvalError {
    EvalError::RuntimeException("collection of pairs nested too deeply")
}

/// What is done with the arrays of the two collections.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArrayUse {
    /// `startsWith` and `endsWith`.
    Compare,
    /// `patch`. The items themselves are checked where they are stored.
    Patch,
    /// `append`. An empty receiver gives back the argument as it is.
    Append {
        receiver_empty: bool,
        arg_empty: bool,
    },
}

/// A collection, or one side of a collection of pairs of which only the type it
/// was built at is known.
#[derive(Clone)]
enum Held<'a> {
    Value(&'a Value),
    At(SigmaType),
}

enum Arrays<'a> {
    /// Two collections, one per side.
    Sides(Held<'a>, Held<'a>),
    /// One array of pairs, built at these types.
    OfPairs(TypeList),
    /// One array of another item type. A specialised one casts the other array
    /// to its own class.
    Of(SigmaType, Option<StrictClass>),
}

impl<'a> Held<'a> {
    fn arrays(&self) -> Option<Arrays<'a>> {
        let sides_at = |types: &TypeList| {
            Arrays::Sides(Held::At(types[0].clone()), Held::At(types[1].clone()))
        };
        let value = match self {
            Held::At(SigmaType::STuple(types)) if types.len() == 2 => return Some(sides_at(types)),
            Held::At(tpe) => return Some(Arrays::Of(tpe.clone(), None)),
            Held::Value(value) => *value,
        };
        let elem = coll_elem_type(value)?;
        let SigmaType::STuple(types) = &elem else {
            return Some(Arrays::Of(elem, strict_class(value)));
        };
        if types.len() != 2 {
            return Some(Arrays::Of(elem, None));
        }
        Some(match value {
            Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => {
                match (items.declared_pair(), items.columns()) {
                    (Some(SigmaType::STuple(declared)), _) => Arrays::OfPairs(declared.clone()),
                    _ if items.is_one_array() => Arrays::OfPairs(types.clone()),
                    (_, Some((left, right))) => {
                        Arrays::Sides(Held::Value(left), Held::Value(right))
                    }
                    _ => sides_at(types),
                }
            }
            // `SBox.tokens` is one array.
            _ => Arrays::OfPairs(types.clone()),
        })
    }
}

/// The side, from the outermost pair inwards, at which `how` fails for the
/// class of an array of `arg`, whatever its items: the first such side in the
/// order the reference goes through them. `None` where every array fits.
///
/// Fails for a receiver of pairs where `arg` holds no pairs on that side, an
/// empty one included: its item type is split. Fails as well where a side of
/// `arg` that is split could not be built ([`check_pair_depth`]).
pub(crate) fn first_misfit(receiver: &Value, arg: &Value, how: ArrayUse) -> Option<Vec<usize>> {
    let mut waiting = vec![(Held::Value(receiver), Held::Value(arg), Vec::new())];
    while let Some((receiver, arg, path)) = waiting.pop() {
        let (Some(to), Some(from)) = (receiver.arrays(), arg.arrays()) else {
            continue;
        };
        let (left, right) = match to {
            Arrays::Sides(left, right) => (left, right),
            to => {
                if !array_fits(&to, &from, how) {
                    return Some(path);
                }
                continue;
            }
        };
        let (arg_left, arg_right) = match (from, how) {
            (Arrays::Sides(left, right), _) => (left, right),
            // Whole pairs are compared, with the items of any array of objects.
            (Arrays::OfPairs(_), ArrayUse::Compare) => continue,
            (Arrays::Of(elem, _), ArrayUse::Compare) if !is_primitive(&elem) => continue,
            // `unzip` builds the sides at the types the array was built at.
            (Arrays::OfPairs(types), _) => {
                if types
                    .iter()
                    .any(|t| pairs_nest_deeper_than(t, MAX_PAIR_DEPTH))
                {
                    return Some(path);
                }
                (Held::At(types[0].clone()), Held::At(types[1].clone()))
            }
            (Arrays::Of(..), _) => return Some(path),
        };
        let side = |i: usize| path.iter().copied().chain([i]).collect::<Vec<_>>();
        // The left side is taken from the list first.
        waiting.push((right, arg_right, side(1)));
        waiting.push((left, arg_left, side(0)));
    }
    None
}

fn is_primitive(tpe: &SigmaType) -> bool {
    matches!(
        tpe,
        SigmaType::SBoolean
            | SigmaType::SByte
            | SigmaType::SShort
            | SigmaType::SInt
            | SigmaType::SLong
    )
}

/// The JVM class of an object of type `t`.
#[derive(PartialEq, Eq)]
enum ItemClass<'a> {
    Coll,
    Option,
    Pair,
    Function,
    Other(&'a SigmaType),
}

fn item_class(t: &SigmaType) -> ItemClass<'_> {
    match t {
        SigmaType::STuple(items) if items.len() == 2 => ItemClass::Pair,
        // A tuple of other than two items is a collection too.
        SigmaType::SColl(_) | SigmaType::STuple(_) => ItemClass::Coll,
        SigmaType::SOption(_) => ItemClass::Option,
        SigmaType::SFunc { .. } => ItemClass::Function,
        other => ItemClass::Other(other),
    }
}

/// Whether the one array `to` takes the array of `from`.
fn array_fits(to: &Arrays<'_>, from: &Arrays<'_>, how: ArrayUse) -> bool {
    let from_elem = match from {
        Arrays::Of(elem, _) => Some(elem),
        // The array of both sides together is one of pairs.
        Arrays::OfPairs(_) | Arrays::Sides(..) => None,
    };
    let from_primitive = from_elem.filter(|elem| is_primitive(elem));
    match (how, to) {
        (ArrayUse::Compare | ArrayUse::Patch, Arrays::Of(_, Some(class))) => {
            from_elem.is_some() && from_elem == class.item_type()
        }
        (ArrayUse::Compare | ArrayUse::Patch, _) => true,
        (
            ArrayUse::Append {
                receiver_empty: true,
                ..
            },
            _,
        ) => true,
        // `System.arraycopy` between a primitive array and another needs the
        // same class, whatever the lengths; into an array of objects it checks
        // each item it copies.
        (ArrayUse::Append { .. }, Arrays::Of(elem, _)) if is_primitive(elem) => {
            from_primitive == Some(elem)
        }
        (ArrayUse::Append { arg_empty, .. }, to) => {
            let from_class = from_elem.map_or(ItemClass::Pair, item_class);
            from_primitive.is_none()
                && (arg_empty
                    || match to {
                        Arrays::Of(SigmaType::SAny, _) => true,
                        Arrays::Of(elem, _) => item_class(elem) == from_class,
                        _ => from_class == ItemClass::Pair,
                    })
        }
    }
}
