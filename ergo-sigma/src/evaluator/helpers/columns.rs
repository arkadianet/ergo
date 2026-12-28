//! Collections of pairs kept in two columns through the operations that build
//! a new collection.
//!
//! The reference holds most collections of pairs as a column per side
//! (`PairOfCols`) and appends, reverses, filters and patches them column by
//! column. These functions build the
//! same items in columns ([`CollItems::packed`]); they return `None` where the
//! items do not fit typed columns, and the caller then builds a list of pairs.
//! Equal columns are built once and shared. Columns nest a few levels at most
//! ([`super::check_pair_depth`]), so they are gone through by recursion.
//!
//! Lists of any other items go through the same functions, which then never
//! return `None` ([`CollItems::gathered`]).

use std::collections::HashMap;

use super::*;
use crate::evaluator::types::*;

type View = (usize, u32, u32);

/// Columns already built, by the storage they were built from. An entry holds
/// that storage: some of it is a short slice's own copy, and the address of
/// one that went away would soon name another.
type Built = HashMap<Vec<View>, (Vec<Value>, Value)>;

fn view(v: &Value) -> Option<View> {
    Some(match v {
        Value::CollBytes(v) => v.view(),
        Value::CollBool(v) => v.view(),
        Value::CollShort(v) => v.view(),
        Value::CollInt(v) => v.view(),
        Value::CollLong(v) => v.view(),
        Value::CollSigmaProp(v) => v.view(),
        Value::CollBox(v) => v.view(),
        Value::CollGeneric(v, _) => v.view(),
        _ => return None,
    })
}

/// The items of `parts`, collections of pairs of which at least one is held
/// in columns, one part after the other.
pub(crate) fn concat_pairs(parts: &[&CollItems]) -> Option<CollItems> {
    concat_items(parts, &mut Built::new())
}

fn concat_items(parts: &[&CollItems], built: &mut Built) -> Option<CollItems> {
    let parts: Vec<&CollItems> = match parts.iter().any(|p| !p.is_empty()) {
        true => parts.iter().copied().filter(|p| !p.is_empty()).collect(),
        false => parts.iter().copied().take(1).collect(),
    };
    let Some((shape_left, shape_right, _)) = parts.iter().find_map(|p| p.stored_columns()) else {
        return Some(CollItems::gathered(&parts, None));
    };
    let mut lefts = Vec::with_capacity(parts.len());
    let mut rights = Vec::with_capacity(parts.len());
    for part in &parts {
        let (left, right) = match part.stored_columns() {
            Some((left, right, from)) => {
                let until = from + part.len();
                (
                    fast_slice(left, from, until)?,
                    fast_slice(right, from, until)?,
                )
            }
            None => {
                let (left, right) = unzip(part.each())?;
                (pack(left, shape_left)?, pack(right, shape_right)?)
            }
        };
        lefts.push(left);
        rights.push(right);
    }
    let len = parts.iter().map(|p| p.len()).sum();
    let left = concat(&lefts, built)?;
    let right = concat(&rights, built)?;
    Some(CollItems::packed(left, right, len))
}

/// The sides of a list of pairs.
fn unzip<V: std::borrow::Borrow<Value>>(
    items: impl Iterator<Item = V>,
) -> Option<(Vec<Value>, Vec<Value>)> {
    items
        .map(|item| match item.borrow() {
            Value::Tuple(pair) if pair.len() == 2 => Some((pair[0].clone(), pair[1].clone())),
            _ => None,
        })
        .collect()
}

/// `items` in the carrier of `shape`, if every item fits it.
fn pack(items: Vec<Value>, shape: &Value) -> Option<Value> {
    macro_rules! typed {
        ($carrier:ident, $pattern:pat => $item:expr) => {
            Some(Value::$carrier(
                items
                    .into_iter()
                    .map(|item| match item {
                        $pattern => Some($item),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?
                    .into(),
            ))
        };
    }
    match shape {
        Value::CollBytes(_) => typed!(CollBytes, Value::Byte(n) => n as u8),
        Value::CollBool(_) => typed!(CollBool, Value::Bool(b) => b),
        Value::CollShort(_) => typed!(CollShort, Value::Short(n) => n),
        Value::CollInt(_) => typed!(CollInt, Value::Int(n) => n),
        Value::CollLong(_) => typed!(CollLong, Value::Long(n) => n),
        Value::CollSigmaProp(_) => typed!(CollSigmaProp, Value::SigmaProp(p) => p),
        Value::CollGeneric(shape, elem) => {
            let len = items.len();
            let packed = match shape.stored_columns() {
                Some((shape_left, shape_right, _)) => {
                    let (left, right) = unzip(items.iter())?;
                    CollItems::packed(pack(left, shape_left)?, pack(right, shape_right)?, len)
                }
                None => items.into(),
            };
            Some(Value::CollGeneric(packed, elem.clone()))
        }
        _ => None,
    }
}

fn concat(parts: &[Value], built: &mut Built) -> Option<Value> {
    if let [only] = parts {
        return Some(only.clone());
    }
    let key: Vec<View> = parts.iter().map(view).collect::<Option<_>>()?;
    if let Some((_, known)) = built.get(&key) {
        return Some(known.clone());
    }
    macro_rules! typed {
        ($carrier:ident) => {{
            let parts: Vec<&[_]> = parts
                .iter()
                .map(|p| match p {
                    Value::$carrier(items) => Some(&items[..]),
                    _ => None,
                })
                .collect::<Option<_>>()?;
            Value::$carrier(parts.concat().into())
        }};
    }
    let sources = parts;
    let whole = match &parts[0] {
        Value::CollBytes(_) => typed!(CollBytes),
        Value::CollBool(_) => typed!(CollBool),
        Value::CollShort(_) => typed!(CollShort),
        Value::CollInt(_) => typed!(CollInt),
        Value::CollLong(_) => typed!(CollLong),
        Value::CollSigmaProp(_) => typed!(CollSigmaProp),
        shape @ (Value::CollGeneric(..) | Value::CollBox(_)) => {
            let parts: Vec<&CollItems> = parts
                .iter()
                .map(|p| match p {
                    Value::CollGeneric(items, _) | Value::CollBox(items) => Some(items),
                    _ => None,
                })
                .collect::<Option<_>>()?;
            let items = concat_items(&parts, built)?;
            match shape {
                Value::CollGeneric(_, elem) => Value::CollGeneric(items, elem.clone()),
                _ => Value::CollBox(items),
            }
        }
        _ => return None,
    };
    built.insert(key, (sources.to_vec(), whole.clone()));
    Some(whole)
}

/// The given rows, each below its length, of a collection held in columns, in
/// that order.
pub(crate) fn take_pairs(items: &CollItems, rows: &[u32]) -> Option<CollItems> {
    take_items(items, rows, &mut Built::new())
}

fn take_items(items: &CollItems, rows: &[u32], built: &mut Built) -> Option<CollItems> {
    let Some((left, right, from)) = items.stored_columns() else {
        return Some(CollItems::gathered(&[items], Some(rows)));
    };
    let until = from + items.len();
    let left = take(&fast_slice(left, from, until)?, rows, built)?;
    let right = take(&fast_slice(right, from, until)?, rows, built)?;
    Some(CollItems::packed(left, right, rows.len()))
}

fn take(column: &Value, rows: &[u32], built: &mut Built) -> Option<Value> {
    let key = vec![view(column)?];
    if let Some((_, known)) = built.get(&key) {
        return Some(known.clone());
    }
    macro_rules! typed {
        ($carrier:ident, $items:expr) => {
            Value::$carrier(
                rows.iter()
                    .map(|i| $items[*i as usize].clone())
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
    }
    let taken = match column {
        Value::CollBytes(v) => typed!(CollBytes, v),
        Value::CollBool(v) => typed!(CollBool, v),
        Value::CollShort(v) => typed!(CollShort, v),
        Value::CollInt(v) => typed!(CollInt, v),
        Value::CollLong(v) => typed!(CollLong, v),
        Value::CollSigmaProp(v) => typed!(CollSigmaProp, v),
        Value::CollBox(v) => Value::CollBox(take_items(v, rows, built)?),
        Value::CollGeneric(v, elem) => {
            Value::CollGeneric(take_items(v, rows, built)?, elem.clone())
        }
        _ => return None,
    };
    built.insert(key, (vec![column.clone()], taken.clone()));
    Some(taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- helpers -----

    fn longs(range: std::ops::Range<i64>) -> Value {
        Value::CollLong(range.collect())
    }

    fn zip(a: Value, b: Value) -> CollItems {
        let len = fast_len(&a).unwrap();
        CollItems::zip(a, b, len)
    }

    fn nested(items: CollItems) -> Value {
        let ty = value_to_sigma_type(&items.item(0).unwrap()).unwrap();
        Value::CollGeneric(items, ty.into())
    }

    fn list(items: &CollItems) -> CollItems {
        CollItems::new(items.each().collect())
    }

    // ----- happy path -----

    #[test]
    fn columns_give_the_items_a_list_of_pairs_gives() {
        let flat = zip(longs(0..50), Value::CollBytes((0..50u8).collect()));
        let deep = zip(nested(flat.clone()), nested(flat.clone()));
        for pairs in [flat, deep] {
            let (head, tail) = (pairs.slice(0, 20), pairs.slice(30, 50));
            for parts in [
                vec![&head, &tail],
                vec![&tail, &list(&head)],
                vec![&list(&head), &tail, &head],
            ] {
                let packed = concat_pairs(&parts).unwrap();
                let expected: Vec<Value> = parts.iter().flat_map(|p| p.each()).collect();
                assert_eq!(packed.each().collect::<Vec<_>>(), expected);
                assert_eq!(packed.to_vec(), expected);
                assert!(packed.stored_columns().is_some());
                // The reference's own columns are not these.
                assert!(packed.columns().is_none());
            }
            let rows: Vec<u32> = (0..20).rev().chain([3, 3]).collect();
            let taken = take_pairs(&tail, &rows).unwrap();
            let expected: Vec<Value> = rows
                .iter()
                .map(|i| tail.item(*i as usize).unwrap())
                .collect();
            assert_eq!(taken.each().collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn a_column_used_twice_is_built_once() {
        let mut pairs = zip(longs(0..100), longs(0..100));
        for _ in 0..6 {
            let side = nested_untyped(pairs);
            pairs = zip(side.clone(), side);
        }
        let twice = concat_pairs(&[&pairs, &pairs.slice(0, 50)]).unwrap();
        assert_eq!(twice.len(), 150);
        let rows: Vec<u32> = (0..150).rev().collect();
        assert_eq!(take_pairs(&twice, &rows).unwrap().len(), 150);
    }

    fn nested_untyped(items: CollItems) -> Value {
        Value::CollGeneric(items, ergo_ser::sigma_type::SigmaType::SAny.into())
    }

    #[test]
    fn short_columns_are_not_taken_for_one_another() {
        // Slices this short are copies that go away at once.
        let bools = Value::CollBool(vec![true, false, true].into());
        let bytes = Value::CollBytes(vec![7, 8, 9].into());
        let inner = zip(bools.clone(), bytes);
        let outer = zip(nested(inner), bools);
        for from in 0..3 {
            let part = outer.slice(from, 3);
            let expected: Vec<Value> = part.each().collect();
            let rows: Vec<u32> = (0..part.len() as u32).collect();
            let taken = take_pairs(&part, &rows).unwrap();
            assert_eq!(taken.each().collect::<Vec<_>>(), expected);
            let twice = concat_pairs(&[&part, &part]).unwrap();
            assert_eq!(twice.slice(0, part.len()).to_vec(), expected);
            assert_eq!(twice.slice(part.len(), twice.len()).to_vec(), expected);
        }
    }

    // ----- error paths -----

    #[test]
    fn items_of_another_shape_are_not_packed() {
        let pairs = zip(longs(0..3), longs(0..3));
        let other = CollItems::new(vec![Value::Tuple(Items::pair(
            Value::Int(1),
            Value::Long(2),
        ))]);
        assert!(concat_pairs(&[&pairs, &other]).is_none());
        let not_pairs = CollItems::new(vec![Value::Int(1)]);
        assert!(concat_pairs(&[&pairs, &not_pairs]).is_none());
    }

    // ----- lists -----

    /// The items a list shows, read each way there is.
    fn shown(items: &CollItems) -> Vec<Value> {
        let each: Vec<Value> = items.each().collect();
        let peeked: Vec<Value> = (0..items.len())
            .map(|i| items.peek(i).unwrap().into_owned())
            .collect();
        assert_eq!(each, peeked);
        assert_eq!(each, items.to_vec());
        assert_eq!(each, items.clone().into_vec());
        assert!(items.item(items.len()).is_none());
        each
    }

    #[test]
    fn lists_made_from_others_hold_the_same_items_and_facts() {
        // A fixed sequence of numbers to choose operations with.
        let mut state = 7u64;
        let mut pick = |n: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) as usize % n
        };
        let pair = |i: i64| Value::Tuple(vec![Value::Long(i), longs(0..i % 5)].into());
        let option = |i: i64| Value::Opt((i % 3 == 0).then(|| Value::Long(i).into()));
        let make: [&dyn Fn(i64) -> Value; 3] = [&|i| Value::Long(i), &pair, &option];
        let mut picked = 0;
        for item in make {
            // Each list next to the items it should show.
            let mut lists: Vec<(CollItems, Vec<Value>)> = [40i64, 3, 25]
                .into_iter()
                .enumerate()
                .map(|(k, n)| {
                    let items: Vec<Value> = (0..n).map(|i| item(i + 100 * k as i64)).collect();
                    (CollItems::new(items.clone()), items)
                })
                .collect();
            for _ in 0..200 {
                let (a, xs) = lists[pick(lists.len())].clone();
                let (b, ys) = lists[pick(lists.len())].clone();
                let made = match pick(4) {
                    0 => (concat_pairs(&[&a, &b]).unwrap(), [xs, ys].concat()),
                    1 if !xs.is_empty() => {
                        let rows: Vec<u32> = (0..pick(60)).map(|_| pick(xs.len()) as u32).collect();
                        let taken = rows.iter().map(|i| xs[*i as usize].clone()).collect();
                        (take_pairs(&a, &rows).unwrap(), taken)
                    }
                    2 if !xs.is_empty() => {
                        let i = pick(xs.len());
                        let mut written = xs.clone();
                        written[i] = item(-7);
                        (a.with_item(i, item(-7)), written)
                    }
                    _ => {
                        let from = pick(xs.len() + 1);
                        let until = from + pick(xs.len() - from + 1);
                        (a.slice(from, until), xs[from..until].to_vec())
                    }
                };
                assert_eq!(shown(&made.0), made.1);
                if made.0.len() == made.0.store().len() {
                    assert_eq!(made.0.summary(), CollItems::new(made.1.clone()).summary());
                }
                picked += usize::from(made.0.store().is_picked());
                if made.1.len() < 2_000 {
                    lists.push(made);
                }
                if lists.len() > 12 {
                    lists.remove(3 + pick(9));
                }
            }
        }
        assert!(picked > 100, "{picked}");
    }

    #[test]
    fn a_large_list_made_from_others_keeps_places() {
        let numbers = || CollItems::new((0..100).map(Value::Long).collect());
        let (a, b) = (numbers(), numbers());
        let joined = concat_pairs(&[&a, &b]).unwrap();
        assert!(joined.store().is_picked());
        assert!(a.clone().with_item(3, Value::Long(0)).store().is_picked());
        let rows: Vec<u32> = (0..100).rev().collect();
        assert!(take_pairs(&a, &rows).unwrap().store().is_picked());
        // A list nothing else holds is changed where it is.
        assert!(!numbers().with_item(3, Value::Long(0)).store().is_picked());
    }

    #[test]
    fn a_slice_of_a_list_shares_its_storage() {
        let items = || CollItems::new((0..100).map(Value::Long).collect());
        for list in [
            Value::CollBox(items()),
            Value::CollGeneric(items(), ergo_ser::sigma_type::SigmaType::SLong.into()),
        ] {
            let slice = fast_slice(&list, 10, 60).unwrap();
            let (Value::CollBox(all) | Value::CollGeneric(all, _)) = &list else {
                unreachable!()
            };
            let (Value::CollBox(part) | Value::CollGeneric(part, _)) = &slice else {
                unreachable!()
            };
            assert!(part.store().same(all.store()));
            assert_eq!(shown(part), all.to_vec()[10..60]);
        }
    }
}
