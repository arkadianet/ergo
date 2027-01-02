//! Runtime values already built from stored ones during an evaluation.
//!
//! The reference materializes a constant, a context variable, a register or a
//! box's bytes once and hands out the same object at every read. The values
//! built here are shared for one evaluation (the [`super::static_types::Scope`]
//! at its root).
//!
//! A value is found by the address of what it was built from. The context, the
//! constants and the evaluated tree are borrowed, unmoved, for the whole
//! evaluation. A box a script built itself can go away earlier, so it keeps
//! its own values ([`InlineBox`]).

use std::cell::RefCell;
use std::collections::HashMap;

use ergo_ser::sigma_value::SigmaValue;

use super::cache::AddressMap;
use super::types::{EvalBox, EvalError, Value};

/// What was read from the storage at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(crate) enum Slot {
    /// A stored value itself: a constant, a variable or a register.
    Stored,
    /// `Box.propositionBytes`, and as the register `R1`.
    PropositionBytes,
    PropositionBytesRegister,
    Bytes,
    BytesWithoutRef,
    Tokens,
    /// `CONTEXT.headers`.
    Headers,
}

type Built = AddressMap<(usize, Slot), Value>;

/// A collection by its storage and the items shown of it.
type View = (usize, u32, u32);

/// Collections kept as lists at most.
const MAX_LISTED: usize = 1 << 10;

/// The maps may keep small bucket arrays between evaluations, never keys or
/// values. Limit both retained space per worker and the cost of clearing them
/// after a much smaller script.
const REUSE_CAPACITY: usize = 128;

#[derive(Default)]
struct Cache {
    built: Built,
    /// An entry holds the collection, so its address names no other.
    listed: AddressMap<View, (Value, Value)>,
    active: bool,
}

thread_local! {
    static CACHE: RefCell<Cache> = RefCell::default();
}

/// Start keeping values.
pub(super) fn begin() {
    CACHE.with(|c| c.borrow_mut().active = true);
    super::helpers::keep_templates(true);
    super::cost::keep_proof_trees(true);
}

/// Drop the values kept.
pub(super) fn end() {
    // Dropping a value can run other code. Leave an inactive, empty cache in
    // its place and release all references outside the borrow.
    CACHE.with(|c| {
        let mut cache = c.take();
        cache.active = false;
        if cache.built.capacity() > REUSE_CAPACITY {
            cache.built = Built::default();
        } else {
            cache.built.clear();
        }
        if cache.listed.capacity() > REUSE_CAPACITY {
            cache.listed = AddressMap::default();
        } else {
            cache.listed.clear();
        }
        c.replace(cache);
    });
    super::helpers::keep_templates(false);
    super::cost::keep_proof_trees(false);
}

/// The value read from `source` at `slot`, built by `build` at the first read.
pub(crate) fn once<T: ?Sized>(
    source: &T,
    slot: Slot,
    build: impl FnOnce() -> Result<Value, EvalError>,
) -> Result<Value, EvalError> {
    let key = (source as *const T as *const () as usize, slot);
    let known = CACHE.with(|c| c.borrow().built.get(&key).cloned());
    if let Some(value) = known {
        return Ok(value);
    }
    let value = build()?;
    CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        if cache.active {
            cache.built.insert(key, value.clone());
        }
    });
    Ok(value)
}

/// The list of the items of `coll`, whose `view` this is, built by `build` at
/// the first use.
pub(crate) fn listed(coll: &Value, view: View, build: impl FnOnce() -> Value) -> Value {
    let known = CACHE.with(|c| c.borrow().listed.get(&view).map(|(_, list)| list.clone()));
    if let Some(list) = known {
        return list;
    }
    let list = build();
    let full = CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        if !cache.active {
            return None;
        }
        let listed = &mut cache.listed;
        let full = (listed.len() >= MAX_LISTED).then(|| std::mem::take(listed));
        listed.insert(view, (coll.clone(), list.clone()));
        full
    });
    drop(full);
    list
}

/// [`once`] for a stored value. One without storage of its own is built each
/// time, which costs less than finding it.
pub(crate) fn stored(
    source: &SigmaValue,
    build: impl FnOnce() -> Result<Value, EvalError>,
) -> Result<Value, EvalError> {
    match source {
        SigmaValue::Unit
        | SigmaValue::Boolean(_)
        | SigmaValue::Byte(_)
        | SigmaValue::Short(_)
        | SigmaValue::Int(_)
        | SigmaValue::Long(_)
        | SigmaValue::BigInt(_) => build(),
        _ => once(source, Slot::Stored, build),
    }
}

/// [`once`] for a value read from the box `b`, which `box_value` resolves to.
/// `source` is what the box stores it as.
pub(crate) fn of_box<T: ?Sized>(
    box_value: &Value,
    source: &T,
    slot: Slot,
    build: impl FnOnce() -> Result<Value, EvalError>,
) -> Result<Value, EvalError> {
    let Value::InlineBox(own) = box_value else {
        return once(source, slot, build);
    };
    let key = (source as *const T as *const () as usize, slot);
    if let Some(value) = own.built.borrow().get(&key) {
        return Ok(value.clone());
    }
    let value = build()?;
    own.built.borrow_mut().insert(key, value.clone());
    Ok(value)
}

/// A box value built during evaluation, with the values already read from it.
#[derive(Debug)]
pub struct InlineBox {
    data: EvalBox,
    built: RefCell<HashMap<(usize, Slot), Value>>,
}

/// Bytes counted for a box value (see `crate::policy`), about what it holds.
fn box_bytes(data: &EvalBox) -> i64 {
    let bytes = std::mem::size_of::<InlineBox>() + data.script_bytes.len() + data.raw_bytes.len();
    bytes as i64
}

impl From<EvalBox> for InlineBox {
    fn from(data: EvalBox) -> Self {
        crate::policy::hold(box_bytes(&data));
        Self {
            data,
            built: RefCell::default(),
        }
    }
}

impl Drop for InlineBox {
    fn drop(&mut self) {
        crate::policy::hold(-box_bytes(&self.data));
    }
}

impl From<EvalBox> for Value {
    fn from(data: EvalBox) -> Self {
        Value::InlineBox(std::rc::Rc::new(data.into()))
    }
}

impl std::ops::Deref for InlineBox {
    type Target = EvalBox;
    fn deref(&self) -> &EvalBox {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes() -> Result<Value, EvalError> {
        Ok(Value::CollBytes(vec![7; 100].into()))
    }

    fn storage(v: &Value) -> (usize, u32, u32) {
        match v {
            Value::CollBytes(b) => b.view(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_value_is_built_once_per_evaluation() {
        let source = SigmaValue::Str("source".into());
        begin();
        let first = stored(&source, bytes).unwrap();
        let second = stored(&source, || panic!("already built")).unwrap();
        assert_eq!(storage(&first), storage(&second));
        end();
        // Outside an evaluation nothing is kept.
        let third = stored(&source, bytes).unwrap();
        let fourth = stored(&source, bytes).unwrap();
        assert_ne!(storage(&third), storage(&fourth));
    }

    #[test]
    fn only_empty_buckets_survive_the_outer_scope() {
        use crate::evaluator::static_types::Scope;

        let source = SigmaValue::Str("shared address".into());
        let before = crate::policy::live_bytes();
        let capacity = CACHE.with(|cache| {
            let _scope = Scope::enter();
            let first = stored(&source, bytes).unwrap();
            let view = storage(&first);
            let _ = listed(&first, view, || Value::Int(1));
            {
                let _nested = Scope::enter();
                assert_eq!(listed(&first, view, || panic!()), Value::Int(1));
            }
            assert_eq!(storage(&stored(&source, || panic!()).unwrap()), view);
            let cache = cache.borrow();
            (cache.built.capacity(), cache.listed.capacity())
        });
        assert_eq!(crate::policy::live_bytes(), before);
        CACHE.with(|cache| {
            let cache = cache.borrow();
            assert!(!cache.active && cache.built.is_empty() && cache.listed.is_empty());
            assert_eq!((cache.built.capacity(), cache.listed.capacity()), capacity);
        });
        let _scope = Scope::enter();
        assert_eq!(
            stored(&source, || Ok(Value::Int(2))).unwrap(),
            Value::Int(2)
        );
    }

    #[test]
    fn large_caches_are_released() {
        let sources = vec![0u8; MAX_LISTED + 1];
        begin();
        for (i, source) in sources.iter().enumerate() {
            let v = once(source, Slot::Stored, || Ok(Value::Int(i as i32))).unwrap();
            listed(&v, (i, 0, 1), || v.clone());
        }
        // Reaching MAX_LISTED evicts the old lists even within this evaluation.
        assert_eq!(listed(&Value::Unit, (0, 0, 1), || Value::Unit), Value::Unit);
        for i in 1..=REUSE_CAPACITY {
            listed(&Value::Unit, (i, 0, 1), || Value::Unit);
        }
        end();
        CACHE.with(|c| {
            assert_eq!(c.borrow().built.capacity(), 0);
            assert_eq!(c.borrow().listed.capacity(), 0);
        });
    }

    #[test]
    fn a_failure_is_not_kept() {
        let source = SigmaValue::Str("source".into());
        begin();
        assert!(stored(&source, || Err(EvalError::RuntimeException("no"))).is_err());
        assert!(stored(&source, bytes).is_ok());
        end();
    }

    #[test]
    fn a_box_built_by_a_script_keeps_its_own_values() {
        let b = Value::from(EvalBox::simple(1, vec![1; 100]));
        let Value::InlineBox(data) = &b else {
            unreachable!()
        };
        let read = || {
            of_box(&b, &data.script_bytes, Slot::PropositionBytes, || {
                Ok(Value::CollBytes(data.script_bytes.clone().into()))
            })
            .unwrap()
        };
        assert_eq!(storage(&read()), storage(&read()));
    }
}
