//! Runtime values already built from stored ones during an evaluation.
//!
//! The reference materializes a constant, a context variable, a register or a
//! box's bytes once and hands out the same object at every read. The values built here are kept for one evaluation (the
//! [`super::static_types::Scope`] at its root) and shared by every read.
//!
//! A value is found by the address of what it was built from. The context, the
//! constants and the evaluated tree are borrowed, unmoved, for the whole
//! evaluation. A box a script built itself can go away earlier, so it keeps
//! its own values ([`InlineBox`]).

use std::cell::RefCell;
use std::collections::HashMap;

use ergo_ser::sigma_value::SigmaValue;

use super::types::{EvalBox, EvalError, Value};

/// What was read from the storage at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

type Built = HashMap<(usize, Slot), Value>;

/// A collection by its storage and the items shown of it.
type View = (usize, u32, u32);

/// Collections kept as lists at most.
const MAX_LISTED: usize = 1 << 10;

thread_local! {
    /// Values of the evaluation in progress; `None` outside one.
    static BUILT: RefCell<Option<Built>> = const { RefCell::new(None) };
    /// Collections and their items as a list, during an evaluation. An entry
    /// holds the collection, so its address names no other.
    static LISTED: RefCell<HashMap<View, (Value, Value)>> = RefCell::default();
}

/// Start keeping values.
pub(super) fn begin() {
    BUILT.with(|b| *b.borrow_mut() = Some(Built::new()));
    super::helpers::keep_templates(true);
    super::cost::keep_proof_trees(true);
}

/// Drop the values kept.
pub(super) fn end() {
    // Dropping a value can run other code; do it outside the borrow.
    let built = BUILT.with(|b| b.borrow_mut().take());
    drop(built);
    drop(LISTED.with(|l| std::mem::take(&mut *l.borrow_mut())));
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
    let known = BUILT.with(|b| {
        b.borrow()
            .as_ref()
            .and_then(|built| built.get(&key).cloned())
    });
    if let Some(value) = known {
        return Ok(value);
    }
    let value = build()?;
    BUILT.with(|b| {
        if let Some(built) = b.borrow_mut().as_mut() {
            built.insert(key, value.clone());
        }
    });
    Ok(value)
}

/// The list of the items of `coll`, whose `view` this is, built by `build` at
/// the first use.
pub(crate) fn listed(coll: &Value, view: View, build: impl FnOnce() -> Value) -> Value {
    let known = LISTED.with(|l| l.borrow().get(&view).map(|(_, list)| list.clone()));
    if let Some(list) = known {
        return list;
    }
    let list = build();
    if BUILT.with(|b| b.borrow().is_some()) {
        let entry = (coll.clone(), list.clone());
        let full = LISTED.with(|l| {
            let mut l = l.borrow_mut();
            let full = (l.len() >= MAX_LISTED).then(|| std::mem::take(&mut *l));
            l.insert(view, entry);
            full
        });
        drop(full);
    }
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
    built: RefCell<Built>,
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
