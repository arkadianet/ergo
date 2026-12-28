//! Shared, immutable parts of the compiler's types.
//!
//! The typer writes a type on every node. The reference compiler copies
//! references; the parts here are shared the same way.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use super::SType;

/// The one part of a collection, option or function range. Cloning shares it.
#[derive(Clone)]
pub struct TypePart(Arc<Shared<SType>>);

/// The parts of a tuple, a function's domain or a type application. Cloning
/// shares them.
#[derive(Clone)]
pub struct TypeParts(Arc<Shared<Vec<SType>>>);

struct Shared<T> {
    value: T,
    /// Types in it, written out at every place they occur. Saturates.
    size: u64,
    /// Whether a type variable or a type parameter occurs in it.
    variables: bool,
}

impl TypePart {
    /// Types in it, each counted at every place it occurs. Saturates.
    pub fn written_size(&self) -> u64 {
        self.0.size
    }

    pub(super) fn names_variables(&self) -> bool {
        self.0.variables
    }
}

impl TypeParts {
    /// Types in it, each counted at every place it occurs. Saturates.
    pub fn written_size(&self) -> u64 {
        self.0.size
    }

    pub(super) fn names_variables(&self) -> bool {
        self.0.variables
    }

    pub(crate) fn address(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
}

impl From<SType> for TypePart {
    fn from(value: SType) -> Self {
        let (size, variables) = (value.written_size(), value.names_variables());
        Self(Arc::new(Shared {
            value,
            size,
            variables,
        }))
    }
}

impl From<Vec<SType>> for TypeParts {
    fn from(value: Vec<SType>) -> Self {
        let size = value
            .iter()
            .fold(0u64, |sum, t| sum.saturating_add(t.written_size()));
        let variables = value.iter().any(SType::names_variables);
        Self(Arc::new(Shared {
            value,
            size,
            variables,
        }))
    }
}

impl FromIterator<SType> for TypeParts {
    fn from_iter<I: IntoIterator<Item = SType>>(iter: I) -> Self {
        iter.into_iter().collect::<Vec<_>>().into()
    }
}

impl Deref for TypePart {
    type Target = SType;
    fn deref(&self) -> &SType {
        &self.0.value
    }
}

impl Deref for TypeParts {
    type Target = [SType];
    fn deref(&self) -> &[SType] {
        &self.0.value
    }
}

impl<'a> IntoIterator for &'a TypeParts {
    type Item = &'a SType;
    type IntoIter = std::slice::Iter<'a, SType>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for TypePart {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || (self.0.size == other.0.size && **self == **other)
    }
}

impl Eq for TypePart {}

impl PartialEq for TypeParts {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || (self.0.size == other.0.size && **self == **other)
    }
}

impl Eq for TypeParts {}

impl fmt::Debug for TypePart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl fmt::Debug for TypeParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_and_type_parameters_are_known_at_every_level() {
        let var = SType::option(SType::STypeVar("T".into()));
        assert!(SType::STuple(vec![SType::SInt, var].into()).names_variables());
        let binder = SType::SFunc {
            dom: vec![SType::SInt].into(),
            range: SType::SInt.into(),
            tpe_params: vec!["T".into()],
        };
        assert!(SType::coll(binder).names_variables());
        assert!(!SType::coll(SType::SInt).names_variables());
    }
}
