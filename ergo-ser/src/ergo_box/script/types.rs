//! The evaluator keys static types by node address. A type table therefore
//! belongs to one immutable parsed tree, even when several trees have the
//! same expression bytes. Keep the table on the bounded script entry. The
//! address index holds only weak references and checks both borrows against
//! a live owner before consulting its table.

use std::collections::HashMap;
use std::sync::{Arc, RwLock, Weak};

use crate::opcode::Expr;
use crate::sigma_type::SigmaType;
use crate::sigma_value::SigmaValue;

use super::{script_sharing, ScriptSharing, Shared, KEPT};

pub(super) type Types = HashMap<usize, SigmaType>;

// Two slots per script at capacity. A collision is just a missed reuse.
const SLOTS: usize = 2 * super::PARTS * super::PART_SCRIPTS;
// Limit the retained map and the size of the types it references. Larger
// scripts still run the usual typer and the policy check on every input.
const MAX_NODES: usize = 256;
const MAX_WRITTEN_TYPES: u64 = 4096;

pub(super) struct TypeIndex(Box<[RwLock<Weak<Shared>>]>);

impl TypeIndex {
    pub(super) fn new() -> Self {
        Self((0..SLOTS).map(|_| RwLock::default()).collect())
    }

    fn slot(&self, body: &Expr) -> &RwLock<Weak<Shared>> {
        // Discard alignment bits. Correctness does not depend on the hash.
        let key = (std::ptr::from_ref(body) as usize) / std::mem::align_of::<Expr>();
        &self.0[(key ^ (key >> 11)) % SLOTS]
    }

    pub(super) fn register(&self, shared: &Arc<Shared>) {
        let tree = &shared.tree;
        if tree.has_deserialize.get() == Some(false)
            && tree.read_types.get().is_empty()
            && matches!(tree.body, Expr::Op(_))
        {
            let mut slot = self
                .slot(&tree.body)
                .write()
                .unwrap_or_else(|p| p.into_inner());
            *slot = Arc::downgrade(shared);
        }
    }

    pub(super) fn owner(
        &self,
        body: &Expr,
        constants: &[(SigmaType, SigmaValue)],
    ) -> Option<Arc<Shared>> {
        let shared = self
            .slot(body)
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .upgrade()?;
        (std::ptr::eq(body, &shared.tree.body)
            && std::ptr::eq(constants, shared.tree.constants.as_slice()))
        .then_some(shared)
    }
}

/// Called only for a clean evaluation with no read-type overrides or
/// runtime substitutions. Copying the map keeps subsequent lambda bindings
/// and all other per-evaluation changes local to the caller.
pub(crate) fn with_shared_types(
    body: &Expr,
    constants: &[(SigmaType, SigmaValue)],
    out: &mut Types,
    infer: impl FnOnce(&mut Types),
) {
    let owner = KEPT
        .get()
        .and_then(|kept| kept.types.owner(body, constants));
    let Some(owner) = owner.filter(|_| script_sharing() == ScriptSharing::On) else {
        return infer(out);
    };
    owner.record_types(out, infer);
}

impl Shared {
    pub(super) fn record_types(&self, out: &mut Types, infer: impl FnOnce(&mut Types)) {
        if let Some(types) = self.types.get() {
            out.clone_from(types);
            return;
        }
        infer(out);
        if out.len() <= MAX_NODES
            && out.capacity() <= 2 * MAX_NODES
            && out
                .values()
                .fold(0u64, |size, t| size.saturating_add(t.written_size()))
                <= MAX_WRITTEN_TYPES
        {
            // Concurrent first evaluations may finish together. Each computed
            // the same table for this tree and keeps its own result.
            let _ = self.types.set(out.clone());
        }
    }
}
