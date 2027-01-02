//! Reuse the expression of a previously accepted, canonical box script.
//!
//! The index owns no scripts. A slot points into the bounded exact-script
//! cache, and a collision or eviction just costs a normal parse. The hash
//! selects a candidate: matching always checks the entire expression.
//!
//! Only a sizeless v0 tree with a short pool of simple constants qualifies.
//! These constants affect the body parser through their types alone. A box
//! can carry bindings, readers and constant stores of its own, so neither
//! the pool nor the expression may contain one.

use std::sync::{Arc, RwLock, Weak};

use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;

use crate::ergo_tree::{root_type::value_contains_box, ErgoTree, MAX_PROPOSITION_BYTES};
use crate::opcode::{preorder, Expr};
use crate::sigma_type::SigmaType;
use crate::sigma_value::{read_constant, write_constant_versioned, SigmaValue};

use super::{Kept, Settings, Shared};

const SLOTS: usize = 256;
const SAMPLE: usize = 12;

pub(super) struct Templates([RwLock<Option<Entry>>; SLOTS]);

struct Entry {
    script: Weak<Shared>,
    body_start: usize,
}

impl Templates {
    pub(super) fn new() -> Self {
        Self(std::array::from_fn(|_| RwLock::new(None)))
    }
}

/// Reader state local to a speculative pool read. Failure or a cache miss
/// leaves the real reader untouched, down to its position and sidebands.
pub(super) struct Pool {
    slot: usize,
    end: usize,
    values: Vec<(SigmaType, SigmaValue)>,
    points: Vec<[u8; 33]>,
}

impl Pool {
    pub(super) fn read(kept: &Kept, settings: &Settings, bytes: &[u8]) -> Option<Self> {
        // Single-byte constant count. Bound the speculative work even for
        // malformed input, and never descend into a nested script or proof.
        let [0x10, count @ 1..=32, ..] = bytes else {
            return None;
        };
        let mut r = VlqReader::new(&bytes[..bytes.len().min(MAX_PROPOSITION_BYTES)]);
        r.set_ergo_tree_version(Some(0));
        r.set_position(2);
        let mut values = Vec::with_capacity(*count as usize);
        for _ in 0..*count {
            match &bytes[r.position()..] {
                // Boolean, Byte, Short, Int, Long, GroupElement, ProveDlog
                // and Coll[Byte] with a one-byte length.
                [1..=5 | 7, ..] | [8, 0xcd, ..] | [0x0e, 0..=127, ..] => {}
                _ => return None,
            }
            values.push(read_constant(&mut r).ok()?);
        }
        let end = r.position();
        let sample = bytes.get(end..end + SAMPLE)?;
        let slot = kept.hash(settings, sample) as usize % SLOTS;
        Some(Self {
            slot,
            end,
            values,
            points: r.take_group_elements(),
        })
    }

    /// Publish only a clean parse that read this exact pool and whose
    /// expression could not have captured the enclosing constant store.
    pub(super) fn remember(&self, kept: &Kept, script: &Arc<Shared>) {
        if script.bytes.len() > MAX_PROPOSITION_BYTES
            || script.bytes.len() < self.end + SAMPLE
            || !matches!(script.canonical_bytes, Ok(None))
            || script.tree.constants != self.values
            || !script.group_elements.starts_with(&self.points)
            || preorder(&script.tree.body)
                .any(|(_, node)| matches!(node, Expr::Const { val, .. } if value_contains_box(val)))
        {
            return;
        }
        self.publish(kept, script);
    }

    fn publish(&self, kept: &Kept, script: &Arc<Shared>) {
        let mut slot = kept.templates.0[self.slot]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        *slot = Some(Entry {
            script: Arc::downgrade(script),
            body_start: self.end,
        });
    }

    pub(super) fn instantiate(
        &mut self,
        kept: &Kept,
        settings: Settings,
        bytes: &[u8],
    ) -> Option<Arc<Shared>> {
        let (base, body_start) = {
            let slot = kept.templates.0[self.slot]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let entry = slot.as_ref()?;
            (entry.script.upgrade()?, entry.body_start)
        };
        let body = &base.bytes[body_start..];
        let len = self.end + body.len();
        if base.settings != settings
            || len > MAX_PROPOSITION_BYTES
            || !bytes[self.end..].starts_with(body)
            || !self
                .values
                .iter()
                .map(|(t, _)| t)
                .eq(base.tree.constants.iter().map(|(t, _)| t))
        {
            return None;
        }
        // The body was canonical. Check that the new pool is too, including
        // VLQ widths, signed conversions and zero-prefix identity points.
        let mut writer = VlqWriter::with_capacity(self.end - 2);
        for (tpe, value) in &self.values {
            write_constant_versioned(&mut writer, tpe, value, 0).ok()?;
        }
        if writer.as_slice() != &bytes[2..self.end] {
            return None;
        }
        // Each admissible GroupElement or SigmaProp constant records exactly
        // one point. Preserve only the points that came from the expression.
        self.points
            .extend_from_slice(base.group_elements.get(self.points.len()..)?);
        let tree = ErgoTree {
            constants: std::mem::take(&mut self.values),
            body: base.tree.body.clone(),
            read_types: base.tree.read_types.clone(),
            ..*base.tree
        };
        Some(Arc::new(Shared {
            settings,
            bytes: bytes[..len].into(),
            tree: Arc::new(tree),
            canonical_bytes: Ok(None),
            group_elements: std::mem::take(&mut self.points).into_boxed_slice(),
            bound: base.bound.clone(),
            bound_types: base.bound_types.clone(),
            binding_writes: base.binding_writes,
            used: false.into(),
            types: Default::default(),
        }))
    }

    /// Keep the latest instance reachable as the older ones age out.
    pub(super) fn keep_instance(&self, kept: &Kept, shared: &Arc<Shared>) {
        kept.keep_shared(shared);
        self.publish(kept, shared);
    }
}
