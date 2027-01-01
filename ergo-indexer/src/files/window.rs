//! Only the follower mutates this window. Readers retain immutable layers
//! and the corresponding manifest when a rollback or seal replaces them.

use super::{invalid, project, Applied, Id, Layer, Live, Tip};
use ergo_storage::index::Anchor;
use std::collections::{BTreeMap, VecDeque};
use std::io::Result;
use std::sync::Arc;

pub struct Window {
    base: Tip,
    layers: VecDeque<Arc<Layer>>,
    newest: BTreeMap<Vec<u8>, u32>,
    bytes: usize,
    limit: usize,
}

struct Overlay<'a, L> {
    window: &'a Window,
    base: &'a L,
}

impl<L: Live> Live for Overlay<'_, L> {
    fn live(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.window.read(self.base, key)
    }
}

impl Window {
    pub fn new(base: Tip, limit: usize) -> Self {
        Self {
            base,
            layers: VecDeque::new(),
            newest: BTreeMap::new(),
            bytes: 0,
            limit,
        }
    }

    pub fn base(&self) -> Tip {
        self.base
    }

    pub fn tip(&self) -> Tip {
        self.layers.back().map_or(self.base, |layer| layer.tip)
    }

    pub fn memory(&self) -> usize {
        self.bytes
    }

    pub fn layers(&self) -> &VecDeque<Arc<Layer>> {
        &self.layers
    }

    pub fn at(&self, height: u32) -> Option<Tip> {
        if height == self.base.anchor.height {
            return Some(self.base);
        }
        let index = height
            .checked_sub(self.base.anchor.height)?
            .checked_sub(1)?;
        self.layers.get(index as usize).map(|layer| layer.tip)
    }

    pub fn read(&self, base: &impl Live, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(height) = self.newest.get(key) else {
            return base.live(key);
        };
        let index = (height - self.base.anchor.height - 1) as usize;
        Ok(self.layers[index].live[key].clone())
    }

    /// Returns false on budget pressure, leaving the old tip intact. The
    /// follower may seal a durable prefix and retry the same source.
    pub fn apply(&mut self, base: &impl Live, genesis: &[Id], source: Applied<'_>) -> Result<bool> {
        let layer = project(&Overlay { window: self, base }, self.tip(), genesis, source)?;
        let charge = layer.memory();
        if charge > self.limit.saturating_sub(self.bytes) {
            return Ok(false);
        }
        for k in layer.live.keys() {
            self.newest.insert(k.clone(), layer.tip.anchor.height);
        }
        self.bytes += charge;
        self.layers.push_back(Arc::new(layer));
        Ok(true)
    }

    /// An anchor on a different branch, or an attempt to roll the
    /// manifest back in memory, must trigger recovery by the follower.
    pub fn rollback(&mut self, anchor: Anchor) -> Result<()> {
        if self.at(anchor.height).map(|t| t.anchor) != Some(anchor) {
            return Err(invalid("rollback is outside this index branch"));
        }
        while self.tip().anchor.height > anchor.height {
            let removed = self.layers.pop_back().expect("checked rollback anchor");
            self.bytes -= removed.memory();
        }
        self.newest.clear();
        for layer in &self.layers {
            for k in layer.live.keys() {
                self.newest.insert(k.clone(), layer.tip.anchor.height);
            }
        }
        Ok(())
    }

    /// Advance only after the new generation has been published.
    pub fn sealed(&mut self, tip: Tip) -> Result<()> {
        if self.at(tip.anchor.height) != Some(tip) {
            return Err(invalid(
                "sealed generation does not match this index branch",
            ));
        }
        while self.base.anchor.height < tip.anchor.height {
            let layer = self.layers.pop_front().expect("checked sealed tip");
            self.bytes -= layer.memory();
            for k in layer.live.keys() {
                if self.newest.get(k) == Some(&layer.tip.anchor.height) {
                    self.newest.remove(k);
                }
            }
            self.base = layer.tip;
        }
        Ok(())
    }
}
