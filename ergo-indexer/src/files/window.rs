//! Only the follower mutates this window. Readers retain immutable layers
//! and the corresponding manifest when a rollback or seal replaces them.

use super::{invalid, project, spill::Spill, Applied, Id, Layer, Live, Tip};
use ergo_storage::index::{Anchor, GROUP};
use std::collections::{BTreeMap, VecDeque};
use std::io::Result;
use std::path::PathBuf;
use std::sync::Arc;

pub struct Window {
    base: Tip,
    pub(super) dir: Option<PathBuf>,
    pub(super) spill: Option<Arc<Spill>>,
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
            dir: None,
            spill: None,
            layers: VecDeque::new(),
            newest: BTreeMap::new(),
            bytes: 0,
            limit,
        }
    }

    pub(super) fn in_dir(mut self, dir: &std::path::Path) -> Self {
        self.dir = Some(dir.to_owned());
        self
    }

    pub(super) fn resident_base(&self) -> Tip {
        self.spill.as_ref().map_or(self.base, |s| s.tip())
    }

    pub fn base(&self) -> Tip {
        self.base
    }

    pub fn tip(&self) -> Tip {
        self.layers
            .back()
            .map_or_else(|| self.resident_base(), |layer| layer.tip)
    }

    pub(super) fn under_pressure(&self) -> bool {
        self.spill.is_some() || self.bytes >= self.limit / 2
    }

    pub fn memory(&self) -> usize {
        self.bytes
    }

    /// The resident tail only. Use at() for the complete window.
    pub fn layers(&self) -> &VecDeque<Arc<Layer>> {
        &self.layers
    }

    pub fn at(&self, height: u32) -> Option<Tip> {
        if height == self.base.anchor.height {
            return Some(self.base);
        }
        if let Some(t) = self.spill.as_ref().and_then(|s| s.at(height)) {
            return Some(t);
        }
        let index = height
            .checked_sub(self.resident_base().anchor.height)?
            .checked_sub(1)?;
        self.layers.get(index as usize).map(|layer| layer.tip)
    }

    pub fn read(&self, base: &impl Live, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(height) = self.newest.get(key) else {
            if let Some(spill) = &self.spill {
                if let Some(v) = spill.latest(key)? {
                    return Ok(v);
                }
            }
            return base.live(key);
        };
        let index = (height - self.resident_base().anchor.height - 1) as usize;
        Ok(self.layers[index].live[key].clone())
    }

    /// Keep a contiguous disk prefix followed by a resident tail. Commit
    /// the private batch before releasing any of its input layers.
    fn spill(&mut self, extra: &Layer) -> Result<()> {
        let batch = self.layers.iter().map(Arc::as_ref).chain([extra]);
        let spill = Spill::append(self.spill.as_deref(), self.dir.as_deref(), self.base, batch)?;
        self.spill = Some(spill);
        self.clear_resident();
        Ok(())
    }

    fn clear_resident(&mut self) {
        self.layers.clear();
        self.newest.clear();
        self.bytes = 0;
    }

    // If we have passed a full directory, keep the partial one in RAM.
    // Otherwise sealing the older group must rewrite a private database
    // just to retain the newer heights. Fall back to a full spill when
    // the partial group and incoming block would still exceed the limit.
    fn spill_complete_groups(&mut self, incoming: usize) -> Result<bool> {
        let tail = (self.tip().anchor.height % GROUP) as usize;
        if tail >= self.layers.len() || incoming > self.limit {
            return Ok(false);
        }
        let n = self.layers.len() - tail;
        let retained: usize = self.layers.iter().skip(n).map(|b| b.memory()).sum();
        if retained > self.limit - incoming {
            return Ok(false);
        }
        self.spill_prefix(n, retained)?;
        Ok(true)
    }

    fn spill_prefix(&mut self, n: usize, retained: usize) -> Result<()> {
        let batch = self.layers.iter().take(n).map(Arc::as_ref);
        let spill = Spill::append(self.spill.as_deref(), self.dir.as_deref(), self.base, batch)?;
        self.spill = Some(spill);
        self.layers.drain(..n);
        self.bytes = retained;
        self.rebuild_newest();
        Ok(())
    }

    /// Keep the newest part of the unfinished group that fits. A failed
    /// private write must leave both the old limit and the layers intact.
    /// Return whether the published view needs replacing.
    pub(super) fn lower_memory_limit(&mut self, limit: usize) -> Result<bool> {
        if limit >= self.limit {
            return Ok(false);
        }
        let spill = self.bytes > limit;
        if spill {
            let tail = (self.tip().anchor.height % GROUP) as usize;
            let mut n = self.layers.len();
            let mut retained = 0;
            for layer in self.layers.iter().rev().take(tail) {
                let charge = layer.memory();
                if charge > limit - retained {
                    break;
                }
                n -= 1;
                retained += charge;
            }
            self.spill_prefix(n, retained)?;
        }
        self.layers.shrink_to_fit();
        self.limit = limit;
        Ok(spill)
    }

    /// Even a single block larger than the layer budget can advance.
    /// Only the current projection and the bounded file cache are needed
    /// in addition to the retained layer budget.
    pub fn apply(&mut self, base: &impl Live, genesis: &[Id], source: Applied<'_>) -> Result<()> {
        let layer = project(&Overlay { window: self, base }, self.tip(), genesis, source)?;
        let charge = layer.memory();
        if charge > self.limit.saturating_sub(self.bytes) && !self.spill_complete_groups(charge)? {
            return self.spill(&layer);
        }
        for k in layer.live.keys() {
            self.newest.insert(k.clone(), layer.tip.anchor.height);
        }
        self.bytes += charge;
        self.layers.push_back(Arc::new(layer));
        Ok(())
    }

    /// An anchor on a different branch, or an attempt to roll the
    /// manifest back in memory, must trigger recovery by the follower.
    pub fn rollback(&mut self, anchor: Anchor) -> Result<()> {
        if self.at(anchor.height).map(|t| t.anchor) != Some(anchor) {
            return Err(invalid("rollback is outside this index branch"));
        }
        if let Some(spill) = &self.spill {
            self.spill = spill.keep(self.base, anchor.height)?;
        }
        while self
            .layers
            .back()
            .is_some_and(|b| b.tip.anchor.height > anchor.height)
        {
            let removed = self.layers.pop_back().expect("checked rollback anchor");
            self.bytes -= removed.memory();
        }
        self.rebuild_newest();
        Ok(())
    }

    fn rebuild_newest(&mut self) {
        self.newest.clear();
        for layer in &self.layers {
            for k in layer.live.keys() {
                self.newest.insert(k.clone(), layer.tip.anchor.height);
            }
        }
    }

    /// Advance only after the new generation has been published.
    pub fn sealed(&mut self, tip: Tip) -> Result<()> {
        if self.at(tip.anchor.height) != Some(tip) {
            return Err(invalid(
                "sealed generation does not match this index branch",
            ));
        }
        if let Some(spill) = &self.spill {
            self.spill = spill.keep(tip, u32::MAX)?;
        }
        let n = self
            .layers
            .partition_point(|b| b.tip.anchor.height <= tip.anchor.height);
        if n == self.layers.len() {
            self.clear_resident();
        } else if n != 0 {
            // Count changes, including repeated updates to the same key.
            // Once there is at least one lookup per four map entries, a
            // single pass by height is cheaper. A small prefix of a long
            // rollback window can still remove just its own keys.
            let touched: usize = self.layers.iter().take(n).map(|b| b.live.len()).sum();
            let scan = touched >= self.newest.len().div_ceil(4);
            if scan {
                self.newest.retain(|_, h| *h > tip.anchor.height);
            }
            for layer in self.layers.drain(..n) {
                self.bytes -= layer.memory();
                if scan {
                    continue;
                }
                for key in layer.live.keys() {
                    if self.newest.get(key) == Some(&layer.tip.anchor.height) {
                        self.newest.remove(key);
                    }
                }
            }
        }
        self.base = tip;
        Ok(())
    }
}
