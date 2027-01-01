//! A read transaction may need its first frame long after pruning.
//! Register before beginning a transaction. A durable removal advances
//! the generation afterwards, so newer readers cannot delay it forever.
use super::*;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Pins {
    current: u64,
    active: BTreeMap<u64, usize>,
    retired: VecDeque<(u64, u64, Stream)>,
    last: Option<Instant>,
    source: Option<u64>,
}

pub(crate) struct Pin {
    pins: Arc<Mutex<Pins>>,
    generation: u64,
}

impl Drop for Pin {
    fn drop(&mut self) {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        let count = pins
            .active
            .get_mut(&self.generation)
            .expect("registered block reader");
        *count -= 1;
        if *count == 0 {
            pins.active.remove(&self.generation);
        }
    }
}

impl BlockFiles {
    pub(crate) fn pin(&self) -> Pin {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        let generation = pins.current;
        *pins.active.entry(generation).or_default() += 1;
        Pin {
            pins: self.pins.clone(),
            generation,
        }
    }

    /// Advance only after the final converted rows are durable. An old
    /// reader can still need the previous database for its first lookup.
    pub(super) fn retire_source(&self) -> Result<()> {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        if pins.source.is_none() {
            let generation = pins.current;
            pins.current = generation
                .checked_add(1)
                .ok_or_else(|| bad("generation exhausted"))?;
            pins.source = Some(generation);
        }
        Ok(())
    }

    pub(super) fn release_source(&self) -> Result<bool> {
        self.retire_source()?;
        let pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        let retired = pins.source.expect("registered source");
        if pins
            .active
            .first_key_value()
            .is_some_and(|(&g, _)| g <= retired)
        {
            return Ok(false);
        }
        drop(pins);
        let old = self
            .source
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        drop(old);
        Ok(true)
    }

    pub(crate) fn collect_due(&self, db: &Database, now: Instant) -> Result<usize> {
        {
            let mut p = self.pins.lock().unwrap_or_else(|e| e.into_inner());
            if p.last
                .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(10))
            {
                return Ok(0);
            }
            p.last = Some(now);
        }
        self.collect(db)
    }

    /// The foreground maintenance loop is the sole collector. A writer
    /// can append between the cheap hint and acquisition of the redb
    /// write lock. Recheck counts under that lock before retiring anything.
    pub(super) fn collect(&self, db: &Database) -> Result<usize> {
        self.ensure_writable()?;
        let mut idle = Vec::new();
        {
            let read = db.begin_read()?;
            if let Some(counts) = read.table(references::COUNTS)? {
                for row in counts.iter()? {
                    let (n, count) = row?;
                    if count.value() == 0 {
                        idle.push(n.value());
                    }
                }
            }
        }
        if !idle.is_empty() {
            let tx = crate::begin_write_qr(db)?;
            let mut writer = self.lock()?;
            let mut retire = vec![];
            {
                let mut counts = tx.open_table(references::COUNTS)?;
                for n in idle {
                    if counts.get(n)?.is_none_or(|count| count.value() != 0) {
                        continue;
                    }
                    let info = catalog::info(&tx, n)?;
                    if info.seal.is_none()
                        && writer
                            .active
                            .get(&info.stream)
                            .is_none_or(|f| f.reader().number() != n)
                    {
                        return Err(bad("active file changed before collection"));
                    }
                    if info.seal.is_none() {
                        active::clear(&tx, n)?;
                    }
                    counts.remove(n)?;
                    tx.open_table(FILES)?.remove(n)?;
                    retire.push((n, info));
                }
            }
            // Never delete physical bytes on a zero counter alone. Check
            // the primary references once per retirement batch while
            // publication and rollback are excluded.
            let numbers = retire.iter().map(|(n, _)| *n).collect();
            references::ensure_unlinked(&tx, &numbers)?;
            if let Err(e) = tx.commit() {
                writer.stopped = Some(e.to_string());
                return Err(e.into());
            }
            let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
            let generation = pins.current;
            pins.current = generation
                .checked_add(1)
                .ok_or_else(|| bad("generation exhausted"))?;
            for (n, info) in retire {
                if info.seal.is_none() {
                    writer.active.remove(&info.stream);
                }
                pins.retired.push_back((generation, n, info.stream));
            }
        }
        self.unlink()
    }

    fn unlink(&self) -> Result<usize> {
        let ready: Vec<_> = {
            let p = self.pins.lock().unwrap_or_else(|e| e.into_inner());
            let oldest = p.active.first_key_value().map_or(p.current, |(&g, _)| g);
            p.retired
                .iter()
                .take_while(|(g, _, _)| *g < oldest)
                .copied()
                .collect()
        };
        if ready.is_empty() {
            return Ok(0);
        }
        for &(_, n, stream) in &ready {
            self.readers
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&n);
            let path = self.dir.join(stream.name(n));
            match fs::remove_file(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                result => result.at(&path, "remove retired block file")?,
            }
        }
        // Keep the whole batch on the retry list until the directory
        // sync succeeds. Recovery also cleans any unreferenced names.
        fs::sync_dir(&self.dir).at(&self.dir, "sync block file removals")?;
        self.pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retired
            .drain(..ready.len());
        Ok(ready.len())
    }
}
