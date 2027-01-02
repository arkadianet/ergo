//! Crash-safe publication of immutable index files. The lock lives until
//! the last view drops, including a reader still using an old generation.

use super::{Anchor, Descriptor, Header, Kind, Manifest, Reader, GROUP, MAX_MANIFEST};
use crate::{fs, invalid};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Result};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

const COPIES: [&str; 2] = ["MANIFEST.A", "MANIFEST.B"];
const STAGING: &str = "MANIFEST.new";
const REPAIR: &str = "repair.new";

struct Claim {
    _file: File,
    dir: PathBuf,
}

// The manifest lists all directories, then all runs. Its header check
// visits each family in that same order, interleaving a run with its
// directories. Keep the two slices aligned with those descriptors.
struct Headers {
    directories: Vec<Header>,
    runs: Vec<Header>,
}

impl Headers {
    fn load(m: &Manifest, mut open: impl FnMut(Descriptor) -> Result<Header>) -> Result<Self> {
        let dirs = m.directories().len();
        let mut directories = Vec::new();
        let mut runs = Vec::new();
        directories
            .try_reserve_exact(dirs)
            .map_err(io::Error::other)?;
        runs.try_reserve_exact(m.files.len() - dirs)
            .map_err(io::Error::other)?;
        m.check_headers(|d| {
            let h = open(d)?;
            match d.kind {
                Kind::Directory => directories.push(h),
                Kind::Run => runs.push(h),
            }
            Ok(h)
        })?;
        Ok(Self { directories, runs })
    }
}

/// Keep this reference for the whole read, including any later opens by name.
pub struct Generation {
    claim: Arc<Claim>,
    manifest: Manifest,
    headers: Headers,
}

impl Generation {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn header(&self, d: Descriptor) -> Result<Header> {
        let (dirs, runs) = self.manifest.files.split_at(self.headers.directories.len());
        let (files, headers, index) = match d.kind {
            // A directory always covers one aligned group. A run can
            // cover several, so locate it by its starting height.
            Kind::Directory => (
                dirs,
                &self.headers.directories,
                (d.first.saturating_sub(1) / GROUP) as usize,
            ),
            Kind::Run => (
                runs,
                &self.headers.runs,
                runs.binary_search_by_key(&d.first, |x| x.first)
                    .map_err(|_| invalid("file absent from pinned generation"))?,
            ),
        };
        let known = files
            .get(index)
            .filter(|known| known.first == d.first)
            .ok_or_else(|| invalid("file absent from pinned generation"))?;
        if *known != d {
            return Err(invalid("different file in pinned generation"));
        }
        headers
            .get(index)
            .copied()
            .ok_or_else(|| invalid("missing index header"))
    }

    pub fn read(&self, d: Descriptor) -> Result<Reader> {
        let expected = self.header(d)?;
        let reader = Reader::open(&self.claim.dir, d)?;
        if reader.header() != expected {
            return Err(invalid("index file header changed"));
        }
        Ok(reader)
    }

    /// Find the directory for a zero-based transaction or box number.
    pub fn by_number(&self, number: u64, boxes: bool) -> Result<Descriptor> {
        let next = if boxes {
            self.manifest.next_box
        } else {
            self.manifest.next_tx
        };
        if number >= next {
            return Err(invalid("number beyond sealed index"));
        }
        let end = self.headers.directories.partition_point(|h| {
            let span = h.span;
            if boxes {
                span.first_box <= number
            } else {
                span.first_tx <= number
            }
        });
        end.checked_sub(1)
            .map(|i| self.manifest.files[i])
            .ok_or_else(|| invalid("number precedes sealed index"))
    }
}

pub struct Store {
    claim: Arc<Claim>,
    current: Option<Arc<Generation>>,
    retired: Vec<Weak<Generation>>,
    /// A failed rename or sync can leave either manifest ahead on disk.
    /// Retry only that generation and protect both sets of files.
    pending: Option<Manifest>,
    installed: HashSet<Descriptor>,
}

fn discard(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn damage(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof)
}

fn read_copy(path: &Path) -> Result<Option<Manifest>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST as u64 + 1).read_to_end(&mut bytes)?;
    Manifest::decode(&bytes).map(Some)
}

fn read_manifests(dir: &Path) -> Result<([Option<Manifest>; 2], bool)> {
    let mut copies = [None, None];
    let mut present = false;
    for (i, name) in COPIES.iter().enumerate() {
        match read_copy(&dir.join(name)) {
            Ok(None) => {}
            Ok(Some(m)) => {
                present = true;
                copies[i] = Some(m);
            }
            Err(e) if damage(&e) => present = true,
            Err(e) => return Err(e),
        }
    }
    if let [Some(a), Some(b)] = &copies {
        if a.generation == b.generation && a != b {
            return Err(invalid("conflicting copies of an index generation"));
        }
    }
    Ok((copies, present))
}

/// Size of the immutable files named by the latest readable manifest.
/// This is a background gauge. It never locks, verifies or repairs a run.
/// A pinned old generation and a merge in progress can use additional space.
pub fn published_bytes(dir: &Path) -> Result<u64> {
    let (copies, present) = read_manifests(dir)?;
    let Some(latest) = copies.iter().flatten().max_by_key(|m| m.generation) else {
        return if present {
            Err(invalid("no readable index manifest"))
        } else {
            Ok(0)
        };
    };
    latest.files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.seal.file_len())
            .ok_or_else(|| invalid("index size overflow"))
    })
}

fn stage_copy(dir: &Path, bytes: &[u8]) -> Result<()> {
    let temp = dir.join(STAGING);
    discard(&temp)?;
    let file = fs::create_new(&temp)?;
    let result = fs::write_all_at(&file, &temp, bytes, 0).and_then(|_| fs::sync(&file, &temp));
    drop(file);
    if result.is_err() {
        let _ = discard(&temp);
    }
    result
}

fn install_copy(dir: &Path, name: &str) -> Result<()> {
    fs::rename(&dir.join(STAGING), &dir.join(name))?;
    fs::sync_dir(dir)
}

fn recover_file(dir: &Path, d: Descriptor) -> Result<Header> {
    let path = dir.join(d.name());
    let file = File::open(&path)?;
    match d.seal.verify(&file) {
        Ok(()) => Ok(Reader::from_file(file, d)?.header()),
        Err(original) => {
            let temp = dir.join(REPAIR);
            discard(&temp)?;
            // A sector can fail to read even when parity is sound. If
            // recovery fails, keep the original device error visible.
            if let Err(repair) = d.seal.repair_to(&file, &temp) {
                return Err(if damage(&original) { repair } else { original });
            }
            drop(file);
            fs::rename(&temp, &path)?;
            fs::sync_dir(dir)?;
            Ok(Reader::open(dir, d)?.header())
        }
    }
}

impl Store {
    /// Recover an existing directory or start a new one. A damaged pair is
    /// an explicit error, never an empty view. The node can rebuild it in
    /// a new directory while serving the rest of the API.
    pub fn open(
        dir: &Path,
        durable: Anchor,
        applied: impl FnMut(u32) -> Result<Option<[u8; 32]>>,
    ) -> Result<Self> {
        if !dir.try_exists()? {
            fs::create_dir(dir)?;
        }
        // A previous attempt may have created the directory and failed
        // to persist its name. A retry must establish the same guarantee.
        let parent = dir.parent().ok_or_else(|| invalid("index has no parent"))?;
        fs::sync_dir(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?;
        let lock = dir.join("LOCK");
        let file = match OpenOptions::new().read(true).write(true).open(&lock) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => fs::create_new(&lock)?,
            Err(e) => return Err(e),
        };
        file.try_lock().map_err(io::Error::from)?;
        let mut store = Self::claimed(file, dir);
        store.select(durable, applied, true)?;
        store.reclaim(true, &[])?;
        Ok(store)
    }

    /// A stopped node can revalidate historical blocks without opening
    /// the index for writing. No repair, manifest rewrite or reclamation.
    /// A returned generation keeps the shared lock while its files are used.
    pub fn open_offline(
        dir: &Path,
        durable: Anchor,
        applied: impl FnMut(u32) -> Result<Option<[u8; 32]>>,
    ) -> Result<Option<Arc<Generation>>> {
        let file = File::open(dir.join("LOCK"))?;
        file.try_lock_shared().map_err(io::Error::from)?;
        let mut store = Self::claimed(file, dir);
        store.select(durable, applied, false)?;
        Ok(store.current)
    }

    fn claimed(file: File, dir: &Path) -> Self {
        let claim = Arc::new(Claim {
            _file: file,
            dir: dir.into(),
        });
        Self {
            claim,
            current: None,
            retired: vec![],
            pending: None,
            installed: HashSet::new(),
        }
    }

    fn select(
        &mut self,
        durable: Anchor,
        mut applied: impl FnMut(u32) -> Result<Option<[u8; 32]>>,
        repair: bool,
    ) -> Result<()> {
        let claim = self.claim.clone();
        let dir = &claim.dir;
        let (copies, present) = read_manifests(dir)?;
        let mut candidates = copies.iter().flatten().collect::<Vec<_>>();
        candidates.sort_by_key(|m| std::cmp::Reverse(m.generation));
        candidates.dedup();
        for m in candidates {
            if !self.matches(m, durable, &mut applied)? {
                continue;
            }
            let headers = match Headers::load(m, |d| {
                if repair {
                    recover_file(dir, d)
                } else {
                    let reader = Reader::open(dir, d)?;
                    reader.verify()?;
                    Ok(reader.header())
                }
            }) {
                Ok(headers) => headers,
                Err(e) if damage(&e) || e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for (i, copy) in copies.iter().enumerate() {
                if repair && copy.as_ref() != Some(m) {
                    // Free abandoned builds before trying to write on a
                    // full volume. The other copy may still be the only
                    // durable reference to its files until this succeeds.
                    self.reclaim(true, &copies)?;
                    stage_copy(dir, &m.encode()?)?;
                    install_copy(dir, COPIES[i])?;
                }
            }
            self.current = Some(Arc::new(Generation {
                claim: self.claim.clone(),
                manifest: m.clone(),
                headers,
            }));
            break;
        }
        if present && self.current.is_none() {
            return Err(invalid(
                "no complete index generation on the recovered applied chain",
            ));
        }
        Ok(())
    }

    fn matches(
        &self,
        m: &Manifest,
        durable: Anchor,
        applied: &mut impl FnMut(u32) -> Result<Option<[u8; 32]>>,
    ) -> Result<bool> {
        if m.anchor.height == 0 {
            return Ok(true);
        }
        Ok(m.anchor.height <= durable.height
            && applied(durable.height)? == Some(durable.head)
            && applied(m.anchor.height)? == Some(m.anchor.head))
    }

    pub fn current(&self) -> Option<Arc<Generation>> {
        self.current.clone()
    }

    /// A publication that might already be named by a durable manifest.
    /// Its files must stay until that exact generation can be retried.
    pub fn pending(&self) -> Option<&Manifest> {
        self.pending.as_ref()
    }

    /// Forget installed outputs of a failed private build. No reader can
    /// refer to these unless another publication already names the file.
    pub fn abandon(&mut self) -> Result<()> {
        if self.pending.is_some() {
            return Err(invalid("cannot abandon an incomplete manifest publication"));
        }
        self.installed.clear();
        self.collect()
    }

    /// A private staging path. One owner schedules all outstanding builds.
    pub fn temporary(&self, n: u64) -> PathBuf {
        self.claim.dir.join(format!("build-{n:016x}.new"))
    }

    /// Install one completed file. No manifest refers to it until `publish`.
    pub fn install(&mut self, n: u64, d: Descriptor) -> Result<()> {
        let temp = self.temporary(n);
        let file = OpenOptions::new().read(true).write(true).open(&temp)?;
        fs::sync(&file, &temp)?;
        let reader = Reader::from_file(file, d)?;
        reader.verify()?;
        drop(reader);
        let target = self.claim.dir.join(d.name());
        if target.try_exists()? {
            d.seal.verify(&File::open(&target)?)?;
            fs::remove_file(&temp)?;
        } else {
            fs::rename(&temp, &target)?;
        }
        self.installed.insert(d);
        Ok(())
    }

    /// Publish a checked successor. A merge may keep the same anchor. A
    /// failure writing either copy preserves the previous in-memory view.
    pub fn publish(
        &mut self,
        m: Manifest,
        durable: Anchor,
        keep: u32,
        mut applied: impl FnMut(u32) -> Result<Option<[u8; 32]>>,
    ) -> Result<Arc<Generation>> {
        let bytes = m.encode()?;
        let old = self.current.as_ref().map(|g| g.manifest());
        // A retry may already be durable, and a merge adds no heights.
        // A small rollback can put their anchor inside the margin.
        // Both the durable ID and the sealed ID must still match.
        let advances =
            self.pending.is_none() && old.is_none_or(|o| o.anchor.height < m.anchor.height);
        m.check_anchor(durable, if advances { keep } else { 0 }, &mut applied)?;
        if let Some(previous) = old {
            // A run merge may change the runs alone. A seal may append
            // directories only if their predecessor is still on this chain.
            if !m.directories().starts_with(previous.directories())
                || !self.matches(previous, durable, &mut applied)?
            {
                return Err(invalid("new index loses its sealed prefix"));
            }
        }
        if old.map_or(0, |m| m.generation).checked_add(1) != Some(m.generation)
            || old.is_some_and(|o| o.anchor.height > m.anchor.height)
            || self.pending.as_ref().is_some_and(|pending| pending != &m)
        {
            return Err(invalid("unexpected index generation"));
        }
        let dir = &self.claim.dir;
        let headers = Headers::load(&m, |d| {
            if let Some(h) = self.current.as_ref().and_then(|g| g.header(d).ok()) {
                Ok(h)
            } else if self.installed.contains(&d) {
                Ok(Reader::open(dir, d)?.header())
            } else {
                Err(invalid("unverified index file in new manifest"))
            }
        })?;
        fs::sync_dir(dir)?;
        for copy in COPIES {
            stage_copy(dir, &bytes)?;
            // Only a rename can expose this generation. Keep an
            // existing pending publication through any failed retry.
            self.pending.get_or_insert_with(|| m.clone());
            install_copy(dir, copy)?;
        }
        self.pending = None;
        for d in &m.files {
            self.installed.remove(d);
        }
        let view = Arc::new(Generation {
            claim: self.claim.clone(),
            manifest: m,
            headers,
        });
        if let Some(old) = self.current.replace(view.clone()) {
            self.retired.push(Arc::downgrade(&old));
        }
        Ok(view)
    }

    /// Drop abandoned temporary files during recovery, and old immutable
    /// files only when neither a live reader nor a manifest references them.
    pub fn collect(&mut self) -> Result<()> {
        self.reclaim(false, &[])
    }

    fn reclaim(&mut self, startup: bool, copies: &[Option<Manifest>]) -> Result<()> {
        let mut live = HashSet::new();
        let mut keep = |g: &Generation| live.extend(g.manifest.files.iter().map(|d| d.name()));
        if let Some(g) = &self.current {
            keep(g);
        }
        self.retired.retain(|w| {
            w.upgrade().is_some_and(|g| {
                keep(&g);
                true
            })
        });
        for m in copies.iter().flatten().chain(&self.pending) {
            live.extend(m.files.iter().map(|d| d.name()));
        }
        live.extend(self.installed.iter().map(|d| d.name()));
        let dir = &self.claim.dir;
        let mut changed = false;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            if !live.contains(&name) && owned(&name) && (startup || name.ends_with(".idx")) {
                fs::remove_file(&entry.path())?;
                changed = true;
            }
        }
        if changed {
            fs::sync_dir(dir)?;
        }
        Ok(())
    }
}

fn owned(name: &str) -> bool {
    let hex = |s: &str, n| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    [STAGING, REPAIR].contains(&name)
        || name
            .strip_prefix("build-")
            .and_then(|s| s.strip_suffix(".new"))
            .is_some_and(|s| hex(s, 16))
        || name
            .strip_prefix("r-")
            .or_else(|| name.strip_prefix("d-"))
            .and_then(|s| s.strip_suffix(".idx"))
            .is_some_and(|s| hex(s, 64))
}
