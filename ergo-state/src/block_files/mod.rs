//! Block sections published by the transaction that owns their state rows.
//!
//! Writers acquire the redb writer before the file writer. Readers keep a
//! pinned redb snapshot and need no writer lock. Publication cannot resume
//! after an I/O failure until recovery checks the last durable catalog.

mod active;
mod branch;
mod catalog;
mod handles;
use handles::Readers;
pub(crate) mod check;
mod collect;
pub(crate) use collect::Pin;
#[cfg(test)]
pub(crate) mod power;
mod prune;
mod read;
mod recover;
mod references;
pub(crate) mod repair;
#[cfg(test)]
mod tests;
pub(crate) use read::{Lookup, Request};
pub mod upgrade;
mod waiting;
pub(crate) use waiting::{applied_inputs, AppliedProof, Download, Downloads};
mod write;
pub(crate) use write::{Batch, Input};

use crate::store::{StateError, STATE_META};
pub(crate) use catalog::Tables;
use catalog::{FILES, META};
use ergo_storage::{
    block::{
        catalog::{Applied, ById, FileInfo, Location, Store},
        ActiveFile, BlockFile, Dictionary, Section, Stream,
    },
    fs, hash,
};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

type Id = [u8; 32];
type Result<T> = std::result::Result<T, StateError>;
// Only new or empty stores adopt this dictionary. See docs/storage-format.md
// for the training corpus and the measurements behind this choice.
const BUILTIN: &[u8] = include_bytes!("mainnet.dict");
const BUILTIN_HASH: &str = "950d3d32e53a56ed043640683aaffd2e726526c0e0a030eee49d454dd241c9a0";

fn bad(reason: &str) -> StateError {
    StateError::DbCorruption {
        table: "block_files_v1",
        key: "catalog".into(),
        reason: reason.into(),
    }
}

fn decode<T>(value: std::io::Result<T>) -> Result<T> {
    value.map_err(|e| bad(&e.to_string()))
}

trait FileResult<T> {
    fn at(self, path: &Path, what: &'static str) -> Result<T>;
}

impl<T> FileResult<T> for std::io::Result<T> {
    fn at(self, path: &Path, what: &'static str) -> Result<T> {
        self.map_err(|error| StateError::BlockFilesIo {
            what,
            path: path.display().to_string(),
            error,
        })
    }
}

fn builtin() -> Result<Arc<Dictionary>> {
    static DEFAULT: OnceLock<Arc<Dictionary>> = OnceLock::new();
    if let Some(dict) = DEFAULT.get() {
        return Ok(dict.clone());
    }
    if hex::encode(hash(BUILTIN)) != BUILTIN_HASH {
        return Err(bad("built-in dictionary hash mismatch"));
    }
    let new = Arc::new(decode(Dictionary::new(BUILTIN.into()))?);
    Ok(DEFAULT.get_or_init(|| new).clone())
}

#[derive(Default)]
struct Writer {
    /// Two database images in one directory can carry the same store ID.
    /// Hold this through close and every read pinned to this store.
    claim: Option<std::fs::File>,
    active: BTreeMap<Stream, ActiveFile>,
    #[cfg(test)]
    rollover: Option<Stream>,
    stopped: Option<String>,
}

pub(crate) struct BlockFiles {
    id: [u8; 16],
    dir: PathBuf,
    dictionary: Arc<Dictionary>,
    readers: RwLock<Readers>,
    writer: Mutex<Writer>,
    waiting: Mutex<waiting::Waiting>,
    pins: Arc<Mutex<collect::Pins>>,
    repairs: Option<Mutex<recover::Repairs>>,
    source: RwLock<Option<Arc<upgrade::Source>>>,
}

impl std::fmt::Debug for BlockFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockFiles")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

static OPEN: RwLock<Vec<(Weak<Database>, Weak<BlockFiles>)>> = RwLock::new(Vec::new());

pub(crate) fn of(db: &Database) -> Option<Arc<BlockFiles>> {
    OPEN.read()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(d, _)| std::ptr::eq(d.as_ptr(), db))
        .and_then(|(_, f)| f.upgrade())
}

fn file_table(snapshot: &impl Tables) -> Result<BTreeMap<u64, FileInfo>> {
    let mut infos = BTreeMap::new();
    if let Some(files) = snapshot.table(FILES)? {
        for row in files.iter()? {
            let (number, info) = row?;
            infos.insert(number.value(), decode(FileInfo::decode(info.value()))?);
        }
    }
    Ok(infos)
}

fn load_dictionary(
    dir: &Path,
    meta: &Store,
    infos: &BTreeMap<u64, FileInfo>,
) -> Result<Arc<Dictionary>> {
    let dictionary = match infos.first_key_value() {
        Some((&number, info)) if hex::encode(meta.dictionary) != BUILTIN_HASH => {
            let name = dir.join(info.stream.name(number));
            let file = std::fs::File::open(&name).at(&name, "open")?;
            Arc::new(
                Dictionary::load(&file, meta.id, info.stream, number, meta.dictionary)
                    .at(&name, "read dictionary")?,
            )
        }
        _ => builtin()?,
    };
    Ok(dictionary)
}

/// A database handle on its own has no parent path. It cannot distinguish
/// a missing section from a file-backed override or a deletion.
pub(crate) fn require_legacy(tx: &impl Tables) -> Result<()> {
    if upgrade::has_source(tx)? {
        return Err(bad("section reader needs the previous block database"));
    }
    if !prune::intervals(tx)?.is_empty() {
        return Err(bad("section reader needs the block removal intervals"));
    }
    if let Some(files) = tx.table(FILES)? {
        if files.first()?.is_some() {
            return Err(bad("section reader needs the database's block directory"));
        }
    }
    for table in [catalog::BY_ID, catalog::FRAMES] {
        if let Some(rows) = tx.table(table)? {
            if rows.first()?.is_some() {
                return Err(bad("section reader needs the block catalog"));
            }
        }
    }
    Ok(())
}

impl BlockFiles {
    /// A read-only check under an offline database lock. Do not reserve
    /// names, repair, truncate, sync or unlink anything in this path.
    pub(crate) fn offline(tx: &redb::ReadTransaction, path: &Path) -> Result<Option<Arc<Self>>> {
        let Some(meta) = catalog::meta(tx)? else {
            require_legacy(tx)?;
            return Ok(None);
        };
        let dir = path
            .parent()
            .ok_or_else(|| bad("missing block store parent"))?
            .join(format!("blocks-{}", hex::encode(meta.id)));
        let infos = file_table(tx)?;
        let dictionary = load_dictionary(&dir, &meta, &infos)?;
        let mut readers = Readers::default();
        let mut streams = std::collections::BTreeSet::new();
        for (number, info) in infos {
            if number == 0 || number >= meta.next {
                return Err(bad("block file number outside reserved range"));
            }
            if info.seal.is_none() && !streams.insert(info.stream) {
                return Err(bad("two active files for one block stream"));
            }
            let name = dir.join(info.stream.name(number));
            let f = BlockFile::open(&dir, meta.id, number, info.stream, &dictionary)
                .at(&name, "open offline")?;
            f.check_recovered(info).at(&name, "check durable length")?;
            readers.add(&Arc::new(f))?;
        }
        Ok(Some(Arc::new(Self {
            id: meta.id,
            dir,
            dictionary,
            readers: RwLock::new(readers),
            writer: Mutex::new(Writer {
                stopped: Some("read-only inspection".into()),
                ..Default::default()
            }),
            waiting: Mutex::default(),
            pins: Arc::default(),
            repairs: None,
            source: RwLock::new(upgrade::Source::open(tx, path)?),
        })))
    }

    /// Reserve a name before making the first file, so a cut leaving a
    /// directory or an unpublished number can be cleaned by its owner.
    pub(crate) fn attach(db: &Arc<Database>, path: &Path) -> Result<Arc<Self>> {
        let snapshot = db.begin_read()?;
        let existing = catalog::meta(&snapshot)?;
        let source = upgrade::Source::open(&snapshot, path)?;
        let infos = file_table(&snapshot)?;
        drop(snapshot);
        let parent = path
            .parent()
            .ok_or_else(|| bad("missing block store parent"))?;
        let mut meta = match existing {
            Some(store) => store,
            None if infos.is_empty() => Store {
                id: rand::random(),
                dictionary: builtin()?.hash(),
                next: 1,
            },
            None => return Err(bad("block files without a store identity")),
        };
        let dir = parent.join(format!("blocks-{}", hex::encode(meta.id)));
        if existing.is_none() && dir.try_exists().at(&dir, "check")? {
            return Err(bad("block store name already exists"));
        }
        let files = Self::recover(dir, meta, &infos)?;
        *files.source.write().unwrap_or_else(|e| e.into_inner()) = source;
        if existing.is_none() || meta.dictionary != files.dictionary.hash() {
            meta.dictionary = files.dictionary.hash();
            let txn = crate::begin_write_qr(db)?;
            txn.open_table(STATE_META)?
                .insert(META, decode(meta.encode())?.as_slice())?;
            txn.commit()?;
        }
        references::initialize(db, &infos)?;
        active::initialize(db, &infos, &files)?;
        let mut open = OPEN.write().unwrap_or_else(|e| e.into_inner());
        open.retain(|(d, f)| d.strong_count() != 0 && f.strong_count() != 0);
        open.push((Arc::downgrade(db), Arc::downgrade(&files)));
        Ok(files)
    }

    /// Reopen precisely the files named by the recovered database. The
    /// power-cut harness exercises this same path on each distinct image.
    fn recover(dir: PathBuf, meta: Store, infos: &BTreeMap<u64, FileInfo>) -> Result<Arc<Self>> {
        let mut writer = Writer::default();
        if dir.try_exists().at(&dir, "check directory")? {
            writer.claim(&dir)?;
        }
        let dictionary = load_dictionary(&dir, &meta, infos)?;
        let mut readers = Readers::default();
        for (&number, &info) in infos {
            if number == 0 || number >= meta.next {
                return Err(bad("block file number outside reserved range"));
            }
            let name = dir.join(info.stream.name(number));
            let reader = if info.seal.is_some() {
                let f = BlockFile::open(&dir, meta.id, number, info.stream, &dictionary)
                    .at(&name, "open")?;
                f.check_recovered(info).at(&name, "check sealed length")?;
                Arc::new(f)
            } else {
                if writer.active.contains_key(&info.stream) {
                    return Err(bad("two active files for one block stream"));
                }
                let active = ActiveFile::resume(&dir, meta.id, number, info, &dictionary)
                    .at(&name, "recover")?;
                let f = active.reader();
                writer.active.insert(info.stream, active);
                f
            };
            readers.add(&reader)?;
        }
        let claimed = writer.claim.is_some();
        let files = Arc::new(Self {
            id: meta.id,
            dir,
            dictionary,
            readers: RwLock::new(readers),
            writer: Mutex::new(writer),
            waiting: Mutex::default(),
            pins: Arc::default(),
            repairs: Some(Mutex::default()),
            source: RwLock::default(),
        });
        if claimed {
            files.remove_abandoned(infos)?;
        }
        Ok(files)
    }

    /// Only recognize exact names inside this particular database's directory.
    fn remove_abandoned(&self, infos: &BTreeMap<u64, FileInfo>) -> Result<()> {
        let dir = &self.dir;
        if !dir.try_exists().at(dir, "check")? {
            return Ok(());
        }
        let mut removed = false;
        for entry in std::fs::read_dir(dir).at(dir, "list")? {
            let entry = entry.at(dir, "list")?;
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            if repair::is_staging_name(&name) {
                fs::remove_file(&entry.path()).at(&entry.path(), "remove abandoned repair")?;
                removed = true;
                continue;
            }
            let Some(n) = name
                .get(2..18)
                .and_then(|key| u64::from_str_radix(key, 16).ok())
            else {
                continue;
            };
            let Some(stream) = [Stream::Body, Stream::Proof]
                .into_iter()
                .find(|s| s.name(n) == name)
            else {
                continue;
            };
            if !infos.get(&n).is_some_and(|i| i.stream == stream) {
                fs::remove_file(&entry.path()).at(&entry.path(), "remove unpublished file")?;
                removed = true;
            }
        }
        if removed {
            fs::sync_dir(dir).at(dir, "sync removals")?;
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Writer>> {
        let w = self
            .writer
            .lock()
            .map_err(|_| StateError::BlockFilesStopped("writer panicked".into()))?;
        if let Some(error) = &w.stopped {
            return Err(StateError::BlockFilesStopped(error.clone()));
        }
        Ok(w)
    }

    pub(crate) fn ensure_writable(&self) -> Result<()> {
        drop(self.lock()?);
        Ok(())
    }

    /// Called under the redb writer before a durable commit or at shutdown.
    pub(crate) fn sync(&self) -> Result<()> {
        let mut w = self.lock()?;
        if let Err(e) = w.sync() {
            w.stopped = Some(e.to_string());
            return Err(e);
        }
        Ok(())
    }
}

impl Writer {
    fn claim(&mut self, dir: &Path) -> Result<()> {
        if self.claim.is_some() {
            return Ok(());
        }
        let path = dir.join("LOCK");
        let lock = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
        {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_new(&path),
            result => result,
        }
        .at(&path, "open lock")?;
        lock.try_lock()
            .map_err(std::io::Error::from)
            .at(&path, "lock")?;
        self.claim = Some(lock);
        Ok(())
    }

    fn sync(&mut self) -> Result<()> {
        for active in self.active.values_mut() {
            active.sync().at(active.reader().path(), "sync")?;
        }
        Ok(())
    }
}
