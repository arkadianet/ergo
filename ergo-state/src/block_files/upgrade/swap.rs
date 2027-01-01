//! A synced intent protects the gap between the two renames. Recovery
//! rolls back to the original if the replacement has no public name yet.
use super::*;
use std::io::{ErrorKind, Read};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Intent,
    Table { copy: bool, name: String, rows: u64 },
    Checked,
    Moved,
    Installed,
    Finished,
}

pub(super) fn regular(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(bad(&format!(
            "expected a regular file at {}",
            path.display()
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).at(path, "inspect"),
    }
}

struct Paths<'a> {
    state: &'a Path,
    dir: &'a Path,
    marker: PathBuf,
}

impl<'a> Paths<'a> {
    fn new(state: &'a Path) -> Result<Self> {
        let dir = state.parent().ok_or_else(|| bad("state has no parent"))?;
        let mut marker = state.as_os_str().to_owned();
        marker.push(".block-swap");
        Ok(Self {
            state,
            dir,
            marker: marker.into(),
        })
    }

    fn sync(&self) -> Result<()> {
        fs::sync_dir(self.dir).at(self.dir, "sync state directory")
    }

    fn next(&self, origin: Origin) -> PathBuf {
        self.dir
            .join(format!("new-state-{}.redb", hex::encode(origin.nonce)))
    }

    fn begin(&self, origin: Origin) -> Result<()> {
        if regular(&self.marker)?
            || regular(&origin.previous(self.state))?
            || regular(&self.next(origin))?
        {
            return Err(bad("block upgrade destination exists"));
        }
        let temp = self.next(origin).with_extension("intent");
        let file = fs::create_new(&temp).at(&temp, "create swap record")?;
        fs::write_all_at(&file, &temp, &origin.encode(), 0).at(&temp, "write swap record")?;
        fs::sync(&file, &temp).at(&temp, "sync swap record")?;
        drop(file);
        fs::rename(&temp, &self.marker).at(&self.marker, "publish swap record")?;
        self.sync()
    }

    fn finish(&self) -> Result<()> {
        fs::remove_file(&self.marker).at(&self.marker, "retire swap record")?;
        self.sync()
    }
}

/// A direct store open cannot repair the directory without the node's
/// directory lock. In particular it must never create an empty database
/// between the two renames.
pub(crate) fn require_settled(path: &Path) -> Result<()> {
    if regular(&Paths::new(path)?.marker)? {
        return Err(bad(
            "unfinished block storage upgrade, start the node to recover the state database",
        ));
    }
    Ok(())
}

/// Called under the exclusive data directory lock, before opening or
/// creating a state database. A foreign file is never replaced.
pub fn recover(path: &Path) -> Result<bool> {
    let paths = Paths::new(path)?;
    if !regular(&paths.marker)? {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&paths.marker)
        .at(&paths.marker, "open swap record")?
        .take(Origin::LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .at(&paths.marker, "read swap record")?;
    let origin = Origin::parse(&bytes)?;
    let old = origin.previous(path);
    let next = paths.next(origin);
    let live = regular(path)?;
    let moved = regular(&old)?;
    if !live && !moved {
        return Err(bad("neither state database survived the block swap"));
    }
    if moved {
        // The original was closed before the first rename. Never dirty
        // the source when restarting after a later directory operation.
        let db = Database::builder()
            .set_cache_size(CACHE)
            .open_read_only(&old)?;
        origin.check(&db.begin_read()?)?;
    } else {
        // An interruption during copying can leave the original dirty.
        let db = Database::builder().set_cache_size(CACHE).open(path)?;
        origin.check(&db.begin_read()?)?;
    }
    if live && moved {
        let db = Database::builder()
            .set_cache_size(CACHE)
            .open_read_only(path)?;
        let tx = db.begin_read()?;
        if regular(&next)?
            || pending(&tx)? != Some(origin)
            || catalog::meta(&tx)?.is_none_or(|m| m.id != origin.store)
        {
            return Err(bad("unexpected replacement during block swap"));
        }
        paths.sync()?;
    } else {
        if moved {
            fs::rename(&old, path).at(path, "restore previous state")?;
            paths.sync()?;
        }
        // The unpredictable staging name was reserved by this intent
        // before creation. No public database points at it.
        if regular(&next)? {
            fs::remove_file(&next).at(&next, "discard partial state copy")?;
            paths.sync()?;
        }
    }
    paths.finish()?;
    Ok(true)
}

/// Replace just the main database, preserving the tree, wallet, headers,
/// modifier tags, pruning state and any already-applied file references.
/// The caller owns the data directory lock and has checked free space.
pub fn split(path: &Path, mut progress: impl FnMut(Phase) -> Result<()>) -> Result<bool> {
    let paths = Paths::new(path)?;
    recover(path)?;
    if !regular(path)? {
        return Ok(false);
    }
    let db = Arc::new(Database::builder().set_cache_size(CACHE).open(path)?);
    {
        let tx = db.begin_read()?;
        if has_source(&tx)?
            || tx
                .table(BLOCK_SECTIONS)?
                .map(|t| t.len())
                .transpose()?
                .unwrap_or(0)
                == 0
        {
            return Ok(false);
        }
        if crate::tree_files::TreeRow::read(&tx)?.is_none() {
            if crate::tree_files::expected_state(&tx)?.is_some()
                || tx
                    .table(crate::store::AVL_NODES)?
                    .map(|t| t.len())
                    .transpose()?
                    .unwrap_or(0)
                    != 0
            {
                return Err(bad(
                    "convert the state tree before moving historical blocks",
                ));
            }
        } else {
            crate::tree_files::NodeReader::open_offline(path, &tx)?;
        }
        if crate::reader::committed_tip_in(&tx)?.is_some() {
            crate::maintenance::inspect_tip(&tx)?;
        }
    }
    let files = BlockFiles::attach(&db, path)?;
    let tx = crate::begin_write_qr(&db)?;
    let nonce: [u8; 16] = rand::random();
    tx.open_table(STATE_META)?.insert(NONCE, nonce.as_slice())?;
    tx.commit()?;
    let source = db.begin_read()?;
    let origin = Origin::for_tx(&source)?;
    paths.begin(origin)?;
    progress(Phase::Intent)?;
    let next = paths.next(origin);
    copy::build(&next, &source, origin, &mut progress)?;
    drop((source, files, db));
    paths.sync()?;
    progress(Phase::Checked)?;
    let old = origin.previous(path);
    if regular(&old)? {
        return Err(bad("previous block path is occupied"));
    }
    fs::rename(path, &old).at(&old, "retain previous block database")?;
    paths.sync()?;
    progress(Phase::Moved)?;
    fs::rename(&next, path).at(path, "install state copy")?;
    paths.sync()?;
    progress(Phase::Installed)?;
    paths.finish()?;
    progress(Phase::Finished)?;
    Ok(true)
}
