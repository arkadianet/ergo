//! Copy by the actual redb types. A raw byte key would change the
//! comparator of number- and tuple-keyed tables.
use super::*;
use blake2::{digest::consts::U32, Blake2b, Digest};
use redb::{MultimapTableHandle, TableHandle, Value, WriteTransaction};

#[derive(Debug, PartialEq)]
struct Fingerprint {
    schema: &'static str,
    rows: u64,
    hash: Id,
}
type Inventory = BTreeMap<String, Fingerprint>;

fn retained(
    read: &ReadTransaction,
    write: Option<&WriteTransaction>,
    progress: &mut impl FnMut(Phase) -> Result<()>,
) -> Result<Inventory> {
    if let Some(handle) = read.list_multimap_tables()?.next() {
        return Err(bad(&format!(
            "unsupported state multimap {}",
            handle.name()
        )));
    }
    let mut result = Inventory::new();
    for handle in read.list_tables()? {
        let name = handle.name();
        if name == UPGRADE.name() {
            if write.is_some() && !read.open_table(UPGRADE)?.is_empty()? {
                return Err(bad("state already has a block upgrade table"));
            }
            continue;
        }
        if name == BLOCK_SECTIONS.name() || name == crate::store::AVL_NODES.name() {
            if write.is_none() {
                return Err(bad("unexpected historical data in the small database"));
            }
            continue;
        }
        let mut found = None;
        macro_rules! check {
            ($k:ty, $v:ty) => {
                if found.is_none() {
                    let def = TableDefinition::<$k, $v>::new(name);
                    match read.open_table(def) {
                        Ok(table) => {
                            let mut sink = write.map(|tx| tx.open_table(def)).transpose()?;
                            let mut fingerprint = Blake2b::<U32>::new();
                            let mut rows = 0u64;
                            for pair in table.iter()? {
                                let (key, value) = pair?;
                                let k = key.value();
                                let v = value.value();
                                let kb = <$k as Value>::as_bytes(&k);
                                let vb = <$v as Value>::as_bytes(&v);
                                let key_bytes: &[u8] = kb.as_ref();
                                let value_bytes: &[u8] = vb.as_ref();
                                for bytes in [key_bytes, value_bytes] {
                                    fingerprint.update((bytes.len() as u64).to_le_bytes());
                                    fingerprint.update(bytes);
                                }
                                if let Some(sink) = &mut sink {
                                    if sink.insert(&k, &v)?.is_some() {
                                        return Err(bad("duplicate row in state copy"));
                                    }
                                }
                                rows += 1;
                                if rows.is_multiple_of(4096) {
                                    progress(Phase::Table {
                                        copy: write.is_some(),
                                        name: name.to_owned(),
                                        rows,
                                    })?;
                                }
                            }
                            if rows != table.len()? {
                                return Err(bad("row count changed in state copy"));
                            }
                            found = Some(Fingerprint {
                                schema: concat!(stringify!($k), " -> ", stringify!($v)),
                                rows,
                                hash: fingerprint.finalize().into(),
                            });
                            progress(Phase::Table {
                                copy: write.is_some(),
                                name: name.to_owned(),
                                rows,
                            })?;
                        }
                        Err(redb::TableError::TableTypeMismatch { .. }) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            };
        }
        crate::redb_migration::supported_schemas!(check);
        check!([u8; 32], u32);
        check!((), (u32, [u8; 32]));
        check!([u8; 36], ());
        check!(u32, u32);
        check!(u64, u64);
        check!(&[u8], ());
        check!(&str, &str);
        result.insert(
            name.to_owned(),
            found.ok_or_else(|| bad(&format!("unsupported state table {name}")))?,
        );
    }
    Ok(result)
}

pub(super) fn build(
    path: &Path,
    source: &ReadTransaction,
    origin: Origin,
    progress: &mut impl FnMut(Phase) -> Result<()>,
) -> Result<()> {
    let file = fs::create_new(path).at(path, "reserve state copy")?;
    let db = Database::builder()
        .set_cache_size(CACHE)
        .create_with_backend(redb::backends::FileBackend::new(file)?)?;
    let tx = crate::begin_write_qr(&db)?;
    let original = retained(source, Some(&tx), progress)?;
    tx.open_table(UPGRADE)?
        .insert(PENDING, origin.encode().as_slice())?;
    tx.commit()?;
    drop(db);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .at(path, "open state copy")?;
    fs::sync(&file, path).at(path, "sync state copy")?;
    drop(file);
    let db = Database::builder()
        .set_cache_size(CACHE)
        .open_read_only(path)?;
    let read = db.begin_read()?;
    if pending(&read)? != Some(origin) || retained(&read, None, progress)? != original {
        return Err(bad("state copy did not verify"));
    }
    Ok(())
}
