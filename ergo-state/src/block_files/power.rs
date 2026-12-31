//! What a recovered database promises about its block files. Snapshot
//! these independently of the tree row. Two redb commits at the same
//! height may name entirely different block file ends.
use super::*;
use ergo_storage::block::Decoder;
use std::collections::BTreeSet;

#[derive(Default, Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Promises {
    dir: String,
    files: BTreeMap<u64, [u8; 38]>,
    locations: BTreeSet<Location>,
    ids: BTreeMap<Id, Vec<Location>>,
}

impl Promises {
    pub(crate) fn read(tx: &redb::ReadTransaction) -> Result<Self> {
        let mut result = Self::default();
        let Some(store) = catalog::meta(tx)? else {
            return Ok(result);
        };
        result.dir = format!("blocks-{}", hex::encode(store.id));
        if let Some(files) = tx.table(FILES)? {
            for row in files.iter()? {
                let (n, raw) = row?;
                result.files.insert(
                    n.value(),
                    raw.value().try_into().map_err(|_| bad("file row"))?,
                );
            }
        }
        if let Some(rows) = tx.table(catalog::FRAMES)? {
            for row in rows.iter()? {
                let (k, v) = row?;
                result
                    .locations
                    .insert(decode(Applied::decode(k.value(), v.value()))?.at);
            }
        }
        if let Some(rows) = tx.table(catalog::BY_ID)? {
            for row in rows.iter()? {
                let (k, v) = row?;
                let id = k.value().try_into().map_err(|_| bad("section key"))?;
                if let ById::Present { frames, .. } = decode(ById::decode(id, v.value()))? {
                    result.locations.extend(frames.iter().copied());
                    result.ids.insert(id, frames);
                }
            }
        }
        Ok(result)
    }

    /// Verify the bytes promised by every row after every distinct cut.
    pub(crate) fn check(&self, root: &Path) -> Result<()> {
        if self.files.is_empty() && self.locations.is_empty() {
            return Ok(());
        }
        let directory = root.join(&self.dir);
        let dict = builtin()?;
        let mut decoder = decode(Decoder::new(&dict))?;
        let mut readers = BTreeMap::new();
        for (&number, bytes) in &self.files {
            let info = decode(FileInfo::decode(bytes))?;
            let f = decode(BlockFile::open(&directory, number, info.stream, &dict))?;
            decode(f.check_recovered(info))?;
            readers.insert(number, (f, info));
        }
        for &at in &self.locations {
            let (reader, info) = readers.get(&at.number).ok_or_else(|| bad("missing file"))?;
            let frame = decode(reader.read(*info, at, &mut decoder, true))?;
            for (id, refs) in &self.ids {
                if refs.contains(&at) && !frame.parts().iter().any(|p| &p.section.id == id) {
                    return Err(bad("missing promised section"));
                }
            }
        }
        Ok(())
    }
}
