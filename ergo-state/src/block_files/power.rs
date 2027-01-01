//! What a recovered database promises about its block files. Snapshot
//! these independently of the tree row. Two redb commits at the same
//! height may name entirely different block file ends.
use super::*;
use ergo_storage::block::Decoder;
use std::collections::BTreeSet;

#[derive(Default, Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Promises {
    meta: Option<[u8; 58]>,
    chain: BTreeMap<u64, Id>,
    files: BTreeMap<u64, [u8; 38]>,
    locations: BTreeSet<Location>,
    ids: BTreeMap<Id, Vec<Location>>,
    applied: BTreeMap<Location, Vec<(u32, u32)>>,
    headers: BTreeSet<Id>,
}

#[derive(Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Observed {
    pub chain: BTreeMap<u64, Id>,
    pub sealed: usize,
    pub catalog_files: usize,
    pub displaced: BTreeSet<Id>,
    pub headers: BTreeSet<Id>,
    pub sections: BTreeMap<Id, Id>,
}

impl Promises {
    pub(crate) fn read(tx: &redb::ReadTransaction) -> Result<Self> {
        let mut result = Self::default();
        let Some(store) = catalog::meta(tx)? else {
            return Ok(result);
        };
        result.meta = Some(decode(store.encode())?);
        if let Some(chain) = tx.table(crate::store::CHAIN_INDEX)? {
            for row in chain.iter()? {
                let (k, v) = row?;
                result.chain.insert(
                    k.value(),
                    v.value().try_into().map_err(|_| bad("chain ID"))?,
                );
            }
        }
        if let Some(headers) = tx.table(crate::store::HEADERS)? {
            for row in headers.iter()? {
                result
                    .headers
                    .insert(row?.0.value().try_into().map_err(|_| bad("header ID"))?);
            }
        }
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
            let mut previous = BTreeMap::new();
            for row in rows.iter()? {
                let (k, v) = row?;
                let row = decode(Applied::decode(k.value(), v.value()))?;
                if previous
                    .insert(row.stream, row.last)
                    .is_some_and(|last| last > row.first)
                {
                    return Err(bad("applied intervals out of order"));
                }
                let info = catalog::info(tx, row.at.number)?;
                let intervals = result.applied.entry(row.at).or_default();
                if info.stream != row.stream
                    || intervals.last().is_some_and(|&(_, last)| last >= row.first)
                {
                    return Err(bad("wrong or overlapping applied location"));
                }
                result.locations.insert(row.at);
                intervals.push((row.first, row.last));
            }
        }
        if let Some(rows) = tx.table(catalog::BY_ID)? {
            for row in rows.iter()? {
                let (k, v) = row?;
                let id = k.value().try_into().map_err(|_| bad("section key"))?;
                if let ById::Present { frames, .. } = decode(ById::decode(id, v.value()))? {
                    result.locations.extend(frames.iter().copied());
                    result.ids.insert(id, frames);
                } else {
                    result.ids.insert(id, vec![]);
                }
            }
        }
        Ok(result)
    }

    /// Verify the bytes promised by every row after every distinct cut.
    pub(crate) fn check(&self, root: &Path) -> Result<Observed> {
        let Some(bytes) = self.meta else {
            return Ok(Observed::default());
        };
        let meta = decode(Store::decode(&bytes))?;
        let directory = root.join(format!("blocks-{}", hex::encode(meta.id)));
        let mut infos = BTreeMap::new();
        for (&number, bytes) in &self.files {
            infos.insert(number, decode(FileInfo::decode(bytes))?);
        }
        let files = BlockFiles::recover(directory, meta, &infos)?;
        if !infos.is_empty() && meta.dictionary != files.dictionary.hash() {
            return Err(bad("wrong recovered dictionary"));
        }
        self.reconstruct(&files, &infos)
    }

    /// Compare the public section lookup with a physical reconstruction
    /// once the entire database has been reopened, before writing again.
    pub(crate) fn read_back(&self, store: &crate::store::StateStore) -> Result<()> {
        if self.locations.is_empty() {
            return Ok(());
        }
        let db = store.db_arc();
        let files = of(&db).ok_or_else(|| bad("missing files on restart"))?;
        let infos = file_table(&db.begin_read()?)?;
        for (id, digest) in self.reconstruct(&files, &infos)?.sections {
            let bytes = store
                .get_block_section(&id)?
                .ok_or_else(|| bad("missing section on restart"))?;
            if hash(&bytes) != digest {
                return Err(bad("wrong section on restart"));
            }
        }
        Ok(())
    }

    fn reconstruct(&self, files: &BlockFiles, infos: &BTreeMap<u64, FileInfo>) -> Result<Observed> {
        let mut observed = Observed {
            chain: self.chain.clone(),
            catalog_files: infos.len(),
            headers: self.headers.clone(),
            displaced: self
                .ids
                .iter()
                .filter_map(|(id, refs)| (!refs.is_empty()).then_some(*id))
                .collect(),
            ..Default::default()
        };
        let mut decoder = decode(Decoder::new(&files.dictionary))?;
        let mut readers = BTreeMap::new();
        for (&number, &info) in infos {
            let f = files.reader(number)?;
            if let Some(seal) = info.seal {
                decode(seal.verify(&decode(std::fs::File::open(f.path()))?))?;
                observed.sealed += 1;
            }
            readers.insert(number, (f, info));
        }
        // Reconstruct independently from the physical pieces. Each
        // comparison uses full IDs and exact bytes, including witnesses.
        let mut sections: BTreeMap<Id, (u32, Vec<u8>)> = BTreeMap::new();
        for &at in &self.locations {
            let (reader, info) = readers.get(&at.number).ok_or_else(|| bad("missing file"))?;
            let frame = decode(reader.read(*info, at, &mut decoder, true))?;
            for (p, bytes) in frame.pieces() {
                let id = p.section.id;
                let visible = match self.ids.get(&id) {
                    Some(refs) => refs.contains(&at),
                    None => self.applied.get(&at).is_some_and(|ranges| {
                        ranges
                            .iter()
                            .any(|&(first, last)| (first..=last).contains(&p.section.height))
                    }),
                };
                if visible {
                    let (len, body) = sections.entry(id).or_insert((p.section.length, vec![]));
                    if *len != p.section.length || p.offset as usize != body.len() {
                        return Err(bad("wrong continuation after a cut"));
                    }
                    body.extend_from_slice(bytes);
                }
            }
            for (id, refs) in &self.ids {
                if refs.contains(&at) && !frame.parts().iter().any(|p| &p.section.id == id) {
                    return Err(bad("missing promised section"));
                }
            }
        }
        for (id, (length, bytes)) in sections {
            if bytes.len() != length as usize {
                return Err(bad("short block section after a cut"));
            }
            observed.sections.insert(id, hash(&bytes));
        }
        Ok(observed)
    }
}

/// Make the next frame enter the same seal-and-retry path as a full file.
/// Tiny fixtures keep the exhaustive crash images small.
pub(crate) fn rollover(db: &Database, stream: Stream) {
    let files = of(db).unwrap();
    let mut writer = files.lock().unwrap();
    assert!(writer.active.contains_key(&stream));
    writer.rollover = Some(stream);
}
