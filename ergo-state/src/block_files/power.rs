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
    applied: BTreeMap<Location, (u32, u32)>,
    headers: BTreeSet<Id>,
}

#[derive(Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Observed {
    pub headers: BTreeSet<Id>,
    pub sections: BTreeMap<Id, Id>,
}

impl Promises {
    pub(crate) fn read(tx: &redb::ReadTransaction) -> Result<Self> {
        let mut result = Self::default();
        let Some(store) = catalog::meta(tx)? else {
            return Ok(result);
        };
        result.dir = format!("blocks-{}", hex::encode(store.id));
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
            for row in rows.iter()? {
                let (k, v) = row?;
                let row = decode(Applied::decode(k.value(), v.value()))?;
                result.locations.insert(row.at);
                result.applied.insert(row.at, (row.first, row.last));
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
        let mut observed = Observed {
            headers: self.headers.clone(),
            ..Default::default()
        };
        if self.files.is_empty() && self.locations.is_empty() {
            return Ok(observed);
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
                    None => self
                        .applied
                        .get(&at)
                        .is_some_and(|&(first, last)| (first..=last).contains(&p.section.height)),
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
