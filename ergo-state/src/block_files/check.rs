//! Offline verification. Check all physical frames, then validate every
//! reference independently, including catalog hashes and split sections.
//! Only four bytes per physical frame survive the first pass.
use super::*;
use ergo_storage::block::{Decoder, Part};
use redb::{ReadTransaction, ReadableTableMetadata};
use serde::Serialize;

#[derive(Default, Debug, Clone, Eq, PartialEq, Serialize)]
pub struct BlockFilesReport {
    pub files: u64,
    pub sealed: u64,
    pub file_bytes: u64,
    pub frames: u64,
    pub decoded_bytes: u64,
    pub applied_intervals: u64,
    pub by_id: u64,
    pub deletions: u64,
}

struct Physical {
    info: FileInfo,
    offsets: Vec<u32>,
    links: u64,
}

impl Physical {
    fn check(&mut self, at: Location, stream: Stream) -> Result<()> {
        if self.info.stream != stream || self.offsets.binary_search(&at.offset).is_err() {
            return Err(bad("reference does not point to a physical block frame"));
        }
        self.links += 1;
        Ok(())
    }
}

#[derive(Default)]
struct Continuation {
    open: Option<(Section, u32)>,
    last: Option<(u32, u8)>,
}

impl Continuation {
    fn add(&mut self, p: &Part) -> Result<()> {
        let section = p.section;
        let key = (section.height, section.kind);
        if p.offset == 0 {
            if self.open.is_some() || self.last.is_some_and(|prev| prev >= key) {
                return Err(bad("missing continuation or repeated applied section"));
            }
            self.last = Some(key);
        } else if self.open != Some((section, p.offset)) {
            return Err(bad("invalid section continuation"));
        }
        let end = p.offset + p.length;
        self.open = (end != section.length).then_some((section, end));
        Ok(())
    }
}

fn physical(
    files: &BlockFiles,
    tx: &ReadTransaction,
    report: &mut BlockFilesReport,
    progress: &mut impl FnMut() -> Result<()>,
) -> Result<BTreeMap<u64, Physical>> {
    let mut result = BTreeMap::new();
    let mut decoder = decode(Decoder::new(&files.dictionary))?;
    let plans = tx.table(active::PLANS)?;
    let mut layouts = 0;
    for (number, info) in file_table(tx)? {
        progress()?;
        let f = files.reader(number)?;
        let mut offsets = Vec::new();
        let mut interrupted = None;
        let checked = f.inspect_with_prefix(info, &mut decoder, |at, frame, prefix| {
            if let Some(table) = plans.as_ref().filter(|_| info.seal.is_none()) {
                let raw = table
                    .get(active::key(number, at.offset).as_slice())
                    .map_err(std::io::Error::other)?;
                if raw
                    .as_ref()
                    .and_then(|v| v.value().strip_prefix(at.hash.as_slice()))
                    != Some(prefix)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "active recovery layout or hash mismatch",
                    ));
                }
                layouts += 1;
            }
            if let Err(e) = progress() {
                interrupted = Some(e);
                return Err(std::io::Error::other("block inspection interrupted"));
            }
            offsets.push(at.offset);
            report.frames += 1;
            for part in frame.parts() {
                report.decoded_bytes += u64::from(part.length);
            }
            Ok(())
        });
        if let Some(e) = interrupted {
            return Err(e);
        }
        checked.at(f.path(), "inspect block file")?;
        report.files += 1;
        report.sealed += u64::from(info.seal.is_some());
        report.file_bytes += std::fs::metadata(f.path())
            .at(f.path(), "stat block file")?
            .len();
        result.insert(
            number,
            Physical {
                info,
                offsets,
                links: 0,
            },
        );
    }
    if plans.map(|p| p.len()).transpose()?.unwrap_or(0) != layouts {
        return Err(bad("orphaned active recovery layout"));
    }
    Ok(result)
}

/// Verify exactly the block store named by this stopped database. No
/// creation, recovery, truncation or parity repair takes place here.
pub fn inspect_block_files(
    path: &Path,
    tx: &ReadTransaction,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<Option<BlockFilesReport>> {
    let Some(files) = BlockFiles::offline(tx, path)? else {
        return Ok(None);
    };
    let mut report = BlockFilesReport::default();
    let mut entries = physical(&files, tx, &mut report, &mut progress)?;
    let removed = prune::intervals(tx)?;
    let counts = tx.table(references::COUNTS)?;
    let heights = tx.table(crate::store::SECTION_HEIGHT_INDEX)?;
    if let Some(rows) = tx.table(catalog::FRAMES)? {
        let mut last = BTreeMap::new();
        let mut sections = BTreeMap::<Stream, Continuation>::new();
        for row in rows.iter()? {
            progress()?;
            let (k, v) = row?;
            let row = decode(Applied::decode(k.value(), v.value()))?;
            if last
                .insert(row.stream, row.last)
                .is_some_and(|h| h > row.first)
                || removed
                    .iter()
                    .any(|r| row.first < r.end && r.start <= row.last)
            {
                return Err(bad("overlapping or pruned applied interval"));
            }
            let at = row.at;
            let entry = entries
                .get_mut(&at.number)
                .ok_or_else(|| bad("absent applied block file"))?;
            entry.check(at, row.stream)?;
            let f = files.reader(at.number)?;
            let parts = f
                .read_parts(entry.info, at)
                .at(f.path(), "verify applied frame hash")?;
            if parts[0].section.height > row.first
                || parts.last().unwrap().section.height < row.last
            {
                return Err(bad("applied interval outside frame"));
            }
            for part in parts {
                let s = part.section;
                if !(row.first..=row.last).contains(&s.height) {
                    continue;
                }
                let heights = heights
                    .as_ref()
                    .ok_or_else(|| bad("missing section height table"))?;
                if heights
                    .get(s.id.as_slice())?
                    .is_none_or(|h| h.value() != s.height)
                {
                    return Err(bad("incorrect applied section height"));
                }
                sections.entry(row.stream).or_default().add(&part)?;
            }
            report.applied_intervals += 1;
        }
        if sections.values().any(|s| s.open.is_some()) {
            return Err(bad("incomplete applied section"));
        }
    }
    let side = tx.table(references::HEIGHTS)?;
    let mut indexed = 0;
    if let Some(rows) = tx.table(catalog::BY_ID)? {
        for row in rows.iter()? {
            progress()?;
            let (k, v) = row?;
            let id = k
                .value()
                .try_into()
                .map_err(|_| bad("invalid section ID"))?;
            let ById::Present { section, frames } = decode(ById::decode(id, v.value()))? else {
                report.deletions += 1;
                continue;
            };
            if section.height != 0 && counts.is_some() {
                let key = references::height_key(section.height, &id);
                if side
                    .as_ref()
                    .ok_or_else(|| bad("missing by-ID height index"))?
                    .get(key.as_slice())?
                    .is_none()
                {
                    return Err(bad("missing by-ID height"));
                }
                indexed += 1;
            }
            let stream = decode(Stream::for_kind(section.kind))?;
            for at in frames {
                entries
                    .get_mut(&at.number)
                    .ok_or_else(|| bad("absent by-ID block file"))?
                    .check(at, stream)?;
            }
            if files.presence(tx, &[id])? != [Some(true)] {
                return Err(bad("by-ID reference to removed section"));
            }
            report.by_id += 1;
        }
    }
    if side.map(|t| t.len()).transpose()?.unwrap_or(0) != indexed {
        return Err(bad("orphaned by-ID height"));
    }
    if let Some(counts) = counts {
        if counts.len()? != report.files {
            return Err(bad("wrong number of tracked block files"));
        }
        for (n, entry) in entries {
            if counts.get(n)?.is_none_or(|got| got.value() != entry.links) {
                return Err(bad("block file reference count mismatch"));
            }
        }
    }
    Ok(Some(report))
}
