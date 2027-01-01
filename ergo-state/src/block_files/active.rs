//! Keep the layout of the two unfinished files in the same state
//! transaction as their frame hashes. A damaged sector can include
//! the part table as well as the payload. A sealed file has parity.
use super::*;
use ergo_storage::block::{Decoder, RecoveryPlan};
use redb::{TableDefinition, WriteTransaction};

pub(super) const PLANS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_active_v1");

pub(super) fn key(n: u64, offset: u32) -> [u8; 12] {
    let mut k = [0; 12];
    k[..8].copy_from_slice(&n.to_be_bytes());
    k[8..].copy_from_slice(&offset.to_be_bytes());
    k
}

pub(super) fn record(tx: &WriteTransaction, at: Location, prefix: &[u8]) -> Result<()> {
    let value = [at.hash.as_slice(), prefix].concat();
    if tx
        .open_table(PLANS)?
        .insert(key(at.number, at.offset).as_slice(), value.as_slice())?
        .is_some()
    {
        return Err(bad("reused active block frame"));
    }
    Ok(())
}

pub(super) fn clear(tx: &WriteTransaction, n: u64) -> Result<()> {
    tx.open_table(PLANS)?.retain_in(
        key(n, 0).as_slice()..=key(n, u32::MAX).as_slice(),
        |_, _| false,
    )?;
    Ok(())
}

pub(super) fn plan(tx: &impl Tables, at: Location, stream: Stream) -> Result<RecoveryPlan> {
    let table = tx
        .table(PLANS)?
        .ok_or_else(|| bad("missing active layouts"))?;
    let raw = table
        .get(key(at.number, at.offset).as_slice())?
        .ok_or_else(|| bad("missing active frame layout"))?;
    let prefix = raw
        .value()
        .strip_prefix(at.hash.as_slice())
        .ok_or_else(|| bad("active frame hash disagrees with catalog"))?;
    let plan = decode(RecoveryPlan::parse(stream, prefix))?;
    if plan.encoded_len() != at.length as usize {
        return Err(bad("active layout disagrees with frame length"));
    }
    Ok(plan)
}

/// Earlier provisional builds did not keep the layouts. Recover them
/// from complete, checked active frames, only if the whole table is absent.
/// Publication still requires the original independent catalog hash.
pub(super) fn initialize(
    db: &Database,
    infos: &BTreeMap<u64, FileInfo>,
    files: &BlockFiles,
) -> Result<()> {
    if infos.values().all(|i| i.seal.is_some()) || db.begin_read()?.table(PLANS)?.is_some() {
        return Ok(());
    }
    let tx = crate::begin_write_qr(db)?;
    tx.open_table(PLANS)?;
    let mut decoder = decode(Decoder::new(&files.dictionary))?;
    for (&n, &info) in infos.iter().filter(|(_, i)| i.seal.is_none()) {
        let reader = files.reader(n)?;
        reader
            .inspect_with_prefix(info, &mut decoder, |at, _, prefix| {
                record(&tx, at, prefix).map_err(std::io::Error::other)
            })
            .at(reader.path(), "recover active layouts")?;
    }
    tx.commit()?;
    Ok(())
}

/// Compare every byte with the writer's original hashes in the same
/// sequential pass used for parity. Never bless damaged bytes with a
/// fresh seal. The scratch space is bounded by one encoded frame.
pub(super) fn seal(
    tx: &WriteTransaction,
    full: ActiveFile,
    store: [u8; 16],
    dict: &Dictionary,
) -> Result<FileInfo> {
    let reader = full.reader();
    let info = full.info();
    let number = reader.number();
    let prefix = decode(dict.prefix(store, info.stream, number))?;
    let mut position = 0;
    let mut frame = Vec::new();
    let mut expected = None;
    let table = tx.open_table(PLANS)?;
    let (first, last) = (key(number, 0), key(number, u32::MAX));
    let mut rows = table.range(first.as_slice()..=last.as_slice())?;
    let mut row = rows.next().transpose()?;
    let mut check = |mut page: &[u8]| -> Result<()> {
        if position < prefix.len() {
            if prefix[position..].get(..page.len()) != Some(page) {
                return Err(bad("block file prefix changed before sealing"));
            }
            position += page.len();
            return Ok(());
        }
        while !page.is_empty() {
            if expected.is_none() {
                let here = key(number, position as u32);
                if row.as_ref().is_none_or(|(k, _)| k.value() != here) {
                    // Padding must run to the next plan at a page boundary
                    // or start at exactly the last committed byte. Zeroes
                    // cannot substitute for a missing final frame.
                    let next = position + page.len();
                    let gap = match &row {
                        Some((k, _)) => {
                            next < info.end as usize && k.value() == key(number, next as u32)
                        }
                        None => position == info.end as usize,
                    };
                    if !gap
                        || position.is_multiple_of(ergo_storage::PAGE)
                        || page.iter().any(|&b| b != 0)
                    {
                        return Err(bad("missing active layout or invalid block file padding"));
                    }
                    position = next;
                    return Ok(());
                }
                let (id, header) = row
                    .as_ref()
                    .expect("matched frame")
                    .1
                    .value()
                    .split_first_chunk::<32>()
                    .ok_or_else(|| bad("short active layout"))?;
                let plan = decode(RecoveryPlan::parse(info.stream, header))?;
                if position + plan.encoded_len() > info.end as usize {
                    return Err(bad("active layout exceeds committed end"));
                }
                expected = Some((*id, plan.encoded_len()));
            }
            let (id, len) = expected.unwrap();
            let n = page.len().min(len - frame.len());
            frame.extend_from_slice(&page[..n]);
            page = &page[n..];
            position += n;
            if frame.len() == len {
                let prefix = &row.as_ref().expect("current frame").1.value()[32..];
                if hash(&frame) != id || !frame.starts_with(prefix) {
                    return Err(bad("block frame changed before sealing"));
                }
                row = rows.next().transpose()?;
                expected = None;
                frame.clear();
            }
        }
        Ok(())
    };
    let sealed = full
        .seal_checked(|page| check(page).map_err(std::io::Error::other))
        .at(reader.path(), "seal")?;
    if expected.is_some() || row.is_some() || position != sealed.end as usize {
        return Err(bad("incomplete active block file"));
    }
    drop(row);
    drop(rows);
    drop(table);
    clear(tx, number)?;
    Ok(sealed)
}

pub(super) fn verify_frames(
    tx: &redb::ReadTransaction,
    source: &std::fs::File,
    number: u64,
    info: FileInfo,
    dict: &Dictionary,
    progress: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    let plans = tx
        .table(PLANS)?
        .ok_or_else(|| bad("missing active layouts"))?;
    let mut end = dict.first_frame();
    let mut data = Vec::new();
    let mut decoder = decode(Decoder::new(dict))?;
    let (first, last) = (key(number, 0), key(number, u32::MAX));
    for row in plans.range(first.as_slice()..=last.as_slice())? {
        progress()?;
        let (k, v) = row?;
        let key: [u8; 12] = k
            .value()
            .try_into()
            .map_err(|_| bad("invalid active layout key"))?;
        let offset = u32::from_be_bytes(key[8..].try_into().unwrap());
        let (id, prefix) = v
            .value()
            .split_first_chunk::<32>()
            .ok_or_else(|| bad("short active layout"))?;
        let plan = decode(RecoveryPlan::parse(info.stream, prefix))?;
        if offset != end && offset != end.next_multiple_of(ergo_storage::PAGE as u32) {
            return Err(bad("incomplete coverage of active block file"));
        }
        end = offset
            .checked_add(plan.encoded_len() as u32)
            .filter(|&end| end <= info.end)
            .ok_or_else(|| bad("invalid active repair extent"))?;
        data.resize(plan.encoded_len(), 0);
        decode(fs::read_exact_at(source, &mut data, offset.into()))?;
        if hash(&data) != *id || !data.starts_with(prefix) {
            return Err(bad("active frame is damaged, refusing prefix repair"));
        }
        decode(decoder.decode(info.stream, &data))?;
    }
    if end != info.end {
        return Err(bad("missing final active frame"));
    }
    Ok(())
}
