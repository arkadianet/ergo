//! The journal: what each commit changed in the tree since a checkpoint.
//!
//! ```text
//! file      magic 8 | version u32 | store id 16 | record before the first u64 | crc32
//! record    magic u32 | length u64 | tip (record number u64, height u32,
//!           header id 32, state root 33) | count u32 | crc32 of all this
//!           count * (id u64, len u32, crc32 u32, node)
//!           crc32 of the record without this field
//! ```
//! The length `u32::MAX` stands for a node that was removed.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use super::fs::read_exact_at;
use super::{damaged, io_error, StoreId, TreeTip, FORMAT_VERSION, TIP_LEN};
use crate::store::StateError;

const MAGIC: &[u8; 8] = b"ERGOJRNL";
const RECORD_MAGIC: u32 = 0x5245_4331;
pub(super) const FILE_HEADER_LEN: usize = 8 + 4 + 16 + 8 + 4;
const RECORD_HEADER_LEN: usize = 4 + 8 + TIP_LEN + 4 + 4;
const ENTRY: usize = 16;
const REMOVED: u32 = u32::MAX;
const LEN_BITS: u32 = 24;

/// What one commit leaves of the nodes it touches; `None` removes a node.
pub(crate) type Changes<'a> = BTreeMap<u64, Option<&'a [u8]>>;

/// Where a journal holds a node: byte offset and length, or that it is gone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Slot(u64);

impl Slot {
    const GONE: Self = Self(0);

    pub fn is_gone(self) -> bool {
        self == Self::GONE
    }

    fn at(self) -> u64 {
        self.0 >> LEN_BITS
    }

    fn len(self) -> usize {
        (self.0 & ((1 << LEN_BITS) - 1)) as usize
    }

    fn new(at: u64, len: usize) -> Result<Self, StateError> {
        if at >= 1 << (64 - LEN_BITS) || len >= 1 << LEN_BITS {
            return Err(StateError::InternalInvariant {
                what: "state tree journal: a node or the file is too large",
            });
        }
        Ok(Self(at << LEN_BITS | len as u64))
    }

    /// The same place in a record that starts at `start`.
    pub fn shifted(self, start: u64) -> Result<Self, StateError> {
        if self.is_gone() {
            return Ok(self);
        }
        Self::new(self.at() + start, self.len())
    }
}

pub(super) fn file_header(id: &StoreId, before: u64) -> [u8; FILE_HEADER_LEN] {
    let mut header = [0; FILE_HEADER_LEN];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    header[12..28].copy_from_slice(&id.0);
    header[28..36].copy_from_slice(&before.to_le_bytes());
    let crc = crc32fast::hash(&header[..FILE_HEADER_LEN - 4]);
    header[FILE_HEADER_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
    header
}

fn entry_crc(entry: &[u8], node: &[u8]) -> u32 {
    let mut crc = crc32fast::Hasher::new();
    crc.update(entry);
    crc.update(node);
    crc.finalize()
}

/// Build a record. The slots count from its start.
pub(super) fn encode(
    record: &mut Vec<u8>,
    tip: &TreeTip,
    changes: &Changes<'_>,
) -> Result<Vec<(u64, Slot)>, StateError> {
    record.clear();
    let bytes: usize = changes
        .values()
        .map(|node| ENTRY + node.map_or(0, <[u8]>::len))
        .sum();
    let len = RECORD_HEADER_LEN + bytes + 4;
    record.reserve(len);
    record.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
    record.extend_from_slice(&(len as u64).to_le_bytes());
    record.extend_from_slice(&tip.to_bytes());
    record.extend_from_slice(&(changes.len() as u32).to_le_bytes());
    let crc = crc32fast::hash(record);
    record.extend_from_slice(&crc.to_le_bytes());
    let mut slots = Vec::with_capacity(changes.len());
    for (id, node) in changes {
        let start = record.len();
        record.extend_from_slice(&id.to_le_bytes());
        let len = node.map_or(REMOVED, |node| node.len() as u32);
        record.extend_from_slice(&len.to_le_bytes());
        let node = node.unwrap_or_default();
        let crc = entry_crc(&record[start..], node);
        record.extend_from_slice(&crc.to_le_bytes());
        record.extend_from_slice(node);
        let slot = match len {
            REMOVED => Slot::GONE,
            _ => Slot::new(start as u64, node.len())?,
        };
        slots.push((*id, slot));
    }
    let crc = crc32fast::hash(record);
    record.extend_from_slice(&crc.to_le_bytes());
    Ok(slots)
}

pub(super) fn read_node(
    file: &File,
    path: &Path,
    id: u64,
    slot: Slot,
) -> Result<Vec<u8>, StateError> {
    let mut bytes = vec![0; ENTRY + slot.len()];
    read_exact_at(file, &mut bytes, slot.at()).map_err(|error| io_error(path, "read", error))?;
    let crc = entry_crc(&bytes[..12], &bytes[ENTRY..]);
    if bytes[..8] != id.to_le_bytes() || bytes[12..ENTRY] != crc.to_le_bytes() {
        return Err(damaged(
            path,
            format!(
                "node {id} at byte {} does not match its checksum",
                slot.at()
            ),
        ));
    }
    bytes.drain(..ENTRY);
    Ok(bytes)
}

pub(super) struct Replayed {
    /// End of the last record read.
    pub end: u64,
    /// The last record read; `None` if there is none.
    pub tip: Option<TreeTip>,
}

/// The number of the record that the journal at `path` goes on from, if it has
/// the next one. An empty journal can be left from a start of it that failed;
/// then the one before has gone on, and this says `None`.
pub(super) fn goes_on_from(path: &Path, id: &StoreId) -> Result<Option<u64>, StateError> {
    let failed = |error| io_error(path, "read", error);
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    if file.metadata().map_err(failed)?.len() < FILE_HEADER_LEN as u64 {
        return Ok(None);
    }
    let mut header = [0; FILE_HEADER_LEN];
    read_exact_at(&file, &mut header, 0).map_err(failed)?;
    if super::check_file_header(path, &header, MAGIC, id).is_err() {
        return Ok(None);
    }
    let before = u64::from_le_bytes(header[28..36].try_into().expect("8 bytes"));
    match replay(&file, path, id, before, before.saturating_add(1), |_, _| ()) {
        Ok(first) => Ok(first.tip.map(|_| before)),
        Err(StateError::TreeFilesDamaged { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read the records after number `before`, up to number `last`, which
/// `state.redb` relies on. Whatever follows it is not read. A record that is
/// incomplete or damaged before that is an error; the end of the file is not,
/// since the next journal can go on from there.
pub(super) fn replay(
    file: &File,
    path: &Path,
    id: &StoreId,
    before: u64,
    last: u64,
    mut change: impl FnMut(u64, Slot),
) -> Result<Replayed, StateError> {
    let failed = |error| io_error(path, "read", error);
    let file_len = file.metadata().map_err(failed)?.len();
    let mut input = BufReader::with_capacity(1 << 20, file);
    input.seek(SeekFrom::Start(0)).map_err(failed)?;
    let mut header = [0; FILE_HEADER_LEN];
    if file_len < FILE_HEADER_LEN as u64 {
        return Err(damaged(path, "the journal has no header"));
    }
    input.read_exact(&mut header).map_err(failed)?;
    super::check_file_header(path, &header, MAGIC, id)?;
    let found = u64::from_le_bytes(header[28..36].try_into().expect("8 bytes"));
    if found != before {
        return Err(damaged(
            path,
            format!("the journal goes on from record {found}, not from {before}"),
        ));
    }
    let mut replayed = Replayed {
        end: FILE_HEADER_LEN as u64,
        tip: None,
    };
    let mut record = Vec::new();
    let mut seq = before;
    while seq < last && replayed.end < file_len {
        seq += 1;
        let start = replayed.end;
        let bad = |what: &str| {
            damaged(
                path,
                format!("record {seq} at byte {start} {what}; state.redb needs it up to {last}"),
            )
        };
        let left = file_len - start;
        if left < (RECORD_HEADER_LEN + 4) as u64 {
            return Err(bad("is cut off"));
        }
        record.resize(RECORD_HEADER_LEN, 0);
        input.read_exact(&mut record).map_err(failed)?;
        let crc_at = RECORD_HEADER_LEN - 4;
        if record[crc_at..] != crc32fast::hash(&record[..crc_at]).to_le_bytes()
            || record[..4] != RECORD_MAGIC.to_le_bytes()
        {
            return Err(bad("does not match its checksum"));
        }
        let len = u64::from_le_bytes(record[4..12].try_into().expect("8 bytes"));
        let tip = TreeTip::from_bytes(&record[12..12 + TIP_LEN]);
        let count = u32::from_le_bytes(record[12 + TIP_LEN..crc_at].try_into().expect("4 bytes"));
        if tip.seq != seq {
            return Err(bad("has another number"));
        }
        if len > left || len < (RECORD_HEADER_LEN + 4) as u64 {
            return Err(bad("is cut off"));
        }
        record.resize(len as usize, 0);
        input
            .read_exact(&mut record[RECORD_HEADER_LEN..])
            .map_err(failed)?;
        let body_end = len as usize - 4;
        if record[body_end..] != crc32fast::hash(&record[..body_end]).to_le_bytes() {
            return Err(bad("does not match its checksum"));
        }
        let mut at = RECORD_HEADER_LEN;
        for _ in 0..count {
            let entry = record[..body_end].get(at..at + ENTRY);
            let entry = entry.ok_or_else(|| bad("has fewer nodes than it says"))?;
            let id = u64::from_le_bytes(entry[..8].try_into().expect("8 bytes"));
            let len = u32::from_le_bytes(entry[8..12].try_into().expect("4 bytes"));
            let slot = match len {
                REMOVED => Slot::GONE,
                len => Slot::new(start + at as u64, len as usize)?,
            };
            at += ENTRY + slot.len();
            if at > body_end {
                return Err(bad("has a node that does not fit"));
            }
            change(id, slot);
        }
        if at != body_end {
            return Err(bad("has more in it than its nodes"));
        }
        replayed.end = start + len;
        replayed.tip = Some(tip);
    }
    Ok(replayed)
}
