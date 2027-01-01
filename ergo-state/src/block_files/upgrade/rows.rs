//! Only read the immutable original here. The live writer subsequently
//! checks the current branch and all intervening overrides.
use super::{convert::Cursor, receipts::Checked, *};
use crate::store::{sections::tag_reader, CHAIN_INDEX, HEADERS, SECTION_HEIGHT_INDEX};
use ergo_ser::{
    header::read_header,
    modifier_id::{compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION},
};
use std::ops::Bound::{Excluded, Included};

const RECENT: u32 = 1_000;
const HEIGHTS: u32 = 512;
const SORTED: usize = 8192;
const BUDGET: usize = 4 << 20;

pub(super) struct Row {
    pub id: Id,
    pub header: Option<Id>,
    pub kind: u8,
    pub height: u32,
    pub bytes: Vec<u8>,
}

impl Row {
    pub fn input(&self) -> Input<'_> {
        Input {
            id: self.id,
            kind: self.kind,
            height: self.height,
            bytes: &self.bytes,
        }
    }
}

fn payload(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() > 64 << 20 {
        return Err(bad("oversized historical section"));
    }
    Ok(raw.to_vec())
}

pub(super) fn ordered(source: &Source, origin: Origin, next: &mut Cursor) -> Result<Vec<Row>> {
    let tx = &source.tx;
    let recent = RECENT.min(origin.height);
    let (mut height, limit) = if next.ordered < recent {
        (origin.height - recent + next.ordered, origin.height)
    } else {
        (next.ordered - recent, origin.height - recent)
    };
    let end = height.saturating_add(HEIGHTS).min(limit);
    let sections = tx.open_table(BLOCK_SECTIONS)?;
    let headers = tx.table(HEADERS)?;
    // This source is immutable. A sparse database may lack the entire
    // chain table, in which case the later ID walk covers all sections.
    let Some(chain) = tx.table(CHAIN_INDEX)? else {
        next.ordered += end - height;
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let mut used = 0;
    while height < end && used < BUDGET {
        height += 1;
        next.ordered += 1;
        let Some(head) = crate::reader::applied_header_id_in_table(&chain, height)? else {
            continue;
        };
        let table = headers
            .as_ref()
            .ok_or_else(|| bad("missing old header table"))?;
        let Some(bytes) = table.get(head.as_slice())? else {
            // A sparse chain can lack the pre-snapshot header. Any
            // retained sections still appear in the final ID walk.
            continue;
        };
        if hash(bytes.value()) != head {
            return Err(bad("historical header ID mismatch"));
        }
        let header = read_header(&mut ergo_primitives::reader::VlqReader::new(bytes.value()))
            .map_err(|_| bad("unreadable historical header"))?;
        if header.height != height {
            return Err(bad("historical header height mismatch"));
        }
        for (kind, root) in [
            (TYPE_BLOCK_TRANSACTIONS, header.transactions_root.as_bytes()),
            (TYPE_AD_PROOFS, header.ad_proofs_root.as_bytes()),
            (TYPE_EXTENSION, header.extension_root.as_bytes()),
        ] {
            let id = compute_section_id(kind, &head, root);
            if let Some(v) = sections.get(id.as_slice())? {
                let bytes = payload(v.value())?;
                used += bytes.len();
                rows.push(Row {
                    id,
                    kind,
                    height,
                    header: Some(head),
                    bytes,
                });
            }
        }
    }
    Ok(rows)
}

pub(super) fn remaining(source: &Source, checked: &Checked, next: &mut Cursor) -> Result<Vec<Row>> {
    let tx = &source.tx;
    let mut low = [0; 32];
    low[0] = next.group << 4;
    let mut high = [255; 32];
    high[0] = low[0] | 15;
    let start = next
        .after
        .as_ref()
        .map_or(Included(low.as_slice()), |id| Excluded(id.as_slice()));
    let table = tx.open_table(BLOCK_SECTIONS)?;
    let end = checked.through.as_ref().unwrap_or(&high);
    let mut iter = table.range::<&[u8]>((start, Included(end.as_slice())))?;
    let heights = tx.table(SECTION_HEIGHT_INDEX)?;
    let mut tag = tag_reader(tx);
    let mut rows = Vec::new();
    let mut used = 0;
    for _ in 0..SORTED {
        let Some(pair) = iter.next() else {
            next.after = checked.through;
            if next.after.is_none() {
                next.group += 1;
            }
            break;
        };
        let (k, v) = pair?;
        let id: Id = k
            .value()
            .try_into()
            .map_err(|_| bad("invalid historical section ID"))?;
        next.after = Some(id);
        next.scanned = next
            .scanned
            .checked_add(1)
            .ok_or_else(|| bad("original count overflow"))?;
        if checked.can_skip(&id) {
            continue;
        }
        let height = match &heights {
            Some(t) => t.get(id.as_slice())?.map_or(0, |v| v.value()),
            None => 0,
        };
        let kind = tag(&id)?.unwrap_or_default();
        decode(Stream::for_kind(kind))?;
        let bytes = payload(v.value())?;
        used += bytes.len();
        rows.push(Row {
            id,
            kind,
            height,
            header: None,
            bytes,
        });
        if used >= BUDGET || rows.len() >= 512 {
            break;
        }
    }
    Ok(rows)
}
