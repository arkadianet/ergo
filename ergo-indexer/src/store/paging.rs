//! Page segment histories without materializing the owner's entire history.
//! One held read transaction also resolves the page's numeric IDs and records,
//! so an apply or rollback cannot mix database versions within a response.

use redb::ReadableDatabase;
use std::borrow::Cow;
use std::sync::Arc;

use ergo_indexer_types::{IndexedBoxDto, IndexedTxDto, Page, SortDir};
use ergo_primitives::digest::Digest32;
use redb::{Database, ReadTransaction};

use super::{address, boxes, numeric, segment, template, token, txs, IndexerStore};
use crate::error::{IndexerError, SpillParentKind};
use crate::segment::SEGMENT_THRESHOLD;
use crate::segment_id::tx_segment_id;
use crate::spill::{AddressSpills, SpillKind, TemplateSpills, TokenSpills};
use crate::{BoxId, TxId};

#[derive(Clone, Copy)]
pub(crate) enum PageOwner {
    AddressBoxes(Digest32),
    AddressTxs(Digest32),
    Template(Digest32),
    Token(Digest32),
}

#[derive(Debug)]
pub(crate) struct PageReader {
    pub(super) txn: ReadTransaction,
    /// The database is not closed below a reader, see `IndexerStore::reopen`.
    _db: Arc<Database>,
}

impl IndexerStore {
    pub(crate) fn page_reader(&self) -> Result<PageReader, IndexerError> {
        Ok(PageReader {
            txn: self.db.begin_read()?,
            _db: Arc::clone(&self.db),
        })
    }
}

/// The list of one owner: the entries of its head and the way to its spills.
struct History<'a> {
    txn: &'a ReadTransaction,
    id: Digest32,
    spill_parent: Digest32,
    kind: SpillParentKind,
    tx_entries: bool,
    head: Vec<i64>,
    count: i32,
}

impl History<'_> {
    fn spill(&self, seg_num: i32) -> Result<Vec<i64>, IndexerError> {
        let spill = match self.kind {
            SpillParentKind::Address if self.tx_entries => segment::read_spill_in::<AddressSpills>(
                self.txn,
                &tx_segment_id(&self.spill_parent, seg_num),
            )?,
            SpillParentKind::Address => segment::read_spill_in::<AddressSpills>(
                self.txn,
                &AddressSpills::box_key(&self.spill_parent, seg_num),
            )?,
            SpillParentKind::Template => segment::read_spill_in::<TemplateSpills>(
                self.txn,
                &TemplateSpills::box_key(&self.spill_parent, seg_num),
            )?,
            SpillParentKind::Token => segment::read_spill_in::<TokenSpills>(
                self.txn,
                &TokenSpills::box_key(&self.spill_parent, seg_num),
            )?,
        };
        let spill = spill.ok_or_else(|| IndexerError::SpillMissingFromParent {
            parent_id: hex::encode(self.id.as_bytes()),
            seg_num,
            parent_kind: self.kind,
        })?;
        Ok(if self.tx_entries {
            spill.txs
        } else {
            spill.boxes
        })
    }
}

impl PageReader {
    pub(crate) fn read_meta(&self) -> Result<super::IndexerMeta, IndexerError> {
        super::meta::read_meta(&self.txn)
    }

    pub(crate) fn entries(
        &self,
        owner: PageOwner,
        page: Page,
        dir: SortDir,
        unspent: bool,
    ) -> Result<Option<Vec<i64>>, IndexerError> {
        self.entries_with_budget(owner, page, dir, unspent, u32::MAX)
    }

    /// The entries and segments of `owner`, `None` when it has none.
    fn history(&self, owner: PageOwner) -> Result<Option<History<'_>>, IndexerError> {
        let (id, spill_parent, kind, head, tx_entries) = match owner {
            PageOwner::AddressBoxes(id) | PageOwner::AddressTxs(id) => {
                let Some(rec) = address::read_address_in(&self.txn, &id)? else {
                    return Ok(None);
                };
                (
                    id,
                    id,
                    SpillParentKind::Address,
                    rec.segment,
                    matches!(owner, PageOwner::AddressTxs(_)),
                )
            }
            PageOwner::Template(id) => {
                let Some(rec) = template::read_template_in(&self.txn, &id)? else {
                    return Ok(None);
                };
                (id, id, SpillParentKind::Template, rec.segment, false)
            }
            PageOwner::Token(id) => {
                let Some(rec) = token::read_token_in(&self.txn, &id)? else {
                    return Ok(None);
                };
                (id, id, SpillParentKind::Token, rec.segment, false)
            }
        };
        let (head, count) = if tx_entries {
            (head.txs, head.tx_segment_count)
        } else {
            (head.boxes, head.box_segment_count)
        };
        Ok(Some(History {
            txn: &self.txn,
            id,
            spill_parent,
            kind,
            tx_entries,
            head,
            count,
        }))
    }

    pub(crate) fn entries_with_budget(
        &self,
        owner: PageOwner,
        page: Page,
        dir: SortDir,
        unspent: bool,
        max_scan_rows: u32,
    ) -> Result<Option<Vec<i64>>, IndexerError> {
        let Some(history) = self.history(owner)? else {
            return Ok(None);
        };
        collect_page_with_budget(
            &history.head,
            history.count,
            page,
            dir,
            unspent,
            max_scan_rows,
            |seg_num| history.spill(seg_num),
        )
        .map(Some)
    }

    /// Up to `limit` entries of `owner` after global index `after`.
    pub(crate) fn entries_after(
        &self,
        owner: PageOwner,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
        unspent: bool,
        max_scan_rows: u32,
    ) -> Result<Found, IndexerError> {
        let Some(history) = self.history(owner)? else {
            return Ok(Found::default());
        };
        collect_after(
            &history.head,
            history.count,
            after,
            limit,
            dir,
            unspent,
            max_scan_rows,
            |seg_num| history.spill(seg_num),
        )
    }

    pub(crate) fn read_numeric_box(&self, n: u64) -> Result<Option<BoxId>, IndexerError> {
        numeric::read_numeric_box_in(&self.txn, n)
    }

    pub(crate) fn read_numeric_tx(&self, n: u64) -> Result<Option<TxId>, IndexerError> {
        numeric::read_numeric_tx_in(&self.txn, n)
    }

    pub(crate) fn read_box(&self, id: &BoxId) -> Result<Option<IndexedBoxDto>, IndexerError> {
        boxes::read_box_in(&self.txn, id)
    }

    pub(crate) fn read_tx(&self, id: &TxId) -> Result<Option<IndexedTxDto>, IndexerError> {
        txs::read_tx_in(&self.txn, id)
    }
}

/// Spills contain exactly SEGMENT_THRESHOLD entries. Unfiltered pages jump
/// directly to their starting segment. Unspent pages scan in the requested
/// direction, filtering before offset/limit and stopping once the page is full.
/// They name a box once: a box that lists a token more than once has as many
/// entries under it, one after the other.
/// Only inspected rows are checked; this query is not a full history scrub.
#[cfg(test)]
fn collect_page(
    head: &[i64],
    count: i32,
    page: Page,
    dir: SortDir,
    unspent: bool,
    read_spill: impl FnMut(i32) -> Result<Vec<i64>, IndexerError>,
) -> Result<Vec<i64>, IndexerError> {
    collect_page_with_budget(head, count, page, dir, unspent, u32::MAX, read_spill)
}

fn collect_page_with_budget(
    head: &[i64],
    count: i32,
    page: Page,
    dir: SortDir,
    unspent: bool,
    max_scan_rows: u32,
    mut read_spill: impl FnMut(i32) -> Result<Vec<i64>, IndexerError>,
) -> Result<Vec<i64>, IndexerError> {
    if count < 0 || head.len() > SEGMENT_THRESHOLD {
        return Err(IndexerError::SegmentTopologyError {
            detail: format!("invalid page head: {count} spills, {} entries", head.len()),
        });
    }
    let total = count as u64 * SEGMENT_THRESHOLD as u64 + head.len() as u64;
    let mut skip = u64::from(page.offset);
    if page.limit == 0 || skip >= total {
        return Ok(Vec::new());
    }
    let mut seg = match dir {
        SortDir::Asc => 0_i64,
        SortDir::Desc => i64::from(count),
    };
    if !unspent {
        match dir {
            SortDir::Asc => {
                seg = (skip / SEGMENT_THRESHOLD as u64).min(count as u64) as i64;
                skip -= seg as u64 * SEGMENT_THRESHOLD as u64;
            }
            SortDir::Desc => {
                if skip >= head.len() as u64 {
                    skip -= head.len() as u64;
                    seg -= 1 + (skip / SEGMENT_THRESHOLD as u64) as i64;
                    skip %= SEGMENT_THRESHOLD as u64;
                }
            }
        }
    }
    // Grow only with matches; a large limit on a sparse unspent set must not
    // reserve memory proportional to the owner's complete history.
    let mut result = Vec::new();
    let mut scanned = 0u32;
    let mut previous = None;
    while seg >= 0 && seg <= i64::from(count) {
        if unspent && scanned >= max_scan_rows {
            return Err(IndexerError::ScanLimitExceeded);
        }
        let entries = if seg == i64::from(count) {
            Cow::Borrowed(head)
        } else {
            let entries = read_spill(seg as i32)?;
            if entries.len() != SEGMENT_THRESHOLD {
                return Err(IndexerError::SegmentTopologyError {
                    detail: format!(
                        "page spill {seg} has {} entries, expected {SEGMENT_THRESHOLD}",
                        entries.len()
                    ),
                });
            }
            Cow::Owned(entries)
        };
        for i in 0..entries.len() {
            let entry = entries[match dir {
                SortDir::Asc => i,
                SortDir::Desc => entries.len() - 1 - i,
            }];
            // Preserve the existing positive-only rule, including exclusion of 0.
            if unspent {
                if scanned >= max_scan_rows {
                    return Err(IndexerError::ScanLimitExceeded);
                }
                scanned = scanned.saturating_add(1);
            }
            if unspent && (entry <= 0 || previous.replace(entry) == Some(entry)) {
                continue;
            }
            if skip != 0 {
                skip -= 1;
            } else {
                result.push(entry);
                if result.len() as u64 == u64::from(page.limit) {
                    return Ok(result);
                }
            }
        }
        seg += match dir {
            SortDir::Asc => 1,
            SortDir::Desc => -1,
        };
    }
    Ok(result)
}

/// Entries of a part of a list, by global index.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    pub entries: Vec<u64>,
    /// Whether more entries follow the last one.
    pub more: bool,
    pub scanned: u32,
}

/// Entries of a list ascend, so the segment the next part starts in is found
/// by halving, and only entries from there on are inspected. Of a list with
/// `unspent`, spent ones are passed over, at most `max_scan_rows` in all.
#[allow(clippy::too_many_arguments)]
fn collect_after(
    head: &[i64],
    count: i32,
    after: Option<u64>,
    limit: u32,
    dir: SortDir,
    unspent: bool,
    max_scan_rows: u32,
    mut read_spill: impl FnMut(i32) -> Result<Vec<i64>, IndexerError>,
) -> Result<Found, IndexerError> {
    if count < 0 || head.len() > SEGMENT_THRESHOLD {
        return Err(IndexerError::SegmentTopologyError {
            detail: format!("invalid page head: {count} spills, {} entries", head.len()),
        });
    }
    let mut found = Found::default();
    if limit == 0 {
        return Ok(found);
    }
    let mut segment = |seg: i32| -> Result<Cow<'_, [i64]>, IndexerError> {
        if seg == count {
            return Ok(Cow::Borrowed(head));
        }
        let entries = read_spill(seg)?;
        if entries.len() != SEGMENT_THRESHOLD {
            return Err(IndexerError::SegmentTopologyError {
                detail: format!(
                    "page spill {seg} has {} entries, expected {SEGMENT_THRESHOLD}",
                    entries.len()
                ),
            });
        }
        Ok(Cow::Owned(entries))
    };
    let mut seg = match dir {
        SortDir::Asc => 0,
        SortDir::Desc => count,
    };
    let head_follows = |after: &u64| {
        head.first()
            .is_some_and(|entry| dir.follows(&entry.unsigned_abs(), after))
    };
    if let Some(after) = after.filter(|after| dir == SortDir::Asc || !head_follows(after)) {
        // Spills below `low` lie on the near side of `after`, those from
        // `high` on on the far side.
        let (mut low, mut high) = (0, count);
        while low < high {
            let middle = low + (high - low) / 2;
            let entries = segment(middle)?;
            let edge = match dir {
                SortDir::Asc => entries.last(),
                SortDir::Desc => entries.first(),
            };
            let follows = edge.is_some_and(|entry| dir.follows(&entry.unsigned_abs(), &after));
            if follows == (dir == SortDir::Asc) {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        seg = match dir {
            SortDir::Asc => low,
            SortDir::Desc => low - 1,
        };
    }
    let mut previous = None;
    while (0..=count).contains(&seg) {
        let entries = segment(seg)?;
        for i in 0..entries.len() {
            let entry = entries[match dir {
                SortDir::Asc => i,
                SortDir::Desc => entries.len() - 1 - i,
            }];
            let index = entry.unsigned_abs();
            if after.is_some_and(|after| !dir.follows(&index, &after)) {
                continue;
            }
            if unspent && found.scanned >= max_scan_rows {
                return Err(IndexerError::ScanLimitExceeded);
            }
            found.scanned = found.scanned.saturating_add(1);
            // The rule for spent boxes is that of `collect_page_with_budget`.
            if (unspent && entry <= 0) || previous.replace(index) == Some(index) {
                continue;
            }
            if found.entries.len() as u64 == u64::from(limit) {
                found.more = true;
                return Ok(found);
            }
            found.entries.push(index);
        }
        seg += match dir {
            SortDir::Asc => 1,
            SortDir::Desc => -1,
        };
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::IndexedAddress;
    use crate::segment::Segment;
    use crate::segment_id::{box_segment_id, token_unique_id};
    use crate::store::tables::{ADDRESS_SEGMENTS, INDEXED_ADDRESS, INDEXED_TX, NUMERIC_TX};

    /// A list of 3 spills and a head: every entry a multiple of 3, each
    /// multiple of 9 spent, 300 twice (a token listed twice).
    fn long_list() -> (Vec<Vec<i64>>, Vec<i64>) {
        let mut entries: Vec<i64> = (1..=1_600)
            .map(|n| n * 3)
            .flat_map(|n| if n == 300 { vec![n, n] } else { vec![n] })
            .map(|n| if n % 9 == 0 { -n } else { n })
            .collect();
        let head = entries.split_off(3 * SEGMENT_THRESHOLD);
        let spills = entries.chunks(SEGMENT_THRESHOLD).map(<[i64]>::to_vec);
        (spills.collect(), head)
    }

    #[test]
    fn parts_after_a_row_join_to_the_whole_list() {
        let (spills, head) = long_list();
        for dir in [SortDir::Asc, SortDir::Desc] {
            for unspent in [false, true] {
                let mut whole: Vec<u64> = (1..=1_600u64)
                    .map(|n| n * 3)
                    .filter(|n| !unspent || n % 9 != 0)
                    .collect();
                if dir == SortDir::Desc {
                    whole.reverse();
                }
                for limit in [1, 7, 511, 512, 5_000] {
                    let (mut joined, mut after) = (Vec::<u64>::new(), None);
                    loop {
                        let part =
                            collect_after(&head, 3, after, limit, dir, unspent, u32::MAX, |seg| {
                                Ok(spills[seg as usize].clone())
                            })
                            .unwrap();
                        joined.extend(&part.entries);
                        after = part.entries.last().copied();
                        if !part.more {
                            break;
                        }
                    }
                    assert_eq!(joined, whole, "{dir:?} {unspent} {limit}");
                }
            }
        }
    }

    #[test]
    fn a_part_deep_in_a_list_inspects_only_its_own_rows() {
        let (spills, head) = long_list();
        let part = |after, limit, most| {
            let read = |seg: i32| Ok(spills[seg as usize].clone());
            collect_after(&head, 3, after, limit, SortDir::Asc, true, most, read)
        };
        let deep = part(Some(4_000), 10, 20).unwrap();
        assert_eq!(deep.entries[..2], [4_002, 4_008]);
        assert!(deep.more && deep.scanned <= 20);
        assert!(matches!(
            part(None, 1_000, 20),
            Err(IndexerError::ScanLimitExceeded)
        ));
        // Past the end, and in a gap between two entries.
        assert!(part(Some(9_999), 10, 20).unwrap().entries.is_empty());
        assert_eq!(part(Some(4_001), 1, 20).unwrap().entries, [4_002]);
    }

    #[test]
    fn all_owner_types_read_their_own_spills_and_preserve_page_order() {
        use crate::store::tables::{INDEXED_TEMPLATE, INDEXED_TOKEN};
        let tmp = tempfile::TempDir::new().unwrap();
        let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
        let addr_id = Digest32::from_bytes([1; 32]);
        let template_id = Digest32::from_bytes([2; 32]);
        let token_id = Digest32::from_bytes([3; 32]);
        let head = Segment {
            boxes: vec![-600, 601, 601],
            txs: vec![1200, 1201],
            box_segment_count: 1,
            tx_segment_count: 1,
        };
        let boxes: Vec<i64> = (0..512).map(|n| if n % 2 == 0 { -n } else { n }).collect();
        let txs: Vec<i64> = (700..1212).collect();
        let write = store.begin_write().unwrap();
        address::write_address(
            &write,
            &addr_id,
            &IndexedAddress {
                tree_hash: addr_id,
                balance: None,
                segment: head.clone(),
            },
        )
        .unwrap();
        let mut w = ergo_primitives::writer::VlqWriter::new();
        crate::template::write_indexed_template(
            &mut w,
            &crate::template::IndexedTemplate {
                template_hash: template_id,
                segment: head.clone(),
            },
        );
        write
            .open_table(INDEXED_TEMPLATE)
            .unwrap()
            .insert(template_id.as_bytes().as_slice(), w.as_slice())
            .unwrap();
        w.clear();
        let mut token = crate::token::IndexedToken::empty(token_id);
        token.segment = head.clone();
        crate::token::write_indexed_token(&mut w, &token);
        write
            .open_table(INDEXED_TOKEN)
            .unwrap()
            .insert(
                token_unique_id(&token_id).as_bytes().as_slice(),
                w.as_slice(),
            )
            .unwrap();
        let spill = Segment {
            boxes: boxes.clone(),
            ..Segment::empty()
        };
        segment::write_spill::<AddressSpills>(&write, &box_segment_id(&addr_id, 0), &spill)
            .unwrap();
        segment::write_spill::<TemplateSpills>(
            &write,
            &TemplateSpills::box_key(&template_id, 0),
            &spill,
        )
        .unwrap();
        segment::write_spill::<TokenSpills>(&write, &TokenSpills::box_key(&token_id, 0), &spill)
            .unwrap();
        segment::write_spill::<AddressSpills>(
            &write,
            &tx_segment_id(&addr_id, 0),
            &Segment {
                txs: txs.clone(),
                ..Segment::empty()
            },
        )
        .unwrap();
        write.commit().unwrap();
        let reader = store.page_reader().unwrap();
        for (owner, history) in [
            (
                PageOwner::AddressBoxes(addr_id),
                store.read_address_box_entries(&addr_id).unwrap().unwrap(),
            ),
            (
                PageOwner::AddressTxs(addr_id),
                store.read_address_tx_entries(&addr_id).unwrap().unwrap(),
            ),
            (
                PageOwner::Template(template_id),
                store
                    .read_template_box_entries(&template_id)
                    .unwrap()
                    .unwrap(),
            ),
            (
                PageOwner::Token(token_id),
                store.read_token_box_entries(&token_id).unwrap().unwrap(),
            ),
        ] {
            for dir in [SortDir::Asc, SortDir::Desc] {
                for unspent in [false, true] {
                    let mut expected: Vec<_> = history
                        .iter()
                        .copied()
                        .filter(|&e| !unspent || e > 0)
                        .collect();
                    if dir == SortDir::Desc {
                        expected.reverse();
                    }
                    if unspent {
                        expected.dedup();
                    }
                    for offset in [0, 2, 255, 500, 513] {
                        let got = reader
                            .entries(owner, Page { offset, limit: 20 }, dir, unspent)
                            .unwrap()
                            .unwrap();
                        assert_eq!(
                            got,
                            expected
                                .iter()
                                .copied()
                                .skip(offset as usize)
                                .take(20)
                                .collect::<Vec<_>>()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn pages_match_full_history_oracle_across_boundaries_and_filters() {
        for count in [0, 1, 3] {
            for head_len in [0, 1, SEGMENT_THRESHOLD] {
                let history: Vec<i64> = (0..count as usize * SEGMENT_THRESHOLD + head_len)
                    .map(|i| {
                        // Include zero, repeated indexes, sign flips and sparse positives.
                        let n = (i / 3) as i64;
                        if i % 7 == 0 {
                            n
                        } else {
                            -n
                        }
                    })
                    .collect();
                let head = &history[count as usize * SEGMENT_THRESHOLD..];
                for dir in [SortDir::Asc, SortDir::Desc] {
                    for unspent in [false, true] {
                        let mut ordered: Vec<i64> = history
                            .iter()
                            .copied()
                            .filter(|&n| !unspent || n > 0)
                            .collect();
                        if dir == SortDir::Desc {
                            ordered.reverse();
                        }
                        for offset in [0, 1, 511, 512, 513, 1023, 1536, u32::MAX] {
                            for limit in [0, 1, 20, 512, 2048, u32::MAX] {
                                let expected: Vec<_> = ordered
                                    .iter()
                                    .copied()
                                    .skip(offset as usize)
                                    .take(limit as usize)
                                    .collect();
                                let got = collect_page(
                                    head,
                                    count,
                                    Page { offset, limit },
                                    dir,
                                    unspent,
                                    |n| {
                                        let start = n as usize * SEGMENT_THRESHOLD;
                                        Ok(history[start..start + SEGMENT_THRESHOLD].to_vec())
                                    },
                                )
                                .unwrap();
                                assert_eq!(got, expected, "count={count} head={head_len} {dir:?} unspent={unspent} offset={offset} limit={limit}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn deep_pages_read_only_intersecting_spills() {
        // Over two million historical entries. No history-sized allocation.
        let count = 4096;
        let head = [count as i64 * SEGMENT_THRESHOLD as i64];
        for dir in [SortDir::Asc, SortDir::Desc] {
            let mut reads = Vec::new();
            let page = Page {
                offset: 1_000_000,
                limit: 20,
            };
            let got = collect_page(&head, count, page, dir, false, |n| {
                reads.push(n);
                let start = n as i64 * SEGMENT_THRESHOLD as i64;
                Ok((start..start + SEGMENT_THRESHOLD as i64).collect())
            })
            .unwrap();
            let expected: Vec<_> = match dir {
                SortDir::Asc => (1_000_000..1_000_020).collect(),
                SortDir::Desc => (head[0] - 1_000_019..=head[0] - 1_000_000).rev().collect(),
            };
            assert_eq!(got, expected);
            assert_eq!(reads.len(), 1, "skip directly to the requested spill");
        }
        let got = collect_page(
            &head,
            count,
            Page {
                offset: 0,
                limit: 1,
            },
            SortDir::Desc,
            false,
            |_| panic!("head-only page must not read spills"),
        )
        .unwrap();
        assert_eq!(got, head);
    }

    #[test]
    fn unspent_pages_stop_at_limit_without_scanning_remaining_history() {
        for dir in [SortDir::Asc, SortDir::Desc] {
            let mut reads = 0;
            let got = collect_page(
                &[-5000, 5001],
                4096,
                Page {
                    offset: 1,
                    limit: 3,
                },
                dir,
                true,
                |_| {
                    reads += 1;
                    let mut entries = vec![-1; SEGMENT_THRESHOLD];
                    entries[..6].copy_from_slice(&[0, 1, 1, 2, 3, 4]);
                    Ok(entries)
                },
            )
            .unwrap();
            assert_eq!(
                got,
                if dir == SortDir::Asc {
                    vec![2, 3, 4]
                } else {
                    vec![4, 3, 2]
                }
            );
            assert_eq!(reads, 1);
        }
    }

    #[test]
    fn unspent_pages_name_a_box_once() {
        // Box 7 lists the token three times, across a spill and the head.
        let mut spill = vec![-1; SEGMENT_THRESHOLD];
        spill[SEGMENT_THRESHOLD - 3..].copy_from_slice(&[6, 7, 7]);
        for (dir, expected) in [(SortDir::Asc, [6, 7, 8, 9]), (SortDir::Desc, [9, 8, 7, 6])] {
            for offset in 0..5u32 {
                for limit in 0..5u32 {
                    let page = Page { offset, limit };
                    let read = |_| Ok(spill.clone());
                    let got = collect_page(&[7, 8, 9, 9], 1, page, dir, true, read).unwrap();
                    let page = expected.iter().skip(offset as usize).take(limit as usize);
                    assert_eq!(got, page.copied().collect::<Vec<_>>());
                }
            }
        }
    }

    #[test]
    fn unspent_pages_enforce_scan_work_budget() {
        let page = Page {
            offset: 0,
            limit: 10,
        };
        let err = collect_page_with_budget(&[], 1, page, SortDir::Asc, true, 5, |_| {
            Ok(vec![-1; SEGMENT_THRESHOLD])
        })
        .unwrap_err();
        assert!(matches!(err, IndexerError::ScanLimitExceeded));

        let got = collect_page_with_budget(
            &[],
            1,
            Page {
                offset: 0,
                limit: 5,
            },
            SortDir::Asc,
            true,
            5,
            |_| {
                let mut entries = vec![-1; SEGMENT_THRESHOLD];
                entries[..5].copy_from_slice(&[1, 2, 3, 4, 5]);
                Ok(entries)
            },
        )
        .unwrap();
        assert_eq!(got, vec![1, 2, 3, 4, 5]);

        let mut reads = 0;
        let got = collect_page_with_budget(
            &[],
            1,
            Page {
                offset: u32::MAX,
                limit: 1,
            },
            SortDir::Asc,
            true,
            0,
            |_| {
                reads += 1;
                Ok(vec![1; SEGMENT_THRESHOLD])
            },
        )
        .unwrap();
        assert!(got.is_empty());
        assert_eq!(reads, 0);
    }

    #[test]
    fn malformed_inspected_segments_and_counts_return_errors() {
        let page = Page {
            offset: 0,
            limit: 10,
        };
        assert!(matches!(
            collect_page(&[], -1, page, SortDir::Asc, false, |_| unreachable!()),
            Err(IndexerError::SegmentTopologyError { .. })
        ));
        assert!(matches!(
            collect_page(
                &vec![1; 513],
                0,
                page,
                SortDir::Asc,
                false,
                |_| unreachable!()
            ),
            Err(IndexerError::SegmentTopologyError { .. })
        ));
        assert!(matches!(
            collect_page(&[], 1, page, SortDir::Asc, false, |_| Ok(vec![1; 511])),
            Err(IndexerError::SegmentTopologyError { .. })
        ));
    }

    #[test]
    fn page_reader_preserves_missing_and_malformed_spill_errors() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
        let id = Digest32::from_bytes([1; 32]);
        let rec = IndexedAddress {
            tree_hash: id,
            balance: None,
            segment: Segment {
                box_segment_count: 1,
                ..Segment::empty()
            },
        };
        let write = store.begin_write().unwrap();
        address::write_address(&write, &id, &rec).unwrap();
        write.commit().unwrap();
        let page = Page {
            offset: 0,
            limit: 1,
        };
        let err = store
            .page_reader()
            .unwrap()
            .entries(PageOwner::AddressBoxes(id), page, SortDir::Asc, false)
            .unwrap_err();
        assert!(matches!(
            err,
            IndexerError::SpillMissingFromParent {
                seg_num: 0,
                parent_kind: SpillParentKind::Address,
                ..
            }
        ));

        let write = store.begin_write().unwrap();
        let mut w = ergo_primitives::writer::VlqWriter::new();
        crate::segment::write_segment(
            &mut w,
            &Segment {
                boxes: vec![1; SEGMENT_THRESHOLD],
                ..Segment::empty()
            },
        );
        w.put_u8(0); // Valid body with corrupt trailing framing.
        write
            .open_table(ADDRESS_SEGMENTS)
            .unwrap()
            .insert(box_segment_id(&id, 0).as_bytes().as_slice(), w.as_slice())
            .unwrap();
        write.commit().unwrap();
        let err = store
            .page_reader()
            .unwrap()
            .entries(PageOwner::AddressBoxes(id), page, SortDir::Asc, false)
            .unwrap_err();
        assert!(matches!(
            err,
            IndexerError::DbRowLength {
                context: "segment",
                ..
            }
        ));
    }

    #[test]
    fn entries_and_records_remain_on_same_snapshot_after_removal() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (store, _) = IndexerStore::open(&tmp.path().join("indexer.redb")).unwrap();
        let address_id = Digest32::from_bytes([1; 32]);
        let tx_id = Digest32::from_bytes([2; 32]);
        let rec = IndexedAddress {
            tree_hash: address_id,
            balance: None,
            segment: Segment {
                txs: vec![7],
                ..Segment::empty()
            },
        };
        let tx = IndexedTxDto {
            id: tx_id,
            index_in_block: 0,
            height: 1,
            size: 100,
            global_index: 7,
            input_nums: vec![],
            output_nums: vec![],
            data_inputs: vec![],
        };
        let bytes = crate::ser::txs::serialize_indexed_tx(&tx).unwrap();
        let write = store.begin_write().unwrap();
        address::write_address(&write, &address_id, &rec).unwrap();
        write
            .open_table(NUMERIC_TX)
            .unwrap()
            .insert(7_u64.to_be_bytes().as_slice(), tx_id.as_bytes().as_slice())
            .unwrap();
        write
            .open_table(INDEXED_TX)
            .unwrap()
            .insert(tx_id.as_bytes().as_slice(), bytes.as_slice())
            .unwrap();
        write.commit().unwrap();

        let reader = store.page_reader().unwrap();
        let page = Page {
            offset: 0,
            limit: 10,
        };
        assert_eq!(
            reader
                .entries(
                    PageOwner::AddressTxs(address_id),
                    page,
                    SortDir::Desc,
                    false
                )
                .unwrap(),
            Some(vec![7])
        );
        // A rollback removes all three rows atomically while the reader is held.
        let write = store.begin_write().unwrap();
        write
            .open_table(INDEXED_ADDRESS)
            .unwrap()
            .remove(address_id.as_bytes().as_slice())
            .unwrap();
        write
            .open_table(NUMERIC_TX)
            .unwrap()
            .remove(7_u64.to_be_bytes().as_slice())
            .unwrap();
        write
            .open_table(INDEXED_TX)
            .unwrap()
            .remove(tx_id.as_bytes().as_slice())
            .unwrap();
        write.commit().unwrap();
        assert_eq!(reader.read_numeric_tx(7).unwrap(), Some(tx_id));
        assert_eq!(reader.read_tx(&tx_id).unwrap(), Some(tx));
        let fresh = store.page_reader().unwrap();
        assert!(fresh
            .entries(
                PageOwner::AddressTxs(address_id),
                page,
                SortDir::Desc,
                false
            )
            .unwrap()
            .is_none());
        assert!(fresh.read_numeric_tx(7).unwrap().is_none());
        assert!(fresh.read_tx(&tx_id).unwrap().is_none());
    }
}
