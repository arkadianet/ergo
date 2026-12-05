//! Head-buffer + spill mechanics for parent segment records.
//!
//! Used by `IndexedAddress` (boxes + txs), `IndexedTemplate` and
//! `IndexedToken` (boxes only). The box helpers take the parent record and the
//! staging and spill table of that record's kind (see [`crate::spill`]), so
//! one record's operations can only reach its own kind's rows. Tx helpers
//! stay address-typed because templates and tokens do not track transactions
//! (Scala `IndexedContractTemplate` only carries a box-segment).
//!
//! Each parent record's `Segment` arrays act as bounded head buffers.
//! When a head buffer grows strictly above `SEGMENT_THRESHOLD = 512`,
//! the oldest 512 entries are drained into a standalone *spill*
//! row in the parent kind's spill table. Spill segments are immutable in
//! size — they always carry exactly 512 entries — and the parent's head
//! retains the leftover newest entries.
//!
//! The helpers in this module are paired:
//!
//! - `append_box_entry` / `append_tx_entry` push a positive global
//!   index onto the head and trigger one or more spills if the head
//!   crosses the threshold.
//! - `flip_box_segment_entry` searches ordered segment ranges to flip the sign
//!   of a previously-appended entry on spend.
//! - `pop_box_entry` / `pop_tx_entry` are the rollback inverses of
//!   append, popping from the head and merging back the most recent
//!   spill on underflow.
//! - `unflip_box_segment_entry` is the rollback inverse of
//!   `flip_box_segment_entry`, flipping the entry sign back from
//!   negative to positive.
//!
//! All functions operate on in-memory state (mutated in place) plus the
//! kind's [`Staged`] rows and deletes, so the caller can persist all changes
//! in a single redb pass at the end of the block.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};

use ergo_primitives::digest::Digest32;
use tracing::warn;

use crate::address::IndexedAddress;
use crate::error::IndexerError;
use crate::segment::{Segment, SEGMENT_THRESHOLD};
use crate::segment_id::tx_segment_id;
use crate::spill::{AddressSpills, SpillKind, SpillParent, SpillTable, Staged};

#[cfg(test)]
#[path = "segment_perf.rs"]
mod perf;

/// CUMULATIVE process-lifetime count of secondary-index (template / token)
/// sign-flips SKIPPED because of a topology-drift gap — a `+gi` entry missing
/// from a derived secondary segment (see [`tolerate_secondary_drift`]). Exposed
/// via [`secondary_index_drift_skips`] as a diagnostic / metric only. It is NOT a
/// live "index degraded" bit: it resets on restart and is NOT cleared by a
/// successful in-process self-repair rebuild, so a non-zero value can outlive the
/// degradation it counted. The LIVE degraded / completed-with-skips state lives in
/// the durable `INDEXER_META` markers instead — `IndexerStore::secondary_repair_pending`
/// (rebuild owed / in progress) and `IndexerStore::secondary_repair_skipped`
/// (undecodable boxes a completed rebuild had to omit).
static SECONDARY_DRIFT_SKIPS: AtomicU64 = AtomicU64::new(0);

/// Number of secondary-index sign-flips skipped (template / token topology
/// drift) since process start. Cumulative diagnostic counter — NOT a live health
/// bit (a successful self-repair does not reset it). Use the durable repair
/// marker / skipped-box count for live index state. Consensus is unaffected
/// either way.
pub fn secondary_index_drift_skips() -> u64 {
    SECONDARY_DRIFT_SKIPS.load(Ordering::Relaxed)
}

/// Tolerate a topology-drift gap on a DERIVED secondary index
/// (`IndexedTemplate` / `IndexedToken`): a single missing `+gi` entry in a
/// reindex-reproducible secondary segment must NOT halt the whole indexer.
/// The indexer is non-consensus data fully rebuildable by reindex, and a stray
/// gap in a *shared* secondary index (e.g. an ancient box first spent at its
/// storage-rent eligibility height, whose template entry predates current
/// indexing code) should degrade that one lookup, not freeze `/blockchain/*`
/// for everyone. This mirrors the reference node's `ExtraIndexer`, which logs
/// and continues when `Segment.findAndModBox` misses.
///
/// ONLY [`IndexerError::SegmentEntryMissing`] — the specific "no entry of
/// either sign present" gap — is swallowed. Every other error still propagates
/// and halts, INCLUDING the sibling [`IndexerError::SegmentTopologyError`]
/// (double-flip, missing spill row, pop mismatch) and DB decode / row-length /
/// redb errors — so genuine structural corruption is never masked. The PRIMARY
/// address index deliberately does NOT use this wrapper: a missing entry there
/// is a real balance-index inconsistency and stays fatal.
///
/// Returns `Ok(true)` when the flip was skipped (index now degraded),
/// `Ok(false)` when it succeeded. On a skip it bumps the degraded counter and
/// logs a loud WARN naming the index kind, parent id and global index.
pub(crate) fn tolerate_secondary_drift(
    index_kind: &'static str,
    parent_id: &Digest32,
    global_index: i64,
    flip_result: Result<(), IndexerError>,
) -> Result<bool, IndexerError> {
    match flip_result {
        Ok(()) => Ok(false),
        Err(IndexerError::SegmentEntryMissing { detail }) => {
            SECONDARY_DRIFT_SKIPS.fetch_add(1, Ordering::Relaxed);
            warn!(
                index = index_kind,
                parent = %hex::encode(parent_id.as_bytes()),
                global_index,
                detail,
                "secondary-index sign-flip skipped (topology drift) — secondary \
                 index DEGRADED; this template/token's box queries may be \
                 incomplete until a reindex (consensus is unaffected)"
            );
            Ok(true)
        }
        Err(other) => Err(other),
    }
}

/// Append `+global_index` to a parent's box-segment head and spill
/// the oldest 512 entries if the head crosses `SEGMENT_THRESHOLD`. May
/// produce more than one spill if a single block adds >>512 entries
/// (e.g. very large coinbase distribution to one tree).
pub(crate) fn append_box_entry<P: SpillParent>(
    parent: &mut P,
    global_index: i64,
    staged: &mut Staged<P::Kind>,
) -> Result<(), IndexerError> {
    let parent_id = parent.spill_parent();
    append_box_in::<P::Kind>(&parent_id, parent.segment_mut(), global_index, staged)
}

fn append_box_in<K: SpillKind>(
    parent_id: &Digest32,
    segment: &mut Segment,
    global_index: i64,
    staged: &mut Staged<K>,
) -> Result<(), IndexerError> {
    debug_assert!(
        global_index >= 0,
        "box global_index must be non-negative on append"
    );
    segment.boxes.push(global_index);
    while segment.boxes.len() > SEGMENT_THRESHOLD {
        let next_count =
            segment
                .box_segment_count
                .checked_add(1)
                .ok_or(IndexerError::CounterRange {
                    field: "box_segment_count",
                })?;
        let drained: Vec<i64> = segment.boxes.drain(..SEGMENT_THRESHOLD).collect();
        staged.rows.insert(
            K::box_key(parent_id, segment.box_segment_count),
            Segment {
                txs: Vec::new(),
                boxes: drained,
                box_segment_count: 0,
                tx_segment_count: 0,
            },
        );
        segment.box_segment_count = next_count;
    }
    Ok(())
}

/// Append `+tx_global_index` to the address's tx-segment head, spilling
/// the oldest 512 entries on overflow. Tx entries are always positive
/// — there is no per-tx spent flag (`Segment.scala:24` only flags box
/// entries).
pub(crate) fn append_tx_entry(
    addr: &mut IndexedAddress,
    tx_global_index: i64,
    staged: &mut Staged<AddressSpills>,
) -> Result<(), IndexerError> {
    debug_assert!(tx_global_index >= 0, "tx global_index must be non-negative");
    addr.segment.txs.push(tx_global_index);
    while addr.segment.txs.len() > SEGMENT_THRESHOLD {
        let next_count =
            addr.segment
                .tx_segment_count
                .checked_add(1)
                .ok_or(IndexerError::CounterRange {
                    field: "tx_segment_count",
                })?;
        let drained: Vec<i64> = addr.segment.txs.drain(..SEGMENT_THRESHOLD).collect();
        let seg_id = tx_segment_id(&addr.tree_hash, addr.segment.tx_segment_count);
        staged.rows.insert(
            seg_id,
            Segment {
                txs: drained,
                boxes: Vec::new(),
                box_segment_count: 0,
                tx_segment_count: 0,
            },
        );
        addr.segment.tx_segment_count = next_count;
    }
    Ok(())
}

/// Sign-flip the entry whose `abs(...) == global_index` from positive
/// to negative (apply on spend). Checks the head buffer first, then searches
/// ordered spill ranges, consuming duplicates newest-first. Mirrors `Segment.findAndModBox`
/// (`Segment.scala:63-98`).
pub(crate) fn flip_box_segment_entry<P: SpillParent>(
    parent: &mut P,
    global_index: i64,
    staged: &mut Staged<P::Kind>,
    table: &SpillTable<P::Kind>,
) -> Result<(), IndexerError> {
    let parent_id = parent.spill_parent();
    flip_helper(
        &parent_id,
        parent.segment_mut(),
        global_index,
        staged,
        table,
        FlipDirection::Apply,
    )
}

/// Inverse of `flip_box_segment_entry`: flip the entry whose
/// `abs(...) == global_index` back from negative to positive (rollback
/// on input restore).
pub(crate) fn unflip_box_segment_entry<P: SpillParent>(
    parent: &mut P,
    global_index: i64,
    staged: &mut Staged<P::Kind>,
    table: &SpillTable<P::Kind>,
) -> Result<(), IndexerError> {
    let parent_id = parent.spill_parent();
    flip_helper(
        &parent_id,
        parent.segment_mut(),
        global_index,
        staged,
        table,
        FlipDirection::Rollback,
    )
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum FlipDirection {
    /// Apply: expects a positive entry, writes back its negation.
    Apply,
    /// Rollback: expects a negative entry, writes back its negation.
    Rollback,
}

fn flip_helper<K: SpillKind>(
    parent_id: &Digest32,
    segment: &mut Segment,
    global_index: i64,
    staged: &mut Staged<K>,
    table: &SpillTable<K>,
    direction: FlipDirection,
) -> Result<(), IndexerError> {
    let target = global_index
        .checked_abs()
        .ok_or_else(|| IndexerError::SegmentTopologyError {
            detail: "segment_buffer: global index cannot be i64::MIN".into(),
        })?;
    validate_box_order(&segment.boxes)?;
    if segment.box_segment_count < 0 {
        return Err(IndexerError::SegmentTopologyError {
            detail: "segment_buffer: negative box segment count".into(),
        });
    }
    // Sign-aware match: Apply consumes the next +target entry, Rollback
    // consumes the next -target entry. Skipping opposite-sign entries
    // is what lets a box with duplicate token IDs in
    // `additionalTokens` (Ergo allows this — `Coll[(TokenId, Long)]`,
    // not a set) flip cleanly across N spend calls. With N duplicate
    // appends `[..., +gi, +gi, ...]`, each Apply call finds the next
    // remaining +gi and flips it; after N calls the segment ends as
    // `[..., -gi, -gi, ...]` — same shape Scala reaches via
    // `Segment.findAndModBox` + `binarySearch` (see
    // `Segment.scala:63-98`). Real "trying to spend a never-indexed
    // box" still surfaces as a not-found error.
    //
    // gi == 0 is special: -0 == 0, so the signed-flag scheme cannot
    // distinguish spent from unspent for the very first indexed box.
    // Scala has the same limitation — `binarySearch(boxes, 0)` finds the
    // entry regardless of stored sign, and `-0` writes back as `0`. We
    // preserve that no-op-but-success behavior here so apply/rollback
    // never spuriously errors on the genesis box.
    // Also track abs-only matches so we can distinguish "no entry at all"
    // from "entry exists but every copy is already in the requested sign
    // direction". The two indicate different kinds of corruption — one
    // says topology drift (the entry was never appended); the other says
    // double-flip (an Apply ran for the same target without a Rollback
    // between them). Surfacing them separately keeps the post-mortem
    // signal sharp on reorg paths.
    let (head_pos, mut saw_opposite_sign) = flip_position(&segment.boxes, target, direction);
    if let Some(pos) = head_pos {
        segment.boxes[pos] = -segment.boxes[pos];
        return Ok(());
    }

    // Global box numbers are append-ordered; spending changes only their
    // signs. Find the newest spill whose first number is <= target. Starting
    // at the newest match preserves the previous duplicate-consumption order.
    // See Scala Segment.findAndModBox, but retain our sign-aware semantics.
    let mut low = 0;
    let mut high = segment.box_segment_count;
    while low < high {
        let mid = low + (high - low) / 2;
        let spill = inspect_spill(K::box_key(parent_id, mid), staged, table)?;
        validate_box_spill(&spill)?;
        if spill.boxes[0].abs() <= target {
            low = mid + 1;
        } else {
            high = mid;
        }
    }

    // Duplicated token IDs can put the SAME box number in adjacent spills.
    // Search older equal-number boundaries only if all matching entries in
    // the newer spill already have the requested sign. Unrelated history is
    // never scanned or staged for writing.
    while low > 0 {
        low -= 1;
        let seg_id = K::box_key(parent_id, low);
        // Inspection must not mark an unchanged row for writing. Borrow
        // already-staged data; own a disk read only until it is needed.
        let spill = inspect_spill(seg_id, staged, table)?;
        validate_box_spill(&spill)?;
        if spill.boxes.last().expect("validated spill").abs() < target {
            break;
        }
        let (pos, has_target) = flip_position(&spill.boxes, target, direction);
        if let Some(pos) = pos {
            match spill {
                Cow::Borrowed(_) => {
                    let spill = staged.rows.get_mut(&seg_id).expect("inspected staged row");
                    spill.boxes[pos] = -spill.boxes[pos];
                }
                Cow::Owned(mut spill) => {
                    spill.boxes[pos] = -spill.boxes[pos];
                    staged.rows.insert(seg_id, spill);
                }
            }
            return Ok(());
        }
        saw_opposite_sign |= has_target;
        if spill.boxes[0].abs() < target {
            break;
        }
    }

    let direction_label = match direction {
        FlipDirection::Apply => "positive",
        FlipDirection::Rollback => "negative",
    };
    if saw_opposite_sign {
        // The entry exists but every copy is already in the requested sign:
        // an Apply/Rollback ran for this target without its inverse between
        // them. A genuine internal inconsistency — stays fatal on EVERY index
        // (not tolerated by `tolerate_secondary_drift`).
        Err(IndexerError::SegmentTopologyError {
            detail: format!(
                "segment_buffer: cannot flip global_index {target} in {} parent {}: entry exists but every copy is already {} (double-flip)",
                K::KIND,
                hex::encode(parent_id.as_bytes()),
                match direction {
                    FlipDirection::Apply => "negative",
                    FlipDirection::Rollback => "positive",
                },
            ),
        })
    } else {
        // No entry of either sign anywhere — the entry was never appended (or
        // was lost) in this parent's segment. A DISTINCT variant so the DERIVED
        // template/token indexes can tolerate this one reindex-reproducible gap
        // (`tolerate_secondary_drift`); the PRIMARY address index still halts.
        Err(IndexerError::SegmentEntryMissing {
            detail: format!(
                "segment_buffer: cannot flip global_index {target} in {} parent {}: no {} entry found and no entry of either sign present (topology drift)",
                K::KIND,
                hex::encode(parent_id.as_bytes()),
                direction_label,
            ),
        })
    }
}

/// Flip by parent id and segment, for the spill microbenchmarks.
#[cfg(test)]
fn flip_in<K: SpillKind>(
    parent_id: &Digest32,
    segment: &mut Segment,
    global_index: i64,
    staged: &mut Staged<K>,
    table: &SpillTable<K>,
) -> Result<(), IndexerError> {
    flip_helper(
        parent_id,
        segment,
        global_index,
        staged,
        table,
        FlipDirection::Apply,
    )
}

/// Unflip by parent id and segment, for the spill microbenchmarks.
#[cfg(test)]
fn unflip_in<K: SpillKind>(
    parent_id: &Digest32,
    segment: &mut Segment,
    global_index: i64,
    staged: &mut Staged<K>,
    table: &SpillTable<K>,
) -> Result<(), IndexerError> {
    flip_helper(
        parent_id,
        segment,
        global_index,
        staged,
        table,
        FlipDirection::Rollback,
    )
}

/// Binary searches assume unsigned global-index ordering. Reject malformed
/// rows we inspect rather than misreporting corruption as a repairable gap.
fn validate_box_order(boxes: &[i64]) -> Result<(), IndexerError> {
    if boxes.contains(&i64::MIN)
        || boxes
            .windows(2)
            .any(|pair| pair[0].unsigned_abs() > pair[1].unsigned_abs())
    {
        return Err(IndexerError::SegmentTopologyError {
            detail: "segment_buffer: box numbers are invalid or out of order".into(),
        });
    }
    Ok(())
}

fn validate_box_spill(spill: &Segment) -> Result<(), IndexerError> {
    if spill.boxes.len() != SEGMENT_THRESHOLD {
        return Err(IndexerError::SegmentTopologyError {
            detail: format!(
                "segment_buffer: expected {SEGMENT_THRESHOLD} box entries in spill, got {}",
                spill.boxes.len()
            ),
        });
    }
    validate_box_order(&spill.boxes)
}

/// Locate the first entry with the required sign within the equal-number
/// range. Returning abs-presence separately preserves the double-flip error.
fn flip_position(boxes: &[i64], target: i64, direction: FlipDirection) -> (Option<usize>, bool) {
    let start = boxes.partition_point(|entry| entry.unsigned_abs() < target as u64);
    let has_target = boxes
        .get(start)
        .is_some_and(|entry| entry.unsigned_abs() == target as u64);
    let pos = boxes[start..]
        .iter()
        .take_while(|entry| entry.unsigned_abs() == target as u64)
        .position(|entry| target == 0 || entry_sign_matches(*entry, direction))
        .map(|offset| start + offset);
    (pos, has_target)
}

fn entry_sign_matches(entry: i64, direction: FlipDirection) -> bool {
    match direction {
        FlipDirection::Apply => entry > 0,
        FlipDirection::Rollback => entry < 0,
    }
}

/// Pop the most-recently-appended box entry from the head, merging back
/// the most recent spill if the head is empty. Returns the popped
/// entry (signed) so callers can sanity-check expectations.
pub(crate) fn pop_box_entry<P: SpillParent>(
    parent: &mut P,
    staged: &mut Staged<P::Kind>,
    table: &SpillTable<P::Kind>,
) -> Result<i64, IndexerError> {
    let parent_id = parent.spill_parent();
    pop_box_in(&parent_id, parent.segment_mut(), staged, table)
}

fn pop_box_in<K: SpillKind>(
    parent_id: &Digest32,
    segment: &mut Segment,
    staged: &mut Staged<K>,
    table: &SpillTable<K>,
) -> Result<i64, IndexerError> {
    if let Some(entry) = segment.boxes.pop() {
        return Ok(entry);
    }
    if segment.box_segment_count == 0 {
        return Err(IndexerError::SegmentTopologyError {
            detail: format!(
                "segment_buffer: {} parent {}: pop_box_entry on empty segment",
                K::KIND,
                hex::encode(parent_id.as_bytes()),
            ),
        });
    }
    segment.box_segment_count -= 1;
    let seg_id = K::box_key(parent_id, segment.box_segment_count);
    let spill = take_spill_for_mergeback(seg_id, staged, table)?;
    segment.boxes = spill.boxes;
    staged.deleted.insert(seg_id);
    segment
        .boxes
        .pop()
        .ok_or_else(|| IndexerError::SegmentTopologyError {
            detail: format!(
                "segment_buffer: {} parent {}: merged-back box spill was empty",
                K::KIND,
                hex::encode(parent_id.as_bytes()),
            ),
        })
}

/// Pop the most-recently-appended tx entry from the head, merging back
/// the most recent spill on underflow. Tx entries are always positive
/// so the popped value is the original global_index.
pub(crate) fn pop_tx_entry(
    addr: &mut IndexedAddress,
    staged: &mut Staged<AddressSpills>,
    table: &SpillTable<AddressSpills>,
) -> Result<i64, IndexerError> {
    if let Some(entry) = addr.segment.txs.pop() {
        return Ok(entry);
    }
    if addr.segment.tx_segment_count == 0 {
        return Err(IndexerError::SegmentTopologyError {
            detail: format!(
                "segment_buffer: tree_hash {}: pop_tx_entry on empty segment",
                hex::encode(addr.tree_hash.as_bytes()),
            ),
        });
    }
    addr.segment.tx_segment_count -= 1;
    let seg_id = tx_segment_id(&addr.tree_hash, addr.segment.tx_segment_count);
    let spill = take_spill_for_mergeback(seg_id, staged, table)?;
    addr.segment.txs = spill.txs;
    staged.deleted.insert(seg_id);
    addr.segment
        .txs
        .pop()
        .ok_or_else(|| IndexerError::SegmentTopologyError {
            detail: format!(
                "segment_buffer: tree_hash {}: merged-back tx spill was empty",
                hex::encode(addr.tree_hash.as_bytes()),
            ),
        })
}

/// Read a spill without staging an unchanged row. A row already modified
/// in this block wins over its persisted version and needs no clone.
fn inspect_spill<'a, K: SpillKind>(
    seg_id: K::Key,
    staged: &'a Staged<K>,
    table: &SpillTable<K>,
) -> Result<Cow<'a, Segment>, IndexerError> {
    match staged.rows.get(&seg_id) {
        Some(spill) => Ok(Cow::Borrowed(spill)),
        None => {
            let loaded = read_spill_from_table(table, &seg_id)?.ok_or_else(|| {
                IndexerError::SegmentTopologyError {
                    detail: format!(
                        "segment_buffer: {} spill {} missing on disk",
                        K::KIND,
                        hex::encode(K::key_bytes(&seg_id)),
                    ),
                }
            })?;
            Ok(Cow::Owned(loaded))
        }
    }
}

/// Take helper for merge-back: removes from the staged rows (or loads
/// from disk) the spill identified by `seg_id`, returning ownership.
fn take_spill_for_mergeback<K: SpillKind>(
    seg_id: K::Key,
    staged: &mut Staged<K>,
    table: &SpillTable<K>,
) -> Result<Segment, IndexerError> {
    if let Some(s) = staged.rows.remove(&seg_id) {
        return Ok(s);
    }
    read_spill_from_table(table, &seg_id)?.ok_or_else(|| IndexerError::SegmentTopologyError {
        detail: format!(
            "segment_buffer: {} spill {} missing during merge-back",
            K::KIND,
            hex::encode(K::key_bytes(&seg_id)),
        ),
    })
}

/// Load a stored spill. Rows with trailing bytes are rejected, so a malformed
/// row is never loaded during apply/rollback, mutated and flushed back clean.
fn read_spill_from_table<K: SpillKind>(
    table: &SpillTable<K>,
    seg_id: &K::Key,
) -> Result<Option<Segment>, IndexerError> {
    #[cfg(test)]
    perf::record_spill_read();
    table.get(seg_id)
}

/// Persist all staged rows of one kind and remove its deleted rows. If a key
/// appears in both, the delete wins (`pop_box_entry` / `pop_tx_entry` already
/// removed it from the staged rows, so this is just a defense-in-depth).
///
/// `writer` is cleared before every row via `write_then_insert`, so a
/// caller passing a long-lived shared writer cannot leak bytes from a
/// prior emit into the first row, and an early `?` from any row cannot
/// leak into the next.
pub(crate) fn flush_staged_spills<K: SpillKind>(
    table: &mut SpillTable<K>,
    writer: &mut ergo_primitives::writer::VlqWriter,
    staged: &Staged<K>,
) -> Result<(), IndexerError> {
    use crate::segment::write_segment;

    for (seg_id, seg) in &staged.rows {
        if staged.deleted.contains(seg_id) {
            continue;
        }
        table.write_row(seg_id, writer, |w| {
            write_segment(w, seg);
            Ok(())
        })?;
    }
    for seg_id in &staged.deleted {
        table.remove(seg_id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment_id::box_segment_id;

    fn fresh_addr(seed: u8) -> IndexedAddress {
        IndexedAddress::empty(Digest32::from_bytes([seed; 32]))
    }

    // ----- secondary-index degrade-not-halt (topology-drift tolerance) -----

    #[test]
    fn tolerate_secondary_drift_swallows_topology_but_propagates_other_errors() {
        let parent = Digest32::from_bytes([0x84; 32]);

        // A successful flip is not a skip.
        assert!(
            !tolerate_secondary_drift("template", &parent, 1, Ok(())).unwrap(),
            "Ok flip must report not-skipped",
        );

        // The no-entry drift (`SegmentEntryMissing`) is swallowed (skipped,
        // index degraded) and bumps the process-wide degraded counter
        // (monotonic — assert a lower bound so the global static stays race-safe
        // under parallel tests).
        let before = secondary_index_drift_skips();
        let drift = Err(IndexerError::SegmentEntryMissing {
            detail: "segment_buffer: cannot flip global_index 17620319 ... topology drift".into(),
        });
        assert!(
            tolerate_secondary_drift("token", &parent, 17_620_319, drift).unwrap(),
            "a no-entry drift flip must be reported as skipped, not propagated",
        );
        assert!(
            secondary_index_drift_skips() > before,
            "a skipped flip must increment the degraded counter",
        );

        // The SIBLING SegmentTopologyError (double-flip / missing-spill /
        // pop-mismatch) is genuine structural corruption — it must STILL
        // propagate (halt), even though it is "topology"-flavoured. This is the
        // narrowing guard: only the missing-entry variant is tolerated.
        let double_flip: Result<(), IndexerError> = Err(IndexerError::SegmentTopologyError {
            detail: "segment_buffer: ... already negative (double-flip)".into(),
        });
        assert!(
            matches!(
                tolerate_secondary_drift("template", &parent, 3, double_flip),
                Err(IndexerError::SegmentTopologyError { .. })
            ),
            "double-flip / missing-spill SegmentTopologyError must stay fatal",
        );

        // Every other error also still propagates — genuine corruption (DB
        // decode, missing balance, etc.) is never masked by the tolerance.
        let other: Result<(), IndexerError> = Err(IndexerError::AddressBalanceMissing {
            tree_hash: "deadbeef".into(),
        });
        assert!(
            matches!(
                tolerate_secondary_drift("template", &parent, 2, other),
                Err(IndexerError::AddressBalanceMissing { .. })
            ),
            "non-drift errors must stay fatal (propagate)",
        );
    }

    // ----- happy path -----

    #[test]
    fn append_box_under_threshold_does_not_spill() {
        let mut addr = fresh_addr(0x01);
        let mut staged = Staged::<AddressSpills>::default();
        for i in 0..100 {
            append_box_entry(&mut addr, i as i64, &mut staged).unwrap();
        }
        assert_eq!(addr.segment.boxes.len(), 100);
        assert_eq!(addr.segment.box_segment_count, 0);
        assert!(staged.is_empty());
    }

    #[test]
    fn append_box_at_exactly_threshold_does_not_spill() {
        let mut addr = fresh_addr(0x02);
        let mut staged = Staged::<AddressSpills>::default();
        for i in 0..SEGMENT_THRESHOLD as i64 {
            append_box_entry(&mut addr, i, &mut staged).unwrap();
        }
        assert_eq!(addr.segment.boxes.len(), SEGMENT_THRESHOLD);
        assert_eq!(addr.segment.box_segment_count, 0);
        assert!(staged.is_empty());
    }

    #[test]
    fn append_box_one_above_threshold_spills_oldest_512() {
        let mut addr = fresh_addr(0x03);
        let mut staged = Staged::<AddressSpills>::default();
        for i in 0..(SEGMENT_THRESHOLD as i64 + 1) {
            append_box_entry(&mut addr, i, &mut staged).unwrap();
        }
        // Head retains the newest one; spill 0 carries 0..512.
        assert_eq!(addr.segment.boxes, vec![SEGMENT_THRESHOLD as i64]);
        assert_eq!(addr.segment.box_segment_count, 1);
        let spill_id = box_segment_id(&addr.tree_hash, 0);
        let spill = staged.rows.get(&spill_id).unwrap();
        assert_eq!(spill.boxes.len(), SEGMENT_THRESHOLD);
        assert_eq!(spill.boxes.first(), Some(&0));
        assert_eq!(spill.boxes.last(), Some(&(SEGMENT_THRESHOLD as i64 - 1)));
    }

    #[test]
    fn append_box_can_spill_multiple_times_in_one_call_chain() {
        let mut addr = fresh_addr(0x04);
        let mut staged = Staged::<AddressSpills>::default();
        // 1025 entries: spill 0 at 513 (drain 512, head=[512]), spill 1
        // at 1025 (drain 512, head=[1024]).
        let total = SEGMENT_THRESHOLD as i64 * 2 + 1;
        for i in 0..total {
            append_box_entry(&mut addr, i, &mut staged).unwrap();
        }
        assert_eq!(addr.segment.box_segment_count, 2);
        assert_eq!(addr.segment.boxes, vec![total - 1]);

        let spill0 = staged
            .rows
            .get(&box_segment_id(&addr.tree_hash, 0))
            .unwrap();
        let spill1 = staged
            .rows
            .get(&box_segment_id(&addr.tree_hash, 1))
            .unwrap();
        assert_eq!(spill0.boxes.len(), SEGMENT_THRESHOLD);
        assert_eq!(spill1.boxes.len(), SEGMENT_THRESHOLD);
        assert_eq!(spill0.boxes[0], 0);
        assert_eq!(spill1.boxes[0], SEGMENT_THRESHOLD as i64);
    }

    #[test]
    fn append_tx_uses_tx_segment_id_not_box_segment_id() {
        // Tx and box spills must collide-free at the same segment number.
        let mut addr = fresh_addr(0x05);
        let mut staged = Staged::<AddressSpills>::default();
        for i in 0..(SEGMENT_THRESHOLD as i64 + 1) {
            append_tx_entry(&mut addr, i, &mut staged).unwrap();
        }
        let tx_seg_id = tx_segment_id(&addr.tree_hash, 0);
        let box_seg_id = box_segment_id(&addr.tree_hash, 0);
        assert!(staged.rows.contains_key(&tx_seg_id));
        assert!(!staged.rows.contains_key(&box_seg_id));
    }

    #[test]
    fn pop_box_after_append_returns_to_empty_segment() {
        let mut addr = fresh_addr(0x06);
        let mut staged = Staged::<AddressSpills>::default();
        // Stand-in segments table — pop should never need to read on
        // this codepath because all entries live in the head buffer.
        // We rely on the fact that this test never triggers
        // merge-back, so the table reference is unused.
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        for i in 0..50_i64 {
            append_box_entry(&mut addr, i, &mut staged).unwrap();
        }
        for i in (0..50_i64).rev() {
            let popped = pop_box_entry(&mut addr, &mut staged, &segments_table).unwrap();
            assert_eq!(popped, i);
        }
        assert!(addr.segment.boxes.is_empty());
        assert_eq!(addr.segment.box_segment_count, 0);
    }

    #[test]
    fn pop_box_underflows_into_merge_back_from_staged_spill() {
        let mut addr = fresh_addr(0x07);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        // 513 appends: spill 0 holds 0..512, head holds [512].
        for i in 0..(SEGMENT_THRESHOLD as i64 + 1) {
            append_box_entry(&mut addr, i, &mut staged).unwrap();
        }
        // Pop newest first.
        let popped = pop_box_entry(&mut addr, &mut staged, &segments_table).unwrap();
        assert_eq!(popped, SEGMENT_THRESHOLD as i64);
        assert_eq!(addr.segment.box_segment_count, 1);
        assert!(addr.segment.boxes.is_empty());

        // Next pop must merge back the spill and pop its end.
        let popped = pop_box_entry(&mut addr, &mut staged, &segments_table).unwrap();
        assert_eq!(popped, SEGMENT_THRESHOLD as i64 - 1);
        assert_eq!(addr.segment.box_segment_count, 0);
        let merged_id = box_segment_id(&addr.tree_hash, 0);
        assert!(staged.deleted.contains(&merged_id));
        assert_eq!(addr.segment.boxes.len(), SEGMENT_THRESHOLD - 1);
    }

    #[test]
    fn flip_in_head_negates_entry_in_place() {
        let mut addr = fresh_addr(0x08);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        append_box_entry(&mut addr, 42, &mut staged).unwrap();
        flip_box_segment_entry(&mut addr, 42, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![-42]);

        unflip_box_segment_entry(&mut addr, 42, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![42]);
    }

    #[test]
    fn flip_finds_entry_in_staged_spill() {
        let mut addr = fresh_addr(0x09);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        // Push 513 entries; spill 0 holds 0..512.
        for i in 0..(SEGMENT_THRESHOLD as i64 + 1) {
            append_box_entry(&mut addr, i, &mut staged).unwrap();
        }
        // Flip an entry that lives in the spill (not the head).
        flip_box_segment_entry(&mut addr, 100, &mut staged, &segments_table).unwrap();
        let spill = staged
            .rows
            .get(&box_segment_id(&addr.tree_hash, 0))
            .unwrap();
        assert_eq!(spill.boxes[100], -100);
        // Head untouched.
        assert_eq!(addr.segment.boxes, vec![SEGMENT_THRESHOLD as i64]);
    }

    #[test]
    fn flip_returns_error_when_only_negative_entries_remain() {
        // Single +entry, flipped once. A second flip has no positive
        // entries left to consume → not-found error (the new sign-aware
        // semantics replace the old "already negative" corruption check;
        // see flip_helper doc).
        let mut addr = fresh_addr(0x0A);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        append_box_entry(&mut addr, 7, &mut staged).unwrap();
        flip_box_segment_entry(&mut addr, 7, &mut staged, &segments_table).unwrap();
        let err = flip_box_segment_entry(&mut addr, 7, &mut staged, &segments_table).unwrap_err();
        match err {
            IndexerError::SegmentTopologyError { detail } => assert!(
                detail.contains("entry exists but every copy is already negative")
                    && detail.contains("double-flip"),
                "got: {detail}"
            ),
            other => panic!("expected SegmentTopologyError, got {other:?}"),
        }
    }

    #[test]
    fn unflip_returns_error_when_only_positive_entries_remain() {
        let mut addr = fresh_addr(0x0B);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        append_box_entry(&mut addr, 7, &mut staged).unwrap();
        let err = unflip_box_segment_entry(&mut addr, 7, &mut staged, &segments_table).unwrap_err();
        match err {
            IndexerError::SegmentTopologyError { detail } => assert!(
                detail.contains("entry exists but every copy is already positive")
                    && detail.contains("double-flip"),
                "got: {detail}"
            ),
            other => panic!("expected SegmentTopologyError, got {other:?}"),
        }
    }

    #[test]
    fn flip_consumes_each_duplicate_entry_in_order() {
        // Mirrors the mainnet h=740,362 case: a box's `additionalTokens`
        // listed the same token id twice, so the create-side append
        // pushed `+gi` twice into the token's segment. The spend loop
        // calls flip twice with the same `gi`. With sign-aware matching
        // each call consumes one +gi, ending with `[-gi, -gi]` — same
        // segment shape Scala reaches (`Segment.scala:63-98`).
        let mut addr = fresh_addr(0x0E);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        append_box_entry(&mut addr, 42, &mut staged).unwrap();
        append_box_entry(&mut addr, 42, &mut staged).unwrap();
        assert_eq!(addr.segment.boxes, vec![42, 42]);

        flip_box_segment_entry(&mut addr, 42, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![-42, 42]);

        flip_box_segment_entry(&mut addr, 42, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![-42, -42]);
    }

    #[test]
    fn unflip_consumes_each_duplicate_entry_in_order() {
        // Inverse of flip_consumes_each_duplicate_entry_in_order: when
        // a block that spent a duplicate-token-id box is rolled back,
        // unflip is called once per duplicate entry and each call
        // restores one -gi to +gi.
        let mut addr = fresh_addr(0x0F);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        addr.segment.boxes = vec![-42, -42];

        unflip_box_segment_entry(&mut addr, 42, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![42, -42]);

        unflip_box_segment_entry(&mut addr, 42, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![42, 42]);
    }

    #[test]
    fn flip_at_global_index_zero_succeeds_as_silent_noop() {
        // gi=0 is the very first indexed box. -0 == 0, so the signed-flag
        // scheme cannot distinguish spent from unspent at that index;
        // Scala has the same limitation (`Segment.scala:63-98` —
        // `binarySearch(boxes, 0)` matches on abs value, then writes back
        // `-0 == 0`). We preserve Scala's silent-success behavior so the
        // genesis-box spend does not spuriously error in apply_block /
        // rollback.
        let mut addr = fresh_addr(0x10);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        append_box_entry(&mut addr, 0, &mut staged).unwrap();
        flip_box_segment_entry(&mut addr, 0, &mut staged, &segments_table).unwrap();
        // `-0 == 0`, so the entry is unchanged.
        assert_eq!(addr.segment.boxes, vec![0]);

        unflip_box_segment_entry(&mut addr, 0, &mut staged, &segments_table).unwrap();
        assert_eq!(addr.segment.boxes, vec![0]);
    }

    #[test]
    fn flip_returns_error_when_target_not_in_any_segment() {
        let mut addr = fresh_addr(0x0C);
        let mut staged = Staged::<AddressSpills>::default();
        let store = open_segments_test_store();
        let read_txn = store.0.begin_write().unwrap();
        let segments_table = SpillTable::<AddressSpills>::open(&read_txn).unwrap();

        append_box_entry(&mut addr, 1, &mut staged).unwrap();
        let err = flip_box_segment_entry(&mut addr, 999, &mut staged, &segments_table).unwrap_err();
        match err {
            IndexerError::SegmentEntryMissing { detail } => assert!(
                detail.contains("topology drift") && detail.contains("no positive entry found"),
                "got: {detail}"
            ),
            other => panic!("expected SegmentEntryMissing, got {other:?}"),
        }
    }

    /// Open a fresh `IndexerStore` for tests that need access to a
    /// spill table. The returned `TempDir`
    /// must outlive the store; tests bind it as `_tmp` so it stays in
    /// scope.
    fn open_segments_test_store() -> (crate::store::IndexerStore, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("indexer.redb");
        let (store, _) = crate::store::IndexerStore::open(&path).unwrap();
        (store, tmp)
    }

    /// The apply/rollback spill hot path enforces the same
    /// trailing-bytes guard the public `store::segment::read_spill_in`
    /// reader uses. Without it a malformed spill row would be silently
    /// normalised by mutation.
    /// Apply and rollback load stored spills here; a row over 512 entries is
    /// corruption that must halt rather than be mutated and rewritten.
    #[test]
    fn read_spill_from_table_refuses_rows_over_the_threshold() {
        use crate::segment::write_segment;
        use crate::IndexerError;
        use ergo_primitives::reader::ReadError;
        use ergo_primitives::writer::VlqWriter;
        use redb::Database;

        let tmp = tempfile::TempDir::new().unwrap();
        let db = Database::create(tmp.path().join("spill_bound.redb")).unwrap();
        let seg_id = Digest32::from_bytes([0x78; 32]);
        let mut w = VlqWriter::new();
        write_segment(
            &mut w,
            &Segment {
                txs: vec![],
                boxes: (0..=SEGMENT_THRESHOLD as i64).collect(),
                box_segment_count: 0,
                tx_segment_count: 0,
            },
        );
        let wtxn = db.begin_write().unwrap();
        let mut table = SpillTable::<AddressSpills>::open(&wtxn).unwrap();
        table
            .raw_mut()
            .insert(seg_id.as_bytes().as_slice(), w.result().as_slice())
            .unwrap();
        let result = read_spill_from_table(&table, &seg_id);
        assert!(
            matches!(
                &result,
                Err(IndexerError::DbDecode {
                    source: ReadError::InvalidData(message),
                    ..
                }) if message.contains("exceeds 512")
            ),
            "{result:?}"
        );
    }

    #[test]
    fn read_spill_from_table_rejects_trailing_bytes() {
        use crate::segment::write_segment;
        use crate::IndexerError;
        use ergo_primitives::writer::VlqWriter;
        use redb::Database;

        let tmp = tempfile::TempDir::new().unwrap();
        let db = Database::create(tmp.path().join("spill_hotpath.redb")).unwrap();

        let seg_id = Digest32::from_bytes([0x77; 32]);
        let mut w = VlqWriter::new();
        write_segment(
            &mut w,
            &Segment {
                txs: vec![],
                boxes: vec![],
                box_segment_count: 0,
                tx_segment_count: 0,
            },
        );
        let mut corrupted = w.result();
        corrupted.extend_from_slice(&[0xAA, 0xBB]);

        let wtxn = db.begin_write().unwrap();
        {
            let mut table = SpillTable::<AddressSpills>::open(&wtxn).unwrap();
            table
                .raw_mut()
                .insert(seg_id.as_bytes().as_slice(), corrupted.as_slice())
                .unwrap();
            let result = read_spill_from_table(&table, &seg_id);
            assert!(
                matches!(
                    result,
                    Err(IndexerError::DbRowLength {
                        context: "segment",
                        ..
                    })
                ),
                "spill hot path must reject trailing bytes, got {result:?}",
            );
        }
    }
}
