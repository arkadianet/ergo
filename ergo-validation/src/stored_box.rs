//! Boxes as the UTXO set gives them to validation: read from stored bytes.

use std::collections::hash_map::RandomState;
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::sync::{Mutex, MutexGuard, OnceLock};

use ergo_primitives::digest::blake2b256;
use ergo_ser::ergo_box::{read_stored_ergo_box_with_points, ErgoBox};

use crate::tx::ge::validate_group_elements;

/// The box stored as `bytes` in the UTXO set, or `None` where the reference's
/// `ErgoBoxSerializer.parseBytes` fails in its default version context, as it
/// also does for a point that is not on the curve.
///
/// Every state backend resolves boxes with this. For the reference's `boxById`
/// a box that does not read is a missing box.
///
/// The id of the box is the hash of the bytes read. It differs from the hash
/// of `bytes` when bytes follow the box.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.8/src/main/scala/org/ergoplatform/nodeView/state/UtxoStateReader.scala#L122-L132>
pub fn read_state_box(bytes: &[u8]) -> Option<ErgoBox> {
    let (read, points) = read_stored_ergo_box_with_points(bytes).ok()?;
    are_valid_points(&points).then_some(read)
}

/// Whether [`validate_group_elements`] accepts the points of a box.
fn are_valid_points(points: &[[u8; 33]]) -> bool {
    if points.len() < REMEMBERED_FROM {
        // The keys a spend needs are decoded here once: the decoder remembers
        // them.
        return validate_group_elements(points).is_ok();
    }
    let checked = CheckedPoints::shared();
    let hash = *blake2b256(points.as_flattened()).as_bytes();
    if checked.contains(&hash) {
        return true;
    }
    let valid = validate_group_elements(points).is_ok();
    if valid {
        checked.insert(hash);
    }
    valid
}

/// Number of points from which on they are remembered in [`CheckedPoints`].
/// Hashing them takes less time than decoding them.
const REMEMBERED_FROM: usize = 4;

/// Parts of [`CheckedPoints`], each with its own lock.
const CHECKED_PARTS: usize = 2048;

/// Entries per part. Together 65,536, about two megabytes when full.
const ENTRIES_PER_PART: usize = 32;

/// The points of boxes that were checked: one entry for all points of a box,
/// in their order, by their hash.
///
/// A table of fixed size: an entry belongs to one part, and a full part gives
/// up its oldest entry for a new one. Only valid points are kept, so an answer
/// from here is the answer of the check. Boxes with the same points share an
/// entry, so an output read back when its transaction is validated
/// ([`stored_outputs`](crate::tx::stored_outputs)) and the box read from the
/// state later are checked once.
struct CheckedPoints {
    /// Keyed per process.
    hasher: RandomState,
    /// The oldest entry of a part is at the front.
    parts: Box<[Mutex<VecDeque<[u8; 32]>>]>,
}

impl CheckedPoints {
    fn new(parts: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            parts: (0..parts).map(|_| Mutex::default()).collect(),
        }
    }

    fn shared() -> &'static Self {
        static CHECKED: OnceLock<CheckedPoints> = OnceLock::new();
        CHECKED.get_or_init(|| Self::new(CHECKED_PARTS))
    }

    fn part(&self, hash: &[u8; 32]) -> MutexGuard<'_, VecDeque<[u8; 32]>> {
        let at = self.hasher.hash_one(hash) as usize % self.parts.len();
        // A part holds hashes of checked points only, also after a panic.
        self.parts[at]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn contains(&self, hash: &[u8; 32]) -> bool {
        self.part(hash).contains(hash)
    }

    fn insert(&self, hash: [u8; 32]) {
        let mut part = self.part(&hash);
        // Two threads can check the same points at the same time.
        if part.contains(&hash) {
            return;
        }
        if part.len() == ENTRIES_PER_PART {
            part.pop_front();
        }
        part.push_back(hash);
    }
}

/// Whether the node relays and mines a transaction that creates `output`: the
/// box is [within the relay limits](ergo_ser::ergo_box::ErgoBoxCandidate::within_relay_limits),
/// its [registers hold values](ergo_ser::ergo_box::ErgoBoxCandidate::registers_hold_values),
/// and it reads from its stored bytes as a box with the same id.
///
/// Local policy, at every height. For blocks, see
/// [`stored_outputs`](crate::tx::stored_outputs).
pub fn is_relayable_output(output: &ErgoBox) -> bool {
    output.candidate.within_relay_limits()
        && output.candidate.registers_hold_values()
        && output.bytes().is_ok_and(|bytes| {
            read_state_box(&bytes)
                .is_some_and(|read| read.box_id().is_ok_and(|id| id == blake2b256(&bytes)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1 ERG, then a script or registers around a point, made by `09..09`.
    fn stored(script: &str, registers: &str) -> Vec<u8> {
        let tx_id = "09".repeat(32);
        hex::decode(format!("8094ebdc03{script}0000{registers}{tx_id}00")).unwrap()
    }

    const POINT: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// A box whose R4 holds these points as a collection.
    fn stored_with_points(points: &[String]) -> Vec<u8> {
        let count = u8::try_from(points.len()).unwrap();
        assert!(count < 0x80, "one length byte");
        stored("0008d3", &format!("0113{count:02x}{}", points.concat()))
    }

    /// Whether these points are remembered.
    fn is_remembered(points: &[String]) -> bool {
        let points = hex::decode(points.concat()).unwrap();
        CheckedPoints::shared().contains(blake2b256(&points).as_bytes())
    }

    #[test]
    fn a_box_with_many_points_reads_the_same_every_time() {
        let points = vec![POINT.to_owned(); REMEMBERED_FROM];
        let bytes = stored_with_points(&points);
        let first = read_state_box(&bytes).expect("valid points");
        assert!(is_remembered(&points));
        let again = read_state_box(&bytes).expect("valid points");
        assert_eq!(first, again);
        assert_eq!(first.box_id().unwrap(), blake2b256(&bytes));
    }

    #[test]
    fn a_box_with_a_wrong_point_among_many_never_reads() {
        for at in [0, REMEMBERED_FROM - 1] {
            let mut points = vec![POINT.to_owned(); REMEMBERED_FROM];
            points[at] = format!("02{}", "00".repeat(32));
            let bytes = stored_with_points(&points);
            for _ in 0..2 {
                assert!(read_state_box(&bytes).is_none());
            }
            assert!(!is_remembered(&points));
        }
    }

    #[test]
    fn boxes_with_the_same_points_keep_their_own_ids() {
        let points = vec![POINT.to_owned(); REMEMBERED_FROM + 1];
        let mut bytes = stored_with_points(&points);
        for index in 0..3 {
            *bytes.last_mut().unwrap() = index;
            let read = read_state_box(&bytes).expect("valid points");
            assert_eq!(read.index, u16::from(index));
            assert_eq!(read.box_id().unwrap(), blake2b256(&bytes));
        }
        assert!(is_remembered(&points));
    }

    #[test]
    fn a_full_part_gives_up_its_oldest_entry() {
        let table = CheckedPoints::new(1);
        let hash = |n: usize| *blake2b256(&n.to_be_bytes()).as_bytes();
        for n in 0..ENTRIES_PER_PART {
            assert!(!table.contains(&hash(n)));
            table.insert(hash(n));
            table.insert(hash(n));
        }
        assert!((0..ENTRIES_PER_PART).all(|n| table.contains(&hash(n))));
        table.insert(hash(ENTRIES_PER_PART));
        assert!(!table.contains(&hash(0)));
        assert!((1..=ENTRIES_PER_PART).all(|n| table.contains(&hash(n))));
        assert_eq!(table.part(&hash(0)).len(), ENTRIES_PER_PART);
    }

    #[test]
    fn a_table_filled_to_six_tenths_keeps_nearly_every_entry() {
        let table = CheckedPoints::new(CHECKED_PARTS);
        let entries = CHECKED_PARTS * ENTRIES_PER_PART * 6 / 10;
        let hash = |n: usize| *blake2b256(&n.to_be_bytes()).as_bytes();
        (0..entries).for_each(|n| table.insert(hash(n)));
        let kept = (0..entries).filter(|n| table.contains(&hash(*n))).count();
        assert!(kept * 100 >= entries * 98, "{kept} of {entries}");
    }
}
