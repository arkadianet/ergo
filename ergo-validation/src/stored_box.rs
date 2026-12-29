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
    if points.len() < REMEMBERED_FROM {
        // The keys a spend needs are decoded here once: the decoder remembers
        // them.
        return validate_group_elements(&points).is_ok().then_some(read);
    }
    let checked = CheckedBoxes::shared();
    let hash = *blake2b256(bytes).as_bytes();
    if !checked.contains(&hash) {
        validate_group_elements(&points).ok()?;
        checked.insert(hash);
    }
    Some(read)
}

/// Points from which on a box is remembered in [`CheckedBoxes`]. Hashing its
/// bytes takes less time than decoding this many.
const REMEMBERED_FROM: usize = 4;

/// Parts of [`CheckedBoxes`], each with its own lock.
const CHECKED_PARTS: usize = 2048;

/// Boxes remembered per part. Together 65,536 boxes, about two megabytes when
/// full.
const BOXES_PER_PART: usize = 32;

/// Boxes whose points were checked, by the hash of their stored bytes.
///
/// A table of fixed size: a box belongs to one part, and a full part gives up
/// its oldest box for a new one. Only boxes with valid points are kept, so an
/// answer from here is the answer of the check.
struct CheckedBoxes {
    /// Keyed per process.
    hasher: RandomState,
    /// The oldest box of a part is at the front.
    parts: Box<[Mutex<VecDeque<[u8; 32]>>]>,
}

impl CheckedBoxes {
    fn new(parts: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            parts: (0..parts).map(|_| Mutex::default()).collect(),
        }
    }

    fn shared() -> &'static Self {
        static CHECKED: OnceLock<CheckedBoxes> = OnceLock::new();
        CHECKED.get_or_init(|| Self::new(CHECKED_PARTS))
    }

    fn part(&self, hash: &[u8; 32]) -> MutexGuard<'_, VecDeque<[u8; 32]>> {
        let at = self.hasher.hash_one(hash) as usize % self.parts.len();
        // A part holds hashes of checked boxes only, also after a panic.
        self.parts[at]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn contains(&self, hash: &[u8; 32]) -> bool {
        self.part(hash).contains(hash)
    }

    fn insert(&self, hash: [u8; 32]) {
        let mut part = self.part(&hash);
        // Two threads can check the same box at the same time.
        if part.contains(&hash) {
            return;
        }
        if part.len() == BOXES_PER_PART {
            part.pop_front();
        }
        part.push_back(hash);
    }
}

/// Whether the node relays and mines a transaction that creates `output`: the
/// box is [within the relay limits](ergo_ser::ergo_box::ErgoBoxCandidate::within_relay_limits)
/// and reads from its stored bytes as a box with the same id.
///
/// Local policy, at every height. For blocks, see
/// [`stored_outputs`](crate::tx::stored_outputs).
pub fn is_relayable_output(output: &ErgoBox) -> bool {
    output.candidate.within_relay_limits()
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

    #[test]
    fn a_box_with_many_points_reads_the_same_every_time() {
        let points = vec![POINT.to_owned(); REMEMBERED_FROM];
        let bytes = stored_with_points(&points);
        let hash = *blake2b256(&bytes).as_bytes();
        let first = read_state_box(&bytes).expect("valid points");
        assert!(CheckedBoxes::shared().contains(&hash));
        let again = read_state_box(&bytes).expect("valid points");
        assert_eq!(first, again);
        assert_eq!(*first.box_id().unwrap().as_bytes(), hash);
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
            assert!(!CheckedBoxes::shared().contains(blake2b256(&bytes).as_bytes()));
        }
    }

    #[test]
    fn bytes_after_the_box_are_remembered_on_their_own() {
        let mut bytes = stored_with_points(&vec![POINT.to_owned(); REMEMBERED_FROM]);
        let id = read_state_box(&bytes).unwrap().box_id().unwrap();
        bytes.push(0);
        for _ in 0..2 {
            assert_eq!(read_state_box(&bytes).unwrap().box_id().unwrap(), id);
        }
    }

    #[test]
    fn a_full_part_gives_up_its_oldest_box() {
        let table = CheckedBoxes::new(1);
        let hash = |n: usize| *blake2b256(&n.to_be_bytes()).as_bytes();
        for n in 0..BOXES_PER_PART {
            assert!(!table.contains(&hash(n)));
            table.insert(hash(n));
            table.insert(hash(n));
        }
        assert!((0..BOXES_PER_PART).all(|n| table.contains(&hash(n))));
        table.insert(hash(BOXES_PER_PART));
        assert!(!table.contains(&hash(0)));
        assert!((1..=BOXES_PER_PART).all(|n| table.contains(&hash(n))));
        assert_eq!(table.part(&hash(0)).len(), BOXES_PER_PART);
    }

    #[test]
    fn a_table_filled_to_six_tenths_keeps_nearly_every_box() {
        let table = CheckedBoxes::new(CHECKED_PARTS);
        let boxes = CHECKED_PARTS * BOXES_PER_PART * 6 / 10;
        let hash = |n: usize| *blake2b256(&n.to_be_bytes()).as_bytes();
        (0..boxes).for_each(|n| table.insert(hash(n)));
        let kept = (0..boxes).filter(|n| table.contains(&hash(*n))).count();
        assert!(kept * 100 >= boxes * 98, "{kept} of {boxes}");
    }
}
