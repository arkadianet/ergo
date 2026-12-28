//! Tests for durable full-block-validation branch invalidation
//! (`StateStore::invalidate_validation_branch`).
//!
//! Scala parity: `ErgoHistory.reportModifierIsInvalid` — on a state-apply
//! failure it writes a durable `validityKey(id) -> 0` for the failing header
//! and every descendant, then moves the best-header pointer to a remaining
//! header. These tests assert the same marks against the Rust store, where the
//! remaining header with the most total work becomes the best one: descendants
//! are flagged, invalidity survives restart, and a fresh competing branch from
//! the fork point extends normally.

use ergo_state::chain::HeaderMeta;
use ergo_state::store::StateStore;
use tempfile::TempDir;

// ----- helpers -----

fn meta(parent: [u8; 32], height: u32) -> HeaderMeta {
    HeaderMeta {
        parent_id: parent,
        height,
        // Monotone-increasing score so each stored header is a new best.
        cumulative_score: vec![0x01, height as u8],
        pow_validity: 1,
        timestamp: 1_700_000_000 + height as u64,
    }
}

/// Store `id` at `height` as the new best-header, maintaining the height
/// index exactly as the production header pipeline does.
fn extend(store: &mut StateStore, id: [u8; 32], parent: [u8; 32], height: u32) {
    let m = meta(parent, height);
    store
        .store_validated_header(
            &id,
            &[0u8; 8],
            &m,
            Some((height, m.cumulative_score.clone())),
        )
        .unwrap();
}

/// Store `id` at `height` as a NON-best orphan (competing fork or a header
/// stored above the current best tip). Indexed by height so
/// `header_ids_at_height_all` returns it, but does not advance best_header.
fn extend_orphan(store: &mut StateStore, id: [u8; 32], parent: [u8; 32], height: u32) {
    let m = meta(parent, height);
    store
        .store_validated_header(&id, &[0u8; 8], &m, None)
        .unwrap();
}

/// Build a linear best-header chain g(1) -> a1(2) -> a2(3) -> a3(4) -> a4(5).
/// Returns the five ids in height order.
fn linear_chain(store: &mut StateStore) -> [[u8; 32]; 5] {
    let g = [0x01; 32];
    let a1 = [0xA1; 32];
    let a2 = [0xA2; 32];
    let a3 = [0xA3; 32];
    let a4 = [0xA4; 32];
    extend(store, g, [0u8; 32], 1);
    extend(store, a1, g, 2);
    extend(store, a2, a1, 3);
    extend(store, a3, a2, 4);
    extend(store, a4, a3, 5);
    [g, a1, a2, a3, a4]
}

// ----- happy path -----

#[test]
fn invalidate_flags_failing_block_and_all_descendants() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [g, a1, a2, a3, a4] = linear_chain(&mut store);

    // Reject the block at height 3 (a2). Scala invalidates a2 + everything
    // reachable forward from it: {a2, a3, a4}.
    let invalidated = store.invalidate_validation_branch(a2).unwrap();
    assert_eq!(invalidated.len(), 3, "a2 + two descendants");
    assert!(invalidated.contains(&a2));
    assert!(invalidated.contains(&a3));
    assert!(invalidated.contains(&a4));

    // Descendants carry the durable validation-invalid flag (3), ancestors
    // are untouched (1 = valid).
    for id in [a2, a3, a4] {
        assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 3);
        assert!(store.is_invalid(&id).unwrap());
    }
    for id in [g, a1] {
        assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 1);
        assert!(!store.is_invalid(&id).unwrap());
    }
}

#[test]
fn invalidate_reanchors_best_header_to_branch_point() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, a2, _a3, _a4] = linear_chain(&mut store);
    assert_eq!(store.chain_state().best_header_height, 5);

    store.invalidate_validation_branch(a2).unwrap();

    // best_header re-anchors to a1 (height 2), the highest surviving header —
    // restoring the mining gate's `headers == full` equality at the branch
    // point (best_full sits at a1 because the a2 apply never committed).
    let cs = store.chain_state();
    assert_eq!(cs.best_header_height, 2);
    assert_eq!(cs.best_header_id, a1);
    assert_eq!(cs.best_header_score, meta([0u8; 32], 2).cumulative_score);
}

// ----- round-trips -----

#[test]
fn invalidation_survives_reopen() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("db");
    let a2;
    let a3;
    {
        let mut store = StateStore::open(&db).unwrap();
        let ids = linear_chain(&mut store);
        a2 = ids[2];
        a3 = ids[3];
        store.invalidate_validation_branch(a2).unwrap();
        store.shutdown_cleanly().unwrap();
    }

    // Reopen: session_invalids are cleared on restart, so this proves the
    // flag is PERSISTENT (pow_validity == 3), not session-scoped.
    let store = StateStore::open(&db).unwrap();
    assert!(
        store.is_invalid(&a2).unwrap(),
        "a2 still invalid after restart"
    );
    assert!(
        store.is_invalid(&a3).unwrap(),
        "descendant still invalid after restart"
    );
    assert_eq!(store.get_header_meta(&a2).unwrap().unwrap().pow_validity, 3);
    // Re-anchored best_header pointer also survived.
    assert_eq!(store.chain_state().best_header_height, 2);
}

// ----- competing branch -----

#[test]
fn valid_competing_branch_from_fork_point_extends_normally() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, a2, _a3, _a4] = linear_chain(&mut store);
    store.invalidate_validation_branch(a2).unwrap();
    assert_eq!(store.chain_state().best_header_height, 2);

    // A fresh, valid fork building on a1 (the fork point) must extend the
    // chain normally and re-advance best_header. The stale a2 entry at
    // height 3 is overwritten by the fork-flip in store_validated_header.
    let b2 = [0xB2; 32];
    let b3 = [0xB3; 32];
    extend(&mut store, b2, a1, 3);
    extend(&mut store, b3, b2, 4);

    let cs = store.chain_state();
    assert_eq!(cs.best_header_height, 4);
    assert_eq!(cs.best_header_id, b3);
    assert_eq!(store.get_header_id_at_height(3).unwrap(), Some(b2));
    assert!(!store.is_invalid(&b2).unwrap());
    assert!(!store.is_invalid(&b3).unwrap());
    // The abandoned invalid branch stays invalid.
    assert!(store.is_invalid(&a2).unwrap());
}

// ----- forks -----

/// A real fork at the invalidated height plus an orphan descendant stored
/// ABOVE the best tip. `invalidate_validation_branch` must flag only the
/// subtree rooted at the invalidated header — including the above-tip orphan
/// (finding: the descendant walk must not stop at best_header_height) — while
/// the competing branch that forks BEFORE the invalidated header stays valid.
#[test]
fn invalidate_flags_only_invalidated_subtree_across_forks_and_above_tip() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    // Best chain g(1) -> a1(2) -> a2(3) -> a3(4) -> a4(5).
    let [_g, a1, a2, a3, a4] = linear_chain(&mut store);

    // Competing branch forking at a1 (BEFORE a2): b2(3) -> b3(4), as orphans.
    let b2 = [0xB2; 32];
    let b3 = [0xB3; 32];
    extend_orphan(&mut store, b2, a1, 3);
    extend_orphan(&mut store, b3, b2, 4);

    // An orphan descendant of the a-branch stored ABOVE the best tip (height 6,
    // best_header_height is 5). The old `while h <= top` walk would miss this.
    let a5 = [0xA5; 32];
    extend_orphan(&mut store, a5, a4, 6);

    let invalidated: std::collections::HashSet<[u8; 32]> = store
        .invalidate_validation_branch(a2)
        .unwrap()
        .into_iter()
        .collect();

    // Only the a2 subtree — including the above-tip orphan a5 — is flagged.
    assert_eq!(
        invalidated,
        [a2, a3, a4, a5].into_iter().collect(),
        "must flag exactly the invalidated header's forward subtree, incl. above-tip orphan"
    );
    for id in [a2, a3, a4, a5] {
        assert!(
            store.is_invalid(&id).unwrap(),
            "{:02x?} should be invalid",
            &id[..2]
        );
    }
    // The pre-fork ancestors and the competing branch stay valid.
    for id in [a1, b2, b3] {
        assert!(
            !store.is_invalid(&id).unwrap(),
            "{:02x?} must stay valid",
            &id[..2]
        );
    }
    // The competing branch has the most total work left, and the height index
    // names it up to its tip and nothing above.
    let cs = store.chain_state();
    assert_eq!((cs.best_header_id, cs.best_header_height), (b3, 4));
    assert_eq!(cs.best_header_score, meta(b2, 4).cumulative_score);
    for (height, id) in [
        (2, Some(a1)),
        (3, Some(b2)),
        (4, Some(b3)),
        (5, None),
        (6, None),
    ] {
        assert_eq!(
            store.get_header_id_at_height(height).unwrap(),
            id,
            "{height}"
        );
    }
}

/// Total work decides, not height, and a branch without header bytes, with a
/// session mark, or with an earlier verdict is passed over.
#[test]
fn invalidate_chooses_the_remaining_header_with_the_most_work() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [g, a1, a2, _a3, _a4] = linear_chain(&mut store);
    let mut fork = |id: u8, parent: [u8; 32], height: u32, score: u8, validity: u8| {
        let meta = HeaderMeta {
            cumulative_score: vec![0x01, score],
            pow_validity: validity,
            ..meta(parent, height)
        };
        store
            .store_validated_header(&[id; 32], &[0u8; 8], &meta, None)
            .unwrap();
    };
    // Long and light, then short and heavy, both below the failed block.
    fork(0xB1, g, 2, 2, 1);
    fork(0xB2, [0xB1; 32], 3, 3, 1);
    fork(0xB3, [0xB2; 32], 4, 4, 1);
    fork(0xC1, g, 2, 9, 1);
    // Heavier still, but not usable.
    fork(0xD1, a1, 3, 20, 3);
    fork(0xD2, [0xD1; 32], 4, 21, 1);
    fork(0xE1, a1, 3, 30, 1);
    store.mark_session_invalid([0xE1; 32]);

    store.invalidate_validation_branch(a2).unwrap();
    let cs = store.chain_state();
    assert_eq!((cs.best_header_id, cs.best_header_height), ([0xC1; 32], 2));
    assert_eq!(store.get_header_id_at_height(1).unwrap(), Some(g));
    assert_eq!(store.get_header_id_at_height(2).unwrap(), Some([0xC1; 32]));
    assert_eq!(store.get_header_id_at_height(3).unwrap(), None);
}

/// A failure on a branch that is not the best one leaves the best header.
#[test]
fn invalidate_off_the_best_chain_keeps_the_best_header() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, _a2, _a3, a4] = linear_chain(&mut store);
    extend_orphan(&mut store, [0xB2; 32], a1, 3);
    store.invalidate_validation_branch([0xB2; 32]).unwrap();
    assert_eq!(store.chain_state().best_header_id, a4);
    assert_eq!(store.get_header_id_at_height(5).unwrap(), Some(a4));
}

// ----- error paths -----

#[test]
fn invalidate_missing_header_meta_errors() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let err = store
        .invalidate_validation_branch([0xEE; 32])
        .expect_err("must reject an unknown header id");
    assert!(
        matches!(
            err,
            ergo_state::store::StateError::InvalidPrecondition { .. }
        ),
        "unknown header is caller misuse, not corruption: {err:?}"
    );
}
