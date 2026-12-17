//! Tests for clearing durable full-block-validation marks
//! (`StateStore::clear_invalid_branch` / `ergo_state::maintenance::clear_invalid_in_database`).

use ergo_state::chain::{HeaderMeta, HeightLookup};
use ergo_state::maintenance::{BestHeaderEntry, ClearedHeaderEntry};
use ergo_state::store::{StateError, StateStore};
use num_bigint::BigUint;
use tempfile::TempDir;

// ----- helpers -----

fn meta_with_score(parent: [u8; 32], height: u32, score: Vec<u8>) -> HeaderMeta {
    HeaderMeta {
        parent_id: parent,
        height,
        cumulative_score: score,
        pow_validity: 1,
        timestamp: 1_700_000_000 + u64::from(height),
    }
}

fn meta(parent: [u8; 32], height: u32) -> HeaderMeta {
    meta_with_score(parent, height, vec![0x01, height as u8])
}

fn extend_with_score(
    store: &mut StateStore,
    id: [u8; 32],
    parent: [u8; 32],
    height: u32,
    score: Vec<u8>,
) {
    let m = meta_with_score(parent, height, score.clone());
    store
        .store_validated_header(&id, &[0u8; 8], &m, Some((height, score)))
        .unwrap();
}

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

fn extend_orphan_with_score(
    store: &mut StateStore,
    id: [u8; 32],
    parent: [u8; 32],
    height: u32,
    score: Vec<u8>,
) {
    let m = meta_with_score(parent, height, score);
    store
        .store_validated_header(&id, &[0u8; 8], &m, None)
        .unwrap();
}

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

fn score_str(bytes: &[u8]) -> String {
    BigUint::from_bytes_be(bytes).to_string()
}

// ----- happy path -----

#[test]
fn clear_restores_flags_best_header_and_preserves_full_tip() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("db");
    let [g, a1, a2, a3, a4];
    {
        let mut store = StateStore::open(&db).unwrap();
        let ids = linear_chain(&mut store);
        [g, a1, a2, a3, a4] = ids;

        // Apply two real empty blocks so the AVL root and full-block tip sit at
        // a1 (height 2), before the rejected a2.
        store.initialize_genesis(&[]).unwrap();
        let root = store.root_digest();
        store
            .apply_block_unchecked_for_test(1, &g, &root, &[])
            .unwrap();
        store
            .apply_block_unchecked_for_test(2, &a1, &root, &[])
            .unwrap();
        assert_eq!(store.chain_state().best_full_block_id, a1);
        assert_eq!(store.chain_state().best_full_block_height, 2);

        // Invalidate a2..=a4 through the real invalidation path.
        let invalidated = store.invalidate_validation_branch(a2).unwrap();
        assert_eq!(invalidated.len(), 3);
        assert_eq!(store.chain_state().best_header_id, a1);
        assert_eq!(store.chain_state().best_header_height, 2);
        for id in [a2, a3, a4] {
            assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 3);
            assert!(store.is_durably_invalid(&id).unwrap());
        }

        // Clear the invalidated subtree.
        let report = store.clear_invalid_branch(a2, false).unwrap();
        assert!(!report.dry_run);
        assert_eq!(report.header_id, hex::encode(a2));
        assert_eq!(
            report.cleared,
            vec![
                ClearedHeaderEntry {
                    id: hex::encode(a2),
                    height: 3,
                },
                ClearedHeaderEntry {
                    id: hex::encode(a3),
                    height: 4,
                },
                ClearedHeaderEntry {
                    id: hex::encode(a4),
                    height: 5,
                },
            ]
        );
        assert!(report.skipped_pow_invalid.is_empty());
        assert_eq!(
            report.old_best_header,
            BestHeaderEntry {
                id: hex::encode(a1),
                height: 2,
                score: score_str(&meta(g, 2).cumulative_score),
            }
        );
        assert_eq!(
            report.new_best_header,
            BestHeaderEntry {
                id: hex::encode(a4),
                height: 5,
                score: score_str(&meta(a3, 5).cumulative_score),
            }
        );

        // Flags are back to 1, is_durably_invalid and is_invalid are false.
        for id in [g, a1, a2, a3, a4] {
            assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 1);
            assert!(!store.is_durably_invalid(&id).unwrap());
            assert!(!store.is_invalid(&id).unwrap());
        }

        // Best header is back at the top; full-block tip is untouched.
        let cs = store.chain_state();
        assert_eq!(cs.best_header_id, a4);
        assert_eq!(cs.best_header_height, 5);
        assert_eq!(cs.best_header_score, meta(a3, 5).cumulative_score);
        assert_eq!(cs.best_full_block_id, a1);
        assert_eq!(cs.best_full_block_height, 2);

        // Canonical height index agrees across the restored chain.
        for (h, expected) in [(1, g), (2, a1), (3, a2), (4, a3), (5, a4)] {
            assert_eq!(store.get_header_id_at_height(h).unwrap(), Some(expected));
        }

        store.shutdown_cleanly().unwrap();
    }

    // Reopen and confirm durability of the cleared flags, best header, and
    // untouched full-block tip.
    let reopened = StateStore::open(&db).unwrap();
    for id in [a2, a3, a4] {
        assert_eq!(
            reopened.get_header_meta(&id).unwrap().unwrap().pow_validity,
            1
        );
        assert!(!reopened.is_durably_invalid(&id).unwrap());
    }
    assert_eq!(reopened.chain_state().best_header_id, a4);
    assert_eq!(reopened.chain_state().best_header_height, 5);
    assert_eq!(reopened.chain_state().best_full_block_id, a1);
    assert_eq!(reopened.chain_state().best_full_block_height, 2);
}

#[test]
fn clear_from_genesis_restores_best_header_from_zero() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [g, a1, a2, a3, a4] = linear_chain(&mut store);

    store.invalidate_validation_branch(g).unwrap();
    assert_eq!(store.chain_state().best_header_height, 0);
    assert_eq!(store.chain_state().best_header_id, [0u8; 32]);

    let report = store.clear_invalid_branch(g, false).unwrap();
    assert_eq!(report.cleared.len(), 5);
    assert_eq!(report.old_best_header.height, 0);
    assert_eq!(report.new_best_header.height, 5);
    assert_eq!(report.new_best_header.id, hex::encode(a4));
    assert_eq!(store.chain_state().best_header_id, a4);
    assert_eq!(store.chain_state().best_header_height, 5);
    for (h, expected) in [(1, g), (2, a1), (3, a2), (4, a3), (5, a4)] {
        assert_eq!(store.get_header_id_at_height(h).unwrap(), Some(expected));
    }
}

#[test]
fn clear_dry_run_reports_changes_and_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, a2, a3, a4] = linear_chain(&mut store);
    store.set_best_full_block_for_test(a1, 2).unwrap();
    store.invalidate_validation_branch(a2).unwrap();

    let report = store.clear_invalid_branch(a2, true).unwrap();
    assert!(report.dry_run);
    assert_eq!(report.cleared.len(), 3);
    assert_eq!(report.old_best_header.height, 2);
    assert_eq!(report.new_best_header.height, 5);
    assert_eq!(report.new_best_header.id, hex::encode(a4));

    // Nothing was written: flags remain 3 and best_header remains at a1.
    for id in [a2, a3, a4] {
        assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 3);
        assert!(store.is_durably_invalid(&id).unwrap());
    }
    assert_eq!(store.chain_state().best_header_id, a1);
    assert_eq!(store.chain_state().best_header_height, 2);
    assert_eq!(store.chain_state().best_full_block_id, a1);
    assert_eq!(store.chain_state().best_full_block_height, 2);
}

#[test]
fn clear_second_run_is_noop() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, _a1, a2, _a3, a4] = linear_chain(&mut store);
    store.invalidate_validation_branch(a2).unwrap();

    let first = store.clear_invalid_branch(a2, false).unwrap();
    assert_eq!(first.cleared.len(), 3);
    assert_eq!(first.new_best_header.id, hex::encode(a4));

    let second = store.clear_invalid_branch(a2, false).unwrap();
    assert!(second.cleared.is_empty());
    assert!(second.skipped_pow_invalid.is_empty());
    assert_eq!(second.old_best_header, second.new_best_header);
    assert_eq!(second.new_best_header.id, hex::encode(a4));
    assert_eq!(second.new_best_header.height, 5);
}

// ----- PoW-invalid handling & refusals -----

#[test]
fn clear_refuses_pow_invalid_header() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, _a1, a2, _a3, a4] = linear_chain(&mut store);
    store.mark_pow_invalid(&a2).unwrap();

    let err = store
        .clear_invalid_branch(a2, false)
        .expect_err("pow_validity=2 must be refused");
    assert!(
        matches!(err, StateError::ClearInvalidRefused { .. }),
        "expected ClearInvalidRefused, got {err:?}"
    );
    assert_eq!(store.get_header_meta(&a2).unwrap().unwrap().pow_validity, 2);
    assert!(store.is_durably_invalid(&a2).unwrap());
    assert_eq!(store.chain_state().best_header_id, a4);
}

#[test]
fn clear_refuses_unknown_header() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, _a1, _a2, _a3, a4] = linear_chain(&mut store);

    let err = store
        .clear_invalid_branch([0xEE; 32], false)
        .expect_err("unknown header id must be refused");
    assert!(
        matches!(err, StateError::ClearInvalidRefused { .. }),
        "expected ClearInvalidRefused, got {err:?}"
    );
    assert_eq!(store.chain_state().best_header_id, a4);
}

#[test]
fn invalidation_keeps_an_earlier_pow_invalid_mark_and_the_clear_leaves_it() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, _a1, a2, _a3, _a4] = linear_chain(&mut store);
    let b3 = [0xB3; 32];
    let b4 = [0xB4; 32];
    extend_orphan_with_score(&mut store, b3, a2, 4, vec![0x02, 0x04]);
    extend_orphan_with_score(&mut store, b4, b3, 5, vec![0x02, 0x05]);

    // PoW mark first, then the validation invalidation of its ancestor.
    store.mark_pow_invalid(&b3).unwrap();
    store.invalidate_validation_branch(a2).unwrap();
    assert_eq!(store.get_header_meta(&b3).unwrap().unwrap().pow_validity, 2);

    store.clear_invalid_branch(a2, false).unwrap();
    assert_eq!(store.get_header_meta(&b3).unwrap().unwrap().pow_validity, 2);
    assert_eq!(store.get_header_meta(&b4).unwrap().unwrap().pow_validity, 3);
    assert_ne!(store.chain_state().best_header_id, b4);
}

#[test]
fn clear_skips_pow_invalid_descendant_and_its_descendants() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, _a1, a2, a3, a4] = linear_chain(&mut store);

    // Competing fork under a2 with higher cumulative score, whose root b3 is
    // marked PoW-invalid (2) and has a descendant b4 marked 3.
    let b3 = [0xB3; 32];
    let b4 = [0xB4; 32];
    extend_orphan_with_score(&mut store, b3, a2, 4, vec![0x02, 0x04]);
    extend_orphan_with_score(&mut store, b4, b3, 5, vec![0x02, 0x05]);

    store.invalidate_validation_branch(a2).unwrap();
    // Mark b3 PoW-invalid (2); b4 remains 3 beneath it.
    store.mark_pow_invalid(&b3).unwrap();
    assert_eq!(store.get_header_meta(&b3).unwrap().unwrap().pow_validity, 2);
    assert_eq!(store.get_header_meta(&b4).unwrap().unwrap().pow_validity, 3);

    let report = store.clear_invalid_branch(a2, false).unwrap();

    // Only a2 -> a3 -> a4 are cleared.
    assert_eq!(
        report.cleared,
        vec![
            ClearedHeaderEntry {
                id: hex::encode(a2),
                height: 3,
            },
            ClearedHeaderEntry {
                id: hex::encode(a3),
                height: 4,
            },
            ClearedHeaderEntry {
                id: hex::encode(a4),
                height: 5,
            },
        ]
    );
    // b3 is reported as skipped (2), and neither b3 nor b4 is cleared.
    assert_eq!(
        report.skipped_pow_invalid,
        vec![ClearedHeaderEntry {
            id: hex::encode(b3),
            height: 4,
        }]
    );
    assert_eq!(store.get_header_meta(&b3).unwrap().unwrap().pow_validity, 2);
    assert_eq!(store.get_header_meta(&b4).unwrap().unwrap().pow_validity, 3);
    assert!(store.is_durably_invalid(&b3).unwrap());
    assert!(store.is_durably_invalid(&b4).unwrap());

    // Best header selects a4 (valid), never b4 (under PoW-invalid b3).
    assert_eq!(store.chain_state().best_header_id, a4);
    assert_eq!(store.chain_state().best_header_height, 5);
}

#[test]
fn clear_refuses_child_whose_parent_is_still_invalid() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, a2, a3, a4] = linear_chain(&mut store);
    store.invalidate_validation_branch(a2).unwrap();

    // Passing a3 while its parent a2 is still marked 3 must be refused.
    let err = store
        .clear_invalid_branch(a3, false)
        .expect_err("clearing under an invalid parent must be refused");
    assert!(
        matches!(err, StateError::ClearInvalidRefused { .. }),
        "expected ClearInvalidRefused, got {err:?}"
    );
    for id in [a2, a3, a4] {
        assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 3);
    }
    assert_eq!(store.chain_state().best_header_id, a1);
}

// ----- competing forks & index consistency -----

#[test]
fn clear_switches_best_header_back_from_weaker_competing_fork() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    // Main branch A reaches height 5 with score [0x01, 0x50].
    let g = [0x01; 32];
    let a1 = [0xA1; 32];
    let a2 = [0xA2; 32];
    let a3 = [0xA3; 32];
    let a4 = [0xA4; 32];
    extend_with_score(&mut store, g, [0u8; 32], 1, vec![0x01, 0x10]);
    extend_with_score(&mut store, a1, g, 2, vec![0x01, 0x20]);
    extend_with_score(&mut store, a2, a1, 3, vec![0x01, 0x30]);
    extend_with_score(&mut store, a3, a2, 4, vec![0x01, 0x40]);
    extend_with_score(&mut store, a4, a3, 5, vec![0x01, 0x50]);

    store.invalidate_validation_branch(a2).unwrap();
    assert_eq!(store.chain_state().best_header_id, a1);

    // While A is invalid, a weaker fork B grows to height 4 (leaving stale
    // HEADER_CHAIN_INDEX row at height 5 from A).
    let b2 = [0xB2; 32];
    let b3 = [0xB3; 32];
    extend_with_score(&mut store, b2, a1, 3, vec![0x01, 0x25]);
    extend_with_score(&mut store, b3, b2, 4, vec![0x01, 0x35]);
    assert_eq!(store.chain_state().best_header_id, b3);
    assert_eq!(store.get_header_id_at_height(3).unwrap(), Some(b2));
    assert_eq!(store.get_header_id_at_height(4).unwrap(), Some(b3));

    // Clearing A must promote a4 and rewrite heights 3..=5 cleanly across both
    // HEADER_CHAIN_INDEX and HEADERS_BY_HEIGHT.
    let report = store.clear_invalid_branch(a2, false).unwrap();
    assert_eq!(report.old_best_header.id, hex::encode(b3));
    assert_eq!(report.new_best_header.id, hex::encode(a4));
    assert_eq!(store.chain_state().best_header_id, a4);
    assert_eq!(store.chain_state().best_header_height, 5);
    assert_eq!(store.get_header_id_at_height(3).unwrap(), Some(a2));
    assert_eq!(store.get_header_id_at_height(4).unwrap(), Some(a3));
    assert_eq!(store.get_header_id_at_height(5).unwrap(), Some(a4));
    assert_eq!(store.header_ids_at_height_all(3).unwrap()[0], a2);
    assert_eq!(store.header_ids_at_height_all(4).unwrap()[0], a3);
    assert_eq!(store.header_ids_at_height_all(5).unwrap()[0], a4);
}

#[test]
fn clear_keeps_stronger_competing_fork_as_best_header() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, a2, a3, a4] = linear_chain(&mut store);
    store.invalidate_validation_branch(a2).unwrap();

    // Competing fork B reaches higher score than a4 ([0x01, 0x05]).
    let b2 = [0xB2; 32];
    let b3 = [0xB3; 32];
    extend_with_score(&mut store, b2, a1, 3, vec![0x02, 0x03]);
    extend_with_score(&mut store, b3, b2, 4, vec![0x02, 0x04]);

    let report = store.clear_invalid_branch(a2, false).unwrap();
    assert_eq!(report.cleared.len(), 3);
    assert_eq!(report.old_best_header.id, hex::encode(b3));
    assert_eq!(report.new_best_header.id, hex::encode(b3));
    assert_eq!(store.chain_state().best_header_id, b3);
    assert_eq!(store.chain_state().best_header_height, 4);
    // Flags on A are cleared to 1 even though B remains best.
    for id in [a2, a3, a4] {
        assert_eq!(store.get_header_meta(&id).unwrap().unwrap().pow_validity, 1);
    }
    assert_eq!(store.get_header_id_at_height(3).unwrap(), Some(b2));
    assert_eq!(store.get_header_id_at_height(4).unwrap(), Some(b3));
    // A's row at height 5 is gone from the canonical index.
    assert_eq!(store.get_header_id_at_height(5).unwrap(), None);
    assert!(matches!(
        store.lookup_header_at_height(5).unwrap(),
        HeightLookup::AboveTip
    ));
}

#[test]
fn clear_is_refused_while_a_header_batch_is_active() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, _a1, a2, _a3, _a4] = linear_chain(&mut store);
    store.invalidate_validation_branch(a2).unwrap();

    store.begin_header_batch();
    for dry_run in [true, false] {
        let err = store.clear_invalid_branch(a2, dry_run).unwrap_err();
        assert!(
            matches!(err, StateError::ClearInvalidRefused { .. }),
            "{err:?}"
        );
    }
    assert_eq!(store.get_header_meta(&a2).unwrap().unwrap().pow_validity, 3);

    store.flush_header_batch().unwrap();
    store.clear_invalid_branch(a2, false).unwrap();
    assert_eq!(store.get_header_meta(&a2).unwrap().unwrap().pow_validity, 1);
}
