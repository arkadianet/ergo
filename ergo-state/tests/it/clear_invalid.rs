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

use ergo_state::test_helpers::{recovery_chain as linear_chain, recovery_header};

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
fn clear_from_genesis_is_report_only_during_bootstrap() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    store.initialize_genesis(&[]).unwrap();
    let g = recovery_header(&mut store, [0; 32], 1, 1, true, true);
    store.invalidate_validation_branch(g).unwrap();
    let report = store.clear_invalid_branch(g, true).unwrap();
    assert_eq!(report.new_best_header.height, 1);
    assert!(report.report_only.is_some());
    assert!(store.clear_invalid_branch(g, false).is_err());
    assert!(store.is_durably_invalid(&g).unwrap());
}

#[test]
fn clear_dry_run_reports_changes_and_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_g, a1, a2, a3, a4] = linear_chain(&mut store);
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
    let b3 = recovery_header(&mut store, a2, 4, 0x0204, false, true);
    let b4 = recovery_header(&mut store, b3, 5, 0x0205, false, true);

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
    let b3 = recovery_header(&mut store, a2, 4, 0x0204, false, true);
    let b4 = recovery_header(&mut store, b3, 5, 0x0205, false, true);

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
    store.initialize_genesis(&[]).unwrap();
    // Main branch A reaches height 5 with score [0x01, 0x50].
    let g = recovery_header(&mut store, [0u8; 32], 1, 0x0110, true, true);
    let a1 = recovery_header(&mut store, g, 2, 0x0120, true, true);
    let a2 = recovery_header(&mut store, a1, 3, 0x0130, true, true);
    let a3 = recovery_header(&mut store, a2, 4, 0x0140, true, true);
    let a4 = recovery_header(&mut store, a3, 5, 0x0150, true, true);

    let root = store.root_digest();
    store
        .apply_block_unchecked_for_test(1, &g, &root, &[])
        .unwrap();
    store.invalidate_validation_branch(a2).unwrap();
    assert_eq!(store.chain_state().best_header_id, a1);

    // While A is invalid, a weaker fork B grows to height 4 (leaving stale
    // HEADER_CHAIN_INDEX row at height 5 from A).
    let b2 = recovery_header(&mut store, a1, 3, 0x0125, true, true);
    let b3 = recovery_header(&mut store, b2, 4, 0x0135, true, true);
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
    let b2 = recovery_header(&mut store, a1, 3, 0x0203, true, true);
    let b3 = recovery_header(&mut store, b2, 4, 0x0204, true, true);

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

#[test]
fn legacy_bad_pow_in_descendant_blocks_entire_clear_across_restart() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("db");
    let mut store = StateStore::open(&path).unwrap();
    let [_, anchor, root, _, tip] = linear_chain(&mut store);
    let bad = recovery_header(&mut store, tip, 6, 300, true, false);
    store.invalidate_validation_branch(root).unwrap();
    for dry in [true, false] {
        let error = store
            .clear_invalid_branch(root, dry)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("PoW failed") && error.contains(&hex::encode(bad)),
            "{error}"
        );
    }
    store.shutdown_cleanly().unwrap();
    drop(store);
    let reopened = StateStore::open(&path).unwrap();
    assert_eq!(reopened.chain_state().best_header_id, anchor);
    for id in [root, tip, bad] {
        assert!(reopened.is_durably_invalid(&id).unwrap())
    }
}

#[test]
fn missing_parent_or_chain_metadata_refuses_without_clearing() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("db");
    let mut store = StateStore::open(&path).unwrap();
    let [_, anchor, _, _, _] = linear_chain(&mut store);
    let parent = recovery_header(&mut store, anchor, 3, 300, false, true);
    let root = recovery_header(&mut store, parent, 4, 301, false, true);
    store.invalidate_validation_branch(root).unwrap();
    let tx = store.db_arc().begin_write().unwrap();
    let meta: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("header_meta");
    tx.open_table(meta)
        .unwrap()
        .remove(parent.as_slice())
        .unwrap();
    tx.commit().unwrap();
    let err = store
        .clear_invalid_branch(root, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing parent metadata"), "{err}");
    store.shutdown_cleanly().unwrap();
    drop(store);
    let mut store = StateStore::open(&path).unwrap();
    assert!(store.is_durably_invalid(&root).unwrap());
    let tx = store.db_arc().begin_write().unwrap();
    let table: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("chain_state_meta");
    tx.open_table(table).unwrap().remove("chain_state").unwrap();
    tx.commit().unwrap();
    let err = store
        .clear_invalid_branch(root, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing committed"), "{err}");
    assert!(store.is_durably_invalid(&root).unwrap());
}

#[test]
fn shorter_heavier_branch_requires_retained_undo_and_window() {
    use ergo_state::maintenance::preview_clear_invalid;
    use redb::ReadableDatabase;
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("db");
    let mut store = StateStore::open(&path).unwrap();
    let [g, _, third, _, tip] = linear_chain(&mut store);
    let digest = store.root_digest();
    store
        .apply_block_unchecked_for_test(3, &third, &digest, &[])
        .unwrap();
    let root = recovery_header(&mut store, g, 2, 400, false, true);
    store.invalidate_validation_branch(root).unwrap();
    let db = store.db_arc();
    let error = preview_clear_invalid(&db.begin_read().unwrap(), root, None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("--config"), "{error}");
    store.set_rollback_window(1);
    let err = store
        .clear_invalid_branch(root, false)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("keep_versions") && err.contains("resync"),
        "{err}"
    );
    store.set_rollback_window(2);
    assert_eq!(
        store
            .clear_invalid_branch(root, true)
            .unwrap()
            .new_best_header
            .height,
        2
    );
    let state: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("state_meta");
    for floor in [3u32, 2] {
        let tx = db.begin_write().unwrap();
        tx.open_table(state)
            .unwrap()
            .insert(
                "minimal_full_block_height_v1",
                floor.to_le_bytes().as_slice(),
            )
            .unwrap();
        tx.commit().unwrap();
        if floor == 3 {
            let err = store
                .clear_invalid_branch(root, false)
                .unwrap_err()
                .to_string();
            assert!(err.contains("minimal_full_block_height"), "{err}");
        } else {
            store.clear_invalid_branch(root, true).unwrap();
        }
    }
    let tx = db.begin_write().unwrap();
    let undo: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("undo_log");
    tx.open_table(undo).unwrap().retain(|_, _| false).unwrap();
    tx.commit().unwrap();
    let err = store
        .clear_invalid_branch(root, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("undo log") && err.contains("resync"), "{err}");
    drop(db);
    store.shutdown_cleanly().unwrap();
    drop(store);
    let reopened = StateStore::open(&path).unwrap();
    assert!(reopened.is_durably_invalid(&root).unwrap());
    assert_eq!(reopened.chain_state().best_header_id, tip);
    assert_eq!(reopened.chain_state().best_full_block_id, third);
}

#[test]
fn sparse_gap_below_root_prevents_clear() {
    use ergo_state::chain::HeaderAvailability;
    let dir = TempDir::new().unwrap();
    let mut store = StateStore::open(&dir.path().join("db")).unwrap();
    let [_, _, root, _, _] = linear_chain(&mut store);
    store.invalidate_validation_branch(root).unwrap();
    let mut cs = store.chain_state().to_persisted();
    cs.header_availability = HeaderAvailability::PoPowSparse {
        dense_from_height: 3,
        proof_suffix_height: 4,
    };
    let tx = store.db_arc().begin_write().unwrap();
    let table: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("chain_state_meta");
    tx.open_table(table)
        .unwrap()
        .insert("chain_state", cs.serialize().as_slice())
        .unwrap();
    tx.commit().unwrap();
    let err = store
        .clear_invalid_branch(root, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("sparse") && err.contains("resync"), "{err}");
    assert!(store.is_durably_invalid(&root).unwrap());
}
