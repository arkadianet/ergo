//! Exercise the packaged binary, including exit codes and read-only refusals.
use ergo_state::store::StateStore;
use ergo_state::test_helpers::{recovery_chain, recovery_header};
use serde_json::Value;
use std::process::Command;
use tempfile::TempDir;

fn invoke(dir: &TempDir, command: &str, args: &[&str], status: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ergo-node"))
        .arg(command)
        .arg(dir.path())
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(status), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn json(dir: &TempDir, args: &[&str], status: i32) -> Value {
    let mut args = args.to_vec();
    args.push("--json");
    serde_json::from_str(&invoke(dir, "repair", &args, status)).unwrap()
}

fn open(dir: &TempDir) -> StateStore {
    StateStore::open(&dir.path().join("state.redb")).unwrap()
}

#[test]
fn one_root_doctor_preview_apply_and_clean_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [_, anchor, root, _, tip] = recovery_chain(&mut store);
    store.invalidate_validation_branch(root).unwrap();
    store.shutdown_cleanly().unwrap();
    drop(store);
    let state = dir.path().join("state.redb");
    let before = std::fs::read(&state).unwrap();
    let report = json(&dir, &[], 2);
    assert_eq!(report["backend"], "utxo");
    assert_eq!(report["applied_tip"]["id"], hex::encode(anchor));
    assert_eq!(report["best_header"]["score"], "258");
    let finding = &report["heavier"][0];
    assert_eq!(finding["root"]["id"], hex::encode(root));
    assert_eq!(finding["blocked_tip"]["id"], hex::encode(tip));
    assert_eq!(
        finding["provenance"],
        serde_json::json!({
            "height":3, "rules_epoch":ergo_state::VALIDATION_RULES_EPOCH,
            "binary_version":env!("CARGO_PKG_VERSION"), "reason_code":"block_validation"
        })
    );
    assert_eq!(finding["affected"], 3);
    assert_eq!(finding["missing_sections"], 6);
    assert_eq!(finding["fork_height"], 2);
    assert_eq!(finding["rollback_depth"], 0);
    assert_eq!(finding["eligible"], true);
    let doctor: Value = serde_json::from_str(&invoke(&dir, "doctor", &[], 0)).unwrap();
    assert_eq!(doctor["repair"], report);
    let text = invoke(&dir, "repair", &[], 2);
    assert!(
        text.contains(&format!(
            "rejected by binary {} under rules epoch {}: block_validation",
            env!("CARGO_PKG_VERSION"),
            ergo_state::VALIDATION_RULES_EPOCH
        )) && text.contains("Heavier branch")
            && text.contains("--apply")
            && text.contains(&hex::encode(root))
    );
    assert_eq!(std::fs::read(&state).unwrap(), before);
    assert_eq!(
        json(&dir, &["--apply"], 0)["applied"]["new_best_header"]["id"],
        hex::encode(tip)
    );
    assert_eq!(json(&dir, &[], 0)["heavier"], serde_json::json!([]));
    let mut store = open(&dir);
    assert_eq!(store.chain_state().best_header_id, tip);
    assert!(!store.is_durably_invalid(&root).unwrap());
    store.invalidate_validation_branch(root).unwrap();
    assert!(store.is_durably_invalid(&tip).unwrap());
}

#[test]
fn multiple_shorter_heavier_roots_require_selection() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [_, parent, _, _, _] = recovery_chain(&mut store);
    let first = recovery_header(&mut store, parent, 3, 400, false, true);
    let second = recovery_header(&mut store, parent, 3, 500, false, true);
    for root in [first, second] {
        store.invalidate_validation_branch(root).unwrap();
    }
    store.shutdown_cleanly().unwrap();
    drop(store);
    let preview = json(&dir, &["--apply"], 2);
    assert_eq!(preview["heavier"].as_array().unwrap().len(), 2);
    assert!(preview["applied"].is_null());
    assert!(invoke(&dir, "repair", &["--apply"], 2).contains("--header"));
    assert!(json(&dir, &["--header", "bad"], 1)["error"].is_string());
    let applied = json(&dir, &["--apply", "--header", &hex::encode(first)], 0);
    assert_eq!(applied["applied"]["header_id"], hex::encode(first));
    let store = open(&dir);
    assert_eq!(store.chain_state().best_header_id, first);
    assert!(store.is_durably_invalid(&second).unwrap());
}

#[test]
fn weaker_and_tied_branches_exclude_pow_subtree() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [_, parent, _, _, _] = recovery_chain(&mut store);
    let root = recovery_header(&mut store, parent, 3, 260, false, true);
    let bad = recovery_header(&mut store, root, 4, 500, false, false);
    let child = recovery_header(&mut store, bad, 5, 600, false, true);
    let tie = recovery_header(&mut store, parent, 3, 261, false, true);
    store.mark_pow_invalid(&bad).unwrap();
    for id in [root, tie] {
        store.invalidate_validation_branch(id).unwrap();
    }
    store.shutdown_cleanly().unwrap();
    drop(store);
    let report = json(&dir, &["--apply"], 0);
    let weaker = report["weaker"].as_array().unwrap();
    assert_eq!(weaker.len(), 2);
    assert!(weaker
        .iter()
        .all(|f| f["eligible"] == false && f["affected"] == 1));
    assert!(weaker.iter().any(|f| f["pow_excluded"] == 1));
    assert!(report["applied"].is_null());
    let store = open(&dir);
    for id in [root, tie, bad, child] {
        assert!(store.is_durably_invalid(&id).unwrap());
    }
}

#[test]
fn repair_never_applies_a_legacy_pow_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [_, anchor, root, _, tip] = recovery_chain(&mut store);
    let bad = recovery_header(&mut store, tip, 6, 300, true, false);
    store.invalidate_validation_branch(root).unwrap();
    store.shutdown_cleanly().unwrap();
    drop(store);
    let report = json(&dir, &["--apply", "--header", &hex::encode(root)], 2);
    assert_eq!(report["heavier"][0]["eligible"], false);
    assert!(report["heavier"][0]["refusal"]
        .as_str()
        .unwrap()
        .contains(&hex::encode(bad)));
    let store = open(&dir);
    assert!(store.is_durably_invalid(&root).unwrap());
    assert_eq!(store.chain_state().best_header_id, anchor);
}

#[test]
fn repair_selects_only_eligible_root_and_rechecks_selection() {
    use ergo_state::maintenance::{apply_repair, inspect_repair};
    use redb::ReadableDatabase;
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [g, parent, _, _, _] = recovery_chain(&mut store);
    let first = recovery_header(&mut store, parent, 3, 400, false, true);
    store.invalidate_validation_branch(first).unwrap();
    let db = store.db_arc();
    let preview = inspect_repair(
        &dir.path().join("state.redb"),
        &db.begin_read().unwrap(),
        Some(1),
    )
    .unwrap();
    assert_eq!(preview.select(None), Some(first));
    let other = recovery_header(&mut store, g, 2, 500, false, true);
    store.invalidate_validation_branch(other).unwrap();
    // An additional eligible root appeared after the preview.
    assert!(apply_repair(&dir.path().join("state.redb"), &db, None, first, Some(1)).is_err());
    assert!(store.is_durably_invalid(&first).unwrap());
    drop(db);
    store.shutdown_cleanly().unwrap();
    drop(store);
    let config = dir.path().join("custom.toml");
    std::fs::write(&config, "[node]\nkeep_versions = 1\n").unwrap();
    let report = json(&dir, &["--apply", "--config", config.to_str().unwrap()], 2);
    assert_eq!(report["requires_header"], true);
    // Without the external config, only the extension needs no rollback.
    let report = json(&dir, &["--apply"], 0);
    assert_eq!(report["applied"]["header_id"], hex::encode(first));
    let refused = report["heavier"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["root"]["id"] == hex::encode(other))
        .unwrap();
    assert!(refused["refusal"].as_str().unwrap().contains("--config"));
    assert_eq!(refused["rollback_depth"], 1);
    assert!(open(&dir).is_durably_invalid(&other).unwrap());
}

#[test]
fn repair_reports_unknown_provenance_for_legacy_marks_without_backfill() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [_, _, root, _, _] = recovery_chain(&mut store);
    store.invalidate_validation_branch(root).unwrap();
    let write = store.db_arc().begin_write().unwrap();
    let table: redb::TableDefinition<&[u8], &[u8]> =
        redb::TableDefinition::new("validation_rejections");
    assert!(write.delete_table(table).unwrap());
    write.commit().unwrap();
    store.shutdown_cleanly().unwrap();
    drop(store);
    let path = dir.path().join("state.redb");
    let before = std::fs::read(&path).unwrap();
    let report = json(&dir, &[], 2);
    assert!(report["heavier"][0]["provenance"].is_null());
    assert_eq!(report["heavier"][0]["eligible"], true);
    assert!(invoke(&dir, "repair", &[], 2).contains("provenance unknown"));
    assert_eq!(before, std::fs::read(path).unwrap());
    let store = open(&dir);
    assert!(store.is_durably_invalid(&root).unwrap());
}

/// A node that starts over data of an earlier version judges the blocks that
/// version rejected again, whether it kept records of them or not.
#[tokio::test]
async fn a_start_lifts_the_marks_of_an_earlier_version() {
    use crate::common::{make_test_config, spawn_node};
    for (aged, keep_records) in [(true, true), (true, false), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let [_, anchor, root, _, tip] = recovery_chain(&mut store);
        store.invalidate_validation_branch(root).unwrap();
        if aged {
            ergo_state::test_helpers::age_rejection_records(&store.db_arc(), keep_records);
        }
        store.shutdown_cleanly().unwrap();
        drop(store);
        spawn_node(make_test_config(dir.path().to_path_buf()))
            .await
            .shutdown()
            .await
            .unwrap();
        let store = open(&dir);
        assert_eq!(store.is_durably_invalid(&root).unwrap(), !aged);
        assert_eq!(
            store.chain_state().best_header_id,
            if aged { tip } else { anchor }
        );
        assert_eq!(store.chain_state().best_full_block_id, anchor);
    }
}

#[test]
fn offline_preview_counts_file_backed_sections_on_a_rejected_branch() {
    use ergo_ser::modifier_id::{compute_section_id, TYPE_EXTENSION};
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let [_, _, root, _, _] = recovery_chain(&mut store);
    let id = compute_section_id(TYPE_EXTENSION, &root, &[0; 32]);
    store
        .store_block_sections_durable(&root, &[(&id, b"present", TYPE_EXTENSION)])
        .unwrap();
    store.invalidate_validation_branch(root).unwrap();
    store.shutdown_cleanly().unwrap();
    drop(store);
    let preview = json(&dir, &[], 2);
    assert_eq!(preview["heavier"][0]["missing_sections"], 5);
    let doctor: Value = serde_json::from_str(&invoke(&dir, "doctor", &[], 0)).unwrap();
    assert_eq!(doctor["repair"], preview);
}
