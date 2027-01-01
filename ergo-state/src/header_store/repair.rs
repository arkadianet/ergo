//! Offline discovery runs on one snapshot. Only the bounded tip probe runs at startup.
use super::*;
use crate::maintenance::{committed_network, inspect_tip};
use ergo_ser::modifier_id::ExpectedSections;

#[derive(Debug, Serialize)]
pub struct RepairReport {
    pub network: String,
    pub backend: String,
    pub applied_tip: ClearedHeaderEntry,
    pub best_header: BestHeaderEntry,
    pub heavier: Vec<RepairFinding>,
    /// Includes equal-work branches. Ties always preserve the incumbent.
    pub weaker: Vec<RepairFinding>,
    pub requires_header: bool,
    pub applied: Option<ClearInvalidReport>,
}

#[derive(Debug, Serialize)]
pub struct RepairFinding {
    pub root: ClearedHeaderEntry,
    pub provenance: Option<crate::ValidationRejection>,
    pub blocked_tip: BestHeaderEntry,
    pub affected: usize,
    pub pow_excluded: usize,
    pub missing_sections: Option<usize>,
    pub fork_height: Option<u32>,
    pub rollback_depth: Option<u32>,
    pub eligible: bool,
    pub refusal: Option<String>,
}

impl RepairReport {
    /// Automatic selection is deliberately restricted to a unique eligible root.
    pub fn select(&self, header: Option<[u8; 32]>) -> Option<[u8; 32]> {
        let mut choices = self.heavier.iter().filter(|f| f.eligible);
        if let Some(id) = header {
            let hex = hex::encode(id);
            return choices.any(|f| f.root.id == hex).then_some(id);
        }
        let first = choices.next()?;
        if choices.next().is_some() {
            return None;
        }
        hex::decode(&first.root.id).ok()?.try_into().ok()
    }
}

fn entry(id: [u8; 32], height: u32, score: &[u8]) -> BestHeaderEntry {
    BestHeaderEntry {
        id: hex::encode(id),
        height,
        score: BigUint::from_bytes_be(score).to_string(),
    }
}

fn missing_sections(
    tx: &ReadTransaction,
    files: Option<&crate::block_files::BlockFiles>,
    plan: &ClearInvalidPlan,
    digest: bool,
) -> Result<usize, StateError> {
    let sections = match sections::open_with(tx, files) {
        Ok(t) => Some(t),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(e) => return Err(e.into()),
    };
    let mut missing = 0;
    for (id, _) in &plan.cleared {
        let header = preflight::stored_header(tx, id)?;
        let expected = ExpectedSections::from_header(
            id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        for section in expected
            .all_section_ids()
            .into_iter()
            .take(if digest { 3 } else { 2 })
        {
            if let Some(table) = &sections {
                if table.contains(section)? {
                    continue;
                }
            }
            missing += 1;
        }
    }
    Ok(missing)
}

/// Infer rejection roots even on old stores. Walk the height index only from
/// each root, keeping orphan children and cutting off PoW-invalid subtrees.
pub fn inspect_repair(
    path: &std::path::Path,
    tx: &ReadTransaction,
    keep_versions: Option<u32>,
) -> Result<RepairReport, StateError> {
    let files = crate::block_files::BlockFiles::offline(tx, path)?;
    inspect_with(tx, files.as_deref(), keep_versions)
}

fn inspect_with(
    tx: &ReadTransaction,
    files: Option<&crate::block_files::BlockFiles>,
    keep_versions: Option<u32>,
) -> Result<RepairReport, StateError> {
    let tip = inspect_tip(tx)?;
    let cs = preflight::chain_state(tx)?;
    let mut report = RepairReport {
        network: committed_network(tx)
            .map(|n| n.to_string())
            .unwrap_or_else(|_| "unknown".into()),
        backend: tip.state_type.unwrap_or_else(|| "utxo".into()),
        applied_tip: ClearedHeaderEntry {
            id: tip.header_id,
            height: tip.height,
        },
        best_header: entry(
            cs.best_header_id,
            cs.best_header_height,
            &cs.best_header_score,
        ),
        heavier: vec![],
        weaker: vec![],
        requires_header: false,
        applied: None,
    };
    let meta = match tx.open_table(HEADER_META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) if cs.best_header_height == 0 => {
            return Ok(report)
        }
        Err(e) => return Err(e.into()),
    };
    let incumbent = BigUint::from_bytes_be(&cs.best_header_score);
    if cs.best_header_height > 0 {
        let best = get_meta_from_table(&meta, &cs.best_header_id)?
            .ok_or_else(|| preflight::refused("missing best header metadata"))?;
        if best.height != cs.best_header_height
            || best.pow_validity != 1
            || BigUint::from_bytes_be(&best.cumulative_score) != incumbent
        {
            return Err(preflight::refused(
                "best header disagrees with committed metadata",
            ));
        }
    }
    for row in meta.iter()? {
        let (key, value) = row?;
        let root = HeaderMeta::deserialize(value.value())
            .map_err(|e| preflight::refused(e.to_string()))?;
        if root.pow_validity != 3 {
            continue;
        }
        let id: [u8; 32] = key
            .value()
            .try_into()
            .map_err(|_| preflight::refused("malformed header ID"))?;
        if !(root.height == 1 && root.parent_id == [0; 32]) {
            let parent = get_meta_from_table(&meta, &root.parent_id)?.ok_or_else(|| {
                preflight::refused(format!(
                    "missing parent metadata for {}, investigate before repair",
                    hex::encode(id)
                ))
            })?;
            if parent.pow_validity != 1 {
                continue;
            }
        }
        let mut plan = plan_clear_invalid_in_read_txn(tx, id)?;
        // Compare only the affected branch, never an unrelated orphan.
        let heavier = BigUint::from_bytes_be(&plan.branch_tip.2) > incumbent;
        let refusal = match preflight::check(tx, &mut plan, keep_versions) {
            Ok(()) if heavier && plan.new_best.0 != plan.branch_tip.0 => {
                Some("clear would select a different branch, investigate before repair".into())
            }
            Ok(()) => plan.report_only.clone(),
            Err(StateError::ClearInvalidRefused { reason }) => Some(reason),
            Err(e) => return Err(e),
        };
        let missing = match missing_sections(tx, files, &plan, report.backend == "digest-verifier")
        {
            Ok(n) => Some(n),
            Err(StateError::ClearInvalidRefused { .. }) if refusal.is_some() => None,
            Err(e) => return Err(e),
        };
        let finding = RepairFinding {
            provenance: crate::rejections::validation_rejection(tx, &id)?,
            root: ClearedHeaderEntry {
                id: hex::encode(id),
                height: root.height,
            },
            blocked_tip: entry(plan.branch_tip.0, plan.branch_tip.1, &plan.branch_tip.2),
            affected: plan.cleared.len(),
            pow_excluded: plan.skipped_pow_invalid.len(),
            missing_sections: missing,
            fork_height: plan.fork_height,
            rollback_depth: plan.fork_height.map(|h| tip.height - h),
            eligible: heavier && refusal.is_none(),
            refusal,
        };
        if heavier {
            report.heavier.push(finding)
        } else {
            report.weaker.push(finding)
        }
    }
    report.requires_header = report
        .heavier
        .iter()
        .filter(|f| f.eligible)
        .nth(1)
        .is_some();
    Ok(report)
}

/// Check uniqueness again with the writer lock held. A different root must
/// never be substituted between the read-only open and the exclusive open.
pub fn apply_repair(
    path: &std::path::Path,
    db: &Database,
    header: Option<[u8; 32]>,
    expected: [u8; 32],
    keep_versions: Option<u32>,
) -> Result<RepairReport, StateError> {
    let write = crate::begin_write_qr(db)?;
    let tx = db.begin_read()?;
    let mut report = if let Some(files) = crate::block_files::of(db) {
        inspect_with(&tx, Some(&files), keep_versions)?
    } else {
        inspect_repair(path, &tx, keep_versions)?
    };
    if report.select(header) != Some(expected) {
        return Err(preflight::refused("eligible roots changed, inspect again"));
    }
    let plan = checked_plan(&tx, expected, keep_versions, false)?;
    drop(tx);
    report.applied = Some(commit_clear(write, expected, plan)?.report);
    Ok(report)
}

/// Bounded boot hint. Inspect at most 33 heights and 128 IDs. Follow marked
/// children only from a valid canonical parent, never through a PoW mark.
pub fn has_nearby_blocked_branch(db: &Database) -> Result<bool, StateError> {
    let tx = db.begin_read()?;
    let cs = preflight::chain_state(&tx)?;
    let heights = match tx.open_table(HEADERS_BY_HEIGHT) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let meta = tx.open_table(HEADER_META)?;
    let index = tx.open_table(HEADER_CHAIN_INDEX)?;
    let incumbent = BigUint::from_bytes_be(&cs.best_header_score);
    let mut previous = HashSet::new();
    let mut remaining = 128;
    for h in
        cs.best_header_height.saturating_sub(16).max(1)..=cs.best_header_height.saturating_add(16)
    {
        let mut current = HashSet::new();
        if let Some(row) = heights.get(u64::from(h))? {
            for id in row.value().as_chunks::<32>().0.iter().take(remaining) {
                remaining -= 1;
                let Some(m) = get_meta_from_table(&meta, id)? else {
                    continue;
                };
                if m.height != h || m.pow_validity != 3 {
                    continue;
                }
                let canonical = if h == 1 {
                    m.parent_id == [0; 32]
                } else {
                    h <= cs.best_header_height.saturating_add(1)
                        && index
                            .get(u64::from(h - 1))?
                            .is_some_and(|v| v.value() == m.parent_id)
                        && get_meta_from_table(&meta, &m.parent_id)?
                            .is_some_and(|p| p.pow_validity == 1 && p.height == h - 1)
                };
                if canonical || previous.contains(&m.parent_id) {
                    if BigUint::from_bytes_be(&m.cumulative_score) > incumbent {
                        return Ok(true);
                    }
                    current.insert(*id);
                }
            }
        }
        if remaining == 0 {
            break;
        }
        previous = current;
    }
    Ok(false)
}
