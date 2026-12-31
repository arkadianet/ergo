//! Offline checks only. Never install a state or perform a rollback here.
use super::*;
use crate::digest_store::{CHAIN_STATE_HISTORY, DIGEST_HISTORY};
use crate::maintenance::inspect_tip;
use crate::store::{undo_log_key, UndoEntry, CHAIN_INDEX, UNDO_LOG};
use ergo_primitives::reader::VlqReader;
use ergo_ser::header::{read_header, serialize_header, Header};

pub(super) fn refused(reason: impl Into<String>) -> StateError {
    StateError::ClearInvalidRefused {
        reason: reason.into(),
    }
}

fn unavailable(reason: impl std::fmt::Display) -> StateError {
    refused(format!(
        "cannot establish rollback feasibility ({reason}), resync the node"
    ))
}

pub(super) fn chain_state(tx: &ReadTransaction) -> Result<ChainStateMeta, StateError> {
    let table = tx.open_table(CHAIN_STATE_META)?;
    let row = table
        .get("chain_state")?
        .ok_or_else(|| refused("missing committed chain_state"))?;
    ChainStateMeta::deserialize(row.value())
        .map_err(|e| refused(format!("invalid chain_state: {e}")))
}

pub(super) fn stored_header(tx: &ReadTransaction, id: &[u8; 32]) -> Result<Header, StateError> {
    let problem = |why: &str| refused(format!("header {}: {why}", hex::encode(id)));
    let headers = tx
        .open_table(HEADERS)
        .map_err(|e| problem(&e.to_string()))?;
    let bytes = headers
        .get(id.as_slice())?
        .ok_or_else(|| problem("missing bytes"))?;
    let mut reader = VlqReader::new(bytes.value());
    let header = read_header(&mut reader).map_err(|e| problem(&e.to_string()))?;
    let (encoded, hash) = serialize_header(&header).map_err(|e| problem(&e.to_string()))?;
    if reader.remaining() != 0 || encoded != bytes.value() || hash.as_bytes() != id {
        return Err(problem("stored bytes disagree with header ID"));
    }
    Ok(header)
}

/// Find the common ancestor with the *applied* chain. The best-header
/// index can name a competing fork or contain stale rows above its tip.
fn fork_point(
    tx: &ReadTransaction,
    plan: &ClearInvalidPlan,
    mut id: [u8; 32],
    mut height: u32,
) -> Result<u32, StateError> {
    let cs = &plan.cs_before;
    let floor = match cs.header_availability {
        HeaderAvailability::Dense => 1,
        HeaderAvailability::PoPowSparse {
            dense_from_height, ..
        } => dense_from_height.max(1),
    };
    let meta = tx.open_table(HEADER_META)?;
    let applied = if cs.best_full_block_height > 0 {
        Some(tx.open_table(CHAIN_INDEX).map_err(unavailable)?)
    } else {
        None
    };
    let clearing: HashSet<_> = plan.cleared.iter().map(|&(id, _)| id).collect();
    loop {
        if height < floor {
            return Err(unavailable("sparse header history or missing valid anchor"));
        }
        let row = get_meta_from_table(&meta, &id)?.ok_or_else(|| {
            unavailable(format!("missing parent metadata for {}", hex::encode(id)))
        })?;
        if row.height != height
            || !(row.pow_validity == 1 || (row.pow_validity == 3 && clearing.contains(&id)))
        {
            return Err(unavailable(format!(
                "invalid ancestor {} at height {height}",
                hex::encode(id)
            )));
        }
        if height <= cs.best_full_block_height {
            let anchor = if height == cs.best_full_block_height {
                id == cs.best_full_block_id
            } else {
                applied
                    .as_ref()
                    .unwrap()
                    .get(u64::from(height))?
                    .ok_or_else(|| unavailable(format!("missing applied anchor at {height}")))?
                    .value()
                    == id
            };
            if anchor {
                if row.pow_validity != 1 {
                    return Err(unavailable("validation mark on applied chain"));
                }
                return Ok(height);
            }
        }
        if height == 1 && row.parent_id == [0; 32] && cs.best_full_block_height == 0 {
            return Ok(0);
        }
        height -= 1;
        id = row.parent_id;
    }
}

fn rollback(
    tx: &ReadTransaction,
    cs: &ChainStateMeta,
    fork: u32,
    digest: bool,
    keep_versions: Option<u32>,
) -> Result<(), StateError> {
    let depth = cs.best_full_block_height - fork;
    if depth == 0 {
        return Ok(());
    }
    let state = tx.open_table(STATE_META)?;
    if let Some(row) = state.get(MINIMAL_FULL_BLOCK_HEIGHT_KEY)? {
        let floor = u32::from_le_bytes(
            row.value()
                .try_into()
                .map_err(|_| unavailable("invalid minimal_full_block_height"))?,
        );
        if fork + 1 < floor {
            return Err(unavailable(format!("fork {fork} below snapshot or pruning boundary (minimal_full_block_height {floor})")));
        }
    }
    let index = tx.open_table(CHAIN_INDEX).map_err(unavailable)?;
    let applied_id = |height: u32| -> Result<[u8; 32], StateError> {
        index
            .get(u64::from(height))?
            .and_then(|v| v.value().try_into().ok())
            .ok_or_else(|| unavailable(format!("missing or malformed applied ID at {height}")))
    };
    if digest {
        let roots = tx.open_table(DIGEST_HISTORY).map_err(unavailable)?;
        let snapshots = tx.open_table(CHAIN_STATE_HISTORY).map_err(unavailable)?;
        let key = u64::from(fork);
        let root = roots
            .get(key)?
            .ok_or_else(|| unavailable(format!("missing digest history at {fork}")))?;
        let snapshot = snapshots
            .get(key)?
            .ok_or_else(|| unavailable(format!("missing chain state history at {fork}")))?;
        let history = ChainStateMeta::deserialize(snapshot.value()).map_err(unavailable)?;
        let id = applied_id(fork)?;
        let header = stored_header(tx, &id).map_err(unavailable)?;
        if history.best_full_block_height != fork
            || history.best_full_block_id != id
            || header.height != fork
            || header.state_root.as_bytes() != root.value()
        {
            return Err(unavailable(format!(
                "digest history disagrees with applied anchor at {fork}"
            )));
        }
    } else {
        let window = keep_versions.ok_or_else(|| {
            refused("UTXO rollback requires keep_versions, supply --config <path> or resync")
        })?;
        if depth > window {
            return Err(unavailable(format!(
                "rollback depth {depth} exceeds keep_versions {window}"
            )));
        }
        let undo = tx.open_table(UNDO_LOG).map_err(unavailable)?;
        let mut expected = cs.best_full_block_id;
        for height in (fork + 1..=cs.best_full_block_height).rev() {
            let id = applied_id(height)?;
            if id != expected {
                return Err(unavailable(format!(
                    "disconnected applied chain at {height}"
                )));
            }
            let key = undo_log_key(height, &id);
            let entry = crate::store::undo::read_undo(&undo, &key)
                .map_err(unavailable)?
                .ok_or_else(|| unavailable(format!("missing undo log at {height}")))?;
            UndoEntry::deserialize(&entry).map_err(unavailable)?;
            expected = *stored_header(tx, &id)
                .map_err(unavailable)?
                .parent_id
                .as_bytes();
        }
        if expected != applied_id(fork)? {
            return Err(unavailable("disconnected rollback anchor"));
        }
    }
    Ok(())
}

pub(super) fn check(
    tx: &ReadTransaction,
    plan: &mut ClearInvalidPlan,
    keep_versions: Option<u32>,
) -> Result<(), StateError> {
    let cs = &plan.cs_before;
    let tip = inspect_tip(tx).map_err(unavailable)?;
    let meta = tx.open_table(HEADER_META)?;
    for &(id, height) in &plan.cleared {
        let header = stored_header(tx, &id)?;
        let row = get_meta_from_table(&meta, &id)?
            .ok_or_else(|| refused(format!("missing metadata for {}", hex::encode(id))))?;
        if header.height != height
            || header.parent_id.as_bytes() != &row.parent_id
            || header.timestamp != row.timestamp
        {
            return Err(refused(format!(
                "metadata disagrees with header {}",
                hex::encode(id)
            )));
        }
        ergo_crypto::pow::verify_pow_solution(&header).map_err(|err| {
            refused(format!(
                "PoW failed for header {} at height {height}: {err}",
                hex::encode(id)
            ))
        })?;
    }
    let (start, height) = plan.cleared[0];
    let fork = fork_point(tx, plan, start, height)?;
    plan.fork_height = Some(fork);
    if tip.state_type.as_deref() == Some("digest") || tip.height == 0 || tip.state_root.is_none() {
        plan.report_only =
            Some("headers-only or incomplete bootstrap, application disabled".into());
        return Ok(());
    }
    if plan.new_best.0 != cs.best_header_id {
        let winning_fork = if plan.cleared.iter().any(|&(id, _)| id == plan.new_best.0) {
            fork
        } else {
            fork_point(tx, plan, plan.new_best.0, plan.new_best.1)?
        };
        rollback(
            tx,
            cs,
            winning_fork,
            tip.state_type.as_deref() == Some("digest-verifier"),
            keep_versions,
        )?;
    }
    Ok(())
}
