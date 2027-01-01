//! `ergo-node revalidate`: check a stopped node's stored chain with this
//! binary's validation rules.
//!
//! Every stored block in the range is read back and validated the way the
//! sync path validated it: transaction rules, scripts and their costs, and
//! the block-level checks. Nothing is applied and no block is written. The
//! boxes a block spends come from the extra index, which keeps spent boxes
//! with the heights they were created and spent at, so each block is checked
//! on its own and the range is spread over every core.
//!
//! The state root of each block is not recomputed: that needs the state tree
//! as it stood at that height, which a synced node no longer has.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use ergo_indexer::{files, store::IndexerStore, IndexedErgoBox};
use ergo_primitives::digest::Digest32;
use ergo_ser::ergo_box::ErgoBox;
use ergo_state::reader::ChainStoreReader;
use ergo_sync::block_proc::{revalidate_block, RevalidationInputs};
use ergo_validation::context::UtxoView;
use rayon::prelude::*;
use serde::Serialize;

/// Why the transactions of the applied block at `height` cannot be read, if they
/// are stored.
pub(crate) fn stored_transactions_error(
    reader: &ChainStoreReader,
    height: u32,
) -> Result<Option<ergo_primitives::reader::ReadError>> {
    use ergo_primitives::reader::VlqReader;
    let Some(id) = reader.applied_header_id_at_height(height)? else {
        return Ok(None);
    };
    let Some(header) = reader.get_header(&id)? else {
        return Ok(None);
    };
    let header = ergo_ser::header::read_header(&mut VlqReader::new(&header))?;
    let section = ergo_ser::modifier_id::compute_section_id(
        ergo_ser::modifier_id::TYPE_BLOCK_TRANSACTIONS,
        &id,
        header.transactions_root.as_bytes(),
    );
    Ok(reader.get_block_section(&section)?.and_then(|bytes| {
        ergo_ser::block_transactions::read_block_transactions(&mut VlqReader::new(&bytes)).err()
    }))
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Blocks handed to the worker pool at a time; progress is reported and an
/// interruption is honoured between batches.
const BATCH: u32 = 2_000;

/// Page cache of each database. The blocks are read once and the boxes they
/// spend are all over the index: 10,000 recent blocks took the same CPU time
/// with 1 GiB, and 2.6 GB of memory instead of 0.3 GB.
const CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Failures kept in the report. The count is always complete.
const MAX_REPORTED_FAILURES: usize = 100;

enum BoxReader<'a> {
    Legacy(Box<IndexerStore>),
    Files(files::Offline<'a>, files::View),
}

impl BoxReader<'_> {
    fn read_box(&self, id: &Digest32) -> Result<Option<IndexedErgoBox>> {
        match self {
            Self::Legacy(index) => Ok(index.read_box(id)?),
            Self::Files(chain, view) => Ok(view.box_by_id(chain, id.as_bytes())?),
        }
    }
}

/// The boxes that were unspent just before the block at `height`, read from
/// the index.
struct BoxesBefore<'a> {
    index: &'a BoxReader<'a>,
    /// The network's genesis boxes. The index holds only boxes a transaction
    /// created, as the reference's does, so a spend of a genesis box (the
    /// foundation box at mainnet height 3,850) reads it from here.
    genesis: &'a HashMap<[u8; 32], ErgoBox>,
    height: i32,
    /// Set when a lookup fails or finds nothing, so a block that then fails
    /// is reported as one the index could not supply, not as invalid.
    unresolved: &'a AtomicBool,
}

/// Whether a box created at `created` and spent at `spent` was unspent just
/// before the block at `height`. The block's own outputs are not part of
/// that state: the validator supplies them to the transactions that follow
/// their producer. A box the block itself spends was unspent before it.
fn spendable_at(created: i32, spent: Option<i32>, height: i32) -> bool {
    created < height && spent.is_none_or(|spent| spent >= height)
}

/// An indexed box as the UTXO set gives it to block validation.
fn as_stored(indexed: &ErgoBox) -> Option<ErgoBox> {
    ergo_validation::read_state_box(&indexed.bytes().ok()?)
}

impl UtxoView for BoxesBefore<'_> {
    fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
        match self.index.read_box(box_id) {
            Ok(Some(indexed)) => spendable_at(
                indexed.inclusion_height,
                indexed.spending_height,
                self.height,
            )
            .then_some(indexed.box_data)
            .and_then(|indexed| as_stored(&indexed)),
            Ok(None) if self.genesis.contains_key(box_id.as_bytes()) => {
                self.genesis.get(box_id.as_bytes()).cloned()
            }
            Ok(None) | Err(_) => {
                self.unresolved.store(true, Ordering::Relaxed);
                None
            }
        }
    }
}

/// A block this binary does not accept.
#[derive(Debug, Clone, Serialize)]
pub struct RevalidationFailure {
    pub height: u32,
    pub error: String,
}

/// The outcome of a run.
#[derive(Debug, Clone, Serialize)]
pub struct RevalidationReport {
    pub from_height: u32,
    pub to_height: u32,
    pub blocks_checked: u64,
    pub transactions_checked: u64,
    pub failed_blocks: u64,
    /// The first failures, in height order within each batch.
    pub failures: Vec<RevalidationFailure>,
    /// Blocks that could not be judged because the index holds no entry for
    /// a box they read. These are not validation failures.
    pub unchecked_blocks: u64,
    pub unchecked: Vec<RevalidationFailure>,
    pub interrupted: bool,
    pub elapsed_seconds: u64,
    /// What `--script-sharing verify` found; absent in the other modes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_sharing: Option<ScriptSharingCheck>,
}

/// The comparison of every script parse with the parsed script the box
/// readers would have shared in its place.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptSharingCheck {
    /// Parses compared with a shared script.
    pub compared: u64,
    /// Comparisons that differed. Any is a defect in the sharing.
    pub differences: u64,
    /// The first difference found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<String>,
}

/// What to check.
pub struct RevalidationRequest<'a> {
    pub data_dir: &'a Path,
    pub network: ergo_chain_spec::Network,
    /// First height to check; the default is the first block.
    pub from: Option<u32>,
    /// Last height to check; the default is the applied tip.
    pub to: Option<u32>,
    pub check_reemission_rules: bool,
    /// How box scripts are read; the node itself shares them.
    pub script_sharing: ergo_ser::ergo_box::ScriptSharing,
}

/// Revalidate the stored chain. `interrupted` is polled between batches.
pub fn revalidate(
    request: &RevalidationRequest<'_>,
    interrupted: &AtomicBool,
) -> Result<RevalidationReport> {
    let started = Instant::now();
    ergo_ser::ergo_box::set_script_sharing(request.script_sharing);
    let state_path = request.data_dir.join("state.redb");
    let index_path = request.data_dir.join("indexer.redb");
    let dir = files::directory(&index_path);
    let has_files = dir.try_exists()?;
    if !has_files && !index_path.is_file() {
        return Err(format!(
            "{} not found: revalidation reads spent boxes from the extra index",
            index_path.display()
        )
        .into());
    }
    // `Database::open` takes the exclusive lock, so a running node is refused.
    let database = redb::Database::builder()
        .set_cache_size(CACHE_BYTES)
        .open(&state_path)?;
    let reader = ChainStoreReader::offline(Arc::new(database), &state_path)?;
    let (tip, _) = reader
        .committed_tip()?
        .ok_or("the chain store holds no applied block")?;
    let from = request.from.unwrap_or(1).max(1);
    let to = request.to.unwrap_or(tip).min(tip);
    if from > to {
        return Err(format!("empty range: from {from}, to {to} (tip {tip})").into());
    }
    let (index, indexed) = if has_files {
        let chain = files::Offline::new(&reader)?;
        let genesis: Vec<_> = crate::genesis::genesis_boxes_for(request.network)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let view = files::View::offline(&dir, &chain, to, &genesis, 512 << 20, || {
            interrupted.load(Ordering::Relaxed)
        })?;
        let indexed = u64::from(view.tip().anchor.height);
        (BoxReader::Files(chain, view), indexed)
    } else {
        // Read-only use: an index awaiting a schema migration is read as it is
        // and left for the node to migrate.
        let index = IndexerStore::open_existing_unmigrated(&index_path, CACHE_BYTES)?;
        let meta = index.read_meta()?;
        let indexed = meta.indexed_height;
        // The index follows the chain store and can be left on another branch.
        // Its boxes then carry that branch's spending heights.
        if let (Some(index_tip), Ok(height)) = (meta.indexed_header_id, u32::try_from(indexed)) {
            let applied = reader.applied_header_id_at_height(height)?;
            if applied.as_ref() != Some(index_tip.as_bytes()) {
                return Err(format!(
                "the extra index stopped at height {indexed} on a block the chain store did not \
                 apply; start the node so the index follows the applied chain, then stop it"
            )
                .into());
            }
        }

        (BoxReader::Legacy(Box::new(index)), indexed)
    };
    if indexed < u64::from(to) {
        // The index waits below a block whose transactions it cannot read.
        let next = indexed as u32 + 1;
        let reason = stored_transactions_error(&reader, next)?.map_or_else(String::new, |error| {
            format!("; this version does not read the stored transactions of block {next}: {error}")
        });
        return Err(format!(
            "the extra index has reached height {indexed}, below the requested end {to}{reason}"
        )
        .into());
    }

    let spec = ergo_chain_spec::ChainSpec::for_network(request.network);
    let reemission = ergo_validation::ReemissionRuleInputs::from_chain_spec(
        &spec,
        request.check_reemission_rules,
    );
    let param_rows = reader.voted_params_history()?;
    let genesis = crate::genesis::genesis_boxes_for(request.network)
        .into_iter()
        .map(|(id, bytes)| {
            ergo_ser::ergo_box::read_ergo_box(&mut ergo_primitives::reader::VlqReader::new(&bytes))
                .map(|parsed| (id, parsed))
        })
        .collect::<std::result::Result<HashMap<_, _>, _>>()?;

    let blocks = AtomicU64::new(0);
    let transactions = AtomicU64::new(0);
    let mut failed_blocks = 0u64;
    let mut failures = Vec::new();
    let mut unchecked_blocks = 0u64;
    let mut unchecked = Vec::new();
    let mut was_interrupted = false;
    let mut next = from;
    while next <= to {
        if interrupted.load(Ordering::Relaxed) {
            was_interrupted = true;
            break;
        }
        let end = next.saturating_add(BATCH - 1).min(to);
        let mut batch: Vec<(bool, RevalidationFailure)> = (next..=end)
            .into_par_iter()
            .filter_map(|height| {
                let unresolved = AtomicBool::new(false);
                let boxes = BoxesBefore {
                    index: &index,
                    genesis: &genesis,
                    height: height as i32,
                    unresolved: &unresolved,
                };
                let inputs = RevalidationInputs {
                    reader: &reader,
                    utxo: &boxes,
                    param_rows: &param_rows,
                    voting: &spec.voting,
                    reemission: reemission.as_ref(),
                };
                let outcome = revalidate_block(&inputs, height);
                blocks.fetch_add(1, Ordering::Relaxed);
                match outcome {
                    Ok(block) => {
                        transactions.fetch_add(block.transactions as u64, Ordering::Relaxed);
                        None
                    }
                    Err(error) => Some((
                        unresolved.load(Ordering::Relaxed),
                        RevalidationFailure {
                            height,
                            error: error.to_string(),
                        },
                    )),
                }
            })
            .collect();
        batch.sort_by_key(|(_, failure)| failure.height);
        for (index_gap, failure) in batch {
            let (count, list, label) = if index_gap {
                (&mut unchecked_blocks, &mut unchecked, "not checked")
            } else {
                (&mut failed_blocks, &mut failures, "FAILED")
            };
            eprintln!("height {} {label}: {}", failure.height, failure.error);
            *count += 1;
            if list.len() < MAX_REPORTED_FAILURES {
                list.push(failure);
            }
        }
        let seconds = started.elapsed().as_secs().max(1);
        let done = blocks.load(Ordering::Relaxed);
        eprintln!(
            "revalidated through height {end} of {to}: {done} blocks, {failed_blocks} failed, {unchecked_blocks} not checked, {} blocks/s",
            done / seconds
        );
        next = end + 1;
    }

    Ok(RevalidationReport {
        from_height: from,
        to_height: to,
        blocks_checked: blocks.load(Ordering::Relaxed),
        transactions_checked: transactions.load(Ordering::Relaxed),
        failed_blocks,
        failures,
        unchecked_blocks,
        unchecked,
        interrupted: was_interrupted,
        elapsed_seconds: started.elapsed().as_secs(),
        script_sharing: (request.script_sharing == ergo_ser::ergo_box::ScriptSharing::Verify).then(
            || {
                let report = ergo_ser::ergo_box::script_sharing_report();
                ScriptSharingCheck {
                    compared: report.compared,
                    differences: report.differences,
                    first_difference: report.first_difference,
                }
            },
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- happy path -----

    #[test]
    fn the_genesis_boxes_read_back_under_their_ids() {
        for network in [
            ergo_chain_spec::Network::Mainnet,
            ergo_chain_spec::Network::Testnet,
        ] {
            let boxes = crate::genesis::genesis_boxes_for(network);
            assert_eq!(boxes.len(), 3);
            for (id, bytes) in boxes {
                let parsed = ergo_ser::ergo_box::read_ergo_box(
                    &mut ergo_primitives::reader::VlqReader::new(&bytes),
                )
                .unwrap();
                assert_eq!(parsed.box_id().unwrap().as_bytes(), &id);
            }
        }
    }

    #[test]
    fn a_box_is_spendable_after_its_block_until_the_block_that_spends_it() {
        assert!(spendable_at(10, None, 11));
        assert!(spendable_at(10, None, 500));
        assert!(spendable_at(10, Some(20), 15));
        assert!(spendable_at(10, Some(20), 20));
    }

    // ----- error paths -----

    #[test]
    fn a_box_is_not_spendable_before_it_exists_or_after_it_is_spent() {
        assert!(!spendable_at(10, None, 9));
        // The block's own outputs come from the validator, in order.
        assert!(!spendable_at(10, None, 10));
        assert!(!spendable_at(10, Some(20), 21));
    }

    #[test]
    fn a_data_directory_without_the_extra_index_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let request = RevalidationRequest {
            data_dir: dir.path(),
            network: ergo_chain_spec::Network::Mainnet,
            from: None,
            to: None,
            check_reemission_rules: false,
            script_sharing: ergo_ser::ergo_box::ScriptSharing::On,
        };
        let error = revalidate(&request, &AtomicBool::new(false)).unwrap_err();
        assert!(error.to_string().contains("indexer.redb"), "{error}");
    }
}
