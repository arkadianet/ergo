//! `CommittedSnapshot`: a single-read-transaction committed view of the
//! chain and authenticated state, for off-loop mining-candidate builds.
//!
//! The off-loop candidate engine must read every consensus-bearing build input — the best-full
//! and best-header tips, the parent header, the last-10 applied-header
//! window, the active protocol parameters, the validation settings, and
//! the AVL+ state root + node graph — from **one** redb read transaction.
//! `ChainStoreReader` opens a fresh transaction per method, so stitching
//! its calls together could splice inputs across a commit boundary and
//! yield a candidate whose `(state_root, ADProofs)` diverge from an
//! on-loop build. `CommittedSnapshot` holds one [`redb::ReadTransaction`]
//! for its lifetime and sources everything from it, giving a frozen,
//! MVCC-consistent view immune to commits that land after it opened.
//!
//! Consensus parity: [`CommittedSnapshot::candidate_dry_run`] expands only
//! authenticated operation paths from this transaction's `AVL_NODES`, runs
//! the same canonical prover operation sequence as the on-loop builder, and
//! self-verifies the resulting proof. No node graph survives a build. Full
//! hydration remains available as an oracle and for the opt-in base cache.

mod file;
mod lazy;

pub use file::{SnapshotFile, SnapshotFileError};

use std::collections::VecDeque;
use std::sync::Arc;

use ergo_avltree::batch_avl_prover::BatchAVLProver;
use ergo_avltree::batch_node::AVLTree as OracleTree;
use ergo_primitives::digest::{blake2b256, ADDigest, Digest32};
use ergo_primitives::reader::VlqReader;
use ergo_ser::block_transactions::read_stored_block_transactions;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::header::Header;
use ergo_ser::modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS};
use ergo_ser::transaction::Transaction;
use ergo_validation::{
    ActiveProtocolParameters, CheckedTransaction, ErgoValidationSettings, UtxoView,
};
use redb::{Database, ReadTransaction, ReadableTable};

use super::meta::StateMeta;
use super::{
    sections, StateError, StateStore, CHAIN_STATE_META, HEADERS, HEADER_CHAIN_INDEX,
    MODE2_TRUST_FIRST_EPOCH_KEY, STATE_META,
};
use crate::active_params;
use crate::avl::hydrate::{batch_avl_prover_from_tree, hydrate_tree_from_fetch};
use crate::avl::node::{AvlNode, NodeId, NULL_NODE};
use crate::chain::ChainStateMeta;
use crate::tree_files::NodeReader;

/// Nodes [`CommittedSnapshot::prove_boxes`] reads at most. A path has about 30
/// of them; more are read only below nodes that an old version stored without
/// the labels of their children.
const MAX_BOX_PROOF_READS: usize = 200_000;

/// One redb-read-transaction-backed committed view, for off-loop
/// candidate generation. See the module docs for why a single
/// transaction is load-bearing.
///
/// `Send` (the read transaction and the cached metadata all are), so it
/// can be moved into a background tokio task; it is intentionally not
/// shared (`!Sync` in practice via the held transaction) — each build
/// owns its own snapshot.
pub struct CommittedSnapshot {
    /// Pins the database handle. redb ≥ 4.5 closes the storage as soon as the
    /// last `Database` handle drops, even while this snapshot's read
    /// transaction is still open — so the snapshot must keep its own clone.
    #[allow(dead_code)]
    db: Arc<Database>,
    txn: ReadTransaction,
    _pin: Option<crate::block_files::Pin>,
    /// The state tree at the block of `txn`.
    nodes: NodeReader,
    block_files: Option<Arc<crate::block_files::BlockFiles>>,
    chain_state: ChainStateMeta,
    state_meta: StateMeta,
}

impl CommittedSnapshot {
    /// Emission metadata from this snapshot's held read transaction.
    pub fn emission_identity(
        &self,
        tip: &[u8; 32],
    ) -> Result<Option<Option<Digest32>>, StateError> {
        let table = self.txn.open_table(super::emission::EMISSION_IDENTITIES)?;
        table
            .get(tip.as_slice())?
            .map(|row| super::emission::decode_identity(row.value()))
            .transpose()
    }

    /// Open a snapshot over one fresh read transaction.
    ///
    /// Returns `Ok(None)` only when there is no committed state to build on
    /// — *both* the `chain_state_meta` row and the `state_meta` root row are
    /// absent (a fresh, pre-genesis store). A one-sided presence is a
    /// commit-atomicity violation and returns `Err(DbCorruption)`, as does
    /// physical corruption of either row.
    pub(crate) fn open(db: &Arc<Database>) -> Result<Option<Self>, StateError> {
        Self::open_with_blocks(db, crate::block_files::of(db), None)
    }

    pub(crate) fn open_with_blocks(
        db: &Arc<Database>,
        block_files: Option<Arc<crate::block_files::BlockFiles>>,
        offline_path: Option<&std::path::Path>,
    ) -> Result<Option<Self>, StateError> {
        let pin = block_files.as_ref().map(|f| f.pin());
        let files = crate::redb_util::tree_files_of(db);
        let (txn, nodes) = NodeReader::begin_at(db, files.as_deref(), offline_path)?;

        // Read both committed-metadata rows up front so we can distinguish a
        // fresh, pre-genesis store (BOTH absent → `Ok(None)`) from corruption
        // (exactly one present). All four state tables commit in one redb
        // transaction (`StateStore::persist_apply` / `initialize_genesis`), so
        // a one-sided presence is a real atomicity-violation signal, not an
        // uninitialized store — surface it rather than silently behaving as
        // "not synced yet".
        let chain_state_bytes: Option<Vec<u8>> = match txn.open_table(CHAIN_STATE_META) {
            Ok(t) => t.get("chain_state")?.map(|g| g.value().to_vec()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let state_meta_bytes: Option<Vec<u8>> = match txn.open_table(STATE_META) {
            Ok(t) => t.get("root")?.map(|g| g.value().to_vec()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(e.into()),
        };

        match (chain_state_bytes, state_meta_bytes) {
            (None, None) => Ok(None),
            (Some(cs), Some(sm)) => {
                let chain_state =
                    ChainStateMeta::deserialize(&cs).map_err(|e| StateError::DbCorruption {
                        table: "chain_state_meta",
                        key: hex::encode(b"chain_state"),
                        reason: format!("decode: {e}"),
                    })?;
                let state_meta = StateMeta::deserialize(&sm)?;
                Ok(Some(Self {
                    db: db.clone(),
                    block_files,
                    txn,
                    _pin: pin,
                    nodes,
                    chain_state,
                    state_meta,
                }))
            }
            (Some(_), None) => Err(StateError::DbCorruption {
                table: "state_meta",
                key: hex::encode(b"root"),
                reason: "chain_state present but state_meta root absent \
                         (commit atomicity violated)"
                    .to_string(),
            }),
            (None, Some(_)) => Err(StateError::DbCorruption {
                table: "chain_state_meta",
                key: hex::encode(b"chain_state"),
                reason: "state_meta root present but chain_state absent \
                         (commit atomicity violated)"
                    .to_string(),
            }),
        }
    }

    /// Whether the Mode 2 (UTXO-snapshot) first-epoch trust sentinel is armed
    /// in this committed view — i.e. the local cumulative validation settings
    /// are still the launch defaults pending the first trusted post-snapshot
    /// epoch-boundary apply. Read from the persisted
    /// `CHAIN_STATE_META[MODE2_TRUST_FIRST_EPOCH_KEY]` (first byte `0x01`), so it
    /// matches the on-loop `StateStore::is_mode2_trust_first_epoch_armed` at the
    /// same committed point. The candidate builder refuses epoch-boundary mining
    /// while armed, since it cannot yet serialize the real cumulative settings.
    pub fn mode2_trust_first_epoch_armed(&self) -> Result<bool, StateError> {
        match self.txn.open_table(CHAIN_STATE_META) {
            Ok(t) => Ok(t
                .get(MODE2_TRUST_FIRST_EPOCH_KEY)?
                .map(|g| g.value().first().copied() == Some(0x01))
                .unwrap_or(false)),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Committed best-full-block id in this frozen view.
    pub fn best_full_block_id(&self) -> [u8; 32] {
        self.chain_state.best_full_block_id
    }

    /// Committed best-full-block height in this frozen view.
    pub fn best_full_block_height(&self) -> u32 {
        self.chain_state.best_full_block_height
    }

    /// Committed best-header id in this frozen view.
    pub fn best_header_id(&self) -> [u8; 32] {
        self.chain_state.best_header_id
    }

    /// Committed best-header height in this frozen view.
    pub fn best_header_height(&self) -> u32 {
        self.chain_state.best_header_height
    }

    /// Committed AVL+ state root — the candidate's parent state root.
    pub fn state_root(&self) -> ADDigest {
        ADDigest::from_bytes(self.state_meta.root_digest)
    }

    /// Raw serialized header bytes stored at `id`, or `None` if absent.
    /// Mirrors `StateStore::get_header`; the candidate builder reads bytes
    /// then parses, so this is the byte-level twin used by the
    /// `CandidateStateView` impl.
    pub fn get_header_bytes(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        let table = match self.txn.open_table(HEADERS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match table.get(id.as_slice())? {
            Some(g) => Ok(Some(g.value().to_vec())),
            None => Ok(None),
        }
    }

    /// Decode the header stored at `id`, or `None` if absent.
    pub fn header(&self, id: &[u8; 32]) -> Result<Option<Header>, StateError> {
        match self.get_header_bytes(id)? {
            Some(bytes) => {
                let mut r = VlqReader::new(&bytes);
                let header = ergo_ser::header::read_header(&mut r).map_err(|e| {
                    StateError::DbCorruption {
                        table: "headers",
                        key: hex::encode(id),
                        reason: format!("header decode: {e}"),
                    }
                })?;
                Ok(Some(header))
            }
            None => Ok(None),
        }
    }

    /// Canonical best-header-chain id at `height`, or `None` if absent.
    /// Reads `HEADER_CHAIN_INDEX` in the held transaction; mirrors
    /// `StateStore::get_header_id_at_height`. Candidate ancestry instead uses
    /// [`Self::applied_header_id_at_height`].
    pub fn header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        let table = match self.txn.open_table(HEADER_CHAIN_INDEX) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match table.get(height as u64)? {
            Some(g) => {
                let bytes = g.value();
                if bytes.len() != 32 {
                    return Err(StateError::DbCorruption {
                        table: "header_chain_index",
                        key: hex::encode((height as u64).to_be_bytes()),
                        reason: format!("row has len {} (expected 32)", bytes.len()),
                    });
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(bytes);
                Ok(Some(id))
            }
            None => Ok(None),
        }
    }

    /// Fully applied chain ID from `CHAIN_INDEX` in this snapshot's held
    /// transaction. Header-only fork selection cannot change this ancestry.
    pub fn applied_header_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        crate::reader::applied_header_id_in_txn(&self.txn, height)
    }

    /// Id of the header the applied NiPoPoW proof carries at `height`, read in
    /// the held transaction; mirrors `StateStore::popow_chain_id_at_height`.
    pub fn popow_chain_id_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, StateError> {
        crate::header_store::popow_chain_id_in_txn(&self.txn, height)
    }

    /// Serialized block-section bytes by modifier_id (extension /
    /// block-transactions / AD-proofs section), or `None` if absent.
    /// Reads `BLOCK_SECTIONS` in the held transaction; mirrors
    /// `StateStore::get_block_section`. Used by the candidate builder for
    /// the parent extension and the emission-box lookup.
    pub fn block_section(&self, modifier_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        sections::read_with(&self.txn, self.block_files.as_deref(), modifier_id)
    }

    /// Group transactions-section reads under this snapshot's file pin.
    /// Results correspond to the input positions, including duplicates.
    pub fn read_transactions(
        &self,
        requests: &[sections::TransactionRead],
    ) -> Result<Vec<Option<Vec<u8>>>, StateError> {
        sections::open_with(&self.txn, self.block_files.as_deref())?.transactions(requests)
    }

    /// Look up the serialized bytes of an unspent box by id within this
    /// snapshot's one held read transaction. Delegates to the shared
    /// `crate::reader::lookup_box_at` so the descent is **byte-identical**
    /// to `ChainStoreReader::lookup_box` (same `parse_walk_node`, which ignores
    /// balance/label bytes irrelevant to descent). `Ok(None)` for an empty tree
    /// or absent key; `Err(DbCorruption)` for a missing/malformed node or a
    /// null internal child.
    pub fn lookup_box(&self, box_id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        crate::reader::lookup_box_at(&self.nodes, self.state_meta.root_node_id, box_id)
    }

    /// The last 10 applied-chain headers, tip-first (index 0 = the
    /// committed best-full tip). Errors with [`StateError::EarlyIBD`] when
    /// fewer than 10 blocks have been applied. Mirrors
    /// [`StateStore::last_applied_chain_window_10`] but reads from this
    /// snapshot's single transaction.
    pub fn last_headers_window(&self) -> Result<[Header; 10], StateError> {
        let tip_h = self.chain_state.best_full_block_height;
        if tip_h < 10 {
            return Err(StateError::EarlyIBD {
                needed_min: 10,
                observed: tip_h,
            });
        }
        applied_header_window_10(
            &self.txn.open_table(HEADERS)?,
            self.chain_state.best_full_block_id,
            tip_h,
        )
    }

    pub fn last_ancestor_header_window_with_ids(
        &self,
    ) -> Result<Vec<(Header, [u8; 32])>, StateError> {
        let tip_height = self.chain_state.best_full_block_height;
        let count = tip_height.min(10) as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        applied_headers_by_parent(
            &self.txn.open_table(HEADERS)?,
            self.chain_state.best_full_block_id,
            tip_height,
            count,
        )
    }

    /// The last up-to-10 applied-chain headers walked by parent id, tip-first.
    pub fn last_ancestor_headers_window(&self) -> Result<Vec<Header>, StateError> {
        Ok(self
            .last_ancestor_header_window_with_ids()?
            .into_iter()
            .map(|(header, _)| header)
            .collect())
    }

    /// Active protocol parameters at the committed tip — the block version
    /// the candidate must carry. Read from `VOTED_PARAMS` in this
    /// transaction; the genesis row written by open's reconcile guarantees
    /// a row exists, so `None` is treated as corruption (mirrors the
    /// on-loop `refresh_cached_active_params`).
    pub fn active_params(&self) -> Result<ActiveProtocolParameters, StateError> {
        let h = self.chain_state.best_full_block_height;
        active_params::read_latest_at(&self.txn, h)?.ok_or(StateError::InternalInvariantAt {
            what: "CommittedSnapshot::active_params: no voted_params row \
                   (genesis row should exist)",
            height: h,
        })
    }

    /// Cumulative validation settings at the committed tip — the activated
    /// script version the candidate validates under. Read from
    /// `VOTED_PARAMS` in this transaction.
    pub fn validation_settings(&self) -> Result<ErgoValidationSettings, StateError> {
        let h = self.chain_state.best_full_block_height;
        // The settings helper returns empty settings when `VOTED_PARAMS` is
        // missing; the on-loop cache path instead hard-fails on a missing row
        // (`refresh_cached_active_params`). Pair the same row-existence check
        // here so a missing/corrupt table surfaces rather than silently
        // yielding empty (= weaker) settings. The genesis row written by
        // open's reconcile guarantees a row exists post-open.
        if active_params::read_latest_at(&self.txn, h)?.is_none() {
            return Err(StateError::InternalInvariantAt {
                what: "CommittedSnapshot::validation_settings: no voted_params row \
                       (genesis row should exist)",
                height: h,
            });
        }
        Ok(active_params::compute_validation_settings_at(&self.txn, h)?)
    }

    /// Hydrate the upstream `AVLTree` (the materialized `Rc<RefCell<Node>>`
    /// graph) and its height from this snapshot's committed AVL+ nodes (read
    /// from `AVL_NODES` in the held transaction).
    ///
    /// This is the single hydration implementation shared by the uncached
    /// dry-run ([`Self::hydrate_prover`] → [`Self::candidate_dry_run`]) and
    /// the cached dry-run ([`Self::candidate_dry_run_cached`], which memoizes
    /// the returned tree as a per-tip [`DryRunBase`]). Sharing it is what
    /// guarantees a reused base is structurally identical to a fresh hydrate.
    fn hydrate_tree(&self) -> Result<(OracleTree, u8), StateError> {
        let root_id = self.state_meta.root_node_id;
        if root_id == NULL_NODE {
            return Err(StateError::InternalInvariant {
                what: "CommittedSnapshot::hydrate_tree: empty/NULL committed state root",
            });
        }
        let height = self.state_meta.tree_height;
        // Sequential preload, then build from RAM. The structural hydrate below
        // (`hydrate_tree_from_fetch`) is a root-to-leaf DFS keyed by child
        // NodeId, and NodeIds are NOT tree-local — so fetching each node
        // straight from redb is a random B-tree point lookup. That pointer-chase
        // is fine when the AVL pages are warm, but under memory pressure the
        // pages are cold and each lookup faults one scattered 4 KiB read from
        // swap; a full hydrate then degrades from ~seconds to minutes (observed
        // ~500 major faults/s on the mainnet archival node). Instead we stream
        // the whole tree once in the order of the ids — a single sequential,
        // readahead-friendly scan — into a map, then build the tree from RAM
        // with no further disk I/O.
        //
        // Memory: a `BTreeMap`, NOT a `HashMap`, is load-bearing here. `remove`
        // hands each node to the tree as it is consumed (every node is hydrated
        // exactly once — this is a tree, not a DAG), and a `BTreeMap` frees its
        // internal B-tree node allocations as it shrinks, so the map drains
        // while the Oracle tree fills and peak stays near one tree's worth. A
        // `HashMap` would instead retain its full bucket array (sized for every
        // node, never shrunk by `remove`) until it dropped, stacking a transient
        // ~1x of the whole UTXO node set on top of the hydrated tree — a
        // multi-GB RSS spike in exactly the memory-pressure path this preload is
        // meant to relieve. Insertion is from the already-sorted scan, so the
        // tree stays cheap to build. This runs only on the cold path (no base
        // cache, a cache miss, or a multi-block jump); the per-build steady
        // state goes through the base cache's incremental advance and never
        // lands here.
        let mut node_map: std::collections::BTreeMap<NodeId, AvlNode> =
            std::collections::BTreeMap::new();
        self.nodes.scan(|id, node| {
            node_map.insert(id, super::node_from_bytes(node)?);
            Ok(())
        })?;
        let node_map = std::cell::RefCell::new(node_map);
        let fetch = |id: NodeId| -> Result<AvlNode, StateError> {
            node_map
                .borrow_mut()
                .remove(&id)
                .ok_or_else(|| StateError::DbCorruption {
                    table: "avl_nodes",
                    key: hex::encode(id.to_be_bytes()),
                    reason: format!("missing node id {id} during snapshot hydrate"),
                })
        };
        let tree = hydrate_tree_from_fetch(root_id, height, &fetch)?;
        Ok((tree, height))
    }

    /// Hydrate a throwaway `BatchAVLProver` from this snapshot's committed
    /// AVL+ nodes (read from `AVL_NODES` in the held transaction). No
    /// persistent/COW tree is retained — the prover is dropped after the
    /// dry-run.
    pub fn hydrate_prover(&self) -> Result<BatchAVLProver, StateError> {
        let (tree, _height) = self.hydrate_tree()?;
        Ok(batch_avl_prover_from_tree(tree))
    }

    /// Speculatively apply `checked` over this committed snapshot and
    /// return `(new_state_root, raw_ad_proof_bytes, snapshot_tip_id)` —
    /// the off-loop twin of [`StateStore::candidate_dry_run`]. Byte-for-
    /// byte identical to the on-loop result for the same parent + txs.
    /// Loads authenticated AVL paths on demand; never retains a full-tree base.
    pub fn candidate_dry_run(
        &self,
        checked: &[CheckedTransaction],
    ) -> Result<(ADDigest, Vec<u8>, [u8; 32]), StateError> {
        let (to_remove, to_insert) = StateStore::build_utxo_changes_checked(checked)?;
        let to_lookup = StateStore::build_data_input_lookups_checked(checked);
        let (new_root, proof, nodes_read) = lazy::prove(self, &to_lookup, &to_remove, &to_insert)?;
        // Pre-broadcast self-check (see self_check_candidate_proof).
        super::dry_run::self_check_candidate_proof(
            &self.state_root(),
            &to_lookup,
            &to_remove,
            &to_insert,
            &proof,
            &new_root,
        )?;
        tracing::debug!(nodes_read, "candidate proof loaded committed AVL paths");
        Ok((new_root, proof, self.chain_state.best_full_block_id))
    }

    /// The batch proof that each of `box_ids` is, or is not, in this state:
    /// one lookup per id, in the given order, repeated ids included. It is
    /// what `UtxoStateReader.generateBatchProofForBoxes` of the Scala node
    /// returns, and it verifies against [`Self::state_root`].
    ///
    /// Reads the paths to the boxes and any missing sibling labels. On old
    /// stores rebuilding labels may exceed the work bound and return
    /// [`StateError::BoxProofReadLimit`]. The ids of 32 zero bytes and of 32
    /// `0xff` bytes are the ends of the key space and have no proof.
    pub fn prove_boxes(&self, box_ids: &[[u8; 32]]) -> Result<Vec<u8>, StateError> {
        let (_root, proof, nodes_read) = lazy::prove_within(
            self,
            box_ids,
            &Default::default(),
            &Default::default(),
            MAX_BOX_PROOF_READS,
        )?;
        tracing::debug!(boxes = box_ids.len(), nodes_read, "proved boxes");
        Ok(proof)
    }

    /// Test-only uncached oracle taking pre-built change-maps. Byte-identical
    /// to [`Self::candidate_dry_run`] (same `hydrate_prover` +
    /// `apply_change_set_to_prover`); exists only because the public method
    /// takes `&[CheckedTransaction]`, which cannot be forged in unit tests.
    #[cfg(test)]
    pub(crate) fn candidate_dry_run_via_changes_for_test(
        &self,
        to_lookup: &[[u8; 32]],
        to_remove: &super::dry_run::DryRunRemoveMap,
        to_insert: &super::dry_run::DryRunInsertMap,
    ) -> Result<(ADDigest, Vec<u8>, [u8; 32]), StateError> {
        let mut prover = self.hydrate_prover()?;
        let (new_root, proof) = super::dry_run::apply_change_set_to_prover(
            &mut prover,
            to_lookup,
            to_remove,
            to_insert,
        )?;
        Ok((new_root, proof, self.chain_state.best_full_block_id))
    }

    /// Cached variant of [`Self::candidate_dry_run`]: reuses `base` when it
    /// matches this snapshot's committed tip, otherwise full-hydrates and
    /// memoizes the pristine tree once for this tip. Returns
    /// `(new_state_root, raw_ad_proof_bytes, snapshot_tip_id)` **bit-identical**
    /// to the uncached path for the same parent + change-set — the uncached
    /// path is the oracle.
    ///
    /// Cache key is the committed `best_full_block_id` ONLY: any tip change
    /// (advance OR equal-height reorg) misses, then advances a held tree to the
    /// new tip or rehydrates. `state_root` is carried for a `debug_assert`
    /// cross-check, never as a key.
    ///
    /// `disposition` is set to the path taken: [`BaseDisposition::Hit`] when
    /// the tip matched the cached base, [`BaseDisposition::Advanced`] when the
    /// base was advanced from its own tip, [`BaseDisposition::AdvancedFromAncestor`]
    /// when the tip forked off below the base and a retained ancestor was
    /// advanced along the new branch, [`BaseDisposition::RehydratedAfterFailedAdvance`]
    /// when advance was attempted but failed (and full rehydrate ran instead),
    /// or [`BaseDisposition::Rehydrated`] when there was no base to advance
    /// (cold start). If the method returns `Err`, `disposition` is set to the
    /// path taken up to the failure point (e.g. `Rehydrated` if a fresh
    /// hydrate itself fails, `RehydratedAfterFailedAdvance` if the advance
    /// failed and then the hydrate failed, `Hit` if the proof step after a
    /// cache hit failed).
    ///
    /// Poison contract (consensus-critical): each build clones the pristine
    /// `base.tree` (shallow O(1) `Rc` clone) and runs ops on the clone. Ops
    /// copy-on-write structural nodes (their `is_new == false`), so the base's
    /// structure is never mutated — BUT they transiently set `visited` flags on
    /// the *shared* nodes, and only a completed `generate_proof` clears them
    /// (via `pack_tree`'s post-order `mark_visited(false)`). `BatchAVLProver::new`
    /// does not sanitize, so reusing a base whose shared nodes still carry dirty
    /// `visited` bits would emit wrong proof bytes silently. Therefore any error
    /// — or panic — between the first op and proof completion HARD-DROPS the base:
    /// the next call rehydrates a clean one. A success leaves the base reusable.
    pub fn candidate_dry_run_cached(
        &self,
        base: &mut Option<DryRunBase>,
        checked: &[CheckedTransaction],
        disposition: &mut Option<BaseDisposition>,
    ) -> Result<(ADDigest, Vec<u8>, [u8; 32]), StateError> {
        // Clear before the fallible preprocessing below: a `?` here returns
        // before `candidate_dry_run_cached_with_changes` can assign a
        // disposition, and a stale value from a previous build must not survive.
        *disposition = None;
        let (to_remove, to_insert) = StateStore::build_utxo_changes_checked(checked)?;
        let to_lookup = StateStore::build_data_input_lookups_checked(checked);
        self.candidate_dry_run_cached_with_changes(
            base,
            &to_lookup,
            &to_remove,
            &to_insert,
            disposition,
        )
    }

    /// Advance a stale `DryRunBase` to the current committed tip by replaying
    /// stored blocks in place, without a full rehydrate from `AVL_NODES`.
    ///
    /// Walks back from the committed tip — at most [`MAX_ROLL_FORWARD_BLOCKS`]
    /// headers — to the first block a pristine tree is held for: the base's
    /// own tip (the chain simply grew, by one block or a few) or one of its
    /// retained ancestors (the tip forked off below the base: a reorg). It
    /// then replays the `BlockTransactions` of every block on the way back up,
    /// checking each intermediate post-block digest against that block's
    /// header and the final one against `self.state_root()`.
    ///
    /// Returns the advanced base plus the disposition it earned
    /// ([`BaseDisposition::Advanced`] or
    /// [`BaseDisposition::AdvancedFromAncestor`]). Any failure — no held tree
    /// within the window, missing header or section, decode error, prover
    /// error, or digest mismatch — returns `Err`, and the caller falls back to
    /// full rehydrate. Every tree taken from `base`, retained ancestors
    /// included, is dropped on the error path: they share nodes with the tree
    /// being replayed, whose `visited` bits are clean again only after a
    /// completed `generate_proof`.
    fn try_advance_base(
        &self,
        base: DryRunBase,
    ) -> Result<(DryRunBase, BaseDisposition), StateError> {
        let tip = self.best_full_block_id();

        // 1. Walk back from the tip to a block a pristine tree is held for,
        //    collecting the blocks to replay, newest first. `start` is `None`
        //    for the base itself, `Some(i)` for `base.ancestors[i]`.
        let mut path: Vec<([u8; 32], Header)> = Vec::new();
        let mut cursor = tip;
        let start = loop {
            if cursor == base.tip_id {
                break None;
            }
            if let Some(i) = base.ancestors.iter().position(|a| a.tip_id == cursor) {
                break Some(i);
            }
            if path.len() == MAX_ROLL_FORWARD_BLOCKS {
                return Err(StateError::InternalInvariant {
                    what: "try_advance_base: no held base within the roll-forward window",
                });
            }
            let header = self.header(&cursor)?.ok_or(StateError::InternalInvariant {
                what: "try_advance_base: header missing on the walk back from the tip",
            })?;
            let parent = *header.parent_id.as_bytes();
            path.push((cursor, header));
            cursor = parent;
        };

        // 2. Take the starting tree. When the tip forked off below the base,
        //    the base and every ancestor above the fork point are on the
        //    abandoned branch and are dropped; only ancestors of the fork
        //    point stay retained.
        let DryRunBase {
            tip_id,
            state_root,
            tree,
            mut ancestors,
            ..
        } = base;
        let (disposition, mut cur_tip, mut cur_root, mut cur_tree) = match start {
            None => (BaseDisposition::Advanced, tip_id, state_root, tree),
            Some(i) => {
                drop(tree);
                let fork = ancestors
                    .drain(..=i)
                    .next_back()
                    .expect("drained range ends at the matched ancestor");
                (
                    BaseDisposition::AdvancedFromAncestor,
                    fork.tip_id,
                    fork.state_root,
                    fork.tree,
                )
            }
        };

        // 3. Replay each block on the path, oldest first.
        let last = path.len().saturating_sub(1);
        for (step, (block_id, header)) in path.into_iter().rev().enumerate() {
            // Look up and decode the block's stored BlockTransactions section,
            // sanity-checking its header_id linkage.
            let section_id = compute_section_id(
                TYPE_BLOCK_TRANSACTIONS,
                &block_id,
                header.transactions_root.as_bytes(),
            );
            let bytes = self
                .block_section(&section_id)?
                .ok_or(StateError::InternalInvariant {
                what: "try_advance_base: BlockTransactions section not stored for a replayed block",
            })?;
            let bt = read_stored_block_transactions(&bytes)
                .map_err(|e| StateError::Serialization(format!("try_advance_base: {e}")))?;
            if bt.header_id.as_bytes() != &block_id {
                return Err(StateError::InternalInvariant {
                    what: "try_advance_base: decoded BlockTransactions header_id != replayed block",
                });
            }

            // Build the canonical netting change set from the raw
            // transactions, plus the data-input lookup prefix (digest-neutral —
            // the proof is discarded below — but kept so this path runs the
            // identical canonical op stream as every other prover consumer).
            let refs: Vec<&Transaction> = bt.transactions.iter().collect();
            let (to_remove, to_insert) = StateStore::build_utxo_changes_raw(&refs)?;
            let to_lookup: Vec<[u8; 32]> = bt
                .transactions
                .iter()
                .flat_map(|tx| tx.data_inputs.iter().map(|di| *di.box_id.as_bytes()))
                .collect();

            // Keep the pre-block tree: once this block's `generate_proof`
            // completes, its shared nodes are clean again and it is a
            // pristine base for `cur_tip`, the parent of `block_id`.
            let pre_block = cur_tree.clone();

            // Apply the change set via the shared `apply_change_set_to_prover`
            // path (same removes-ascending-then-inserts-ascending order, same
            // generate_proof flag cleanup), taking the post-op tree straight
            // from the prover. Discard the proof bytes — only the post-op
            // digest and tree are needed here.
            let mut prover = batch_avl_prover_from_tree(cur_tree);
            let (digest, _proof) = super::dry_run::apply_change_set_to_prover(
                &mut prover,
                &to_lookup,
                &to_remove,
                &to_insert,
            )?;

            // An intermediate block's post-state must be the root its header
            // commits to (the final block is checked against the committed
            // root below) — so every retained tree is the state it is keyed to.
            if step != last && digest != header.state_root {
                return Err(StateError::DigestMismatch {
                    computed: hex::encode(digest.as_bytes()),
                    expected: hex::encode(header.state_root.as_bytes()),
                });
            }

            ancestors.push_front(AncestorBase {
                tip_id: cur_tip,
                state_root: cur_root,
                tree: pre_block,
            });
            ancestors.truncate(RETAINED_ANCESTORS);
            cur_tree = prover.base.tree;
            cur_tip = block_id;
            cur_root = digest;
        }

        // 4. Mandatory digest check (NOT debug_assert): the advanced digest
        //    must equal the snapshot's committed state_root. Mirrors the live
        //    apply's hard-fail (apply.rs ~541) — wrongness must be
        //    structurally unservable.
        let expected = self.state_root();
        if cur_root != expected {
            return Err(StateError::DigestMismatch {
                computed: hex::encode(cur_root.as_bytes()),
                expected: hex::encode(expected.as_bytes()),
            });
        }
        debug_assert_eq!(cur_tip, tip, "roll-forward ends at the committed tip");

        // 5. `generate_proof` (inside `apply_change_set_to_prover`) clears
        //    `visited` flags on all shared nodes via `pack_tree`'s post-order
        //    `mark_visited(false)`, so the final tree is pristine for reuse as
        //    the new base. `tree_height` is read from the oracle tree's
        //    `height` field, which the AVL ops kept up to date, not recomputed.
        let tree_height = cur_tree.height as u8;
        Ok((
            DryRunBase {
                tip_id: tip,
                state_root: expected,
                tree: cur_tree,
                tree_height,
                ancestors,
            },
            disposition,
        ))
    }

    /// Change-map core of [`Self::candidate_dry_run_cached`]. Split out so the
    /// hard-drop / poison contract can be exercised directly with a change set
    /// (a `CheckedTransaction` is unforgeable outside `ergo-validation`, so the
    /// forced-error test drives a remove-of-a-missing-key here). The public
    /// entry point and the uncached oracle both build the maps via the one
    /// `build_utxo_changes_checked` netting builder, keeping the two paths
    /// structurally parallel.
    ///
    /// `disposition` is filled with the path taken (see
    /// [`CommittedSnapshot::candidate_dry_run_cached`] for the contract).
    pub(crate) fn candidate_dry_run_cached_with_changes(
        &self,
        base: &mut Option<DryRunBase>,
        to_lookup: &[[u8; 32]],
        to_remove: &super::dry_run::DryRunRemoveMap,
        to_insert: &super::dry_run::DryRunInsertMap,
        disposition: &mut Option<BaseDisposition>,
    ) -> Result<(ADDigest, Vec<u8>, [u8; 32]), StateError> {
        // Any error path below returns before setting a disposition; clear the
        // (possibly stale) caller value up front so an error never leaves a
        // disposition from a previous build. Set to `Some(_)` only on success.
        *disposition = None;
        let tip = self.best_full_block_id();

        // Miss or stale tip: attempt to advance a stale base (from its own tip
        // or a retained ancestor) if we have one, otherwise fall back to full
        // rehydrate. Drop the old base slot first so peak memory never holds
        // two graphs simultaneously.
        if base.as_ref().map(|b| b.tip_id) != Some(tip) {
            let old_base = base.take();
            let new_base = match old_base {
                Some(stale) => match self.try_advance_base(stale) {
                    Ok((advanced, how)) => {
                        *disposition = Some(how);
                        advanced
                    }
                    Err(e) => {
                        tracing::debug!(
                            error = ?e,
                            "dry-run base advance failed; falling back to full rehydrate",
                        );
                        *disposition = Some(BaseDisposition::RehydratedAfterFailedAdvance);
                        let (tree, tree_height) = self.hydrate_tree()?;
                        DryRunBase {
                            tip_id: tip,
                            state_root: self.state_root(),
                            tree,
                            tree_height,
                            ancestors: VecDeque::new(),
                        }
                    }
                },
                None => {
                    *disposition = Some(BaseDisposition::Rehydrated);
                    let (tree, tree_height) = self.hydrate_tree()?;
                    DryRunBase {
                        tip_id: tip,
                        state_root: self.state_root(),
                        tree,
                        tree_height,
                        ancestors: VecDeque::new(),
                    }
                }
            };
            *base = Some(new_base);
        } else {
            *disposition = Some(BaseDisposition::Hit);
        }

        // Shallow COW clone of the pristine base. Ops copy `is_new == false`
        // nodes; the base structure is untouched. `visited` bits ARE dirtied on
        // the shared nodes during ops and cleaned by `generate_proof` — so a
        // failure (or panic) before proof completion must poison the base.
        // Done before the guard's mutable borrow takes over the slot.
        let mut prover = {
            let b = base
                .as_ref()
                .expect("base ensured present for this tip just above");
            debug_assert_eq!(
                b.state_root,
                self.state_root(),
                "DryRunBase/snapshot state-root divergence for the same committed tip"
            );
            batch_avl_prover_from_tree(b.tree.clone())
        };

        // Arm the poison guard: if ops/proof unwind (panic) past here, or we
        // return an Err below, the base is dropped before the next caller sees
        // it. Disarmed only on a fully successful build (proof generated ⇒
        // shared `visited` bits clean).
        let mut guard = PoisonGuard { base: Some(base) };
        match super::dry_run::apply_change_set_to_prover(
            &mut prover,
            to_lookup,
            to_remove,
            to_insert,
        ) {
            Ok((new_root, proof)) => {
                // Pre-broadcast self-check (see self_check_candidate_proof).
                // Runs BEFORE the guard is disarmed: a failure means the
                // proof is unservable, and although `generate_proof`
                // completed (shared `visited` bits are clean), dropping the
                // base via the armed guard is the conservative choice — the
                // next build rehydrates from committed state rather than
                // trusting a base that just produced an unverifiable proof.
                super::dry_run::self_check_candidate_proof(
                    &self.state_root(),
                    to_lookup,
                    to_remove,
                    to_insert,
                    &proof,
                    &new_root,
                )?;
                // Success: the just-run `generate_proof` cleaned the shared
                // `visited` bits, so the base stays reusable for the next
                // same-tip build.
                guard.disarm();
                Ok((new_root, proof, tip))
            }
            // Err: guard's `Drop` hard-drops the (possibly dirty) base on the
            // way out of this scope.
            Err(e) => Err(e),
        }
    }
}

/// Which path served a cached dry-run. Surfaced to the mining engine's build
/// log so operators can see base reuse vs advance vs rehydrate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseDisposition {
    /// Tip matched the cached base — no tree work, just a COW clone.
    Hit,
    /// A stale base was advanced from its own tip — the block(s) since then
    /// rolled forward without a full UTXO-graph rehydrate.
    Advanced,
    /// The tip forked off below the cached base (a reorg): a retained
    /// ancestor base at the fork point was advanced along the new branch
    /// instead of rehydrating.
    AdvancedFromAncestor,
    /// No prior base existed; full rehydrate from `AVL_NODES`.
    Rehydrated,
    /// A single-step advance was attempted but failed; fell back to full
    /// rehydrate. The failure reason is logged at `debug` at the fallback
    /// site so operators can investigate chronic occurrences.
    RehydratedAfterFailedAdvance,
}

/// Pristine hydrated AVL base for one committed tip, reused across same-tip
/// candidate builds so full UTXO-graph hydration happens once per block
/// instead of once per build.
///
/// Poison contract: the shared-node `visited` flags are clean ⇔ the last use
/// either completed `generate_proof` or the base was dropped. A build that
/// runs ops without reaching `generate_proof` (error/panic) leaves `visited`
/// bits dirty on the shared graph; reusing such a base would emit silently
/// wrong proofs. [`CommittedSnapshot::candidate_dry_run_cached`] enforces the
/// contract by hard-dropping the base on any such failure.
///
/// `!Send`: the inner `Rc<RefCell<Node>>` graph cannot cross a thread
/// boundary, so the base lives on a single dedicated build thread (one serial
/// consumer — never shared).
///
/// Reorgs: the base also keeps pristine trees for its tip's most recent
/// ancestors (up to `RETAINED_ANCESTORS`), so when the tip forks off below
/// it the next build replays the new branch from the fork point instead of
/// rehydrating the whole UTXO graph. Consecutive trees share every node a
/// block did not touch, so each ancestor costs roughly one block's worth of
/// replaced nodes. Ancestors share nodes with the base tree, so they fall
/// under the same poison contract: whenever the base is dropped, so are they.
pub struct DryRunBase {
    tip_id: [u8; 32],
    /// Debug cross-check only — never part of the cache key.
    state_root: ADDigest,
    tree: OracleTree,
    tree_height: u8,
    /// Pristine trees for the tip's parent, grandparent, … (nearest first).
    ancestors: VecDeque<AncestorBase>,
}

/// How many ancestor trees a [`DryRunBase`] retains: a reorg up to this many
/// blocks deep is replayed from the fork point instead of rehydrated.
const RETAINED_ANCESTORS: usize = 3;

/// Most blocks one advance replays (the new branch after a reorg, or blocks
/// the chain grew by between two builds). Past this a full rehydrate is used.
const MAX_ROLL_FORWARD_BLOCKS: usize = 6;

/// A retained pristine tree for an ancestor of a [`DryRunBase`]'s tip.
struct AncestorBase {
    tip_id: [u8; 32],
    state_root: ADDigest,
    tree: OracleTree,
}

impl DryRunBase {
    /// Committed best-full-block id this base was hydrated for (the cache key).
    pub fn tip_id(&self) -> [u8; 32] {
        self.tip_id
    }

    /// Hydrated tree height (debug/instrumentation; the prover carries its own).
    pub fn tree_height(&self) -> u8 {
        self.tree_height
    }

    /// Identity of the hydrated root node (the `Rc` allocation address). Two
    /// calls returning the same id prove the same memoized base was reused —
    /// i.e. a cache hit did NOT rehydrate. Test-only: it leaks an allocation
    /// address and must never be part of shipped behavior.
    #[cfg(test)]
    fn root_identity(&self) -> Option<usize> {
        self.tree
            .root
            .as_ref()
            .map(|r| std::rc::Rc::as_ptr(r) as usize)
    }
}

/// Drop-guard that hard-drops a [`DryRunBase`] unless explicitly disarmed.
///
/// Armed immediately before the first prover op and disarmed only after a
/// completed `generate_proof`. So whether the dry-run returns `Err` or unwinds
/// on a panic between the first op and proof completion, the (possibly
/// `visited`-dirty) base is set to `None` before any later caller can reuse it.
struct PoisonGuard<'a> {
    base: Option<&'a mut Option<DryRunBase>>,
}

impl PoisonGuard<'_> {
    fn disarm(&mut self) {
        self.base = None;
    }
}

impl Drop for PoisonGuard<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.base.take() {
            *slot = None;
        }
    }
}

impl UtxoView for CommittedSnapshot {
    /// Box resolution for the in-block candidate overlay, walking the
    /// committed AVL+ via [`CommittedSnapshot::lookup_box`] on the held
    /// transaction. Returns `None` for an absent box OR on a read/walk
    /// error: candidate selection then conservatively skips the
    /// unresolvable input, and the submit-time validator re-resolves
    /// against live state and is authoritative — so a transient read error
    /// can only drop a tx from the template, never admit an invalid one.
    /// (Mirrors `StateStore::get_box`, which likewise yields `None` on a
    /// box-bytes decode failure.)
    fn get_box(&self, box_id: &Digest32) -> Option<ErgoBox> {
        let bytes = match self.lookup_box(box_id.as_bytes()) {
            Ok(opt) => opt?,
            Err(e) => {
                // Committed-state corruption or a snapshot-read fault. Candidate
                // selection then skips the unresolvable input (invalid-block
                // safe — the submit-time validator re-resolves against live
                // state and is authoritative), but the fault must NOT be silent
                // at this off-loop box-resolution seam: surface it loudly so an
                // operator sees a degraded template's cause.
                tracing::error!(
                    box_id = %hex::encode(box_id.as_bytes()),
                    error = ?e,
                    "CommittedSnapshot::get_box: committed-state box lookup failed; \
                     treating box as unresolved (candidate input will be skipped)"
                );
                return None;
            }
        };
        // The same reading as `StateStore::get_box`, so a candidate resolves
        // the inputs the validator will.
        ergo_validation::read_state_box(&bytes)
    }
}

impl StateStore {
    /// Open a [`CommittedSnapshot`] over the committed (durable) state —
    /// the single-transaction view the off-loop candidate engine builds
    /// from. Returns `Ok(None)` for a store with no committed state.
    ///
    /// The snapshot reflects the last redb commit, which can trail the
    /// in-memory applied tip by the persist-pipeline queue depth; callers
    /// that need a specific tip compare `best_full_block_id()` against
    /// their expected parent and retry.
    pub fn committed_snapshot(&self) -> Result<Option<CommittedSnapshot>, StateError> {
        CommittedSnapshot::open(&self.db)
    }
}

/// The `count` applied-chain headers ending at the full-block tip, tip-first,
/// with their ids. Follows parent ids through `HEADERS`, so the headers below
/// an installed UTXO snapshot, which have no applied-chain index row, are
/// found too.
fn applied_headers_by_parent(
    headers_table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    tip_id: [u8; 32],
    tip_height: u32,
    count: usize,
) -> Result<Vec<(Header, [u8; 32])>, StateError> {
    let first_height = tip_height + 1 - count as u32;
    let mut current_id = tip_id;
    let mut headers = Vec::with_capacity(count);
    for expected_height in (first_height..=tip_height).rev() {
        let bytes =
            headers_table
                .get(current_id.as_slice())?
                .ok_or_else(|| StateError::DbCorruption {
                    table: "headers",
                    key: hex::encode(current_id),
                    reason: format!("missing ancestor header at h={expected_height}"),
                })?;
        let raw = bytes.value().to_vec();
        let actual_id = *blake2b256(&raw).as_bytes();
        if actual_id != current_id {
            return Err(StateError::DbCorruption {
                table: "headers",
                key: hex::encode(current_id),
                reason: format!("header id does not match bytes at h={expected_height}"),
            });
        }
        let mut reader = VlqReader::new(&raw);
        let header = ergo_ser::header::read_header(&mut reader).map_err(|error| {
            StateError::DbCorruption {
                table: "headers",
                key: hex::encode(current_id),
                reason: format!("header decode at h={expected_height}: {error}"),
            }
        })?;
        if !reader.is_empty() {
            return Err(StateError::DbCorruption {
                table: "headers",
                key: hex::encode(current_id),
                reason: format!("header has trailing bytes at h={expected_height}"),
            });
        }
        if header.height != expected_height {
            return Err(StateError::DbCorruption {
                table: "headers",
                key: hex::encode(current_id),
                reason: format!(
                    "header height {} does not match expected {expected_height}",
                    header.height
                ),
            });
        }
        current_id = *header.parent_id.as_bytes();
        headers.push((header, actual_id));
    }
    Ok(headers)
}

/// The ten applied headers ending at the full-block tip (height at least 10).
pub(super) fn applied_header_window_10(
    headers_table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    tip_id: [u8; 32],
    tip_height: u32,
) -> Result<[Header; 10], StateError> {
    applied_headers_by_parent(headers_table, tip_id, tip_height, 10)?
        .into_iter()
        .map(|(header, _)| header)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| StateError::InternalInvariant {
            what: "applied_header_window_10: built window with size != 10",
        })
}

#[cfg(test)]
mod tests;
