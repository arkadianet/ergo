//! Shared types for the mempool crate.
//!
//! Consolidates config, actions, sources, and state-change
//! notification shapes. Pool-internal types live in `pool.rs`.

use std::net::SocketAddr;
use std::sync::Arc;

use ergo_primitives::digest::Digest32;

/// Transaction identifier. Alias of `Digest32` for clarity at call sites.
pub type TxId = Digest32;

/// Peer identifier. Matches `ergo-p2p::peer::PeerId` (socket address)
/// without a dependency on that crate — the orchestrator wires them.
pub type PeerId = SocketAddr;

/// Origin of an incoming transaction. Determines penalty routing and
/// whether per-peer budgets apply at admission time.
#[derive(Debug, Clone)]
pub enum TxSource {
    Peer(PeerId),
    Api,
    /// Same wire paths as `Api` (`POST /transactions*`,
    /// `/api/v1/mempool/{submit,check}`) but received while the `[api]`
    /// listener is bound non-loopback. The `api_key` gate never covers
    /// submission routes (they are unauthenticated by design — see
    /// `docs/configuration.md`), so on a public bind ANY caller on the
    /// network can reach this path indistinguishably from the operator's
    /// own tooling. Maps to `BudgetSource::PublicApi` instead of
    /// `BudgetSource::Local`, so this traffic contends for the shared
    /// global pool exactly like `Peer` traffic and can never touch
    /// `local_reserved` — closing the flood-the-reserve hole a bare
    /// `Api` classification would otherwise leave open once an operator
    /// opts into `public_bind = true`.
    PublicApi,
    Wallet,
    DemotedFromBlock,
}

impl TxSource {
    pub fn is_peer(&self) -> bool {
        matches!(self, TxSource::Peer(_))
    }

    pub fn peer(&self) -> Option<PeerId> {
        match self {
            TxSource::Peer(p) => Some(*p),
            _ => None,
        }
    }

    /// Which cost-budget pool this source draws on. `Api` and `Wallet` are
    /// the operator's own trusted work and draw on the LOCAL reserve;
    /// `DemotedFromBlock` is our own rollback drain — budget-exempt at
    /// every site that charges (`admission::check_capturing_held` and
    /// `Mempool::validate_package_child`), so its mapping here is never
    /// consulted. `PublicApi` is untrusted (indistinguishable from
    /// arbitrary internet traffic once `public_bind = true`) and maps to
    /// the shared pool exactly like `Peer`, never the reserve.
    pub fn budget_source(&self) -> crate::budget::BudgetSource {
        match self {
            TxSource::Peer(p) => crate::budget::BudgetSource::Peer(*p),
            TxSource::PublicApi => crate::budget::BudgetSource::PublicApi,
            TxSource::Api | TxSource::Wallet | TxSource::DemotedFromBlock => {
                crate::budget::BudgetSource::Local
            }
        }
    }
}

/// Actions emitted by mempool entry points. The node event loop consumes
/// `Vec<MempoolAction>` and routes to the P2P / metrics layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolAction {
    /// Advertise this tx to peers. `except` is the source peer (if any),
    /// which already has the tx.
    BroadcastInv { tx_id: TxId, except: Option<PeerId> },
    /// Stop advertising — these txs were replaced, evicted, or confirmed.
    RevokeBroadcast { tx_ids: Vec<TxId> },
    /// Apply a peer penalty.
    Penalize { peer: PeerId, kind: PenaltyKind },
    /// Non-blocking log/metric event.
    Observe { event: ObservedEvent },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenaltyKind {
    Misbehavior,
    NonDelivery,
    Spam,
}

/// Observational events the mempool emits for metrics and logging.
/// Consumers treat these as best-effort, never consensus-relevant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedEvent {
    Admitted {
        tx_id: TxId,
        weight: u64,
        fee: u64,
        size: u32,
    },
    DroppedBelowMinFee {
        tx_id: TxId,
        fee: u64,
    },
    DroppedIbdGated,
    DroppedDuplicate {
        tx_id: TxId,
    },
    DroppedKnownInvalid {
        tx_id: TxId,
    },
    DroppedUnresolvedInput {
        tx_id: TxId,
    },
    DroppedDoubleSpendLoser {
        tx_id: TxId,
    },
    DroppedPoolFull {
        tx_id: TxId,
    },
    DroppedBudgetExhausted {
        tx_id: TxId,
        global: bool,
    },
    Evicted {
        tx_ids: Vec<TxId>,
        reason: EvictionReason,
    },
    /// Emitted once per directly-replaced loser when a heavier candidate
    /// wins a double-spend conflict in `admission::commit`. Carries both
    /// winner and loser weights so consumers can compute the weight
    /// delta without re-reading pool state.
    Replaced {
        loser_id: TxId,
        winner_id: TxId,
        weight_loser: u64,
        weight_winner: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionReason {
    DoubleSpendWinner,
    LowWeight,
    ByteBudget,
    Confirmed,
    InputConflict,
    /// Deferred descendant removal after its pooled ancestor was evicted.
    /// This is a dependency decision, without a verdict on the child's scripts.
    DependencyRemoved,
    /// Evicted by the proactive tip-revalidation pass: the tx (or a cascade
    /// descendant of one) is no longer valid at the new tip.
    TipInvalid,
    /// Failed validation in this node's block candidates at several heights,
    /// although it passes under the mempool's predicted context (for example a
    /// script that reads the miner key, timestamp or votes).
    CandidateInvalid,
}

/// Pointer to a committed-state tip. Carried by the notifier so
/// `StateStore::tx_diff_since` can compute the diff across reorgs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TipPointer {
    pub height: u32,
    pub header_id: Digest32,
}

/// A tx that entered the committed chain since the previous tip. Carries
/// the spent inputs so the mempool can evict conflicting pool txs even
/// when the applied tx itself is not in the pool.
#[derive(Debug, Clone)]
pub struct AppliedTx {
    pub tx_id: TxId,
    pub spent_inputs: Vec<Digest32>,
}

/// A tx demoted from a rolled-back block. Carries canonical bytes so
/// relay + revalidation can reuse them without re-serializing.
#[derive(Debug, Clone)]
pub struct DemotedTx {
    pub tx_id: TxId,
    pub bytes: Arc<[u8]>,
}

/// Result of `StateStore::tx_diff_since`.
#[derive(Debug, Clone)]
pub struct TxDiff {
    pub new_tip: TipPointer,
    pub applied: Vec<AppliedTx>,
    pub demoted: Vec<DemotedTx>,
    /// Union of `applied[*].spent_inputs` for O(1) conflict checks.
    pub applied_spent_inputs: std::collections::HashSet<Digest32>,
}

// ── Conversions from state-crate types ───────────────────────────
// ergo-state uses [u8; 32] / Vec<u8> to match redb conventions; the
// mempool uses Digest32 / Arc<[u8]>. These cheap bridges let the node
// orchestrator hand a state diff straight to `Mempool::on_tip_change`.
// `TxDiffError` flows through directly from `ergo_state::diff` — see
// the re-export in `lib.rs`; the in-node consumers
// (`ergo-node/src/notifier.rs`, `ergo-node/src/node/mod.rs`) pattern-
// match on the state-crate variants without conversion.

impl From<ergo_state::diff::TipPointer> for TipPointer {
    fn from(t: ergo_state::diff::TipPointer) -> Self {
        Self {
            height: t.height,
            header_id: Digest32::from_bytes(t.header_id),
        }
    }
}

impl From<ergo_state::diff::AppliedTx> for AppliedTx {
    fn from(a: ergo_state::diff::AppliedTx) -> Self {
        Self {
            tx_id: Digest32::from_bytes(a.tx_id),
            spent_inputs: a
                .spent_inputs
                .into_iter()
                .map(Digest32::from_bytes)
                .collect(),
        }
    }
}

impl From<ergo_state::diff::DemotedTx> for DemotedTx {
    fn from(d: ergo_state::diff::DemotedTx) -> Self {
        Self {
            tx_id: Digest32::from_bytes(d.tx_id),
            bytes: d.bytes.into(),
        }
    }
}

impl From<ergo_state::diff::TxDiff> for TxDiff {
    fn from(d: ergo_state::diff::TxDiff) -> Self {
        Self {
            new_tip: d.new_tip.into(),
            applied: d.applied.into_iter().map(Into::into).collect(),
            demoted: d.demoted.into_iter().map(Into::into).collect(),
            applied_spent_inputs: d
                .applied_spent_inputs
                .into_iter()
                .map(Digest32::from_bytes)
                .collect(),
        }
    }
}

/// Mempool configuration. All fields are populated from the `[mempool]`
/// TOML section plus CLI overrides; defaults below are the production
/// values.
#[derive(Debug, Clone)]
pub struct MempoolConfig {
    pub enabled: bool,
    /// Admission policy only: reject empty-proof inputs carrying extension variable 127.
    /// Node configuration enables this by default on mainnet; blocks remain unaffected.
    pub reject_storage_rent_txs: bool,
    pub max_pool_size: usize,
    pub max_pool_bytes: usize,
    pub min_relay_fee_nano_erg: u64,
    pub max_tx_size_bytes: usize,
    pub max_tx_cost: u64,
    pub invalidation_cache_size: usize,
    pub invalidation_ttl_seconds: u64,
    pub ibd_gate_block_lag: u32,
    pub notifier_poll_ms: u64,
    pub revalidation_per_tick: usize,
    pub revalidation_max_depth: usize,
    /// Max ancestors a family-weight (CPFP) walk visits before bailing.
    /// Mirrors Scala `OrderedTxPool.MaxParentScanDepth`; also caps the
    /// downward cascade in `remove_with_descendants`.
    pub max_family_depth: usize,
    /// Rust-only safety cap on total re-keys per family-weight walk (no
    /// Scala counterpart — Scala bounds only by depth and time). Guards
    /// against pathological diamond fan-out, which has no global visited-set.
    pub max_family_ops: usize,
    /// Wall-clock budget (ms) for a single family-weight walk before it
    /// bails. Mirrors Scala `OrderedTxPool.MaxParentScanTime`.
    pub max_family_update_ms: u64,
    /// Per-pass budget for the proactive tip-revalidation (recheck-and-evict)
    /// pass, as a MULTIPLIER applied to the live `max_block_cost` at recheck
    /// time (cap = `mempool_cleanup_cost_mult × params.max_block_cost`). Bounds
    /// the pass on the single-threaded action loop; over-budget txs are deferred
    /// to later blocks (oldest-`last_checked_at` first). Functional/end-result
    /// parity with Scala `CleanupWorker`, not its 30s actor throttle.
    pub mempool_cleanup_cost_mult: u64,
    /// How many SURVIVING unconfirmed txs to re-advertise (Inv) on each
    /// tip-change recheck pass — the re-broadcast half of Scala
    /// `MempoolAuditor.rebroadcastTransactions` (`rebroadcastCount`,
    /// `application.conf` default 3). Gossip is lossy: a tx is otherwise
    /// Inv-advertised only once at admission, so peers that missed it never
    /// learn of it. Selection rotates oldest-`last_checked_at` first (Scala
    /// uses random selection; the rotation is functionally equivalent for
    /// load-spreading and is deterministic/testable). 0 disables re-broadcast.
    pub rebroadcast_count: usize,
    /// Per-block validation-cost budget shared by remote traffic and local
    /// work beyond `local_reserved_cost_budget`. Local work consumes its
    /// reserve first; overflow consumes this shared budget and reduces the
    /// capacity available to remote traffic.
    pub global_cost_budget: u64,
    /// Per-block validation-cost budget a single peer may spend.
    pub per_peer_cost_budget: u64,
    /// Per-block validation-cost headroom reserved for NODE-LOCAL submissions
    /// (`TxSource::Api` / `TxSource::Wallet`), on top of `global_cost_budget`.
    /// Peers cannot reach it, so a peer flooding the node to its global cap
    /// cannot also starve the operator's own `POST /transactions`. `0` restores
    /// the single shared pool (peer traffic can then block local submissions).
    /// The default is one `max_tx_cost`, i.e. at least one maximum-cost local
    /// transaction always gets validated per block. `TxSource::PublicApi`
    /// (an unauthenticated submission on a non-loopback `[api] bind` — see
    /// `ergo-node/src/node/admission.rs::api_tx_source`) is NOT node-local
    /// for this purpose: it never draws on this reserve, only on
    /// `global_cost_budget` alongside peer traffic.
    pub local_reserved_cost_budget: u64,
    pub unresolved_cache_size: usize,
    pub unresolved_cache_ttl_seconds: u64,

    // ── Staging pool (package admission) ──────────────────────────────
    /// Master switch for the orphan/held staging pool + package admission.
    /// When `false`, admission behaves exactly as before staging existed.
    pub staging_enabled: bool,
    /// Max staged entries (orphan + held combined). Memory bound.
    pub staging_max_count: usize,
    /// Max total staged tx bytes (orphan + held combined). Memory bound.
    pub staging_max_bytes: usize,
    /// Per-peer staged-entry count allotment. Flood fairness.
    pub staging_max_count_per_peer: usize,
    /// Per-peer staged bytes allotment. Flood fairness.
    pub staging_max_bytes_per_peer: usize,
    /// Fan-out cap: max staged txs waiting on a single box (cascade-bomb
    /// bound).
    pub staging_max_waiters_per_input: usize,
    /// Max full-revalidation attempts for one staged tx before it is
    /// dropped. CPU bound per tx.
    pub staging_max_reevals: u16,
    /// Max transactions in one assembled package (walk bound).
    pub staging_max_package_txs: usize,
    /// Max aggregate validation cost of one package (re-eval bound). A package
    /// whose `Σcost` exceeds this is rejected. Defaults to roughly one block's
    /// cost budget (design §4.3).
    pub staging_max_package_cost: u64,
    /// Wall-clock TTL (seconds) for a staged tx.
    pub staging_ttl_seconds: u64,
    /// Block-count horizon: a staged tx is dropped once the tip has
    /// advanced this many blocks past its staging height. Primary
    /// "still relevant" bound (Ergo has no protocol tx-validity window).
    pub staging_max_blocks: u32,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            reject_storage_rent_txs: false,
            max_pool_size: 1000,
            max_pool_bytes: 64 * 1024 * 1024,
            min_relay_fee_nano_erg: 1_000_000,
            max_tx_size_bytes: 98_304,
            max_tx_cost: 4_900_000, // mainnet.conf overrides application.conf default of 1_000_000
            // Scala parity: `application.conf` `invalidModifiersCacheSize = 10000`
            // and `invalidModifiersCacheExpiration = 4h` (the mempool section,
            // lines 147/150), the sizing of `OrderedTxPool.invalidatedTxIds`.
            invalidation_cache_size: 10_000,
            invalidation_ttl_seconds: 14_400,
            ibd_gate_block_lag: 10,
            notifier_poll_ms: 250,
            revalidation_per_tick: 100,
            revalidation_max_depth: 10_000,
            max_family_depth: 500,
            max_family_ops: 10_000,
            max_family_update_ms: 500,
            mempool_cleanup_cost_mult: 6,
            rebroadcast_count: 3, // Scala application.conf default
            global_cost_budget: 12_000_000,
            per_peer_cost_budget: 10_000_000,
            local_reserved_cost_budget: 4_900_000, // one max_tx_cost
            unresolved_cache_size: 4_096,
            unresolved_cache_ttl_seconds: 60,
            // Staging pool — human-confirmed bounds. OPT-IN: the orphan/held
            // staging + package-admission path defaults OFF until it is proven
            // in the wild; when disabled, admission behaves exactly as it did
            // before staging existed.
            staging_enabled: false,
            staging_max_count: 2_048,
            staging_max_bytes: 8 * 1024 * 1024,
            staging_max_count_per_peer: 128,
            staging_max_bytes_per_peer: 1024 * 1024,
            staging_max_waiters_per_input: 64,
            staging_max_reevals: 4,
            staging_max_package_txs: 24,
            staging_max_package_cost: 8_000_000, // ≈ mainnet max_block_cost

            staging_ttl_seconds: 300,
            staging_max_blocks: 4,
        }
    }
}

impl MempoolConfig {
    /// Project the staging-related config fields into [`crate::staging::StagingCaps`].
    pub fn staging_caps(&self) -> crate::staging::StagingCaps {
        crate::staging::StagingCaps {
            max_count: self.staging_max_count,
            max_bytes: self.staging_max_bytes,
            max_count_per_peer: self.staging_max_count_per_peer,
            max_bytes_per_peer: self.staging_max_bytes_per_peer,
            max_waiters_per_input: self.staging_max_waiters_per_input,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::BudgetSource;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // ----- helpers -----

    fn peer_addr() -> PeerId {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9030)
    }

    // ----- happy path -----

    #[test]
    fn budget_source_trusted_sources_map_to_local() {
        for source in [TxSource::Api, TxSource::Wallet, TxSource::DemotedFromBlock] {
            assert_eq!(
                source.budget_source(),
                BudgetSource::Local,
                "{source:?} must draw on the local reserve",
            );
        }
    }

    #[test]
    fn budget_source_public_api_maps_to_public_api_bucket() {
        // The security-critical mapping: an unauthenticated public-bind
        // submission must NOT be classified as `Local` — that would let it
        // exhaust `local_reserved_cost_budget` and starve the operator's
        // own wallet submissions.
        assert_eq!(TxSource::PublicApi.budget_source(), BudgetSource::PublicApi);
        assert_ne!(TxSource::PublicApi.budget_source(), BudgetSource::Local);
    }

    #[test]
    fn budget_source_peer_maps_to_its_own_peer_bucket() {
        assert_eq!(
            TxSource::Peer(peer_addr()).budget_source(),
            BudgetSource::Peer(peer_addr())
        );
    }

    // ----- error paths -----

    #[test]
    fn public_api_is_not_reported_as_a_peer() {
        // `is_peer`/`peer()` gate P2P-only bookkeeping (penalty routing);
        // `PublicApi` has no socket-level peer identity to penalize.
        let source = TxSource::PublicApi;
        assert!(!source.is_peer());
        assert_eq!(source.peer(), None);
    }
}
