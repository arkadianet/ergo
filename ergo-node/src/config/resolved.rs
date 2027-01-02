//! Resolved configuration: the in-memory shapes the rest of the node
//! consumes once `NodeConfig::load` has translated the TOML + CLI
//! surface. Construction happens in [`super::load`]; this file only
//! holds the struct definitions and the `StateType` helpers that
//! belong to the resolved shape rather than the TOML / load surface.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ergo_chain_spec::ChainSpec;
use ergo_indexer::IndexerConfig;
use ergo_mempool::MempoolConfig;
use ergo_state::CacheBudget;

use super::Network;

// ---- StateType ----

/// Node state backend kind. Mirrors Scala `ergo.node.stateType` and
/// the `state_type` byte of the wire `Mode` peer-feature.
///
/// - `Utxo` (wire byte 0): full UTXO set kept on disk; the canonical
///   backend used by Modes 1–4.
/// - `Digest` (wire byte 1): AD-root + header-window only; the
///   backend Modes 5 (Digest Verifier) and 6 (Headers-only) use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateType {
    Utxo,
    Digest,
}

impl StateType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Utxo => "utxo",
            Self::Digest => "digest",
        }
    }

    /// `state_type` byte advertised in the `Mode` peer-feature.
    /// Matches Scala `ModePeerFeature` exactly.
    pub fn wire_byte(&self) -> u8 {
        match self {
            Self::Utxo => 0,
            Self::Digest => 1,
        }
    }
}

impl std::str::FromStr for StateType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "utxo" => Ok(StateType::Utxo),
            "digest" => Ok(StateType::Digest),
            other => Err(format!(
                "unknown state_type: {other:?}; expected \"utxo\" or \"digest\""
            )),
        }
    }
}

/// Independent redb page-cache budgets. These exclude the AVL arena, dirty
/// nodes, queued jobs and the mining prover; they do not bound process RSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedbCacheBudgets {
    pub state: CacheBudget,
    pub indexer: CacheBudget,
    pub peers: usize,
}

impl Default for RedbCacheBudgets {
    fn default() -> Self {
        Self {
            state: CacheBudget::STATE,
            indexer: CacheBudget::INDEXER,
            // More than the 5,000 addresses of a full address book need.
            peers: 16 * 1024 * 1024,
        }
    }
}

// ---- NodeConfig ----

#[derive(Debug)]
pub struct NodeConfig {
    /// Apply re-emission validation rules. Defaults off; mining enables it.
    pub check_reemission_rules: bool,
    pub network: Network,
    /// Shared chain specification. Constructed once via
    /// [`ChainSpec::for_network`] and cloned into long-lived services.
    /// The intent is for consumers to read narrow views
    /// (`&DifficultyParams`, `&VotingParams`, …) from this field;
    /// it currently sits alongside the existing per-field state and
    /// is mostly unused until that migration completes.
    pub chain_spec: Arc<ChainSpec>,
    pub data_dir: PathBuf,
    pub known_peers: Vec<SocketAddr>,
    pub peer_limits: ergo_p2p::peer_manager::PeerLimits,
    /// `[peers] allow_local` — whether local-network addresses may be
    /// learned by gossip, dialed, and gossiped onward. Default `false`,
    /// matching Scala `scorex.network.allowLocal`. Configured
    /// `known_peers` bypass it (they are seed-origin and always
    /// dialable); this governs only *learned* addresses.
    pub allow_local: bool,
    /// Offer Zstd v1 for bulk block replies on new connections.
    pub block_compression: bool,
    /// Offer tagged block-section requests and per-item declines.
    pub section_declines: bool,
    /// Exchange advisory per-type history ranges on new connections.
    pub history_ranges: bool,
    /// Fetch and serve bounded pages of consecutive headers after a validated tip.
    pub header_ranges: bool,
    /// Serve bounded UTXO and transaction proofs on negotiated connections.
    pub proofs: bool,
    /// Exchange addresses for IPv4, IPv6, Tor v3, I2P and Reticulum.
    pub addr_v2: bool,
    /// Operator-approved public overlay destinations, separate from TCP seeds.
    pub addr_v2_announce: Vec<ergo_p2p::extensions::PeerAddress>,
    /// Use nonce-matched Ping and Pong for RTT and dead socket detection.
    pub keepalive: bool,
    /// Share advisory transaction relay floors in nanoERG per 1024 bytes.
    pub fee_filter: bool,
    /// Request and serve one-round-trip batches of public mempool transactions.
    pub mempool_sync: bool,
    /// Address to bind our inbound TCP listener on. `None` → outbound
    /// only (no inbound listener spawned). When present, the node
    /// accepts inbound peers up to `peer_limits.max_inbound()`.
    pub bind_addr: Option<SocketAddr>,
    /// Address to advertise in the handshake / `Peers` gossip so other
    /// peers can find and dial us. `None` → handshake omits the
    /// declared address (anonymous, not gossipable). Independent of
    /// `bind_addr`: a NAT'd node may bind to its private LAN IP but
    /// declare a forwarded public IP.
    pub declared_addr: Option<SocketAddr>,
    /// Agent name announced in the handshake and shown by the API: what the
    /// operator set, or `ergo-rust` with the release of this binary.
    pub agent_name: String,
    pub node_name: String,
    /// Configured pruning suffix. The handshake advertises this value
    /// unless UTXO bootstrap is enabled.
    /// `-1` = full archive (default); `N > 0` = Mode 3 pruned suffix,
    /// where load rejects any `N` below the configurable floor
    /// (`keep_versions + SAFETY_MARGIN`); `0` is reserved for the
    /// canonical Mode 6 headers-only combo. Mirrors Scala
    /// `ergo.node.blocksToKeep`.
    pub blocks_to_keep: i32,
    /// `[node] keep_versions` — undo-retention window (max serviceable
    /// reorg depth), Scala `keepVersions` parity. Always >= 1 (load
    /// rejects 0). Wired into BOTH the state store and the indexer store
    /// at boot so the indexer can follow any reorg the state performs.
    pub keep_versions: u32,
    /// `[node] ad_proofs_suffix_length` — how many blocks behind the best
    /// header keep their AD proof on a UTXO node; `None` (`-1`) keeps none.
    /// Ignored in digest mode, where blocks are applied from the proofs.
    pub ad_proofs_suffix_length: Option<u32>,
    /// Whether stored AD proofs that leave the suffix are removed: only when
    /// `ad_proofs_suffix_length` is set in the config file.
    pub remove_expired_ad_proofs: bool,
    /// State backend kind. Default `Utxo`. `Digest` selects the
    /// AD-proof-driven backend (Modes 5/6 of the roadmap).
    pub state_type: StateType,
    /// When `false`, the node syncs headers only and skips
    /// block-section download and tx validation (Mode 6). Default
    /// `true`. R1 (per Scala `ErgoSettingsReader.consistentSettings`)
    /// requires `state_type = Digest` when this is `false`.
    pub verify_transactions: bool,
    /// Request UTXO snapshot bootstrap (Mode 2). Default `false`.
    /// The handshake advertises `-2` for this setting even before
    /// installation. The state store records actual installation separately.
    pub utxo_bootstrap: bool,
    /// Operator intent: when `true`, download a PoPoW proof at
    /// startup and bootstrap headers from it. Distinct from the
    /// runtime "proof applied" flag — the wire `nipopow = Some(1)`
    /// is set only after the proof has been validated and applied.
    /// Default `false`.
    pub nipopow_bootstrap: bool,
    /// Number of valid NiPoPoW proofs required for quorum before
    /// the apply path runs. Scala parity:
    /// `mainnet.conf::p2p_nipopows = 2`. Mirrored from
    /// `[node.nipopow] p2p_nipopows` TOML override.
    pub p2p_nipopows: u32,
    pub ibd_flush_interval: u32,
    /// Download window size in blocks (Sync-S3 default 384).
    pub download_window: usize,
    /// Global SyncInfo broadcast cadence while in IBD.
    /// Default [`ergo_p2p::sync::DEFAULT_SYNC_INTERVAL`] (5 s).
    pub sync_interval: std::time::Duration,
    /// Global SyncInfo broadcast cadence once stable (headers caught up).
    /// Default [`ergo_p2p::sync::DEFAULT_SYNC_INTERVAL_STABLE`] (15 s).
    pub sync_interval_stable: std::time::Duration,
    /// AVL arena clean-node LRU budget (separate from redb caches), in bytes. None → use store default.
    pub cache_bytes: Option<usize>,
    pub redb_cache_budgets: RedbCacheBudgets,
    /// Upgrade legacy file-format databases before opening any node storage.
    pub auto_upgrade_legacy: bool,
    /// Retain stale derived indexer data during automatic upgrades (default false).
    pub auto_upgrade_keep_stale_indexer: bool,
    /// Script-validation checkpoint: blocks at or below this height skip
    /// per-input ErgoScript evaluation. `None` → fully validate every block.
    /// `Some((h, id))` → skip below `h`, assert observed header_id at `h`
    /// matches `id` (mismatch = hard error).
    pub script_validation_checkpoint: Option<(u32, [u8; 32])>,
    /// Header-level checkpoint (Scala `ergo.node.checkpoint`, enforced by
    /// `HeadersProcessor.checkpointCondition`): the header at exactly
    /// `height` MUST have id `block_id` or the header is invalid and its
    /// sender is penalised. `None` (the default, matching Scala's
    /// `checkpoint = null`) disables the anchor. It skips no validation —
    /// headers below the height are processed exactly as without it.
    /// Sourced from `[chain] checkpoint`; there is deliberately no network
    /// default, so an anchored node is always an operator decision.
    pub header_checkpoint: Option<ergo_sync::header_proc::HeaderCheckpoint>,
    /// Genesis header id (32 bytes) used for ordinary header validation and
    /// NiPoPoW R5 enforcement. `Some(id)` → a height-1 header whose id does
    /// not match is rejected. `None` → open verification (development only).
    /// Resolved from `[chain] genesis_id` config override or the network's
    /// baked-in default; an explicit empty string in TOML disables the check.
    pub genesis_id: Option<[u8; 32]>,
    /// Operator HTTP API bind address. `None` disables the API server.
    /// Default: `127.0.0.1:9099`.
    pub api_bind: Option<SocketAddr>,
    /// Public HTTP(S) origin for the handshake and `/info`, if configured.
    pub api_public_url: Option<super::PublicRestUrl>,
    /// Optional local IP databases and background reverse DNS for peer details.
    pub peer_details: crate::peer_details::PeerLookupConfig,
    /// `[api.security].api_key_hash` — lowercase Base16 (hex) of the
    /// Blake2b-256 of the operator's secret API key. Optional: absence
    /// keeps public routes available and privileged routes closed.
    /// Validated at load: 64 chars, lowercase hex only. Used by
    /// `ergo_api::auth::ApiSecurity` to gate `/wallet/*` and
    /// `/node/shutdown`.
    pub api_key_hash: Option<String>,
    /// Explicit Scala-compatible access for the four legacy mining routes.
    /// Supplied-transaction candidates and all v1 routes remain authenticated.
    pub allow_unauthenticated_legacy_mining: bool,
    pub api_scoped_keys: Vec<ergo_api::auth::ScopedCredentialConfig>,
    pub api_limits: ergo_api::operator_control::ApiLimits,
    pub api_readiness: ergo_api::operator_control::ProbePolicy,
    /// `[api] allowed_hosts` — extra `Host` header values the DNS-
    /// rebinding guard accepts, beyond `localhost` / `127.0.0.1` /
    /// `::1` / the literal bind address (which are always allowed on a
    /// loopback bind). Empty by default. On a non-loopback bind, the
    /// guard only activates when this is non-empty — see
    /// `ergo_api::host_guard` for the full enforcement rule. Each entry
    /// may include a port (`"example.com:9099"`) to pin it, or omit one
    /// to match any port.
    pub api_allowed_hosts: Vec<String>,
    /// `[api] local_reverse_proxy` — withdraw loopback trust when a reverse
    /// proxy terminates on loopback. Default `false`.
    pub api_local_reverse_proxy: bool,
    /// `[api] local_reverse_proxy_compat_budget` — charge the clients of that
    /// proxy, together, for the Scala-compatible routes. Default `false`.
    pub api_proxy_compat_budget: bool,
    /// Keys of the config file that no setting reads, for a startup warning.
    pub unknown_keys: Vec<String>,
    /// `[api.http]` — connection deadlines and caps of the API listener.
    pub api_http: ergo_api::HttpLimits,
    /// HTTP work and response budgets; `[api]` sets those of `/blockchain`.
    pub api_resource_limits: ergo_api::resource_limits::ApiResourceLimits,
    /// Native script authentication and execution cost policy.
    pub api_script: ergo_api::v1::ScriptConfig,
    /// `[api] max_blocks_per_request` / `max_blocks_response_bytes`.
    pub api_block_batch: ergo_api::batch_ids::BlockBatchLimits,
    /// Devnet-only POST /blocks opt-in; defaults to false.
    pub allow_direct_block_submit: bool,
    /// Private devnet genesis cost cap; validated at configuration load.
    pub devnet_max_block_cost: Option<u32>,
    /// Resolved mempool configuration. All fields populated from `[mempool]`
    /// section + CLI overrides. Defaults match `MempoolConfig::default()`
    /// except `reject_storage_rent_txs`, which defaults to true on mainnet.
    pub mempool_config: MempoolConfig,
    /// Mempool sort policy string: "cost" | "size" | "min". Validated at
    /// load time — `from_config(sort_policy)` will always succeed.
    pub mempool_sort_policy: String,
    /// `[shadow]` — shadow validation vs a Scala reference node (operator
    /// workload §D). Off by default; when enabled, boot spawns the watch
    /// task and the divergence surfaces (status/metrics/event) go live.
    pub shadow_config: crate::node::ShadowConfig,
    /// Resolved indexer configuration. The default base name
    /// `indexer.redb` selects `indexer.redb.files/`. When disabled
    /// (the default), the node skips the worker and the `/blockchain/*`
    /// router.
    pub indexer_config: IndexerConfig,
    /// `[mining]` TOML section: external-miner subsystem. Defaults to
    /// disabled. CLI overrides: `--mining-enabled`,
    /// `--mining-public-key`. Validated at startup before the mining
    /// task is spawned so a misconfigured node refuses to start.
    pub mining_config: ergo_mining::MiningConfig,
    /// `[voting.targets]` resolved to votable parameter ids (`u8` — the vote
    /// *encoding* in the header triple is signed `±id`, but the id itself is
    /// unsigned) → operator target values. Empty ⇒ the node mines with neutral
    /// votes. Each entry's name was validated against the votable set at
    /// config load; threaded into the `MiningHandle` at boot so the candidate
    /// builder casts at most `ParamVotesCount` (2) votes per block toward
    /// these targets. Non-empty only when `[mining] enabled = true`.
    pub voting_targets: std::collections::BTreeMap<u8, i64>,
    /// `[wallet] daemon_address`: where the wallet daemon serves, returned by
    /// the node's wallet routes (`410 wallet_moved`). The node hosts no wallet.
    pub wallet_daemon_address: String,
    /// Step C — when `true`, the per-peer SyncInfo dispatch swaps
    /// our recent-header-tail `lastHeaderIds` for a single anchor ID
    /// drawn from the REST-built `AnchorMap` whenever the peer is
    /// REST-capable and an unassigned anchor above our tip is
    /// available. Default `false` — same opt-in surface as
    /// `[indexer] enabled`.
    pub enable_anchor_scheduler: bool,
    /// Resolved logging configuration. `default_level` always set;
    /// `file` is `Some(_)` only when `[logging.file]` is configured.
    pub logging: LoggingConfig,
}

/// Resolved tracing subscriber configuration. Built from
/// `[logging]` TOML at config-load time and consumed by
/// `crate::main` to wire the subscriber.
#[derive(Debug, Clone)]
pub struct LoggingConfig {
    /// Default RUST_LOG filter when the env var is unset.
    pub default_level: String,
    /// On-wire format. Validated at load time; main.rs branches on it.
    pub format: LoggingFormat,
    /// Per-module level overrides (see `[logging.modules]`).
    pub modules: std::collections::BTreeMap<String, String>,
    /// Optional rolling-file output. `None` = stderr only.
    pub file: Option<LoggingFileConfig>,
}

impl LoggingConfig {
    /// Build the EnvFilter directive string: `default_level` plus one
    /// `target=level` pair per `[logging.modules]` entry. Used whenever
    /// `RUST_LOG` is unset; `RUST_LOG` always wins when present.
    pub fn env_filter_directive(&self) -> String {
        let mut d = String::with_capacity(64);
        d.push_str(self.default_level.as_str());
        for (target, level) in &self.modules {
            d.push(',');
            d.push_str(target);
            d.push('=');
            d.push_str(level);
        }
        d
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoggingFormat {
    /// Line-oriented human-readable output (the default).
    Text,
    /// One JSON object per event — the shape log aggregators expect
    /// (Loki, Datadog, Splunk, journald with `LogTarget=journal`).
    Json,
}

#[derive(Debug, Clone)]
pub struct LoggingFileConfig {
    /// Absolute directory for rotated log files.
    pub dir: PathBuf,
    /// File-name prefix.
    pub prefix: String,
    /// Rotation cadence: "minutely" | "hourly" | "daily" | "never".
    /// Validated at load time; main.rs maps it to
    /// `tracing_appender::rolling::Rotation`.
    pub rotation: String,
    /// Number of rotated files retained.
    pub max_files: usize,
    /// Event format for this sink. Default Json (machine archive);
    /// Text remains available for tail-friendly files.
    pub format: LoggingFormat,
}
