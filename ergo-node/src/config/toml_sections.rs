//! `[section]` structs deserialized from `ergo-node.toml`. Held privately
//! inside `config::load`, then translated into [`super::NodeConfig`] +
//! its resolved sub-types. Defaults live next to the field that the
//! resolver fills from. Unknown keys are refused where a section has
//! `#[serde(deny_unknown_fields)]`; the others ignore them, and
//! `config::load` collects their names for a startup warning.

use std::time::Duration;

use super::profile::{ExplicitSettings, OperatorProfile};

// ---- TOML config ----

/// The whole config file. Unknown top-level keys and sections are reported and
/// ignored, not refused: a config that started an earlier release still starts.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default)]
pub(super) struct TomlConfig {
    /// Field presence for profile defaults in shared types that deserialize
    /// omitted flags as `false`. Filled by `load::parse`.
    #[serde(skip)]
    pub(super) explicit: ExplicitSettings,
    pub(super) network: Option<String>,
    pub(super) data_dir: Option<String>,
    pub(super) node: TomlNode,
    pub(super) peers: TomlPeers,
    pub(super) sync: TomlSync,
    pub(super) store: TomlStore,
    pub(super) chain: TomlChain,
    pub(super) api: TomlApi,
    pub(super) mempool: TomlMempool,
    pub(super) indexer: TomlIndexer,
    pub(super) logging: TomlLogging,
    pub(super) wallet: TomlWallet,
    #[serde(default)]
    pub(super) mining: ergo_mining::MiningConfig,
    pub(super) voting: TomlVoting,
    pub(super) shadow: TomlShadow,
}

/// `[shadow]` TOML section: shadow validation — live cross-check against a
/// Scala reference node (operator workload §D). Off by default, always
/// opt-in; observe-and-alert only (no behavior change on divergence).
///
/// `deny_unknown_fields` so typos don't silently no-op.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlShadow {
    pub(super) enabled: Option<bool>,
    /// Reference node base URL, e.g. `"http://127.0.0.1:9053"`.
    pub(super) reference_url: Option<String>,
    pub(super) interval_secs: Option<u64>,
    /// Compare this many blocks below `min(tips)` (reorg noise floor).
    pub(super) lag_tolerance: Option<u32>,
    /// Fire `tip_stall` when the reference is ahead by more than this.
    pub(super) stall_gap_threshold: Option<u32>,
    pub(super) request_timeout_secs: Option<u64>,
}

/// `[voting]` TOML section: operator on-chain voting policy. Only a
/// `[voting.targets]` map of canonical camelCase parameter name → desired
/// numeric value. The candidate builder moves each parameter one step per
/// block toward its target (capped at `ParamVotesCount` = 2 votes per block).
///
/// Names are resolved to votable ids at load time via
/// `ergo_validation::voting::votable_param_id`; an unknown or non-votable name
/// (e.g. `blockVersion`, soft-fork) is a startup error. No soft-fork field —
/// soft-fork voting (the epoch-boundary proposed-update encoding) is deferred.
///
/// `deny_unknown_fields` so a mis-keyed `target` (singular) surfaces as a parse
/// error rather than silently no-opping.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlVoting {
    /// Parameter-name → target-value map. Empty/absent ⇒ the node mines with
    /// neutral votes. Keys are validated against the votable set at load.
    pub(super) targets: std::collections::BTreeMap<String, i64>,
}

/// `[wallet]` TOML section: operator flags controlling sensitive
/// wallet-admin surface gating. All fields default to the safe
/// (disabled) value — an explicit `true` in TOML is the only way
/// to flip them on.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlWallet {
    pub(super) mode: Option<String>,
    pub(super) daemon_address: Option<String>,
    /// Retired with the embedded wallet: accepted so upgraded configs still
    /// load, and ignored with a warning.
    pub(super) expose_private_keys: Option<bool>,
}

/// `[logging]` TOML section: tracing subscriber configuration.
///
/// Default: stderr only at warn level, env-filter via `RUST_LOG`.
/// When `[logging.file]` is set, events are tee'd to a rolling file
/// under `data_dir/logs` (or absolute `dir`). Compression is NOT
/// performed in-process — pair with `logrotate(8)` (Linux) or an
/// equivalent OS scheduler if compressed-on-rotate is required.
/// `tracing-appender`'s `max_files` performs retention by deletion.
///
/// `format` selects the on-wire layout: `"text"` (line-oriented, the
/// human-readable default) or `"json"` (one JSON object per line, the
/// shape log aggregators expect).
///
/// `deny_unknown_fields` so typos surface as a parse error.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlLogging {
    /// Default RUST_LOG filter when the env var is unset. Default "info".
    /// `info` is the operator-facing level: lifecycle one-shots (network,
    /// data dir, peers, shutdown) and per-block apply summaries surface;
    /// `debug` and `trace` (per-tick / per-message hot loop) stay off
    /// unless explicitly asked for.
    pub(super) default_level: Option<String>,
    /// On-wire format: `"text"` | `"json"`. Default "text".
    pub(super) format: Option<String>,
    /// Optional file output. Absent = stderr only.
    pub(super) file: Option<TomlLoggingFile>,
    /// Per-module level overrides layered on `default_level`.
    /// Keys are target paths (`"ergo_sync::executor"`), values are level
    /// filter directives (`"debug"`, `"warn"`, `"off"`, or a full filter).
    pub(super) modules: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlLoggingFile {
    /// Directory for rotated log files. Relative paths resolve against
    /// data_dir. Default: `<data_dir>/logs`.
    pub(super) dir: Option<String>,
    /// File-name prefix. Rotation appends `.YYYY-MM-DD` (or hour /
    /// minute, depending on cadence). Default: "ergo-node".
    pub(super) prefix: Option<String>,
    /// Rotation cadence: "minutely" | "hourly" | "daily" | "never".
    /// Default: "daily".
    pub(super) rotation: Option<String>,
    /// Number of rotated files retained — older files deleted on
    /// rotate. Default: 14 (two weeks of daily rotation).
    pub(super) max_files: Option<usize>,
    /// On-disk event format for this file sink: `"text"` | `"json"`.
    /// Default **`"json"`** — machine-queryable primary archive.
    pub(super) format: Option<String>,
}

/// `[indexer]` TOML section: opt-in extra-index parity.
///
/// When enabled, the worker uses the configured `db_filename` with
/// `.files` appended and follows the applied chain. The node mounts
/// the `/blockchain/*` router. When `enabled = false` (default) the
/// `/blockchain/*` paths return 404 — a deliberate divergence from
/// Scala's "always-mount, return 503" behavior.
///
/// `deny_unknown_fields` so typos don't silently no-op.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlIndexer {
    pub(super) enabled: Option<bool>,
    pub(super) poll_idle_ms: Option<u64>,
    pub(super) db_filename: Option<String>,
}

/// `[api]` TOML section: operator HTTP API.
///
/// A non-loopback bind requires `public_bind = true`. API credentials are
/// optional; privileged routes fail closed without a configured hash. Supplied
/// hashes are validated even when the API is disabled. See the route inventory
/// in `docs/configuration.md` for public reads/submission and privileged paths.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlApi {
    pub(super) peer_details: crate::peer_details::PeerLookupConfig,
    /// Bind address for the HTTP API. Default `127.0.0.1:9099`.
    pub(super) bind: Option<String>,
    /// Public REST address advertised to peers. Never inferred from the bind.
    pub(super) public_url: Option<String>,
    /// Disable the API server entirely.
    pub(super) disabled: Option<bool>,
    /// Permit binding a non-loopback address. Default false. Setting
    /// this to true does not authenticate public routes; configure the
    /// credential and a reverse proxy according to the API security notes.
    pub(super) public_bind: Option<bool>,
    /// Devnet-only POST /blocks opt-in; defaults to false.
    pub(super) allow_direct_block_submit: Option<bool>,
    /// Extra `Host` header values the DNS-rebinding guard accepts,
    /// beyond `localhost` / `127.0.0.1` / `::1` / the literal `bind`
    /// address (always allowed on a loopback bind). Default empty. On
    /// a non-loopback bind the guard only activates when this list is
    /// non-empty. Each entry may include a port (`"example.com:9099"`)
    /// to pin it, or omit one to match any port.
    pub(super) allowed_hosts: Option<Vec<String>>,
    /// Declare a loopback reverse proxy in front of the API. Default `false`.
    pub(super) local_reverse_proxy: Option<bool>,
    /// Charge the clients behind that proxy, as one, for the Scala-compatible
    /// routes. Off: the proxy is where they can be told apart.
    pub(super) local_reverse_proxy_compat_budget: bool,
    /// Distinct ids per `/blocks/headerIds` and
    /// `/blockchain/block/byHeaderIds` request. Default 1000.
    pub(super) max_blocks_per_request: Option<usize>,
    /// Serialized response budget, in bytes, for those two routes; a larger
    /// response is refused with 400. Default 67108864 (64 MiB).
    pub(super) max_blocks_response_bytes: Option<usize>,
    /// Work and response budgets of the `/blockchain` page routes; see
    /// `ergo_api::resource_limits`.
    pub(super) max_index_scan_rows: Option<u32>,
    pub(super) max_storage_rent_rows: Option<u32>,
    pub(super) max_index_response_bytes: Option<usize>,
    /// Optional `[api.security]` subsection. Without a hash, privileged
    /// routes stay closed; supplied hashes are validated at load.
    pub(super) security: Option<TomlApiSecurity>,
    pub(super) http: TomlApiHttp,
    pub(super) script: TomlApiScript,
    pub(super) limits: ergo_api::operator_control::ApiLimits,
    pub(super) readiness: ergo_api::operator_control::ProbePolicy,
}

/// `[api.security]` TOML subsection. Carries the operator's
/// `api_key_hash` used by `ergo_api::auth::ApiSecurity`.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlApiSecurity {
    /// Lowercase Base16 (hex) of `Blake2b256(api_key_plaintext)`.
    /// 64 chars. Generate a RANDOM secret first, then hash it, e.g.:
    /// `secret=$(openssl rand -hex 32); printf '%s' "$secret" | b2sum -l 256 | cut -d' ' -f1`.
    pub(super) api_key_hash: Option<String>,
    /// Compatibility with Lithos clients which omit credentials on solo jobs
    /// and solution submission. Default false; still requires a configured key
    /// for supplied-transaction candidate building.
    pub(super) allow_unauthenticated_legacy_mining: bool,
    pub(super) keys: Vec<ergo_api::auth::ScopedCredentialConfig>,
}

/// `[api.http]`: connection deadlines and caps of the API listener. Omitted
/// keys keep the `ergo_api::HttpLimits` defaults.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlApiHttp {
    pub(super) header_read_timeout_secs: Option<u64>,
    pub(super) body_read_timeout_secs: Option<u64>,
    pub(super) idle_timeout_secs: Option<u64>,
    pub(super) write_stall_timeout_secs: Option<u64>,
    pub(super) max_connections: Option<usize>,
    pub(super) max_connections_per_ip: Option<usize>,
}

impl TomlApiHttp {
    pub(super) fn resolve(&self) -> Result<ergo_api::HttpLimits, String> {
        let def = ergo_api::HttpLimits::default();
        let secs = |value: Option<u64>, default| value.map_or(default, Duration::from_secs);
        let max_connections = self.max_connections.unwrap_or(def.max_connections);
        let limits = ergo_api::HttpLimits {
            header_read_timeout: secs(self.header_read_timeout_secs, def.header_read_timeout),
            body_read_timeout: secs(self.body_read_timeout_secs, def.body_read_timeout),
            idle_timeout: secs(self.idle_timeout_secs, def.idle_timeout),
            write_stall_timeout: secs(self.write_stall_timeout_secs, def.write_stall_timeout),
            max_connections,
            // Lowering only the total must not make the config invalid.
            max_connections_per_ip: self
                .max_connections_per_ip
                .unwrap_or(def.max_connections_per_ip.min(max_connections)),
        };
        limits.validate().map_err(|e| format!("[api.http] {e}"))?;
        Ok(limits)
    }
}

/// Native script playground policy, validated before binding the API.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlApiScript {
    pub(super) require_api_key: Option<bool>,
    pub(super) max_cost: Option<u64>,
    pub(super) max_eval_bytes: Option<u64>,
}

/// `[mempool]` TOML section: unconfirmed transaction pool configuration.
///
/// All fields are optional; omitted fields fall back to `MempoolConfig::default()`.
/// Set `disabled = true` to skip tx relay entirely (e.g. archival or sync-test runs).
///
/// Only operator-facing knobs are exposed here. Internal tuning parameters
/// (CPFP family depths/ops/time — Scala-pinned, since changing them changes
/// pool ordering and eviction cascades; revalidation rates; notifier cadence;
/// unresolved-cache sizing; the staging capacity caps) are intentionally not
/// surfaced — they are rarely changed and an incorrect value could degrade
/// performance without a clear error. Use source-level defaults for those.
///
/// `#[serde(deny_unknown_fields)]` makes typos (e.g. `enabled = false`
/// instead of `disabled = true`) an explicit parse error rather than a
/// silent no-op.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlMempool {
    pub(super) disabled: Option<bool>,
    /// Priority ordering: "cost" (default), "size", or "min".
    pub(super) sort_policy: Option<String>,
    pub(super) max_pool_size: Option<usize>,
    pub(super) max_pool_bytes: Option<usize>,
    pub(super) min_relay_fee_nano_erg: Option<u64>,
    /// Defaults to true on mainnet, false on testnet/devnet.
    pub(super) reject_storage_rent_txs: Option<bool>,
    pub(super) max_tx_size_bytes: Option<usize>,
    pub(super) max_tx_cost: Option<u64>,
    pub(super) ibd_gate_block_lag: Option<u32>,
    /// Per-block validation-cost budget that REMOTE peers contend for, in
    /// aggregate. Anti-DoS only — it bounds script-evaluation work per block
    /// and never affects which blocks the node accepts.
    pub(super) global_cost_budget: Option<u64>,
    /// Per-block validation-cost budget a SINGLE peer may spend. Peers at one
    /// address share it.
    pub(super) per_peer_cost_budget: Option<u64>,
    /// Per-block validation-cost headroom reserved for node-LOCAL submissions
    /// (`/transactions`, wallet), on top of `global_cost_budget`. Peers cannot
    /// reach it, so a peer flooding the node to its global cap cannot starve
    /// the operator's own transactions. `0` restores one shared pool.
    pub(super) local_reserved_cost_budget: Option<u64>,
    /// Max entries in the invalidated-tx cache (Scala
    /// `invalidModifiersCacheSize`).
    pub(super) invalidation_cache_size: Option<usize>,
    /// How long an invalidated tx id is remembered, in seconds (Scala
    /// `invalidModifiersCacheExpiration`, 4h).
    pub(super) invalidation_ttl_seconds: Option<u64>,
    /// Per-pass cost budget for the tip-revalidation (recheck-and-evict) pass,
    /// as a multiplier on the live `max_block_cost`.
    pub(super) cleanup_cost_mult: Option<u64>,
    /// Count of surviving unconfirmed txs to re-advertise on each tip-change
    /// recheck (Scala `MempoolAuditor` `rebroadcastCount`, default 3). 0
    /// disables re-broadcast.
    pub(super) rebroadcast_count: Option<usize>,
    /// Master switch for the staging pool (orphan/held-parent staging +
    /// package admission + package RBF). Defaults to `false`; when off,
    /// admission behaves exactly as it did before staging existed. The
    /// staging caps themselves stay internal tuning.
    pub(super) staging_enabled: Option<bool>,
}

#[derive(serde::Deserialize, Default, Debug)]
#[serde(default)]
pub(super) struct TomlChain {
    /// Private devnet genesis cost cap; forbidden on public networks.
    pub(super) devnet_max_block_cost: Option<u32>,
    /// Private devnet wire magic (four bytes), replacing the built-in
    /// `[7, 7, 7, 7]`, so several devnets can coexist or one can join
    /// another private network's magic; forbidden on public networks.
    pub(super) devnet_magic: Option<[u8; 4]>,
    /// Override the network's default script-validation checkpoint
    /// height. Use 0 to disable.
    pub(super) script_validation_checkpoint_height: Option<u32>,
    /// Hex-encoded block_id pinned to `script_validation_checkpoint_height`.
    /// Defaults to the network's hardcoded value if only the height is
    /// overridden.
    pub(super) script_validation_checkpoint_block_id: Option<String>,
    /// Hex-encoded genesis header id (32 bytes). Ordinary header validation
    /// and NiPoPoW proof verification reject a first header whose id differs.
    /// If omitted, the network's baked-in default is used (mainnet / testnet
    /// hardcoded ids). Pass an empty string to disable genesis-id checking
    /// entirely — accepted **only** in development; production runs MUST keep
    /// the default.
    pub(super) genesis_id: Option<String>,
    /// Header-level checkpoint (Scala `ergo.node.checkpoint`): the header at
    /// exactly `height` MUST have id `block_id`, enforced during HEADER
    /// validation. Absent by default, matching Scala's `checkpoint = null`.
    /// Deliberately NOT the same setting as
    /// `script_validation_checkpoint_*` above — that one governs skipping
    /// ErgoScript evaluation during full-block validation.
    pub(super) checkpoint: Option<TomlHeaderCheckpoint>,
}

/// `[chain] checkpoint = { height = N, block_id = "hex" }`.
/// `deny_unknown_fields` so a typo'd key surfaces as a parse error instead
/// of silently leaving the node unanchored.
#[derive(serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct TomlHeaderCheckpoint {
    /// Height whose header id is pinned. Must be > 0.
    pub(super) height: u32,
    /// Hex-encoded header id (32 bytes) expected at `height`.
    pub(super) block_id: String,
}

#[derive(serde::Deserialize, Default, Debug)]
#[serde(default)]
pub(super) struct TomlStore {
    pub(super) auto_upgrade_legacy: Option<bool>,
    pub(super) auto_upgrade_keep_stale_indexer: Option<bool>,
    /// AVL arena clean-node LRU budget (separate from redb caches), in bytes. Override
    /// `StateStore::DEFAULT_CACHE_BYTES`.
    pub(super) cache_bytes: Option<usize>,
    pub(super) state_redb_cache_bytes: Option<usize>,
    pub(super) indexer_redb_cache_bytes: Option<usize>,
    pub(super) peers_redb_cache_bytes: Option<usize>,
}

#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlNode {
    pub(super) profile: Option<OperatorProfile>,
    pub(super) check_reemission_rules: Option<bool>,
    pub(super) agent_name: Option<String>,
    pub(super) node_name: Option<String>,
    /// `[node] blocks_to_keep` — pruning suffix length (Mode 3 of the
    /// node mode-coverage roadmap). Mirrors Scala
    /// `ergo.node.blocksToKeep`. Accepts `-1` (full archive — default
    /// when omitted) or a non-negative `N`. Only the handshake uses
    /// `-2` (UTXOSetBootstrapped), derived from `utxo_bootstrap`.
    pub(super) blocks_to_keep: Option<i32>,
    /// `[node] keep_versions` — undo-retention window / max serviceable
    /// reorg depth. Mirrors Scala `ergo.node.keepVersions` (default 200,
    /// same on both nodes). Raising it lets the node follow deeper
    /// best-chain reorgs at a linear undo-log disk cost; it can NOT be 0
    /// (a store that can never roll back would wedge on any reorg).
    /// Prospective only — undo entries already pruned by a previous run's
    /// smaller window stay gone.
    pub(super) keep_versions: Option<u32>,
    /// `[node] ad_proofs_suffix_length` — how many blocks behind the best
    /// header keep their generated AD proof on a UTXO node. Mirrors Scala
    /// `ergo.node.adProofsSuffixLength` (default 114688). `-1` keeps none.
    /// Setting it, to any value, also removes stored proofs that leave it.
    pub(super) ad_proofs_suffix_length: Option<i64>,
    /// `[node] state_type` — node state backend (Modes 5/6 of the
    /// roadmap). Mirrors Scala `ergo.node.stateType`. Default
    /// `"utxo"`. `"digest"` selects the AD-proof-driven backend
    /// (Mode 5 verifier, or Mode 6 headers-only when combined with
    /// `verify_transactions = false`).
    pub(super) state_type: Option<String>,
    /// `[node] verify_transactions` — when `false`, the node syncs
    /// headers only and skips block-section download and tx
    /// validation. Default `true`. Per Scala R1
    /// (ErgoSettingsReader.consistentSettings:175-176),
    /// `verify_transactions = false` requires `state_type = "digest"`.
    pub(super) verify_transactions: Option<bool>,
    /// `[node.utxo]` — UTXO snapshot bootstrap settings (Mode 2 of
    /// the roadmap). Mirrors Scala `ergo.node.utxo`. Nested as a
    /// table so the `utxo_bootstrap` key reads `[node.utxo]`
    /// `utxo_bootstrap = false` in TOML, matching Scala layout.
    #[serde(default)]
    pub(super) utxo: TomlNodeUtxo,
    /// `[node.nipopow]` — NiPoPoW bootstrap settings. Mirrors Scala
    /// `ergo.node.nipopow`.
    #[serde(default)]
    pub(super) nipopow: TomlNodeNipopow,
}

/// `[node.utxo]` — nested table for the UTXO snapshot bootstrap
/// settings. Mirrors Scala `ergo.node.utxo`. `deny_unknown_fields`
/// so typos surface as parse errors rather than silently falling
/// back to defaults.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlNodeUtxo {
    /// `utxo_bootstrap` — when `true`, the node downloads the
    /// UTXO set snapshot at a fixed-cadence height (Mode 2) instead
    /// of replaying the chain from genesis. Default `false`.
    /// The handshake advertises `blocks_to_keep = -2` whenever this
    /// flag is enabled. Actual installation is recorded in the store.
    pub(super) utxo_bootstrap: Option<bool>,
}

/// `[node.nipopow]` — nested table for NiPoPoW bootstrap settings.
/// Mirrors Scala `ergo.node.nipopow`. `deny_unknown_fields` so typos
/// surface as parse errors.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TomlNodeNipopow {
    /// `nipopow_bootstrap` — when `true`, the node downloads a
    /// PoPoW proof at startup and jumps to the suffix tip without
    /// full header sync. Operator intent flag. Default `false`.
    /// The wire `nipopow = Some(1)` is set after the proof has
    /// actually been validated and applied, not from this config
    /// value directly.
    pub(super) nipopow_bootstrap: Option<bool>,
    /// `p2p_nipopows` — number of valid NiPoPoW proofs that must confirm
    /// one, itself included, before the apply path runs. Scala:
    /// `mainnet.conf::p2p_nipopows = 2` (`NipopowSettings.scala:10`).
    /// Defaults to 2 when omitted.
    pub(super) p2p_nipopows: Option<u32>,
}

#[derive(serde::Deserialize, Default, Debug)]
#[serde(default)]
pub(super) struct TomlPeers {
    pub(super) known: Vec<String>,
    pub(super) max_connections: Option<usize>,
    pub(super) target_outbound: Option<usize>,
    /// Maximum inbound connections accepted. Decoupled from
    /// `target_outbound`, so a full outbound set never reduces inbound
    /// capacity. `0` = outbound-only. Defaults to `DEFAULT_MAX_INBOUND`
    /// (256) when omitted.
    pub(super) max_inbound: Option<usize>,
    pub(super) per_ip_limit: Option<usize>,
    pub(super) per_subnet_limit: Option<usize>,
    /// `0.0.0.0:9030` to listen on the default mainnet port. Empty
    /// string or absent → outbound-only (no inbound listener). Mirrors
    /// Scala `scorex.network.bindAddress` semantics.
    pub(super) bind_addr: Option<String>,
    /// Address advertised in our handshake / `Peers` gossip so other
    /// peers can dial us. Empty string or absent → handshake omits the
    /// declared address (we are not gossipped as reachable). Mirrors
    /// Scala `scorex.network.declaredAddress`.
    pub(super) declared_addr: Option<String>,
    /// Allow local-network addresses (loopback, RFC1918 / site-local,
    /// link-local, IPv6 unique-local, carrier-grade NAT) to be learned
    /// by gossip, dialed, and shared with peers. Default `false`.
    /// Mirrors Scala `scorex.network.allowLocal` (`application.conf:492`,
    /// `NetworkUtils.isLocal`). Turn it on for a LAN devnet; leaving it
    /// off is what keeps a NATted peer's `10.0.0.8:9030` out of every
    /// other node's dial pool. Operator-configured `[peers] known`
    /// entries are dialable regardless of this setting.
    pub(super) allow_local: Option<bool>,
    pub(super) block_compression: Option<bool>,
    pub(super) section_declines: Option<bool>,
    pub(super) history_ranges: Option<bool>,
    pub(super) header_ranges: Option<bool>,
    pub(super) proofs: Option<bool>,
    pub(super) addr_v2: Option<bool>,
    pub(super) addr_v2_announce: Vec<String>,
    pub(super) keepalive: Option<bool>,
    pub(super) fee_filter: Option<bool>,
    pub(super) mempool_sync: Option<bool>,
}

/// `[sync]` TOML section: tunables for the download pipeline.
///
/// The `inv_batch_size` knob from the original S3 scope was removed:
/// MAX_INV_OBJECTS is already 400 (the wire cap) and the coordinator
/// derives its per-bucket sizing from peer count — no runtime override
/// is exercised anywhere.
#[derive(serde::Deserialize, Default, Debug)]
#[serde(default)]
pub(super) struct TomlSync {
    /// Blocks ahead of validated tip to keep pending download. See
    /// [`ergo_p2p::sync::DOWNLOAD_WINDOW`] for the default.
    pub(super) download_window: Option<usize>,
    /// Global SyncInfo broadcast cadence while in IBD, in seconds.
    /// Scala `scorex.network.syncInterval` (default 5). See
    /// [`ergo_p2p::sync::DEFAULT_SYNC_INTERVAL`].
    pub(super) sync_interval_secs: Option<u64>,
    /// Global SyncInfo broadcast cadence once headers are caught up,
    /// in seconds. Scala mainnet `syncIntervalStable` (default 15).
    /// See [`ergo_p2p::sync::DEFAULT_SYNC_INTERVAL_STABLE`].
    pub(super) sync_interval_stable_secs: Option<u64>,
    /// Step C feature flag — when `true`, the per-peer SyncInfo
    /// dispatch crafts a single-anchor `lastHeaderIds` from the
    /// REST-built anchor map for REST-capable peers (instead of our
    /// own recent header tail). Default `false` — operator opts in
    /// once the anchor map is observed to be healthy.
    pub(super) enable_anchor_scheduler: Option<bool>,
}
