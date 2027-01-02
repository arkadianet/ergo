//! `NodeConfig::load` — resolves CLI + TOML + chain-spec defaults into
//! the [`super::NodeConfig`] runtime shape. Holds all the per-section
//! validation (R1, R2, R3, R5 from Scala's `consistentSettings`, the
//! Mode-3/5/6 activation gates, byte-length checks on API hash + miner
//! pubkey, anchor-scheduler gating, etc.).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ergo_chain_spec::ChainSpec;
use ergo_indexer::IndexerConfig;
use ergo_mempool::{weight, MempoolConfig};
use ergo_state::CacheBudget;
use tracing_subscriber::EnvFilter;

use super::profile::ExplicitSettings;
use super::toml_sections::*;
use super::{
    announced_agent_name, validate_supported, Cli, LoggingConfig, LoggingFileConfig, LoggingFormat,
    Network, NodeConfig, StateType, MAX_DOWNLOAD_WINDOW,
};

/// Parse the file and name the keys it holds that no setting reads.
pub(super) fn parse(contents: &str) -> Result<(TomlConfig, Vec<String>), toml::de::Error> {
    let table = toml::de::DeTable::parse(contents)?;
    let explicit = ExplicitSettings::from_table(table.get_ref());
    let mut unknown = Vec::new();
    let mut config: TomlConfig =
        serde_ignored::deserialize(toml::Deserializer::from(table), |path| {
            unknown.push(path.to_string());
        })
        .map_err(|mut error| {
            // Deserializing an already parsed table preserves spans but needs
            // the original text for line/column diagnostics.
            error.set_input(Some(contents));
            error
        })?;
    config.explicit = explicit;
    Ok((config, unknown))
}

impl NodeConfig {
    /// Load config from TOML file + CLI overrides.
    /// CLI args take priority over TOML values.
    pub fn load(cli: Cli) -> Result<Self, String> {
        if cli.command.is_some() {
            return Err("offline migration commands cannot load or start a node".into());
        }
        // 1. Determine data dir (CLI > default)
        let data_dir = cli
            .data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("./ergo-data"));

        // 2. An explicitly selected config must be readable. The implicit
        // data-directory config is optional only when it is absent.
        let config_path = cli
            .config
            .clone()
            .unwrap_or_else(|| data_dir.join("ergo-node.toml"));
        let (toml_cfg, unknown_keys) = match std::fs::read_to_string(&config_path) {
            Ok(contents) => parse(&contents)
                .map_err(|e| format!("failed to parse {}: {e}", config_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && cli.config.is_none() => {
                (TomlConfig::default(), Vec::new())
            }
            Err(e) => return Err(format!("failed to read {}: {e}", config_path.display())),
        };

        let mut config = Self::resolve(cli, toml_cfg)?;
        config.unknown_keys = unknown_keys;
        Ok(config)
    }

    /// Validate and resolve TOML in memory using the same checks as file loading.
    /// This does not create directories, open databases, or start networking.
    pub fn from_toml(contents: &str) -> Result<Self, String> {
        use clap::Parser;
        let (toml_cfg, _) =
            parse(contents).map_err(|e| format!("failed to parse generated config: {e}"))?;
        Self::resolve(Cli::parse_from(["ergo-node"]), toml_cfg)
    }

    fn resolve(cli: Cli, mut toml_cfg: TomlConfig) -> Result<Self, String> {
        let profile = cli
            .network
            .as_ref()
            .and_then(|args| args.profile)
            .or(toml_cfg.node.profile);
        // Resolve the force-on flag before deriving dependent miner defaults.
        toml_cfg.mining.enabled |= cli.mining_enabled;
        let Some(profile) = profile else {
            return Self::resolve_fields(cli, toml_cfg);
        };
        profile.apply(&mut toml_cfg);
        Self::resolve_fields(cli, toml_cfg)
            .and_then(super::profile::validate_overrides)
            .map_err(|e| format!("profile \"{}\": {e}", profile.as_str()))
    }

    fn resolve_fields(cli: Cli, toml_cfg: TomlConfig) -> Result<Self, String> {
        // 3. Merge: CLI overrides TOML overrides profile and built-in defaults.
        let network_str = cli
            .network
            .and_then(|args| args.name)
            .or(toml_cfg.network)
            .unwrap_or_else(|| "mainnet".into());
        let network = network_str.parse::<Network>()?;
        let devnet_max_block_cost = toml_cfg.chain.devnet_max_block_cost;
        if let Some(cap) = devnet_max_block_cost {
            if network != Network::Devnet || cap == 0 || cap > i32::MAX as u32 {
                return Err(
                    "[chain] devnet_max_block_cost requires devnet and a positive Scala Int".into(),
                );
            }
        }
        let mut chain_spec = ChainSpec::for_network(network);
        if let Some(magic) = toml_cfg.chain.devnet_magic {
            if network != Network::Devnet {
                return Err("[chain] devnet_magic requires devnet".into());
            }
            if magic == ergo_chain_spec::NetworkParams::MAINNET.magic
                || magic == ergo_chain_spec::NetworkParams::TESTNET.magic
            {
                return Err("[chain] devnet_magic must not be a public network's magic".into());
            }
            chain_spec.network_params.magic = magic;
        }
        let chain_spec = Arc::new(chain_spec);
        validate_supported(&chain_spec)?;

        let data_dir = cli
            .data_dir
            .or(toml_cfg.data_dir.map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("./ergo-data"));

        // Peers: CLI overrides TOML entirely (not merged), then network
        // seeds are appended as additive bootstrap fallbacks. Dedupe
        // preserves user-supplied ordering — seeds only fill gaps.
        let user_peers: Vec<SocketAddr> = if !cli.peers.is_empty() {
            cli.peers
        } else {
            toml_cfg
                .peers
                .known
                .iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .collect()
        };

        let mut known_peers = user_peers;
        for seed in &chain_spec.bootstrap.seed_peers {
            if !known_peers.contains(seed) {
                known_peers.push(*seed);
            }
        }

        if known_peers.is_empty() {
            return Err("no peers configured — use --peers or [peers] known in config file".into());
        }

        let max_connections = toml_cfg
            .peers
            .max_connections
            .unwrap_or(ergo_p2p::peer_manager::DEFAULT_MAX_CONNECTIONS);
        // When target_outbound is omitted, clamp the (raised) default down
        // to the operator's max_connections ceiling instead of hard-failing
        // the load below. Without this, a plain binary upgrade would brick a
        // config that pins a low max_connections (e.g. the old default 80)
        // and leaves target_outbound unset: the raised default (96) would
        // exceed that pin and trip the `target_outbound > max_connections`
        // error. An EXPLICIT target_outbound above max_connections stays a
        // hard error (a genuine operator contradiction).
        let target_outbound = match toml_cfg.peers.target_outbound {
            Some(explicit) => explicit,
            None => ergo_p2p::peer_manager::DEFAULT_TARGET_OUTBOUND.min(max_connections),
        };
        let peer_limits = ergo_p2p::peer_manager::PeerLimits {
            max_connections,
            target_outbound,
            max_inbound: toml_cfg
                .peers
                .max_inbound
                .unwrap_or(ergo_p2p::peer_manager::DEFAULT_MAX_INBOUND),
            per_ip_limit: toml_cfg
                .peers
                .per_ip_limit
                .unwrap_or(ergo_p2p::peer_manager::DEFAULT_PER_IP_LIMIT),
            per_subnet_limit: toml_cfg
                .peers
                .per_subnet_limit
                .unwrap_or(ergo_p2p::peer_manager::DEFAULT_PER_SUBNET_LIMIT),
        };
        // Scala's `scorex.network.allowLocal`, default false
        // (`application.conf:492`). Governs *learned* addresses only —
        // `known_peers` above are seed-origin and stay dialable either way.
        let allow_local = toml_cfg.peers.allow_local.unwrap_or(false);
        let mut addr_v2_announce = Vec::new();
        if toml_cfg.peers.addr_v2_announce.len() > 8 {
            return Err("[peers] addr_v2_announce accepts at most eight destinations".into());
        }
        for endpoint in &toml_cfg.peers.addr_v2_announce {
            use ergo_p2p::extensions::PeerAddress;
            let address = endpoint.parse::<PeerAddress>().map_err(|_| {
                "[peers] addr_v2_announce expects a Tor v3 host:port, I2P host or rns: destination"
            })?;
            if matches!(address, PeerAddress::Ip(_)) || addr_v2_announce.contains(&address) {
                return Err(
                    "[peers] addr_v2_announce accepts distinct overlay addresses only".into(),
                );
            }
            addr_v2_announce.push(address);
        }
        if peer_limits.max_connections == 0 {
            return Err("[peers] max_connections must be >= 1".into());
        }
        if peer_limits.target_outbound == 0 {
            return Err("[peers] target_outbound must be >= 1".into());
        }
        if peer_limits.target_outbound > peer_limits.max_connections {
            return Err(format!(
                "[peers] target_outbound ({}) exceeds max_connections ({})",
                peer_limits.target_outbound, peer_limits.max_connections,
            ));
        }
        if peer_limits.per_ip_limit == 0 {
            return Err("[peers] per_ip_limit must be >= 1".into());
        }
        if peer_limits.per_subnet_limit == 0 {
            return Err("[peers] per_subnet_limit must be >= 1".into());
        }

        // Inbound listener bind address. Opt-in: empty string or absent
        // → outbound only. Validated as a `SocketAddr` at load time so
        // typos surface at startup rather than at first inbound dial.
        let bind_addr = match toml_cfg.peers.bind_addr.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|e| format!("[peers] bind_addr = {raw:?}: {e}"))?,
            ),
        };
        // Declared address: what we advertise to peers. Independent of
        // bind_addr (a NAT'd node binds privately, declares its public
        // IP). Empty / absent → handshake omits the field, peers won't
        // gossip us as reachable.
        let declared_addr = match toml_cfg.peers.declared_addr.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|e| format!("[peers] declared_addr = {raw:?}: {e}"))?,
            ),
        };

        let agent_name = announced_agent_name(toml_cfg.node.agent_name);
        let node_name = toml_cfg
            .node
            .node_name
            .unwrap_or_else(|| "ergo-rust-node".into());
        // [node] blocks_to_keep — Mode 3 pruning. Default -1 (archive).
        // The handshake derives -2 from the UTXO bootstrap setting.
        // It is never a valid retention length.
        // R2 enforcement against [indexer] enabled happens further down,
        // once both values are resolved.
        let blocks_to_keep = toml_cfg.node.blocks_to_keep.unwrap_or(-1);
        if blocks_to_keep < -1 {
            return Err(format!(
                "[node] blocks_to_keep = {blocks_to_keep} is invalid; \
                 use -1 (archive) or a non-negative N (pruned suffix length)",
            ));
        }
        // [node] keep_versions — undo-retention window / max serviceable
        // reorg depth (mirrors Scala `ergo.node.keepVersions`). Default 200.
        // 0 would mean "a store that can never roll back" (Scala allows it;
        // we refuse — every reorg would wedge the node). Prospective only:
        // raising it does not resurrect undo entries a previous run pruned.
        let keep_versions = toml_cfg
            .node
            .keep_versions
            .unwrap_or(ergo_state::store::ROLLBACK_WINDOW);
        if keep_versions == 0 {
            return Err("[node] keep_versions = 0 is invalid: the state store \
                 could never roll back, so ANY reorg would permanently wedge \
                 the node. Use >= 1 (default 200, matching the Scala \
                 reference node's keepVersions)."
                .to_string());
        }
        // [node] ad_proofs_suffix_length — kept AD proofs of a UTXO node.
        let ad_proofs_suffix_length = match toml_cfg.node.ad_proofs_suffix_length {
            None => Some(ergo_state::store::ad_proofs::DEFAULT_AD_PROOFS_SUFFIX_LENGTH),
            Some(-1) => None,
            Some(n) => Some(u32::try_from(n).map_err(|_| {
                format!(
                    "[node] ad_proofs_suffix_length = {n} is invalid; use -1 (store no \
                     AD proofs) or a number of blocks (default {})",
                    ergo_state::store::ad_proofs::DEFAULT_AD_PROOFS_SUFFIX_LENGTH
                )
            })?),
        };
        let remove_expired_ad_proofs = toml_cfg.node.ad_proofs_suffix_length.is_some();
        // [node] state_type — default utxo. Parsed before R1 + activation
        // gates so both can reference the resolved enum.
        let state_type = match toml_cfg.node.state_type.as_deref() {
            None => StateType::Utxo,
            Some(s) => s.parse::<StateType>().map_err(|e| format!("[node] {e}"))?,
        };
        let verify_transactions = toml_cfg.node.verify_transactions.unwrap_or(true);
        let utxo_bootstrap = toml_cfg.node.utxo.utxo_bootstrap.unwrap_or(false);
        let nipopow_bootstrap = toml_cfg.node.nipopow.nipopow_bootstrap.unwrap_or(false);
        let p2p_nipopows = toml_cfg.node.nipopow.p2p_nipopows.unwrap_or(2);
        if p2p_nipopows == 0 {
            return Err("[node.nipopow] p2p_nipopows must be >= 1 (quorum cannot be zero)".into());
        }
        // R1 (per Scala ErgoSettingsReader.consistentSettings:175-176):
        // `verify_transactions = false` requires `state_type = digest`.
        // Naming both keys helps operators see which to fix.
        if !verify_transactions && state_type == StateType::Utxo {
            return Err("[node] verify_transactions = false is incompatible with \
                 [node] state_type = \"utxo\"; headers-only mode requires \
                 the digest backend (set state_type = \"digest\")."
                .to_string());
        }
        // Mode 6 canonical-combo enforcement (per Scala application.conf:15):
        // "Download block transactions and verify them (requires
        // BlocksToKeep == 0 if disabled)". A headers-only node has
        // nothing to retain a window of, so `blocks_to_keep` must be
        // exactly 0. Other Digest+vT=false combos (e.g. -1, 1024)
        // aren't a Scala-supported mode — refuse before the activation
        // gates so the operator sees the precise conflict.
        if !verify_transactions && state_type == StateType::Digest && blocks_to_keep != 0 {
            return Err(format!(
                "[node] verify_transactions = false + state_type = \"digest\" \
                 requires [node] blocks_to_keep = 0 (canonical Mode 6 combo \
                 per Scala application.conf:15); got blocks_to_keep = {blocks_to_keep}. \
                 A headers-only node downloads no block sections — there is no \
                 suffix length to retain.",
            ));
        }
        // R1b: headers-only (digest + !verify_transactions +
        // blocks_to_keep=0) cannot be combined with utxo_bootstrap. A
        // Mode 6 node has no UTXO state to install a snapshot into;
        // the combo would let the boot path try to bootstrap a UTXO
        // tree the rest of the runtime cannot use.
        if state_type == StateType::Digest
            && !verify_transactions
            && blocks_to_keep == 0
            && utxo_bootstrap
        {
            return Err("[node] headers-only mode (state_type = \"digest\", \
                 verify_transactions = false, blocks_to_keep = 0) cannot be \
                 combined with [node.utxo] utxo_bootstrap = true — there is \
                 no UTXO state to bootstrap into. Set utxo_bootstrap = false."
                .to_string());
        }
        // R2 (per Scala ErgoSettingsReader.consistentSettings:189-190):
        // extra-index requires un-pruned blocks. Scala's
        // `isFullBlocksPruned = blocksToKeep >= 0 || utxoBootstrap`,
        // so either suffix-length pruning OR UTXO bootstrap counts
        // as "pruned" for R2's purposes. Both halves enforced here
        // before the activation gates so the real config conflict
        // surfaces rather than getting masked by "not yet supported".
        let indexer_enabled = toml_cfg.indexer.enabled.unwrap_or(false);
        if indexer_enabled && blocks_to_keep >= 0 {
            return Err(format!(
                "[indexer] enabled = true is incompatible with \
                 [node] blocks_to_keep = {blocks_to_keep}. Set [indexer] enabled = false \
                 or use a full UTXO archive with blocks_to_keep = -1."
            ));
        }
        if indexer_enabled && utxo_bootstrap {
            return Err("[indexer] enabled = true is incompatible with \
                 [node.utxo] utxo_bootstrap = true; extra-index requires \
                 the full archive (UTXO bootstrap means the chain below \
                 the snapshot height was never downloaded). Disable the indexer \
                 or sync from genesis with both bootstrap flags off."
                .to_string());
        }
        // R3 (per Scala ErgoSettingsReader.consistentSettings:191-194):
        // nipopow_bootstrap requires `utxo_bootstrap = true` OR
        // `blocks_to_keep >= 0`. Translation: a node bootstrapping
        // via PoPoW proof cannot also be a full archive — the proof
        // is the bootstrap mechanism that lets you skip the long
        // header sync, only useful when something downstream
        // (snapshot or pruning) lets you avoid the historic chain.
        // R3 fires before the activation gate so the real conflict
        // surfaces. R5 (genesisId requirement) is enforced at
        // config-load by the `nipopow_bootstrap && genesis_id.is_none()`
        // check after genesis_id resolution below, plus a runtime pin
        // through `NipopowVerifier::new(genesis_id_opt, ...)` in the
        // bootstrap orchestrator.
        if nipopow_bootstrap && !(utxo_bootstrap || blocks_to_keep >= 0) {
            return Err(format!(
                "[node.nipopow] nipopow_bootstrap = true requires either \
                 [node.utxo] utxo_bootstrap = true or \
                 [node] blocks_to_keep >= 0 (currently {blocks_to_keep}); \
                 full archive nodes cannot also PoPoW-bootstrap. For an archive, \
                 set nipopow_bootstrap = false."
            ));
        }
        // Mode 5 unsupported-subsystem gates. Mode 5
        // (`state_type = digest` + `verify_transactions = true`) does
        // not retain a UTXO box store, so subsystems whose
        // contracts depend on UTXO box bytes are incompatible. Each
        // gate fires before the canonical-mode check so the operator
        // sees the precise subsystem conflict ("indexer + digest").
        //
        // Mining: Scala `failWithError(stateType == Digest &&
        // mining)`. Candidate generation needs UTXO access to pull
        // confirmed inputs.
        let mining_enabled_intent = toml_cfg.mining.enabled;
        if state_type == StateType::Digest && mining_enabled_intent {
            return Err("[mining] enabled = true is incompatible with \
                 [node] state_type = \"digest\" — candidate generation \
                 requires UTXO box state, which the digest backend does \
                 not retain. Disable mining (including --mining-enabled) or use a UTXO mode."
                .to_string());
        }
        // Storage-rent self-claim requires the indexer: eligible boxes are
        // enumerated only from the extra-index `unspent_by_creation_height`
        // table (`mining_engine::resolve_eligible_rent_boxes`). With the
        // indexer off the claim silently collects nothing, so reject the
        // combo rather than let it no-op. Enabling the indexer in turn needs
        // a full archive (the R2 gates above), so this transitively pins
        // `claim_storage_rent` to Mode 1. This gates the SOURCE's presence,
        // not its catch-up state: while the index backfills, enumeration may
        // be partial, but each row is re-resolved against committed state
        // (spent/missing boxes skipped) before being claimed — so a lagging
        // index only under-collects, never claims an invalid box.
        if mining_enabled_intent && toml_cfg.mining.claim_storage_rent && !indexer_enabled {
            if utxo_bootstrap || blocks_to_keep >= 0 {
                return Err(
                    "[mining] claim_storage_rent = true requires [indexer] enabled = true \
                     on a full archive. Set claim_storage_rent = false for snapshot or pruned \
                     mining, or sync from genesis with blocks_to_keep = -1 and no bootstrap."
                        .into(),
                );
            }
            return Err("[mining] claim_storage_rent = true requires [indexer] \
                 enabled = true — storage-rent-eligible boxes are enumerated \
                 only from the extra-index, so the claim collects nothing \
                 without it. Enable the indexer or set claim_storage_rent = false."
                .to_string());
        }
        // Indexer: extra-index needs box bytes AND a full archive,
        // both unavailable under the digest backend. R2 above
        // already rejects `indexer + pruned` and `indexer +
        // utxo_bootstrap`; this completes the matrix.
        if state_type == StateType::Digest && indexer_enabled {
            return Err("[indexer] enabled = true is incompatible with \
                 [node] state_type = \"digest\" — extra-index requires \
                 the UTXO box store, which the digest backend does not \
                 retain. Disable the indexer or switch to state_type = \"utxo\"."
                .to_string());
        }
        // Identify the canonical Mode 6 (headers-only) combo so it can
        // pass through the activation gates below. Mode 6 ships: the
        // sync coordinator skips block-section requests when
        // `verify_transactions = false`, the StateStore accepts the
        // `"digest"` sentinel, and the mempool disables itself. The
        // canonical Mode 5 and bounded Mode 3 checks are separate below.
        let is_canonical_mode_6 = super::is_canonical_mode_6_combo(
            state_type,
            verify_transactions,
            blocks_to_keep,
            utxo_bootstrap,
        );
        // Canonical Mode 5 (Digest Verifier): full tx validation against
        // an authenticated digest, archive retention, no bootstrap. The
        // backend ships (boot opens `DigestStateStore`), so the digest
        // activation gate below admits this combo; the subsystem
        // force-offs (mempool) and unsupported-subsystem rejections
        // (mining / indexer) still fire on `state_type == digest`.
        let is_canonical_mode_5 = super::is_canonical_mode_5_combo(
            state_type,
            verify_transactions,
            blocks_to_keep,
            utxo_bootstrap,
        );

        // Mode 3 activation gate — lifted now that eviction, receive/serve
        // gating, and the rollback guard all ship in the same envelope.
        // Replaced with the rollback-window floor: pruning must keep
        // enough blocks to cover the reorg resolver's worst-case
        // rollback depth. Rolling back into a pruned region would
        // need section bytes that have been evicted; the wallet
        // replay path would fail with `RollbackBelowPruningSentinel`.
        // Mode 6 (`blocks_to_keep = 0`) is exempt — it's headers-only
        // and never applies full blocks.
        if blocks_to_keep > 0 {
            // i64 math: `keep_versions` is unbounded operator input, so a
            // u32 add can overflow and an `as i32` cast can wrap negative —
            // silently disabling this floor for huge windows.
            let floor = i64::from(keep_versions) + i64::from(ergo_state::store::SAFETY_MARGIN);
            if i64::from(blocks_to_keep) < floor {
                return Err(format!(
                    "[node] blocks_to_keep = {blocks_to_keep} is below the rollback-window \
                     floor ({floor} = keep_versions {keep_versions} + SAFETY_MARGIN {}). \
                     Pruning must retain at least the reorg-resolver's worst-case rollback \
                     depth so a reorg never needs evicted section bytes; the wallet replay \
                     path would otherwise fail with RollbackBelowPruningSentinel.",
                    ergo_state::store::SAFETY_MARGIN,
                ));
            }
        }
        // `blocks_to_keep = 0` is meaningful ONLY in the canonical Mode 6
        // combo (state_type=digest + verify_transactions=false +
        // utxo_bootstrap=false). With the default UTXO + verify combo,
        // a 0 value would load successfully here but die downstream in
        // `build_api_identity` (which rejects (Utxo, verify=true, 0)).
        // Reject at the config seam so the failure is operator-actionable.
        if blocks_to_keep == 0 && !is_canonical_mode_6 {
            return Err(format!(
                "[node] blocks_to_keep = 0 is reserved for the canonical Mode 6 combo \
                 (state_type=digest, verify_transactions=false, utxo_bootstrap=false). \
                 Got state_type={:?}, verify_transactions={verify_transactions}, \
                 utxo_bootstrap={utxo_bootstrap}. Either set the full Mode 6 combo or \
                 use blocks_to_keep = -1 (archive).",
                state_type.as_str(),
            ));
        }
        // Digest backend activation gate. The digest backend now ships
        // in two canonical combos: Mode 5 (Digest Verifier — full
        // AD-proof tx validation, archive) and Mode 6 (headers-only).
        // Any other digest combo (pruned digest, utxo_bootstrap on
        // digest, etc.) stays rejected.
        if state_type != StateType::Utxo && !is_canonical_mode_6 && !is_canonical_mode_5 {
            return Err(format!(
                "[node] state_type = {:?} is only supported in the canonical \
                 Mode 5 (Digest Verifier: verify_transactions=true, \
                 blocks_to_keep=-1, utxo_bootstrap=false) or Mode 6 \
                 (headers-only: verify_transactions=false, blocks_to_keep=0, \
                 utxo_bootstrap=false) combos.",
                state_type.as_str(),
            ));
        }
        // `verify_transactions = false` activation: now allowed but
        // only for the canonical Mode 6 combo. R1 above already
        // ensures state_type=digest when this is false, and the
        // canonical-combo check ensures blocks_to_keep=0.
        if !verify_transactions && !is_canonical_mode_6 {
            return Err("[node] verify_transactions = false requires the canonical \
                 Mode 6 combo (state_type=digest, blocks_to_keep=0); other \
                 verify_transactions=false combos are not yet supported."
                .to_string());
        }
        // Mode 2 activation gate: lifted now that the snapshot codec,
        // the snapshot-message p2p surface, and the consume-side state
        // machine all ship. Operators on a fresh data_dir
        // can set utxo_bootstrap = true to opt into the bootstrap
        // path. Trust verification against header.state_root is
        // PROVISIONAL until a Scala oracle pin lands — production
        // operators should cross-check the installed root against
        // a known-good Scala mainnet snapshot before treating the
        // UTXO state as authoritative.
        // NiPoPoW activation gate: lifted now that PoPoW proof
        // verification, the p2p messages (codes 90/91), apply_popow_proof,
        // and the drive_popow_bootstrap orchestration all ship. R5
        // genesis-id enforcement is wired through
        // NipopowVerifier::new(genesis_id_opt, ...), defaulting to the
        // network's hardcoded genesis when the operator hasn't set
        // `[chain] genesis_id`.

        // [sync] — tunable pipeline sizing with bounds validation.
        let download_window = toml_cfg
            .sync
            .download_window
            .unwrap_or(ergo_p2p::sync::DOWNLOAD_WINDOW);
        if download_window == 0 {
            return Err("[sync] download_window = 0 stalls downloads; use >= 1".into());
        }
        if download_window > MAX_DOWNLOAD_WINDOW {
            return Err(format!(
                "[sync] download_window = {download_window} exceeds MAX_DOWNLOAD_WINDOW ({MAX_DOWNLOAD_WINDOW})"
            ));
        }

        // Global SyncInfo broadcast cadence (Scala syncInterval /
        // syncIntervalStable). Distinct from the per-peer MinSyncInterval
        // (20 s) and from the 1 s outer sync_tick that still drives
        // delivery-timeout / HOL / heartbeat work.
        let sync_interval_secs = toml_cfg
            .sync
            .sync_interval_secs
            .unwrap_or(ergo_p2p::sync::DEFAULT_SYNC_INTERVAL.as_secs());
        let sync_interval_stable_secs = toml_cfg
            .sync
            .sync_interval_stable_secs
            .unwrap_or(ergo_p2p::sync::DEFAULT_SYNC_INTERVAL_STABLE.as_secs());
        if sync_interval_secs == 0 {
            return Err("[sync] sync_interval_secs = 0; use >= 1".into());
        }
        if sync_interval_stable_secs == 0 {
            return Err("[sync] sync_interval_stable_secs = 0; use >= 1".into());
        }
        let sync_interval = std::time::Duration::from_secs(sync_interval_secs);
        let sync_interval_stable = std::time::Duration::from_secs(sync_interval_stable_secs);

        let cache_bytes = cli.cache_bytes.or(toml_cfg.store.cache_bytes);
        let defaults = super::RedbCacheBudgets::default();
        let redb_cache_budgets = super::RedbCacheBudgets {
            state: toml_cfg
                .store
                .state_redb_cache_bytes
                .map_or(defaults.state, CacheBudget::fixed),
            indexer: toml_cfg
                .store
                .indexer_redb_cache_bytes
                .map_or(defaults.indexer, CacheBudget::fixed),
            peers: toml_cfg
                .store
                .peers_redb_cache_bytes
                .unwrap_or(defaults.peers),
        };

        // Checkpoint resolution priority: CLI > TOML > network default.
        // Either source may override only the height (in which case
        // block_id falls back to the network default to keep the safety
        // assertion intact). Setting height = 0 explicitly disables the
        // checkpoint (full validation everywhere).
        let cli_h = cli.checkpoint_height;
        let toml_h = toml_cfg.chain.script_validation_checkpoint_height;
        let cli_id = cli.checkpoint_block_id.as_deref();
        let toml_id = toml_cfg
            .chain
            .script_validation_checkpoint_block_id
            .as_deref();
        let default_cp = chain_spec.bootstrap.checkpoint;
        let script_validation_checkpoint = match cli_h.or(toml_h) {
            Some(0) => None,
            Some(h) => {
                let id_hex = cli_id.or(toml_id);
                let id = match (id_hex, default_cp) {
                    (Some(hex_str), _) => {
                        let bytes = hex::decode(hex_str)
                            .map_err(|e| format!("checkpoint_block_id hex decode: {e}"))?;
                        if bytes.len() != 32 {
                            return Err(format!(
                                "checkpoint_block_id must be 32 bytes (got {})",
                                bytes.len(),
                            ));
                        }
                        let mut id = [0u8; 32];
                        id.copy_from_slice(&bytes);
                        id
                    }
                    (None, Some((_, def_id))) => def_id,
                    (None, None) => {
                        return Err("checkpoint_height set but no checkpoint_block_id provided \
                         and the active network has no hardcoded default"
                            .into())
                    }
                };
                Some((h, id))
            }
            None => default_cp,
        };

        // Header-level checkpoint (`[chain] checkpoint`), Scala
        // `ergo.node.checkpoint` as enforced by
        // `HeadersProcessor.checkpointCondition`. No network default and no
        // CLI override: an anchored node is an explicit operator decision,
        // matching Scala's `checkpoint = null` in `application.conf:125`.
        let header_checkpoint = match &toml_cfg.chain.checkpoint {
            None => None,
            Some(c) => {
                // Height 0 has no header, and height 1 (genesis) takes its
                // own validation path that never consults the checkpoint —
                // Scala's `validateGenesisBlockHeader` carries no
                // `hdrCheckpoint` rule either — so a genesis anchor would be
                // silently unenforced. Refuse both rather than accept a
                // checkpoint that cannot fire.
                if c.height < 2 {
                    return Err(format!(
                        "[chain] checkpoint.height must be >= 2 (got {}): height 0 has \
                         no header and genesis (height 1) is never checked against the \
                         anchor; omit the whole `checkpoint` table to disable it",
                        c.height
                    ));
                }
                let bytes = hex::decode(c.block_id.trim_start_matches("0x"))
                    .map_err(|e| format!("[chain] checkpoint.block_id hex decode: {e}"))?;
                if bytes.len() != 32 {
                    return Err(format!(
                        "[chain] checkpoint.block_id must be 32 bytes (got {})",
                        bytes.len(),
                    ));
                }
                let mut block_id = [0u8; 32];
                block_id.copy_from_slice(&bytes);
                Some(ergo_sync::header_proc::HeaderCheckpoint {
                    height: c.height,
                    block_id,
                })
            }
        };

        // Genesis-id resolution for NiPoPoW R5. TOML
        // override > network default. An explicit empty string in
        // TOML (`genesis_id = ""`) disables the check entirely —
        // intended for development against synthetic chains only;
        // mainnet runs MUST leave this at the default.
        let genesis_id = match toml_cfg.chain.genesis_id.as_deref() {
            Some("") => None,
            Some(hex_str) => {
                let bytes = hex::decode(hex_str.trim_start_matches("0x"))
                    .map_err(|e| format!("[chain] genesis_id hex decode: {e}"))?;
                if bytes.len() != 32 {
                    return Err(format!(
                        "[chain] genesis_id must be 32 bytes (got {})",
                        bytes.len(),
                    ));
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&bytes);
                Some(id)
            }
            None => chain_spec.genesis.header_id,
        };

        // R5 (per Scala ErgoSettingsReader.consistentSettings:195-196):
        // `nipopow_bootstrap = true` requires a configured genesis id.
        // Our `genesis_id = ""` opt-out exists for dev against synthetic
        // chains; combining it with `nipopow_bootstrap = true` would
        // leave `NipopowVerifier` open to any genesis, defeating the
        // bootstrap pin Scala mandates.
        if nipopow_bootstrap && genesis_id.is_none() {
            return Err("[node.nipopow] nipopow_bootstrap = true requires \
                 a configured genesis id; the explicit `[chain] genesis_id = \"\"` \
                 opt-out is incompatible with PoPoW bootstrap (matches Scala \
                 ErgoSettingsReader.consistentSettings:195-196). \
                 Remove the genesis_id override or leave it at the network default."
                .to_string());
        }

        // R6 (local rule, no Scala counterpart — Scala has no header-anchored
        // snapshot install). A NiPoPoW-bootstrapped node's header chain is
        // SPARSE: it materialises the proof's prefix and its dense suffix
        // window, nothing else. A `[chain] checkpoint` below that window is
        // therefore a height the node will never hold a header for, which
        // makes the Mode 2 install anchor check refuse permanently — a node
        // that boots, syncs, and then silently never installs. The dense
        // window start is `suffix_head_height - (k - 1)` of a proof that has
        // not been fetched yet, so it is not computable at load time: the only
        // honest check is to require the anchor be absent when NiPoPoW
        // bootstrap is on. An operator who wants the anchor should bootstrap
        // without NiPoPoW (a full header sync materialises every height).
        if nipopow_bootstrap && header_checkpoint.is_some() {
            return Err(
                "[node.nipopow] nipopow_bootstrap = true is incompatible with \
                 a `[chain] checkpoint`. A NiPoPoW-bootstrapped node's header chain is \
                 sparse, so a checkpoint height outside the proof's dense suffix window \
                 can never be observed and the Mode 2 snapshot install would refuse \
                 forever. Whether a given height falls inside that window is only known \
                 once a proof arrives, so it cannot be checked here. Either remove \
                 `[chain] checkpoint` (accepting a PoW-only anchored install) or set \
                 nipopow_bootstrap = false and let a full header sync pass the anchor."
                    .to_string(),
            );
        }

        let api_bind = if toml_cfg.api.disabled.unwrap_or(false) {
            None
        } else {
            let raw = toml_cfg.api.bind.as_deref().unwrap_or("127.0.0.1:9099");
            let addr = raw
                .parse::<SocketAddr>()
                .map_err(|e| format!("[api] bind = {raw:?}: {e}"))?;
            let public_bind = toml_cfg.api.public_bind.unwrap_or(false);
            if !addr.ip().is_loopback() && !public_bind {
                return Err(format!(
                    "[api] bind = {raw:?} is not a loopback address. \
                     api_key_hash gates privileged routes including POST /blocks; \
                     /transactions and /api/v1/mempool/{{submit,check}} \
                     remain unauthenticated (matches Scala node behavior). \
                     For remote operator access, bind 127.0.0.1 / ::1 and put a \
                     reverse proxy in front, OR set [api] public_bind = true \
                     and accept that transaction submission routes are publicly callable."
                ));
            }
            Some(addr)
        };

        // A disabled listener has no REST address to resolve or publish.
        let api_public_url = api_bind
            .and(toml_cfg.api.public_url.as_deref())
            .map(str::parse)
            .transpose()
            .map_err(|reason: &str| format!("[api] public_url: {reason}"))?;

        // An absent hash keeps public routes available and privileged routes closed.
        // Validate every supplied hash before passing it to the API wiring.
        let api_key_hash = if let Some(raw) = toml_cfg
            .api
            .security
            .as_ref()
            .and_then(|s| s.api_key_hash.as_deref())
        {
            if raw.len() != 64 {
                return Err(format!(
                    "[api.security] api_key_hash must be 64 lowercase hex chars (got {})",
                    raw.len(),
                ));
            }
            if !raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(
                    "[api.security] api_key_hash must be lowercase hex (0-9, a-f only); \
                     uppercase or mixed-case rejected for canonical-form parity with Scala \
                     ScorexEncoder.encode (Base16 lowercase)."
                        .to_string(),
                );
            }
            api_bind.map(|_| raw.to_string())
        } else {
            None
        };

        let allow_unauthenticated_legacy_mining = toml_cfg
            .api
            .security
            .as_ref()
            .is_some_and(|security| security.allow_unauthenticated_legacy_mining);
        if allow_unauthenticated_legacy_mining && api_bind.is_some() && api_key_hash.is_none() {
            return Err("[api.security] allow_unauthenticated_legacy_mining requires api_key_hash for authenticated candidate requests".into());
        }
        let api_scoped_keys = toml_cfg
            .api
            .security
            .as_ref()
            .map(|s| s.keys.clone())
            .unwrap_or_default();
        ergo_api::auth::validate_credentials(
            &api_scoped_keys,
            toml_cfg
                .api
                .security
                .as_ref()
                .and_then(|security| security.api_key_hash.as_deref()),
        )?;
        let api_limits = toml_cfg.api.limits.clone();
        api_limits
            .validate()
            .map_err(|e| format!("[api.limits] {e}"))?;
        let api_readiness = toml_cfg.api.readiness.clone();
        api_readiness
            .validate()
            .map_err(|e| format!("[api.readiness] {e}"))?;

        // [api] allowed_hosts — extra `Host` header values the DNS-
        // rebinding guard accepts; see `ResolvedConfig::api_allowed_hosts`
        // and `ergo_api::host_guard`. Empty by default. No validation
        // beyond parsing as a TOML string list: unlike `bind`, entries
        // are compared as opaque strings, not `SocketAddr`s, so a typo
        // just never matches rather than failing to parse.
        let api_allowed_hosts = toml_cfg.api.allowed_hosts.clone().unwrap_or_default();
        let api_local_reverse_proxy = toml_cfg.api.local_reverse_proxy.unwrap_or(false);
        let script = &toml_cfg.api.script;
        let api_script = ergo_api::v1::ScriptConfig {
            require_api_key: script.require_api_key.unwrap_or(false),
            max_cost: script
                .max_cost
                .unwrap_or(ergo_api::v1::script::DEFAULT_MAX_COST),
            max_eval_bytes: script
                .max_eval_bytes
                .unwrap_or(ergo_api::v1::script::DEFAULT_MAX_EVAL_BYTES),
        };
        if !(1024..=4 * 1024 * 1024 * 1024).contains(&api_script.max_eval_bytes) {
            return Err(
                "[api.script] max_eval_bytes must be between 1024 and 4294967296".to_string(),
            );
        }
        if !(1..=ergo_api::v1::script::MAX_BLOCK_COST).contains(&api_script.max_cost) {
            return Err(format!(
                "[api.script] max_cost must be between 1 and {}",
                ergo_api::v1::script::MAX_BLOCK_COST
            ));
        }

        let api_block_batch = ergo_api::batch_ids::BlockBatchLimits {
            max_blocks: toml_cfg
                .api
                .max_blocks_per_request
                .unwrap_or(ergo_api::batch_ids::DEFAULT_MAX_BLOCKS_PER_REQUEST),
            max_response_bytes: toml_cfg
                .api
                .max_blocks_response_bytes
                .unwrap_or(ergo_api::batch_ids::DEFAULT_MAX_BLOCKS_RESPONSE_BYTES),
        };
        if !(1..=16_384).contains(&api_block_batch.max_blocks) {
            return Err("[api] max_blocks_per_request must be between 1 and 16384".to_string());
        }
        if !(1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&api_block_batch.max_response_bytes) {
            return Err(
                "[api] max_blocks_response_bytes must be between 1048576 and 4294967296"
                    .to_string(),
            );
        }

        let def = ergo_api::resource_limits::ApiResourceLimits::default();
        let api_resource_limits = ergo_api::resource_limits::ApiResourceLimits {
            max_index_scan_rows: toml_cfg
                .api
                .max_index_scan_rows
                .unwrap_or(def.max_index_scan_rows),
            max_storage_rent_rows: toml_cfg
                .api
                .max_storage_rent_rows
                .unwrap_or(def.max_storage_rent_rows),
            max_index_response_bytes: toml_cfg
                .api
                .max_index_response_bytes
                .unwrap_or(def.max_index_response_bytes),
            ..def
        };
        api_resource_limits
            .validate()
            .map_err(|e| format!("[api] {e}"))?;
        let api_http = toml_cfg.api.http.resolve()?;

        // [mempool] — TOML overrides defaults; CLI flags override TOML.
        let def = MempoolConfig::default();
        let tm = &toml_cfg.mempool;
        let mempool_sort_policy = cli
            .mempool_sort
            .or(tm.sort_policy.clone())
            .unwrap_or_else(|| "cost".into());
        // Validate sort policy early so the error surfaces at startup.
        weight::from_config(&mempool_sort_policy)
            .map_err(|e| format!("[mempool] sort_policy: {e}"))?;
        // Mempool is force-disabled whenever the node lacks UTXO
        // box state. See `mempool_force_off_for_mode` for the full
        // policy (Mode 6 via `!verify_transactions`, Mode 5 via
        // `state_type == Digest`, plus operator overrides).
        let mempool_force_off = super::mempool_force_off_for_mode(
            state_type,
            verify_transactions,
            tm.disabled.unwrap_or(false),
            cli.mempool_disabled,
        );
        let mempool_config = MempoolConfig {
            enabled: !mempool_force_off,
            reject_storage_rent_txs: tm
                .reject_storage_rent_txs
                .unwrap_or(network == Network::Mainnet),
            max_pool_size: tm.max_pool_size.unwrap_or(def.max_pool_size),
            max_pool_bytes: tm.max_pool_bytes.unwrap_or(def.max_pool_bytes),
            min_relay_fee_nano_erg: tm
                .min_relay_fee_nano_erg
                .unwrap_or(def.min_relay_fee_nano_erg),
            max_tx_size_bytes: tm.max_tx_size_bytes.unwrap_or(def.max_tx_size_bytes),
            max_tx_cost: tm.max_tx_cost.unwrap_or(def.max_tx_cost),
            ibd_gate_block_lag: tm.ibd_gate_block_lag.unwrap_or(def.ibd_gate_block_lag),
            invalidation_cache_size: tm
                .invalidation_cache_size
                .unwrap_or(def.invalidation_cache_size),
            invalidation_ttl_seconds: tm
                .invalidation_ttl_seconds
                .unwrap_or(def.invalidation_ttl_seconds),
            mempool_cleanup_cost_mult: tm
                .cleanup_cost_mult
                .unwrap_or(def.mempool_cleanup_cost_mult),
            rebroadcast_count: tm.rebroadcast_count.unwrap_or(def.rebroadcast_count),
            global_cost_budget: tm.global_cost_budget.unwrap_or(def.global_cost_budget),
            per_peer_cost_budget: tm.per_peer_cost_budget.unwrap_or(def.per_peer_cost_budget),
            local_reserved_cost_budget: tm
                .local_reserved_cost_budget
                .unwrap_or(def.local_reserved_cost_budget),
            // Internal tuning — not operator-configurable via TOML/CLI. The
            // family bounds mirror Scala `OrderedTxPool` and changing them
            // changes pool ordering and eviction cascades, so they stay pinned.
            notifier_poll_ms: def.notifier_poll_ms,
            revalidation_per_tick: def.revalidation_per_tick,
            revalidation_max_depth: def.revalidation_max_depth,
            max_family_depth: def.max_family_depth,
            max_family_ops: def.max_family_ops,
            max_family_update_ms: def.max_family_update_ms,
            unresolved_cache_size: def.unresolved_cache_size,
            unresolved_cache_ttl_seconds: def.unresolved_cache_ttl_seconds,
            // Staging pool (package admission). The master switch is an
            // operator knob; the caps below are internal tuning, not
            // operator-configurable via TOML/CLI.
            staging_enabled: tm.staging_enabled.unwrap_or(def.staging_enabled),
            staging_max_count: def.staging_max_count,
            staging_max_bytes: def.staging_max_bytes,
            staging_max_count_per_peer: def.staging_max_count_per_peer,
            staging_max_bytes_per_peer: def.staging_max_bytes_per_peer,
            staging_max_waiters_per_input: def.staging_max_waiters_per_input,
            staging_max_reevals: def.staging_max_reevals,
            staging_max_package_txs: def.staging_max_package_txs,
            staging_max_package_cost: def.staging_max_package_cost,
            staging_ttl_seconds: def.staging_ttl_seconds,
            staging_max_blocks: def.staging_max_blocks,
        };
        if mempool_config.max_pool_size == 0 {
            return Err("[mempool] max_pool_size must be >= 1".into());
        }
        if mempool_config.max_pool_bytes == 0 {
            return Err("[mempool] max_pool_bytes must be >= 1".into());
        }
        if mempool_config.max_tx_size_bytes == 0 {
            return Err("[mempool] max_tx_size_bytes must be >= 1".into());
        }
        if mempool_config.max_tx_cost == 0 {
            return Err("[mempool] max_tx_cost must be >= 1".into());
        }
        // Anti-DoS budgets. A zero cap would reject every transaction from the
        // gated source for the whole block, so both must be positive; the
        // local reserve may be 0 (one shared pool, the pre-reserve behaviour).
        if mempool_config.global_cost_budget == 0 {
            return Err("[mempool] global_cost_budget must be >= 1".into());
        }
        if mempool_config.per_peer_cost_budget == 0 {
            return Err("[mempool] per_peer_cost_budget must be >= 1".into());
        }
        // Cross-field sanity. Both checks judge only what the operator actually
        // WROTE: lowering `global_cost_budget` alone must not fail the boot over
        // a defaulted key nobody typed. A defaulted value that trips one of
        // these is harmless anyway — an over-large per-peer cap simply never
        // binds, and the shipped reserve is one `max_tx_cost`.
        if let Some(per_peer) = tm.per_peer_cost_budget {
            // A per-peer cap above the pool it draws from can never bind: the
            // global gate always trips first, so ONE peer could spend the whole
            // block's budget while the fairness split silently does nothing.
            if per_peer > mempool_config.global_cost_budget {
                return Err(format!(
                    "[mempool] per_peer_cost_budget ({per_peer}) must not exceed \
                     global_cost_budget ({}) — a larger value never binds, leaving one peer \
                     able to spend the whole budget",
                    mempool_config.global_cost_budget
                ));
            }
        }
        if let Some(reserve) = tm.local_reserved_cost_budget {
            // The reserve is headroom for local work, not a second mempool.
            // Bounding it against the shared pool catches a unit slip before it
            // quietly multiplies the node's per-block validation work.
            let max_local_reserve = mempool_config.global_cost_budget.saturating_mul(4);
            if reserve > max_local_reserve {
                return Err(format!(
                    "[mempool] local_reserved_cost_budget ({reserve}) must not exceed \
                     4x global_cost_budget ({max_local_reserve})"
                ));
            }
        }
        if mempool_config.invalidation_cache_size == 0 {
            return Err("[mempool] invalidation_cache_size must be >= 1".into());
        }
        if mempool_config.invalidation_ttl_seconds == 0 {
            return Err("[mempool] invalidation_ttl_seconds must be >= 1".into());
        }
        // 0 would disable the tip-revalidation pass entirely (per-pass budget
        // = 0 × max_block_cost), silently reverting the CleanupWorker parity.
        if mempool_config.mempool_cleanup_cost_mult == 0 {
            return Err("[mempool] cleanup_cost_mult must be >= 1".into());
        }

        // [indexer] — opt-in extra-index parity. Defaults disabled.
        let idx_def = IndexerConfig::default();
        let ti = &toml_cfg.indexer;
        let indexer_config = IndexerConfig {
            enabled: indexer_enabled,
            poll_idle_ms: ti.poll_idle_ms.unwrap_or(idx_def.poll_idle_ms),
            db_filename: ti.db_filename.clone().unwrap_or(idx_def.db_filename),
            // Mirrors `[node] keep_versions`: the indexer must be able to
            // follow any reorg the state store performs, so the two undo
            // windows stay equal by construction (no separate knob).
            rollback_window: keep_versions as u64,
        };
        if indexer_config.poll_idle_ms == 0 {
            return Err("[indexer] poll_idle_ms must be >= 1".into());
        }
        if indexer_config.db_filename.trim().is_empty() {
            return Err("[indexer] db_filename must be non-empty".into());
        }
        // R2 (extra-index forbidden under pruning) is enforced earlier,
        // right after blocks_to_keep is parsed — see the check up top.

        let enable_anchor_scheduler = toml_cfg.sync.enable_anchor_scheduler.unwrap_or(false);

        // [shadow] — shadow validation vs a Scala reference node. Defaults
        // off; validated only when enabled so a dormant section can't brick
        // boot.
        let sh_def = crate::node::ShadowConfig::default();
        let ts = &toml_cfg.shadow;
        let shadow_config = crate::node::ShadowConfig {
            enabled: ts.enabled.unwrap_or(sh_def.enabled),
            reference_url: ts
                .reference_url
                .as_deref()
                .map(str::trim)
                .map(str::to_string)
                .unwrap_or_else(|| sh_def.reference_url.clone()),
            interval_secs: ts.interval_secs.unwrap_or(sh_def.interval_secs),
            lag_tolerance: ts.lag_tolerance.unwrap_or(sh_def.lag_tolerance),
            stall_gap_threshold: ts.stall_gap_threshold.unwrap_or(sh_def.stall_gap_threshold),
            request_timeout_secs: ts
                .request_timeout_secs
                .unwrap_or(sh_def.request_timeout_secs),
        };
        if shadow_config.enabled {
            let url = shadow_config.reference_url.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("[shadow] reference_url must be an http(s):// base URL".into());
            }
            if shadow_config.interval_secs == 0 {
                return Err("[shadow] interval_secs must be >= 1".into());
            }
            if shadow_config.request_timeout_secs == 0 {
                return Err("[shadow] request_timeout_secs must be >= 1".into());
            }
            if shadow_config.stall_gap_threshold == 0 {
                return Err("[shadow] stall_gap_threshold must be >= 1".into());
            }
        }

        // The node hosts no wallet. Configs written for the embedded wallet
        // still load: `mode = "embedded"` and `expose_private_keys` are
        // ignored with a warning, so an upgrade never fails here.
        match toml_cfg
            .wallet
            .mode
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("external") => {}
            Some("embedded") => tracing::warn!(
                "[wallet] mode = \"embedded\" is retired: the node no longer hosts a wallet; \
                 its wallet is handed to ergo-walletd (see docs/wallet-setup.md)"
            ),
            Some(other) => {
                return Err(format!(
                    "[wallet] unknown wallet mode: {other:?}; the node hosts no wallet"
                ))
            }
        }
        if toml_cfg.wallet.expose_private_keys.is_some() {
            tracing::warn!(
                "[wallet] expose_private_keys is ignored: the node no longer hosts a wallet"
            );
        }
        // The default applies only when the key is absent: an explicit empty
        // value is a mistake, not a request for the default.
        let wallet_daemon_address = match toml_cfg.wallet.daemon_address.as_deref().map(str::trim) {
            None => "http://127.0.0.1:3033".to_string(),
            Some("") => return Err("[wallet] daemon_address must be non-empty".into()),
            Some(address) => address.to_string(),
        };

        // [mining] — enablement was resolved before the mode checks.
        let mut mining_config = toml_cfg.mining;
        if let Some(pk_hex) = cli.mining_public_key.as_ref() {
            mining_config.miner_public_key_hex = Some(pk_hex.clone());
        }
        if let Some(address) = mining_config.miner_reward_address.clone() {
            let prefix = match network {
                Network::Mainnet => ergo_ser::address::NetworkPrefix::Mainnet,
                _ => ergo_ser::address::NetworkPrefix::Testnet,
            };
            let key = ergo_ser::address::decode_p2pk_address(address.trim(), prefix)
                .map_err(|e| format!("[mining] miner_reward_address: {e}"))?;
            k256::PublicKey::from_sec1_bytes(&key).map_err(|_| {
                "[mining] miner_reward_address does not hold a valid public key".to_string()
            })?;
            let key_hex = hex::encode(key);
            match &mining_config.miner_public_key_hex {
                Some(existing) if !existing.eq_ignore_ascii_case(&key_hex) => {
                    return Err("[mining] miner_reward_address and miner_public_key_hex \
                                name different keys"
                        .into());
                }
                _ => mining_config.miner_public_key_hex = Some(key_hex),
            }
        }
        if let Err(e) = mining_config.validate() {
            return Err(format!("[mining]: {e}"));
        }
        // An external-mode miner without a pinned key is checked at boot,
        // where a legacy embedded wallet's public key can still supply one.

        // [voting] — operator on-chain voting policy. Resolve each
        // `[voting.targets]` parameter NAME to its votable id; an unknown or
        // non-votable name (blockVersion, soft-fork, typo) is a startup error.
        // Targets only ever cast a vote while mining, so non-empty targets with
        // mining disabled is refused (mirrors the claim_storage_rent gate).
        let mut voting_targets: std::collections::BTreeMap<u8, i64> =
            std::collections::BTreeMap::new();
        for (name, target) in &toml_cfg.voting.targets {
            let id = ergo_validation::voting::votable_param_id(name).ok_or_else(|| {
                format!(
                    "[voting] target {name:?} is not an operator-votable parameter \
                     (votable: storageFeeFactor, minValuePerByte, maxBlockSize, \
                     maxBlockCost, tokenAccessCost, inputCost, dataInputCost, \
                     outputCost, subblocksPerBlock; blockVersion is soft-fork driven)"
                )
            })?;
            // Reject an out-of-range target at startup (same `[min, max]` the
            // runtime `POST /api/v1/voting/operator-votes` write enforces) — otherwise a
            // fat-fingered config value silently pins the parameter at its bound
            // forever with no warning. Bounds are constant per id.
            if let Some((min, max)) = ergo_validation::voting::votable_param_bounds(id) {
                if *target < min as i64 || *target > max as i64 {
                    return Err(format!(
                        "[voting] target {target} for {name:?} is outside its allowable \
                         voting range [{min}, {max}]"
                    ));
                }
            }
            voting_targets.insert(id, *target);
        }
        if !voting_targets.is_empty() && !mining_config.enabled {
            return Err("[voting] targets are set but [mining] enabled = false — \
                        votes are only cast while mining. Enable mining or remove \
                        the [voting.targets]."
                .into());
        }

        // [logging] — TOML drives subscriber wiring. Defaults preserve
        // pre-config behavior: stderr only at warn level. File output
        // is opt-in; when enabled the directory is resolved against
        // data_dir for relative paths so a single `data_dir = "/var/lib/ergo"`
        // is enough to keep state and logs together.
        let logging = {
            let tl = &toml_cfg.logging;
            let default_level = tl
                .default_level
                .clone()
                .unwrap_or_else(|| "info".to_string());
            EnvFilter::try_new(&default_level).map_err(|e| {
                format!("[logging] default_level {default_level:?} is not a valid filter: {e}")
            })?;
            let modules = match &tl.modules {
                Some(map) => {
                    // One target + one level per entry. A value containing
                    // ',' would splice extra top-level directives into the
                    // shared filter (mis-scoping every later module), so
                    // reject it outright — multi-directive setups belong
                    // in RUST_LOG.
                    for (target, level) in map {
                        if target.contains(',') || target.contains('=') {
                            return Err(format!(
                                "[logging.modules] target {target:?} must be a bare module path"
                            ));
                        }
                        if level.contains(',') {
                            return Err(format!(
                                "[logging.modules] value {level:?} for {target:?} must be a \
                                 single level — comma-joined directives belong in RUST_LOG"
                            ));
                        }
                        let directive = format!("{target}={level}");
                        if let Err(e) = EnvFilter::try_new(&directive) {
                            return Err(format!(
                                "[logging.modules] {directive:?} is not a valid filter: {e}"
                            ));
                        }
                    }
                    map.clone()
                }
                None => Default::default(),
            };
            let format = match tl.format.as_deref().unwrap_or("text") {
                "text" => LoggingFormat::Text,
                "json" => LoggingFormat::Json,
                other => {
                    return Err(format!(
                        "[logging] format {other:?} must be one of \"text\" | \"json\""
                    ))
                }
            };
            let file = if let Some(tf) = &tl.file {
                let dir = match tf.dir.as_deref() {
                    // A current-directory-only dir ("", ".", "./", and the
                    // Windows ".\") resolves to the data dir itself, which
                    // would scatter rotating log files in amongst the redb
                    // state files and reads as "no file logging" if you look
                    // in a `logs/` subdir. Treat any dot-only path as "unset"
                    // → the same `<data_dir>/logs` default the `None` arm uses.
                    // Component-based, so the native path separator is handled
                    // on each platform (empty `components()` → vacuously true).
                    Some(d)
                        if std::path::Path::new(d)
                            .components()
                            .all(|c| c == std::path::Component::CurDir) =>
                    {
                        data_dir.join("logs")
                    }
                    Some(d) => {
                        let p = PathBuf::from(d);
                        if p.is_absolute() {
                            p
                        } else {
                            data_dir.join(p)
                        }
                    }
                    None => data_dir.join("logs"),
                };
                let prefix = tf.prefix.clone().unwrap_or_else(|| "ergo-node".to_string());
                if prefix.contains('/') || prefix.contains('\\') {
                    return Err(format!(
                        "[logging.file] prefix {prefix:?} must not contain path separators"
                    ));
                }
                let rotation = tf.rotation.clone().unwrap_or_else(|| "daily".to_string());
                match rotation.as_str() {
                    "minutely" | "hourly" | "daily" | "never" => {}
                    other => {
                        return Err(format!(
                            "[logging.file] rotation {other:?} must be one of \
                             minutely | hourly | daily | never"
                        ))
                    }
                }
                let max_files = tf.max_files.unwrap_or(14);
                if max_files == 0 {
                    return Err("[logging.file] max_files must be >= 1".into());
                }
                // File sink defaults to JSON: the on-disk archive is the
                // machine-queryable primary (jq / Loki / Splunk); humans
                // tail the console layer, which stays text by default.
                let file_format = match tf.format.as_deref().unwrap_or("json") {
                    "text" => LoggingFormat::Text,
                    "json" => LoggingFormat::Json,
                    other => {
                        return Err(format!(
                            "[logging.file] format {other:?} must be one of \"text\" | \"json\""
                        ))
                    }
                };
                Some(LoggingFileConfig {
                    dir,
                    prefix,
                    rotation,
                    max_files,
                    format: file_format,
                })
            } else {
                None
            };
            LoggingConfig {
                default_level,
                format,
                modules,
                file,
            }
        };

        Ok(Self {
            // Scala's non-mining default is false; miners apply rule 123.
            // https://github.com/ergoplatform/ergo/blob/v6.0.7/src/main/resources/mainnet.conf#L44
            // https://github.com/ergoplatform/ergo/blob/v6.0.7/src/main/scala/org/ergoplatform/settings/ErgoSettingsReader.scala#L180-L183
            check_reemission_rules: mining_config.enabled
                || toml_cfg.node.check_reemission_rules.unwrap_or(false),
            network,
            chain_spec,
            data_dir,
            known_peers,
            peer_limits,
            allow_local,
            block_compression: toml_cfg.peers.block_compression.unwrap_or(false),
            section_declines: toml_cfg.peers.section_declines.unwrap_or(false),
            history_ranges: toml_cfg.peers.history_ranges.unwrap_or(false),
            header_ranges: toml_cfg.peers.header_ranges.unwrap_or(false),
            proofs: toml_cfg.peers.proofs.unwrap_or(false),
            addr_v2: toml_cfg.peers.addr_v2.unwrap_or(false),
            addr_v2_announce,
            keepalive: toml_cfg.peers.keepalive.unwrap_or(false),
            fee_filter: toml_cfg.peers.fee_filter.unwrap_or(false),
            mempool_sync: toml_cfg.peers.mempool_sync.unwrap_or(false),
            bind_addr,
            declared_addr,
            agent_name,
            node_name,
            blocks_to_keep,
            keep_versions,
            ad_proofs_suffix_length,
            remove_expired_ad_proofs,
            state_type,
            verify_transactions,
            utxo_bootstrap,
            nipopow_bootstrap,
            p2p_nipopows,
            ibd_flush_interval: cli.ibd_flush_interval,
            download_window,
            sync_interval,
            sync_interval_stable,
            cache_bytes,
            redb_cache_budgets,
            auto_upgrade_legacy: toml_cfg.store.auto_upgrade_legacy.unwrap_or(true),
            auto_upgrade_keep_stale_indexer: toml_cfg
                .store
                .auto_upgrade_keep_stale_indexer
                .unwrap_or(false),
            script_validation_checkpoint,
            header_checkpoint,
            genesis_id,
            api_bind,
            api_public_url,
            peer_details: toml_cfg.api.peer_details,
            api_key_hash,
            allow_unauthenticated_legacy_mining,
            api_scoped_keys,
            api_limits,
            api_readiness,
            api_allowed_hosts,
            api_local_reverse_proxy,
            api_proxy_compat_budget: toml_cfg.api.local_reverse_proxy_compat_budget,
            unknown_keys: Vec::new(),
            api_http,
            api_resource_limits,
            api_script,
            api_block_batch,
            allow_direct_block_submit: toml_cfg.api.allow_direct_block_submit.unwrap_or(false),
            devnet_max_block_cost,
            mempool_config,
            mempool_sort_policy,
            indexer_config,
            shadow_config,
            enable_anchor_scheduler,
            logging,
            mining_config,
            voting_targets,
            wallet_daemon_address,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn explicit_missing_config_errors_but_absent_default_is_optional() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("selected.toml");
        let cli =
            Cli::try_parse_from(["ergo-node", "--config", missing.to_str().unwrap()]).unwrap();
        let error = NodeConfig::load(cli).unwrap_err();
        assert!(error.contains("failed to read"), "{error}");
        assert!(error.contains("selected.toml"), "{error}");

        let cli = Cli::try_parse_from([
            "ergo-node",
            "--data-dir",
            directory.path().to_str().unwrap(),
        ])
        .unwrap();
        assert!(NodeConfig::load(cli).is_ok());
    }

    #[test]
    fn existing_unreadable_default_does_not_fall_back_to_defaults() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("ergo-node.toml")).unwrap();
        let cli = Cli::try_parse_from([
            "ergo-node",
            "--data-dir",
            directory.path().to_str().unwrap(),
        ])
        .unwrap();
        let error = NodeConfig::load(cli).unwrap_err();
        assert!(error.contains("failed to read"), "{error}");
    }

    // ----- happy path -----

    #[test]
    fn devnet_recipe_config_loads_without_public_peers() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../scripts/devnet-mixed/rust-node.toml");
        let cli = Cli::try_parse_from(["ergo-node", "--config", path.to_str().unwrap()]).unwrap();
        let config = NodeConfig::load(cli).unwrap();
        assert_eq!(config.network, Network::Devnet);
        assert!(config.genesis_id.is_none());
        assert_eq!(config.chain_spec.difficulty.epoch_length, 33_554_432);
        assert!(config.chain_spec.bootstrap.seed_peers.is_empty());
    }
    #[test]
    fn devnet_magic_private_network_replaces_wire_magic() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("node.toml");
        std::fs::write(&file, "network = \"devnet\"\n[peers]\nknown = [\"127.0.0.1:19530\"]\n[api]\ndisabled = true\n[chain]\ndevnet_magic = [102, 111, 114, 107]\n").unwrap();
        let cli = Cli::try_parse_from(["ergo-node", "--config", file.to_str().unwrap()]).unwrap();
        assert_eq!(
            NodeConfig::load(cli)
                .unwrap()
                .chain_spec
                .network_params
                .magic,
            [102, 111, 114, 107]
        );
    }

    #[test]
    fn devnet_magic_absent_keeps_the_built_in_devnet_magic() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("node.toml");
        std::fs::write(&file, "network = \"devnet\"\n[peers]\nknown = [\"127.0.0.1:19530\"]\n[api]\ndisabled = true\n").unwrap();
        let cli = Cli::try_parse_from(["ergo-node", "--config", file.to_str().unwrap()]).unwrap();
        assert_eq!(
            NodeConfig::load(cli)
                .unwrap()
                .chain_spec
                .network_params
                .magic,
            [7, 7, 7, 7]
        );
    }

    #[test]
    fn devnet_magic_rejected_on_public_networks() {
        for net in ["mainnet", "testnet"] {
            let directory = tempfile::tempdir().unwrap();
            let file = directory.path().join("node.toml");
            std::fs::write(&file, format!("network = \"{net}\"\n[peers]\nknown = [\"127.0.0.1:19530\"]\n[api]\ndisabled = true\n[chain]\ndevnet_magic = [7, 7, 7, 7]\n")).unwrap();
            let cli =
                Cli::try_parse_from(["ergo-node", "--config", file.to_str().unwrap()]).unwrap();
            let err = NodeConfig::load(cli).expect_err("public network must reject devnet_magic");
            // the named rejection, not the unknown-key error a build without the key would raise
            assert!(
                err.to_string().contains("devnet_magic requires devnet"),
                "{err}"
            );
        }
    }

    #[test]
    fn devnet_magic_rejects_public_network_magics() {
        for magic in ["[1, 0, 2, 4]", "[2, 3, 2, 3]"] {
            let directory = tempfile::tempdir().unwrap();
            let file = directory.path().join("node.toml");
            std::fs::write(&file, format!("network = \"devnet\"\n[peers]\nknown = [\"127.0.0.1:19530\"]\n[api]\ndisabled = true\n[chain]\ndevnet_magic = {magic}\n")).unwrap();
            let cli =
                Cli::try_parse_from(["ergo-node", "--config", file.to_str().unwrap()]).unwrap();
            let err = NodeConfig::load(cli).expect_err("a public network's magic must be rejected");
            assert!(err.to_string().contains("public network"), "{err}");
        }
    }

    #[test]
    fn devnet_cost_cap_private_network_preserves_override() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("node.toml");
        std::fs::write(&file, "network = \"devnet\"\n[peers]\nknown = [\"127.0.0.1:19530\"]\n[api]\ndisabled = true\n[chain]\ndevnet_max_block_cost = 37509\n").unwrap();
        let cli = Cli::try_parse_from(["ergo-node", "--config", file.to_str().unwrap()]).unwrap();
        assert_eq!(
            NodeConfig::load(cli).unwrap().devnet_max_block_cost,
            Some(37509)
        );
    }

    // ----- error paths -----

    #[test]
    fn devnet_cost_cap_public_networks_and_invalid_values_reject() {
        for (network, cap) in [
            ("mainnet", 37509_u64),
            ("testnet", 37509),
            ("devnet", 0),
            ("devnet", 2147483648),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let file = directory.path().join("node.toml");
            std::fs::write(
                &file,
                format!("network = \"{network}\"\n[chain]\ndevnet_max_block_cost = {cap}\n"),
            )
            .unwrap();
            let cli =
                Cli::try_parse_from(["ergo-node", "--config", file.to_str().unwrap()]).unwrap();
            let error = NodeConfig::load(cli).unwrap_err();
            assert!(error.to_string().contains("devnet_max_block_cost"));
        }
    }
}
