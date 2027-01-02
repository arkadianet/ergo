//! `Cli` — clap-derived argument parser.
//!
//! Precedence with the TOML config (handled by `NodeConfig::load`):
//! CLI values override TOML values. The selected profile supplies defaults
//! for fields omitted in both places.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use super::OperatorProfile;

/// Offline operator commands. These never start the node.
#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// Create a new validated configuration and protected API credential.
    Init(crate::init::InitArgs),
    /// Generate or hash an API credential without starting the node.
    ApiKey {
        #[command(subcommand)]
        command: ApiKeyCommand,
    },
    /// Copy and upgrade a stopped legacy redb database; never replace either path.
    MigrateRedb {
        /// Existing database belonging to a stopped node.
        source: PathBuf,
        /// New database path in an existing directory; must not exist.
        destination: PathBuf,
    },
    /// Upgrade all legacy databases in a stopped node's data directory in place.
    UpgradeData {
        data_dir: PathBuf,
        /// Exactly `[indexer] db_filename`, including any configured path.
        #[arg(long, default_value = "indexer.redb")]
        indexer_db: PathBuf,
        /// Remove legacy rollback copies after verification; requires an external backup to roll back.
        #[arg(long)]
        discard_backups: bool,
        /// Retain a stale legacy indexer instead of deleting derived data before the state upgrade.
        #[arg(long, conflicts_with = "discard_backups")]
        keep_stale_indexer: bool,
    },
    /// Verify and copy a stopped node's complete data directory.
    Backup {
        data_dir: PathBuf,
        destination: PathBuf,
    },
    /// Verify checksums, committed metadata and UTXO root in a backup.
    VerifyBackup { directory: PathBuf },
    /// Restore a verified backup into a new data directory.
    Restore {
        directory: PathBuf,
        destination: PathBuf,
        /// Confirm that private transactions and wallet jobs from this backup may run again.
        #[arg(long)]
        keep_pending_work: bool,
    },
    /// Inspect a stopped node without repairing or changing its databases.
    Doctor { data_dir: PathBuf },
    /// Restore sealed blocks from local parity or repair active file
    /// prefixes and final padding. Require exact hashes, then inspect.
    RepairBlocks { data_dir: PathBuf },
    /// Verify and report logical current-UTXO storage usage.
    UtxoStats { data_dir: PathBuf },
    /// Validate a stopped node's stored blocks against its file index.
    Revalidate {
        data_dir: PathBuf,
        /// Configured index filename. The node appends .files to find its directory.
        #[arg(long, default_value = "indexer.redb")]
        indexer_db: PathBuf,
        /// Network the data directory belongs to.
        #[arg(long, default_value = "mainnet")]
        network: String,
        /// First height to check (default: the first block).
        #[arg(long)]
        from: Option<u32>,
        /// Last height to check (default: the applied tip).
        #[arg(long)]
        to: Option<u32>,
        /// Also apply the re-emission spending rules a mining node checks.
        #[arg(long)]
        check_reemission_rules: bool,
        /// How box scripts are read: `on` parses each script once and shares
        /// it between the boxes that carry it, as the node does; `off` parses
        /// every script; `verify` parses every script and compares it with
        /// the shared one, failing on any difference.
        #[arg(long, default_value = "on")]
        script_sharing: String,
    },
    /// Inspect heavier branches blocked by validation marks on a stopped node.
    Repair {
        data_dir: PathBuf,
        /// Clear one eligible root. Inspection is read-only by default.
        #[arg(long)]
        apply: bool,
        /// Select a specific rejected root by its full hex ID.
        #[arg(long)]
        header: Option<String>,
        #[arg(long)]
        json: bool,
        /// Node TOML containing the rollback window for UTXO reorgs.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Clear durable full-block-validation marks (pow_validity=3 -> 1) on a
    /// header and its marked descendants in a stopped node, recomputing the
    /// best-header pointer without touching UTXO state or applied blocks.
    ClearInvalid {
        /// Node TOML containing the rollback window for UTXO reorgs.
        #[arg(long)]
        config: Option<PathBuf>,
        data_dir: PathBuf,
        /// Hex-encoded 32-byte header ID to clear.
        #[arg(long)]
        header: String,
        /// List what would change without writing to the database.
        #[arg(long)]
        dry_run: bool,
    },
    /// Discover tracked wallet holdings from current UTXOs; no historical blocks required.
    WalletScanUtxo {
        data_dir: PathBuf,
        /// The wallet daemon's data directory; stop the daemon before discovery.
        #[arg(long)]
        wallet_data_dir: PathBuf,
        /// Read the wallet database key from standard input, as
        /// `ergo-walletd export-unseal-key` prints it. Needed once the daemon
        /// has encrypted `wallet.redb`; the key opens the wallet's records,
        /// not its spending key.
        #[arg(long)]
        wallet_key_stdin: bool,
        /// Discard a previous checkpoint and start at the current committed tip.
        #[arg(long)]
        restart: bool,
    },
    /// Remove a legacy embedded wallet's rows from a stopped node once the
    /// wallet daemon has adopted it (`ergo-walletd adopt`).
    WalletLegacyPurge {
        data_dir: PathBuf,
        /// Also delete the legacy encrypted keystore in `data_dir/wallet/`.
        /// The daemon holds its own copy; keep a backup of the mnemonic.
        #[arg(long)]
        remove_keystore: bool,
    },
}

/// Secrets are supplied through files or stdin, never through CLI arguments.
#[derive(Subcommand, Debug, Clone)]
pub enum ApiKeyCommand {
    /// Save a new random secret and print its configuration hash.
    Generate {
        /// New secret file in an existing directory; stdout (-) is forbidden.
        #[arg(long)]
        secret_file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Print the configuration hash of an existing secret.
    Hash {
        #[arg(long, required_unless_present = "stdin", conflicts_with = "stdin")]
        secret_file: Option<PathBuf>,
        /// Read from stdin without a prompt.
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Network and operating profile selected when starting a node. Either
/// option can be supplied independently of the other.
#[derive(clap::Args, Debug, Default)]
pub struct NetworkArgs {
    /// Network: mainnet, testnet, or devnet
    #[arg(long = "network", value_name = "NETWORK")]
    pub name: Option<String>,

    /// Select the node profile (archive by default). Explicit TOML fields
    /// still override profile defaults. See docs/configuration.md.
    #[arg(long, value_enum)]
    pub profile: Option<OperatorProfile>,
}

impl From<&str> for NetworkArgs {
    fn from(name: &str) -> Self {
        name.to_owned().into()
    }
}

impl From<String> for NetworkArgs {
    fn from(name: String) -> Self {
        Self {
            name: Some(name),
            profile: None,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ergo-node",
    version,
    about = "Ergo Rust full node",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    /// Offline operator command instead of starting a node.
    #[command(subcommand)]
    pub command: Option<Command>,
    /// Path to config file (default: ergo-node.toml in data dir)
    #[arg(long, short = 'c')]
    pub config: Option<PathBuf>,

    #[command(flatten)]
    pub network: Option<NetworkArgs>,

    /// Peer addresses (comma-separated, overrides config file)
    #[arg(long, value_delimiter = ',')]
    pub peers: Vec<SocketAddr>,

    /// Data directory
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    /// IBD durability flush interval (blocks). During initial sync,
    /// block commits use `Durability::None` except every N blocks which
    /// use `Durability::Immediate` (a synchronous flush on every supported OS).
    /// Default 500 — empirically reduces durable-flush spikes >500ms by
    /// ~75% vs the old 100, with no measurable loss in apply throughput.
    /// On hard crash, up to N blocks of work replays from peers.
    /// Near the chain tip every 8th block is durable instead. 0 = every
    /// block of the state is durable, also at the tip.
    #[arg(long, default_value = "500")]
    pub ibd_flush_interval: u32,

    /// AVL arena cache, in bytes (redb's internal cache is separate).
    /// Default matches `StateStore::DEFAULT_CACHE_BYTES` (16 MiB). A larger
    /// cache, with a larger `[store] state_redb_cache_bytes`, syncs faster
    /// on a host with memory to spare.
    #[arg(long)]
    pub cache_bytes: Option<usize>,

    /// Script-validation checkpoint height. Blocks at or below this
    /// height skip per-input ErgoScript evaluation but still apply UTXO
    /// mutations and verify the per-block AVL state root. Default is
    /// the network's hardcoded checkpoint (Scala-parity for mainnet).
    /// Use 0 to disable (full validation everywhere). Pair with
    /// `--checkpoint-block-id` so the configured block at this exact
    /// height is asserted on apply — a mismatch is a hard error.
    #[arg(long)]
    pub checkpoint_height: Option<u32>,

    /// Hex-encoded block_id matching `--checkpoint-height`. Required if
    /// `--checkpoint-height` is set (and non-zero) and you want the
    /// safety assertion to fire. Defaults to the network's hardcoded
    /// checkpoint block_id when only the height is overridden.
    #[arg(long)]
    pub checkpoint_block_id: Option<String>,

    /// Disable mempool entirely (useful for sync-test or archival runs).
    /// Equivalent to `[mempool] disabled = true` in the config file.
    #[arg(long)]
    pub mempool_disabled: bool,

    /// Mempool priority sort policy: cost (default), size, or min.
    /// Equivalent to `[mempool] sort_policy = "..."` in the config file.
    #[arg(long)]
    pub mempool_sort: Option<String>,

    /// Enable the external-miner subsystem and its `/mining/*` REST
    /// routes. Equivalent to `[mining] enabled = true` in the config
    /// file. Needs a reward key: `--mining-public-key`, or `[mining]
    /// miner_reward_address` / `miner_public_key_hex` in the config.
    /// Without one, the node uses the first-address key of a wallet an
    /// earlier release left in the data directory, and fails to start if
    /// there is none. CLI presence forces ON. Otherwise the TOML field
    /// or the selected profile supplies the setting.
    #[arg(long)]
    pub mining_enabled: bool,

    /// Hex-encoded 33-byte compressed secp256k1 miner pubkey (66 hex
    /// chars). The reward output script is constructed as
    /// `SigmaAnd(GE(Height, SELF.creationHeight + 720),
    /// proveDlog(pk))`. Equivalent to `[mining] miner_public_key_hex =
    /// "..."` in the config file.
    #[arg(long)]
    pub mining_public_key: Option<String>,
}
