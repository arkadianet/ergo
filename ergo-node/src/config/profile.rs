//! Operator shortcuts. Expand only missing settings, before the existing
//! mode and subsystem checks. Nothing downstream needs to know the profile.

use super::toml_sections::TomlConfig;
use super::{NodeConfig, StateType};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperatorProfile {
    /// Full UTXO archive from genesis (default).
    Archive,
    /// Archive with the extra-index and index-aware API readiness.
    Explorer,
    /// External mining with storage-rent claims when history is available.
    Miner,
    /// UTXO snapshot and NiPoPoW bootstrap, without historical blocks.
    FastSync,
    /// Headers only, without transaction verification or a mempool.
    Light,
}

impl OperatorProfile {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Explorer => "explorer",
            Self::Miner => "miner",
            Self::FastSync => "fast-sync",
            Self::Light => "light",
        }
    }

    pub(super) fn apply(self, config: &mut TomlConfig) {
        let node = &mut config.node;
        match self {
            // Mode 1 is already the field-level default. Keep a single
            // source of defaults for explicit and implicit archives.
            Self::Archive => {}
            Self::Explorer => {
                let indexed = *config.indexer.enabled.get_or_insert(true);
                if !config.explicit.require_indexer {
                    config.api.readiness.require_indexer = indexed;
                }
            }
            Self::Miner => {
                if !config.explicit.mining_enabled {
                    config.mining.enabled = true;
                }
                // Only start an implicit index for self-claims. A snapshot
                // or pruned miner can still build candidates. Let explicit
                // incompatible requests reach the usual validation gates.
                if config.mining.enabled
                    && !node.utxo.utxo_bootstrap.unwrap_or(false)
                    && node.blocks_to_keep.is_none_or(|keep| keep == -1)
                {
                    let claim =
                        !config.explicit.claim_storage_rent || config.mining.claim_storage_rent;
                    let indexed = *config.indexer.enabled.get_or_insert(claim);
                    if !config.explicit.claim_storage_rent {
                        config.mining.claim_storage_rent = indexed;
                    }
                }
            }
            Self::FastSync => {
                node.utxo.utxo_bootstrap.get_or_insert(true);
                node.nipopow.nipopow_bootstrap.get_or_insert(true);
            }
            Self::Light => {
                node.state_type
                    .get_or_insert_with(|| StateType::Digest.as_str().into());
                node.verify_transactions.get_or_insert(false);
                node.blocks_to_keep.get_or_insert(0);
            }
        }
    }
}

/// Legacy files can contain dormant settings. When an operator explicitly
/// selects a profile, report requests that cannot work with the overrides.
pub(super) fn validate_overrides(config: NodeConfig) -> Result<NodeConfig, String> {
    if config.mining_config.claim_storage_rent && !config.mining_config.enabled {
        return Err("[mining] claim_storage_rent = true requires mining. \
            Set [mining] enabled = true or claim_storage_rent = false."
            .into());
    }
    if config.api_readiness.require_indexer && !config.indexer_config.enabled {
        return Err(
            "[api.readiness] require_indexer = true would keep the node unready. \
            Set [indexer] enabled = true on a full archive or require_indexer = false."
                .into(),
        );
    }
    Ok(config)
}

/// Most TOML fields are Options. These three belong to MiningConfig and
/// ProbePolicy, where Serde fills in `false` before profile selection.
/// Inspect the parsed keys once so an explicit `false` always wins, even
/// in inline tables and dotted keys. Keep the shared schemas authoritative.
#[derive(Debug, Default)]
pub(super) struct ExplicitSettings {
    mining_enabled: bool,
    claim_storage_rent: bool,
    require_indexer: bool,
}

impl ExplicitSettings {
    pub(super) fn from_table(table: &toml::de::DeTable<'_>) -> Self {
        let mining = table.get("mining").map(|value| value.get_ref());
        let readiness = table
            .get("api")
            .and_then(|api| api.get_ref().get("readiness"));
        Self {
            mining_enabled: mining.is_some_and(|m| m.get("enabled").is_some()),
            claim_storage_rent: mining.is_some_and(|m| m.get("claim_storage_rent").is_some()),
            require_indexer: readiness
                .is_some_and(|r| r.get_ref().get("require_indexer").is_some()),
        }
    }
}
