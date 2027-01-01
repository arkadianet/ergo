//! The derived database can fund conversion on its own volume. Its
//! configured filename also fixes the location of the new file index.
use super::NodeError;
use crate::{
    config::NodeConfig,
    data_upgrade::{available_space, DataDirectoryLock},
};
use ergo_indexer::files::{upgrade, Anchor};
use ergo_state::{maintenance::upgrade::check_index_source, store::StateError};
use std::{
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
use tracing::{info, warn};

pub(super) struct Plan {
    legacy: PathBuf,
    genesis: Option<[u8; 32]>,
    expected: &'static str,
}

impl Plan {
    pub fn for_node(config: &NodeConfig, expected: &'static str) -> Option<Self> {
        if !config.indexer_config.enabled
            || config.auto_upgrade_keep_stale_indexer
            || !config.auto_upgrade_legacy
        {
            return None;
        }
        let legacy = config.data_dir.join(&config.indexer_config.db_filename);
        match upgrade::needed(&legacy) {
            Ok(false) => None,
            Err(error) => {
                warn!(%error, path=%legacy.display(), "preserving an unrecognized index path");
                None
            }
            Ok(true) => Some(Self {
                legacy,
                genesis: config.genesis_id.or(config.chain_spec.genesis.header_id),
                expected,
            }),
        }
    }

    pub fn on_volume(&self, dir: &Path) -> bool {
        let Some(parent) = self.legacy.parent() else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            dir.metadata()
                .and_then(|d| Ok(d.dev() == parent.metadata()?.dev()))
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            std::fs::canonicalize(dir)
                .is_ok_and(|a| std::fs::canonicalize(parent).is_ok_and(|b| a == b))
        }
    }

    pub async fn run(self, state: &Path, lock: &Arc<DataDirectoryLock>) -> Result<(), NodeError> {
        let lock = lock.clone();
        let state = state.to_owned();
        crate::maintenance::run_cancellable(move |cancel| {
            let _lock = lock;
            let dir = state.parent().ok_or("state database has no parent")?;
            let previous = available_space(dir)?;
            let mut last = Instant::now();
            let result = upgrade::reclaim(&self.legacy, |old| {
                let (height, head) = check_index_source(&state, self.expected, self.genesis,
                    (old.height, old.head), |height, total| {
                        if cancel.load(Ordering::Acquire) {
                            return Err(StateError::OperatorInterrupted);
                        }
                        if height == 0 || height == total || last.elapsed() >= Duration::from_secs(10) {
                            info!(height,total,old_height=old.height,path=%self.legacy.display(),
                                "checking the applied history for an index rebuild");
                            last = Instant::now();
                        }
                        Ok(())
                    }).map_err(std::io::Error::other)?;
                Ok(Anchor { height, head })
            });
            if cancel.load(Ordering::Acquire) {
                return Err(Box::new(StateError::OperatorInterrupted) as NodeError);
            }
            let available = available_space(dir)?;
            match result {
                Ok(true) => info!(path=%self.legacy.display(), volume=%dir.display(),
                    before_bytes=previous, available_bytes=available, "previous derived index retired"),
                Ok(false) => {}
                Err(error) => warn!(%error, path=%self.legacy.display(),available_bytes=available,
                    "could not finish index reclamation. Keeping any remaining files and checking actual free space"),
            }
            Ok(())
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn config(dir: &Path) -> NodeConfig {
        let cli = crate::config::Cli::parse_from([
            "ergo-node",
            "--network",
            "devnet",
            "--peers",
            "127.0.0.1:1",
            "--data-dir",
            dir.to_str().unwrap(),
        ]);
        let mut config = NodeConfig::load(cli).unwrap();
        config.indexer_config.enabled = true;
        config.auto_upgrade_legacy = true;
        config.auto_upgrade_keep_stale_indexer = false;
        config
    }

    #[test]
    fn only_an_enabled_automatic_upgrade_plans_to_reclaim_the_derived_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        let old = dir.path().join(&config.indexer_config.db_filename);
        assert!(Plan::for_node(&config, "utxo").is_none());
        drop(ergo_indexer::IndexerStore::open(&old).unwrap());
        let plan = |config: &NodeConfig| Plan::for_node(config, "utxo");
        assert!(plan(&config).unwrap().on_volume(dir.path()));
        config.indexer_config.enabled = false;
        assert!(plan(&config).is_none());
        config.indexer_config.enabled = true;
        config.auto_upgrade_legacy = false;
        assert!(plan(&config).is_none());
        config.auto_upgrade_legacy = true;
        config.auto_upgrade_keep_stale_indexer = true;
        assert!(plan(&config).is_none());
        config.auto_upgrade_keep_stale_indexer = false;
        std::fs::create_dir(ergo_indexer::files::directory(&old)).unwrap();
        assert!(plan(&config).is_none());
        assert!(old.exists());
    }

    #[tokio::test]
    async fn a_missing_state_keeps_the_index_and_a_checked_state_can_fund_the_upgrade(
    ) -> Result<(), NodeError> {
        let dir = tempfile::tempdir()?;
        let lock = Arc::new(DataDirectoryLock::acquire(dir.path())?);
        let config = config(dir.path());
        let path = dir.path().join("state.redb");
        let old = dir.path().join(&config.indexer_config.db_filename);
        drop(ergo_indexer::IndexerStore::open(&old)?);
        Plan::for_node(&config, "utxo")
            .unwrap()
            .run(&path, &lock)
            .await?;
        assert!(old.exists());
        assert!(!path.exists());
        {
            let mut state = ergo_state::store::StateStore::open(&path)?;
            state.initialize_genesis(&[([3; 32], vec![5; 40])])?;
            state.shutdown_cleanly()?;
        }
        let plan = super::super::block_upgrade::preflight(&path, &lock, &mut None)
            .await?
            .unwrap();
        let index = Plan::for_node(&config, "utxo");
        let mut state = super::super::block_upgrade::open(&path, &lock, plan, index, || {
            ergo_state::store::StateStore::open(&path).map_err(Into::into)
        })
        .await?;
        assert!(!old.exists());
        assert!(!upgrade::needed(&old)?);
        assert_eq!(state.height(), 0);
        state.shutdown_cleanly()?;
        Ok(())
    }
}
