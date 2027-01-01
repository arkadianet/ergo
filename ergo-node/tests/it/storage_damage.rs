//! Starting a node over damaged files, and the modes of the files it creates.

use crate::common::{make_test_config, spawn_node};
use std::path::{Path, PathBuf};

fn moved_aside(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("peers.redb.corrupt-"))
        .collect()
}

async fn start_error(dir: &Path) -> String {
    match ergo_node::run_inner(make_test_config(dir.to_path_buf())).await {
        Err(error) => error.to_string(),
        Ok(handle) => {
            handle.shutdown().await.unwrap();
            panic!("the node must not start over a damaged state database");
        }
    }
}

#[tokio::test]
async fn a_damaged_peer_database_does_not_stop_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.redb");
    let start = || async {
        spawn_node(make_test_config(dir.path().to_path_buf()))
            .await
            .shutdown()
            .await
            .unwrap()
    };
    start().await;
    assert!(moved_aside(dir.path()).is_empty());
    let good = std::fs::read(&path).unwrap();
    let mut half = good.clone();
    half[4096..].fill(0xa5);
    for (count, bytes) in [b"no database".to_vec(), good[..5000].to_vec(), half]
        .into_iter()
        .enumerate()
    {
        std::fs::write(&path, &bytes).unwrap();
        start().await;
        let kept = moved_aside(dir.path());
        assert_eq!(kept.len(), count + 1, "{kept:?}");
        assert!(kept.iter().any(|old| std::fs::read(old).unwrap() == bytes));
    }
}

#[tokio::test]
async fn a_damaged_state_database_is_named_with_the_next_step() {
    let dir = tempfile::tempdir().unwrap();
    spawn_node(make_test_config(dir.path().to_path_buf()))
        .await
        .shutdown()
        .await
        .unwrap();
    let path = dir.path().join("state.redb");
    let good = std::fs::read(&path).unwrap();
    let mut pages = good.clone();
    pages[4096..].fill(0xa5);
    for bytes in [good[..good.len() / 2].to_vec(), b"garbage".to_vec(), pages] {
        std::fs::write(&path, &bytes).unwrap();
        let error = start_error(dir.path()).await;
        assert!(
            error.contains("state.redb cannot be used")
                && error.contains("ergo-node restore")
                && error.contains("keep the original directory intact")
                && error.contains("`blocks-<store id>/`")
                && error.contains("`old-blocks-<id>.redb`")
                && error.contains("`state.tree/`"),
            "{error}"
        );
        // Nothing is thrown away on the operator's behalf.
        assert_eq!(std::fs::metadata(&path).unwrap().len(), bytes.len() as u64);
    }
}

#[tokio::test]
async fn tree_damage_includes_recovery_advice_for_the_complete_state() {
    let dir = tempfile::tempdir().unwrap();
    spawn_node(make_test_config(dir.path().to_path_buf()))
        .await
        .shutdown()
        .await
        .unwrap();
    let checkpoint = std::fs::read_dir(dir.path().join("state.tree"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("00000001.checkpoint");
    let mut bytes = std::fs::read(&checkpoint).unwrap();
    bytes[28] ^= 1;
    std::fs::write(&checkpoint, &bytes).unwrap();

    let error = start_error(dir.path()).await;
    for part in [
        "00000001.checkpoint",
        "state.redb cannot be used",
        "blocks-<store id>/",
        "state.tree/",
        "ergo-node restore",
    ] {
        assert!(error.contains(part), "{error}");
    }
    assert_eq!(std::fs::read(checkpoint).unwrap(), bytes);
}

#[cfg(unix)]
#[tokio::test]
async fn new_files_are_private_and_existing_ones_keep_their_mode() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("parent").join("data");
    let start = || async {
        let mut config = make_test_config(dir.clone());
        config.indexer_config.enabled = true;
        let handle = spawn_node(config).await;
        // The file index opens on its own worker after block recovery.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !dir.join("indexer.redb.files/LOCK").is_file() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker created its private index");
        handle.shutdown().await.unwrap()
    };
    start().await;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("indexer.redb.files")), 0o700);
    assert!(!dir.join("indexer.redb").exists());
    let names = [
        "state.redb",
        "peers.redb",
        "indexer.redb.files/LOCK",
        "webhooks.redb",
        ".ergo-node.lock",
    ];
    for name in names {
        assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
    }
    let chmod = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    chmod(&dir, 0o755);
    chmod(&dir.join("indexer.redb.files"), 0o750);
    for name in names.iter().filter(|name| **name != "webhooks.redb") {
        chmod(&dir.join(name), 0o644);
    }
    start().await;
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(mode(&dir.join("indexer.redb.files")), 0o750);
    for name in names.iter().filter(|name| **name != "webhooks.redb") {
        assert_eq!(mode(&dir.join(name)), 0o644, "{name}");
    }
}
