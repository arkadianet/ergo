//! Production wiring: the dedicated indexer serves reads and drains on shutdown.
use ergo_indexer::files::{directory, Anchor, Index};
use std::time::Duration;

use super::common::{make_test_config, spawn_node};

#[tokio::test]
async fn indexer_worker_shutdown_releases_database_for_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..2 {
        let mut config = make_test_config(tmp.path().to_path_buf());
        config.indexer_config.enabled = true;
        config.indexer_config.poll_idle_ms = 60_000;
        let index_path = tmp.path().join(&config.indexer_config.db_filename);
        let handle = spawn_node(config).await;
        let url = format!("http://{}/api/v1/indexer/status", handle.api_addr.unwrap());
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let status: serde_json::Value = client
                    .get(&url)
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_ne!(status["status"], "halted", "{status}");
                if status["status"] == "caught_up" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker should reach idle and API remain responsive");
        let files = directory(&index_path);
        assert!(files.join("LOCK").is_file());
        let reopen = || Index::open(&files, Anchor::default(), 0, |_| Ok(None));
        assert!(reopen().is_err(), "worker must hold the writer lock");
        tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
            .await
            .expect("shutdown must interrupt the 60-second idle sleep")
            .expect("clean shutdown");
        let store = reopen().expect("shutdown must release the file index");
        assert_eq!(store.window().tip().anchor, Anchor::default());
        assert!(
            !index_path.exists(),
            "a new node must not create the old table index"
        );
    }
}
