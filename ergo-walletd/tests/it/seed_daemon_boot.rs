//! Production-shaped seed startup: load protected credentials, prepare before
//! creating Tokio, serve real TCP requests, and restart the standalone store.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ergo_walletd::config::{Cli, Config, LoadedConfig};
use ergo_walletd::{prepare, run_until, Daemon};
use reqwest::blocking::{Client, Response};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use crate::node_api::{seeded_node, serve_node_api, NODE_API_KEY, TIP_HEIGHT};
use crate::support::PATIENCE;

pub(super) const LOCAL_KEY: &str = "wallet-daemon-boot-local-credential";
pub(super) const PASSWORD: &str = "seed-boot-password";
const LIFECYCLE_STATUS: &str = "/api/v1/wallet/lifecycle/status";
const DESCRIPTORS: &str = concat!(
    "version = 1\n",
    "[[keys]]\n",
    "path = \"m/44'/429'/0'/0/0\"\n",
    "public_key = \"0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2\"\n",
);

fn write_key(path: &Path, value: &[u8]) {
    std::fs::write(path, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn quote_path(path: &Path) -> String {
    serde_json::to_string(path.to_str().expect("temporary paths are UTF-8")).unwrap()
}

pub(super) fn write_config(
    root: &Path,
    data_dir: &Path,
    mode: &str,
    node_url: &str,
    address: SocketAddr,
) -> PathBuf {
    let node_key = root.join("node-key");
    let local_key = root.join("local-key");
    write_key(&node_key, NODE_API_KEY);
    write_key(&local_key, LOCAL_KEY.as_bytes());
    let mut mode_fields = format!("local_api_key_file = {}\n", quote_path(&local_key));
    if mode != "seed" {
        let descriptors = root.join("descriptors.toml");
        std::fs::write(&descriptors, DESCRIPTORS).unwrap();
        mode_fields.push_str(&format!("descriptor_file = {}\n", quote_path(&descriptors)));
    }
    let path = root.join(format!("{mode}.toml"));
    std::fs::write(
        &path,
        format!(
            "mode = \"{mode}\"\nnetwork = \"mainnet\"\ndata_dir = {}\n\
             node_url = \"{node_url}\"\napi_key_file = {}\n{mode_fields}\
             sync_interval = \"1s\"\nsync_batch = 8\nblocks_page = 1\n\
             tcp_fallback = \"{address}\"\nshutdown_timeout_secs = {}\n",
            quote_path(data_dir),
            quote_path(&node_key),
            PATIENCE.as_secs(),
        ),
    )
    .unwrap();
    path
}

pub(super) fn load(path: &Path) -> LoadedConfig {
    Config::load(Cli {
        command: None,
        config: path.to_path_buf(),
        mode: None,
        local_api_key_file: None,
        network: None,
        data_dir: None,
        node_url: None,
        api_key_file: None,
        descriptor_file: None,
        sync_interval: None,
        sync_batch: None,
        blocks_page: None,
        unix_socket: None,
        tcp_fallback: None,
        unseal_key_file: None,
    })
    .unwrap()
}

pub(super) fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

pub(super) struct RunningDaemon {
    pub(super) url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl RunningDaemon {
    pub(super) fn start(daemon: Daemon, address: SocketAddr, client: &Client) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let worker = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let result = runtime
                .block_on(run_until(daemon, async move {
                    let _ = stopped.await;
                    Ok(())
                }))
                .map_err(|error| error.to_string());
            // Wait for blocking tasks (an in-flight sync request, a draining
            // command): they hold the wallet database, which the next start
            // in this process must be able to open.
            runtime.shutdown_timeout(PATIENCE);
            result
        });
        let running = Self {
            url: format!("http://{address}"),
            stop: Some(stop),
            worker: Some(worker),
        };
        let deadline = Instant::now() + PATIENCE;
        loop {
            if request(
                client,
                &running.url,
                Method::GET,
                LIFECYCLE_STATUS,
                Some(LOCAL_KEY),
                None,
            )
            .is_ok()
            {
                return running;
            }
            assert!(
                Instant::now() < deadline,
                "seed daemon did not bind its TCP listener"
            );
            assert!(
                !running.worker.as_ref().unwrap().is_finished(),
                "seed daemon exited before listener startup"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(super) fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        self.worker
            .take()
            .unwrap()
            .join()
            .expect("seed daemon worker does not panic")
            .expect("seed daemon exits cleanly");
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) fn request(
    client: &Client,
    base_url: &str,
    method: Method,
    route: &str,
    key: Option<&str>,
    body: Option<Value>,
) -> Result<Response, reqwest::Error> {
    let mut request = client.request(method, format!("{}{route}", base_url.trim_end_matches('/')));
    if let Some(key) = key {
        request = request.header("api_key", key);
    }
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    request.send()
}

fn local_response(
    client: &Client,
    daemon: &RunningDaemon,
    method: Method,
    route: &str,
    body: Option<Value>,
) -> Response {
    let response = request(client, &daemon.url, method, route, Some(LOCAL_KEY), body).unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    response
}

pub(super) fn json_body(response: Response) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(&response.bytes().unwrap()).unwrap()
}

#[test]
fn seed_daemon_loads_separate_credentials_syncs_and_restarts_locked() {
    let node_dir = tempfile::tempdir().unwrap();
    let (store, _ids) = seeded_node(node_dir.path());
    let node = serve_node_api(&store);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let address = free_address();
    let config = write_config(dir.path(), &data, "seed", &node.url(), address);
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    // prepare performs blocking HTTP-client construction before Tokio exists.
    let daemon = RunningDaemon::start(prepare(load(&config)).unwrap(), address, &client);
    assert_eq!(
        json_body(local_response(
            &client,
            &daemon,
            Method::GET,
            LIFECYCLE_STATUS,
            None
        )),
        json!({"initialized": false, "locked": true})
    );
    for key in [None, Some(std::str::from_utf8(NODE_API_KEY).unwrap())] {
        let response = request(
            &client,
            &daemon.url,
            Method::GET,
            LIFECYCLE_STATUS,
            key,
            None,
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    // DNS rebinding: a correctly authenticated request that names a foreign
    // host is refused before routing; the listener's own names are accepted.
    let rebound = client
        .get(format!("{}{LIFECYCLE_STATUS}", daemon.url))
        .header("host", format!("evil.example:{}", address.port()))
        .header("api_key", LOCAL_KEY)
        .send()
        .unwrap();
    assert_eq!(rebound.status(), StatusCode::FORBIDDEN);
    assert_eq!(rebound.headers()["cache-control"], "no-store");
    let named = client
        .get(format!("{}{LIFECYCLE_STATUS}", daemon.url))
        .header("host", format!("localhost:{}", address.port()))
        .header("api_key", LOCAL_KEY)
        .send()
        .unwrap();
    assert_eq!(named.status(), StatusCode::OK);
    // The local credential is not an operator credential accepted by the node.
    assert_eq!(
        request(
            &client,
            &node.url(),
            Method::GET,
            "/api/v1/wallet-sync/tip",
            Some(LOCAL_KEY),
            None
        )
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let initialized = json_body(local_response(
        &client,
        &daemon,
        Method::POST,
        "/api/v1/wallet/init",
        Some(json!({"pass": PASSWORD, "strength": 12})),
    ));
    assert_eq!(
        initialized["mnemonic"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        12
    );
    assert_eq!(
        json_body(local_response(
            &client,
            &daemon,
            Method::GET,
            LIFECYCLE_STATUS,
            None
        )),
        json!({"initialized": true, "locked": true})
    );
    let unlock = local_response(
        &client,
        &daemon,
        Method::POST,
        "/api/v1/wallet/unlock",
        Some(json!({"pass": PASSWORD})),
    );
    assert_eq!(unlock.status(), StatusCode::OK);
    let deadline = Instant::now() + PATIENCE;
    loop {
        let status = json_body(local_response(
            &client,
            &daemon,
            Method::GET,
            "/status",
            None,
        ));
        if status["scanCursor"]["height"] == TIP_HEIGHT
            && status["scanInvalidated"] == false
            && status["sync"]["type"] == "atTip"
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "seed sync did not reach authenticated node tip: {status}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    let addresses_before = json_body(local_response(
        &client,
        &daemon,
        Method::GET,
        "/api/v1/wallet/addresses",
        None,
    ));
    // Native addresses expose persisted master and first EIP-3 child metadata.
    assert_eq!(addresses_before["items"].as_array().unwrap().len(), 2);
    // Shut down while unlocked; prepare must never resurrect the master key.
    daemon.stop();
    let prepared = prepare(load(&config)).unwrap();
    assert!(
        prepared.is_sealed(),
        "a restarted seed wallet starts sealed"
    );
    let restarted = RunningDaemon::start(prepared, address, &client);
    assert_eq!(
        json_body(local_response(
            &client,
            &restarted,
            Method::GET,
            LIFECYCLE_STATUS,
            None
        )),
        json!({"initialized": true, "locked": true, "sealed": true})
    );
    // An application for the Scala node sees a locked wallet, which it unlocks,
    // and Scala's error body elsewhere.
    let status = local_response(&client, &restarted, Method::GET, "/wallet/status", None);
    assert_eq!(
        json_body(status),
        json!({"isInitialized": true, "isUnlocked": false, "changeAddress": "",
               "walletHeight": 0, "error": "", "sealed": true})
    );
    let refused = local_response(&client, &restarted, Method::GET, "/wallet/balances", None);
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    let refused: Value = serde_json::from_slice(&refused.bytes().unwrap()).unwrap();
    assert_eq!(refused["error"], 503);
    assert_eq!(refused["code"], "wallet_sealed");
    // Sealed: no wallet data is served, and the database on disk is ciphertext.
    let sealed = local_response(
        &client,
        &restarted,
        Method::GET,
        "/api/v1/wallet/addresses",
        None,
    );
    assert_eq!(sealed.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Message signing too: a sealed daemon holds no key.
    let sealed_sign = local_response(
        &client,
        &restarted,
        Method::POST,
        "/api/v1/wallet/messages/sign",
        Some(
            json!({"scheme": "rosen-intents-quote-v1", "key": {"path": "m/44'/429'/0'/0/0"},
                    "message": {"quote": "00"}, "allowSpendKey": true}),
        ),
    );
    assert_eq!(sealed_sign.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_slice(&sealed_sign.bytes().unwrap()).unwrap();
    assert_eq!(body["reason"], "wallet_sealed");
    let raw = std::fs::read(data.join("wallet.redb")).unwrap();
    assert!(!raw.starts_with(b"redb"), "wallet.redb must be encrypted");
    for item in addresses_before["items"].as_array().unwrap() {
        let address = item["address"].as_str().unwrap().as_bytes();
        assert!(raw.windows(address.len()).all(|window| window != address));
    }
    // A wrong password neither unseals nor unlocks.
    let wrong = local_response(
        &client,
        &restarted,
        Method::POST,
        "/api/v1/wallet/unlock",
        Some(json!({"pass": "wrong password"})),
    );
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        local_response(
            &client,
            &restarted,
            Method::GET,
            "/api/v1/wallet/addresses",
            None
        )
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Unlocking unseals the database and unlocks the engine.
    assert_eq!(
        local_response(
            &client,
            &restarted,
            Method::POST,
            "/api/v1/wallet/unlock",
            Some(json!({"pass": PASSWORD})),
        )
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        json_body(local_response(
            &client,
            &restarted,
            Method::GET,
            LIFECYCLE_STATUS,
            None
        )),
        json!({"initialized": true, "locked": false})
    );
    assert_eq!(
        json_body(local_response(
            &client,
            &restarted,
            Method::GET,
            "/api/v1/wallet/addresses",
            None
        )),
        addresses_before
    );
    assert_eq!(
        local_response(
            &client,
            &restarted,
            Method::POST,
            "/api/v1/wallet/lock",
            None
        )
        .status(),
        StatusCode::OK
    );
    restarted.stop();
}

#[test]
fn daemon_data_directories_refuse_mode_changes_and_keep_legacy_watch_usable() {
    let dir = tempfile::tempdir().unwrap();
    let address = free_address();
    let watch_data = dir.path().join("watch-data");
    let watch = write_config(
        dir.path(),
        &watch_data,
        "watch_only",
        "http://127.0.0.1:9",
        address,
    );
    drop(prepare(load(&watch)).unwrap());
    // A Phase 2 watch directory holds a cleartext database.
    drop(redb::Database::create(watch_data.join("wallet.redb")).unwrap());
    let seed = write_config(
        dir.path(),
        &watch_data,
        "seed",
        "http://127.0.0.1:9",
        address,
    );
    assert!(
        prepare(load(&seed)).is_err(),
        "watch directory must not become a seed wallet"
    );
    // Simulate a Phase 2 data directory without the new ownership marker.
    std::fs::remove_file(watch_data.join("wallet-mode")).unwrap();
    assert!(
        prepare(load(&seed)).is_err(),
        "legacy watch database must not be claimed by seed mode"
    );
    assert!(
        !watch_data.join("wallet-mode").exists(),
        "a refused conversion must not publish a seed marker"
    );
    drop(prepare(load(&watch)).expect("failed seed boot preserves legacy watch startup"));

    let seed_data = dir.path().join("seed-data");
    let seed = write_config(
        dir.path(),
        &seed_data,
        "seed",
        "http://127.0.0.1:9",
        address,
    );
    drop(prepare(load(&seed)).unwrap());
    let watch = write_config(
        dir.path(),
        &seed_data,
        "watch_only",
        "http://127.0.0.1:9",
        address,
    );
    assert!(
        prepare(load(&watch)).is_err(),
        "seed-owned directory must not expose watch reads"
    );
}

#[test]
fn watch_boot_refuses_a_secret_directory_even_without_a_seed_marker() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let config = write_config(
        dir.path(),
        &data,
        "watch_only",
        "http://127.0.0.1:9",
        free_address(),
    );
    drop(prepare(load(&config)).unwrap());
    std::fs::create_dir(data.join("wallet")).unwrap();
    std::fs::write(
        data.join("wallet/secret.json"),
        b"encrypted-secret-placeholder",
    )
    .unwrap();
    assert!(
        prepare(load(&config)).is_err(),
        "watch startup must refuse a directory containing a seed"
    );
}

#[test]
fn unseal_key_file_opens_the_database_at_start_without_unlocking() {
    let node_dir = tempfile::tempdir().unwrap();
    let (store, _ids) = seeded_node(node_dir.path());
    let node = serve_node_api(&store);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let address = free_address();
    let config = write_config(dir.path(), &data, "seed", &node.url(), address);
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    let daemon = RunningDaemon::start(prepare(load(&config)).unwrap(), address, &client);
    assert_eq!(
        local_response(
            &client,
            &daemon,
            Method::POST,
            "/api/v1/wallet/init",
            Some(json!({"pass": PASSWORD, "strength": 12})),
        )
        .status(),
        StatusCode::OK
    );
    daemon.stop();

    // The exported key opens the database; a wrong password exports nothing.
    let loaded = load(&config);
    assert!(ergo_walletd::seal::export_unseal_key(&loaded.config, "wrong").is_err());
    let key = ergo_walletd::seal::export_unseal_key(&loaded.config, PASSWORD).unwrap();
    let key_file = dir.path().join("unseal-key");
    write_key(&key_file, hex::encode(key.expose()).as_bytes());
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!(
            "{text}\n[security]\nunseal_key_file = {}\n",
            quote_path(&key_file)
        ),
    )
    .unwrap();
    let prepared = prepare(load(&config)).unwrap();
    assert!(!prepared.is_sealed());
    let restarted = RunningDaemon::start(prepared, address, &client);
    assert_eq!(
        json_body(local_response(
            &client,
            &restarted,
            Method::GET,
            LIFECYCLE_STATUS,
            None
        )),
        json!({"initialized": true, "locked": true})
    );
    // Wallet data is served while spending stays locked.
    let addresses = local_response(
        &client,
        &restarted,
        Method::GET,
        "/api/v1/wallet/addresses",
        None,
    );
    assert_eq!(addresses.status(), StatusCode::OK);
    restarted.stop();

    // A key file for another database is refused at start.
    write_key(&key_file, hex::encode([1u8; 32]).as_bytes());
    assert!(prepare(load(&config)).is_err());
}

/// Other key files beside the wallet's own, before and after it in every order:
/// a copy without the database key, the file of another wallet and one that
/// cannot be read. The daemon uses the wallet's own and leaves the rest alone.
#[test]
fn of_several_key_files_the_one_of_the_database_is_used() {
    ergo_wallet::storage::use_fast_keystore_kdf_for_tests();
    let node_dir = tempfile::tempdir().unwrap();
    let (store, _ids) = seeded_node(node_dir.path());
    let node = serve_node_api(&store);
    let client = Client::builder().timeout(PATIENCE).build().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let addresses = |daemon: &RunningDaemon| {
        json_body(local_response(
            &client,
            daemon,
            Method::GET,
            "/api/v1/wallet/addresses",
            None,
        ))
    };
    let post = |daemon: &RunningDaemon, path: &str, body: serde_json::Value| {
        local_response(&client, daemon, Method::POST, path, Some(body)).status()
    };
    let new_wallet = |name: &str| {
        let root = dir.path().join(name);
        std::fs::create_dir(&root).unwrap();
        let data = root.join("data");
        let address = free_address();
        let config = write_config(&root, &data, "seed", &node.url(), address);
        let daemon = RunningDaemon::start(prepare(load(&config)).unwrap(), address, &client);
        let init = json!({"pass": PASSWORD, "strength": 12});
        assert_eq!(post(&daemon, "/api/v1/wallet/init", init), StatusCode::OK);
        assert_eq!(
            post(&daemon, "/api/v1/wallet/unlock", json!({"pass": PASSWORD})),
            StatusCode::OK
        );
        let shown = addresses(&daemon);
        daemon.stop();
        let own = ergo_wallet::storage::SecretStorage::find_secret_file(&data.join("wallet"));
        (config, address, shown, own.unwrap())
    };
    let (config, address, shown, own) = new_wallet("own");
    let (_, _, _, other) = new_wallet("other");
    let copy = ergo_wallet::storage::SecretStorage::export_for_appkit(
        &own,
        &dir.path().join("copy"),
        PASSWORD,
    )
    .unwrap();
    let folder = own.parent().unwrap().to_path_buf();
    let mut others = Vec::new();
    for prefix in ["0", "z"] {
        for (name, bytes) in [
            ("copy", std::fs::read(&copy).unwrap()),
            ("other", std::fs::read(&other).unwrap()),
            ("broken", b"{".to_vec()),
        ] {
            let path = folder.join(format!("{prefix}-{name}.json"));
            std::fs::write(&path, &bytes).unwrap();
            others.push((path, bytes));
        }
    }

    let unlock_and_compare = |sealed: bool| {
        let prepared = prepare(load(&config)).unwrap();
        assert_eq!(prepared.is_sealed(), sealed);
        let daemon = RunningDaemon::start(prepared, address, &client);
        assert_ne!(
            post(&daemon, "/api/v1/wallet/unlock", json!({"pass": "wrong"})),
            StatusCode::OK
        );
        assert_eq!(
            post(&daemon, "/api/v1/wallet/unlock", json!({"pass": PASSWORD})),
            StatusCode::OK
        );
        assert_eq!(addresses(&daemon), shown);
        daemon.stop();
        for (path, bytes) in &others {
            assert_eq!(&std::fs::read(path).unwrap(), bytes, "{}", path.display());
        }
    };
    unlock_and_compare(true);

    // Opened at start with the exported key, the password still finds the file.
    let loaded = load(&config);
    let key = ergo_walletd::seal::export_unseal_key(&loaded.config, PASSWORD).unwrap();
    let key_file = dir.path().join("unseal-key");
    write_key(&key_file, hex::encode(key.expose()).as_bytes());
    let text = std::fs::read_to_string(&config).unwrap();
    let key_file = quote_path(&key_file);
    std::fs::write(
        &config,
        format!("{text}\n[security]\nunseal_key_file = {key_file}\n"),
    )
    .unwrap();
    unlock_and_compare(false);

    // Without the wallet's own file none fits.
    std::fs::remove_file(&own).unwrap();
    assert!(ergo_walletd::seal::export_unseal_key(&loaded.config, PASSWORD).is_err());
}
