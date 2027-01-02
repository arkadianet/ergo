//! Exercise both entry points, including actual clap parsing. In particular
//! an explicit false must be distinguishable from a missing boolean.

use super::{minimal_cli, temp_toml};
use crate::config::{Cli, Network, NodeConfig, StateType};
use clap::Parser;

const PROFILES: [&str; 5] = ["archive", "explorer", "miner", "fast-sync", "light"];
// State, transaction verification, retention, UTXO bootstrap in mode order.
const MODES: [(&str, bool, i32, bool); 6] = [
    ("utxo", true, -1, false),
    ("utxo", true, -1, true),
    ("utxo", true, 1024, false),
    ("utxo", true, 1024, true),
    ("digest", true, -1, false),
    ("digest", false, 0, false),
];

fn load(source: &str, args: &[&str]) -> Result<NodeConfig, String> {
    let file = temp_toml(source);
    let cli = Cli::try_parse_from(
        ["ergo-node", "--config", file.path().to_str().unwrap()]
            .into_iter()
            .chain(args.iter().copied()),
    )
    .unwrap();
    NodeConfig::load(cli)
}

fn check_preset(name: &str, config: &NodeConfig) {
    let light = name == "light";
    let miner = name == "miner";
    let explorer = name == "explorer";
    let fast = name == "fast-sync";
    assert_eq!(
        config.state_type,
        if light {
            StateType::Digest
        } else {
            StateType::Utxo
        }
    );
    assert_eq!(config.verify_transactions, !light);
    assert_eq!(config.blocks_to_keep, if light { 0 } else { -1 });
    assert_eq!(config.utxo_bootstrap, fast);
    assert_eq!(config.nipopow_bootstrap, fast);
    assert_eq!(config.p2p_nipopows, 2);
    assert_eq!(config.mempool_config.enabled, !light);
    assert_eq!(config.indexer_config.enabled, explorer || miner);
    assert_eq!(config.api_readiness.require_indexer, explorer);
    assert!(!config.api_readiness.require_wallet);
    assert_eq!(config.api_bind, Some("127.0.0.1:9099".parse().unwrap()));
    assert!(config.api_public_url.is_none());
    assert!(config.api_key_hash.is_none());
    assert!(!config.allow_unauthenticated_legacy_mining);
    assert_eq!(config.mining_config.enabled, miner);
    assert_eq!(config.check_reemission_rules, miner);
    assert_eq!(config.mining_config.claim_storage_rent, miner);
    assert!(config.mining_config.use_external_miner);
    assert!(!config.mining_config.offline_generation);
    assert!(!config.mining_config.candidate_base_cache);
    assert!(config.unknown_keys.is_empty());
}

#[test]
fn presets_match_across_memory_file_and_cli() {
    check_preset("archive", &NodeConfig::from_toml("").unwrap());
    for name in PROFILES {
        let source = format!("[node]\nprofile = \"{name}\"\n");
        check_preset(name, &NodeConfig::from_toml(&source).unwrap());
        check_preset(name, &load(&source, &[]).unwrap());
        check_preset(name, &load("", &["--profile", name]).unwrap());
        let template = include_str!("../../../ergo-node.toml.example");
        check_preset(name, &load(template, &["--profile", name]).unwrap());
    }
}

#[test]
fn bundled_indexed_config_keeps_its_pinned_settings() {
    let source = include_str!("../../../ergo-node.toml");
    for name in ["archive", "miner", "explorer"] {
        let config = load(source, &["--profile", name]).unwrap();
        assert!(config.indexer_config.enabled);
        assert_eq!(config.api_readiness.require_indexer, name == "explorer");
        assert!(!config.mining_config.enabled);
        assert!(!config.mining_config.claim_storage_rent);
    }
    for name in ["light", "fast-sync"] {
        let error = load(source, &["--profile", name]).unwrap_err();
        assert!(
            error.contains(name) && error.contains("[indexer]"),
            "{error}"
        );
    }
}

#[test]
fn fully_specified_modes_override_every_preset() {
    for (state, verify, keep, bootstrap) in MODES {
        let source = format!(
            r#"
            [node]
            state_type = '{state}'
            verify_transactions = {verify}
            blocks_to_keep = {keep}
            utxo.utxo_bootstrap = {bootstrap}
            nipopow.nipopow_bootstrap = false
            [mining]
            enabled = false
            claim_storage_rent = false
            [indexer]
            enabled = false
            [api.readiness]
            require_indexer = false
            "#
        );
        for name in PROFILES {
            let config = load(&source, &["--profile", name]).unwrap();
            assert_eq!(config.state_type.as_str(), state);
            assert_eq!(config.verify_transactions, verify);
            assert_eq!(config.blocks_to_keep, keep);
            assert_eq!(config.utxo_bootstrap, bootstrap);
            assert!(!config.nipopow_bootstrap);
            assert_eq!(config.mempool_config.enabled, state == "utxo");
            assert!(!config.mining_config.enabled);
            assert!(!config.mining_config.claim_storage_rent);
            assert!(!config.indexer_config.enabled);
            assert!(!config.api_readiness.require_indexer);
        }
    }
}

#[test]
fn cli_selects_one_profile_and_network_independently() {
    let source = "network = 'testnet'\n[node]\nprofile = 'miner'\n";
    let config = load(source, &["--profile", "light"]).unwrap();
    check_preset("light", &config);
    assert_eq!(config.network, Network::Testnet);
    let config = load(source, &["--network", "mainnet", "--profile=archive"]).unwrap();
    check_preset("archive", &config);
    assert_eq!(config.network, Network::Mainnet);
    let config = load(source, &["--network", "mainnet"]).unwrap();
    check_preset("miner", &config);
    assert_eq!(config.network, Network::Mainnet);

    let dir = tempfile::tempdir().unwrap();
    let cli = Cli::parse_from([
        "ergo-node",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--profile",
        "explorer",
    ]);
    check_preset("explorer", &NodeConfig::load(cli).unwrap());
}

#[test]
fn explicit_fields_override_even_a_cli_selected_profile() {
    let source = r#"
        [node]
        profile = "light"
        keep_versions = 412
        [node.nipopow]
        nipopow_bootstrap = false
        p2p_nipopows = 3
        [api]
        disabled = true
        [indexer]
        enabled = false
    "#;
    let config = load(source, &["--profile", "fast-sync", "--mempool-disabled"]).unwrap();
    assert!(config.utxo_bootstrap);
    assert!(!config.nipopow_bootstrap);
    assert_eq!(config.p2p_nipopows, 3);
    assert_eq!(config.state_type, StateType::Utxo);
    assert_eq!(config.indexer_config.rollback_window, 412);
    assert!(!config.indexer_config.enabled);
    assert!(!config.mempool_config.enabled);
    assert!(config.api_bind.is_none());
}

#[test]
fn explorer_readiness_respects_explicit_fields_and_keeps_read_limits() {
    let source = r#"
        [node]
        profile = "explorer"
        [api]
        bind = "127.0.0.1:19099"
        readiness = { require_indexer = false, tip_max_age_ms = 10000 }
        [api.limits]
        burst = 55.0
        [indexer]
        db_filename = "history.redb"
        poll_idle_ms = 250
    "#;
    for config in [
        NodeConfig::from_toml(source).unwrap(),
        load(source, &[]).unwrap(),
    ] {
        assert!(config.indexer_config.enabled);
        assert_eq!(config.indexer_config.db_filename, "history.redb");
        assert_eq!(config.indexer_config.poll_idle_ms, 250);
        assert_eq!(config.api_bind.unwrap().port(), 19099);
        assert!(!config.api_readiness.require_indexer);
        assert_eq!(config.api_readiness.tip_max_age_ms, 10000);
        assert_eq!(config.api_limits.burst, 55.0);
    }
    let config = load(
        "api.readiness.tip_max_age_ms = 10000",
        &["--profile", "explorer"],
    )
    .unwrap();
    assert!(config.api_readiness.require_indexer);
    let config = load("indexer.enabled = false", &["--profile", "explorer"]).unwrap();
    assert!(!config.indexer_config.enabled);
    assert!(!config.api_readiness.require_indexer);
}

#[test]
fn miner_only_defaults_to_an_index_when_it_can_and_will_claim() {
    for (overrides, mining, indexed, claims) in [
        ("mining.enabled = false", false, false, false),
        (
            "mining = { claim_storage_rent = false }",
            true,
            false,
            false,
        ),
        ("indexer.enabled = false", true, false, false),
        (
            "indexer.enabled = true\nmining.claim_storage_rent = false",
            true,
            true,
            false,
        ),
        ("mining.claim_storage_rent = true", true, true, true),
        ("node.utxo.utxo_bootstrap = true", true, false, false),
        ("node.blocks_to_keep = 1024", true, false, false),
    ] {
        let source = format!("node.profile = 'miner'\n{overrides}\n");
        for config in [
            NodeConfig::from_toml(&source).unwrap(),
            load(&source, &[]).unwrap(),
        ] {
            assert_eq!(config.mining_config.enabled, mining, "{source}");
            assert_eq!(config.check_reemission_rules, mining, "{source}");
            assert_eq!(config.indexer_config.enabled, indexed, "{source}");
            assert_eq!(config.mining_config.claim_storage_rent, claims, "{source}");
        }
    }
}

#[test]
fn explicit_mining_flags_and_settings_survive_profile_expansion() {
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let source = r#"
        [mining]
        enabled = false
        max_storage_rent_claims = 8
        block_candidate_generation_interval_ms = 150
        miner_public_key_hex = "overridden on the CLI"
    "#;
    let config = load(
        source,
        &[
            "--profile",
            "miner",
            "--mining-enabled",
            "--mining-public-key",
            key,
        ],
    )
    .unwrap();
    check_preset("miner", &config);
    assert_eq!(config.mining_config.max_storage_rent_claims, 8);
    assert_eq!(
        config.mining_config.block_candidate_generation_interval_ms,
        150
    );
    assert_eq!(
        config.mining_config.miner_public_key_hex.as_deref(),
        Some(key)
    );
}

#[test]
fn fast_miner_can_be_selected_from_either_starting_point() {
    let source = r#"
        [node]
        profile = "miner"
        [node.utxo]
        utxo_bootstrap = true
        [node.nipopow]
        nipopow_bootstrap = true
    "#;
    for config in [
        load("node.profile = 'fast-sync'", &["--mining-enabled"]).unwrap(),
        load(source, &[]).unwrap(),
    ] {
        assert!(config.mining_config.enabled);
        assert!(config.check_reemission_rules);
        assert!(config.utxo_bootstrap && config.nipopow_bootstrap);
        assert!(!config.indexer_config.enabled);
        assert!(!config.mining_config.claim_storage_rent);
    }
}

#[test]
fn snapshot_header_anchor_requires_overriding_the_proof_default() {
    let mut source = format!(
        "node.profile = 'fast-sync'\nchain.checkpoint = {{ height = 500, block_id = '{}' }}\n",
        "ab".repeat(32)
    );
    let error = load(&source, &[]).unwrap_err();
    assert!(
        error.contains("fast-sync")
            && error.contains("checkpoint")
            && error.contains("nipopow_bootstrap = false"),
        "{error}"
    );
    source.push_str("node.nipopow.nipopow_bootstrap = false\n");
    let config = load(&source, &[]).unwrap();
    assert!(config.utxo_bootstrap);
    assert!(!config.nipopow_bootstrap);
    assert_eq!(config.header_checkpoint.unwrap().height, 500);
}

#[test]
fn named_profiles_keep_unknown_key_reporting_and_pruning_checks() {
    let source = "node.profile = 'archive'\nnode.blocks_to_keep = 1024\nmining.old = true";
    let config = load(source, &[]).unwrap();
    assert_eq!(config.blocks_to_keep, 1024);
    assert_eq!(config.unknown_keys, ["mining.old"]);
    let error = load("node.blocks_to_keep = 1", &["--profile", "archive"]).unwrap_err();
    assert!(
        error.contains("archive") && error.contains("rollback-window"),
        "{error}"
    );
    let error = load("node.profiles = 'light'", &[]).unwrap_err();
    assert!(error.contains("unknown field `profiles`"), "{error}");
}

#[test]
fn legacy_modes_and_dormant_settings_keep_their_behavior() {
    for (state, verify, keep, bootstrap) in MODES {
        let file = temp_toml(&format!(
            "[node]\nstate_type = '{state}'\nverify_transactions = {verify}\nblocks_to_keep = {keep}\n\
             [node.utxo]\nutxo_bootstrap = {bootstrap}\n\
             [mining]\nclaim_storage_rent = true\n[api.readiness]\nrequire_indexer = true"
        ));
        let config = NodeConfig::load(minimal_cli(Some(&file))).unwrap();
        assert_eq!(config.state_type.as_str(), state);
        assert_eq!(config.verify_transactions, verify);
        assert_eq!(config.blocks_to_keep, keep);
        assert_eq!(config.utxo_bootstrap, bootstrap);
        assert!(!config.nipopow_bootstrap);
        assert!(!config.indexer_config.enabled);
        assert!(!config.mining_config.enabled);
        assert!(config.mining_config.claim_storage_rent);
        assert!(config.api_readiness.require_indexer);
    }
}

#[test]
fn bad_profile_names_fail_at_the_input_boundary() {
    for bad in ["", "archival", "fast_sync", "mining-full", "unknown"] {
        let source = format!("[node]\nprofile = '{bad}'");
        let cli_error = Cli::try_parse_from(["ergo-node", "--profile", bad]).unwrap_err();
        for error in [
            cli_error.to_string(),
            load(&source, &[]).unwrap_err(),
            NodeConfig::from_toml(&source).unwrap_err(),
        ] {
            assert!(error.contains("profile"), "{error}");
            assert!(
                error.contains("archive") && error.contains("fast-sync"),
                "{error}"
            );
        }
    }
    assert!(
        Cli::try_parse_from(["ergo-node", "--profile", "light", "--profile", "miner"]).is_err()
    );
    assert!(Cli::try_parse_from(["ergo-node", "--profile", "archive", "init"]).is_err());
    let error = load("[node]\nprofile = 2", &[]).unwrap_err();
    assert!(
        error.contains("line 2") && error.contains("profile"),
        "{error}"
    );
}

#[test]
fn incompatible_overrides_identify_the_profile_and_the_fix() {
    for (name, overrides, key, remedy) in [
        (
            "archive",
            "node.nipopow.nipopow_bootstrap = true",
            "nipopow_bootstrap",
            "nipopow_bootstrap = false",
        ),
        (
            "explorer",
            "node.blocks_to_keep = 1024",
            "blocks_to_keep",
            "enabled = false",
        ),
        (
            "explorer",
            "node.utxo.utxo_bootstrap = true",
            "utxo_bootstrap",
            "Disable the indexer",
        ),
        (
            "explorer",
            "indexer.enabled = false\napi.readiness.require_indexer = true",
            "indexer",
            "require_indexer = false",
        ),
        (
            "miner",
            "indexer.enabled = false\nmining.claim_storage_rent = true",
            "indexer",
            "claim_storage_rent = false",
        ),
        (
            "miner",
            "mining.enabled = false\nmining.claim_storage_rent = true",
            "mining",
            "claim_storage_rent = false",
        ),
        (
            "miner",
            "node.utxo.utxo_bootstrap = true\nmining.claim_storage_rent = true",
            "indexer",
            "claim_storage_rent = false",
        ),
        (
            "miner",
            "mining.miner_public_key_hex = '00'",
            "miner_public_key_hex",
            "33 bytes",
        ),
        (
            "fast-sync",
            "indexer.enabled = true",
            "utxo_bootstrap",
            "Disable the indexer",
        ),
        (
            "fast-sync",
            "node.utxo.utxo_bootstrap = false",
            "nipopow_bootstrap",
            "utxo_bootstrap = true",
        ),
        (
            "fast-sync",
            "chain.genesis_id = ''",
            "genesis_id",
            "nipopow_bootstrap",
        ),
        (
            "fast-sync",
            "node.nipopow.p2p_nipopows = 0",
            "p2p_nipopows",
            ">= 1",
        ),
        (
            "light",
            "node.state_type = 'utxo'",
            "verify_transactions",
            "digest",
        ),
        (
            "light",
            "node.blocks_to_keep = -1",
            "verify_transactions",
            "blocks_to_keep = 0",
        ),
        (
            "light",
            "node.utxo.utxo_bootstrap = true",
            "utxo_bootstrap",
            "utxo_bootstrap = false",
        ),
        ("light", "mining.enabled = true", "mining", "Disable mining"),
        (
            "light",
            "indexer.enabled = true",
            "indexer",
            "enabled = false",
        ),
    ] {
        let source = format!("node.profile = '{name}'\n{overrides}");
        for error in [
            NodeConfig::from_toml(&source).unwrap_err(),
            load(overrides, &["--profile", name]).unwrap_err(),
        ] {
            assert!(
                error.contains(name) && error.contains(key) && error.contains(remedy),
                "{source}: {error}"
            );
        }
    }
    let err = load("node.profile = 'light'", &["--mining-enabled"]).unwrap_err();
    assert!(err.contains("light") && err.contains("mining"), "{err}");
}
