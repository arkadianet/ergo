//! SANTA wire-tier conformance vectors, graded against both SANTA's own
//! expectation and an independent JVM verdict.
//!
//! The vectors under `test-vectors/santa/wire/` are vendored verbatim from
//! SANTA (<https://github.com/mwaddip/santa>, MIT License, Copyright (c) 2026
//! The SANTA Authors); `test-vectors/santa/README.md` records the commit.
//! Each `<op>.json` is paired with an `<op>.jvm.tsv` written by
//! `scripts/santa_wire_oracle/SantaWireOracle.scala`, which re-parses every
//! entry on sigma-state / ergo-core 6.0.7 under the entry's own
//! `VersionContext`; ergo 6.0.9 gives the same but for `SUPERSEDED_BY_609`,
//! whose rows are its own. SANTA and JVM agree except the exact supersessions
//! below; node differences are permitted only by the explicit list below. The three verdicts are:
//!
//! - SANTA's expectation: `error == "errored"` means the JVM rejects the bytes;
//!   otherwise they must round-trip to `expected_bytes_hex`, or to themselves
//!   when that field is absent;
//! - the JVM line: `REJECT <exception>` or `ACCEPT <re-serialized hex>`;
//! - the node: the entry's `kind` parsed at the entry's activated script
//!   version, then written back.
//!
//! Every vector file in the directory is graded, so a new family is covered by
//! adding its two files. Known differences must still diverge; all other
//! entries must agree. The three unparsed-soft-fork entries agree through
//! production codecs: vixen's size-flag stripping caused their reported coal.

use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::{read_ergo_box, write_ergo_box};
use ergo_ser::ergo_tree::{read_ergo_tree, write_ergo_tree};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;
use ergo_ser::sigma_value::{read_constant, read_value, write_constant, write_sigma_boolean};
use ergo_ser::transaction::{read_transaction, write_transaction};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

// Independently confirmed JVM/node differences. A fix must remove its entry.
const KNOWN_DIVERGENCES: &[(&str, &str)] = &[];

// SANTA re-serializes these size-flagged trees, whose root is not a
// SigmaProp, from structure: its blesser reads them with sigma-state's
// `deserializeErgoTree(checkType = false)`. Our JVM oracle and the node's
// `read_ergo_tree` apply the root type check (rule 1001) and keep the tree
// unparsed, so both echo the input. The JVM verdict is graded against that
// production read; SANTA's expectation against a structural read of the tree
// with its size field removed and restored on write, as vixen reads it.
const STRUCTURAL_ROOT_READ: &[(&str, &str)] = &[
    (
        "v6/authored/ErgoTree.sheader_v1_pow_distance.json",
        "v1_d_zero_len1_noncanon-accept#1",
    ),
    (
        "v6/authored/ErgoTree.sheader_v1_pow_distance.json",
        "v1_d_max_2p255_minus_1_lead0-accept#4",
    ),
];

// SANTA still blesses these with 6.0.6. 6.0.7 unconditionally rejects their
// excessive type recursion with DeserializeCallDepthExceeded. This list must
// shrink if upstream SANTA ever adopts the current JVM expectations.
const SUPERSEDED_BY_607: &[(&str, &str)] = &[
    (
        "v6/authored/Transaction.context_extension_depth_bound.json",
        "ext-depth-coll109-accept#0",
    ),
    (
        "v6/authored/Transaction.degraded_tree_depth_leak.json",
        "degrade-leak-coll99-accept#0",
    ),
    (
        "v6/authored/Transaction.nested_box_depth_bound.json",
        "nested-box-coll108-accept#0",
    ),
    (
        "v6/authored/Transaction.nested_degrade_depth_leak.json",
        "nested-degrade-leak-coll99-accept#0",
    ),
    (
        "v6/authored/Transaction.register_depth_bound.json",
        "register-coll109-accept#0",
    ),
    (
        "v6/authored/Transaction.segregated_constant_depth_bound.json",
        "segregated-coll110-accept#0",
    ),
];

// SANTA blesses these with an earlier release. 6.0.9 rejects them with a
// SerializerException.
const SUPERSEDED_BY_609: &[(&str, &str)] = &[
    (
        "v6/authored/Box.sized_tree_declared_size.json",
        "box-sized-tree-declared-over#1",
    ),
    (
        "v6/authored/Box.sized_tree_declared_size.json",
        "box-sized-tree-declared-under#2",
    ),
    (
        "v6/authored/Box.tree_count_bounds.json",
        "box-sigmaand-count-at-bound-degrade-accept#1",
    ),
    (
        "v6/authored/Box.tree_count_bounds.json",
        "box-collection-count-at-bound-degrade-accept#3",
    ),
    (
        "v6/authored/Box.tree_count_bounds.json",
        "box-apply-count-in-range-degrade-accept#4",
    ),
    (
        "v6/authored/Box.tree_count_bounds.json",
        "box-constants-count-at-bound-degrade-accept#7",
    ),
    (
        "v6/authored/Box.tree_count_bounds.json",
        "box-constants-count-4097-window-degrade-accept#8",
    ),
    (
        "v6/authored/Box.tree_parse_acceptance.json",
        "box-order-upcast-int-then-window-degrade-accept#47",
    ),
    (
        "v6/authored/Box.tree_read_window.json",
        "box-tree-window-degrade-accept#0",
    ),
    (
        "v6/authored/Box.zero_width_collections_607.json",
        "ast-unit-collection-sized-v3-control",
    ),
    (
        "v6/authored/Transaction.sized_tree_declared_size.json",
        "transaction-sized-tree-declared-over#1",
    ),
    (
        "v6/authored/Transaction.sized_tree_declared_size.json",
        "transaction-sized-tree-declared-under#2",
    ),
    (
        "v6/authored/Transaction.tree_count_bounds.json",
        "transaction-sigmaand-count-at-bound-degrade-accept#1",
    ),
    (
        "v6/authored/Transaction.tree_count_bounds.json",
        "transaction-collection-count-at-bound-degrade-accept#3",
    ),
    (
        "v6/authored/Transaction.tree_count_bounds.json",
        "transaction-apply-count-in-range-degrade-accept#4",
    ),
    (
        "v6/authored/Transaction.tree_count_bounds.json",
        "transaction-constants-count-at-bound-degrade-accept#7",
    ),
    (
        "v6/authored/Transaction.tree_count_bounds.json",
        "transaction-constants-count-4097-window-degrade-accept#8",
    ),
    (
        "v6/authored/Transaction.tree_parse_acceptance.json",
        "transaction-order-upcast-int-then-window-degrade-accept#47",
    ),
    (
        "v6/authored/Transaction.tree_read_window.json",
        "transaction-tree-window-degrade-accept#0",
    ),
];

/// The exception a newer release than SANTA's rejects the entry with.
fn superseded_by(key: &(&str, &str)) -> Option<&'static str> {
    if SUPERSEDED_BY_607.contains(key) {
        Some("DeserializeCallDepthExceeded")
    } else if SUPERSEDED_BY_609.contains(key) {
        Some("SerializerException")
    } else {
        None
    }
}

// ----- helpers -----

#[derive(Deserialize)]
struct VectorFile {
    op: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    kind: String,
    bytes_hex: String,
    #[serde(default)]
    expected_bytes_hex: Option<String>,
    #[serde(default)]
    error: Option<String>,
    version: Version,
}

#[derive(Deserialize)]
struct Version {
    activated: u8,
}

/// What the bytes must do: be refused, or round-trip to these bytes.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Reject,
    Accept(String),
}

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("test-vectors/santa/wire")
}

fn vector_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            vector_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

/// `<name> TAB ACCEPT <hex>` / `<name> TAB REJECT <exception>` lines.
fn jvm_verdicts(path: &Path) -> BTreeMap<String, Verdict> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: missing JVM verdicts: {e}", path.display()));
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let (name, verdict) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("{}: malformed line {line:?}", path.display()));
            let verdict = match verdict.split_once(' ') {
                Some(("ACCEPT", hex)) => Verdict::Accept(hex.to_ascii_lowercase()),
                Some(("REJECT", _)) => Verdict::Reject,
                _ => panic!("{}: malformed verdict {verdict:?}", path.display()),
            };
            (name.to_string(), verdict)
        })
        .collect()
}

/// Parse `bytes` as `kind` at `activated`, then write it back.
fn node_round_trip(kind: &str, bytes: &[u8], activated: u8) -> Result<Vec<u8>, String> {
    let mut r = VlqReader::new(bytes).with_activated_script_version(activated);
    let mut w = VlqWriter::new();
    let err = |e: &dyn std::fmt::Debug| format!("{e:?}");
    match kind {
        "Transaction" => {
            let tx = read_transaction(&mut r).map_err(|e| err(&e))?;
            write_transaction(&mut w, &tx).map_err(|e| err(&e))?;
        }
        "Box" => {
            let b = read_ergo_box(&mut r).map_err(|e| err(&e))?;
            write_ergo_box(&mut w, &b).map_err(|e| err(&e))?;
        }
        "Constant" => {
            let (tpe, val) = read_constant(&mut r).map_err(|e| err(&e))?;
            write_constant(&mut w, &tpe, &val).map_err(|e| err(&e))?;
        }
        "SigmaBoolean" => match read_value(&mut r, &SigmaType::SSigmaProp) {
            Ok(SigmaValue::SigmaProp(sb)) => {
                write_sigma_boolean(&mut w, &sb).map_err(|e| err(&e))?
            }
            other => return Err(format!("{other:?}")),
        },
        "ErgoTree" => {
            let tree = read_ergo_tree(&mut r).map_err(|e| err(&e))?;
            write_ergo_tree(&mut w, &tree).map_err(|e| err(&e))?;
        }
        other => panic!("unsupported SANTA wire kind {other:?}"),
    }
    if !r.is_empty() {
        return Err(format!("{} trailing bytes", r.remaining()));
    }
    Ok(w.result())
}

/// Read a size-flagged tree structurally: drop its size field so the root type
/// check does not keep it unparsed, then write it back with the size field.
fn structural_tree_round_trip(bytes: &[u8], activated: u8) -> Result<Vec<u8>, String> {
    let mut size = VlqReader::new(&bytes[1..]);
    size.get_u32_exact().map_err(|e| format!("{e:?}"))?;
    let mut sizeless = vec![bytes[0] & !0x08];
    sizeless.extend_from_slice(&bytes[bytes.len() - size.remaining()..]);
    let mut r = VlqReader::new(&sizeless).with_activated_script_version(activated);
    let mut tree = read_ergo_tree(&mut r).map_err(|e| format!("{e:?}"))?;
    if !r.is_empty() {
        return Err(format!("{} trailing bytes", r.remaining()));
    }
    tree.has_size = true;
    let mut w = VlqWriter::new();
    write_ergo_tree(&mut w, &tree).map_err(|e| format!("{e:?}"))?;
    Ok(w.result())
}

// ----- oracle parity -----

#[test]
fn santa_wire_vectors_match_santa_the_jvm_and_the_node() {
    let mut files = Vec::new();
    vector_files(&vectors_dir(), &mut files);
    files.sort();
    assert!(!files.is_empty(), "no SANTA wire vectors vendored");

    let mut failures = Vec::new();
    let mut graded = 0;
    let mut seen = BTreeSet::new();
    let mut superseded_seen = BTreeSet::new();
    let mut structural_seen = BTreeSet::new();
    let superseded_entries = SUPERSEDED_BY_607.len() + SUPERSEDED_BY_609.len();
    assert_eq!(
        SUPERSEDED_BY_607
            .iter()
            .chain(SUPERSEDED_BY_609)
            .collect::<BTreeSet<_>>()
            .len(),
        superseded_entries,
        "duplicate supersession"
    );
    assert_eq!(
        KNOWN_DIVERGENCES
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        KNOWN_DIVERGENCES.len(),
        "duplicate known divergence"
    );
    for path in &files {
        let file: VectorFile = serde_json::from_str(&std::fs::read_to_string(path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let jvm = jvm_verdicts(&path.with_extension("jvm.tsv"));
        assert_eq!(
            jvm.len(),
            file.entries.len(),
            "{}: JVM entry count",
            path.display()
        );
        let relative = path
            .strip_prefix(vectors_dir())
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        for entry in &file.entries {
            let id = format!("{relative}/{} ({})", entry.name, file.op);
            let santa = if entry.error.as_deref() == Some("errored") {
                Verdict::Reject
            } else {
                Verdict::Accept(
                    entry
                        .expected_bytes_hex
                        .as_deref()
                        .unwrap_or(&entry.bytes_hex)
                        .to_ascii_lowercase(),
                )
            };
            let key = (relative.as_str(), entry.name.as_str());
            let superseded = superseded_by(&key);
            if STRUCTURAL_ROOT_READ.contains(&key) {
                structural_seen.insert((relative.clone(), entry.name.clone()));
                let bytes = hex::decode(&entry.bytes_hex).unwrap();
                let production =
                    node_round_trip(&entry.kind, &bytes, entry.version.activated).map(hex::encode);
                if jvm.get(&entry.name) != Some(&Verdict::Accept(entry.bytes_hex.clone()))
                    || production.as_deref() != Ok(entry.bytes_hex.as_str())
                {
                    failures.push(format!(
                        "{id}: JVM and node no longer keep the tree unparsed; \
                         remove it from STRUCTURAL_ROOT_READ"
                    ));
                }
                let structural = structural_tree_round_trip(&bytes, entry.version.activated)
                    .map(|out| Verdict::Accept(hex::encode(out)))
                    .unwrap_or(Verdict::Reject);
                if structural != santa {
                    failures.push(format!(
                        "{id}: SANTA expects {santa:?}, structural read gives {structural:?}"
                    ));
                }
                graded += 1;
                continue;
            }
            match jvm.get(&entry.name) {
                Some(v) if superseded.is_some() => {
                    superseded_seen.insert((relative.clone(), entry.name.clone()));
                    if *v == santa {
                        failures.push(format!("{id}: SANTA now agrees; remove its supersession"));
                    }
                    assert_eq!(*v, Verdict::Reject, "{id}: superseded by a rejection");
                    let lines = std::fs::read_to_string(path.with_extension("jvm.tsv")).unwrap();
                    assert!(
                        lines.lines().any(|line| line
                            == format!("{}\tREJECT {}", entry.name, superseded.unwrap())),
                        "{id}: exact JVM exception"
                    );
                }
                Some(v) if *v == santa => {}
                Some(v) => failures.push(format!("{id}: SANTA expects {santa:?}, JVM says {v:?}")),
                None => failures.push(format!("{id}: no JVM verdict")),
            }
            let bytes = hex::decode(&entry.bytes_hex).unwrap();
            let node = match node_round_trip(&entry.kind, &bytes, entry.version.activated) {
                Ok(out) => Verdict::Accept(hex::encode(out)),
                Err(_) => Verdict::Reject,
            };
            println!("WIRE\t{relative}\t{}\t{santa:?}\t{node:?}", entry.name);
            let expected = if superseded.is_some() {
                jvm.get(&entry.name).unwrap()
            } else {
                &santa
            };
            if KNOWN_DIVERGENCES.contains(&key) {
                seen.insert((relative.clone(), entry.name.clone()));
                if jvm.get(&entry.name) == Some(&node) {
                    failures.push(format!(
                        "{id}: known divergence now agrees; remove it from KNOWN_DIVERGENCES"
                    ));
                }
            } else if &node != expected {
                failures.push(format!("{id}: expected {expected:?}, node gives {node:?}"));
            }
            graded += 1;
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {graded} SANTA wire entries disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(
        superseded_seen.len(),
        superseded_entries,
        "stale supersession: missing file/entry"
    );
    assert_eq!(
        seen.len(),
        KNOWN_DIVERGENCES.len(),
        "stale known divergence: missing file/entry"
    );
    assert_eq!(
        structural_seen.len(),
        STRUCTURAL_ROOT_READ.len(),
        "stale structural root read: missing file/entry"
    );
}

// Fresh JVM 6.0.7 check: parse ErgoTransaction in VersionContext(3,3),
// then force outputs(0).bytes and outputs(0).id in the ambient (1,1).
// This pins UTXO persistence independently of the transaction wire cache.
#[test]
fn evaluated_output_box_bytes_and_ids_match_jvm_607() {
    let path = vectors_dir()
        .parent()
        .unwrap()
        .join("transaction/v6/authored/evaluated-values-spend.json");
    let fixture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for (name, expected_bytes, expected_id) in [
        ("bwr-v0-reader-17-accept#51", "8094ebdc030008d30100018602040204020c010fefd92e5160fa3744d9d593ced322a23a92c03321fa4635da5e479db21600", "6bcac94dd4288ab820574617f2ba19a3e743e607c5bc20fca724773c2d95b57d"),
        ("bytes-v3-reader-50-accept#60", "8094ebdc030008d301000186020402040250d469d61784a71ef1102a56f25674663b684c68483fb0dcc69e619aa7a0887300", "aa5323e9230b4dbd82110348e782fa1a9bf04405c31ee0affba27e2b37a45570"),
    ] {
        let entry = fixture["entries"].as_array().unwrap().iter().find(|e| e["name"] == name).unwrap();
        let bytes = hex::decode(entry["tx_bytes_hex"].as_str().unwrap()).unwrap();
        let tx = read_transaction(&mut VlqReader::new(&bytes).with_activated_script_version(3)).unwrap();
        let tx_id = ergo_ser::transaction::transaction_id(&tx).unwrap();
        // State/mempool callers construct outputs directly from the parsed candidate.
        let output = ergo_ser::ergo_box::ErgoBox { candidate: tx.output_candidates[0].clone(), transaction_id: tx_id, index: 0 };
        let sealed = ergo_ser::ergo_box::ErgoBox::new(tx.output_candidates[0].clone(), tx_id, 0);
        for output in [&output, &sealed] {
            assert_eq!(hex::encode(ergo_ser::ergo_box::serialize_ergo_box(output).unwrap()), expected_bytes, "{name}");
            assert_eq!(hex::encode(output.box_id().unwrap().as_bytes()), expected_id, "{name}");
        }
        let mut wire = VlqWriter::new();
        write_transaction(&mut wire, &tx).unwrap();
        assert_eq!(wire.result(), bytes, "{name}: indexed wire encoding retains Upcast");
        // The same box received in its v3 form parses under the default
        // context and serializes there like the forced (1,1) bytes above.
        let candidate = &tx.output_candidates[0];
        let mut received = VlqWriter::new();
        ergo_ser::ergo_box::write_ergo_box_candidate_versioned(&mut received, candidate, 3)
            .unwrap();
        received.put_bytes(tx_id.as_bytes());
        received.put_u16(0);
        let received = received.result();
        assert_ne!(hex::encode(&received), expected_bytes, "{name}: v3 form keeps Upcast");
        let parsed =
            ergo_ser::ergo_box::parse_ergo_box_bytes(&received, candidate.ergo_tree_bytes())
                .unwrap();
        assert_eq!(
            hex::encode(ergo_ser::ergo_box::serialize_ergo_box(&parsed).unwrap()),
            expected_bytes,
            "{name}: default-context parse"
        );
    }
    let entry = fixture["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "c2-twin-output-register-reject#46")
        .unwrap();
    let bytes = hex::decode(entry["tx_bytes_hex"].as_str().unwrap()).unwrap();
    let tx =
        read_transaction(&mut VlqReader::new(&bytes).with_activated_script_version(3)).unwrap();
    let output = ergo_ser::ergo_box::ErgoBox::new(
        tx.output_candidates[0].clone(),
        ergo_ser::transaction::transaction_id(&tx).unwrap(),
        0,
    );
    assert!(
        ergo_ser::ergo_box::serialize_ergo_box(&output).is_err(),
        "JVM MatchError: function type cannot serialize in (1,1)"
    );
}

// Parse-context wire/message bytes and ambient-default UTXO bytes are forced
// separately by CanonicalizationOracle.scala, using sigma-state / ergo-core 6.0.7.
#[test]
fn wire_canonicalization_messages_identities_and_storage_match_jvm_607() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/scala/wire_canonicalization_607.json"
    ))
    .unwrap();
    for entry in fixture["entries"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let bytes = hex::decode(entry["bytes_hex"].as_str().unwrap()).unwrap();
        let activated = entry["version"]["activated"].as_u64().unwrap() as u8;
        let mut reader = VlqReader::new(&bytes).with_activated_script_version(activated);
        if entry["kind"] == "Box" {
            let result = read_ergo_box(&mut reader);
            if entry.get("reject").is_some() {
                assert!(
                    matches!(
                        result,
                        Err(ergo_primitives::reader::ReadError::HardReject(_))
                    ),
                    "{name}"
                );
                continue;
            }
            let b = result.unwrap();
            assert!(reader.is_empty(), "{name}");
            let mut writer = VlqWriter::new();
            write_ergo_box(&mut writer, &b).unwrap();
            assert_eq!(
                hex::encode(writer.result()),
                entry["canonical_hex"],
                "{name}"
            );
            assert_eq!(
                hex::encode(b.box_id().unwrap().as_bytes()),
                entry["box_id"],
                "{name}: received identity"
            );
            assert_eq!(
                hex::encode(b.candidate.ergo_tree_bytes()),
                entry["proposition_hex"],
                "{name}: received proposition"
            );
        } else {
            let result = read_transaction(&mut reader);
            if entry.get("reject").is_some() {
                assert!(
                    matches!(
                        result,
                        Err(ergo_primitives::reader::ReadError::HardReject(_))
                    ),
                    "{name}"
                );
                continue;
            }
            let tx = result.unwrap();
            assert!(reader.is_empty(), "{name}");
            let mut writer = VlqWriter::new();
            write_transaction(&mut writer, &tx).unwrap();
            assert_eq!(
                hex::encode(writer.result()),
                entry["canonical_hex"],
                "{name}"
            );
            assert_eq!(
                hex::encode(ergo_ser::transaction::bytes_to_sign(&tx).unwrap()),
                entry["message_hex"],
                "{name}: message"
            );
            let tx_id = ergo_ser::transaction::transaction_id(&tx).unwrap();
            assert_eq!(
                hex::encode(tx_id.as_bytes()),
                entry["transaction_id"],
                "{name}"
            );
            let output =
                ergo_ser::ergo_box::ErgoBox::new(tx.output_candidates[0].clone(), tx_id, 0);
            let stored = ergo_ser::ergo_box::serialize_ergo_box(&output).unwrap();
            assert_eq!(
                hex::encode(&stored),
                entry["output_bytes_hex"],
                "{name}: output bytes"
            );
            assert_eq!(
                hex::encode(&stored),
                entry["stored_output_hex"],
                "{name}: stored UTXO bytes"
            );
            assert_eq!(
                hex::encode(output.box_id().unwrap().as_bytes()),
                entry["output_box_id"],
                "{name}"
            );
            assert_eq!(
                hex::encode(output.candidate.ergo_tree_bytes()),
                entry["proposition_hex"],
                "{name}: proposition"
            );
            let mut stored_reader = VlqReader::new(&stored);
            let stored_box = read_ergo_box(&mut stored_reader).unwrap();
            assert!(stored_reader.is_empty());
            assert_eq!(
                stored_box.box_id().unwrap(),
                output.box_id().unwrap(),
                "{name}: persisted identity"
            );
        }
    }
}
