//! Reader state a size-delimited script kept unparsed leaves behind, and box
//! values whose index is out of the unsigned short range, against JVM
//! sigma-state 6.0.6 and 6.0.7 verdicts.
//! Oracle: test-vectors/scala/sigma/nested_tree_reader_state.tsv
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::{ergo_box, ergo_tree, sigma_value, transaction};

/// Rows whose JVM verdict depends on behaviour outside this change.
/// `fuzz_rt303b`: the JVM rejects `EQ(box, ValDef(5, ...))` on the builder's
/// SameType check; typing the function needs the `ValUse(4)` binding made
/// before the box, which the parser keeps only once boxes that bind nothing
/// leave bindings intact.
const PENDING: &[&str] = &["fuzz_rt303b"];

/// The node's verdict on one row: `Ok(Some(written))` when it accepts and
/// writes, `Ok(None)` when it accepts and the write fails, `Err` when it
/// rejects.
fn node_verdict(surface: &str, bytes: &[u8]) -> Result<Option<String>, String> {
    let mut r = VlqReader::new(bytes).with_activated_script_version(3);
    let mut w = VlqWriter::new();
    let written = match surface {
        "ergo_tree" => {
            let tree = ergo_tree::read_ergo_tree(&mut r).map_err(|e| format!("{e:?}"))?;
            ergo_tree::check_header_size_bit(&tree).map_err(|e| format!("{e:?}"))?;
            ergo_tree::check_tree_version_supported(&tree, 3).map_err(|e| format!("{e:?}"))?;
            ergo_tree::check_resolvable_methods(&tree).map_err(|e| format!("{e:?}"))?;
            ergo_tree::check_sigma_prop_root(&tree).map_err(|e| format!("{e:?}"))?;
            // Like the JVM surface (`deserializeErgoTree(bytes)`), this reads
            // one tree from the front of the input; the written bytes below
            // compare how far each side read it.
            ergo_tree::write_ergo_tree(&mut w, &tree)
        }
        "transaction" => {
            let tx = transaction::read_transaction(&mut r).map_err(|e| format!("{e:?}"))?;
            transaction::write_transaction(&mut w, &tx)
        }
        "ergo_box_candidate" => {
            let c = ergo_box::read_ergo_box_candidate(&mut r).map_err(|e| format!("{e:?}"))?;
            ergo_box::write_ergo_box_candidate(&mut w, &c)
        }
        "constant" => {
            let (tpe, val) = sigma_value::read_constant(&mut r).map_err(|e| format!("{e:?}"))?;
            sigma_value::write_constant(&mut w, &tpe, &val)
        }
        other => panic!("unknown surface {other}"),
    };
    Ok(written.ok().map(|()| hex::encode(w.result())))
}

#[test]
fn nested_tree_reader_state_matches_jvm_verdicts() {
    let rows = include_str!("../../../test-vectors/scala/sigma/nested_tree_reader_state.tsv");
    let mut checked = 0;
    for line in rows
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let [name, surface, verdict, detail, input] = line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("malformed row: {line}");
        };
        if PENDING.contains(&name) {
            continue;
        }
        let bytes = hex::decode(input).unwrap();
        let node = node_verdict(surface, &bytes);
        match verdict {
            "REJECT" => assert!(
                node.is_err(),
                "{name}: JVM rejects ({detail}), node {node:?}"
            ),
            "ACCEPT" => {
                let written = node.unwrap_or_else(|e| panic!("{name}: JVM accepts, node {e}"));
                // The JVM writes these surfaces from the parsed structure, as
                // the node does; a box candidate and a constant keep received
                // script bytes on the node side, so only the verdict compares.
                if matches!(surface, "ergo_tree" | "transaction") {
                    let expected = (detail != "-").then(|| detail.to_string());
                    assert_eq!(written, expected, "{name}: written bytes");
                } else {
                    assert_eq!(
                        written.is_some(),
                        detail != "-",
                        "{name}: the JVM write {detail}"
                    );
                }
            }
            other => panic!("{name}: unknown verdict {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 175);
}

/// A box value whose index is 32768 or more parses; only writing it fails,
/// as `ErgoBox.sigmaSerializer` keeps the index as a negative `Short`.
#[test]
fn box_index_past_short_range_parses_but_does_not_write() {
    for (index, writes) in [(32767u16, true), (32768, false), (65535, false)] {
        let mut bytes = hex::decode("630100d17f000000").unwrap();
        bytes.extend([0; 32]);
        let mut w = VlqWriter::new();
        w.put_u16(index);
        bytes.extend(w.result());
        let mut r = VlqReader::new(&bytes);
        let (tpe, val) = sigma_value::read_constant(&mut r).unwrap();
        assert!(r.is_empty());
        let mut w = VlqWriter::new();
        let written = sigma_value::write_constant(&mut w, &tpe, &val);
        assert_eq!(written.is_ok(), writes, "index {index}");
    }
}

/// A placeholder in a register tuple keeps the type of the constant store
/// current where it is read, also when a box script kept unparsed later in
/// the tuple leaves a store of other types installed
/// (`ConstantPlaceholderSerializer.parse` stores `constant.tpe` in the node).
/// Row `cand_b_long`: box A's script leaves `[Int]`, placeholder 0 follows,
/// then box B's script leaves `[Long]`. Verdict and written bytes do not show
/// the type, so it is checked here.
#[test]
fn register_tuple_placeholder_keeps_the_type_where_it_is_read() {
    use ergo_ser::sigma_type::SigmaType;
    let rows = include_str!("../../../test-vectors/scala/sigma/nested_tree_reader_state.tsv");
    let input = rows
        .lines()
        .find_map(|l| l.strip_prefix("cand_b_long\tergo_box_candidate\tACCEPT\t"))
        .and_then(|rest| rest.split('\t').nth(1))
        .expect("row cand_b_long");
    let bytes = hex::decode(input).unwrap();
    let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
    let candidate = ergo_box::read_ergo_box_candidate(&mut r).unwrap();
    assert_eq!(
        candidate.additional_registers().registers[0].tpe,
        SigmaType::STuple(vec![SigmaType::SBox, SigmaType::SInt, SigmaType::SBox])
    );
}
