//! Evaluation of scripts read with a constant store a nested script left
//! behind, of box values whose index is out of the unsigned short range, and
//! of box values whose script was kept unparsed on bytes past the box,
//! against JVM sigma-state 6.0.6 and 6.0.7 results and costs.
//! Oracle: test-vectors/scala/sigma/nested_tree_reader_state_eval.tsv
use ergo_difftest::oracle::{oracle_surfaces, Verdict};

/// Rows whose input runs on past the tree: a box script in it reads those
/// bytes up to its 4096-byte window before it is kept unparsed. In a block
/// they are the rest of the transaction.
fn reads_past_the_tree(name: &str) -> bool {
    name == "body_box_script_kept_unparsed_by_position_limit" || name.starts_with("kept_box_")
}

#[test]
fn nested_tree_reader_state_eval_matches_jvm_results() {
    let rows = include_str!("../../../test-vectors/scala/sigma/nested_tree_reader_state_eval.tsv");
    let surfaces = oracle_surfaces();
    let mut checked = 0;
    for line in rows
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let [name, surface, verdict, detail, input] = line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("malformed row: {line}");
        };
        let spec = surfaces
            .iter()
            .find(|spec| spec.name == surface)
            .unwrap_or_else(|| panic!("{name}: unknown surface {surface}"));
        let bytes = hex::decode(input).unwrap();
        let (node, used) = (spec.rust_verdict)(&bytes);
        match verdict {
            "ACCEPT" => {
                assert_eq!(node, Verdict::Accept(detail.to_string()), "{name}");
                if reads_past_the_tree(name) {
                    assert!(used < bytes.len(), "{name}: the tree ends before the input");
                } else {
                    assert_eq!(used, bytes.len(), "{name}: bytes read");
                }
            }
            "REJECT" => assert!(
                matches!(node, Verdict::Reject(_)),
                "{name}: JVM rejects ({detail}), node {node:?}"
            ),
            other => panic!("{name}: unknown verdict {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 63);
}
