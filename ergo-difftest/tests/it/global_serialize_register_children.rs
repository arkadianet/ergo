//! `Global.serialize` of a box whose register holds nodes other than
//! constants (a placeholder, `Height` or any other stored node as a tuple or
//! collection item, a top-level `GroupGenerator` or packed Boolean
//! collection), against JVM sigma-state 6.0.6 and 6.0.7 results and costs.
//! Oracle: test-vectors/scala/sigma/global_serialize_register_children.tsv
use ergo_difftest::oracle::{oracle_surfaces, Verdict};

#[test]
fn global_serialize_register_children_matches_jvm_results() {
    let rows =
        include_str!("../../../test-vectors/scala/sigma/global_serialize_register_children.tsv");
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
                assert_eq!(used, bytes.len(), "{name}: bytes read");
            }
            "REJECT" => assert!(
                matches!(node, Verdict::Reject(_)),
                "{name}: JVM rejects ({detail}), node {node:?}"
            ),
            other => panic!("{name}: unknown verdict {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 159);
}
