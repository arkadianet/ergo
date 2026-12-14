//! A comparison whose operand is an all-constant `Coll[Boolean]` collection
//! in a box script, a box register or a context-extension value: the bytes
//! the node writes back (and so the box and transaction ids) against JVM
//! sigma-state 6.0.6 and 6.0.7.
//! Oracle: test-vectors/scala/sigma/relation2_coll_boolean_operand.tsv
use ergo_difftest::oracle::{oracle_surfaces, Verdict};

#[test]
fn relation2_coll_boolean_operand_matches_jvm_bytes() {
    let rows = include_str!("../../../test-vectors/scala/sigma/relation2_coll_boolean_operand.tsv");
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
        assert_eq!(verdict, "ACCEPT", "{name}");
        assert_eq!(node, Verdict::Accept(detail.to_string()), "{name}");
        assert_eq!(used, bytes.len(), "{name}: bytes read");
        checked += 1;
    }
    assert_eq!(checked, 39);
}
