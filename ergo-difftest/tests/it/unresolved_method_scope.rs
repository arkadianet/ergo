//! A method its registry does not resolve, read where no size-delimited
//! tree keeps the script unparsed (register and context-extension values,
//! boxes held in constants, scripts without the size bit, a box read by
//! `Global.deserializeTo`), and the same inside size-delimited scripts,
//! against JVM sigma-state 6.0.6 and 6.0.7.
//! Oracle: test-vectors/scala/sigma/unresolved_method_scope.tsv
use ergo_difftest::oracle::{oracle_surfaces, Verdict};
use ergo_difftest::Outcome;

#[test]
fn unresolved_method_scope_matches_jvm() {
    let rows = include_str!("../../../test-vectors/scala/sigma/unresolved_method_scope.tsv");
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
        let bytes = hex::decode(input).unwrap();
        if surface == "constant" {
            // No oracle surface reads a bare constant; the round-trip
            // surface reads it as the node does.
            assert_eq!(verdict, "REJECT", "{name}");
            for (_, outcome) in ergo_difftest::run_input(&bytes, Some(surface)) {
                assert_eq!(outcome, Outcome::Rejected, "{name}");
            }
            checked += 1;
            continue;
        }
        let spec = surfaces
            .iter()
            .find(|spec| spec.name == surface)
            .unwrap_or_else(|| panic!("{name}: unknown surface {surface}"));
        let (node, used) = (spec.rust_verdict)(&bytes);
        match verdict {
            "ACCEPT" => {
                assert_eq!(node, Verdict::Accept(detail.to_string()), "{name}");
                assert_eq!(used, bytes.len(), "{name}: bytes read");
            }
            "REJECT" => assert!(matches!(node, Verdict::Reject(_)), "{name}: {node:?}"),
            other => panic!("{name}: unknown verdict {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 150);
}
