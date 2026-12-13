//! Types a read gives variables and placeholders, against JVM sigma-state
//! 6.0.6 and 6.0.7:
//! - a variable typed by a binding made before it on the same reader (the
//!   box's own script, an earlier output, a context extension, a box value
//!   that rebinds it, a function argument), in registers, context-extension
//!   values and scripts;
//! - the evaluation type checks of variables and placeholders whose read
//!   type the tree alone does not determine.
//!
//! Oracles: test-vectors/scala/sigma/reader_binding_types.tsv and
//! test-vectors/scala/sigma/reader_evaluation_types.tsv
use ergo_difftest::oracle::{oracle_surfaces, Verdict};

/// Check every row of an oracle TSV (`name surface verdict detail input`);
/// returns the number of rows.
fn check_rows(rows: &str) -> usize {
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
            "REJECT" => assert!(matches!(node, Verdict::Reject(_)), "{name}: {node:?}"),
            other => panic!("{name}: unknown verdict {other}"),
        }
        checked += 1;
    }
    checked
}

#[test]
fn reader_binding_types_match_jvm() {
    let rows = include_str!("../../../test-vectors/scala/sigma/reader_binding_types.tsv");
    assert_eq!(check_rows(rows), 138);
}

#[test]
fn reader_evaluation_types_match_jvm() {
    let rows = include_str!("../../../test-vectors/scala/sigma/reader_evaluation_types.tsv");
    assert_eq!(check_rows(rows), 53);
}
