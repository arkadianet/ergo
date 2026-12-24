//! Pin the nightly fuzz crashers from run 31147270919.
//!
//! After the Bug #19 harness exemption + Unparsed self-delimitation write
//! guard + 0x83↔0x85 PartialEq fix, these must not report `Outcome::Bug`.

use ergo_difftest::{run_input, Outcome};

fn assert_outcome(surface: &str, hex: &str, expected: Outcome) {
    let bytes = hex::decode(hex).unwrap_or_else(|e| panic!("{surface}: bad hex: {e}"));
    let results = run_input(&bytes, Some(surface));
    assert_eq!(results.len(), 1, "{surface}: expected one surface result");
    let (name, outcome) = &results[0];
    assert_eq!(*name, surface);
    assert_eq!(
        *outcome, expected,
        "{surface}: expected {expected:?} for {hex}, got {outcome:?}"
    );
}

#[test]
fn ergo_tree_empty_unparsed_is_write_rejected() {
    // cargo-fuzz ergo_tree: empty Unparsed propositionBytes
    assert_outcome(
        "ergo_tree",
        "2afaffffff0fd614f20272fad614f20272042a66042a66d684",
        Outcome::WriteRejected,
    );
}

#[test]
fn ergo_tree_mid_vlq_cut_is_write_rejected() {
    // Near-miss of the empty case: declared size -1 → mid-VLQ Unparsed region
    assert_outcome("ergo_tree", "08ffffffff0f0204", Outcome::WriteRejected);
    assert_outcome("ergo_tree", "08feffffff0f0204", Outcome::WriteRejected);
}

#[test]
fn sigma_expr_empty_bool_collection_accepted() {
    // cargo-fuzz sigma_expr: 0x83 empty Coll[Boolean] packs to 0x85
    assert_outcome(
        "sigma_expr",
        "1005040004000e36100204a00bffffffffffffffffffffac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683000193c2b2a573010074730293c2b2a57301007473027303238301087304",
        Outcome::Accepted,
    );
}

#[test]
fn corpus_mutation_structure_changed_sample_accepted() {
    assert_outcome(
        "ergo_tree",
        "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683000193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304",
        Outcome::Accepted,
    );
    assert_outcome(
        "sigma_expr",
        "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683000193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304",
        Outcome::Accepted,
    );
}

#[test]
fn ergo_box_candidate_size_zero_unparsed_rejects() {
    // cargo-fuzz ergo_box_candidate: size-0 Unparsed + non-canonical height.
    // The script body carries a ZERO type byte, which the reference raises as
    // `InvalidTypePrefix` — a `SerializerException` `deserializeErgoTree` does
    // NOT catch, so the box is REJECTED, never soft-fork-wrapped. Was pinned as
    // WriteRejected (a Bug #19 reshape) while the zero prefix was a soft error
    // that funneled into the body-error wrap; the reference verdict is a reject.
    //
    // JVM oracle: `ergo_box_candidate 00eb00e4da…e4e4` -> REJECT InvalidTypePrefix
    assert_outcome(
        "ergo_box_candidate",
        "00eb00e4da0000001a0000000000000000001a000000000000001ae4e4",
        Outcome::Rejected,
    );
}

#[test]
fn ergo_box_candidate_declared_size_one_reshape_not_bug() {
    // Declared size ≥ 1 wrap→structural flip (Kimi audit Finding 1b)
    assert_outcome(
        "ergo_box_candidate",
        "0108018c81000000",
        Outcome::WriteRejected,
    );
}

#[test]
fn transaction_size_zero_unparsed_rejects() {
    // Same zero-type-prefix shape as `ergo_box_candidate_size_zero_unparsed_rejects`,
    // reached through an output candidate's script.
    //
    // JVM oracle: `transaction 01b69575e11c…00000a` -> REJECT InvalidTypePrefix
    assert_outcome(
        "transaction",
        "01b69575e11c0200feffffff5976ee0d6245a1168396b2e2a4f384691f275d501c000000000280b48128cb00f30000000008040900000000000000169900b5be00000a",
        Outcome::Rejected,
    );
}

#[test]
fn valuse_operand_after_box_keeps_its_reinserted_upcast() {
    // Nightly sigma_expr run 49339723335, minimized two ways. A pre-v3
    // `Minus(IntConstant, ValUse)` whose ValUse reads a Long binding made
    // before a box value: the read inserts `Upcast(Int -> Long)` on the
    // constant, the writer strips it, and the re-read inserts it again.
    // sigma-state 6.0.6 and 6.0.7 read the same tree and write each input
    // back byte for byte.
    //
    // The last two bind the variable to `Upcast(IntConstant -> Long)`, with
    // and without a box value before its use. The writer strips that cast, so
    // the re-read binds an Int and casts the `Minus` instead; sigma-state
    // 6.0.7 writes and re-reads both the same way.
    for surface in ["sigma_expr", "ergo_tree"] {
        assert_outcome(surface, "00d801d6010502d193c1630100d101010100000000000000000000000000000000000000000000000000000000000000000000009904027201", Outcome::Accepted);
        assert_outcome(surface, "00d803d602db6501fed6040500d606b07202860204020101d9010663b413000101746359595959590001643d007473f84dcdcfefefefeffeffffffffffffff03838508cdefeeac9302020202020202020266666666666666660202020202020202c202020202020202020202020202020202595959323333333333340359ca590001643d00741005d8040004000e36100204a00b08cd0200595959ca59590001643d0074034d017900000000000000000002050205ffff020202020202025702022502020202020e0e0e0e0e0e0e0eb90e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0ed19904007204", Outcome::Accepted);
        assert_outcome(surface, "00d801d6017e040205d193c1630100d101010100000000000000000000000000000000000000000000000000000000000000000000009904027201", Outcome::Accepted);
        assert_outcome(
            surface,
            "00d801d6017e040205d19305029904027201",
            Outcome::Accepted,
        );
    }
}

#[test]
fn valuse_of_a_byindex_binding_after_box_keeps_its_reinserted_upcast() {
    // As above, with the binding read from `Coll(1L)(0)` under a Short index
    // and a box value whose script stays unparsed. The writer strips the
    // index's `Upcast(Short -> Int)`, which leaves the item type, and so the
    // variable's, a Long. sigma-state 6.0.7 writes the input back byte for
    // byte.
    for surface in ["sigma_expr", "ergo_tree"] {
        assert_outcome(
            surface,
            "00d801d601b2110102030000d193c163010a00840100000000000000000000000000000000000000000000000000000000000000000000009904027201",
            Outcome::Accepted,
        );
    }
}
