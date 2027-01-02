//! Costed reductions of already parsed scripts. Run one case at a time or all
//! of them with one test thread. Set EVAL_ITERS to override the batch count.
//!
//! cargo test --release -p ergo-sigma --bench evaluator -- --ignored --nocapture --test-threads=1
//!
//! The dev dependency on ergo-validation enables cost-trace. For profiling
//! production code, link this harness against a normal release library instead
//! (see run-evaluator.py). Fixture parsing and the first reduction are untimed.

use std::hint::black_box;
use std::time::Instant;

use ergo_primitives::{cost::CostAccumulator, reader::VlqReader, writer::VlqWriter};
use ergo_ser::ergo_tree::{read_ergo_tree, ErgoTree};
use ergo_ser::opcode::{write_expr, Expr, IrNode, Payload};
use ergo_ser::register::RegisterValue;
use ergo_ser::sigma_type::SigmaType as T;
use ergo_ser::sigma_value::{read_constant, CollValue, SigmaBoolean, SigmaValue as S};
use ergo_sigma::evaluator::{reduce_tree_with_cost, EvalBox, ReductionContext};
use serde_json::Value as Json;

const DEX: &str = include_str!("../../test-vectors/mainnet/dex_oracle_proofs_700000.json");

fn measure(name: &str, batch: usize, expected_jit: u64, run: impl Fn() -> u64) {
    let repeats = std::env::var("EVAL_ITERS")
        .map(|s| s.parse::<usize>().unwrap())
        .unwrap_or(10_000usize.div_ceil(batch));
    assert!(repeats > 0);
    let jit = run();
    assert_eq!(jit, expected_jit, "baseline cost for {name}");
    let start = Instant::now();
    for _ in 0..repeats {
        assert_eq!(black_box(run()), jit);
    }
    let ns = start.elapsed().as_nanos() as f64 / (repeats * batch) as f64;
    println!("{name} {ns:.1} ns/eval {jit} JIT/batch {batch} evals/batch");
}

fn reduce(tree: &ErgoTree, ctx: &ReductionContext<'_>) -> (SigmaBoolean, u64) {
    let mut cost = CostAccumulator::recording_only();
    let result = reduce_tree_with_cost(black_box(tree), black_box(ctx), &mut cost).unwrap();
    (black_box(result), cost.total().value())
}

fn bytes(field: &Json) -> Vec<u8> {
    hex::decode(field.as_str().unwrap()).unwrap()
}

fn fixture_box(b: &Json, prefix: &str, script: Vec<u8>) -> EvalBox {
    let field = |name| &b[format!("{prefix}{name}")];
    let mut bx = EvalBox::simple(field("creation_height").as_u64().unwrap() as u32, script);
    if !field("box_id").is_null() {
        bx.id = bytes(field("box_id")).try_into().unwrap();
    }
    if let Some(value) = field("value").as_i64() {
        bx.value = value;
    }
    for (i, reg) in bx.registers.iter_mut().enumerate() {
        if let Some(v) = field("registers").get(format!("R{}", i + 4)) {
            let (tpe, value) = read_constant(&mut VlqReader::new(&bytes(v))).unwrap();
            *reg = Some(RegisterValue { tpe, value });
        }
    }
    for token in field("tokens").as_array().into_iter().flatten() {
        bx.tokens.push((
            bytes(&token[0]).try_into().unwrap(),
            token[1].as_u64().unwrap(),
        ));
    }
    bx
}

// Contexts follow the corresponding mainnet integration tests. These
// fixtures are spends of three contracts at different heights and box states.
fn mainnet(name: &str, data: &str, count: usize, expected_jit: u64) {
    let vectors: Vec<Json> = serde_json::from_str(data).unwrap();
    let boxes = |list: &Json| {
        list.as_array()
            .into_iter()
            .flatten()
            .map(|b| fixture_box(b, "", bytes(&b["script_bytes"])))
            .collect::<Vec<_>>()
    };
    let fixtures: Vec<_> = vectors
        .iter()
        .map(|v| {
            let script = bytes(&v["ergo_tree"]);
            let tree = read_ergo_tree(&mut VlqReader::new(&script)).unwrap();
            let this = v.get("self_value").map(|_| {
                let script = v.get("self_script").map(bytes).unwrap_or(script);
                fixture_box(v, "self_", script)
            });
            let expected = if name == "dex_oracle" {
                let reg = this.as_ref().unwrap().registers[0].as_ref().unwrap();
                let S::GroupElement(pk) = &reg.value else {
                    panic!("R4")
                };
                SigmaBoolean::ProveDlog(*pk)
            } else {
                SigmaBoolean::TrivialProp(true)
            };
            (
                tree,
                this,
                boxes(&v["outputs"]),
                boxes(&v["data_inputs"]),
                expected,
            )
        })
        .collect();
    assert_eq!(fixtures.len(), count);
    let cases: Vec<_> = fixtures
        .iter()
        .zip(&vectors)
        .map(|((tree, bx, outputs, data_inputs, expected), v)| {
            let ctx = ReductionContext {
                self_box: bx.as_ref(),
                outputs,
                data_inputs,
                miner_pubkey: v
                    .get("miner_pk")
                    .map(|pk| bytes(pk).try_into().unwrap())
                    .unwrap_or([0; 33]),
                activated_script_version: 2,
                ergo_tree_version: 2,
                ..ReductionContext::minimal(
                    v["height"].as_u64().unwrap() as u32,
                    bx.as_ref().map_or(0, |b| b.creation_height),
                )
            };
            (tree, ctx, expected)
        })
        .collect();
    measure(name, cases.len(), count as u64 * expected_jit, || {
        cases
            .iter()
            .map(|(tree, ctx, expected)| {
                let (result, jit) = reduce(tree, ctx);
                assert_eq!(&result, *expected);
                assert_eq!(jit, expected_jit);
                jit
            })
            .sum()
    });
}

#[test]
#[ignore = "paired release benchmark"]
fn dex_oracle() {
    mainnet("dex_oracle", DEX, 134, 1_001);
}

#[test]
#[ignore = "paired release benchmark"]
fn emission() {
    mainnet(
        "emission",
        include_str!("../../test-vectors/mainnet/emission_contract_700000.json"),
        895,
        997,
    );
}

#[test]
#[ignore = "paired release benchmark"]
fn treasury() {
    mainnet(
        "treasury",
        include_str!("../../test-vectors/mainnet/treasury_contract_700000.json"),
        201,
        1_663,
    );
}

fn op(opcode: u8, payload: Payload) -> Expr {
    Expr::Op(IrNode { opcode, payload })
}

fn one(code: u8, a: Expr) -> Expr {
    op(code, Payload::One(a.into()))
}

fn two(code: u8, a: Expr, b: Expr) -> Expr {
    op(code, Payload::Two(a.into(), b.into()))
}

fn arg() -> Expr {
    op(0x72, Payload::ValUse { id: 1 })
}

fn func(tpe: T, body: Expr) -> Expr {
    op(
        0xd9,
        Payload::FuncValue {
            args: vec![(1, Some(tpe))],
            body: body.into(),
        },
    )
}

fn int(n: i32) -> Expr {
    Expr::Const {
        tpe: T::SInt,
        val: S::Int(n),
    }
}

fn long(n: i64) -> Expr {
    Expr::Const {
        tpe: T::SLong,
        val: S::Long(n),
    }
}

fn ints(values: impl IntoIterator<Item = i32>) -> Expr {
    Expr::Const {
        tpe: T::coll(T::SInt),
        val: S::Coll(CollValue::Values(values.into_iter().map(S::Int).collect())),
    }
}

fn sum(values: Expr) -> Expr {
    let field = |field_idx| {
        op(
            0x8c,
            Payload::SelectField {
                input: arg().into(),
                field_idx,
            },
        )
    };
    let add = func(
        T::tuple(vec![T::SLong, T::SLong]),
        two(0x9a, field(1), field(2)),
    );
    op(
        0xb0,
        Payload::Three(values.into(), long(0).into(), add.into()),
    )
}

fn inputs() -> Expr {
    op(0xa4, Payload::Zero)
}

fn script(name: &str, expected_jit: u64, condition: Expr) {
    let mut w = VlqWriter::new();
    w.put_u8(0);
    write_expr(&mut w, &one(0xd1, condition), false).unwrap();
    let tree = read_ergo_tree(&mut VlqReader::new(w.as_slice())).unwrap();
    let boxes: Vec<_> = (1..=32)
        .map(|i| {
            let mut b = EvalBox::simple(700_000, vec![0x00, 0xd1, 0x7f]);
            b.value = i * 1_000_000;
            b.id[0] = i as u8;
            b.tokens = (1..=4).map(|n| ([n; 32], u64::from(n))).collect();
            b.registers[0] = Some(RegisterValue {
                tpe: T::coll(T::SByte),
                value: S::Coll(CollValue::Bytes(vec![42; 32])),
            });
            b
        })
        .collect();
    let ctx = ReductionContext {
        self_box: Some(&boxes[0]),
        inputs: &boxes,
        ergo_tree_version: tree.version,
        ..ReductionContext::minimal(700_001, 700_000)
    };
    measure(name, 1, expected_jit, || {
        let (result, jit) = reduce(&tree, &ctx);
        assert_eq!(result, SigmaBoolean::TrivialProp(true));
        jit
    });
}

#[test]
#[ignore = "paired release benchmark"]
fn multi_input() {
    // INPUTS.filter(_.value > 16m).map(_.value).fold(0L, _ + _)
    let selected = two(
        0xb5,
        inputs(),
        func(T::SBox, two(0x91, one(0xc1, arg()), long(16_000_000))),
    );
    let amounts = two(0xad, selected, func(T::SBox, one(0xc1, arg())));
    script(
        "multi_input",
        2_568,
        two(0x93, sum(amounts), long(392_000_000)),
    );
}

#[test]
#[ignore = "paired release benchmark"]
fn map_equal() {
    let mapped = two(0xad, ints(0..64), func(T::SInt, two(0x9a, arg(), int(1))));
    script("map_equal", 1_995, two(0x93, mapped, ints(1..=64)));
}

#[test]
#[ignore = "paired release benchmark"]
fn filter_equal() {
    let kept = two(0xb5, ints(0..64), func(T::SInt, two(0x92, arg(), int(32))));
    script("filter_equal", 2_315, two(0x93, kept, ints(32..64)));
}

#[test]
#[ignore = "paired release benchmark"]
fn forall_exists() {
    let amounts = |code, threshold| func(T::SBox, two(code, one(0xc1, arg()), long(threshold)));
    let all = two(0xaf, inputs(), amounts(0x91, 0));
    let last = two(0xae, inputs(), amounts(0x93, 32_000_000));
    script("forall_exists", 2_287, two(0xed, all, last));
}

#[test]
#[ignore = "paired release benchmark"]
fn early_exists() {
    let pred = func(T::SBox, two(0x91, one(0xc1, arg()), long(0)));
    script("early_exists", 80, two(0xae, inputs(), pred));
}

#[test]
#[ignore = "paired release benchmark"]
fn box_reads() {
    let r4 = |b: Expr| {
        one(
            0xe4,
            op(
                0xc6,
                Payload::ExtractRegisterAs {
                    input: b.into(),
                    reg_id: 4,
                    tpe: T::coll(T::SByte),
                },
            ),
        )
    };
    let this = || op(0xa7, Payload::Zero);
    let same_reg = two(0x93, r4(arg()), r4(this()));
    let same_script = two(0x93, one(0xc2, arg()), one(0xc2, this()));
    let pred = func(T::SBox, two(0xed, same_reg, same_script));
    script("box_reads", 7_749, two(0xaf, inputs(), pred));
}

fn substituted() -> Expr {
    let vectors: Vec<Json> = serde_json::from_str(DEX).unwrap();
    let template = bytes(&vectors[0]["ergo_tree"]);
    let mut expected = template.clone();
    // Change the second segregated integer from 0 to 1.
    assert_eq!(&expected[0..6], &[0x10, 5, 4, 0, 4, 0]);
    expected[5] = 2;
    let coll = |v| Expr::Const {
        tpe: T::coll(T::SByte),
        val: S::Coll(CollValue::Bytes(v)),
    };
    let sub = op(
        0x74,
        Payload::Three(coll(template).into(), ints([1]).into(), ints([1]).into()),
    );
    two(0x93, sub, coll(expected))
}

#[test]
#[ignore = "paired release benchmark"]
fn subst_constants() {
    script("subst_constants", 855, substituted());
}

#[test]
#[ignore = "paired release benchmark"]
fn subst_repeated() {
    script(
        "subst_repeated",
        13_550,
        two(0xaf, ints(0..16), func(T::SInt, substituted())),
    );
}

#[test]
#[ignore = "paired release benchmark"]
fn height() {
    script(
        "height",
        66,
        two(0x91, op(0xa3, Payload::Zero), int(700_000)),
    );
}

#[test]
#[ignore = "paired release benchmark"]
fn token_equality() {
    let tokens = |b: Expr| {
        op(
            0xdb,
            Payload::MethodCall {
                type_id: 99,
                method_id: 8,
                obj: b.into(),
                args: vec![],
                type_args: vec![],
            },
        )
    };
    let same = two(0x93, tokens(arg()), tokens(op(0xa7, Payload::Zero)));
    script(
        "token_equality",
        5_701,
        two(0xaf, inputs(), func(T::SBox, same)),
    );
}

#[test]
#[ignore = "paired release benchmark"]
fn deserialize_default() {
    // The absent register selects an already substituted default subtree.
    let default = two(
        0xae,
        inputs(),
        func(T::SBox, two(0x91, one(0xc1, arg()), long(0))),
    );
    script(
        "deserialize_default",
        80,
        op(
            0xd5,
            Payload::DeserializeRegister {
                reg_id: 5,
                tpe: T::SBoolean,
                default: Some(default.into()),
            },
        ),
    );
}
