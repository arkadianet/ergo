use std::time::{Duration, Instant};

use ergo_ser::ergo_box::ErgoBoxCandidate;
use ergo_ser::ergo_tree::{read_ergo_tree, write_ergo_tree};
use ergo_ser::input::{ContextExtension, DataInput, Input, SpendingProof};
use ergo_ser::register::{AdditionalRegisters, RegisterValue};
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{CollValue, SigmaValue};
use ergo_ser::token::Token;
use ergo_ser::transaction::write_transaction;

use super::*;

// ----- helpers -----

const HEIGHT: u32 = 1_900_000;
const ERG: u64 = 1_000_000_000;
const FEE: u64 = 1_100_000;

#[derive(Default)]
struct Boxes(HashMap<Digest32, ErgoBox>);

impl UtxoView for Boxes {
    fn get_box(&self, id: &Digest32) -> Option<ErgoBox> {
        self.0.get(id).cloned()
    }
}

impl Boxes {
    fn add(&mut self, held: ErgoBox) -> Digest32 {
        let id = held.box_id().unwrap();
        self.0.insert(id, held);
        id
    }
}

fn chain() -> Chain {
    Chain {
        ctx: TransactionContext {
            height: HEIGHT,
            miner_pubkey: ergo_ser::sigma_value::SECP256K1_GENERATOR,
            pre_header_timestamp: 1_700_000_000_000,
            activated_script_version: 3,
            pre_header_version: 4,
            pre_header_parent_id: [0; 32],
            pre_header_n_bits: 0,
            pre_header_votes: [0; 3].into(),
        },
        params: ProtocolParams {
            block_version: 4,
            ..ProtocolParams::mainnet_default()
        },
        last_headers: Vec::new(),
        reemission: None,
    }
}

fn contract(source: &str) -> Vec<u8> {
    let env = ergo_compiler::ScriptEnv::new();
    let tree = ergo_compiler::compile(&env, source, 0, ergo_ser::address::NetworkPrefix::Mainnet)
        .unwrap_or_else(|e| panic!("{source}: {e:?}"))
        .ergo_tree;
    let mut w = ergo_primitives::writer::VlqWriter::new();
    write_ergo_tree(&mut w, &tree).unwrap();
    w.result()
}

fn out(script: &[u8], value: u64) -> ErgoBoxCandidate {
    let tree = read_ergo_tree(&mut VlqReader::new(script)).unwrap();
    ErgoBoxCandidate::from_trusted_raw_parts(
        value,
        tree,
        script.to_vec(),
        HEIGHT - 10,
        Vec::new(),
        AdditionalRegisters::empty(),
        vec![0],
    )
}

fn with(
    base: ErgoBoxCandidate,
    tokens: &[([u8; 32], u64)],
    registers: &[(SigmaType, SigmaValue)],
) -> ErgoBoxCandidate {
    let registers = AdditionalRegisters {
        registers: registers
            .iter()
            .map(|(tpe, value)| RegisterValue {
                tpe: tpe.clone(),
                value: value.clone(),
            })
            .collect(),
    };
    let mut raw = ergo_primitives::writer::VlqWriter::new();
    ergo_ser::register::write_registers(&mut raw, &registers).unwrap();
    ErgoBoxCandidate::from_trusted_raw_parts(
        base.value,
        base.ergo_tree().clone(),
        base.ergo_tree_bytes().to_vec(),
        base.creation_height,
        tokens
            .iter()
            .map(|(id, amount)| Token {
                token_id: Digest32::from_bytes(*id),
                amount: *amount,
            })
            .collect(),
        registers,
        raw.result(),
    )
}

fn held(candidate: ErgoBoxCandidate, index: u16) -> ErgoBox {
    ErgoBox {
        candidate,
        transaction_id: ModifierId::from_bytes([7; 32]),
        index,
    }
}

fn input(id: Digest32, variables: &[(u8, SigmaType, SigmaValue)]) -> Input {
    let mut extension = ContextExtension::empty();
    for (key, tpe, value) in variables {
        extension.values.insert(*key, (tpe.clone(), value.clone()));
    }
    Input {
        box_id: id,
        spending_proof: SpendingProof::new(Vec::new(), extension).unwrap(),
    }
}

fn fee() -> ErgoBoxCandidate {
    out(MAINNET_FEE_PROPOSITION_BYTES, FEE)
}

fn anyone() -> Vec<u8> {
    contract("sigmaProp(HEIGHT > 0)")
}

fn bytes_of(tx: &Transaction) -> Vec<u8> {
    let mut w = ergo_primitives::writer::VlqWriter::new();
    write_transaction(&mut w, tx).unwrap();
    w.result()
}

fn request(bytes: Vec<u8>) -> TxCheckRequest {
    TxCheckRequest {
        bytes,
        boxes: HashMap::new(),
        signed: Some(true),
        use_mempool: true,
        max_cost: 1_000_000,
        max_eval_bytes: 64 * 1024 * 1024,
        deadline: Instant::now() + Duration::from_secs(20),
    }
}

struct World {
    chain: Chain,
    utxo: Boxes,
    pool: Pool,
    config: MempoolConfig,
    history: HashMap<Digest32, History>,
}

impl World {
    fn new() -> Self {
        Self {
            chain: chain(),
            utxo: Boxes::default(),
            pool: Pool::default(),
            config: MempoolConfig::default(),
            history: HashMap::new(),
        }
    }

    fn check(&self, request: TxCheckRequest) -> TxCheckReport {
        Check {
            chain: &self.chain,
            utxo: &self.utxo,
            pool: &self.pool,
            config: &self.config,
            history: &|id| self.history.get(id).cloned().unwrap_or(History::Unknown),
        }
        .run(request)
        .unwrap()
    }

    /// The verdict of validation alone, with no limit of this module.
    fn judge(&self, tx: &Transaction) -> bool {
        let bytes = bytes_of(tx);
        let mut cost = CostAccumulator::new(
            JitCost::from_block_cost(self.chain.params.max_block_cost).unwrap(),
        );
        ergo_validation::validate_transaction(
            &bytes,
            &self.utxo,
            &ergo_validation::LocalPolicy::default_policy(),
            &mut TxValidationCtx {
                ctx: &self.chain.ctx,
                params: &self.chain.params,
                cost: &mut cost,
                last_headers: &self.chain.last_headers,
                rules: TxValidationRules::default(),
            },
        )
        .is_ok()
    }
}

fn codes(problems: &[TxCheckProblem]) -> Vec<&'static str> {
    problems.iter().map(|p| p.code).collect()
}

/// Spend one box with the script `source`, and return the report.
fn spend(
    source: &str,
    registers: &[(SigmaType, SigmaValue)],
    variables: &[(u8, SigmaType, SigmaValue)],
) -> TxCheckReport {
    let mut world = World::new();
    let own = with(out(&contract(source), ERG), &[([9; 32], 50)], registers);
    let id = world.utxo.add(held(own, 0));
    let tx = Transaction {
        inputs: vec![input(id, variables)],
        data_inputs: vec![],
        output_candidates: vec![
            with(out(&anyone(), 4_000_000), &[([9; 32], 50)], &[]),
            out(&anyone(), ERG - 4_000_000 - FEE),
            fee(),
        ],
    };
    let report = world.check(request(bytes_of(&tx)));
    assert_eq!(report.valid, Some(world.judge(&tx)), "{source}");
    report
}

const KEY: &str = "proveDlog(decodePoint(fromBase16(\"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\")))";

/// The texts of the conditions found for the one script of `report`.
fn conditions(report: &TxCheckReport) -> Vec<&str> {
    let explanation = report.problems[0].explanation.as_ref().unwrap();
    assert!(explanation.available, "{:?}", explanation.note);
    explanation
        .conditions
        .iter()
        .map(|c| c.text.as_str())
        .collect()
}

fn paths(report: &TxCheckReport) -> Vec<Vec<String>> {
    let explanation = report.problems[0].explanation.as_ref().unwrap();
    explanation
        .conditions
        .iter()
        .map(|c| c.path.clone())
        .collect()
}

fn long(n: i64) -> (SigmaType, SigmaValue) {
    (SigmaType::SLong, SigmaValue::Long(n))
}

fn bytes(b: &[u8]) -> (SigmaType, SigmaValue) {
    (
        SigmaType::SColl(SigmaType::SByte.into()),
        SigmaValue::Coll(CollValue::Bytes(b.to_vec())),
    )
}

/// A world with one box anyone can spend, and a transaction that spends it.
fn plain() -> (World, Transaction) {
    let mut world = World::new();
    let id = world.utxo.add(held(out(&anyone(), ERG), 0));
    let tx = Transaction {
        inputs: vec![input(id, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    (world, tx)
}

/// What the check says must be what validation says.
fn check(world: &World, tx: &Transaction) -> TxCheckReport {
    let report = world.check(request(bytes_of(tx)));
    assert_eq!(report.valid, Some(world.judge(tx)), "{:?}", report.problems);
    report
}

// ----- contracts -----

#[test]
fn a_false_script_names_its_conditions() {
    for (source, expected) in [
        (
            "sigmaProp(OUTPUTS(0).value >= 5000000L)",
            vec!["OUTPUTS(0).value >= 5000000: 4000000"],
        ),
        (
            "sigmaProp(HEIGHT > 2000000)",
            vec!["HEIGHT > 2000000: 1900000"],
        ),
        (
            "{ def enough(b: Box) = b.value >= 5000000L; sigmaProp(enough(OUTPUTS(0)) && enough(OUTPUTS(1))) }",
            vec!["OUTPUTS(0).value >= 5000000: 4000000"],
        ),
        (
            "sigmaProp(!(OUTPUTS.size == 3))",
            vec!["!(OUTPUTS.size == 3): 3"],
        ),
        (
            "sigmaProp(OUTPUTS.forall({ (b: Box) => b.value > 3000000L }))",
            vec!["OUTPUTS(2).value > 3000000: 1100000"],
        ),
        (
            "sigmaProp(allOf(Coll(HEIGHT < 5, OUTPUTS.size == 3, SELF.value < 7L)))",
            vec!["HEIGHT < 5: 1900000", "SELF.value < 7: 1000000000"],
        ),
        (
            "sigmaProp(SELF.R4[Long].isDefined && SELF.R4[Long].get > 5L)",
            vec!["SELF.R4[Long].isDefined: None"],
        ),
        (
            "sigmaProp(false)",
            vec!["false: the script says false here whatever the transaction is"],
        ),
    ] {
        let report = spend(source, &[], &[]);
        assert_eq!(codes(&report.problems), ["script_false"], "{source}");
        assert_eq!(conditions(&report), expected, "{source}");
        assert_eq!(report.inputs[0].status, TxCheckInputStatus::ScriptFalse);
    }
}

#[test]
fn alternatives_and_branches_are_told() {
    let nested = "{ val a = HEIGHT > 100
        val b = OUTPUTS(0).value >= SELF.value
        val c = OUTPUTS.size == 7
        sigmaProp(allOf(Coll(a, anyOf(Coll(b, c)), OUTPUTS(0).tokens(0)._2 >= 60L))) }";
    let report = spend(nested, &[], &[]);
    assert_eq!(
        conditions(&report),
        [
            "OUTPUTS(0).value >= SELF.value: OUTPUTS(0).value is 4000000, SELF.value is 1000000000",
            "OUTPUTS.size == 7: 3",
            "OUTPUTS(0).tokens(0)._2 >= 60: 50",
        ]
    );
    assert_eq!(
        paths(&report),
        [
            vec!["alternative 1 of 2"],
            vec!["alternative 2 of 2"],
            vec![]
        ]
    );
    let branch = "sigmaProp(if (HEIGHT > 100) OUTPUTS(0).value == 1L else OUTPUTS.size == 1)";
    let report = spend(branch, &[], &[]);
    assert_eq!(conditions(&report), ["OUTPUTS(0).value == 1: 4000000"]);
    assert_eq!(paths(&report), [["because (HEIGHT > 100) is true"]]);
}

#[test]
fn conditions_beside_a_signature() {
    // The key alone cannot help: the other part is false.
    let report = spend(&format!("{KEY} && sigmaProp(HEIGHT > 2000000)"), &[], &[]);
    assert_eq!(codes(&report.problems), ["script_false"]);
    assert_eq!(conditions(&report), ["HEIGHT > 2000000: 1900000"]);

    // The key would do; the way around it is closed.
    let report = spend(&format!("{KEY} || sigmaProp(HEIGHT > 2000000)"), &[], &[]);
    assert_eq!(codes(&report.problems), ["proof_missing"]);
    assert_eq!(conditions(&report), ["HEIGHT > 2000000: 1900000"]);
    assert!(report.inputs[0]
        .needs
        .as_ref()
        .unwrap()
        .starts_with("proveDlog(0279be"));

    let two =
        format!("atLeast(2, Coll({KEY}, sigmaProp(HEIGHT < 5), sigmaProp(OUTPUTS.size > 9)))");
    let report = spend(&two, &[], &[]);
    assert_eq!(codes(&report.problems), ["script_false"]);
    assert_eq!(
        conditions(&report),
        ["HEIGHT < 5: 1900000", "OUTPUTS.size > 9: 3"]
    );
    assert_eq!(paths(&report)[0], ["atLeast(2), member 2 of 3"]);

    let report = spend(KEY, &[], &[]);
    assert_eq!(codes(&report.problems), ["proof_missing"]);
    assert!(report.problems[0].explanation.is_none());
}

#[test]
fn a_failed_read_is_named() {
    let register = "sigmaProp(SELF.R4[Long].get > 5L)";
    let variable = "sigmaProp(getVar[Long](1).get == 7L)";
    let folded =
        "sigmaProp(OUTPUTS.fold(0L, { (sum: Long, b: Box) => sum + b.R4[Long].get }) > 1L)";
    let (x, y) = bytes(b"x");
    for (source, registers, variables, expected) in [
        (
            register,
            vec![],
            vec![],
            "SELF.R4[Long].get: register R4 of SELF is not set",
        ),
        (
            register,
            vec![bytes(b"abc")],
            vec![],
            "SELF.R4[Long]: register R4 of SELF holds Coll[Byte], the script reads Long",
        ),
        (
            variable,
            vec![],
            vec![],
            "getVar[Long](1).get: context variable 1 of this input is not set",
        ),
        (
            variable,
            vec![],
            vec![(1, x, y)],
            "getVar[Long](1): context variable 1 holds Coll[Byte], the script reads Long",
        ),
        (
            "sigmaProp(OUTPUTS(1).tokens(0)._2 > 0L)",
            vec![],
            vec![],
            "OUTPUTS(1).tokens(0): there is no element 0, the collection is empty",
        ),
        (
            "sigmaProp(OUTPUTS(3).value > 0L)",
            vec![],
            vec![],
            "OUTPUTS(3): there is no element 3, the collection has 3",
        ),
        (
            "sigmaProp(SELF.value / (OUTPUTS.size - 3) > 1L)",
            vec![],
            vec![],
            "SELF.value / (OUTPUTS.size - 3).toLong: division by zero",
        ),
        (
            folded,
            vec![],
            vec![],
            "OUTPUTS(0).R4[Long].get: register R4 of OUTPUTS(0) is not set",
        ),
    ] {
        let report = spend(source, &registers, &variables);
        assert_eq!(codes(&report.problems), ["script_error"], "{source}");
        assert_eq!(conditions(&report), [expected]);
        assert_eq!(report.cost, None);
        assert_eq!(
            report.problems[0].message,
            format!("The script of input 0 failed: {expected}.")
        );
    }
    // A variable that is there and has another value.
    let (tpe, value) = long(8);
    let report = spend(variable, &[], &[(1, tpe, value)]);
    assert_eq!(conditions(&report), ["getVar[Long](1).get == 7: 8"]);
}

#[test]
fn code_from_a_variable_is_followed() {
    let source = "sigmaProp(executeFromVar[Boolean](5) && HEIGHT > 7)";
    let report = spend(source, &[], &[]);
    let missing = "executeFromVar[Boolean](5): context variable 5 of this input is not set";
    assert_eq!(conditions(&report), [missing]);

    // HEIGHT < 3, as the serialized expression.
    let code = [0x8f, 0xa3, 0x04, 0x06];
    let (tpe, value) = bytes(&code);
    let report = spend(source, &[], &[(5, tpe, value)]);
    assert_eq!(conditions(&report), ["HEIGHT < 3: 1900000"]);

    // Bytes that are no expression.
    let (tpe, value) = bytes(&[0x8f]);
    let report = spend(source, &[], &[(5, tpe, value)]);
    assert_eq!(codes(&report.problems), ["script_error"]);
    let explanation = report.problems[0].explanation.as_ref().unwrap();
    assert!(!explanation.available && explanation.note.is_some());
}

/// The first evaluation decides. A smaller condition is available only if
/// it fits in what is left after validation.
#[test]
fn an_explanation_may_not_fit_the_budget() {
    let mut world = World::new();
    let source = "sigmaProp(OUTPUTS.forall({ (b: Box) => b.value > 3000000L }))";
    let id = world.utxo.add(held(out(&contract(source), ERG), 0));
    let tx = Transaction {
        inputs: vec![input(id, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    let (mut undecided, mut whole, mut detailed) = (0, 0, 0);
    for max_cost in (12_000..13_000).step_by(3) {
        let mut asked = request(bytes_of(&tx));
        asked.max_cost = max_cost;
        let report = world.check(asked);
        let Some(problem) = report.problems.first() else {
            assert_eq!(report.valid, None);
            undecided += 1;
            continue;
        };
        assert_eq!(report.valid, Some(false));
        assert_eq!(problem.code, "script_false");
        let explanation = problem.explanation.as_ref().unwrap();
        assert!(explanation.available);
        if let Some(note) = &explanation.note {
            assert!(note.contains("whole script"), "{note}");
            assert!(explanation.conditions[0].condition.contains("forall"));
            whole += 1;
        } else {
            detailed += 1;
        }
    }
    assert!(undecided > 0 && whole > 0 && detailed > 0);
}

/// Names that double at every step would be 2^40 characters written out.
#[test]
fn a_text_stays_short() {
    let mut source = String::from("{ val a0 = OUTPUTS(0).value + SELF.value\n");
    for i in 1..40 {
        source.push_str(&format!(
            "val a{i} = max(a{p}, a{p} % {}L)\n",
            i + 90,
            p = i - 1
        ));
    }
    source.push_str("sigmaProp(a39 < 0L && a39 + a38 < 1L) }");
    let started = Instant::now();
    let report = spend(&source, &[], &[]);
    assert_eq!(codes(&report.problems), ["script_false"]);
    let text = serde_json::to_string(&report).unwrap();
    assert!(text.len() < 20_000, "{}", text.len());
    assert!(started.elapsed() < Duration::from_secs(10));
}

// ----- rules -----

#[test]
fn a_valid_transaction_has_no_problems() {
    let (world, tx) = plain();
    let report = check(&world, &tx);
    assert_eq!(report.valid, Some(true));
    assert_eq!(report.pool.accepted, Some(true));
    assert!(report.problems.is_empty() && report.pool.problems.is_empty());
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::Ok);
    assert_eq!(report.fee, FEE.to_string());
    assert_eq!(report.size_bytes, bytes_of(&tx).len());
    assert_eq!(report.balance.erg.input, report.balance.erg.output);
}

#[test]
fn every_broken_rule_is_reported_at_once() {
    let (mut world, mut tx) = plain();
    let old = with(
        out(&contract("sigmaProp(HEIGHT < 7)"), ERG),
        &[([9; 32], 5)],
        &[],
    );
    tx.inputs.push(input(world.utxo.add(held(old, 1)), &[]));
    tx.data_inputs.push(DataInput {
        box_id: Digest32::from_bytes([5; 32]),
    });
    let mut late = out(&anyone(), 10);
    late.creation_height = HEIGHT + 1;
    let mut early = with(out(&anyone(), ERG), &[([9; 32], 8), ([8; 32], 1)], &[]);
    early.creation_height = 3;
    tx.output_candidates.extend([late, early]);
    // The data box is missing, so scripts wait for it.
    let report = check(&world, &tx);
    assert_eq!(
        codes(&report.problems),
        [
            "data_input_missing",
            "value_below_minimum",
            "creation_height_too_high",
            "creation_height_too_low",
            "erg_not_balanced",
            "token_not_balanced",
            "token_not_balanced",
        ]
    );
    assert_eq!(report.inputs[1].status, TxCheckInputStatus::NotChecked);
    assert_eq!(report.pool.accepted, Some(false));
    let found = &report.problems;
    assert_eq!(found[0].data_input, Some(0));
    assert_eq!((found[1].output, found[3].output), (Some(2), Some(3)));
    assert_eq!(found[4].details["missing"], "10");
    assert_eq!(found[6].details["missing"], "3");

    // With it, the false script is one more.
    tx.data_inputs.clear();
    let report = check(&world, &tx);
    let found = codes(&report.problems);
    assert_eq!(found.len(), 7, "{found:?}");
    assert_eq!(found.last(), Some(&"script_false"));
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::Ok);
    let token = report
        .balance
        .tokens
        .iter()
        .find(|t| t.token_id == "09".repeat(32));
    assert_eq!(token.unwrap().output, "8");
}

#[test]
fn single_rules() {
    let (world, tx) = plain();
    let with_outputs = |outputs: Vec<ErgoBoxCandidate>| Transaction {
        output_candidates: outputs,
        ..tx.clone()
    };
    let new_token = *tx.inputs[0].box_id.as_bytes();
    let whole = |c: ErgoBoxCandidate| vec![c, fee()];
    let mut twice = tx.clone();
    twice.inputs.push(tx.inputs[0].clone());
    let mut twice_read = tx.clone();
    twice_read.data_inputs = vec![
        DataInput {
            box_id: tx.inputs[0].box_id
        };
        3
    ];
    for (tx, expected) in [
        (with_outputs(vec![]), "no_outputs"),
        (twice, "duplicate_input"),
        (twice_read, "duplicate_data_inputs"),
        (
            with_outputs(whole(with(out(&anyone(), ERG - FEE), &[([1; 32], 1)], &[]))),
            "token_not_balanced",
        ),
        (
            with_outputs(whole(with(
                out(&anyone(), ERG - FEE),
                &[(new_token, 0)],
                &[],
            ))),
            "token_amount_not_positive",
        ),
        (
            with_outputs(whole(with(
                out(&anyone(), ERG - FEE),
                &[],
                &[bytes(&[1; 4090])],
            ))),
            "box_too_large",
        ),
        (
            with_outputs(vec![out(&anyone(), ERG - 1)]),
            "erg_not_balanced",
        ),
    ] {
        let report = check(&world, &tx);
        assert!(
            codes(&report.problems).contains(&expected),
            "{expected}: {:?}",
            report.problems
        );
    }
    // Minting under the id of the first input is no problem.
    let minted = whole(with(out(&anyone(), ERG - FEE), &[(new_token, 7)], &[]));
    let report = check(&world, &with_outputs(minted));
    assert_eq!(report.valid, Some(true));
    assert_eq!(report.balance.tokens[0].minted, "7");
}

/// The sums of the outputs need no input box.
#[test]
fn outputs_that_hold_too_much_beside_a_missing_input() {
    let (mut world, mut tx) = plain();
    world.utxo.0.clear();
    let much = |id| {
        with(
            out(&anyone(), i64::MAX as u64),
            &[(id, i64::MAX as u64)],
            &[],
        )
    };
    tx.output_candidates = vec![much([9; 32]), much([9; 32])];
    let report = check(&world, &tx);
    assert_eq!(
        codes(&report.problems),
        ["input_missing", "value_too_high", "token_amount_too_high"]
    );
}

#[test]
fn a_spent_input_says_by_whom() {
    let (mut world, tx) = plain();
    let id = tx.inputs[0].box_id;
    let gone = world.utxo.0.remove(&id).unwrap();
    let report = check(&world, &tx);
    assert_eq!(codes(&report.problems), ["input_missing"]);
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::Missing);
    assert!(!report.balance.complete);

    let spent = History::SpentBy {
        transaction: "ab".repeat(32),
        height: 123,
    };
    world.history.insert(id, spent);
    let report = check(&world, &tx);
    assert_eq!(report.problems[0].details["spent_at_height"], 123);
    assert!(report.problems[0].message.contains("spent at height 123"));

    // With the box in the request its script is checked all the same.
    let mut asked = request(bytes_of(&tx));
    asked.boxes.insert(*id.as_bytes(), gone);
    let report = world.check(asked);
    assert_eq!(report.valid, Some(false));
    assert_eq!(codes(&report.problems), ["input_missing"]);
    assert_eq!(report.inputs[0].source, Some(TxCheckBoxSource::Request));
    assert!(report.cost.is_some() && report.balance.complete);
}

#[test]
fn an_unsigned_transaction_is_reduced() {
    let mut world = World::new();
    let id = world.utxo.add(held(out(&contract(KEY), ERG), 0));
    let tx = Transaction {
        inputs: vec![input(id, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    let mut asked = request(bytes_of(&tx));
    asked.signed = None;
    let report = world.check(asked);
    assert_eq!((report.valid, report.signed), (Some(true), false));
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::NeedsSignature);
    assert_eq!(report.pool.accepted, None);
    assert!(report.notes[0].contains("signatures were not checked"));
    assert!(report.cost.unwrap() > 10_000);

    let report = check(&world, &tx);
    assert_eq!(codes(&report.problems), ["proof_missing"]);
}

/// A script that breaks a rule which a later version replaced is accepted
/// without being run, whatever its proof. It cannot be reduced, and an unsigned
/// transaction must not be called invalid for that. The answer is the verdict of
/// validation and not `null`: nothing about such an input is open.
#[test]
fn an_unsigned_script_under_a_replaced_rule_is_accepted() {
    use ergo_sigma::evaluator::RuleStatus;
    let mut world = World::new();
    // Version 0 with a size, and a body of type Int: rule 1001.
    let id = world.utxo.add(held(out(&[0x08, 0x01, 0xa3], ERG), 0));
    let tx = Transaction {
        inputs: vec![input(id, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    let unsigned = |world: &World| {
        world.check(TxCheckRequest {
            signed: None,
            ..request(bytes_of(&tx))
        })
    };
    let report = unsigned(&world);
    assert_eq!(report.valid, Some(false));
    assert_eq!(codes(&report.problems), ["script_error"]);

    let settings = &mut world.chain.params.validation_settings;
    settings.0.insert(1001, RuleStatus::Replaced(1001));
    let signed = check(&world, &tx);
    assert_eq!(signed.valid, Some(true));
    let report = unsigned(&world);
    assert_eq!((report.valid, report.signed), (Some(true), false));
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::Ok);
    assert_eq!(report.cost, signed.cost);
}

#[test]
fn storage_rent() {
    let mut world = World::new();
    let mut old = out(&contract(KEY), ERG);
    old.creation_height = 1000;
    let id = world.utxo.add(held(old.clone(), 0));
    let claim = |mut kept: ErgoBoxCandidate, height| {
        kept.creation_height = height;
        let paid = ERG - kept.value;
        Transaction {
            inputs: vec![input(id, &[(127, SigmaType::SShort, SigmaValue::Short(0))])],
            data_inputs: vec![],
            output_candidates: vec![kept, out(&anyone(), paid)],
        }
    };
    let keep = |value| out(&contract(KEY), value);
    let report = check(&world, &claim(keep(ERG - 100_000), HEIGHT));
    assert_eq!(report.valid, Some(true));
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::StorageRent);

    let report = check(&world, &claim(keep(ERG / 2), HEIGHT - 1));
    assert_eq!(codes(&report.problems), ["storage_rent_refused"]);
    assert_eq!(
        report.problems[0].details["wrong"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Two claims with one value of the variable, whatever its type.
    let mut twice = claim(keep(ERG - 100_000), HEIGHT);
    twice.inputs = vec![input(id, &[(127, SigmaType::SInt, SigmaValue::Int(9))]); 2];
    let report = check(&world, &twice);
    let found = report.problems.iter();
    let messages: Vec<_> = found
        .filter(|p| p.code == "duplicate_rent_output")
        .map(|p| p.message.as_str())
        .collect();
    assert_eq!(
        messages,
        ["Input 1 has the same value in context variable 127 as an input before it."]
    );

    world.config.reject_storage_rent_txs = true;
    let report = check(&world, &claim(keep(ERG - 100_000), HEIGHT));
    assert_eq!(report.valid, Some(true));
    assert!(codes(&report.pool.problems).contains(&"storage_rent_policy"));
    assert_eq!(report.pool.accepted, Some(false));
}

/// A claim that names no output runs the script of the box, and an input that
/// the script lets through has paid no rent.
#[test]
fn a_script_that_runs_instead_of_a_rent_claim() {
    let mut world = World::new();
    let mut old = out(&anyone(), ERG);
    old.creation_height = 1000;
    let id = world.utxo.add(held(old, 0));
    let mut kept = out(&anyone(), ERG - FEE);
    kept.creation_height = HEIGHT;
    let claim = |index| Transaction {
        inputs: vec![input(
            id,
            &[(127, SigmaType::SShort, SigmaValue::Short(index))],
        )],
        data_inputs: vec![],
        output_candidates: vec![kept.clone(), fee()],
    };
    for (index, status) in [
        (0, TxCheckInputStatus::StorageRent),
        (5, TxCheckInputStatus::Ok),
    ] {
        let report = check(&world, &claim(index));
        assert_eq!(report.valid, Some(true));
        assert_eq!(report.inputs[0].status, status, "output {index}");
    }
}

/// A full pool takes only what pays more than something in it, and the weights
/// of its transactions are not published.
#[test]
fn a_full_pool_leaves_its_answer_open() {
    let (mut world, tx) = plain();
    let size = bytes_of(&tx).len();
    let other = (Digest32::from_bytes([4; 32]), Arc::from(vec![0; 1_000]));
    world.pool.transactions = Arc::new(vec![other]);
    for (transactions, bytes, expected) in [
        (2, 1_000 + size, Some(true)),
        (1, 1_000 + size, None),
        (2, 999 + size, None),
    ] {
        world.config.max_pool_size = transactions;
        world.config.max_pool_bytes = bytes;
        let report = check(&world, &tx);
        assert_eq!(report.valid, Some(true));
        assert_eq!(report.pool.accepted, expected);
        assert!(report.pool.problems.is_empty());
        let told = report.notes.iter().any(|n| n.contains("is full"));
        assert_eq!(told, expected.is_none());
    }
}

/// The pool gives scripts more memory than a request does, so running out of it
/// here is no answer of the pool.
#[test]
fn the_memory_of_a_request_is_no_limit_of_the_pool() {
    let list = (0..200).map(|i| i.to_string()).collect::<Vec<_>>();
    let script = format!(
        "sigmaProp(Coll({}).map({{ (i: Int) => i.toLong + 1L }}).size == 200)",
        list.join(", ")
    );
    let mut world = World::new();
    let id = world.utxo.add(held(out(&contract(&script), ERG), 0));
    let tx = Transaction {
        inputs: vec![input(id, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    let report = check(&world, &tx);
    assert_eq!(report.pool.accepted, Some(true), "{:?}", report.problems);
    for signed in [None, Some(true)] {
        let report = world.check(TxCheckRequest {
            max_eval_bytes: 100,
            signed,
            ..request(bytes_of(&tx))
        });
        assert_eq!((report.valid, report.pool.accepted), (None, None));
        assert!(report.problems.is_empty() && report.pool.problems.is_empty());
        assert!(report.notes.iter().any(|n| n.contains("(100 bytes)")));
    }
}

/// The same where validation stops at the limit after an input it passed: that
/// one stays right, and the limit is still the request's own.
#[test]
fn a_limit_behind_a_passed_input_is_told_as_such() {
    let list = (0..200).map(|i| i.to_string()).collect::<Vec<_>>();
    let script = format!(
        "sigmaProp(Coll({}).map({{ (i: Int) => i.toLong + 1L }}).size == 200)",
        list.join(", ")
    );
    let mut world = World::new();
    let first = world.utxo.add(held(out(&anyone(), ERG), 0));
    let second = world.utxo.add(held(out(&contract(&script), ERG), 1));
    let tx = Transaction {
        inputs: vec![input(first, &[]), input(second, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), 2 * ERG - FEE), fee()],
    };
    let report = world.check(TxCheckRequest {
        max_eval_bytes: 100,
        ..request(bytes_of(&tx))
    });
    assert_eq!((report.valid, report.pool.accepted), (None, None));
    assert!(report.problems.is_empty() && report.pool.problems.is_empty());
    assert!(report.notes.iter().any(|n| n.contains("(100 bytes)")));
    let statuses: Vec<_> = report.inputs.iter().map(|input| input.status).collect();
    let expected = [TxCheckInputStatus::Ok, TxCheckInputStatus::NotChecked];
    assert_eq!(statuses, expected);
}

/// Inputs behind the listed ones are checked too, passed or not, and none of
/// them twice.
#[test]
fn a_failure_behind_the_listed_inputs_is_found() {
    let mut world = World::new();
    let wrong = contract("sigmaProp(HEIGHT < 0)");
    let inputs = (0..150u16).map(|i| {
        let script = if i < 120 { anyone() } else { wrong.clone() };
        input(world.utxo.add(held(out(&script, ERG), i)), &[])
    });
    let mut tx = Transaction {
        inputs: inputs.collect(),
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), 150 * ERG - FEE), fee()],
    };
    let ask = |tx: &Transaction, max_cost| {
        world.check(TxCheckRequest {
            max_cost,
            ..request(bytes_of(tx))
        })
    };
    let report = ask(&tx, 50_000_000);
    assert_eq!(report.valid, Some(false));
    assert_eq!(count(&report.problems, "script_false"), 20);
    assert_eq!(report.problems[0].input, Some(120));
    assert!(report.truncated && report.cost.is_some());
    assert_eq!(report.inputs.len(), 100);
    let right = |i: &TxCheckInput| i.status == TxCheckInputStatus::Ok;
    assert!(report.inputs.iter().all(right));
    assert!(report.into_json().len() < 256 * 1024);

    // With one false input the budget of a valid transaction, and a little for
    // that input, is enough.
    tx.inputs.truncate(121);
    tx.output_candidates[0] = out(&anyone(), 121 * ERG - FEE);
    let whole = ask(&tx, 50_000_000);
    let cost = whole.cost.unwrap();
    let report = ask(&tx, cost + 1_000);
    assert_eq!((report.valid, report.cost), (Some(false), Some(cost)));
    assert_eq!(codes(&report.problems), ["script_false"]);
}

#[test]
fn the_pool_has_its_own_rules() {
    let (mut world, tx) = plain();
    let id = Digest32::from_bytes(*blake2b256(&bytes_to_sign(&tx).unwrap()).as_bytes());

    world.config.min_relay_fee_nano_erg = FEE + 1;
    world.config.max_tx_cost = 10;
    let report = check(&world, &tx);
    assert_eq!(report.valid, Some(true));
    assert_eq!(
        codes(&report.pool.problems),
        ["fee_too_low", "too_costly_for_pool"]
    );
    assert!(report.pool.problems[0]
        .message
        .starts_with("Valid in a block, but this node's pool declines it because it pays a fee"));
    assert_eq!(report.pool.accepted, Some(false));
    world.config = MempoolConfig::default();

    let spender = Digest32::from_bytes([3; 32]);
    world.pool.inputs = Arc::new([(tx.inputs[0].box_id, spender)].into());
    let report = check(&world, &tx);
    assert_eq!(report.valid, Some(true));
    assert_eq!(codes(&report.pool.problems), ["spent_in_pool"]);
    assert_eq!(report.pool.problems[0].details["spent_by"], "03".repeat(32));
    assert_eq!(report.pool.accepted, None);

    world.pool.transactions = Arc::new(vec![(id, Arc::from(bytes_of(&tx)))]);
    let report = check(&world, &tx);
    assert_eq!(codes(&report.pool.problems), ["already_in_pool"]);

    // A transaction over the pool's size limit is not looked into.
    world.config.max_tx_size_bytes = 10;
    let report = world.check(request(bytes_of(&tx)));
    assert_eq!(report.valid, None);
    assert!(codes(&report.pool.problems).contains(&"too_large_for_pool"));
}

#[test]
fn an_output_of_a_pool_transaction() {
    let (mut world, tx) = plain();
    let id = tx.inputs[0].box_id;
    let parent = world.utxo.0.remove(&id).unwrap();
    world.pool.outputs = Arc::new([(id, parent)].into());
    let report = world.check(request(bytes_of(&tx)));
    assert_eq!(report.valid, Some(true));
    assert_eq!(report.inputs[0].source, Some(TxCheckBoxSource::Pool));
    assert!(report.notes[0].contains("only after that one"));
}

// ----- limits -----

/// All evaluations for one report share one budget, and the report does not
/// call a transaction invalid because the budget ended.
#[test]
fn the_budget_is_no_verdict() {
    let (world, tx) = plain();
    let mut asked = request(bytes_of(&tx));
    asked.max_cost = 100;
    let report = world.check(asked);
    assert_eq!(report.valid, None);
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert!(report
        .notes
        .iter()
        .any(|n| n.contains("100 block cost units")));
    assert_eq!(report.pool.accepted, None);
}

fn count(problems: &[TxCheckProblem], code: &str) -> usize {
    problems.iter().filter(|p| p.code == code).count()
}

/// `n` tokens of amount 0; each costs 2 bytes and breaks a rule.
fn empty_tokens(n: usize) -> ErgoBoxCandidate {
    with(out(&anyone(), 1), &vec![([9; 32], 0); n], &[])
}

/// One rule broken 90,000 times fills neither the answer nor hides the other
/// problems.
#[test]
fn a_long_row_of_problems_is_cut() {
    let mut world = World::new();
    let id = world
        .utxo
        .add(held(out(&contract("sigmaProp(HEIGHT < 7)"), ERG), 0));
    let gone = Digest32::from_bytes([1; 32]);
    let mut late = out(&anyone(), ERG);
    late.creation_height = HEIGHT + 1;
    let mut outputs = vec![empty_tokens(120); 370];
    outputs.push(late);
    let mut tx = Transaction {
        inputs: vec![input(id, &[])],
        data_inputs: vec![],
        output_candidates: outputs,
    };
    assert!(bytes_of(&tx).len() < world.config.max_tx_size_bytes);
    let report = check(&world, &tx);
    assert!(report.truncated);
    assert!(report.notes.iter().any(|n| n.contains("more problems")));
    let found = &report.problems;
    assert!(found.len() <= 120, "{}", found.len());
    assert_eq!(count(found, "token_amount_not_positive"), 20);
    for code in [
        "value_below_minimum",
        "creation_height_too_high",
        "erg_not_balanced",
        "script_false",
    ] {
        assert!(count(found, code) >= 1, "{code}");
    }
    assert!(report.into_json().len() < 100_000);

    // Larger than the pool takes: only what needs no boxes.
    tx.inputs.push(input(gone, &[]));
    tx.output_candidates = vec![empty_tokens(122); 1000];
    let started = Instant::now();
    let report = check(&world, &tx);
    assert!(report.size_bytes > 250_000);
    assert_eq!(report.valid, Some(false));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(
        codes(&report.pool.problems),
        ["too_large_for_pool", "fee_too_low"]
    );
    assert!(report.into_json().len() < 50_000);

    // Larger than a block: only that.
    world.chain.params.max_block_size = 200_000;
    let report = world.check(request(bytes_of(&tx)));
    assert_eq!(codes(&report.problems), ["too_large"]);
    assert_eq!(report.valid, Some(false));
}

/// The lists of inputs and tokens are cut, the sums and the verdict are not,
/// and the index is not asked about boxes that are not listed.
#[test]
fn long_lists_are_cut() {
    let mut world = World::new();
    let id_of = |i: u32| {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&i.to_be_bytes());
        id
    };
    let mut inputs = Vec::new();
    for i in 0..300u32 {
        let tokens: Vec<_> = (0..10).map(|t| (id_of(i * 10 + t), 5)).collect();
        let own = with(out(&contract(KEY), ERG), &tokens, &[]);
        inputs.push(input(world.utxo.add(held(own, i as u16)), &[]));
    }
    let sum = 300 * ERG;
    let all: Vec<_> = (0..3000).map(|t| (id_of(t), 5)).collect();
    let mut outputs: Vec<_> = all
        .chunks(100)
        .map(|tokens| with(out(&anyone(), ERG), tokens, &[]))
        .collect();
    outputs.extend([out(&anyone(), sum - 30 * ERG - FEE), fee()]);
    let mut tx = Transaction {
        inputs,
        data_inputs: vec![],
        output_candidates: outputs,
    };
    world.config.max_tx_size_bytes = 1 << 20;
    world.chain.params.max_block_cost = 100_000_000;
    let unsigned = |world: &World, tx: &Transaction| {
        world.check(TxCheckRequest {
            signed: None,
            max_cost: 100_000_000,
            ..request(bytes_of(tx))
        })
    };
    let report = unsigned(&world, &tx);
    assert_eq!(report.valid, Some(true), "{:?}", report.problems);
    assert!(report.truncated && report.cost.is_some());
    assert_eq!(
        (report.inputs.len(), report.balance.tokens.len()),
        (100, 100)
    );
    assert_eq!(report.balance.erg.input, sum.to_string());

    // A token that is burned is listed before those that are kept.
    let burned = &mut tx.output_candidates[29];
    *burned = with(out(&anyone(), ERG), &[(id_of(2900), 5)], &[]);
    let report = unsigned(&world, &tx);
    assert_eq!(report.valid, Some(true));
    assert!(report.balance.tokens[..99].iter().all(|t| t.burned == "5"));

    let asked = std::cell::Cell::new(0);
    let report = Check {
        chain: &world.chain,
        utxo: &Boxes::default(),
        pool: &world.pool,
        config: &world.config,
        history: &|_| {
            asked.set(asked.get() + 1);
            History::Unheard
        },
    }
    .run(request(bytes_of(&tx)))
    .unwrap();
    assert_eq!((report.valid, asked.get()), (Some(false), 20));
    assert_eq!(count(&report.problems, "input_missing"), 20);
}

/// `count` boxes whose script takes a while, `last` in place of the last one's
/// condition.
fn laborious(count: u16, last: &str) -> (World, Transaction) {
    let work = "SELF.id.forall({ (a: Byte) => SELF.id.forall({ (b: Byte) => a.toInt * b.toInt < 20000 }) })";
    let mut world = World::new();
    let inputs = (0..count).map(|i| {
        let condition = if i + 1 == count { last } else { "HEIGHT > 0" };
        let source = format!("sigmaProp({work} && {condition})");
        input(world.utxo.add(held(out(&contract(&source), ERG), i)), &[])
    });
    let inputs: Vec<Input> = inputs.collect();
    let value = ERG * u64::from(count) - FEE;
    let tx = Transaction {
        inputs,
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), value), fee()],
    };
    (world, tx)
}

// The two byte collections give the input 4,096 inexpensive comparisons,
// more work than the fixed charge for the transaction.
const COSTLY: &str = "(SELF.id ++ SELF.id).forall({ (a: Byte) => (SELF.id ++ SELF.id).forall({ (b: Byte) => a.toInt * b.toInt < 20000 }) })";

fn one_contract(source: &str) -> (World, Transaction, u64) {
    let mut world = World::new();
    let spent = held(out(&contract(source), ERG), 0);
    let tx = Transaction {
        inputs: vec![input(world.utxo.add(spent.clone()), &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    let init = compute_tx_init_cost(&tx, &[spent], &world.chain.params);
    (world, tx, init)
}

#[test]
fn a_costly_refusal_keeps_the_verdict_and_explanation() {
    let (world, tx, init) = one_contract(&format!("sigmaProp({COSTLY} && HEIGHT < 0)"));
    assert!(!world.judge(&tx));
    let original = check(&world, &tx);
    let cost = original.cost.unwrap();
    let script = cost - init;
    // The evaluator checks its JIT limit before rounding the final charge
    // down to block units. Allow the fractional unit needed to finish it.
    let limit = cost + 1;
    assert!(script > limit / 2, "script {script}, limit {limit}");
    for signed in [true, false] {
        let mut asked = request(bytes_of(&tx));
        asked.signed = Some(signed);
        asked.max_cost = limit;
        let report = world.check(asked);
        assert_eq!(report.valid, Some(false));
        assert_eq!(report.cost, original.cost);
        assert_eq!(codes(&report.problems), ["script_false"]);
        assert_eq!(report.inputs[0].status, TxCheckInputStatus::ScriptFalse);
        assert!(report.notes.iter().all(|s| !s.contains("not all of them")));
        let explanation = report.problems[0].explanation.as_ref().unwrap();
        assert!(explanation.available);
        assert!(explanation
            .note
            .as_deref()
            .unwrap()
            .contains("whole script"));
        assert!(conditions(&report)[0].contains("HEIGHT < 0"));
        assert!(explanation.conditions[0].values.is_empty());
        assert!(explanation.conditions[0].path.is_empty());
    }
}

#[test]
fn a_costly_input_preserves_what_the_proof_must_prove() {
    let (world, mut tx, _) = one_contract(&format!("sigmaProp({COSTLY}) && {KEY}"));
    for (proof, expected, status) in [
        (vec![], "proof_missing", TxCheckInputStatus::ProofMissing),
        (vec![1], "proof_wrong", TxCheckInputStatus::ProofWrong),
    ] {
        tx.inputs[0].spending_proof = SpendingProof::new(proof, ContextExtension::empty()).unwrap();
        assert!(!world.judge(&tx));
        let original = check(&world, &tx);
        let mut asked = request(bytes_of(&tx));
        // Proof verification consumes the last unit of the request.
        asked.max_cost = original.cost.unwrap();
        let report = world.check(asked);
        assert_eq!(report.valid, Some(false));
        assert_eq!(report.cost, original.cost);
        assert_eq!(codes(&report.problems), [expected]);
        assert_eq!(report.inputs[0].status, status);
        assert!(report.inputs[0]
            .needs
            .as_ref()
            .unwrap()
            .starts_with("proveDlog("));
        assert!(report.problems[0].explanation.is_none());
    }
}

#[test]
fn a_costly_evaluator_error_is_kept_without_guessing_the_failed_operation() {
    let (world, valid, _) = one_contract(&format!("sigmaProp({COSTLY} && HEIGHT > 0)"));
    let limit = check(&world, &valid).cost.unwrap() + 100;
    let (world, failing, _) =
        one_contract(&format!("sigmaProp({COSTLY} && SELF.R4[Long].get > 0L)"));
    assert!(!world.judge(&failing));
    let mut asked = request(bytes_of(&failing));
    asked.max_cost = limit;
    let report = world.check(asked);
    assert_eq!(report.valid, Some(false));
    assert_eq!(report.cost, None);
    assert_eq!(codes(&report.problems), ["script_error"]);
    assert_eq!(report.inputs[0].status, TxCheckInputStatus::ScriptError);
    let explanation = report.problems[0].explanation.as_ref().unwrap();
    assert!(explanation.available);
    assert!(explanation
        .note
        .as_deref()
        .unwrap()
        .contains("whole script"));
    assert!(explanation.conditions[0].error.is_some());
    assert!(explanation.conditions[0].path.is_empty());
}

/// Inputs validation has passed are not evaluated again for the report, so a
/// transaction that fails gets as far as a valid one within the same budget.
#[test]
fn a_failing_input_does_not_charge_the_others_twice() {
    let (world, valid) = laborious(8, "HEIGHT > 0");
    let cost = check(&world, &valid).cost.unwrap();
    let (world, failing) = laborious(8, "HEIGHT < 0");
    let ask = |max_cost| {
        let mut asked = request(bytes_of(&failing));
        asked.max_cost = max_cost;
        world.check(asked)
    };
    let whole = ask(50_000_000);
    assert_eq!(codes(&whole.problems), ["script_false"]);
    assert!(whole.cost.unwrap().abs_diff(cost) < cost / 100);

    // Room for the scripts once, and for the failing one again.
    let report = ask(cost + cost / 2);
    assert_eq!(report.valid, Some(false));
    assert_eq!(report.cost, whole.cost);
    assert_eq!(codes(&report.problems), ["script_false"]);
    assert!(report.problems[0].explanation.as_ref().unwrap().available);
    let statuses: Vec<_> = report.inputs.iter().map(|input| input.status).collect();
    assert_eq!(statuses[..7], [TxCheckInputStatus::Ok; 7]);
    assert_eq!(statuses[7], TxCheckInputStatus::ScriptFalse);
}

/// The inputs behind a failing one are evaluated too, each once, and the cost
/// is that of all of them.
#[test]
fn every_input_counts_once_wherever_validation_stopped() {
    let (mut world, tx) = laborious(4, "HEIGHT > 0");
    let cost = check(&world, &tx).cost.unwrap();
    let wrong = world
        .utxo
        .add(held(out(&contract("sigmaProp(HEIGHT < 0)"), ERG), 9));
    let alone = {
        let mut tx = tx.clone();
        tx.inputs = vec![input(wrong, &[])];
        tx.output_candidates[0] = out(&anyone(), ERG - FEE);
        check(&world, &tx).cost.unwrap()
    };
    let mut costs = Vec::new();
    for at in 0..=4 {
        let mut tx = tx.clone();
        tx.inputs.insert(at, input(wrong, &[]));
        tx.output_candidates[0] = out(&anyone(), 5 * ERG - FEE);
        let report = check(&world, &tx);
        assert_eq!(codes(&report.problems), ["script_false"], "{at}");
        assert_eq!(report.problems[0].input, Some(at));
        costs.push(report.cost.unwrap());
    }
    assert!(costs.iter().all(|c| *c == costs[0]), "{costs:?}");
    assert!(costs[0] > cost && costs[0] < cost + alone, "{costs:?}");
}

#[test]
fn the_cost_of_a_block_is_a_rule() {
    let (mut world, tx) = plain();
    world.chain.params.max_block_cost = 5_000;
    let report = check(&world, &tx);
    assert_eq!(codes(&report.problems), ["cost_limit"]);
}

#[test]
fn bytes_that_are_no_transaction() {
    let (world, tx) = plain();
    let all = Check {
        chain: &world.chain,
        utxo: &world.utxo,
        pool: &world.pool,
        config: &world.config,
        history: &|_| History::Unknown,
    };
    let whole = bytes_of(&tx);
    let mut longer = whole.clone();
    longer.extend([1, 2]);
    for (bytes, expected) in [
        (whole[..40].to_vec(), "near byte"),
        (longer, "2 more follow"),
        (vec![], "near byte 0"),
    ] {
        match all.run(request(bytes)) {
            Err(TxCheckError::Unreadable(detail)) => {
                assert!(detail.contains(expected), "{detail}");
            }
            other => panic!("{other:?}"),
        }
    }
}

// ----- a real store -----

/// The checker of a node, over its database and its published pool.
#[test]
fn the_checker_reads_the_committed_state() {
    use ergo_ser::header::serialize_header;

    let directory = tempfile::tempdir().unwrap();
    let mut store = ergo_state::store::StateStore::open(&directory.path().join("state.redb"))
        .unwrap()
        .with_non_durable_commits_for_test();
    let mut own = out(&anyone(), ERG);
    own.creation_height = 1;
    let own = held(own, 0);
    let id = own.box_id().unwrap();
    store
        .initialize_genesis(&[(*id.as_bytes(), own.bytes().unwrap())])
        .unwrap();
    let publisher = crate::snapshot::SnapshotPublisher::new(
        ergo_api::types::ApiInfo {
            agent_name: "test".into(),
            node_name: "test".into(),
            network: "mainnet".into(),
            version: "0.0.0".into(),
            started_at_unix_ms: 0,
            uptime_seconds: 0,
            target_block_interval_ms: 120_000,
        },
        Instant::now(),
        ergo_api::types::ApiWeightFunction::Cost,
    );
    let checker = TxChecker::new(
        store.reader_handle(),
        None,
        publisher.handle(),
        MempoolConfig::default(),
        None,
    );
    let tx = |value| {
        let mut outputs = vec![out(&anyone(), value), fee()];
        for output in &mut outputs {
            output.creation_height = 2;
        }
        bytes_of(&Transaction {
            inputs: vec![input(id, &[])],
            data_inputs: vec![],
            output_candidates: outputs,
        })
    };
    assert!(matches!(
        checker.check(request(tx(ERG - FEE))),
        Err(TxCheckError::Unavailable(_))
    ));

    let mut parent = ModifierId::from_bytes([0; 32]);
    for height in 1..=3u32 {
        let header = Header {
            version: 3,
            parent_id: parent,
            ad_proofs_root: Digest32::from_bytes([0; 32]),
            transactions_root: Digest32::from_bytes([0; 32]),
            state_root: ergo_primitives::digest::ADDigest::from_bytes([0; 33]),
            timestamp: 1_700_000_000 + u64::from(height),
            extension_root: Digest32::from_bytes([0; 32]),
            n_bits: 16842752,
            height,
            votes: [0; 3],
            unparsed_bytes: Vec::new(),
            solution: ergo_ser::autolykos::AutolykosSolution::V2 {
                pk: ergo_primitives::group_element::GroupElement::from([3; 33]),
                nonce: [0; 8],
            },
        };
        let (bytes, header_id) = serialize_header(&header).unwrap();
        store.store_header(header_id.as_bytes(), &bytes).unwrap();
        let root = store.root_digest();
        store
            .apply_block_unchecked_for_test(height, header_id.as_bytes(), &root, &[])
            .unwrap();
        parent = header_id;
    }
    let report = checker.check(request(tx(ERG - FEE))).unwrap();
    assert_eq!((report.valid, report.height), (Some(true), 4));
    assert_eq!(report.pool.accepted, Some(true));
    let report = checker.check(request(tx(ERG))).unwrap();
    assert_eq!(codes(&report.problems), ["erg_not_balanced"]);
    assert_eq!(report.problems[0].details["missing"], FEE.to_string());

    // A pool still published as of the block before may hold boxes that are
    // gone, so nothing is said until it has followed.
    let mut own = out(&anyone(), ERG);
    own.creation_height = 1;
    let of_pool = held(own, 3);
    let pool_id = of_pool.box_id().unwrap();
    let mut spending = Transaction {
        inputs: vec![input(pool_id, &[])],
        data_inputs: vec![],
        output_candidates: vec![out(&anyone(), ERG - FEE), fee()],
    };
    for output in &mut spending.output_candidates {
        output.creation_height = 2;
    }
    let publish = {
        let handle = publisher.handle();
        let whole = tx(ERG - FEE);
        move |header_id: String| {
            let mut snapshot = crate::snapshot::NodeSnapshot::empty(
                handle.load().info.clone(),
                ergo_api::types::ApiWeightFunction::Cost,
            );
            snapshot.tip.best_full_block.header_id = header_id;
            snapshot.pool_outputs = Arc::new([(pool_id, of_pool.clone())].into());
            let row = (Digest32::from_bytes([8; 32]), Arc::from(whole.clone()));
            snapshot.pool_full_txs = Arc::new(vec![row]);
            handle.store(Arc::new(snapshot));
        }
    };
    publish("00".repeat(32));
    match checker.check(request(bytes_of(&spending))) {
        Err(TxCheckError::Unavailable(why)) => assert!(why.contains("newest block"), "{why}"),
        other => panic!("{other:?}"),
    }
    let without = TxCheckRequest {
        use_mempool: false,
        ..request(bytes_of(&spending))
    };
    let report = checker.check(without).unwrap();
    assert_eq!(codes(&report.problems), ["input_missing"]);
    let tip = hex::encode(parent.as_bytes());
    let late = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        publish(tip);
    });
    let report = checker.check(request(bytes_of(&spending))).unwrap();
    late.join().unwrap();
    assert_eq!(report.valid, Some(true), "{:?}", report.problems);
}

// ----- mainnet -----

#[derive(serde::Deserialize)]
struct Mined {
    headers: HashMap<String, MinedHeader>,
    transactions: Vec<MinedTransaction>,
}

#[derive(serde::Deserialize)]
struct MinedHeader {
    timestamp: u64,
    n_bits: u64,
    version: u8,
    miner_pk_hex: String,
}

#[derive(serde::Deserialize)]
struct MinedTransaction {
    tx_id: String,
    height: u32,
    block_cost: u64,
    tx_bytes: String,
}

/// The transactions of two mainnet blocks, each with a world it is valid in.
fn mined() -> Vec<(World, MinedTransaction)> {
    let read = |path: &str| std::fs::read_to_string(format!("../test-vectors/{path}")).unwrap();
    let mined: Mined =
        serde_json::from_str(&read("ergo-sigma/cost-total/mainnet_700000_700001.json")).unwrap();
    let boxes: Vec<serde_json::Value> =
        serde_json::from_str(&read("mainnet/input_boxes_700000_700010.json")).unwrap();
    let boxes: Vec<ErgoBox> = boxes
        .iter()
        .map(|b| ergo_rest_json::decode::decode_on_chain_ergo_box_json(b).unwrap())
        .collect();
    let headers = mined.headers;
    mined
        .transactions
        .into_iter()
        .map(|tx| {
            let mut world = World::new();
            for held in &boxes {
                world.utxo.add(held.clone());
            }
            let header = &headers[&tx.height.to_string()];
            world.chain.params = ProtocolParams::mainnet_default();
            world.chain.ctx = TransactionContext {
                height: tx.height,
                miner_pubkey: hex::decode(&header.miner_pk_hex)
                    .unwrap()
                    .try_into()
                    .unwrap(),
                pre_header_timestamp: header.timestamp,
                activated_script_version: header.version - 1,
                pre_header_version: header.version,
                pre_header_parent_id: [0; 32],
                pre_header_n_bits: header.n_bits,
                pre_header_votes: [0; 3].into(),
            };
            (world, tx)
        })
        .collect()
}

/// The transactions of eleven blocks in the context of one of them, and some
/// changes of each: the check never says anything else than validation.
#[test]
fn the_verdict_is_that_of_validation() {
    let blocks = std::fs::read_to_string("../test-vectors/mainnet/blocks_700000_700010.json");
    let blocks: Vec<serde_json::Value> = serde_json::from_str(&blocks.unwrap()).unwrap();
    let (mut world, _) = mined().pop().unwrap();
    let all: Vec<Transaction> = blocks
        .iter()
        .flat_map(|block| block["transactions"].as_array().unwrap())
        .map(|tx| hex::decode(tx["bytes"].as_str().unwrap()).unwrap())
        .map(|bytes| read_transaction(&mut VlqReader::new(&bytes)).unwrap())
        .collect();
    // Some spend outputs of others.
    for tx in &all {
        let id = ModifierId::from_bytes(*blake2b256(&bytes_to_sign(tx).unwrap()).as_bytes());
        for (index, candidate) in tx.output_candidates.iter().enumerate() {
            world.utxo.add(ErgoBox {
                candidate: candidate.clone(),
                transaction_id: id,
                index: index as u16,
            });
        }
    }
    world.chain.ctx.height = 700_010;
    let (mut valid, mut wrong_proofs, mut explained) = (0, 0, 0);
    for tx in &all {
        valid += usize::from(check(&world, tx).valid == Some(true));
        let mut later = tx.clone();
        later.output_candidates[0].creation_height ^= 1;
        let mut moved = tx.clone();
        moved.output_candidates.rotate_left(1);
        let mut poorer = tx.clone();
        poorer.output_candidates[0].value -= 1;
        for changed in [later, moved, poorer] {
            let report = check(&world, &changed);
            for p in &report.problems {
                wrong_proofs += usize::from(p.code == "proof_wrong");
                explained += usize::from(p.explanation.as_ref().is_some_and(|e| e.available));
                let known = p.explanation.as_ref().is_none_or(|e| {
                    e.available || e.note.as_ref().unwrap().starts_with("Only the first 8")
                });
                assert!(known, "{p:?}");
            }
        }
    }
    println!(
        "{} transactions, {valid} valid, {wrong_proofs} wrong proofs, {explained} explained",
        all.len()
    );
    assert!(valid >= 30 && wrong_proofs >= 50 && explained >= 10);
}

#[test]
fn mined_transactions_are_valid_at_their_cost() {
    let mined = mined();
    assert!(mined.len() >= 5, "{}", mined.len());
    for (world, tx) in mined {
        let report = world.check(request(hex::decode(&tx.tx_bytes).unwrap()));
        assert_eq!(
            report.valid,
            Some(true),
            "{}: {:?}",
            tx.tx_id,
            report.problems
        );
        assert_eq!(report.tx_id, tx.tx_id);
        assert_eq!(report.cost, Some(tx.block_cost), "{}", tx.tx_id);
    }
}

/// These five have contracts only; without proofs nothing about them changes.
#[test]
fn a_changed_contract_transaction_says_what_changed() {
    for (world, mined) in mined() {
        let bytes = hex::decode(&mined.tx_bytes).unwrap();
        let mut tx = read_transaction(&mut VlqReader::new(&bytes)).unwrap();
        let mut asked = request(bytes);
        asked.signed = Some(false);
        let report = world.check(asked);
        assert_eq!(
            (report.valid, report.cost),
            (Some(true), Some(mined.block_cost))
        );

        tx.output_candidates[0].value += 1;
        let report = check(&world, &tx);
        let found = codes(&report.problems);
        assert!(found.contains(&"erg_not_balanced"), "{found:?}");
    }
}
