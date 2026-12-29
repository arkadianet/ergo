//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/version/
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/version/soft-fork-wrapped.json.gz
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/interpreter/
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/op-fixed/
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/op-per-item/
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/eval/
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/method/
//! Oracle: test-vectors/ergo-sigma/cost-ledger/fixtures/context/last-block-utxo-root.json.gz
//! Generator: scripts/gen-cost-fixture.sh (JVM verify)
//!
//! UTF-8 JSON request bytes, with the JVM's exact field names and embedded
//! consensus hex frames, matching the Task 3.2 verify adapter decoding.
//! The direct verify call supplies costs through its thread-local trace.
//! JVM diagnostics and legacy reduction remain supplementary fixture metadata.

use anyhow::{ensure, Context, Result};
use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_primitives::digest::{blake2b256, ModifierId};
use ergo_primitives::reader::VlqReader;
use ergo_ser::{ergo_box, ergo_tree, header, input, transaction};
use ergo_sigma::evaluator::{EvalHeader, ReductionContext};
use serde::Deserialize;
use serde_json::{json, Value};

use std::io::Read;
use std::path::{Path, PathBuf};

// ----- helpers -----

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    validation_settings_replaced_rules: std::collections::BTreeMap<u16, u16>,
    #[serde(default)]
    validation_settings_disabled_rules: Vec<u16>,
    #[serde(default)]
    validation_settings_changed_rules: std::collections::BTreeMap<u16, String>,
    #[serde(default)]
    parse_activated_version: Option<u8>,
    tree_hex: String,
    ctx_ext_hex: String,
    proof_hex: String,
    message_hex: String,
    cost_limit_block: u64,
    init_cost_block: u64,
    activated_version: u8,
    tree_version_expected: u8,
    self_box_hex: String,
    inputs_hex: Vec<String>,
    data_inputs_hex: Vec<String>,
    outputs_hex: Vec<String>,
    headers_hex: Vec<String>,
    pre_header_hex: String,
    #[serde(default)]
    rent: Option<bool>,
    #[serde(default)]
    observe_evaluator_failure: bool,
    #[serde(default)]
    observe_deserialization_failure: bool,
    #[serde(default)]
    parse_only: bool,
}

fn decode<T>(
    s: &str,
    read: fn(&mut VlqReader) -> Result<T, ergo_primitives::reader::ReadError>,
) -> Result<T> {
    let bytes = hex::decode(s).context("hex frame")?;
    let mut reader = VlqReader::new(&bytes).with_activated_script_version(1);
    let value = read(&mut reader).context("consensus frame")?;
    for point in reader.take_group_elements() {
        ergo_sigma::evaluator::validate_group_element(point).context("group element")?;
    }
    Ok(value)
}

fn record(rent: bool) -> Value {
    json!({"verdict":"RejectOther", "eval_block_cost":"unavailable",
        "crypto_block_cost":"unavailable", "rent_block_cost":0, "rent_path":rent,
        "total_block_cost":"unavailable", "failure_class":null,
        "rejection_detail":"", "legacy":"unavailable"})
}

fn verify(bytes: &[u8], output: &mut Value) -> Result<()> {
    use ergo_validation::test_helpers::{candidate_to_eval_box, ergo_box_to_eval_box};
    let value: Value = serde_json::from_slice(bytes).context("verify request JSON")?;
    let rent = value.get("rent").and_then(Value::as_bool).unwrap_or(false);
    *output = record(rent);
    let req: Request = serde_json::from_value(value).context("verify request fields")?;
    let rent = req.rent.unwrap_or(false);
    ensure!(
        req.activated_version <= 127 && req.tree_version_expected <= 127,
        "script version range"
    );
    let read_tree = || -> Result<ergo_tree::ErgoTree> {
        if let Some(version) = req.parse_activated_version {
            let bytes = hex::decode(&req.tree_hex)?;
            let mut reader = VlqReader::new(&bytes).with_activated_script_version(version);
            reader.set_position_limit(Some(4096));
            Ok(ergo_tree::read_ergo_tree_with_activated_version(
                &mut reader,
                version,
            )?)
        } else {
            decode(&req.tree_hex, ergo_tree::read_ergo_tree)
        }
    };
    let tree = match read_tree() {
        Ok(tree) => tree,
        Err(error)
            if matches!(
                error.downcast_ref::<ergo_primitives::reader::ReadError>(),
                Some(ergo_primitives::reader::ReadError::HardReject(reason))
                    if reason.starts_with("SHeader value requires ErgoTree version >= 3")
            ) =>
        {
            // version/parser-data-gates: Scala throws from DataSerializer
            // before Interpreter.verify, so no evaluator cost is observable.
            output["verdict"] = json!("RejectOther");
            output["failure_class"] = json!("sigma.serialization.SerializerException");
            return Ok(());
        }
        Err(error)
            if matches!(
                error.downcast_ref::<ergo_primitives::reader::ReadError>(),
                Some(ergo_primitives::reader::ReadError::HardReject(reason))
                    if reason == "MethodCall requires nonempty arguments (Scala AssertionError)"
            ) =>
        {
            output["failure_class"] = json!("java.lang.AssertionError");
            return Ok(());
        }
        Err(_) if req.parse_activated_version.is_some() => {
            output["failure_class"] = json!("sigma.serialization.SerializerException");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if req.parse_activated_version.is_some() {
        if ergo_tree::check_header_size_bit(&tree).is_err() {
            output["failure_class"] = json!("sigma.validation.ValidationException");
            return Ok(());
        }
        if ergo_tree::check_resolvable_methods(&tree).is_err()
            || ergo_tree::check_sigma_prop_root(&tree).is_err()
        {
            output["failure_class"] = json!("sigma.serialization.SerializerException");
            return Ok(());
        }
        // The JVM currentSettings map has no 1017/1018 entries in 6.0.2;
        // updated() throws before verify, independently of status payload.
        if req
            .validation_settings_replaced_rules
            .keys()
            .chain(req.validation_settings_changed_rules.keys())
            .chain(req.validation_settings_disabled_rules.iter())
            .any(|id| matches!(id, 1017 | 1018))
        {
            output["failure_class"] = json!("java.util.NoSuchElementException");
            return Ok(());
        }
    } else {
        ergo_tree::check_header_size_bit(&tree)?;
        ergo_tree::check_resolvable_methods(&tree)?;
        ergo_tree::check_sigma_prop_root(&tree)?;
    }
    ensure!(
        tree.version == req.tree_version_expected,
        "tree_version_expected differs from serialized tree"
    );
    if req.parse_only {
        ensure!(
            matches!(tree.body, ergo_ser::opcode::Expr::Unparsed(_)),
            "parse-only rejection requires a retained parser validation failure"
        );
        // Recover the parser's rule-1001 reason from the retained wire body.
        // The fixture has no segregated constants; other unparsed failures
        // must not be mislabeled as Boolean-root validation.
        let bytes = hex::decode(&req.tree_hex)?;
        let mut reader = VlqReader::new(&bytes);
        let header = reader.get_u8()?;
        ensure!(header & 0x10 == 0, "parse-only probe must be nonsegregated");
        if header & 8 != 0 {
            reader.get_u32_exact()?;
        }
        let body = ergo_ser::opcode::parse_body(&mut reader, tree.version)?;
        ensure!(
            ergo_tree::determinable_root_type_of(&body, &[])
                == Some(ergo_ser::sigma_type::SigmaType::SBoolean),
            "parse-only probe must retain a Boolean root"
        );
        output["verdict"] = json!("RejectScript");
        output["failure_class"] = json!("sigma.validation.ValidationException");
        return Ok(());
    }
    let self_box = decode(&req.self_box_hex, ergo_box::read_ergo_box)?;
    let inputs = req
        .inputs_hex
        .iter()
        .map(|s| decode(s, ergo_box::read_ergo_box))
        .collect::<Result<Vec<_>>>()?;
    let data = req
        .data_inputs_hex
        .iter()
        .map(|s| decode(s, ergo_box::read_ergo_box))
        .collect::<Result<Vec<_>>>()?;
    let outputs = req
        .outputs_hex
        .iter()
        .map(|s| decode(s, ergo_box::read_ergo_box_candidate))
        .collect::<Result<Vec<_>>>()?;
    let headers = req
        .headers_hex
        .iter()
        .map(|s| decode(s, header::read_header))
        .collect::<Result<Vec<_>>>()?;
    let self_bytes = ergo_box::serialize_ergo_box(&self_box)?;
    let index = inputs
        .iter()
        .position(|b| ergo_box::serialize_ergo_box(b).is_ok_and(|b| b == self_bytes))
        .context("self_box_hex must occur in inputs_hex")?;
    let pre = hex::decode(&req.pre_header_hex).context("pre_header_hex")?;
    ensure!(
        pre.len() == 89,
        "pre_header_hex must contain the 89-byte pre-header frame"
    );
    let pre_context = ergo_validation::context::TransactionContext {
        height: u32::from_be_bytes(pre[49..53].try_into()?),
        miner_pubkey: pre[53..86].try_into()?,
        pre_header_timestamp: u64::from_be_bytes(pre[33..41].try_into()?),
        activated_script_version: req.activated_version,
        pre_header_version: pre[0],
        pre_header_parent_id: pre[1..33].try_into()?,
        pre_header_n_bits: u64::from_be_bytes(pre[41..49].try_into()?),
        pre_header_votes: <[u8; 3]>::try_from(&pre[86..89])?.into(),
    };
    // The same curve validation used by consensus frame readers.
    let mut pk = vec![7];
    pk.extend_from_slice(&pre_context.miner_pubkey);
    decode(&hex::encode(pk), ergo_ser::sigma_value::read_constant)?;
    let extension = decode(&req.ctx_ext_hex, input::read_context_extension)?;
    let proof = hex::decode(&req.proof_hex).context("proof_hex")?;
    let message = hex::decode(&req.message_hex).context("message_hex")?;
    let spending_proof = input::SpendingProof::new(proof.clone(), extension.clone())?;
    let tx = transaction::Transaction {
        inputs: inputs
            .iter()
            .map(|b| {
                Ok(input::Input {
                    box_id: b.box_id()?,
                    spending_proof: spending_proof.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?,
        data_inputs: data
            .iter()
            .map(|b| {
                Ok(input::DataInput {
                    box_id: b.box_id()?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
        output_candidates: outputs,
    };
    let tx_id = ModifierId::from_bytes(*blake2b256(&transaction::bytes_to_sign(&tx)?).as_bytes());
    let eval_inputs = inputs
        .iter()
        .enumerate()
        .map(|(i, b)| ergo_box_to_eval_box(b, i))
        .collect::<Result<Vec<_>, _>>()?;
    let eval_data = data
        .iter()
        .enumerate()
        .map(|(i, b)| ergo_box_to_eval_box(b, i))
        .collect::<Result<Vec<_>, _>>()?;
    let eval_outputs = tx
        .output_candidates
        .iter()
        .enumerate()
        .map(|(i, b)| candidate_to_eval_box(b, &tx_id, i as u16))
        .collect::<Result<Vec<_>, _>>()?;
    let eval_headers = headers
        .iter()
        .map(|h| {
            Ok(EvalHeader::from_header(
                h,
                *header::serialize_header(h)?.1.as_bytes(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let input_extensions = vec![extension.values.clone(); inputs.len()];
    let mut validation_settings = ergo_sigma::evaluator::SigmaValidationSettings::default();
    for id in &req.validation_settings_disabled_rules {
        validation_settings
            .0
            .insert(*id, ergo_sigma::evaluator::RuleStatus::Disabled);
    }
    for (id, codes) in &req.validation_settings_changed_rules {
        validation_settings.0.insert(
            *id,
            ergo_sigma::evaluator::RuleStatus::Changed(
                hex::decode(codes).context("changed-rule codes")?,
            ),
        );
    }
    for (id, replacement) in &req.validation_settings_replaced_rules {
        validation_settings.0.insert(
            *id,
            ergo_sigma::evaluator::RuleStatus::Replaced(*replacement),
        );
    }
    let ctx = ReductionContext {
        validation_settings,
        height: pre_context.height,
        self_box: Some(&eval_inputs[index]),
        self_creation_height: self_box.candidate.creation_height,
        outputs: &eval_outputs,
        inputs: &eval_inputs,
        data_inputs: &eval_data,
        miner_pubkey: pre_context.miner_pubkey,
        pre_header_timestamp: pre_context.pre_header_timestamp,
        pre_header_version: pre_context.pre_header_version,
        pre_header_parent_id: pre_context.pre_header_parent_id,
        pre_header_n_bits: pre_context.pre_header_n_bits,
        pre_header_votes: pre_context.pre_header_votes,
        extension: extension.values,
        input_extensions: &input_extensions,
        last_headers: &eval_headers,
        last_block_utxo_root: Some(ergo_ser::sigma_value::AvlTreeData {
            digest: eval_headers
                .first()
                .map_or_else(|| vec![0; 33], |h| h.state_root.to_vec()),
            insert_allowed: true,
            update_allowed: true,
            remove_allowed: true,
            key_length: 32,
            value_length_opt: None,
        }),
        activated_script_version: req.activated_version,
        ergo_tree_version: tree.version,
    };
    ensure!(
        !rent,
        "wallet rent fixtures belong in the transaction runner"
    );
    let limit = JitCost::from_block_cost(req.cost_limit_block)?;
    let mut cost = CostAccumulator::new(limit);
    let baseline = JitCost::from_block_cost(req.init_cost_block)?;
    if let Err(e) = cost.add(baseline) {
        output["verdict"] = json!("RejectCost");
        output["total_block_cost"] = json!(cost.total_block_cost());
        output["failure_class"] = json!("sigma.exceptions.CostLimitException");
        output["rejection_detail"] = json!(e.to_string());
        return Ok(());
    }
    ergo_sigma::cost_trace::enable();
    let result = ergo_sigma::reduce::verify_spending_proof_with_context_and_cost(
        &tree, &proof, &message, &ctx, &mut cost,
    );
    let trace = ergo_sigma::cost_trace::take().context("verify trace")?;
    if let Some((_, snapped)) = trace.snaps.last() {
        output["eval_block_cost"] = json!((snapped - baseline.value()) / 10);
        output["crypto_block_cost"] = json!(trace.sum_by_prefix("Crypto:") / 10);
    }
    match result {
        Ok(ok) => {
            if tree.version > 3 && req.activated_version > 3 {
                ensure!(trace.snaps.is_empty(), "future-version bypass evaluated");
                output["eval_block_cost"] = json!(0);
                output["crypto_block_cost"] = json!(0);
            }
            output["verdict"] = json!(if ok { "Accept" } else { "RejectScript" });
            output["total_block_cost"] = json!(cost.total_block_cost());
            if !ok {
                output["rejection_detail"] = json!("Script reduced to false or proof invalid");
            }
        }
        Err(error) => {
            let (verdict, failure_class) = jvm_failure(&error).with_context(|| {
                format!(
                    "Rust accumulator at failure={} block units",
                    cost.total_block_cost()
                )
            })?;
            let is_cost = verdict == "RejectCost";
            if req.observe_evaluator_failure {
                ensure!(
                    baseline.value() == 0,
                    "failure observation requires zero init"
                );
                output["evaluator_failure_block_cost"] = json!(cost.total_block_cost());
            }
            output["verdict"] = json!(verdict);
            if is_cost
                || !trace.snaps.is_empty()
                || req.observe_deserialization_failure
                || matches!(
                    error,
                    ergo_sigma::reduce::VerifySpendingError::Eval(
                        ergo_sigma::evaluator::EvalError::TreeVersionAboveActivated { .. }
                            | ergo_sigma::evaluator::EvalError::UnparsedErgoTree
                    )
                )
            {
                output["total_block_cost"] = json!(cost.total_block_cost());
            }
            output["failure_class"] = json!(failure_class);
            output["rejection_detail"] = json!(error.to_string());
        }
    }
    Ok(())
}

// Semantic equivalence for the oracle verify failure table (design section 4).
// CostExceeded -> CostLimitException, including baseline exhaustion.
// Non-executable/deprecated/internal nodes and TaggedVariable (0x71)
// -> RuntimeException from Value.eval (op-fixed rejection fixtures).
// Interpreter version guards -> InterpreterException.
// Conjecture equality's bare RuntimeException -> RejectOther, as classified by
// the JVM adapter; the supplementary evaluator observation retains its cost.
// Unknown Rust errors fail the adapter: their JVM class needs oracle evidence;
// comparing only exception presence would silently accept the wrong failure.
fn jvm_failure(
    error: &ergo_sigma::reduce::VerifySpendingError,
) -> Result<(&'static str, &'static str)> {
    use ergo_sigma::evaluator::EvalError;
    use ergo_sigma::reduce::VerifySpendingError;
    match error {
        // Tuple.eval rejects non-pairs before evaluating their components.
        VerifySpendingError::Eval(EvalError::ArityMismatch { expected: 2, got: 3 | 4 | 125 }) =>
            Ok(("RejectScript", "sigma.exceptions.InterpreterException")),
        VerifySpendingError::Eval(EvalError::SigmaValidation { .. }) => Ok(("RejectScript", "sigma.validation.ValidationException")),
        // eval/order-throwing: serialized Int division by zero throws on the JVM.
        VerifySpendingError::Eval(EvalError::RuntimeException("Int./ divide by zero")) => {
            Ok(("RejectScript", "java.lang.ArithmeticException"))
        }
        // CBigInt.scala:18 throws ArithmeticException when divide constructs
        // an out-of-range result in a v3 tree.
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "BigInt./ out of 256-bit range",
        )) => Ok(("RejectScript", "java.lang.ArithmeticException")),
        // CErgoTreeEvaluator.scala:151 syntax.error on pre-v3 insert failure.
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "AvlTree.insert failed on a pre-v3 ErgoTree",
        )) => Ok(("RejectScript", "sigma.exceptions.InterpreterException")),
        // CollsOverArrays.scala:54 -> CollectionUtil.concatArrays_v4 returns
        // Object[] for Tuple2[]; builder.fromArray casts it back to Tuple2[].
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "Tuple2 array for pre-JIT append",
            ..
        }) => Ok(("RejectScript", "java.lang.ClassCastException")),
        // trees.scala:39-40 casts v.asInstanceOf[Boolean] after FixedCost(15)
        // when VersionContext.current.isJitActivated (activation >= 2).
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "Bool",
            ..
        }) => Ok(("RejectScript", "java.lang.ClassCastException")),
        // version/parser-data-gates: v3 ByIndex retains its Byte/Short operand,
        // then the evaluator's Int cast throws after charging the input.
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "Int index",
            got,
        }) if matches!(got.as_str(), "Byte(0)" | "Short(0)") => Ok(("RejectScript", "java.lang.ClassCastException")),
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "matching numeric types for Plus",
            ..
        }) => Ok(("RejectScript", "java.lang.ClassCastException")),
        // The implementation of a numeric node's static type casts each value
        // to its class (trees.scala:733-737, :885-889, :1077).
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "numeric value of the operation's static type",
            ..
        }) => Ok(("RejectScript", "java.lang.ClassCastException")),
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "matching deserialized script type",
            ..
        }) => Ok(("RejectScript", "sigma.validation.ValidationException")),
        VerifySpendingError::Eval(EvalError::CostExceeded(_)) => {
            Ok(("RejectCost", "sigma.exceptions.CostLimitException"))
        }
        VerifySpendingError::Eval(
            EvalError::TypeError {
                expected: "substituted DeserializeContext" | "substituted DeserializeRegister",
                ..
            }
            | EvalError::UnsupportedOpcode(0x71)
            // CreateAvlTree inherits Value.eval (values.scala:101-102);
            // Its sys.error throws RuntimeException before child evaluation.
            | EvalError::NotExecutable(..)
            | EvalError::DeprecatedOpcode(_)
            | EvalError::InternalOpcode(..),
        ) => Ok(("RejectScript", "java.lang.RuntimeException")),
        // SBoxMethods.registers (methods.scala:1273) creates IR-only R0..R9
        // descriptors. values.scala:1348 / SMethod.invokeFixed reflection cannot
        // find these on sigma.Box.
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "supported PropertyCall",
            got,
        }) if (9..=18).any(|id| got == &format!("type_id=99, method_id={id}")) => {
            Ok(("RejectOther", "java.lang.NoSuchMethodException"))
        }
        // SType.scala downcast uses Extensions.scala:49-112, 129-203 exact
        // conversions (also via CBigInt/CUnsignedBigInt), which throw ArithmeticException.
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "Long.toIntExact overflow"
            | "Long.toShortExact overflow"
            | "Long.toByteExact overflow"
            | "Int.toShortExact overflow"
            | "Int.toByteExact overflow"
            | "Short.toByteExact overflow"
            | "BigInt.toLongExact overflow"
            | "BigInt.toIntExact overflow"
            | "BigInt.toShortExact overflow"
            | "BigInt.toByteExact overflow",
        )) => Ok(("RejectScript", "java.lang.ArithmeticException")),
        // SUnsignedBigInt.downcast/upcast use sys.error for negative inputs.
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "cannot cast a negative value to UnsignedBigInt",
        )) => Ok(("RejectOther", "java.lang.RuntimeException")),
        // Numeric cast methods use sys.error for unsupported source/target pairs.
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "numeric value for Upcast" | "numeric value for Downcast",
            ..
        }) => Ok(("RejectOther", "java.lang.RuntimeException")),
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "Cannot compare SigmaBoolean values: unknown type"
            | "Unknown type SString"
            | "DeserializeRegister script type mismatch",
        )) => Ok(("RejectOther", "java.lang.RuntimeException")),
        // CHeader.scala:73 throws after charging; values.scala:1348 invokes
        // via SMethod.invokeFixed, exposing the reflection wrapper.
        VerifySpendingError::Eval(EvalError::InvocationTargetException(
            "Unknown type SString" | "Autolykos v1 is not supported",
        )) => Ok(("RejectOther", "java.lang.reflect.InvocationTargetException")),
        VerifySpendingError::Eval(
            EvalError::SoftForkNotActivated { .. }
            | EvalError::UnparsedErgoTree
            | EvalError::TreeVersionAboveActivated { .. },
        ) => Ok(("RejectScript", "sigma.exceptions.InterpreterException")),
        // Reusing a single-lookup proof for two getMany keys can exhaust
        // its directions. The JVM evaluator reports this as InterpreterException.
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "valid AVL proof for getMany",
            got,
        }) if got == "proof verification failed" => {
            Ok(("RejectScript", "sigma.exceptions.InterpreterException"))
        }
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "Coll.updated: index out of bounds",
        )) => Ok(("RejectScript", "java.lang.IndexOutOfBoundsException")),
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "SigmaAnd requires nonempty children" | "SigmaOr requires nonempty children",
        )) => Ok(("RejectScript", "java.lang.IllegalArgumentException")),
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "Some value",
            got,
        }) if got == "None" => Ok(("RejectScript", "java.util.NoSuchElementException")),
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "valid AVL proof for get",
            ..
        }) => Ok(("RejectScript", "sigma.exceptions.InterpreterException")),
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "SGlobal.powHit: k must be in [2, 32]" | "SGlobal.powHit: N must be >= 16",
        ))
        | VerifySpendingError::Eval(EvalError::TypeError {
            expected: "Header for SHeader access" | "BigInt for SGlobal.encodeNbits",
            ..
        }) => Ok(("RejectScript", "java.lang.IllegalArgumentException")),
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "serializable value for SubstConstants",
            got,
        }) if got == "PreHeader" => Ok(("RejectScript", "sigma.serialization.SerializerException")),
        // Value.checkType (values.scala:251-260): a value whose class does not
        // match its node's static type throws InterpreterException; a type
        // without a runtime class reaches SType.isValueOfType's sys.error.
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "value of the static type (Value.checkType)",
            ..
        }) => Ok(("RejectScript", "sigma.exceptions.InterpreterException")),
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "Value.checkType: type without a runtime class",
        )) => Ok(("RejectOther", "java.lang.RuntimeException")),
        // A method invoked on a receiver of another class: reflection throws
        // IllegalArgumentException ("object is not an instance of declaring
        // class"); the numeric methods' `obj.asInstanceOf[T]` throws
        // ClassCastException.
        VerifySpendingError::Eval(EvalError::TypeError {
            expected: "method receiver of the declaring type",
            got,
        }) => {
            let numeric = ["(2,", "(3,", "(4,", "(5,", "(6,", "(9,"]
                .iter()
                .any(|p| got.starts_with(p));
            if numeric {
                Ok(("RejectScript", "java.lang.ClassCastException"))
            } else {
                Ok(("RejectScript", "java.lang.IllegalArgumentException"))
            }
        }
        // scrypto allocates a keyLength-byte infinity key before reading the
        // proof; past the JVM array limit that is a fatal error.
        VerifySpendingError::Eval(EvalError::RuntimeException(
            "AVL key length exceeds the JVM array size limit",
        )) => Ok(("RejectScript", "java.lang.OutOfMemoryError")),
        _ => anyhow::bail!("no oracle-backed JVM failure mapping for {error:?}"),
    }
}

fn deserialize_manifest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<std::rc::Rc<Value>, D::Error> {
    Value::deserialize(deserializer).map(std::rc::Rc::new)
}

#[derive(Deserialize)]
struct Fixture {
    #[serde(default, deserialize_with = "deserialize_manifest")]
    manifest: std::rc::Rc<Value>,
    ledger: Vec<String>,
    request: Value,
    expected: Value,
    #[serde(default)]
    known_divergence: Option<KnownDivergence>,
}

#[derive(Deserialize)]
struct KnownDivergence {
    ledger: String,
    classification: String,
    tracking: String,
    differences: Value,
}

#[derive(Deserialize)]
struct Ledger {
    rows: Vec<LedgerRow>,
}

#[derive(Deserialize)]
struct LedgerRow {
    id: String,
    state: String,
}

fn read_fixture(path: &Path) -> Result<Vec<u8>> {
    let compressed = path.with_extension("json.gz");
    let path = if path.extension().is_some_and(|ext| ext == "json") && compressed.exists() {
        compressed.as_path()
    } else {
        path
    };
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut bytes = Vec::new();
    if path.extension().is_some_and(|ext| ext == "gz") {
        flate2::read::GzDecoder::new(file)
            .read_to_end(&mut bytes)
            .with_context(|| format!("decompress {}", path.display()))?;
    } else {
        std::io::BufReader::new(file)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read {}", path.display()))?;
    }
    Ok(bytes)
}

fn fixture_paths(directory: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(directory).context("fixture directory")? {
        let path = entry.context("fixture entry")?.path();
        if path.is_dir() {
            fixture_paths(&path, paths)?;
        } else if path.to_string_lossy().ends_with(".json.gz")
            || (path.extension().is_some_and(|ext| ext == "json")
                && !path.with_extension("json.gz").exists())
        {
            paths.push(path);
        }
    }
    Ok(())
}

fn verify_fixture(path: &Path, fixture: Fixture, ledger: &Ledger) -> Result<bool> {
    ensure!(
        !fixture.ledger.is_empty(),
        "{}: missing ledger ids",
        path.display()
    );
    for id in &fixture.ledger {
        ensure!(
            ledger.rows.iter().any(|row| &row.id == id),
            "{}: unknown ledger id {id}",
            path.display()
        );
    }
    ensure!(
        ["6.0.6", "6.0.10"]
            .iter()
            .any(|version| fixture.manifest["scala_sigmastate"] == *version),
        "{}: unpinned oracle",
        path.display()
    );
    ensure!(
        fixture.manifest["generator"]
            .as_str()
            .is_some_and(|s| s.starts_with("scripts/gen-cost-fixture.sh@")),
        "{}: missing manifest.generator",
        path.display()
    );
    ensure!(
        fixture.manifest["date"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "{}: missing manifest.date",
        path.display()
    );
    let mut actual = record(false);
    verify(&serde_json::to_vec(&fixture.request)?, &mut actual)
        .with_context(|| format!("verify {}", path.display()))?;
    let mut differences = serde_json::Map::new();
    for field in [
        "verdict",
        "eval_block_cost",
        "crypto_block_cost",
        "total_block_cost",
    ] {
        let expected = fixture
            .expected
            .get(field)
            .with_context(|| format!("{}: missing {field}", path.display()))?;
        if fixture.request["parse_only"] == true
            || ((fixture.request["observe_deserialization_failure"] == true
                || fixture
                    .ledger
                    .iter()
                    .any(|id| id == "VERSION-v6-method-gate")
                || fixture
                    .ledger
                    .iter()
                    .any(|id| id == "VERSION-tree-version-gate"))
                && field == "total_block_cost")
        {
            ensure!(
                &actual[field] == expected,
                "{}: strict {field}: Rust={} JVM={expected}",
                path.display(),
                actual[field]
            );
        }
        // Section 4: an unavailable rejected-input cost is not a mismatch.
        if field != "verdict"
            && (actual["verdict"] != "Accept" || fixture.expected["verdict"] != "Accept")
            && (actual[field] == "unavailable" || *expected == "unavailable")
        {
            continue;
        }
        if &actual[field] != expected {
            differences.insert(
                field.to_owned(),
                json!({"rust": actual[field], "jvm": expected}),
            );
        }
    }
    let failure_class = fixture
        .expected
        .get("failure_class")
        .with_context(|| format!("{}: missing failure_class", path.display()))?;
    if &actual["failure_class"] != failure_class {
        differences.insert(
            "failure_class".to_owned(),
            json!({"rust": actual["failure_class"], "jvm": failure_class}),
        );
    }
    if fixture.request["observe_evaluator_failure"] == true {
        let expected = &fixture.expected["evaluator_failure_block_cost"];
        ensure!(
            expected.is_u64(),
            "{}: missing JVM failure observation",
            path.display()
        );
        if &actual["evaluator_failure_block_cost"] != expected {
            differences.insert(
                "evaluator_failure_block_cost".to_owned(),
                json!({"rust": actual["evaluator_failure_block_cost"], "jvm": expected}),
            );
        }
    }
    for field in ["rent_block_cost", "rent_path"] {
        if let Some(expected) = fixture.expected.get(field) {
            ensure!(
                &actual[field] == expected,
                "{}: {field}: Rust={} JVM={expected}",
                path.display(),
                actual[field]
            );
        }
    }
    let differences = Value::Object(differences);
    if let Some(known) = fixture.known_divergence {
        ensure!(
            fixture.ledger.contains(&known.ledger)
                && ledger
                    .rows
                    .iter()
                    .any(|row| row.id == known.ledger && row.state == "DIVERGENT"),
            "{}: known divergence requires an attached DIVERGENT ledger row",
            path.display()
        );
        let version_residual = path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|family| family == "version")
            && matches!(
                known.ledger.as_str(),
                "VERSION-G008" | "VERSION-G016" | "VERSION-G018"
            );
        let classified = match known.classification.as_str() {
            "cost-only" => differences.as_object().is_some_and(|fields| {
                fields.keys().all(|field| {
                    matches!(
                        field.as_str(),
                        "eval_block_cost" | "total_block_cost" | "evaluator_failure_block_cost"
                    )
                })
            }),
            "reject-valid" if version_residual => {
                actual["verdict"] != "Accept" && fixture.expected["verdict"] == "Accept"
            }
            "rejection-order" if version_residual => {
                matches!(
                    actual["verdict"].as_str(),
                    Some("RejectCost" | "RejectScript")
                ) && matches!(
                    fixture.expected["verdict"].as_str(),
                    Some("RejectCost" | "RejectScript")
                ) && actual["verdict"] != fixture.expected["verdict"]
            }
            "accept-invalid" => {
                actual["verdict"] == "Accept"
                    && matches!(
                        fixture.expected["verdict"].as_str(),
                        Some("RejectScript" | "RejectOther")
                    )
                    && (version_residual
                        || differences.as_object().is_some_and(|fields| {
                            fields
                                .keys()
                                .all(|field| matches!(field.as_str(), "verdict" | "failure_class"))
                        }))
            }
            _ => false,
        };
        let tracking = if version_residual {
            "test-vectors/ergo-sigma/cost-ledger/fixtures/version/DIVERGENCES.md"
        } else if path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|family| family == "interpreter")
        {
            "test-vectors/ergo-sigma/cost-ledger/fixtures/interpreter/DIVERGENCES.md"
        } else {
            "test-vectors/ergo-sigma/cost-ledger/fixtures/eval/DIVERGENCES.md"
        };
        ensure!(
            classified
                && known.tracking == tracking
                && differences
                    .as_object()
                    .is_some_and(|fields| !fields.is_empty()),
            "{}: stale or misclassified divergence; triage required",
            path.display()
        );
        ensure!(
            differences == known.differences,
            "{}: recorded divergence changed: {differences}",
            path.display()
        );
        Ok(true)
    } else {
        ensure!(
            differences == json!({}),
            "{}: unexplained divergence: {differences}; Rust record: {actual}",
            path.display()
        );
        Ok(false)
    }
}

// ----- happy path -----
// ----- round-trips -----
// ----- error paths -----

#[test]
fn cost_ledger_divergence_invalid_annotations_rejected() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/ergo-sigma/cost-ledger");
    let path = root.join("fixtures/eval/collection-group.json.gz");
    let document: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let mut case = document["cases"]
        .as_array()
        .context("cases")?
        .iter()
        .find(|case| case["name"] == "group-equal-n0-prefix0")
        .context("oracle case")?
        .clone();
    case["manifest"] = document["manifest"].clone();
    case["ledger"] = document["ledger"].clone();
    let mut ledger: Ledger = toml::from_str(&std::fs::read_to_string(root.join("ledger.toml"))?)?;
    // Synthetic metadata exercises runner validation; oracle expectations in
    // the tracked fixture stay unchanged and the parity test uses them directly.
    let actual_eval = case["expected"]["eval_block_cost"].clone();
    let actual_total = case["expected"]["total_block_cost"].clone();
    case["expected"]["eval_block_cost"] = json!(999);
    case["expected"]["total_block_cost"] = json!(999);
    case["known_divergence"] = json!({
        "ledger": "EVAL-eq-coll-descriptor",
        "classification": "cost-only",
        "tracking": "test-vectors/ergo-sigma/cost-ledger/fixtures/eval/DIVERGENCES.md",
        "differences": {
            "eval_block_cost": {"rust": actual_eval, "jvm": 999},
            "total_block_cost": {"rust": actual_total, "jvm": 999}
        }
    });
    for row in &mut ledger.rows {
        if row.id == "EVAL-eq-coll-descriptor" {
            row.state = "DIVERGENT".to_owned();
        }
    }
    let check = |value: Value| verify_fixture(&path, serde_json::from_value(value)?, &ledger);
    assert!(check(case.clone())?);

    let mut wrong_tracking = case.clone();
    wrong_tracking["known_divergence"]["tracking"] =
        json!("test-vectors/ergo-sigma/cost-ledger/fixtures/method/DIVERGENCES.md");
    assert!(check(wrong_tracking)
        .unwrap_err()
        .to_string()
        .contains("stale or misclassified divergence"));

    let mut changed = case.clone();
    changed["known_divergence"]["differences"]["eval_block_cost"]["rust"] = json!(0);
    assert!(check(changed)
        .unwrap_err()
        .to_string()
        .contains("recorded divergence changed"));

    let mut untracked = case.clone();
    untracked
        .as_object_mut()
        .context("case object")?
        .remove("known_divergence");
    assert!(check(untracked)
        .unwrap_err()
        .to_string()
        .contains("unexplained divergence"));

    let mut stale = case.clone();
    for field in ["eval_block_cost", "total_block_cost"] {
        stale["expected"][field] = case["known_divergence"]["differences"][field]["rust"].clone();
    }
    assert!(check(stale)
        .unwrap_err()
        .to_string()
        .contains("stale or misclassified divergence"));

    let mut closed_ledger = ledger;
    for row in &mut closed_ledger.rows {
        if row.id == "EVAL-eq-coll-descriptor" {
            row.state = "CLOSED".to_owned();
        }
    }
    assert!(
        verify_fixture(&path, serde_json::from_value(case)?, &closed_ledger)
            .unwrap_err()
            .to_string()
            .contains("requires an attached DIVERGENT ledger row")
    );
    Ok(())
}

#[test]
fn create_avl_tree_divergence_invalid_annotations_rejected() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/ergo-sigma/cost-ledger");
    let path = root.join("fixtures/op-fixed/zero-cost-rejects.json.gz");
    let document: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let mut case = document["cases"]
        .as_array()
        .context("cases")?
        .iter()
        .find(|case| case["name"] == "opb6-prefix4")
        .context("CreateAvlTree case")?
        .clone();
    case["manifest"] = document["manifest"].clone();
    case["ledger"] = document["ledger"].clone();
    let ledger: Ledger = toml::from_str(&std::fs::read_to_string(root.join("ledger.toml"))?)?;
    let check = |value: Value| verify_fixture(&path, serde_json::from_value(value)?, &ledger);
    assert!(!check(case.clone())?);

    // A resolved case must never acquire a divergence exemption on a CLOSED row.
    let mut stale = case.clone();
    stale["known_divergence"] = json!({
        "ledger": "OP-0xB6",
        "classification": "rejection-order",
        "tracking": "test-vectors/ergo-sigma/cost-ledger/fixtures/op-fixed/DIVERGENCES.md",
        "differences": {
            "evaluator_failure_block_cost": {"rust": 0, "jvm": 1}
        }
    });
    assert!(check(stale)
        .unwrap_err()
        .to_string()
        .contains("requires an attached DIVERGENT ledger row"));

    // Synthetic metadata tests the runner, not the authoritative JVM expectation.
    case["expected"]["evaluator_failure_block_cost"] = json!(999);
    assert!(check(case)
        .unwrap_err()
        .to_string()
        .contains("unexplained divergence"));
    Ok(())
}

#[test]
fn version_divergence_markers_misclassified_cases_rejected() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/ergo-sigma/cost-ledger");
    let ledger: Ledger = toml::from_str(&std::fs::read_to_string(root.join("ledger.toml"))?)?;
    for name in ["subst-bytes", "parser-data-gates"] {
        let path = root.join(format!("fixtures/version/{name}.json.gz"));
        let document: Value = serde_json::from_slice(&read_fixture(&path)?)?;
        for case in document["cases"].as_array().context("fixture cases")? {
            if case.get("known_divergence").is_none() {
                continue;
            }
            let mut case = case.clone();
            case["manifest"] = document["manifest"].clone();
            case["ledger"] = document["ledger"].clone();
            assert!(verify_fixture(
                &path,
                serde_json::from_value(case.clone())?,
                &ledger
            )?);
            case["known_divergence"]["classification"] = json!("unsupported");
            let error = verify_fixture(&path, serde_json::from_value(case)?, &ledger).unwrap_err();
            assert!(error
                .to_string()
                .contains("stale or misclassified divergence"));
        }
    }
    Ok(())
}

// ----- oracle parity -----

#[test]
fn profiling_timing_pairs_jvm_costs_unchanged() -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../test-vectors/ergo-sigma/cost-ledger/fixtures/interpreter/profiling-isolation.json.gz",
    );
    let fixture: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let cases = fixture["cases"].as_array().context("profiling cases")?;
    ensure!(cases.len() == 32, "profiling boundary coverage");
    let mut verdicts = std::collections::BTreeSet::new();
    for case in cases {
        let mut paired = case["request"].clone();
        let timing = paired["measure_operation_time"]
            .as_bool()
            .context("explicit profiling switch")?;
        paired["measure_operation_time"] = json!(!timing);
        let partner = cases
            .iter()
            .find(|candidate| candidate["request"] == paired)
            .context("missing opposite profiling setting")?;
        ensure!(
            case["expected"] == partner["expected"],
            "profiling changed JVM result"
        );
        verdicts.insert(case["expected"]["verdict"].as_str().context("verdict")?);
    }
    ensure!(
        verdicts == std::collections::BTreeSet::from(["Accept", "RejectCost", "RejectScript"]),
        "profiling must cover valid proofs, invalid proofs and limit rejection"
    );
    Ok(())
}

// ledger: OP-0x8C, ORDER-avl-escaping-constructor, METHOD-unclaimed-inventory, VERSION-pre-v3-upcast, VERSION-v3-bool-root, VERSION-v6-method-gate, VERSION-selfboxindex-bug, VERSION-tree-version-gate, VERSION-v6-lazy-defaults, INTERP-crypto-conjunction, INTERP-crypto-threshold, INTERP-crypto-trivial-I013, INTERP-costlimit-op, INTERP-embedded-script-deser, INTERP-deser-subst, ORDER-propertycall-receiver, ORDER-methodcall-arguments, ORDER-powHit-validation, ORDER-serialize-incremental, ORDER-fixed-method-invocation, ORDER-avl-verifier-lookup, ORDER-if-condition, ORDER-optionget-input, METHOD-header-props, METHOD-global-encodeNbits, METHOD-coll-flatMap, METHOD-coll-indexOf, METHOD-coll-indices, METHOD-coll-patch, METHOD-coll-reverse, METHOD-coll-startsEndsWith, METHOD-coll-updateMany, METHOD-coll-updated, METHOD-coll-zip, METHOD-global-deserializeTo, METHOD-global-powHit, METHOD-global-xor, EVAL-avl-cost-height, METHOD-avl-contains, METHOD-avl-get, METHOD-avl-getMany, METHOD-avl-insert, METHOD-avl-insertOrUpdate, METHOD-avl-remove, METHOD-avl-update, METHOD-global-serialize, METHOD-global-serialize-E042, METHOD-global-serialize-E043, METHOD-global-serialize-E044, METHOD-global-serialize-E045, METHOD-global-serialize-E046, METHOD-global-serialize-E047, METHOD-option-map, METHOD-option-filter, EVAL-sstring-rejected, OP-0x96, OP-0xB3, OP-0x98, OP-0xCB, OP-0xD8, ROUND-perItem-chunking, OP-0xAE, OP-0xB5, OP-0xB0, OP-0xAF, OP-0xAD, OP-0x97, OP-0xCC, OP-0xEA, OP-0xEB, OP-0xD0, OP-0xB4, OP-0x74, OP-0xFF, OP-0x9B, INTERP-eval-sigmaprop-constant, OP-0x95, OP-0xDA, OP-0xE7-0xE9, OP-0xEC, OP-0xED, OP-0xF2, OP-0xF3, OP-0xF5, OP-0xF6, OP-0xF7, OP-0xF8, OP-TaggedVariable-A003, ORDER-bitop-charge-then-reject, EVAL-const-inline, EVAL-hasdeserialize-fork, EVAL-addtoenv, EVAL-numeric-cast, EVAL-arith-bigint, EVAL-eq-prim, EVAL-eq-matchtype, EVAL-eq-tuple, EVAL-eq-groupelement, EVAL-eq-bigint, EVAL-eq-avltree, EVAL-eq-box, EVAL-eq-option, EVAL-eq-preheader, EVAL-eq-header, EVAL-eq-coll-sigmaprop-descriptor, EVAL-eq-coll-fallback, EVAL-eq-tokens, EVAL-eq-sigmaboolean, EVAL-deferred-charge-on-exception, EVAL-eq-boxcollection, EVAL-eq-coll-descriptor, EVAL-eq-mismatch-and-unit-E032, OP-0x7D, OP-0x7E, OP-0x8F, OP-0x90, OP-0x91, OP-0x92, OP-0x93, OP-0x94, OP-0x99, OP-0x9A, OP-0x9C, OP-0x9D, OP-0x9E, OP-0xA1, OP-0xA2, OP-0xB6, OP-0xB7, OP-0xCF, OP-0xD7, OP-0xF1, METHOD-groupelement-exp, METHOD-box-registers-R0-R3, METHOD-box-registers-R4-R9, VERSION-header-checkPow-G023, INTERP-toblockcost, VERSION-downcast-gate, VERSION-subst-retention, VERSION-G007, VERSION-G008, VERSION-G009, VERSION-G010, VERSION-G011, VERSION-G012, VERSION-G013, VERSION-G014, VERSION-G016, VERSION-G017, VERSION-G018, VERSION-G019, VERSION-G020, ORDER-hof-charge, ORDER-blockvalue-valdef, OP-0xD6, ORDER-comparison-charge, INTERP-profiling-cost-isolation-I023
#[test]
fn cost_ledger_fixtures_jvm_verify_fields_match() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/ergo-sigma/cost-ledger");
    let ledger: Ledger =
        toml::from_str(&std::fs::read_to_string(root.join("ledger.toml")).context("ledger.toml")?)
            .context("parse authoritative ledger")?;
    let mut paths = Vec::new();
    fixture_paths(&root.join("fixtures"), &mut paths)?;
    paths.sort();
    ensure!(!paths.is_empty(), "no cost fixtures selected");
    let mut fixtures = Vec::new();
    for path in paths {
        let value: Value = serde_json::from_slice(
            &read_fixture(&path).with_context(|| path.display().to_string())?,
        )
        .with_context(|| format!("parse {}", path.display()))?;
        if let Some(cases) = value.get("cases") {
            let cases = cases.as_array().context("fixture cases must be an array")?;
            ensure!(!cases.is_empty(), "{}: empty cases", path.display());
            // The context manifest can contain an entry per request. Share it
            // across cases so a large family uses linear memory.
            let manifest = std::rc::Rc::new(value["manifest"].clone());
            for (index, case) in cases.iter().enumerate() {
                let mut case = case.clone();
                case["ledger"] = value["ledger"].clone();
                let label = PathBuf::from(format!("{} [case {index}]", path.display()));
                let mut fixture: Fixture = serde_json::from_value(case)
                    .with_context(|| format!("parse {}", label.display()))?;
                fixture.manifest = std::rc::Rc::clone(&manifest);
                fixtures.push((label, fixture));
            }
        } else {
            let fixture: Fixture = serde_json::from_value(value)
                .with_context(|| format!("parse {}", path.display()))?;
            fixtures.push((path, fixture));
        }
    }
    let selected = fixtures.len();
    let mut failed = 0;
    let mut known_divergent = 0;
    for (path, fixture) in fixtures {
        match verify_fixture(&path, fixture, &ledger) {
            Ok(true) => known_divergent += 1,
            Ok(false) => (),
            Err(error) => {
                eprintln!("{error:#}");
                failed += 1;
            }
        }
    }
    eprintln!("cost fixtures: selected={selected} executed={selected} skipped=0 failed={failed} known_divergent={known_divergent}");
    ensure!(failed == 0, "{failed} cost fixtures diverged");
    Ok(())
}

// ledger: OP-0xA6, METHOD-context-lastBlockUtxoRootHash
#[test]
fn last_block_utxo_root_real_headers_matches_jvm() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/ergo-sigma");
    let path = root.join("cost-ledger/fixtures/context/last-block-utxo-root.json.gz");
    let document: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let source: Value = serde_json::from_slice(&std::fs::read(
        root.join("cost-total/breakdown_900058_900058.json"),
    )?)?;
    let ledger: Ledger = toml::from_str(&std::fs::read_to_string(
        root.join("cost-ledger/ledger.toml"),
    )?)?;
    let headers: Vec<Value> = source["headers"]
        .as_array()
        .context("mainnet headers")?
        .iter()
        .rev()
        .filter(|h| h["height"].as_u64().is_some_and(|height| height < 900058))
        .map(|h| h["bytes"].clone())
        .collect();
    assert_eq!(headers.len(), 9);
    let digest = source["contexts"]["900058"]["previous_state_digest"]
        .as_str()
        .context("mainnet previous state digest")?;
    let cases = document["cases"].as_array().context("root cases")?;
    assert_eq!(cases.len(), 4);
    for (index, case) in cases.iter().enumerate() {
        // Both serialized accessors compare the digest to independently
        // extracted mainnet bytes; no-header controls must reject on the JVM.
        let accessor = if index < 2 { "a6" } else { "db6509fe" };
        assert_eq!(
            case["request"]["tree_hex"],
            format!("00d193db6401{accessor}0e21{digest}")
        );
        let real_headers = index % 2 == 0;
        assert_eq!(
            case["request"]["headers_hex"],
            if real_headers {
                json!(headers)
            } else {
                json!([])
            }
        );
        assert_eq!(
            case["expected"]["verdict"],
            if real_headers {
                "Accept"
            } else {
                "RejectScript"
            }
        );
        let mut fixture = case.clone();
        fixture["manifest"] = document["manifest"].clone();
        fixture["ledger"] = document["ledger"].clone();
        assert!(!verify_fixture(
            &path,
            serde_json::from_value(fixture)?,
            &ledger
        )?);
    }
    Ok(())
}

// ledger: VERSION-G015
#[test]
fn serializer_upcast_versions_match_jvm() -> Result<()> {
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::opcode::{write_expr_versioned, Expr, IrNode, Payload};
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/ergo-sigma/cost-ledger/fixtures/version/serializer-upcast.json.gz");
    let fixture: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    ensure!(fixture["ast"]["op"] == "Upcast");
    ensure!(fixture["ast"]["input_type"] == "Int");
    ensure!(fixture["ast"]["target_type"] == "Long");
    let n = i32::try_from(fixture["ast"]["value"].as_i64().context("AST constant")?)?;
    let root = Expr::Op(IrNode {
        opcode: 0xd1,
        payload: Payload::One(Box::new(Expr::Op(IrNode {
            opcode: 0x93,
            payload: Payload::Two(
                Box::new(Expr::Op(IrNode {
                    opcode: 0x7e,
                    payload: Payload::NumericCast {
                        input: Box::new(Expr::Const {
                            tpe: SigmaType::SInt,
                            val: SigmaValue::Int(n),
                        }),
                        tpe: SigmaType::SLong,
                    },
                })),
                Box::new(Expr::Const {
                    tpe: SigmaType::SLong,
                    val: SigmaValue::Long(i64::from(n)),
                }),
            ),
        }))),
    });
    let cases = fixture["cases"].as_array().context("serializer cases")?;
    ensure!(cases.len() == 2);
    for case in cases {
        let version = u8::try_from(case["version"].as_u64().context("version")?)?;
        let mut writer = VlqWriter::new();
        write_expr_versioned(&mut writer, &root, version)?;
        let bytes = hex::encode(writer.result());
        ensure!(bytes == case["expression_hex"]);
        ensure!(bytes == fixture[format!("jvm_bytes_v{version}")]);
        let tree = ergo_tree::ErgoTree {
            version,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: root.clone(),
        };
        let mut writer = VlqWriter::new();
        ergo_tree::write_ergo_tree(&mut writer, &tree)?;
        ensure!(hex::encode(writer.result()) == case["request"]["tree_hex"]);
        let mut actual = record(false);
        verify(&serde_json::to_vec(&case["request"])?, &mut actual)?;
        for field in [
            "verdict",
            "eval_block_cost",
            "crypto_block_cost",
            "total_block_cost",
        ] {
            ensure!(
                actual[field] == case["expected"][field],
                "version {version}: {field}"
            );
        }
    }
    Ok(())
}

// ledger: VERSION-G013
#[test]
fn raw_collection_equality_consumers_match_jvm() -> Result<()> {
    use ergo_sigma::evaluator::Value as RuntimeValue;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/ergo-sigma/cost-ledger/fixtures/version/raw-coll-equals.json.gz");
    let fixture: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let direct = &fixture["raw_probe"];
    let direct_cases = direct["cases"].as_array().context("raw equality cases")?;
    ensure!(direct_cases.len() == 4);
    for case in direct_cases {
        let convert = |value: &Value| -> Result<RuntimeValue> {
            let pairs: Vec<(i32, i32)> = serde_json::from_value(value.clone())?;
            Ok(RuntimeValue::CollGeneric(
                pairs
                    .into_iter()
                    .map(|(a, b)| {
                        RuntimeValue::Tuple(vec![RuntimeValue::Int(a), RuntimeValue::Int(b)].into())
                    })
                    .collect(),
                ergo_ser::sigma_type::SigmaType::tuple(vec![
                    ergo_ser::sigma_type::SigmaType::SInt,
                    ergo_ser::sigma_type::SigmaType::SInt,
                ])
                .into(),
            ))
        };
        let left = convert(&case["left"])?;
        let right = convert(&case["right"])?;
        // At activated version 3, Rust uses CollGeneric for both results. Its content
        // equality matches raw JVM equality at v3; pre-v3 representation-only
        // inequality is excluded by the serialized consumer's method gate.
        ensure!(left == right);
        ensure!(case["same_representation_equals"] == true);
        ensure!(case["equals"] == (case["version"] == 3));
        if case["version"] == 3 {
            ensure!(Value::Bool(left == right) == case["equals"]);
        }
    }
    let cases = fixture["cases"].as_array().context("consumer cases")?;
    ensure!(cases.len() == 12);
    for case in cases {
        let mut actual = record(false);
        verify(&serde_json::to_vec(&case["request"])?, &mut actual)?;
        for field in [
            "verdict",
            "eval_block_cost",
            "crypto_block_cost",
            "total_block_cost",
        ] {
            if field != "verdict"
                && (actual[field] == "unavailable" || case["expected"][field] == "unavailable")
            {
                continue;
            }
            ensure!(
                actual[field] == case["expected"][field],
                "{}: {field}: Rust={} JVM={}",
                case["name"],
                actual[field],
                case["expected"][field]
            );
        }
        if case["version"] == 2 && case["method"] != "EQ" {
            ensure!(
                actual["verdict"] != "Accept",
                "pre-v3 raw consumer must be gated"
            );
        } else {
            ensure!(actual["verdict"] == "Accept");
        }
    }
    Ok(())
}

// ledger: VERSION-soft-fork-wrapped-rules
#[test]
fn wrapped_tree_validation_rules_match_jvm() -> Result<()> {
    use ergo_sigma::evaluator::{RuleStatus, SigmaValidationSettings};
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/ergo-sigma/cost-ledger/fixtures/version/soft-fork-wrapped.json.gz");
    let fixture: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let cases = fixture["cases"].as_array().context("wrapped cases")?;
    ensure!(cases.len() == 293);
    let mut wrapped_rules = std::collections::BTreeSet::new();
    for case in cases {
        let req = &case["request"];
        let bytes = hex::decode(req["tree_hex"].as_str().context("tree bytes")?)?;
        let version = req["parse_activated_version"].as_u64().unwrap_or(1) as u8;
        let mut reader = VlqReader::new(&bytes).with_activated_script_version(version);
        if let Some(rule) = case["expected"]["wrapped_rule_id"].as_u64() {
            let tree = ergo_tree::read_ergo_tree_with_activated_version(&mut reader, version)?;
            let ergo_ser::opcode::Expr::Unparsed(unparsed) = &tree.body else {
                anyhow::bail!("{}: expected retained validation failure", case["name"]);
            };
            ensure!(
                unparsed.validation_error.as_ref().map(|e| u64::from(e.0)) == Some(rule),
                "{}: retained rule {:?} != JVM {rule}",
                case["name"],
                unparsed.validation_error
            );
            ensure!(unparsed.bytes == bytes, "preserved wire bytes");
            let mut writer = ergo_primitives::writer::VlqWriter::new();
            ergo_tree::write_ergo_tree(&mut writer, &tree)?;
            ensure!(writer.result() == bytes, "wrapped round trip");
            wrapped_rules.insert(rule);
        }
        let mut actual = record(false);
        verify(&serde_json::to_vec(req)?, &mut actual)?;
        for field in [
            "verdict",
            "eval_block_cost",
            "crypto_block_cost",
            "total_block_cost",
            "failure_class",
        ] {
            if actual[field] == "unavailable" || case["expected"][field] == "unavailable" {
                continue;
            }
            ensure!(
                actual[field] == case["expected"][field],
                "{}: {field}: Rust={} JVM={}",
                case["name"],
                actual[field],
                case["expected"][field]
            );
        }
    }
    ensure!(
        wrapped_rules
            == std::collections::BTreeSet::from([
                1001, 1002, 1007, 1008, 1009, 1010, 1011, 1014, 1016, 1017, 1018, 1019,
            ])
    );
    let probes = fixture["rule_status_probe"]["cases"]
        .as_array()
        .context("status probe")?;
    ensure!(probes.len() == 200);
    for case in probes {
        let rule = case["rule_id"].as_u64().context("rule id")? as u16;
        let version = case["activated_version"].as_u64().context("activation")? as u8;
        let status = match case["status"].as_str().context("status")? {
            "enabled" => RuleStatus::Enabled,
            "disabled" => RuleStatus::Disabled,
            "replaced" => RuleStatus::Replaced(2000),
            "changed_match" => RuleStatus::Changed(vec![4, 255]),
            "changed_miss" => RuleStatus::Changed(vec![3, 254]),
            other => anyhow::bail!("unknown status {other}"),
        };
        let mut settings = SigmaValidationSettings::default();
        // Scala's settings object is a versioned map. Its absent entries cannot
        // be updated; retain that map shape when comparing isSoftFork itself.
        if case["registered"] == true {
            settings.0.insert(rule, status);
        }
        let args: &[u8] = if matches!(rule, 1011 | 1016) {
            &[4, 255]
        } else {
            &[4]
        };
        ensure!(
            json!(settings.is_soft_fork(rule, args, version)) == case["soft_fork"],
            "status probe {case}"
        );
    }
    Ok(())
}

// ledger: ORDER-avl-escaping-constructor
#[test]
fn avl_constructor_preconditions_match_jvm_probe() -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/ergo-sigma/cost-ledger/fixtures/method/avl-constructor.json.gz");
    let fixture: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let probe = &fixture["constructor_probe"];
    ensure!(
        probe["oracle"] == "sigma-state:6.0.6 / scrypto:3.1.1",
        "pinned constructor"
    );
    let cases = probe["cases"].as_array().context("constructor probes")?;
    ensure!(cases.len() == 472, "all metadata and byte-prefix probes");
    let mut fatal = 0;
    let mut prefixes = std::collections::BTreeSet::new();
    for case in cases {
        let proof = case["proof_hex"].as_str().context("proof bytes")?;
        if !proof.is_empty() {
            prefixes.insert(proof);
        }
        if case["key_length"] == i32::MAX {
            ensure!(
                case["result"]["exception"] == "java.lang.OutOfMemoryError",
                "VM array limit"
            );
            ensure!(
                case["result"]["message"] == "Requested array size exceeds VM limit",
                "deterministic VM limit"
            );
            fatal += 1;
        } else {
            ensure!(
                case["result"]["exception"].is_null(),
                "nonfatal constructor escape"
            );
            ensure!(
                case["result"]["digest_defined"] == false,
                "failed reconstruction retained"
            );
        }
    }
    ensure!(fatal == 36 && prefixes.len() == 256, "probe denominator");
    let verify_cases = fixture["cases"]
        .as_array()
        .context("serialized verify probes")?;
    ensure!(
        verify_cases.len() == 13952,
        "metadata, versions, remainders and boundaries"
    );
    ensure!(
        verify_cases
            .iter()
            .any(|c| c["expected"]["verdict"] == "Accept"),
        "contains false control"
    );
    ensure!(
        verify_cases
            .iter()
            .any(|c| c["expected"]["verdict"] == "RejectCost"),
        "boundary controls"
    );
    ensure!(
        verify_cases
            .iter()
            .any(|c| c["expected"]["failure_class"] == "sigma.exceptions.InterpreterException"),
        "get failure controls"
    );
    Ok(())
}

// ledger: ORDER-avl-escaping-constructor
#[test]
fn avl_constructor_serialized_boundaries_match_jvm() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/ergo-sigma/cost-ledger");
    let path = root.join("fixtures/method/avl-constructor.json.gz");
    let document: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let ledger: Ledger = toml::from_str(&std::fs::read_to_string(root.join("ledger.toml"))?)?;
    let manifest = std::rc::Rc::new(document["manifest"].clone());
    let cases = document["cases"].as_array().context("verify probes")?;
    ensure!(cases.len() == 13952, "serialized probe coverage");
    for (index, case) in cases.iter().enumerate() {
        let mut case = case.clone();
        case["ledger"] = document["ledger"].clone();
        let mut fixture: Fixture = serde_json::from_value(case)?;
        fixture.manifest = std::rc::Rc::clone(&manifest);
        let label = PathBuf::from(format!("{} [case {index}]", path.display()));
        ensure!(
            !verify_fixture(&label, fixture, &ledger)?,
            "unexplained constructor divergence"
        );
    }
    Ok(())
}

// ledger: ORDER-avl-escaping-constructor
#[test]
fn avl_constructor_fatal_jvm_inputs_rejected_with_bounded_cost() -> Result<()> {
    use ergo_primitives::writer::VlqWriter;

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/ergo-sigma/cost-ledger/fixtures/method/avl-constructor.json.gz");
    let fixture: Value = serde_json::from_slice(&read_fixture(&path)?)?;
    let probes = fixture["constructor_probe"]["cases"]
        .as_array()
        .context("probes")?;
    let mut checked = 0;
    for probe in probes.iter().filter(|p| p["key_length"] == i32::MAX) {
        let digest_len = probe["digest_length"].as_u64().context("digest length")? as usize;
        let value_len = probe["value_length"].as_i64().map(|v| v as i32);
        let proof = hex::decode(probe["proof_hex"].as_str().context("proof")?)?;
        // The explicit pre-allocation guard also covers combinations rejected
        // earlier by the evaluator's digest/value-length checks.
        let error = ergo_sigma::avl::AvlVerifier::new(
            &vec![1; digest_len],
            &proof,
            i32::MAX as usize,
            value_len.map(|v| v as usize),
            None,
            None,
        )
        .err()
        .context("fatal metadata must be rejected")?;
        ensure!(
            error == "AVL key length exceeds the JVM array limit",
            "pre-allocation guard"
        );

        for version in [2u8, 3] {
            let mut avl = VlqWriter::new();
            avl.put_u8(0x64);
            avl.put_bytes(&[1; 33]);
            avl.put_u8(7);
            avl.put_u32(i32::MAX as u32);
            avl.put_u8(u8::from(value_len.is_some()));
            if let Some(len) = value_len {
                avl.put_u32(len as u32);
            }
            let mut receiver = avl.result();
            if digest_len != 33 {
                let mut update = VlqWriter::new();
                update.put_bytes(&[0xdc, 100, 15]);
                update.put_bytes(&receiver);
                update.put_bytes(&[1, 0x0e]);
                update.put_u32(digest_len as u32);
                update.put_bytes(&vec![1; digest_len]);
                receiver = update.result();
            }
            let mut body = VlqWriter::new();
            body.put_bytes(&[0xd8, 1, 0xd6, 10, 0xdc, 100, 10]); // bind get result
            body.put_bytes(&receiver);
            body.put_bytes(&[2, 0x0e, 32]);
            body.put_bytes(&[1; 32]);
            body.put_u8(0x0e);
            body.put_u32(proof.len() as u32);
            body.put_bytes(&proof);
            body.put_bytes(&[8, 0xd3]);
            let body = body.result();
            let mut tree = VlqWriter::new();
            tree.put_u8(version | 8);
            tree.put_u32(body.len() as u32);
            tree.put_bytes(&body);
            let mut request = fixture["cases"][0]["request"].clone();
            request["tree_hex"] = json!(hex::encode(tree.result()));
            request["tree_version_expected"] = json!(version);
            request["cost_limit_block"] = json!(1000);
            request["observe_evaluator_failure"] = json!(true);
            let request = serde_json::to_vec(&request)?;
            let mut first = Value::Null;
            verify(&request, &mut first)?;
            ensure!(
                first["verdict"] == "RejectScript",
                "fatal metadata: {first}"
            );
            // This is a safety bound, not an invented JVM cost expectation:
            // the fatal JVM observation exposes no cost or verification verdict.
            let cost = first["evaluator_failure_block_cost"]
                .as_u64()
                .context("bounded failure cost")?;
            ensure!(cost <= 1000, "bounded cost: {first}");
            let mut repeated = Value::Null;
            verify(&request, &mut repeated)?;
            ensure!(first == repeated, "deterministic rejection");
            checked += 1;
        }
    }
    ensure!(
        checked == 72,
        "all 36 fatal combinations at both tree versions"
    );
    Ok(())
}
