//! Option opcodes: OptionGet (0xE4), OptionGetOrElse (0xE5),
//! OptionIsDefined (0xE6). NoneValue (0xDF) has no dispatch arm —
//! `None: Option[T]` flows through the type-prefixed SOption constant
//! encoding and lowers to `Value::Opt(None)` via `sigma_to_value`.

use ergo_ser::opcode::{Expr, IrNode, Payload};

use super::super::cost::add_cost;
use super::super::eval_ctx::EvalCtx;
use super::super::types::{EvalError, Value};

// 0xE4 OptionGet — unwrap Option, error if None or non-Option
pub(in crate::evaluator) fn eval_option_get(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let value = match inner {
        // box.getReg[T](i).get consumes the option immediately. Preserve
        // its wrapper when a local policy meters the live bytes of that node.
        Expr::Op(IrNode {
            opcode: 0xC6,
            payload: Payload::ExtractRegisterAs { input, reg_id, tpe },
        }) if cx.can_skip_storage() => {
            let value =
                cx.inline_op(|cx| super::box_context::eval_register(input, *reg_id, tpe, cx))?;
            add_cost(cx.cost, 0xE4)?;
            value
        }
        _ => {
            let val = cx.eval_expr(inner)?;
            add_cost(cx.cost, 0xE4)?;
            let Value::Opt(value) = val else {
                return Err(EvalError::TypeError {
                    expected: "Option for OptionGet",
                    got: format!("{val:?}"),
                });
            };
            value.map(|v| v.into_value())
        }
    };
    value.ok_or_else(|| EvalError::TypeError {
        expected: "Some value",
        got: "None".into(),
    })
}

// 0xE5 OptionGetOrElse — unwrap Option with default
pub(in crate::evaluator) fn eval_option_get_or_else(
    opt_expr: &Expr,
    default_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(opt_expr)?;
    let eager_default = if cx.ctx.is_v3_ergo_tree() {
        None
    } else {
        let v = cx
            .eval_expr(default_expr)
            .and_then(super::super::helpers::reject_sstring)?;
        // Value.checkType(default, dV) (transformers.scala:640).
        crate::evaluator::static_types::check_node(default_expr, &v, false)?;
        Some(v)
    };
    add_cost(cx.cost, 0xE5)?;
    match val {
        Value::Opt(Some(v)) => Ok(v.into_value()),
        Value::Opt(None) => match eager_default {
            Some(value) => Ok(value),
            None => {
                let v = cx
                    .eval_expr(default_expr)
                    .and_then(super::super::helpers::reject_sstring)?;
                // Value.checkType(default, dV) (transformers.scala:634).
                crate::evaluator::static_types::check_node(default_expr, &v, true)?;
                Ok(v)
            }
        },
        _ => Err(EvalError::TypeError {
            expected: "Option for OptionGetOrElse",
            got: format!("{val:?}"),
        }),
    }
}

// 0xE6 OptionIsDefined — check if Option is Some
pub(in crate::evaluator) fn eval_option_is_defined(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    match val {
        Value::Opt(option) => {
            // The reference casts the child to Option before this charge.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala#L658-L661
            add_cost(cx.cost, 0xE6)?;
            Ok(Value::Bool(option.is_some()))
        }
        _ => Err(EvalError::TypeError {
            expected: "Option for OptionIsDefined",
            got: format!("{val:?}"),
        }),
    }
}
