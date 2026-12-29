//! Pay-to-Script-Hash addresses.
//!
//! The address holds only a hash of the script. The box it stands for has a
//! version 0 tree that takes the script from a context variable, so the script
//! is read under tree version 0 when the box is spent, whatever version it was
//! compiled for. A script that needs a later version can never be read there,
//! and what is sent to its address is lost.

use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::address::{encode_p2sh, NetworkPrefix};
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::opcode::{parse_body_for_substitution, write_expr, Expr, IrNode, Payload};

/// The activated script version of the network's current blocks. A script that
/// does not read under it cannot be spent today.
const ACTIVATED_SCRIPT_VERSION: u8 = 3;

/// Why the box of a P2SH address over `proposition_bytes` could not be spent,
/// or `None` if the script reads as it is read at the spend.
pub(crate) fn unspendable_reason(proposition_bytes: &[u8]) -> Option<String> {
    // The reader `DeserializeContext` uses for the variable.
    let mut r = VlqReader::new(proposition_bytes);
    r.set_activated_script_version(Some(ACTIVATED_SCRIPT_VERSION));
    r.set_strict_method_resolution();
    r.set_embeddable_activated_version(Some(ACTIVATED_SCRIPT_VERSION));
    r.track_val_bindings();
    r.set_constant_pool_len(Some(0));
    let error = parse_body_for_substitution(&mut r, 0).err()?;
    Some(format!(
        "a P2SH script is read under tree version 0 when it is spent, and this script does not \
         read under it ({error}); use the P2S address"
    ))
}

/// The P2SH address of an existing tree, as Scala's `Pay2SHAddress(tree)`: the
/// hash of its proposition with every constant put back in place. The error
/// says why there is no address that could be spent.
pub fn p2sh_address_of_tree(network: NetworkPrefix, tree: &ErgoTree) -> Result<String, String> {
    if matches!(tree.body, Expr::Unparsed(_)) {
        return Err("the script of this tree is not readable".to_owned());
    }
    let proposition = with_constants(tree.body.clone(), tree)?;
    let mut w = VlqWriter::new();
    write_expr(&mut w, &proposition, false).map_err(|e| e.to_string())?;
    let bytes = w.result();
    match unspendable_reason(&bytes) {
        Some(reason) => Err(reason),
        None => Ok(encode_p2sh(network, &bytes)),
    }
}

fn with_constants(expr: Expr, tree: &ErgoTree) -> Result<Expr, String> {
    let Expr::Op(node) = expr else {
        return Ok(expr);
    };
    if let Payload::ConstPlaceholder { index } = node.payload {
        let (tpe, val) = tree
            .constants
            .get(index as usize)
            .ok_or_else(|| format!("the tree has no constant {index}"))?;
        return Ok(Expr::Const {
            tpe: tpe.clone(),
            val: val.clone(),
        });
    }
    let mut failed = None;
    let payload = crate::tuple::map_children(node.payload, &mut |child| {
        with_constants(child, tree).unwrap_or_else(|error| {
            failed = Some(error);
            // Any node will do: the error is what gets returned.
            Expr::Op(IrNode {
                opcode: 0,
                payload: Payload::Zero,
            })
        })
    });
    match failed {
        Some(error) => Err(error),
        None => Ok(Expr::Op(IrNode {
            opcode: node.opcode,
            payload,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile, ScriptEnv};
    use ergo_primitives::cost::{CostAccumulator, JitCost};
    use ergo_ser::ergo_tree::read_ergo_tree_with_activated_version;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::{CollValue, SigmaValue};

    const NET: NetworkPrefix = NetworkPrefix::Mainnet;

    /// Reduce the box script of a P2SH address with `proposition` in variable 1,
    /// as a spend does: a version 0 tree with the inline script
    /// `deserialize[SigmaProp](1)`.
    fn spends(proposition: &[u8]) -> bool {
        let tree = [0x00, 0xd4, 0x08, 0x01];
        let tree = read_ergo_tree_with_activated_version(&mut VlqReader::new(&tree), 3).unwrap();
        let mut ctx = ergo_sigma::evaluator::ReductionContext::minimal(1_000, 1);
        ctx.ergo_tree_version = 0;
        ctx.extension.insert(
            1,
            (
                SigmaType::coll(SigmaType::SByte),
                SigmaValue::Coll(CollValue::Bytes(proposition.to_vec())),
            ),
        );
        let mut cost = CostAccumulator::new(JitCost::from_jit(10_000_000));
        ergo_sigma::reduce::reduce_ergo_tree_with_context_and_cost(&tree, &ctx, &mut cost).is_ok()
    }

    fn proposition(tree: &ErgoTree) -> Vec<u8> {
        let mut w = VlqWriter::new();
        write_expr(
            &mut w,
            &with_constants(tree.body.clone(), tree).unwrap(),
            false,
        )
        .unwrap();
        w.result()
    }

    #[test]
    fn the_reason_agrees_with_a_spend_under_the_p2sh_box_script() {
        for (source, spendable) in [
            ("sigmaProp(HEIGHT > 100)", true),
            ("sigmaProp(Coll(HEIGHT).slice(0, 1).size == 1)", true),
            ("sigmaProp(1.toLong + HEIGHT > 5L)", true),
            ("sigmaProp(Coll(HEIGHT).reverse.size == 1)", false),
            ("sigmaProp(Coll(HEIGHT).get(0).isDefined)", false),
            (
                "sigmaProp(HEIGHT.toBigInt.toUnsigned > unsignedBigInt(\"4\"))",
                false,
            ),
            // Calculated by the compiler, so the script holds no new method.
            ("sigmaProp(5.bitwiseAnd(3) == 1)", true),
            ("sigmaProp(HEIGHT.bitwiseAnd(1) >= 0)", false),
            ("sigmaProp(serialize(HEIGHT).size > 0)", false),
            ("sigmaProp(Global.some[Int](HEIGHT).isDefined)", false),
        ] {
            let compiled = compile(&ScriptEnv::new(), source, 3, NET)
                .unwrap_or_else(|e| panic!("{source}: {e}"));
            let bytes = proposition(&compiled.ergo_tree);
            assert_eq!(encode_p2sh(NET, &bytes), compiled.p2sh_address, "{source}");
            assert_eq!(spends(&bytes), spendable, "{source}");
            assert_eq!(compiled.p2sh_unspendable.is_none(), spendable, "{source}");
            let of_tree = p2sh_address_of_tree(NET, &compiled.ergo_tree);
            assert_eq!(of_tree.is_ok(), spendable, "{source}");
        }
    }
}
