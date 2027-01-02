//! `substitute_constants` — the `SubstConstants` (0x74) template-constant
//! substitution, writing with the costed writer of `SGlobal.serialize`.

use ergo_primitives::cost::CostAccumulator;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;

use super::*;
use crate::evaluator::cost::add_method_cost;
use crate::evaluator::eval_ctx::EvalCtx;
use crate::evaluator::opcodes::method_call::{visit_constant_puts, write_constant_with_cost};
use crate::evaluator::types::*;

/// [`substitute_constants`] in an evaluation of its own, without a cost limit.
#[cfg(test)]
pub(in crate::evaluator) fn subst_constants(
    script_bytes: &[u8],
    positions: &[i32],
    new_values: &[Value],
    is_v3_ergo_tree: bool,
) -> Result<(Vec<u8>, usize), EvalError> {
    let ctx = ReductionContext {
        activated_script_version: if is_v3_ergo_tree { 3 } else { 2 },
        ergo_tree_version: if is_v3_ergo_tree { 3 } else { 2 },
        ..ReductionContext::minimal(500_000, 0)
    };
    let mut cx = EvalCtx {
        ctx: &ctx,
        constants: &[],
        env: &mut Env::new(),
        depth: &mut EvalDepth::default(),
        cost: &mut CostAccumulator::recording_only(),
        trace: &mut None,
    };
    substitute_constants(script_bytes, positions, new_values, &mut cx)
}

/// Replace constants in a serialized ErgoTree at given positions, mirroring
/// Scala `ErgoTreeSerializer.substituteConstants` (JIT path). Returns
/// `(result_bytes, n_constants)` where `n_constants` is the number of constants
/// in the input tree — the count Scala feeds to `SubstConstants`'s
/// `PerItemCost(100, 100, 1)`, which the caller charges afterwards.
///
/// Faithful to the reference in four consensus-critical ways:
/// - The tree BODY is kept as opaque raw bytes (`deserializeHeaderWithTreeBytes`
///   → `treeBytes` → `putBytes(treeBytes)`); it is never re-parsed or
///   re-serialized. Only the constants section is rewritten. Parsing and
///   re-serializing the body would risk a non-identity round trip — a chain
///   split — and reject trees whose body our parser cannot fully decode.
/// - Out-of-range positions are SKIPPED, not rejected: Scala
///   `getPositionsBackref` ignores `pos < 0 || pos >= nConstants` and the first
///   reference to a given index wins. A non-segregated tree thus returns
///   unchanged with `n_constants = 0`.
/// - A parse failure, a positions/newValues length mismatch, or a type mismatch
///   (`require(c.tpe == newConst.tpe)`) raises `RuntimeException` (Scala
///   throws), surfacing as `errored` — not the `not-implemented` an
///   `UnsupportedOpcode` would produce.
/// - Every put of the two writers is charged as it is made: the constants one
///   after the other, then the header byte, the constants section again as one
///   chunk, and the body. Neither the constant count nor the tree size has a
///   charge. Before JIT activation the writers report none at all.
///   <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L337-L430>
pub(in crate::evaluator) fn substitute_constants(
    script_bytes: &[u8],
    positions: &[i32],
    new_values: &[Value],
    cx: &mut EvalCtx<'_>,
) -> Result<(Vec<u8>, usize), EvalError> {
    let is_v3_ergo_tree = cx.ctx.is_v3_ergo_tree();
    let activated_script_version = cx.ctx.activated_script_version;
    let is_jit_activated = (activated_script_version as i8) >= 2;
    let mut uncharged = CostAccumulator::recording_only();
    let cx = &mut EvalCtx {
        ctx: cx.ctx,
        constants: cx.constants,
        env: cx.env,
        depth: cx.depth,
        cost: match is_jit_activated {
            true => cx.cost,
            false => &mut uncharged,
        },
        trace: cx.trace,
    };

    // Scala lifts every new value to a Constant before it reads the template
    // or the positions, so an unliftable value fails the call even when no
    // position substitutes it.
    for value in new_values {
        check_liftable(value, is_v3_ergo_tree, is_jit_activated)?;
    }

    // Scala `require(positions.length == newVals.length)`.
    if positions.len() != new_values.len() {
        return Err(EvalError::RuntimeException(
            "substConstants: positions and newValues length mismatch",
        ));
    }

    crate::policy::spend(50 + script_bytes.len() as u64 / 32)?;
    let template = Template::of(script_bytes, is_v3_ergo_tree, activated_script_version)?;
    let tree_bytes = &script_bytes[template.end..];
    let constants = &template.constants;
    let n_constants = constants.len();

    // getPositionsBackref: backref[i] = index into `positions` that targets
    // constant i, or NONE. Keep the table on the stack for small templates.
    // Out-of-range positions are ignored; first reference wins.
    const NONE: usize = usize::MAX;
    let mut small = [NONE; 16];
    let mut large;
    let backref = if n_constants <= small.len() {
        &mut small[..n_constants]
    } else {
        large = vec![NONE; n_constants];
        &mut large[..]
    };
    for (i_pos, &pos) in positions.iter().enumerate() {
        if pos >= 0 && (pos as usize) < n_constants && backref[pos as usize] == NONE {
            backref[pos as usize] = i_pos;
        }
    }

    // Re-serialize the constants section: the segregation count (only when
    // segregated) followed by each constant — substituted where a position
    // references it, original otherwise.
    let mut const_w = VlqWriter::with_capacity(script_bytes.len().min(MAX_ARRAY_LENGTH));
    // Pre-JIT serialization writes the count even without segregation.
    if template.constant_segregation || !is_jit_activated {
        const_w.put_u32(n_constants as u32);
    }
    for (i, constant) in constants.iter().enumerate() {
        let template_type = &constant.tpe;
        if backref[i] != NONE {
            let new_value = &new_values[backref[i]];
            // Scala `require(c.tpe == newConst.tpe)`: a substitution cannot
            // change the constant's type. Liftable values carry their exact
            // type (an Option, whose None would surface as `SOption(SAny)`,
            // never gets here), so the comparison is exact.
            let same_type = match new_value {
                // A tuple of other than two items lifts as a `Coll[Any]`
                // constant, which no template constant's type equals.
                Value::Tuple(items) if crate::evaluator::helpers::tuple_is_runtime_coll(items) => {
                    false
                }
                value => value_to_sigma_type(value).as_ref() == Some(template_type),
            };
            if !same_type {
                return Err(EvalError::RuntimeException(
                    "substConstants: new value type does not match the constant type",
                ));
            }
            // Written with the TEMPLATE type (== the new value's type by the
            // check above), as `SGlobal.serialize` writes it: a type that only
            // a v3 tree can write is refused where an item of it is reached.
            write_constant_with_cost(&mut const_w, template_type, new_value, cx)?;
        } else {
            constant.write_kept(&mut const_w, cx)?;
        }
        // The writer takes no more bytes than a collection may have items: stop
        // as soon as it holds more, however many constants are left.
        check_array_length(const_w.len())?;
    }
    // Reuse the constants buffer for the second writer. Append the header
    // only now (the first writer checks its own length), then move it in
    // front of the constants. The size field itself has no charge.
    let mut result = const_w.result();
    let constant_len = result.len();
    add_method_cost(cx.cost, 1)?;
    result.push(template.header);
    if is_jit_activated && is_v3_ergo_tree && template.has_size {
        let size = (constant_len + tree_bytes.len()) as u32;
        ergo_primitives::vlq::encode_vlq_into(u64::from(size), &mut result);
    }
    check_array_length(result.len())?;
    add_method_cost(cx.cost, 3 + constant_len as u64)?;
    result.rotate_left(constant_len);
    check_array_length(result.len() + tree_bytes.len())?;
    add_method_cost(cx.cost, 3 + tree_bytes.len() as u64)?;
    result.extend_from_slice(tree_bytes);
    // A tiny replacement for a large constant must not keep a template-sized
    // allocation alive in every result of a map.
    result.shrink_to(result.len() * 2);

    Ok((result, n_constants))
}

/// The part of a template [`substitute_constants`] reads: everything
/// before the body.
struct Template {
    header: u8,
    has_size: bool,
    constant_segregation: bool,
    constants: Vec<TemplateConstant>,
    /// Bytes read; the rest is the body.
    end: usize,
}

struct TemplateConstant {
    tpe: SigmaType,
    val: SigmaValue,
    /// The constant as a substitution that keeps it writes it, and what
    /// writing it costs.
    written: std::cell::OnceCell<(Encoding, u64)>,
}

// Even a Long needs at most eleven bytes including its type.
const INLINE_BYTES: usize = 11;

/// Cache the actual re-encoding, since the input can be non-canonical.
enum Encoding {
    Inline { bytes: [u8; INLINE_BYTES], len: u8 },
    Heap(Vec<u8>),
}

impl Encoding {
    fn new(encoded: &[u8]) -> Self {
        let mut bytes = [0; INLINE_BYTES];
        if encoded.len() > bytes.len() {
            return Self::Heap(encoded.to_vec());
        }
        bytes[..encoded.len()].copy_from_slice(encoded);
        Self::Inline {
            bytes,
            len: encoded.len() as u8,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { bytes, len } => &bytes[..*len as usize],
            Self::Heap(bytes) => bytes,
        }
    }
}

impl TemplateConstant {
    /// Write the constant as it was read. A template used again and again
    /// writes the same bytes at the same cost each time.
    fn write_kept(&self, writer: &mut VlqWriter, cx: &mut EvalCtx<'_>) -> Result<(), EvalError> {
        let version = cx.ctx.ergo_tree_version;
        let (cost, cached) = match self.written.get() {
            Some((bytes, cost)) => (*cost, Some(bytes)),
            None => {
                let mut cost = 0;
                visit_constant_puts(&self.tpe, &self.val, version, &mut |put| {
                    cost += put;
                    Ok(())
                })?;
                let start = writer.len();
                ergo_ser::sigma_value::write_constant_versioned(
                    writer, &self.tpe, &self.val, version,
                )
                .map_err(|_| {
                    EvalError::RuntimeException("substConstants: constant re-serialization failed")
                })?;
                self.written
                    .get_or_init(|| (Encoding::new(&writer.as_slice()[start..]), cost));
                (cost, None)
            }
        };
        if cx.cost.remaining().is_none_or(|left| cost <= left.value()) {
            add_method_cost(cx.cost, cost)?;
        } else {
            // One of the puts goes over the limit.
            visit_constant_puts(&self.tpe, &self.val, version, &mut |put| {
                add_method_cost(cx.cost, put)
            })?;
        }
        if let Some(bytes) = cached {
            writer.put_bytes(bytes.as_slice());
        }
        Ok(())
    }
}

/// Templates kept during an evaluation, so that substituting into one again
/// does not read it again.
const MAX_TEMPLATES: usize = 16;

/// A template and the scripts it was read from.
struct KnownTemplate {
    /// The bytes that decide what is read.
    read: Vec<u8>,
    /// `read` is a whole script, not only the part before its body.
    whole: bool,
    template: std::rc::Rc<Template>,
}

impl KnownTemplate {
    fn is_of(&self, script_bytes: &[u8]) -> bool {
        script_bytes.starts_with(&self.read)
            && (!self.whole || script_bytes.len() == self.read.len())
    }
}

thread_local! {
    /// The templates of the evaluation in progress, latest last; `None`
    /// outside one. All were read for the version of the evaluated tree.
    static TEMPLATES: std::cell::RefCell<Option<Vec<KnownTemplate>>> =
        const { std::cell::RefCell::new(None) };
}

/// Start or stop keeping templates.
pub(crate) fn keep_templates(keep: bool) {
    TEMPLATES.with(|t| *t.borrow_mut() = keep.then(Vec::new));
}

impl Template {
    /// Read the template at the start of `script_bytes`, or find it: without
    /// a box constant, bytes that start the same are read the same, whatever
    /// body follows.
    fn of(
        script_bytes: &[u8],
        is_v3_ergo_tree: bool,
        activated_script_version: u8,
    ) -> Result<std::rc::Rc<Self>, EvalError> {
        let known = TEMPLATES.with(|t| {
            t.borrow().as_ref().and_then(|known| {
                known
                    .iter()
                    .rev()
                    .find(|known| known.is_of(script_bytes))
                    .map(|known| known.template.clone())
            })
        });
        if let Some(template) = known {
            return Ok(template);
        }
        // Reading decodes every point; most of a large template can be points.
        crate::policy::spend(50 + script_bytes.len() as u64)?;
        let template = std::rc::Rc::new(read_template(
            script_bytes,
            is_v3_ergo_tree,
            activated_script_version,
        )?);
        TEMPLATES.with(|t| {
            if let Some(known) = t.borrow_mut().as_mut() {
                if known.len() >= MAX_TEMPLATES {
                    known.remove(0);
                }
                let whole = template.constants.iter().any(|c| c.tpe.holds_box());
                let read = if whole {
                    script_bytes.len()
                } else {
                    template.end
                };
                known.push(KnownTemplate {
                    read: script_bytes[..read].to_vec(),
                    whole,
                    template: template.clone(),
                });
            }
        });
        Ok(template)
    }
}

fn read_template(
    script_bytes: &[u8],
    is_v3_ergo_tree: bool,
    activated_script_version: u8,
) -> Result<Template, EvalError> {
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::sigma_value::read_constant;

    let parse_err = |_| EvalError::RuntimeException("substConstants: malformed ErgoTree bytes");
    // deserializeHeaderWithTreeBytes: header [+ size] + segregated constants,
    // leaving the body as opaque raw bytes.
    let mut r = VlqReader::new(script_bytes);
    // substituteConstants reads only the template header/size, so the
    // template version is not checked. deserializeConstants still parses
    // every nested SBox under the executing activated version, even when no
    // position is substituted. Its tree-version failure is a hard error.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L245-L291
    r.set_activated_script_version(Some(activated_script_version));
    // The template's constants are read at the evaluated tree's version: a
    // constant type introduced in v3 (UnsignedBigInt) has no reading below it.
    r.set_ergo_tree_version(Some(if is_v3_ergo_tree { 3 } else { 0 }));
    // A fresh reader: a nested box script's unbound ValUse is decidable.
    r.track_val_bindings();
    let header = r.get_u8().map_err(parse_err)?;
    let has_size = header & 0x08 != 0;
    // `deserializeHeaderAndSize` runs `CheckHeaderSizeBit` (rule 1012) on the
    // template header: a non-zero version without the size bit throws a
    // ValidationException, which nothing catches during evaluation.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L216-L219
    if header & 0x07 != 0 && !has_size {
        return Err(EvalError::EvaluationValidation {
            rule_id: 1012,
            args: vec![header],
        });
    }
    let constant_segregation = header & 0x10 != 0;
    if has_size {
        // Original declared size, read like Scala's `deserializeHeaderAndSize`
        // (`getUInt().toInt`): anything up to u32::MAX parses, and the value is
        // never used. It is recomputed on output for v3+ trees and dropped
        // pre-v3 (bug-for-bug with Scala's pre-v6 substituteConstants).
        r.get_uint_to_i32().map_err(parse_err)?;
    }
    let mut constants: Vec<TemplateConstant> = Vec::new();
    if constant_segregation {
        // Scala `deserializeConstants` reads the count as `getUInt().toInt`
        // and treats a count that wraps negative as no constants.
        let n = r.get_uint_to_i32().map_err(parse_err)?.max(0) as usize;
        // The declared count is untrusted. Reserve for small templates only.
        constants.reserve_exact(n.min(16));
        for _ in 0..n {
            let (tpe, val) = read_constant(&mut r).map_err(parse_err)?;
            // Scala deserializes the constants under the executing
            // VersionContext: `DataSerializer.deserialize(SHeader)` is gated on
            // `isV3OrLaterErgoTreeVersion` (pre-v3 falls through to the base
            // deserializer and throws). Our `read_constant` is version-agnostic,
            // so a pre-v3 tree carrying an SHeader constant — reachable via
            // crafted `scriptBytes` — must be rejected here even when that
            // constant is not the one being substituted (else we accept where
            // the reference errors). The check is VALUE-based (per materialized
            // header): an empty `Coll[Header]` constant materializes no header
            // and is accepted on any version, matching Scala.
            if !is_v3_ergo_tree && val.contains_header() {
                return Err(EvalError::RuntimeException(
                    "substConstants: SHeader constant requires ErgoTree version >= 3",
                ));
            }
            // SOption is gated identically to SHeader (CoreDataSerializer matches
            // SOption only at isV3OrLaterErgoTreeVersion); a pre-v3 tree carrying
            // a materialized Option constant in crafted scriptBytes is rejected.
            // Value-based: an empty Coll[Option] materializes none and is accepted.
            if !is_v3_ergo_tree && val.contains_option() {
                return Err(EvalError::RuntimeException(
                    "substConstants: SOption constant requires ErgoTree version >= 3",
                ));
            }
            constants.push(TemplateConstant {
                tpe,
                val,
                written: Default::default(),
            });
        }
    }
    // substituteConstants parses every constant with the JVM serializers, which
    // decode each GroupElement (also inside SigmaProp, Box and Header values):
    // an off-curve point throws even when no constant is substituted.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ErgoTreeSerializer.scala#L320-L411
    crate::evaluator::dispatch::validate_recorded_group_elements(r.group_elements())?;
    Ok(Template {
        header,
        has_size,
        constant_segregation,
        constants,
        end: r.position(),
    })
}

/// `Platform.liftToConstant` on the JVM: the runtime values `substConstants`
/// can turn into constants. Tuples, Options, Unit and the context objects have
/// no case and make `toArrayOfConstants` throw. Header, PreHeader and
/// UnsignedBigInt lift only in v3 trees, String only before v3, and a Box only
/// once JIT is active.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/jvm/src/main/scala/sigma/Platform.scala#L16-L64>
fn check_liftable(
    value: &Value,
    is_v3_ergo_tree: bool,
    is_jit_activated: bool,
) -> Result<(), EvalError> {
    let liftable = match value {
        Value::Byte(_)
        | Value::Short(_)
        | Value::Int(_)
        | Value::Long(_)
        | Value::BigInt(_)
        | Value::Bool(_)
        | Value::GroupElement(_)
        | Value::SigmaProp(_)
        | Value::AvlTree(_)
        | Value::AvlTreeAnyDigest(_)
        | Value::CollGeneric(..)
        | Value::CollLegacyPair(..)
        | Value::CollBool(_)
        | Value::CollBytes(_)
        | Value::Tokens(_)
        | Value::CollInt(_)
        | Value::CollLong(_)
        | Value::CollShort(_)
        | Value::CollSigmaProp(_)
        | Value::CollBox(_)
        | Value::BoxCollection(_)
        | Value::CollHeader(_) => true,
        Value::Header(_) | Value::PreHeader | Value::UnsignedBigInt(_) => is_v3_ergo_tree,
        Value::Str(_) => !is_v3_ergo_tree,
        Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_) => is_jit_activated,
        // A tuple of other than two items is a `Coll[Any]` and lifts as one.
        Value::Tuple(items) => crate::evaluator::helpers::tuple_is_runtime_coll(items),
        Value::Unit | Value::Opt(_) | Value::Global | Value::Context | Value::Func { .. } => false,
    };
    if !liftable {
        return Err(EvalError::RuntimeException(
            "substConstants: new value cannot be lifted to a constant",
        ));
    }
    match value {
        Value::CollGeneric(_, elem) | Value::CollLegacyPair(_, elem, _) => {
            check_type_limits(&SigmaType::SColl(elem.clone()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A template whose one constant is a box with a script of one byte, an
    /// unknown opcode, which is kept unparsed at a declared size of 1.
    fn template_with_a_box(declared: u8, body: &[u8]) -> Vec<u8> {
        let mut script = vec![0x10, 1, 0x63, 1, 0x08, declared, 0xFD];
        // The creation height.
        script.extend([0xD1, 0xED, 0x93, 0x0E]);
        // One token.
        script.push(1);
        script.extend([7, 0x0E, 64]);
        script.extend([0; 29]);
        script.extend([1, 0]);
        // The transaction id and the output index.
        script.extend([0; 33]);
        script.extend(body);
        script
    }

    #[test]
    fn a_kept_template_gives_what_a_fresh_read_gives() {
        let read = |script: &[u8]| subst_constants(script, &[], &[], true).ok();
        let scripts: Vec<Vec<u8>> = (0..=255u8)
            .map(|first| template_with_a_box(1, &[first, 1, 0, 0, 0]))
            .chain([0, 2].map(|declared| template_with_a_box(declared, &[0xD1, 0x7F])))
            .chain([4u8, 5].map(|n| vec![0x10, 1, 4, 2 * n, 0xD1, 0x7F]))
            .collect();
        let fresh: Vec<_> = scripts.iter().map(|s| read(s)).collect();
        assert!(fresh.iter().any(Option::is_some) && fresh.iter().any(Option::is_none));
        for kept_first in &scripts {
            keep_templates(true);
            read(kept_first);
            for (script, fresh) in scripts.iter().zip(&fresh) {
                assert_eq!(read(script), *fresh, "{:?}", &script[script.len() - 5..]);
            }
            keep_templates(false);
        }
    }
}
