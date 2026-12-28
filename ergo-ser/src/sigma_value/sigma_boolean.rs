//! [`SigmaBoolean`] tree wire codec (Scala `SigmaBooleanSerializer` tag
//! layout) and the shared `MaxTreeDepth` bound on its recursion.

use std::sync::Arc;

use ergo_primitives::group_element::{canonical_encoding, read_group_element};
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use super::{is_valid_cthreshold_shape, SigmaBoolean, SigmaChildren};
use crate::error::WriteError;

// SigmaPropCodes from sigmastate-interpreter (SigmaPropCodes.scala).
// Computed as LastConstantCode(0x70) + shift.
const PROVE_DLOG: u8 = 0xCD; // 0x70 + 93
const PROVE_DHTUPLE: u8 = 0xCE; // 0x70 + 94
const SIGMA_AND: u8 = 0x96; // 0x70 + 38
const SIGMA_OR: u8 = 0x97; // 0x70 + 39
const SIGMA_THRESHOLD: u8 = 0x98; // 0x70 + 40
const TRIVIAL_PROP_FALSE: u8 = 0xD2; // 0x70 + 98
const TRIVIAL_PROP_TRUE: u8 = 0xD3; // 0x70 + 99

// -- SigmaBoolean tree serialization --

/// Serialize a [`SigmaBoolean`] tree using the Scala
/// `SigmaBooleanSerializer` tag layout: a one-byte node tag (`0xCD`
/// ProveDlog, `0xCE` ProveDHTuple, `0x96` Cand, `0x97` Cor, `0x98`
/// Cthreshold, `0xD2`/`0xD3` trivial false/true) followed by the
/// node-specific payload.
pub fn write_sigma_boolean(w: &mut VlqWriter, sb: &SigmaBoolean) -> Result<(), WriteError> {
    fn check_children_len(len: usize, node: &str) -> Result<(), WriteError> {
        if len > u16::MAX as usize {
            return Err(WriteError::InvalidData(format!(
                "{node} children count too large for Scala wire format: {len} (max 65535)"
            )));
        }
        Ok(())
    }
    let mut pending = vec![sb];
    while let Some(sb) = pending.pop() {
        match sb {
            SigmaBoolean::TrivialProp(false) => w.put_u8(TRIVIAL_PROP_FALSE),
            SigmaBoolean::TrivialProp(true) => w.put_u8(TRIVIAL_PROP_TRUE),
            SigmaBoolean::ProveDlog(ge) => {
                w.put_u8(PROVE_DLOG);
                w.put_bytes(&canonical_encoding(*ge.as_bytes()));
            }
            SigmaBoolean::ProveDHTuple { g, h, u, v } => {
                w.put_u8(PROVE_DHTUPLE);
                w.put_bytes(&canonical_encoding(*g.as_bytes()));
                w.put_bytes(&canonical_encoding(*h.as_bytes()));
                w.put_bytes(&canonical_encoding(*u.as_bytes()));
                w.put_bytes(&canonical_encoding(*v.as_bytes()));
            }
            SigmaBoolean::Cand(children) => {
                check_children_len(children.len(), "Cand")?;
                w.put_u8(SIGMA_AND);
                w.put_u16(children.len() as u16);
                pending.extend(children.iter().rev());
            }
            SigmaBoolean::Cor(children) => {
                check_children_len(children.len(), "Cor")?;
                w.put_u8(SIGMA_OR);
                w.put_u16(children.len() as u16);
                pending.extend(children.iter().rev());
            }
            SigmaBoolean::Cthreshold { k, children } => {
                let n = children.len();
                if !is_valid_cthreshold_shape(*k, n) {
                    return Err(WriteError::InvalidData(format!(
                        "Cthreshold invariant requires 0 <= k <= n <= 255: k={k}, n={n}"
                    )));
                }
                w.put_u8(SIGMA_THRESHOLD);
                w.put_u16(*k);
                w.put_u16(n as u16);
                pending.extend(children.iter().rev());
            }
        }
    }
    Ok(())
}

/// Deepest nesting of value and `SigmaBoolean` data the reader accepts (the
/// protocol's `MaxTreeDepth`), counted on the reader level shared with nested
/// values. Reading a deeper `Cand`/`Cor`/`Cthreshold` chain from peer data (a
/// box register or context-extension `SigmaProp` constant) fails with a depth
/// error.
///
/// A proposition a script builds while it runs is held to the same depth
/// (`ergo_sigma::evaluator::check_sigma_limits`).
pub const MAX_SIGMA_TREE_DEPTH: usize = 110;

/// `SigmaConstants.MaxSigmaPropSizeInBytes`, which `SigmaBoolean.totalSize`
/// compares with a number of nodes: the children of a `Cand`, `Cor` or
/// `Cthreshold` hold fewer than this many together. The constructors fail
/// otherwise, for a proposition that is read as for one a script builds.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/core/shared/src/main/scala/sigma/data/SigmaBoolean.scala#L48-L61>
pub const MAX_SIGMA_PROP_NODES: usize = 1024;

/// Refuse a proposition its constructor would not build. `node` is complete
/// and so were its children.
fn check_nodes(r: &VlqReader, node: SigmaBoolean) -> Result<SigmaBoolean, ReadError> {
    if !r.is_trusted() && !node.is_within_node_limit() {
        return Err(ReadError::HardReject(format!(
            "sigma proposition of {} nodes exceeds the limit",
            node.size()
        )));
    }
    Ok(node)
}

pub(super) fn read_sigma_boolean_at_depth(
    r: &mut VlqReader,
    depth: usize,
) -> Result<SigmaBoolean, ReadError> {
    // `>=`: depth is 0-based (root enters at 0) while Scala increments the
    // shared reader level BEFORE parsing each nested node, so Rust `depth` ==
    // Scala `level - 1`; `depth >= MAX` matches Scala's `level > MaxTreeDepth`.
    //
    // `depth` carries the enclosing EXPRESSION depth (threaded in by
    // `parse_node` via the constant's value), but not the depth consumed by an
    // enclosing nested BOX script, which lives on the reader. Scala keeps all
    // three on one counter, so a sigma chain inside a nested box must continue
    // from the reader's base too: without it, N nested boxes plus a chain just
    // under the bound is accepted here and rejected by the reference.
    // Compared, not substituted: `depth` stays LOCAL so the `next = depth + 1`
    // recursion below adds one level per node. Folding the base into `depth`
    // here would re-add it at every level, growing the effective depth twice as
    // fast as the reference and rejecting chains Scala accepts.
    let effective_depth = r.depth_floor().saturating_add(depth);
    if effective_depth >= MAX_SIGMA_TREE_DEPTH {
        return Err(ReadError::DepthLimitExceeded {
            max: MAX_SIGMA_TREE_DEPTH,
        });
    }
    // `SigmaBoolean.serializer.parse` holds one reader level per node
    // (SigmaBoolean.scala:72-103).
    r.enter_level();
    let node = read_sigma_boolean_node(r, depth)?;
    r.exit_level();
    Ok(node)
}

// Initial reservation is a resource policy, not a child-count acceptance cap.
// Grow only after complete children are decoded; retain reference read order.
fn initial_children(count: usize) -> Vec<Arc<SigmaBoolean>> {
    Vec::with_capacity(count.min(64))
}

fn read_sigma_boolean_node(r: &mut VlqReader, depth: usize) -> Result<SigmaBoolean, ReadError> {
    let tag = r.get_u8()?;
    let next = depth + 1;
    match tag {
        TRIVIAL_PROP_FALSE => Ok(SigmaBoolean::TrivialProp(false)),
        TRIVIAL_PROP_TRUE => Ok(SigmaBoolean::TrivialProp(true)),
        PROVE_DLOG => Ok(SigmaBoolean::ProveDlog(read_group_element(r)?)),
        PROVE_DHTUPLE => {
            let g = read_group_element(r)?;
            let h = read_group_element(r)?;
            let u = read_group_element(r)?;
            let v = read_group_element(r)?;
            Ok(SigmaBoolean::ProveDHTuple { g, h, u, v })
        }
        SIGMA_AND => {
            let count = r.get_u16()? as usize;
            let mut children = initial_children(count);
            for _ in 0..count {
                children.push(Arc::new(read_sigma_boolean_at_depth(r, next)?));
            }
            check_nodes(r, SigmaBoolean::Cand(SigmaChildren::shared(children)))
        }
        SIGMA_OR => {
            let count = r.get_u16()? as usize;
            let mut children = initial_children(count);
            for _ in 0..count {
                children.push(Arc::new(read_sigma_boolean_at_depth(r, next)?));
            }
            check_nodes(r, SigmaBoolean::Cor(SigmaChildren::shared(children)))
        }
        SIGMA_THRESHOLD => {
            // Scala: k = r.getUShort(), n = r.getUShort(), then the n children,
            // and only then `CTHRESHOLD`'s constructor `require(0 <= k && k <= n
            // && n <= 255)` (SigmaBoolean.scala:94-101, :223). So a
            // `ValidationException` among the children wins over the bound, and
            // the bound itself is an `IllegalArgumentException`: a hard reject.
            let k = r.get_u16()?;
            let count = r.get_u16()? as usize;
            let mut children = initial_children(count);
            for _ in 0..count {
                children.push(Arc::new(read_sigma_boolean_at_depth(r, next)?));
            }
            if !r.is_trusted() && !is_valid_cthreshold_shape(k, count) {
                return Err(ReadError::HardReject(format!(
                    "Cthreshold invariant requires 0 <= k <= n <= 255: k={k}, n={count}"
                )));
            }
            let children = SigmaChildren::shared(children);
            check_nodes(r, SigmaBoolean::Cthreshold { k, children })
        }
        // Scala's `SigmaBoolean.serializer.parse` matches the tag with no
        // default case: a `MatchError`, a hard reject.
        _ => Err(ReadError::HardReject(format!(
            "unknown SigmaBoolean tag: 0x{tag:02X}"
        ))),
    }
}

/// Serialize a standalone proposition only after bounding its expanded wire size
/// and reference reader depth. Shared child graphs are measured without expansion.
///
/// Depth is checked once on the root: it is cached on the shared children graph
/// and monotone (a compound node's depth is its deepest child's depth + 1), so
/// the root alone carries the bound.
pub fn write_sigma_boolean_bounded(
    w: &mut VlqWriter,
    sigma: &SigmaBoolean,
    max_bytes: usize,
) -> Result<(), WriteError> {
    fn vlq_len(n: usize) -> usize {
        let bits = usize::BITS - n.leading_zeros();
        bits.max(1).div_ceil(7) as usize
    }
    let invalid =
        || WriteError::InvalidData("sigma proposition exceeds wire size/depth bound".into());
    if sigma.depth() > MAX_SIGMA_TREE_DEPTH {
        return Err(invalid());
    }
    // Post-order walk of the shared graph: a compound node is measured only
    // after all of its children, so each shared subtree is measured once.
    let mut sizes = std::collections::HashMap::<*const SigmaBoolean, usize>::new();
    let mut pending = vec![(sigma, false)];
    while let Some((node, ready)) = pending.pop() {
        let key = node as *const SigmaBoolean;
        if sizes.contains_key(&key) {
            continue;
        }
        let children = match node {
            SigmaBoolean::Cand(c)
            | SigmaBoolean::Cor(c)
            | SigmaBoolean::Cthreshold { children: c, .. } => Some(c),
            _ => None,
        };
        if !ready {
            if let Some(children) = children {
                if children.len() > u16::MAX as usize {
                    return Err(invalid());
                }
                pending.push((node, true));
                pending.extend(children.iter().rev().map(|c| (c, false)));
                continue;
            }
        }
        let mut bytes = match node {
            SigmaBoolean::TrivialProp(_) => 1,
            SigmaBoolean::ProveDlog(_) => 34,
            SigmaBoolean::ProveDHTuple { .. } => 133,
            SigmaBoolean::Cand(c) | SigmaBoolean::Cor(c) => 1 + vlq_len(c.len()),
            SigmaBoolean::Cthreshold { k, children } => {
                if !is_valid_cthreshold_shape(*k, children.len()) {
                    return Err(invalid());
                }
                1 + vlq_len(usize::from(*k)) + vlq_len(children.len())
            }
        };
        if let Some(children) = children {
            for child in children.iter() {
                bytes = bytes
                    .checked_add(sizes[&(child as *const SigmaBoolean)])
                    .ok_or_else(invalid)?;
            }
        }
        if bytes > max_bytes {
            return Err(invalid());
        }
        sizes.insert(key, bytes);
    }
    write_sigma_boolean(w, sigma)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigma_type::SigmaType;
    use crate::sigma_value::{read_value, write_constant, write_value, SigmaValue};
    use ergo_primitives::group_element::GroupElement;

    #[test]
    fn child_reservation_is_bounded_independently_of_declared_count() {
        for count in [0, 1, 64, 255, u16::MAX as usize] {
            assert!(initial_children(count).capacity() <= 64);
        }
    }

    #[test]
    fn parsed_nodes_grow_children_instead_of_reserving_the_declared_count() {
        // `Vec::with_capacity(65)` is exactly 65. Storage that starts from the
        // bounded 64-entry reservation must grow on the 65th decoded child, so
        // its capacity cannot equal the declared count. Checked at every
        // compound node's own parser call site.
        const COUNT: u16 = 65;
        for header in [vec![SIGMA_AND], vec![SIGMA_OR], vec![SIGMA_THRESHOLD]] {
            let mut w = VlqWriter::new();
            w.put_bytes(&header);
            if header == [SIGMA_THRESHOLD] {
                w.put_u16(1);
            }
            w.put_u16(COUNT);
            for _ in 0..COUNT {
                w.put_u8(TRIVIAL_PROP_TRUE);
            }
            let bytes = w.result();
            let mut r = VlqReader::new(&bytes);
            let children = match read_sigma_boolean_at_depth(&mut r, 0).unwrap() {
                SigmaBoolean::Cand(children)
                | SigmaBoolean::Cor(children)
                | SigmaBoolean::Cthreshold { children, .. } => children,
                other => panic!("expected a compound node, got {other:?}"),
            };
            assert!(r.is_empty());
            assert_eq!(children.len(), usize::from(COUNT));
            assert!(
                children.capacity() > usize::from(COUNT),
                "0x{:02X}: children reserved for the declared count",
                header[0]
            );
        }
    }

    // ----- helpers -----

    fn roundtrip_value(tpe: &SigmaType, val: &SigmaValue) {
        let mut w = VlqWriter::new();
        write_value(&mut w, tpe, val).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_value(&mut r, tpe).unwrap();
        assert!(r.is_empty(), "leftover bytes for {tpe:?}");
        assert_eq!(&decoded, val);
    }

    // -- Helper: fake group element --
    fn fake_ge(prefix: u8) -> GroupElement {
        let mut bytes = [prefix; 33];
        bytes[0] = 0x02; // valid SEC1 compressed prefix
        GroupElement::from_bytes(bytes)
    }

    // ===== 2. SigmaProp roundtrips =====

    #[test]
    fn roundtrip_sigma_prop_prove_dlog() {
        let sb = SigmaBoolean::ProveDlog(fake_ge(0xBB));
        roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
    }

    #[test]
    fn roundtrip_sigma_prop_prove_dh_tuple() {
        let sb = SigmaBoolean::ProveDHTuple {
            g: fake_ge(0x11),
            h: fake_ge(0x22),
            u: fake_ge(0x33),
            v: fake_ge(0x44),
        };
        roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
    }

    #[test]
    fn roundtrip_sigma_prop_trivial() {
        roundtrip_value(
            &SigmaType::SSigmaProp,
            &SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(true).into()),
        );
        roundtrip_value(
            &SigmaType::SSigmaProp,
            &SigmaValue::SigmaProp(SigmaBoolean::TrivialProp(false).into()),
        );
    }

    #[test]
    fn roundtrip_sigma_prop_cand() {
        let sb = SigmaBoolean::Cand(
            vec![
                SigmaBoolean::ProveDlog(fake_ge(0xAA)),
                SigmaBoolean::ProveDlog(fake_ge(0xBB)),
            ]
            .into(),
        );
        roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
    }

    #[test]
    fn roundtrip_sigma_prop_cor() {
        let sb = SigmaBoolean::Cor(
            vec![
                SigmaBoolean::ProveDlog(fake_ge(0xCC)),
                SigmaBoolean::ProveDHTuple {
                    g: fake_ge(0x11),
                    h: fake_ge(0x22),
                    u: fake_ge(0x33),
                    v: fake_ge(0x44),
                },
            ]
            .into(),
        );
        roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
    }

    #[test]
    fn roundtrip_sigma_prop_threshold() {
        let sb = SigmaBoolean::Cthreshold {
            k: 2,
            children: vec![
                SigmaBoolean::ProveDlog(fake_ge(0xAA)),
                SigmaBoolean::ProveDlog(fake_ge(0xBB)),
                SigmaBoolean::ProveDlog(fake_ge(0xCC)),
            ]
            .into(),
        };
        roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
    }

    #[test]
    fn read_sigma_boolean_within_depth_limit_roundtrips() {
        // A single-child Cand chain within MaxTreeDepth (110) must still parse.
        let mut sb = SigmaBoolean::TrivialProp(true);
        for _ in 0..100 {
            sb = SigmaBoolean::Cand(vec![sb].into());
        }
        roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
    }

    #[test]
    fn read_sigma_boolean_deep_nesting_rejected_not_overflow() {
        // A SigmaProp constant value is peer-controllable (box register /
        // context extension). A long single-child Cand chain (~3 wire bytes per
        // level) must be REJECTED at the MaxTreeDepth bound rather than
        // recursing unbounded and overflowing the worker-thread stack — Scala
        // throws DeserializeCallDepthExceeded past depth 110.
        let mut sb = SigmaBoolean::TrivialProp(true);
        for _ in 0..200 {
            sb = SigmaBoolean::Cand(vec![sb].into());
        }
        let mut w = VlqWriter::new();
        write_value(
            &mut w,
            &SigmaType::SSigmaProp,
            &SigmaValue::SigmaProp(sb.into()),
        )
        .unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let err = read_value(&mut r, &SigmaType::SSigmaProp).unwrap_err();
        assert!(
            matches!(err, ReadError::DepthLimitExceeded { max } if max == MAX_SIGMA_TREE_DEPTH),
            "expected depth-limit error, got {err:?}"
        );
    }

    #[test]
    fn read_sigma_boolean_depth_boundary_matches_scala() {
        // DataSerializer consumes one level before SigmaBoolean's own nodes.
        // Captured sigma-state 6.0.2 verdicts: decode_depth.tsv.
        let chain = |n: usize| {
            let mut sb = SigmaBoolean::TrivialProp(true);
            for _ in 0..n {
                sb = SigmaBoolean::Cand(vec![sb].into());
            }
            let mut w = VlqWriter::new();
            write_value(
                &mut w,
                &SigmaType::SSigmaProp,
                &SigmaValue::SigmaProp(sb.into()),
            )
            .unwrap();
            w.result()
        };
        // 108 Cands plus DataSerializer and the leaf: 110 levels.
        let ok = chain(MAX_SIGMA_TREE_DEPTH - 2);
        assert!(read_value(&mut VlqReader::new(&ok), &SigmaType::SSigmaProp).is_ok());
        let bad = chain(MAX_SIGMA_TREE_DEPTH - 1);
        assert!(matches!(
            read_value(&mut VlqReader::new(&bad), &SigmaType::SSigmaProp).unwrap_err(),
            ReadError::DepthLimitExceeded { .. }
        ));
    }

    #[test]
    fn shared_depth_budget_across_expr_and_sigma_boundary() {
        // The leak: an inline SigmaProp constant nested inside a deep ErgoTree
        // expression used to restart the SigmaBoolean budget at 0. Scala shares
        // one CoreByteReader.level across expr + value + SigmaBoolean, so the
        // counts ADD. Here N SizeOf expr wrappers wrap a SigmaProp constant with
        // M Cands: neither N nor M alone exceeds MaxTreeDepth (110), but N+M does.
        let sigma_const = |m: usize| {
            let mut sb = SigmaBoolean::TrivialProp(true);
            for _ in 0..m {
                sb = SigmaBoolean::Cand(vec![sb].into());
            }
            let mut w = VlqWriter::new();
            write_constant(
                &mut w,
                &SigmaType::SSigmaProp,
                &SigmaValue::SigmaProp(sb.into()),
            )
            .unwrap();
            w.result()
        };
        let body = |n: usize, m: usize| {
            let mut b = vec![0xB1u8; n]; // n SizeOf (One-arg) expr wrappers
            b.extend_from_slice(&sigma_const(m));
            b
        };
        // 60 expr + 60 sigma = 120 >= 110 → rejected via the shared budget
        // (was accepted before the fix, when the sigma counter reset to 0).
        let over = body(60, 60);
        assert!(matches!(
            crate::opcode::parse_body(&mut VlqReader::new(&over), 0).unwrap_err(),
            ReadError::DepthLimitExceeded { .. }
        ));
        // 40 expr + 40 sigma = 80 < 110 → accepted.
        let ok = body(40, 40);
        assert!(crate::opcode::parse_body(&mut VlqReader::new(&ok), 0).is_ok());
    }

    fn cthreshold_bytes(k: u16, n: u16) -> Vec<u8> {
        let mut w = VlqWriter::new();
        w.put_u8(SIGMA_THRESHOLD);
        w.put_u16(k);
        w.put_u16(n);
        for _ in 0..n {
            w.put_u8(TRIVIAL_PROP_TRUE);
        }
        w.result()
    }

    #[test]
    fn write_sigma_boolean_rejects_invalid_cthreshold_shapes() {
        for (k, n) in [(2u16, 1usize), (256, 1), (0, 256), (256, 256)] {
            let mut w = VlqWriter::new();
            let result = write_sigma_boolean(
                &mut w,
                &SigmaBoolean::Cthreshold {
                    k,
                    children: vec![SigmaBoolean::TrivialProp(true); n].into(),
                },
            );
            assert!(result.is_err(), "k={k}, n={n} must be rejected");
        }
    }

    #[test]
    fn write_sigma_boolean_accepts_cthreshold_boundaries() {
        for (k, n) in [(0u16, 0usize), (1, 1), (255, 255)] {
            let mut w = VlqWriter::new();
            let result = write_sigma_boolean(
                &mut w,
                &SigmaBoolean::Cthreshold {
                    k,
                    children: vec![SigmaBoolean::TrivialProp(true); n].into(),
                },
            );
            assert!(result.is_ok(), "k={k}, n={n} must be accepted");
        }
    }

    #[test]
    fn untrusted_cthreshold_reader_rejects_invalid_shapes() {
        // CTHRESHOLD's `require` is an IllegalArgumentException: hard. JVM
        // (SANTA SigmaBoolean.conjecture_bounds #0, #2, blessed on 6.0.6):
        // `REJECT IllegalArgumentException`.
        for (k, n) in [(3u16, 2u16), (0, 256)] {
            let bytes = cthreshold_bytes(k, n);
            let mut r = VlqReader::new(&bytes);
            let err = read_value(&mut r, &SigmaType::SSigmaProp).unwrap_err();
            assert!(
                matches!(&err, ReadError::HardReject(_)),
                "k={k}, n={n} returned {err:?}"
            );
            assert!(r.is_empty(), "k={k}, n={n}: the children are read first");
        }
    }

    #[test]
    fn trusted_cthreshold_reader_preserves_malformed_values() {
        for (k, n) in [(3u16, 2u16), (0, 256)] {
            let bytes = cthreshold_bytes(k, n);
            let mut r = VlqReader::new(&bytes).trusted();
            let decoded = read_value(&mut r, &SigmaType::SSigmaProp).unwrap();
            let SigmaValue::SigmaProp(decoded) = decoded else {
                panic!("unexpected decoded value: {decoded:?}");
            };
            match *decoded {
                SigmaBoolean::Cthreshold {
                    k: decoded_k,
                    children,
                } => {
                    assert_eq!(decoded_k, k);
                    assert_eq!(children.len(), n as usize);
                }
                other => panic!("unexpected decoded value: {other:?}"),
            }
        }
    }

    #[test]
    fn valid_cthreshold_boundaries_roundtrip() {
        for (k, n) in [(0u16, 0usize), (1, 1), (255, 255)] {
            let sb = SigmaBoolean::Cthreshold {
                k,
                children: vec![SigmaBoolean::TrivialProp(true); n].into(),
            };
            roundtrip_value(&SigmaType::SSigmaProp, &SigmaValue::SigmaProp(sb.into()));
        }
    }

    #[test]
    fn golden_prove_dlog_tag() {
        let mut w = VlqWriter::new();
        let sb = SigmaBoolean::ProveDlog(fake_ge(0x00));
        write_sigma_boolean(&mut w, &sb).unwrap();
        let data = w.result();
        assert_eq!(data[0], 0xCD);
        assert_eq!(data.len(), 1 + 33);
    }

    #[test]
    fn write_sigma_boolean_bounded_pins_the_depth_bound() {
        let chain = |n: usize| {
            let mut sb = SigmaBoolean::TrivialProp(true);
            for _ in 0..n {
                sb = SigmaBoolean::Cand(vec![sb].into());
            }
            sb
        };
        // depth 110 = the limit: serializes at the bound.
        let mut w = VlqWriter::new();
        write_sigma_boolean_bounded(&mut w, &chain(MAX_SIGMA_TREE_DEPTH - 1), 4096).unwrap();
        assert!(!w.result().is_empty());
        // depth 111: rejected before any bytes are written.
        let mut w = VlqWriter::new();
        let err =
            write_sigma_boolean_bounded(&mut w, &chain(MAX_SIGMA_TREE_DEPTH), 4096).unwrap_err();
        assert!(matches!(err, WriteError::InvalidData(_)), "got {err:?}");
        assert!(w.result().is_empty());
    }
}
