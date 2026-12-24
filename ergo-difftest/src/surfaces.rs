//! The registry of consensus decode surfaces and the per-surface invariant
//! checks.
//!
//! Two invariant shapes, both oracle-free (no JVM needed):
//!
//! * **read+write fixed point** — for surfaces with a serializer: decode, then
//!   `decode(encode(decode(x)))` must succeed and reach a byte-stable fixed
//!   point. This catches (a) emitting bytes we cannot read back, (b)
//!   non-canonical/echo-trap re-encoding, and (c) structural drift.
//! * **read-only no-panic** — for read-only surfaces: a decode must terminate
//!   with `Ok`/`Err`, never panic. The runner's `catch_unwind` turns a panic
//!   into a [`Outcome::Bug`].

#[path = "surfaces_parity.rs"]
mod parity;
use parity::ParityNormalize;

use crate::avl_frame::{AvlFrame, AvlOp};
use crate::Outcome;
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;
use ergo_ser::WriteError;

/// A check over raw input bytes (decode + invariant verification).
pub type RunFn = Box<dyn Fn(&[u8]) -> Outcome>;

/// One named check over raw input bytes.
pub struct Surface {
    pub name: &'static str,
    pub run: RunFn,
}

/// Scala SigmaConstants.MaxTreeDepth is 110, also enforced by ergo-ser's
/// private opcode::types::MAX_EXPR_DEPTH. Each strip round removes a level.
const MAX_UPCAST_STRIP_ROUNDS: usize = 110;

/// Mainnet's activated script version (protocol 6.0).
const CURRENT_ACTIVATED_VERSION: u8 = 3;

fn is_expr_depth_limit_error(error: &ReadError) -> bool {
    is_depth_limit_error(error, 110)
}

/// A read that ran out of input: a fixed-width read, a VLQ, or the bytes a
/// size-delimited tree's wrap takes (`take_unparsed_size_region` in
/// ergo-ser/src/ergo_tree/read.rs reports a byte count past the buffer end as
/// a non-negative count, and a negative one separately). A block's
/// transaction read reports it inside the `tx[N]: ` wrapper. A fixed-width
/// read or a VLQ can also come relabeled as a hard rejection (see
/// [`HARD_RELABEL_PREFIXES`]).
fn is_out_of_input(error: &ReadError) -> bool {
    match error {
        ReadError::UnexpectedEnd { .. }
        | ReadError::Vlq(ergo_primitives::vlq::VlqError::UnexpectedEnd) => true,
        ReadError::HardReject(message) => is_relabeled_end_of_input(message),
        ReadError::InvalidData(message) => {
            is_wrap_past_input(message)
                || block_tx_error(message).is_some_and(is_out_of_input_message)
        }
        _ => false,
    }
}

/// The wrap of a size-delimited tree whose byte count runs past the input.
fn is_wrap_past_input(message: &str) -> bool {
    message
        .strip_prefix("ErgoTree declared size ")
        .and_then(|rest| rest.split_once(" yields an out-of-range UnparsedErgoTree byte count "))
        .is_some_and(|(declared, count)| {
            declared.parse::<i32>().is_ok() && count.parse::<u64>().is_ok()
        })
}

/// The two places where ergo-ser re-raises a nested read error as a hard
/// rejection, so that a size-delimited tree around it rejects instead of
/// wrapping: an `SHeader` value's header read (the `SHeader` arm of
/// `read_value` in ergo-ser/src/sigma_value/mod.rs) and the script of a box
/// value without a size field (`harden_sizeless_inner_error` in
/// ergo-ser/src/sigma_value/boxed.rs). The message is the prefix followed by
/// the inner error's own message.
const HARD_RELABEL_PREFIXES: [&str; 2] = ["SHeader value: ", "nested sizeless box script: "];

/// A hard rejection that relabels a fixed-width read or a VLQ running out of
/// input, or, in a box script without a size field, the wrap of a nested
/// size-delimited tree whose byte count runs past the input (sigma-state
/// fails there with "Not enough bytes in the buffer"; see the
/// sizeless-script-wrap-lookahead row in nightly_roundtrip_2026_12_13.tsv).
/// Only those inner messages, exactly: any other inner error (a bad public
/// key, an oversized `SBigInt`, a validation rule) is a different failure.
fn is_relabeled_end_of_input(message: &str) -> bool {
    HARD_RELABEL_PREFIXES.iter().any(|prefix| {
        message
            .strip_prefix(prefix)
            .is_some_and(is_end_of_input_message)
    }) || message
        .strip_prefix("nested sizeless box script: invalid data: ")
        .is_some_and(is_wrap_past_input)
}

/// The message of a fixed-width read or a VLQ that ran out of input.
fn is_end_of_input_message(message: &str) -> bool {
    let vlq = ReadError::Vlq(ergo_primitives::vlq::VlqError::UnexpectedEnd);
    let fixed = message
        .strip_prefix("unexpected end of input at position ")
        .and_then(|rest| rest.strip_suffix(" bytes"))
        .and_then(|rest| rest.split_once(", needed "))
        .and_then(|(pos, needed)| {
            Some(ReadError::UnexpectedEnd {
                pos: pos.parse().ok()?,
                needed: needed.parse().ok()?,
            })
        });
    message == vlq.to_string() || fixed.is_some_and(|error| error.to_string() == message)
}

/// [`is_out_of_input`] for an error's message, as a wrapper carries it.
fn is_out_of_input_message(message: &str) -> bool {
    let hard = ReadError::HardReject(String::new()).to_string();
    is_end_of_input_message(message)
        || message
            .strip_prefix("invalid data: ")
            .is_some_and(is_wrap_past_input)
        || message
            .strip_prefix(hard.as_str())
            .is_some_and(is_relabeled_end_of_input)
}

/// The message of a transaction read error that `read_block_transactions`
/// wrapped as `InvalidData(format!("tx[{tx_idx}]: {e}"))`, when the index is
/// a canonical usize.
fn block_tx_error(message: &str) -> Option<&str> {
    let (index, inner) = message.strip_prefix("tx[")?.split_once("]: ")?;
    index
        .parse::<usize>()
        .is_ok_and(|parsed| parsed.to_string() == index)
        .then_some(inner)
}

fn is_depth_limit_error(error: &ReadError, max: usize) -> bool {
    match error {
        ReadError::DepthLimitExceeded { max: actual } => *actual == max,
        ReadError::InvalidData(message) => block_tx_error(message)
            .is_some_and(|inner| inner == ReadError::DepthLimitExceeded { max }.to_string()),
        _ => false,
    }
}

/// read+write fixed-point check shared by every (decode, encode) pair.
///
/// `is_soft_fork_opaque` marks values whose body is a size-delimited
/// `UnparsedErgoTree`. For those, Bug #19 structural body advance after a
/// canonical re-encode of following VLQ fields can desynchronize re-decode
/// — Scala shares that hazard, so difftest reports [`Outcome::WriteRejected`]
/// rather than [`Outcome::Bug`].
fn rw_check<T, D, E, F>(input: &[u8], decode: D, encode: E, is_soft_fork_opaque: F) -> Outcome
where
    T: PartialEq + std::fmt::Debug + ParityNormalize,
    D: Fn(&mut VlqReader) -> Result<T, ReadError>,
    E: Fn(&mut VlqWriter, &T) -> Result<(), WriteError>,
    F: Fn(&T) -> bool,
{
    // Parse under mainnet's activated script version, as the JVM fixtures
    // are captured. The default context is pre-JIT, where a future-version
    // nested tree is wrapped rather than parsed; that is not today's rule.
    let mut r1 = VlqReader::new(input).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    r1.enable_header_spans();
    let v1 = match read_as_node(&decode, &mut r1) {
        Ok(v) => v,
        Err(_) => return Outcome::Rejected, // rejecting malformed input is correct
    };
    if !parity::header_ids_match_wire(&v1, &r1) {
        return Outcome::bug(
            "header id does not have an unambiguous retained-wire hash".into(),
            input,
        );
    }

    // Re-encode the parsed value. An intentional WriteError (e.g. a name/count
    // that overflows the single-byte wire field, or non-self-delimiting
    // UnparsedErgoTree propositionBytes) is allowed — not a Rust-only Bug.
    let mut w1 = VlqWriter::new();
    if encode(&mut w1, &v1).is_err() {
        return Outcome::WriteRejected;
    }
    let b1 = w1.result();

    // We must be able to read back our own output.
    let mut r2 = VlqReader::new(&b1).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    r2.enable_header_spans();
    // A comparison whose first operand is an all-constant `Coll[Boolean]` is
    // written as `0x85`, which a read takes as the packed pair of two Boolean
    // constants: the bytes after it read as other fields, or fail. sigma-state
    // 6.0.6 and 6.0.7 write the same bytes and read them the same way
    // (relation2_coll_boolean_operand.tsv). Exempt a failed re-read or a
    // changed value only when the packing is all that changed: written with
    // those operands in the generic `0x83` form, the value reads back as
    // itself and writes exactly our bytes again
    // (`reads_back_with_generic_operands`). A fault anywhere else in the
    // writer shows in that round trip too and still reports a Bug.
    let packed_first_operand = v1.has_packed_first_relation2_operand();
    let v2 = match read_as_node(&decode, &mut r2) {
        Ok(v) => v,
        Err(_)
            if packed_first_operand
                && reads_back_with_generic_operands(input, &v1, &b1, &decode, &encode) =>
        {
            return Outcome::WriteRejected
        }
        Err(e) => {
            // A node at the last expression level can read one level deeper
            // once written (a Boolean leaf, or a pre-v3 constant under a
            // builder Upcast; see `has_depth_expanding_write`). Exempt only
            // these AST shapes and the matching depth failure.
            if is_expr_depth_limit_error(&e) && v1.has_depth_expanding_write() {
                return Outcome::WriteRejected;
            }
            // 6.0.7 counts deserialize calls rather than constructed layers.
            // Require both the exact hard type-depth error and an existing type
            // whose canonical descriptor independently fails that same bound.
            if matches!(e, ReadError::DepthLimitExceeded { max: 8 })
                && v1.has_type_depth_expansion()
            {
                return Outcome::WriteRejected;
            }
            // Scala also expands compact type descriptors (e.g. 0x18 into
            // two 0x0c bytes). An accepted tree or box candidate can consequently
            // serialize past MaxPropositionSize and fail rule 1014 on re-read.
            // Restrict this to a tree that grew from within its size window;
            // other validation errors and surfaces remain Bugs.
            if matches!(e, ReadError::SigmaValidation { rule_id: 1014, .. })
                && v1
                    .wire_position_limit()
                    .is_some_and(|limit| r1.position() <= limit && b1.len() > limit)
            {
                return Outcome::WriteRejected;
            }
            // A size-delimited tree's body parse can read past the last byte the
            // value consumes. When the consumed prefix alone also runs out of
            // input, the verdict rested on trailing bytes no writer reproduces.
            // The output can then fail in any way, because the writer also
            // rewrites bytes inside the value that the look-ahead read (an
            // overlong VLQ, a Boolean byte). Scala shares this: for the
            // transaction and constant seeds in nightly_roundtrip_2026_10_31.tsv
            // and nightly_roundtrip_2026_12_04.tsv, sigma-state 6.0.6 accepts
            // the input, writes exactly our bytes, and rejects them. The read
            // can also run out inside an `SHeader` value or a box script
            // without a size field, which ergo-ser reports as a hard rejection
            // (see `is_out_of_input`); for the header-lookahead and
            // sizeless-script-lookahead rows in nightly_roundtrip_2026_12_13.tsv
            // sigma-state 6.0.6 rejects our bytes and the consumed prefix alone
            // by running out of input too.
            if consumed_prefix_runs_out(input, r1.position(), &decode) {
                return Outcome::WriteRejected;
            }
            // A script's look-ahead into bytes the writer re-encoded can also
            // read a group element that is not a point on the curve, while
            // the value itself reads back unchanged: only the node's point
            // check fails. sigma-state 6.0.6 and 6.0.7 decode that point in
            // the same look-ahead and reject our bytes (the off-curve-point
            // rows in nightly_roundtrip_2026_12_14.tsv). Exempt only that
            // (see `fails_only_the_point_check`): a point in the value written
            // wrongly reads back as another value and still reports a Bug.
            if fails_only_the_point_check(&e, &b1, &v1, &decode) {
                return Outcome::WriteRejected;
            }
            // A nested box's tree can read past the box's own bytes before a
            // validation failure rewinds the reader, so its verdict depends on
            // what follows the box: a dropped suffix, or a later field the
            // writer re-encodes canonically. Scala shares this: for the fuzz
            // inputs pinned below, sigma-state 6.0.2 re-serializes to exactly
            // our bytes and then rejects them. Exempt it only when every
            // retained box reappears verbatim in the output and the output is
            // not the input itself; a corrupted box, or the same bytes failing
            // twice, still report a Bug. The writer may also re-encode the box
            // itself canonically (a non-canonical VLQ height), changing the
            // bytes its own script's parse looked ahead into: sigma-state 6.0.6
            // does the same for the constant seed in
            // nightly_roundtrip_2026_10_31.tsv. A box may reappear in its
            // written form only when its script is opaque, and only in the form
            // the standalone box writer gives for it, read where it was
            // received: a written form comes from the nested box writer, which
            // no other surface runs, so a fault there still reports a Bug.
            if b1 != input && boxes_reappear(&v1.retained_boxes(), input, &b1) {
                return Outcome::WriteRejected;
            }
            // The same look-ahead can run inside a box whose script did parse:
            // a size-delimited tree nested in it (at any depth, also inside a
            // script without a size field) reads past its declared size into
            // the box's own later fields, and the box writer re-encodes those
            // fields canonically (such as an overlong VLQ creation height, a
            // Boolean byte or a tree's size field). The box is then neither
            // verbatim nor opaque, and our bytes can fail in any way, so the
            // error is not checked. Put each box's received bytes back in
            // place of its written form: if that decodes, consumes every
            // byte, models the same written value as the input, and writes
            // exactly our bytes again, then the written boxes alone are what
            // fails to read back. With a pending pre-v3 strip the spliced
            // bytes are written once more; each such pass is spliced and
            // checked the same way, to a byte fixed point. sigma-state 6.0.6
            // shares this: for the box-field-lookahead rows in
            // nightly_roundtrip_2026_12_13.tsv it accepts the input, writes
            // exactly our bytes and rejects them, and it accepts the spliced
            // bytes of every pass and writes exactly our bytes for them. A box
            // found in neither form, or spliced bytes that fail to read, read
            // as another value, or do not reach a byte fixed point, still
            // report a Bug. A written form comes from the nested box writer
            // (`read_opaque_box_inner` in ergo-ser/src/sigma_value/boxed.rs),
            // which no other surface runs, so each box put back must read,
            // where it is put back, to exactly its own end, and its written
            // form must be what the standalone box writer writes for it; and
            // at least one of them must keep a size-delimited tree unparsed,
            // the wrap whose parse can look ahead. A fault in code both box
            // writers share (the tree and register writers) is still exempt
            // on an input with such a box; inputs without one still report
            // it, except a wrong size field of a size-delimited tree, which
            // a round trip sees only on such an input (see the
            // changed-structure case below).
            if b1 != input && reads_back_with_received_boxes(&v1, &b1, &decode, &encode) {
                return Outcome::WriteRejected;
            }
            // The splice can fail too: the bytes after a box whose script read
            // past it changed as well (an earlier box written canonically, a
            // stripped cast), so with the received bytes put back that script
            // reads another path again. The failure itself can still be tied
            // to such a box. A retained box whose size-delimited script did
            // not parse where it was received is written with its script
            // bytes as received; in our bytes the script's parse reads past its
            // declared size once more, into bytes the writer re-encoded (the
            // box's own later fields, such as an overlong VLQ creation height,
            // or the bytes after the box), and fails there. sigma-state 6.0.6
            // shares this: for the script-lookahead rows in
            // nightly_roundtrip_2026_12_13.tsv it accepts the input, writes
            // exactly our bytes and rejects them for the same reason (needing
            // 1798 or 14 more bytes, a type prefix 0). Exempt only that failure
            // (see `fails_in_script_reading_past_its_size`): such a box, verbatim
            // or in the form the standalone box writer gives for it, read in
            // place in our bytes fails with exactly this error after its script
            // read past its declared size. Every other box must be verbatim or
            // in its standalone form, and read in place to its own end unless
            // its read where it was received already depended on bytes past
            // its own (it ran out of input alone or kept a size-delimited tree
            // unparsed): such a box can fail in our bytes too, and sigma-state
            // 6.0.6 and 6.0.7 share that (the two-box script-lookahead row in
            // nightly_roundtrip_2026_12_14.tsv). A fault in the tree or
            // register writer that reaches any other box still reports a Bug.
            // A fault in bytes after the failing box that no box carries is not
            // seen on such an input; inputs without such a box still report it.
            if fails_in_script_reading_past_its_size(&v1.retained_boxes(), input, &b1, &e) {
                return Outcome::WriteRejected;
            }
            // The box whose script reads past its declared size can also be
            // held by a retained box, in its script or a register: the
            // holder is retained whole, and its own script did parse. As in
            // the case above, the splice fails when bytes after the holder
            // changed as well. sigma-state 6.0.7 shares this: it writes
            // exactly our bytes and rejects them with the same error (type
            // prefix 0). Exempt only that failure (see
            // `fails_in_held_script_reading_past_its_size`), and only when
            // the bytes outside the boxes are not at fault: with a plain box
            // in place of each retained one, the input is written as our
            // bytes and round-trips (see `round_trips_with_plain_boxes`).
            if fails_in_held_script_reading_past_its_size(&v1.retained_boxes(), input, &b1, &e)
                && round_trips_with_plain_boxes(
                    &v1.retained_boxes(),
                    input,
                    &b1,
                    &decode,
                    &encode,
                    &is_soft_fork_opaque,
                )
            {
                return Outcome::WriteRejected;
            }
            // The look-ahead of the strip passes (see `fails_in_box_reading_past_itself`
            // in the strip loop below) can fail the first read too: a retained
            // box reads past its own end, and the writer rewrites the bytes it
            // reads there or the box itself (a stripped cast, the actual size of
            // a size-delimited script that parsed in fewer bytes than it
            // declared). sigma-state 6.0.6 and 6.0.7 share this: for the
            // rewritten-box-lookahead row in nightly_roundtrip_2026_12_14.tsv
            // they accept the input, write exactly our bytes and reject them
            // with the same error (type prefix 0). Exempt it under the same
            // check as the strip loop: a pending strip or a rewritten box, and
            // an error that is exactly the error of a box that runs out of input
            // when read alone, read in place where it appears in our bytes,
            // verbatim or in the form the standalone box writer gives for it,
            // and whose form reads to its end where the box was received; every
            // other box verbatim or in that form, and read in place unless it
            // reads past its own bytes (see `fails_in_box_reading_past_itself`).
            if (v1.has_pending_upcast_strip()
                || v1
                    .retained_boxes()
                    .iter()
                    .any(|bx| !contains(&b1, bx.received)))
                && fails_in_box_reading_past_itself(&v1.retained_boxes(), input, &b1, &e)
            {
                return Outcome::WriteRejected;
            }
            // Pre-v3, both writers strip `Upcast(Const)` to the bare constant,
            // so an operand keeps its pre-cast type on re-read and can fail a
            // type check the cast satisfied (a collection item's type, a
            // comparison's operand types). sigma-state 6.0.2 re-serializes such
            // an input to our exact bytes and rejects them. Only a hard type
            // rejection is exempt; truncation or misframing is still a Bug.
            if v1.has_pending_upcast_strip() && matches!(e, ReadError::HardReject(_)) {
                return Outcome::WriteRejected;
            }
            let msg = format!("{e:?}");
            // Bug #19 (known-bug-catalog): size-delimited soft-fork wrap +
            // canonical rewrite of subsequent VLQ fields can flip wrap→structural
            // on re-parse and desync the stream. Scala shares the hazard; the
            // consensus writers still emit verbatim Unparsed bytes for id-parity.
            if is_soft_fork_opaque(&v1) {
                return Outcome::WriteRejected;
            }
            return Outcome::bug(format!("re-decode of own output failed: {msg}"), &b1);
        }
    };

    if !parity::header_ids_match_wire(&v2, &r2) {
        return Outcome::bug(
            "re-decoded header id does not match retained wire".into(),
            &b1,
        );
    }
    if v1.parity_normalized(true) != v2.parity_normalized(false) {
        if packed_first_operand
            && reads_back_with_generic_operands(input, &v1, &b1, &decode, &encode)
        {
            return Outcome::WriteRejected;
        }
        // A sized tree catches the same size expansion as a rule-1014 wrap
        // instead of returning an error. Require exact retained output bytes.
        if v1
            .wire_position_limit()
            .is_some_and(|limit| r1.position() <= limit && b1.len() > limit)
            && v2.is_position_limit_wrap(&b1)
        {
            return Outcome::WriteRejected;
        }
        // Bug #19 can also re-decode successfully: the rewritten bytes after a
        // size-delimited wrap become its lookahead and now parse structurally.
        // Scala re-serializes these inputs identically, so only that
        // wrap→structural flip is exempt.
        if is_soft_fork_opaque(&v1) && !is_soft_fork_opaque(&v2) {
            return Outcome::WriteRejected;
        }
        // The look-ahead of the splice case can also leave our bytes readable
        // as another value: the script of a retained box reads past its
        // declared size into the box's own later fields, the writer
        // re-encodes them canonically (an overlong VLQ creation height), and
        // the script's parse then takes another path and ends elsewhere.
        // sigma-state 6.0.6 shares this: for the box-field-lookahead-reshape
        // row in nightly_roundtrip_2026_12_13.tsv it accepts the input, writes
        // exactly our bytes, and writes for those the same other bytes we
        // write, which are a fixed point. Exempt it under the same check as
        // the splice case: with each box's received bytes put back in place
        // of its standalone written form, our bytes read as the value
        // written and write exactly our bytes again. As in the splice case, a
        // fault in code both box writers share (the tree and register
        // writers) is still exempt on an input with such a box, and inputs
        // without one still report it. That includes a wrong size field of a
        // size-delimited tree: a reader ignores the size of a tree that
        // parses and uses it only to wrap one that does not, so a round trip
        // sees such a fault only where a written tree wraps, which is this
        // look-ahead shape. ergo-ser's own tests guard the size field with
        // Scala vectors (reference_serialization, santa_wire and
        // ergotrees_roundtrip in ergo-ser/tests/it, and the size-flagged tree
        // tests in ergo-ser/src/ergo_tree).
        if reads_back_with_received_boxes(&v1, &b1, &decode, &encode) {
            return Outcome::WriteRejected;
        }
        // The look-ahead of the consumed-prefix case (see the re-decode
        // failure above) can also leave our bytes readable as another value:
        // the input's value rested on bytes past the ones it consumed, which
        // no writer reproduces, so our bytes can read as a shorter value.
        // sigma-state shares this: for the prefix-lookahead-reshape row in
        // nightly_roundtrip_2026_12_13.tsv, 6.0.6 and 6.0.7 accept the input,
        // write exactly our bytes, reject the consumed prefix alone by
        // running out of input, write the same other bytes we write for ours,
        // and accept those as a fixed point. Exempt only that: the consumed
        // prefix alone runs out of input, and our bytes, taken as an input,
        // pass this whole check with no exemption (see
        // `round_trips_as_input`), so the writer's output from there on reads
        // back as the value written, to a byte fixed point.
        if consumed_prefix_runs_out(input, r1.position(), &decode)
            && round_trips_as_input(&b1, &decode, &encode, &is_soft_fork_opaque)
        {
            return Outcome::WriteRejected;
        }
        return Outcome::bug("structure changed across re-encode".into(), input);
    }

    // Follow Scala's one-level-per-pass Upcast stripping to a byte fixed point.
    let mut bytes = b1;
    let mut written = v1;
    let mut written_from = std::borrow::Cow::Borrowed(input);
    let mut value = v2;
    let mut rounds = 0;
    loop {
        let mut writer = VlqWriter::new();
        if let Err(e) = encode(&mut writer, &value) {
            // A pass can also read a size-delimited tree in a retained box
            // that stayed unparsed where the box was read before: its parse
            // reads past its declared size, and the bytes after it are now
            // ours. The tree can then hold what neither writer writes, such
            // as a tuple type without items, so writing the value fails.
            // sigma-state 6.0.7, reading Option data as at ErgoTree version 3
            // (this surface sets no tree version, and ergo-ser then reads
            // Option data as at v3), shares this: for the
            // empty-tuple-second-pass row in nightly_roundtrip_2026_12_13.tsv
            // it accepts the input, writes exactly our bytes, reads them and
            // fails to write that value. Exempt only that failure (see
            // `box_write_fails_after_lookahead`): the box is in the form the
            // standalone box writer gave for the box read before, it keeps
            // fewer trees unparsed read in place in these bytes, and the
            // standalone box writer fails on it with exactly this error.
            if box_write_fails_after_lookahead(
                &written.retained_boxes(),
                &written_from,
                &value.retained_boxes(),
                &bytes,
                &e,
            ) {
                return Outcome::WriteRejected;
            }
            return Outcome::bug(format!("re-encode of own output failed: {e:?}"), &bytes);
        }
        let next_bytes = writer.result();
        if next_bytes == bytes {
            // A ByIndex byte/short index is stripped and reinserted as the
            // same Int cast. Byte stability is valid when the expected AST
            // round trip is also stable; other pending strips must progress.
            if value.has_pending_upcast_strip()
                && value.parity_normalized(true) != value.parity_normalized(false)
            {
                return Outcome::bug("pending Upcast strip did not change bytes".into(), &bytes);
            }
            break;
        }
        // Pre-v3, a re-read can cast an operand expression up where the
        // writer stripped a cast from a constant inside it, e.g.
        // `Div(Mul(Byte, Byte), Short)`. The writer keeps that cast, so the
        // bytes change once more; sigma-state 6.0.6 writes the same sequence
        // (seed nightly-2026-10-31-expression-cast-reinserted). Follow a step
        // that changed the value as the model predicted; the same value
        // written to new bytes is still a Bug.
        if !value.has_pending_upcast_strip() && value == written {
            return Outcome::bug("serialize is not a fixed point (b1 != b2)".into(), input);
        }
        rounds += 1;
        if rounds > MAX_UPCAST_STRIP_ROUNDS {
            return Outcome::bug("Upcast strip did not converge".into(), input);
        }
        let mut next_reader =
            VlqReader::new(&next_bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        next_reader.enable_header_spans();
        let next = match read_as_node(&decode, &mut next_reader) {
            Ok(next) => next,
            // A later strip pass can expose the same type failure as the
            // first (see the pending-strip case above): sigma-state 6.0.2
            // writes each pass identically and rejects the same pass.
            Err(ReadError::HardReject(_)) => return Outcome::WriteRejected,
            // A cast the last read inserted is now written out, which can take
            // a constant at depth 109 past the limit; sigma-state 6.0.6 writes
            // and rejects the same bytes (nightly_roundtrip_2026_12_04.tsv).
            Err(e) if is_expr_depth_limit_error(&e) && value.has_depth_expanding_write() => {
                return Outcome::WriteRejected;
            }
            // A later pass can expose the type-depth expansion of the first
            // read (see the `DepthLimitExceeded { max: 8 }` case there): a
            // size-delimited tree in a box that read past its declared size
            // and stayed unparsed can parse once read from our bytes, and the
            // next write expands its compact type descriptors. sigma-state
            // 6.0.7 writes each pass exactly as we do and rejects the same pass
            // with a nested type call depth over 8 (the type-depth-second-pass
            // row in nightly_roundtrip_2026_12_13.tsv); 6.0.6 has no such
            // bound. Require the same two things: that exact error, and a type
            // in the value written whose canonical descriptor fails that bound.
            Err(ReadError::DepthLimitExceeded { max: 8 }) if value.has_type_depth_expansion() => {
                return Outcome::WriteRejected;
            }
            // A retained box's script can read past the box into the bytes
            // after it (see the retained-box case above). Each strip pass
            // removes one cast after the box, or rewrites another retained
            // box (a cast stripped inside it), so those bytes change until a
            // later pass leaves the look-ahead too few of them, or bytes it
            // rejects in another way (an overlong VLQ, an oversized
            // `SBigInt`). sigma-state 6.0.6 shares this: for the
            // strip-lookahead rows in nightly_roundtrip_2026_12_13.tsv it
            // writes exactly our bytes at every pass and rejects the same
            // pass for the same reason. Exempt only that: a pending strip or a
            // rewritten box, and an error that is exactly the error of a box
            // that runs out of input when read alone, read in place where it
            // appears in the new bytes, verbatim or in the written form the
            // standalone box writer gives for it, and whose form reads to its
            // end where the box was received; every other box verbatim or in
            // that form, and read in place unless it reads past its own bytes
            // (see `fails_in_box_reading_past_itself`).
            Err(e)
                if (value.has_pending_upcast_strip()
                    || value
                        .retained_boxes()
                        .iter()
                        .any(|bx| !contains(&next_bytes, bx.received)))
                    && fails_in_box_reading_past_itself(
                        &value.retained_boxes(),
                        &bytes,
                        &next_bytes,
                        &e,
                    ) =>
            {
                return Outcome::WriteRejected;
            }
            // A later pass can fail only the node's point check, as the first
            // read can (see `fails_only_the_point_check` there): sigma-state
            // 6.0.6 and 6.0.7 write each pass exactly as we do and reject the
            // same pass with an invalid point (the strip-pass-off-curve-point
            // row in nightly_roundtrip_2026_12_14.tsv).
            Err(e) if fails_only_the_point_check(&e, &next_bytes, &value, &decode) => {
                return Outcome::WriteRejected;
            }
            Err(e) => {
                return Outcome::bug(
                    format!("re-decode of own output failed: {e:?}"),
                    &next_bytes,
                );
            }
        };
        if !parity::header_ids_match_wire(&next, &next_reader) {
            return Outcome::bug(
                "re-decoded header id does not match retained wire".into(),
                &next_bytes,
            );
        }
        if value.parity_normalized(true) != next.parity_normalized(false) {
            return Outcome::bug("structure changed across re-encode".into(), input);
        }
        written_from = std::borrow::Cow::Owned(std::mem::replace(&mut bytes, next_bytes));
        written = std::mem::replace(&mut value, next);
    }
    Outcome::Accepted
}

/// Read with `decode` as the node reads. The codec leaves the on-curve check
/// to the caller: it records each point it reads, and the node checks them
/// after the parse (`ergo-validation`'s tx::ge). Scala decodes every point
/// while deserializing. So a point off the curve fails the read here, of an
/// input (rejected, not a value to round-trip) and of bytes written (they do
/// not read back) alike.
fn read_as_node<T, D>(decode: &D, reader: &mut VlqReader) -> Result<T, ReadError>
where
    D: Fn(&mut VlqReader) -> Result<T, ReadError>,
{
    let value = decode(reader)?;
    if reader
        .group_elements()
        .iter()
        .any(|point| ergo_sigma::evaluator::validate_group_element(*point).is_err())
    {
        return Err(ReadError::InvalidData(OFF_CURVE_POINT.into()));
    }
    Ok(value)
}

/// The error [`read_as_node`] gives for a point off the curve.
const OFF_CURVE_POINT: &str = "group element is not a point on the curve";

/// Whether `error`, the failure to read `bytes` written from `value`, is only
/// the node's point check: read as the codec reads them, the bytes give
/// `value` again. Its own points were checked when it was read, so the point
/// that fails is not one of them: a script's look-ahead read it, in bytes the
/// writer re-encoded.
fn fails_only_the_point_check<T, D>(error: &ReadError, bytes: &[u8], value: &T, decode: &D) -> bool
where
    T: ParityNormalize,
    D: Fn(&mut VlqReader) -> Result<T, ReadError>,
{
    matches!(error, ReadError::InvalidData(message) if message == OFF_CURVE_POINT) && {
        let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        decode(&mut r)
            .is_ok_and(|read| value.parity_normalized(true) == read.parity_normalized(false))
    }
}

/// Whether the read of `input` that stopped at `consumed`, before its end,
/// depended on the bytes after that: read alone, the consumed prefix runs
/// out of input.
fn consumed_prefix_runs_out<T, D>(input: &[u8], consumed: usize, decode: &D) -> bool
where
    D: Fn(&mut VlqReader) -> Result<T, ReadError>,
{
    consumed < input.len() && {
        let mut prefix = VlqReader::new(&input[..consumed])
            .with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        decode(&mut prefix).is_err_and(|e| is_out_of_input(&e))
    }
}

thread_local! {
    /// Set while [`round_trips_as_input`] runs its check, which then does not
    /// nest.
    static ROUND_TRIP_AS_INPUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A surface's decode, encode and soft-fork predicate as [`rw_check`] takes
/// them, behind a reference, so that [`round_trips_as_input`] calls the same
/// [`rw_check`] it is called from.
type DecodeRef<'f, T> = &'f (dyn Fn(&mut VlqReader) -> Result<T, ReadError> + 'f);
type EncodeRef<'f, T> = &'f (dyn Fn(&mut VlqWriter, &T) -> Result<(), WriteError> + 'f);
type OpaqueRef<'f, T> = &'f (dyn Fn(&T) -> bool + 'f);

/// Whether `bytes`, taken as an input, pass [`rw_check`] with no exemption:
/// they read, write, read back as the value written and reach a byte fixed
/// point. Bytes that read as a value the writer refuses pass too, as
/// [`rw_check`] allows that refusal for any input: sigma-state refuses to
/// write a box whose index is 32768 or more, and reads one (the
/// prefix-lookahead-refused-box row in nightly_roundtrip_2026_12_13.tsv).
/// Inside this check it does not apply again, so it is false there.
fn round_trips_as_input<T>(
    bytes: &[u8],
    decode: DecodeRef<'_, T>,
    encode: EncodeRef<'_, T>,
    opaque: OpaqueRef<'_, T>,
) -> bool
where
    T: PartialEq + std::fmt::Debug + ParityNormalize,
{
    struct Running;
    impl Drop for Running {
        fn drop(&mut self) {
            ROUND_TRIP_AS_INPUT.with(|running| running.set(false));
        }
    }
    if ROUND_TRIP_AS_INPUT.with(|running| running.replace(true)) {
        return false;
    }
    let _running = Running;
    match rw_check(bytes, decode, encode, opaque) {
        Outcome::Accepted => true,
        // The refusal of the value read, not an exemption after a write.
        Outcome::WriteRejected => {
            let mut reader =
                VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
            decode(&mut reader).is_ok_and(|value| encode(&mut VlqWriter::new(), &value).is_err())
        }
        _ => false,
    }
}

fn tree_is_unparsed(tree: &ergo_ser::ergo_tree::ErgoTree) -> bool {
    matches!(tree.body, ergo_ser::opcode::Expr::Unparsed(_))
}

/// Whether the retained box in `bytes` read, in place, with a script whose body
/// did not parse. On its own it may read so, or run out of input: the box was
/// accepted in place with exactly these bytes, so a read that needs more of
/// them looked past the box, and only a wrapped script's failed parse rewinds
/// the reader after doing that.
fn box_script_is_opaque(bytes: &[u8]) -> bool {
    let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    match ergo_ser::ergo_box::read_ergo_box(&mut r) {
        Ok(b) => tree_is_unparsed(b.candidate.ergo_tree()),
        Err(e) => is_out_of_input(&e),
    }
}

/// Whether every retained box of a value read from `input` reappears in
/// `written`: verbatim, or, for a box whose script is opaque, in a written
/// form that the standalone box writer gives for it as read from `input`.
///
/// A box held by a tuple or collection item kept as an expression counts
/// towards the exemption only when it can have read `written` differently
/// from `input`:
/// - it runs out of input when read alone, and the bytes it reads past its
///   end in `input` do not follow it in `written`; or
/// - it reappears only in such a written form, and its size-delimited script
///   reads past its declared size where it was received.
///
/// Any other such box reads `written` as it read `input`, so it cannot
/// explain a failed read there. A box held as a plain value counts whenever
/// it reappears: requiring the same of it turns a round trip that
/// sigma-state shares into a Bug (it accepts the input, writes these bytes
/// and fails to read them back at the depth limit). False when no box counts.
fn boxes_reappear(boxes: &[parity::RetainedBox<'_>], input: &[u8], written: &[u8]) -> bool {
    let in_written_form = |bx: &parity::RetainedBox<'_>| {
        box_script_is_opaque(bx.received)
            && bx.written.iter().any(|form| {
                contains(written, form) && written_form_is_standalone(input, bx.received, form)
            })
    };
    let reads_ahead_differently = |bx: &parity::RetainedBox<'_>| {
        box_runs_out_alone(bx.received)
            && occurrences(input, bx.received).any(|at| {
                let end = at + bx.received.len();
                !contains(written, &input[at..end + look_ahead_len(input, at, end)])
            })
    };
    let rewritten_reading_ahead = |bx: &parity::RetainedBox<'_>| {
        !contains(written, bx.received)
            && in_written_form(bx)
            && occurrences(input, bx.received).any(|at| script_reads_past_its_size(input, at))
    };
    boxes
        .iter()
        .all(|bx| contains(written, bx.received) || in_written_form(bx))
        && boxes.iter().any(|bx| {
            !bx.in_unevaluated || reads_ahead_differently(bx) || rewritten_reading_ahead(bx)
        })
}

/// How many bytes after `end` the box received at `at..end` in `bytes`
/// reads there: the fewest with which a read of the box no longer runs out
/// of input, or all of them when it always does. A read that does not run
/// out with some bytes after the box reads the same with more of them.
fn look_ahead_len(bytes: &[u8], at: usize, end: usize) -> usize {
    let runs_out = |after: usize| {
        let mut r = VlqReader::new(&bytes[at..end + after])
            .with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        ergo_ser::ergo_box::read_ergo_box(&mut r).is_err_and(|e| is_out_of_input(&e))
    };
    let (mut low, mut high) = (0, bytes.len() - end);
    if runs_out(high) {
        return high;
    }
    while low < high {
        let mid = low + (high - low) / 2;
        if runs_out(mid) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low
}

/// Whether `needle` occurs in `haystack`; an empty needle never does.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

/// The offset of the first occurrence of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    occurrences(haystack, needle).next()
}

/// The offsets of every occurrence of `needle` in `haystack`; none for an
/// empty needle.
fn occurrences<'a>(haystack: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    haystack
        .windows(needle.len().max(1))
        .enumerate()
        .filter(move |(_, w)| !needle.is_empty() && *w == needle)
        .map(|(at, _)| at)
}

/// The retained box in `bytes`, read alone, runs out of input: read in place,
/// its script looked past the box's own bytes.
fn box_runs_out_alone(bytes: &[u8]) -> bool {
    let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    ergo_ser::ergo_box::read_ergo_box(&mut r).is_err_and(|e| is_out_of_input(&e))
}

/// A retained box read in place, as an accepted box (no binding store), to
/// exactly the end of its received bytes.
struct StandaloneBox {
    /// What the standalone box writer (ergo-ser/src/ergo_box/candidate.rs, not
    /// the nested writer that gives a retained box its written forms) writes
    /// for the box: its canonical bytes and its pre-v3 bytes.
    writes: [Option<Vec<u8>>; 2],
    /// Size-delimited trees the read kept unparsed, nested ones included.
    degraded_trees: usize,
    /// Whether the box's own script did not parse.
    script_unparsed: bool,
}

impl StandaloneBox {
    fn writes(&self, form: &[u8]) -> bool {
        self.writes.iter().flatten().any(|write| write == form)
    }
}

/// The box whose `len` received bytes start at `at` in `bytes`, read there.
/// A box whose script reads past the box reads so with the bytes after it;
/// a wrapped script keeps only its own bytes.
fn read_box_in_place(bytes: &[u8], at: usize, len: usize) -> Option<StandaloneBox> {
    let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    r.set_position(at);
    let parsed = ergo_ser::ergo_box::read_accepted_ergo_box(&mut r).ok()?;
    if r.position() != at + len {
        return None;
    }
    let write = |version| {
        let mut w = VlqWriter::new();
        ergo_ser::ergo_box::write_ergo_box_candidate_versioned(&mut w, &parsed.candidate, version)
            .ok()?;
        w.put_bytes(parsed.transaction_id.as_bytes());
        w.put_u16(parsed.index);
        Some(w.result())
    };
    Some(StandaloneBox {
        writes: [write(CURRENT_ACTIVATED_VERSION), write(1)],
        degraded_trees: r.degraded_trees(),
        script_unparsed: tree_is_unparsed(parsed.candidate.ergo_tree()),
    })
}

/// Whether `form`, a retained box's written form, is what the standalone box
/// writer writes for the box read in place where its received bytes appear
/// in `read_from`, the bytes the box was read from.
fn written_form_is_standalone(read_from: &[u8], received: &[u8], form: &[u8]) -> bool {
    occurrences(read_from, received).any(|at| {
        read_box_in_place(read_from, at, received.len()).is_some_and(|read| read.writes(form))
    })
}

/// Whether `form`, a form of the box received as `received` in `read_from`,
/// put back in place of the received bytes there, reads to exactly its own
/// end: the received bytes themselves, or a written form whose own bytes read
/// as the received ones did, with the same bytes after them.
fn form_reads_where_received(read_from: &[u8], received: &[u8], form: &[u8]) -> bool {
    form == received
        || occurrences(read_from, received).any(|at| {
            let spliced = [&read_from[..at], form, &read_from[at + received.len()..]].concat();
            read_box_in_place(&spliced, at, form.len()).is_some()
        })
}

/// Whether `error`, the failure to read `bytes` (written from a value read
/// from `read_from`), is the failure of a retained box that reads past
/// itself:
/// - the box runs out of input when read alone, and read in place where it
///   appears in `bytes` in one of its [`checked_forms`] (verbatim, or in the
///   written form that the standalone box writer gives for it as read from
///   `read_from`) fails with `error`;
/// - that form is sound on its own: put back where the box was received in
///   `read_from`, it reads there to exactly its own end, as the received
///   bytes did. So the failure comes from the bytes the box reads past its
///   end, not from its own;
/// - every other box appears in one of its checked forms, and one that can
///   read no further than its own bytes reads in place in `bytes` to exactly
///   the end of such a form, so a fault the tree or register writer leaves in
///   it still reports a Bug (see [`reads_further_where_received`]).
fn fails_in_box_reading_past_itself(
    boxes: &[parity::RetainedBox<'_>],
    read_from: &[u8],
    bytes: &[u8],
    error: &ReadError,
) -> bool {
    let fails_in_place = |at: usize| {
        let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        r.set_position(at);
        ergo_ser::ergo_box::read_accepted_ergo_box(&mut r)
            .is_err_and(|inner| format!("{inner:?}") == format!("{error:?}"))
    };
    let reads_in_place = |form: &[u8]| {
        occurrences(bytes, form).any(|at| read_box_in_place(bytes, at, form.len()).is_some())
    };
    boxes.iter().enumerate().any(|(failing_at, failing)| {
        box_runs_out_alone(failing.received)
            && checked_forms(failing, read_from, bytes)
                .into_iter()
                .any(|form| {
                    form_reads_where_received(read_from, failing.received, form)
                        && occurrences(bytes, form).any(fails_in_place)
                })
            && boxes.iter().enumerate().all(|(at, bx)| {
                let forms = checked_forms(bx, read_from, bytes);
                !forms.is_empty()
                    && (at == failing_at
                        || reads_further_where_received(bx, read_from)
                        || forms.into_iter().any(reads_in_place))
            })
    })
}

/// The start of the script of the box whose bytes start at `at` in `bytes`,
/// and the end of the byte region its size field declares, as the tree reader
/// takes them (`read_ergo_tree_tracking_template` in
/// ergo-ser/src/ergo_tree/read.rs). `None` for a script without a size field,
/// or with a declared region past the end of `bytes`.
fn sized_script_region(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    let mut r = VlqReader::new(bytes);
    r.set_position(at);
    r.get_u64().ok()?;
    let start = r.position();
    if r.get_u8().ok()? & 0x08 == 0 {
        return None;
    }
    let declared = usize::try_from(r.get_uint_to_i32().ok()?).ok()?;
    let end = r.position().checked_add(declared)?;
    (end <= bytes.len()).then_some((start, end))
}

/// Whether the size-delimited script of the box at `at` in `bytes` reads past
/// its declared size there: read from `bytes` cut at the declared end, the
/// script runs out of input. The read up to the cut is the read in place, so
/// a read in place that fails, fails at or past the declared end.
fn script_reads_past_its_size(bytes: &[u8], at: usize) -> bool {
    let Some((start, end)) = sized_script_region(bytes, at) else {
        return false;
    };
    let mut r =
        VlqReader::new(&bytes[..end]).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    r.set_position(start);
    ergo_ser::ergo_tree::read_ergo_tree(&mut r).is_err_and(|e| is_out_of_input(&e))
}

/// The forms of `bx` that appear in `bytes`: its received bytes, and each
/// written form that the standalone box writer gives for it as read from
/// `read_from`.
fn checked_forms<'b>(
    bx: &parity::RetainedBox<'b>,
    read_from: &[u8],
    bytes: &[u8],
) -> Vec<&'b [u8]> {
    std::iter::once(bx.received)
        .chain(bx.written.iter().copied())
        .filter(|form| {
            contains(bytes, form)
                && (*form == bx.received
                    || written_form_is_standalone(read_from, bx.received, form))
        })
        .collect()
}

/// Whether the script of the retained box `bx` did not parse where the box
/// was received: read in place in `read_from` to exactly the end of its
/// received bytes, its script is kept unparsed.
fn script_unparsed_where_received(bx: &parity::RetainedBox<'_>, read_from: &[u8]) -> bool {
    occurrences(read_from, bx.received).any(|at| {
        read_box_in_place(read_from, at, bx.received.len()).is_some_and(|read| read.script_unparsed)
    })
}

/// Whether a retained box can read further than its own bytes: read in place
/// where it was received in `read_from`, it reads to exactly its end and
/// either runs out of input alone or kept a size-delimited tree unparsed (its
/// script, or a tree nested in it that read past its declared size, the
/// box-field look-ahead). Its read then depends on bytes the writer can
/// change, so in the written bytes it can fail in place with no fault in the
/// writer.
fn reads_further_where_received(bx: &parity::RetainedBox<'_>, read_from: &[u8]) -> bool {
    occurrences(read_from, bx.received).any(|at| {
        read_box_in_place(read_from, at, bx.received.len())
            .is_some_and(|read| read.degraded_trees > 0 || box_runs_out_alone(bx.received))
    })
}

/// Whether `error`, the failure to read `bytes` (written from a value read
/// from `read_from`), is the failure of a retained box whose size-delimited
/// script reads past its declared size in `bytes`:
/// - that box's script did not parse where the box was received
///   ([`script_unparsed_where_received`]), so the writer kept its bytes;
/// - the box appears in `bytes` in one of its [`checked_forms`], and read in
///   place there it fails with exactly `error`, after its script read past
///   its declared size ([`script_reads_past_its_size`]);
/// - every other box appears in one of its checked forms, and one that can
///   read no further than its own bytes ([`reads_further_where_received`])
///   reads in place in `bytes` to exactly the end of that form, so the tree
///   and register writers' output for it reads back.
fn fails_in_script_reading_past_its_size(
    boxes: &[parity::RetainedBox<'_>],
    read_from: &[u8],
    bytes: &[u8],
    error: &ReadError,
) -> bool {
    let fails_in_place = |at: usize| {
        let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        r.set_position(at);
        ergo_ser::ergo_box::read_accepted_ergo_box(&mut r)
            .is_err_and(|inner| format!("{inner:?}") == format!("{error:?}"))
    };
    let reads_in_place = |form: &[u8]| {
        occurrences(bytes, form).any(|at| read_box_in_place(bytes, at, form.len()).is_some())
    };
    boxes.iter().all(|bx| {
        let forms = checked_forms(bx, read_from, bytes);
        !forms.is_empty()
            && (reads_further_where_received(bx, read_from)
                || forms.into_iter().any(reads_in_place))
    }) && boxes.iter().any(|bx| {
        script_unparsed_where_received(bx, read_from)
            && checked_forms(bx, read_from, bytes).into_iter().any(|form| {
                occurrences(bytes, form)
                    .any(|at| script_reads_past_its_size(bytes, at) && fails_in_place(at))
            })
    })
}

/// Whether `error`, the failure to read `bytes` (written from a value read
/// from `read_from`), is the failure of a box held by a retained box, at any
/// depth, whose size-delimited script reads past its declared size in `bytes`.
/// A holder is retained whole, so the box it holds is not among `boxes`:
/// - every retained box appears in one of its [`checked_forms`];
/// - the holder does too, and read in place there it fails with exactly
///   `error`;
/// - inside those bytes, the held box is in one of its own checked forms, its
///   script did not parse where it was received, and read in place it fails
///   with exactly `error` after its script read past its declared size
///   ([`fails_in_held_script`]).
fn fails_in_held_script_reading_past_its_size(
    boxes: &[parity::RetainedBox<'_>],
    read_from: &[u8],
    bytes: &[u8],
    error: &ReadError,
) -> bool {
    boxes
        .iter()
        .all(|bx| !checked_forms(bx, read_from, bytes).is_empty())
        && boxes
            .iter()
            .any(|bx| fails_in_held_script(bx, false, read_from, bytes, 0..bytes.len(), error))
}

/// Whether `bx`, in one of its [`checked_forms`] inside `within` in `bytes`,
/// fails there with `error`, and a box it holds does for the script reason
/// [`fails_in_held_script_reading_past_its_size`] names, or, for a box that is
/// itself `held`, its own script does.
fn fails_in_held_script(
    bx: &parity::RetainedBox<'_>,
    held: bool,
    read_from: &[u8],
    bytes: &[u8],
    within: std::ops::Range<usize>,
    error: &ReadError,
) -> bool {
    let fails_in_place = |at: usize| {
        let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        r.set_position(at);
        ergo_ser::ergo_box::read_accepted_ergo_box(&mut r)
            .is_err_and(|inner| format!("{inner:?}") == format!("{error:?}"))
    };
    let holds_failing = |place: std::ops::Range<usize>| {
        occurrences(read_from, bx.received).any(|at| {
            let mut r =
                VlqReader::new(read_from).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
            r.set_position(at);
            ergo_ser::ergo_box::read_accepted_ergo_box(&mut r).is_ok_and(|holder| {
                holder.retained_boxes().iter().any(|inner| {
                    fails_in_held_script(inner, true, read_from, bytes, place.clone(), error)
                })
            })
        })
    };
    checked_forms(bx, read_from, bytes).into_iter().any(|form| {
        occurrences(bytes, form)
            .map(|at| at..at + form.len())
            .filter(|place| within.start <= place.start && place.end <= within.end)
            .any(|place| {
                fails_in_place(place.start)
                    && ((held
                        && script_unparsed_where_received(bx, read_from)
                        && script_reads_past_its_size(bytes, place.start))
                        || holds_failing(place))
            })
    })
}

/// A box that reads alone and is written as it is read: value 1, the script
/// `sigmaProp(true)`, height 0, no tokens or registers, an all-zero
/// transaction id and index 0.
fn plain_box() -> Vec<u8> {
    let mut bytes = vec![1, 0x10, 1, 1, 1, 0xd1, 0x73, 0, 0, 0, 0];
    bytes.extend([0; 33]);
    bytes
}

/// `bytes` with each retained box, in wire order, replaced by [`plain_box`]
/// where one of the forms `forms_of` gives for it comes next. `None` when a
/// box is in none of them.
fn with_plain_boxes<'b>(
    bytes: &[u8],
    boxes: &[parity::RetainedBox<'b>],
    forms_of: impl Fn(&parity::RetainedBox<'b>) -> Vec<&'b [u8]>,
) -> Option<Vec<u8>> {
    let mut replaced = Vec::with_capacity(bytes.len());
    let mut cursor = 0;
    for bx in boxes {
        let rest = &bytes[cursor..];
        let (at, form) = forms_of(bx)
            .into_iter()
            .filter_map(|form| find(rest, form).map(|at| (at, form)))
            .min_by_key(|&(at, _)| at)?;
        replaced.extend_from_slice(&rest[..at]);
        replaced.extend(plain_box());
        cursor += at + form.len();
    }
    replaced.extend_from_slice(&bytes[cursor..]);
    Some(replaced)
}

/// Whether everything `written` holds outside the retained boxes is right:
/// with every box replaced by one that reads alone and is written as read, in
/// `input` and in `written` alike, the input is written as exactly those bytes,
/// a read consumes all of them, and the input passes [`rw_check`] with no
/// exemption. Each box replaced in `written`
/// is there in one of its [`checked_forms`].
fn round_trips_with_plain_boxes<T>(
    boxes: &[parity::RetainedBox<'_>],
    input: &[u8],
    written: &[u8],
    decode: DecodeRef<'_, T>,
    encode: EncodeRef<'_, T>,
    opaque: OpaqueRef<'_, T>,
) -> bool
where
    T: PartialEq + std::fmt::Debug + ParityNormalize,
{
    let (Some(plain_input), Some(plain_written)) = (
        with_plain_boxes(input, boxes, |bx| vec![bx.received]),
        with_plain_boxes(written, boxes, |bx| checked_forms(bx, input, written)),
    ) else {
        return false;
    };
    let mut reader =
        VlqReader::new(&plain_input).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    let mut plain_reader =
        VlqReader::new(&plain_written).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    let mut writer = VlqWriter::new();
    read_as_node(&decode, &mut reader).is_ok_and(|value| encode(&mut writer, &value).is_ok())
        && writer.result() == plain_written
        && read_as_node(&decode, &mut plain_reader).is_ok()
        && plain_reader.position() == plain_written.len()
        && round_trips_as_input(&plain_input, decode, encode, opaque)
}

/// The error the standalone box writer gives for the box whose `len` bytes
/// start at `at` in `bytes`, read there to exactly their end: the candidate
/// writer's, or the refusal of an output index of 32768 or more, which
/// sigma-state gives for a box value and the standalone writer does not
/// (`box_index_writable` in ergo-ser/src/sigma_value/boxed.rs).
fn standalone_write_error(bytes: &[u8], at: usize, len: usize) -> Option<WriteError> {
    let mut r = VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    r.set_position(at);
    let parsed = ergo_ser::ergo_box::read_accepted_ergo_box(&mut r).ok()?;
    if r.position() != at + len {
        return None;
    }
    let mut w = VlqWriter::new();
    ergo_ser::ergo_box::write_ergo_box_candidate_versioned(
        &mut w,
        &parsed.candidate,
        CURRENT_ACTIVATED_VERSION,
    )
    .err()
    .or_else(|| {
        let index = parsed.index as i16;
        (index < 0).then(|| {
            WriteError::InvalidData(format!("Value {index} is out of unsigned short range"))
        })
    })
}

/// Whether `error`, the failure to write a value read from `bytes`, is the
/// failure of the standalone box writer on one of its retained boxes `boxes`
/// whose size-delimited tree stayed unparsed where the box was read before
/// and parses now. Paired in wire order with the boxes `previous` of the value
/// written into `bytes` (read from `read_from`), that box's bytes are a
/// written form the standalone box writer gives for the previous box; read in
/// place where received in `read_from`, the previous box kept more
/// size-delimited trees unparsed than the box keeps, read in place in
/// `bytes`; and the standalone box writer fails on the box with exactly
/// `error`.
fn box_write_fails_after_lookahead(
    previous: &[parity::RetainedBox<'_>],
    read_from: &[u8],
    boxes: &[parity::RetainedBox<'_>],
    bytes: &[u8],
    error: &WriteError,
) -> bool {
    previous.len() == boxes.len()
        && previous.iter().zip(boxes).any(|(prev, bx)| {
            let kept_before = occurrences(read_from, prev.received)
                .filter_map(|at| read_box_in_place(read_from, at, prev.received.len()))
                .map(|read| read.degraded_trees)
                .max()
                .unwrap_or(0);
            prev.written.contains(&bx.received)
                && written_form_is_standalone(read_from, prev.received, bx.received)
                && occurrences(bytes, bx.received).any(|at| {
                    read_box_in_place(bytes, at, bx.received.len())
                        .is_some_and(|read| read.degraded_trees < kept_before)
                        && standalone_write_error(bytes, at, bx.received.len())
                            .is_some_and(|e| format!("{e:?}") == format!("{error:?}"))
                })
        })
}

/// A box put back by [`splice_received_boxes`]: where its received bytes
/// start in the spliced bytes, those bytes, and the written form they
/// replaced.
struct PutBack<'b> {
    at: usize,
    received: &'b [u8],
    form: &'b [u8],
}

/// `written` with each retained box, in wire order, put back as its received
/// bytes where the writer emitted one of its written forms, and the boxes so
/// put back. A box found verbatim stays. `None` when there is no box, or a box
/// appears in neither form after the previous one.
fn splice_received_boxes<'b>(
    written: &[u8],
    boxes: &[parity::RetainedBox<'b>],
) -> Option<(Vec<u8>, Vec<PutBack<'b>>)> {
    if boxes.is_empty() {
        return None;
    }
    let mut spliced = Vec::with_capacity(written.len());
    let mut put_back = Vec::new();
    let mut cursor = 0;
    for bx in boxes {
        let rest = &written[cursor..];
        // The earliest form wins; on a tie the received bytes (no change).
        let (at, form) = std::iter::once(bx.received)
            .chain(bx.written.iter().copied())
            .filter_map(|form| find(rest, form).map(|at| (at, form)))
            .min_by_key(|&(at, _)| at)?;
        spliced.extend_from_slice(&rest[..at]);
        if form != bx.received {
            put_back.push(PutBack {
                at: spliced.len(),
                received: bx.received,
                form,
            });
        }
        spliced.extend_from_slice(bx.received);
        cursor += at + form.len();
    }
    spliced.extend_from_slice(&written[cursor..]);
    Some((spliced, put_back))
}

/// Whether `written`, the bytes written for `value`, reads back once every
/// retained box the writer emitted in a written form gets its received bytes
/// back (see [`splice_received_boxes`]). Each box put back, read in place in
/// the spliced bytes, must end where its received bytes end, its written form
/// must be what the standalone box writer writes for it, and at least one of
/// them must keep a size-delimited tree unparsed. The spliced bytes must pass
/// the same checks as any written bytes in [`rw_check`], with each box
/// compared in its written form ([`parity::with_written_boxes`]): they decode,
/// the read consumes all of them and is the value written before it, and
/// writing it gives the same bytes again. Below tree v3 a write that strips a
/// cast changes the bytes once more instead; each such pass is spliced and
/// checked the same way, as the strip loop does, to a byte fixed point.
fn reads_back_with_received_boxes<T, D, E>(
    value: &T,
    written: &[u8],
    decode: &D,
    encode: &E,
) -> bool
where
    T: PartialEq + ParityNormalize,
    D: Fn(&mut VlqReader) -> Result<T, ReadError>,
    E: Fn(&mut VlqWriter, &T) -> Result<(), WriteError>,
{
    let mut previous: Option<T> = None;
    let mut written = written.to_vec();
    for _ in 0..=MAX_UPCAST_STRIP_ROUNDS {
        let value = previous.as_ref().unwrap_or(value);
        let boxes = value.retained_boxes();
        let Some((spliced, put_back)) = splice_received_boxes(&written, &boxes) else {
            return false;
        };
        let mut looked_ahead = false;
        for bx in put_back {
            let Some(read) = read_box_in_place(&spliced, bx.at, bx.received.len())
                .filter(|read| read.writes(bx.form))
            else {
                return false;
            };
            looked_ahead |= read.degraded_trees > 0;
        }
        if !looked_ahead {
            return false;
        }
        let mut reader =
            VlqReader::new(&spliced).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        let Ok(read) = read_as_node(decode, &mut reader) else {
            return false;
        };
        let mut writer = VlqWriter::new();
        if reader.position() != spliced.len()
            || value.parity_normalized(true)
                != parity::with_written_boxes(|| read.parity_normalized(false))
            || encode(&mut writer, &read).is_err()
        {
            return false;
        }
        let rewritten = writer.result();
        if rewritten == written {
            return true;
        }
        // New bytes need a pending strip, or a read the model changed (the
        // same condition as in the strip loop).
        if !read.has_pending_upcast_strip() && read == *value {
            return false;
        }
        written = rewritten;
        previous = Some(read);
    }
    false
}

/// Whether `value`, read from `input` and written as `written`, reads back
/// as itself when each all-constant `Coll[Boolean]` operand of a comparison
/// is written in the generic `0x83` form instead of packed: `input` read and
/// written so gives bytes that read to their last byte as `value` and write
/// exactly `written` again. Then the packed first operands, which a read
/// takes as packed pairs of Booleans, are the only reason `written` does not
/// read back. The input is read again in that mode because a box keeps the
/// bytes of its registers as written when it was read. A candidate keeps the
/// bytes of its script as received too, here the generic ones, and a retained
/// box all of its bytes, so both are compared as written
/// ([`parity::with_written_boxes`]), where the operands are packed again.
fn reads_back_with_generic_operands<T, D, E>(
    input: &[u8],
    value: &T,
    written: &[u8],
    decode: &D,
    encode: &E,
) -> bool
where
    T: PartialEq + ParityNormalize,
    D: Fn(&mut VlqReader) -> Result<T, ReadError>,
    E: Fn(&mut VlqWriter, &T) -> Result<(), WriteError>,
{
    let Some(generic) = ergo_ser::opcode::with_generic_relation2_operands(|| {
        let mut reader =
            VlqReader::new(input).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        let read = read_as_node(decode, &mut reader).ok()?;
        let mut writer = VlqWriter::new();
        encode(&mut writer, &read).ok()?;
        Some(writer.result())
    }) else {
        return false;
    };
    if generic == written {
        return false;
    }
    let mut reader =
        VlqReader::new(&generic).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
    let Ok(read) = read_as_node(decode, &mut reader) else {
        return false;
    };
    let mut rewritten = VlqWriter::new();
    reader.position() == generic.len()
        && value.parity_normalized(true)
            == parity::with_written_boxes(|| read.parity_normalized(false))
        && encode(&mut rewritten, &read).is_ok()
        && rewritten.result() == written
}

/// A constant read on its own, as Scala's `ConstantSerializer` reads one from a
/// fresh reader. That reader's `valDefTypeStore` starts empty, so a `ValUse`
/// with no definition in a nested box's script is rejected. `read_constant`
/// leaves binding tracking to its caller, like every value read inside a
/// container; the containers that start a fresh reader (transaction, box,
/// tree, `Deserialize*` payloads) all start it.
fn read_constant_fresh(
    r: &mut VlqReader,
) -> Result<
    (
        ergo_ser::sigma_type::SigmaType,
        ergo_ser::sigma_value::SigmaValue,
    ),
    ReadError,
> {
    if r.position() == 0 && r.nesting_depth_base() == 0 {
        r.track_val_bindings();
    }
    ergo_ser::sigma_value::read_constant(r)
}

fn box_candidate_is_unparsed(c: &ergo_ser::ergo_box::ErgoBoxCandidate) -> bool {
    tree_is_unparsed(c.ergo_tree())
}

fn box_is_unparsed(b: &ergo_ser::ergo_box::ErgoBox) -> bool {
    box_candidate_is_unparsed(&b.candidate)
}

fn tx_has_unparsed(tx: &ergo_ser::transaction::Transaction) -> bool {
    tx.output_candidates.iter().any(box_candidate_is_unparsed)
}

fn unsigned_tx_has_unparsed(tx: &ergo_ser::transaction::UnsignedTransaction) -> bool {
    tx.output_candidates.iter().any(box_candidate_is_unparsed)
}

fn block_txs_have_unparsed(bt: &ergo_ser::block_transactions::BlockTransactions) -> bool {
    bt.transactions.iter().any(tx_has_unparsed)
}

macro_rules! rw {
    ($name:literal, $decode:path, $encode:path) => {
        Surface {
            name: $name,
            run: Box::new(|b| rw_check(b, $decode, $encode, |_| false)),
        }
    };
    ($name:literal, $decode:path, $encode:path, soft_fork = $pred:expr) => {
        Surface {
            name: $name,
            run: Box::new(|b| rw_check(b, $decode, $encode, $pred)),
        }
    };
}

/// Names of all phase-1 surfaces (for validating a `--surface` argument).
pub fn names() -> Vec<&'static str> {
    registry(None).into_iter().map(|s| s.name).collect()
}

/// `read_ergo_tree` is deliberately lenient; the consensus box-script readers
/// apply these gates after it (`ergo_ser::ergo_tree::gates`). A standalone tree
/// surface must apply them too, or it fuzzes trees no consensus path accepts
/// (a sizeless or above-activation version) against a reference that rejects
/// them.
fn read_ergo_tree_gated(r: &mut VlqReader) -> Result<ergo_ser::ergo_tree::ErgoTree, ReadError> {
    use ergo_ser::ergo_tree as t;
    let tree = t::read_ergo_tree(r)?;
    t::check_tree_version_supported(
        &tree,
        r.activated_script_version()
            .unwrap_or(t::DEFAULT_ACTIVATED_SCRIPT_VERSION),
    )?;
    t::check_header_size_bit(&tree)?;
    t::check_resolvable_methods(&tree)?;
    t::check_sigma_prop_root(&tree)?;
    Ok(tree)
}

/// Build the surface registry. Optionally filter to a single surface by name.
pub fn registry(only: Option<&str>) -> Vec<Surface> {
    use ergo_ser::{
        ad_proofs, autolykos, batch_merkle_proof, block_transactions, difficulty, ergo_box,
        ergo_tree, extension, header, input, popow_header, popow_proof, register, sigma_type,
        token, transaction,
    };

    let all: Vec<Surface> = vec![
        // ----- read + write fixed point -----
        rw!("sigma_type", sigma_type::read_type, sigma_type::write_type),
        rw!("constant", read_constant_fresh, write_constant_pair),
        rw!(
            "ergo_tree",
            read_ergo_tree_gated,
            ergo_tree::write_ergo_tree,
            soft_fork = tree_is_unparsed
        ),
        // Eval-rich ErgoTree bodies (the `sigma_expr` generator) are ErgoTree
        // wire bytes, so hermetically they run the SAME read/write fixed-point
        // invariant as `ergo_tree`. The consensus-complete differential for them
        // is the JVM `reduce` oracle surface; this hermetic entry just proves the
        // generator emits no-panic, byte-stable trees.
        rw!(
            "sigma_expr",
            read_ergo_tree_gated,
            ergo_tree::write_ergo_tree,
            soft_fork = tree_is_unparsed
        ),
        rw!(
            "ergo_box_candidate",
            ergo_box::read_ergo_box_candidate,
            ergo_box::write_ergo_box_candidate,
            soft_fork = box_candidate_is_unparsed
        ),
        rw!(
            "ergo_box",
            ergo_box::read_ergo_box,
            ergo_box::write_ergo_box,
            soft_fork = box_is_unparsed
        ),
        rw!(
            "transaction",
            transaction::read_transaction,
            transaction::write_transaction,
            soft_fork = tx_has_unparsed
        ),
        rw!(
            "unsigned_transaction",
            transaction::read_unsigned_transaction,
            transaction::write_unsigned_transaction,
            soft_fork = unsigned_tx_has_unparsed
        ),
        // Block / header sections.
        rw!("header", header::read_header, header::write_header),
        rw!(
            "block_transactions",
            block_transactions::read_block_transactions,
            block_transactions::write_block_transactions,
            soft_fork = block_txs_have_unparsed
        ),
        rw!(
            "extension",
            extension::read_extension,
            extension::write_extension
        ),
        rw!(
            "popow_header",
            popow_header::read_popow_header,
            popow_header::write_popow_header
        ),
        rw!(
            "nipopow_proof",
            popow_proof::read_nipopow_proof,
            popow_proof::write_nipopow_proof
        ),
        // Input / proof / register sub-structures.
        rw!("input", input::read_input, input::write_input),
        rw!(
            "unsigned_input",
            input::read_unsigned_input,
            input::write_unsigned_input
        ),
        rw!(
            "context_extension",
            input::read_context_extension,
            input::write_context_extension
        ),
        rw!(
            "spending_proof",
            input::read_spending_proof,
            input::write_spending_proof
        ),
        rw!(
            "register",
            register::read_registers,
            register::write_registers
        ),
        // Adapter surfaces: the writer returns `()` (infallible) or the
        // reader takes a version, so they don't fit the `rw!` path macro.
        Surface {
            name: "ad_proofs",
            run: Box::new(|b| {
                rw_check(
                    b,
                    ad_proofs::read_ad_proofs,
                    |w, v| {
                        ad_proofs::write_ad_proofs(w, v);
                        Ok(())
                    },
                    |_| false,
                )
            }),
        },
        Surface {
            name: "token",
            run: Box::new(|b| {
                rw_check(
                    b,
                    token::read_token,
                    |w, v| {
                        token::write_token(w, v);
                        Ok(())
                    },
                    |_| false,
                )
            }),
        },
        Surface {
            name: "nbits_difficulty",
            run: Box::new(|b| {
                rw_check(
                    b,
                    difficulty::read_nbits,
                    |w, v| {
                        difficulty::write_nbits(w, *v);
                        Ok(())
                    },
                    |_| false,
                )
            }),
        },
        Surface {
            name: "autolykos_v1",
            run: Box::new(|b| {
                rw_check(
                    b,
                    |r| autolykos::read_solution(r, 1),
                    autolykos::write_solution,
                    |_| false,
                )
            }),
        },
        Surface {
            name: "autolykos_v2",
            run: Box::new(|b| {
                rw_check(
                    b,
                    |r| autolykos::read_solution(r, 2),
                    autolykos::write_solution,
                    |_| false,
                )
            }),
        },
        // ----- `ctx_expr`: contextExtension · ergoBoxCandidate frame -----
        // The wire form behind the `reduce_ctx` oracle surface. Both halves are
        // self-delimiting, so one reader consumes them in sequence; hermetically
        // the pair must reach the same read/write fixed point the two codecs
        // reach individually. A frame whose extension parses but whose box does
        // not (or vice versa) is a plain Rejected, not a Bug.
        Surface {
            name: "ctx_expr",
            run: Box::new(|b| {
                rw_check(
                    b,
                    |r| {
                        let ext = ergo_ser::input::read_context_extension(r)?;
                        let candidate = ergo_ser::ergo_box::read_ergo_box_candidate(r)?;
                        Ok((ext, candidate))
                    },
                    |w, (ext, candidate)| {
                        ergo_ser::input::write_context_extension(w, ext)?;
                        ergo_ser::ergo_box::write_ergo_box_candidate(w, candidate)
                    },
                    |(_, candidate)| box_candidate_is_unparsed(candidate),
                )
            }),
        },
        Surface {
            name: "verify",
            run: Box::new(|b| {
                let (verdict, _) = crate::oracle::verify_verdict(b);
                match verdict {
                    crate::oracle::Verdict::Accept(record)
                        if serde_json::from_str::<serde_json::Value>(&record)
                            .is_ok_and(|r| r["verdict"] == "Accept") =>
                    {
                        Outcome::Accepted
                    }
                    _ => Outcome::Rejected,
                }
            }),
        },
        // ----- read-only no-panic -----
        // `deserialize_batch_merkle_proof` takes the whole byte slice (and a
        // `WriteError`-typed result), so it can't go through `ro_check`/`rw!`;
        // a panic on malformed bytes is caught by the runner and reported.
        Surface {
            name: "batch_merkle_proof",
            run: Box::new(
                |b| match batch_merkle_proof::deserialize_batch_merkle_proof(b) {
                    Ok(_) => Outcome::Accepted,
                    Err(_) => Outcome::Rejected,
                },
            ),
        },
        // ----- `validate`: stateless transaction structural check -----
        // Hermetic check: parse the transaction bytes and run the stateless
        // structural rules (Scala `ErgoTransaction.statelessValidity`).
        // No UTXO set or chain state needed. Accepted / rejected only; no
        // write fixed-point (the surface has no independent canonical form).
        Surface {
            name: "validate",
            run: Box::new(|b| {
                use ergo_validation::tx::structural::validate_structural;
                let mut r = VlqReader::new(b);
                let tx = match ergo_ser::transaction::read_transaction(&mut r) {
                    Ok(t) => t,
                    Err(_) => return Outcome::Rejected,
                };
                let params = ergo_validation::context::ProtocolParams::mainnet_default();
                match validate_structural(&tx, &params) {
                    Ok(()) => Outcome::Accepted,
                    Err(_) => Outcome::Rejected,
                }
            }),
        },
        // ----- `verify_avl`: AVL+ batch-proof verification -----
        //
        // Hermetic check that exercises the `AvlVerifier` panic guard:
        //   CLEAN HEAD  — `AvlVerifier::guarded` catches an op-time panic from
        //                 the upstream crate and returns `Err(())` → `Rejected`.
        //   PATCHED HEAD — the guard is removed; the panic escapes the surface
        //                 run fn; `run_one`'s `catch_unwind` catches it →
        //                 `Outcome::Bug("PANIC: …")`.
        //
        // This surface is the canonical re-injection detection channel for
        // a regression of that guard.
        Surface {
            name: "verify_avl",
            run: Box::new(|b| {
                let frame = match AvlFrame::decode(b) {
                    Ok(f) => f,
                    Err(_) => return Outcome::Rejected,
                };
                let mut verifier = match ergo_sigma::avl::AvlVerifier::new(
                    &frame.starting_digest,
                    &frame.proof,
                    frame.key_len as usize,
                    frame.value_len_opt.map(|n| n as usize),
                    None,
                    None,
                ) {
                    Ok(v) => v,
                    Err(_) => return Outcome::Rejected,
                };
                for op in &frame.ops {
                    let r = match op {
                        AvlOp::Lookup { key } => verifier.lookup(key).map(|_| ()),
                        AvlOp::Insert { key, value } => verifier.insert(key, value).map(|_| ()),
                        AvlOp::Update { key, value } => verifier.update(key, value).map(|_| ()),
                        AvlOp::Remove { key } => verifier.remove(key),
                    };
                    if r.is_err() {
                        return Outcome::Rejected;
                    }
                }
                match verifier.digest() {
                    Some(_) => Outcome::Accepted,
                    None => Outcome::Rejected,
                }
            }),
        },
    ];

    match only {
        Some(name) => all.into_iter().filter(|s| s.name == name).collect(),
        None => all,
    }
}

/// Adapter so `read_constant`'s `(SigmaType, SigmaValue)` tuple fits the
/// `encode(&mut w, &T)` shape used by [`rw_check`].
fn write_constant_pair(
    w: &mut VlqWriter,
    pair: &(
        ergo_ser::sigma_type::SigmaType,
        ergo_ser::sigma_value::SigmaValue,
    ),
) -> Result<(), WriteError> {
    ergo_ser::sigma_value::write_constant(w, &pair.0, &pair.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- helpers -----

    const ERGO_TREE_CRASH: &str = "1014040004000e208c27dd9d8a35aac1e3167d58858c0a8b4059b277da790552e37eba22df9b903504000400040204020101040205a0c21e040204080500040c040204a0c21e0402050a05c8010402d806d601b2a5731014040004000e208c27dd9d8a35aac1e3167d58858c0a8b4059b277da790552e37eba22df9b903504007e0400040204020101";
    const SIGMA_EXPR_CRASH: &str = "1014040004000e208c27dd9d8a35aac1e3167d58858c0a8b4059b277da790552e37eba22df9b903504000400040204020101040205a0c21e040204080500040c040204a0c21e0402050a05c8010402d806d601b2a5730000d602b5db6501fed9010263ed93e4c67202050ec5a7938cb2db63087202730100017302d603b17202d604e4c6b272027303000605d605d90105049590720573047204e4c6b272029972057305000605d606b07202860273067307d901063c400163d803d6088c720601d6098c720801d60a8c72060286029a72097308ededed8c72080293c2b2a5720900d0cde4c6720a040792c1b2a5720900730992da720501997209730ae4c6720a0605ea02d1ededededededed93cbc27201e4c6a7060e927203730b93db63000e087201db6308a793e4c6720104059db07202730cd9010741639a8c720701e47e05c672068c020772030593e4c6722105049ae4c6a70504730d92c1720199c1a77e9c9a7203730e730f058c72060292da720501998c72060173109972049d9c720473117312b2ad7202d9010763cde4c672070407e4c6b2a5731300040400";
    const CONSTANT_CRASH: &str = "68ffffffffffffff000000000000000000000000000000000c0000000000000000000000000000454501000000aeaeae000000000000000000000000000000000000000000000000aeaeaeffffffffffffffffffffffffffffffffffffffffff490c312300000017000000000000000000000000ffffffffffffffaeaeae000000000000000000000000000000000000000c0000000000000000000000000000454501000000000000000000000000aeaeae000000000000000000000000000000000000000000000000aeaeaeffffffffffffffffffffffffffff";
    const ERGO_BOX_CANDIDATE_CRASH: &str = "0108018c81000108ff07000000ffff0075ff041000004c04ff00fbffffff2aff000000000000000000000000000000000000000000000000000000000000000000000000005b0000000000000000000000000000000000000000000000000000ff0001041000004c";

    // A trivial codec: decode one byte; the encoders below vary so we can test
    // that rw_check distinguishes a fixed point from a non-fixed point.
    fn decode_u8(r: &mut VlqReader) -> Result<u8, ReadError> {
        r.get_u8()
    }
    fn encode_identity(w: &mut VlqWriter, v: &u8) -> Result<(), WriteError> {
        w.put_u8(*v);
        Ok(())
    }
    fn encode_drifting(w: &mut VlqWriter, v: &u8) -> Result<(), WriteError> {
        // re-encodes to a different byte every round -> never a fixed point
        w.put_u8(v.wrapping_add(1));
        Ok(())
    }

    // Synthetic codecs reach a byte fixed point while changing structure.
    // Thus these tests exercise structural comparison, not just b1 != b2.
    fn structural_outcome<T: Clone + PartialEq + std::fmt::Debug + ParityNormalize>(
        before: T,
        after: T,
    ) -> Outcome {
        rw_check(
            &[0],
            |r| {
                Ok(if r.get_u8()? == 0 {
                    before.clone()
                } else {
                    after.clone()
                })
            },
            |w, _| {
                w.put_u8(1);
                Ok(())
            },
            |_| false,
        )
    }

    fn cast_tree(version: u8, opcode: u8) -> ergo_ser::ergo_tree::ErgoTree {
        use ergo_ser::{
            opcode::{Expr, IrNode, Payload},
            sigma_type::SigmaType,
            sigma_value::SigmaValue,
        };
        ergo_ser::ergo_tree::ErgoTree {
            version,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            body: Expr::Op(IrNode {
                opcode,
                payload: Payload::NumericCast {
                    input: Box::new(Expr::Const {
                        tpe: SigmaType::SInt,
                        val: SigmaValue::Int(1),
                    }),
                    tpe: SigmaType::SLong,
                },
            }),
        }
    }

    fn strip_cast(tree: &ergo_ser::ergo_tree::ErgoTree) -> ergo_ser::ergo_tree::ErgoTree {
        let mut after = tree.clone();
        if let ergo_ser::opcode::Expr::Op(ergo_ser::opcode::IrNode {
            payload: ergo_ser::opcode::Payload::NumericCast { input, .. },
            ..
        }) = &tree.body
        {
            after.body = *input.clone();
        } else {
            panic!("expected cast");
        }
        after
    }

    fn cast_chain(version: u8, opcode: u8, levels: usize) -> ergo_ser::ergo_tree::ErgoTree {
        let mut tree = cast_tree(version, opcode);
        for _ in 1..levels {
            let mut outer = cast_tree(version, opcode);
            let ergo_ser::opcode::Expr::Op(ergo_ser::opcode::IrNode {
                payload: ergo_ser::opcode::Payload::NumericCast { input, .. },
                ..
            }) = &mut outer.body
            else {
                unreachable!()
            };
            **input = tree.body;
            tree = outer;
        }
        tree
    }

    // Every encode changes the byte, independently of the synthetic AST. The
    // decode count makes both accidental early acceptance and endless loops fail.
    fn drifting_tree_outcome(
        tree_at: impl Fn(usize) -> ergo_ser::ergo_tree::ErgoTree,
    ) -> (Outcome, usize) {
        let encodes = std::cell::Cell::new(0usize);
        let decodes = std::cell::Cell::new(0usize);
        let outcome = rw_check(
            &[0],
            |_| {
                let round = decodes.get();
                decodes.set(round + 1);
                assert!(round <= MAX_UPCAST_STRIP_ROUNDS + 1);
                Ok(tree_at(round))
            },
            |w, _| {
                let round = encodes.get() + 1;
                encodes.set(round);
                assert!(round <= MAX_UPCAST_STRIP_ROUNDS + 2);
                w.put_u8(round as u8);
                Ok(())
            },
            |_| false,
        );
        (outcome, encodes.get())
    }

    // ----- round-trips -----

    #[test]
    fn rw_check_byte_drift_bug() {
        assert!(matches!(
            rw_check(&[5], decode_u8, encode_drifting, |_| false),
            Outcome::Bug(_)
        ));
    }

    // ----- happy path -----

    #[test]
    fn rw_check_fixed_point_accepted() {
        assert_eq!(
            rw_check(&[5], decode_u8, encode_identity, |_| false),
            Outcome::Accepted
        );
    }

    // ----- error paths -----

    #[test]
    fn rw_check_empty_rejected() {
        assert_eq!(
            rw_check(&[], decode_u8, encode_identity, |_| false),
            Outcome::Rejected
        );
    }

    #[test]
    fn a_packed_first_relation2_operand_is_not_a_writer_fault() {
        // `Coll(true, true) == Coll(true, false)`: both operands are written
        // as `0x85`, and the first reads back as a packed pair, in sigma-state
        // too (relation2_coll_boolean_operand.tsv).
        let run = |surface: &str, input: &str| {
            (registry(Some(surface))[0].run)(&hex::decode(input).unwrap())
        };
        assert_eq!(
            run("ergo_tree", "00d1938302017f7f8302017f80"),
            Outcome::WriteRejected
        );
        let register = "010008d30000018602938302017f7f8302017f800400";
        assert_eq!(run("ergo_box_candidate", register), Outcome::WriteRejected);
        // Packed in the second operand only, the bytes read back.
        assert_eq!(
            run("ergo_tree", "00d1938302017f91a3040a8302017f80"),
            Outcome::Accepted
        );
    }

    /// The packed first operand is exempt only when it is the only change:
    /// a writer that also changes another byte of the same tree, packed or
    /// not, still reports a Bug.
    #[test]
    fn a_packed_first_relation2_operand_does_not_hide_another_fault() {
        let input = hex::decode("00d1938302017f7f8302017f80").unwrap();
        let read = |r: &mut VlqReader| read_ergo_tree_gated(r);
        let write = |w: &mut VlqWriter, tree: &ergo_ser::ergo_tree::ErgoTree| {
            ergo_ser::ergo_tree::write_ergo_tree(w, tree)
        };
        assert_eq!(
            rw_check(&input, read, write, |_| false),
            Outcome::WriteRejected
        );
        // The last byte, in the second operand, written wrong.
        let faulty = |w: &mut VlqWriter, tree: &ergo_ser::ergo_tree::ErgoTree| {
            let mut bytes = VlqWriter::new();
            ergo_ser::ergo_tree::write_ergo_tree(&mut bytes, tree)?;
            let mut bytes = bytes.result();
            *bytes.last_mut().unwrap() ^= 0x01;
            w.put_bytes(&bytes);
            Ok(())
        };
        assert!(matches!(
            rw_check(&input, read, faulty, |_| false),
            Outcome::Bug(_)
        ));
    }

    #[test]
    fn rw_check_opaque_redecode_failure_write_rejected() {
        fn decode_ok(r: &mut VlqReader) -> Result<u8, ReadError> {
            r.get_u8()
        }
        fn encode_empty(_w: &mut VlqWriter, _v: &u8) -> Result<(), WriteError> {
            Ok(()) // emits nothing → re-decode UnexpectedEnd
        }
        assert_eq!(
            rw_check(&[5], decode_ok, encode_empty, |_| true),
            Outcome::WriteRejected
        );
        assert!(matches!(
            rw_check(&[5], decode_ok, encode_empty, |_| false),
            Outcome::Bug(_)
        ));
    }

    /// The Bug #19 reshape can also re-decode successfully: the canonical
    /// rewrite hands the size-delimited body new lookahead bytes, and the
    /// soft-fork wrap becomes a structural parse. Only that wrap→structural
    /// flip is exempt; a change that keeps or gains opacity is still a Bug.
    #[test]
    fn rw_check_opaque_to_structural_flip_write_rejected() {
        fn decode(r: &mut VlqReader) -> Result<u8, ReadError> {
            r.get_u8()
        }
        fn encode_next(w: &mut VlqWriter, v: &u8) -> Result<(), WriteError> {
            w.put_u8(v + 1);
            Ok(())
        }
        assert_eq!(
            rw_check(&[5], decode, encode_next, |v| *v == 5),
            Outcome::WriteRejected
        );
        for opaque in [|_: &u8| true, |_: &u8| false, |v: &u8| *v == 6] {
            assert!(matches!(
                rw_check(&[5], decode, encode_next, opaque),
                Outcome::Bug(_)
            ));
        }
    }

    /// Nightly 2026-09-29 (main `bd9c1172`): a v3 sized tree declares a
    /// 0-byte body, and its lookahead into an overlong creation height wraps
    /// as rule 1002. sigma-state 6.0.2 accepts the input (43 bytes, tree
    /// `Unparsed(eb00)`) and re-serializes it to the same bytes we write.
    #[test]
    fn nightly_20260929_box_candidate_reshape_write_rejected() {
        let bytes = hex::decode(
            "00eb00e4daff81000100000000000000002e01000006b7b72e000000000000000001fd261000000000000000f0f0",
        )
        .unwrap();
        assert_eq!(
            (registry(Some("ergo_box_candidate"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
    }

    /// 6.0.7 rejects this old compact-type seed at its independent type bound.
    /// JVM evidence: test-vectors/scala/deserialization_607.json.
    #[test]
    fn compact_nested_coll_type_depth_rejects_on_607() {
        let bytes = hex::decode(
            "2800d1c6ff181818181818181850505050505050505050505050505050505050505050505050505050505050505050505050505050505050501818181818181818181818181818181818181818181818181c01000004000000000fff",
        )
        .unwrap();
        assert_eq!(
            (registry(Some("sigma_expr"))[0].run)(&bytes),
            Outcome::Rejected
        );
    }

    /// JVM 6.0.7 accepts compressed recursion at depth 8 and writes a
    /// descriptor whose expanded calls fail the same limit on the next read.
    #[test]
    fn compact_type_expansion_is_write_rejected_only_for_the_exact_type_bound() {
        let bytes = hex::decode(format!("{}0e", "18".repeat(8))).unwrap();
        assert_eq!(
            (registry(Some("sigma_type"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
        let mut r = VlqReader::new(&bytes);
        let t = ergo_ser::sigma_type::read_type(&mut r).unwrap();
        assert!(t.has_type_depth_expansion());
        let mut shallow = VlqReader::new(&[0x1a]);
        assert!(!ergo_ser::sigma_type::read_type(&mut shallow)
            .unwrap()
            .has_type_depth_expansion());
        for value_depth in [true, false] {
            let calls = std::cell::Cell::new(0);
            let outcome = rw_check(
                &bytes,
                |reader| {
                    calls.set(calls.get() + 1);
                    if calls.get() > 1 {
                        return Err(if value_depth {
                            ReadError::DepthLimitExceeded { max: 110 }
                        } else {
                            ReadError::UnexpectedEnd { pos: 0, needed: 1 }
                        });
                    }
                    ergo_ser::sigma_type::read_type(reader)
                },
                ergo_ser::sigma_type::write_type,
                |_| false,
            );
            assert!(
                matches!(outcome, Outcome::Bug(_)),
                "unrelated error was exempted: {outcome:?}"
            );
        }
    }

    #[test]
    fn canonical_methodcall_wire_forms_have_no_hermetic_codec_bug() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../test-vectors/santa/wire/v6/authored/Box.methodcall_canonicalization.json"
        ))
        .unwrap();
        for entry in fixture["entries"].as_array().unwrap() {
            let surface = match entry["kind"].as_str().unwrap() {
                "Box" => "ergo_box",
                "Transaction" => "transaction",
                "Constant" => "constant",
                "ErgoTree" => "ergo_tree",
                _ => unreachable!(),
            };
            let bytes = hex::decode(entry["bytes_hex"].as_str().unwrap()).unwrap();
            let outcome = (registry(Some(surface))[0].run)(&bytes);
            assert!(
                !matches!(outcome, Outcome::Bug(_)),
                "{}: {outcome:?}",
                entry["name"]
            );
        }
    }

    /// Local cargo-fuzz finds (2026-09-29). Each hides a nested tree whose
    /// verdict depends on lookahead past a retained box, so a canonical
    /// rewrite after the box flipped the re-decode. sigma-state 6.0.2 rejects
    /// all three at activated version 3: the constant for a tree version above
    /// activation, the two trees for rule 1012 (a sizeless version above 0).
    #[test]
    fn local_fuzz_20260929_rejected_under_consensus_context() {
        for (surface, hex) in [
            ("constant", "4d4d4d4d4f4d6300f83c4d4d4d6300f83c3c0e0e0e0e0e0e0e0e0e0e0e5454571f4d4d4d4d4d6300f84d4d4d630e0e4d00000e2500000e0e0e000045450100d40000600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000f94d4d4d4d4d4d4d4d4d4d4d4dff"),
            ("ergo_tree", "4463f7049b6d7e68686868686868686868030193a3686868686868686868686868686868680000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006868686868686868686868686868686868686868686868686868686868686868686868680303030303030303030303030303030303001000000303030303030303030303030303030303030000006868686868ab48484848333333333333330348484848484800ffffffffffffff4900000000000031f81798ea02d192a39a8cc7a701730073761001020402d19683030193a38cc7a5738303016868686868686868686868686868686868686868686868686868686868686803030393a358a57300000007fffffffd2e070200000000b2a57383030193a38cc7b2a573000705040004000e36104204a00b08cd0279be66ce28d959f2815b101010101010101010101010101010101003036810"),
            ("sigma_expr", "474949494949494949494963494949494949494949494949494949494949494949494949634949494949494949634949494949494949494949490d0d720e01000000000000000000000100000500000000000000fc0000000000000000000000e1e1e1e1e1e1e1010504010303030ed60f95720d0b730000000000001000000000000000000000007208d70b10b25e8472"),
        ] {
            let bytes = hex::decode(hex).unwrap();
            assert_eq!(
                (registry(Some(surface))[0].run)(&bytes),
                Outcome::Rejected,
                "{surface}"
            );
        }
    }

    /// Local fuzz find (2026-09-29): a context-extension box whose nested
    /// tree reads past the box into a later entry the writer re-encodes.
    /// sigma-state 6.0.2 accepted the input (723 bytes) and re-serialized it
    /// to exactly our 432 bytes, which it rejected. One of its extension ids
    /// is negative as a signed byte (-39), and sigma-state 6.0.5+ rejects
    /// that at parse: 6.0.6 answers `REJECT SerializerException` on both the
    /// `transaction` and `validate` surfaces.
    #[test]
    fn retained_box_lookahead_in_transaction_is_rejected() {
        let bytes = hex::decode(
            "01b69575e11c1d1d1d1d1d1d2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2fee0d6245a1168396b2e2a4f384691f275d501c00000054000000594a5959595959595959595959d95959595963595959595959595959595959595959595959595959595959596359595959595959595959595959595959635959595959595959595959595959595959595959595959595963595959595959595959595959595959595905050505050505050505050505050505058505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505640505050505050505050505050505050505050505050505050303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505050505640505050505050505050505050505050505ffff05050505050303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030305050505050505050505050505050505050505050505640505050505050505050505050505050505ffff05050505050303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0303030303030303030303030303030303030559595959d959595959635959599ed889ddd8899d0059590110595959595959595959595959595959592fee0d6245a1168396b2e2a4f384691f275d500000005400001c00594a5959595959595959595959d959595959635959590505050505050505050505050505055959595959595963595959595959595959595959595959",
        )
        .unwrap();
        assert_eq!(
            (registry(Some("transaction"))[0].run)(&bytes),
            Outcome::Rejected
        );
    }

    /// CI fuzz find (run 36561954936): a pre-v3 `Upcast(Const)` item in a
    /// `ConcreteCollection`. Both writers strip the cast, leaving a constant of
    /// the item's pre-cast type, which the per-item assertion then rejects.
    /// sigma-state 6.0.2 accepts the input, re-serializes it to exactly our
    /// 166 bytes, and rejects those.
    #[test]
    fn pre_v3_upcast_strip_breaking_reparse_is_write_rejected() {
        let bytes = hex::decode(
            "00d1999999999999999999999999990f270000d9999999990001999999060606de0604020400040004060404080404000002040204040500050005020100d808d6ffffa4d602c2a7d603c606060606060606060606060606060606060606090000000000008006060606060606060606060606d17e7e93027e05030283020606060000008006067e020606060606060606060606060606060606060606060606060606060606060606060606060b0606060606060606ad06060606060600d1937e7e0206060606060606060606060606e6060606060606060606060606060606060606060606060606069a066a00999900990099999999999906999999",
        )
        .unwrap();
        assert_eq!(
            (registry(Some("ergo_tree"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
    }

    /// CI fuzz finds (run 36563327031): pre-v3 `ByIndex` index chains
    /// `Upcast(Upcast(Long, Long), Short)`. Pass by pass, sigma-state 6.0.2
    /// writes exactly our bytes, and after two strips both reject the bare
    /// `Long` index.
    #[test]
    fn later_strip_pass_type_failure_is_write_rejected() {
        for (surface, hex) in [
            ("sigma_expr", "00d1ffffffb2a57e7e050405035555105555550d55160eefefedffffefffffef000404b2a57e7e050405035555105555550d55160e201a6a72160000e4b1cc"),
            ("ergo_tree", "00d1a2a2a2a2a2a2a2a2b20d0da2a27e7e05030402feff03310203030d0d0d0d0d0d05030402fe030402feffffff01c7"),
        ] {
            let bytes = hex::decode(hex).unwrap();
            assert_eq!(
                (registry(Some(surface))[0].run)(&bytes),
                Outcome::WriteRejected,
                "{surface}"
            );
        }
    }

    #[test]
    fn rw_check_both_opaque_byte_drift_bug() {
        assert!(matches!(
            rw_check(&[5], decode_u8, encode_drifting, |_| true),
            Outcome::Bug(_)
        ));
    }

    #[test]
    fn rw_check_downcast_strip_bug() {
        let before = cast_tree(0, 0x7d);
        let after = strip_cast(&before);
        assert!(matches!(structural_outcome(before, after), Outcome::Bug(_)));
    }

    #[test]
    fn rw_check_v3_upcast_strip_bug() {
        for version in 3..=7 {
            let before = cast_tree(version, 0x7e);
            let after = strip_cast(&before);
            assert!(matches!(structural_outcome(before, after), Outcome::Bug(_)));
        }
    }

    #[test]
    fn rw_check_header_fields_drift_bug() {
        let bytes = hex::decode(CONSTANT_CRASH).unwrap();
        let before = ergo_ser::sigma_value::read_constant(&mut VlqReader::new(&bytes)).unwrap();
        let mut after = before.clone();
        let ergo_ser::sigma_value::SigmaValue::Header(header, ..) = &mut after.1 else {
            panic!("expected header");
        };
        header.timestamp += 1;
        assert!(matches!(structural_outcome(before, after), Outcome::Bug(_)));
    }

    #[test]
    fn rw_check_nonconstant_upcast_strip_bug() {
        use ergo_ser::opcode::{Expr, IrNode, Payload};
        let mut before = cast_tree(0, 0x7e);
        let Expr::Op(IrNode {
            payload: Payload::NumericCast { input, .. },
            ..
        }) = &mut before.body
        else {
            unreachable!()
        };
        **input = Expr::Op(IrNode {
            opcode: 0xa3,
            payload: Payload::Zero,
        });
        let after = strip_cast(&before);
        assert!(matches!(structural_outcome(before, after), Outcome::Bug(_)));
    }

    #[test]
    fn rw_check_constant_value_drift_bug() {
        use ergo_ser::{sigma_type::SigmaType, sigma_value::SigmaValue};
        assert!(matches!(
            structural_outcome(
                (SigmaType::SInt, SigmaValue::Int(1)),
                (SigmaType::SInt, SigmaValue::Int(2))
            ),
            Outcome::Bug(_)
        ));
    }

    #[test]
    fn rw_check_no_pending_strip_byte_drift_bug() {
        let tree = strip_cast(&cast_tree(0, 0x7e));
        let (outcome, encodes) = drifting_tree_outcome(|_| tree.clone());
        assert!(matches!(outcome, Outcome::Bug(detail) if detail.contains("b1 != b2")));
        assert_eq!(encodes, 2);
    }

    #[test]
    fn rw_check_v3_chain_byte_drift_bug() {
        let (outcome, encodes) = drifting_tree_outcome(|_| cast_chain(3, 0x7e, 3));
        assert!(matches!(outcome, Outcome::Bug(detail) if detail.contains("b1 != b2")));
        assert_eq!(encodes, 2);
    }

    #[test]
    fn rw_check_pending_strip_value_drift_bug() {
        let (outcome, encodes) = drifting_tree_outcome(|round| {
            let tree = cast_chain(0, 0x7e, 2);
            if round == 0 {
                return tree;
            }
            if round == 1 {
                return cast_chain(0, 0x7e, 1);
            }
            let mut next = strip_cast(&strip_cast(&tree));
            let ergo_ser::opcode::Expr::Const { val, .. } = &mut next.body else {
                unreachable!()
            };
            *val = ergo_ser::sigma_value::SigmaValue::Int(2);
            next
        });
        assert!(matches!(outcome, Outcome::Bug(detail) if detail.contains("structure changed")));
        assert_eq!(encodes, 2);
    }

    #[test]
    fn rw_check_pending_strip_without_progress_bug() {
        let (outcome, encodes) = drifting_tree_outcome(|_| cast_chain(0, 0x7e, 2));
        assert!(matches!(outcome, Outcome::Bug(detail) if detail.contains("structure changed")));
        assert_eq!(encodes, 1);
    }

    #[test]
    fn rw_check_downcast_chain_strip_bug() {
        // A synthetic writer removes one level each pass, even for Downcast.
        let outcome = rw_check(
            &[3],
            |r| Ok(cast_chain(0, 0x7d, usize::from(r.get_u8()?))),
            |w, tree| {
                let mut levels = 0;
                let mut expr = &tree.body;
                while let ergo_ser::opcode::Expr::Op(ergo_ser::opcode::IrNode {
                    payload: ergo_ser::opcode::Payload::NumericCast { input, .. },
                    ..
                }) = expr
                {
                    levels += 1;
                    expr = input;
                }
                w.put_u8(levels - 1);
                Ok(())
            },
            |_| false,
        );
        assert!(matches!(outcome, Outcome::Bug(_)));
    }

    // ----- normalization -----

    #[test]
    fn rw_check_premature_chain_collapse_and_surviving_target_drift_are_bugs() {
        use ergo_ser::opcode::{Expr, IrNode, Payload};
        let before = cast_chain(0, 0x7e, 3);
        let collapsed = strip_cast(&cast_tree(0, 0x7e));
        assert!(matches!(
            structural_outcome(before.clone(), collapsed),
            Outcome::Bug(_)
        ));
        let mut after = cast_chain(0, 0x7e, 2);
        let Expr::Op(IrNode {
            payload: Payload::NumericCast { tpe, .. },
            ..
        }) = &mut after.body
        else {
            unreachable!()
        };
        *tpe = ergo_ser::sigma_type::SigmaType::SInt;
        assert!(matches!(structural_outcome(before, after), Outcome::Bug(_)));
    }

    #[test]
    fn rw_check_opaque_exclusion_preserves_unrelated_fields() {
        use ergo_ser::opcode::{Expr, UnparsedErgoTree};
        let mut before = cast_tree(0, 0x7e);
        before.body = Expr::Unparsed(UnparsedErgoTree {
            bytes: vec![8, 1, 0xff],
            validation_error: Some((1001, vec![])),
        });
        let mut after = before.clone();
        let Expr::Unparsed(opaque) = &mut after.body else {
            unreachable!()
        };
        opaque.validation_error = Some((1016, vec![0xff]));
        assert_eq!(
            structural_outcome(before.clone(), after.clone()),
            Outcome::Accepted
        );
        // Both aggregate values contain an opaque tree, but the integer drifts.
        let outcome = rw_check(
            &[0],
            |r| {
                Ok(if r.get_u8()? == 0 {
                    (1u8, before.clone())
                } else {
                    (2u8, after.clone())
                })
            },
            |w, _| {
                w.put_u8(1);
                Ok(())
            },
            |_| true,
        );
        assert!(matches!(outcome, Outcome::Bug(_)));
        // A successful opaque-to-structural transition is compared too.
        assert!(matches!(
            structural_outcome(before, cast_tree(0, 0x7e)),
            Outcome::Bug(_)
        ));
    }

    #[test]
    fn rw_check_header_hash_is_verified_before_normalization() {
        let bytes = hex::decode(CONSTANT_CRASH).unwrap();
        let outcome = rw_check(
            &bytes,
            |r| {
                let (tpe, mut value) = ergo_ser::sigma_value::read_constant(r)?;
                let ergo_ser::sigma_value::SigmaValue::Header(_, id, _) = &mut value else {
                    unreachable!()
                };
                *id = [42; 32];
                Ok((tpe, value))
            },
            |w, (tpe, value)| ergo_ser::sigma_value::write_constant(w, tpe, value),
            |_| false,
        );
        assert!(matches!(outcome, Outcome::Bug(detail) if detail.contains("header id")));
    }

    #[test]
    fn header_wire_observations_cross_sized_tree_readers() {
        let header = hex::decode(CONSTANT_CRASH).unwrap();
        let mut body = vec![1]; // segregated constant count
        body.extend_from_slice(&header);
        body.extend_from_slice(&[8, 0xd3]);
        let mut bytes = vec![0x1b]; // v3, sized, segregated
        ergo_primitives::vlq::encode_vlq_into(body.len() as u64, &mut bytes);
        bytes.extend_from_slice(&body);
        assert_eq!(
            (registry(Some("ergo_tree"))[0].run)(&bytes),
            Outcome::Accepted
        );
    }

    #[test]
    fn invalid_casts_and_tuple_projections_cannot_be_normalized_away() {
        for bytes in [
            "00d17e010104",
            "00d17d010104",
            "00d17e040208",
            "00d18c010108",
        ] {
            for surface in ["ergo_tree", "sigma_expr"] {
                assert_eq!(
                    (registry(Some(surface))[0].run)(&hex::decode(bytes).unwrap()),
                    Outcome::Rejected
                );
            }
        }
    }

    #[test]
    fn normalizer_pre_v3_constant_chains_strip_one_level() {
        for version in 0..3 {
            for levels in [2, 3] {
                let tree = cast_chain(version, 0x7e, levels);
                assert!(tree.has_pending_upcast_strip());
                assert_eq!(
                    parity::normalized_tree(&tree, true),
                    cast_chain(version, 0x7e, levels - 1)
                );
            }
        }
    }

    #[test]
    fn normalizer_nonconstant_downcast_v3_chains_unchanged() {
        use ergo_ser::opcode::{Expr, IrNode, Payload};
        let mut height = cast_chain(0, 0x7e, 2);
        let mut expr = &mut height.body;
        while let Expr::Op(IrNode {
            payload: Payload::NumericCast { input, .. },
            ..
        }) = expr
        {
            expr = input;
        }
        *expr = Expr::Op(IrNode {
            opcode: 0xa3,
            payload: Payload::Zero,
        });
        for tree in [height, cast_chain(0, 0x7d, 3), cast_chain(3, 0x7e, 3)] {
            assert!(!tree.has_pending_upcast_strip());
            // Compare the normalized tree directly against the raw tree,
            // avoiding normalization of both sides that could hide a rewrite.
            assert_eq!(parity::normalized_tree(&tree, true), tree);
        }
    }

    #[test]
    fn normalizer_unparsed_body_unchanged() {
        let mut tree = cast_tree(0, 0x7e);
        tree.body = ergo_ser::opcode::Expr::Unparsed(vec![0x7e, 0x02, 5, 3].into());
        assert!(!tree.has_pending_upcast_strip());
        assert_eq!(parity::normalized_tree(&tree, true), tree);
    }

    // ----- oracle parity -----

    #[test]
    fn byindex_implicit_casts_match_jvm_serialization() {
        // sigma-state 6.0.2, VersionContext(3, 3): the tree's own version
        // controls stripping. These expected bytes were captured from Scala.
        for (input, canonical) in [
            ("00d1b2850100020000", "00d1b2850100020000"),
            ("00d1b2850100030000", "00d1b2850100030000"),
            ("00d1b28501007e03000400", "00d1b2850100030000"),
            ("00d1b28501007e7e0200030400", "00d1b28501007e02000400"),
            ("0b08d1b2850100050000", "0b08d1b2850100050000"),
        ] {
            let bytes = hex::decode(input).unwrap();
            let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(&bytes)).unwrap();
            let mut writer = VlqWriter::new();
            ergo_ser::ergo_tree::write_ergo_tree(&mut writer, &tree).unwrap();
            assert_eq!(hex::encode(writer.result()), canonical);
            for surface in ["ergo_tree", "sigma_expr"] {
                assert_eq!((registry(Some(surface))[0].run)(&bytes), Outcome::Accepted);
            }
        }
    }

    /// The retained box `[1]` must reappear verbatim, and the output must not
    /// be the input itself (identical bytes cannot change a lookahead).
    #[test]
    fn retained_box_exception_requires_verbatim_boxes() {
        use ergo_ser::sigma_value::SigmaValue;
        for (input, output, expected_bug) in [
            (&[1, 2][..], &[1][..], false),
            (&[1, 2, 3][..], &[1, 9][..], false),
            (&[1, 2][..], &[3][..], true),
            (&[1, 2][..], &[][..], true),
            (&[1][..], &[1][..], true),
        ] {
            let calls = std::cell::Cell::new(0);
            let outcome = rw_check(
                input,
                |reader| {
                    calls.set(calls.get() + 1);
                    reader.get_u8()?;
                    if calls.get() > 1 {
                        return Err(ReadError::InvalidData("injected re-decode failure".into()));
                    }
                    Ok(SigmaValue::OpaqueBoxBytes(vec![1]))
                },
                |writer, _| {
                    writer.put_bytes(output);
                    Ok(())
                },
                |_| false,
            );
            assert_eq!(
                matches!(outcome, Outcome::Bug(_)),
                expected_bug,
                "{outcome:?}"
            );
        }
    }

    /// A box held by a tuple or collection item kept as an expression counts
    /// towards the retained-box exemption only when it can have looked ahead:
    /// alone, one that reads alone leaves an injected re-decode failure a Bug;
    /// next to box `[1]` (which runs out of input alone) in such an item, or
    /// next to a box held as a plain value, the failure stays exempt.
    #[test]
    fn boxes_in_unevaluated_items_count_only_when_they_look_ahead() {
        use ergo_ser::opcode::Expr;
        use ergo_ser::sigma_type::SigmaType;
        use ergo_ser::sigma_value::SigmaValue;
        let reads_alone = hex::decode(BOX_READS_ALONE).unwrap();
        assert!(!box_runs_out_alone(&reads_alone));
        assert!(box_runs_out_alone(&[1]));
        let in_item = |bytes: &[u8]| {
            SigmaValue::Unevaluated(Box::new(Expr::Const {
                tpe: SigmaType::SBox,
                val: SigmaValue::OpaqueBoxBytes(bytes.to_vec()),
            }))
        };
        let plain = |bytes: &[u8]| SigmaValue::OpaqueBoxBytes(bytes.to_vec());
        for (items, expected_bug) in [
            (vec![in_item(&reads_alone)], true),
            (vec![in_item(&reads_alone), in_item(&[1])], false),
            (vec![plain(&reads_alone)], false),
            (vec![plain(&reads_alone), in_item(&reads_alone)], false),
        ] {
            let output: Vec<u8> = items
                .iter()
                .flat_map(|item| match item {
                    SigmaValue::OpaqueBoxBytes(bytes) => bytes.clone(),
                    SigmaValue::Unevaluated(expr) => match &**expr {
                        Expr::Const {
                            val: SigmaValue::OpaqueBoxBytes(bytes),
                            ..
                        } => bytes.clone(),
                        _ => unreachable!(),
                    },
                    _ => unreachable!(),
                })
                .collect();
            let input = [&output[..], &[2]].concat();
            let calls = std::cell::Cell::new(0);
            let outcome = rw_check(
                &input,
                |reader| {
                    calls.set(calls.get() + 1);
                    reader.get_u8()?;
                    if calls.get() > 1 {
                        return Err(ReadError::InvalidData("injected re-decode failure".into()));
                    }
                    Ok(SigmaValue::Tuple(items.clone()))
                },
                |writer, _| {
                    writer.put_bytes(&output);
                    Ok(())
                },
                |_| false,
            );
            assert_eq!(
                matches!(outcome, Outcome::Bug(_)),
                expected_bug,
                "{outcome:?}"
            );
        }
    }

    /// A box (value 1, a size-delimited v0 tree holding one SigmaProp
    /// constant, no tokens or registers, a zero transaction id, index 0)
    /// whose script parses on its own.
    const BOX_READS_ALONE: &str = "0118260108cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817987300000000000000000000000000000000000000000000000000000000000000000000000000";

    /// A transaction writer fault that fails the re-read (one output more
    /// than written) is a Bug on a transaction whose only box constant reads
    /// alone and sits in a tuple item kept as an expression
    /// (`ExtractScriptBytes(box)` in an extension value). sigma-state 6.0.6
    /// and 6.0.7 accept the input and write it back byte for byte. The
    /// mutation-2026-12-13-extension-box-lookahead seed, whose box in such
    /// an item runs out of input alone, stays exempt under the same fault.
    /// A transaction writer fault: one output more than written.
    fn one_more_output(
        w: &mut VlqWriter,
        tx: &ergo_ser::transaction::Transaction,
    ) -> Result<(), WriteError> {
        let mut bytes = VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut bytes, tx)?;
        let mut bytes = bytes.result();
        let without_outputs = ergo_ser::transaction::Transaction {
            output_candidates: Vec::new(),
            ..tx.clone()
        };
        let mut prefix = VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut prefix, &without_outputs)?;
        // Token-free, under 127 outputs: the count is the prefix's last byte.
        bytes[prefix.result().len() - 1] += 1;
        w.put_bytes(&bytes);
        Ok(())
    }

    /// A transaction writer fault: the last byte left out.
    fn last_byte_dropped(
        w: &mut VlqWriter,
        tx: &ergo_ser::transaction::Transaction,
    ) -> Result<(), WriteError> {
        let mut bytes = VlqWriter::new();
        ergo_ser::transaction::write_transaction(&mut bytes, tx)?;
        let bytes = bytes.result();
        w.put_bytes(&bytes[..bytes.len() - 1]);
        Ok(())
    }

    /// A transaction with one input whose extension value 1 is
    /// `(ExtractScriptBytes(box),)`, a tuple item kept as an expression over
    /// the box constant `box_hex`, and one output.
    fn tx_with_extension_box_item(box_hex: &str) -> Vec<u8> {
        hex::decode(format!(
            "01{}0001018601c263{box_hex}000001c0843d0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798000000",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        ))
        .unwrap()
    }

    #[test]
    fn writer_fault_beside_an_unevaluated_box_that_reads_alone_is_a_bug() {
        let input = tx_with_extension_box_item(BOX_READS_ALONE);
        assert_eq!(
            (registry(Some("transaction"))[0].run)(&input),
            Outcome::Accepted
        );
        let read = ergo_ser::transaction::read_transaction(&mut activated_reader(&input)).unwrap();
        let boxes = read.retained_boxes();
        assert_eq!(boxes.len(), 1);
        assert!(boxes[0].in_unevaluated);
        let outcome = rw_check(
            &input,
            ergo_ser::transaction::read_transaction,
            one_more_output,
            tx_has_unparsed,
        );
        assert!(matches!(outcome, Outcome::Bug(_)), "{outcome:?}");
        let seed = corpus_seed("transaction", "mutation-2026-12-13-extension-box-lookahead");
        assert_eq!(
            rw_check(
                &seed,
                ergo_ser::transaction::read_transaction,
                one_more_output,
                tx_has_unparsed,
            ),
            Outcome::WriteRejected
        );
    }

    /// Writer faults beside a box in a tuple item kept as an expression stay
    /// Bugs when the box cannot explain them. sigma-state 6.0.6 and 6.0.7
    /// accept both transactions; the node's clean round trip is accepted.
    /// - The box's script, a `Coll[Byte]` of 38 bytes, reads one byte past
    ///   the box (the data-input count), and the box runs out of input alone.
    ///   That byte follows the box unchanged in the written bytes.
    /// - The box's script ends at its declared size and fails rule 1001, so
    ///   it is kept unparsed without reading past the box; its creation
    ///   height `80 00` is written as `00`, so it reappears only in that
    ///   written form.
    #[test]
    fn writer_faults_beside_expression_item_boxes_that_cannot_explain_them_are_bugs() {
        let pad = "00".repeat(32);
        for box_hex in [
            format!("0108030e2600000000{pad}00"),
            format!("0108020e0080000000{pad}00"),
        ] {
            let input = tx_with_extension_box_item(&box_hex);
            assert_eq!(
                (registry(Some("transaction"))[0].run)(&input),
                Outcome::Accepted,
                "{box_hex}"
            );
            let read =
                ergo_ser::transaction::read_transaction(&mut activated_reader(&input)).unwrap();
            assert!(read.retained_boxes().iter().all(|bx| bx.in_unevaluated));
            for fault in [one_more_output, last_byte_dropped] {
                let outcome = rw_check(
                    &input,
                    ergo_ser::transaction::read_transaction,
                    fault,
                    tx_has_unparsed,
                );
                assert!(matches!(outcome, Outcome::Bug(_)), "{box_hex}: {outcome:?}");
            }
        }
    }

    #[test]
    fn nightly_20260929_crash_outcomes() {
        for line in
            include_str!("../../test-vectors/scala/sigma/fuzz_parity_validation.tsv").lines()
        {
            if !line.starts_with("nightly_20260929_") {
                continue;
            }
            let fields: Vec<_> = line.split_whitespace().collect();
            assert!(fields.len() > 4, "malformed fixture row: {line}");
            let surface = fields[0].strip_prefix("nightly_20260929_").unwrap();
            let bytes = hex::decode(fields[4]).unwrap();
            let expected = if surface == "constant" {
                Outcome::WriteRejected
            } else {
                Outcome::Rejected
            };
            assert_eq!(
                (registry(Some(surface))[0].run)(&bytes),
                expected,
                "{surface}"
            );
        }
    }

    #[test]
    fn fuzz_seed_decoding_matches_captured_jvm_verdicts() {
        for line in
            include_str!("../../test-vectors/scala/sigma/fuzz_parity_validation.tsv").lines()
        {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let fields: Vec<_> = line.split_whitespace().collect();
            let bytes = hex::decode(fields[4]).unwrap();
            let mut r =
                VlqReader::new(&bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
            let result = match fields[1] {
                "tree" => ergo_ser::ergo_tree::read_ergo_tree(&mut r).map(|_| ()),
                "constant" => ergo_ser::sigma_value::read_constant(&mut r).map(|_| ()),
                "candidate" => ergo_ser::ergo_box::read_ergo_box_candidate(&mut r).map(|_| ()),
                "tx" => ergo_ser::transaction::read_transaction(&mut r).map(|_| ()),
                surface => panic!("unknown surface {surface}"),
            };
            assert_eq!(
                result.is_ok(),
                fields[2] == "ACCEPT",
                "{}: {result:?}",
                fields[0]
            );
            if result.is_ok() {
                assert_eq!(
                    r.position(),
                    fields[3].parse::<usize>().unwrap(),
                    "{}",
                    fields[0]
                );
            }
        }
    }

    /// Scala ValueSerializer.scala:154-166 and 359-370 remove one Upcast level
    /// per pass. Scala's fixed point accepts this two-level chain on both surfaces.
    #[test]
    fn tree_surfaces_two_level_upcast_chain_accepted() {
        for surface in ["ergo_tree", "sigma_expr"] {
            let bytes = hex::decode("00d17e7e02050304").unwrap();
            assert_eq!((registry(Some(surface))[0].run)(&bytes), Outcome::Accepted);
        }
    }

    /// Scala ValueSerializer.scala:154-166 and 359-370 likewise require several
    /// passes for Byte -> Short -> Int -> Long; Scala predicts acceptance.
    #[test]
    fn tree_surfaces_three_level_upcast_chain_accepted() {
        let bytes = hex::decode("00d17e7e7e0205030405").unwrap();
        let mut reader = VlqReader::new(&bytes);
        let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut reader).unwrap();
        assert!(!tree_is_unparsed(&tree));
        assert!(tree.has_pending_upcast_strip());
        for surface in ["ergo_tree", "sigma_expr"] {
            assert_eq!((registry(Some(surface))[0].run)(&bytes), Outcome::Accepted);
        }
    }

    /// JVM 6.0.2 rejects a constant in the BlockValue item list (ClassCastException).
    #[test]
    fn ergo_tree_invalid_block_item_crash_rejected() {
        let bytes = hex::decode(ERGO_TREE_CRASH).unwrap();
        assert_eq!(
            (registry(Some("ergo_tree"))[0].run)(&bytes),
            Outcome::Rejected
        );
    }

    /// JVM 6.0.2 rejects the unknown SBox method in this sizeless tree.
    #[test]
    fn sigma_expr_unknown_method_crash_rejected() {
        let bytes = hex::decode(SIGMA_EXPR_CRASH).unwrap();
        assert_eq!(
            (registry(Some("sigma_expr"))[0].run)(&bytes),
            Outcome::Rejected
        );
    }

    /// Scala org/ergoplatform/ErgoHeader.scala:132-140,167-180 hashes the retained
    /// input slice, so canonicalizing a zero-prefix identity pk changes only its id.
    #[test]
    fn constant_header_id_crash_accepted() {
        let bytes = hex::decode(CONSTANT_CRASH).unwrap();
        assert_eq!(
            (registry(Some("constant"))[0].run)(&bytes),
            Outcome::Accepted
        );
    }

    /// Scala sigma/serialization/ErgoTreeSerializer.scala:179 computes
    /// `treeSize = r.position - startPos`, allowing reads past declared size (#19).
    #[test]
    fn ergo_box_candidate_softfork_flip_crash_write_rejected() {
        let bytes = hex::decode(ERGO_BOX_CANDIDATE_CRASH).unwrap();
        assert_eq!(
            (registry(Some("ergo_box_candidate"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
    }

    /// sigma-state 6.0.6 rejects this nightly input: CreateAvlTree's SAvlTree
    /// result fails rule 1001 in the sizeless box script.
    #[test]
    fn nightly_box_candidate_avl_root_rejected() {
        let bytes = include_bytes!("../fuzz/corpus/ergo_box_candidate/nightly-2026-09-30-avl-root");
        assert_eq!(
            (registry(Some("ergo_box_candidate"))[0].run)(bytes),
            Outcome::Rejected
        );

        // The same fixed result must reject a standalone sizeless tree and
        // degrade a size-delimited tree, matching Scala's rule-1001 catch.
        let body = hex::decode("b60202020204000400").unwrap();
        let mut sizeless = vec![0];
        sizeless.extend_from_slice(&body);
        assert_eq!(
            (registry(Some("ergo_tree"))[0].run)(&sizeless),
            Outcome::Rejected
        );
        let mut sized = vec![8, body.len() as u8];
        sized.extend_from_slice(&body);
        let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut VlqReader::new(&sized)).unwrap();
        assert!(tree_is_unparsed(&tree));
    }

    /// 6.0.7 rejects this formerly writable deep descriptor during the first read.
    /// JVM evidence: test-vectors/scala/deserialization_607.json.
    #[test]
    fn nightly_compact_type_expansion_rejects_on_607() {
        let bytes =
            include_bytes!("../fuzz/corpus/ergo_tree/nightly-2026-09-30-compact-type-expansion");
        assert!(matches!(
            read_ergo_tree_gated(&mut VlqReader::new(bytes).with_activated_script_version(3)),
            Err(ReadError::DepthLimitExceeded { max: 8 })
        ));
        for surface in ["ergo_tree", "sigma_expr"] {
            assert_eq!((registry(Some(surface))[0].run)(bytes), Outcome::Rejected);
        }
    }

    /// Runs 36835270692 and 36792671282: pinned sigma-state 6.0.6 behavior.
    #[test]
    fn nightly_box_serialization_size_and_tuple_failures() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let bytes = include_bytes!(
                    "../fuzz/corpus/ergo_box_candidate/nightly-2026-10-01-type-expansion"
                );
                // 6.0.7 rejects the compact descriptor before serialization.
                // JVM evidence: test-vectors/scala/deserialization_607.json.
                assert!(matches!(
                    ergo_ser::ergo_box::read_ergo_box_candidate(
                        &mut VlqReader::new(bytes).with_activated_script_version(3)
                    ),
                    Err(ReadError::DepthLimitExceeded { max: 8 })
                ));
                assert_eq!(
                    (registry(Some("ergo_box_candidate"))[0].run)(bytes),
                    Outcome::Rejected
                );
                crate::fuzz::fuzz_one("ergo_box_candidate", bytes);

                // The sigma-state 6.0.6 transcript lives beside the corpus seed;
                // read the bytes from it so the pinned oracle input and the
                // committed regression corpus cannot drift apart.
                let transcript =
                    include_str!("../../test-vectors/scala/sigma/nightly_box_unwritable_tuple.txt");
                let field = |key: &str| {
                    transcript
                        .lines()
                        .find_map(|l| l.strip_prefix(key).map(str::trim))
                        .unwrap_or_else(|| panic!("{key} missing from the oracle transcript"))
                };
                let expected_error = field("exception=");
                let bytes = hex::decode(field("input=")).unwrap();
                assert_eq!(
                    bytes,
                    include_bytes!(
                        "../fuzz/corpus/ergo_box_candidate/nightly-2026-10-01-unwritable-tuple"
                    )
                );
                assert_eq!(field("verdict="), "REJECT");
                let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
                let candidate = ergo_ser::ergo_box::read_ergo_box_candidate(&mut reader).unwrap();
                // The reference parses the same bytes and stops here too.
                assert_eq!(
                    reader.position(),
                    field("parsed_bytes=").parse::<usize>().unwrap()
                );
                // Scala parses the degenerate tuple, then raises the pinned
                // `expected_error` instead of writing the original script bytes.
                // The Rust wording differs from Scala's, so pin the condition
                // rather than the text.
                assert!(expected_error.contains("less than 2 items"));
                for indexed in [false, true] {
                    let mut writer = VlqWriter::new();
                    let result = if indexed {
                        ergo_ser::ergo_box::write_ergo_box_candidate_indexed(
                            &mut writer,
                            &candidate,
                            &[],
                        )
                    } else {
                        ergo_ser::ergo_box::write_ergo_box_candidate(&mut writer, &candidate)
                    };
                    assert!(matches!(result, Err(WriteError::InvalidData(message))
                        if message.contains("STuple must have at least 2 elements")));
                }
                assert_eq!(
                    (registry(Some("ergo_box_candidate"))[0].run)(&bytes),
                    Outcome::WriteRejected
                );
                crate::fuzz::fuzz_one("ergo_box_candidate", &bytes);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Local campaign: a box candidate whose tree is `XorOf^n(FalseLeaf)` to
    /// the read-depth limit. sigma-state 6.0.6 parses it, re-serializes it to
    /// 117 bytes, and then CANNOT re-read its own output
    /// (`DeserializeCallDepthExceeded: ...depth(111) exceeds allowed maximum
    /// 110`), because writing the leaf as a Boolean constant costs one more
    /// read level. `WriteRejected` is therefore the reference-compatible
    /// verdict.
    ///
    /// #459 already pinned that verdict for the standalone `ergo_tree`
    /// surface, but `has_depth_expanding_write` defaulted to false and
    /// `view!` never forwarded it, so the box surface could not reach it.
    #[test]
    fn box_boolean_depth_exemption_reaches_container_surfaces() {
        let transcript =
            include_str!("../../test-vectors/scala/sigma/nightly_box_boolean_depth.txt");
        let field = |key: &str| {
            transcript
                .lines()
                .find_map(|l| l.strip_prefix(key).map(str::trim))
                .unwrap_or_else(|| panic!("{key} missing from the oracle transcript"))
        };
        assert_eq!(field("verdict="), "ACCEPT");
        assert_eq!(
            field("redecode_exception="),
            "sigma.serialization.DeserializeCallDepthExceeded"
        );

        let bytes = hex::decode(field("input=")).unwrap();
        assert_eq!(
            bytes.len(),
            field("parsed_bytes=").parse::<usize>().unwrap()
        );
        // The corpus seed and the pinned oracle input are the same bytes, so
        // the fuzzer's reproducer and the transcript cannot drift apart.
        assert_eq!(
            bytes,
            include_bytes!("../fuzz/corpus/ergo_box_candidate/nightly-2026-10-02-boolean-depth")
        );

        let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
        let candidate = ergo_ser::ergo_box::read_ergo_box_candidate(&mut reader).unwrap();
        // The exemption has to see THROUGH the box to the tree it carries.
        assert!(candidate.ergo_tree().has_depth_expanding_write());
        assert!(candidate.has_depth_expanding_write());

        let mut writer = VlqWriter::new();
        ergo_ser::ergo_box::write_ergo_box_candidate(&mut writer, &candidate).unwrap();
        let output = writer.result().to_vec();
        assert_eq!(
            output.len(),
            field("reencoded_bytes=").parse::<usize>().unwrap()
        );
        assert_eq!(hex::encode(&output), field("reencoded_hex="));

        // The reference cannot read this back; we must not call that a Bug.
        assert!(matches!(
            ergo_ser::ergo_box::read_ergo_box_candidate(
                &mut VlqReader::new(&output).with_activated_script_version(3)
            ),
            Err(ReadError::DepthLimitExceeded { max: 110 })
        ));
        assert_eq!(
            (registry(Some("ergo_box_candidate"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
        crate::fuzz::fuzz_one("ergo_box_candidate", &bytes);
    }

    /// The exemption has to survive being nested: a transaction reaches its
    /// tree through `output_candidates`, a `Vec`, so forwarding only one level
    /// (container -> Vec) still loses it. Found by a later local campaign,
    /// after the container forwarding above looked complete: the output box's
    /// own predicate was `true` while the transaction's was `false`, because
    /// the `Vec<T>` impl did not forward the predicate at all.
    #[test]
    fn boolean_depth_exemption_survives_vec_nesting() {
        let bytes = &boolean_depth_transaction_bytes();
        let mut reader = VlqReader::new(bytes).with_activated_script_version(3);
        let tx = ergo_ser::transaction::read_transaction(&mut reader).unwrap();

        // The box itself sees it...
        let box_predicate = tx.output_candidates[0]
            .ergo_tree()
            .has_depth_expanding_write();
        assert!(
            box_predicate,
            "the output box carries the depth-109 Boolean"
        );
        // ...and so must the box, its Vec, and the transaction around it.
        assert!(tx.output_candidates[0].has_depth_expanding_write());
        assert!(tx.output_candidates.has_depth_expanding_write());
        assert!(tx.has_depth_expanding_write());

        assert_eq!(
            (registry(Some("transaction"))[0].run)(bytes),
            Outcome::WriteRejected
        );
        crate::fuzz::fuzz_one("transaction", bytes);
    }

    #[test]
    fn boolean_depth_limit_error_accepts_only_exact_forms() {
        let depth_error = ReadError::DepthLimitExceeded { max: 110 };
        assert!(is_expr_depth_limit_error(&depth_error));
        for index in [0, 1, usize::MAX] {
            assert!(is_expr_depth_limit_error(&ReadError::InvalidData(format!(
                "tx[{index}]: {depth_error}"
            ))));
        }

        let other_depth = ReadError::DepthLimitExceeded { max: 111 };
        assert!(!is_expr_depth_limit_error(&other_depth));
        let other_error = ReadError::InvalidData("different inner error".into());
        for message in [
            format!("tx[0]: {other_error}"),
            format!("tx[0]: {other_depth}"),
            format!("tx[not-a-number]: {depth_error}"),
            format!("tx[0]: {depth_error} trailing text"),
            format!("tx[00]: {depth_error}"),
            format!("tx[+0]: {depth_error}"),
            format!("tx[-1]: {depth_error}"),
            format!("tx[ 0]: {depth_error}"),
            format!("tx[]: {depth_error}"),
            format!("tx[{}0]: {depth_error}", usize::MAX),
            format!("prefix tx[0]: {depth_error}"),
            format!("tx[0]:{depth_error}"),
            depth_error.to_string(),
        ] {
            assert!(
                !is_expr_depth_limit_error(&ReadError::InvalidData(message.clone())),
                "unexpectedly accepted {message:?}"
            );
        }
    }

    #[test]
    fn boolean_depth_exemption_survives_ctx_expr_tuple_nesting() {
        use ergo_ser::input::{read_context_extension, write_context_extension, ContextExtension};

        let seed =
            include_bytes!("../fuzz/corpus/ergo_box_candidate/nightly-2026-10-02-boolean-depth");
        let mut writer = VlqWriter::new();
        write_context_extension(&mut writer, &ContextExtension::empty()).unwrap();
        let mut bytes = writer.result();
        assert_eq!(bytes, [0]);
        bytes.extend_from_slice(seed);
        let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
        let frame = (
            read_context_extension(&mut reader).unwrap(),
            ergo_ser::ergo_box::read_ergo_box_candidate(&mut reader).unwrap(),
        );
        assert!(frame.1.has_depth_expanding_write());
        assert_eq!(
            (registry(Some("ctx_expr"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
        assert!(frame.has_depth_expanding_write());
    }

    /// Preserve the committed seed's leaf encoding for the initial input.
    /// A normally read candidate already caches the expanded, unreadable
    /// canonical tree, so writing that candidate would skip the regression's
    /// successful first read. Validate its original bytes before using the
    /// real container writers to frame them.
    fn boolean_depth_candidate_for_writing() -> ergo_ser::ergo_box::ErgoBoxCandidate {
        use ergo_ser::ergo_box::{
            read_ergo_box_candidate, write_ergo_box_candidate, ErgoBoxCandidate,
        };

        let seed =
            include_bytes!("../fuzz/corpus/ergo_box_candidate/nightly-2026-10-02-boolean-depth");
        let mut reader = VlqReader::new(seed).with_activated_script_version(3);
        let parsed = read_ergo_box_candidate(&mut reader).unwrap();
        // This test-only unchecked carrier deliberately preserves received
        // fixture bytes. The checked constructor now correctly caches canonical
        // serialization, which expands this seed before the intended first read.
        // Production callers must honor from_trusted_raw_parts' canonical-byte
        // contract; this exception only frames the existing captured input.
        let candidate = ErgoBoxCandidate::from_trusted_raw_parts(
            parsed.value,
            parsed.ergo_tree().clone(),
            parsed.ergo_tree_bytes().to_vec(),
            parsed.creation_height,
            parsed.tokens.clone(),
            parsed.additional_registers().clone(),
            parsed.register_bytes().to_vec(),
        );
        let mut writer = VlqWriter::new();
        write_ergo_box_candidate(&mut writer, &candidate).unwrap();
        // The fuzz seed includes a suffix that the candidate reader ignores.
        assert_eq!(writer.result(), &seed[..reader.position()]);
        candidate
    }

    /// The boolean-depth box seed as the only output of a transaction with no
    /// inputs, data inputs or tokens. sigma-state 6.0.7 parses these bytes; the
    /// original transaction seed fails rule 1001 in its sizeless tree on both
    /// nodes, so it cannot carry this regression.
    fn boolean_depth_transaction_bytes() -> Vec<u8> {
        let original =
            include_bytes!("../fuzz/corpus/transaction/nightly-2026-10-02-boolean-depth");
        assert_eq!(
            (registry(Some("transaction"))[0].run)(original),
            Outcome::Rejected
        );
        let mut bytes = vec![0, 0, 0, 1];
        bytes.extend_from_slice(include_bytes!(
            "../fuzz/corpus/ergo_box_candidate/nightly-2026-10-02-boolean-depth"
        ));
        bytes
    }

    fn boolean_depth_transaction_for_writing() -> ergo_ser::transaction::Transaction {
        let seed = boolean_depth_transaction_bytes();
        let mut reader = VlqReader::new(&seed).with_activated_script_version(3);
        let mut tx = ergo_ser::transaction::read_transaction(&mut reader).unwrap();
        tx.output_candidates = vec![boolean_depth_candidate_for_writing()];
        tx
    }

    #[test]
    fn boolean_depth_exemption_reaches_ergo_box_surface() {
        use ergo_ser::ergo_box::{read_ergo_box, write_ergo_box, ErgoBox};

        let bx = ErgoBox {
            candidate: boolean_depth_candidate_for_writing(),
            transaction_id: ergo_primitives::digest::ModifierId::from_bytes([0; 32]),
            index: 0,
        };
        let mut writer = VlqWriter::new();
        write_ergo_box(&mut writer, &bx).unwrap();
        let bytes = writer.result();
        let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
        let parsed = read_ergo_box(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert!(parsed.candidate.has_depth_expanding_write());
        assert_eq!(
            (registry(Some("ergo_box"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
        assert!(parsed.has_depth_expanding_write());
    }

    #[test]
    fn boolean_depth_exemption_reaches_unsigned_transaction_surface() {
        use ergo_ser::{
            input::UnsignedInput,
            transaction::{
                read_unsigned_transaction, write_unsigned_transaction, UnsignedTransaction,
            },
        };

        let tx = boolean_depth_transaction_for_writing();
        let unsigned = UnsignedTransaction {
            inputs: tx
                .inputs
                .iter()
                .map(|input| UnsignedInput {
                    box_id: input.box_id,
                    extension: input.spending_proof.extension().clone(),
                })
                .collect(),
            data_inputs: tx.data_inputs,
            output_candidates: tx.output_candidates,
        };
        let mut writer = VlqWriter::new();
        write_unsigned_transaction(&mut writer, &unsigned).unwrap();
        let bytes = writer.result();
        let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
        let parsed = read_unsigned_transaction(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert!(parsed.output_candidates.has_depth_expanding_write());
        assert_eq!(
            (registry(Some("unsigned_transaction"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
        assert!(parsed.has_depth_expanding_write());
    }

    #[test]
    fn boolean_depth_exemption_reaches_block_transactions_surface() {
        use ergo_ser::block_transactions::{
            read_block_transactions, write_block_transactions, BlockTransactions,
        };

        let block = BlockTransactions {
            header_id: ergo_primitives::digest::ModifierId::from_bytes([0; 32]),
            transactions: vec![boolean_depth_transaction_for_writing()],
        };
        let mut writer = VlqWriter::new();
        write_block_transactions(&mut writer, &block).unwrap();
        let bytes = writer.result();
        let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
        let parsed = read_block_transactions(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert!(parsed.transactions.has_depth_expanding_write());
        assert!(parsed.has_depth_expanding_write());
        assert_eq!(
            (registry(Some("block_transactions"))[0].run)(&bytes),
            Outcome::WriteRejected
        );
    }

    #[test]
    fn tree_size_expansion_exception_requires_growth_and_position_rule() {
        for (input_size, output_size, rule_id, expected_bug) in [
            (4096, 4097, 1014, false),
            (4097, 4098, 1014, true),
            (4095, 4096, 1014, true),
            (4096, 4097, 1001, true),
        ] {
            let calls = std::cell::Cell::new(0);
            let outcome = rw_check(
                &vec![0; input_size],
                |reader| {
                    calls.set(calls.get() + 1);
                    if calls.get() > 1 {
                        return Err(ReadError::SigmaValidation {
                            rule_id,
                            args: vec![],
                            message: "injected validation failure".into(),
                        });
                    }
                    reader.set_position(input_size);
                    Ok(cast_tree(3, 0x7e))
                },
                |writer, _| {
                    writer.put_bytes(&vec![0; output_size]);
                    Ok(())
                },
                |_| false,
            );
            assert_eq!(matches!(outcome, Outcome::Bug(_)), expected_bug);
        }
    }

    /// Two crash inputs from fuzz run 47341732472 that sigma-state 6.0.6
    /// rejects as read, so neither has a first serialization to pin:
    /// * a transaction whose output script holds a box whose script holds a
    ///   point off the curve (`GroupElementSerializer` fails to decode it);
    /// * a constant whose nested box script uses `ValUse 101` with no
    ///   definition (`NoSuchElementException` from the empty type store).
    #[test]
    fn dispatch_inputs_rejected_as_read() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus");
        let read =
            |surface: &str, name: &str| std::fs::read(corpus.join(surface).join(name)).unwrap();

        let tx = read("transaction", "dispatch-2026-12-04-off-curve-point");
        let mut r = VlqReader::new(&tx).with_activated_script_version(3);
        ergo_ser::transaction::read_transaction(&mut r).unwrap();
        assert!(r
            .group_elements()
            .iter()
            .any(|point| ergo_sigma::evaluator::validate_group_element(*point).is_err()));
        assert_eq!(
            (registry(Some("transaction"))[0].run)(&tx),
            Outcome::Rejected
        );

        let constant = read("constant", "dispatch-2026-12-04-unbound-val-use");
        let mut r = VlqReader::new(&constant).with_activated_script_version(3);
        assert!(ergo_ser::sigma_value::read_constant(&mut r).is_ok());
        let mut r = VlqReader::new(&constant).with_activated_script_version(3);
        assert!(matches!(
            read_constant_fresh(&mut r),
            Err(ReadError::HardReject(msg)) if msg.starts_with("ValUse 101 has no preceding definition")
        ));
        assert_eq!(
            (registry(Some("constant"))[0].run)(&constant),
            Outcome::Rejected
        );
    }

    /// Runs 36775308168 (sigma-state 6.0.6), 38036611491 (6.0.7),
    /// 41182640735 (6.0.6), 46249211945, 46405090334, 46716198839,
    /// 47254529615, 47341732472, 47393881237, 47507828218, 47635283952,
    /// 47805164818, 48063239620, 48321111535, 48591261421, 48838017978 and 49339723335
    /// (6.0.6): every first serialization matches the reference's.
    #[test]
    fn nightly_crashes_match_scala_serialization_and_outcomes() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                for line in [
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_10_01.tsv"),
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_10_10.tsv"),
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_10_31.tsv"),
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_12_04.tsv"),
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_12_05.tsv"),
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_12_13.tsv"),
                    include_str!("../../test-vectors/scala/sigma/nightly_roundtrip_2026_12_14.tsv"),
                ]
                .iter()
                .flat_map(|tsv| tsv.lines())
                .filter(|line| !line.starts_with('#'))
                {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("fuzz/corpus")
                        .join(fields[0])
                        .join(fields[1]);
                    let bytes = std::fs::read(path).unwrap();
                    // The old transcript records 6.0.6 canonical bytes. The
                    // sized-type seed now fails first-read MaxTypeDepth on 6.0.7;
                    // the two non-type-depth controls retain their exact bytes.
                    if fields[1] == "nightly-2026-10-01-sized-type-expansion" {
                        assert!(matches!(
                            read_ergo_tree_gated(
                                &mut VlqReader::new(&bytes).with_activated_script_version(3)
                            ),
                            Err(ReadError::DepthLimitExceeded { max: 8 })
                        ));
                        assert_eq!(
                            (registry(Some(fields[0]))[0].run)(&bytes),
                            Outcome::Rejected
                        );
                        crate::fuzz::fuzz_one(fields[0], &bytes);
                        continue;
                    }
                    let mut reader = VlqReader::new(&bytes).with_activated_script_version(3);
                    let mut writer = VlqWriter::new();
                    match fields[0] {
                        "ergo_box_candidate" => {
                            let value =
                                ergo_ser::ergo_box::read_ergo_box_candidate(&mut reader).unwrap();
                            ergo_ser::ergo_box::write_ergo_box_candidate(&mut writer, &value)
                                .unwrap();
                        }
                        "constant" => {
                            let value = ergo_ser::sigma_value::read_constant(&mut reader).unwrap();
                            write_constant_pair(&mut writer, &value).unwrap();
                        }
                        "transaction" => {
                            let value =
                                ergo_ser::transaction::read_transaction(&mut reader).unwrap();
                            ergo_ser::transaction::write_transaction(&mut writer, &value).unwrap();
                        }
                        _ => {
                            let value = read_ergo_tree_gated(&mut reader).unwrap();
                            ergo_ser::ergo_tree::write_ergo_tree(&mut writer, &value).unwrap();
                        }
                    }
                    assert_eq!(hex::encode(writer.result()), fields[3], "{}", fields[1]);
                    let expected = match fields[2] {
                        "Accepted" => Outcome::Accepted,
                        "WriteRejected" => Outcome::WriteRejected,
                        _ => unreachable!(),
                    };
                    assert_eq!((registry(Some(fields[0]))[0].run)(&bytes), expected);
                    crate::fuzz::fuzz_one(fields[0], &bytes);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Below tree v3, `Multiply(Long, Multiply(Byte, Byte))` gets a builder
    /// Upcast around the inner product, so its constants sit one level deeper
    /// than they are read. Written out, the cast is read too. sigma-state 6.0.6
    /// gives the same three verdicts: it accepts its own rewrite with 103
    /// `LogicalNot`s, rejects it with 104, and rejects the input with 105.
    #[test]
    fn upcast_constant_depth_expansion_has_exact_boundary() {
        for (nots, expected) in [
            (103, Outcome::Accepted),
            (104, Outcome::WriteRejected),
            (105, Outcome::Rejected),
        ] {
            // sigmaProp(!..!(1L * (6b * 6b) > 1L))
            let mut bytes = vec![0, 0xd1]; // BoolToSigmaProp
            bytes.extend(std::iter::repeat_n(0xef, nots));
            bytes.extend([
                0x91, 0x9c, 0x05, 0x02, 0x9c, 0x02, 0x06, 0x02, 0x06, 0x05, 0x02,
            ]);
            for surface in ["ergo_tree", "sigma_expr"] {
                assert_eq!(
                    (registry(Some(surface))[0].run)(&bytes),
                    expected,
                    "{surface} with {nots} nots"
                );
            }
        }
    }

    /// Every form a read reports for running out of input, and nothing else.
    #[test]
    fn out_of_input_errors() {
        assert!(is_out_of_input(&ReadError::UnexpectedEnd {
            pos: 3,
            needed: 32
        }));
        assert!(is_out_of_input(&ReadError::Vlq(
            ergo_primitives::vlq::VlqError::UnexpectedEnd
        )));
        assert!(is_out_of_input(&ReadError::InvalidData(
            "ErgoTree declared size 99 yields an out-of-range UnparsedErgoTree byte count 101"
                .into()
        )));
        // A negative byte count is a different failure.
        assert!(!is_out_of_input(&ReadError::InvalidData(
            "ErgoTree declared size -9 yields an out-of-range UnparsedErgoTree byte count -7"
                .into()
        )));
        assert!(!is_out_of_input(&ReadError::DepthLimitExceeded {
            max: 110
        }));
        assert!(!is_out_of_input(&ReadError::HardReject(
            "type prefix 0".into()
        )));

        // The same errors from a block's transaction read, which
        // `read_block_transactions` wraps as `tx[N]: <error>`.
        let wrapped = |index: &str, inner: &ReadError| {
            ReadError::InvalidData(format!("tx[{index}]: {inner}"))
        };
        let out_of_input = [
            ReadError::UnexpectedEnd { pos: 3, needed: 32 },
            ReadError::Vlq(ergo_primitives::vlq::VlqError::UnexpectedEnd),
            ReadError::InvalidData(
                "ErgoTree declared size 99 yields an out-of-range UnparsedErgoTree byte count 101"
                    .into(),
            ),
        ];
        for inner in out_of_input {
            assert!(is_out_of_input(&wrapped("0", &inner)), "{inner}");
            assert!(is_out_of_input(&wrapped("12", &inner)), "{inner}");
            // Only a canonical index, as the reader writes it.
            assert!(!is_out_of_input(&wrapped("01", &inner)), "{inner}");
            assert!(!is_out_of_input(&wrapped("-1", &inner)), "{inner}");
        }
        for inner in [
            ReadError::InvalidData(
                "ErgoTree declared size -9 yields an out-of-range UnparsedErgoTree byte count -7"
                    .into(),
            ),
            ReadError::DepthLimitExceeded { max: 110 },
            ReadError::HardReject("type prefix 0".into()),
        ] {
            assert!(!is_out_of_input(&wrapped("0", &inner)), "{inner}");
        }
        // A wrapper around a wrapper is not what the reader produces.
        assert!(!is_out_of_input(&wrapped(
            "0",
            &wrapped("0", &ReadError::UnexpectedEnd { pos: 3, needed: 32 })
        )));
    }

    /// A transaction that read past its consumed bytes reads the same way
    /// inside a block's transactions: the consumed prefix, read alone, runs
    /// out of input, and the error comes inside the `tx[0]: ` wrapper.
    #[test]
    fn block_transactions_prefix_runs_out_of_input() {
        let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus");
        let tx =
            std::fs::read(corpus.join("transaction/nightly-2026-10-31-lookahead-past-consumed"))
                .unwrap();
        // Header id, one transaction, then the transaction's bytes.
        let block = [&[0; 32][..], &[1], &tx].concat();
        let mut r = VlqReader::new(&block).with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        ergo_ser::block_transactions::read_block_transactions(&mut r).unwrap();
        assert!(r.position() < block.len());
        let mut prefix = VlqReader::new(&block[..r.position()])
            .with_activated_script_version(CURRENT_ACTIVATED_VERSION);
        let error = ergo_ser::block_transactions::read_block_transactions(&mut prefix).unwrap_err();
        assert!(
            matches!(&error, ReadError::InvalidData(m) if m.starts_with("tx[0]: ")),
            "{error:?}"
        );
        assert!(is_out_of_input(&error), "{error:?}");
        assert_eq!(
            (registry(Some("block_transactions"))[0].run)(&block),
            Outcome::WriteRejected
        );
    }

    /// Boolean leaves add a data-value level only when written as constants.
    #[test]
    fn boolean_leaf_depth_expansion_has_exact_boundary() {
        for leaf in [0x7f, 0x80] {
            for (nots, expected) in [
                (107, Outcome::Accepted),
                (108, Outcome::WriteRejected),
                (109, Outcome::Rejected),
            ] {
                let mut bytes = vec![0, 0xd1]; // BoolToSigmaProp
                bytes.extend(std::iter::repeat_n(0xef, nots));
                bytes.push(leaf);
                for surface in ["ergo_tree", "sigma_expr"] {
                    assert_eq!((registry(Some(surface))[0].run)(&bytes), expected);
                }
            }
        }
    }

    /// A box's cached canonical script strips one cast per read, also when
    /// carried by indexed transaction outputs or block transaction sections.
    #[test]
    fn cached_script_cast_chains_converge_through_containers() {
        for version in 0..=3 {
            for casts in 1..=3 {
                let mut candidate = vec![57, 0xc8 | version, 4, 0xcd, 0xff];
                candidate.extend(std::iter::repeat_n(0x7e, casts));
                candidate.extend([4, 4]); // Int constant 2
                candidate.extend(std::iter::repeat_n(4, casts)); // Int cast targets
                candidate.extend([4, 0, 0]); // height, tokens, registers
                let mut bx = candidate.clone();
                bx.extend([0; 33]); // transaction id + index
                let mut tx = vec![0, 0, 0, 1]; // inputs, data inputs, token table, outputs
                tx.extend_from_slice(&candidate);
                let mut block = vec![0; 32];
                block.push(1);
                block.extend_from_slice(&tx);
                for (surface, bytes) in [
                    ("ergo_box_candidate", &candidate),
                    ("ergo_box", &bx),
                    ("transaction", &tx),
                    ("unsigned_transaction", &tx),
                    ("block_transactions", &block),
                ] {
                    assert_eq!(
                        (registry(Some(surface))[0].run)(bytes),
                        Outcome::Accepted,
                        "{surface}, version={version}, casts={casts}"
                    );
                }
            }
        }
    }

    #[test]
    fn tree_size_wrap_exception_requires_growth_rule_and_exact_bytes() {
        use ergo_ser::opcode::Expr;
        for (input_size, output_size, rule, retained_byte, expected_bug) in [
            (4096, 4097, 1014, 1, false),
            (4097, 4098, 1014, 1, true),
            (4095, 4096, 1014, 1, true),
            (4096, 4097, 1001, 1, true),
            (4096, 4097, 1014, 2, true),
        ] {
            let outcome = rw_check(
                &vec![0; input_size],
                |reader| {
                    let mut tree = cast_tree(3, 0x7e);
                    if reader.get_u8()? == 0 {
                        reader.set_position(input_size);
                    } else {
                        let mut raw = ergo_ser::opcode::UnparsedErgoTree::from(vec![
                            retained_byte;
                            output_size
                        ]);
                        raw.validation_error = Some((rule, vec![]));
                        tree.body = Expr::Unparsed(raw);
                    }
                    Ok(tree)
                },
                |writer, _| {
                    writer.put_bytes(&vec![1; output_size]);
                    Ok(())
                },
                tree_is_unparsed,
            );
            assert_eq!(matches!(outcome, Outcome::Bug(_)), expected_bug);
        }
    }

    /// Scala ValueSerializer.scala:154-166,359-370: only pre-v3 Upcast(Const) is stripped.
    #[test]
    fn rw_check_pre_v3_upcast_strip_accepted() {
        for version in 0..3 {
            let before = cast_tree(version, 0x7e);
            let after = strip_cast(&before);
            assert_eq!(structural_outcome(before, after), Outcome::Accepted);
        }
    }

    /// Scala ErgoHeader.scala:132-140,167-180: serializedId derives from the
    /// retained slice even when nested; all actual header fields remain data.
    #[test]
    fn rw_check_nested_header_id_corruption_is_a_bug() {
        use ergo_ser::{
            block_transactions::BlockTransactions,
            ergo_box::{ErgoBox, ErgoBoxCandidate},
            input::{ContextExtension, Input, SpendingProof, UnsignedInput},
            register::{AdditionalRegisters, RegisterValue},
            sigma_type::SigmaType,
            sigma_value::{CollValue, SigmaValue},
            transaction::{Transaction, UnsignedTransaction},
        };
        let bytes = hex::decode(CONSTANT_CRASH).unwrap();
        let mut reader = VlqReader::new(&bytes);
        reader.enable_header_spans();
        let (_, value) = ergo_ser::sigma_value::read_constant(&mut reader).unwrap();
        let mut other = value.clone();
        let SigmaValue::Header(_, id, _) = &mut other else {
            panic!("expected header");
        };
        *id = [42; 32];
        let wrap = |value: SigmaValue| {
            SigmaValue::Tuple(vec![
                SigmaValue::Coll(CollValue::Values(vec![value.clone()])),
                SigmaValue::Opt(Some(Box::new(value.clone()))),
                SigmaValue::ConcreteCollection {
                    elem_type: Box::new(SigmaType::SHeader),
                    items: vec![value],
                },
            ])
        };
        assert!(parity::header_ids_match_wire(&wrap(value.clone()), &reader));
        assert!(!parity::header_ids_match_wire(
            &wrap(other.clone()),
            &reader
        ));
        assert!(matches!(
            structural_outcome(wrap(value.clone()), wrap(other.clone())),
            Outcome::Bug(_)
        ));
        let make = |value: SigmaValue| {
            let mut tree = cast_tree(3, 0x7e);
            tree.constant_segregation = true;
            tree.constants = vec![(SigmaType::SHeader, value.clone())];
            tree.body = ergo_ser::opcode::Expr::Const {
                tpe: SigmaType::SHeader,
                val: value.clone(),
            };
            let regs = AdditionalRegisters {
                registers: vec![RegisterValue {
                    tpe: SigmaType::SHeader,
                    value: value.clone(),
                }],
            };
            let mut ext = ContextExtension::empty();
            ext.values.insert(1, (SigmaType::SHeader, value));
            let proof = SpendingProof::new(vec![], ext.clone()).unwrap();
            let input = Input {
                box_id: ergo_primitives::digest::Digest32::from_bytes([0; 32]),
                spending_proof: proof.clone(),
            };
            let unsigned_input = UnsignedInput {
                box_id: ergo_primitives::digest::Digest32::from_bytes([0; 32]),
                extension: ext.clone(),
            };
            let candidate =
                ErgoBoxCandidate::new(1, tree.clone(), 0, vec![], regs.clone()).unwrap();
            let bx = ErgoBox {
                candidate: candidate.clone(),
                transaction_id: ergo_primitives::digest::ModifierId::from_bytes([0; 32]),
                index: 0,
            };
            let tx = Transaction {
                inputs: vec![input.clone()],
                data_inputs: vec![],
                output_candidates: vec![candidate.clone()],
            };
            let unsigned_tx = UnsignedTransaction {
                inputs: vec![unsigned_input.clone()],
                data_inputs: vec![],
                output_candidates: vec![candidate.clone()],
            };
            let block = BlockTransactions {
                header_id: ergo_primitives::digest::ModifierId::from_bytes([0; 32]),
                transactions: vec![tx.clone()],
            };
            (
                tree,
                regs,
                ext,
                proof,
                input,
                unsigned_input,
                candidate,
                bx,
                tx,
                unsigned_tx,
                block,
            )
        };
        let a = make(value);
        let b = make(other);
        macro_rules! check { ($($field:tt),*) => { $(
            assert!(parity::header_ids_match_wire(&a.$field, &reader));
            assert!(!parity::header_ids_match_wire(&b.$field, &reader));
            assert!(matches!(structural_outcome(a.$field.clone(), b.$field.clone()), Outcome::Bug(_)));
        )* }; }
        check!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
        assert!(matches!(
            structural_outcome((a.2, a.6), (b.2, b.6)),
            Outcome::Bug(_)
        ));
    }

    // ----- nightly runs 47635283952..48838017978 (2026-12-06..2026-12-11) -----

    fn corpus_seed(surface: &str, name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/corpus")
            .join(surface)
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn activated_reader(bytes: &[u8]) -> VlqReader<'_> {
        VlqReader::new(bytes).with_activated_script_version(CURRENT_ACTIVATED_VERSION)
    }

    /// A valid box (`sigmaProp(true)` script) that reads alone.
    fn whole_box_bytes() -> Vec<u8> {
        let mut bytes = hex::decode("0100d17f000000").unwrap();
        bytes.extend([0; 33]); // transaction id + index
        let mut r = activated_reader(&bytes);
        ergo_ser::ergo_box::read_ergo_box(&mut r).unwrap();
        assert!(r.is_empty());
        assert!(!box_script_is_opaque(&bytes));
        assert!(!box_runs_out_alone(&bytes));
        bytes
    }

    /// The box in `received`, read alone.
    fn read_box_alone(received: &[u8]) -> Option<StandaloneBox> {
        read_box_in_place(received, 0, received.len())
    }

    /// The retained box of the nightly-2026-12-09-box-field-lookahead
    /// constant seed, and its written form: its script parses, read alone it
    /// keeps a nested size-delimited tree unparsed, and the standalone box
    /// writer writes exactly that form for it.
    fn lookahead_box() -> (Vec<u8>, Vec<u8>) {
        let input = corpus_seed("constant", "nightly-2026-12-09-box-field-lookahead");
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let boxes = value.retained_boxes();
        let [bx] = &boxes[..] else {
            panic!("one retained box")
        };
        let (received, form) = (bx.received.to_vec(), bx.written[0].to_vec());
        assert_ne!(received, form);
        assert!(!box_script_is_opaque(&received));
        let alone = read_box_alone(&received).unwrap();
        assert!(alone.writes(&form));
        assert!(alone.degraded_trees > 0);
        (received, form)
    }

    /// The box of [`whole_box_bytes`] with an overlong creation height
    /// (`80 00`), and its canonical form from the standalone box writer. Read
    /// alone it keeps no tree unparsed.
    fn overlong_height_box() -> (Vec<u8>, Vec<u8>) {
        let mut received = hex::decode("0100d17f80000000").unwrap();
        received.extend([0; 33]);
        let alone = read_box_alone(&received).unwrap();
        assert_eq!(alone.degraded_trees, 0);
        let form = alone.writes[0].clone().unwrap();
        assert_ne!(form, received);
        (received, form)
    }

    /// A written form is checked against the standalone box writer, on the
    /// box read in place where its received bytes appear in the bytes it was
    /// read from: there must be such a place, the read must end where the
    /// received bytes end, and the writer must give exactly that form. A box
    /// whose script reads past the box is read with the bytes after it.
    #[test]
    fn written_forms_are_checked_against_the_standalone_box_writer() {
        let (received, form) = lookahead_box();
        let read_from = [&[7][..], &received, &[7]].concat();
        assert!(written_form_is_standalone(&read_from, &received, &form));
        let mut other_form = form.clone();
        *other_form.last_mut().unwrap() ^= 0x01;
        assert!(!written_form_is_standalone(
            &read_from,
            &received,
            &other_form
        ));
        // Not in the bytes it was read from.
        assert!(!written_form_is_standalone(&form, &received, &form));
        // A read that ends before the end of the received bytes.
        let longer = [&received[..], &[0]].concat();
        assert!(read_box_alone(&longer).is_none());
        assert!(!written_form_is_standalone(&longer, &longer, &form));
        // A read that does not end.
        let shorter = &received[..received.len() - 1];
        assert!(!written_form_is_standalone(shorter, shorter, &form));
        // A box whose script reads past the box: one of the opaque boxes of
        // the 2026-12-08 sigma_expr seed, in a mutant where it runs out of
        // input alone but reads in place (sigma_expr seed
        // mutation-2026-12-13-box-field-lookahead-opaque-box).
        let input = corpus_seed(
            "sigma_expr",
            "mutation-2026-12-13-box-field-lookahead-opaque-box",
        );
        let tree = read_ergo_tree_gated(&mut activated_reader(&input)).unwrap();
        let boxes = tree.retained_boxes();
        let bx = boxes
            .iter()
            .find(|bx| box_runs_out_alone(bx.received))
            .unwrap();
        assert!(read_box_alone(bx.received).is_none());
        let at = find(&input, bx.received).unwrap();
        let read = read_box_in_place(&input, at, bx.received.len()).unwrap();
        assert!(read.writes(bx.written[0]));
        assert!(read.degraded_trees > 0);
        assert!(written_form_is_standalone(
            &input,
            bx.received,
            bx.written[0]
        ));
    }

    /// The two hard-rejection relabels count as running out of input only
    /// around an exact end-of-input message, bare or in a block's `tx[N]: `
    /// wrapper, and the box script relabel also around a wrap whose byte
    /// count runs past the input. Any other inner error under the same
    /// prefix does not.
    #[test]
    fn relabeled_out_of_input_errors_are_exact() {
        let ends = [
            ReadError::UnexpectedEnd { pos: 48, needed: 1 },
            ReadError::Vlq(ergo_primitives::vlq::VlqError::UnexpectedEnd),
        ];
        let tx = |inner: &ReadError| ReadError::InvalidData(format!("tx[3]: {inner}"));
        for prefix in HARD_RELABEL_PREFIXES {
            for end in &ends {
                let relabeled = ReadError::HardReject(format!("{prefix}{end}"));
                assert!(is_out_of_input(&relabeled), "{relabeled}");
                assert!(is_out_of_input(&tx(&relabeled)), "{relabeled}");
                for other in [
                    // Only as a hard rejection.
                    ReadError::InvalidData(format!("{prefix}{end}")),
                    // One relabel, exactly, with nothing around it.
                    ReadError::HardReject(format!("{prefix}{prefix}{end}")),
                    ReadError::HardReject(format!("{prefix}{relabeled}")),
                    ReadError::HardReject(format!("{prefix}{end} trailing text")),
                    ReadError::HardReject(format!("prefix {prefix}{end}")),
                    ReadError::HardReject(end.to_string()),
                    ReadError::InvalidData(format!("tx[03]: {relabeled}")),
                    ReadError::InvalidData(format!("tx[3]: {}", tx(&relabeled))),
                ] {
                    assert!(!is_out_of_input(&other), "{other}");
                }
            }
            let wrap = ReadError::InvalidData(
                "ErgoTree declared size 99 yields an out-of-range UnparsedErgoTree byte count 101"
                    .into(),
            );
            let relabeled = ReadError::HardReject(format!("{prefix}{wrap}"));
            let box_script = prefix == "nested sizeless box script: ";
            assert_eq!(is_out_of_input(&relabeled), box_script, "{relabeled}");
            assert_eq!(is_out_of_input(&tx(&relabeled)), box_script, "{relabeled}");
            for other in [
                // Only as a hard rejection.
                ReadError::InvalidData(format!("{prefix}{wrap}")),
                // Exactly the wrap message.
                ReadError::HardReject(format!("{prefix}{wrap} trailing text")),
                ReadError::HardReject(format!(
                    "{prefix}invalid data: ErgoTree declared size 99 yields an out-of-range \
                     UnparsedErgoTree byte count -1"
                )),
            ] {
                assert!(!is_out_of_input(&other), "{other}");
            }
            for inner in [
                // The constant's own error in run 48063239620 (box-field-lookahead).
                ReadError::InvalidData("SBigInt value too long: 26833 bytes (max 32)".into()),
                ReadError::InvalidData(
                    "sizeless ErgoTree root has type SBoolean, expected SigmaProp \
                     (CheckDeserializedScriptIsSigmaProp, rule 1001)"
                        .into(),
                ),
                ReadError::SigmaValidation {
                    rule_id: 1011,
                    args: vec![99, 1],
                    message: "unknown method 99:1".into(),
                },
                ReadError::InvalidData("invalid public key".into()),
                ReadError::DepthLimitExceeded { max: 110 },
            ] {
                let relabeled = ReadError::HardReject(format!("{prefix}{inner}"));
                assert!(!is_out_of_input(&relabeled), "{relabeled}");
                assert!(!is_out_of_input(&tx(&relabeled)), "{relabeled}");
            }
        }
        for message in [
            "SHeader value requires ErgoTree version >= 3 (Scala SerializerException)",
            "SHeader value requires ErgoTree version >= 3 (got 2)",
            "type prefix 0 is not a valid type code (Scala InvalidTypePrefix)",
        ] {
            assert!(!is_out_of_input(&ReadError::HardReject(message.into())));
        }
    }

    /// Runs 47635283952, 47805164818 and 48838017978: the parse of a nested
    /// script reached an `SHeader` value, or a box script without a size
    /// field, past the bytes the constant consumes. Our bytes and the
    /// consumed prefix alone both run out of input behind the relabel, so the
    /// consumed-prefix case applies; sigma-state 6.0.6 rejects both the same
    /// way (nightly_roundtrip_2026_12_13.tsv). The splice does not apply.
    #[test]
    fn relabeled_lookahead_seeds_run_out_of_input_on_the_consumed_prefix() {
        for (name, relabel) in [
            ("nightly-2026-12-06-header-lookahead", "SHeader value: "),
            ("nightly-2026-12-07-header-lookahead", "SHeader value: "),
            (
                "nightly-2026-12-11-sizeless-script-lookahead",
                "nested sizeless box script: ",
            ),
        ] {
            let input = corpus_seed("constant", name);
            let mut reader = activated_reader(&input);
            let value = read_constant_fresh(&mut reader).unwrap();
            let consumed = reader.position();
            assert!(consumed < input.len(), "{name}");
            let mut writer = VlqWriter::new();
            write_constant_pair(&mut writer, &value).unwrap();
            let written = writer.result();
            for bytes in [&written[..], &input[..consumed]] {
                let error = read_constant_fresh(&mut activated_reader(bytes)).unwrap_err();
                assert!(
                    matches!(&error, ReadError::HardReject(m) if m.starts_with(relabel)),
                    "{name}: {error:?}"
                );
                assert!(is_out_of_input(&error), "{name}: {error:?}");
            }
            assert!(
                !reads_back_with_received_boxes(
                    &value,
                    &written,
                    &read_constant_fresh,
                    &write_constant_pair
                ),
                "{name}"
            );
            assert_eq!(
                (registry(Some("constant"))[0].run)(&input),
                Outcome::WriteRejected,
                "{name}"
            );
        }
    }

    /// Checks one box-field-lookahead seed and returns the error our bytes
    /// fail with: no retained box is written verbatim, one of them reads
    /// alone with a parsed script (so the opaque-box case does not apply),
    /// the consumed prefix does not run out of input, and the bytes read back
    /// with each box's received bytes in place of its written form.
    fn box_field_lookahead_error<T, D, E>(
        name: &str,
        input: &[u8],
        decode: D,
        encode: E,
    ) -> ReadError
    where
        T: PartialEq + ParityNormalize + std::fmt::Debug,
        D: Fn(&mut VlqReader) -> Result<T, ReadError>,
        E: Fn(&mut VlqWriter, &T) -> Result<(), WriteError>,
    {
        let mut reader = activated_reader(input);
        let value = decode(&mut reader).unwrap();
        let consumed = reader.position();
        assert!(!value.has_pending_upcast_strip(), "{name}");
        let mut writer = VlqWriter::new();
        encode(&mut writer, &value).unwrap();
        let written = writer.result();
        assert_ne!(written, input, "{name}");
        let error = decode(&mut activated_reader(&written)).unwrap_err();
        let boxes = value.retained_boxes();
        assert!(!boxes.is_empty(), "{name}");
        for bx in &boxes {
            assert!(!contains(&written, bx.received), "{name}");
            assert!(
                bx.written.iter().any(|form| contains(&written, form)),
                "{name}"
            );
        }
        // At least one box read alone parses its script.
        assert!(
            boxes.iter().any(|bx| !box_script_is_opaque(bx.received)),
            "{name}"
        );
        // Every box reads alone, the standalone box writer gives the written
        // form in our bytes, and at least one box keeps a tree unparsed.
        let alone: Vec<_> = boxes
            .iter()
            .map(|bx| read_box_alone(bx.received).unwrap())
            .collect();
        for (bx, alone) in boxes.iter().zip(&alone) {
            assert!(
                bx.written
                    .iter()
                    .any(|form| contains(&written, form) && alone.writes(form)),
                "{name}"
            );
        }
        assert!(alone.iter().any(|a| a.degraded_trees > 0), "{name}");
        assert!(
            !decode(&mut activated_reader(&input[..consumed])).is_err_and(|e| is_out_of_input(&e)),
            "{name}"
        );
        assert!(
            reads_back_with_received_boxes(&value, &written, &decode, &encode),
            "{name}"
        );
        error
    }

    /// Runs 47635283952, 48063239620, 48321111535 and 48591261421: a
    /// size-delimited tree nested in a retained box reads past its declared
    /// size into the box's later fields, which the writer re-encodes, so the
    /// written box no longer reads. Only the splice applies; sigma-state
    /// 6.0.6 accepts the spliced bytes and writes exactly ours
    /// (box-field-lookahead rows in nightly_roundtrip_2026_12_13.tsv).
    #[test]
    fn box_field_lookahead_seeds_read_back_with_received_boxes() {
        use ergo_ser::{ergo_tree, transaction};
        let constant = |name: &str| {
            let input = corpus_seed("constant", name);
            let error =
                box_field_lookahead_error(name, &input, read_constant_fresh, write_constant_pair);
            assert_eq!(
                (registry(Some("constant"))[0].run)(&input),
                Outcome::WriteRejected,
                "{name}"
            );
            error
        };
        // The written bytes fail in different ways, not only by running out.
        let error = constant("nightly-2026-12-08-box-field-lookahead");
        assert_eq!(
            error.to_string(),
            "hard deserialization rejection: nested sizeless box script: \
             invalid data: SBigInt value too long: 26833 bytes (max 32)"
        );
        assert!(!is_out_of_input(&error));
        for name in [
            "nightly-2026-12-09-box-field-lookahead",
            "nightly-2026-12-10-box-field-lookahead",
        ] {
            assert!(matches!(
                constant(name),
                ReadError::HardReject(m) if m == "type prefix 0 is not a valid type code (Scala InvalidTypePrefix)"
            ));
        }

        let name = "nightly-2026-12-08-box-field-lookahead";
        let input = corpus_seed("sigma_expr", name);
        let error = box_field_lookahead_error(
            name,
            &input,
            read_ergo_tree_gated,
            ergo_tree::write_ergo_tree,
        );
        assert!(matches!(
            error,
            ReadError::UnexpectedEnd {
                pos: 166,
                needed: 1798
            }
        ));
        for surface in ["sigma_expr", "ergo_tree"] {
            assert_eq!(
                (registry(Some(surface))[0].run)(&input),
                Outcome::WriteRejected
            );
        }

        let name = "nightly-2026-12-06-box-field-lookahead";
        let input = corpus_seed("transaction", name);
        let error = box_field_lookahead_error(
            name,
            &input,
            transaction::read_transaction,
            transaction::write_transaction,
        );
        assert!(matches!(
            error,
            ReadError::UnexpectedEnd {
                pos: 175,
                needed: 32
            }
        ));
        assert_eq!(
            (registry(Some("transaction"))[0].run)(&input),
            Outcome::WriteRejected
        );
    }

    /// The splice is evidence only when our exact bytes read back. A real
    /// seed whose written bytes are changed after the write still reports a
    /// Bug: an extra trailing byte (the read does not consume it), a changed
    /// value outside the box (it no longer reads as the value we wrote), or a
    /// changed byte inside the written box (no form of the box is found).
    #[test]
    fn box_field_lookahead_needs_our_exact_bytes_to_read_back() {
        let input = corpus_seed("constant", "nightly-2026-12-09-box-field-lookahead");
        let outcome = |edit: fn(&mut Vec<u8>)| {
            rw_check(
                &input,
                read_constant_fresh,
                |w, value| {
                    let mut inner = VlqWriter::new();
                    write_constant_pair(&mut inner, value)?;
                    let mut bytes = inner.result();
                    edit(&mut bytes);
                    w.put_bytes(&bytes);
                    Ok(())
                },
                |_| false,
            )
        };
        assert_eq!(outcome(|_| {}), Outcome::WriteRejected);
        // (Short, (Boolean, Box)): type 3f3d63, Short 40, Boolean 01, then
        // the 99-byte written box.
        let mut reader = activated_reader(&input);
        let value = read_constant_fresh(&mut reader).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        assert_eq!(written[..5], [0x3f, 0x3d, 0x63, 0x40, 0x01]);
        let boxes = value.retained_boxes();
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].written[0], &written[5..]);
        for (what, edit) in [
            ("trailing byte", (|b| b.push(0)) as fn(&mut Vec<u8>)),
            ("Short value", |b| b[3] = 0x42),
            ("written box", |b| {
                let last = b.len() - 1;
                b[last] ^= 0x01;
            }),
        ] {
            assert!(
                matches!(outcome(edit), Outcome::Bug(_)),
                "{what}: {:?}",
                outcome(edit)
            );
        }
    }

    #[test]
    fn splice_puts_received_boxes_back_in_wire_order() {
        let bx = |received: &'static [u8], written: &[&'static [u8]]| parity::RetainedBox {
            received,
            written: written.to_vec(),
            in_unevaluated: false,
        };
        let splice_received_boxes = |written: &[u8], boxes: &[parity::RetainedBox<'static>]| {
            splice_received_boxes(written, boxes).map(|(spliced, put_back)| {
                let put_back: Vec<_> = put_back
                    .into_iter()
                    .map(|bx| (bx.at, bx.received, bx.form))
                    .collect();
                (spliced, put_back)
            })
        };
        // A written form (canonical or legacy) is replaced, and reported with
        // its box's received bytes; a verbatim box stays.
        assert_eq!(
            splice_received_boxes(
                &[0, 0xb1, 1, 0xa3, 2, 0xc4],
                &[
                    bx(&[0xa1, 0xa2], &[&[0xb1]]),
                    bx(&[0xa3], &[&[0xb3]]),
                    bx(&[0xa4], &[&[0xb4], &[0xc4]]),
                ]
            ),
            Some((
                vec![0, 0xa1, 0xa2, 1, 0xa3, 2, 0xa4],
                vec![(1, &[0xa1, 0xa2][..], &[0xb1][..]), (6, &[0xa4], &[0xc4])]
            ))
        );
        // No box, a box in neither form, or boxes out of wire order.
        assert_eq!(splice_received_boxes(&[1], &[]), None);
        assert_eq!(
            splice_received_boxes(&[0, 0xc1, 1], &[bx(&[0xa1], &[&[0xb1]])]),
            None
        );
        assert_eq!(
            splice_received_boxes(
                &[0xb2, 0xb1],
                &[bx(&[0xa1], &[&[0xb1]]), bx(&[0xa2], &[&[0xb2]])]
            ),
            None
        );
        // Two boxes cannot share one occurrence.
        assert_eq!(
            splice_received_boxes(&[0xb1], &[bx(&[0xa1], &[&[0xb1]]), bx(&[0xa1], &[&[0xb1]])]),
            None
        );
        // The earliest form wins; on a tie the received bytes.
        assert_eq!(
            splice_received_boxes(&[0xb1, 0xa1], &[bx(&[0xa1], &[&[0xb1]])]),
            Some((vec![0xa1, 0xa1], vec![(0, &[0xa1][..], &[0xb1][..])]))
        );
        assert_eq!(
            splice_received_boxes(&[0xa1, 0xb1], &[bx(&[0xa1], &[&[0xa1, 0xb1]])]),
            Some((vec![0xa1, 0xb1], vec![]))
        );
    }

    /// The splice in `rw_check`, on a box retained as received bytes that
    /// read alone with a parsed script (so the opaque-box case does not
    /// apply), behind one byte. Our bytes always fail to read; the spliced
    /// bytes read when they are one of `accepted`.
    #[test]
    fn box_field_lookahead_requires_a_changed_output_and_a_stable_write() {
        use ergo_ser::sigma_value::SigmaValue;
        let (received, form) = lookahead_box();
        let mut other_form = form.clone();
        *other_form.last_mut().unwrap() ^= 0x01;
        let (plain, plain_form) = overlong_height_box();
        let behind = |bytes: &[u8]| [&[0][..], bytes].concat();
        let input = behind(&received);
        let written = behind(&form);
        // (received box, its written form, our outputs, accepted, expected Bug)
        for (bx, bx_form, outputs, accepted, expected_bug) in [
            (
                &received,
                &form,
                vec![written.clone()],
                vec![input.clone()],
                false,
            ),
            // The spliced bytes do not read.
            (&received, &form, vec![written.clone()], vec![], true),
            // The spliced bytes read, but write other bytes.
            (
                &received,
                &form,
                vec![written.clone(), [&written[..], &[0]].concat()],
                vec![input.clone()],
                true,
            ),
            // The same: with no cast to strip, the same value written to new
            // bytes is no pass, even when those bytes would reach a fixed
            // point once spliced.
            (
                &received,
                &form,
                vec![written.clone(), [&form[..], &[0]].concat()],
                vec![input.clone(), [&received[..], &[0]].concat()],
                true,
            ),
            // No form of the box in our bytes.
            (
                &received,
                &form,
                vec![vec![0, 0xc1]],
                vec![input.clone()],
                true,
            ),
            // Our bytes are the input.
            (
                &received,
                &form,
                vec![input.clone()],
                vec![input.clone()],
                true,
            ),
            // A written form that the standalone box writer does not give.
            (
                &received,
                &other_form,
                vec![behind(&other_form)],
                vec![input.clone()],
                true,
            ),
            // A box that keeps no size-delimited tree unparsed.
            (
                &plain,
                &plain_form,
                vec![behind(&plain_form)],
                vec![behind(&plain)],
                true,
            ),
        ] {
            let value = SigmaValue::CanonicalBoxBytes {
                bytes: bx.clone(),
                canonical_bytes: Ok(bx_form.clone()),
                legacy_bytes: None,
                read_store: Default::default(),
            };
            let decodes = std::cell::Cell::new(0);
            let encodes = std::cell::Cell::new(0);
            let outcome = rw_check(
                &behind(bx),
                |reader| {
                    let call = decodes.get();
                    decodes.set(call + 1);
                    let bytes = reader.get_bytes(reader.remaining())?;
                    if call == 0 || (call > 1 && accepted.iter().any(|a| a == bytes)) {
                        Ok(value.clone())
                    } else {
                        Err(ReadError::InvalidData("injected re-decode failure".into()))
                    }
                },
                |writer, _| {
                    let call = encodes.get();
                    encodes.set(call + 1);
                    writer.put_bytes(&outputs[call.min(outputs.len() - 1)]);
                    Ok(())
                },
                |_| false,
            );
            assert_eq!(
                matches!(outcome, Outcome::Bug(_)),
                expected_bug,
                "{outputs:?}: {outcome:?}"
            );
        }
    }

    /// Runs 47635283952, 47805164818, 48321111535 and 48838017978, and the
    /// mutation-*-strip-lookahead-* rows: each write strips one pre-v3 Upcast
    /// after a retained box whose script reads past the box, or rewrites
    /// another retained box, until the pass in which that read fails inside
    /// the box: by running out of input, or on the bytes the pass left it.
    /// sigma-state 6.0.6 writes exactly these bytes at every pass and rejects
    /// the same pass for the same reason (strip-lookahead rows in
    /// nightly_roundtrip_2026_12_13.tsv).
    #[test]
    fn strip_lookahead_seeds_fail_in_the_box_on_the_same_pass() {
        let out_of_input: fn(&ReadError) -> bool = is_out_of_input;
        for (name, lengths, failure) in [
            (
                "nightly-2026-12-06-strip-lookahead",
                &[217, 215, 213, 211, 209, 207, 205][..],
                out_of_input,
            ),
            (
                "nightly-2026-12-07-strip-lookahead",
                &[242, 240, 238][..],
                out_of_input,
            ),
            (
                "nightly-2026-12-09-strip-lookahead",
                &[237, 235, 233][..],
                out_of_input,
            ),
            (
                "nightly-2026-12-11-strip-lookahead",
                &[270, 268, 266, 264][..],
                out_of_input,
            ),
            (
                "mutation-2026-12-13-strip-lookahead-vlq-overflow",
                &[251, 249, 247][..],
                |e| matches!(e, ReadError::Vlq(ergo_primitives::vlq::VlqError::Overflow)),
            ),
            (
                "mutation-2026-12-13-strip-lookahead-u32-range",
                &[270, 268][..],
                |e| matches!(e, ReadError::ValueTooLarge { got: u64::MAX, .. }),
            ),
            (
                "mutation-2026-12-13-strip-lookahead-bigint-size",
                &[264, 262, 260][..],
                |e| e.to_string() == "invalid data: SBigInt value too long: 126 bytes (max 32)",
            ),
            // A second box is rewritten at every pass.
            (
                "mutation-2026-12-13-strip-lookahead-rewritten-box",
                &[844, 840][..],
                out_of_input,
            ),
            // The second pass strips no cast of the tree; it rewrites two
            // boxes, which strip a cast in their own scripts.
            (
                "mutation-2026-12-13-strip-lookahead-box-strip",
                &[745, 741][..],
                out_of_input,
            ),
        ] {
            let input = corpus_seed("sigma_expr", name);
            let mut read_from = input.clone();
            let mut tree = read_ergo_tree_gated(&mut activated_reader(&input)).unwrap();
            let mut written = Vec::new();
            let error = loop {
                let mut writer = VlqWriter::new();
                ergo_ser::ergo_tree::write_ergo_tree(&mut writer, &tree).unwrap();
                let bytes = writer.result();
                written.push(bytes.len());
                assert!(
                    tree.has_pending_upcast_strip()
                        || tree
                            .retained_boxes()
                            .iter()
                            .any(|bx| !contains(&bytes, bx.received)),
                    "{name}"
                );
                match read_ergo_tree_gated(&mut activated_reader(&bytes)) {
                    Ok(next) => {
                        tree = next;
                        read_from = bytes;
                    }
                    Err(error) => {
                        assert!(
                            fails_in_box_reading_past_itself(
                                &tree.retained_boxes(),
                                &read_from,
                                &bytes,
                                &error
                            ),
                            "{name}"
                        );
                        break error;
                    }
                }
                assert!(written.len() <= lengths.len(), "{name}");
            };
            assert_eq!(written, lengths, "{name}");
            assert!(failure(&error), "{name}: {error:?}");
            for surface in ["sigma_expr", "ergo_tree"] {
                assert_eq!(
                    (registry(Some(surface))[0].run)(&input),
                    Outcome::WriteRejected,
                    "{name}"
                );
            }
        }
    }

    /// The strip-pass case in isolation, on a pre-v3 cast chain beside
    /// retained boxes. It applies only when the new bytes fail with exactly
    /// the error of a box in them, verbatim and read in place, that runs out
    /// of input when read alone; after a write that still had a cast to strip
    /// or rewrote a box; with every other box verbatim or in the written form
    /// the standalone box writer gives for it.
    #[test]
    fn strip_lookahead_exemption_requires_its_evidence() {
        use ergo_ser::sigma_value::SigmaValue;
        // Value 1, then a script without a size field, `sigmaProp(`, that
        // runs out.
        let short_box = hex::decode("0100d1").unwrap();
        assert!(box_runs_out_alone(&short_box));
        // A box value whose VLQ overflows: the box fails alone, but not by
        // running out of input (nor as a hard rejection, which the strip
        // loop takes as a type failure).
        let bad_box = hex::decode("ffffffffffffffffffff01").unwrap();
        assert!(matches!(
            ergo_ser::ergo_box::read_ergo_box(&mut activated_reader(&bad_box)),
            Err(ReadError::Vlq(ergo_primitives::vlq::VlqError::Overflow))
        ));
        assert!(!box_runs_out_alone(&bad_box));
        let whole_box = whole_box_bytes();
        // A second box, received as `lookahead` and written as one of these.
        let (lookahead, form) = lookahead_box();
        let mut other_form = form.clone();
        *other_form.last_mut().unwrap() ^= 0x01;
        enum Fail {
            InPlace,
            End,
            Other,
        }
        // (levels read first, box, box in the new bytes, the second box's
        // written form and whether the new bytes have it rather than the
        // received bytes, the error, expected Bug)
        for (levels, bx, box_written, second, fail, expected_bug) in [
            (3, &short_box, true, None, Fail::InPlace, false),
            // Out of input, but not the box's error.
            (3, &short_box, true, None, Fail::End, true),
            (3, &short_box, true, None, Fail::Other, true),
            // The box is not in the new bytes.
            (3, &short_box, false, None, Fail::InPlace, true),
            // The box reads alone.
            (3, &whole_box, true, None, Fail::End, true),
            // The box fails alone, but not by running out of input.
            (3, &bad_box, true, None, Fail::InPlace, true),
            // The second write had no cast left to strip (the second read is
            // the bare constant) and rewrote no box, so its bytes are not a
            // strip pass.
            (1, &short_box, true, None, Fail::InPlace, true),
            // It rewrote a box, as the standalone box writer writes it.
            (
                1,
                &short_box,
                true,
                Some((&form, true)),
                Fail::InPlace,
                false,
            ),
            (
                3,
                &short_box,
                true,
                Some((&form, false)),
                Fail::InPlace,
                false,
            ),
            // A written form that the standalone box writer does not give.
            (
                1,
                &short_box,
                true,
                Some((&other_form, true)),
                Fail::InPlace,
                true,
            ),
            (
                3,
                &short_box,
                true,
                Some((&other_form, true)),
                Fail::InPlace,
                true,
            ),
        ] {
            let (second_written, second_in_new) = match second {
                Some((written, true)) => (Some(written), &written[..]),
                Some((written, false)) => (Some(written), &lookahead[..]),
                None => (None, &[][..]),
            };
            let box_bytes: &[u8] = if box_written { bx } else { &[] };
            let next = [&[0x11][..], second_in_new, box_bytes].concat();
            let error = || match fail {
                Fail::InPlace => {
                    let mut reader = activated_reader(&next);
                    reader.set_position(1 + second_in_new.len());
                    ergo_ser::ergo_box::read_accepted_ergo_box(&mut reader).unwrap_err()
                }
                Fail::End => ReadError::UnexpectedEnd { pos: 0, needed: 1 },
                Fail::Other => ReadError::InvalidData("injected re-decode failure".into()),
            };
            // The second box reads as received bytes and is written as such;
            // read from those bytes, it is to be written in `second_written`.
            let boxes = |call: usize| {
                let second = second_written.map(|written| {
                    if call == 0 {
                        SigmaValue::OpaqueBoxBytes(lookahead.clone())
                    } else {
                        SigmaValue::CanonicalBoxBytes {
                            bytes: lookahead.clone(),
                            canonical_bytes: Ok(written.clone()),
                            legacy_bytes: None,
                            read_store: Default::default(),
                        }
                    }
                });
                SigmaValue::Tuple(
                    second
                        .into_iter()
                        .chain([SigmaValue::OpaqueBoxBytes(bx.clone())])
                        .collect(),
                )
            };
            let decodes = std::cell::Cell::new(0);
            let encodes = std::cell::Cell::new(0);
            let outcome = rw_check(
                &[0],
                |_| {
                    let call = decodes.get();
                    decodes.set(call + 1);
                    let tree = match call {
                        0 => cast_chain(0, 0x7e, levels),
                        1 if levels > 1 => cast_chain(0, 0x7e, levels - 1),
                        1 => strip_cast(&cast_tree(0, 0x7e)),
                        _ => return Err(error()),
                    };
                    Ok((tree, boxes(call)))
                },
                |writer, _| {
                    let call = encodes.get();
                    encodes.set(call + 1);
                    if call == 0 {
                        writer.put_u8(0x10);
                        writer.put_bytes(&lookahead);
                        writer.put_bytes(bx);
                    } else {
                        writer.put_bytes(&next);
                    }
                    Ok(())
                },
                |_| false,
            );
            assert_eq!(decodes.get(), 3);
            assert_eq!(
                matches!(outcome, Outcome::Bug(_)),
                expected_bug,
                "{levels} {bx:?} {box_written} {second:?}: {outcome:?}"
            );
        }
    }

    /// A retained box whose received bytes appear twice: the failure is
    /// matched at any copy of them, here the second, which runs out of input
    /// where the first reads in place as a whole box.
    #[test]
    fn box_reading_past_itself_is_found_at_any_copy() {
        use ergo_ser::sigma_value::SigmaValue;
        let short_box = hex::decode("0100d1").unwrap();
        let mut bytes = [&[0x11][..], &short_box].concat();
        bytes.extend(hex::decode("7f000000").unwrap());
        bytes.extend([0; 33]);
        let second = bytes.len();
        bytes.extend(&short_box);
        let read_at = |at: usize| {
            let mut reader = activated_reader(&bytes);
            reader.set_position(at);
            ergo_ser::ergo_box::read_accepted_ergo_box(&mut reader)
        };
        assert!(read_at(1).is_ok());
        let error = read_at(second).unwrap_err();
        let value = SigmaValue::Tuple(vec![SigmaValue::OpaqueBoxBytes(short_box.clone())]);
        let boxes = value.retained_boxes();
        assert!(fails_in_box_reading_past_itself(
            &boxes,
            &[],
            &bytes,
            &error
        ));
        let other = ReadError::UnexpectedEnd { pos: 0, needed: 1 };
        assert!(!fails_in_box_reading_past_itself(
            &boxes,
            &[],
            &bytes,
            &other
        ));
    }

    /// The lookahead-off-curve-point row in nightly_roundtrip_2026_12_14.tsv:
    /// the codec reads our bytes, but the point check the node runs after the
    /// parse fails, as sigma-state's read of them does. The input's read rests
    /// on bytes past the ones it consumes, so the failure is exempt.
    #[test]
    fn written_bytes_fail_the_point_check_after_a_lookahead() {
        let input = corpus_seed("constant", "mutation-2026-12-14-lookahead-off-curve-point");
        let mut reader = activated_reader(&input);
        let value = read_constant_fresh(&mut reader).unwrap();
        let consumed = reader.position();
        assert!(consumed < input.len());
        assert!(consumed_prefix_runs_out(
            input.as_slice(),
            consumed,
            &read_constant_fresh
        ));
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        let mut reader = activated_reader(&written);
        assert!(read_constant_fresh(&mut reader).is_ok());
        assert!(matches!(
            read_as_node(&read_constant_fresh, &mut activated_reader(&written)),
            Err(ReadError::InvalidData(_))
        ));
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
        // Our bytes as an input are rejected, as the reference rejects them.
        assert_eq!(
            (registry(Some("constant"))[0].run)(&written),
            Outcome::Rejected
        );
    }

    fn written_tree(tree: &ergo_ser::ergo_tree::ErgoTree) -> Vec<u8> {
        let mut writer = VlqWriter::new();
        ergo_ser::ergo_tree::write_ergo_tree(&mut writer, tree).unwrap();
        writer.result()
    }

    #[test]
    fn a_later_pass_fails_only_the_point_check() {
        let decode = read_ergo_tree_gated;
        let input = corpus_seed(
            "sigma_expr",
            "mutation-2026-12-14-strip-pass-off-curve-point",
        );
        let first = corpus_seed(
            "sigma_expr",
            "mutation-2026-12-14-first-pass-off-curve-point",
        );
        let value = read_as_node(&decode, &mut activated_reader(&input)).unwrap();
        assert_eq!(written_tree(&value), first);
        let again = read_as_node(&decode, &mut activated_reader(&first)).unwrap();
        let second = written_tree(&again);
        assert_ne!(second, first);
        let error = read_as_node(&decode, &mut activated_reader(&second)).unwrap_err();
        assert!(fails_only_the_point_check(&error, &second, &again, &decode));
        // Another error, or a value the bytes do not read back as, is not
        // exempt.
        let other = ReadError::InvalidData("another error".into());
        assert!(!fails_only_the_point_check(
            &other, &second, &again, &decode
        ));
        let unrelated = corpus_seed("sigma_expr", "mutation-2026-12-13-rewritten-box-lookahead");
        let unrelated = read_as_node(&decode, &mut activated_reader(&unrelated)).unwrap();
        assert!(!fails_only_the_point_check(
            &error, &second, &unrelated, &decode
        ));
        for bytes in [&input, &first] {
            assert_eq!(
                (registry(Some("sigma_expr"))[0].run)(bytes),
                Outcome::WriteRejected
            );
        }
        // The second pass as an input is rejected, as the reference rejects it.
        assert_eq!(
            (registry(Some("sigma_expr"))[0].run)(&second),
            Outcome::Rejected
        );
    }

    #[test]
    fn a_box_reading_further_does_not_block_the_script_lookahead_exemption() {
        let decode = read_ergo_tree_gated;
        let input = corpus_seed("sigma_expr", "mutation-2026-12-14-two-box-script-lookahead");
        let value = read_as_node(&decode, &mut activated_reader(&input)).unwrap();
        let written = written_tree(&value);
        let error = read_as_node(&decode, &mut activated_reader(&written)).unwrap_err();
        let boxes = value.retained_boxes();
        let reads_in_place = |bx: &parity::RetainedBox<'_>| {
            checked_forms(bx, &input, &written).into_iter().any(|form| {
                occurrences(&written, form)
                    .any(|at| read_box_in_place(&written, at, form.len()).is_some())
            })
        };
        // One box's script reads past its declared size in our bytes ...
        assert!(boxes.iter().any(|bx| {
            script_unparsed_where_received(bx, &input)
                && checked_forms(bx, &input, &written).into_iter().any(|form| {
                    occurrences(&written, form).any(|at| script_reads_past_its_size(&written, at))
                })
        }));
        // ... and another box, which ran out of input alone where received,
        // does not read in place there either.
        let further = boxes
            .iter()
            .find(|bx| box_runs_out_alone(bx.received) && !reads_in_place(bx))
            .unwrap();
        assert!(!script_unparsed_where_received(further, &input));
        assert!(reads_further_where_received(further, &input));
        assert!(fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
        assert_eq!(
            (registry(Some("sigma_expr"))[0].run)(&input),
            Outcome::WriteRejected
        );
        assert_eq!(
            (registry(Some("sigma_expr"))[0].run)(&written),
            Outcome::Rejected
        );
    }

    /// The two mutation-*-box-field-lookahead-strip rows: the spliced bytes
    /// strip one more pre-v3 cast when written, and spliced again they write
    /// the same bytes. sigma-state 6.0.6 accepts both spliced forms and
    /// writes exactly the bytes below (nightly_roundtrip_2026_12_13.tsv).
    #[test]
    fn box_field_lookahead_mutants_follow_the_strip_pass() {
        use ergo_ser::ergo_tree::{write_ergo_tree, ErgoTree};
        let write = |tree: &ErgoTree| {
            let mut writer = VlqWriter::new();
            write_ergo_tree(&mut writer, tree).unwrap();
            writer.result()
        };
        for (name, passes) in [
            (
                "mutation-2026-12-13-box-field-lookahead-strip-1",
                [(845, 841), (843, 841)],
            ),
            (
                "mutation-2026-12-13-box-field-lookahead-strip-2",
                [(852, 848), (850, 848)],
            ),
        ] {
            let input = corpus_seed("sigma_expr", name);
            let mut value = read_ergo_tree_gated(&mut activated_reader(&input)).unwrap();
            let mut written = write(&value);
            assert!(value.has_pending_upcast_strip(), "{name}");
            assert!(read_ergo_tree_gated(&mut activated_reader(&written)).is_err());
            for (index, (spliced_len, written_len)) in passes.into_iter().enumerate() {
                let (spliced, _) =
                    splice_received_boxes(&written, &value.retained_boxes()).unwrap();
                assert_eq!(spliced.len(), spliced_len, "{name}");
                let read = read_ergo_tree_gated(&mut activated_reader(&spliced)).unwrap();
                let rewritten = write(&read);
                assert_eq!(rewritten.len(), written_len, "{name}");
                // The first pass strips a cast; the second is the fixed point.
                assert_eq!(read.has_pending_upcast_strip(), index == 0, "{name}");
                assert_eq!(rewritten == written, index == 1, "{name}");
                assert!(read_ergo_tree_gated(&mut activated_reader(&rewritten)).is_err());
                written = rewritten;
                value = read;
            }
            let v1 = read_ergo_tree_gated(&mut activated_reader(&input)).unwrap();
            assert!(reads_back_with_received_boxes(
                &v1,
                &write(&v1),
                &read_ergo_tree_gated,
                &write_ergo_tree
            ));
            for surface in ["sigma_expr", "ergo_tree"] {
                assert_eq!(
                    (registry(Some(surface))[0].run)(&input),
                    Outcome::WriteRejected,
                    "{name}"
                );
            }
        }
    }

    /// The strip passes of the splice in isolation. A pre-v3 cast chain of
    /// `n` levels beside the box of [`lookahead_box`], written as
    /// `[n - 1, written form]` (which never reads). The spliced bytes
    /// `[k, received box]` read as a chain of `k`.
    #[test]
    fn box_field_lookahead_follows_strip_passes_only_as_modeled() {
        use ergo_ser::opcode::{Expr, IrNode, Payload};
        use ergo_ser::sigma_value::SigmaValue;
        let (received, form) = lookahead_box();
        let boxed = SigmaValue::CanonicalBoxBytes {
            bytes: received.clone(),
            canonical_bytes: Ok(form.clone()),
            legacy_bytes: None,
            read_store: Default::default(),
        };
        let chain = |version: u8, levels: u8| match levels {
            0 => strip_cast(&cast_tree(version, 0x7e)),
            _ => cast_chain(version, 0x7e, levels.into()),
        };
        let levels = |tree: &ergo_ser::ergo_tree::ErgoTree| {
            let mut count = 0u8;
            let mut expr = &tree.body;
            while let Expr::Op(IrNode {
                payload: Payload::NumericCast { input, .. },
                ..
            }) = expr
            {
                count += 1;
                expr = input;
            }
            count
        };
        // (tree version, levels read at which the constant changes, writer
        // strips casts, expected Bug)
        for (version, changed_at, strips, expected_bug) in [
            (0, None, true, false),
            // A pass reads as another value than the one written before it.
            (0, Some(1), true, true),
            // A writer that does not strip the pending cast.
            (0, None, false, true),
            // Bytes that change with no pending strip (tree v3).
            (3, None, true, true),
        ] {
            let decode = |reader: &mut VlqReader| {
                let bytes = reader.get_bytes(reader.remaining())?;
                match bytes.split_first() {
                    Some((&count, rest)) if rest == received => {
                        let mut tree = chain(version, count);
                        if changed_at == Some(count) {
                            let mut expr = &mut tree.body;
                            while let Expr::Op(IrNode {
                                payload: Payload::NumericCast { input, .. },
                                ..
                            }) = expr
                            {
                                expr = input;
                            }
                            *expr = Expr::Const {
                                tpe: ergo_ser::sigma_type::SigmaType::SInt,
                                val: SigmaValue::Int(2),
                            };
                        }
                        Ok((tree, boxed.clone()))
                    }
                    _ => Err(ReadError::InvalidData("injected re-decode failure".into())),
                }
            };
            let encode = |writer: &mut VlqWriter, value: &(_, SigmaValue)| {
                let count = levels(&value.0);
                writer.put_u8(if strips {
                    count.saturating_sub(1)
                } else {
                    count
                });
                writer.put_bytes(&form);
                Ok(())
            };
            let input = [&[3][..], &received].concat();
            let outcome = rw_check(&input, decode, encode, |_| false);
            assert_eq!(
                matches!(outcome, Outcome::Bug(_)),
                expected_bug,
                "version {version}, changed at {changed_at:?}, strips {strips}: {outcome:?}"
            );
        }
    }

    /// `with_written_boxes` compares a box in its written form only while it
    /// runs, also when the closure panics.
    #[test]
    fn written_boxes_mode_is_scoped() {
        use ergo_ser::sigma_value::SigmaValue;
        let value = SigmaValue::CanonicalBoxBytes {
            bytes: vec![1],
            canonical_bytes: Ok(vec![2]),
            legacy_bytes: None,
            read_store: Default::default(),
        };
        assert!(value.parity_normalized(false) != value.parity_normalized(true));
        assert!(
            parity::with_written_boxes(|| value.parity_normalized(false))
                == value.parity_normalized(true)
        );
        assert!(
            std::panic::catch_unwind(|| parity::with_written_boxes(|| panic!("inside"))).is_err()
        );
        assert!(value.parity_normalized(false) != value.parity_normalized(true));
    }

    fn copied<'a>(boxes: &[parity::RetainedBox<'a>]) -> Vec<parity::RetainedBox<'a>> {
        boxes
            .iter()
            .map(|bx| parity::RetainedBox {
                received: bx.received,
                written: bx.written.clone(),
                in_unevaluated: bx.in_unevaluated,
            })
            .collect()
    }

    /// A retained box whose script is opaque may reappear in a written form
    /// only in the form the standalone box writer gives for it: the
    /// nightly-2026-10-31-box-rewritten-under-lookahead constant seed holds one
    /// box, written canonically (a non-canonical VLQ height); the same bytes
    /// with another output index in that form are not exempt.
    #[test]
    fn opaque_boxes_reappear_only_in_their_standalone_form() {
        let input = corpus_seed(
            "constant",
            "nightly-2026-10-31-box-rewritten-under-lookahead",
        );
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        assert!(read_constant_fresh(&mut activated_reader(&written)).is_err());
        let boxes = value.retained_boxes();
        let [bx] = &boxes[..] else {
            panic!("one retained box")
        };
        assert!(!contains(&written, bx.received));
        assert!(box_script_is_opaque(bx.received));
        let [form] = &bx
            .written
            .iter()
            .filter(|form| contains(&written, form))
            .collect::<Vec<_>>()[..]
        else {
            panic!("one written form in the bytes")
        };
        assert!(written_form_is_standalone(&input, bx.received, form));
        assert!(boxes_reappear(&boxes, &input, &written));
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );

        let at = find(&written, form).unwrap();
        let mut other_form = form.to_vec();
        *other_form.last_mut().unwrap() ^= 0x01;
        let bytes = [&written[..at], &other_form, &written[at + form.len()..]].concat();
        assert!(!written_form_is_standalone(
            &input,
            bx.received,
            &other_form
        ));
        let mut claimed = copied(&boxes);
        claimed[0].written = vec![&other_form];
        assert!(!boxes_reappear(&claimed, &input, &bytes));
        assert!(!boxes_reappear(&[], &input, &written));
    }

    /// A box constant in a tuple or collection item kept as an expression is
    /// a retained box, as one in a tree body is: the
    /// mutation-2026-12-13-extension-box-lookahead transaction seed holds one
    /// in a context extension value. Its script reads past the box, and the
    /// writer drops the token list it read into; sigma-state writes the same
    /// bytes and rejects them for the same reason.
    #[test]
    fn boxes_in_unevaluated_items_are_retained() {
        use ergo_ser::{opcode::Expr, sigma_type::SigmaType, sigma_value::SigmaValue};
        let input = corpus_seed("transaction", "mutation-2026-12-13-extension-box-lookahead");
        let tx = ergo_ser::transaction::read_transaction(&mut activated_reader(&input)).unwrap();
        let boxes = tx.retained_boxes();
        let [bx] = &boxes[..] else {
            panic!("one retained box")
        };
        assert!(bx.written.iter().all(|form| *form == bx.received));
        assert!(box_runs_out_alone(bx.received));
        assert_eq!(
            (registry(Some("transaction"))[0].run)(&input),
            Outcome::WriteRejected
        );
        let item = |tpe, val| SigmaValue::Unevaluated(Box::new(Expr::Const { tpe, val }));
        assert!(item(SigmaType::SInt, SigmaValue::Int(1))
            .retained_boxes()
            .is_empty());
        let boxed = item(SigmaType::SBox, SigmaValue::OpaqueBoxBytes(vec![1, 2]));
        let boxes = boxed.retained_boxes();
        let [bx] = &boxes[..] else {
            panic!("one retained box")
        };
        assert_eq!(bx.received, [1, 2]);
    }

    /// The mutation-2026-12-13-sizeless-script-wrap-lookahead seeds. The
    /// transaction reads past the bytes it consumes, and the consumed prefix
    /// alone fails where a box script without a size field wraps a nested
    /// tree whose byte count runs past the end; the constant's written bytes
    /// fail the same way. sigma-state rejects those bytes the same way.
    #[test]
    fn sizeless_script_wrap_past_the_input_runs_out() {
        let input = corpus_seed(
            "transaction",
            "mutation-2026-12-13-sizeless-script-wrap-lookahead",
        );
        let mut reader = activated_reader(&input);
        ergo_ser::transaction::read_transaction(&mut reader).unwrap();
        let consumed = reader.position();
        assert!(consumed < input.len());
        let error =
            ergo_ser::transaction::read_transaction(&mut activated_reader(&input[..consumed]))
                .map(|_| ())
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "hard deserialization rejection: nested sizeless box script: invalid data: \
             ErgoTree declared size 74 yields an out-of-range UnparsedErgoTree byte count 76"
        );
        assert!(is_out_of_input(&error));
        for surface in ["transaction", "unsigned_transaction"] {
            assert_eq!(
                (registry(Some(surface))[0].run)(&input),
                Outcome::WriteRejected,
                "{surface}"
            );
        }
        // A constant whose written bytes fail that way.
        let input = corpus_seed(
            "constant",
            "mutation-2026-12-13-sizeless-script-wrap-lookahead",
        );
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let error = read_constant_fresh(&mut activated_reader(&writer.result())).unwrap_err();
        assert_eq!(
            error.to_string(),
            "hard deserialization rejection: nested sizeless box script: invalid data: \
             ErgoTree declared size 89 yields an out-of-range UnparsedErgoTree byte count 91"
        );
        assert!(is_out_of_input(&error));
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
    }

    /// A tree read from the sigma_expr seed `name`, the bytes we write for
    /// it, and the error reading those bytes back gives.
    fn written_tree_error(
        name: &str,
    ) -> (Vec<u8>, ergo_ser::ergo_tree::ErgoTree, Vec<u8>, ReadError) {
        let input = corpus_seed("sigma_expr", name);
        let tree = read_ergo_tree_gated(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        ergo_ser::ergo_tree::write_ergo_tree(&mut writer, &tree).unwrap();
        let written = writer.result();
        let error = read_ergo_tree_gated(&mut activated_reader(&written)).unwrap_err();
        (input, tree, written, error)
    }

    /// Whether the box at `at` in `bytes`, read in place, fails with exactly
    /// `error`.
    fn box_fails_in_place(bytes: &[u8], at: usize, error: &ReadError) -> bool {
        let mut reader = activated_reader(bytes);
        reader.set_position(at);
        ergo_ser::ergo_box::read_accepted_ergo_box(&mut reader)
            .is_err_and(|e| format!("{e:?}") == format!("{error:?}"))
    }

    const SCRIPT_LOOKAHEAD_IN_BOX: &str = "mutation-2026-12-13-script-lookahead-in-box";
    const SCRIPT_LOOKAHEAD_TO_END: &str = "mutation-2026-12-13-script-lookahead-to-end";
    const SCRIPT_LOOKAHEAD_PAST_BOX: &str = "mutation-2026-12-13-script-lookahead-past-box";
    const SCRIPT_LOOKAHEAD_SIZED_TREE: &str = "mutation-2026-12-13-script-lookahead-sized-tree";

    /// Fuzzer-generated trees whose written bytes fail in a box whose script
    /// reads past its declared size: inside the box, at the end of the bytes,
    /// and past the box, also in a tree with a size field, whose body is read
    /// on a reader of its own (so the read of the whole bytes stops at the
    /// body's start, not where the box fails). sigma-state 6.0.6 and 6.0.7
    /// write the same bytes and reject them for the same reason (the
    /// script-lookahead rows in nightly_roundtrip_2026_12_13.tsv).
    #[test]
    fn script_lookahead_seeds_fail_in_a_script_reading_past_its_size() {
        for (name, expected) in [
            (
                SCRIPT_LOOKAHEAD_IN_BOX,
                "UnexpectedEnd { pos: 166, needed: 1798 }",
            ),
            (
                SCRIPT_LOOKAHEAD_TO_END,
                "UnexpectedEnd { pos: 830, needed: 14 }",
            ),
            (
                SCRIPT_LOOKAHEAD_PAST_BOX,
                "HardReject(\"type prefix 0 is not a valid type code (Scala InvalidTypePrefix)\")",
            ),
            (
                SCRIPT_LOOKAHEAD_SIZED_TREE,
                "HardReject(\"type prefix 0 is not a valid type code (Scala InvalidTypePrefix)\")",
            ),
        ] {
            let (input, tree, written, error) = written_tree_error(name);
            assert_eq!(format!("{error:?}"), expected, "{name}");
            let boxes = tree.retained_boxes();
            assert!(
                fails_in_script_reading_past_its_size(&boxes, &input, &written, &error),
                "{name}"
            );
            // Past the box (also in the tree with a size field), the failing
            // box also runs out of input when read alone, and its written form
            // fails in place with the same error.
            assert_eq!(
                fails_in_box_reading_past_itself(&boxes, &input, &written, &error),
                [SCRIPT_LOOKAHEAD_PAST_BOX, SCRIPT_LOOKAHEAD_SIZED_TREE].contains(&name),
                "{name}"
            );
            for surface in ["sigma_expr", "ergo_tree"] {
                assert_eq!(
                    (registry(Some(surface))[0].run)(&input),
                    Outcome::WriteRejected,
                    "{name} {surface}"
                );
            }
        }
    }

    /// A fuzzer-generated tree whose written bytes fail in a box that reads
    /// past its own end and that the writer rewrote: its script, declared
    /// longer than it parses, is written with its actual size and one cast
    /// stripped. sigma-state 6.0.6 and 6.0.7 write the same bytes and reject
    /// them with the same error (the rewritten-box-lookahead row in
    /// nightly_roundtrip_2026_12_14.tsv).
    #[test]
    fn rewritten_box_lookahead_fails_in_the_box_in_its_written_form() {
        let (input, tree, written, error) =
            written_tree_error("mutation-2026-12-13-rewritten-box-lookahead");
        assert_eq!(
            format!("{error:?}"),
            "HardReject(\"type prefix 0 is not a valid type code (Scala InvalidTypePrefix)\")"
        );
        let boxes = tree.retained_boxes();
        // The other exemptions do not explain it: a box whose script parsed is
        // rewritten, and the failing box's script parsed where it was received.
        assert!(!boxes_reappear(&boxes, &input, &written));
        assert!(!fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
        assert!(fails_in_box_reading_past_itself(
            &boxes, &input, &written, &error
        ));
        // The failing box runs out alone, is only in its written form, and
        // fails there.
        let failing: Vec<_> = boxes
            .iter()
            .filter(|bx| box_runs_out_alone(bx.received))
            .collect();
        let [failing] = &failing[..] else {
            panic!("one box runs out alone")
        };
        assert!(!contains(&written, failing.received));
        let [form] = &checked_forms(failing, &input, &written)[..] else {
            panic!("one checked form")
        };
        let at = find(&written, form).unwrap();
        assert!(box_fails_in_place(&written, at, &error));
        // Its own bytes are sound: put back where it was received, the form
        // reads to exactly its end. With its script's root written wrong
        // (type prefix 0), it does not.
        assert!(form_reads_where_received(&input, failing.received, form));
        let mut broken = form.to_vec();
        assert_eq!(broken[4], 0xd1);
        broken[4] = 0;
        assert!(!form_reads_where_received(
            &input,
            failing.received,
            &broken
        ));
        // Without a written form of the failing box, or with any other error,
        // it is not exempt.
        let unwritten: Vec<_> = boxes
            .iter()
            .map(|bx| parity::RetainedBox {
                received: bx.received,
                written: if std::ptr::eq(bx, *failing) {
                    vec![]
                } else {
                    bx.written.clone()
                },
                in_unevaluated: bx.in_unevaluated,
            })
            .collect();
        assert!(!fails_in_box_reading_past_itself(
            &unwritten, &input, &written, &error
        ));
        let other = ReadError::HardReject("type prefix 1".into());
        assert!(!fails_in_box_reading_past_itself(
            &boxes, &input, &written, &other
        ));
        for surface in ["sigma_expr", "ergo_tree"] {
            assert_eq!(
                (registry(Some(surface))[0].run)(&input),
                Outcome::WriteRejected,
                "{surface}"
            );
        }
        crate::fuzz::fuzz_one("sigma_expr", &input);
    }

    /// The declared region of a box's size-delimited script, and whether the
    /// script, read inside that region alone, runs out of input.
    #[test]
    fn script_reading_past_its_size_is_exact() {
        let with_tail = |h: &str| {
            let mut bytes = hex::decode(h).unwrap();
            bytes.extend([0; 33]); // transaction id + index
            bytes
        };
        // `sigmaProp(true)` declared one byte long reads one byte past it.
        let short = with_tail("010801d17f000000");
        assert_eq!(sized_script_region(&short, 0), Some((1, 4)));
        assert!(script_reads_past_its_size(&short, 0));
        let at = [&[7, 7][..], &short].concat();
        assert_eq!(sized_script_region(&at, 2), Some((3, 6)));
        assert!(script_reads_past_its_size(&at, 2));
        // Declared two bytes long, it ends at its size.
        let exact = with_tail("010802d17f000000");
        assert_eq!(sized_script_region(&exact, 0), Some((1, 5)));
        assert!(!script_reads_past_its_size(&exact, 0));
        // Inside its size it fails, but not by running out.
        let failing = with_tail("010802d100000000");
        assert_eq!(sized_script_region(&failing, 0), Some((1, 5)));
        assert!(!script_reads_past_its_size(&failing, 0));
        // No size field.
        let sizeless = with_tail("0100d17f000000");
        assert_eq!(sized_script_region(&sizeless, 0), None);
        assert!(!script_reads_past_its_size(&sizeless, 0));
        // A declared region past the end of the bytes.
        let beyond = hex::decode("010805d17f").unwrap();
        assert_eq!(sized_script_region(&beyond, 0), None);
        assert!(!script_reads_past_its_size(&beyond, 0));
    }

    /// The script-lookahead exemption needs each part of its evidence.
    #[test]
    fn script_lookahead_exemption_requires_its_evidence() {
        let (input, tree, written, error) = written_tree_error(SCRIPT_LOOKAHEAD_PAST_BOX);
        let boxes = tree.retained_boxes();
        assert!(fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
        // Another error.
        let other = ReadError::InvalidData("injected re-decode failure".into());
        assert!(!fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &other
        ));

        // The failing box: its script stays unparsed where it was received,
        // and its written form fails in place, reading past its size.
        let failing = &boxes[0];
        assert!(script_unparsed_where_received(failing, &input));
        let [form] = &checked_forms(failing, &input, &written)[..] else {
            panic!("one checked form")
        };
        let form = form.to_vec();
        let at = find(&written, &form).unwrap();
        assert!(script_reads_past_its_size(&written, at));
        assert!(box_fails_in_place(&written, at, &error));

        // A box with no checked form in the bytes: received, its script
        // stays unparsed, but neither its received bytes nor a written form
        // are in the bytes.
        let unwritten = parity::RetainedBox {
            received: failing.received,
            written: vec![],
            in_unevaluated: false,
        };
        assert!(checked_forms(&unwritten, &input, &written).is_empty());
        let mut with_unwritten = copied(&boxes);
        with_unwritten.push(unwritten);
        assert!(!fails_in_script_reading_past_its_size(
            &with_unwritten,
            &input,
            &written,
            &error
        ));

        // A box whose script is not unparsed where received and that does
        // not read in place in the bytes: value 1 and a script without a
        // size field that runs out, after the received and the written bytes.
        let short_box = hex::decode("0100d1").unwrap();
        let read_from = [&input[..], &short_box].concat();
        let bytes = [&written[..], &short_box].concat();
        assert!(fails_in_script_reading_past_its_size(
            &boxes, &read_from, &bytes, &error
        ));
        let short = parity::RetainedBox {
            received: &short_box,
            written: vec![],
            in_unevaluated: false,
        };
        assert!(!script_unparsed_where_received(&short, &read_from));
        assert!(occurrences(&bytes, &short_box).all(|at| read_box_in_place(
            &bytes,
            at,
            short_box.len()
        )
        .is_none()));
        let mut with_short = copied(&boxes);
        with_short.push(short);
        assert!(!fails_in_script_reading_past_its_size(
            &with_short,
            &read_from,
            &bytes,
            &error
        ));
        // Nor is it the failure of a box reading past itself: the short box
        // did not read where it was received either, so it is not excused
        // from reading in place.
        assert!(!fails_in_box_reading_past_itself(
            &with_short,
            &read_from,
            &bytes,
            &error
        ));

        // A failing box whose script is not unparsed where it was received.
        // Received as the written form, where that fails, it reads in place,
        // unparsed, in a second copy followed by the bytes that followed the
        // received box; the first copy fails, reading past its size.
        let received_at = find(&input, failing.received).unwrap();
        let after_received = &input[received_at + failing.received.len()..];
        let bytes = [&written[..], &form, after_received].concat();
        let as_written = parity::RetainedBox {
            received: &form,
            written: vec![],
            in_unevaluated: false,
        };
        assert!(!script_unparsed_where_received(&as_written, &written));
        assert!(read_box_in_place(&bytes, written.len(), form.len())
            .is_some_and(|read| read.script_unparsed));
        assert!(script_reads_past_its_size(&bytes, at));
        assert!(box_fails_in_place(&bytes, at, &error));
        assert!(!fails_in_script_reading_past_its_size(
            &[as_written],
            &written,
            &bytes,
            &error
        ));

        // A failing form the standalone box writer does not give for the
        // box: the written form of the box that fails inside itself, with
        // another output index; it fails in place the same way.
        let (input, tree, written, error) = written_tree_error(SCRIPT_LOOKAHEAD_IN_BOX);
        let boxes = tree.retained_boxes();
        assert!(fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
        let failing = &boxes[0];
        let [form] = &checked_forms(failing, &input, &written)[..] else {
            panic!("one checked form")
        };
        let at = find(&written, form).unwrap();
        let mut other_form = form.to_vec();
        *other_form.last_mut().unwrap() ^= 0x01;
        let bytes = [
            &written[..at],
            &other_form,
            &written[at + other_form.len()..],
        ]
        .concat();
        assert!(!written_form_is_standalone(
            &input,
            failing.received,
            &other_form
        ));
        assert!(script_reads_past_its_size(&bytes, at));
        assert!(box_fails_in_place(&bytes, at, &error));
        let mut claimed = copied(&boxes);
        claimed[0].written = vec![&other_form];
        assert!(!fails_in_script_reading_past_its_size(
            &claimed, &input, &bytes, &error
        ));

        // A failing box whose script does not read past its size: the
        // nightly-2026-12-04-lookahead-past-consumed-3 constant seed, whose
        // only box keeps its script unparsed where received and whose written
        // form fails in place with the error, after a script that ends inside
        // its size (a nested box reads past it).
        let input = corpus_seed("constant", "nightly-2026-12-04-lookahead-past-consumed-3");
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        let error = read_constant_fresh(&mut activated_reader(&written)).unwrap_err();
        let boxes = value.retained_boxes();
        let [only] = &boxes[..] else {
            panic!("one retained box")
        };
        assert!(script_unparsed_where_received(only, &input));
        let failing_at: Vec<usize> = checked_forms(only, &input, &written)
            .into_iter()
            .flat_map(|form| occurrences(&written, form).collect::<Vec<_>>())
            .filter(|&at| box_fails_in_place(&written, at, &error))
            .collect();
        assert!(!failing_at.is_empty());
        assert!(failing_at
            .iter()
            .all(|&at| !script_reads_past_its_size(&written, at)));
        assert!(!fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
    }

    /// The type-depth exemption on a later strip pass: the
    /// mutation-2026-12-13-type-depth-second-pass constant seed, whose second
    /// pass writes a compact type descriptor that sigma-state 6.0.7 also
    /// rejects on the next read.
    #[test]
    fn later_pass_type_depth_seed_is_write_rejected() {
        let input = corpus_seed("constant", "mutation-2026-12-13-type-depth-second-pass");
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
    }

    /// The type-depth exemption on a later strip pass needs that exact
    /// error and a type in the value written whose canonical descriptor
    /// fails the same bound.
    #[test]
    fn later_pass_type_depth_exemption_requires_its_evidence() {
        let compact = hex::decode(format!("{}0e", "18".repeat(8))).unwrap();
        let expanding = ergo_ser::sigma_type::read_type(&mut VlqReader::new(&compact)).unwrap();
        assert!(expanding.has_type_depth_expansion());
        let plain = ergo_ser::sigma_type::SigmaType::SInt;
        assert!(!plain.has_type_depth_expansion());
        let depth = |max| move || ReadError::DepthLimitExceeded { max };
        let end = || ReadError::UnexpectedEnd { pos: 0, needed: 1 };
        let cases: [(_, &dyn Fn() -> ReadError, _); 4] = [
            (&expanding, &depth(8), false),
            (&plain, &depth(8), true),
            (&expanding, &depth(9), true),
            (&expanding, &end, true),
        ];
        for (tpe, error, expected_bug) in cases {
            let decodes = std::cell::Cell::new(0);
            let encodes = std::cell::Cell::new(0u8);
            let outcome = rw_check(
                &[0],
                |_| {
                    let call = decodes.get();
                    decodes.set(call + 1);
                    match call {
                        0 => Ok((cast_chain(0, 0x7e, 3), tpe.clone())),
                        1 => Ok((cast_chain(0, 0x7e, 2), tpe.clone())),
                        _ => Err(error()),
                    }
                },
                |writer, _| {
                    let call = encodes.get();
                    encodes.set(call + 1);
                    writer.put_u8(0x10 + call);
                    Ok(())
                },
                |_| false,
            );
            assert_eq!(decodes.get(), 3);
            assert_eq!(
                matches!(outcome, Outcome::Bug(_)),
                expected_bug,
                "{tpe:?} {:?}: {outcome:?}",
                error()
            );
        }
    }

    /// A changed structure that reads back once the received boxes are put
    /// back: the mutation-2026-12-13-box-field-lookahead-reshape constant
    /// seed, where sigma-state writes the same bytes and reaches the same
    /// fixed point. A splice that does not read back is still a Bug.
    #[test]
    fn changed_structure_reads_back_with_received_boxes() {
        let input = corpus_seed(
            "constant",
            "mutation-2026-12-13-box-field-lookahead-reshape",
        );
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        let read_back = read_constant_fresh(&mut activated_reader(&written)).unwrap();
        assert!(value.parity_normalized(true) != read_back.parity_normalized(true));
        assert!(reads_back_with_received_boxes(
            &value,
            &written,
            &read_constant_fresh,
            &write_constant_pair
        ));
        // The splice does not read back.
        let decodes = std::cell::Cell::new(0);
        let outcome = rw_check(
            &input,
            |reader| {
                let call = decodes.get();
                decodes.set(call + 1);
                if call > 1 {
                    return Err(ReadError::InvalidData("injected splice failure".into()));
                }
                read_constant_fresh(reader)
            },
            write_constant_pair,
            |_| false,
        );
        assert!(decodes.get() > 2);
        assert!(matches!(outcome, Outcome::Bug(_)), "{outcome:?}");
    }

    const PREFIX_LOOKAHEAD_RESHAPE: &str = "mutation-2026-12-13-prefix-lookahead-reshape";

    /// The mutation-2026-12-13-prefix-lookahead-reshape constant seed: its
    /// consumed prefix alone runs out of input, and the written bytes read as
    /// a shorter constant whose own bytes are a fixed point. sigma-state 6.0.6
    /// and 6.0.7 write the same bytes at each step and reject the prefix the
    /// same way (nightly_roundtrip_2026_12_13.tsv). The splice does not read
    /// back, so it is the consumed-prefix evidence that exempts it.
    #[test]
    fn prefix_lookahead_reshape_is_write_rejected() {
        let input = corpus_seed("constant", PREFIX_LOOKAHEAD_RESHAPE);
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
        let mut reader = activated_reader(&input);
        let value = read_constant_fresh(&mut reader).unwrap();
        let consumed = reader.position();
        assert_eq!((consumed, input.len()), (162, 319));
        assert!(consumed_prefix_runs_out(
            &input,
            consumed,
            &read_constant_fresh
        ));
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        assert_eq!(written.len(), 161);
        let mut reader = activated_reader(&written);
        let read_back = read_constant_fresh(&mut reader).unwrap();
        assert_eq!(reader.position(), 51);
        assert!(value.parity_normalized(true) != read_back.parity_normalized(false));
        // The 50 bytes sigma-state also writes for the written bytes.
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &read_back).unwrap();
        assert_eq!(
            hex::encode(writer.result()),
            "403d634001402a06d1d1d1d101010000007a7a7a3f3d63540313cb09d1d630302100006354038000000000\
             00001713cb0951"
        );
        assert!(!reads_back_with_received_boxes(
            &value,
            &written,
            &read_constant_fresh,
            &write_constant_pair
        ));
        assert!(round_trips_as_input(
            &written,
            &read_constant_fresh,
            &write_constant_pair,
            &|_| false
        ));
    }

    /// The consumed-prefix exemption for a changed structure needs both its
    /// parts: a consumed prefix that runs out alone, and written bytes that
    /// round-trip as an input; and that check does not nest.
    #[test]
    fn prefix_lookahead_reshape_requires_its_evidence() {
        let input = corpus_seed("constant", PREFIX_LOOKAHEAD_RESHAPE);
        let consumed = 162;
        // A prefix that reads.
        let outcome = rw_check(
            &input,
            |reader| {
                if reader.position() == 0 && reader.remaining() == consumed {
                    let mut whole = activated_reader(&input);
                    return read_constant_fresh(&mut whole);
                }
                read_constant_fresh(reader)
            },
            write_constant_pair,
            |_| false,
        );
        assert!(matches!(outcome, Outcome::Bug(_)), "{outcome:?}");
        // Written bytes whose own written bytes (50) do not read.
        let outcome = rw_check(
            &input,
            |reader| {
                if reader.position() == 0 && reader.remaining() == 50 {
                    return Err(ReadError::InvalidData("injected failure".into()));
                }
                read_constant_fresh(reader)
            },
            write_constant_pair,
            |_| false,
        );
        assert!(matches!(outcome, Outcome::Bug(_)), "{outcome:?}");
        // The prefix check itself: not past the end, and a prefix that reads.
        assert!(!consumed_prefix_runs_out(
            &input,
            input.len(),
            &read_constant_fresh
        ));
        let whole = whole_box_bytes();
        let constant = [&[0x63][..], &whole, &[0]].concat();
        assert!(!consumed_prefix_runs_out(
            &constant,
            constant.len() - 1,
            &read_constant_fresh
        ));
        // Inside its own check it does not apply, and it leaves no state.
        let mut writer = VlqWriter::new();
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        ROUND_TRIP_AS_INPUT.with(|running| running.set(true));
        assert!(!round_trips_as_input(
            &written,
            &read_constant_fresh,
            &write_constant_pair,
            &|_| false
        ));
        ROUND_TRIP_AS_INPUT.with(|running| running.set(false));
        assert!(round_trips_as_input(
            &written,
            &read_constant_fresh,
            &write_constant_pair,
            &|_| false
        ));
        assert!(!ROUND_TRIP_AS_INPUT.with(std::cell::Cell::get));
    }

    /// Written bytes that read as a value the writer refuses pass as an
    /// input: in the mutation-2026-12-13-prefix-lookahead-refused-box seed
    /// that value holds a box whose index is 32768 or more. Here the writer
    /// refuses the 51-byte value the reshape seed's written bytes read as.
    #[test]
    fn prefix_lookahead_reshape_to_a_refused_value_is_write_rejected() {
        let input = corpus_seed("constant", PREFIX_LOOKAHEAD_RESHAPE);
        let refusing = |writer: &mut VlqWriter, pair: &ConstantPair| {
            let mut probe = VlqWriter::new();
            write_constant_pair(&mut probe, pair)?;
            if probe.result().len() == 50 {
                return Err(WriteError::InvalidData("injected refusal".into()));
            }
            write_constant_pair(writer, pair)
        };
        assert_eq!(
            rw_check(&input, read_constant_fresh, refusing, |_| false),
            Outcome::WriteRejected
        );
        let seed = corpus_seed(
            "constant",
            "mutation-2026-12-13-prefix-lookahead-refused-box",
        );
        assert_eq!(
            (registry(Some("constant"))[0].run)(&seed),
            Outcome::WriteRejected
        );
    }

    type ConstantPair = (
        ergo_ser::sigma_type::SigmaType,
        ergo_ser::sigma_value::SigmaValue,
    );

    /// The written bytes of the mutation-2026-12-13-empty-tuple-second-pass
    /// constant seed, read back, parse a nested script that stayed unparsed
    /// where its box was received, into a value the box writer cannot write.
    /// The input, the written bytes, the value read from each, and the write
    /// error.
    fn empty_tuple_case() -> (Vec<u8>, Vec<u8>, ConstantPair, ConstantPair, WriteError) {
        let input = corpus_seed("constant", "mutation-2026-12-13-empty-tuple-second-pass");
        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        let read_back = read_constant_fresh(&mut activated_reader(&written)).unwrap();
        let error = write_constant_pair(&mut VlqWriter::new(), &read_back).unwrap_err();
        (input, written, value, read_back, error)
    }

    /// sigma-state 6.0.7, reading Option data as at ErgoTree version 3 (our
    /// constant surface sets no tree version, and ergo-ser then reads Option
    /// data as at v3), writes the same bytes, reads them back and
    /// fails to write that value (the empty-tuple-second-pass row in
    /// nightly_roundtrip_2026_12_13.tsv).
    #[test]
    fn box_write_failure_after_lookahead_is_write_rejected() {
        let (input, written, value, read_back, error) = empty_tuple_case();
        assert_eq!(
            format!("{error:?}"),
            "InvalidData(\"STuple must have at least 2 elements, got 0\")"
        );
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
        let previous = value.retained_boxes();
        let boxes = read_back.retained_boxes();
        assert!(box_write_fails_after_lookahead(
            &previous, &input, &boxes, &written, &error
        ));
    }

    /// The box write exemption needs each part of its evidence.
    #[test]
    fn box_write_failure_after_lookahead_requires_its_evidence() {
        let (input, written, value, read_back, error) = empty_tuple_case();
        let previous = value.retained_boxes();
        let boxes = read_back.retained_boxes();
        let [prev] = &previous[..] else {
            panic!("one retained box")
        };
        let [bx] = &boxes[..] else {
            panic!("one retained box")
        };
        // The evidence: written in this form for the box read before, whose
        // nested script stayed unparsed there and parses now.
        assert!(prev.written.contains(&bx.received));
        assert!(written_form_is_standalone(
            &input,
            prev.received,
            bx.received
        ));
        let at = find(&written, bx.received).unwrap();
        let before = read_box_in_place(
            &input,
            find(&input, prev.received).unwrap(),
            prev.received.len(),
        )
        .unwrap();
        let now = read_box_in_place(&written, at, bx.received.len()).unwrap();
        assert!(now.degraded_trees < before.degraded_trees);
        assert!(
            standalone_write_error(&written, at, bx.received.len()).is_some_and(|e| format!(
                "{e:?}"
            ) == format!(
                "{error:?}"
            ))
        );

        // Another error.
        let other = WriteError::InvalidData("injected write failure".into());
        assert!(!box_write_fails_after_lookahead(
            &previous, &input, &boxes, &written, &other
        ));
        // Boxes that do not pair in wire order.
        let mut unpaired = copied(&previous);
        unpaired.extend(copied(&previous));
        assert!(!box_write_fails_after_lookahead(
            &unpaired, &input, &boxes, &written, &error
        ));
        // Not written in this form for the box read before.
        let unwritten = parity::RetainedBox {
            received: prev.received,
            written: vec![],
            in_unevaluated: false,
        };
        assert!(!box_write_fails_after_lookahead(
            &[unwritten],
            &input,
            &boxes,
            &written,
            &error
        ));
        // A form the standalone box writer does not give for it: another
        // output index, which reads back and fails to write the same way.
        let mut other_form = bx.received.to_vec();
        *other_form.last_mut().unwrap() ^= 0x01;
        let bytes = [
            &written[..at],
            &other_form,
            &written[at + other_form.len()..],
        ]
        .concat();
        assert!(!written_form_is_standalone(
            &input,
            prev.received,
            &other_form
        ));
        let read = read_box_in_place(&bytes, at, other_form.len()).unwrap();
        assert!(read.degraded_trees < before.degraded_trees);
        assert!(
            standalone_write_error(&bytes, at, other_form.len())
                .is_some_and(|e| format!("{e:?}") == format!("{error:?}"))
        );
        let claimed = parity::RetainedBox {
            received: prev.received,
            written: vec![&other_form],
            in_unevaluated: false,
        };
        let other_box = parity::RetainedBox {
            received: &other_form,
            written: vec![],
            in_unevaluated: false,
        };
        assert!(!box_write_fails_after_lookahead(
            &[claimed],
            &input,
            &[other_box],
            &bytes,
            &error
        ));
    }

    /// The node writes an Autolykos v1 `d` in BouncyCastle's canonical form
    /// and the SHeader value writer in sigma-state's, so a `d` received as an
    /// empty field, as one `0x00` byte or with a leading zero byte comes back
    /// in that form: the round trip is accepted on every surface that carries
    /// a v1 solution. Inputs come from SANTA's v1 PoW distance vectors.
    #[test]
    fn noncanonical_v1_pow_distance_round_trips_accepted() {
        const CHAIN: &str =
            include_str!("../../test-vectors/santa/NipopowProve.v1_pow_distance.json");
        const CONSTANTS: &str = include_str!(
            "../../test-vectors/santa/wire/v6/authored/Constant.sheader_v1_pow_distance.json"
        );
        let chain: serde_json::Value = serde_json::from_str(CHAIN).unwrap();
        let header = |height: usize| {
            hex::decode(chain["chain"][height - 1]["headerHex"].as_str().unwrap()).unwrap()
        };
        // h=1 carries `d` as an empty field, h=5 with a leading zero byte.
        let (empty_d, lead_zero_d) = (header(1), header(5));
        let popow = |h: &[u8]| {
            let mut w = VlqWriter::new();
            w.put_u32(h.len() as u32);
            w.put_bytes(h);
            w.put_u32(0);
            w.put_u32(0);
            w.result()
        };
        let nipopow = {
            let mut w = VlqWriter::new();
            w.put_u32(2);
            w.put_u32(2);
            w.put_u32(1);
            let entry = popow(&empty_d);
            w.put_u32(entry.len() as u32);
            w.put_bytes(&entry);
            let head = popow(&lead_zero_d);
            w.put_u32(head.len() as u32);
            w.put_bytes(&head);
            w.put_u32(1);
            w.put_u32(empty_d.len() as u32);
            w.put_bytes(&empty_d);
            w.put_u8(0);
            w.result()
        };
        // An Autolykos v1 solution is the header's last 33 + 33 + 8 + 1 + |d| bytes.
        let solution = |h: &[u8], d_len: usize| h[h.len() - (75 + d_len)..].to_vec();
        let mut cases = vec![
            ("header", empty_d.clone()),
            ("header", lead_zero_d.clone()),
            ("popow_header", popow(&empty_d)),
            ("popow_header", popow(&lead_zero_d)),
            ("nipopow_proof", nipopow),
            ("autolykos_v1", solution(&empty_d, 0)),
            ("autolykos_v1", solution(&lead_zero_d, 33)),
        ];
        let constants: serde_json::Value = serde_json::from_str(CONSTANTS).unwrap();
        for entry in constants["entries"].as_array().unwrap() {
            if entry["name"].as_str().unwrap().contains("-accept") {
                cases.push((
                    "constant",
                    hex::decode(entry["bytes_hex"].as_str().unwrap()).unwrap(),
                ));
            }
        }
        for (surface, bytes) in cases {
            assert_eq!(
                (registry(Some(surface))[0].run)(&bytes),
                Outcome::Accepted,
                "{surface} {}",
                hex::encode(&bytes)
            );
        }
    }

    /// The outcome of a surface's decoder and writer, with `edit` applied to
    /// every output of the writer.
    fn outcome_with<T, D, E>(
        input: &[u8],
        decode: D,
        encode: E,
        edit: impl Fn(&mut Vec<u8>),
    ) -> Outcome
    where
        T: PartialEq + std::fmt::Debug + ParityNormalize,
        D: Fn(&mut VlqReader) -> Result<T, ReadError>,
        E: Fn(&mut VlqWriter, &T) -> Result<(), WriteError>,
    {
        rw_check(
            input,
            decode,
            |w, value| {
                let mut inner = VlqWriter::new();
                encode(&mut inner, value)?;
                let mut bytes = inner.result();
                edit(&mut bytes);
                w.put_bytes(&bytes);
                Ok(())
            },
            |_| false,
        )
    }

    /// A box candidate whose own script compares two all-constant
    /// `Coll[Boolean]`: value 1, `Coll(true, true) == Coll(true, false)`.
    /// The candidate keeps its script bytes as received, so the generic-form
    /// round trip compares them as written. sigma-state 6.0.7 writes the same
    /// bytes and rejects them. A script or a field written wrong is a Bug.
    #[test]
    fn a_packed_first_operand_in_a_candidate_script_is_not_a_writer_fault() {
        use ergo_ser::ergo_box::{read_ergo_box_candidate, write_ergo_box_candidate};
        let input = hex::decode("0100d1938302017f7f8302017f80000000").unwrap();
        let outcome = |edit: fn(&mut Vec<u8>)| {
            outcome_with(
                &input,
                read_ergo_box_candidate,
                write_ergo_box_candidate,
                edit,
            )
        };
        assert_eq!(outcome(|_| {}), Outcome::WriteRejected);
        for (what, edit) in [
            ("value", (|b| b[0] = 2) as fn(&mut Vec<u8>)),
            ("last register count", |b| *b.last_mut().unwrap() = 1),
            ("height", |b| {
                let at = b.len() - 3;
                b[at] = 1;
            }),
            ("script", |b| {
                let at = b.len() - 4;
                b[at] ^= 1;
            }),
        ] {
            assert!(matches!(outcome(edit), Outcome::Bug(_)), "{what}");
        }
    }

    /// A box whose script stays unparsed until its creation height is written
    /// canonically; the script then parses, the fields after it start
    /// elsewhere, and the output index reads as 48768, which no writer writes
    /// in a box value. sigma-state 6.0.7 writes the first pass as we do and
    /// refuses the second. Any other refusal is a Bug, as is this one for a
    /// box whose script read the same before.
    #[test]
    fn an_index_refused_after_a_lookahead_is_write_rejected() {
        let input = hex::decode("63010a00d1ed938400000404930404040e020000040000000000000000000000000000000000000000000000000000000000000080fd02").unwrap();
        assert_eq!(
            (registry(Some("constant"))[0].run)(&input),
            Outcome::WriteRejected
        );
        let refusing = |input: &[u8], message: &str| {
            let writes = std::cell::Cell::new(0);
            rw_check(
                input,
                read_constant_fresh,
                |w, value| {
                    writes.set(writes.get() + 1);
                    if writes.get() > 1 {
                        return Err(WriteError::InvalidData(message.into()));
                    }
                    write_constant_pair(w, value)
                },
                |_| false,
            )
        };
        let index = "Value -16768 is out of unsigned short range";
        assert_eq!(refusing(&input, index), Outcome::WriteRejected);
        for message in ["Value -16767 is out of unsigned short range", "refused"] {
            assert!(matches!(refusing(&input, message), Outcome::Bug(_)));
        }
        let mut plain = vec![0x63];
        plain.extend(plain_box());
        assert!(matches!(refusing(&plain, index), Outcome::Bug(_)));
    }

    /// An extension value kept as an expression, a one-item tuple of
    /// `!!..!true`: the Boolean leaf at the last level is written as a
    /// constant, whose data reads one level deeper. sigma-state 6.0.7 writes
    /// the same bytes, and reads them with 107 negations and not with 108. A
    /// writer that adds a level of its own is a Bug.
    #[test]
    fn an_extension_leaf_at_the_depth_limit_is_write_rejected() {
        use ergo_ser::input::{read_context_extension, write_context_extension};
        let extension = |nots: usize| {
            let mut bytes = vec![1, 0, 0x86, 1];
            bytes.extend(std::iter::repeat_n(0xef, nots));
            bytes.push(0x7f);
            bytes
        };
        for (nots, expected) in [
            (107, Outcome::Accepted),
            (108, Outcome::WriteRejected),
            (109, Outcome::Rejected),
        ] {
            let extension = extension(nots);
            let id = [0; 32];
            // One input with an empty proof; no data inputs, tokens or outputs.
            let tx = [&[1][..], &id, &[0], &extension, &[0, 0, 0]].concat();
            let unsigned = [&[1][..], &id, &extension, &[0, 0, 0]].concat();
            for (surface, bytes) in [
                ("context_extension", &extension),
                ("transaction", &tx),
                ("unsigned_transaction", &unsigned),
            ] {
                assert_eq!(
                    (registry(Some(surface))[0].run)(bytes),
                    expected,
                    "{surface} {nots}"
                );
            }
        }
        let outcome = outcome_with(
            &extension(107),
            read_context_extension,
            write_context_extension,
            |bytes| bytes.insert(4, 0xef),
        );
        assert!(matches!(outcome, Outcome::Bug(_)), "{outcome:?}");

        // Leaves written as packed bits, `Coll(true)` under an xorOf and
        // `true == true`, add no level, so a writer that adds one is a Bug.
        for (nots, packed) in [
            (106, &[0xff, 0x83, 1, 1, 0x7f][..]),
            (107, &[0x93, 0x7f, 0x7f]),
        ] {
            let mut bytes = vec![1, 0, 0x86, 1];
            bytes.extend(std::iter::repeat_n(0xef, nots));
            bytes.extend(packed);
            let outcome = |edit: fn(&mut Vec<u8>)| {
                outcome_with(
                    &bytes,
                    read_context_extension,
                    write_context_extension,
                    edit,
                )
            };
            assert_eq!(outcome(|_| {}), Outcome::Accepted, "{packed:x?}");
            let added = outcome(|bytes| bytes.splice(4..4, [0xef; 2]).for_each(drop));
            assert!(matches!(added, Outcome::Bug(_)), "{packed:x?}: {added:?}");
        }
    }

    /// `(Box, ((Long, Long), Box))`. The first box's script holds a box whose
    /// own script reads past its declared size, over the rest of both boxes,
    /// into the first `Long`. The writer re-encodes the holder's creation
    /// height, that `Long` and the last box's height, so the read ends one
    /// byte later and meets a zero type code. sigma-state 6.0.7 writes the
    /// same bytes and rejects them with the same error. A fault outside the
    /// boxes, a trailing byte, or a box in a form its writer does not give is
    /// a Bug.
    #[test]
    fn a_held_script_reading_past_its_size_is_write_rejected() {
        let input = hex::decode("3c633c59630100d193c163010a00d1b385100000b30e450000000000000000000000000000000000000000000000000000000000000500800000000000000000000000000000000000000000000000000000000000000000000000008400000110010101d1730080000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
        let outcome = |edit: fn(&mut Vec<u8>)| {
            outcome_with(&input, read_constant_fresh, write_constant_pair, edit)
        };
        assert_eq!(outcome(|_| {}), Outcome::WriteRejected);

        let value = read_constant_fresh(&mut activated_reader(&input)).unwrap();
        let mut writer = VlqWriter::new();
        write_constant_pair(&mut writer, &value).unwrap();
        let written = writer.result();
        let error = read_constant_fresh(&mut activated_reader(&written)).unwrap_err();
        let boxes = value.retained_boxes();
        // No retained box's own script reads past its size: only a held one.
        assert!(!fails_in_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
        assert!(fails_in_held_script_reading_past_its_size(
            &boxes, &input, &written, &error
        ));
        let other = ReadError::HardReject("type prefix 1".into());
        assert!(!fails_in_held_script_reading_past_its_size(
            &boxes, &input, &written, &other
        ));

        // The two Longs follow the type (5 bytes) and the first box (86).
        assert_eq!(written[91..93], [4, 0]);
        for (what, edit) in [
            ("trailing byte", (|b| b.push(0)) as fn(&mut Vec<u8>)),
            ("first Long", |b| b[91] = 6),
            ("last box's value", |b| b[93] = 2),
            ("holder's index", |b| b[90] = 1),
        ] {
            let outcome = outcome(edit);
            assert!(matches!(outcome, Outcome::Bug(_)), "{what}: {outcome:?}");
        }
    }
}
