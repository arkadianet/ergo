pub mod stored;

use ergo_primitives::digest::{Digest32, ModifierId};
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use crate::ergo_box::ErgoBox;
use crate::ergo_tree::DEFAULT_ACTIVATED_SCRIPT_VERSION;
use crate::error::WriteError;
use crate::transaction::{read_transaction, transaction_id, write_transaction, Transaction};

/// A block's transactions section: the header it belongs to plus the
/// non-empty ordered list of transactions. Authenticated by the header's
/// `transactions_root` (Merkle over `transaction_id`s in order).
#[derive(Debug, Clone, PartialEq)]
pub struct BlockTransactions {
    /// Identifier of the block header these transactions extend.
    pub header_id: ModifierId,
    /// Transactions in their consensus-significant order.
    pub transactions: Vec<Transaction>,
}

/// Maximum transactions in a block. Doubles as the threshold above
/// which a leading `u32` is interpreted as a v2+ version marker (Scala:
/// `BlockTransactions.MaxTransactionsInBlock = 10_000_000`).
const MAX_TRANSACTIONS_IN_BLOCK: u32 = 10_000_000;

/// Initial `Vec::with_capacity` hint for the transactions list. Bounded
/// at 1024 so a hostile peer that claims `count = MAX_TRANSACTIONS_IN_BLOCK`
/// cannot force the parser to reserve `count * size_of::<Transaction>()`
/// (≈ 720 MiB) before reading the first tx byte. The Vec still grows on
/// `push` up to the hard cap above; this only bounds the *initial*
/// reservation. Honest blocks at mainnet sizes (a few thousand txs at
/// most) hit at most one or two reallocations.
const TRANSACTIONS_VEC_SOFT_CAP: usize = 1_024;

/// V1 (Autolykos v1 era) BlockTransactions wire encoding:
/// `header_id || u32 count || tx*`. Mirrors Scala's
/// `BlockTransactionsSerializer` for `block_version == 1`.
///
/// **Use [`write_block_transactions_with_version`] for v2+ blocks**
/// (post-Autolykos-v2, height >= 417,792). This v1-only function
/// stays as a back-compat alias so test code that doesn't care
/// about the version marker keeps working.
pub fn write_block_transactions(
    w: &mut VlqWriter,
    bt: &BlockTransactions,
) -> Result<(), WriteError> {
    write_block_transactions_with_version(w, bt, 1)
}

/// Block-version-aware BlockTransactions writer. For
/// `block_version == 1` emits the legacy
/// `header_id || u32 count || tx*` shape. For a *signed* `block_version > 1`
/// (i.e. `2..=127` — Scala treats the version as a signed `Byte`) emits Scala's
/// v2+ shape:
/// `header_id || u32 (MAX_TRANSACTIONS_IN_BLOCK + block_version) ||
///  u32 count || tx*` — the version marker that
/// [`read_block_transactions`] auto-detects on the read side. A malformed
/// `block_version > 127` is signed-negative, so it is markerless (v1 shape),
/// matching the reference; this is unreachable on a PoW-valid header.
///
/// Required for byte-fidelity checks: reconstructed canonical bytes
/// must match the blake2b256 of
/// `compute_section_id(TYPE_BLOCK_TRANSACTIONS, header_id,
/// header.transactions_root)` for the indexer/validator to accept the
/// persisted section. Without the marker, a v2+ block re-serialized
/// from parsed form would not round-trip the persisted bytes — the
/// production path stores wire bytes verbatim and never reaches this
/// writer, but reconstruction paths do.
pub fn write_block_transactions_with_version(
    w: &mut VlqWriter,
    bt: &BlockTransactions,
    block_version: u8,
) -> Result<(), WriteError> {
    w.put_bytes(bt.header_id.as_bytes());
    // Scala `BlockTransactionsSerializer` gates the v2+ marker on a SIGNED
    // `Byte` comparison (`blockVersion > 1`). Agrees for all real versions
    // (1-4); a malformed version > 127 is signed-negative, so no marker is
    // written — matching the reference. (Unreachable in practice: such a block
    // version cannot exist on a PoW-valid header.)
    if (block_version as i8) > 1 {
        w.put_u32(MAX_TRANSACTIONS_IN_BLOCK + block_version as u32);
    }
    w.put_u32(bt.transactions.len() as u32);
    for tx in &bt.transactions {
        write_transaction(w, tx)?;
    }
    Ok(())
}

/// Scala `Header.Interpreter60Version` (`Header.scala:148`): the first block
/// version whose transactions the reference parses under an explicit
/// `VersionContext.withVersions(blockVersion - 1, …)` scope.
pub const INTERPRETER_60_BLOCK_VERSION: u8 = 4;

/// Scala `BlockTransactionsSerializer.parse` (`BlockTransactions.scala:189`):
/// the one public-testnet block whose transactions the reference parses under
/// `VersionContext.withVersions(1, 1)` despite its block version being >= 4 —
/// it carries a v7 tree in a v4 block.
pub const TESTNET_V7_TREE_IN_V4_BLOCK_HEADER_ID: [u8; 32] = [
    0x3f, 0x5a, 0x4a, 0xcb, 0xdf, 0xd7, 0x6a, 0x97, 0xf2, 0xfd, 0xf3, 0x87, 0x55, 0x9c, 0x2a, 0x67,
    0xb4, 0xea, 0x5f, 0x9e, 0x9b, 0xcf, 0x66, 0xef, 0x07, 0x9c, 0xde, 0x76, 0x6c, 0x6e, 0x93, 0x98,
];

/// Decode the wire form produced by either [`write_block_transactions`]
/// (v1) or [`write_block_transactions_with_version`] (any version). The
/// reader auto-detects the optional v2+ marker by checking whether the
/// first VLQ-`u32` after `header_id` exceeds `MAX_TRANSACTIONS_IN_BLOCK`.
/// Reads the block-transactions section. Delegates to
/// [`read_block_transactions_with_group_elements`] and drops the points; as a
/// result the reader's group-element sideband is drained on return (rather than
/// left accumulated as in the standalone form). No caller inspects the sideband
/// after this call, and a drained sideband is the safer post-condition — group
/// elements from this section never leak into a subsequent unrelated read.
pub fn read_block_transactions(r: &mut VlqReader) -> Result<BlockTransactions, ReadError> {
    let (block_transactions, _block_version, _group_elements) = read_block_transactions_inner(r)?;
    Ok(block_transactions)
}

/// Decode a block-transactions section and return the block version carried by
/// its wire marker. Markerless sections have version one. Like
/// [`read_block_transactions`], this drains the reader's group-element sideband.
pub fn read_block_transactions_with_version(
    r: &mut VlqReader,
) -> Result<(BlockTransactions, u8), ReadError> {
    let (block_transactions, block_version, _group_elements) = read_block_transactions_inner(r)?;
    Ok((block_transactions, block_version))
}

/// Block version a section's wire marker carries: `marker - 10_000_000`
/// truncated to a byte (Scala `(verOrCount - MaxTransactionsInBlock).toByte`)
/// when the first count exceeds `MAX_TRANSACTIONS_IN_BLOCK`, otherwise one.
/// <https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/history/BlockTransactions.scala#L176-L183>
fn wire_block_version(ver_or_count: u32) -> u8 {
    if ver_or_count > MAX_TRANSACTIONS_IN_BLOCK {
        (ver_or_count - MAX_TRANSACTIONS_IN_BLOCK) as u8
    } else {
        1
    }
}

/// Read only a block-transactions section's header id and the block version
/// its wire marker carries, without parsing its transactions. Same marker rule
/// as [`read_block_transactions_with_version`].
pub fn read_block_transactions_preamble(bytes: &[u8]) -> Result<(ModifierId, u8), ReadError> {
    let mut r = VlqReader::new(bytes);
    let header_id = ModifierId::from_bytes(r.get_array::<32>()?);
    let ver_or_count = r.get_u32_exact()?;
    Ok((header_id, wire_block_version(ver_or_count)))
}

/// Read only a block-transactions section's header id and how many transactions
/// it says it has. Same marker rule as [`read_block_transactions_with_version`].
pub fn read_block_transactions_count(bytes: &[u8]) -> Result<(ModifierId, u32), ReadError> {
    let mut r = VlqReader::new(bytes);
    let header_id = ModifierId::from_bytes(r.get_array::<32>()?);
    let ver_or_count = r.get_u32_exact()?;
    let count = if ver_or_count > MAX_TRANSACTIONS_IN_BLOCK {
        r.get_u32_exact()?
    } else {
        ver_or_count
    };
    Ok((header_id, count))
}

/// Re-read a block-transactions section the node itself already accepted and
/// persisted.
///
/// Identical to [`read_block_transactions`] except that the reader is marked
/// TRUSTED (`VlqReader::trusted`), which skips the box-script ACCEPTANCE gates
/// (`check_tree_version_supported`, `check_header_size_bit`,
/// `check_resolvable_methods`, `check_sigma_prop_root`). Those gates decide
/// whether an *incoming* box may enter the chain; re-applying them to bytes the
/// node has already validated, applied and stored can only make its own history
/// unreadable.
///
/// This is not hypothetical: mainnet block 545,684 (`tx[1]`, `output[0]`) holds the
/// size-delimited ErgoTree `cd07021a8e6f59fd4a`, whose header byte claims tree
/// version 5. Scala accepted it because at that height the activated script
/// version was below `VersionContext.JitActivationVersion`, where
/// `VersionContext`'s `require(ergoTreeVersion <= activatedVersion)` does not
/// apply, and wrapped the body as `UnparsedErgoTree` with its bytes preserved.
/// The structural parse still runs here, so the box keeps its verbatim
/// `ergo_tree_bytes` and every identifier derived from them is unchanged — a
/// reader of stored history sees the same raw `ergoTree` the reference serves.
///
/// The limits on scripts and types do hold here, as in the Scala node, which
/// reads its own store by the rules in force. A section an earlier version
/// stored can therefore fail to read; its transactions then count as not
/// stored, while its bytes, its header and the state built from it stay.
///
/// **Never call this on bytes received from a peer or a client.** Untrusted
/// sections go through [`read_block_transactions`], whose gates are the
/// consensus acceptance rules.
pub fn read_stored_block_transactions(bytes: &[u8]) -> Result<BlockTransactions, ReadError> {
    let mut r = VlqReader::new(bytes).trusted();
    read_block_transactions(&mut r)
}

/// Read one transaction of a block from its own bytes, in the version context
/// [`read_block_transactions`] reads the section of that block in.
pub fn read_transaction_of_block(
    bytes: &[u8],
    block_version: u8,
    header_id: &ModifierId,
) -> Result<Transaction, ReadError> {
    read_as_in_block(bytes, block_version, Some(header_id)).map(|(tx, _)| tx)
}

/// Group-element points per transaction in a block, index-aligned 1:1 with
/// `BlockTransactions::transactions`; inner `Vec` holds one tx's 33-byte points.
pub type PerTxGroupElements = Vec<Vec<[u8; 33]>>;

/// Like [`read_block_transactions`], but also returns the group-element points
/// collected during each transaction's parse, index-aligned 1:1 with
/// `transactions`.
///
/// The `VlqReader` records every 33-byte group element it reads onto a
/// crypto-free sideband; draining it after each transaction yields exactly that
/// transaction's points. The block validator curve-checks these (Scala curve-
/// checks group elements at deserialize) — collecting them here, at the single
/// authoritative parse, lets `validate_transaction_parsed` skip re-deserializing
/// each transaction just to re-collect them.
pub fn read_block_transactions_with_group_elements(
    r: &mut VlqReader,
) -> Result<(BlockTransactions, PerTxGroupElements), ReadError> {
    let (block_transactions, _block_version, group_elements) = read_block_transactions_inner(r)?;
    Ok((block_transactions, group_elements))
}

/// Read one transaction exactly as a section of a block of `block_version`
/// would read it. The bytes must hold nothing else.
pub fn read_transaction_as_in_block(
    bytes: &[u8],
    block_version: u8,
) -> Result<Transaction, ReadError> {
    read_as_in_block(bytes, block_version, None).map(|(tx, _)| tx)
}

fn read_as_in_block(
    bytes: &[u8],
    block_version: u8,
    header_id: Option<&ModifierId>,
) -> Result<(Transaction, Vec<[u8; 33]>), ReadError> {
    let mut r = VlqReader::new(bytes);
    enter_block_scope(&mut r, block_version, header_id);
    let tx = read_transaction(&mut r)?;
    if !r.is_empty() {
        return Err(ReadError::InvalidData(format!(
            "{} trailing bytes after transaction",
            r.remaining()
        )));
    }
    Ok((tx, r.take_group_elements()))
}

/// A transaction in the form a block carries: `transaction` was read from
/// `bytes`, and writing it gives `bytes` again.
#[derive(Debug, Clone)]
pub struct BlockFormTransaction {
    /// The transaction as a block section's reader returns it.
    pub transaction: Transaction,
    /// Its serialized form, as a block section carries it.
    pub bytes: Vec<u8>,
    /// Its id.
    pub id: ModifierId,
    /// The group elements met while reading, which validation checks to be
    /// points of the curve.
    pub group_elements: Vec<[u8; 33]>,
}

/// Why a transaction has no [`BlockFormTransaction`].
#[derive(Debug, thiserror::Error)]
pub enum BlockFormError {
    /// The received bytes are not a transaction.
    #[error("received transaction: {0}")]
    Received(ReadError),
    /// The given transaction cannot be written.
    #[error("transaction cannot be written: {0}")]
    Write(WriteError),
    /// The written form cannot be read.
    #[error("transaction cannot be put into a block: {0}")]
    ReadBack(ReadError),
    /// The written form is another transaction; names the part.
    #[error("transaction cannot be put into a block as it is: {0}")]
    Changed(&'static str),
}

/// The form a block of `block_version` gives `tx`: written, then read back.
/// Fails when it does not read back as `tx`.
pub fn block_form(
    tx: &Transaction,
    block_version: u8,
) -> Result<BlockFormTransaction, BlockFormError> {
    block_form_of_written(tx, write_to_vec(tx)?, block_version)
}

/// [`block_form`] of a transaction received outside a block, whose bytes are
/// read under `activated_script_version` as Scala's pool and network layer do
/// (`VersionContext.withVersions(activated, activated)`). Bytes after the
/// transaction are dropped. Bytes already in their block form are read and
/// written once.
pub fn block_form_of_received(
    bytes: &[u8],
    activated_script_version: u8,
    block_version: u8,
) -> Result<BlockFormTransaction, BlockFormError> {
    let mut r = VlqReader::new(bytes).with_activated_script_version(activated_script_version);
    let received = read_transaction(&mut r).map_err(BlockFormError::Received)?;
    let written = write_to_vec(&received)?;
    // A section of this version is read in the same context, so reading the
    // same bytes again would give the same transaction.
    let same_context = (block_version as i8) >= INTERPRETER_60_BLOCK_VERSION as i8
        && activated_script_version == block_version - 1;
    if written == bytes && same_context {
        let id = transaction_id(&received).map_err(BlockFormError::Write)?;
        return Ok(BlockFormTransaction {
            transaction: received,
            bytes: written,
            id,
            group_elements: r.take_group_elements(),
        });
    }
    block_form_of_written(&received, written, block_version)
}

fn block_form_of_written(
    tx: &Transaction,
    bytes: Vec<u8>,
    block_version: u8,
) -> Result<BlockFormTransaction, BlockFormError> {
    let (read, group_elements) =
        read_as_in_block(&bytes, block_version, None).map_err(BlockFormError::ReadBack)?;
    if !write_to_vec(&read).is_ok_and(|again| again == bytes) {
        return Err(BlockFormError::Changed("serialized form"));
    }
    let id = transaction_id(tx).map_err(BlockFormError::Write)?;
    if !transaction_id(&read).is_ok_and(|read_id| read_id == id) {
        return Err(BlockFormError::Changed("transaction id"));
    }
    if output_box_ids(tx, id)? != output_box_ids(&read, id)? {
        return Err(BlockFormError::Changed("output box id"));
    }
    Ok(BlockFormTransaction {
        transaction: read,
        bytes,
        id,
        group_elements,
    })
}

fn write_to_vec(tx: &Transaction) -> Result<Vec<u8>, BlockFormError> {
    let mut w = VlqWriter::new();
    write_transaction(&mut w, tx).map_err(BlockFormError::Write)?;
    Ok(w.result())
}

fn output_box_ids(tx: &Transaction, id: ModifierId) -> Result<Vec<Digest32>, BlockFormError> {
    tx.output_candidates
        .iter()
        .enumerate()
        .map(|(index, output)| {
            ErgoBox::new(output.clone(), id, index as u16)
                .box_id()
                .map_err(BlockFormError::Write)
        })
        .collect()
}

/// Reader context to restore after a block's transactions.
struct BlockScope {
    previous_activated: Option<Option<u8>>,
    ambient_default: bool,
}

/// Put `r` in the version context a section of `block_version` parses its
/// transactions in; see the comment in [`read_block_transactions_inner`].
/// `header_id` matters only for the public testnet exception.
fn enter_block_scope(
    r: &mut VlqReader,
    block_version: u8,
    header_id: Option<&ModifierId>,
) -> BlockScope {
    let previous_activated = if (block_version as i8) >= INTERPRETER_60_BLOCK_VERSION as i8 {
        let activated = if header_id
            .is_some_and(|id| id.as_bytes() == &TESTNET_V7_TREE_IN_V4_BLOCK_HEADER_ID)
        {
            DEFAULT_ACTIVATED_SCRIPT_VERSION
        } else {
            block_version - 1
        };
        Some(r.set_activated_script_version(Some(activated)))
    } else {
        None
    };
    // An earlier block's transactions parse in the ambient context, which on the
    // network and store paths is Scala's default `VersionContext`: activated 1,
    // ErgoTree version 1. A reader with no context of its own takes that default
    // for the section, so registers and context extensions meet the same type
    // and data checks as the reference (no function types, the V5 embeddable
    // table) and are re-encoded under the same version.
    // https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/history/BlockTransactions.scala#L184-L202
    let ambient_default = previous_activated.is_none()
        && r.activated_script_version().is_none()
        && r.ergo_tree_version().is_none();
    if ambient_default {
        r.set_activated_script_version(Some(DEFAULT_ACTIVATED_SCRIPT_VERSION));
        r.set_ergo_tree_version(Some(DEFAULT_ACTIVATED_SCRIPT_VERSION));
    }
    BlockScope {
        previous_activated,
        ambient_default,
    }
}

fn leave_block_scope(r: &mut VlqReader, scope: BlockScope) {
    if let Some(previous) = scope.previous_activated {
        r.set_activated_script_version(previous);
    }
    if scope.ambient_default {
        r.set_activated_script_version(None);
        r.set_ergo_tree_version(None);
    }
}

fn read_block_transactions_inner(
    r: &mut VlqReader,
) -> Result<(BlockTransactions, u8, PerTxGroupElements), ReadError> {
    read_section(r, read_transaction)
}

fn read_section(
    r: &mut VlqReader,
    mut read_tx: impl FnMut(&mut VlqReader) -> Result<Transaction, ReadError>,
) -> Result<(BlockTransactions, u8, PerTxGroupElements), ReadError> {
    let header_id = ModifierId::from_bytes(r.get_array::<32>()?);

    // Scala serializer writes a version marker for blocks with version > 1:
    // putUInt(MaxTransactionsInBlock + blockVersion) before the tx count.
    // If the first VLQ > MaxTransactionsInBlock, it's a version marker.
    let ver_or_count = r.get_u32_exact()?;
    let (block_version, count) = if ver_or_count > MAX_TRANSACTIONS_IN_BLOCK {
        // v2+ marker: ver_or_count = MAX_TRANSACTIONS_IN_BLOCK + block_version,
        // the real tx count follows. The v1 branch (else arm) is bounded
        // by the marker check itself; the post-marker count needs an
        // explicit cap so a peer cannot send `count = i32::MAX` and
        // trigger a multi-GiB Vec::with_capacity below.
        let post_marker_count = r.get_u32_exact()?;
        if post_marker_count > MAX_TRANSACTIONS_IN_BLOCK {
            return Err(ReadError::InvalidData(format!(
                "BlockTransactions v2 count {post_marker_count} > cap {MAX_TRANSACTIONS_IN_BLOCK}"
            )));
        }
        (wire_block_version(ver_or_count), post_marker_count as usize)
    } else {
        (1, ver_or_count as usize)
    };

    // Scala constructs BlockTransactions during parse (BlockTransactions.scala:204),
    // whose invariant at line 42 rejects an empty section, including stored data.
    if count == 0 {
        return Err(ReadError::InvalidData(
            "BlockTransactions must contain at least one transaction".to_owned(),
        ));
    }

    // Scala `BlockTransactionsSerializer.parse` (`BlockTransactions.scala:184-202`)
    // scopes the transaction parse in `VersionContext.withVersions(blockVersion - 1,
    // blockVersion - 1)` ONLY for `blockVersion >= Header.Interpreter60Version (4)`;
    // every earlier block's transactions parse under whatever context is ambient —
    // the default (activated 1) on the network and db paths — so their box
    // scripts never hit the `ergoTreeVersion <= activatedVersion` require (see
    // `check_tree_version_supported`). Mirror that scoping exactly, keyed to the
    // WIRE block version as the reference is, and restore the caller's context
    // afterwards like the `withVersions` dynamic scope. Scala's `blockVersion` is
    // a signed `Byte` (`.toByte` of the marker), so a marker at or above 0x80
    // compares BELOW `Interpreter60Version` there — mirror that with the `i8`
    // comparison (see `v2_marker_gate_is_signed_no_marker_above_version_127`).
    //
    // One carve-out (`BlockTransactions.scala:188-193`): the section of public
    // testnet header `3f5a4acb…` — a v7 tree included in a v4 block before the
    // 6.0 rules were enforced there — is parsed under `withVersions(1, 1)`
    // instead ("todo: public testnet bug with v7 tree included in v4 block,
    // remove after testnet relaunch"). Without it a testnet IBD wedges on that
    // block exactly as mainnet did on 545,684.
    let scope = enter_block_scope(r, block_version, Some(&header_id));

    // Discard any points read before the first transaction (header_id/count
    // carry none, but a reused reader could) so each per-tx Vec holds only that
    // transaction's points.
    let _ = r.take_group_elements();

    let initial_capacity = count
        .min(TRANSACTIONS_VEC_SOFT_CAP)
        // Size the initial reservation from the bytes present as well.
        .min(r.remaining());
    let mut transactions = Vec::with_capacity(initial_capacity);
    let mut per_tx_group_elements = Vec::with_capacity(initial_capacity);
    let parsed = (|| {
        for tx_idx in 0..count {
            let tx =
                read_tx(r).map_err(|e| ReadError::InvalidData(format!("tx[{tx_idx}]: {e}")))?;
            // Missing inputs/outputs are validation failures (ErgoTransaction.scala:93-94),
            // not parse failures: committed bytes must reach header invalidation.
            transactions.push(tx);
            per_tx_group_elements.push(r.take_group_elements());
        }
        Ok::<(), ReadError>(())
    })();
    leave_block_scope(r, scope);
    parsed?;
    Ok((
        BlockTransactions {
            header_id,
            transactions,
        },
        block_version,
        per_tx_group_elements,
    ))
}

#[cfg(test)]
mod tests {

    /// SANTA `BlockTransactions.reader_scope` (blessed by ergo-core 6.0.6):
    /// `ErgoTransactionSerializer.parse` wraps each transaction in a new
    /// `SigmaByteReader`, so every transaction starts with an empty binding
    /// store. #2's second transaction uses a variable only the first one
    /// binds and must be rejected; the others round-trip byte-identically.
    #[test]
    fn block_transactions_start_each_transaction_with_an_empty_binding_store() {
        for (name, hex, accept) in [
            ("block-depth-left-then-plain-accept#0", "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade20402012273c73313bd759c7a0e122d48a6b452a378a24fc783280e8d3789f08f5567b20000000001c0843d0b6dd1efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefeffd01000001e21828951e367099a66b8cac0f867c2297848003ab45f38d8c3b864598d728590000000001c0843d0008d3010000", true),
            ("block-plain-then-depth-left-accept#1", "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade2040201e21828951e367099a66b8cac0f867c2297848003ab45f38d8c3b864598d728590000000001c0843d0008d3010000012273c73313bd759c7a0e122d48a6b452a378a24fc783280e8d3789f08f5567b20000000001c0843d0b6dd1efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefeffd010000", true),
            ("block-valdef-then-valuse-reject#2", "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade2040201456971d1f52b5bafce6e5c94848a0892d936cfe52a65d6a75d48d1fcc586f9f60000000001c0843d00d801d60108d3720101000001b2c4c3246f9b3015b4fea907cb8b0748e5c6c434c665d8cf2b2668427caf97620000000001c0843d007201010000", false),
            ("block-valdef-then-own-valdef-accept#3", "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade2040201456971d1f52b5bafce6e5c94848a0892d936cfe52a65d6a75d48d1fcc586f9f60000000001c0843d00d801d60108d37201010000015dea0e5b89dbbc08eb741989221dda7428575bb695d2a75bb15e434e379af43b0000000001c0843d00d801d60108d37201010000", true),
        ] {
            let bytes = hex::decode(hex).unwrap();
            let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
            let result = read_block_transactions(&mut r);
            assert_eq!(result.is_ok(), accept, "{name}: {result:?}");
            if let Ok(bt) = result {
                let mut marker = VlqReader::new(&bytes[32..]);
                let version = (marker.get_u32_exact().unwrap() - MAX_TRANSACTIONS_IN_BLOCK) as u8;
                let mut w = VlqWriter::new();
                write_block_transactions_with_version(&mut w, &bt, version).unwrap();
                assert_eq!(w.result(), bytes, "{name}: round trip");
            }
        }
    }
    use super::*;
    use crate::ergo_box::ErgoBoxCandidate;
    use crate::ergo_tree::{read_ergo_tree, ErgoTree};
    use crate::input::{ContextExtension, Input, SpendingProof};
    use crate::opcode::Expr;
    use crate::register::AdditionalRegisters;
    use crate::sigma_type::SigmaType;
    use crate::sigma_value::SigmaValue;
    use ergo_primitives::digest::Digest32;

    // ----- helpers -----

    fn size_delimited_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            // Root must be SSigmaProp: under `has_size`, a non-SigmaProp root
            // (e.g. `Const(SBoolean, true)`) fails Scala's
            // CheckDeserializedScriptIsSigmaProp and is soft-fork-wrapped into
            // `Expr::Unparsed` on re-parse, so it would not survive a
            // round-trip as a parsed body.
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(
                    crate::sigma_value::SigmaBoolean::TrivialProp(true).into(),
                ),
            },
        }
    }

    fn make_box_id(fill: u8) -> Digest32 {
        Digest32::from_bytes([fill; 32])
    }

    fn make_candidate(value: u64) -> ErgoBoxCandidate {
        ErgoBoxCandidate::new(
            value,
            size_delimited_tree(),
            100,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap()
    }

    fn make_tx(box_fill: u8) -> Transaction {
        Transaction {
            inputs: vec![Input {
                box_id: make_box_id(box_fill),
                spending_proof: SpendingProof::new(vec![0xAB, 0xCD], ContextExtension::empty())
                    .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(1_000_000)],
        }
    }

    // ----- round-trips -----

    #[test]
    fn block_transactions_roundtrip_one_tx() {
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x22; 32]),
            transactions: vec![make_tx(0xAA)],
        };
        let mut w = VlqWriter::new();
        write_block_transactions(&mut w, &bt).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_block_transactions(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes");
        assert_eq!(decoded, bt);
    }

    #[test]
    fn block_transactions_missing_inputs_or_outputs_roundtrip() {
        let mut no_output = make_tx(0xBB);
        no_output.output_candidates.clear();
        let no_input = Transaction {
            inputs: vec![],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(1_000_000)],
        };
        let empty = Transaction {
            inputs: vec![],
            data_inputs: vec![],
            output_candidates: vec![],
        };
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x57; 32]),
            transactions: vec![empty, no_input, no_output],
        };
        let mut w = VlqWriter::new();
        write_block_transactions(&mut w, &bt).unwrap();
        let bytes = w.result();
        let mut reader = VlqReader::new(&bytes);
        let decoded = read_block_transactions(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert_eq!(decoded, bt);
        assert_eq!(read_stored_block_transactions(&bytes).unwrap(), bt);
    }

    /// Pin Scala-canonical v2 wire format for the new
    /// `write_block_transactions_with_version`. The v2+ shape
    /// inserts a `MAX_TRANSACTIONS_IN_BLOCK + block_version` u32
    /// marker between `header_id` and `count` (matching
    /// `BlockTransactionsSerializer` for blockVersion > 1). The
    /// `read` side auto-detects the marker; this test pins that the
    /// write side emits the matching marker AND that `write → read`
    /// roundtrip recovers the same struct, so read and write stay
    /// symmetric on the v2 marker.
    #[test]
    fn block_transactions_v2_writer_emits_version_marker() {
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x33; 32]),
            transactions: vec![make_tx(0xBB), make_tx(0xCC)],
        };
        // Write v1 vs v2 — v2 has the additional version-marker
        // VLQ between header_id and count, so v2 bytes should be
        // strictly longer.
        let mut w_v1 = VlqWriter::new();
        write_block_transactions_with_version(&mut w_v1, &bt, 1).unwrap();
        let v1_bytes = w_v1.result();

        let mut w_v2 = VlqWriter::new();
        write_block_transactions_with_version(&mut w_v2, &bt, 2).unwrap();
        let v2_bytes = w_v2.result();

        assert!(
            v2_bytes.len() > v1_bytes.len(),
            "v2 wire format must include version marker (longer than v1)"
        );

        // Decode v2 with the auto-detecting reader and verify the
        // marker arithmetic by checking the parsed_block_version
        // path. We can't easily extract just the marker without
        // duplicating the VLQ decode logic; instead pin the
        // round-trip and the v2-vs-v1 length differential.
        let mut r = VlqReader::new(&v2_bytes);
        let decoded = read_block_transactions(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes after v2 roundtrip");
        assert_eq!(decoded, bt);

        // v1 also roundtrips cleanly.
        let mut r = VlqReader::new(&v1_bytes);
        let decoded_v1 = read_block_transactions(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes after v1 roundtrip");
        assert_eq!(decoded_v1, bt);
    }

    /// Symmetric round-trip across v1, v2, v3, v4 to pin the version
    /// marker formula. v1 omits the marker; signed `block_version > 1`
    /// (2..=127) emits `MAX_TRANSACTIONS_IN_BLOCK + block_version`.
    #[test]
    fn block_transactions_v_writer_roundtrip_for_all_versions() {
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x44; 32]),
            transactions: vec![make_tx(0xDD)],
        };
        for v in [1u8, 2, 3, 4] {
            let mut w = VlqWriter::new();
            write_block_transactions_with_version(&mut w, &bt, v).unwrap();
            let data = w.result();
            let mut r = VlqReader::new(&data);
            let (decoded, decoded_version) = read_block_transactions_with_version(&mut r).unwrap();
            assert!(r.is_empty(), "version {v}: leftover bytes");
            assert_eq!(
                decoded_version, v,
                "version {v}: marker round-trip mismatch"
            );
            assert_eq!(decoded, bt, "version {v}: roundtrip mismatch");
        }
    }

    #[test]
    fn markerless_v1_count_is_not_a_version_marker() {
        let bytes = section_with_v5_tree_output(1);
        let mut preamble = VlqReader::new(&bytes[32..]);
        assert_eq!(
            preamble.get_u32_exact().unwrap(),
            1,
            "v1 writes the transaction count directly, with no marker"
        );

        let mut reader = VlqReader::new(&bytes).with_activated_script_version(1);
        let decoded = read_block_transactions(&mut reader).unwrap();
        assert!(reader.is_empty());
        assert_eq!(
            decoded.transactions[0].output_candidates[0]
                .ergo_tree()
                .version,
            5,
            "markerless v1 keeps the ambient parse context"
        );
        assert_eq!(reader.activated_script_version(), Some(1));
    }

    #[test]
    fn marked_versions_use_the_marker_delta() {
        for version in [2u8, 3, 4] {
            let bytes = section_with_v5_tree_output(version);
            let mut preamble = VlqReader::new(&bytes[32..]);
            assert_eq!(
                preamble.get_u32_exact().unwrap(),
                MAX_TRANSACTIONS_IN_BLOCK + version as u32
            );
            let mut reader = VlqReader::new(&bytes);
            let result = read_block_transactions(&mut reader);
            if version >= INTERPRETER_60_BLOCK_VERSION {
                assert!(result.is_err(), "v4 marker must select activated 3");
            } else {
                assert!(
                    result.is_ok(),
                    "v{version} marker must keep ambient context"
                );
            }
        }
    }

    /// The preamble reader reports the same version as the full reader for
    /// every marker shape, including the byte-truncated ones a relaying peer
    /// can substitute without changing the section id (JVM-checked on
    /// ergo-core 6.0.7: +260 reads as 4, +256 as 0, +128 and +384 as -128).
    #[test]
    fn preamble_version_matches_the_full_reader() {
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x33; 32]),
            transactions: vec![make_tx(0x01)],
        };
        let mut w = VlqWriter::new();
        write_block_transactions_with_version(&mut w, &bt, 4).unwrap();
        let honest = w.result();
        let cases: [(Option<u32>, u8); 9] = [
            (None, 1),
            (Some(1), 1),
            (Some(2), 2),
            (Some(4), 4),
            (Some(5), 5),
            (Some(260), 4),
            (Some(256), 0),
            (Some(128), 0x80),
            (Some(384), 0x80),
        ];
        for (delta, expected) in cases {
            let mut w = VlqWriter::new();
            w.put_bytes(&honest[..32]);
            if let Some(delta) = delta {
                w.put_u32(MAX_TRANSACTIONS_IN_BLOCK + delta);
            }
            w.put_u32(1);
            // Skip the honest section's 4-byte marker and its 1-byte count.
            w.put_bytes(&honest[37..]);
            let bytes = w.result();
            let (header_id, version) = read_block_transactions_preamble(&bytes).unwrap();
            assert_eq!(header_id, bt.header_id, "{delta:?}");
            assert_eq!(version, expected, "{delta:?}");
            let (_, full) = read_block_transactions_with_version(&mut VlqReader::new(&bytes))
                .unwrap_or_else(|error| panic!("{delta:?}: {error:?}"));
            assert_eq!(full, version, "{delta:?}");
        }
    }

    // ----- error paths -----

    #[test]
    fn block_transactions_zero_count_rejected() {
        for version in [1, 2, 4] {
            let bt = BlockTransactions {
                header_id: ModifierId::from_bytes([0x11; 32]),
                transactions: vec![],
            };
            let mut writer = VlqWriter::new();
            write_block_transactions_with_version(&mut writer, &bt, version).unwrap();
            let bytes = writer.result();
            for result in [
                read_block_transactions(&mut VlqReader::new(&bytes)),
                read_stored_block_transactions(&bytes),
            ] {
                assert!(matches!(result, Err(ReadError::InvalidData(ref message))
                    if message.contains("must contain at least one transaction")));
            }
        }
    }

    /// Build a v2+ marker preamble (header_id + marker only, no count or
    /// txs) so callers can append a hostile or boundary count and assert
    /// where the read fails.
    fn v2_marker_preamble(block_version: u8) -> Vec<u8> {
        let mut w = VlqWriter::new();
        w.put_bytes(&[0xAA; 32]); // header_id
        w.put_u32(MAX_TRANSACTIONS_IN_BLOCK + block_version as u32);
        w.result()
    }

    /// A transaction carrying a size-delimited v5 sigmaProp(true) output box
    /// (`0d0208d3`), as a block-transactions section under wire block version
    /// `block_version`.
    fn section_with_v5_tree_output(block_version: u8) -> Vec<u8> {
        section_with_tree_output(block_version, "0d0208d3", [0x11; 32])
    }

    fn section_with_tree_output(block_version: u8, tree_hex: &str, header_id: [u8; 32]) -> Vec<u8> {
        let tree_bytes = hex::decode(tree_hex).unwrap();
        let tree = read_ergo_tree(&mut VlqReader::new(&tree_bytes)).unwrap();
        let tx = Transaction {
            inputs: vec![],
            data_inputs: vec![],
            output_candidates: vec![ErgoBoxCandidate::from_trusted_raw_parts(
                1,
                tree,
                tree_bytes,
                0,
                vec![],
                AdditionalRegisters::default(),
                vec![0],
            )],
        };
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes(header_id),
            transactions: vec![tx],
        };
        let mut w = VlqWriter::new();
        write_block_transactions_with_version(&mut w, &bt, block_version).unwrap();
        w.result()
    }

    /// `BlockTransactions.scala:188-193`: the public-testnet section
    /// `3f5a4acb…` (a v7 tree in a v4 block) is parsed under `withVersions(1, 1)`
    /// — accepted — while the same v7 tree under any other v4 header id is the
    /// normal activated-3 hard reject.
    #[test]
    fn read_block_transactions_testnet_v7_in_v4_carve_out_matches_scala() {
        let v7_tree = "0f0208d3";
        let bytes = section_with_tree_output(4, v7_tree, TESTNET_V7_TREE_IN_V4_BLOCK_HEADER_ID);
        let mut r = VlqReader::new(&bytes);
        let bt =
            read_block_transactions(&mut r).expect("the testnet carve-out parses under (1, 1)");
        assert_eq!(
            bt.transactions[0].output_candidates[0].ergo_tree().version,
            7
        );
        assert_eq!(r.activated_script_version(), None, "scope restored");

        let mut other = [0x11u8; 32];
        other[0] = 0x3f;
        let bytes = section_with_tree_output(4, v7_tree, other);
        let mut r = VlqReader::new(&bytes);
        let err = read_block_transactions(&mut r).expect_err("any other v4 header id: activated 3");
        assert!(
            format!("{err}").contains("ErgoTree version 7 exceeds"),
            "{err}"
        );
    }

    /// Scala `BlockTransactionsSerializer.parse` scopes the transaction parse to
    /// `VersionContext(blockVersion - 1, …)` only for `blockVersion >= 4`; earlier
    /// sections parse under the ambient (default, activated 1) context, where
    /// the `ergoTreeVersion <= activatedVersion` require is inert. A v5 tree
    /// therefore parses in a v1/v2/v3 section and is a hard reject in a v4 one
    /// (the mainnet 545,684 class, #327).
    #[test]
    fn read_block_transactions_scopes_tree_version_gate_to_wire_block_version() {
        for block_version in [1u8, 2, 3] {
            let bytes = section_with_v5_tree_output(block_version);
            let mut r = VlqReader::new(&bytes);
            let bt = read_block_transactions(&mut r)
                .unwrap_or_else(|e| panic!("block version {block_version}: {e}"));
            assert_eq!(
                bt.transactions[0].output_candidates[0].ergo_tree().version,
                5
            );
            assert!(r.is_empty());
        }
        let bytes = section_with_v5_tree_output(4);
        let mut r = VlqReader::new(&bytes);
        let err = read_block_transactions(&mut r).expect_err("v4 section: activated 3 < tree 5");
        assert!(
            format!("{err}").contains("ErgoTree version 5 exceeds the activated script version 3"),
            "{err}"
        );
    }

    /// The v4+ scope is dynamic like `withVersions { … }`: the caller's own
    /// reader context is restored on return, on both the accept and reject
    /// paths.
    #[test]
    fn read_block_transactions_restores_the_callers_activated_version() {
        for block_version in [3u8, 4] {
            let bytes = section_with_v5_tree_output(block_version);
            let mut r = VlqReader::new(&bytes).with_activated_script_version(1);
            let _ = read_block_transactions(&mut r);
            assert_eq!(r.activated_script_version(), Some(1));
        }
    }

    /// SANTA `BlockTransactions.function_type_versions`: one transaction whose
    /// output R4, or whose input's context extension, is the empty
    /// `Coll[Int => Int]` (`0c 70 01 04 04 00 00`), in a version-4 section.
    const REGISTER_FUNC_V4: &str = "6810028537e9a4d4d522bff80cf08fafb47b9b59ab80a43ac2ffd99901f38d3384ade204010100a19de1b5fa998df5a48630a611180690abad5270c33f23a79baba2f8840d710000000001c0843d0008d30100010c700104040000";
    const EXTENSION_FUNC_V4: &str = "6810028537e9a4d4d522bff80cf08fafb47b9b59ab80a43ac2ffd99901f38d3384ade204010100a19de1b5fa998df5a48630a611180690abad5270c33f23a79baba2f8840d710001000c700104040000000001c0843d0008d3010000";

    /// A section below block version 4 parses in the ambient context, which a
    /// reader with none takes as Scala's default (activated 1, ErgoTree 1). A
    /// function type in a register or a context extension is unknown there and
    /// the section is rejected; a version-4 section reads it under (3, 3). A
    /// caller's own context is kept, and a reader without one is left without
    /// one. Verdicts from ergo-core 6.0.7's `BlockTransactionsSerializer`.
    #[test]
    fn sections_below_version_4_read_registers_and_extensions_in_the_default_context() {
        for (place, v4_hex) in [
            ("register", REGISTER_FUNC_V4),
            ("extension", EXTENSION_FUNC_V4),
        ] {
            let v4 = hex::decode(v4_hex).unwrap();
            let mut r = VlqReader::new(&v4);
            let bt = read_block_transactions(&mut r)
                .unwrap_or_else(|e| panic!("{place}: v4 section: {e}"));
            let mut w = VlqWriter::new();
            write_block_transactions_with_version(&mut w, &bt, 4).unwrap();
            assert_eq!(w.result(), v4, "{place}: v4 round trip");

            // The same section with marker 3 (MAX_TRANSACTIONS_IN_BLOCK + 3).
            let mut v3 = v4.clone();
            v3[32] = 0x83;
            let mut r = VlqReader::new(&v3);
            let err = read_block_transactions(&mut r).expect_err("v3 section under (1, 1)");
            assert!(
                format!("{err}").contains("SFunc type requires"),
                "{place}: {err}"
            );
            assert_eq!(
                r.activated_script_version(),
                None,
                "{place}: scope restored"
            );
            assert_eq!(r.ergo_tree_version(), None, "{place}: scope restored");

            let mut r = VlqReader::new(&v3).with_activated_script_version(3);
            read_block_transactions(&mut r)
                .unwrap_or_else(|e| panic!("{place}: v3 section under the caller's (3, 3): {e}"));
            assert_eq!(r.activated_script_version(), Some(3));
        }
    }

    #[test]
    fn read_block_transactions_v2_count_above_cap_rejects_before_alloc() {
        // Hostile post-marker count = i32::MAX. The cap check must
        // fire on the count itself, before Vec::with_capacity attempts
        // a multi-GiB allocation and before any read_transaction can
        // hit UnexpectedEnd. No transaction bytes follow — a
        // truncation-based error would prove the cap gate was skipped.
        let mut bytes = v2_marker_preamble(2);
        let mut tail = VlqWriter::new();
        tail.put_u32(i32::MAX as u32);
        bytes.extend_from_slice(&tail.result());
        let mut r = VlqReader::new(&bytes);
        let err = read_block_transactions(&mut r).expect_err("hostile v2 count");
        match err {
            ReadError::InvalidData(msg) => {
                assert!(msg.contains("v2 count"), "wrong message: {msg}");
                assert!(msg.contains("10000000"), "cap must be cited: {msg}");
            }
            other => panic!("expected InvalidData (cap), got {other:?}"),
        }
    }

    #[test]
    fn read_block_transactions_v2_count_cap_boundary_rejects_one_past() {
        // Off-by-one pin: cap is MAX_TRANSACTIONS_IN_BLOCK. cap + 1 must
        // reject; the gate must be `>` cap, not `>=`. Pairs with the
        // honest-acceptance assertion in
        // `read_block_transactions_v2_count_below_cap_proceeds_past_gate`.
        let mut bytes = v2_marker_preamble(2);
        let mut tail = VlqWriter::new();
        tail.put_u32(MAX_TRANSACTIONS_IN_BLOCK + 1);
        bytes.extend_from_slice(&tail.result());
        let mut r = VlqReader::new(&bytes);
        assert!(matches!(
            read_block_transactions(&mut r),
            Err(ReadError::InvalidData(_))
        ));
    }

    #[test]
    fn read_block_transactions_v2_count_below_cap_proceeds_past_gate() {
        // Counterpart to the cap-violation tests above. With a count
        // well under the cap and no transaction bytes following, the
        // error must come from EOF / VLQ inside `read_transaction` —
        // not from the new cap gate. This proves the gate does not
        // spuriously reject honest counts.
        let mut bytes = v2_marker_preamble(2);
        let mut tail = VlqWriter::new();
        tail.put_u32(5); // 5 << MAX_TRANSACTIONS_IN_BLOCK
        bytes.extend_from_slice(&tail.result());
        let mut r = VlqReader::new(&bytes);
        let err = read_block_transactions(&mut r).expect_err("EOF on tx parse");
        match err {
            ReadError::InvalidData(msg) => {
                assert!(
                    !msg.contains("v2 count"),
                    "cap gate must not fire below cap: {msg}"
                );
            }
            ReadError::UnexpectedEnd { .. } | ReadError::Vlq(_) => {} // expected
            other => panic!("expected EOF/VLQ error past gate, got {other:?}"),
        }
    }

    #[test]
    fn read_block_transactions_v2_count_at_hard_cap_bounds_initial_alloc() {
        // Regression pin for the soft-alloc cap. A hostile peer claims
        // `count = MAX_TRANSACTIONS_IN_BLOCK` (the largest value the
        // hard-cap gate permits) but supplies no transaction bytes.
        //
        // Without TRANSACTIONS_VEC_SOFT_CAP, the parser would call
        // `Vec::with_capacity(10_000_000)` and reserve ≈ 720 MiB
        // (`10_000_000 * size_of::<Transaction>`) before reading
        // a single tx byte — a small-message → large-allocation
        // amplification DoS.
        //
        // The fact that this test completes promptly without OOM-ing
        // the test process IS the soft-cap proof. We also assert the
        // expected EOF-on-tx-parse error so the call path is pinned.
        let mut bytes = v2_marker_preamble(2);
        let mut tail = VlqWriter::new();
        tail.put_u32(MAX_TRANSACTIONS_IN_BLOCK);
        bytes.extend_from_slice(&tail.result());
        let mut r = VlqReader::new(&bytes);
        let err = read_block_transactions(&mut r)
            .expect_err("must error on missing tx bytes, but must not OOM");
        match err {
            ReadError::UnexpectedEnd { .. } | ReadError::Vlq(_) => {} // expected past the gate
            ReadError::InvalidData(msg) => {
                assert!(
                    !msg.contains("v2 count"),
                    "hard-cap gate must not fire at exactly cap: {msg}"
                );
            }
            other => panic!("unexpected error past gate: {other:?}"),
        }
    }

    #[test]
    fn v2_marker_gate_is_signed_no_marker_above_version_127() {
        // Scala's v2+ marker gate is a signed `Byte` comparison. A version > 127
        // is signed-negative, so NO marker is written — the bytes match the v1
        // (markerless) layout. Pins the signed gate for the unreachable > 127
        // case; real versions 1-4 are unaffected.
        let bt = BlockTransactions {
            header_id: ModifierId::from_bytes([0x33; 32]),
            transactions: vec![make_tx(0x01)],
        };
        let ser = |version: u8| {
            let mut w = VlqWriter::new();
            write_block_transactions_with_version(&mut w, &bt, version).unwrap();
            w.result()
        };
        let v1 = ser(1);
        // The signed transition is exactly at 127/128: 127 as i8 is +127
        // (> 1 → marker); 128 as i8 is -128 (not > 1 → markerless), as is 195.
        assert!(
            ser(127).len() > v1.len(),
            "version 127 is signed-positive (> 1) and must carry the marker",
        );
        assert_eq!(
            ser(128),
            v1,
            "version 128 is signed -128 (not > 1) → no marker, matching v1 layout",
        );
        assert_eq!(
            ser(195),
            v1,
            "version > 127 must write no v2 marker (signed gate), matching v1 layout",
        );
        assert!(
            ser(2).len() > v1.len(),
            "a real v2 block carries the marker (longer than v1)",
        );
    }

    // ----- oracle parity -----

    /// Scala parses each transaction of a section on a fresh
    /// `SigmaByteReader`, so neither the levels a degraded tree leaves open
    /// nor the val bindings of one transaction reach the next. SANTA
    /// `BlockTransactions.reader_scope` (https://github.com/mwaddip/santa,
    /// MIT); JVM (`SantaWireOracle.scala`, sigma-state 6.0.6): #0, #1 and #3
    /// ACCEPT with their own bytes, #2 REJECT NoSuchElementException. In #0
    /// the first transaction's tree degrades 109 levels deep, which on a
    /// shared reader would reject the second transaction's `sigmaProp(true)`.
    #[test]
    fn block_transactions_each_transaction_starts_a_fresh_reader() {
        for (name, section, accept) in [
            (
                "block-depth-left-then-plain-accept#0",
                "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade20402012273c73313bd759c7a0e122d48a6b452a378a24fc783280e8d3789f08f5567b20000000001c0843d0b6dd1efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefeffd01000001e21828951e367099a66b8cac0f867c2297848003ab45f38d8c3b864598d728590000000001c0843d0008d3010000",
                true,
            ),
            (
                "block-plain-then-depth-left-accept#1",
                "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade2040201e21828951e367099a66b8cac0f867c2297848003ab45f38d8c3b864598d728590000000001c0843d0008d3010000012273c73313bd759c7a0e122d48a6b452a378a24fc783280e8d3789f08f5567b20000000001c0843d0b6dd1efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefeffd010000",
                true,
            ),
            (
                "block-valdef-then-valuse-reject#2",
                "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade2040201456971d1f52b5bafce6e5c94848a0892d936cfe52a65d6a75d48d1fcc586f9f60000000001c0843d00d801d60108d3720101000001b2c4c3246f9b3015b4fea907cb8b0748e5c6c434c665d8cf2b2668427caf97620000000001c0843d007201010000",
                false,
            ),
            (
                "block-valdef-then-own-valdef-accept#3",
                "bfbc8c5cb61b59dd3cd2918450c7272600312b3b8c929808b09e76253d1bfecf84ade2040201456971d1f52b5bafce6e5c94848a0892d936cfe52a65d6a75d48d1fcc586f9f60000000001c0843d00d801d60108d37201010000015dea0e5b89dbbc08eb741989221dda7428575bb695d2a75bb15e434e379af43b0000000001c0843d00d801d60108d37201010000",
                true,
            ),
        ] {
            let bytes = hex::decode(section).unwrap();
            let mut r = VlqReader::new(&bytes);
            let result = read_block_transactions(&mut r);
            if accept {
                let bt = result.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(r.is_empty(), "{name}");
                let mut w = VlqWriter::new();
                write_block_transactions_with_version(&mut w, &bt, 4).unwrap();
                assert_eq!(w.result(), bytes, "{name}: round trip");
            } else {
                assert!(result.is_err(), "{name}");
            }
        }
    }

    /// Every recorded mainnet transaction is already in the form a block
    /// carries, so nothing changes for it.
    #[test]
    fn recorded_mainnet_transactions_are_in_block_form() {
        let mut count = 0;
        for json in [
            include_str!("../../test-vectors/mainnet/blocks_417785_417800.json"),
            include_str!("../../test-vectors/mainnet/blocks_700000_700010.json"),
            include_str!("../../test-vectors/mainnet/blocks_844665_844680.json"),
        ] {
            let blocks: serde_json::Value = serde_json::from_str(json).unwrap();
            for tx in blocks
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|block| block["transactions"].as_array().unwrap())
            {
                let bytes = hex::decode(tx["bytes"].as_str().unwrap()).unwrap();
                for (activated, block_version) in [(1, 2), (2, 3), (3, 4)] {
                    let form = block_form_of_received(&bytes, activated, block_version).unwrap();
                    assert_eq!(form.bytes, bytes);
                    assert_eq!(hex::encode(form.id.as_bytes()), tx["id"].as_str().unwrap());
                }
                count += 1;
            }
        }
        assert!(count > 100, "{count}");
    }
}
