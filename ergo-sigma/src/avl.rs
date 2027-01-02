//! Thin wrapper around `ergo-avltree` for AVL+ tree proof verification.
//!
//! All `ergo-avltree` imports are confined to this module, providing a
//! single dependency boundary for the evaluator. The crate is a pure-Rust
//! implementation of the Scorex authenticated AVL+ tree and is intentionally
//! accepted as a runtime consensus dependency (not sigma-rust).
//!
//! Operations supported: lookup, update, insert, digest extraction.

use ergo_avltree::authenticated_tree_ops::AuthenticatedTreeOps;
use ergo_avltree::batch_avl_verifier::{BatchAVLVerifier, UnpackedTree};
use ergo_avltree::batch_node::{AVLTree, Node, NodeHeader};
use ergo_avltree::operation::{KeyDelta, KeyValue, Operation};
use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};

thread_local! {
    /// Armed while an AVL verifier operation runs inside its panic guard. The
    /// node's global panic hook reads this (via [`in_expected_avl_panic`]) to
    /// recognise an EXPECTED, already-contained AVL verifier panic — a
    /// malformed attacker-supplied proof — and suppress the alarming
    /// "node panicked" error log, so a flood of crafted transactions cannot
    /// amplify into a log-flood DoS. The rejection itself stays observable on
    /// the validation path.
    static IN_AVL_GUARD: Cell<bool> = const { Cell::new(false) };
}

/// True when the current thread is inside a guarded AVL verifier operation.
/// The node's global panic hook calls this to suppress the log for an expected,
/// contained AVL verifier panic (see `AvlVerifier::guarded`).
pub fn in_expected_avl_panic() -> bool {
    IN_AVL_GUARD.with(|f| f.get())
}

/// RAII: arm `IN_AVL_GUARD` for the duration of a guarded op and restore the
/// previous value on drop (drop runs after `catch_unwind` returns, since the
/// guard's own frame does not unwind).
struct AvlGuard {
    prev: bool,
}

impl AvlGuard {
    fn arm() -> Self {
        AvlGuard {
            prev: IN_AVL_GUARD.with(|f| f.replace(true)),
        }
    }
}

impl Drop for AvlGuard {
    fn drop(&mut self) {
        IN_AVL_GUARD.with(|f| f.set(self.prev));
    }
}

/// Tallest AVL proof tree a script may hand to an AvlTree method.
///
/// The verifier walks the reconstructed tree recursively, one stack frame per
/// level (about 720 bytes in an optimized build), so a taller well-formed proof
/// fails the method call (a script error) before any tree is built. Malformed
/// proofs are unaffected and keep their per-method results. Validation threads
/// are sized (`ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES`) to walk at
/// least twice this height.
pub const MAX_SCRIPT_AVL_PROOF_HEIGHT: usize = 12_000;

/// Length of an AVL+ digest: a 32-byte root label plus one height byte.
pub const AVL_DIGEST_LENGTH: usize = 33;

// Packed-proof node markers (scrypto `BatchProofConstants`; the same values
// are crate-private in `ergo_avltree::batch_node`). Any other byte is an
// internal node whose value is its balance.
const PROOF_LEAF: u8 = 2;
const PROOF_LABEL: u8 = 3;
const PROOF_END_OF_TREE: u8 = 4;
const PROOF_LABEL_LENGTH: usize = 32;
/// Longest leaf value a proof may carry, fixed-length or not (scrypto 3.1.1
/// `BatchAVLVerifier.MaxValueLength`; the crate has the same bound).
const PROOF_MAX_VALUE_LENGTH: usize = 4_194_304;

/// Height of the tree a packed AVL+ batch proof reconstructs, computed
/// without building it: one pass over the bytes with a heap stack of subtree
/// heights. Leaves and label-only nodes have height 0; an internal node has
/// height `max(left, right) + 1`.
///
/// Mirrors the reconstruction in `ergo-avltree`'s `BatchAVLVerifier`
/// (and scrypto's) exactly: a leaf carries its key only when the previous
/// node was not a leaf (a label node resets this, an internal node does
/// not), then the next-leaf key, then a 4-byte big-endian length when values
/// are not fixed-length, then the value. Returns `None` exactly when that
/// reconstruction fails on the proof's structure: a read past the end
/// (including a missing end-of-tree marker), a value longer than 4 MiB, an
/// internal node with fewer than two subtrees below it, or anything but one
/// tree at the end. The length field is read unsigned; the reference reads it
/// signed and rejects a negative length, which as `u32` is above the 4 MiB
/// bound, so the two agree. Failures
/// that need the tree itself (node-count bound, root label versus digest)
/// are left to the crate.
pub fn proof_tree_height(
    proof: &[u8],
    key_length: usize,
    value_length_opt: Option<usize>,
) -> Option<usize> {
    proof_tree_layout(proof, key_length, value_length_opt).map(|(height, _)| height)
}

/// Height and end of the packed tree, including its end marker.
fn proof_tree_layout(
    proof: &[u8],
    key_length: usize,
    value_length_opt: Option<usize>,
) -> Option<(usize, usize)> {
    fn advance(proof: &[u8], i: usize, n: usize) -> Option<usize> {
        let end = i.checked_add(n)?;
        (end <= proof.len()).then_some(end)
    }

    let mut heights: Vec<u32> = Vec::new();
    let mut previous_was_leaf = false;
    let mut i = 0usize;
    loop {
        let marker = *proof.get(i)?;
        if marker == PROOF_END_OF_TREE {
            break;
        }
        i += 1;
        match marker {
            PROOF_LABEL => {
                i = advance(proof, i, PROOF_LABEL_LENGTH)?;
                heights.push(0);
                previous_was_leaf = false;
            }
            PROOF_LEAF => {
                if !previous_was_leaf {
                    i = advance(proof, i, key_length)?;
                }
                i = advance(proof, i, key_length)?;
                let value_length = match value_length_opt {
                    Some(len) => len,
                    None => {
                        let end = advance(proof, i, 4)?;
                        let len_bytes: [u8; 4] = proof[i..end].try_into().ok()?;
                        i = end;
                        u32::from_be_bytes(len_bytes) as usize
                    }
                };
                if value_length > PROOF_MAX_VALUE_LENGTH {
                    return None;
                }
                i = advance(proof, i, value_length)?;
                heights.push(0);
                previous_was_leaf = true;
            }
            _ => {
                let right = heights.pop()?;
                let left = heights.pop()?;
                heights.push(left.max(right).checked_add(1)?);
            }
        }
    }
    match heights.as_slice() {
        [root] => Some((*root as usize, i + 1)),
        _ => None,
    }
}

/// Trees unpacked from proofs, kept for the verifiers of one script
/// evaluation.
///
/// Verifiers made here for proofs with the same tree share it, instead of each
/// unpacking it again. They are what [`AvlVerifier::new_with_height_bound`]
/// makes for the same arguments: an operation copies what it changes.
#[derive(Default)]
pub struct ProofTrees {
    /// Latest last.
    known: Vec<ProofTree>,
}

struct ProofTree {
    key_length: usize,
    value_length_opt: Option<usize>,
    /// The part of the proof that packs the tree, end marker included.
    packed: bytes::Bytes,
    height: usize,
    tree: UnpackedTree,
}

/// Trees kept, and the packed bytes of all of them.
const MAX_PROOF_TREES: usize = 16;
const MAX_PACKED_BYTES: usize = 256 * 1024;

impl ProofTrees {
    fn position(
        &self,
        proof: &[u8],
        key_length: usize,
        value_length_opt: Option<usize>,
    ) -> Option<usize> {
        self.known.iter().position(|t| {
            t.key_length == key_length
                && t.value_length_opt == value_length_opt
                && proof.starts_with(&t.packed)
        })
    }

    /// Whether the tree of `proof` is kept from an earlier verifier.
    pub fn knows(&self, proof: &[u8], key_length: usize, value_length_opt: Option<usize>) -> bool {
        self.position(proof, key_length, value_length_opt).is_some()
    }

    /// [`AvlVerifier::new_with_height_bound`] without operation bounds.
    pub fn verifier(
        &mut self,
        digest: &[u8],
        proof: &[u8],
        key_length: usize,
        value_length_opt: Option<usize>,
        max_tree_height: usize,
    ) -> Result<AvlVerifier, AvlVerifierError> {
        check_lengths(digest, key_length)?;
        let known = self.position(proof, key_length, value_length_opt);
        let index = match known {
            Some(index) => index,
            None => {
                let (height, packed_length) =
                    scan_proof(proof, key_length, value_length_opt, max_tree_height)?;
                // The leaf fields share this allocation. Keep exactly the
                // packed bytes charged to the cache, never a directions tail.
                let packed = bytes::Bytes::copy_from_slice(&proof[..packed_length]);
                let unpacked = {
                    let _guard = AvlGuard::arm();
                    // As in `AvlVerifier::construct`.
                    catch_unwind(AssertUnwindSafe(|| {
                        UnpackedTree::new(&packed, crate_tree(key_length, value_length_opt))
                    }))
                };
                let tree = match unpacked {
                    Ok(Ok(tree)) => tree,
                    Ok(Err(e)) => return Err(AvlVerifierError::Rejected(format!("{e}"))),
                    Err(_) => {
                        return Err(AvlVerifierError::Rejected(
                            "AVL verifier construction panicked on a malformed proof".to_string(),
                        ))
                    }
                };
                debug_assert_eq!(tree.packed_length(), packed.len());
                let held =
                    |known: &[ProofTree]| known.iter().map(|t| t.packed.len()).sum::<usize>();
                while !self.known.is_empty()
                    && (self.known.len() >= MAX_PROOF_TREES
                        || held(&self.known) + packed.len() > MAX_PACKED_BYTES)
                {
                    self.known.remove(0);
                }
                self.known.push(ProofTree {
                    key_length,
                    value_length_opt,
                    packed,
                    height,
                    tree,
                });
                self.known.len() - 1
            }
        };
        let known = &self.known[index];
        if known.height > max_tree_height {
            return Err(AvlVerifierError::TooTall {
                height: known.height,
                bound: max_tree_height,
            });
        }
        match known
            .tree
            .verifier_with_directions(digest, &proof[known.packed.len()..])
        {
            Ok(verifier) => Ok(AvlVerifier {
                root_height: i64::from(digest[AVL_DIGEST_LENGTH - 1]),
                inner: Some(verifier),
            }),
            Err(e) => Err(AvlVerifierError::Rejected(format!("{e}"))),
        }
    }
}

fn crate_tree(key_length: usize, value_length_opt: Option<usize>) -> AVLTree {
    AVLTree::new(
        |d| Node::LabelOnly(NodeHeader::new(Some(*d), None)),
        key_length,
        value_length_opt,
    )
}

/// The checks that come before the proof is read.
fn check_lengths(digest: &[u8], key_length: usize) -> Result<(), AvlVerifierError> {
    let rejected = |reason: String| Err(AvlVerifierError::Rejected(reason));
    // scrypto 3.0.0 AuthenticatedTreeOps.scala:33 fatally allocates an
    // Int.MaxValue-sized infinity key. Reject this wire-reachable class
    // before constructing the upstream tree; allocation failure cannot
    // be contained by catch_unwind.
    if key_length >= i32::MAX as usize {
        return rejected("AVL key length exceeds the JVM array limit".to_string());
    }
    // The crate checks these two before reading the proof; checking them
    // first keeps the failure order of the reconstruction.
    if key_length == 0 {
        return rejected("AVL key length must be positive".to_string());
    }
    if digest.len() != AVL_DIGEST_LENGTH {
        return rejected(format!(
            "AVL digest must be {AVL_DIGEST_LENGTH} bytes, got {}",
            digest.len()
        ));
    }
    Ok(())
}

/// Structural pre-scan, returning the tree's height and packed length.
/// A proof that fails here also fails the crate's reconstruction
/// (same grammar, same failure points). This avoids constructing and
/// dropping a partially built, possibly very deep tree.
fn scan_proof(
    proof: &[u8],
    key_length: usize,
    value_length_opt: Option<usize>,
    max_tree_height: usize,
) -> Result<(usize, usize), AvlVerifierError> {
    let (height, packed_length) = proof_tree_layout(proof, key_length, value_length_opt)
        .ok_or_else(|| {
            AvlVerifierError::Rejected("malformed AVL proof: tree reconstruction fails".to_string())
        })?;
    if height > max_tree_height {
        return Err(AvlVerifierError::TooTall {
            height,
            bound: max_tree_height,
        });
    }
    Ok((height, packed_length))
}

/// `BatchAVLVerifier::perform_one_operation`, failing a key whose length is
/// not the tree's key length without handing it to the crate.
///
/// Keep the caller's early length check in sync with the crate. The crate
/// also checks the width first and tests the two sentinels in place. On any
/// failed operation it clears the root and height, leaving later operations
/// with "Empty tree" and no digest. Its private replay cursor is only read
/// while walking a tree, which a cleared root never reaches. A
/// verifier whose root is already cleared fails the same way in the crate,
/// so the order of the two checks does not matter.
fn perform_one_operation(
    bv: &mut BatchAVLVerifier,
    operation: &Operation,
) -> Result<Option<bytes::Bytes>, ()> {
    if operation.key_ref().len() != bv.get_state().tree.key_length && !crate_key_length_check_only()
    {
        let state = bv.state();
        state.tree.root = None;
        state.tree.height = 0;
        return Err(());
    }
    bv.perform_one_operation(operation).map_err(|_| ())
}

#[cfg(test)]
thread_local! {
    /// Test-only: hand wrong-length keys to the crate as before, so tests
    /// can compare the early return against the crate's own failure.
    static CRATE_KEY_LENGTH_CHECK_ONLY: Cell<bool> = const { Cell::new(false) };
}

#[cfg(test)]
fn crate_key_length_check_only() -> bool {
    CRATE_KEY_LENGTH_CHECK_ONLY.with(Cell::get)
}

#[cfg(not(test))]
#[inline(always)]
fn crate_key_length_check_only() -> bool {
    false
}

/// Test-only: run `f` with wrong-length keys handed to the crate (the
/// behaviour before the early return in [`perform_one_operation`]).
#[cfg(test)]
pub(crate) fn with_crate_key_length_check<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            CRATE_KEY_LENGTH_CHECK_ONLY.with(|c| c.set(self.0));
        }
    }
    let _reset = Reset(CRATE_KEY_LENGTH_CHECK_ONLY.with(|c| c.replace(true)));
    f()
}

/// Opaque handle to a BatchAVLVerifier from `ergo-avltree`.
///
/// Operation methods return `Result<_, ()>` because the underlying crate's
/// error types are opaque — callers map failures to their own error type.
///
/// Wraps the verifier so the evaluator does not need direct imports from
/// the underlying crate. All proof verification operations go through
/// this type's methods.
///
/// The inner verifier is an `Option` so it can be POISONED. `ergo-avltree`
/// returns `Err` for a proof of the wrong shape (e.g. a lookup proof supplied
/// where a remove proof belongs), but still `panic!`s when an operation reads
/// past the end of the proof (its direction bits are indexed directly). The
/// Scala reference throws the same error but catches it in an enclosing `Try`,
/// so the operation fails and the transaction is invalid while the node
/// survives. `AvlVerifier::guarded` restores that fail-closed parity: a caught
/// panic drops the inner verifier (`None`), and every later op — including
/// [`AvlVerifier::digest`] — then fails, exactly as Scala's `topNode = None`
/// does after a failed op. Reading a digest from a half-mutated verifier would
/// be an accept-invalid divergence (a fork), strictly worse than the crash, so
/// poisoning is load-bearing, not cosmetic.
///
/// Construction ([`AvlVerifier::new`]) is guarded the same way — the crate can
/// also panic while parsing a malformed proof — so `new` catches it and returns
/// `Err` instead of panicking. `AvlVerifier` is thus a single fail-closed
/// boundary at BOTH construction and operation time.
///
/// The root height is tracked here rather than in the crate. It starts at the
/// starting digest's height byte, which the proof does not authenticate, so
/// operations can move it below 0 or above 255. The crate keeps it in a
/// `usize` and asserts it is below 256 when producing a digest; keeping the
/// authoritative value here lets [`AvlVerifier::digest_checked`] report an
/// out-of-range height as an error instead of a panic or a wrapped value.
pub struct AvlVerifier {
    inner: Option<BatchAVLVerifier>,
    root_height: i64,
}

/// Why [`AvlVerifier::new_with_height_bound`] refused a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvlVerifierError {
    /// The proof parses into a complete tree that is taller than the bound.
    TooTall {
        /// Height of the tree the proof reconstructs.
        height: usize,
        /// The bound it exceeds.
        bound: usize,
    },
    /// Any other construction failure: invalid metadata, a malformed proof,
    /// the node-count bound, or a root label that does not match the digest.
    Rejected(String),
}

impl std::fmt::Display for AvlVerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooTall { height, bound } => {
                write!(
                    f,
                    "AVL proof tree height {height} exceeds the bound {bound}"
                )
            }
            Self::Rejected(reason) => f.write_str(reason),
        }
    }
}

/// The root height reached a value a digest's height byte cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvlHeightOutOfRange {
    /// The root height after the operations.
    pub height: i64,
}

/// Offset added to the crate's `usize` root height while an operation runs,
/// so a decrement below the real height 0 cannot underflow. Each operation
/// moves the height by at most one.
const CRATE_HEIGHT_BIAS: i64 = 1 << 32;

// `clippy::result_unit_err`: the underlying `ergo-avltree` crate
// returns opaque errors from `perform_one_operation`; collapsing to
// `Result<_, ()>` at this boundary lets callers map the failure into
// their own error type without leaking the upstream type.
#[allow(clippy::result_unit_err)]
impl AvlVerifier {
    /// Construct from raw AVL tree parameters and proof bytes.
    ///
    /// `digest`: 33-byte tree digest (32 bytes + 1 height byte).
    /// `proof`: serialized batch proof bytes.
    /// `key_length`: fixed key length in bytes.
    /// `value_length_opt`: optional fixed value length.
    /// `max_num_operations` / `max_deletes`: optional operation-count
    /// bounds (scrypto `BatchAVLVerifier` semantics: a proof is capped
    /// at a node count derived from the bound, so an over-large proof
    /// is rejected AT CONSTRUCTION; `max_deletes` defaults to
    /// `max_num_operations` when `None`). The crate implements the
    /// bound but it is opt-in: callers that do not pass one get NO
    /// node-count cap. Parity map:
    /// - block-level ADProofs verification → `Some(op_count)`, matching
    ///   Scala `ADProofs.verify` (`maxNumOperations = Some(
    ///   changes.operations.size)`, changes netted per
    ///   `ErgoState.stateChanges`);
    /// - script-level evaluation → `None`, matching Scala
    ///   `CAvlTreeVerifier.apply` (no bounds);
    /// - SANTA authds adverse vectors rely on the bound to reject
    ///   self-consistent proofs padded with extra nodes.
    ///
    /// The proof bytes are pre-scanned (see [`proof_tree_height`]) before
    /// the crate sees them: a proof the crate's reconstruction would reject
    /// for its structure is rejected here without building any tree.
    /// No height bound is applied; see [`Self::new_with_height_bound`].
    pub fn new(
        digest: &[u8],
        proof: &[u8],
        key_length: usize,
        value_length_opt: Option<usize>,
        max_num_operations: Option<usize>,
        max_deletes: Option<usize>,
    ) -> Result<Self, String> {
        Self::construct(
            digest,
            proof,
            key_length,
            value_length_opt,
            max_num_operations,
            max_deletes,
            None,
        )
        .map_err(|e| e.to_string())
    }

    /// As [`Self::new`], and additionally rejects a proof whose
    /// reconstructed tree is taller than `max_tree_height` before any tree
    /// is built.
    ///
    /// The upstream crate walks the reconstructed tree recursively (node
    /// labels, tree operations, and the drop of the tree itself), one stack
    /// frame per level, so the tree height must be bounded before
    /// construction for the walk to fit on a validation thread's stack.
    pub fn new_with_height_bound(
        digest: &[u8],
        proof: &[u8],
        key_length: usize,
        value_length_opt: Option<usize>,
        max_num_operations: Option<usize>,
        max_deletes: Option<usize>,
        max_tree_height: usize,
    ) -> Result<Self, AvlVerifierError> {
        Self::construct(
            digest,
            proof,
            key_length,
            value_length_opt,
            max_num_operations,
            max_deletes,
            Some(max_tree_height),
        )
    }

    fn construct(
        digest: &[u8],
        proof: &[u8],
        key_length: usize,
        value_length_opt: Option<usize>,
        max_num_operations: Option<usize>,
        max_deletes: Option<usize>,
        max_tree_height: Option<usize>,
    ) -> Result<Self, AvlVerifierError> {
        let rejected = |reason: String| Err(AvlVerifierError::Rejected(reason));
        check_lengths(digest, key_length)?;
        scan_proof(
            proof,
            key_length,
            value_length_opt,
            max_tree_height.unwrap_or(usize::MAX),
        )?;
        let digest = bytes::Bytes::from(digest.to_vec());
        let proof = bytes::Bytes::from(proof.to_vec());
        // The upstream crate can `panic!` while parsing a malformed proof into
        // its in-memory tree (e.g. a truncated proof → a slice-index panic in
        // `batch_avl_verifier.rs`). Contain it HERE so construction — like the
        // ops below — is a self-guarded fail-closed boundary: a caught panic
        // becomes a normal `Err`, mirroring Scala's `reconstructedTree` `Try`
        // (which yields `topNode = None`). Every consumer is then protected at
        // both construction and op time without having to wrap `new()` itself
        // (callers that still do are harmless belt-and-suspenders). Arming
        // `AvlGuard` lets the node's panic hook recognise this as an expected,
        // contained AVL panic and suppress the log-flood. Sound for the same
        // reason as the op guard: the panic is deterministic on the proof bytes,
        // mutates no shared state, and the half-built verifier (owned,
        // stack-local) is dropped on unwind.
        let _guard = AvlGuard::arm();
        match catch_unwind(AssertUnwindSafe(|| {
            BatchAVLVerifier::new(
                &digest,
                &proof,
                crate_tree(key_length, value_length_opt),
                max_num_operations,
                max_deletes,
            )
        })) {
            Ok(Ok(v)) => Ok(AvlVerifier {
                root_height: i64::from(digest[AVL_DIGEST_LENGTH - 1]),
                inner: Some(v),
            }),
            Ok(Err(e)) => rejected(format!("{e}")),
            Err(_) => {
                rejected("AVL verifier construction panicked on a malformed proof".to_string())
            }
        }
    }

    /// Run `f` against the wrapped verifier, isolating any panic from the
    /// upstream `ergo-avltree` crate into the fail-closed `Err(())` path.
    ///
    /// The crate can `panic!` at op time on a proof that ends too early (see
    /// the type doc). This restores Scala's `Try`-boundary semantics: a
    /// caught panic POISONS the verifier (the inner value was moved into the
    /// unwinding closure and dropped, so `self.inner` stays `None`) and surfaces
    /// `Err(())`. A verifier already poisoned by an earlier caught panic stays
    /// failed. A clean (non-panicking) `Err` from the crate is returned
    /// unchanged and does NOT poison — existing, oracle-verified behaviour is
    /// untouched; only the previously-undefined panic case changes.
    ///
    /// Relies on `panic = "unwind"` (enforced by a compile guard in `lib.rs`):
    /// `catch_unwind` cannot catch an aborting panic.
    fn guarded<R>(
        &mut self,
        f: impl FnOnce(&mut BatchAVLVerifier) -> Result<R, ()>,
    ) -> Result<R, ()> {
        // Already poisoned by an earlier caught panic → stay failed.
        let mut bv = match self.inner.take() {
            Some(bv) => bv,
            None => return Err(()),
        };
        bv.state().tree.height = (self.root_height + CRATE_HEIGHT_BIAS) as usize;
        // `AssertUnwindSafe` is justified: `bv` is owned (not shared, no locks),
        // and on panic it is dropped during unwinding — no broken invariant is
        // ever observed, because the verifier is never reused after a panic.
        let _guard = AvlGuard::arm();
        match catch_unwind(AssertUnwindSafe(move || {
            let r = f(&mut bv);
            (bv, r)
        })) {
            // Op completed (Ok, or a clean crate Err) → keep the verifier.
            Ok((mut bv, r)) => {
                // A failed operation clears the root (and the height with
                // it); the digest is then absent whatever the height.
                if bv.get_state().tree.root.is_some() {
                    self.root_height = bv.get_state().tree.height as i64 - CRATE_HEIGHT_BIAS;
                }
                // Keep the crate's own copy in the range its digest accepts;
                // `digest_checked` decides on `root_height`.
                bv.state().tree.height = self.root_height.clamp(0, 255) as usize;
                self.inner = Some(bv);
                r
            }
            // Panicked: `bv` was moved into the closure and dropped while
            // unwinding; `self.inner` stays `None` (poisoned) and we fail closed.
            Err(_) => Err(()),
        }
    }

    /// Single-key lookup. Returns the value bytes if found.
    pub fn lookup(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            match perform_one_operation(bv, &Operation::Lookup(bytes::Bytes::from(key.to_vec()))) {
                Ok(Some(v)) => Ok(Some(v.to_vec())),
                Ok(None) => Ok(None),
                Err(_) => Err(()),
            }
        })
    }

    /// Require the exact paths and zero-padded directions of a lookup-only
    /// proof. Use after all lookups on a fresh [`Self::new_with_height_bound`]
    /// verifier, never on a shared script proof from [`ProofTrees`].
    pub fn lookup_proof_consumed(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(BatchAVLVerifier::lookup_proof_consumed)
    }

    /// Update an existing key with a new value. Returns the OLD value the
    /// proof witnessed for the key (scrypto `performOneOperation` semantics:
    /// the value associated with the key BEFORE the operation). `Ok(None)`
    /// is unreachable on success — an Update of an absent key is an op
    /// failure (`Err(())`), mirroring scrypto's `update_fn` "Key does not
    /// exists" error.
    pub fn update(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(
                bv,
                &Operation::Update(KeyValue {
                    key: bytes::Bytes::from(key.to_vec()),
                    value: bytes::Bytes::from(value.to_vec()),
                }),
            )
            .map(|old| old.map(|v| v.to_vec()))
            .map_err(|_| ())
        })
    }

    /// Insert a new key-value pair. Returns the OLD value (`Ok(None)` on
    /// success — an Insert of an existing key is an op failure, mirroring
    /// scrypto's `update_fn` "Key already exists" error).
    pub fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(
                bv,
                &Operation::Insert(KeyValue {
                    key: bytes::Bytes::from(key.to_vec()),
                    value: bytes::Bytes::from(value.to_vec()),
                }),
            )
            .map(|old| old.map(|v| v.to_vec()))
            .map_err(|_| ())
        })
    }

    /// Insert a new entry OR overwrite an existing one for the same
    /// key. Backs the EIP-50 v6 `SAvlTree.insertOrUpdate` MethodCall
    /// (Scala `SAvlTreeMethods.insertOrUpdateMethod` at
    /// `methods.scala:1671-1686`). Returns the OLD value the proof
    /// witnessed: `Some(old)` when an existing entry was overwritten,
    /// `None` when the key was absent (fresh insert).
    pub fn insert_or_update(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(
                bv,
                &Operation::InsertOrUpdate(KeyValue {
                    key: bytes::Bytes::from(key.to_vec()),
                    value: bytes::Bytes::from(value.to_vec()),
                }),
            )
            .map(|old| old.map(|v| v.to_vec()))
            .map_err(|_| ())
        })
    }

    /// Remove a key if present; a no-op success on an absent key (scrypto
    /// `Operation::RemoveIfExists`: the absent case does NOT fail, unlike
    /// [`Self::remove`]). Returns the OLD value the proof witnessed —
    /// `Some(old)` when the key existed, `None` when it did not.
    pub fn remove_if_exists(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(
                bv,
                &Operation::RemoveIfExists(bytes::Bytes::from(key.to_vec())),
            )
            .map(|old| old.map(|v| v.to_vec()))
            .map_err(|_| ())
        })
    }

    /// scrypto `Operation::UpdateLongBy`: interpret the key's value as a
    /// big-endian i64 and add `delta` — failing if the result is negative,
    /// removing the key when the result is exactly zero, and treating an
    /// absent key as 0 (insert with `delta` if positive, fail if negative,
    /// no-op if zero). Returns the OLD value the proof witnessed.
    pub fn update_long_by(&mut self, key: &[u8], delta: i64) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(
                bv,
                &Operation::UpdateLongBy(KeyDelta {
                    key: bytes::Bytes::from(key.to_vec()),
                    delta,
                }),
            )
            .map(|old| old.map(|v| v.to_vec()))
            .map_err(|_| ())
        })
    }

    /// scrypto `Operation::UnknownModification`: an identity op — the tree
    /// is unchanged and the CURRENT value for the key is returned (the
    /// operation's `update_fn` passes `old_value` through). Serves the
    /// SANTA authds corpus entry class of the same name; there is no
    /// ErgoTree surface for it.
    pub fn unknown_modification(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(
                bv,
                &Operation::UnknownModification(bytes::Bytes::from(key.to_vec())),
            )
            .map(|old| old.map(|v| v.to_vec()))
            .map_err(|_| ())
        })
    }

    /// Remove a key from the tree. Returns Ok(()) on success.
    pub fn remove(&mut self, key: &[u8]) -> Result<(), ()> {
        self.guarded(|bv| {
            perform_one_operation(bv, &Operation::Remove(bytes::Bytes::from(key.to_vec())))
                .map(|_| ())
                .map_err(|_| ())
        })
    }

    /// Remove a key AND report whether the key was present in the
    /// tree according to the proof. Distinguishes the two failure
    /// classes the wrapping caller needs to separate:
    ///
    /// - `Ok(true)`: the proof asserted the key was present, the
    ///   Remove succeeded, and the digest advanced.
    /// - `Ok(false)`: the proof asserted the key was NOT in the
    ///   tree; the Remove is a no-op success. Cryptographically
    ///   definitive evidence the input doesn't exist — callers
    ///   classify this as "input absent per proof", not "verifier
    ///   failure".
    /// - `Err(())`: the verifier itself failed (witness missing
    ///   for the access path, malformed envelope partway through,
    ///   etc.). Opaque from this side; treat as session-scoped.
    pub fn remove_with_presence(&mut self, key: &[u8]) -> Result<bool, ()> {
        self.guarded(|bv| {
            perform_one_operation(bv, &Operation::Remove(bytes::Bytes::from(key.to_vec())))
                .map(|opt| opt.is_some())
                .map_err(|_| ())
        })
    }

    /// Remove a key AND return the old value the proof witnessed — the
    /// serialized bytes of the box being spent. `Ok(Some(bytes))` is a
    /// present-key remove (the digest advances); `Ok(None)` is an
    /// explicit non-membership witness; `Err(())` is an opaque verifier
    /// failure. The digest-mode validator needs the old value to
    /// resolve spent input boxes from the ADProofs (Scala's
    /// `proofs.verify` returns these), so this variant keeps the value
    /// that `remove_with_presence` discards.
    pub fn remove_returning_value(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        self.guarded(|bv| {
            perform_one_operation(bv, &Operation::Remove(bytes::Bytes::from(key.to_vec())))
                .map(|opt| opt.map(|v| v.to_vec()))
                .map_err(|_| ())
        })
    }

    /// Extract the updated tree digest after mutations.
    /// Returns the 33-byte digest (32 hash bytes + 1 height byte).
    ///
    /// Returns `None` if the verifier was poisoned by a caught op-time panic
    /// (Scala parity: a failed op yields `topNode = None`, so no digest leaks),
    /// and also when the root height is out of range (see
    /// [`Self::digest_checked`], which tells the two apart).
    pub fn digest(&self) -> Option<Vec<u8>> {
        self.digest_checked().ok().flatten()
    }

    /// As [`Self::digest`], but a tree whose root height left `0..=255`
    /// (possible because the starting height byte is not authenticated by
    /// the proof) is an `Err` rather than `None`. `Ok(None)` still means the
    /// verifier failed (construction or an operation).
    pub fn digest_checked(&self) -> Result<Option<Vec<u8>>, AvlHeightOutOfRange> {
        let Some(bv) = self.inner.as_ref() else {
            return Ok(None);
        };
        if bv.get_state().tree.root.is_none() {
            return Ok(None);
        }
        if !(0..=255).contains(&self.root_height) {
            return Err(AvlHeightOutOfRange {
                height: self.root_height,
            });
        }
        Ok(bv.digest().map(|d| d.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_avltree::authenticated_tree_ops::AuthenticatedTreeOps;
    use ergo_avltree::batch_avl_prover::BatchAVLProver;
    use ergo_avltree::batch_node::{AVLTree as ProverTree, Node, NodeHeader};
    use ergo_avltree::operation::{KeyValue as ProverKv, Operation as ProverOp};

    // ----- helpers -----

    fn new_prover() -> BatchAVLProver {
        let tree = ProverTree::new(
            |d| Node::LabelOnly(NodeHeader::new(Some(*d), None)),
            32,
            None,
        );
        BatchAVLProver::new(tree, true)
    }

    fn prover_digest(prover: &mut BatchAVLProver) -> Vec<u8> {
        prover.digest().expect("prover digest").to_vec()
    }

    fn pk(key: [u8; 32], value: Vec<u8>) -> ProverKv {
        ProverKv {
            key: bytes::Bytes::from(key.to_vec()),
            value: bytes::Bytes::from(value),
        }
    }

    #[test]
    fn cached_proof_trees_keep_the_packed_prefix_and_read_each_directions_tail() {
        let mut prover = new_prover();
        let (a, b) = ([1; 32], [2; 32]);
        for key in [a, b] {
            prover
                .perform_one_operation(&ProverOp::Insert(pk(key, vec![key[0]])))
                .unwrap();
        }
        prover.generate_proof();
        let digest = prover_digest(&mut prover);
        let mut proof_for = |keys: [[u8; 32]; 2]| {
            for key in keys {
                prover
                    .perform_one_operation(&ProverOp::Lookup(bytes::Bytes::copy_from_slice(&key)))
                    .unwrap();
            }
            prover.generate_proof().to_vec()
        };
        let mut first = proof_for([a, b]);
        let second = proof_for([b, a]);
        let (_, end) = proof_tree_layout(&first, 32, None).unwrap();
        assert_eq!(first[..end], second[..end]);
        assert_ne!(first[end..], second[end..]);
        first.resize(first.len() + MAX_PACKED_BYTES, 0);

        let mut trees = ProofTrees::default();
        let mut one = trees.verifier(&digest, &first, 32, None, 255).unwrap();
        drop(first);
        assert!(trees.knows(&second, 32, None));
        let mut two = trees.verifier(&digest, &second, 32, None, 255).unwrap();
        assert_eq!(trees.known.len(), 1);
        assert_eq!(trees.known[0].packed, second[..end]);
        assert_eq!(one.lookup(&a).unwrap(), Some(vec![1]));
        assert_eq!(two.lookup(&b).unwrap(), Some(vec![2]));
        assert_eq!(one.lookup(&b).unwrap(), Some(vec![2]));
        assert_eq!(two.lookup(&a).unwrap(), Some(vec![1]));
        assert_eq!(one.digest(), Some(digest.clone()));
        assert_eq!(two.digest(), Some(digest));
    }

    // ----- SANTA authds regression: adverse-malicious-extra-nodes -----

    /// SANTA authds vector `AvlVerify.ergots_corpus/adverse-malicious-extra-nodes`
    /// (oracle: scrypto 3.0.0, blessed `proof_accepted = false`). The proof
    /// carries a self-consistent tree padded with extra nodes; with the
    /// operation bound declared in the vector's settings
    /// (`max_num_operations = 0` → scrypto caps the proof at 1 node) the
    /// crate must reject AT CONSTRUCTION. Without a bound the crate accepts
    /// (and the lookup would return attacker-chosen bytes) — that is the
    /// JVM-parity behaviour for script-level evaluation, where Scala's
    /// `CAvlTreeVerifier.apply` passes no bound; block-level verification
    /// always passes `Some(op_count)` (see `digest_apply.rs`).
    #[test]
    fn santa_adverse_extra_nodes_rejected_under_operation_bound() {
        let digest =
            hex::decode("215197cff0244d874639dab08e97913fa0b1979192b264a64f4f24f9ac132e7a02")
                .unwrap();
        let proof = hex::decode(
            "03fbf12f7c13a9bd41c97bcb4073995069741012a975a254df1d2fc3519d9b7503020202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030303030300000008020202020202020203752a2fcab8542e5360a9df7074ed5ff3f0f89938218370923775e6cbc35add0a00000402",
        )
        .unwrap();

        // scrypto parity: settings declare max_num_operations = 0 → the
        // verifier must refuse to construct (proof_accepted = false).
        let verdict = AvlVerifier::new(&digest, &proof, 32, None, Some(0), None);
        assert!(
            verdict.is_err(),
            "malicious extra-nodes proof must be rejected under the declared operation bound"
        );

        // Without a bound construction succeeds (documented JVM-eval
        // parity) — pinned so a future strictness change is deliberate.
        assert!(
            AvlVerifier::new(&digest, &proof, 32, None, None, None).is_ok(),
            "unbounded construction is the JVM script-eval parity behaviour"
        );
    }

    // ----- happy path -----

    #[test]
    fn remove_with_presence_present_key_returns_true() {
        // Stand up a prover with one box; capture the parent
        // digest; then perform a Remove on that key and grab
        // the witness. Feed the witness into AvlVerifier and
        // confirm `remove_with_presence` returns Ok(true) —
        // proof asserted membership.
        let mut prover = new_prover();
        let key = [0x42u8; 32];
        prover
            .perform_one_operation(&ProverOp::Insert(pk(key, vec![0x01])))
            .expect("seed insert");
        let _ = prover.generate_proof();
        let parent = prover_digest(&mut prover);
        prover
            .perform_one_operation(&ProverOp::Remove(bytes::Bytes::from(key.to_vec())))
            .expect("prover remove");
        let proof = prover.generate_proof().to_vec();
        let mut verifier =
            AvlVerifier::new(&parent, &proof, 32, None, None, None).expect("verifier construction");
        let result = verifier.remove_with_presence(&key);
        assert_eq!(result, Ok(true), "present-key remove must return Ok(true)");
    }

    // ----- error paths -----

    #[test]
    fn remove_with_presence_uncovered_key_returns_err() {
        // The witness covers `covered_key`, but the caller
        // queries a DIFFERENT key. The upstream verifier has
        // no access path for it and returns Err — the wrapper
        // surfaces that as `Err(())`. This is the realistic
        // session-scoped failure class (distinct from the
        // unexercised `Ok(false)` non-membership-witness arm).
        let mut prover = new_prover();
        let covered_key = [0x10u8; 32];
        prover
            .perform_one_operation(&ProverOp::Insert(pk(covered_key, vec![0x01])))
            .expect("seed");
        let _ = prover.generate_proof();
        let parent = prover_digest(&mut prover);
        prover
            .perform_one_operation(&ProverOp::Remove(bytes::Bytes::from(covered_key.to_vec())))
            .expect("prover remove");
        let proof = prover.generate_proof().to_vec();
        let mut verifier =
            AvlVerifier::new(&parent, &proof, 32, None, None, None).expect("verifier construction");
        let uncovered = [0x99u8; 32];
        let result = verifier.remove_with_presence(&uncovered);
        assert_eq!(
            result,
            Err(()),
            "uncovered-key remove must surface session-scoped Err(())",
        );
    }

    // The third arm of remove_with_presence — Ok(false) for an
    // explicit non-membership witness — cannot be cleanly
    // synthesized through `BatchAVLProver`'s public API: the
    // RemoveIfExists+absent-key path emits a witness shape the
    // verifier's Remove does not consume as Ok(None). Closing
    // that gap requires either a real Scala/mainnet ADProof
    // corpus or a synthetic witness builder outside the
    // upstream prover API. The arm is correct by inspection
    // against the upstream return type.

    #[test]
    fn remove_structurally_valid_wrong_proof_fails_closed_not_panic() {
        // CONSENSUS-DoS REGRESSION. A structurally-valid LOOKUP proof supplied
        // where a REMOVE proof belongs (in a permissionless contract the spender
        // controls the proof bytes). The proof CONSTRUCTS fine, then the Remove
        // walks into a LabelOnly node the lookup proof never materialised. The
        // crate returns `Err` there (crates.io 0.1.1 panicked). Scala throws
        // and catches it in an enclosing `Try`, so the op fails and the tx is
        // invalid. The wrapper must reproduce that fail-closed outcome:
        //   1. `remove()` returns `Err` — no panic escapes to crash the node; and
        //   2. the verifier is POISONED — `digest()` reads `None`, not a
        //      half-mutated tree (which would be accept-invalid, a fork — strictly
        //      worse than the DoS) — and every later op stays failed.
        let keys: [[u8; 32]; 2] = [[1u8; 32], [12u8; 32]];

        // Parent digest of the {keys[0], keys[1]} tree.
        let mut prover = new_prover();
        for k in &keys {
            prover
                .perform_one_operation(&ProverOp::Insert(pk(*k, vec![0xAB])))
                .expect("seed insert");
        }
        let _ = prover.generate_proof();
        let parent = prover_digest(&mut prover);

        // A genuine LOOKUP proof for keys[0] against that same tree — valid
        // bytes, wrong operation. Rebuild an identical prover so the lookup
        // batch is emitted on its own.
        let mut lp = new_prover();
        for k in &keys {
            lp.perform_one_operation(&ProverOp::Insert(pk(*k, vec![0xAB])))
                .expect("seed insert");
        }
        let _ = lp.generate_proof();
        lp.perform_one_operation(&ProverOp::Lookup(bytes::Bytes::from(keys[0].to_vec())))
            .expect("prover lookup");
        let lookup_proof = lp.generate_proof().to_vec();

        let mut verifier = AvlVerifier::new(&parent, &lookup_proof, 32, None, None, None)
            .expect("verifier construction");

        // (1) Fail closed, do not panic.
        assert_eq!(
            verifier.remove(&keys[0]),
            Err(()),
            "a structurally-valid wrong-op remove proof must fail closed, not panic",
        );
        // (2) Poisoned: no half-mutated digest may leak (Scala: failed op → None).
        assert_eq!(
            verifier.digest(),
            None,
            "a panic-poisoned verifier must report no digest (accept-invalid guard)",
        );
        // And it stays failed for every subsequent operation.
        assert_eq!(
            verifier.remove(&keys[1]),
            Err(()),
            "a poisoned verifier must stay failed",
        );
    }

    #[test]
    fn corrupted_proof_never_panics_during_operations() {
        // Pins the CONSTRUCTION-time failure boundary for crude proof
        // corruptions: the upstream `BatchAVLVerifier` rebuilds the entire proof
        // graph in `new()`, so byte-level corruptions almost always fail (or
        // panic) AT CONSTRUCTION; a verifier that does construct then returns
        // `Ok`/`Err` from these ops, not an operation-time panic.
        //
        // This is NOT the whole story: a proof whose directions end too early
        // constructs cleanly and DOES panic at operation time. That
        // op-time panic is contained by `AvlVerifier::guarded`, so the
        // wrapper — not just `digest_apply`'s construction guard — is the panic
        // boundary. The `op_panicked` check below therefore stays green because
        // the guard converts any op-time panic into `Err`.
        use std::panic::{catch_unwind, AssertUnwindSafe};

        let mut prover = new_prover();
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let key_c = [0x33u8; 32];
        for k in [key_a, key_b, key_c] {
            prover
                .perform_one_operation(&ProverOp::Insert(pk(k, vec![0xAB])))
                .expect("seed insert");
        }
        let _ = prover.generate_proof();
        let parent = prover_digest(&mut prover);
        prover
            .perform_one_operation(&ProverOp::Remove(bytes::Bytes::from(key_b.to_vec())))
            .expect("prover remove");
        let good_proof = prover.generate_proof().to_vec();

        // Truncations at eighth-steps plus single-byte flips at several offsets.
        let mut corruptions: Vec<Vec<u8>> = Vec::new();
        for div in 1..8usize {
            corruptions.push(good_proof[..good_proof.len() * div / 8].to_vec());
        }
        for off in [
            0usize,
            1,
            good_proof.len() / 3,
            good_proof.len() / 2,
            good_proof.len().saturating_sub(1),
        ] {
            if off < good_proof.len() {
                let mut c = good_proof.clone();
                c[off] ^= 0xFF;
                corruptions.push(c);
            }
        }

        let mut survived_construction = 0usize;
        for (i, bad) in corruptions.iter().enumerate() {
            // Construction may panic (caught upstream by digest_apply) or Err.
            let constructed = catch_unwind(AssertUnwindSafe(|| {
                AvlVerifier::new(&parent, bad, 32, None, None, None)
            }));
            if let Ok(Ok(mut verifier)) = constructed {
                survived_construction += 1;
                // A verifier that constructed from a corrupted proof must
                // still never panic at operation time — only Ok/Err.
                let op_panicked = catch_unwind(AssertUnwindSafe(|| {
                    let _ = verifier.remove_returning_value(&key_b);
                    let _ = verifier.lookup(&key_a);
                    let _ = verifier.insert(&[0x44u8; 32], &[0x01]);
                    let _ = verifier.digest();
                }))
                .is_err();
                assert!(
                    !op_panicked,
                    "corruption #{i} produced an operation-time panic — \
                     the digest_apply op path needs its own catch_unwind guard",
                );
            }
        }
        // Crude byte corruptions almost always fail IN `new()` (graph rebuild),
        // so the op-check arm above is frequently empty — which is exactly why
        // the NON-VACUOUS companion test below carries the load-bearing evidence
        // that a constructed verifier's ops are panic-free. (Printed, not
        // asserted: we can't guarantee a crude corruption survives construction.)
        eprintln!("corruptions surviving construction: {survived_construction}");
    }

    #[test]
    fn constructed_verifier_adversarial_ops_return_err_not_panic() {
        // Non-vacuous companion to `corrupted_proof_never_panics_during_operations`.
        // Construction from a VALID proof is guaranteed to succeed, so the op
        // path below is always exercised. Each adversarial op is the FIRST op on
        // a freshly-constructed verifier — representative of `digest_apply`,
        // which returns on the first `Err` and never operates past a failure.
        // Keys the proof does not witness (uncovered, zero/ff, a pseudo-random
        // sweep) across lookup/remove/remove_with_presence/insert must all
        // return `Ok`/`Err`, never panic. This pins the benign case (an op that
        // merely falls off its witnessed access path returns `Err` on its own).
        // It does NOT cover a proof whose directions end too early, which panics
        // at op time and is contained by `AvlVerifier::guarded`.
        use std::panic::{catch_unwind, AssertUnwindSafe};

        let mut prover = new_prover();
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let key_c = [0x33u8; 32];
        for k in [key_a, key_b, key_c] {
            prover
                .perform_one_operation(&ProverOp::Insert(pk(k, vec![0xAB])))
                .expect("seed insert");
        }
        let _ = prover.generate_proof();
        let parent = prover_digest(&mut prover);
        prover
            .perform_one_operation(&ProverOp::Remove(bytes::Bytes::from(key_b.to_vec())))
            .expect("prover remove");
        let good_proof = prover.generate_proof().to_vec();

        let mut adversarial: Vec<[u8; 32]> = vec![
            key_a,
            key_b,
            key_c,
            [0x00u8; 32],
            [0xFFu8; 32],
            [0x99u8; 32],
        ];
        for i in 0u8..32 {
            adversarial.push([i.wrapping_mul(7).wrapping_add(3); 32]);
        }

        for (i, k) in adversarial.iter().enumerate() {
            // Fresh verifier per op: construction is guaranteed (valid proof),
            // and the single op below is the "first op" digest_apply would run.
            let mut v = AvlVerifier::new(&parent, &good_proof, 32, None, None, None)
                .expect("valid proof constructs");
            let panicked = catch_unwind(AssertUnwindSafe(|| match i % 4 {
                0 => {
                    let _ = v.lookup(k);
                }
                1 => {
                    let _ = v.remove_returning_value(k);
                }
                2 => {
                    let _ = v.remove_with_presence(k);
                }
                _ => {
                    let _ = v.insert(k, &[0x01]);
                }
            }))
            .is_err();
            assert!(
                !panicked,
                "adversarial op {} on key #{i} panicked at operation time — \
                 the digest_apply op path would need a catch_unwind guard",
                i % 4,
            );
        }

        // Phase 2 — after PARTIAL stream consumption (not just first-op): drive
        // the real Mode-5 op order (lookups, then the witnessed remove, then an
        // insert) on one verifier, legitimately consuming proof stream, THEN
        // fall off the witnessed access paths with adversarial ops. None may
        // panic. Guaranteed non-vacuous: the valid proof always constructs.
        let mut v = AvlVerifier::new(&parent, &good_proof, 32, None, None, None)
            .expect("valid proof constructs");
        let post_consumption_panicked = catch_unwind(AssertUnwindSafe(|| {
            let _ = v.lookup(&key_a); // uncovered lookup → Err
            let _ = v.remove_returning_value(&key_b); // witnessed remove → Ok (consumes stream)
            let _ = v.insert(&[0x44u8; 32], &[0x05]); // unwitnessed insert
            for k in &adversarial {
                let _ = v.lookup(k);
                let _ = v.remove_returning_value(k);
                let _ = v.remove_with_presence(k);
                let _ = v.insert(k, &[0x07]);
            }
            let _ = v.digest();
        }))
        .is_err();
        assert!(
            !post_consumption_panicked,
            "ops after partial proof-stream consumption must return Ok/Err, never panic",
        );
    }
}

#[cfg(test)]
pub(crate) mod deep_proof_tests {
    use super::*;
    use ergo_avltree::authenticated_tree_ops::AuthenticatedTreeOps;
    use ergo_avltree::batch_avl_prover::BatchAVLProver;
    use ergo_avltree::batch_node::{AVLTree as ProverTree, Node, NodeHeader};
    use ergo_avltree::operation::{KeyValue as ProverKv, Operation as ProverOp};

    // ----- helpers -----

    /// Stack size of the node's validation threads.
    const VALIDATION_STACK: usize = ergo_ser::decode_stack::DECODE_THREAD_STACK_BYTES;

    /// A depth whose tree the upstream crate can neither label nor drop on
    /// the validation stack (on 32 MB, release builds overflow labelling a
    /// tree near 52,000 levels; dropping takes several times that).
    const FAR_TOO_DEEP: usize = 1_000_000;

    /// Set in the child process that runs a deep-proof test body.
    const CHILD_ENV: &str = "ERGO_SIGMA_DEEP_AVL_CHILD";

    /// Run `body` on a thread with the validation stack size, inside a child
    /// process that re-runs only test `test_path` of this test binary. A stack
    /// overflow aborts the process it happens in; running the body in a child
    /// turns such a regression into an ordinary failure of this one test.
    pub(crate) fn run_isolated(test_path: &str, body: fn()) {
        if std::env::var_os(CHILD_ENV).is_some() {
            std::thread::Builder::new()
                .stack_size(VALIDATION_STACK)
                .spawn(body)
                .expect("spawn validation-stack thread")
                .join()
                .expect("deep-proof test body");
            return;
        }
        let exe = std::env::current_exe().expect("test binary path");
        let output = std::process::Command::new(exe)
            .args([test_path, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD_ENV, "1")
            .output()
            .expect("run child test process");
        assert!(
            output.status.success(),
            "child run of {test_path} failed ({}):\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child run of {test_path} did not run the test",
        );
    }

    /// Packed proof of a left spine with `depth` internal nodes (key length
    /// 1, values fixed at 0 bytes), followed by direction bits that always
    /// go left. Returns the proof and the matching 33-byte digest.
    fn spine_proof(depth: usize) -> (Vec<u8>, Vec<u8>) {
        let leaf_label = |key: u8, next: u8| crate::blake2b256(&[0u8, key, next]);
        let mut proof = vec![PROOF_LEAF, 0x10, 0x30];
        let mut label = leaf_label(0x10, 0x30);
        for level in 0..depth {
            // A leaf after a leaf or an internal node reuses the previous
            // next-leaf key as its key, so only the next-leaf key is written.
            let right = if level == 0 {
                leaf_label(0x30, 0x20)
            } else {
                leaf_label(0x20, 0x20)
            };
            proof.extend_from_slice(&[PROOF_LEAF, 0x20, 0x00]);
            let mut internal = vec![1u8, 0x00];
            internal.extend_from_slice(&label);
            internal.extend_from_slice(&right);
            label = crate::blake2b256(&internal);
        }
        proof.push(PROOF_END_OF_TREE);
        proof.extend(std::iter::repeat_n(0xFFu8, spine_directions_len(depth)));
        let mut digest = label.to_vec();
        digest.push(depth.min(200) as u8);
        (proof, digest)
    }

    fn spine_directions_len(depth: usize) -> usize {
        depth / 8 + 8
    }

    fn prover_key(i: u32) -> [u8; 32] {
        // Byte 4 keeps every key above the all-zero negative-infinity key.
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.wrapping_mul(2_654_435_761).to_be_bytes());
        key[4] = 1;
        key
    }

    // ----- happy path -----

    #[test]
    fn proof_tree_height_of_spine_equals_its_depth() {
        for depth in [0usize, 1, 2, 7, 300] {
            let (proof, _) = spine_proof(depth);
            assert_eq!(proof_tree_height(&proof, 1, Some(0)), Some(depth));
        }
    }

    #[test]
    fn proof_tree_height_of_prover_proof_is_within_digest_height() {
        let tree = ProverTree::new(
            |d| Node::LabelOnly(NodeHeader::new(Some(*d), None)),
            32,
            None,
        );
        let mut prover = BatchAVLProver::new(tree, true);
        for i in 0u32..2_000 {
            prover
                .perform_one_operation(&ProverOp::Insert(ProverKv {
                    key: bytes::Bytes::copy_from_slice(&prover_key(i)),
                    value: bytes::Bytes::from(vec![0xAB; 5]),
                }))
                .expect("insert");
        }
        let _ = prover.generate_proof();
        let parent = prover.digest().expect("digest").to_vec();
        for i in (0u32..2_000).step_by(97) {
            prover
                .perform_one_operation(&ProverOp::Lookup(bytes::Bytes::copy_from_slice(
                    &prover_key(i),
                )))
                .expect("lookup");
        }
        let proof = prover.generate_proof().to_vec();
        let height = proof_tree_height(&proof, 32, None).expect("well-formed proof");
        assert!(
            height <= usize::from(parent[32]),
            "proof height {height} above digest height {}",
            parent[32]
        );
        assert!(
            AvlVerifier::new_with_height_bound(&parent, &proof, 32, None, None, None, height)
                .is_ok()
        );
    }

    #[test]
    fn moderate_depth_avl_proof_verifies_as_before() {
        run_isolated(
            "avl::deep_proof_tests::moderate_depth_avl_proof_verifies_as_before",
            || {
                let (proof, digest) = spine_proof(1_000);
                let mut verifier = AvlVerifier::new(&digest, &proof, 1, Some(0), None, None)
                    .expect("well-formed spine with matching digest");
                assert_eq!(verifier.lookup(&[0x10]), Ok(Some(Vec::new())));
                let mut wrong = digest.clone();
                wrong[0] ^= 1;
                assert!(
                    AvlVerifier::new(&wrong, &proof, 1, Some(0), None, None).is_err(),
                    "a digest mismatch still fails construction"
                );
            },
        );
    }

    // ----- error paths -----

    #[test]
    fn proof_tree_height_rejects_what_reconstruction_rejects() {
        let (spine, _) = spine_proof(3);
        let tree_len = spine.len() - spine_directions_len(3);
        // No end-of-tree marker.
        assert_eq!(proof_tree_height(&spine[..tree_len - 1], 1, Some(0)), None);
        // Empty proof.
        assert_eq!(proof_tree_height(&[], 1, Some(0)), None);
        // Internal node with nothing below it.
        assert_eq!(
            proof_tree_height(&[0x00, PROOF_END_OF_TREE], 1, Some(0)),
            None
        );
        // Two trees left at the end.
        assert_eq!(
            proof_tree_height(
                &[PROOF_LEAF, 1, 2, PROOF_LEAF, 3, PROOF_END_OF_TREE],
                1,
                Some(0)
            ),
            None
        );
        // Truncated label.
        assert_eq!(
            proof_tree_height(&[PROOF_LABEL, 0, 0, PROOF_END_OF_TREE], 1, Some(0)),
            None
        );
        // Variable-length value whose length runs past the end.
        assert_eq!(
            proof_tree_height(
                &[PROOF_LEAF, 1, 2, 0xFF, 0xFF, 0xFF, 0xFF, PROOF_END_OF_TREE],
                1,
                None
            ),
            None
        );
        // A single label-only root is a complete tree of height 0.
        let mut label_root = vec![PROOF_LABEL];
        label_root.extend_from_slice(&[0u8; PROOF_LABEL_LENGTH]);
        label_root.push(PROOF_END_OF_TREE);
        assert_eq!(proof_tree_height(&label_root, 1, Some(0)), Some(0));
    }

    /// One leaf `(key, value, next)` as a packed proof, and its digest.
    fn one_leaf_proof(value: &[u8], length_field: Option<[u8; 4]>) -> (Vec<u8>, Vec<u8>) {
        let (key, next) = ([0x11u8; 32], [0xFFu8; 32]);
        let mut proof = vec![PROOF_LEAF];
        proof.extend_from_slice(&key);
        proof.extend_from_slice(&next);
        if let Some(field) = length_field {
            proof.extend_from_slice(&field);
        }
        proof.extend_from_slice(value);
        proof.push(PROOF_END_OF_TREE);
        let leaf = ergo_avltree::batch_node::LeafNode::new(
            &bytes::Bytes::copy_from_slice(&key),
            &bytes::Bytes::copy_from_slice(value),
            &bytes::Bytes::copy_from_slice(&next),
        );
        let mut digest = leaf.borrow_mut().label().to_vec();
        digest.push(0);
        (proof, digest)
    }

    /// scrypto 3.1.1 (ergo 6.0.7) checks every leaf value length, fixed or
    /// read from the proof, against `0..=4 MiB` and the bytes left. Checked
    /// on the JVM: values of exactly 4 MiB reconstruct, 4 MiB + 1 do not.
    #[test]
    fn proof_values_over_4_mib_are_rejected() {
        for len in [PROOF_MAX_VALUE_LENGTH, PROOF_MAX_VALUE_LENGTH + 1] {
            let value = vec![0x5Au8; len];
            let accepted = len <= PROOF_MAX_VALUE_LENGTH;
            let field = (len as u32).to_be_bytes();
            let (proof, digest) = one_leaf_proof(&value, Some(field));
            assert_eq!(proof_tree_height(&proof, 32, None).is_some(), accepted);
            assert_eq!(
                AvlVerifier::new(&digest, &proof, 32, None, None, None).is_ok(),
                accepted,
                "variable length {len}"
            );
            let (proof, digest) = one_leaf_proof(&value, None);
            assert_eq!(proof_tree_height(&proof, 32, Some(len)).is_some(), accepted);
            assert_eq!(
                AvlVerifier::new(&digest, &proof, 32, Some(len), None, None).is_ok(),
                accepted,
                "fixed length {len}"
            );
        }
    }

    /// A negative length field (here -37, which would move the read position
    /// back onto the key's last byte, an end-of-tree marker) fails
    /// reconstruction, as it does on the JVM; the same tree with the length
    /// written as 0 verifies.
    #[test]
    fn negative_value_length_field_is_rejected() {
        let (mut proof, digest) = one_leaf_proof(&[], Some(0u32.to_be_bytes()));
        proof[32] = PROOF_END_OF_TREE;
        let mut key = [0x11u8; 32];
        key[31] = PROOF_END_OF_TREE;
        let leaf = ergo_avltree::batch_node::LeafNode::new(
            &bytes::Bytes::copy_from_slice(&key),
            &bytes::Bytes::new(),
            &bytes::Bytes::copy_from_slice(&[0xFFu8; 32]),
        );
        let mut digest_k = leaf.borrow_mut().label().to_vec();
        digest_k.push(0);
        assert_ne!(digest, digest_k);
        let mut v = AvlVerifier::new(&digest_k, &proof, 32, None, None, None).unwrap();
        assert_eq!(v.lookup(&key), Ok(Some(Vec::new())));
        let negative = &proof[..proof.len() - 5];
        let mut negative = negative.to_vec();
        negative.extend_from_slice(&(-37i32).to_be_bytes());
        assert_eq!(proof_tree_height(&negative, 32, None), None);
        assert!(AvlVerifier::new(&digest_k, &negative, 32, None, None, None).is_err());
    }

    #[test]
    fn avl_proof_at_height_bound_is_accepted_and_one_above_is_rejected() {
        let (proof, digest) = spine_proof(300);
        assert!(
            AvlVerifier::new_with_height_bound(&digest, &proof, 1, Some(0), None, None, 300)
                .is_ok(),
            "a proof exactly at the bound constructs"
        );
        assert!(
            AvlVerifier::new_with_height_bound(&digest, &proof, 1, Some(0), None, None, 299)
                .is_err(),
            "a proof one level above the bound is rejected"
        );
    }

    #[test]
    fn deep_avl_proof_over_height_bound_fails_closed() {
        run_isolated(
            "avl::deep_proof_tests::deep_avl_proof_over_height_bound_fails_closed",
            || {
                let (proof, digest) = spine_proof(FAR_TOO_DEEP);
                assert!(AvlVerifier::new_with_height_bound(
                    &digest,
                    &proof,
                    1,
                    Some(0),
                    None,
                    None,
                    255
                )
                .is_err());
            },
        );
    }

    #[test]
    fn deep_malformed_avl_proof_fails_closed() {
        // A deep spine that never reaches its end-of-tree marker. The crate
        // would build the whole spine before failing on the missing marker,
        // then drop it recursively; the pre-scan rejects the proof first.
        run_isolated(
            "avl::deep_proof_tests::deep_malformed_avl_proof_fails_closed",
            || {
                let (mut proof, digest) = spine_proof(FAR_TOO_DEEP);
                proof.truncate(proof.len() - spine_directions_len(FAR_TOO_DEEP) - 1);
                assert!(AvlVerifier::new(&digest, &proof, 1, Some(0), None, None).is_err());
            },
        );
    }
}

#[cfg(test)]
mod key_length_tests {
    use super::*;

    /// A proof that reconstructs to a single label-only root, and the digest
    /// it matches. No key bytes are read, so any declared key length passes
    /// construction.
    fn label_only_proof() -> (Vec<u8>, Vec<u8>) {
        let label = [0x5au8; PROOF_LABEL_LENGTH];
        let mut proof = vec![PROOF_LABEL];
        proof.extend_from_slice(&label);
        proof.push(PROOF_END_OF_TREE);
        let mut digest = label.to_vec();
        digest.push(0);
        (proof, digest)
    }

    #[test]
    fn huge_declared_key_length_op_is_cheap() {
        // `AVL_REPRO_KEY_LENGTH=<hex>` overrides the length for manual
        // measurement (`/usr/bin/time -v` on the test binary).
        let key_length = std::env::var("AVL_REPRO_KEY_LENGTH")
            .ok()
            .and_then(|s| usize::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x7fff_fffd);
        let (proof, digest) = label_only_proof();
        let mut v = AvlVerifier::new(&digest, &proof, key_length, None, None, None)
            .expect("label-only proof reconstructs");
        let start = std::time::Instant::now();
        assert_eq!(v.lookup(&[0x11; 32]), Err(()));
        let elapsed = start.elapsed();
        eprintln!("key_length {key_length:#x}: one op took {elapsed:?}");
        // The crate's sentinel keys alone took about a second (and two
        // gigabytes resident) at this length; the early return takes
        // microseconds.
        assert!(
            elapsed < std::time::Duration::from_millis(250),
            "{elapsed:?}"
        );
        assert_eq!(v.digest(), None);
        assert_eq!(v.digest_checked(), Ok(None));
        assert_eq!(v.lookup(&[0x11; 32]), Err(()));
    }

    // ----- early return versus the crate's own failure -----

    const KEY_LENGTH: usize = 32;

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Lookup,
        Update,
        Insert,
        InsertOrUpdate,
        RemoveIfExists,
        UpdateLongBy,
        UnknownModification,
        Remove,
        RemoveWithPresence,
        RemoveReturningValue,
    }

    const ALL_OPS: [Op; 10] = [
        Op::Lookup,
        Op::Update,
        Op::Insert,
        Op::InsertOrUpdate,
        Op::RemoveIfExists,
        Op::UpdateLongBy,
        Op::UnknownModification,
        Op::Remove,
        Op::RemoveWithPresence,
        Op::RemoveReturningValue,
    ];

    const VALUE: [u8; 8] = [0x77; 8];

    /// One wrapper call, its result flattened to a comparable form.
    fn apply(v: &mut AvlVerifier, op: Op, key: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        match op {
            Op::Lookup => v.lookup(key),
            Op::Update => v.update(key, &VALUE),
            Op::Insert => v.insert(key, &VALUE),
            Op::InsertOrUpdate => v.insert_or_update(key, &VALUE),
            Op::RemoveIfExists => v.remove_if_exists(key),
            Op::UpdateLongBy => v.update_long_by(key, 5),
            Op::UnknownModification => v.unknown_modification(key),
            Op::Remove => v.remove(key).map(|()| None),
            Op::RemoveWithPresence => v
                .remove_with_presence(key)
                .map(|present| Some(vec![u8::from(present)])),
            Op::RemoveReturningValue => v.remove_returning_value(key),
        }
    }

    fn prover_op(op: Op, key: &[u8]) -> Operation {
        let key = bytes::Bytes::from(key.to_vec());
        let kv = KeyValue {
            key: key.clone(),
            value: bytes::Bytes::from(VALUE.to_vec()),
        };
        match op {
            Op::Lookup => Operation::Lookup(key),
            Op::Update => Operation::Update(kv),
            Op::Insert => Operation::Insert(kv),
            Op::InsertOrUpdate => Operation::InsertOrUpdate(kv),
            Op::RemoveIfExists => Operation::RemoveIfExists(key),
            Op::UpdateLongBy => Operation::UpdateLongBy(KeyDelta { key, delta: 5 }),
            Op::UnknownModification => Operation::UnknownModification(key),
            Op::Remove | Op::RemoveWithPresence | Op::RemoveReturningValue => {
                Operation::Remove(key)
            }
        }
    }

    /// A tree of 32-byte keys `[0x10; 32]` .. `[0x60; 32]` (each holding an
    /// 8-byte big-endian long), its digest, and a proof for `ops` against it.
    fn tree_and_proof(ops: &[(Op, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
        use ergo_avltree::batch_avl_prover::BatchAVLProver;
        let mut prover = BatchAVLProver::new(
            AVLTree::new(
                |d| Node::LabelOnly(NodeHeader::new(Some(*d), None)),
                KEY_LENGTH,
                None,
            ),
            true,
        );
        for b in [0x10u8, 0x20, 0x30, 0x40, 0x50, 0x60] {
            prover
                .perform_one_operation(&Operation::Insert(KeyValue {
                    key: bytes::Bytes::from(vec![b; KEY_LENGTH]),
                    value: bytes::Bytes::from(7i64.to_be_bytes().to_vec()),
                }))
                .expect("seed insert");
        }
        let _ = prover.generate_proof();
        let digest = prover.digest().expect("digest").to_vec();
        for (op, key) in ops {
            // A wrong-length key and everything after it fail on the
            // verifier side; the proof covers the well-formed prefix.
            if key.len() != KEY_LENGTH
                || prover.perform_one_operation(&prover_op(*op, key)).is_err()
            {
                break;
            }
        }
        (digest, prover.generate_proof().to_vec())
    }

    type Step = (
        Result<Option<Vec<u8>>, ()>,
        Result<Option<Vec<u8>>, AvlHeightOutOfRange>,
    );

    /// Run `ops` and then one well-formed lookup on a fresh verifier,
    /// recording each result and the digest after it.
    fn trace(digest: &[u8], proof: &[u8], ops: &[(Op, Vec<u8>)]) -> Vec<Step> {
        let mut v = AvlVerifier::new(digest, proof, KEY_LENGTH, None, None, None)
            .expect("well-formed proof");
        let mut out = vec![(Ok(None), v.digest_checked())];
        let tail = (Op::Lookup, vec![0x30; KEY_LENGTH]);
        for (op, key) in ops.iter().chain(std::iter::once(&tail)) {
            let r = apply(&mut v, *op, key);
            out.push((r, v.digest_checked()));
        }
        out
    }

    fn assert_same_as_crate(ops: &[(Op, Vec<u8>)]) {
        let (digest, proof) = tree_and_proof(ops);
        let before = with_crate_key_length_check(|| trace(&digest, &proof, ops));
        let after = trace(&digest, &proof, ops);
        assert_eq!(before, after, "ops {ops:?}");
    }

    /// Wrong-length keys on both sides of the sentinel boundaries:
    /// not above `-inf` (zeros), not below `+inf` (0xFF), and between the
    /// sentinels but of the wrong length; shorter, longer and empty.
    fn wrong_length_keys() -> Vec<Vec<u8>> {
        vec![
            vec![],
            vec![0x00; KEY_LENGTH - 1],
            vec![0x00; KEY_LENGTH + 1],
            vec![0xFF; KEY_LENGTH - 1],
            vec![0xFF; KEY_LENGTH + 1],
            vec![0x20; KEY_LENGTH - 1],
            vec![0x20; KEY_LENGTH + 1],
            vec![0x35; KEY_LENGTH + 1],
            vec![0x20; 2 * KEY_LENGTH],
        ]
    }

    #[test]
    fn wrong_length_key_fails_like_the_crate_on_a_fresh_verifier() {
        for op in ALL_OPS {
            for key in wrong_length_keys() {
                assert_same_as_crate(&[(op, key)]);
            }
        }
    }

    #[test]
    fn wrong_length_key_after_successful_ops_fails_like_the_crate() {
        for op in ALL_OPS {
            for key in wrong_length_keys() {
                assert_same_as_crate(&[
                    (Op::Lookup, vec![0x20; KEY_LENGTH]),
                    (Op::Insert, vec![0x35; KEY_LENGTH]),
                    (Op::Update, vec![0x40; KEY_LENGTH]),
                    (op, key.clone()),
                    (Op::Remove, vec![0x50; KEY_LENGTH]),
                ]);
            }
        }
    }

    #[test]
    fn wrong_length_key_after_a_failed_op_fails_like_the_crate() {
        for op in ALL_OPS {
            for key in wrong_length_keys() {
                // An Insert of a present key fails cleanly in the crate and
                // clears the root; the wrong-length op then meets an empty
                // tree.
                assert_same_as_crate(&[
                    (Op::Lookup, vec![0x20; KEY_LENGTH]),
                    (Op::Insert, vec![0x30; KEY_LENGTH]),
                    (op, key.clone()),
                ]);
                // Two wrong-length operations in a row.
                assert_same_as_crate(&[(op, key.clone()), (op, key.clone())]);
            }
        }
    }

    #[test]
    fn wrong_length_key_after_a_contained_panic_fails_like_the_crate() {
        // A lookup proof driven through a remove makes the crate panic (see
        // `remove_structurally_valid_wrong_proof_fails_closed_not_panic`); the
        // wrapper drops the verifier and later operations fail.
        let (digest, proof) = tree_and_proof(&[(Op::Lookup, vec![0x20; KEY_LENGTH])]);
        for key in wrong_length_keys() {
            let run = || {
                let mut v = AvlVerifier::new(&digest, &proof, KEY_LENGTH, None, None, None)
                    .expect("well-formed proof");
                let first = v.remove(&[0x20; KEY_LENGTH]);
                let second = v.lookup(&key);
                (first, second, v.digest_checked())
            };
            let before = with_crate_key_length_check(run);
            let after = run();
            assert_eq!(before, after);
            assert_eq!(after, (Err(()), Err(()), Ok(None)));
        }
    }

    #[test]
    fn well_formed_ops_are_unchanged() {
        let ops: Vec<(Op, Vec<u8>)> = vec![
            (Op::Lookup, vec![0x20; KEY_LENGTH]),
            (Op::Insert, vec![0x35; KEY_LENGTH]),
            (Op::UpdateLongBy, vec![0x40; KEY_LENGTH]),
            (Op::RemoveIfExists, vec![0x45; KEY_LENGTH]),
            (Op::Remove, vec![0x50; KEY_LENGTH]),
        ];
        // The proof also covers the lookup `trace` appends.
        let mut proved = ops.clone();
        proved.push((Op::Lookup, vec![0x30; KEY_LENGTH]));
        let (digest, proof) = tree_and_proof(&proved);
        let after = trace(&digest, &proof, &ops);
        assert!(
            after
                .iter()
                .all(|(r, d)| r.is_ok() && matches!(d, Ok(Some(_)))),
            "{after:?}"
        );
        assert_eq!(
            with_crate_key_length_check(|| trace(&digest, &proof, &ops)),
            after
        );
    }
}
