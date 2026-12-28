//! NiPoPoW bootstrap reducer (Part 2 sub-phase 14.6).
//!
//! Owns the state machine that:
//! 1. Tracks which peers we've asked for a NiPoPoW proof.
//! 2. Hands inbound proofs to the [`NipopowVerifier`] for validation
//!    + best-proof selection.
//! 3. Reports when quorum has been reached and the best proof is
//!    ready to be applied to history.
//! 4. Becomes terminal after the apply path runs (via
//!    [`PopowBootstrap::mark_applied`] or [`PopowBootstrap::mark_abandoned`]);
//!    subsequent ticks no-op.
//!
//! Lifetime: constructed at node startup when
//! `[node] nipopow_bootstrap = true` AND the store is fresh
//! (`best_header_height == 0`). Terminal after `mark_applied` or `mark_abandoned` —
//! restart with a sparse store finds [`PopowBootstrap::is_active`]
//! returns `false` immediately so the reducer doesn't re-fetch.
//!
//! Scala parity:
//! - Verifier steps: `NipopowVerifier.scala:31-58`. See
//!   [`NipopowVerifier::process`] for the comparison, [`check_proof_floor`] and
//!   [`validate_bootstrap_difficulty_context`] for the checks, and
//!   [`PopowBootstrap::fallback_due`] for the way out when proofs cannot be
//!   used.
//! - Quorum threshold: `mainnet.conf::p2p_nipopows = 2`
//!   (`NipopowSettings.scala:10`). Here a proof counts for another only if it
//!   confirms the headers the node would continue from, see `HeldProof`.
//! - m / k constants: `ErgoHistoryUtils.scala:29-34` (m=6, k=10).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ergo_chain_spec::PopowProofFloor;
use ergo_crypto::difficulty::{
    difficulty_bounds_after, epoch_length_for_height, previous_heights_for_recalculation,
    DifficultyBounds, DifficultyParams,
};
use ergo_p2p::peer::PeerId;
use ergo_p2p::types::{P2P_NIPOPOW_PROOF_K, P2P_NIPOPOW_PROOF_M};
use ergo_ser::difficulty::{decode_compact_bits, encode_compact_bits};
use ergo_ser::header::{serialize_header, Header};
use ergo_ser::popow_proof::NipopowProof;
use ergo_validation::popow::proof::heights_for_next_recalculation;
use ergo_validation::popow::{
    proof_rank, NipopowProofExt, NipopowVerificationResult, NipopowVerifier,
};
use num_bigint::BigUint;

/// How long the bootstrap waits for a quorum once some peer's proof could not
/// be used, before the node changes to ordinary header sync.
pub const FALLBACK_AFTER: Duration = Duration::from_secs(10 * 60);

/// Most valid proofs kept while there is no quorum. Peers of one chain need
/// far fewer; when they do not suffice, the node syncs headers instead.
const MAX_HELD_PROOFS: usize = 64;

/// State of the NiPoPoW bootstrap discovery + verification loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopowBootstrapState {
    /// Not started — no `GetNipopowProof` sent yet.
    Idle,
    /// One or more `GetNipopowProof` requests outstanding.
    Requesting,
    /// Quorum threshold reached AND a best proof has been verified.
    /// `take_best_chain` has not been called yet.
    BestSelected,
    /// `apply_popow_proof` succeeded and committed. Terminal.
    Applied,
    /// Proof application failed; ordinary header sync may proceed. Terminal.
    Abandoned { reason: String },
}

/// Why an inbound proof was rejected before NiPoPoW verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PopowProofRejection {
    /// The minimum superchain length differs from the request.
    #[error("wrong proof m: expected {expected}, got {actual}")]
    WrongM { expected: u32, actual: u32 },
    /// The declared suffix length differs from the request.
    #[error("wrong proof k: expected {expected}, got {actual}")]
    WrongK { expected: u32, actual: u32 },
    /// Bootstrap requires a continuous proof.
    #[error("bootstrap proof is not continuous")]
    NonContinuous,
    /// The suffix head and tail do not contain exactly the requested k headers.
    #[error("wrong suffix length: expected {expected} headers, got one head and {tail_len} tail headers")]
    WrongSuffixLength { expected: u32, tail_len: usize },
    /// Adjacent suffix headers must have consecutive, non-overflowing heights.
    #[error("non-contiguous suffix heights: {previous} followed by {actual}")]
    NonContiguousSuffix { previous: u32, actual: u32 },
    /// The proof failed bootstrap difficulty-context validation.
    #[error("invalid bootstrap difficulty context: {0}")]
    Difficulty(#[from] PopowBootstrapDifficultyError),
}

/// Why a proof is not used although nothing in it is wrong. The peer may
/// still be syncing, or the network's difficulty may have fallen below the
/// floor this release carries, so it is not penalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PopowProofDeclined {
    /// The suffix starts below the height the network is known to have.
    #[error("the proof ends at height {height}, below the lowest accepted height {min}")]
    SuffixTooLow { height: u32, min: u32 },
    /// A header near the proof's tip declares too little difficulty.
    #[error("difficulty at height {height} is below the lowest accepted value {min}")]
    DifficultyTooLow { height: u32, min: u64 },
}

/// Check a proof against the floor pinned for its network: the height of its
/// suffix, and the difficulty of the suffix headers and of the recalculation
/// headers before them.
pub fn check_proof_floor(
    proof: &NipopowProof,
    floor: &PopowProofFloor,
    params: &DifficultyParams,
) -> Result<(), PopowProofDeclined> {
    let head_height = proof.suffix_head.header.height;
    if head_height < floor.min_suffix_height {
        return Err(PopowProofDeclined::SuffixTooLow {
            height: head_height,
            min: floor.min_suffix_height,
        });
    }
    let epoch_length = params
        .eip37_epoch_length
        .unwrap_or(params.epoch_length)
        .max(1);
    let recalculation =
        heights_for_next_recalculation(head_height, epoch_length, params.use_last_epochs);
    let min = BigUint::from(floor.min_difficulty);
    let recent = proof
        .prefix
        .iter()
        .map(|entry| &entry.header)
        .filter(|header| recalculation.contains(&header.height))
        .chain(std::iter::once(&proof.suffix_head.header))
        .chain(proof.suffix_tail.iter());
    for header in recent {
        if decode_compact_bits(header.n_bits) < min {
            return Err(PopowProofDeclined::DifficultyTooLow {
                height: header.height,
                min: floor.min_difficulty,
            });
        }
    }
    Ok(())
}

/// Outcome of receiving a proof from a bootstrap provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopowProofOutcome {
    /// The proof reached the verifier; its result may still require a penalty.
    Verified(NipopowVerificationResult),
    /// This peer's address already answered, regardless of its first proof's
    /// validity.
    Duplicate,
    /// This connection was not asked for a proof. The proof is dropped and
    /// counts for nothing; the peer is not penalized.
    Unrequested,
    /// The first response failed a bootstrap check and requires a penalty.
    Rejected(PopowProofRejection),
    /// The proof is below the network's floor. It does not count toward the
    /// quorum, and the peer is not penalized.
    Declined(PopowProofDeclined),
    /// Bootstrap already finished (applied or abandoned); the proof is dropped
    /// without verification or penalty.
    Ignored,
}

/// Validate the response profile for the requested bootstrap parameters.
///
/// Production requests use m=6 and k=10 (`ErgoHistoryUtils.scala:29-34`).
/// Proofs must be continuous (`PopowProcessor.scala:109-118`) and contain
/// exactly k suffix headers with consecutive heights (head plus k-1 tail
/// headers, `NipopowProverWithDbAlgs.scala:76-83`).
///
/// Returns the profile mismatch as a rejection reason. This does not perform
/// the cryptographic and chain checks owned by [`NipopowVerifier`].
pub fn validate_bootstrap_response_profile(
    proof: &NipopowProof,
    expected_m: u32,
    expected_k: u32,
) -> Result<(), PopowProofRejection> {
    if proof.m != expected_m {
        return Err(PopowProofRejection::WrongM {
            expected: expected_m,
            actual: proof.m,
        });
    }
    if proof.k != expected_k {
        return Err(PopowProofRejection::WrongK {
            expected: expected_k,
            actual: proof.k,
        });
    }
    if !proof.continuous {
        return Err(PopowProofRejection::NonContinuous);
    }

    let suffix_len = proof
        .suffix_tail
        .len()
        .checked_add(1)
        .and_then(|len| u32::try_from(len).ok());
    if suffix_len != Some(expected_k) {
        return Err(PopowProofRejection::WrongSuffixLength {
            expected: expected_k,
            tail_len: proof.suffix_tail.len(),
        });
    }

    let mut previous_height = proof.suffix_head.header.height;
    for header in &proof.suffix_tail {
        if previous_height.checked_add(1) != Some(header.height) {
            return Err(PopowProofRejection::NonContiguousSuffix {
                previous: previous_height,
                actual: header.height,
            });
        }
        previous_height = header.height;
    }

    Ok(())
}

/// Why the bootstrap proof cannot supply a valid difficulty context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PopowBootstrapDifficultyError {
    /// Multiple proof headers have the same height.
    #[error("duplicate proof height {height}")]
    DuplicateProofHeight {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// A required context header is absent.
    #[error("missing difficulty context at height {height}")]
    MissingContext {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// A context header cannot be serialized.
    #[error("invalid context header at height {height}")]
    InvalidHeader {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// A suffix-tail header does not link to its predecessor.
    #[error("suffix parent ID mismatch at height {height}")]
    ParentIdMismatch {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// A timestamp is not later than that of the header before it.
    #[error("non-increasing timestamp at height {height}")]
    NonIncreasingTimestamp {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// The genesis header differs from the configured initial difficulty.
    #[error("initial difficulty mismatch at height {height}")]
    InitialDifficultyMismatch {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// A header's difficulty is not one the retarget rule can produce from
    /// the headers before it.
    #[error("consensus difficulty mismatch at height {height}")]
    ConsensusDifficultyMismatch {
        /// Height of the offending or missing header.
        height: u32,
    },
    /// Difficulty epochs must contain at least one block.
    #[error("difficulty epoch length must be nonzero")]
    InvalidEpochLength,
}

/// Require Scala's continuous-proof recalculation heights, validate the
/// dense suffix where its historical difficulty context is available, and
/// check every other header against `validate_retarget_consistency`.
///
/// The suffix head may connect through interlinks without its direct parent
/// (`NipopowProof.scala:82-104,128-145`). No parent or difficulty check is
/// imposed on that sparse-prefix boundary.
pub fn validate_bootstrap_difficulty_context(
    proof: &NipopowProof,
    params: &DifficultyParams,
) -> Result<(), PopowBootstrapDifficultyError> {
    let headers = proof
        .prefix
        .iter()
        .map(|entry| &entry.header)
        .chain(std::iter::once(&proof.suffix_head.header))
        .chain(proof.suffix_tail.iter());
    let mut context = BTreeMap::<u32, &Header>::new();
    for header in headers {
        if context.insert(header.height, header).is_some() {
            return Err(PopowBootstrapDifficultyError::DuplicateProofHeight {
                height: header.height,
            });
        }
    }

    let genesis = context
        .get(&1)
        .ok_or(PopowBootstrapDifficultyError::MissingContext { height: 1 })?;
    let expected_initial_nbits =
        encode_compact_bits(&BigUint::from_bytes_be(&params.initial_difficulty));
    if genesis.n_bits != expected_initial_nbits {
        return Err(PopowBootstrapDifficultyError::InitialDifficultyMismatch {
            height: genesis.height,
        });
    }

    let epoch_length = params.eip37_epoch_length.unwrap_or(params.epoch_length);
    if epoch_length == 0 {
        return Err(PopowBootstrapDifficultyError::InvalidEpochLength);
    }

    // Scala NipopowProof.scala:82-104 requires only the heights for the
    // next recalculation that precede the suffix head. In particular H-1
    // need not be present (NipopowProverWithDbAlgs.scala:93-112).
    if proof.continuous {
        let head_height = proof.suffix_head.header.height;
        for height in
            heights_for_next_recalculation(head_height, epoch_length, params.use_last_epochs)
        {
            if height > 0 && height < head_height && !context.contains_key(&height) {
                return Err(PopowBootstrapDifficultyError::MissingContext { height });
            }
        }
    }

    // Only the tail has mandatory direct-parent connections
    // (Scala NipopowProof.scala:143-145).
    for header in &proof.suffix_tail {
        if header.height == 1 {
            continue;
        }
        let parent_height = header
            .height
            .checked_sub(1)
            .filter(|height| *height > 0)
            .ok_or(PopowBootstrapDifficultyError::MissingContext {
                height: header.height,
            })?;
        let parent =
            context
                .get(&parent_height)
                .ok_or(PopowBootstrapDifficultyError::MissingContext {
                    height: parent_height,
                })?;
        let (_bytes, parent_id) =
            serialize_header(parent).map_err(|_| PopowBootstrapDifficultyError::InvalidHeader {
                height: parent.height,
            })?;
        if *header.parent_id.as_bytes() != *parent_id.as_bytes() {
            return Err(PopowBootstrapDifficultyError::ParentIdMismatch {
                height: header.height,
            });
        }
        if header.timestamp <= parent.timestamp {
            return Err(PopowBootstrapDifficultyError::NonIncreasingTimestamp {
                height: header.height,
            });
        }

        let header_epoch_length = epoch_length_for_height(header.height, params);
        if header_epoch_length == 0 {
            return Err(PopowBootstrapDifficultyError::InvalidEpochLength);
        }
        let required_heights =
            previous_heights_for_recalculation(header.height, header_epoch_length);
        let epoch_headers: Option<Vec<Header>> = required_heights
            .into_iter()
            .filter(|height| *height > 0)
            .map(|height| context.get(&height).map(|header| (*header).clone()))
            .collect();
        // Historical difficulty validation cannot add membership requirements
        // beyond Scala's next-recalculation window, including before EIP-37.
        let Some(epoch_headers) = epoch_headers else {
            continue;
        };
        ergo_crypto::pow::verify_header_difficulty(header, &epoch_headers, params).map_err(
            |_| PopowBootstrapDifficultyError::ConsensusDifficultyMismatch {
                height: header.height,
            },
        )?;
    }

    validate_retarget_consistency(&context, params)
}

/// Check what the headers of a sparse chain show about each other: timestamps
/// increase, headers of one difficulty epoch share one difficulty, and the
/// difficulty after an epoch boundary is one the retarget rule can produce
/// from the boundary headers present. All of it holds for any headers taken
/// from one valid chain.
fn validate_retarget_consistency(
    context: &BTreeMap<u32, &Header>,
    params: &DifficultyParams,
) -> Result<(), PopowBootstrapDifficultyError> {
    let mut previous: Option<&Header> = None;
    let mut epoch: Option<(u32, DifficultyBounds)> = None;
    for (&height, &header) in context {
        if previous.is_some_and(|previous| header.timestamp <= previous.timestamp) {
            return Err(PopowBootstrapDifficultyError::NonIncreasingTimestamp { height });
        }
        previous = Some(header);

        // The v2 activation block has a fixed difficulty of its own, checked
        // when its header is validated.
        let is_activation = params
            .v2_activation
            .as_ref()
            .is_some_and(|v2| v2.height == height);
        if height <= 1 || is_activation {
            continue;
        }
        let mismatch = PopowBootstrapDifficultyError::ConsensusDifficultyMismatch { height };
        let epoch_length = epoch_length_for_height(height, params);
        if epoch_length == 0 {
            return Err(PopowBootstrapDifficultyError::InvalidEpochLength);
        }
        // Last block of the epoch before this header's; 0 in the first epoch.
        let boundary = (height - 1) / epoch_length * epoch_length;
        if epoch.as_ref().is_none_or(|(start, _)| *start != boundary) {
            let bounds = if boundary == 0 {
                context.get(&1).map(|genesis| {
                    let difficulty = decode_compact_bits(genesis.n_bits);
                    DifficultyBounds {
                        min: difficulty.clone(),
                        max: Some(difficulty),
                    }
                })
            } else {
                let mut known: Vec<Header> =
                    previous_heights_for_recalculation(boundary + 1, epoch_length)
                        .into_iter()
                        .rev()
                        .map_while(|height| context.get(&height).map(|header| (*header).clone()))
                        .collect();
                known.reverse();
                if known.is_empty() {
                    None
                } else {
                    Some(
                        difficulty_bounds_after(boundary + 1, &known, params)
                            .map_err(|_| mismatch)?,
                    )
                }
            };
            if bounds.is_some_and(|bounds| !bounds.contain(header.n_bits)) {
                return Err(mismatch);
            }
            // Whatever the boundary allows, the rest of the epoch repeats it.
            let difficulty = decode_compact_bits(header.n_bits);
            epoch = Some((
                boundary,
                DifficultyBounds {
                    min: difficulty.clone(),
                    max: Some(difficulty),
                },
            ));
        } else if epoch
            .as_ref()
            .is_some_and(|(_, bounds)| !bounds.contain(header.n_bits))
        {
            return Err(mismatch);
        }
    }
    Ok(())
}

/// Who a proof came from: an IPv4 address or an IPv6 /64 network. Loopback peers
/// (several nodes on one machine) are told apart by port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Provider {
    V4([u8; 4]),
    V6Network([u8; 8]),
    Loopback(PeerId),
}

impl Provider {
    fn of(peer: &PeerId) -> Self {
        match peer.ip().to_canonical() {
            ip if ip.is_loopback() => Self::Loopback(*peer),
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => {
                let [a, b, c, d, e, f, g, h, ..] = ip.octets();
                Self::V6Network([a, b, c, d, e, f, g, h])
            }
        }
    }
}

/// A valid proof and the peer that sent it.
struct HeldProof {
    peer: PeerId,
    proof: NipopowProof,
    /// How it compares with other proofs, see [`proof_rank`].
    rank: (BigUint, u32),
    /// Ids of all its headers by height.
    ids: BTreeMap<u32, [u8; 32]>,
    /// Heights of the headers the node continues from: the suffix head, and
    /// the recalculation headers before it that decide the next difficulty.
    decisive: Vec<u32>,
}

impl HeldProof {
    fn new(peer: PeerId, proof: NipopowProof, params: &DifficultyParams) -> Option<Self> {
        let mut ids = BTreeMap::new();
        let head = &proof.suffix_head.header;
        let headers = proof.prefix.iter().map(|entry| &entry.header);
        for header in headers.chain([head]).chain(&proof.suffix_tail) {
            let (_, id) = serialize_header(header).ok()?;
            ids.insert(header.height, *id.as_bytes());
        }
        let epoch_length = params
            .eip37_epoch_length
            .unwrap_or(params.epoch_length)
            .max(1);
        let mut decisive =
            heights_for_next_recalculation(head.height, epoch_length, params.use_last_epochs);
        decisive.retain(|height| (1..head.height).contains(height));
        decisive.push(head.height);
        Some(Self {
            peer,
            rank: proof_rank(&proof, params),
            ids,
            decisive,
            proof,
        })
    }

    /// Whether this proof confirms `other`: it names the same header at each
    /// decisive height of `other`, and no other header at any height both
    /// cover below their suffixes, where nodes of one chain no longer differ.
    ///
    /// Nodes take the proof they serve at the same height, or within the
    /// length of a suffix of it, so proofs of one chain confirm each other.
    fn confirms(&self, other: &Self) -> bool {
        let head = |held: &Self| held.proof.suffix_head.header.height;
        let below = head(self).min(head(other));
        other
            .decisive
            .iter()
            .all(|height| self.ids.get(height) == other.ids.get(height))
            && other
                .ids
                .range(..below)
                .all(|(height, id)| self.ids.get(height).is_none_or(|own| own == id))
    }
}

/// State machine for the NiPoPoW bootstrap consume side.
///
/// All methods take `&mut self` — this reducer is owned by the
/// single-threaded sync layer (`NodeState`) and never crosses
/// thread boundaries.
pub struct PopowBootstrap {
    state: PopowBootstrapState,
    /// Number of valid proofs that must confirm one, itself included, before
    /// [`Self::quorum_reached`] returns `true`. Mainnet default = 2
    /// (`NipopowSettings.scala::p2p_nipopows`).
    quorum: u32,
    expected_m: u32,
    expected_k: u32,
    difficulty_params: DifficultyParams,
    genesis_id: Option<[u8; 32]>,
    /// Lowest height and difficulty of a proof this network's chain can have.
    floor: Option<PopowProofFloor>,
    verifier: NipopowVerifier,
    /// Connected peers that were asked and have not answered. Only they can
    /// contribute a proof.
    awaited: BTreeSet<PeerId>,
    /// Addresses we've received a requested proof from (regardless of
    /// validity). Gates [`Self::on_proof_received`]: further proofs from an
    /// address in this set are dropped before the verifier, so it cannot
    /// contribute more than one proof toward quorum. Also backs the
    /// dashboard `provider_count` observability surface.
    seen_providers: BTreeSet<Provider>,
    /// Valid proofs, best first; equal ones in the order they came.
    held: Vec<HeldProof>,
    /// Index in `held` of the best proof that enough others confirm.
    selected: Option<usize>,
    started_at: Option<Instant>,
}

impl PopowBootstrap {
    /// Construct a fresh bootstrap reducer.
    ///
    /// * `quorum` — number of valid proofs required for
    ///   [`Self::quorum_reached`] to return `true`. Mainnet uses 2.
    /// * `genesis_id_opt` — R5 enforcement (Phase 0 §11). `Some(id)`
    ///   rejects proofs whose first header id does not match.
    ///   Production runs MUST pass `Some(_)`.
    /// * `chain_config` — chain settings needed for
    ///   [`NipopowVerifier`]'s checks and comparison.
    pub fn new(
        quorum: u32,
        genesis_id_opt: Option<[u8; 32]>,
        chain_config: DifficultyParams,
    ) -> Self {
        Self {
            state: PopowBootstrapState::Idle,
            quorum,
            expected_m: P2P_NIPOPOW_PROOF_M as u32,
            expected_k: P2P_NIPOPOW_PROOF_K as u32,
            difficulty_params: chain_config.clone(),
            genesis_id: genesis_id_opt,
            floor: None,
            verifier: NipopowVerifier::new(genesis_id_opt, chain_config),
            awaited: BTreeSet::new(),
            seen_providers: BTreeSet::new(),
            held: Vec::new(),
            selected: None,
            started_at: None,
        }
    }

    /// Decline proofs below `floor`. Without effect when the reducer is pinned
    /// to another genesis than the floor's, as on a private chain.
    pub fn with_proof_floor(mut self, floor: Option<PopowProofFloor>) -> Self {
        self.floor = floor.filter(|floor| self.genesis_id == Some(floor.genesis_id));
        self
    }

    /// Why the node should stop waiting for proofs and sync headers the
    /// ordinary way: [`FALLBACK_AFTER`] has passed since the first request
    /// without a quorum, and at least one peer sent a proof that could not be
    /// used or does not confirm the same headers as the others. Peers that have
    /// not answered are not a reason to stop.
    pub fn fallback_due(&self, now: Instant) -> Option<String> {
        if self.is_terminal() || self.quorum_reached() {
            return None;
        }
        let usable = (0..self.held.len())
            .map(|index| self.support(index))
            .max()
            .unwrap_or(0);
        let unused = self.provider_count().saturating_sub(usable);
        let waited = now.saturating_duration_since(self.started_at?);
        (unused > 0 && waited >= FALLBACK_AFTER).then(|| {
            format!(
                "{unused} of {} proofs received could not be used or confirm no other proof, \
                 and {} proofs that confirm the same headers were not reached in {} minutes",
                self.provider_count(),
                self.quorum,
                FALLBACK_AFTER.as_secs() / 60,
            )
        })
    }

    /// Current reducer state. Read-only — transitions happen via the
    /// other methods.
    pub fn state(&self) -> PopowBootstrapState {
        self.state.clone()
    }

    /// Whether the reducer should still drive any work this tick.
    /// Returns `false` after application or abandonment, and on
    /// restart against a non-empty history (because the persisted
    /// store already reflects the applied proof).
    pub fn is_active(&self, history_is_empty: bool) -> bool {
        if !history_is_empty {
            return false;
        }
        !self.is_terminal()
    }

    /// Whether bootstrap has finished, successfully or otherwise.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            PopowBootstrapState::Applied | PopowBootstrapState::Abandoned { .. }
        )
    }

    /// Ask peers that have not answered on each sync cycle, matching Scala.
    /// Sending a request does not make a silent peer a proof provider.
    pub fn pending_request_peers(&self, eligible_peers: &[PeerId]) -> Vec<PeerId> {
        if self.is_terminal() {
            return Vec::new();
        }
        eligible_peers
            .iter()
            .filter(|p| !self.seen_providers.contains(&Provider::of(p)))
            .copied()
            .collect()
    }

    /// Record that we sent `GetNipopowProof` to `peer`. Caller
    /// invokes after a successful send.
    pub fn mark_requested(&mut self, peer: PeerId, now: Instant) {
        if self.is_terminal() {
            return;
        }
        self.awaited.insert(peer);
        if self.started_at.is_none() {
            self.started_at = Some(now);
        }
        if matches!(self.state, PopowBootstrapState::Idle) {
            self.state = PopowBootstrapState::Requesting;
        }
    }

    /// Whether a proof from `peer` would be looked at: it was asked, and
    /// nobody at its address has answered yet.
    pub fn awaits_proof_from(&self, peer: &PeerId) -> bool {
        !self.is_terminal()
            && self.awaited.contains(peer)
            && !self.seen_providers.contains(&Provider::of(peer))
    }

    /// Forget the request to a peer that disconnected.
    pub fn peer_disconnected(&mut self, peer: &PeerId) {
        self.awaited.remove(peer);
    }

    /// Record an inbound proof's provider, check the bootstrap response profile,
    /// and hand matching proofs to the verifier. Returns [`PopowProofOutcome`]
    /// so the caller can distinguish a rejection requiring a penalty from a
    /// duplicate and act on the verifier's result. Once bootstrap is terminal
    /// (applied or abandoned), proofs are [`PopowProofOutcome::Ignored`].
    ///
    /// Only a peer that was asked can contribute, and only once per address
    /// (IPv6 by /64): the address is recorded as having answered before
    /// validation, even when the proof is rejected. Other proofs are dropped
    /// with no penalty.
    ///
    /// A valid proof is held. Once enough held proofs confirm one of them, the
    /// reducer transitions to [`PopowBootstrapState::BestSelected`] with the
    /// best such proof.
    ///
    /// A better proof that arrives after that, and before the selected one is
    /// applied, still replaces it. Later ones are ignored: an applied proof
    /// cannot be exchanged, and header sync from peers continues from it.
    pub fn on_proof_received(&mut self, peer: PeerId, proof: NipopowProof) -> PopowProofOutcome {
        if self.is_terminal() {
            return PopowProofOutcome::Ignored;
        }
        let provider = Provider::of(&peer);
        if self.seen_providers.contains(&provider) {
            return PopowProofOutcome::Duplicate;
        }
        if !self.awaited.remove(&peer) {
            return PopowProofOutcome::Unrequested;
        }
        self.seen_providers.insert(provider);
        if let Err(reason) =
            validate_bootstrap_response_profile(&proof, self.expected_m, self.expected_k)
        {
            return PopowProofOutcome::Rejected(reason);
        }
        if let Err(error) = validate_bootstrap_difficulty_context(&proof, &self.difficulty_params) {
            return PopowProofOutcome::Rejected(PopowProofRejection::Difficulty(error));
        }
        if let Some(floor) = &self.floor {
            if let Err(reason) = check_proof_floor(&proof, floor, &self.difficulty_params) {
                return PopowProofOutcome::Declined(reason);
            }
        }
        let result = self.verifier.process(proof.clone());
        if matches!(
            result,
            NipopowVerificationResult::BetterChain { .. }
                | NipopowVerificationResult::NoBetterChain { .. }
        ) {
            self.hold(peer, proof);
        }
        PopowProofOutcome::Verified(result)
    }

    /// Keep a valid proof and select again.
    fn hold(&mut self, peer: PeerId, proof: NipopowProof) {
        if self.held.len() >= MAX_HELD_PROOFS {
            return;
        }
        // The verifier has serialized every header already.
        let Some(new) = HeldProof::new(peer, proof, &self.difficulty_params) else {
            return;
        };
        let index = self.held.partition_point(|held| held.rank >= new.rank);
        if let Some(selected) = &mut self.selected {
            *selected += usize::from(index <= *selected);
        }
        self.held.insert(index, new);
        self.select();
    }

    /// Number of held proofs that confirm the one at `index`, itself included.
    fn support(&self, index: usize) -> u32 {
        let candidate = &self.held[index];
        let confirming = self.held.iter().filter(|held| held.confirms(candidate));
        u32::try_from(confirming.count()).unwrap_or(u32::MAX)
    }

    /// Select the best proof with enough support. A selected one gives way
    /// only to a better one.
    fn select(&mut self) {
        let best = (0..self.held.len()).find(|&index| self.support(index) >= self.quorum);
        let Some(best) = best else {
            return;
        };
        if self
            .selected
            .is_none_or(|selected| self.held[best].rank > self.held[selected].rank)
        {
            self.selected = Some(best);
        }
        if matches!(self.state, PopowBootstrapState::Requesting) {
            self.state = PopowBootstrapState::BestSelected;
        }
    }

    /// `true` once the reducer holds a valid proof that at least `quorum`
    /// proofs confirm, itself included (state == `BestSelected`).
    pub fn quorum_reached(&self) -> bool {
        matches!(self.state, PopowBootstrapState::BestSelected)
    }

    /// Read the current best chain (in ascending height order).
    /// Returns an empty vector if no best proof has been latched.
    pub fn best_chain(&self) -> Vec<Header> {
        self.best_proof()
            .map(NipopowProofExt::headers_chain)
            .unwrap_or_default()
    }

    /// The selected proof, or before a quorum the best one held. The
    /// sync-layer `drive_popow_bootstrap` hands the selected one to
    /// `StateStore::apply_popow_proof`.
    pub fn best_proof(&self) -> Option<&NipopowProof> {
        self.held
            .get(self.selected.unwrap_or(0))
            .map(|held| &held.proof)
    }

    /// Reject the latched best proof and return the peer that supplied it
    /// (for penalty), leaving the bootstrap RUNNING.
    ///
    /// Used when a proof passes NiPoPoW verification but is unacceptable for
    /// another reason — today, a header at the configured checkpoint height
    /// with the wrong id. The reducer must not go terminal here: marking it
    /// `Applied` when nothing was applied would let a single forged proof
    /// that won best-proof selection disable NiPoPoW bootstrap for the whole
    /// run. Instead:
    ///
    /// * Only that proof is dropped. The others still count, and one of them is
    ///   selected as soon as enough of them confirm it.
    /// * State returns to `Requesting`, so other providers still get asked
    ///   and their proofs still land.
    /// * The offending provider's address stays in `seen_providers`, so it cannot
    ///   re-supply a proof for this bootstrap.
    pub fn reject_best_proof(&mut self) -> Option<PeerId> {
        if self.is_terminal() {
            return None;
        }
        self.verifier.reset();
        self.state = PopowBootstrapState::Requesting;
        if self.held.is_empty() {
            return None;
        }
        let rejected = self.held.remove(self.selected.take().unwrap_or(0));
        self.select();
        Some(rejected.peer)
    }

    /// Mark the apply path as complete. After this call,
    /// [`Self::state`] returns `Applied` and
    /// [`Self::is_active`] returns `false`.
    pub fn mark_applied(&mut self) {
        self.finish(PopowBootstrapState::Applied);
    }

    /// Stop bootstrap without claiming that a proof was applied.
    pub fn mark_abandoned(&mut self, reason: String) {
        self.finish(PopowBootstrapState::Abandoned { reason });
    }

    /// Enter a terminal state. The proofs are not needed any more.
    fn finish(&mut self, state: PopowBootstrapState) {
        self.state = state;
        self.selected = None;
        self.held = Vec::new();
        self.verifier.reset();
    }

    /// Number of distinct addresses that have responded with a proof so
    /// far (regardless of validity). Used for the dashboard
    /// observability surface (`api_bridge::ApiBootstrapStatus`).
    pub fn provider_count(&self) -> u32 {
        self.seen_providers.len() as u32
    }

    /// Number of successfully-verified (valid) proofs received so
    /// far. Survives `verifier.reset()`.
    pub fn proofs_processed(&self) -> u32 {
        self.verifier.proofs_processed()
    }
}

/// Enforce the header-level checkpoint on every header carried by a NiPoPoW
/// proof, BEFORE `StateStore::apply_popow_proof` writes them.
///
/// The proof-apply path writes headers straight into `HEADERS` /
/// `HEADER_META` / `HEADER_CHAIN_INDEX` without going through
/// [`crate::header_proc::finalize_header`], so it would otherwise be the one
/// way a header at the checkpoint height enters the store unchecked.
///
/// DELIBERATE, STRICTER DIVERGENCE FROM SCALA. Scala has the same shortcut and
/// does not close it: `PopowProcessor.applyPopowProof` (~`:143-147`) calls
/// `process(h, nipopowMode = true)` per header directly, bypassing
/// `ErgoHistory.append` → `applicableTry` / `validate`, so `hdrCheckpoint`
/// never runs on nipopow-applied headers there either. Enforcing it here only
/// ever REJECTS chains Scala would have accepted at this seam, and only when
/// the operator has pinned an anchor the proof contradicts — it can never make
/// this node accept something Scala rejects, so consensus compatibility is
/// unaffected.
///
/// Only the header at exactly `checkpoint.height` is constrained; a proof
/// whose sparse prefix skips that height passes this check (it neither
/// confirms nor contradicts the anchor — the snapshot-install anchor check
/// in `crate::snapshot_bootstrap::manifest` is what refuses to *trust*
/// state above an unconfirmed anchor).
pub fn check_proof_against_checkpoint(
    proof: &NipopowProof,
    checkpoint: Option<crate::header_proc::HeaderCheckpoint>,
) -> Result<(), crate::header_proc::HeaderProcessError> {
    let Some(ckpt) = checkpoint else {
        return Ok(());
    };
    let headers = proof
        .prefix
        .iter()
        .map(|p| &p.header)
        .chain(std::iter::once(&proof.suffix_head.header))
        .chain(proof.suffix_tail.iter());
    for header in headers {
        if header.height != ckpt.height {
            continue;
        }
        let (_bytes, id) = ergo_ser::header::serialize_header(header).map_err(|e| {
            crate::header_proc::HeaderProcessError::Deserialize(format!(
                "popow proof header at checkpoint height: {e:?}"
            ))
        })?;
        ckpt.check(header.height, id.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    use ergo_primitives::digest::ModifierId;
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::header::read_header;
    use ergo_ser::popow_header::PoPowHeader;
    use ergo_validation::popow::algos::{build_popow_header, pack_interlinks};

    // ----- helpers -----

    const GENESIS_HEX: &str = "010000000000000000000000000000000000000000000000000000000000000000766ab7a313cd2fb66d135b0be6662aa02dfa8e5b17342c05a04396268df0bfbb93fb06aa44413ff57ac878fda9377207d5db0e78833556b331b4d9727b3153ba18b7a08878f2a7ee4389c5a1cece1e2724abe8b8adc8916240dd1bcac069177303f1f6cee9ba2d0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8060117650100000003be7ad70c74f691345cbedba19f4844e7fc514e1188a7929f5ae261d5bb00bb6602da9385ac99014ddcffe88d2ac5f28ce817cd615f270a0a5eae58acfb9fd9f6a0000000030151dc631b7207d4420062aeb54e82b0cfb160ff6ace90ab7754f942c4c3266b";
    const HEIGHT_2_HEX: &str = "01b0244dfc267baca974a4caee06120321562784303a8a688976ae56170e4d175b828b0f6a0e6cb98ed4649c6e4cc00599ae78755324c79a8cec51e94ecca339d7a3a11a92de9c0ba1e95068f39bc1e08afa4ca23dff16de135fac64d0cf7dd1ab6291b70477f591ee8efb8a962d36ddbe3ac57591e39fe45ffb8c51c4939e41980387d9cfe9ba2d6b46bcba6f750f5be67d89679e921b78c277c5546a08cdb0955376fa0ea271e30601176502000000033c46c7fd7085638bf4bc902badb4e5a1942d3251d92d0eddd6fbe5d57e91553703df646d7f6138aede718a2a4f1a76d4125750e8ab496b7a8a25292d07e14cbadb0000000a03d0d0191b06164a2e86a170f0d8ac96cffa2e3312f2f5b0b1c3b1e082b9a0cd";

    fn header(s: &str) -> Header {
        let raw = hex::decode(s).unwrap();
        let mut r = VlqReader::new(&raw);
        read_header(&mut r).unwrap()
    }

    fn header_id_of(h: &Header) -> [u8; 32] {
        let (_bytes, id) = ergo_ser::header::serialize_header(h).unwrap();
        *id.as_bytes()
    }

    #[derive(serde::Deserialize)]
    struct HeaderRow {
        height: u32,
        bytes: String,
    }

    static MAINNET_HEADERS: OnceLock<Vec<Header>> = OnceLock::new();

    fn mainnet_headers() -> &'static [Header] {
        MAINNET_HEADERS.get_or_init(|| {
            let raw = include_str!("../../test-vectors/mainnet/headers_1_2000.json");
            let rows: Vec<HeaderRow> = serde_json::from_str(raw).unwrap();
            rows.into_iter()
                .enumerate()
                .map(|(index, row)| {
                    assert_eq!(row.height as usize, index + 1);
                    let bytes = hex::decode(row.bytes).unwrap();
                    read_header(&mut VlqReader::new(&bytes)).unwrap()
                })
                .collect()
        })
    }

    fn header_at(height: u32) -> &'static Header {
        &mainnet_headers()[(height - 1) as usize]
    }

    fn difficulty_popow_hdr(header: Header, interlink_header: Option<&Header>) -> PoPowHeader {
        if header.height == 1 {
            return build_popow_header(header, vec![], &[]).unwrap();
        }
        let interlink = interlink_header.expect("non-genesis PoPowHeader requires interlinks");
        let links = vec![ModifierId::from_bytes(header_id_of(interlink))];
        let fields = pack_interlinks(&links);
        build_popow_header(header, links, &fields).unwrap()
    }

    fn difficulty_proof() -> NipopowProof {
        let genesis = header_at(1);
        NipopowProof {
            m: P2P_NIPOPOW_PROOF_M as u32,
            k: P2P_NIPOPOW_PROOF_K as u32,
            prefix: vec![difficulty_popow_hdr(genesis.clone(), None)],
            suffix_head: difficulty_popow_hdr(header_at(2).clone(), Some(genesis)),
            suffix_tail: (3..=11).map(|height| header_at(height).clone()).collect(),
            continuous: true,
        }
    }

    fn boundary_proof() -> NipopowProof {
        proof_with_head(1152)
    }

    /// The proof of the real chain whose suffix starts at `head`, which is not
    /// the first block of an epoch.
    fn proof_with_head(head: u32) -> NipopowProof {
        let mut prefix_heights = vec![1];
        prefix_heights.extend((1..=(head - 1) / 128).map(|epoch| epoch * 128));
        prefix_heights.push(head - 1);
        let mut previous = None;
        let prefix = prefix_heights
            .into_iter()
            .map(|height| {
                let entry =
                    difficulty_popow_hdr(header_at(height).clone(), previous.map(header_at));
                previous = Some(height);
                entry
            })
            .collect();
        NipopowProof {
            m: P2P_NIPOPOW_PROOF_M as u32,
            k: P2P_NIPOPOW_PROOF_K as u32,
            prefix,
            suffix_head: difficulty_popow_hdr(header_at(head).clone(), Some(header_at(head - 1))),
            suffix_tail: (head + 1..=head + 9)
                .map(|height| header_at(height).clone())
                .collect(),
            continuous: true,
        }
    }

    fn popow_hdr(h: Header) -> PoPowHeader {
        if h.height == 1 {
            return PoPowHeader {
                header: h,
                interlinks: vec![],
                interlinks_proof: vec![0u8; 8],
            };
        }
        let links = vec![ModifierId::from_bytes(header_id_of(&header(GENESIS_HEX)))];
        let fields = pack_interlinks(&links);
        build_popow_header(h, links, &fields).unwrap()
    }

    fn valid_proof() -> NipopowProof {
        NipopowProof {
            m: P2P_NIPOPOW_PROOF_M as u32,
            k: 1,
            prefix: vec![popow_hdr(header(GENESIS_HEX))],
            suffix_head: popow_hdr(header(HEIGHT_2_HEX)),
            suffix_tail: vec![],
            continuous: true,
        }
    }

    fn peer(i: u8) -> PeerId {
        PeerId::from(std::net::SocketAddr::from(([127, 0, 0, i], 9030u16)))
    }

    fn fresh_bootstrap(quorum: u32) -> PopowBootstrap {
        let mut bootstrap = PopowBootstrap::new(quorum, None, DifficultyParams::mainnet());
        bootstrap.expected_k = 1;
        bootstrap
    }

    // ----- happy path -----

    #[test]
    fn real_mainnet_h1_through_h11_context_validates() {
        let proof = difficulty_proof();
        assert_eq!(proof.prefix[0].header.height, 1);
        assert_eq!(proof.suffix_head.header.height, 2);
        assert_eq!(proof.suffix_tail.last().unwrap().height, 11);
        assert!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()).is_ok()
        );
    }

    #[test]
    fn response_profile_accepts_continuous_h1_to_h2_fixture() {
        assert_eq!(
            validate_bootstrap_response_profile(&valid_proof(), P2P_NIPOPOW_PROOF_M as u32, 1),
            Ok(())
        );
    }

    #[test]
    fn response_profile_accepts_contiguous_suffix_heights() {
        let mut proof = valid_proof();
        proof.k = 2;
        let mut tail = header(HEIGHT_2_HEX);
        tail.height = 3;
        proof.suffix_tail.push(tail);
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 2),
            Ok(())
        );
    }

    #[test]
    fn production_defaults_use_p2p_popow_profile() {
        let b = PopowBootstrap::new(2, None, DifficultyParams::mainnet());
        assert_eq!(b.expected_m, P2P_NIPOPOW_PROOF_M as u32);
        assert_eq!(b.expected_k, P2P_NIPOPOW_PROOF_K as u32);
        assert_eq!(b.expected_m, 6);
        assert_eq!(b.expected_k, 10);
    }

    #[test]
    fn idle_state_on_construction() {
        let b = fresh_bootstrap(2);
        assert_eq!(b.state(), PopowBootstrapState::Idle);
        assert!(b.is_active(true));
        assert!(!b.is_active(false));
    }

    #[test]
    fn mark_requested_transitions_to_requesting() {
        let mut b = fresh_bootstrap(2);
        b.mark_requested(peer(1), Instant::now());
        assert_eq!(b.state(), PopowBootstrapState::Requesting);
    }

    #[test]
    fn pending_request_peers_retries_silent_peers_and_excludes_providers() {
        let mut b = fresh_bootstrap(2);
        b.mark_requested(peer(1), Instant::now());
        let pending = b.pending_request_peers(&[peer(1), peer(2)]);
        assert_eq!(pending, vec![peer(1), peer(2)]);
        b.on_proof_received(peer(1), valid_proof());
        assert_eq!(b.pending_request_peers(&[peer(1), peer(2)]), vec![peer(2)]);
    }

    #[test]
    fn quorum_reached_after_two_valid_proofs() {
        let mut b = fresh_bootstrap(2);
        b.mark_requested(peer(1), Instant::now());
        b.mark_requested(peer(2), Instant::now());
        let r1 = b.on_proof_received(peer(1), valid_proof());
        assert!(matches!(
            r1,
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
        ));
        // After 1 valid proof, quorum not yet met (need 2).
        assert!(!b.quorum_reached());
        let _ = b.on_proof_received(peer(2), valid_proof());
        // After 2 valid proofs, quorum reached AND state == BestSelected.
        assert!(b.quorum_reached());
        assert_eq!(b.state(), PopowBootstrapState::BestSelected);
        assert!(!b.best_chain().is_empty());
    }

    #[test]
    fn mark_applied_is_terminal() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        let _ = b.on_proof_received(peer(1), valid_proof());
        assert!(b.quorum_reached());
        b.mark_applied();
        assert_eq!(b.state(), PopowBootstrapState::Applied);
        // is_active is false even with history_is_empty=true.
        assert!(!b.is_active(true));
    }

    #[test]
    fn initially_silent_providers_can_complete_quorum_after_retry() {
        let mut b = fresh_bootstrap(2);
        let peers = [peer(1), peer(2)];
        let now = Instant::now();
        for p in peers {
            b.mark_requested(p, now);
        }
        assert_eq!(b.pending_request_peers(&peers), peers);
        for p in b.pending_request_peers(&peers) {
            b.mark_requested(p, now + std::time::Duration::from_secs(10));
            b.on_proof_received(p, valid_proof());
        }
        assert!(b.pending_request_peers(&peers).is_empty());
        assert!(b.quorum_reached());
        assert_eq!(b.state(), PopowBootstrapState::BestSelected);
    }

    #[test]
    fn proof_checkpoint_absent_accepts_proof() {
        assert!(check_proof_against_checkpoint(&valid_proof(), None).is_ok());
    }

    #[test]
    fn proof_checkpoint_matching_id_accepts_proof() {
        let proof = valid_proof();
        let ckpt = crate::header_proc::HeaderCheckpoint {
            height: 2,
            block_id: header_id_of(&proof.suffix_head.header),
        };
        assert!(check_proof_against_checkpoint(&proof, Some(ckpt)).is_ok());
    }

    #[test]
    fn proof_checkpoint_height_absent_from_proof_accepts_proof() {
        // A sparse prefix that skips the checkpoint height neither confirms
        // nor contradicts the anchor; refusing to *trust* state above an
        // unconfirmed anchor is the snapshot-install check's job.
        let proof = valid_proof();
        let ckpt = crate::header_proc::HeaderCheckpoint {
            height: 500_000,
            block_id: [0x7f; 32],
        };
        assert!(check_proof_against_checkpoint(&proof, Some(ckpt)).is_ok());
    }

    // A proof that wins best-proof selection but is later found unacceptable
    // (wrong header at the checkpoint height) must NOT make the reducer
    // terminal: that would let one forged proof disable NiPoPoW for the
    // whole run while reporting a bootstrap that never happened. These two
    // tests are the happy-path illustration that rejection is recoverable;
    // the adversarial angle (rejected peer can't just try again) lives in
    // error paths below.
    #[test]
    fn reject_best_proof_returns_provider_and_keeps_bootstrap_running() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        let _ = b.on_proof_received(peer(1), valid_proof());
        assert!(b.quorum_reached());

        let culprit = b.reject_best_proof();

        assert_eq!(culprit, Some(peer(1)), "the provider must be attributable");
        assert_eq!(b.state(), PopowBootstrapState::Requesting);
        assert!(b.is_active(true), "the bootstrap must still be active");
        assert!(b.best_proof().is_none(), "the bad proof must be dropped");
        assert_eq!(
            b.proofs_processed(),
            1,
            "honest proofs already counted toward quorum survive (Scala \
             NipopowVerifier.reset clears only bestProofOpt)",
        );
    }

    #[test]
    fn honest_proof_after_rejection_completes_bootstrap() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        let _ = b.on_proof_received(peer(1), valid_proof());
        let _ = b.reject_best_proof();

        b.mark_requested(peer(2), Instant::now());
        let r = b.on_proof_received(peer(2), valid_proof());
        assert!(
            matches!(
                r,
                PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
            ),
            "a fresh provider's proof re-selects after a rejection: {r:?}",
        );
        assert!(b.quorum_reached(), "bootstrap must still be able to finish");
        assert!(b.best_proof().is_some());
    }

    fn mainnet_proof() -> NipopowProof {
        let bytes = include_bytes!("../../test-vectors/mainnet/nipopow/proof_m6_k10.scala.bin");
        ergo_ser::popow_proof::deserialize_nipopow_proof(bytes).unwrap()
    }

    fn mainnet_bootstrap(quorum: u32) -> PopowBootstrap {
        let genesis = ergo_chain_spec::GenesisParams::mainnet().header_id;
        PopowBootstrap::new(quorum, genesis, DifficultyParams::mainnet())
            .with_proof_floor(PopowProofFloor::mainnet())
    }

    #[test]
    fn real_mainnet_proof_is_above_the_floor() {
        let mut b = mainnet_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        assert!(matches!(
            b.on_proof_received(peer(1), mainnet_proof()),
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
        ));
        assert!(b.quorum_reached());
    }

    #[test]
    fn floor_does_not_apply_to_another_genesis() {
        let floor = PopowProofFloor::mainnet();
        for genesis in [None, Some([7; 32])] {
            let b = PopowBootstrap::new(1, genesis, DifficultyParams::mainnet());
            assert_eq!(b.with_proof_floor(floor).floor, None);
        }
        assert_eq!(mainnet_bootstrap(1).floor, floor);
    }

    #[test]
    fn a_better_proof_replaces_the_selected_one_until_it_is_applied() {
        let mut b = PopowBootstrap::new(1, None, DifficultyParams::mainnet());
        b.mark_requested(peer(1), Instant::now());
        b.on_proof_received(peer(1), difficulty_proof());
        assert!(b.quorum_reached());
        b.mark_requested(peer(2), Instant::now());
        assert!(matches!(
            b.on_proof_received(peer(2), mainnet_proof()),
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
        ));
        assert_eq!(b.best_proof(), Some(&mainnet_proof()));
        b.mark_applied();
        assert_eq!(
            b.on_proof_received(peer(3), mainnet_proof()),
            PopowProofOutcome::Ignored
        );
    }

    /// Two nodes take their proofs within a few blocks of each other.
    #[test]
    fn proofs_taken_a_few_blocks_apart_count_together() {
        // The second pair has an epoch boundary between the two tips.
        for (older, newer) in [(1200, 1201), (1275, 1284), (1200, 1209)] {
            for order in [[older, newer], [newer, older]] {
                let mut b = fresh_bootstrap(2);
                b.mark_requested(peer(1), Instant::now());
                b.hold(peer(1), proof_with_head(order[0]));
                assert!(!b.quorum_reached());
                b.hold(peer(2), proof_with_head(order[1]));
                assert!(b.quorum_reached(), "{order:?}");
                assert!(b.best_proof() == Some(&proof_with_head(newer)), "{order:?}");
            }
        }
    }

    #[test]
    fn a_finished_bootstrap_keeps_no_proofs_and_a_running_one_a_bounded_number() {
        let mut b = mainnet_bootstrap(u32::MAX);
        b.mark_requested(peer(1), Instant::now());
        for _ in 0..MAX_HELD_PROOFS + 1 {
            b.hold(peer(1), difficulty_proof());
        }
        assert_eq!(b.held.len(), MAX_HELD_PROOFS);
        b.mark_abandoned("test".into());
        assert!(b.held.is_empty() && b.best_proof().is_none());
    }

    #[test]
    fn rejecting_the_selected_proof_leaves_the_others_counted() {
        let mut b = mainnet_bootstrap(2);
        b.mark_requested(peer(1), Instant::now());
        for i in 1..=3 {
            b.hold(peer(i), mainnet_proof());
        }
        assert_eq!(b.reject_best_proof(), Some(peer(1)));
        assert!(b.quorum_reached());
        assert_eq!(b.reject_best_proof(), Some(peer(2)));
        assert!(!b.quorum_reached());
    }

    // ----- error paths -----

    #[test]
    fn difficulty_error_first_response_rejected_with_reason() {
        let mut bootstrap = PopowBootstrap::new(1, None, DifficultyParams::mainnet());
        bootstrap.mark_requested(peer(1), Instant::now());
        let mut proof = difficulty_proof();
        proof.suffix_tail.last_mut().unwrap().n_bits ^= 1;
        let reason = PopowProofRejection::Difficulty(
            PopowBootstrapDifficultyError::ConsensusDifficultyMismatch { height: 11 },
        );
        assert_eq!(
            bootstrap.on_proof_received(peer(1), proof.clone()),
            PopowProofOutcome::Rejected(reason.clone()),
        );
        assert_eq!(
            reason.to_string(),
            "invalid bootstrap difficulty context: consensus difficulty mismatch at height 11"
        );
        assert_eq!(bootstrap.provider_count(), 1);
        assert_eq!(bootstrap.proofs_processed(), 0);
        assert!(bootstrap.best_proof().is_none());
        assert!(!bootstrap.quorum_reached());
        for retry in [proof, difficulty_proof()] {
            assert_eq!(
                bootstrap.on_proof_received(peer(1), retry),
                PopowProofOutcome::Duplicate
            );
        }
        bootstrap.mark_requested(peer(2), Instant::now());
        assert!(matches!(
            bootstrap.on_proof_received(peer(2), difficulty_proof()),
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
        ));
        assert!(bootstrap.quorum_reached());
    }

    #[test]
    fn mutated_suffix_nbits_rejects() {
        let mut proof = difficulty_proof();
        proof.suffix_tail.last_mut().unwrap().n_bits ^= 1;
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::ConsensusDifficultyMismatch { height: 11 })
        );
    }

    #[test]
    fn mutated_suffix_parent_rejects() {
        let mut proof = difficulty_proof();
        proof.suffix_tail.last_mut().unwrap().parent_id = ModifierId::from_bytes([0xee; 32]);
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::ParentIdMismatch { height: 11 })
        );
    }

    #[test]
    fn non_increasing_suffix_timestamp_rejects() {
        let mut proof = difficulty_proof();
        proof.suffix_tail.last_mut().unwrap().timestamp = header_at(10).timestamp;
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::NonIncreasingTimestamp { height: 11 })
        );
    }

    #[test]
    fn mutated_genesis_nbits_rejects() {
        let mut proof = difficulty_proof();
        proof.prefix[0].header.n_bits ^= 1;
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::InitialDifficultyMismatch { height: 1 })
        );
    }

    #[test]
    fn missing_required_boundary_context_fails_closed() {
        let mut proof = boundary_proof();
        assert!(validate_bootstrap_response_profile(&proof, 6, 10).is_ok());
        assert!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()).is_ok()
        );
        let index = proof
            .prefix
            .iter()
            .position(|entry| entry.header.height == 1024)
            .unwrap();
        proof.prefix.remove(index);
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::MissingContext { height: 1024 })
        );
    }

    #[test]
    fn duplicate_and_conflicting_proof_heights_reject() {
        let mut duplicate = difficulty_proof();
        duplicate
            .suffix_tail
            .push(duplicate.suffix_tail.last().unwrap().clone());
        assert_eq!(
            validate_bootstrap_difficulty_context(&duplicate, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::DuplicateProofHeight { height: 11 })
        );

        let mut conflicting = difficulty_proof();
        let mut header = conflicting.suffix_tail.last().unwrap().clone();
        header.n_bits ^= 1;
        conflicting.suffix_tail.push(header);
        assert_eq!(
            validate_bootstrap_difficulty_context(&conflicting, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::DuplicateProofHeight { height: 11 })
        );
    }

    #[test]
    fn bootstrap_abandoned_preserves_reason_and_stops_work() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        assert!(matches!(
            b.on_proof_received(peer(1), valid_proof()),
            PopowProofOutcome::Verified(_)
        ));
        b.mark_abandoned("store is not fresh".into());
        b.mark_requested(peer(2), Instant::now());
        assert_eq!(
            b.on_proof_received(peer(2), valid_proof()),
            PopowProofOutcome::Ignored
        );
        assert!(b.reject_best_proof().is_none());
        assert!(b.pending_request_peers(&[peer(2)]).is_empty());
        assert!(!b.is_active(true));
        assert!(!b.quorum_reached());
        assert_eq!(
            b.state(),
            PopowBootstrapState::Abandoned {
                reason: "store is not fresh".into()
            }
        );
    }

    #[test]
    fn proof_wrong_profile_rejected_and_provider_recorded() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        let mut proof = valid_proof();
        proof.m = 5;

        assert_eq!(
            b.on_proof_received(peer(1), proof),
            PopowProofOutcome::Rejected(PopowProofRejection::WrongM {
                expected: 6,
                actual: 5,
            })
        );
        assert_eq!(b.provider_count(), 1);
        assert_eq!(b.proofs_processed(), 0);
        assert!(b.best_proof().is_none());
        assert_eq!(b.state(), PopowBootstrapState::Requesting);
        assert!(!b.quorum_reached());

        // A rejection leaves other providers able to complete bootstrap.
        b.mark_requested(peer(2), Instant::now());
        assert!(matches!(
            b.on_proof_received(peer(2), valid_proof()),
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
        ));
        assert_eq!(b.provider_count(), 2);
        assert_eq!(b.proofs_processed(), 1);
        assert!(b.quorum_reached());
    }

    #[test]
    fn proof_rejected_provider_retries_are_duplicates() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        let mut proof = valid_proof();
        proof.m = 5;
        assert!(matches!(
            b.on_proof_received(peer(1), proof.clone()),
            PopowProofOutcome::Rejected(_)
        ));

        for retry in [proof, valid_proof()] {
            assert_eq!(
                b.on_proof_received(peer(1), retry),
                PopowProofOutcome::Duplicate
            );
            assert_eq!(b.provider_count(), 1);
            assert_eq!(b.proofs_processed(), 0);
            assert!(!b.quorum_reached());
        }
    }

    #[test]
    fn response_profile_suffix_height_overflow_returns_reason() {
        let mut proof = valid_proof();
        proof.k = 2;
        proof.suffix_head.header.height = u32::MAX;
        let mut tail = header(HEIGHT_2_HEX);
        tail.height = 0;
        proof.suffix_tail.push(tail);
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 2),
            Err(PopowProofRejection::NonContiguousSuffix {
                previous: u32::MAX,
                actual: 0,
            })
        );
    }

    #[test]
    fn response_profile_wrong_m_returns_reason() {
        let mut proof = valid_proof();
        proof.m = 5;
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 1),
            Err(PopowProofRejection::WrongM {
                expected: 6,
                actual: 5
            })
        );
    }

    #[test]
    fn response_profile_wrong_k_returns_reason() {
        let mut proof = valid_proof();
        proof.k = 2;
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 1),
            Err(PopowProofRejection::WrongK {
                expected: 1,
                actual: 2
            })
        );
    }

    #[test]
    fn response_profile_non_continuous_proof_returns_reason() {
        let mut proof = valid_proof();
        proof.continuous = false;
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 1),
            Err(PopowProofRejection::NonContinuous)
        );
    }

    #[test]
    fn response_profile_short_suffix_returns_reason() {
        let mut proof = valid_proof();
        proof.k = 2;
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 2),
            Err(PopowProofRejection::WrongSuffixLength {
                expected: 2,
                tail_len: 0
            })
        );
    }

    #[test]
    fn response_profile_oversized_suffix_returns_reason() {
        let mut proof = valid_proof();
        proof.suffix_tail.push(header(HEIGHT_2_HEX));
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 1),
            Err(PopowProofRejection::WrongSuffixLength {
                expected: 1,
                tail_len: 1
            })
        );
    }

    #[test]
    fn response_profile_suffix_height_gap_returns_reason() {
        let mut proof = valid_proof();
        proof.k = 2;
        let mut tail = header(HEIGHT_2_HEX);
        tail.height = 4;
        proof.suffix_tail.push(tail);
        assert_eq!(
            validate_bootstrap_response_profile(&proof, P2P_NIPOPOW_PROOF_M as u32, 2),
            Err(PopowProofRejection::NonContiguousSuffix {
                previous: 2,
                actual: 4
            })
        );
    }

    /// Scala parity (ErgoNodeViewSynchronizer.scala:1082-1093 + PopowProcessor
    /// .scala:141): a peer may contribute at most one proof to the verifier.
    /// A second proof from the same peer is dropped before the verifier and
    /// does not bump `proofs_processed`, so one peer can never reach quorum.
    #[test]
    fn second_proof_from_same_peer_is_dropped_and_does_not_count() {
        let mut b = fresh_bootstrap(2);
        b.mark_requested(peer(1), Instant::now());

        let r1 = b.on_proof_received(peer(1), valid_proof());
        assert!(matches!(
            r1,
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { .. })
        ));
        assert_eq!(b.proofs_processed(), 1);

        // Same peer again: dropped before the verifier, no penalty.
        let r2 = b.on_proof_received(peer(1), valid_proof());
        assert_eq!(
            r2,
            PopowProofOutcome::Duplicate,
            "duplicate peer proof must be dropped"
        );
        assert_eq!(
            b.proofs_processed(),
            1,
            "counter must not bump on a duplicate peer"
        );
        assert!(!b.quorum_reached(), "one peer can never reach quorum=2");
        assert_eq!(b.state(), PopowBootstrapState::Requesting);
    }

    /// Quorum counts DISTINCT peers: two proofs from one peer do not reach
    /// quorum=2; a second distinct peer does.
    #[test]
    fn quorum_requires_two_distinct_peers() {
        let mut b = fresh_bootstrap(2);
        b.mark_requested(peer(1), Instant::now());
        b.mark_requested(peer(2), Instant::now());

        let _ = b.on_proof_received(peer(1), valid_proof());
        let _ = b.on_proof_received(peer(1), valid_proof()); // dup → dropped
        assert!(
            !b.quorum_reached(),
            "two proofs from one peer must not reach quorum"
        );

        let r = b.on_proof_received(peer(2), valid_proof());
        assert!(matches!(
            r,
            PopowProofOutcome::Verified(
                NipopowVerificationResult::BetterChain { .. }
                    | NipopowVerificationResult::NoBetterChain { .. }
            )
        ));
        assert!(b.quorum_reached(), "second distinct peer reaches quorum");
    }

    #[test]
    fn a_request_ends_with_the_connection() {
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        b.peer_disconnected(&peer(1));
        assert_eq!(
            b.on_proof_received(peer(1), valid_proof()),
            PopowProofOutcome::Unrequested
        );
        assert_eq!(b.pending_request_peers(&[peer(1)]), [peer(1)]);
    }

    #[test]
    fn rejected_provider_cannot_resupply_a_proof() {
        // The offending peer stays in `seen_providers`, so it gets exactly
        // one shot at this bootstrap.
        let mut b = fresh_bootstrap(1);
        b.mark_requested(peer(1), Instant::now());
        let _ = b.on_proof_received(peer(1), valid_proof());
        let _ = b.reject_best_proof();
        assert!(
            matches!(
                b.on_proof_received(peer(1), valid_proof()),
                PopowProofOutcome::Duplicate
            ),
            "a rejected provider must not get a second proof counted",
        );
    }

    #[test]
    fn proof_checkpoint_wrong_id_at_checkpoint_height_rejects_proof() {
        let proof = valid_proof();
        let ckpt = crate::header_proc::HeaderCheckpoint {
            height: 2,
            block_id: [0x7f; 32],
        };
        let err = check_proof_against_checkpoint(&proof, Some(ckpt))
            .expect_err("proof header at the checkpoint height with a wrong id must be refused");
        assert!(
            matches!(
                err,
                crate::header_proc::HeaderProcessError::CheckpointMismatch { height: 2, .. }
            ),
            "expected CheckpointMismatch at height 2, got {err:?}"
        );
    }

    #[test]
    fn proof_checkpoint_checks_prefix_headers_too() {
        // The anchor must cover the sparse prefix, not just the suffix:
        // genesis sits in `prefix` at height 1.
        let proof = valid_proof();
        let ckpt = crate::header_proc::HeaderCheckpoint {
            height: 1,
            block_id: [0x7f; 32],
        };
        let err = check_proof_against_checkpoint(&proof, Some(ckpt))
            .expect_err("prefix header at the checkpoint height must be checked");
        assert!(
            matches!(
                err,
                crate::header_proc::HeaderProcessError::CheckpointMismatch { height: 1, .. }
            ),
            "expected CheckpointMismatch at height 1, got {err:?}"
        );
    }
    // ----- oracle parity -----

    #[test]
    fn committed_scala_mainnet_proof_context_validates() {
        let bytes = include_bytes!("../../test-vectors/mainnet/nipopow/proof_m6_k10.scala.bin");
        let proof = ergo_ser::popow_proof::deserialize_nipopow_proof(bytes).unwrap();
        assert!(validate_bootstrap_response_profile(&proof, 6, 10).is_ok());
        assert!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()).is_ok()
        );
    }

    #[test]
    fn scala_proof_without_suffix_head_parent_accepted() {
        let bytes = include_bytes!("../../test-vectors/mainnet/nipopow/proof_m6_k10.scala.bin");
        let mut proof = ergo_ser::popow_proof::deserialize_nipopow_proof(bytes).unwrap();
        let parent_height = proof.suffix_head.header.height - 1;
        // Fixture H=1821890: H-1 is not a recalculation height. Scala permits
        // the remaining interlink connection (NipopowProof.scala:128-145).
        assert_eq!(parent_height, 1_821_889);
        let before = proof.prefix.len();
        proof
            .prefix
            .retain(|entry| entry.header.height != parent_height);
        assert_eq!(proof.prefix.len(), before - 1);
        let params = DifficultyParams::mainnet();
        assert!(proof.has_valid_difficulty_headers(&params));
        assert!(proof.has_valid_connections(&params));
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &params),
            Ok(())
        );
        let mut bootstrap = PopowBootstrap::new(1, None, params);
        bootstrap.mark_requested(peer(1), Instant::now());
        assert!(matches!(
            bootstrap.on_proof_received(peer(1), proof),
            PopowProofOutcome::Verified(NipopowVerificationResult::BetterChain { total_proofs: 1 })
        ));
        assert!(bootstrap.quorum_reached());
    }

    #[test]
    fn difficulty_context_non_boundary_missing_recalculation_height_rejected() {
        let mut proof = boundary_proof();
        // Move the head off the epoch boundary. Scala still requires 1024
        // for the *next* recalculation (NipopowProof.scala:89-100).
        proof.suffix_head.header = header_at(1153).clone();
        proof.suffix_tail = (1154..=1162)
            .map(|height| header_at(height).clone())
            .collect();
        proof.prefix.push(difficulty_popow_hdr(
            header_at(1152).clone(),
            Some(header_at(1151)),
        ));
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Ok(())
        );
        proof.prefix.retain(|entry| entry.header.height != 128);
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Ok(())
        );
        proof.prefix.retain(|entry| entry.header.height != 1024);
        assert_eq!(
            validate_bootstrap_difficulty_context(&proof, &DifficultyParams::mainnet()),
            Err(PopowBootstrapDifficultyError::MissingContext { height: 1024 })
        );
    }
}
