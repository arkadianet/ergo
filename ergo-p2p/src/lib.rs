//! Ergo P2P protocol stack for the Rust node.
//!
//! Sits on top of [`ergo_primitives`] (Blake2b digests, VLQ codecs)
//! and [`ergo_ser`] (header / modifier wire types). Provides the
//! framed-message TCP connection pipeline, handshake, peer manager,
//! address book, and modifier-delivery bookkeeping that the sync
//! coordinator (`ergo-sync`) drives.
//!
//! Module map:
//!
//! * [`framing`] — wire-frame codec: `magic[4] || code[1] ||
//!   length[4 BE i32]` plus optional `checksum[4] || payload`.
//! * [`block_compression`] — negotiated Zstd envelopes for bulk section replies.
//! * [`extensions`] — negotiated section requests, declines, history hints, header pages and proofs.
//! * [`connection`] — async TCP `Connection` wrapper that buffers
//!   reads, drains complete frames, and rejects oversized payloads.
//!   Its read splits into a header phase and a body phase so a caller
//!   can budget a frame's declared size before the body is read.
//! * [`handshake`] — version exchange + features negotiation; the
//!   gate before a peer is promoted to [`peer::PeerInfo`].
//! * [`message`] — typed P2P message enum and parser/serializer
//!   matching Scala's `MessageSpec` registrations.
//! * [`peer`] — per-peer state machine (handshaking → handshaked →
//!   active → terminating).
//! * [`peer_manager`] — connection lifecycle: dial / accept,
//!   bucketed peer slots, eviction policy, address-book updates.
//! * [`address_book`] — redb-persisted peer-address store with
//!   bucket assignment, last-seen / failure tracking, and a
//!   re-discovery tax to slow churn.
//! * [`partition`] — throughput-aware partition layer that splits
//!   peers into front (delivering) and back (idle) groups.
//! * [`throttle`] — per-peer inbound rate limiting plus aggregate outbound
//!   modifier serve budgets.
//! * [`assembly`] — block-section reassembly: walks header →
//!   transactions / extension / AD-proofs and computes section ids.
//! * [`delivery`] — outstanding-modifier tracker: per-peer pending
//!   set + per-modifier expectation.
//! * [`sync`] — per-peer sync state used by the sync coordinator
//!   to plan inv / request batches.
//! * [`types`] — shared protocol types (`ModifierTypeId`, `InvData`,
//!   `ModifiersData`, `SnapshotsInfo`, `NipopowProofData`).

pub mod address_book;
pub mod assembly;
pub mod block_compression;
pub mod connection;
pub mod delivery;
pub mod extensions;
pub mod framing;
pub mod handshake;
pub mod message;
pub mod partition;
pub mod peer;
pub mod peer_manager;
pub mod sync;
pub mod throttle;
pub mod types;

/// Provisional shared byte for the extension offer and envelope. The
/// PeerFeature and MessageCode registries are separate, so the assignment
/// needs coordination in both before it can be treated as permanent.
pub const P2P_EXTENSION_ID: u8 = 120;

#[test]
fn extension_id_is_free_in_both_standard_registries() {
    use handshake::*;
    use message::*;
    let features = [
        FEATURE_LOCAL_ADDRESS,
        FEATURE_SESSION_ID,
        FEATURE_REST_API_URL,
        FEATURE_MODE,
    ];
    let messages = [
        CODE_GET_PEERS,
        CODE_PEERS,
        CODE_REQUEST_MODIFIER,
        CODE_MODIFIER,
        CODE_INV,
        CODE_SYNC_INFO,
        CODE_HANDSHAKE,
        CODE_GET_SNAPSHOTS_INFO,
        CODE_SNAPSHOTS_INFO,
        CODE_GET_MANIFEST,
        CODE_MANIFEST,
        CODE_GET_UTXO_CHUNK,
        CODE_UTXO_CHUNK,
        CODE_GET_NIPOPOW_PROOF,
        CODE_NIPOPOW_PROOF,
    ];
    assert!(!features.contains(&FEATURE_P2P_EXTENSIONS));
    assert!(!messages.contains(&CODE_P2P_EXTENSION));
}
