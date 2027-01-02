use super::*;
use ergo_p2p::delivery::ModifierStatus;
use ergo_p2p::message::{self, SyncInfo};
use ergo_p2p::peer::SyncVersion;
use ergo_p2p::types::{InvData, ModifierTypeId};
use ergo_primitives::digest::blake2b256;
use ergo_ser::modifier_id::ExpectedSections;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

// ----- helpers -----

fn peer(port: u16) -> PeerId {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port)
}

fn mk(v: u8) -> [u8; 32] {
    [v; 32]
}

fn header_id(bytes: &[u8]) -> [u8; 32] {
    *blake2b256(bytes).as_bytes()
}

/// Mock chain view for testing.
struct MockChain {
    best_header_id: [u8; 32],
    best_header_height: u32,
    best_full_block_height: u32,
    known_headers: std::collections::HashSet<[u8; 32]>,
    best_chain_ids: std::collections::HashSet<[u8; 32]>,
    height_to_id: std::collections::HashMap<u32, [u8; 32]>,
    id_to_height: std::collections::HashMap<[u8; 32], u32>,
    best_header_score: Vec<u8>,
    id_to_score: std::collections::HashMap<[u8; 32], Vec<u8>>,
    recent_ids: Vec<[u8; 32]>,
    /// Section id → block height, for sections of headers the chain holds.
    section_heights: std::collections::HashMap<[u8; 32], u32>,
    through: Option<u32>,
}

impl MockChain {
    fn new(header_height: u32, full_block_height: u32) -> Self {
        Self {
            best_header_id: [0u8; 32],
            best_header_height: header_height,
            best_full_block_height: full_block_height,
            known_headers: std::collections::HashSet::new(),
            best_chain_ids: std::collections::HashSet::new(),
            height_to_id: std::collections::HashMap::new(),
            id_to_height: std::collections::HashMap::new(),
            best_header_score: vec![1],
            id_to_score: std::collections::HashMap::new(),
            recent_ids: Vec::new(),
            section_heights: std::collections::HashMap::new(),
            through: None,
        }
    }

    /// Helper for tests building a chain: registers `id` at `height`
    /// in both height→id and id→height indexes plus marks it on the
    /// best chain.
    fn add_best_chain_header(&mut self, height: u32, id: [u8; 32]) {
        self.height_to_id.insert(height, id);
        self.id_to_height.insert(id, height);
        self.best_chain_ids.insert(id);
        self.known_headers.insert(id);
    }
}

impl ChainView for MockChain {
    fn section_download_limit(&self) -> u32 {
        self.through.unwrap_or(u32::MAX)
    }
    fn get_section_height(&self, modifier_id: &[u8; 32]) -> Option<u32> {
        self.section_heights.get(modifier_id).copied()
    }
    fn best_header_id(&self) -> [u8; 32] {
        self.best_header_id
    }
    fn best_header_height(&self) -> u32 {
        self.best_header_height
    }
    fn best_full_block_height(&self) -> u32 {
        self.best_full_block_height
    }
    fn is_on_best_chain(&self, id: &[u8; 32]) -> bool {
        self.best_chain_ids.contains(id)
    }
    fn has_header(&self, id: &[u8; 32]) -> bool {
        self.known_headers.contains(id)
    }
    fn has_block_section(&self, _id: &[u8; 32]) -> bool {
        false
    }
    fn is_invalid(&self, _id: &[u8; 32]) -> bool {
        false
    }
    fn recent_header_ids(&self, count: usize) -> Vec<[u8; 32]> {
        self.recent_ids.iter().take(count).copied().collect()
    }
    fn recent_header_bytes(&self, _count: usize) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn header_id_at_height(&self, h: u32) -> ergo_state::chain::HeightLookup {
        match self.height_to_id.get(&h).copied() {
            Some(id) => ergo_state::chain::HeightLookup::Dense(id),
            None => ergo_state::chain::HeightLookup::AboveTip,
        }
    }
    fn header_height_for(&self, id: &[u8; 32]) -> Option<u32> {
        self.id_to_height.get(id).copied()
    }
    fn best_header_score(&self) -> Vec<u8> {
        self.best_header_score.clone()
    }
    fn header_score_for(&self, id: &[u8; 32]) -> Option<Vec<u8>> {
        self.id_to_score.get(id).cloned()
    }
}

/// Make a block pending whose transactions section has the id `section`.
fn register_block_with_section(coord: &mut SyncCoordinator, height: u32, section: [u8; 32]) {
    let header_id = mk(0xEE);
    let mut expected = ExpectedSections::from_header(&header_id, &mk(0xE1), &mk(0xE2), &mk(0xE3));
    expected.transactions_id = section;
    coord
        .sync_state_mut()
        .add_fork_pending_block(height, header_id);
    coord.assembly_mut().register_header(expected, false);
}

// ----- happy path / scenario tests -----

#[test]
fn on_inv_requests_unknown_modifiers() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1), mk(2), mk(3)],
    };

    let actions = coord.on_inv(p, &inv, &chain, now);
    // Should produce a SendToPeer with RequestModifier
    assert!(actions.iter().any(
        |a| matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)
    ));
}

#[test]
fn on_inv_skips_known_headers() {
    let mut coord = SyncCoordinator::new(0);
    let mut chain = MockChain::new(10, 10);
    chain.known_headers.insert(mk(1));
    chain.known_headers.insert(mk(2));
    let now = Instant::now();
    let p = peer(9030);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1), mk(2)],
    };

    let actions = coord.on_inv(p, &inv, &chain, now);
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::SendToPeer { .. })));
}

#[test]
fn on_inv_section_uses_has_block_section_not_has_header() {
    // Section Inv should use has_block_section, not has_header.
    // mk(1) is known as a header but NOT as a block section — it should
    // still be requested when advertised as a section type.
    let mut coord = SyncCoordinator::new(0);
    let mut chain = MockChain::new(10, 10);
    chain.known_headers.insert(mk(1)); // known as header
                                       // has_block_section returns false for everything in MockChain
    register_block_with_section(&mut coord, 5, mk(1));
    let now = Instant::now();
    let p = peer(9030);

    let inv = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![mk(1)], // known as header but NOT as section
    };

    let actions = coord.on_inv(p, &inv, &chain, now);
    // Section filtering uses has_block_section (returns false) not has_header,
    // so mk(1) should be requested despite being a known header.
    assert!(actions.iter().any(|a| matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)),
            "section Inv should request mk(1) because has_block_section is false");
}

#[test]
fn announced_ad_proofs_are_fetched_unless_the_node_keeps_none() {
    for (ignores, requires, kind, fetched) in [
        (false, false, ModifierTypeId::ADProofs, true),
        (true, false, ModifierTypeId::ADProofs, false),
        (true, true, ModifierTypeId::ADProofs, true),
        (true, false, ModifierTypeId::Extension, true),
    ] {
        let mut coord = SyncCoordinator::new(0);
        coord.set_ignores_ad_proofs(ignores);
        coord.set_requires_proofs(requires);
        let chain = MockChain::new(10, 10);
        // Only the sections of a wanted block are fetched: make it pending.
        let header_id = mk(0xEE);
        let expected = ExpectedSections::from_header(&header_id, &mk(0xE1), &mk(0xE2), &mk(0xE3));
        let section = match kind {
            ModifierTypeId::ADProofs => expected.ad_proofs_id,
            _ => expected.extension_id,
        };
        coord.sync_state_mut().add_fork_pending_block(5, header_id);
        coord.assembly_mut().register_header(expected, requires);
        let inv = InvData {
            type_id: kind.as_byte(),
            ids: vec![section],
        };
        let actions = coord.on_inv(peer(9030), &inv, &chain, Instant::now());
        assert_eq!(
            !actions.is_empty(),
            fetched,
            "ignores={ignores} requires={requires} {kind:?}"
        );
    }
}

#[test]
fn on_modifier_received_rejects_spam() {
    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);

    // Receive an unrequested modifier
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        mk(99),
        vec![1, 2, 3],
        Instant::now(),
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Penalize {
            penalty: Penalty::Spam,
            ..
        }
    )));
}

#[test]
fn on_modifier_received_accepts_requested() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    // First request via Inv
    let (header_bytes, _) = parseable_header_at(100, 0x44);
    let header_id = header_id(&header_bytes);
    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![header_id],
    };
    coord.on_inv(p, &inv, &chain, now);

    // Now deliver it
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        header_id,
        header_bytes,
        now,
    );
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::ValidateHeader { .. })));
    assert!(!actions.iter().any(|a| matches!(a, Action::Penalize { .. })));
}

#[test]
fn on_modifier_received_accepts_normalized_header_identity() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);
    let (mut bytes, canonical_id) = parseable_header_at(100, 0x44);
    bytes.extend_from_slice(&[0xaa, 0xbb]);
    assert_ne!(header_id(&bytes), canonical_id);
    coord.on_inv(
        p,
        &InvData {
            type_id: ModifierTypeId::Header.as_byte(),
            ids: vec![canonical_id],
        },
        &chain,
        now,
    );
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        canonical_id,
        bytes,
        now,
    );
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::ValidateHeader { .. })));
    assert!(!actions.iter().any(|a| matches!(a, Action::Penalize { .. })));
}

#[test]
fn on_modifier_received_rejects_header_id_mismatch_without_ack() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);
    let claimed_id = mk(1);
    let bytes = vec![10, 20, 30];
    assert_ne!(claimed_id, header_id(&bytes));

    coord.on_inv(
        p,
        &InvData {
            type_id: ModifierTypeId::Header.as_byte(),
            ids: vec![claimed_id],
        },
        &chain,
        now,
    );
    let actions =
        coord.on_modifier_received(p, ModifierTypeId::Header.as_byte(), claimed_id, bytes, now);

    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Penalize {
            penalty: Penalty::Misbehavior,
            ..
        }
    )));
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::ValidateHeader { .. })));
    assert_eq!(
        coord.delivery().status(101, &claimed_id),
        ModifierStatus::Requested
    );
}

#[test]
fn on_modifier_received_rejects_wire_type_mismatch() {
    // Request a modifier AS a BlockTransactions section, then have the peer
    // deliver that id claiming it's a Header. The wire type must be validated
    // against the requested type: penalize misbehavior, do NOT route, and keep
    // the request outstanding (no mark_received) so a retry can still land.
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(101, 100);
    register_block_with_section(&mut coord, 101, mk(7));
    let now = Instant::now();
    let p = peer(9030);

    let inv = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![mk(7)],
    };
    coord.on_inv(p, &inv, &chain, now);

    // Deliver the same id but claim it's a Header (mismatched type).
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        mk(7),
        vec![1, 2, 3],
        now,
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::Penalize {
                penalty: Penalty::Misbehavior,
                ..
            }
        )),
        "wire/requested type mismatch must penalize misbehavior",
    );
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::ValidateHeader { .. } | Action::PersistSection { .. }
        )),
        "a mismatched delivery must not be routed",
    );

    // Request preserved (not mark_received): a correctly-typed delivery of the
    // same id from the same peer is still accepted, not treated as spam.
    let ok = coord.on_modifier_received(
        p,
        ModifierTypeId::BlockTransactions.as_byte(),
        mk(7),
        vec![1, 2, 3],
        Instant::now(),
    );
    assert!(
        !ok.iter().any(|a| matches!(
            a,
            Action::Penalize {
                penalty: Penalty::Spam,
                ..
            }
        )),
        "outstanding request survived the mismatch, so the correct-type delivery is accepted",
    );
}

#[test]
fn block_section_accept_records_delivery_success_outcome() {
    // An accepted block-BODY section emits a success outcome for the
    // delivering peer so the peer manager can clear its download streak.
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(101, 100);
    let now = Instant::now();
    let p = peer(9030);

    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let tx_id = expected.transactions_id;
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    let inv = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![tx_id],
    };
    coord.on_inv(p, &inv, &chain, now);
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::BlockTransactions.as_byte(),
        tx_id,
        vec![1],
        now,
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::NoteDeliveryOutcome { peer, succeeded: true } if *peer == p
        )),
        "accepted block section must emit a success outcome for the delivering peer"
    );
}

#[test]
fn header_accept_does_not_record_delivery_outcome() {
    // Body-only scoping: an accepted HEADER must NOT reset the streak, or a
    // body-stalling peer could dodge degradation by riding the header flow.
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    let header_bytes = vec![10, 20, 30];
    let header_id = header_id(&header_bytes);
    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![header_id],
    };
    coord.on_inv(p, &inv, &chain, now);
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        header_id,
        header_bytes,
        now,
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::NoteDeliveryOutcome { .. })),
        "header delivery must not emit a delivery outcome (body-only streak)"
    );
}

#[test]
fn mislabeled_header_delivery_does_not_reset_streak() {
    // A peer can't dodge body-download deprioritization by delivering a
    // HEADER while claiming a body-section wire type: the reset is classified
    // by the REQUESTED type (Header), so no success outcome is emitted.
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    // We requested mk(1) as a Header.
    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1)],
    };
    coord.on_inv(p, &inv, &chain, now);

    // Peer delivers it but lies about the type (claims BlockTransactions).
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::BlockTransactions.as_byte(),
        mk(1),
        vec![10, 20, 30],
        now,
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::NoteDeliveryOutcome { .. })),
        "a header delivery mislabeled as a section must not reset the body streak"
    );
}

#[test]
fn on_header_validated_requests_sections_with_correct_types() {
    let mut coord = SyncCoordinator::new(100);
    let now = Instant::now();
    let p = peer(9030);

    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));

    // Use a recent timestamp so headers_chain_synced triggers
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let actions = coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);
    // Should produce TWO separate RequestModifier messages: one for
    // BlockTransactions (102) and one for Extension (108).
    let requests: Vec<_> = actions.iter()
            .filter(|a| matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER))
            .collect();
    assert_eq!(
        requests.len(),
        2,
        "expected separate requests for tx and extension sections"
    );
}

#[test]
fn on_header_validated_requests_ad_proofs_in_digest_mode() {
    // Digest-verifier (Mode 5): the ADProofs section (104) is requested
    // alongside BlockTransactions (102) and Extension (108).
    let mut coord = SyncCoordinator::new(100);
    coord.set_requires_proofs(true);
    let now = Instant::now();
    let p = peer(9030);
    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let actions = coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);
    let mut types = request_modifier_codes_in_order(&actions);
    types.sort_unstable();
    assert_eq!(
        types,
        vec![102, 104, 108],
        "digest mode must request all three sections including ADProofs (104)"
    );
}

#[test]
fn mode_6_headers_only_emits_no_section_requests() {
    // Mode 6 sync path: on_header_validated must update sync_state
    // (best-known-header advances, headers-chain-synced is
    // checked) but emit NO RequestModifier actions and register
    // NO pending blocks. Mirrors Scala `ToDownloadProcessor`
    // returning Nil when `!nodeSettings.verifyTransactions`.
    let mut coord = SyncCoordinator::new_with_window_and_mode(
        100,
        ergo_p2p::sync::DOWNLOAD_WINDOW,
        true, // headers_only = Mode 6
    );
    assert!(coord.is_headers_only());
    let now = Instant::now();
    let p = peer(9030);
    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));

    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let actions = coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    // No RequestModifier actions emitted.
    let requests: Vec<_> = actions
            .iter()
            .filter(|a| {
                matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)
            })
            .collect();
    assert_eq!(
        requests.len(),
        0,
        "Mode 6 must not request block sections; got: {:?}",
        actions,
    );

    // No pending blocks registered.
    assert_eq!(
        coord.sync_state().pending_count(),
        0,
        "Mode 6 must not register pending blocks",
    );
}

#[test]
fn mode_6_on_inv_drops_section_invs_accepts_header_invs() {
    // Mode 6 perimeter: section Invs (BlockTransactions, ADProofs,
    // Extension) must be silently dropped. Header Invs must still
    // pass through and produce a RequestModifier so the header
    // chain keeps advancing.
    let mut coord =
        SyncCoordinator::new_with_window_and_mode(100, ergo_p2p::sync::DOWNLOAD_WINDOW, true);
    let chain = MockChain::new(100, 100);
    let now = Instant::now();
    let p = peer(9030);

    // BlockTransactions Inv — dropped.
    let section_inv = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![mk(1), mk(2)],
    };
    let actions = coord.on_inv(p, &section_inv, &chain, now);
    assert!(
        actions.is_empty(),
        "Mode 6 must drop BlockTransactions Invs, got {actions:?}",
    );

    // Extension Inv — dropped.
    let ext_inv = InvData {
        type_id: ModifierTypeId::Extension.as_byte(),
        ids: vec![mk(3)],
    };
    let actions = coord.on_inv(p, &ext_inv, &chain, now);
    assert!(
        actions.is_empty(),
        "Mode 6 must drop Extension Invs, got {actions:?}",
    );

    // Header Inv — still requests unknown ids.
    let header_inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(4), mk(5)],
    };
    let actions = coord.on_inv(p, &header_inv, &chain, now);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::SendToPeer { code, .. }
                if *code == message::CODE_REQUEST_MODIFIER
        )),
        "Mode 6 must keep requesting unknown headers, got {actions:?}",
    );
}

#[test]
fn mode_6_on_modifier_received_drops_section_payloads() {
    // Defense-in-depth at the modifier handoff: even if a section
    // payload reaches `on_modifier_received` (peer push, race with
    // an in-flight request from before the mode flipped), no
    // `PersistSection` or `AssembleBlock` action is emitted. The
    // section never enters the store; the executor never sees it.
    let mut coord =
        SyncCoordinator::new_with_window_and_mode(100, ergo_p2p::sync::DOWNLOAD_WINDOW, true);
    let p = peer(9030);

    // The delivery tracker rejects unrequested IDs as spam — but
    // even if it didn't, the headers_only short-circuit in the
    // section branch must run BEFORE persistence. To make the test
    // robust against the delivery reject path, register the
    // request first so delivery.on_received returns Accept.
    let section_inv = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![mk(1)],
    };
    // Force the delivery state into "Requested" by going through
    // `delivery.request` directly; bypasses on_inv's short-circuit
    // to set up the pre-condition we want to test.
    coord
        .delivery
        .request(p, section_inv.type_id, &[mk(1)], Instant::now());

    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::BlockTransactions.as_byte(),
        mk(1),
        vec![0xAA; 32],
        Instant::now(),
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::PersistSection { .. })),
        "Mode 6 must not emit PersistSection, got {actions:?}",
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::AssembleBlock { .. })),
        "Mode 6 must not emit AssembleBlock, got {actions:?}",
    );
}

#[test]
fn section_arrival_triggers_assembly() {
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(101, 100);
    let now = Instant::now();
    let p = peer(9030);

    // Validate header first
    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let tx_id = expected.transactions_id;
    let ext_id = expected.extension_id;
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    // Deliver transactions section (need to request it first via on_inv)
    let inv_tx = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![tx_id],
    };
    coord.on_inv(p, &inv_tx, &chain, now);
    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::BlockTransactions.as_byte(),
        tx_id,
        vec![1],
        now,
    );
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::AssembleBlock { .. })));

    // Deliver extension section
    let inv_ext = InvData {
        type_id: ModifierTypeId::Extension.as_byte(),
        ids: vec![ext_id],
    };
    coord.on_inv(p, &inv_ext, &chain, now);
    let actions =
        coord.on_modifier_received(p, ModifierTypeId::Extension.as_byte(), ext_id, vec![2], now);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::AssembleBlock { header_id } if *header_id == mk(1))),
        "expected AssembleBlock after both sections arrived"
    );
}

#[test]
fn on_block_applied_updates_state() {
    let mut coord = SyncCoordinator::new(100);
    coord.on_block_applied(mk(1), 101);
    assert_eq!(coord.sync_state().best_full_block_height(), 101);
}

#[test]
fn timeout_produces_penalty() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1)],
    };
    coord.on_inv(p, &inv, &chain, now);

    // Advance past timeout — no alternative peer available
    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[]);
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Penalize {
            penalty: Penalty::NonDelivery,
            ..
        }
    )));
}

/// The requests for headers among `actions`: whom and which.
fn header_requests(actions: &[Action]) -> Vec<(PeerId, Vec<[u8; 32]>)> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::SendToPeer {
                peer,
                code: message::CODE_REQUEST_MODIFIER,
                payload,
            } => {
                let request = message::deserialize_inv(payload).unwrap();
                assert_eq!(request.type_id, ModifierTypeId::Header.as_byte());
                Some((*peer, request.ids))
            }
            _ => None,
        })
        .collect()
}

/// A peer can announce the block it mined a moment before it can serve it.
#[test]
fn an_announced_header_is_asked_for_again() {
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let (miner, other) = (peer(9030), peer(9031));
    let announce = |coord: &mut SyncCoordinator, ids: Vec<[u8; 32]>| {
        let type_id = ModifierTypeId::Header.as_byte();
        coord.on_inv(miner, &InvData { type_id, ids }, &chain, now)
    };
    let at = |millis| now + Duration::from_millis(millis);

    for peers in [vec![miner], vec![miner, other]] {
        let mut coord = SyncCoordinator::new(100);
        announce(&mut coord, vec![mk(1)]);
        let asked = vec![(miner, vec![mk(1)])];
        assert!(header_requests(&coord.check_timeouts(at(400), &peers)).is_empty());
        let actions = coord.check_timeouts(at(600), &peers);
        assert_eq!(header_requests(&actions), asked);
        assert_eq!(actions.len(), 1, "no penalty yet: {actions:?}");
        assert!(coord.check_timeouts(at(2_900), &peers).is_empty());
        // Overdue: another peer is asked, or without one the same.
        let next = *peers.last().unwrap();
        assert_eq!(
            header_requests(&coord.check_timeouts(at(3_100), &peers)),
            [(next, vec![mk(1)])]
        );
        // Its late answer is still one we asked for.
        let header = ModifierTypeId::Header.as_byte();
        assert!(coord.delivery.owes(header, &mk(1), &miner));
    }

    // A download of headers is left to its timeout.
    let mut coord = SyncCoordinator::new(100);
    announce(&mut coord, (1..=5).map(mk).collect());
    assert!(coord.check_timeouts(at(1_000), &[miner]).is_empty());
}

#[test]
fn block_section_timeout_records_delivery_failure_outcome() {
    // Alongside the NonDelivery penalty, a block-BODY section timeout emits a
    // failure outcome for the failed peer so the peer manager can grow its
    // download-failure streak (the signal the decaying score can't provide).
    let mut coord = SyncCoordinator::new(100);
    let now = Instant::now();
    let p = peer(9030);

    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // Registers the header and requests its body sections from p.
    coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[]);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::NoteDeliveryOutcome { peer, succeeded: false } if *peer == p
        )),
        "a block-section timeout must emit a failure outcome for the failed peer"
    );
}

#[test]
fn header_timeout_records_no_delivery_outcome() {
    // Body-only scoping: a HEADER request timeout still penalizes (NonDelivery)
    // but must NOT emit a delivery-streak outcome — only body sections count.
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1)],
    };
    coord.on_inv(p, &inv, &chain, now);

    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[]);
    assert!(
        actions.iter().any(|a| matches!(a, Action::Penalize { .. })),
        "header timeout should still penalize"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::NoteDeliveryOutcome { .. })),
        "header timeout must not emit a delivery-streak outcome (body-only)"
    );
}

#[test]
fn timeout_reassigns_to_different_peer() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p1 = peer(9030);
    let p2 = peer(9031);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1)],
    };
    coord.on_inv(p1, &inv, &chain, now);

    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[p2]);
    // Should have penalty + re-request to p2
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::Penalize { peer, .. } if *peer == p1)));
    assert!(
        actions.iter().any(|a| matches!(a,
            Action::SendToPeer { peer, code: 22, .. } if *peer == p2)),
        "timed-out request should be reassigned to p2"
    );
}

#[test]
fn timed_out_transaction_is_forgotten_without_penalty() {
    // A timed-out MEMPOOL TRANSACTION may legitimately have left the peer's
    // mempool, so the peer is NOT penalized (Scala checkDelivery) and the tx is
    // NOT asked of a peer that never announced it. The tracker must also stop
    // tracking the forgotten id entirely.
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let p1 = peer(9030);
    let p2 = peer(9031);
    let tx_id = mk(7);

    // Register an in-flight Transaction request to p1.
    let (req, requested) = coord.request_transactions(p1, &[tx_id], now);
    assert_eq!(requested, 1, "one id should be registered for p1");
    assert!(
        req.iter()
            .any(|a| matches!(a, Action::SendToPeer { peer, code: 22, .. } if *peer == p1)),
        "tx request should be sent to p1"
    );

    // Advance past the timeout with p2 available as a re-request candidate.
    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[p2]);

    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::Penalize {
                penalty: Penalty::NonDelivery,
                ..
            }
        )),
        "a timed-out tx must NOT penalize the peer"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::SendToPeer { code: 22, .. })),
        "a timed-out tx must NOT be re-requested"
    );
    let (refetched, count) = coord.refetch_transactions(later, |_, _| super::TxSource::Ask);
    assert!(refetched.is_empty() && count == 0, "p2 never announced it");
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::NoteDeliveryOutcome { .. })),
        "a timed-out tx must NOT emit a delivery-streak outcome"
    );

    // The tracker no longer tracks the forgotten tx.
    assert_eq!(
        coord.delivery.status(2, &tx_id),
        ergo_p2p::delivery::ModifierStatus::Unknown,
        "forgotten tx should return to Unknown status"
    );
}

#[test]
fn timed_out_block_modifier_still_penalizes_and_rerequests() {
    // Regression guard: a timed-out HEADER (or any block modifier) keeps the
    // aggressive penalize + re-request behavior — only mempool txs are forgotten.
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p1 = peer(9030);
    let p2 = peer(9031);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1)],
    };
    coord.on_inv(p1, &inv, &chain, now);

    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[p2]);

    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::Penalize { peer, penalty: Penalty::NonDelivery } if *peer == p1
        )),
        "a timed-out header must still penalize the failed peer"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::SendToPeer { peer, code: 22, .. } if *peer == p2
        )),
        "a timed-out header must still be re-requested from another peer"
    );
}

#[test]
fn final_hard_timeout_still_penalizes_without_same_tick_rerequest() {
    // Exhausted hard timeouts must still emit NonDelivery (and retain
    // type info for body-streak gating) but must NOT be re-requested
    // in the same check_timeouts pass — fresh Unknown → request happens
    // on a later scheduling tick.
    let mut coord = SyncCoordinator::new(0);
    let mut now = Instant::now();
    let p1 = peer(9030);
    let p2 = peer(9031);
    let header_id = mk(1);
    let type_id = ModifierTypeId::Header.as_byte();

    // Drive retry_count to MAX_RETRIES - 1 via the delivery tracker
    // directly (avoids cancel_peer double-counting retries).
    for _ in 0..(ergo_p2p::delivery::MAX_RETRIES - 1) {
        assert_eq!(
            coord
                .delivery_mut_for_test()
                .request(p1, type_id, &[header_id], now),
            vec![header_id]
        );
        let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
        let result = coord
            .delivery_mut_for_test()
            .check_timeouts_gated(later, None);
        assert!(result.exhausted.is_empty());
        now = later + Duration::from_secs(1);
    }

    assert_eq!(
        coord
            .delivery_mut_for_test()
            .request(p1, type_id, &[header_id], now),
        vec![header_id]
    );
    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[p2]);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::Penalize { peer, penalty: Penalty::NonDelivery } if *peer == p1
        )),
        "final exhausted hard timeout must still NonDelivery-penalize; actions={actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::SendToPeer { code: 22, .. })),
        "exhausted id must not be re-requested in the same timeout pass; actions={actions:?}"
    );
}

#[test]
fn orphan_parent_request_revives_exhausted_header_id() {
    // Scala-parity (2Q): after MAX_RETRIES the modifier returns
    // to Unknown status (not the old permanent-Failed state).
    // Parent-walk re-request works either way; this test just
    // pins the new status.
    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let header_id = mk(42);
    let mut now = Instant::now();

    for _ in 0..ergo_p2p::delivery::MAX_RETRIES {
        let actions = coord.request_missing_header_parents(p, &[header_id], now);
        assert!(actions.iter().any(|a| matches!(a,
                Action::SendToPeer { peer, code: 22, .. } if *peer == p)));

        let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
        let _ = coord.check_timeouts(later, &[]);
        now = later + std::time::Duration::from_secs(1);
    }

    // After exhaustion: Unknown (not Failed) per Scala parity.
    assert_eq!(
        coord.delivery().status(101, &header_id),
        ergo_p2p::delivery::ModifierStatus::Unknown,
    );

    let actions = coord.request_missing_header_parents(p, &[header_id], now);
    assert!(
        actions.iter().any(|a| matches!(a,
            Action::SendToPeer { peer, code: 22, .. } if *peer == p)),
        "parent-walk must be able to request an exhausted root header again"
    );
    assert_eq!(
        coord.delivery().status(101, &header_id),
        ergo_p2p::delivery::ModifierStatus::Requested,
    );
}

#[test]
fn orphan_parent_requests_chunk_before_delivery_registration() {
    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let ids: Vec<[u8; 32]> = (0u32..401)
        .map(|n| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            id
        })
        .collect();
    let actions = coord.request_missing_header_parents(p, &ids, Instant::now());
    let mut sent = Vec::new();
    let mut sizes = Vec::new();
    for action in actions {
        let Action::SendToPeer {
            peer,
            code,
            payload,
        } = action
        else {
            panic!("parent requests must only emit sends");
        };
        assert_eq!(peer, p);
        assert_eq!(code, message::CODE_REQUEST_MODIFIER);
        let request = message::deserialize_inv(&payload).unwrap();
        assert_eq!(request.type_id, ModifierTypeId::Header.as_byte());
        sizes.push(request.ids.len());
        sent.extend(request.ids);
    }
    assert_eq!(sizes, vec![400, 1]);
    assert_eq!(sent, ids);
    for id in &sent {
        assert_eq!(coord.delivery().status(101, id), ModifierStatus::Requested);
    }
    assert!(coord
        .request_missing_header_parents(p, &ids, Instant::now())
        .is_empty());
}

#[test]
fn peer_disconnect_reassigns_requests() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p1 = peer(9030);
    let p2 = peer(9031);

    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mk(1), mk(2)],
    };
    coord.on_inv(p1, &inv, &chain, now);

    let actions = coord.on_peer_disconnected(&p1, now, &[p2]);
    // Should re-request both IDs from p2
    let request_actions: Vec<_> = actions
        .iter()
        .filter(|a| matches!(a, Action::SendToPeer { peer, code: 22, .. } if *peer == p2))
        .collect();
    assert_eq!(
        request_actions.len(),
        2,
        "both cancelled requests should be reassigned to p2"
    );
}

// Helper: build a fake serialized header with given parent_id.
// Format: version(1) + parent_id(32) + padding(100)
fn make_header(parent: &[u8; 32]) -> Vec<u8> {
    let mut h = vec![1u8];
    h.extend_from_slice(parent);
    h.extend_from_slice(&[0u8; 100]);
    h
}

#[test]
fn continuation_header_accepted_when_parent_is_best_header() {
    // Scala's continuationHeaderV2 only inspects the FIRST header
    // and requires parent == best_header_id.
    let best_id = mk(99);
    let header = make_header(&best_id);

    let mut chain = MockChain::new(100, 100);
    chain.best_header_id = best_id;

    let result = find_continuation_header(std::slice::from_ref(&header), &chain);
    assert_eq!(result, Some(header));
}

#[test]
fn continuation_header_rejected_when_parent_not_best() {
    // Parent is known but NOT the best header — should be rejected.
    let some_old_id = mk(50);
    let best_id = mk(99);
    let header = make_header(&some_old_id);

    let mut chain = MockChain::new(100, 100);
    chain.best_header_id = best_id;
    chain.known_headers.insert(some_old_id); // known but not best

    let result = find_continuation_header(&[header], &chain);
    assert!(
        result.is_none(),
        "parent must be best_header_id, not just any known header"
    );
}

#[test]
fn continuation_header_rejected_when_already_known() {
    let best_id = mk(99);
    let header = make_header(&best_id);
    let header_id = ergo_primitives::digest::blake2b256(&header);

    let mut chain = MockChain::new(100, 100);
    chain.best_header_id = best_id;
    chain.known_headers.insert(*header_id.as_bytes()); // already have it

    let result = find_continuation_header(&[header], &chain);
    assert!(result.is_none(), "should reject header we already have");
}

#[test]
fn continuation_header_only_checks_first() {
    // Even if the second header's parent is our best, only the first
    // header is considered (matching Scala).
    let best_id = mk(99);
    let wrong_parent = mk(50);
    let header_wrong = make_header(&wrong_parent); // first in list, wrong parent
    let header_good = make_header(&best_id); // second, right parent

    let mut chain = MockChain::new(100, 100);
    chain.best_header_id = best_id;

    let result = find_continuation_header(&[header_wrong, header_good], &chain);
    assert!(
        result.is_none(),
        "only the first header should be inspected"
    );
}

// ---- Effect-ordering characterization tests (Refactor A.1) ----
//
// These tests lock in the exact sequence of Actions emitted by each
// coordinator entry point. They exist specifically so Refactor A.4
// (collapse Action/ExecResult into direct inline effects) can be
// validated against the same ordering — e.g. "tx section requested
// before extension", "Penalize before re-request", "persist both
// sections before AssembleBlock". Existing tests only assert
// presence via .any() / .filter(); these add index-based assertions.

/// Extract just the RequestModifier SendToPeers, preserving the order
/// they were emitted by the coordinator.
fn request_modifier_codes_in_order(actions: &[Action]) -> Vec<u8> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { code, payload, .. } if *code == message::CODE_REQUEST_MODIFIER => {
                // Payload format: type_id byte first, then vlq-count, then ids.
                Some(payload.first().copied().unwrap_or(0))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn on_inv_ordering_single_request_ids_preserve_input_order() {
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let now = Instant::now();
    let p = peer(9030);

    let ids_in = vec![mk(1), mk(2), mk(3), mk(4)];
    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: ids_in.clone(),
    };
    let actions = coord.on_inv(p, &inv, &chain, now);

    // Exactly one RequestModifier for this peer in this turn.
    let req_count = actions
        .iter()
        .filter(|a| {
            matches!(a,
                Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER
            )
        })
        .count();
    assert_eq!(req_count, 1, "exactly one RequestModifier for the batch");
    let request = actions
        .iter()
        .find_map(|action| match action {
            Action::SendToPeer {
                peer,
                code,
                payload,
            } if *code == message::CODE_REQUEST_MODIFIER => {
                assert_eq!(*peer, p);
                Some(message::deserialize_inv(payload).unwrap())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(request.type_id, ModifierTypeId::Header.as_byte());
    assert_eq!(request.ids, ids_in);
}

#[test]
fn on_header_validated_ordering_tx_request_before_extension() {
    let mut coord = SyncCoordinator::new(100);
    let now = Instant::now();
    let p = peer(9030);

    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let actions = coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    // Walk Action order; first two RequestModifier payloads must be
    // tx-section (102) then extension (108). Not just "both present"
    // — their relative order is load-bearing (Scala parity).
    let seen = request_modifier_codes_in_order(&actions);
    let tx_type = ModifierTypeId::BlockTransactions.as_byte();
    let ext_type = ModifierTypeId::Extension.as_byte();
    assert!(
        seen.len() >= 2,
        "expected ≥2 RequestModifier actions, got {seen:?}"
    );
    assert_eq!(seen[0], tx_type, "first request must be tx section");
    assert_eq!(seen[1], ext_type, "second request must be extension");
}

#[test]
fn section_delivery_ordering_persist_both_before_assemble() {
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(101, 100);
    let now = Instant::now();
    let p = peer(9030);

    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let tx_id = expected.transactions_id;
    let ext_id = expected.extension_id;
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    // Arrival 1: tx section. Must see PersistSection for tx, but NO
    // AssembleBlock yet.
    let inv_tx = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![tx_id],
    };
    coord.on_inv(p, &inv_tx, &chain, now);
    let after_tx = coord.on_modifier_received(
        p,
        ModifierTypeId::BlockTransactions.as_byte(),
        tx_id,
        vec![1],
        now,
    );
    let tx_persist_idx = after_tx.iter().position(|a| {
        matches!(a,
            Action::PersistSection { modifier_id, .. } if *modifier_id == tx_id
        )
    });
    assert!(
        tx_persist_idx.is_some(),
        "tx arrival must produce PersistSection"
    );
    assert!(
        !after_tx
            .iter()
            .any(|a| matches!(a, Action::AssembleBlock { .. })),
        "no AssembleBlock until both sections persisted"
    );

    // Arrival 2: extension section. Must see PersistSection for ext
    // and AssembleBlock, with the persist BEFORE the assemble.
    let inv_ext = InvData {
        type_id: ModifierTypeId::Extension.as_byte(),
        ids: vec![ext_id],
    };
    coord.on_inv(p, &inv_ext, &chain, now);
    let after_ext =
        coord.on_modifier_received(p, ModifierTypeId::Extension.as_byte(), ext_id, vec![2], now);
    let ext_persist_idx = after_ext.iter().position(|a| {
        matches!(a,
            Action::PersistSection { modifier_id, .. } if *modifier_id == ext_id
        )
    });
    let assemble_idx = after_ext.iter().position(|a| {
        matches!(a,
            Action::AssembleBlock { header_id } if *header_id == mk(1)
        )
    });
    assert!(
        ext_persist_idx.is_some(),
        "ext arrival must produce PersistSection"
    );
    assert!(
        assemble_idx.is_some(),
        "ext arrival must produce AssembleBlock"
    );
    assert!(
        ext_persist_idx.unwrap() < assemble_idx.unwrap(),
        "PersistSection must precede AssembleBlock in emitted order",
    );
}

#[test]
fn wrong_peer_modifier_ordering_penalty_before_any_send() {
    // Unrequested/wrong-peer modifier delivery must emit Penalize
    // with NO SendToPeer in the same action batch.
    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let mod_id = mk(42);

    let actions = coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        mod_id,
        vec![0; 10],
        Instant::now(),
    );

    let penalize_idx = actions
        .iter()
        .position(|a| matches!(a, Action::Penalize { .. }));
    let send_idx = actions
        .iter()
        .position(|a| matches!(a, Action::SendToPeer { .. }));
    assert!(penalize_idx.is_some(), "unrequested delivery must Penalize");
    assert!(
        send_idx.is_none() || penalize_idx.unwrap() < send_idx.unwrap(),
        "if any SendToPeer is emitted, Penalize must come first",
    );
}

#[test]
fn timeout_ordering_penalty_before_rerequest() {
    // Simulate a requested-then-timed-out modifier. check_timeouts must
    // emit the Penalize action BEFORE any re-request SendToPeer for
    // that same modifier.
    let mut coord = SyncCoordinator::new(0);
    let chain = MockChain::new(0, 0);
    let p1 = peer(9030);
    let p2 = peer(9031);
    let t0 = Instant::now();
    let mod_id = mk(7);

    // p1 requests mod_id
    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![mod_id],
    };
    coord.on_inv(p1, &inv, &chain, t0);

    // Advance past timeout with another known peer available for reassign
    // Register p2 as known for reassignment availability.
    coord.on_inv(p2, &inv, &chain, t0);

    let later = t0 + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[p2]);

    // If Penalize fires for p1 and we re-request from p2, Penalize must
    // precede the SendToPeer.
    let penalize_idx = actions.iter().position(|a| {
        matches!(a,
            Action::Penalize { peer, .. } if *peer == p1
        )
    });
    let rerequest_idx = actions.iter().position(|a| {
        matches!(a,
            Action::SendToPeer { peer, code, .. }
                if *peer == p2 && *code == message::CODE_REQUEST_MODIFIER
        )
    });
    let pi = penalize_idx.expect("the timed-out p1 request must produce a penalty");
    let ri = rerequest_idx.expect("the available p2 must receive the replacement request");
    assert!(
        pi < ri,
        "Penalize must precede re-request (got pi={pi}, ri={ri})"
    );
    let Action::SendToPeer { payload, .. } = &actions[ri] else {
        unreachable!()
    };
    let request = message::deserialize_inv(payload).unwrap();
    assert_eq!(request.type_id, ModifierTypeId::Header.as_byte());
    assert_eq!(request.ids, vec![mod_id]);
}

// ---- Characterization of the single-peer request_missing_sections ----
//
// These tests lock in the emission transcript of the original single-peer
// implementation, which `request_missing_sections_bucketed` below replaces
// with bucketed multi-peer requests. Each assertion is a regression guard
// that future refactors must preserve (or consciously break with a test
// update + diff review).

/// Arrange a coordinator + 2-peer situation with 2 pending blocks whose
/// sections are UNKNOWN to the delivery tracker (i.e. not yet requested).
/// Populates sync_state.pending_blocks + assembly.expected_section_ids
/// directly to bypass on_header_validated (which pre-requests sections
/// on behalf of the caller peer and would leave request_missing_sections
/// with nothing to do).
fn setup_pending_blocks_for_request_tests() -> (
    SyncCoordinator,
    MockChain,
    PeerId,
    PeerId,
    [u8; 32],
    [u8; 32],
) {
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(102, 100);
    let p1 = peer(9030);
    let p2 = peer(9031);

    // Force headers_chain_synced = true without triggering the
    // auto-request path that on_header_validated fires.
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.sync_state_mut().check_headers_synced(recent_ts);

    let exp1 = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let tx1 = exp1.transactions_id;
    let ext1 = exp1.extension_id;
    coord.sync_state_mut().set_best_known_header(101);
    coord.sync_state_mut().add_pending_block(101, mk(1));
    coord.assembly_mut().register_header(exp1, false);

    let exp2 = ExpectedSections::from_header(&mk(2), &mk(20), &mk(21), &mk(22));
    coord.sync_state_mut().set_best_known_header(102);
    coord.sync_state_mut().add_pending_block(102, mk(2));
    coord.assembly_mut().register_header(exp2, false);

    (coord, chain, p1, p2, tx1, ext1)
}

#[test]
fn s0_request_missing_sections_empty_when_no_pending() {
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(100, 100);
    let now = Instant::now();
    let actions = coord.request_missing_sections(&chain, now, |_t| Some(peer(9030)));
    assert!(
        actions.is_empty(),
        "no pending blocks → no RequestModifier, got {:?}",
        actions.len()
    );
}

#[test]
fn s0_request_missing_sections_current_single_peer_per_type() {
    // Current behavior: select_peer is invoked per type_id (tx / ext),
    // and whichever peer it returns receives the WHOLE batch for that
    // type. One SendToPeer per non-empty type, max 2 SendToPeers total.
    // S1 will change this — locking behavior first.
    let (mut coord, chain, p1, _p2, _tx1, _ext1) = setup_pending_blocks_for_request_tests();
    let now = Instant::now();

    let actions = coord.request_missing_sections(&chain, now, |_type_id| Some(p1));

    let sends: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { peer, code, .. } if *code == message::CODE_REQUEST_MODIFIER => {
                Some(*peer)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        sends.len(),
        2,
        "current behavior emits exactly one message per type_id (tx + ext), got {}",
        sends.len()
    );
    assert!(
        sends.iter().all(|p| *p == p1),
        "all current sends go to the select_peer result (p1), got {:?}",
        sends
    );
}

#[test]
fn s0_request_missing_sections_tx_batch_precedes_extension_batch() {
    // Characterize the emission order: BlockTransactions (type 102)
    // before Extension (type 108). Peers that serve both types rely on
    // this ordering to pipeline tx validation before extension parsing.
    let (mut coord, chain, p1, _p2, _tx1, _ext1) = setup_pending_blocks_for_request_tests();
    let now = Instant::now();

    let actions = coord.request_missing_sections(&chain, now, |_type_id| Some(p1));

    let seen_types = request_modifier_codes_in_order(&actions);
    let tx_t = ModifierTypeId::BlockTransactions.as_byte();
    let ext_t = ModifierTypeId::Extension.as_byte();
    assert!(
        seen_types.len() >= 2,
        "expected ≥2 requests, got {seen_types:?}"
    );
    assert_eq!(seen_types[0], tx_t, "tx type must precede extension type");
    assert_eq!(seen_types[1], ext_t, "extension type must follow tx type");
}

#[test]
fn s0_request_missing_sections_idempotent_across_calls() {
    // Calling twice in a row (without any section arrivals between) must
    // not re-emit requests for modifiers already marked Requested by the
    // first call. DeliveryTracker::status gates this.
    let (mut coord, chain, p1, _p2, _tx1, _ext1) = setup_pending_blocks_for_request_tests();
    let now = Instant::now();

    let first = coord.request_missing_sections(&chain, now, |_t| Some(p1));
    let second = coord.request_missing_sections(&chain, now, |_t| Some(p1));

    let first_count = first.iter().filter(|a|
            matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)
        ).count();
    let second_count = second.iter().filter(|a|
            matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)
        ).count();

    assert!(first_count > 0, "first call must request something");
    assert_eq!(
        second_count, 0,
        "second call must not re-request already-Requested modifiers, got {second_count} sends"
    );
}

#[test]
fn s0_on_peer_disconnected_preserves_section_type() {
    // Regression guard: when a peer with both tx + ext in-flight
    // disconnects, each re-request to the fallback peer must carry
    // the ORIGINAL type_id (not the Header fallback from
    // rerequest_modifiers' assembly.identify_section() unwrap_or).
    let mut coord = SyncCoordinator::new(100);
    let p1 = peer(9030);
    let p2 = peer(9031);
    let now = Instant::now();

    let exp = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // on_header_validated pre-requests BOTH tx and ext from p1.
    coord.on_header_validated(p1, mk(1), 101, recent_ts, exp, true, now);

    // p1 disconnects; redistribute to p2.
    let actions = coord.on_peer_disconnected(&p1, now, &[p2]);

    // Both rerequests must be present to p2, each preserving its
    // original type_id. No Header fallback.
    let rerequest_types: Vec<u8> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer {
                peer: dst,
                code,
                payload,
            } if *dst == p2 && *code == message::CODE_REQUEST_MODIFIER => Some(payload[0]),
            _ => None,
        })
        .collect();

    let tx_t = ModifierTypeId::BlockTransactions.as_byte();
    let ext_t = ModifierTypeId::Extension.as_byte();
    assert!(
        rerequest_types.contains(&tx_t),
        "expected BlockTransactions rerequest after disconnect, got {rerequest_types:?}"
    );
    assert!(
        rerequest_types.contains(&ext_t),
        "expected Extension rerequest after disconnect, got {rerequest_types:?}"
    );
    assert!(
        !rerequest_types.contains(&ModifierTypeId::Header.as_byte()),
        "Header type leaked through disconnect re-request path, got {rerequest_types:?}"
    );
}

#[test]
fn s0_check_timeouts_preserves_section_type_on_rerequest() {
    // Regression guard: when both a BlockTransactions AND an Extension
    // section time out on the same peer, each re-request to the fallback
    // peer must carry its ORIGINAL type_id — not the Header fallback in
    // rerequest_modifiers' `.unwrap_or(ModifierTypeId::Header)`.
    let mut coord = SyncCoordinator::new(100);
    let p1 = peer(9030);
    let p2 = peer(9031);
    let t0 = Instant::now();

    let exp = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // on_header_validated pre-requests both section types from p1, so
    // both become in-flight and both will time out.
    coord.on_header_validated(p1, mk(1), 101, recent_ts, exp, true, t0);

    let later = t0 + ergo_p2p::delivery::DELIVERY_TIMEOUT + std::time::Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[p2]);

    // Both rerequests must be present, each with its original type.
    let rerequest_types: Vec<u8> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer {
                peer: dst,
                code,
                payload,
            } if *dst == p2 && *code == message::CODE_REQUEST_MODIFIER => Some(payload[0]),
            _ => None,
        })
        .collect();

    let tx_t = ModifierTypeId::BlockTransactions.as_byte();
    let ext_t = ModifierTypeId::Extension.as_byte();
    assert!(
        rerequest_types.contains(&tx_t),
        "expected a BlockTransactions rerequest, got types {rerequest_types:?}"
    );
    assert!(
        rerequest_types.contains(&ext_t),
        "expected an Extension rerequest, got types {rerequest_types:?}"
    );
    // No Header fallback leaked through assembly.identify_section.
    assert!(!rerequest_types.contains(&ModifierTypeId::Header.as_byte()),
            "Header type leaked through the rerequest path (identify_section fallback), got {rerequest_types:?}");
}

// ---- request_missing_sections_bucketed characterization ----

/// Distinct [u8;32] ID per `seed` for test bookkeeping. Unlike `mk()`
/// which repeats a single byte, this scales to n up to u32::MAX.
fn mk32(seed: u32) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&seed.to_be_bytes());
    id
}

fn setup_n_pending_blocks(n: u32) -> (SyncCoordinator, MockChain) {
    setup_n_pending_blocks_with_window(n, ergo_p2p::sync::DOWNLOAD_WINDOW)
}

fn setup_n_pending_blocks_with_window(n: u32, window: usize) -> (SyncCoordinator, MockChain) {
    let mut coord = SyncCoordinator::new_with_window(100, window);
    let chain = MockChain::new(100 + n, 100);
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.sync_state_mut().check_headers_synced(recent_ts);
    for i in 0..n {
        let height = 101 + i;
        let header_id = mk32(1 + i);
        let exp = ExpectedSections::from_header(
            &header_id,
            &mk32(10_000 + i),
            &mk32(20_000 + i),
            &mk32(30_000 + i),
        );
        coord.sync_state_mut().set_best_known_header(height);
        coord.sync_state_mut().add_pending_block(height, header_id);
        coord.assembly_mut().register_header(exp, false);
    }
    (coord, chain)
}

/// Like `setup_n_pending_blocks_with_window` but lets the caller pick the
/// suppression mode and registers pending blocks DIRECTLY (bypassing
/// `on_header_validated`'s own guard) so the defense-in-depth guards on the
/// request path are exercised even when a block "somehow" got registered.
fn setup_pending_with_mode(
    n: u32,
    headers_only: bool,
    bootstrap: bool,
) -> (SyncCoordinator, MockChain) {
    let mut coord = SyncCoordinator::new_with_window_and_mode(100, 384, headers_only);
    coord.set_bootstrap_in_progress(bootstrap);
    let chain = MockChain::new(100 + n, 100);
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.sync_state_mut().check_headers_synced(recent_ts);
    for i in 0..n {
        let height = 101 + i;
        let header_id = mk32(1 + i);
        let exp = ExpectedSections::from_header(
            &header_id,
            &mk32(10_000 + i),
            &mk32(20_000 + i),
            &mk32(30_000 + i),
        );
        coord.sync_state_mut().set_best_known_header(height);
        coord.sync_state_mut().add_pending_block(height, header_id);
        coord.assembly_mut().register_header(exp, false);
    }
    (coord, chain)
}

#[test]
fn evicted_heights_are_not_immediately_requested_again() {
    for bucketed in [false, true] {
        let (mut coord, mut chain) = setup_pending_with_mode(3, false, false);
        let now = Instant::now();
        let p = peer(9030);
        let ids = coord.assembly.expected_section_ids(&mk32(2)).unwrap();
        let (kind, id) = ids[0];
        chain.section_heights.insert(id, 102);
        chain.through = Some(101);
        let request = |coord: &mut SyncCoordinator, chain: &MockChain| {
            if bucketed {
                coord.request_missing_sections_bucketed(chain, now, &[p])
            } else {
                coord.request_missing_sections(chain, now, |_| Some(p))
            }
        };
        assert!(!request(&mut coord, &chain).is_empty());
        assert!(request(&mut coord, &chain).is_empty());
        assert!(coord
            .on_inv(
                p,
                &InvData {
                    type_id: kind,
                    ids: vec![id]
                },
                &chain,
                now
            )
            .is_empty());
        chain.through = None;
        assert!(!request(&mut coord, &chain).is_empty());
        assert_eq!(
            coord.delivery.status(kind, &id),
            ergo_p2p::delivery::ModifierStatus::Requested
        );
    }
}

#[test]
fn request_missing_sections_bucketed_suppressed_in_headers_only() {
    // Mode 6 (headers-only) must request no block sections, even if pending
    // blocks were registered and the headers-synced latch is set.
    let (mut coord, chain) = setup_pending_with_mode(3, true, false);
    let peers = [peer(9030), peer(9031)];
    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
    assert!(
        actions.is_empty(),
        "headers-only must not request block sections, got {actions:?}"
    );
}

#[test]
fn request_missing_sections_bucketed_suppressed_during_bootstrap() {
    // Mode 2 (mid-bootstrap) suppresses section download until install completes.
    let (mut coord, chain) = setup_pending_with_mode(3, false, true);
    let peers = [peer(9030), peer(9031)];
    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
    assert!(
        actions.is_empty(),
        "mid-bootstrap must not request block sections, got {actions:?}"
    );
}

#[test]
fn request_missing_sections_closure_suppressed_in_headers_only() {
    let (mut coord, chain) = setup_pending_with_mode(3, true, false);
    let actions = coord.request_missing_sections(&chain, Instant::now(), |_t| Some(peer(9030)));
    assert!(
        actions.is_empty(),
        "headers-only must not request block sections (closure variant), got {actions:?}"
    );
}

#[test]
fn request_missing_sections_bucketed_emits_when_not_suppressed() {
    // Contrast: the identical pending blocks DO produce requests in normal
    // mode, proving the empties above come from the suppression guard.
    let (mut coord, chain) = setup_pending_with_mode(3, false, false);
    let peers = [peer(9030), peer(9031)];
    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
    assert!(
        !actions.is_empty(),
        "normal mode must request sections for pending blocks"
    );
}

#[test]
fn s1_bucketed_empty_peers_emits_no_actions() {
    let (mut coord, chain) = setup_n_pending_blocks(5);
    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &[]);
    assert!(
        actions.is_empty(),
        "empty peers → no sends, got {}",
        actions.len()
    );
}

#[test]
fn s1_bucketed_empty_pending_emits_no_actions() {
    let mut coord = SyncCoordinator::new(100);
    let chain = MockChain::new(100, 100);
    let peers = [peer(9030), peer(9031)];
    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
    assert!(
        actions.is_empty(),
        "no pending → no sends, got {}",
        actions.len()
    );
}

/// The rest of the network is making progress while one peer repeatedly
/// leaves a whole window of best-chain sections unanswered.
fn quiet_section_rounds(rounds: u32) -> (SyncCoordinator, MockChain, Instant) {
    let (mut coord, chain) = setup_n_pending_blocks(80);
    let slow = peer(9030);
    let mut now = Instant::now();
    for _ in 0..rounds {
        coord.request_missing_sections_bucketed(&chain, now, &[slow]);
        assert!(coord.delivery.inflight_count(&slow) > 1);
        coord.last_modifier_got_time = Some(now + Duration::from_secs(1));
        now += ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_millis(1);
        let actions = coord.check_timeouts(now, &[slow]);
        assert!(actions.is_empty(), "soft timeouts must stay penalty free");
        assert_eq!(coord.delivery.inflight_count(&slow), 0);
    }
    (coord, chain, now)
}

#[test]
fn repeated_silent_windows_pause_fresh_buckets_without_penalizing() {
    let slow = peer(9030);
    let fast = peer(9031);
    let (mut coord, chain, now) = quiet_section_rounds(1);
    coord.request_missing_sections_bucketed(&chain, now, &[slow, fast]);
    assert!(
        coord.delivery.inflight_count(&slow) > 0,
        "one window is one miss"
    );

    let (mut coord, chain, now) = quiet_section_rounds(2);
    coord.request_missing_sections_bucketed(&chain, now, &[slow, fast]);
    assert!(coord.delivery.inflight_count(&fast) > 0);
    assert_eq!(coord.delivery.inflight_count(&slow), 0);
    // A full window on the other peer is temporary. Repeated refill
    // ticks must not immediately undo the pause.
    coord.request_missing_sections_bucketed(&chain, now, &[slow, fast]);
    assert_eq!(coord.delivery.inflight_count(&slow), 0);
    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT;
    coord.request_missing_sections_bucketed(&chain, later, &[slow, fast]);
    assert!(coord.delivery.inflight_count(&slow) > 0);
}

#[test]
fn a_backlog_neither_causes_a_timeout_nor_consumes_the_pause() {
    use ergo_p2p::delivery::DELIVERY_TIMEOUT;

    let slow = peer(9030);
    let fast = peer(9031);
    let (mut coord, chain, sent) = quiet_section_rounds(1);
    coord.request_missing_sections_bucketed(&chain, sent, &[slow]);
    coord.last_modifier_got_time = Some(sent + Duration::from_secs(1));

    // The second window is still open at the queue's read position, even
    // though enough wall time has passed to forget the first miss.
    let cutoff = sent + DELIVERY_TIMEOUT;
    let now = cutoff + DELIVERY_TIMEOUT * 4;
    coord.set_messages_read_to(Some(cutoff));
    assert!(coord.check_timeouts(now, &[slow]).is_empty());
    assert!(coord.delivery.inflight_count(&slow) > 0);

    // Advancing through the queue uncovers a second consecutive miss.
    // The scheduler should give the other peer a full interval from here.
    let detected = now + Duration::from_secs(1);
    coord.set_messages_read_to(Some(cutoff + Duration::from_secs(1)));
    assert!(coord.check_timeouts(detected, &[slow]).is_empty());
    assert_eq!(coord.delivery.inflight_count(&slow), 0);
    coord.request_missing_sections_bucketed(&chain, detected, &[slow, fast]);
    assert!(coord.delivery.inflight_count(&fast) > 0);
    assert_eq!(coord.delivery.inflight_count(&slow), 0);
    let expiry = detected + DELIVERY_TIMEOUT;
    assert!(coord
        .delivery
        .sections_paused(&slow, expiry - Duration::from_millis(1)));
    assert!(!coord.delivery.sections_paused(&slow, expiry));
}

#[test]
fn quiet_sections_still_use_the_only_source_and_accept_late_answers() {
    let slow = peer(9030);
    let (mut coord, chain, now) = quiet_section_rounds(2);
    assert!(coord.delivery.sections_paused(&slow, now));
    coord.request_missing_sections_bucketed(&chain, now, &[slow]);
    assert!(coord.delivery.inflight_count(&slow) > 0);
    coord.on_peer_disconnected(&slow, now, &[]);
    assert!(!coord.delivery.sections_paused(&slow, now));

    let (mut coord, chain, now) = quiet_section_rounds(2);
    let (t, id) = coord.assembly.expected_section_ids(&mk32(1)).unwrap()[0];
    // With no active waits, bytes on the socket could belong to any
    // message. The outstanding late answer itself clears the pause.
    assert!(coord.delivery.owes(t, &id, &slow));
    coord.delivery.note_progress(&slow, now);
    assert!(coord.delivery.sections_paused(&slow, now));
    let actions = coord.on_modifier_received(slow, t, id, vec![1], now);
    assert!(actions.iter().any(
        |a| matches!(a, Action::NoteDeliveryOutcome { peer, succeeded: true } if *peer == slow)
    ));
    assert!(!coord.delivery.sections_paused(&slow, now));
    coord.request_missing_sections_bucketed(&chain, now, &[slow, peer(9031)]);
    assert!(coord.delivery.inflight_count(&slow) > 0);
}

#[test]
fn quiet_sections_never_pause_every_source() {
    let (mut coord, chain) = setup_n_pending_blocks(100);
    let peers = [peer(9030), peer(9031)];
    let mut now = Instant::now();
    for _ in 0..2 {
        coord.request_missing_sections_bucketed(&chain, now, &peers);
        assert!(peers.iter().all(|p| coord.delivery.inflight_count(p) > 0));
        now += ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_millis(1);
        coord.check_timeouts(now, &peers);
    }
    assert!(peers.iter().all(|p| coord.delivery.sections_paused(p, now)));
    assert_eq!(coord.delivery.total_inflight(), 0);
    coord.request_missing_sections_bucketed(&chain, now, &peers);
    assert!(peers.iter().all(|p| coord.delivery.inflight_count(p) > 0));
}

#[test]
fn header_tx_and_untracked_section_timeouts_do_not_pause_fresh_buckets() {
    let (mut coord, chain, mut now) = quiet_section_rounds(1);
    let slow = peer(9030);
    for (i, kind) in [
        ModifierTypeId::Header,
        ModifierTypeId::Transaction,
        ModifierTypeId::Extension,
    ]
    .into_iter()
    .enumerate()
    {
        let id = mk(0xa0 + i as u8);
        assert_eq!(
            coord.delivery.request(slow, kind.as_byte(), &[id], now),
            [id]
        );
        now += ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_millis(1);
        coord.check_timeouts(now, &[]);
        assert!(!coord.delivery.sections_paused(&slow, now));
    }
    coord.request_missing_sections_bucketed(&chain, now, &[slow, peer(9031)]);
    assert!(coord.delivery.inflight_count(&slow) > 0);
}

#[test]
fn s1_bucketed_three_peers_exact_shape() {
    // 30 pending blocks → 30 tx + 30 ext = 60 section IDs.
    // 3 peers × max 12 per type-bucket = 36/type capacity. Per
    // Scala partition: one bucket per peer until pending drains.
    // 30 tx → buckets 12/12/6 = 3 tx sends.
    // 30 ext → buckets 12/12/6 = 3 ext sends.
    // Total 6 RequestModifier actions.
    let (mut coord, chain) = setup_n_pending_blocks(30);
    let peers = vec![peer(9030), peer(9031), peer(9032)];

    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);

    let decoded: Vec<(PeerId, u8, usize)> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer {
                peer,
                code,
                payload,
            } if *code == message::CODE_REQUEST_MODIFIER => {
                let inv = message::deserialize_inv(payload).ok()?;
                Some((*peer, inv.type_id, inv.ids.len()))
            }
            _ => None,
        })
        .collect();

    assert_eq!(
        decoded.len(),
        6,
        "expected 6 (peer,type) sends, got {decoded:?}"
    );

    // tx globally before ext.
    let tx_t = ModifierTypeId::BlockTransactions.as_byte();
    let ext_t = ModifierTypeId::Extension.as_byte();
    let first_ext = decoded.iter().position(|(_, t, _)| *t == ext_t).unwrap();
    assert!(
        decoded[..first_ext].iter().all(|(_, t, _)| *t == tx_t),
        "tx buckets must precede ext buckets, got {decoded:?}"
    );

    // Sizes 12/12/6 per type.
    let tx_sizes: Vec<usize> = decoded
        .iter()
        .filter(|(_, t, _)| *t == tx_t)
        .map(|(_, _, n)| *n)
        .collect();
    assert_eq!(tx_sizes, vec![12, 12, 6]);

    // Ownership: every modifier appears in exactly one bucket.
    let mut seen = std::collections::HashSet::new();
    for a in &actions {
        if let Action::SendToPeer { code, payload, .. } = a {
            if *code == message::CODE_REQUEST_MODIFIER {
                let inv = message::deserialize_inv(payload).unwrap();
                for id in inv.ids {
                    assert!(seen.insert(id), "duplicate modifier_id across peer buckets");
                }
            }
        }
    }
}

#[test]
fn s1_bucketed_rotation_cursor_advances() {
    // Same coord, same peer list, clear delivery between calls.
    // First peer in the emitted actions should cycle.
    let peers = vec![peer(9030), peer(9031), peer(9032)];
    let expected_first_peers = [peers[0], peers[1], peers[2]];
    let (mut coord, chain) = setup_n_pending_blocks(1);

    let mut observed = Vec::new();
    for _ in 0..3 {
        // Reset delivery for each pending-block's sections between
        // calls — bypasses the Requested-status gate so the same
        // demand can be re-partitioned and we observe rotation.
        let pending: Vec<[u8; 32]> = coord
            .sync_state()
            .blocks_to_download()
            .iter()
            .map(|pb| pb.header_id)
            .collect();
        let ids: Vec<_> = pending
            .iter()
            .flat_map(|hid| {
                coord
                    .assembly
                    .expected_section_ids(hid)
                    .unwrap_or_default()
                    .into_iter()
            })
            .collect();
        for (type_id, id) in &ids {
            coord.delivery.test_reset_status(*type_id, id);
        }

        let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
        let first = actions
            .iter()
            .find_map(|a| match a {
                Action::SendToPeer { peer, code, .. }
                    if *code == message::CODE_REQUEST_MODIFIER =>
                {
                    Some(*peer)
                }
                _ => None,
            })
            .expect("expected at least one request per call");
        observed.push(first);
    }

    assert_eq!(observed, expected_first_peers.to_vec(),
            "rotation cursor must cycle through peer list: expected {expected_first_peers:?}, got {observed:?}");
}

#[test]
fn s1_bucketed_idempotent_second_call_empty() {
    let (mut coord, chain) = setup_n_pending_blocks(10);
    let peers = vec![peer(9030), peer(9031)];
    let first = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
    let second = coord.request_missing_sections_bucketed(&chain, Instant::now(), &peers);
    let fc = first.iter().filter(|a|
            matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)
        ).count();
    let sc = second.iter().filter(|a|
            matches!(a, Action::SendToPeer { code, .. } if *code == message::CODE_REQUEST_MODIFIER)
        ).count();
    assert!(fc > 0);
    assert_eq!(sc, 0, "second call must not re-request, got {sc} sends");
}

#[test]
fn s1_bucketed_capacity_truncation_only_registered_ids_on_wire() {
    // Invariant: when delivery.request rejects some bucket IDs
    // (peer at capacity), the emitted payload contains only the
    // registered IDs — not the full intended bucket.
    let (mut coord, chain) = setup_n_pending_blocks(5);
    let peers = vec![peer(9030)];
    let p = peers[0];
    let now = Instant::now();
    let cap = ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;

    // Pre-fill the peer's in-flight to cap-2; leaves 2 slots.
    let filler: Vec<[u8; 32]> = (0..(cap - 2) as u32)
        .map(|i| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    let filled = coord
        .delivery
        .request(p, ModifierTypeId::Header.as_byte(), &filler, now);
    assert_eq!(filled.len(), cap - 2);

    let actions = coord.request_missing_sections_bucketed(&chain, now, &peers);
    let total_ids_sent: usize = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { code, payload, .. } if *code == message::CODE_REQUEST_MODIFIER => {
                message::deserialize_inv(payload)
                    .ok()
                    .map(|inv| inv.ids.len())
            }
            _ => None,
        })
        .sum();

    assert!(
        total_ids_sent <= 2,
        "capacity truncation must cap wire IDs at remaining slots (2), got {total_ids_sent}"
    );
}

#[test]
fn s1_bucketed_single_peer_gets_its_whole_window_in_one_call() {
    // Regression guard: a hard-cap of 12 per bucket starves 1-peer
    // sync. A single peer is asked for everything it has room for.
    let (mut coord, chain) = setup_n_pending_blocks_with_window(192, 192);
    let p = peer(9030);
    let room =
        |coord: &SyncCoordinator, t: ModifierTypeId| coord.delivery.section_room(&p, t.as_byte());
    let tx_room = room(&coord, ModifierTypeId::BlockTransactions);
    let ext_room = room(&coord, ModifierTypeId::Extension);
    assert!(tx_room > 12 && ext_room > 12);
    let actions = coord.request_missing_sections_bucketed(&chain, Instant::now(), &[p]);
    assert_eq!(count_by_type(&actions), (tx_room, ext_room));
    assert_eq!(room(&coord, ModifierTypeId::BlockTransactions), 0);
}

#[test]
fn s3_bucketed_window_demand_exceeding_cap_balances_50_50() {
    // Pin step 2.5's per-type balancing: when demand exceeds the
    // peer's free in-flight slots, the free budget is split
    // div_ceil(slots/types) per type instead of letting tx claim
    // everything and starving ext. A new peer has room for 16
    // sections of each type. To force balancing we pre-fill the
    // peer until free slots drop below 32 — leaving 20 free here
    // forces a 10/10 split via div_ceil(20/2). Without balancing
    // tx would take 16.
    let cap = ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;
    let target_free = 20usize;
    assert!(cap >= target_free, "cap must accommodate target_free");

    let (mut coord, chain) =
        setup_n_pending_blocks_with_window(384, ergo_p2p::sync::DOWNLOAD_WINDOW);
    let peers = vec![peer(9030)];
    let now = Instant::now();
    fill_inflight(&mut coord, peers[0], (cap - target_free) as u16, now);
    assert_eq!(coord.delivery.available_slots(&peers[0]), target_free);

    let actions = coord.request_missing_sections_bucketed(&chain, now, &peers);
    let (tx_sent, ext_sent) = count_by_type(&actions);

    let expected_per_type = target_free.div_ceil(2);
    assert_eq!(
        tx_sent, expected_per_type,
        "tx coverage should be div_ceil(slots/2): tx={tx_sent} ext={ext_sent}"
    );
    assert_eq!(
        ext_sent, expected_per_type,
        "ext coverage should be div_ceil(slots/2): tx={tx_sent} ext={ext_sent}"
    );
    assert!(
        tx_sent + ext_sent <= target_free,
        "one round must not exceed peer's free slots: got {}",
        tx_sent + ext_sent
    );
}

/// Helper: pre-fill `peer`'s in-flight delivery to `n` synthetic
/// header-type IDs so its `available_slots` becomes `400 - n`.
fn fill_inflight(coord: &mut SyncCoordinator, peer: PeerId, n: u16, now: Instant) {
    let filler: Vec<[u8; 32]> = (0..n)
        .map(|i| {
            let mut id = [0xEEu8; 32];
            id[..2].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    let filled = coord
        .delivery
        .request(peer, ModifierTypeId::Header.as_byte(), &filler, now);
    assert_eq!(filled.len() as u16, n);
}

fn count_by_type(actions: &[Action]) -> (usize, usize) {
    let tx_code = ModifierTypeId::BlockTransactions.as_byte();
    let ext_code = ModifierTypeId::Extension.as_byte();
    let mut tx = 0usize;
    let mut ext = 0usize;
    for a in actions {
        if let Action::SendToPeer { code, payload, .. } = a {
            if *code == message::CODE_REQUEST_MODIFIER {
                if let Ok(inv) = message::deserialize_inv(payload) {
                    if inv.type_id == tx_code {
                        tx += inv.ids.len();
                    } else if inv.type_id == ext_code {
                        ext += inv.ids.len();
                    }
                }
            }
        }
    }
    (tx, ext)
}

#[test]
fn hol_hedge_preserves_section_type_when_same_peer_gets_both_sections() {
    let (mut coord, _chain) = setup_n_pending_blocks_with_window(1, 1);
    let p_old = peer(9030);
    let p_new = peer(9031);
    let t0 = Instant::now();
    let header_id = mk32(1);
    let sections = coord
        .assembly
        .expected_section_ids(&header_id)
        .expect("registered sections");

    for (type_id, section_id) in sections {
        let registered = coord.delivery.request(p_old, type_id, &[section_id], t0);
        assert_eq!(registered, vec![section_id]);
    }

    let actions = coord.check_hol_hedges(
        100,
        Duration::from_secs(8),
        t0 + Duration::from_secs(9),
        &[p_new],
    );
    let (tx_sent, ext_sent) = count_by_type(&actions);

    assert_eq!(
        tx_sent, 1,
        "HOL tx section must be sent under BlockTransactions type"
    );
    assert_eq!(
        ext_sent, 1,
        "HOL extension section must be sent under Extension type"
    );
}

#[test]
fn hol_repair_revives_failed_head_section() {
    let (mut coord, _chain) = setup_n_pending_blocks_with_window(1, 1);
    let p_old = peer(9030);
    let p_new = peer(9031);
    let t0 = Instant::now();
    let header_id = mk32(1);
    let tx_type = ModifierTypeId::BlockTransactions.as_byte();
    let tx_section = coord
        .assembly
        .expected_section_ids(&header_id)
        .expect("registered sections")
        .into_iter()
        .find_map(|(type_id, id)| (type_id == tx_type).then_some(id))
        .expect("tx section");

    for attempt in 0..ergo_p2p::delivery::MAX_RETRIES {
        let requested_at = t0 + Duration::from_secs(u64::from(attempt) * 100);
        assert_eq!(
            coord
                .delivery
                .request(p_old, tx_type, &[tx_section], requested_at),
            vec![tx_section]
        );
        let result = coord.delivery.check_timeouts(
            requested_at + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1),
        );
        if attempt + 1 < ergo_p2p::delivery::MAX_RETRIES {
            assert!(!result.retryable.is_empty());
        } else {
            assert_eq!(result.exhausted, vec![(tx_type, tx_section)]);
        }
    }
    // 2Q Scala-parity: post-exhaustion status is Unknown, not Failed.
    // Sections that fully time out are eligible for fresh re-request
    // via the normal `request_missing_sections_bucketed` path on the
    // next sync_tick. HOL hedge is for IN-FLIGHT sections only — it
    // doesn't apply to fully-exhausted Unknown sections (those are
    // handled by the main request loop). This is identical to Scala:
    // ErgoNodeViewSynchronizer.scala:1287 sets setUnknown for
    // exhausted sections and leaves re-request to CheckModifiersToDownload.
    assert_eq!(
        coord.delivery.status(tx_type, &tx_section),
        ModifierStatus::Unknown
    );

    // Verify re-request goes through cleanly (delivery accepts it
    // without needing the request_allow_failed escape hatch).
    let registered =
        coord
            .delivery
            .request(p_new, tx_type, &[tx_section], t0 + Duration::from_secs(300));
    assert_eq!(
        registered,
        vec![tx_section],
        "exhausted section must be re-requestable in normal delivery path (Scala parity)",
    );
    assert_eq!(
        coord.delivery.status(tx_type, &tx_section),
        ModifierStatus::Requested,
    );
}

#[test]
fn hol_hedge_covers_non_head_of_line_in_window_block() {
    // A stuck section several blocks deep (not best+1) must still be hedged —
    // it gates assembly once the tip catches up. Previously only the
    // head-of-line block was repaired.
    let (mut coord, _chain) = setup_n_pending_blocks_with_window(3, 3);
    let p_old = peer(9030);
    let p_new = peer(9031);
    let t0 = Instant::now();

    // Request only the THIRD pending block's sections (height 103; the
    // head-of-line is 101) from p_old, then let them go stuck.
    let deep_header = mk32(3);
    let sections = coord
        .assembly
        .expected_section_ids(&deep_header)
        .expect("registered sections");
    for (type_id, section_id) in &sections {
        coord.delivery.request(p_old, *type_id, &[*section_id], t0);
    }

    let actions = coord.check_hol_hedges(
        100,
        Duration::from_secs(2),
        t0 + Duration::from_secs(3),
        &[p_new],
    );
    let (tx_sent, ext_sent) = count_by_type(&actions);
    assert!(
        tx_sent >= 1 && ext_sent >= 1,
        "a non-head-of-line in-window block's stuck sections must be hedged, got tx={tx_sent} ext={ext_sent}"
    );
}

#[test]
fn hol_hedge_spreads_reassigns_across_capable_peers() {
    // When one peer holds multiple stuck sections, reassigns spread across
    // capable peers (least-in-flight) instead of piling onto the first.
    let (mut coord, _chain) = setup_n_pending_blocks_with_window(1, 1);
    let p_old = peer(9030);
    let p_a = peer(9031);
    let p_b = peer(9032);
    let t0 = Instant::now();

    let sections = coord
        .assembly
        .expected_section_ids(&mk32(1))
        .expect("registered sections");
    for (type_id, section_id) in &sections {
        coord.delivery.request(p_old, *type_id, &[*section_id], t0);
    }

    let actions = coord.check_hol_hedges(
        100,
        Duration::from_secs(2),
        t0 + Duration::from_secs(3),
        &[p_a, p_b],
    );
    let targets: std::collections::HashSet<_> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { peer, .. } => Some(*peer),
            _ => None,
        })
        .collect();
    assert_eq!(
        targets.len(),
        2,
        "the two hedged sections must land on two distinct capable peers, got {targets:?}"
    );
}

#[test]
fn hol_hedge_win_does_not_failure_mark_the_slow_peer() {
    // Key interaction with #133/#134: when a hedge peer wins the race, the
    // slow original owner must NOT be penalized or body-streak-incremented.
    // `reassign` removes the old peer's inflight entry (keeping it merely
    // late-acceptable), so it never times out and never produces a failure
    // outcome.
    let (mut coord, _chain) = setup_n_pending_blocks_with_window(1, 1);
    let p_slow = peer(9030);
    let p_fast = peer(9031);
    let t0 = Instant::now();

    let tx_type = ModifierTypeId::BlockTransactions.as_byte();
    let tx_section = coord
        .assembly
        .expected_section_ids(&mk32(1))
        .expect("registered sections")
        .into_iter()
        .find_map(|(t, id)| (t == tx_type).then_some(id))
        .expect("tx section");
    coord.delivery.request(p_slow, tx_type, &[tx_section], t0);

    // HOL hedge reassigns the stuck section to p_fast (p_slow stays
    // late-acceptable, not timed out).
    let _ = coord.check_hol_hedges(
        100,
        Duration::from_secs(2),
        t0 + Duration::from_secs(3),
        &[p_fast],
    );

    // p_fast wins the race: credited with a success outcome.
    let win = coord.on_modifier_received(p_fast, tx_type, tx_section, vec![1], t0);
    assert!(
        win.iter().any(|a| matches!(
            a,
            Action::NoteDeliveryOutcome { peer, succeeded: true } if *peer == p_fast
        )),
        "the winning hedge peer must be credited with a success outcome"
    );

    // A later timeout sweep must neither penalize nor failure-mark the slow
    // peer — it only lost the race.
    let sweep = coord.check_timeouts(t0 + Duration::from_secs(20), &[p_fast]);
    assert!(
        !sweep.iter().any(|a| matches!(
            a,
            Action::Penalize {
                peer,
                penalty: Penalty::NonDelivery,
            } if *peer == p_slow
        )),
        "no NonDelivery penalty after a hedge win — the slow peer only lost the race"
    );
    assert!(
        !sweep.iter().any(|a| matches!(
            a,
            Action::NoteDeliveryOutcome {
                succeeded: false,
                ..
            }
        )),
        "no failure outcome after a hedge win — the slow peer must not be penalized"
    );
}

#[test]
fn s3_bucketed_partial_capacity_two_free_slots() {
    // 2 free slots across two types → 1 tx + 1 ext via div_ceil(2/2).
    let cap = ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;
    let (mut coord, chain) =
        setup_n_pending_blocks_with_window(384, ergo_p2p::sync::DOWNLOAD_WINDOW);
    let peers = vec![peer(9030)];
    let now = Instant::now();
    fill_inflight(&mut coord, peers[0], (cap - 2) as u16, now);
    assert_eq!(coord.delivery.available_slots(&peers[0]), 2);

    let actions = coord.request_missing_sections_bucketed(&chain, now, &peers);
    let (tx_sent, ext_sent) = count_by_type(&actions);
    assert_eq!(
        tx_sent, 1,
        "2 free slots should yield tx=1 (div_ceil): tx={tx_sent} ext={ext_sent}"
    );
    assert_eq!(
        ext_sent, 1,
        "2 free slots should yield ext=1: tx={tx_sent} ext={ext_sent}"
    );
}

#[test]
fn s3_bucketed_single_free_slot_still_emits_request() {
    // Regression guard: 1 free slot with old `floor` division gave
    // 0 requests. `div_ceil` ensures a single-slot budget still
    // drives at least one registered request (tx wins by BTreeMap
    // order).
    let cap = ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;
    let (mut coord, chain) =
        setup_n_pending_blocks_with_window(384, ergo_p2p::sync::DOWNLOAD_WINDOW);
    let peers = vec![peer(9030)];
    let now = Instant::now();
    fill_inflight(&mut coord, peers[0], (cap - 1) as u16, now);
    assert_eq!(coord.delivery.available_slots(&peers[0]), 1);

    let actions = coord.request_missing_sections_bucketed(&chain, now, &peers);
    let (tx_sent, ext_sent) = count_by_type(&actions);
    assert_eq!(
        tx_sent + ext_sent,
        1,
        "1 free slot must register exactly one request: tx={tx_sent} ext={ext_sent}"
    );
}

#[test]
fn s3_bucketed_one_sided_demand_uses_full_budget() {
    // When only one section type has demand, balancing must not
    // halve the peer's capacity — give the full budget to the
    // present type so round 1 doesn't leave half the slots idle.
    let (mut coord, chain) =
        setup_n_pending_blocks_with_window(384, ergo_p2p::sync::DOWNLOAD_WINDOW);
    let peers = vec![peer(9030)];
    let now = Instant::now();

    // Mark all BlockTransactions IDs as "have" in the mock chain
    // (so only Extension section demand remains) by computing
    // them and pre-populating the chain. Simpler path: pre-register
    // all tx IDs as received via DeliveryTracker.
    let tx_code = ModifierTypeId::BlockTransactions.as_byte();
    let blocks: Vec<_> = coord
        .sync_state()
        .blocks_to_download()
        .iter()
        .map(|p| p.header_id)
        .collect();
    for hid in &blocks {
        if let Some(sections) = coord.assembly.expected_section_ids(hid) {
            for (tid, sid) in sections {
                if tid == tx_code {
                    // Mark as received so the coordinator skips it
                    // during tx_ids collection.
                    let reg = coord.delivery.request(peers[0], tid, &[sid], now);
                    if !reg.is_empty() {
                        coord.delivery.mark_received(tid, &sid);
                    }
                }
            }
        }
    }
    // Reset peer inflight so capacity is full again.
    for hid in &blocks {
        if let Some(sections) = coord.assembly.expected_section_ids(hid) {
            for (tid, sid) in sections {
                if tid == tx_code {
                    coord.delivery.mark_received(tid, &sid);
                }
            }
        }
    }

    // Fewer free slots than the peer has room for extensions.
    let free = 10;
    let cap = ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;
    fill_inflight(&mut coord, peers[0], (cap - free) as u16, now);

    let actions = coord.request_missing_sections_bucketed(&chain, now, &peers);
    let (tx_sent, ext_sent) = count_by_type(&actions);
    // No tx demand → all budget to ext (up to DeliveryTracker cap).
    assert_eq!(
        tx_sent, 0,
        "no tx demand remains: tx={tx_sent} ext={ext_sent}"
    );
    assert_eq!(
        ext_sent, free,
        "one-sided demand must use full available budget"
    );
}

#[test]
fn s1_bucketed_saturated_peer_skipped_not_stranded() {
    // Invariant: a peer with zero in-flight capacity must not
    // receive a bucket. The earliest IDs should go to the next
    // peer with capacity, not get stranded behind a full peer
    // for multiple rounds.
    let (mut coord, chain) = setup_n_pending_blocks(10);
    let peers = vec![peer(9030), peer(9031)];
    let p_full = peers[0];
    let p_free = peers[1];
    let now = Instant::now();
    let cap = ergo_p2p::delivery::MAX_IN_FLIGHT_PER_PEER;

    // Saturate p_full to its in-flight cap.
    let filler: Vec<[u8; 32]> = (0..cap as u32)
        .map(|i| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    let filled = coord
        .delivery
        .request(p_full, ModifierTypeId::Header.as_byte(), &filler, now);
    assert_eq!(filled.len(), cap, "pre-fill p_full to capacity");

    let actions = coord.request_missing_sections_bucketed(&chain, now, &peers);

    // Every bucket should go to p_free. p_full gets zero.
    let sends_to_full = actions
        .iter()
        .filter(|a| {
            matches!(a,
            Action::SendToPeer { peer, code, .. }
                if *peer == p_full && *code == message::CODE_REQUEST_MODIFIER)
        })
        .count();
    let sends_to_free = actions
        .iter()
        .filter(|a| {
            matches!(a,
            Action::SendToPeer { peer, code, .. }
                if *peer == p_free && *code == message::CODE_REQUEST_MODIFIER)
        })
        .count();
    assert_eq!(
        sends_to_full, 0,
        "saturated peer must get zero buckets, got {sends_to_full}"
    );
    assert!(
        sends_to_free > 0,
        "free peer must absorb the demand, got {sends_to_free}"
    );
}

#[test]
fn s1_bucketed_vs_old_emit_different_shapes() {
    // Coexistence: old method emits 1 send per type_id to single
    // peer (total ≤2). New bucketed method emits one send per
    // (peer, type) bucket (total > 2 when peers ≥ 2 and demand
    // saturates ≥ 2 peers).
    let peers = vec![peer(9030), peer(9031), peer(9032)];
    let p = peers[0];

    let (mut coord_old, chain_old) = setup_n_pending_blocks(30);
    let old_actions = coord_old.request_missing_sections(&chain_old, Instant::now(), |_t| Some(p));
    let old_sends: Vec<PeerId> = old_actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { peer, code, .. } if *code == message::CODE_REQUEST_MODIFIER => {
                Some(*peer)
            }
            _ => None,
        })
        .collect();

    let (mut coord_new, chain_new) = setup_n_pending_blocks(30);
    let new_actions =
        coord_new.request_missing_sections_bucketed(&chain_new, Instant::now(), &peers);
    let new_sends: Vec<PeerId> = new_actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { peer, code, .. } if *code == message::CODE_REQUEST_MODIFIER => {
                Some(*peer)
            }
            _ => None,
        })
        .collect();

    assert_eq!(
        old_sends.len(),
        2,
        "old method: 1 send per type to single peer, got {}",
        old_sends.len()
    );
    assert!(old_sends.iter().all(|pp| *pp == p));

    assert!(
        new_sends.len() > 2,
        "new method: multiple sends across peers, got {}",
        new_sends.len()
    );
    let unique: std::collections::HashSet<_> = new_sends.iter().collect();
    assert!(
        unique.len() >= 2,
        "new method must spread across peers, got {unique:?}"
    );
}

/// Opaque unparseable bytes (blake2b256 is still a stable tip id).
/// Used only for the Unknown/unparseable-tip path.
fn fake_header_bytes(id: [u8; 32]) -> Vec<u8> {
    id.to_vec()
}

/// Well-formed V2 SyncInfo header bytes at `height`, salted so distinct
/// peers get distinct tip ids. Classification requires a real parse.
fn parseable_header_at(height: u32, salt: u8) -> (Vec<u8>, [u8; 32]) {
    use ergo_primitives::digest::{ADDigest, Digest32, ModifierId};
    use ergo_primitives::group_element::GroupElement;
    use ergo_ser::autolykos::AutolykosSolution;
    use ergo_ser::header::{serialize_header, Header};

    let root = |seed: u8| {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&height.to_be_bytes());
        b[4] = salt;
        b[5] = seed;
        b
    };
    let mut parent = [0u8; 32];
    parent[0] = salt;
    let mut state_root_bytes = [0u8; 33];
    state_root_bytes[0] = salt;
    let mut nonce = [0xAAu8; 8];
    nonce[0] = salt;
    let header = Header {
        version: 2,
        parent_id: ModifierId::from_bytes(parent),
        ad_proofs_root: Digest32::from_bytes(root(0xAD)),
        state_root: ADDigest::from_bytes(state_root_bytes),
        transactions_root: Digest32::from_bytes(root(0x77)),
        timestamp: 1_700_000_000_000 + u64::from(height),
        // Difficulty 1, so the solution satisfies its own target.
        n_bits: 0x0101_0000,
        height,
        extension_root: Digest32::from_bytes(root(0xEE)),
        votes: [0u8; 3],
        unparsed_bytes: vec![],
        solution: AutolykosSolution::V2 {
            pk: GroupElement::from_bytes([0x02; 33]),
            nonce,
        },
    };
    let (bytes, id) = serialize_header(&header).expect("serialize test header");
    (bytes, *id.as_bytes())
}

#[test]
fn on_sync_info_v2_younger_emits_inv_with_continuation_ids() {
    // Setup: peer's tip is on our best chain at height 100, our tip
    // is at height 105. We expect Inv(Header) with ids for heights
    // 101..=105 (5 entries) sent to the peer.
    let mut chain = MockChain::new(105, 100);
    // Set up our chain at heights 100..=105
    let mut our_ids = Vec::new();
    for h in 100u32..=105 {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&h.to_be_bytes());
        id[4] = b'O'; // mark as ours
        chain.add_best_chain_header(h, id);
        our_ids.push(id);
    }
    chain.best_header_id = our_ids[5]; // h=105 is our tip

    // Peer sends a parseable V2 tip at h=100; register that tip id on
    // our best chain so compareV2 classifies Younger.
    let (peer_bytes, peer_tip_id) = parseable_header_at(100, 0xAB);
    chain.height_to_id.insert(100, peer_tip_id);
    chain.id_to_height.insert(peer_tip_id, 100);
    chain.best_chain_ids.insert(peer_tip_id);
    chain.known_headers.insert(peer_tip_id);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![peer_bytes],
        },
        &chain,
        Instant::now(),
    );

    // Expect at least one SendToPeer with code=CODE_INV containing
    // header IDs for heights 101..=105.
    let inv_action = actions
        .iter()
        .find(|a| {
            matches!(a,
                Action::SendToPeer { code, .. } if *code == message::CODE_INV
            )
        })
        .expect("expected CODE_INV action for Younger peer");
    let payload = match inv_action {
        Action::SendToPeer { payload, .. } => payload,
        _ => unreachable!(),
    };
    let inv = ergo_p2p::message::deserialize_inv(payload).unwrap();
    assert_eq!(
        inv.type_id,
        ergo_p2p::types::ModifierTypeId::Header.as_byte()
    );
    // 5 IDs: heights 101, 102, 103, 104, 105
    assert_eq!(
        inv.ids.len(),
        5,
        "expected 5 continuation IDs (h=101..=105), got {}",
        inv.ids.len()
    );
    for (i, id) in inv.ids.iter().enumerate() {
        let expected_h = 101 + i as u32;
        assert_eq!(
            *id,
            our_ids[(expected_h - 100) as usize],
            "id at index {i} (h={expected_h}) doesn't match our chain"
        );
    }
}

#[test]
fn on_sync_info_v2_equal_no_inv() {
    // Peer's tip == our tip → Equal, no Inv emitted.
    let mut chain = MockChain::new(100, 100);
    let (peer_bytes, our_tip_id) = parseable_header_at(100, 0x77);
    chain.best_header_id = our_tip_id;
    chain.add_best_chain_header(100, our_tip_id);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![peer_bytes],
        },
        &chain,
        Instant::now(),
    );

    let inv_count = actions
        .iter()
        .filter(|a| {
            matches!(a,
                Action::SendToPeer { code, .. } if *code == message::CODE_INV
            )
        })
        .count();
    assert_eq!(inv_count, 0, "Equal peer must not get an Inv extension");
}

// ----- caught-up-to-peers headers-synced fallback -----

/// A MockChain whose tip == the returned peer bytes' id, so a peer echoing
/// those bytes classifies as `Equal` (header-id + height match).
fn equal_tip_chain() -> (MockChain, Vec<u8>) {
    let mut chain = MockChain::new(100, 100);
    let (peer_bytes, our_tip_id) = parseable_header_at(100, 0x77);
    chain.best_header_id = our_tip_id;
    chain.add_best_chain_header(100, our_tip_id);
    (chain, peer_bytes)
}

fn note_equal_peer(
    coord: &mut SyncCoordinator,
    chain: &MockChain,
    bytes: &[u8],
    port: u16,
    now: Instant,
) {
    coord.on_sync_info(
        peer(port),
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![bytes.to_vec()],
        },
        chain,
        now,
    );
}

#[test]
fn caught_up_fallback_flips_latch_with_multiple_equal_and_no_older() {
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    assert!(!coord.sync_state().headers_chain_synced());

    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9031, t0);
    assert!(
        !coord.sync_state().headers_chain_synced(),
        "on_sync_info must not flip the latch on its own"
    );

    assert!(
        coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "two fresh Equal peers and no Older must flip the latch"
    );
    assert!(coord.sync_state().headers_chain_synced());
    assert!(
        !coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "already-synced must be a no-op (returns false)"
    );
}

#[test]
fn caught_up_fallback_discounts_equal_against_a_superseded_tip() {
    // Equal is relative to the tip it was observed against. If our tip
    // advances/reorgs, those (still time-fresh) Equal snapshots must not be
    // counted as confirming the NEW tip.
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9031, t0);

    // Our tip is now a different header than the one those peers confirmed.
    let new_tip = [0xEEu8; 32];
    assert_ne!(new_tip, chain.best_header_id);
    assert!(
        !coord.try_mark_caught_up_to_peers(t0, new_tip),
        "Equal observed against the old tip must not confirm a superseded tip"
    );
    // Against the tip they actually observed, they still count.
    assert!(coord.try_mark_caught_up_to_peers(t0, chain.best_header_id));
}

#[test]
fn caught_up_fallback_requires_multiple_equal_peers() {
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    assert!(
        !coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "a single Equal peer must not flip the latch (one stale/lying peer guard)"
    );
}

#[test]
fn caught_up_fallback_tolerates_a_single_noisy_older_peer() {
    // The DoS guard: a single peer claiming a higher tip is classified
    // Older, but two honest Equal peers outnumber it, so the fallback
    // still flips (the stall isn't held hostage by one noisy peer).
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9031, t0);
    let (older_bytes, _) = parseable_header_at(200, 0x99);
    note_equal_peer(&mut coord, &chain, &older_bytes, 9032, t0);
    assert!(
        coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "two Equal peers must outvote one noisy Older peer and flip the latch"
    );
}

#[test]
fn caught_up_fallback_blocked_when_older_peers_outnumber_equal() {
    // A genuine majority ahead of us (real mid-IBD) must still defer the flip.
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9031, t0);
    // Three peers ahead of us (Older) > two Equal.
    for (i, port) in [9032u16, 9033, 9034].iter().enumerate() {
        let (older_bytes, _) = parseable_header_at(200, 0x90 + i as u8);
        note_equal_peer(&mut coord, &chain, &older_bytes, *port, t0);
    }
    assert!(
        !coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "an Older majority (we're genuinely behind) must defer the flip"
    );
}

/// A chain with our tip at height 105 plus a lower header at 100 on our best
/// chain. A peer echoing the height-105 bytes reads `Equal`; one echoing the
/// height-100 bytes reads `Younger` (lower tip height).
fn tip_chain_with_lower_overlap() -> (MockChain, Vec<u8>, Vec<u8>) {
    let mut chain = MockChain::new(105, 105);
    let (equal_bytes, tip_id) = parseable_header_at(105, 0x55);
    chain.best_header_id = tip_id;
    chain.add_best_chain_header(105, tip_id);
    let (younger_bytes, younger_id) = parseable_header_at(100, 0x44);
    chain.add_best_chain_header(100, younger_id);
    (chain, equal_bytes, younger_bytes)
}

#[test]
fn caught_up_fallback_blocked_when_younger_peers_are_a_majority() {
    // A peer slightly ahead with an overlapping `[H+1, H, ...]` SyncInfo
    // classifies as Younger, NOT Older. The majority test must count every
    // non-Equal fresh peer, so two Equal peers must not outvote three
    // Younger ones.
    let (chain, equal_bytes, younger_bytes) = tip_chain_with_lower_overlap();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &equal_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &equal_bytes, 9031, t0);
    for port in [9032u16, 9033, 9034] {
        note_equal_peer(&mut coord, &chain, &younger_bytes, port, t0);
    }
    assert!(
        !coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "Equal must be a strict majority of ALL fresh peers (Younger peers count)"
    );
}

#[test]
fn caught_up_fallback_suppressed_in_headers_only_mode() {
    // Mode 6 (headers-only) must never start block-section download, even
    // when fully caught up — the fallback must not open the latch there.
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new_with_window_and_mode(0, 100, true);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9031, t0);
    assert!(
        !coord.try_mark_caught_up_to_peers(t0, chain.best_header_id),
        "headers-only mode must not flip the latch via the caught-up fallback"
    );
    assert!(!coord.sync_state().headers_chain_synced());
}

#[test]
fn caught_up_fallback_ignores_stale_observations() {
    let (chain, peer_bytes) = equal_tip_chain();
    let mut coord = SyncCoordinator::new(0);
    let t0 = Instant::now();
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9030, t0);
    note_equal_peer(&mut coord, &chain, &peer_bytes, 9031, t0);
    // Past the freshness window, those Equal observations no longer count.
    let later = t0 + Duration::from_secs(31);
    assert!(
        !coord.try_mark_caught_up_to_peers(later, chain.best_header_id),
        "stale Equal observations must not flip the latch"
    );
}

#[test]
fn on_sync_info_v2_unparseable_tip_classifies_unknown() {
    // Unparseable tip bytes must not guess Equal/Younger/Older.
    let mut chain = MockChain::new(100, 100);
    chain.best_header_id = [42u8; 32];
    chain.add_best_chain_header(100, [42u8; 32]);

    let unknown_bytes = fake_header_bytes([0xFFu8; 32]);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![unknown_bytes],
        },
        &chain,
        Instant::now(),
    );

    let status = coord
        .peer_sync_snapshots()
        .get(&p)
        .expect("peer snapshot recorded")
        .status;
    assert_eq!(status, ergo_p2p::sync::PeerChainStatus::Unknown);
    let inv_count = actions
        .iter()
        .filter(|a| {
            matches!(a,
                Action::SendToPeer { code, .. } if *code == message::CODE_INV
            )
        })
        .count();
    assert_eq!(inv_count, 0, "Unknown must not emit Inv extension");
}

#[test]
fn on_sync_info_v2_offchain_tip_with_older_common_classifies_older() {
    // Peer's TIP (newest header) is off our chain, but an OLDER header of
    // theirs IS on our chain (they forked/advanced above a shared ancestor).
    // Classification keys on tip height: peer tip height > ours → Older.
    let mut chain = MockChain::new(105, 105);
    for h in 100u32..=105 {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&h.to_be_bytes());
        id[4] = b'O';
        chain.add_best_chain_header(h, id);
    }

    let (common_bytes, common_id) = parseable_header_at(102, 0xC0);
    chain.height_to_id.insert(102, common_id);
    chain.id_to_height.insert(common_id, 102);
    chain.best_chain_ids.insert(common_id);
    chain.known_headers.insert(common_id);

    // Peer's tip: higher height, not in our store (no score refine).
    let (tip_bytes, _) = parseable_header_at(200, 0xEE);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![tip_bytes, common_bytes], // newest-first
        },
        &chain,
        Instant::now(),
    );

    let status = coord
        .peer_sync_snapshots()
        .get(&p)
        .expect("peer snapshot recorded")
        .status;
    assert_eq!(
        status,
        ergo_p2p::sync::PeerChainStatus::Older,
        "off-chain tip above a shared ancestor must classify Older, not Younger",
    );
}

#[test]
fn on_sync_info_v2_younger_caps_at_400_ids() {
    // If our chain is way ahead of the common point, the extension
    // must be capped at MAX_INV_OBJECTS = 400.
    let mut chain = MockChain::new(1000, 1000);
    // Build chain at heights 100..=1000
    for h in 100u32..=1000 {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&h.to_be_bytes());
        id[4] = b'C';
        chain.add_best_chain_header(h, id);
    }

    let (peer_bytes, peer_tip_id) = parseable_header_at(100, 0x11);
    chain.height_to_id.insert(100, peer_tip_id);
    chain.id_to_height.insert(peer_tip_id, 100);
    chain.best_chain_ids.insert(peer_tip_id);
    chain.known_headers.insert(peer_tip_id);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![peer_bytes],
        },
        &chain,
        Instant::now(),
    );

    let payload = actions
        .iter()
        .find_map(|a| match a {
            Action::SendToPeer { code, payload, .. } if *code == message::CODE_INV => {
                Some(payload.clone())
            }
            _ => None,
        })
        .expect("expected Inv extension");
    let inv = ergo_p2p::message::deserialize_inv(&payload).unwrap();
    assert_eq!(
        inv.ids.len(),
        400,
        "extension capped at 400 IDs, got {}",
        inv.ids.len()
    );
}

// ---- Transaction flow ----

#[test]
fn request_transactions_sends_serialized_request_modifier() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let (actions, requested) = coord.request_transactions(peer(1), &[mk(10), mk(11)], now);
    assert_eq!(actions.len(), 1);
    assert_eq!(requested, 2, "both fresh ids should be reported requested");
    match &actions[0] {
        Action::SendToPeer {
            peer: p,
            code,
            payload,
        } => {
            assert_eq!(*p, peer(1));
            assert_eq!(*code, message::CODE_REQUEST_MODIFIER);
            let parsed = message::deserialize_inv(payload).unwrap();
            assert_eq!(parsed.type_id, ModifierTypeId::Transaction.as_byte());
            assert_eq!(parsed.ids.len(), 2);
        }
        other => panic!("expected SendToPeer, got {other:?}"),
    }
}

#[test]
fn request_transactions_dedupes_against_in_flight() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let (_, first) = coord.request_transactions(peer(1), &[mk(20), mk(21)], now);
    assert_eq!(first, 2, "both ids registered on the first request");
    // Same ids from a different peer: DeliveryTracker should
    // filter them as already in-flight, leaving nothing to
    // register and thus no SendToPeer action and a zero count.
    let (actions, requested) = coord.request_transactions(peer(2), &[mk(20), mk(21)], now);
    assert!(actions.is_empty());
    assert_eq!(
        requested, 0,
        "in-flight ids must not be re-counted as requested",
    );
}

#[test]
fn on_transaction_received_accepts_from_requesting_peer() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let _ = coord.request_transactions(peer(1), &[mk(30)], now);
    let verdict = coord.on_transaction_received(peer(1), &mk(30), now);
    assert!(matches!(
        verdict,
        ergo_p2p::delivery::DeliveryAction::Accept
    ));
}

#[test]
fn on_transaction_received_rejects_unsolicited() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    // Peer sends a tx we never requested.
    let verdict = coord.on_transaction_received(peer(9), &mk(99), now);
    assert!(matches!(
        verdict,
        ergo_p2p::delivery::DeliveryAction::RejectSpam
    ));
}

#[test]
fn on_transaction_received_ignores_duplicate_after_accept() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let _ = coord.request_transactions(peer(1), &[mk(40)], now);
    let _ = coord.on_transaction_received(peer(1), &mk(40), now);
    coord.on_transaction_outcome(peer(1), &mk(40), TxDelivery::Settled, now);
    let verdict = coord.on_transaction_received(peer(1), &mk(40), now);
    assert!(matches!(
        verdict,
        ergo_p2p::delivery::DeliveryAction::Ignore
    ));
}

#[test]
fn request_transactions_empty_ids_emits_nothing() {
    let mut coord = SyncCoordinator::new(0);
    let (actions, requested) = coord.request_transactions(peer(1), &[], Instant::now());
    assert!(actions.is_empty());
    assert_eq!(requested, 0, "no ids → nothing requested");
}

// ----- verify_section_modifier_id (Scala-parity receive-time check) -----

#[test]
fn verify_section_modifier_id_accepts_canonical_ad_proofs() {
    // Round-trip an ADProofs section: serialize, compute expected
    // section_id, hand both to the verifier. ADProofs is the simplest
    // test surface since its content digest is just
    // blake2b256(proof_bytes).
    use ergo_primitives::digest::{blake2b256, ModifierId};
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::modifier_id::{compute_section_id, TYPE_AD_PROOFS};

    let header_id = [0x42u8; 32];
    let proof_bytes = vec![0xAA, 0xBB, 0xCC, 0xDD];
    let content_digest = *blake2b256(&proof_bytes).as_bytes();
    let expected_id = compute_section_id(TYPE_AD_PROOFS, &header_id, &content_digest);

    let mut w = VlqWriter::new();
    ergo_ser::ad_proofs::write_ad_proofs(
        &mut w,
        &ergo_ser::ad_proofs::ADProofs {
            header_id: ModifierId::from_bytes(header_id),
            proof_bytes,
        },
    );
    let wire = w.result();

    assert!(
        verify_section_modifier_id(TYPE_AD_PROOFS, &expected_id, &wire).is_ok(),
        "canonical ADProofs bytes must match recomputed section_id",
    );
}

#[test]
fn verify_section_modifier_id_rejects_wrong_modifier_id() {
    // Build canonical ADProofs but claim a different modifier_id —
    // Scala parity: this is the "peer sent bytes that don't hash to
    // the ID they claimed" case that triggers a Misbehavior penalty.
    use ergo_primitives::digest::ModifierId;
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::modifier_id::TYPE_AD_PROOFS;

    let mut w = VlqWriter::new();
    ergo_ser::ad_proofs::write_ad_proofs(
        &mut w,
        &ergo_ser::ad_proofs::ADProofs {
            header_id: ModifierId::from_bytes([0x42u8; 32]),
            proof_bytes: vec![0xAA, 0xBB],
        },
    );
    let wire = w.result();

    let wrong_id = [0xFFu8; 32];
    let result = verify_section_modifier_id(TYPE_AD_PROOFS, &wrong_id, &wire);
    assert!(result.is_err(), "wrong modifier_id must fail");
    assert!(
        result.as_ref().unwrap_err().contains("recomputed"),
        "error must explain the mismatch: {result:?}",
    );
}

#[test]
fn verify_section_modifier_id_rejects_garbage_bytes() {
    // Bytes that don't even parse as a valid section — Scala's
    // `parseBytesTry` catches this same case and penalizes.
    use ergo_ser::modifier_id::TYPE_BLOCK_TRANSACTIONS;
    let result = verify_section_modifier_id(TYPE_BLOCK_TRANSACTIONS, &[0u8; 32], &[1, 2, 3]);
    assert!(result.is_err(), "garbage bytes must fail to parse");
}

#[test]
fn verify_section_modifier_id_rejects_unknown_section_type() {
    // Type-spoof defense: `is_block_section(type_id_byte)` returns
    // `true` for any `type_id >= 50`, but only 102/104/108 have a
    // canonical receive-time check here. A peer claiming `type_id =
    // 255` must not bypass the gate — verify rejects unknown types
    // so the caller penalizes instead of letting bytes through.
    let result = verify_section_modifier_id(255, &[0u8; 32], &[1, 2, 3]);
    assert!(result.is_err(), "unknown section type must be rejected");
    assert!(
        result
            .as_ref()
            .unwrap_err()
            .contains("unknown section type"),
        "error must name the unknown type: {result:?}",
    );
}

#[test]
fn verify_section_modifier_id_rejects_trailing_bytes() {
    // Scala's `parseBytesTry` also rejects canonical-prefix-plus-junk
    // payloads. Serialize a valid ADProofs, then append garbage; the
    // parse succeeds but `r.remaining() != 0` must trigger an Err so
    // the peer doesn't get to smuggle bytes past the gate.
    use ergo_primitives::digest::{blake2b256, ModifierId};
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::modifier_id::{compute_section_id, TYPE_AD_PROOFS};

    let header_id = [0x42u8; 32];
    let proof_bytes = vec![0xAA, 0xBB];
    let content_digest = *blake2b256(&proof_bytes).as_bytes();
    let expected_id = compute_section_id(TYPE_AD_PROOFS, &header_id, &content_digest);

    let mut w = VlqWriter::new();
    ergo_ser::ad_proofs::write_ad_proofs(
        &mut w,
        &ergo_ser::ad_proofs::ADProofs {
            header_id: ModifierId::from_bytes(header_id),
            proof_bytes,
        },
    );
    let mut wire_plus_junk = w.result();
    wire_plus_junk.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let result = verify_section_modifier_id(TYPE_AD_PROOFS, &expected_id, &wire_plus_junk);
    assert!(result.is_err(), "trailing bytes must be rejected");
    assert!(
        result.as_ref().unwrap_err().contains("trailing bytes"),
        "error must name the trailing-bytes case: {result:?}",
    );
}

// ----- first-deliverer accumulation -----

/// `on_header_validated` records the delivering peer for the accepted
/// header into the drain buffer that the node folds into its first-
/// deliverer ring. The observation is recorded for EVERY accepted header
/// (here on a pre-synced coordinator that takes the early return before
/// any section request), and `take_first_deliverers` drains it once.
#[test]
fn on_header_validated_accumulates_first_deliverer_and_drains_once() {
    // best_full_block_height 0, stale-by-default timestamp keeps the
    // coordinator below headers_chain_synced — exercises the early-return
    // path, proving the observation is recorded BEFORE the section gates.
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let p = peer(9030);
    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));

    // Stale timestamp (epoch) so headers_chain_synced stays false.
    let _ = coord.on_header_validated(p, mk(1), 1, 0, expected, true, now);

    let drained = coord.take_first_deliverers();
    assert_eq!(
        drained,
        vec![(mk(1), p)],
        "the accepted header's delivering peer must be recorded",
    );
    // Draining is destructive — a second drain is empty.
    assert!(
        coord.take_first_deliverers().is_empty(),
        "take_first_deliverers must drain (mem::take) the buffer",
    );
}

// ----- Tier-1 P2P parity: sync subset selection + conditional NonDelivery -----

fn seed_peer_status(
    coord: &mut SyncCoordinator,
    p: PeerId,
    status: ergo_p2p::sync::PeerChainStatus,
    now: Instant,
) {
    coord.peer_sync.insert(
        p,
        PeerSyncSnapshot {
            status,
            peer_height: Some(100),
            height_from_header: false,
            observed_at: now,
            observed_best_header_id: [0u8; 32],
        },
    );
}

#[test]
fn has_older_peers_tracks_header_sync_regime() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    assert!(
        !coord.has_older_peers(),
        "no snapshots ⇒ stable regime (no seniors)"
    );
    seed_peer_status(
        &mut coord,
        peer(9030),
        ergo_p2p::sync::PeerChainStatus::Equal,
        now,
    );
    assert!(!coord.has_older_peers());
    seed_peer_status(
        &mut coord,
        peer(9031),
        ergo_p2p::sync::PeerChainStatus::Older,
        now,
    );
    assert!(coord.has_older_peers(), "one Older peer ⇒ IBD regime");
}

#[test]
fn peers_to_sync_with_prefers_outdated() {
    // Scala peersToSyncWith: when any peer is outdated (> SyncThreshold),
    // sync with those only — Equal/Younger/etc. that are fresh are skipped.
    let mut coord = SyncCoordinator::new(0);
    let base = Instant::now();
    let now = base + ergo_p2p::sync::SYNC_THRESHOLD + Duration::from_secs(1);
    let outdated = peer(9030);
    let fresh_equal = peer(9031);
    seed_peer_status(
        &mut coord,
        outdated,
        ergo_p2p::sync::PeerChainStatus::Equal,
        now,
    );
    seed_peer_status(
        &mut coord,
        fresh_equal,
        ergo_p2p::sync::PeerChainStatus::Equal,
        now,
    );
    // Outdated = last send older than SYNC_THRESHOLD.
    coord.sync_state_mut().mark_sync_sent(outdated, base);
    coord.sync_state_mut().mark_sync_sent(fresh_equal, now);

    let selected = coord.peers_to_sync_with(&[outdated, fresh_equal], now, 0);
    assert_eq!(selected, vec![outdated]);
}

#[test]
fn peers_to_sync_with_unknown_one_older_all_fork() {
    // Non-outdated branch: Unknown + one random Older + all Fork,
    // filtered by MinSyncInterval.
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    let unknown = peer(9030);
    let older_a = peer(9031);
    let older_b = peer(9032);
    let fork = peer(9033);
    let equal = peer(9034);
    seed_peer_status(
        &mut coord,
        unknown,
        ergo_p2p::sync::PeerChainStatus::Unknown,
        now,
    );
    seed_peer_status(
        &mut coord,
        older_a,
        ergo_p2p::sync::PeerChainStatus::Older,
        now,
    );
    seed_peer_status(
        &mut coord,
        older_b,
        ergo_p2p::sync::PeerChainStatus::Older,
        now,
    );
    seed_peer_status(&mut coord, fork, ergo_p2p::sync::PeerChainStatus::Fork, now);
    seed_peer_status(
        &mut coord,
        equal,
        ergo_p2p::sync::PeerChainStatus::Equal,
        now,
    );

    let connected = vec![unknown, older_a, older_b, fork, equal];
    // seed=0 → first Older in sorted order (older_a < older_b by port).
    let selected = coord.peers_to_sync_with(&connected, now, 0);
    assert!(selected.contains(&unknown), "Unknown must be selected");
    assert!(selected.contains(&fork), "Fork must be selected");
    assert!(
        selected.contains(&older_a) && !selected.contains(&older_b),
        "exactly one Older (seed 0 → older_a); got {selected:?}"
    );
    assert!(!selected.contains(&equal), "Equal must not be selected");

    // MinSyncInterval filter: after a recent send, that peer drops out.
    coord.sync_state_mut().mark_sync_sent(unknown, now);
    let selected2 = coord.peers_to_sync_with(&connected, now + Duration::from_secs(1), 0);
    assert!(
        !selected2.contains(&unknown),
        "peer within MinSyncInterval must be filtered out"
    );
}

#[test]
fn single_peer_ibd_reciprocal_syncinfo_bypasses_min_interval() {
    // Single-peer IBD progress depends on reciprocal SyncInfo replies
    // (Scala sendSyncToPeer from processSync), which must NOT be gated
    // by MinSyncInterval. After we just sent SyncInfo, an inbound Older
    // SyncInfo must still elicit our reply.
    let mut chain = MockChain::new(100, 100);
    chain.best_header_id = [42u8; 32];
    chain.add_best_chain_header(100, [42u8; 32]);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9030);
    let now = Instant::now();
    // Simulate a proactive send just now — MinSyncInterval would block
    // peers_to_sync_with, but reciprocal replies ignore that floor.
    coord.sync_state_mut().mark_sync_sent(p, now);

    let (older_bytes, _) = parseable_header_at(200, 0xFF);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![older_bytes],
        },
        &chain,
        now + Duration::from_millis(10),
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::SendToPeer { code, .. } if *code == message::CODE_SYNC_INFO
        )),
        "reciprocal SyncInfo must fire for Older even within MinSyncInterval; actions={actions:?}"
    );
    // Proactive subset selection still respects the 20 s floor.
    assert!(
        coord
            .peers_to_sync_with(&[p], now + Duration::from_secs(1), 0)
            .is_empty(),
        "proactive fanout must still respect MinSyncInterval"
    );
}

#[test]
fn timeout_penalizes_when_nothing_received_since_request() {
    // Hard NonDelivery: no modifier accepted since the request → penalty
    // + body-streak failure outcome.
    let mut coord = SyncCoordinator::new(100);
    let now = Instant::now();
    let p = peer(9030);
    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);
    // No subsequent accept → last_modifier_got_time stays None
    // (on_header_validated does not stamp the connectivity clock).

    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[]);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::Penalize { peer, penalty: Penalty::NonDelivery } if *peer == p
        )),
        "hard timeout must NonDelivery-penalize"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::NoteDeliveryOutcome { peer, succeeded: false } if *peer == p
        )),
        "hard body timeout must emit delivery-streak failure"
    );
}

#[test]
fn timeout_no_penalty_when_modifier_received_meanwhile() {
    // Soft NonDelivery gate: another modifier was accepted after the
    // request → re-request without penalty or streak failure.
    let mut coord = SyncCoordinator::new(100);
    let now = Instant::now();
    let p = peer(9030);
    let expected = ExpectedSections::from_header(&mk(1), &mk(10), &mk(11), &mk(12));
    let recent_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    coord.on_header_validated(p, mk(1), 101, recent_ts, expected, true, now);

    // Connectivity clock advances past the request time via a real accept.
    let chain = MockChain::new(101, 100);
    let (other_bytes, _) = parseable_header_at(102, 0x45);
    let other = header_id(&other_bytes);
    let inv = InvData {
        type_id: ModifierTypeId::Header.as_byte(),
        ids: vec![other],
    };
    coord.on_inv(p, &inv, &chain, now);
    coord.on_modifier_received(
        p,
        ModifierTypeId::Header.as_byte(),
        other,
        other_bytes,
        now + Duration::from_secs(1),
    );

    let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
    let actions = coord.check_timeouts(later, &[]);
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::Penalize {
                penalty: Penalty::NonDelivery,
                ..
            }
        )),
        "soft timeout must not NonDelivery-penalize; actions={actions:?}"
    );
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::NoteDeliveryOutcome {
                succeeded: false,
                ..
            }
        )),
        "soft timeout must not emit delivery-streak failure"
    );
}

// ---- PR #237 review follow-ups ----

#[test]
fn accepted_tx_advances_last_modifier_got_time() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    assert!(coord.last_modifier_got_time.is_none());
    let _ = coord.request_transactions(peer(1), &[mk(50)], now);
    let verdict = coord.on_transaction_received(peer(1), &mk(50), now);
    assert!(matches!(
        verdict,
        ergo_p2p::delivery::DeliveryAction::Accept
    ));
    // Scala lastModifierGotTime parity: an accepted tx must feed the
    // NonDelivery gate's connectivity clock, exactly like an accepted
    // header/body via on_modifier_received.
    assert_eq!(coord.last_modifier_got_time, Some(now));
}

#[test]
fn ignored_and_rejected_tx_do_not_advance_last_modifier_got_time() {
    let mut coord = SyncCoordinator::new(0);
    let now = Instant::now();
    // Unsolicited → RejectSpam.
    let _ = coord.on_transaction_received(peer(9), &mk(99), now);
    assert!(coord.last_modifier_got_time.is_none());
}

#[test]
fn on_sync_info_v2_empty_headers_classifies_younger() {
    // Empty SyncInfoV2 must reach the comparator's empty-rule (Younger,
    // Scala parity) instead of being shadowed into Unknown by the
    // unparseable-tip guard.
    let mut chain = MockChain::new(100, 100);
    let (_peer_bytes, tip_id) = parseable_header_at(100, 0x11);
    chain.best_header_id = tip_id;
    chain.add_best_chain_header(100, tip_id);

    let mut coord = SyncCoordinator::new(0);
    let p = peer(9040);
    let _ = coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V2 { headers: vec![] },
        &chain,
        Instant::now(),
    );
    let status = coord.peer_sync.get(&p).expect("snapshot recorded").status;
    assert_eq!(
        status,
        ergo_p2p::sync::PeerChainStatus::Younger,
        "empty V2 headers must classify the peer as Younger, got {status:?}"
    );
    // Sanity anchor for the same code path: a NON-empty message with an
    // unparseable tip stays Unknown (the guard this fix must not erase).
    let mut coord2 = SyncCoordinator::new(1);
    let p2 = peer(9041);
    let _ = coord2.on_sync_info(
        p2,
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![vec![0xff, 0x00]],
        },
        &chain,
        Instant::now(),
    );
    let status2 = coord2.peer_sync.get(&p2).expect("snapshot recorded").status;
    assert_eq!(status2, ergo_p2p::sync::PeerChainStatus::Unknown);
}

#[test]
fn peer_height_source_follows_observed_message_not_negotiated_version() {
    let mut chain = MockChain::new(100, 100);
    let (_, local_id) = parseable_header_at(100, 0x11);
    chain.best_header_id = local_id;
    chain.add_best_chain_header(100, local_id);
    let (remote_header, _) = parseable_header_at(101, 0x22);
    let mut coord = SyncCoordinator::new(0);
    let p = peer(9050);
    let now = Instant::now();
    coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V1 {
            header_ids: vec![local_id],
        },
        &chain,
        now,
    );
    let observation = coord.peer_sync.get(&p).unwrap();
    assert_eq!(observation.peer_height, Some(100));
    assert!(!observation.height_from_header);
    coord.on_sync_info(
        p,
        SyncVersion::V1,
        &SyncInfo::V2 {
            headers: vec![remote_header],
        },
        &chain,
        now,
    );
    let observation = coord.peer_sync.get(&p).unwrap();
    assert_eq!(observation.peer_height, Some(101));
    assert!(observation.height_from_header);
    coord.on_sync_info(
        p,
        SyncVersion::V2,
        &SyncInfo::V1 {
            header_ids: vec![[99; 32]],
        },
        &chain,
        now,
    );
    let observation = coord.peer_sync.get(&p).unwrap();
    assert_eq!(observation.peer_height, None);
    assert!(!observation.height_from_header);
}

#[test]
fn serialization_failure_does_not_stamp_sync_sent() {
    use super::ChainView;

    // A chain whose V1 recent-ids overflow the serializer's cap forces
    // build_sync_info_payload to fail deterministically.
    struct OversizeV1Chain;
    impl ChainView for OversizeV1Chain {
        fn best_header_id(&self) -> [u8; 32] {
            [7u8; 32]
        }
        fn best_header_height(&self) -> u32 {
            100
        }
        fn best_full_block_height(&self) -> u32 {
            100
        }
        fn is_on_best_chain(&self, _header_id: &[u8; 32]) -> bool {
            false
        }
        fn has_header(&self, _header_id: &[u8; 32]) -> bool {
            false
        }
        fn has_block_section(&self, _modifier_id: &[u8; 32]) -> bool {
            false
        }
        fn is_invalid(&self, _header_id: &[u8; 32]) -> bool {
            false
        }
        fn recent_header_ids(&self, _count: usize) -> Vec<[u8; 32]> {
            vec![[0u8; 32]; 1002] // > MAX_SYNC_V1_IDS + 1 => TooManyHeaders
        }
        fn recent_header_bytes(&self, _count: usize) -> Vec<Vec<u8>> {
            Vec::new()
        }
        fn header_id_at_height(&self, _height: u32) -> ergo_state::chain::HeightLookup {
            ergo_state::chain::HeightLookup::AboveTip
        }
        fn header_height_for(&self, _header_id: &[u8; 32]) -> Option<u32> {
            None
        }
        fn best_header_score(&self) -> Vec<u8> {
            Vec::new()
        }
        fn header_score_for(&self, _header_id: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
    }

    let now = Instant::now();
    let mut coord = SyncCoordinator::new(0);
    let p = peer(9042);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V1,
        &SyncInfo::V1 {
            header_ids: vec![[9u8; 32]],
        },
        &OversizeV1Chain,
        now,
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::SendToPeer { .. })),
        "a failed serialization must not emit a send"
    );
    // The failure path must NOT stamp the peer: not_synced_or_outdated
    // stays true so the next inbound SyncInfo retries the reply.
    assert!(coord.sync_state_mut().not_synced_or_outdated(p, now));
}

fn height_id(height: u32) -> [u8; 32] {
    let mut id = [0; 32];
    id[28..].copy_from_slice(&height.to_be_bytes());
    id
}

#[test]
fn v1_producer_matches_pinned_scala_counts_endpoints_and_order() {
    let data = include_str!("../../../test-vectors/ergo-p2p/sync-v1/observations.tsv");
    let mut checked = 0;
    for line in data.lines().filter(|line| line.starts_with("producer\t")) {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields.len(), 5);
        let height: u32 = fields[1].parse().unwrap();
        let mut chain = MockChain::new(height, 0);
        chain.best_header_id = height_id(height);
        for h in 1..=height {
            chain.add_best_chain_header(h, height_id(h));
        }
        chain.recent_ids = (1..=height).rev().map(height_id).collect();
        let payload = build_sync_info_payload(SyncVersion::V1, &chain).unwrap();
        let SyncInfo::V1 { header_ids } = message::deserialize_sync_info(&payload).unwrap() else {
            panic!("V1 payload")
        };
        assert_eq!(header_ids.len(), fields[2].parse::<usize>().unwrap());
        assert_eq!(
            header_ids
                .first()
                .map(hex::encode)
                .unwrap_or_else(|| "-".into()),
            fields[3]
        );
        assert_eq!(
            header_ids
                .last()
                .map(hex::encode)
                .unwrap_or_else(|| "-".into()),
            fields[4]
        );
        assert!(header_ids.windows(2).all(|ids| ids[0] < ids[1]));
        checked += 1;
    }
    assert_eq!(checked, 4);
}

#[test]
fn v1_inbound_common_point_uses_newest_known_id() {
    let mut chain = MockChain::new(3, 0);
    chain.best_header_id = height_id(3);
    for h in 1..=3 {
        chain.add_best_chain_header(h, height_id(h));
    }
    let p = peer(9030);
    let mut coord = SyncCoordinator::new(0);
    let actions = coord.on_sync_info(
        p,
        SyncVersion::V1,
        &SyncInfo::V1 {
            header_ids: vec![[0; 32], height_id(1), height_id(2)],
        },
        &chain,
        Instant::now(),
    );
    assert_eq!(coord.peer_sync[&p].peer_height, Some(2));
    let inventories: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { code, payload, .. } if *code == message::CODE_INV => {
                Some(message::deserialize_inv(payload).unwrap().ids)
            }
            _ => None,
        })
        .collect();
    assert_eq!(inventories, vec![vec![height_id(3)]]);
}

#[test]
fn empty_and_pregenesis_peers_receive_initial_continuation() {
    let mut chain = MockChain::new(3, 0);
    chain.best_header_id = height_id(3);
    for h in 1..=3 {
        chain.add_best_chain_header(h, height_id(h));
    }
    let v1 = |header_ids| (SyncVersion::V1, SyncInfo::V1 { header_ids });
    for (version, sync_info) in [
        v1(Vec::new()),
        v1(vec![[0; 32], [99; 32]]),
        (SyncVersion::V2, SyncInfo::V2 { headers: vec![] }),
    ] {
        let mut coord = SyncCoordinator::new(0);
        let actions = coord.on_sync_info(peer(9030), version, &sync_info, &chain, Instant::now());
        let inventories: Vec<_> = actions
            .iter()
            .filter_map(|a| match a {
                Action::SendToPeer { code, payload, .. } if *code == message::CODE_INV => {
                    Some(message::deserialize_inv(payload).unwrap().ids)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            inventories,
            vec![vec![height_id(1), height_id(2), height_id(3)]]
        );
    }
    let mut coord = SyncCoordinator::new(0);
    let empty_chain = MockChain::new(0, 0);
    let p = peer(9030);
    coord.on_sync_info(
        p,
        SyncVersion::V1,
        &SyncInfo::V1 {
            header_ids: Vec::new(),
        },
        &empty_chain,
        Instant::now(),
    );
    assert_eq!(
        coord.peer_sync[&p].status,
        ergo_p2p::sync::PeerChainStatus::Equal
    );
}

#[test]
fn on_inv_skips_sections_of_unknown_blocks_and_duplicate_ids() {
    let mut coord = SyncCoordinator::new(0);
    let mut chain = MockChain::new(10, 10);
    register_block_with_section(&mut coord, 9, mk(1));
    // mk(4) belongs to a stored header whose block this node does not need.
    chain.section_heights.insert(mk(4), 9);
    let now = Instant::now();
    let p = peer(9030);

    // mk(2) is not a section of any header we hold; mk(1) is listed twice.
    let inv = InvData {
        type_id: ModifierTypeId::BlockTransactions.as_byte(),
        ids: vec![mk(2), mk(4), mk(1), mk(1)],
    };
    let actions = coord.on_inv(p, &inv, &chain, now);
    let requested: Vec<[u8; 32]> = actions
        .iter()
        .filter_map(|a| match a {
            Action::SendToPeer { code, payload, .. } if *code == message::CODE_REQUEST_MODIFIER => {
                Some(message::deserialize_inv(payload).unwrap().ids)
            }
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(requested, vec![mk(1)]);
    assert_eq!(
        coord
            .delivery()
            .status(ModifierTypeId::BlockTransactions.as_byte(), &mk(2)),
        ModifierStatus::Unknown
    );

    // A transaction-typed or unknown-typed Inv is not fetched here.
    for type_id in [ModifierTypeId::Transaction.as_byte(), 77] {
        let inv = InvData {
            type_id,
            ids: vec![mk(3)],
        };
        assert!(coord.on_inv(p, &inv, &chain, now).is_empty());
    }
}

/// SyncInfo V2 = the 46 newest best-chain headers, then the headers 64, 128,
/// 256 and 512 below the best header, so a peer finds a fork point up to
/// 512 deep (Scala's full form reaches the same depth with 0/16/128/512).
mod v2_sync_deep_headers {
    use super::*;

    /// A best chain of `tip` headers whose bytes are their height.
    struct LinearChain {
        tip: u32,
    }

    fn id(height: u32) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&height.to_be_bytes());
        id
    }

    fn bytes(height: u32) -> Vec<u8> {
        height.to_be_bytes().to_vec()
    }

    impl ChainView for LinearChain {
        fn best_header_id(&self) -> [u8; 32] {
            id(self.tip)
        }
        fn best_header_height(&self) -> u32 {
            self.tip
        }
        fn best_full_block_height(&self) -> u32 {
            self.tip
        }
        fn is_on_best_chain(&self, _header_id: &[u8; 32]) -> bool {
            true
        }
        fn has_header(&self, _header_id: &[u8; 32]) -> bool {
            true
        }
        fn has_block_section(&self, _modifier_id: &[u8; 32]) -> bool {
            false
        }
        fn is_invalid(&self, _header_id: &[u8; 32]) -> bool {
            false
        }
        fn recent_header_ids(&self, count: usize) -> Vec<[u8; 32]> {
            (0..count as u32)
                .take_while(|depth| *depth < self.tip)
                .map(|depth| id(self.tip - depth))
                .collect()
        }
        fn recent_header_bytes(&self, count: usize) -> Vec<Vec<u8>> {
            (0..count as u32)
                .take_while(|depth| *depth < self.tip)
                .map(|depth| bytes(self.tip - depth))
                .collect()
        }
        fn header_bytes(&self, header_id: &[u8; 32]) -> Option<Vec<u8>> {
            Some(header_id[..4].to_vec())
        }
        fn header_id_at_height(&self, height: u32) -> ergo_state::chain::HeightLookup {
            if height >= 1 && height <= self.tip {
                ergo_state::chain::HeightLookup::Dense(id(height))
            } else {
                ergo_state::chain::HeightLookup::AboveTip
            }
        }
        fn header_height_for(&self, header_id: &[u8; 32]) -> Option<u32> {
            Some(u32::from_be_bytes(header_id[..4].try_into().unwrap()))
        }
        fn best_header_score(&self) -> Vec<u8> {
            vec![1]
        }
        fn header_score_for(&self, _header_id: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }
    }

    fn sent_heights(tip: u32) -> Vec<u32> {
        let payload = build_sync_info_payload(SyncVersion::V2, &LinearChain { tip }).unwrap();
        let SyncInfo::V2 { headers } = message::deserialize_sync_info(&payload).unwrap() else {
            panic!("expected V2");
        };
        headers
            .iter()
            .map(|h| u32::from_be_bytes(h[..4].try_into().unwrap()))
            .collect()
    }

    #[test]
    fn long_chain_carries_the_recent_window_then_the_deep_headers() {
        let heights = sent_heights(10_000);
        assert_eq!(heights.len(), 50, "MaxHeadersAllowed");
        let recent: Vec<u32> = (0..46).map(|depth| 10_000 - depth).collect();
        assert_eq!(&heights[..46], recent.as_slice());
        assert_eq!(&heights[46..], [9_936, 9_872, 9_744, 9_488]);
    }

    #[test]
    fn deep_headers_stop_where_the_chain_ends() {
        assert_eq!(&sent_heights(300)[46..], [236, 172, 44]);
        assert_eq!(sent_heights(64).len(), 46, "height 0 is not a header");
        assert_eq!(sent_heights(30).len(), 30);
    }
}

// ----- SyncInfo V2 tip proof of work -----

/// Captured mainnet headers around both Autolykos versions, as wire bytes.
fn mainnet_headers() -> Vec<Vec<u8>> {
    let data = std::fs::read_to_string("../test-vectors/mainnet/headers_v2_curated.json").unwrap();
    let rows: Vec<serde_json::Value> = serde_json::from_str(&data).unwrap();
    rows.iter()
        .map(|row| hex::decode(row["bytes"].as_str().unwrap()).unwrap())
        .collect()
}

fn claim(chain: &MockChain, tip: Vec<u8>) -> (PeerSyncSnapshot, Vec<Action>) {
    let mut coord = SyncCoordinator::new(0);
    let actions = coord.on_sync_info(
        peer(1),
        SyncVersion::V2,
        &SyncInfo::V2 { headers: vec![tip] },
        chain,
        Instant::now(),
    );
    (coord.peer_sync[&peer(1)].clone(), actions)
}

#[test]
fn sync_claim_with_a_worked_tip_header_is_classified_by_its_height() {
    let chain = MockChain::new(100, 100);
    for bytes in mainnet_headers() {
        let (snapshot, _) = claim(&chain, bytes);
        assert_eq!(snapshot.status, ergo_p2p::sync::PeerChainStatus::Older);
        assert!(snapshot.height_from_header);
    }
}

#[test]
fn sync_claim_whose_tip_header_lacks_work_is_handled_like_an_unparseable_one() {
    let chain = MockChain::new(100, 100);
    let describe = |actions: Vec<Action>| format!("{actions:?}");
    let (_, malformed) = claim(&chain, vec![0xff, 0x00]);
    let malformed = describe(malformed);
    for mut bytes in mainnet_headers() {
        // The timestamp is covered by the proof of work.
        let mut header =
            ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&bytes))
                .unwrap();
        header.timestamp += 1;
        bytes = ergo_ser::header::serialize_header(&header).unwrap().0;

        let (snapshot, actions) = claim(&chain, bytes);
        assert_eq!(snapshot.status, ergo_p2p::sync::PeerChainStatus::Unknown);
        assert_eq!(snapshot.peer_height, None);
        // No header is requested or validated, and nobody is penalized.
        assert_eq!(describe(actions), malformed);
    }
}

#[test]
fn sync_claim_with_a_stored_tip_header_is_not_checked_again() {
    let mut chain = MockChain::new(100, 100);
    let mut header = ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(
        &mainnet_headers()[0],
    ))
    .unwrap();
    header.timestamp += 1;
    let (bytes, id) = ergo_ser::header::serialize_header(&header).unwrap();
    chain.add_best_chain_header(header.height, *id.as_bytes());
    chain.best_header_id = *id.as_bytes();
    chain.best_header_height = header.height;
    let (snapshot, _) = claim(&chain, bytes);
    assert_eq!(snapshot.status, ergo_p2p::sync::PeerChainStatus::Equal);
}

#[test]
fn sync_tip_work_is_checked_at_most_once_per_interval_and_peer() {
    let chain = MockChain::new(100, 100);
    let mut coord = SyncCoordinator::new(0);
    let worked = mainnet_headers().remove(1);
    let mut header =
        ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&worked))
            .unwrap();
    header.timestamp += 1;
    let unworked = ergo_ser::header::serialize_header(&header).unwrap().0;
    let mut status = |port, tip: &[u8], now| {
        coord.on_sync_info(
            peer(port),
            SyncVersion::V2,
            &SyncInfo::V2 {
                headers: vec![tip.to_vec()],
            },
            &chain,
            now,
        );
        coord.peer_sync[&peer(port)].status
    };
    use ergo_p2p::sync::PeerChainStatus::{Older, Unknown};
    let start = Instant::now();
    assert_eq!(status(1, &unworked, start), Unknown);
    let soon = start + Duration::from_secs(1);
    assert_eq!(status(1, &worked, soon), Unknown, "not checked yet");
    assert_eq!(
        status(2, &worked, soon),
        Older,
        "other peers are unaffected"
    );
    // The same tip keeps its result; another one does not inherit it.
    let next = soon + Duration::from_secs(1);
    assert_eq!(status(2, &worked, next), Older);
    assert_eq!(status(2, &unworked, next), Unknown);
    assert_eq!(status(2, &worked, next), Older);
    let later = start + Duration::from_secs(5);
    assert_eq!(status(1, &worked, later), Older);

    // A reconnected peer starts afresh.
    assert_eq!(status(3, &unworked, later), Unknown);
    coord.on_peer_disconnected(&peer(3), later, &[]);
    coord.on_sync_info(
        peer(3),
        SyncVersion::V2,
        &SyncInfo::V2 {
            headers: vec![worked],
        },
        &chain,
        later,
    );
    assert_eq!(coord.peer_sync[&peer(3)].status, Older);
}

/// Pending headers beside the best-header chain.
mod side_headers {
    use super::*;

    fn host(n: u8) -> PeerId {
        SocketAddr::from(([10, 0, n, 1], 9030))
    }

    fn sections(id: [u8; 32]) -> ExpectedSections {
        ExpectedSections::from_header(&id, &[1; 32], &[2; 32], &[3; 32])
    }

    fn synced() -> SyncCoordinator {
        let mut coord = SyncCoordinator::new(100);
        coord.sync_state_mut().mark_headers_chain_synced();
        coord
    }

    /// `(peer, section id)` of every request in `actions`, in order.
    fn requests(actions: &[Action]) -> Vec<(PeerId, [u8; 32])> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::SendToPeer {
                    peer,
                    code,
                    payload,
                } if *code == message::CODE_REQUEST_MODIFIER => {
                    Some((*peer, message::deserialize_inv(payload).unwrap().ids))
                }
                _ => None,
            })
            .flat_map(|(peer, ids)| ids.into_iter().map(move |id| (peer, id)))
            .collect()
    }

    fn header(coord: &mut SyncCoordinator, from: PeerId, id: u8, height: u32, best: bool) {
        coord.on_header_validated(
            from,
            mk(id),
            height,
            0,
            sections(mk(id)),
            best,
            Instant::now(),
        );
    }

    #[test]
    fn the_best_chain_is_requested_first_and_others_only_a_little() {
        let mut coord = synced();
        let mut chain = MockChain::new(103, 100);
        for (id, height) in [(1, 101), (2, 102), (3, 103)] {
            chain.add_best_chain_header(height, mk(id));
            header(&mut coord, host(1), id, height, true);
        }
        for n in 0..60u8 {
            // Three sources, twenty headers each.
            header(&mut coord, host(200 + n % 3), 100 + n, 101, false);
        }
        assert_eq!(coord.sync_state().pending_blocks_len(), 3 + 3 * 2);
        for peer in [1, 200, 201, 202] {
            coord
                .delivery_mut()
                .cancel_peer(&host(peer), Instant::now());
        }
        let peer = host(50);
        let asked =
            requests(&coord.request_missing_sections_bucketed(&chain, Instant::now(), &[peer]));
        let best: Vec<_> = [1, 2, 3]
            .into_iter()
            .flat_map(|id| {
                [
                    sections(mk(id)).transactions_id,
                    sections(mk(id)).extension_id,
                ]
            })
            .collect();
        assert!(
            asked[..6].iter().all(|(_, id)| best.contains(id)),
            "{asked:?}"
        );
        assert_eq!(
            asked.len(),
            6 + super::super::side_headers::UNANNOUNCED_SLOTS
        );
    }

    #[test]
    fn a_side_header_becomes_unbounded_when_the_best_chain_takes_it() {
        let mut coord = synced();
        let mut chain = MockChain::new(101, 100);
        chain.add_best_chain_header(101, mk(1));
        header(&mut coord, host(1), 1, 101, true);
        header(&mut coord, host(1), 2, 101, false);
        assert!(coord.is_side_section(&sections(mk(2)).extension_id));
        chain.best_chain_ids.remove(&mk(1));
        chain.add_best_chain_header(101, mk(2));
        coord.prune_pending_to_best_chain(&chain);
        assert!(!coord.is_side_section(&sections(mk(2)).extension_id));
        assert_eq!(coord.sync_state().pending_blocks_len(), 1);
    }

    #[test]
    fn announcers_are_asked_first_then_each_other_peer_once() {
        let mut coord = synced();
        let chain = MockChain::new(101, 100);
        header(&mut coord, host(1), 2, 101, false);
        let announced = InvData {
            type_id: ModifierTypeId::Extension.as_byte(),
            ids: vec![sections(mk(2)).extension_id],
        };
        coord.on_inv(host(2), &announced, &chain, Instant::now());
        let peers = [host(4), host(3), host(2), host(1)];
        let mut now = Instant::now();
        let mut order = Vec::new();
        for _ in 0..5 {
            now += ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
            let timeouts = coord.check_timeouts(now, &peers);
            assert!(timeouts.is_empty(), "no penalty, no repeat: {timeouts:?}");
            let asked = requests(&coord.request_missing_sections_bucketed(&chain, now, &peers));
            order.extend(
                asked
                    .into_iter()
                    .filter(|(_, id)| *id == announced.ids[0])
                    .map(|(peer, _)| peer),
            );
        }
        assert_eq!(order[0], host(2));
        assert_eq!(
            HashSet::from([order[1], order[2]]),
            HashSet::from([host(3), host(4)])
        );
        assert!(
            order[3..].iter().all(|p| [host(1), host(2)].contains(p)),
            "{order:?}"
        );
    }

    #[test]
    fn a_section_of_a_dropped_header_is_not_requested_again() {
        let mut coord = synced();
        let mut chain = MockChain::new(101, 100);
        chain.add_best_chain_header(101, mk(1));
        header(&mut coord, host(1), 1, 101, true);
        chain.best_chain_ids.clear();
        coord.prune_pending_to_best_chain(&chain);
        let later = Instant::now() + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
        assert!(coord.check_timeouts(later, &[host(2)]).is_empty());
        assert_eq!(coord.delivery().total_inflight(), 0);
    }

    #[test]
    fn a_section_nobody_delivers_is_asked_of_every_peer() {
        let mut coord = synced();
        let mut chain = MockChain::new(101, 100);
        chain.add_best_chain_header(101, mk(1));
        header(&mut coord, host(1), 1, 101, true);
        let peers: Vec<_> = (1..=10).map(host).collect();
        let wanted = sections(mk(1)).transactions_id;
        let mut now = Instant::now();
        let mut asked = HashSet::from([host(1)]);
        for _ in 0..12 {
            now += ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
            let mut actions = coord.check_timeouts(now, &peers);
            actions.extend(coord.request_missing_sections_bucketed(&chain, now, &peers));
            asked.extend(
                requests(&actions)
                    .into_iter()
                    .filter(|(_, id)| *id == wanted)
                    .map(|(peer, _)| peer),
            );
        }
        assert_eq!(asked.len(), peers.len(), "{asked:?}");
    }

    #[test]
    fn a_header_refused_for_its_sender_is_taken_for_an_earlier_announcer() {
        let mut coord = synced();
        let chain = MockChain::new(101, 100);
        let announced = InvData {
            type_id: ModifierTypeId::Header.as_byte(),
            ids: vec![mk(9)],
        };
        coord.on_inv(host(2), &announced, &chain, Instant::now());
        for id in [5, 6, 7] {
            header(&mut coord, host(1), id, 101, false);
        }
        assert_eq!(coord.sync_state().pending_blocks_len(), 2);
        header(&mut coord, host(1), 9, 101, false);
        assert_eq!(coord.sync_state().pending_blocks_len(), 3);
        assert!(coord.is_side_section(&sections(mk(9)).extension_id));
    }

    /// Penalties for the timeout of every section now in flight.
    fn timeout_penalties(coord: &mut SyncCoordinator) -> usize {
        let later = Instant::now() + ergo_p2p::delivery::DELIVERY_TIMEOUT + Duration::from_secs(1);
        coord
            .check_timeouts(later, &[])
            .iter()
            .filter(|a| matches!(a, Action::Penalize { .. }))
            .count()
    }

    #[test]
    fn a_peer_that_may_hold_another_block_of_the_height_is_not_penalized() {
        // The newest height has two headers.
        let mut coord = synced();
        header(&mut coord, host(1), 1, 101, true);
        header(&mut coord, host(2), 2, 101, false);
        assert_eq!(timeout_penalties(&mut coord), 0);

        // The missing block is needed to get to the newest height.
        let mut coord = synced();
        header(&mut coord, host(1), 1, 101, true);
        header(&mut coord, host(2), 2, 101, false);
        coord.sync_state_mut().set_best_known_header(102);
        assert_eq!(timeout_penalties(&mut coord), 1);

        // Another block of that height is applied already.
        let mut coord = synced();
        coord.sync_state_mut().add_fork_pending_block(100, mk(1));
        coord.assembly_mut().register_header(sections(mk(1)), false);
        let chain = MockChain::new(100, 100);
        coord.request_missing_sections_bucketed(&chain, Instant::now(), &[host(1)]);
        assert_eq!(coord.delivery().total_inflight(), 2);
        assert_eq!(timeout_penalties(&mut coord), 0);
    }

    #[test]
    fn the_blocks_of_repeated_branch_choices_do_not_pile_up() {
        let mut coord = synced();
        let mut chain = MockChain::new(101, 100);
        chain.add_best_chain_header(101, mk(1));
        header(&mut coord, host(1), 1, 101, true);
        header(&mut coord, host(2), 2, 101, false);
        for id in 2..40 {
            coord.register_chosen_branch(vec![(101, sections(mk(id)))], &chain);
        }
        let pending: HashSet<_> = coord
            .sync_state()
            .pending_blocks_iter()
            .map(|b| b.header_id)
            .collect();
        assert_eq!(pending, [1, 2, 36, 37, 38, 39].map(mk).into());

        // One that became part of the best-header chain is not dropped.
        coord.register_chosen_branch(vec![(102, sections(mk(60)))], &chain);
        chain.add_best_chain_header(102, mk(60));
        for id in 40..50 {
            coord.register_chosen_branch(vec![(101, sections(mk(id)))], &chain);
        }
        assert!(coord
            .sync_state()
            .pending_blocks_iter()
            .any(|b| b.header_id == mk(60)));
    }

    #[test]
    fn announced_sections_are_taken_above_a_floor_without_an_applied_block() {
        let mut coord = SyncCoordinator::new(0);
        coord.sync_state_mut().mark_headers_chain_synced();
        coord.sync_state_mut().set_prune_sentinel(5_000);
        header(&mut coord, host(1), 2, 5_001, false);
        assert!(coord.is_side_section(&sections(mk(2)).extension_id));
    }
}

#[test]
fn repair_requests_track_their_exact_type_and_reopen_only_received_ids() {
    let mut coord = SyncCoordinator::new(100);
    let now = Instant::now();
    let keys = [(102, mk(1)), (108, mk(2)), (104, mk(3)), (101, mk(4))];
    let first = coord.request_repair(peer(1), &keys, now);
    assert_eq!(first.len(), 3);
    assert!(coord.request_repair(peer(2), &keys, now).is_empty());
    let reply = coord.on_modifier_received(peer(1), 102, mk(1), vec![1; 40], now);
    assert!(
        matches!(&reply[..], [Action::NoteDeliveryOutcome { succeeded: true, .. }, Action::PersistSection { modifier_id, section_type: 102, .. }] if *modifier_id == mk(1))
    );
    let second = coord.request_repair(peer(2), &keys, now);
    assert_eq!(second.len(), 1);
    assert!(
        matches!(&second[0], Action::SendToPeer { peer: p, code, .. }
        if *p == peer(2) && *code == message::CODE_REQUEST_MODIFIER)
    );
    let mut headers =
        SyncCoordinator::new_with_window_and_mode(100, ergo_p2p::sync::DOWNLOAD_WINDOW, true);
    assert!(headers.request_repair(peer(1), &keys, now).is_empty());
}

mod section_peers {
    use super::*;
    use ergo_p2p::extensions::{HistoryRange, HistoryRanges};
    use HistoryRange::{Empty, Inclusive, Unknown};

    fn hint(transactions: HistoryRange, proofs: HistoryRange) -> HistoryRanges {
        HistoryRanges {
            anchor_height: 200,
            anchor_id: mk(200),
            ranges: [Unknown, transactions, proofs, transactions, Unknown],
        }
    }

    fn requests(actions: Vec<Action>, kind: u8) -> Vec<(PeerId, Vec<[u8; 32]>)> {
        actions
            .into_iter()
            .filter_map(|action| {
                let Action::SendToPeer {
                    peer,
                    code,
                    payload,
                } = action
                else {
                    panic!("a decline or hint cannot justify a penalty");
                };
                assert_eq!(code, message::CODE_REQUEST_MODIFIER);
                let inv = message::deserialize_inv(&payload).unwrap();
                (inv.type_id == kind).then_some((peer, inv.ids))
            })
            .collect()
    }

    fn proof(coord: &SyncCoordinator, index: u32) -> [u8; 32] {
        coord
            .assembly
            .expected_section_ids(&mk32(index))
            .unwrap()
            .into_iter()
            .find(|(kind, _)| *kind == 104)
            .unwrap()
            .1
    }

    #[test]
    fn a_moving_proof_floor_changes_only_future_assignments() {
        let (mut coord, chain) = setup_n_pending_blocks(3);
        coord.set_requires_proofs(true);
        let (archive, digest) = (peer(1), peer(2));
        let all = Inclusive { low: 1, high: 200 };
        let now = Instant::now();
        let ids: Vec<_> = (1..=3).map(|i| proof(&coord, i)).collect();
        coord.set_history_ranges(
            archive,
            Some(hint(
                all,
                Inclusive {
                    low: 102,
                    high: 200,
                },
            )),
        );
        coord.set_history_ranges(digest, Some(hint(Empty, all)));
        let first = coord.request_missing_sections_bucketed(&chain, now, &[archive, digest]);
        assert_eq!(count_by_type(&first), (3, 3));
        assert_eq!(
            requests(first, 104),
            [(archive, ids[1..].to_vec()), (digest, ids[..1].to_vec())]
        );
        let tag = coord.tag_section_request(archive, 104, &ids[1..]).unwrap();
        coord.set_history_ranges(
            archive,
            Some(hint(
                all,
                Inclusive {
                    low: 103,
                    high: 200,
                },
            )),
        );
        assert_eq!(coord.section_coverage(&archive, 104, &ids[1]), Some(false));
        assert_eq!(coord.delivery.inflight_count(&archive), 8);
        let moved = coord
            .on_section_decline(archive, tag, &[2], now, &[archive, digest])
            .unwrap();
        assert_eq!(requests(moved, 104), [(digest, vec![ids[1]])]);
        assert_eq!(coord.delivery.inflight_count(&archive), 7);
        assert_eq!(coord.delivery.inflight_count(&digest), 2);
        assert!(coord
            .request_missing_sections_bucketed(&chain, now, &[archive, digest])
            .is_empty());
        coord.on_peer_disconnected(&archive, now, &[digest]);
        assert_eq!(coord.section_coverage(&archive, 104, &ids[1]), None);
    }

    #[test]
    fn initial_requests_leave_known_gaps_for_refill_and_ignore_stale_tip_bounds() {
        let (mut coord, chain) = setup_n_pending_blocks(0);
        coord.set_requires_proofs(true);
        let (a, b) = (peer(1), peer(2));
        let now = Instant::now();
        let all = Inclusive { low: 1, high: 200 };
        coord.set_history_ranges(a, Some(hint(all, Empty)));
        let expected = ExpectedSections::from_header(&mk(1), &mk(2), &mk(3), &mk(4));
        let first = coord.on_header_validated(a, mk(1), 101, 0, expected.clone(), true, now);
        assert_eq!(count_by_type(&first), (1, 1));
        assert!(requests(first, 104).is_empty());
        let refill = coord.request_missing_sections_bucketed(&chain, now, &[a, b]);
        assert_eq!(requests(refill, 104), [(b, vec![expected.ad_proofs_id])]);
        let mut old = hint(Empty, Empty);
        old.anchor_height = 100;
        coord.set_history_ranges(a, Some(old));
        assert_eq!(
            coord.section_coverage(&a, 104, &expected.ad_proofs_id),
            None
        );
    }

    #[test]
    fn full_covered_supplier_does_not_spill_work_to_a_known_gap() {
        let (mut coord, chain) = setup_n_pending_blocks(32);
        let (a, b) = (peer(1), peer(2));
        coord.set_history_ranges(a, Some(hint(Empty, Empty)));
        let now = Instant::now();
        let room = coord.delivery.section_room(&b, 102);
        let first = coord.request_missing_sections_bucketed(&chain, now, &[a, b]);
        assert_eq!(count_by_type(&first), (room, room));
        assert_eq!(coord.delivery.inflight_count(&a), 0);
        assert!(coord
            .request_missing_sections_bucketed(&chain, now, &[a, b])
            .is_empty());
        // With only negative hints, fall back to ordinary attempts.
        assert!(!coord
            .request_missing_sections_bucketed(&chain, now, &[a])
            .is_empty());
    }

    #[test]
    fn an_all_history_claim_does_not_monopolize_a_mixed_batch() {
        let (mut coord, chain) = setup_n_pending_blocks(12);
        let (claimant, legacy) = (peer(1), peer(2));
        coord.set_history_ranges(
            claimant,
            Some(hint(Inclusive { low: 1, high: 200 }, Unknown)),
        );
        let now = Instant::now();
        let first = coord.request_missing_sections_bucketed(&chain, now, &[legacy, claimant]);
        assert_eq!(count_by_type(&first), (12, 12));
        assert!(coord.delivery.inflight_count(&legacy) > 0);
        assert!(coord.delivery.inflight_count(&claimant) > coord.delivery.inflight_count(&legacy));
        let tx = requests(first, 102)
            .into_iter()
            .find(|(p, _)| *p == claimant)
            .unwrap()
            .1;
        let tag = coord.tag_section_request(claimant, 102, &tx).unwrap();
        let mut reasons = vec![0; tx.len().div_ceil(4)];
        reasons[0] = 0x39;
        let moved = coord
            .on_section_decline(claimant, tag, &reasons, now, &[legacy, claimant])
            .unwrap();
        assert_eq!(requests(moved, 102), [(legacy, tx[..3].to_vec())]);
    }

    #[test]
    fn a_sole_supplier_cannot_force_fast_retries_or_block_other_heights() {
        let (mut coord, chain) = setup_n_pending_blocks(20);
        let a = peer(1);
        let now = Instant::now();
        let first = coord.request_missing_sections_bucketed(&chain, now, &[a]);
        let tx = requests(first, 102).pop().unwrap().1;
        let tag = coord.tag_section_request(a, 102, &tx).unwrap();
        assert_eq!(tx.len(), 16);
        assert!(coord
            .on_section_decline(a, tag, &[0xff; 4], now, &[a])
            .unwrap()
            .is_empty());
        let next = requests(
            coord.request_missing_sections_bucketed(&chain, now, &[a]),
            102,
        );
        assert_eq!(next[0].1.len(), 4);
        assert!(next[0].1.iter().all(|id| !tx.contains(id)));
        let later = now + ergo_p2p::delivery::DELIVERY_TIMEOUT;
        let retry = requests(
            coord.request_missing_sections_bucketed(&chain, later, &[a]),
            102,
        );
        assert_eq!(retry[0].1, tx[..12]);
    }

    #[test]
    fn a_declining_primary_is_not_routed_back_to_an_already_declining_hedge() {
        let (mut coord, _) = setup_n_pending_blocks(1);
        coord.set_requires_proofs(true);
        let (a, b) = (peer(1), peer(2));
        let now = Instant::now();
        let id = proof(&coord, 1);
        coord.delivery.request(a, 104, &[id], now);
        coord.delivery.register_hedge_peers(104, &[id], &[b], now);
        let primary = coord.tag_section_request(a, 104, &[id]).unwrap();
        let hedge = coord.tag_section_request(b, 104, &[id]).unwrap();
        for (p, tag) in [(b, hedge), (a, primary)] {
            assert!(coord
                .on_section_decline(p, tag, &[1], now, &[a, b])
                .unwrap()
                .is_empty());
        }
        assert_eq!(coord.delivery.total_inflight(), 0);
    }

    #[test]
    fn hol_hedge_can_use_a_matching_suffix_holder_for_just_the_proof() {
        let (mut coord, _) = setup_n_pending_blocks(1);
        coord.set_requires_proofs(true);
        let (owner, archive, suffix) = (peer(1), peer(2), peer(3));
        let now = Instant::now();
        let id = proof(&coord, 1);
        coord.delivery.request(owner, 104, &[id], now);
        coord.set_history_ranges(archive, Some(hint(Unknown, Empty)));
        coord.set_history_ranges(
            suffix,
            Some(hint(
                Empty,
                Inclusive {
                    low: 101,
                    high: 200,
                },
            )),
        );
        let moved = coord.check_hol_hedges_with_suffixes(
            100,
            Duration::from_secs(1),
            now + Duration::from_secs(2),
            &[archive],
            &[suffix],
        );
        assert_eq!(requests(moved, 104), [(suffix, vec![id])]);
    }
}
