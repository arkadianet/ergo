//! Optional byte-120 controls. All state here has the lifetime of a live
//! socket. Neither gossiped PeerSpecs nor the address book carry authority.
use std::time::{Duration, Instant};

use ergo_p2p::extensions::{ExtensionMessage, Extensions, HistoryRanges};
use ergo_p2p::peer::PeerId;
use ergo_state::{ChainStateRead, HeaderSectionStore, StateBackendKind};

use super::section_serving::local_history_ranges;
use super::{NodeState, PeerRuntime};

const UPDATE: Duration = Duration::from_secs(30);
// Consecutive advertisements sent on schedule can arrive slightly closer together.
const RECEIVE_INTERVAL: Duration = UPDATE.saturating_sub(Duration::from_secs(1));
const REFRESH: Duration = Duration::from_secs(120);
const EXPIRE: Duration = Duration::from_secs(180);

#[derive(Default)]
pub(super) struct WorkWindow {
    start: Option<Instant>,
    used: u32,
}

impl WorkWindow {
    pub(super) fn reserve(&mut self, now: Instant, units: u32, cap: u32) -> bool {
        if self
            .start
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1))
        {
            self.start = Some(now);
            self.used = 0;
        }
        if units > cap - self.used {
            return false;
        }
        self.used += units;
        true
    }
}

#[derive(Default)]
pub(super) struct PeerExtensions {
    pub agreed: Extensions,
    pub last_request: u32,
    pub last_proof: u32,
    pub proof_work: WorkWindow,
    pub discovery: super::addr_v2::Discovery,
    pub keepalive: super::keepalive::Keepalive,
    pub headers: super::header_ranges::HeaderRanges,
    last_received: Option<Instant>,
    remote: Option<HistoryRanges>,
    // Remember the local chain we checked. An anchor ahead of the tip
    // remains pending. A known conflict discards the hint permanently.
    checked_tip: Option<[u8; 32]>,
    verified: bool,
    last_check: Option<Instant>,
    sent: Option<(Instant, HistoryRanges)>,
}

impl PeerExtensions {
    pub fn new(agreed: Extensions) -> Self {
        Self {
            agreed,
            ..Default::default()
        }
    }

    fn due(&self, now: Instant) -> bool {
        self.agreed.history_ranges
            && self
                .last_check
                .is_none_or(|at| now.saturating_duration_since(at) >= UPDATE)
    }

    pub(super) fn checked_history(&self) -> Option<HistoryRanges> {
        self.remote.filter(|_| self.verified)
    }

    fn check(&mut self, store: &StateBackendKind, now: Instant) {
        let Some(hint) = self.remote else { return };
        if self
            .last_received
            .is_none_or(|t| now.saturating_duration_since(t) >= EXPIRE)
        {
            self.remote = None;
            self.verified = false;
            return;
        }
        let chain = store.chain_state_meta();
        if self.checked_tip == Some(chain.best_header_id) {
            return;
        }
        self.checked_tip = Some(chain.best_header_id);
        self.verified = false;
        if hint.anchor_height <= chain.best_header_height {
            match store.get_header_id_at_height(hint.anchor_height) {
                Ok(Some(id)) if id == hint.anchor_id => self.verified = true,
                Ok(Some(_)) => self.remote = None,
                // Unknown or sparse gap. Do not drive a header download.
                Ok(None) | Err(_) => {}
            }
        }
    }

    pub fn snapshot_coverage(&self, height: u32) -> Option<bool> {
        let hint = self.checked_history()?;
        if height > hint.anchor_height {
            return None;
        }
        hint.snapshots().covers(height)
    }
}

pub(super) fn receive_history(
    state: &mut NodeState,
    peer: PeerId,
    ranges: HistoryRanges,
    now: Instant,
) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let ext = &mut runtime.extensions;
    if !ext.agreed.history_ranges
        || ext
            .last_received
            .is_some_and(|t| now.saturating_duration_since(t) < RECEIVE_INTERVAL)
    {
        return;
    }
    // Rate-limit before looking up anything, even for a conflicting anchor.
    ext.last_received = Some(now);
    ext.remote = Some(ranges);
    ext.checked_tip = None;
    ext.check(&state.store, now);
    state
        .coordinator
        .set_history_ranges(peer, ext.checked_history());
}

fn advertise(runtime: &mut PeerRuntime, ranges: HistoryRanges, now: Instant) {
    runtime.extensions.last_check = Some(now);
    if runtime
        .extensions
        .sent
        .is_some_and(|(at, last)| last == ranges && now.saturating_duration_since(at) < REFRESH)
    {
        return;
    }
    if runtime
        .outbound_tx
        .try_send_extension(ExtensionMessage::History(ranges))
        .is_ok()
    {
        runtime.extensions.sent = Some((now, ranges));
    }
}

pub(super) fn send_initial_history(state: &mut NodeState, peer: PeerId, now: Instant) {
    if !state
        .registry
        .peers
        .get(&peer)
        .is_some_and(|r| r.extensions.due(now))
    {
        return;
    }
    let Some(ranges) = local_history_ranges(state) else {
        return;
    };
    if let Some(runtime) = state.registry.peers.get_mut(&peer) {
        advertise(runtime, ranges, now);
    }
}

/// Coalesce all changes into one fresh view for all due peers. Re-check
/// received hints on a changed selected chain, independent of send cadence.
pub(super) fn tick(state: &mut NodeState, now: Instant) {
    let local = state
        .registry
        .peers
        .values()
        .any(|r| r.extensions.due(now))
        .then(|| local_history_ranges(state))
        .flatten();
    for (&peer, runtime) in &mut state.registry.peers {
        let ext = &mut runtime.extensions;
        if !ext.agreed.history_ranges {
            continue;
        }
        let before = ext.checked_history();
        ext.check(&state.store, now);
        let after = ext.checked_history();
        if before != after {
            state.coordinator.set_history_ranges(peer, after);
        }
        if let Some(ranges) = local.filter(|_| ext.due(now)) {
            advertise(runtime, ranges, now);
        }
    }
}

#[cfg(test)]
mod tests;
