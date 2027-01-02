//! (4,1) is a pull from the validated best tip. It has no forward anchors
//! and never constructs delivery entries for unknown header IDs.
use std::time::{Duration, Instant};

use ergo_p2p::delivery::DELIVERY_TIMEOUT;
use ergo_p2p::extensions::{ExtensionMessage, HEADER_RANGES, MAX_HEADER_BYTES, MAX_HEADER_COUNT};
use ergo_p2p::message;
use ergo_p2p::peer::{PeerId, Penalty};
use ergo_primitives::reader::VlqReader;
use ergo_ser::header::{read_header, serialize_header};
use ergo_state::{ChainStateRead, HeaderSectionStore, StateBackendKind};
use ergo_sync::coordinator::{build_sync_info_payload, Action};

use super::{sync_helpers, NodeState};

const MAX_OUTSTANDING: usize = 8;
const PEER_WORK: u32 = 6_000;
const GLOBAL_WORK: u32 = 12_000;
const FALLBACK_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct WorkWindow {
    start: Option<Instant>,
    used: u32,
}

impl WorkWindow {
    fn reserve(&mut self, now: Instant, units: u32, cap: u32) -> bool {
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

#[derive(Clone, Copy)]
struct Pending {
    tag: u32,
    after: [u8; 32],
    limit: u16,
    at: Instant,
}

#[derive(Default)]
pub(super) struct HeaderRanges {
    last_sent: u32,
    last_served: u32,
    request: Option<Pending>,
    fallback_at: Option<Instant>,
    serve_work: WorkWindow,
    request_work: WorkWindow,
}

pub(super) fn waiting(state: &NodeState, peer: &PeerId) -> bool {
    state
        .registry
        .peers
        .get(peer)
        .is_some_and(|r| r.extensions.headers.request.is_some())
}

fn response_tag(payload: &[u8]) -> Option<u32> {
    if !payload.starts_with(&HEADER_RANGES) || !matches!(payload.get(2), Some(1 | 2)) {
        return None;
    }
    let tag = u32::from_be_bytes(payload.get(3..7)?.try_into().ok()?);
    (tag != 0).then_some(tag)
}

/// A matching page is solicited data. It spends the request's pre-reserved
/// work and the ordinary frame limits. No such allowance for any other tag.
pub(super) fn solicited(state: &NodeState, peer: &PeerId, payload: &[u8]) -> bool {
    response_tag(payload).is_some_and(|tag| {
        state
            .registry
            .peers
            .get(peer)
            .and_then(|r| r.extensions.headers.request)
            .is_some_and(|p| p.tag == tag)
    })
}

/// Only replace a normal header sync when a validated anchor exists. Keep
/// discovery on other peers running, including during a slow page.
pub(super) fn try_request(state: &mut NodeState, peer: PeerId, now: Instant) -> bool {
    matches!(request_page(state, peer, now), PageRequest::Pending)
}

enum PageRequest {
    Pending,
    BudgetExhausted,
    Unavailable,
}

fn request_page(state: &mut NodeState, peer: PeerId, now: Instant) -> PageRequest {
    let Some(runtime) = state.registry.peers.get(&peer) else {
        return PageRequest::Unavailable;
    };
    let ext = &runtime.extensions;
    if !ext.agreed.header_ranges || sync_helpers::popow_blocks_sync_info(state) {
        return PageRequest::Unavailable;
    }
    if ext.headers.request.is_some() {
        return PageRequest::Pending;
    }
    let chain = state.store.chain_state_meta();
    if chain.best_header_height == 0
        || state.coordinator.sync_state().headers_chain_synced()
        || ext
            .headers
            .fallback_at
            .is_some_and(|t| now.saturating_duration_since(t) < FALLBACK_INTERVAL)
    {
        return PageRequest::Unavailable;
    }
    let after = chain.best_header_id;
    let Some(tag) = ext.headers.last_sent.checked_add(1) else {
        return PageRequest::Unavailable;
    };
    let mut live = 0;
    for pending in state
        .registry
        .peers
        .values()
        .filter_map(|r| r.extensions.headers.request)
    {
        live += 1;
        if pending.after == after || live >= MAX_OUTSTANDING {
            return PageRequest::Unavailable;
        }
    }
    let runtime = state.registry.peers.get_mut(&peer).unwrap();
    let h = &mut runtime.extensions.headers;
    let limit = MAX_HEADER_COUNT;
    // Reserve for every position before authorizing a response. Even a
    // burst of reconnects cannot buy more validation work this second.
    if !h.request_work.reserve(now, limit.into(), PEER_WORK)
        || !state
            .registry
            .header_work
            .reserve(now, limit.into(), GLOBAL_WORK)
    {
        return PageRequest::BudgetExhausted;
    }
    if runtime
        .outbound_tx
        .try_send_extension(ExtensionMessage::GetHeaders { tag, after, limit })
        .is_err()
    {
        return PageRequest::Unavailable;
    }
    h.last_sent = tag;
    h.request = Some(Pending {
        tag,
        after,
        limit,
        at: now,
    });
    PageRequest::Pending
}

fn fallback(state: &mut NodeState, peer: PeerId, now: Instant, actions: &mut Vec<Action>) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    runtime.extensions.headers.request = None;
    runtime.extensions.headers.fallback_at = Some(now);
    send_sync_info(state, peer, actions);
}

fn send_sync_info(state: &NodeState, peer: PeerId, actions: &mut Vec<Action>) {
    let Some(runtime) = state.registry.peers.get(&peer) else {
        return;
    };
    if let Ok(payload) = build_sync_info_payload(runtime.sync_version, &state.store) {
        actions.push(Action::SendToPeer {
            peer,
            code: message::CODE_SYNC_INFO,
            payload,
        });
    }
}

pub(super) fn expire(state: &mut NodeState, now: Instant) {
    let timed_out: Vec<_> = state
        .registry
        .peers
        .iter()
        .filter_map(|(&peer, r)| {
            let page = r.extensions.headers.request?;
            (now.saturating_duration_since(page.at) >= DELIVERY_TIMEOUT).then_some(peer)
        })
        .collect();
    let mut actions = Vec::new();
    for peer in timed_out {
        fallback(state, peer, now, &mut actions);
    }
    if !actions.is_empty() {
        super::flush_actions(state, actions);
    }
}

/// Inspect the fixed prefix before parsing a page. A stale or unsolicited
/// response cannot allocate a header list, decompress, or trigger a retry.
pub(super) fn handle(
    state: &mut NodeState,
    peer: PeerId,
    payload: &[u8],
    now: Instant,
) -> Vec<Action> {
    let invalid = Action::Penalize {
        peer,
        penalty: Penalty::Misbehavior,
    };
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return Vec::new();
    };
    if !runtime.extensions.agreed.header_ranges {
        return Vec::new();
    }
    let Some(tag) = response_tag(payload) else {
        if let Ok(ExtensionMessage::GetHeaders { tag, after, limit }) =
            ExtensionMessage::decode(payload)
        {
            serve(state, peer, now, tag, after, limit);
            return Vec::new();
        }
        return vec![invalid];
    };
    let Some(req) = runtime
        .extensions
        .headers
        .request
        .take_if(|req| req.tag == tag)
    else {
        return Vec::new();
    };
    let before = state.store.chain_state_meta();
    let mut actions = Vec::new();
    if now.saturating_duration_since(req.at) >= DELIVERY_TIMEOUT
        || req.after != before.best_header_id
    {
        fallback(state, peer, now, &mut actions);
        return actions;
    }
    let headers = ExtensionMessage::decode(payload).and_then(|msg| msg.into_headers(req.limit));
    let Ok(headers) = headers else {
        actions.push(invalid);
        fallback(state, peer, now, &mut actions);
        return actions;
    };
    let result = state.executor.import_header_range(
        peer,
        req.after,
        headers,
        &mut state.store,
        &mut state.coordinator,
        now,
    );
    actions.extend(result.actions);
    if result.accepted > 0 {
        state.peer_manager.note_progress(&peer, now);
        state.sections_received_total += result.accepted as u64;
        state
            .coordinator
            .note_modifier_response_n(peer, result.accepted as u64);
        let tip = state.store.chain_state_meta();
        super::maybe_exit_ibd(
            &mut state.store,
            before.best_full_block_height,
            tip.best_full_block_height,
            tip.best_header_height,
        );
        if state.coordinator.sync_state().headers_chain_synced() {
            actions.extend(state.executor.request_missing_sections(
                &mut state.coordinator,
                &state.store,
                &state.peer_manager,
                now,
            ));
        }
    }
    if !result.complete || result.accepted != usize::from(req.limit) {
        fallback(state, peer, now, &mut actions);
    } else {
        match request_page(state, peer, now) {
            PageRequest::Pending => {}
            // Keep syncing while local work replenishes. The peer succeeded.
            PageRequest::BudgetExhausted => send_sync_info(state, peer, &mut actions),
            PageRequest::Unavailable => fallback(state, peer, now, &mut actions),
        }
    }
    actions
}

fn serve(state: &mut NodeState, peer: PeerId, now: Instant, tag: u32, after: [u8; 32], limit: u16) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let h = &mut runtime.extensions.headers;
    if tag <= h.last_served {
        return;
    }
    h.last_served = tag;
    let Some(slot) = runtime.outbound_tx.reserve_header_page() else {
        return;
    };
    let budget = state
        .serve_throttle
        .remaining_bytes(peer, now)
        .min(runtime.outbound_tx.room().saturating_sub(13) as u64);
    // Charge tiny probes a minimum, and the entire requested count even
    // when a lookup fails or the page stops at a gap.
    let work = u32::from(limit).max(16);
    if budget < 9
        || !h.serve_work.reserve(now, work, PEER_WORK)
        || !state.serve_throttle.try_record_serve_work(now, work)
    {
        return;
    }
    let (headers, cost) = successors(&state.store, after, limit, budget);
    let hit = !headers.is_empty();
    state.serve_throttle.record(peer, now, cost);
    if slot.send(tag, headers).is_ok() && hit {
        state.peer_manager.note_progress(&peer, now);
    }
}

/// The single action loop owns the chain view for this entire walk. Recheck
/// each indexed link and canonicalize locally stored legacy encodings.
fn successors(
    store: &StateBackendKind,
    after: [u8; 32],
    limit: u16,
    budget: u64,
) -> (Vec<Vec<u8>>, u64) {
    let mut headers = Vec::new();
    let mut cost = 9;
    let Some(anchor) = store.get_header_meta(&after).ok().flatten() else {
        return (headers, cost);
    };
    let tip = store.chain_state_meta().best_header_height;
    if anchor.height == 0
        || anchor.height >= tip
        || anchor.pow_validity != 1
        || store.get_header_id_at_height(anchor.height).ok().flatten() != Some(after)
    {
        return (headers, cost);
    }
    let mut parent = after;
    for height in (anchor.height + 1..=tip).take(usize::from(limit)) {
        let Some(id) = store.get_header_id_at_height(height).ok().flatten() else {
            break;
        };
        let Some(bytes) = store.get_header(&id).ok().flatten() else {
            break;
        };
        cost += 2 + bytes.len() as u64;
        if cost > budget || bytes.len() > MAX_HEADER_BYTES {
            break;
        }
        let Ok(header) = read_header(&mut VlqReader::new(&bytes)) else {
            break;
        };
        if header.height != height || *header.parent_id.as_bytes() != parent {
            break;
        }
        let Ok((canonical, actual)) = serialize_header(&header) else {
            break;
        };
        if *actual.as_bytes() != id || canonical.len() > bytes.len() {
            break;
        }
        headers.push(canonical);
        parent = id;
    }
    (headers, cost)
}

#[cfg(test)]
mod tests;
