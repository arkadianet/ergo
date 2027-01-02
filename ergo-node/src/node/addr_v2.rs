//! Solicited discovery on negotiated sockets. Only ordinary IP addresses
//! enter the dial pool. Overlay destinations are short-lived gossip hints.

use std::time::{Duration, Instant};

use ergo_p2p::extensions::{ExtensionMessage, PeerAddress, MAX_ADDR_V2, MAX_ADDR_V2_PAYLOAD};
use ergo_p2p::framing::wire_len;
use ergo_p2p::peer::{canonical_ip, PeerId};
use ergo_p2p::peer_manager::{declared_to_socket, PeerManager, PeerOrigin};
use rand::seq::SliceRandom;

use super::{extensions::WorkWindow, NodeState};

const GAP: Duration = Duration::from_secs(30);
const REPLY_WINDOW: Duration = Duration::from_secs(15);
const LIFETIME: Duration = Duration::from_secs(30 * 60);
const PER_SECOND: u32 = 8;
const PER_SOURCE: usize = 8;
const MAX_LEARNED: usize = 256;
const SHARE_LEARNED: usize = 16;

/// All tags, the single reply allowance and the cooldowns die with the socket.
#[derive(Default)]
pub(super) struct Discovery {
    sent_tag: u32,
    sent_at: Option<Instant>,
    waiting: bool,
    received_tag: u32,
    served_at: Option<Instant>,
}

struct Hint {
    address: PeerAddress,
    source: PeerId,
    learned: Instant,
}

impl Hint {
    fn is_from_host(&self, peer: PeerId) -> bool {
        canonical_ip(self.source.ip()) == canonical_ip(peer.ip())
    }
}

#[derive(Default)]
pub(super) struct Book {
    pub(super) announced: Vec<PeerAddress>,
    learned: Vec<Hint>,
    requests: WorkWindow,
    responses: WorkWindow,
    imports: WorkWindow,
}

impl Book {
    fn expire(&mut self, peers: &PeerManager, now: Instant) {
        self.learned.retain(|hint| {
            now.saturating_duration_since(hint.learned) < LIFETIME
                && !peers.is_banned(&hint.source, now)
        });
    }

    fn import(
        &mut self,
        peers: &mut PeerManager,
        peer: PeerId,
        addresses: Vec<PeerAddress>,
        now: Instant,
    ) {
        self.expire(peers, now);
        let mut used = self.learned.iter().filter(|h| h.is_from_host(peer)).count();
        for address in addresses {
            if !address.is_valid() {
                continue;
            }
            if let PeerAddress::Ip(ip) = address {
                if !peers.is_banned(&ip, now) {
                    // Applies the same allow_local, self and pool-size policy
                    // as legacy Peers, with no promotion to a trusted seed.
                    peers.add_known_address(ip, PeerOrigin::Gossip);
                }
            } else if used < PER_SOURCE
                && self.learned.len() < MAX_LEARNED
                && !self.announced.contains(&address)
                && !self.learned.iter().any(|hint| hint.address == address)
            {
                // No eviction by untrusted inputs. A duplicate cannot
                // refresh the lifetime or change the original source IP.
                self.learned.push(Hint {
                    address,
                    source: peer,
                    learned: now,
                });
                used += 1;
            }
        }
    }

    fn share(
        &mut self,
        peers: &PeerManager,
        peer: PeerId,
        local: Option<PeerId>,
        now: Instant,
    ) -> Vec<PeerAddress> {
        self.expire(peers, now);
        let mut addresses = Vec::with_capacity(MAX_ADDR_V2);
        for &address in self.announced.iter().take(8) {
            if !matches!(address, PeerAddress::Ip(_))
                && address.is_valid()
                && !addresses.contains(&address)
            {
                addresses.push(address);
            }
        }
        // Leave room for IPs even at capacity. Suppress reflection across
        // port changes, reconnects and IPv4-mapped sockets.
        self.learned.shuffle(&mut rand::rng());
        addresses.extend(
            self.learned
                .iter()
                .filter(|h| !h.is_from_host(peer))
                .take(SHARE_LEARNED)
                .map(|h| h.address),
        );
        let requester = peers
            .get(&peer)
            .and_then(|p| p.peer_spec.as_ref())
            .and_then(|s| s.declared_address.as_ref())
            .and_then(declared_to_socket);
        for spec in peers.peers_for_sharing(MAX_ADDR_V2, rand::random()) {
            let Some(addr) = spec.declared_address.as_ref().and_then(declared_to_socket) else {
                continue;
            };
            let address = PeerAddress::Ip(addr);
            if address.is_valid()
                && Some(addr) != requester
                && Some(addr) != local
                && canonical_ip(addr.ip()) != canonical_ip(peer.ip())
                && !peers.is_banned(&addr, now)
                && !addresses.contains(&address)
            {
                addresses.push(address);
                if addresses.len() == MAX_ADDR_V2 {
                    break;
                }
            }
        }
        addresses
    }
}

/// Called after a successful legacy GetPeers. Its independent reply
/// allowance stays available for that protocol.
pub(super) fn request(state: &mut NodeState, peer: PeerId, now: Instant) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let discovery = &mut runtime.extensions.discovery;
    if !runtime.extensions.agreed.addr_v2
        || discovery
            .sent_at
            .is_some_and(|at| now.saturating_duration_since(at) < GAP)
        || state.peer_manager.is_banned(&peer, now)
        || runtime.outbound_tx.slots() == 0
        || !state
            .registry
            .addresses
            .requests
            .reserve(now, 1, PER_SECOND)
    {
        return;
    }
    let Some(tag) = discovery.sent_tag.checked_add(1) else {
        return;
    };
    if runtime
        .outbound_tx
        .try_send_extension(ExtensionMessage::GetAddrV2 { tag })
        .is_ok()
    {
        discovery.sent_tag = tag;
        discovery.sent_at = Some(now);
        discovery.waiting = true;
    }
}

pub(super) fn receive(
    state: &mut NodeState,
    peer: PeerId,
    tag: u32,
    addresses: Vec<PeerAddress>,
    now: Instant,
) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let discovery = &mut runtime.extensions.discovery;
    if !runtime.extensions.agreed.addr_v2 || !discovery.waiting || discovery.sent_tag != tag {
        return;
    }
    discovery.waiting = false;
    if discovery
        .sent_at
        .is_none_or(|at| now.saturating_duration_since(at) >= REPLY_WINDOW)
        || addresses.len() > MAX_ADDR_V2
        || state.peer_manager.is_banned(&peer, now)
        || !state.registry.addresses.imports.reserve(now, 1, PER_SECOND)
    {
        return;
    }
    state
        .registry
        .addresses
        .import(&mut state.peer_manager, peer, addresses, now);
}

pub(super) fn serve(state: &mut NodeState, peer: PeerId, tag: u32, now: Instant) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let discovery = &mut runtime.extensions.discovery;
    if !runtime.extensions.agreed.addr_v2 || tag <= discovery.received_tag {
        return;
    }
    discovery.received_tag = tag;
    if discovery
        .served_at
        .is_some_and(|at| now.saturating_duration_since(at) < GAP)
    {
        return;
    }
    discovery.served_at = Some(now);
    if runtime.outbound_tx.slots() == 0
        || runtime.outbound_tx.room() < wire_len(MAX_ADDR_V2_PAYLOAD)
        || state.peer_manager.is_banned(&peer, now)
        || state.serve_throttle.remaining_bytes(peer, now) < MAX_ADDR_V2_PAYLOAD as u64
        || !state
            .registry
            .addresses
            .responses
            .reserve(now, 1, PER_SECOND)
        || !state
            .serve_throttle
            .try_record_serve_work(now, MAX_ADDR_V2 as u32)
    {
        return;
    }
    let local = state
        .our_handshake
        .peer_spec
        .declared_address
        .as_ref()
        .and_then(declared_to_socket);
    let addresses = state
        .registry
        .addresses
        .share(&state.peer_manager, peer, local, now);
    if let Ok(size) = runtime
        .outbound_tx
        .try_send_extension(ExtensionMessage::AddrV2 { tag, addresses })
    {
        state.serve_throttle.record(peer, now, size as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::handle_message;
    use crate::node::peer_actions::send_get_peers;
    use crate::node::tests::{connect_test_peer, make_state};
    use crate::peer_loop::outbound::Receiver;
    use ergo_p2p::handshake::DeclaredAddress;
    use ergo_p2p::message::{CODE_GET_PEERS, CODE_P2P_EXTENSION};
    use PeerAddress::{I2p, Ip, Reticulum, TorV3};

    fn enable(state: &mut NodeState, peer: PeerId) {
        state
            .registry
            .peers
            .get_mut(&peer)
            .unwrap()
            .extensions
            .agreed
            .addr_v2 = true;
    }

    fn next(rx: &mut Receiver) -> ExtensionMessage {
        let frame = rx.try_recv().unwrap();
        assert_eq!(frame.code, CODE_P2P_EXTENSION);
        ExtensionMessage::decode(&frame.payload).unwrap()
    }

    fn deliver(state: &mut NodeState, peer: PeerId, msg: ExtensionMessage, now: Instant) {
        let payload = msg.encode().unwrap();
        assert!(handle_message(state, peer, CODE_P2P_EXTENSION, &payload, now).is_empty());
    }

    #[test]
    fn legacy_allowance_is_independent_and_v2_accepts_one_timely_reply() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let peer = ([10, 1, 1, 1], 9030).into();
        let now = Instant::now();
        let mut rx = connect_test_peer(&mut state, peer, now);
        assert!(send_get_peers(&mut state, &peer, now));
        assert_eq!(rx.try_recv().unwrap().code, CODE_GET_PEERS);
        serve(&mut state, peer, 1, now);
        assert!(rx.try_recv().is_err());
        enable(&mut state, peer);
        assert!(send_get_peers(&mut state, &peer, now));
        assert_eq!(rx.try_recv().unwrap().code, CODE_GET_PEERS);
        assert_eq!(next(&mut rx), ExtensionMessage::GetAddrV2 { tag: 1 });
        let local = ([44, 1, 1, 1], 9030).into();
        let banned: PeerId = ([44, 2, 2, 2], 9030).into();
        let public: PeerId = ([44, 3, 3, 3], 9030).into();
        state.peer_manager.set_self_addresses([local]);
        state
            .peer_manager
            .restore_ban(banned.ip(), now + LIFETIME, 1);
        let later = now + Duration::from_secs(1);
        let reply = |tag| ExtensionMessage::AddrV2 {
            tag,
            addresses: vec![
                Ip(([127, 0, 0, 1], 9030).into()),
                Ip(local),
                Ip(banned),
                Ip(public),
                I2p([5; 32]),
            ],
        };
        deliver(&mut state, peer, reply(2), later);
        assert_eq!(state.peer_manager.known_addresses_len(), 0);
        deliver(&mut state, peer, reply(1), later);
        assert!(state.peer_manager.take_peers_reply_allowance(&peer, later));
        assert_eq!(state.peer_manager.known_addresses_len(), 1);
        assert_eq!(state.peer_manager.addresses_to_connect(later, 5), [public]);
        assert_eq!(state.registry.addresses.learned.len(), 1);
        assert_eq!(state.peer_manager.get(&peer).unwrap().last_progress, now);

        let extra = vec![I2p([6; 32])];
        receive(&mut state, peer, 1, extra.clone(), later);
        request(&mut state, peer, later);
        assert!(rx.try_recv().is_err());
        request(&mut state, peer, now + GAP);
        assert_eq!(next(&mut rx), ExtensionMessage::GetAddrV2 { tag: 2 });
        receive(&mut state, peer, 2, extra, now + GAP + REPLY_WINDOW);
        assert_eq!(state.registry.addresses.learned.len(), 1);
    }

    #[test]
    fn shares_seeds_public_peers_and_non_reflected_hints_without_progress() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let now = Instant::now();
        let source: PeerId = ([11, 1, 1, 1], 9030).into();
        let target: PeerId = ([11, 2, 2, 2], 9030).into();
        let third = ([11, 3, 3, 3], 9030).into();
        let mut src = connect_test_peer(&mut state, source, now);
        let mut dst = connect_test_peer(&mut state, target, now);
        enable(&mut state, source);
        enable(&mut state, target);
        state.our_handshake.peer_spec.declared_address = Some(DeclaredAddress {
            addr: vec![11, 3, 3, 3],
            port: 9030,
        });
        let _third = connect_test_peer(&mut state, third, now);
        state.our_handshake.peer_spec.declared_address = None;
        let seed = TorV3([1; 32], 9030);
        let hint = Reticulum([2; 16]);
        state.registry.addresses.announced = vec![seed];
        request(&mut state, source, now);
        assert_eq!(next(&mut src), ExtensionMessage::GetAddrV2 { tag: 1 });
        let later = now + Duration::from_secs(1);
        receive(&mut state, source, 1, vec![hint, seed], later);
        assert_eq!(state.registry.addresses.learned.len(), 1);
        deliver(
            &mut state,
            source,
            ExtensionMessage::GetAddrV2 { tag: 1 },
            later,
        );
        let expected = |tag, addresses| ExtensionMessage::AddrV2 { tag, addresses };
        assert_eq!(next(&mut src), expected(1, vec![seed, Ip(third)]));
        let budget = state.serve_throttle.remaining_bytes(target, later);
        serve(&mut state, target, 1, later);
        let reply = next(&mut dst);
        assert_eq!(reply, expected(1, vec![seed, hint, Ip(third)]));
        assert_eq!(
            state.serve_throttle.remaining_bytes(target, later),
            budget - reply.encode().unwrap().len() as u64
        );
        assert_eq!(state.peer_manager.get(&source).unwrap().last_progress, now);
        serve(&mut state, target, 2, later);
        serve(&mut state, target, 2, later + GAP);
        assert!(dst.try_recv().is_err());
        state
            .peer_manager
            .restore_ban(source.ip(), now + LIFETIME, 1);
        serve(&mut state, target, 3, later + GAP);
        assert_eq!(next(&mut dst), expected(3, vec![seed, Ip(third)]));
    }

    #[test]
    fn cache_and_sampling_are_bounded_across_reconnects_and_replays() {
        let mut peers = PeerManager::new(0);
        let mut book = Book::default();
        let now = Instant::now();
        let source: PeerId = ([11, 2, 3, 4], 9030).into();
        let mapped = "[::ffff:11.2.3.4]:1111".parse().unwrap();
        let batch = |n| {
            (1..=32)
                .map(|i| {
                    let mut id = [n; 32];
                    id[0] = i;
                    I2p(id)
                })
                .collect()
        };
        book.import(&mut peers, source, batch(1), now);
        book.import(&mut peers, mapped, batch(2), now);
        assert_eq!(book.learned.len(), PER_SOURCE);
        assert!(book.share(&peers, mapped, None, now).is_empty());
        for n in 2..=40 {
            book.import(&mut peers, ([11, n, 1, 1], 9030).into(), batch(n), now);
        }
        assert_eq!(book.learned.len(), MAX_LEARNED);
        assert_eq!(book.share(&peers, source, None, now).len(), SHARE_LEARNED);
        book.import(&mut peers, mapped, batch(1), now + GAP);
        assert!(book.share(&peers, source, None, now + LIFETIME).is_empty());
        assert!(book.learned.is_empty());
    }

    #[test]
    fn full_queue_and_exhausted_serve_budgets_drop_controls() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let peer = ([11, 1, 1, 1], 9030).into();
        let now = Instant::now();
        let mut rx = connect_test_peer(&mut state, peer, now);
        enable(&mut state, peer);
        while state.registry.peers[&peer].outbound_tx.slots() > 0 {
            assert!(state.registry.try_send(&peer, CODE_GET_PEERS, vec![]));
        }
        request(&mut state, peer, now);
        serve(&mut state, peer, 1, now);
        receive(&mut state, peer, 1, vec![I2p([1; 32])], now);
        assert!(state.registry.addresses.learned.is_empty());
        while let Ok(frame) = rx.try_recv() {
            assert_eq!(frame.code, CODE_GET_PEERS);
        }
        request(&mut state, peer, now);
        assert_eq!(next(&mut rx), ExtensionMessage::GetAddrV2 { tag: 1 });
        let bytes = state.serve_throttle.remaining_bytes(peer, now + GAP);
        state.serve_throttle.record(peer, now + GAP, bytes);
        serve(&mut state, peer, 2, now + GAP);
        let work = state.serve_throttle.remaining_serve_work(now + GAP * 2);
        assert!(state
            .serve_throttle
            .try_record_serve_work(now + GAP * 2, work));
        serve(&mut state, peer, 3, now + GAP * 2);
        assert!(rx.try_recv().is_err());
    }
}
