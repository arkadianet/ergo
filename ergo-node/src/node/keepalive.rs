//! One outstanding challenge per negotiated socket. Neither direction of
//! keepalive traffic is useful chain progress for idle-peer eviction.

use std::time::{Duration, Instant};

use ergo_p2p::extensions::ExtensionMessage;
use ergo_p2p::peer::PeerId;

use super::{cleanup_disconnected_peer, flush_actions, NodeState};
use crate::peer_loop::outbound::MAX_BYTES;

const INTERVAL: Duration = Duration::from_secs(30);
// Leave a full reply window even if the write takes its entire 30 s deadline.
const TIMEOUT: Duration = Duration::from_secs(60);
const ECHO_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct Keepalive {
    pending: Option<(u64, Instant)>,
    last_match: Option<Instant>,
    last_echo: Option<Instant>,
}

pub(super) fn tick(state: &mut NodeState, now: Instant) {
    let mut expired = Vec::new();
    for (&peer, runtime) in &mut state.registry.peers {
        if !runtime.extensions.agreed.keepalive {
            continue;
        }
        let ka = &mut runtime.extensions.keepalive;
        if let Some((_, sent)) = ka.pending {
            if now.saturating_duration_since(sent) >= TIMEOUT {
                expired.push(peer);
            }
            continue;
        }
        // Byte permits cover the frame currently being written as well as
        // every queued frame. Never start a timer behind a backlog.
        if runtime.outbound_tx.room() != MAX_BYTES
            || ka
                .last_match
                .is_some_and(|at| now.saturating_duration_since(at) < INTERVAL)
        {
            continue;
        }
        let nonce = rand::random_range(1..=u64::MAX);
        if runtime
            .outbound_tx
            .try_send_extension(ExtensionMessage::Ping { nonce })
            .is_ok()
        {
            ka.pending = Some((nonce, now));
        }
    }

    for peer in expired {
        tracing::debug!(%peer, "keepalive timed out");
        let actions = state.executor.on_peer_disconnected(
            &peer,
            &mut state.coordinator,
            &state.peer_manager,
            now,
        );
        state.peer_manager.disconnect(&peer);
        // Removing the sole outbound sender also closes its stop watch,
        // waking the socket task even when it is blocked in a write.
        cleanup_disconnected_peer(state, &peer);
        flush_actions(state, actions);
    }
}

pub(super) fn ping(state: &mut NodeState, peer: PeerId, nonce: u64, now: Instant) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let ka = &mut runtime.extensions.keepalive;
    if !runtime.extensions.agreed.keepalive
        || nonce == 0
        || ka
            .last_echo
            .is_some_and(|at| now.saturating_duration_since(at) < ECHO_INTERVAL)
    {
        return;
    }
    // Charge attempts too, including when the queue is full.
    ka.last_echo = Some(now);
    let _ = runtime
        .outbound_tx
        .try_send_extension(ExtensionMessage::Pong { nonce });
}

pub(super) fn pong(state: &mut NodeState, peer: PeerId, nonce: u64, now: Instant) {
    let Some(runtime) = state.registry.peers.get_mut(&peer) else {
        return;
    };
    let ka = &mut runtime.extensions.keepalive;
    let Some((expected, sent)) = ka.pending else {
        return;
    };
    let rtt = now.saturating_duration_since(sent);
    if !runtime.extensions.agreed.keepalive || nonce != expected || rtt >= TIMEOUT {
        return;
    }
    ka.pending = None;
    ka.last_match = Some(now);
    tracing::debug!(%peer, rtt_ms = rtt.as_secs_f64() * 1000.0, "keepalive round trip");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{connect_test_peer, make_state};
    use crate::peer_loop::outbound::Receiver;
    use ergo_p2p::message::CODE_P2P_EXTENSION;

    fn enable(state: &mut NodeState, peer: PeerId) {
        state
            .registry
            .peers
            .get_mut(&peer)
            .unwrap()
            .extensions
            .agreed
            .keepalive = true;
    }

    fn next(rx: &mut Receiver) -> ExtensionMessage {
        let frame = rx.try_recv().unwrap();
        assert_eq!(frame.code, CODE_P2P_EXTENSION);
        ExtensionMessage::decode(&frame.payload).unwrap()
    }

    fn challenge(rx: &mut Receiver) -> u64 {
        let ExtensionMessage::Ping { nonce } = next(rx) else {
            panic!("expected a ping");
        };
        assert_ne!(nonce, 0);
        nonce
    }

    #[test]
    fn negotiated_echo_is_rate_limited_and_does_not_buy_idle_time() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let peer = ([10, 1, 0, 1], 9030).into();
        let now = Instant::now();
        let mut rx = connect_test_peer(&mut state, peer, now);
        tick(&mut state, now);
        ping(&mut state, peer, 1, now);
        assert!(rx.try_recv().is_err());
        enable(&mut state, peer);
        tick(&mut state, now);
        let nonce = challenge(&mut rx);
        let at = now + Duration::from_millis(55);
        for message in [
            ExtensionMessage::Ping { nonce: 42 },
            ExtensionMessage::Ping { nonce: 43 },
            ExtensionMessage::Pong { nonce },
        ] {
            let payload = message.encode().unwrap();
            let actions =
                crate::node::handle_message(&mut state, peer, CODE_P2P_EXTENSION, &payload, at);
            assert!(actions.is_empty());
        }
        assert_eq!(next(&mut rx), ExtensionMessage::Pong { nonce: 42 });
        assert!(rx.try_recv().is_err());
        ping(&mut state, peer, 44, at + ECHO_INTERVAL);
        assert_eq!(next(&mut rx), ExtensionMessage::Pong { nonce: 44 });
        assert_eq!(state.peer_manager.get(&peer).unwrap().last_progress, now);
        // A duplicate does not postpone the next challenge.
        pong(&mut state, peer, nonce, at + ECHO_INTERVAL);
        tick(&mut state, now + INTERVAL);
        assert!(rx.try_recv().is_err());
        tick(&mut state, at + INTERVAL);
        challenge(&mut rx);
    }

    #[test]
    fn crossed_wrong_and_late_replies_do_not_prevent_nonpunitive_disconnect() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let a = ([10, 1, 0, 1], 9030).into();
        let b = ([10, 2, 0, 1], 9030).into();
        let now = Instant::now();
        let mut rx = connect_test_peer(&mut state, a, now);
        let mut other = connect_test_peer(&mut state, b, now);
        enable(&mut state, a);
        tick(&mut state, now);
        let nonce = challenge(&mut rx);
        enable(&mut state, b);
        let before = now + TIMEOUT - Duration::from_millis(1);
        pong(&mut state, b, nonce, before);
        pong(&mut state, a, if nonce == 1 { 2 } else { 1 }, before);
        tick(&mut state, before);
        assert!(state.registry.peers.contains_key(&a));
        assert!(rx.try_recv().is_err());
        challenge(&mut other);
        pong(&mut state, a, nonce, now + TIMEOUT);
        tick(&mut state, now + TIMEOUT);
        assert!(rx.is_closed());
        assert!(!state.registry.peers.contains_key(&a));
        assert!(state.peer_manager.get(&a).is_none());
        assert!(!state.peer_manager.is_banned(&a, now + TIMEOUT));
        assert!(state.registry.peers.contains_key(&b));
    }

    #[test]
    fn queued_and_writing_frames_delay_the_probe_and_failed_sends_start_no_timer() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = make_state(&dir.path().join("state.redb"));
        let peer = ([10, 1, 0, 1], 9030).into();
        let now = Instant::now();
        let mut rx = connect_test_peer(&mut state, peer, now);
        enable(&mut state, peer);
        ping(&mut state, peer, 42, now);
        tick(&mut state, now);
        let writing = rx.try_recv().unwrap();
        tick(&mut state, now + TIMEOUT);
        assert!(rx.try_recv().is_err());
        drop(writing);
        tick(&mut state, now + TIMEOUT * 2);
        let nonce = challenge(&mut rx);
        pong(&mut state, peer, nonce, now + TIMEOUT * 2);
        rx.close();
        tick(&mut state, now + TIMEOUT * 3);
        tick(&mut state, now + TIMEOUT * 4);
        assert!(state.registry.peers[&peer]
            .extensions
            .keepalive
            .pending
            .is_none());
    }
}
