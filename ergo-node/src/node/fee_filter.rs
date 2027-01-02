//! Advisory, per-connection transaction inventory preferences. Neither a
//! peer's floor nor the locally advertised floor changes admission policy.
use std::time::{Duration, Instant};

use ergo_p2p::extensions::ExtensionMessage;

use super::NodeState;

const UPDATE: Duration = Duration::from_secs(30);
const REFRESH: Duration = Duration::from_secs(120);
const EXPIRE: Duration = Duration::from_secs(180);

#[derive(Default)]
pub(super) struct Fees {
    sent: Option<(Instant, u64)>,
    received: Option<(Instant, u64)>,
}

impl Fees {
    pub(super) fn receive(&mut self, min_rate: u64, now: Instant) {
        if self
            .received
            .is_none_or(|(at, _)| now.saturating_duration_since(at) >= UPDATE)
        {
            self.received = Some((now, min_rate));
        }
    }

    pub(super) fn remote_floor(&self, now: Instant) -> u64 {
        self.received
            .filter(|(at, _)| now.saturating_duration_since(*at) < EXPIRE)
            .map_or(0, |(_, rate)| rate)
    }

    fn due(&self, rate: u64, now: Instant) -> bool {
        self.sent.is_none_or(|(at, last)| {
            let interval = if rate == last { REFRESH } else { UPDATE };
            now.saturating_duration_since(at) >= interval
        })
    }
}

/// The mempool extension paths require a live admission context as well as
/// the block-lag gate that ordinary transaction fetching already uses.
pub(super) fn ready(state: &NodeState) -> bool {
    !state.mempool_gate_broken
        && state.store.as_utxo().is_some()
        && state.coordinator.sync_state().headers_chain_synced()
        && !state.executor.block_context_headers().is_empty()
        && super::messaging::tx_fetch_open(state)
}

pub(super) fn tick(state: &mut NodeState, now: Instant) {
    if !ready(state) {
        return;
    }
    let mut floor = None;
    for runtime in state.registry.peers.values_mut() {
        if !runtime.extensions.agreed.fee_filter {
            continue;
        }
        let fees = &mut runtime.extensions.fees;
        let min_rate = *floor.get_or_insert_with(|| state.mempool.relay_floor());
        if fees.due(min_rate, now)
            && runtime
                .outbound_tx
                .try_send_extension(ExtensionMessage::FeeFilter { min_rate })
                .is_ok()
        {
            fees.sent = Some((now, min_rate));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_preference_is_rate_limited_clearable_and_expires() {
        let now = Instant::now();
        let mut fees = Fees::default();
        assert_eq!(fees.remote_floor(now), 0);
        fees.receive(100, now);
        fees.receive(u64::MAX, now + Duration::from_secs(1));
        assert_eq!(fees.remote_floor(now + UPDATE), 100);
        fees.receive(0, now + UPDATE);
        assert_eq!(fees.remote_floor(now + UPDATE), 0);
        let later = now + UPDATE * 2;
        fees.receive(u64::MAX, later);
        assert_eq!(fees.remote_floor(later), u64::MAX);
        assert_eq!(fees.remote_floor(later + EXPIRE), 0);
    }

    #[test]
    fn coalesce_floor_changes_and_refresh_unchanged_values() {
        let now = Instant::now();
        let fees = Fees {
            sent: Some((now, 50)),
            ..Default::default()
        };
        assert!(!fees.due(100, now));
        assert!(fees.due(100, now + UPDATE));
        assert!(!fees.due(50, now + UPDATE));
        assert!(fees.due(50, now + REFRESH));
    }
}
