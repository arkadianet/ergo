//! Read-only fee hints and bounded transaction selection for peer relay.
//! Only active, public entries are eligible. Admission policy is unchanged.

use std::collections::HashSet;

use super::{Mempool, TxId};
use crate::weight::SCALE;

const SCAN_LIMIT: usize = 256;
const MAX_COUNT: usize = 16;
const MAX_BYTES: usize = 131_072;
const MAX_TX_BYTES: usize = 98_304;
// Include the extension pair, operation, tag, count and each u32 length.
const PREFIX: usize = 8;
const LENGTH: usize = 4;

impl Mempool {
    /// Floor of nanoERG per 1,024 canonical transaction bytes. Empty inputs
    /// have no relay value. Use wide intermediates even at the u64 boundary.
    pub fn fee_rate(fee: u64, size: usize) -> u64 {
        if size == 0 {
            return 0;
        }
        let rate = u128::from(fee) * u128::from(SCALE) / size as u128;
        u64::try_from(rate).unwrap_or(u64::MAX)
    }

    /// Look up the transaction's own rate, independent of family credits.
    pub fn relay_rate(&self, id: &TxId) -> Option<u64> {
        if self.pool.is_private_only(id) {
            return None;
        }
        let entry = self.pool.get(id)?;
        Some(Self::fee_rate(entry.fee, entry.bytes.len()))
    }

    /// Advisory rate for incoming announcements. The configured minimum
    /// is an absolute fee, so divide it by the largest permitted transaction.
    /// Raise the hint only if another such transaction could require eviction.
    pub fn relay_floor(&self) -> u64 {
        let cfg = &self.config;
        let baseline = Self::fee_rate(cfg.min_relay_fee_nano_erg, cfg.max_tx_size_bytes);
        if self.size() < cfg.max_pool_size
            && cfg.max_pool_bytes.saturating_sub(self.total_bytes()) >= cfg.max_tx_size_bytes
        {
            return baseline;
        }
        let Some(entry) = self
            .pool
            .lowest_tx_id()
            .filter(|id| !self.pool.is_private_only(id))
            .and_then(|id| self.pool.get(&id))
        else {
            return baseline;
        };
        // A new standalone candidate must strictly beat the eviction weight.
        // For size and min its byte rate bounds that weight from above. Cost
        // has no such conversion, so use the victim's own byte rate as a hint.
        let pressure = match self.weight_fn.name() {
            "size" | "min" => entry.weight.saturating_add(1),
            _ => Self::fee_rate(entry.fee, entry.bytes.len()),
        };
        baseline.max(pressure)
    }

    /// Return a partial snapshot with pooled spending parents before children.
    /// The index omits data-input dependencies. The receiver still admits each
    /// transaction normally. The byte limit covers the complete reply payload.
    pub fn select_for_relay(&self, min_rate: u64, max_count: u8, max_bytes: u32) -> Vec<Vec<u8>> {
        let limit = usize::from(max_count).min(MAX_COUNT);
        let mut remaining = (max_bytes as usize).min(MAX_BYTES).saturating_sub(PREFIX);
        if !self.config.enabled || limit == 0 || remaining <= LENGTH {
            return Vec::new();
        }
        // Bound the scan before filtering. Keep references only, and never
        // chase parent pointers outside this window or parse transaction bytes.
        let mut candidates: Vec<_> = self
            .iter_transactions()
            .take(SCAN_LIMIT)
            .filter(|entry| {
                let size = entry.bytes.len();
                (1..=MAX_TX_BYTES).contains(&size)
                    && LENGTH + size <= remaining
                    && entry.parents_in_pool.len() < limit
                    && !self.pool.is_private_only(&entry.tx_id)
                    && Self::fee_rate(entry.fee, size) >= min_rate
            })
            .collect();
        candidates.sort_by_key(|entry| entry.created_at);
        let mut sent = HashSet::with_capacity(limit);
        let mut result = Vec::with_capacity(limit);
        // Prefer admission order, including when the priority index puts a
        // child first. Revisit ties only within this small set. At most 16
        // selections, each with at most 15 parents per candidate.
        while result.len() < limit && remaining > LENGTH {
            let Some(index) = candidates.iter().position(|entry| {
                LENGTH + entry.bytes.len() <= remaining
                    && entry.parents_in_pool.len() <= sent.len()
                    && entry.parents_in_pool.iter().all(|id| sent.contains(id))
            }) else {
                break;
            };
            let entry = candidates.remove(index);
            sent.insert(entry.tx_id);
            remaining -= LENGTH + entry.bytes.len();
            result.push(entry.bytes.to_vec());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ByCost, ByMin, BySize, Entry, MempoolConfig, TxSource, WeightFunction};
    use std::time::{Duration, Instant};

    fn id(n: u16) -> TxId {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        TxId::from_bytes(bytes)
    }

    fn entry(n: u16, size: usize, fee: u64, weight: u64, parents: &[u16]) -> Entry {
        Entry::new(
            id(n),
            vec![n as u8; size].into(),
            vec![],
            vec![],
            parents.iter().copied().map(id).collect(),
            fee,
            weight,
            size as u32,
            1,
            TxSource::Api,
        )
    }

    #[test]
    fn rates_use_actual_bytes_with_wide_arithmetic() {
        assert_eq!(Mempool::fee_rate(u64::MAX, 0), 0);
        assert_eq!(Mempool::fee_rate(1, 3), 341);
        assert_eq!(Mempool::fee_rate(u64::MAX, 1), u64::MAX);
        assert_eq!(Mempool::fee_rate(u64::MAX, 2048), u64::MAX / 2);
        let mut pool = Mempool::new(MempoolConfig::default(), Box::new(ByCost));
        let mut tx = entry(1, 1024, 51, 999, &[]);
        tx.size_bytes = 50;
        pool.pool.insert(tx).unwrap();
        assert_eq!(pool.relay_rate(&id(1)), Some(51));
        assert_eq!(pool.relay_rate(&id(2)), None);
    }

    #[test]
    fn pressure_and_recovery_use_both_capacity_limits_and_the_active_weight_policy() {
        let policies: [(Box<dyn WeightFunction>, u64, u64); 4] = [
            (Box::new(ByCost), 999, 400),
            (Box::new(BySize), 400, 401),
            (Box::new(ByMin), 73, 74),
            (Box::new(BySize), u64::MAX, u64::MAX),
        ];
        for (weight_fn, weight, pressure) in policies {
            let cfg = MempoolConfig {
                max_pool_size: 1,
                min_relay_fee_nano_erg: 25,
                max_tx_size_bytes: 2048,
                ..Default::default()
            };
            let mut pool = Mempool::new(cfg, weight_fn);
            assert_eq!(pool.relay_floor(), 12);
            pool.pool.insert(entry(1, 256, 100, weight, &[])).unwrap();
            assert_eq!(pool.relay_floor(), pressure);
            pool.config.max_pool_size = 2;
            pool.config.max_pool_bytes = pool.total_bytes() + 2048;
            assert_eq!(pool.relay_floor(), 12);
            pool.config.max_pool_bytes -= 1;
            assert_eq!(pool.relay_floor(), pressure);
            pool.config.min_relay_fee_nano_erg = 2_000;
            assert_eq!(pool.relay_floor(), pressure.max(1_000));
        }
    }

    #[test]
    fn admission_order_and_parent_closure_survive_priority_ties_and_filtering() {
        let mut pool = Mempool::new(MempoolConfig::default(), Box::new(ByCost));
        let now = Instant::now();
        for mut tx in [
            entry(1, 2, 7, 1, &[]),
            entry(2, 1, 10, 100, &[1]),
            entry(3, 1, 100, 200, &[]),
            entry(4, 1, 100, 500, &[]),
            entry(5, 1, 100, 500, &[4]),
            entry(6, 1, 100, 500, &[99]),
        ] {
            // The child sorts ahead of its parent by priority and has the
            // same admission timestamp. A later independent tx outranks both.
            tx.created_at = if tx.tx_id == id(3) {
                now + Duration::from_secs(1)
            } else {
                now
            };
            pool.pool.insert(tx).unwrap();
        }
        // Exercise the relay guard even with a stale public entry.
        pool.register_private_transaction(id(4));
        assert_eq!(pool.relay_rate(&id(4)), None);
        assert_eq!(
            pool.select_for_relay(3584, 16, 100),
            [vec![1, 1], vec![2], vec![3]]
        );
        assert_eq!(pool.select_for_relay(3585, 16, 100), [vec![3]]);
        assert_eq!(pool.select_for_relay(0, 1, 100), [vec![1, 1]]);
        assert_eq!(pool.select_for_relay(0, 16, 13), [vec![3]]);
    }

    #[test]
    fn count_and_complete_payload_caps_include_every_length() {
        let mut pool = Mempool::new(MempoolConfig::default(), Box::new(BySize));
        for (i, size) in [0, 98_305, 98_304, 32_752, 1].into_iter().enumerate() {
            pool.pool.insert(entry(i as u16, size, 1, 1, &[])).unwrap();
        }
        let reply = pool.select_for_relay(0, u8::MAX, u32::MAX);
        assert_eq!(reply, [vec![2; 98_304], vec![3; 32_752]]);
        assert_eq!(
            8 + reply.iter().map(|tx| 4 + tx.len()).sum::<usize>(),
            131_072
        );
        assert_eq!(
            pool.select_for_relay(0, 16, 131_071),
            [vec![2; 98_304], vec![4]]
        );
        assert!(pool.select_for_relay(0, 0, 131_072).is_empty());
        assert!(pool.select_for_relay(0, 16, 0).is_empty());
        assert!(pool.select_for_relay(0, 16, 12).is_empty());
        assert_eq!(pool.select_for_relay(0, 16, 13), [vec![4]]);
    }

    #[test]
    fn scan_limit_precedes_filtering() {
        let mut pool = Mempool::new(MempoolConfig::default(), Box::new(ByCost));
        for n in 1..=256 {
            pool.pool.insert(entry(n, 1, 1, 2, &[])).unwrap();
        }
        pool.pool.insert(entry(257, 1, 2, 1, &[])).unwrap();
        assert!(pool.select_for_relay(1025, 16, 1000).is_empty());
        assert_eq!(pool.select_for_relay(0, u8::MAX, 1000).len(), 16);
        pool.pool.remove(&id(1));
        assert_eq!(pool.select_for_relay(1025, 16, 1000), [vec![1]]);
    }
}
