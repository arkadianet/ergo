//! Results several requests can share, so that a repeated request does not
//! read and add up the same rows again.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use ergo_indexer_types::{IndexerQuery, TokenId};

use super::routes::{FeesPoint, HolderScan};

/// Fee points kept: about two and a half full spans of the series at a few
/// hundred bytes each.
const MAX_FEE_POINTS: usize = 8_192;
/// Holder rankings kept. One can list 50,000 addresses.
const MAX_HOLDER_SCANS: usize = 4;

/// What the index held when a result was computed. A new block changes it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct IndexState {
    height: u64,
    boxes: u64,
    txs: u64,
}

#[derive(Default)]
struct FeePoints {
    by_header: HashMap<String, FeesPoint>,
    oldest_first: VecDeque<String>,
}

#[derive(Default)]
pub(crate) struct SharedResults {
    fees: Mutex<FeePoints>,
    holders: Mutex<VecDeque<(TokenId, IndexState, Arc<HolderScan>)>>,
}

fn lock<T>(results: &Mutex<T>) -> MutexGuard<'_, T> {
    results.lock().unwrap_or_else(|error| error.into_inner())
}

impl SharedResults {
    /// The fee statistics of a block, which its header id fixes for good.
    pub(crate) fn fees_of<E>(
        &self,
        header_id: &str,
        compute: impl FnOnce() -> Result<Option<FeesPoint>, E>,
    ) -> Result<Option<FeesPoint>, E> {
        if let Some(point) = lock(&self.fees).by_header.get(header_id) {
            return Ok(Some(point.clone()));
        }
        let point = compute()?;
        if let Some(point) = &point {
            let mut fees = lock(&self.fees);
            if fees
                .by_header
                .insert(header_id.to_owned(), point.clone())
                .is_none()
            {
                fees.oldest_first.push_back(header_id.to_owned());
            }
            while fees.by_header.len() > MAX_FEE_POINTS {
                let Some(oldest) = fees.oldest_first.pop_front() else {
                    break;
                };
                fees.by_header.remove(&oldest);
            }
        }
        Ok(point)
    }

    /// The holders of a token, computed once for each state of the index.
    pub(crate) fn holders_of<E>(
        &self,
        indexer: &dyn IndexerQuery,
        token: &TokenId,
        compute: impl FnOnce() -> Result<HolderScan, E>,
    ) -> Result<Arc<HolderScan>, E> {
        let state = || {
            let health = indexer.health().ok()?;
            Some(IndexState {
                height: indexer.indexed_height(),
                boxes: health.global_boxes,
                txs: health.global_txs,
            })
        };
        let before = state();
        let known = lock(&self.holders)
            .iter()
            .find(|(id, at, _)| id == token && Some(*at) == before)
            .map(|(_, _, scan)| scan.clone());
        if let Some(scan) = known {
            return Ok(scan);
        }
        let scan = Arc::new(compute()?);
        // A block that arrived meanwhile may be in some of the pages read.
        if let Some(at) = before.filter(|_| state() == before) {
            let mut holders = lock(&self.holders);
            holders.retain(|(id, _, _)| id != token);
            holders.push_back((*token, at, scan.clone()));
            if holders.len() > MAX_HOLDER_SCANS {
                holders.pop_front();
            }
        }
        Ok(scan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    fn point(height: u32) -> FeesPoint {
        FeesPoint {
            height,
            timestamp_unix_ms: 0,
            timestamp_iso: String::new(),
            tx_count: 1,
            total_fee: "0".into(),
            fee_per_byte_p10: "0".into(),
            fee_per_byte_median: "0".into(),
            fee_per_byte_p90: "0".into(),
            min_fee: "0".into(),
        }
    }

    #[test]
    fn a_block_is_added_up_once_and_the_table_stays_bounded() {
        let results = SharedResults::default();
        let mut computed = 0;
        for _ in 0..3 {
            let read = results.fees_of::<Infallible>("a", || {
                computed += 1;
                Ok(Some(point(7)))
            });
            assert_eq!(read.unwrap().unwrap().height, 7);
        }
        assert_eq!(computed, 1);
        // A block whose transactions are missing is looked up again.
        for _ in 0..2 {
            let read = results.fees_of::<Infallible>("b", || {
                computed += 1;
                Ok(None)
            });
            assert!(read.unwrap().is_none());
        }
        assert_eq!(computed, 3);
        for i in 0..MAX_FEE_POINTS as u32 + 10 {
            let _ = results.fees_of::<Infallible>(&i.to_string(), || Ok(Some(point(i))));
        }
        let fees = lock(&results.fees);
        assert_eq!(fees.by_header.len(), MAX_FEE_POINTS);
        assert_eq!(fees.oldest_first.len(), MAX_FEE_POINTS);
        assert!(!fees.by_header.contains_key("a"));
    }
}
