//! Results several requests can share, so that a repeated request does not
//! read and add up the same rows again.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use ergo_indexer_types::{HeaderId, IndexerQuery, TokenId};

use super::routes::dto::V1BlockSummary;
use super::routes::{FeesPoint, HolderScan};

/// Fee points kept: about two and a half full spans of the series at a few
/// hundred bytes each.
const MAX_FEE_POINTS: usize = 8_192;
/// Holder rankings kept. One can list 50,000 addresses.
/// Block summaries kept; a page of `chain/blocks` has at most 200.
const MAX_BLOCK_SUMMARIES: usize = 512;
const MAX_HOLDER_SCANS: usize = 4;

/// What the index held when a result was computed. A new block changes it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct IndexState {
    height: u64,
    header: HeaderId,
    boxes: u64,
    txs: u64,
}

/// Values that never change for a header id, the oldest dropped first.
struct ByHeader<T> {
    by_header: HashMap<String, T>,
    oldest_first: VecDeque<String>,
}

impl<T> Default for ByHeader<T> {
    fn default() -> Self {
        Self {
            by_header: HashMap::new(),
            oldest_first: VecDeque::new(),
        }
    }
}

/// The value kept for `header_id`, else what `compute` finds.
fn kept_or<T: Clone, E>(
    kept: &Mutex<ByHeader<T>>,
    most: usize,
    header_id: &str,
    compute: impl FnOnce() -> Result<Option<T>, E>,
) -> Result<Option<T>, E> {
    if let Some(value) = lock(kept).by_header.get(header_id) {
        return Ok(Some(value.clone()));
    }
    let value = compute()?;
    if let Some(value) = &value {
        let mut kept = lock(kept);
        if kept
            .by_header
            .insert(header_id.to_owned(), value.clone())
            .is_none()
        {
            kept.oldest_first.push_back(header_id.to_owned());
        }
        while kept.by_header.len() > most {
            let Some(oldest) = kept.oldest_first.pop_front() else {
                break;
            };
            kept.by_header.remove(&oldest);
        }
    }
    Ok(value)
}

#[derive(Default)]
pub(crate) struct SharedResults {
    fees: Mutex<ByHeader<FeesPoint>>,
    summaries: Mutex<ByHeader<V1BlockSummary>>,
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
        kept_or(&self.fees, MAX_FEE_POINTS, header_id, compute)
    }

    /// The summary of a block, which its header id fixes.
    pub(crate) fn summary_of<E>(
        &self,
        header_id: &str,
        compute: impl FnOnce() -> Result<Option<V1BlockSummary>, E>,
    ) -> Result<Option<V1BlockSummary>, E> {
        kept_or(&self.summaries, MAX_BLOCK_SUMMARIES, header_id, compute)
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
            // A reorganization can preserve height and both counters.
            // Without a known header there is no safe cross-request key.
            let (height, header) = indexer.indexed_tip().ok()??;
            Some(IndexState {
                height,
                header,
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
        // Recheck health before sharing a result with later requests.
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
