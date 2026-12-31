use serde::Deserialize;

/// The filters of the two transaction listings. One that is left out, or has the
/// value the Scala node uses for that, does not filter. `offset` and `limit` are
/// an addition; without them a listing is whole, as in the Scala node.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionsQuery {
    #[serde(default)]
    pub offset: u32,
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// A negative lower bound does not filter, as in the Scala node.
    #[serde(default)]
    pub min_inclusion_height: i32,
    #[serde(default = "unbounded")]
    pub max_inclusion_height: u32,
    #[serde(default)]
    pub min_confirmations: i32,
    #[serde(default = "unbounded")]
    pub max_confirmations: u32,
    /// `transactionsByScanId` only: also the pool transactions of the scan.
    #[serde(default)]
    pub include_unconfirmed: bool,
}

impl TransactionsQuery {
    pub fn filter(&self) -> TransactionFilter {
        TransactionFilter {
            min_inclusion_height: self.min_inclusion_height.max(0).unsigned_abs(),
            max_inclusion_height: self.max_inclusion_height,
            min_confirmations: self.min_confirmations.max(0).unsigned_abs(),
            max_confirmations: self.max_confirmations,
        }
    }
}

/// Which transactions a listing holds. All bounds are inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionFilter {
    pub min_inclusion_height: u32,
    pub max_inclusion_height: u32,
    pub min_confirmations: u32,
    pub max_confirmations: u32,
}

impl Default for TransactionFilter {
    fn default() -> Self {
        Self {
            min_inclusion_height: 0,
            max_inclusion_height: unbounded(),
            min_confirmations: 0,
            max_confirmations: unbounded(),
        }
    }
}

impl TransactionFilter {
    /// The inclusion heights to list at wallet height `current`, where a
    /// transaction included at height `h` has `current - h` confirmations. The
    /// range is empty when nothing can match.
    ///
    /// Heights and confirmations cannot be combined, as in the Scala node.
    pub fn heights(&self, current: u32) -> Result<std::ops::RangeInclusive<u32>, &'static str> {
        let by_height = self.min_inclusion_height > 0 || self.max_inclusion_height < unbounded();
        let by_confirmations = self.min_confirmations > 0 || self.max_confirmations < unbounded();
        if by_height && by_confirmations {
            return Err("both heights and confirmations set");
        }
        let newest = match self.min_confirmations {
            0 => self.max_inclusion_height,
            // More confirmations than there are blocks: no transaction has them.
            min if min > current => return Ok(nothing()),
            min => current - min,
        };
        let oldest = if self.max_confirmations < unbounded() {
            current.saturating_sub(self.max_confirmations)
        } else {
            self.min_inclusion_height
        };
        Ok(oldest..=newest)
    }

    /// Whether the listing takes transactions that are in no block yet, as the
    /// Scala node decides it: they count as newer than every block, so only the
    /// bounds for the newest exclude them.
    pub fn takes_unconfirmed(&self, current: u32) -> bool {
        self.min_confirmations == 0 && self.max_inclusion_height > current
    }
}

#[allow(clippy::reversed_empty_ranges)]
fn nothing() -> std::ops::RangeInclusive<u32> {
    1..=0
}

/// Scala's `Int.MaxValue`, its default for an upper bound.
fn unbounded() -> u32 {
    i32::MAX as u32
}

fn default_limit() -> u32 {
    u32::MAX
}

#[derive(Deserialize)]
pub struct TxIdQuery {
    pub id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(min_height: u32, max_height: u32, min_conf: u32, max_conf: u32) -> TransactionFilter {
        TransactionFilter {
            min_inclusion_height: min_height,
            max_inclusion_height: max_height,
            min_confirmations: min_conf,
            max_confirmations: max_conf,
        }
    }

    #[test]
    fn bounds_are_inclusive_and_confirmations_count_from_the_wallet_height() {
        let any = unbounded();
        assert_eq!(TransactionFilter::default().heights(100), Ok(0..=any));
        assert_eq!(filter(5, 9, 0, any).heights(100), Ok(5..=9));
        assert_eq!(filter(0, any, 10, any).heights(100), Ok(0..=90));
        assert_eq!(filter(0, any, 0, 10).heights(100), Ok(90..=any));
        assert_eq!(filter(0, any, 3, 10).heights(100), Ok(90..=97));
        assert_eq!(filter(0, any, 0, 500).heights(100), Ok(0..=any));
        assert_eq!(filter(0, any, 100, any).heights(100), Ok(0..=0));
        assert!(filter(0, any, 101, any).heights(100).unwrap().is_empty());
    }

    #[test]
    fn heights_and_confirmations_cannot_be_combined() {
        let any = unbounded();
        assert!(filter(1, any, 1, any).heights(100).is_err());
        assert!(filter(0, 9, 0, 9).heights(100).is_err());
    }
}
