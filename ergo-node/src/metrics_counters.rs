//! Process-lifetime counters for `/metrics`. The snapshot publisher reads
//! independent totals updated by mining dispatch and peer I/O tasks.

use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) static SOLUTIONS_ACCEPTED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SOLUTIONS_INVALID_POW: AtomicU64 = AtomicU64::new(0);
pub(crate) static SOLUTIONS_STALE_PARENT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn incr_accepted() {
    SOLUTIONS_ACCEPTED.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn incr_invalid_pow() {
    SOLUTIONS_INVALID_POW.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn incr_stale_parent() {
    SOLUTIONS_STALE_PARENT.fetch_add(1, Ordering::Relaxed);
}

/// Snapshot of the three verdict counters.
pub(crate) fn solutions_snapshot() -> (u64, u64, u64) {
    (
        SOLUTIONS_ACCEPTED.load(Ordering::Relaxed),
        SOLUTIONS_INVALID_POW.load(Ordering::Relaxed),
        SOLUTIONS_STALE_PARENT.load(Ordering::Relaxed),
    )
}

pub(crate) static BLOCK_REPLIES_IN: BlockReplies = BlockReplies::new();
pub(crate) static BLOCK_REPLIES_OUT: BlockReplies = BlockReplies::new();

pub(crate) struct BlockReplies {
    wire_bytes: AtomicU64,
    saved_bytes: AtomicU64,
    compressed: AtomicU64,
    plain: AtomicU64,
}

impl BlockReplies {
    const fn new() -> Self {
        Self {
            wire_bytes: AtomicU64::new(0),
            saved_bytes: AtomicU64::new(0),
            compressed: AtomicU64::new(0),
            plain: AtomicU64::new(0),
        }
    }

    pub(crate) fn record(&self, original: usize, wire: usize) {
        self.wire_bytes.fetch_add(wire as u64, Ordering::Relaxed);
        if original > wire {
            self.saved_bytes
                .fetch_add((original - wire) as u64, Ordering::Relaxed);
            self.compressed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.plain.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn snapshot(&self) -> ergo_api::ApiBlockReplyCounters {
        ergo_api::ApiBlockReplyCounters {
            wire_bytes: self.wire_bytes.load(Ordering::Relaxed),
            saved_bytes: self.saved_bytes.load(Ordering::Relaxed),
            compressed: self.compressed.load(Ordering::Relaxed),
            plain: self.plain.load(Ordering::Relaxed),
        }
    }
}

#[test]
fn reply_counters_include_plain_fallback_and_only_net_savings() {
    let c = BlockReplies::new();
    c.record(10013, 5018);
    c.record(5013, 5013);
    assert_eq!(
        c.snapshot(),
        ergo_api::ApiBlockReplyCounters {
            wire_bytes: 10031,
            saved_bytes: 4995,
            compressed: 1,
            plain: 1,
        }
    );
}
