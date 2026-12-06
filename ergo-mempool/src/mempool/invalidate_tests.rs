use super::*;
use std::time::Instant;

// ----- helpers -----

fn id(byte: u8) -> TxId {
    TxId::from_bytes([byte; 32])
}

fn pool() -> Mempool {
    Mempool::new(MempoolConfig::default(), Box::new(crate::ByCost))
}

// ----- happy path -----

#[test]
fn failed_tx_invalidate_pooled_parent_removes_family_and_revokes_broadcast() {
    let mut pool = pool();
    for byte in 1..=3 {
        pool.pool_mut()
            .insert(Entry::new(
                id(byte),
                vec![byte].into(),
                vec![],
                vec![id(byte + 10)],
                if byte == 2 { vec![id(1)] } else { vec![] },
                1,
                1,
                1,
                1,
                TxSource::Api,
            ))
            .unwrap();
    }
    let revision = pool.revision();
    let actions = pool.invalidate(id(1), Instant::now());
    assert!(!pool.contains(&id(1)));
    assert!(!pool.contains(&id(2)));
    assert!(pool.contains(&id(3)));
    assert!(pool.is_invalidated(&id(1)));
    assert!(!pool.is_invalidated(&id(2)));
    assert!(pool.revision() > revision);
    assert!(actions.iter().any(|action| matches!(action, MempoolAction::RevokeBroadcast { tx_ids } if tx_ids.contains(&id(1)) && tx_ids.contains(&id(2)))));
}

#[test]
fn candidate_failure_eviction_removes_family_and_blocks_refetch() {
    let mut pool = pool();
    for byte in 1..=3 {
        pool.pool_mut()
            .insert(Entry::new(
                id(byte),
                vec![byte].into(),
                vec![],
                vec![id(byte + 10)],
                if byte == 2 { vec![id(1)] } else { vec![] },
                1,
                1,
                1,
                1,
                TxSource::Api,
            ))
            .unwrap();
    }
    let peer = "127.0.0.1:9030".parse().unwrap();
    assert!(!pool.is_invalidated_from(&id(1), peer));
    let actions = pool.evict_candidate_failures(&[id(1), id(9)], Instant::now());
    assert!(!pool.contains(&id(1)));
    assert!(!pool.contains(&id(2)), "a descendant goes with its parent");
    assert!(pool.contains(&id(3)));
    // Relay announcements of the id are not fetched again, from any peer.
    assert!(pool.is_invalidated(&id(1)));
    assert!(pool.is_invalidated_from(&id(1), peer));
    assert!(!pool.is_invalidated(&id(2)));
    assert!(
        !pool.is_invalidated(&id(9)),
        "an id not pooled is left alone"
    );
    let evicted = |wanted: EvictionReason| -> Vec<TxId> {
        actions
            .iter()
            .filter_map(|action| match action {
                MempoolAction::Observe {
                    event: ObservedEvent::Evicted { tx_ids, reason },
                } if *reason == wanted => Some(tx_ids.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    };
    assert_eq!(evicted(EvictionReason::CandidateInvalid), vec![id(1)]);
    assert_eq!(evicted(EvictionReason::DependencyRemoved), vec![id(2)]);
    assert!(actions.iter().any(|action| matches!(action, MempoolAction::RevokeBroadcast { tx_ids } if tx_ids == &vec![id(1)])));
}

#[test]
fn candidate_failure_eviction_reaches_ids_waiting_for_revalidation() {
    let mut pool = pool();
    for byte in 1..=2 {
        pool.pool_mut()
            .insert(Entry::new(
                id(byte),
                vec![byte].into(),
                vec![],
                vec![id(byte + 10)],
                vec![],
                1,
                1,
                1,
                1,
                TxSource::Api,
            ))
            .unwrap();
    }
    // An epoch boundary moves the whole pool into the revalidation queue.
    pool.demote_all_for_revalidation();
    assert!(!pool.contains(&id(1)));
    assert_eq!(pool.revalidation_pending(), 2);

    // id(9) is neither pooled nor queued: skipped.
    let actions = pool.evict_candidate_failures(&[id(9), id(1)], Instant::now());
    assert_eq!(
        pool.revalidation_pending(),
        1,
        "the drain will not admit it"
    );
    assert!(pool.is_invalidated(&id(1)));
    assert!(!pool.is_invalidated(&id(2)));
    assert!(!pool.is_invalidated(&id(9)));
    assert!(actions.iter().any(|action| matches!(
        action,
        MempoolAction::Observe {
            event: ObservedEvent::Evicted { tx_ids, reason: EvictionReason::CandidateInvalid },
        } if tx_ids == &vec![id(1)]
    )));
}

#[test]
fn candidate_failure_eviction_removes_a_pooled_id_and_its_queued_copy() {
    let mut pool = pool();
    let insert = |pool: &mut Mempool, byte: u8| {
        pool.pool_mut()
            .insert(Entry::new(
                id(byte),
                vec![byte].into(),
                vec![],
                vec![id(byte + 10)],
                vec![],
                1,
                1,
                1,
                1,
                TxSource::Api,
            ))
            .unwrap();
    };
    insert(&mut pool, 1);
    insert(&mut pool, 2);
    pool.demote_all_for_revalidation();
    // A direct submission pools id(1) again while its copy is still queued.
    insert(&mut pool, 1);
    assert!(pool.contains(&id(1)));
    assert_eq!(pool.revalidation_pending(), 2);

    let actions = pool.evict_candidate_failures(&[id(1)], Instant::now());
    assert!(!pool.contains(&id(1)));
    assert_eq!(
        pool.revalidation_pending(),
        1,
        "the queued copy goes too, so the drain does not admit it again"
    );
    assert!(pool.is_invalidated(&id(1)));
    let reported: Vec<TxId> = actions
        .iter()
        .filter_map(|action| match action {
            MempoolAction::Observe {
                event:
                    ObservedEvent::Evicted {
                        tx_ids,
                        reason: EvictionReason::CandidateInvalid,
                    },
            } => Some(tx_ids.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(reported, vec![id(1)], "reported once");
}

fn candidate_invalid(actions: &[MempoolAction], wanted: EvictionReason) -> Vec<TxId> {
    actions
        .iter()
        .filter_map(|action| match action {
            MempoolAction::Observe {
                event: ObservedEvent::Evicted { tx_ids, reason },
            } if *reason == wanted => Some(tx_ids.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn candidate_failure_eviction_invalidates_a_requested_child_removed_with_its_parent() {
    // id(1) <- id(2) <- id(3); id(1) and id(2) both failed in candidates.
    let mut pool = pool();
    for byte in 1..=3 {
        pool.pool_mut()
            .insert(Entry::new(
                id(byte),
                vec![byte].into(),
                vec![],
                vec![id(byte + 10)],
                if byte > 1 { vec![id(byte - 1)] } else { vec![] },
                1,
                1,
                1,
                1,
                TxSource::Api,
            ))
            .unwrap();
    }
    // The parent comes first, so the child goes in the parent's removal.
    let actions = pool.evict_candidate_failures(&[id(1), id(2)], Instant::now());
    for byte in 1..=3 {
        assert!(!pool.contains(&id(byte)));
    }
    assert!(pool.is_invalidated(&id(1)));
    assert!(pool.is_invalidated(&id(2)), "requested, so invalidated");
    assert!(!pool.is_invalidated(&id(3)), "not requested");
    let mut invalid = candidate_invalid(&actions, EvictionReason::CandidateInvalid);
    invalid.sort_by_key(|id| *id.as_bytes());
    assert_eq!(invalid, vec![id(1), id(2)]);
    assert_eq!(
        candidate_invalid(&actions, EvictionReason::DependencyRemoved),
        vec![id(3)]
    );
}

#[test]
fn candidate_failure_eviction_reports_a_doubly_queued_id_once() {
    let mut pool = pool();
    let insert = |pool: &mut Mempool| {
        pool.pool_mut()
            .insert(Entry::new(
                id(1),
                vec![1].into(),
                vec![],
                vec![id(11)],
                vec![],
                1,
                1,
                1,
                1,
                TxSource::Api,
            ))
            .unwrap();
    };
    // Queued, pooled again by a direct submission and demoted again before the
    // queue drains: two queued copies.
    insert(&mut pool);
    pool.demote_all_for_revalidation();
    insert(&mut pool);
    pool.demote_all_for_revalidation();
    assert!(!pool.contains(&id(1)));
    assert_eq!(pool.revalidation_pending(), 2);

    let actions = pool.evict_candidate_failures(&[id(1)], Instant::now());
    assert_eq!(pool.revalidation_pending(), 0, "both copies go");
    assert!(pool.is_invalidated(&id(1)));
    assert_eq!(
        candidate_invalid(&actions, EvictionReason::CandidateInvalid),
        vec![id(1)],
        "reported once"
    );
    let revoked: Vec<TxId> = actions
        .iter()
        .filter_map(|action| match action {
            MempoolAction::RevokeBroadcast { tx_ids } => Some(tx_ids.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(revoked, vec![id(1)]);
}

// ----- round-trips -----

// ----- error paths -----

#[test]
fn failed_tx_invalidate_absent_transaction_leaves_cache_and_revision_unchanged() {
    let mut pool = pool();
    let revision = pool.revision();
    assert!(pool.invalidate(id(1), Instant::now()).is_empty());
    assert!(!pool.is_invalidated(&id(1)));
    assert_eq!(pool.revision(), revision);
}

// ----- oracle parity -----
