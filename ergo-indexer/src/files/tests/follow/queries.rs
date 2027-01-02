use super::*;
use crate::{apply::TemplateKey, test_fixtures as fixtures, IndexerHandle};
use ergo_indexer_types::{BoxOwner, IndexerQuery, IndexerStatus, Page, SortDir};
use std::sync::RwLock;

#[test]
fn a_request_pins_both_sides_of_a_fork_and_never_mixes_answers() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut branch = Branch::default();
    branch.extend(4, TREE_A);
    let chain = Arc::new(RwLock::new(branch.clone()));
    let mut follower = branch.follower(root.path(), &Feed::new(0))?;
    let queries = Queries::from_source(follower.publication(), {
        let chain = chain.clone();
        move || Ok(chain.read().unwrap().clone())
    });
    let a = queries.request_view().unwrap();
    assert_eq!(a.status(), IndexerStatus::Syncing);
    assert!(a.indexed_tip().unwrap_err().is_store_unavailable());
    follower.step(&branch, 4)?;
    // The retry pins the first usable pair, which stays on this fork.
    assert_eq!(a.status(), IndexerStatus::CaughtUp);
    let tip = a.indexed_tip().unwrap().unwrap();
    let id = branch.anchors[3].1;
    branch.anchors.truncate(2);
    branch.extend(5, TREE_B);
    *chain.write().unwrap() = branch.clone();
    assert!(queries.box_by_id(&id).unwrap_err().is_store_unavailable());
    follower.step(&branch, 3)?;
    let b = queries.request_view().unwrap();
    assert_eq!(b.status(), IndexerStatus::CaughtUp);
    assert_ne!(b.indexed_tip().unwrap(), Some(tip));
    assert_eq!(a.indexed_header(4).unwrap(), Some(tip.1));
    assert_ne!(b.indexed_header(4).unwrap(), Some(tip.1));
    assert_eq!(a.indexed_header(2).unwrap(), b.indexed_header(2).unwrap());
    assert!(a.indexed_header(5).unwrap_err().is_temporary());
    assert_eq!(b.indexed_height(), 5);
    assert_eq!(b.box_by_id(&id).unwrap(), None);
    assert_eq!(a.indexed_height(), 4);
    assert_eq!(a.indexed_tip().unwrap(), Some(tip));
    let record = a.box_by_id(&id).unwrap().unwrap();
    assert_eq!(record.global_index, 3);
    assert_eq!(
        a.transaction_boxes(&[3, 0, 3]).unwrap(),
        [
            Some(record.clone()),
            a.box_by_global_index(0).unwrap(),
            Some(record.clone())
        ]
    );
    // The request still sees the original fork. A transaction batch may
    // include the same box as both a created output and a spent input.
    let expected = (0..4)
        .map(|n| a.box_by_global_index(n).unwrap())
        .collect::<Vec<_>>();
    for len in [0, 1, 3, 4, 127, 128, 129, 255, 256, 257] {
        let numbers = [3, 0, 3, 1, 2, 0, 1]
            .into_iter()
            .cycle()
            .take(len)
            .collect::<Vec<_>>();
        let actual = a.transaction_boxes(&numbers).unwrap();
        assert_eq!(actual.len(), len);
        for (record, &n) in actual.iter().zip(&numbers) {
            assert_eq!(record, &expected[n as usize]);
        }
    }
    assert!(a
        .transaction_boxes(&[3, 0, 4, 1, 3])
        .unwrap_err()
        .is_temporary());
    let missing = a.transaction_boxes(&[3, 4]).unwrap_err();
    assert!(missing.is_temporary());
    assert!(!missing.is_store_unavailable());
    assert_ne!(b.box_by_global_index(3).unwrap(), Some(record));
    assert_eq!(a.health().unwrap().global_boxes, 4);
    assert_eq!(b.health().unwrap().global_boxes, 5);
    Ok(())
}

fn compare_boxes(old: &dyn IndexerQuery, new: &dyn IndexerQuery, owner: BoxOwner, dir: SortDir) {
    let mut after = None;
    for _ in 0..5 {
        let a = old
            .boxes_after(owner, false, after, 300, dir, u32::MAX)
            .unwrap();
        let b = new
            .boxes_after(owner, false, after, 300, dir, u32::MAX)
            .unwrap();
        assert_eq!(a.next, b.next);
        assert_eq!(a.rows.len(), b.rows.len());
        for (row, other) in a.rows.iter().zip(b.rows.iter()) {
            assert_eq!(row, other);
        }
        after = a.next;
        if after.is_none() {
            return;
        }
    }
    panic!("cursor failed to advance")
}

#[test]
fn the_same_history_balances_pages_and_cursors_as_the_table_index() -> Result<()> {
    let root = tempfile::tempdir()?;
    let txs = fixtures::blocks(true);
    let store = fixtures::build(&root.path().join("ref.redb"), &txs, TemplateKey::Current);
    let old = IndexerHandle::with_store(store, txs.len() as u64);
    old.set_status(IndexerStatus::CaughtUp);
    let mut chain = Branch::default();
    for tx in txs {
        let prior = Tip {
            anchor: chain.tip(),
            ..Tip::default()
        };
        let fixture = make_block(prior, tx, 1);
        let head = hash(&fixture.header);
        chain.durable += 1;
        chain.anchors.push((
            Anchor {
                height: chain.durable,
                head,
            },
            token_id(),
        ));
        chain.blocks.insert(head, fixture);
    }
    let mut f = chain.follower(&root.path().join("files"), &Feed::new(0))?;
    assert!(f.step(&chain, 3)?.caught_up);
    let q = Queries::from_source(f.publication(), move || Ok(chain.clone()));
    let new = q.request_view().unwrap();
    macro_rules! same {
        ($method:ident ($($arg:expr),*)) => {
            assert_eq!(old.$method($($arg),*).unwrap(),new.$method($($arg),*).unwrap(),stringify!($method))
        };
    }
    let a = fixtures::tree_id(TREE_A);
    let b = fixtures::tree_id(TREE_B);
    let t = token_id();
    let template = crate::template::template_hash_for_box_bytes(&hex::decode(TREE_A).unwrap())
        .unwrap()
        .unwrap();
    let missing = Digest32::from_bytes([0xff; 32]);
    same!(address_balance(&a));
    same!(transaction_boxes(&[1, 0, 1]));
    same!(address_balance(&b));
    same!(address_balance(&missing));
    same!(address_total_txs(&a));
    same!(address_total_boxes(&a));
    same!(token_total_boxes(&t));
    same!(template_total_boxes(&template));
    same!(token_by_id(&t));
    same!(tokens_by_ids(&[t, missing, t]));
    same!(box_by_id(&missing));
    same!(tx_by_id(&missing));
    for n in [0, 1, 2, 3, 512, 1024, 1099, 2299, 2300, 2301, u64::MAX] {
        same!(box_by_global_index(n));
        same!(tx_by_global_index(n));
        if let Some(record) = old.box_by_global_index(n).unwrap() {
            same!(box_by_id(&record.box_data.box_id().unwrap()));
        }
        if let Some(record) = old.tx_by_global_index(n).unwrap() {
            same!(tx_by_id(&record.id));
        }
    }
    same!(boxes_by_global_range(1096, 1103));
    same!(txs_by_global_range(0, 7));
    let p = Page {
        offset: 1,
        limit: 2,
    };
    same!(boxes_latest_paged(p));
    same!(txs_latest_paged(p));
    same!(template_boxes_paged(&template, p));
    same!(token_boxes_paged(&t, p));
    same!(storage_rent_eligible_total(1));
    same!(storage_rent_total_in_creation_range(2, 4));
    same!(rent_candidates(1, Some((1, 511)), 5));
    for dir in [SortDir::Asc, SortDir::Desc] {
        same!(address_txs_paged(&a, p, dir));
        for cursor in [None, Some(1)] {
            let before = old.address_txs_after(&a, cursor, 1, dir).unwrap();
            let now = new.address_txs_after(&a, cursor, 1, dir).unwrap();
            assert_eq!((before.next, before.rows), (now.next, now.rows));
        }
        for page in [
            Page {
                offset: 0,
                limit: 7,
            },
            Page {
                offset: 509,
                limit: 5,
            },
            Page {
                offset: 1092,
                limit: 10,
            },
        ] {
            same!(address_boxes_paged(&a, page, dir));
            same!(address_unspent_paged(&a, page, dir));
            same!(token_unspent_paged(&t, page, dir));
            same!(template_unspent_paged(&template, page, dir));
            same!(storage_rent_eligible_paged(1, page, dir));
            same!(storage_rent_in_creation_range(1, 2, page, dir));
            same!(storage_rent_page_with_budget(1, 1, page, dir, 2500));
        }
        assert!(new
            .storage_rent_page_with_budget(1, 1, p, dir, 100)
            .unwrap_err()
            .is_scan_limit());
        same!(storage_rent_after(1, 1, Some((1, 512)), 3, dir, 2500));
        for owner in [
            BoxOwner::Token(t),
            BoxOwner::Address(a),
            BoxOwner::Template(template),
        ] {
            compare_boxes(&old, new.as_ref(), owner, dir);
            let page = new.boxes_after(owner, true, None, 4, dir, 5).unwrap();
            assert_eq!(page.scanned, 5);
            assert!(new
                .boxes_after(owner, true, None, 4, dir, 4)
                .unwrap_err()
                .is_scan_limit());
            let next = new.boxes_after(owner, true, page.next, 4, dir, 5).unwrap();
            assert_ne!(page.next, next.next);
            assert!(page.rows.iter().chain(&next.rows).all(|b| !b.is_spent()));
        }
        assert!(new
            .address_unspent_paged_with_budget(&a, p, dir, 2)
            .unwrap_err()
            .is_scan_limit());
        assert_eq!(
            new.address_unspent_paged_with_budget(&a, p, dir, 3)
                .unwrap()
                .len(),
            2
        );
    }
    Ok(())
}

#[test]
fn a_genesis_input_after_height_one_and_a_spend_of_box_zero() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut chain = Branch::default();
    chain.extend(1, TREE_A);
    let zero = chain.anchors[0].1;
    let genesis = Digest32::from_bytes(GENESIS[0]);
    let tx = Transaction {
        inputs: vec![input(genesis), input(zero)],
        data_inputs: Vec::new(),
        output_candidates: vec![candidate(TREE_B, vec![])],
    };
    let fixture = make_block(
        Tip {
            anchor: chain.tip(),
            ..Tip::default()
        },
        vec![tx],
        1,
    );
    let head = hash(&fixture.header);
    chain.anchors.push((Anchor { height: 2, head }, genesis));
    chain.durable = 2;
    chain.blocks.insert(head, fixture);
    let mut f = Follower::open(
        dir.path(),
        &chain,
        vec![*token_id().as_bytes(), GENESIS[0]],
        200,
        64 << 20,
        Feed::new(0),
    )?;
    f.step(&chain, 2)?;
    let q = Queries::from_source(f.publication(), move || Ok(chain.clone()));
    assert!(q
        .tx_by_global_index(0)
        .unwrap()
        .unwrap()
        .input_nums
        .is_empty());
    assert_eq!(q.tx_by_global_index(1).unwrap().unwrap().input_nums, [0, 0]);
    assert!(q.box_by_id(&genesis).unwrap().is_none());
    assert_eq!(
        q.box_by_id(&zero).unwrap().unwrap().spending_height,
        Some(2)
    );
    Ok(())
}

#[test]
fn repeated_token_offsets_and_cursors_match_the_table_index_with_no_resident_layers() -> Result<()>
{
    use ergo_ser::token::Token;
    let root = tempfile::tempdir()?;
    let first = Transaction {
        inputs: vec![input(token_id())],
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_A, vec![]), candidate(TREE_A, vec![])],
    };
    let t = box_id(&first, 1);
    let token = |amount| Token {
        token_id: t,
        amount,
    };
    let mint = Transaction {
        inputs: vec![input(t)],
        data_inputs: vec![],
        output_candidates: vec![
            candidate(TREE_A, vec![token(1), token(2)]),
            candidate(TREE_A, vec![token(3)]),
            candidate(TREE_B, vec![token(4), token(5)]),
            candidate(TREE_B, vec![token(6), token(7)]),
        ],
    };
    let spend = Transaction {
        inputs: vec![input(box_id(&mint, 2))],
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_B, vec![token(9)])],
    };
    let txs = vec![vec![first], vec![mint, spend]];
    let store = fixtures::build(&root.path().join("ref.redb"), &txs, TemplateKey::Current);
    let old = IndexerHandle::with_store(store, 2);
    old.set_status(IndexerStatus::CaughtUp);
    let mut chain = Branch::default();
    let feed = Feed::new(2 << 20);
    for tx in txs {
        let block = make_block(
            Tip {
                anchor: chain.tip(),
                ..Tip::default()
            },
            tx,
            1,
        );
        let head = hash(&block.header);
        chain.durable += 1;
        chain.anchors.push((
            Anchor {
                height: chain.durable,
                head,
            },
            t,
        ));
        chain.blocks.insert(head, block);
        chain.offer(&feed, chain.durable);
    }
    let mut f = Follower::open(
        &root.path().join("files"),
        &chain,
        vec![*token_id().as_bytes()],
        200,
        0,
        feed,
    )?;
    assert!(f.step(&chain, 2)?.caught_up);
    assert_eq!(chain.reads.load(Relaxed), 0);
    let q = Queries::from_source(f.publication(), move || Ok(chain.clone()));
    let new = q.request_view().unwrap();
    let owner = BoxOwner::Token(t);
    assert_eq!(old.token_total_boxes(&t).unwrap(), 8);
    assert_eq!(new.token_total_boxes(&t).unwrap(), 8);
    for offset in 0..=8 {
        let page = Page { offset, limit: 3 };
        assert_eq!(
            new.token_boxes_paged(&t, page).unwrap(),
            old.token_boxes_paged(&t, page).unwrap()
        );
    }
    for dir in [SortDir::Asc, SortDir::Desc] {
        for unspent in [false, true] {
            for limit in [1, 2, 3, 8] {
                let mut after = None;
                for _ in 0..=5 {
                    let a = old
                        .boxes_after(owner, unspent, after, limit, dir, u32::MAX)
                        .unwrap();
                    let b = new
                        .boxes_after(owner, unspent, after, limit, dir, u32::MAX)
                        .unwrap();
                    assert_eq!((a.next, a.rows), (b.next, b.rows));
                    after = b.next;
                    if after.is_none() {
                        break;
                    }
                }
                assert_eq!(after, None);
            }
        }
    }
    Ok(())
}
