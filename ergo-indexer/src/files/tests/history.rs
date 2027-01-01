use super::{
    seal::{anchor, fill},
    *,
};
use crate::test_fixtures::{token_id, tree_id, TREE_A, TREE_B};
use ergo_indexer_types::{BalanceDto, BoxOwner, Page, SortDir};
use ergo_primitives::{digest::ModifierId, writer::VlqWriter};
use ergo_ser::{block_transactions::stored, token::TokenId};
use ergo_storage::index::{Anchor, GROUP};
use std::{io::Result, ops::Range};

fn selection(dir: SortDir, offset: u32, limit: u32, after: Option<u64>) -> Selection {
    Selection {
        page: Page { offset, limit },
        dir,
        after,
    }
}

fn check_lists(view: &View, end: u32) -> Result<()> {
    let owner = BoxOwner::Address(tree_id(TREE_A));
    let list = List::Boxes(owner);
    let touched = List::Transactions(*tree_id(TREE_A).as_bytes());
    let n = u64::from(end);
    let token = BoxOwner::Token(token_id());
    assert_eq!(view.count(list)?, n.div_ceil(2));
    assert_eq!(view.count(List::Boxes(token))?, n);
    assert_eq!(view.count(touched)?, n);
    for dir in [SortDir::Asc, SortDir::Desc] {
        for after in [None, Some(n / 2)] {
            let empty = selection(dir, 0, 0, after);
            assert_eq!(view.numbers(list, empty)?, Numbers::default());
            assert_eq!(view.numbers(touched, empty)?, Numbers::default());
            assert_eq!(view.unspent(token, empty)?, Numbers::default());
        }
        for (offset, after) in [
            (0, None),
            (250, None),
            (507, None),
            (0, Some(512)),
            (2, Some(517)),
            (0, Some(0)),
            (0, Some(u64::MAX)),
            (u32::MAX, None),
        ] {
            let selection = selection(dir, offset, 27, after);
            let mut ids: Vec<_> = (0..n)
                .filter(|i| after.is_none_or(|a| dir.follows(i, &a)))
                .collect();
            if dir == SortDir::Desc {
                ids.reverse();
            }
            for (which, stride) in [(list, 2), (touched, 1), (List::Boxes(token), 1)] {
                let expected: Vec<_> = ids
                    .iter()
                    .copied()
                    .filter(|x| x % stride == 0)
                    .skip(offset as usize)
                    .collect();
                let got = view.numbers(which, selection)?;
                assert_eq!(got.more, expected.len() > 27);
                assert_eq!(&got.rows, &expected[..27.min(expected.len())]);
            }
        }
        let start = selection(dir, 0, 1, None);
        assert_eq!(
            view.unspent(token, start)?,
            Numbers {
                rows: vec![n - 1],
                more: false
            }
        );
        assert_eq!(
            view.unspent(owner, start)?.rows,
            if n % 2 == 1 { vec![n - 1] } else { vec![] }
        );
        assert!(view
            .unspent(token, selection(dir, 1, 3, None))?
            .rows
            .is_empty());
        assert!(view
            .unspent(token, selection(dir, 0, 3, Some(n - 1)))?
            .rows
            .is_empty());
        let (rent, total) = view.rent(0..=u32::MAX, None, start.page, dir, 1)?.unwrap();
        assert_eq!(total, 1);
        assert_eq!(rent[0].global_box_index, n as i64 - 1);
        let key = (rent[0].creation_height, rent[0].global_box_index);
        assert_eq!(
            view.rent(0..=u32::MAX, Some(key), start.page, dir, 1)?,
            Some((vec![], 1))
        );
        assert_eq!(view.rent(0..=u32::MAX, None, start.page, dir, 0)?, None);
        assert_eq!(
            view.rent(end..=0, None, start.page, dir, 1)?,
            Some((vec![], 0))
        );
    }
    assert_eq!(
        view.token(token_id().as_bytes())?.unwrap().emission_amount,
        7
    );
    assert_eq!(view.token(&[99; 32])?, None);
    let (positive, zero) = if n % 2 == 1 {
        (TREE_A, TREE_B)
    } else {
        (TREE_B, TREE_A)
    };
    let balance = view.balance(tree_id(positive).as_bytes())?.unwrap();
    assert_eq!(balance.tokens, [(token_id(), 7)]);
    assert!(balance.nano_ergs > 0);
    assert_eq!(
        view.balance(tree_id(zero).as_bytes())?,
        Some(BalanceDto::default())
    );
    assert_eq!(view.balance(&[99; 32])?, None);
    Ok(())
}

#[test]
fn deep_pages_and_live_removals_agree_across_a_merge_and_a_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut index = Index::open(dir.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
    let end = GROUP * 2 + 201;
    let heads = fill(&mut index, end, false)?;
    let durable = anchor(end, &heads);
    let applied = |h: u32| Ok(Some(heads[h as usize]));
    let ram = index.view();
    for _ in 0..2 {
        assert_eq!(index.seal(durable, 200, false, applied)?, GROUP);
    }
    let two = index.view();
    let merge = index.next_merge()?.unwrap();
    index.publish_merge(merge.build()?, durable, 200, applied)?;
    let merged = index.view();
    index.rollback(anchor(end - 1, &heads))?;
    index.collect()?;
    for view in [&ram, &two, &merged] {
        check_lists(view, end)?;
        let mut lookup = view.lookup();
        for number in [0, 510, 511, 512, 1023, 1024, u64::from(end) - 1] {
            let tx = lookup.transaction(number)?.unwrap();
            let output = lookup.output(number)?.unwrap();
            assert_eq!(tx.first_box, number);
            assert_eq!(tx.body.head, heads[number as usize + 1]);
            assert_eq!(tx.transaction.id, output.id);
            assert_eq!(lookup.transaction_by_id(&output.id)?, Some(tx));
            let spent = lookup.spending_input(number)?;
            assert_eq!(
                spent.as_ref().map(|i| i.transaction),
                (number + 1 < u64::from(end)).then_some(number + 1)
            );
            if let Some(s) = spent {
                assert_eq!(s.body.head, heads[number as usize + 2]);
                assert_eq!(s.ordinal, 0);
                assert!(s.direct.is_some());
            }
        }
        assert!(lookup.output(u64::from(end))?.is_none());
        assert!(lookup.transaction(u64::MAX)?.is_none());
    }
    check_lists(&index.view(), end - 1)?;
    Ok(())
}

fn take(bytes: &[u8], range: &Range<u32>) -> Vec<u8> {
    bytes[range.start as usize..range.end as usize].to_vec()
}

#[test]
fn every_mainnet_position_resolves_its_full_id_and_proof() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut index = Index::open(dir.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
    let blocks = blocks();
    for block in &blocks {
        assert!(index.apply(&GENESIS, block.source())?);
    }
    let view = index.view();
    let mut lookup = view.lookup();
    let mut spends = 0;
    for n in 0..view.tip().next_box {
        let output = lookup.output(n)?.unwrap();
        let body = &blocks[output.body.height as usize - 1].transactions;
        let (tokens, candidate) = output.direct.as_ref().unwrap();
        let ids = take(body, tokens)
            .as_chunks::<32>()
            .0
            .iter()
            .copied()
            .map(TokenId::from_bytes)
            .collect::<Vec<_>>();
        let read = stored::output(
            &take(body, candidate),
            output.body.version,
            &ModifierId::from_bytes(output.body.head),
            &ids,
        )
        .map_err(decode)?;
        let (id, _) = output_record(
            &mut VlqWriter::new(),
            output.id,
            output.ordinal as usize,
            read,
        )?;
        let mut alias = id;
        alias[31] ^= 1;
        let mut tried = false;
        assert_eq!(
            lookup.output_by_id(&alias, |_| {
                tried = true;
                Ok(id)
            })?,
            None
        );
        assert!(tried);
        assert_eq!(lookup.output_by_id(&id, |_| Ok(id))?, Some(output.clone()));
        let mut tx_alias = output.id;
        tx_alias[8] ^= 1;
        assert!(lookup.transaction_by_id(&tx_alias)?.is_none());
        if let Some(input) = lookup.spending_input(n)? {
            let body = &blocks[input.body.height as usize - 1].transactions;
            let bytes = take(body, &input.direct.unwrap());
            let read = stored::input(
                &bytes,
                input.body.version,
                &ModifierId::from_bytes(input.body.head),
            )
            .map_err(decode)?;
            assert_eq!(read.box_id.as_bytes(), &id);
            assert!(view.live_box(&id)?.is_none());
            spends += 1;
        } else {
            assert_eq!(view.live_box(&id)?.unwrap().number, n);
            assert!(lookup.output_by_id(&id, |_| Ok(alias)).is_err());
        }
    }
    assert!(spends > 0);
    assert!(lookup.spending_input(0)?.is_some());
    Ok(())
}

#[test]
fn mixed_unspent_and_rent_pages_apply_the_cursor_after_removals() -> Result<()> {
    use crate::test_fixtures::{blocks, box_id};
    use ergo_indexer_types::TemplateHash;
    let dir = tempfile::tempdir()?;
    let mut index = Index::open(dir.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
    let chain = blocks(false);
    let genesis = [*token_id().as_bytes()];
    for txs in &chain {
        let block = make_block(index.view().tip(), txs.clone(), 1);
        assert!(index.apply(&genesis, block.source())?);
    }
    let view = index.view();
    let owner = BoxOwner::Address(tree_id(TREE_A));
    let first = box_id(&chain[0][0], 2);
    let template = view.live_box(first.as_bytes())?.unwrap().template.unwrap();
    let template = BoxOwner::Template(TemplateHash::from_bytes(template));
    let spent = [0, 1, 511, 512, 1023, 1024];
    let available: Vec<u64> = (0..1100).filter(|n| !spent.contains(n)).collect();
    for (ordinal, &n) in spent.iter().enumerate() {
        let point = view.lookup().spending_input(n)?.unwrap();
        assert_eq!(point.ordinal as usize, ordinal);
        assert_eq!(point.transaction, 1);
    }
    assert_eq!(view.lookup().transaction(1)?.unwrap().first_box, 1100);
    for dir in [SortDir::Asc, SortDir::Desc] {
        let page = selection(dir, 5, 23, Some(512));
        let mut expected: Vec<_> = available
            .iter()
            .copied()
            .filter(|n| dir.follows(n, &512))
            .collect();
        if dir == SortDir::Desc {
            expected.reverse();
        }
        assert_eq!(&view.unspent(owner, page)?.rows, &expected[5..28]);
        let all = selection(dir, 0, 2000, None);
        for kind in [owner, template, BoxOwner::Token(token_id())] {
            let history = view.numbers(List::Boxes(kind), all)?;
            let live = view.unspent(kind, all)?;
            let filtered: Vec<_> = history
                .rows
                .into_iter()
                .filter(|n| !spent.contains(n))
                .collect();
            assert_eq!(live.rows, filtered);
            assert!(!live.more);
        }
        let (rent, count) = view
            .rent(1..=1, Some((1, 512)), page.page, dir, 2000)?
            .unwrap();
        let mut all: Vec<_> = (0..view.tip().next_box)
            .filter(|n| !spent.contains(n))
            .collect();
        assert_eq!(count, all.len() as u64);
        if dir == SortDir::Desc {
            all.reverse();
        }
        all.retain(|n| dir.follows(n, &512));
        assert_eq!(
            rent.iter()
                .map(|r| r.global_box_index as u64)
                .collect::<Vec<_>>(),
            all[5..28]
        );
        assert_eq!(
            view.rent(0..=0, None, page.page, dir, 0)?,
            Some((vec![], 0))
        );
    }
    Ok(())
}

#[test]
fn nonminimal_encoding_requires_whole_transaction_positions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut index = Index::open(dir.path(), Anchor::default(), 64 << 20, |_| Ok(None))?;
    let mut block = blocks().remove(0);
    block.transactions[33] |= 128;
    block.transactions.insert(34, 0);
    index.apply(&GENESIS, block.source())?;
    let view = index.view();
    let mut lookup = view.lookup();
    for n in 0..view.tip().next_box {
        let output = lookup.output(n)?.unwrap();
        assert!(output.direct.is_none());
        let tx = lookup.transaction(output.transaction)?.unwrap();
        let bytes = take(&block.transactions, &tx.bytes);
        inspect_transaction(&bytes, tx.body.version, &tx.body.head, &tx.transaction)?;
    }
    Ok(())
}
