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
    #[cfg(unix)]
    {
        // The second run is needed to resolve the last box in the first
        // run. An earlier spend and a box created in the tail must not
        // touch it. A failed seek must never look like an unspent box.
        let generation = two.prefix().generation().unwrap();
        let run = generation.manifest().runs()[1];
        let file = std::fs::File::open(dir.path().join(run.name()))?;
        let root = u64::from(generation.header(run)?.root) * ergo_storage::PAGE as u64;
        ergo_storage::power::unreadable::during(&file, &[root], || {
            assert_eq!(two.spent(0)?, Some((1, 0)));
            assert!(two.spent(u64::from(GROUP - 1)).is_err());
            assert_eq!(two.spent(u64::from(end - 1))?, None);
            check_spend_page(&two, &[0, 1, 0, u64::from(end - 1), u64::from(end - 1)])?;
            assert!(two.visit_spends(&[510, 511], |_, _, _| Ok(())).is_err());
            Ok(())
        })?;

        // Release the previous record before loading another one. A
        // failed replacement may leave the cache empty, never stale.
        let d = generation.manifest().directories()[1];
        let file = std::fs::File::open(dir.path().join(d.name()))?;
        let mut lookup = two.lookup();
        let before = lookup.output(511)?;
        ergo_storage::power::unreadable::during(&file, &[0], || {
            assert!(lookup.transaction(512).is_err());
            assert_eq!(lookup.output(511)?, before);
            Ok(())
        })?;
        let first = lookup.output(512)?;
        let last_page = u64::from(d.seal.pages() - 1) * ergo_storage::PAGE as u64;
        ergo_storage::power::unreadable::during(&file, &[last_page], || {
            assert!(lookup.transaction(1023).is_err());
            assert_eq!(lookup.output(512)?, first);
            Ok(())
        })?;
        assert_eq!(lookup.transaction(1023)?, two.lookup().transaction(1023)?);
    }
    let merge = index.next_merge()?.unwrap();
    index.publish_merge(merge.build()?, durable, 200, applied)?;
    let merged = index.view();
    index.rollback(anchor(end - 1, &heads))?;
    index.collect()?;
    for view in [&ram, &two, &merged] {
        check_lists(view, end)?;
        let mut page: Vec<_> = (370..=580).rev().collect();
        page.extend([0, 1, 0, 1, 511, 512, 512, 511, 1023, 1024]);
        page.extend(1025..u64::from(end));
        check_spend_page(view, &page)?;
        // One adjacent group straddles the last sealed spend, visits
        // newer spends twice, and includes the still-live output.
        let mut end_group: Vec<u64> = (1020..u64::from(end)).collect();
        end_group.extend((1020..u64::from(end)).rev());
        end_group.extend([1020, 1021, 1021, 1020, 1021, 1022, 1023, 1024]);
        check_spend_page(view, &end_group)?;
        let mut lookup = view.lookup();
        // Keep the same lookup while crossing directory and tail
        // boundaries in both directions and changing number spaces.
        for number in [
            0,
            510,
            511,
            512,
            1023,
            1024,
            u64::from(end) - 1,
            1023,
            512,
            511,
            0,
        ] {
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
        assert_eq!(lookup.output(512)?, view.lookup().output(512)?);
        assert_eq!(lookup.transaction(511)?, view.lookup().transaction(511)?);
    }
    check_lists(&index.view(), end - 1)?;
    check_spend_page(&index.view(), &[u64::from(end - 3), u64::from(end - 2)])?;
    Ok(())
}

fn check_spend_page(view: &View, numbers: &[u64]) -> Result<()> {
    let mut got = vec![];
    view.visit_spends(numbers, |slot, tx, ordinal| {
        got.push((slot, tx, ordinal));
        Ok(())
    })?;
    let mut expected = vec![];
    for (slot, &number) in numbers.iter().enumerate() {
        if let Some((tx, ordinal)) = view.spent(number)? {
            expected.push((slot, tx, ordinal));
        }
    }
    assert_eq!(got, expected);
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
        index.apply(&GENESIS, block.source())?;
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
        index.apply(&genesis, block.source())?;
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
        if dir == SortDir::Asc {
            let first = view.rent_candidates(1, None, 8)?;
            assert_eq!(first, view.rent_candidates(1, Some((1, -1)), 8)?);
            assert!(view.rent_candidates(0, None, 1)?.is_empty());
            assert!(view.rent_candidates(1, None, 0)?.is_empty());
            assert!(view.rent_candidates(1, Some((2, 0)), 9)?.is_empty());
            let after = (1, first.last().unwrap().global_box_index);
            let second = view.rent_candidates(1, Some(after), 14)?;
            assert_eq!(
                first
                    .iter()
                    .chain(&second)
                    .map(|r| r.global_box_index as u64)
                    .collect::<Vec<_>>(),
                all[..22]
            );
            assert_eq!(view.rent_candidates(1, Some((1, 512)), 28)?[5..], rent);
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

#[test]
fn repeated_tokens_keep_every_history_position_but_only_one_live_box() -> Result<()> {
    check_repeated_tokens(32 << 20)?;
    check_repeated_tokens(0)
}

fn check_repeated_tokens(budget: usize) -> Result<()> {
    use crate::test_fixtures::{box_id, candidate, input};
    use ergo_ser::{token::Token, transaction::Transaction};
    let root = tempfile::tempdir()?;
    let mut index = Index::open(root.path(), Anchor::default(), budget, |_| Ok(None))?;
    let k = token_id();
    let token = |amount| Token {
        token_id: k,
        amount,
    };
    let mint = Transaction {
        inputs: vec![input(k)],
        data_inputs: vec![],
        output_candidates: vec![
            candidate(TREE_A, vec![token(2)]),
            candidate(TREE_A, vec![token(3), token(5)]),
            candidate(TREE_A, vec![token(7), token(11)]),
        ],
    };
    let spent = box_id(&mint, 1);
    let spend = Transaction {
        inputs: vec![input(spent)],
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_A, vec![token(8)])],
    };
    let mut prior = box_id(&spend, 0);
    let fixture = make_block(Tip::default(), vec![mint, spend], 1);
    index.apply(&[*k.as_bytes()], fixture.source())?;
    let owner = BoxOwner::Token(k);
    let list = List::Boxes(owner);
    let view = index.view();
    assert_eq!(view.count(list)?, 6);
    let spent_key = rows::list(rows::LIVE_TOKEN, k.as_bytes(), 1);
    if let Some(spill) = &view.spill {
        assert_eq!(spill.latest(&spent_key)?, None);
    } else {
        assert!(!view.layers()[0].live.contains_key(&spent_key));
    }
    for (dir, all, live) in [
        (SortDir::Asc, [0, 1, 1, 2, 2, 3], [0, 2, 3]),
        (SortDir::Desc, [3, 2, 2, 1, 1, 0], [3, 2, 0]),
    ] {
        assert_eq!(view.numbers(list, selection(dir, 0, 8, None))?.rows, all);
        assert_eq!(
            view.numbers(list, selection(dir, 2, 3, None))?.rows,
            all[2..5]
        );
        assert_eq!(view.unspent(owner, selection(dir, 0, 8, None))?.rows, live);
        let first = view.cursor_numbers(list, selection(dir, 0, 2, None))?;
        assert!(first.more);
        assert_eq!(first.rows, [all[0], all[1]]);
        let next = view.cursor_numbers(list, selection(dir, 0, 2, Some(all[1])))?;
        assert_eq!(next.rows, [all[4], all[5]]);
        assert!(!next.more);
        let single = view.cursor_numbers(list, selection(dir, 0, 1, Some(all[0])))?;
        assert_eq!(single.rows, [all[1]]);
        assert!(single.more);
    }
    let mut heads = vec![[0; 32], index.window().tip().anchor.head];
    for h in 2..=GROUP * 2 {
        let tx = Transaction {
            inputs: vec![input(prior)],
            data_inputs: vec![],
            output_candidates: vec![candidate(TREE_A, vec![token(2), token(6)])],
        };
        prior = box_id(&tx, 0);
        let block = make_block(index.window().tip(), vec![tx], 1);
        index.apply(&[*k.as_bytes()], block.source())?;
        heads.push(index.window().tip().anchor.head);
        if h.is_multiple_of(GROUP) {
            assert_eq!(
                index.seal(anchor(h, &heads), 0, false, |i| Ok(Some(heads[i as usize])))?,
                GROUP
            );
        }
    }
    let check = |view: &View| -> Result<()> {
        let last = u64::from(GROUP * 2) + 2;
        assert_eq!(view.count(list)?, 2 * last);
        assert_eq!(
            view.numbers(list, selection(SortDir::Desc, 1, 3, None))?
                .rows,
            [last, last - 1, last - 1]
        );
        assert_eq!(
            view.cursor_numbers(list, selection(SortDir::Desc, 0, 3, None))?
                .rows,
            [last, last - 1, last - 2]
        );
        assert_eq!(
            view.unspent(owner, selection(SortDir::Desc, 0, 5, None))?
                .rows,
            [last, 2, 0]
        );
        Ok(())
    };
    check(&index.view())?;
    let merged = index.next_merge()?.unwrap().build()?;
    index.publish_merge(merged, anchor(GROUP * 2, &heads), 0, |i| {
        Ok(Some(heads[i as usize]))
    })?;
    check(&index.view())?;
    assert_eq!(view.count(list)?, 6);
    Ok(())
}
