use super::*;
use ergo_indexer_types::PROTOCOL_GENESIS_BOX_IDS_MAINNET as GENESIS;

#[derive(Clone)]
struct Fixture {
    header: Vec<u8>,
    transactions: Vec<u8>,
}

impl Fixture {
    fn source(&self) -> Applied<'_> {
        Applied {
            header: &self.header,
            transactions: &self.transactions,
        }
    }
}

fn blocks() -> Vec<Fixture> {
    let headers: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/mainnet/headers_1_10.json"
    ))
    .unwrap();
    let blocks: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-vectors/mainnet/blocks_1_5.json"
    ))
    .unwrap();
    blocks
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, block)| {
            let header = hex::decode(headers[i]["bytes"].as_str().unwrap()).unwrap();
            let mut transactions = hex::decode(block["headerId"].as_str().unwrap()).unwrap();
            let txs = block["transactions"].as_array().unwrap();
            transactions.push(txs.len() as u8);
            for tx in txs {
                transactions.extend(hex::decode(tx["bytes"].as_str().unwrap()).unwrap());
            }
            Fixture {
                header,
                transactions,
            }
        })
        .collect()
}

#[test]
fn index_keys_and_live_rows_preserve_integer_widths() -> std::io::Result<()> {
    let id = [0x71; 32];
    for number in [0, 127, 128, 16_383, 16_384, u64::MAX] {
        let key = rows::by_id(rows::BOX_ID, &id, number);
        assert_eq!(key[0], rows::BOX_ID);
        assert_eq!(&key[1..9], &id[..8]);
        assert_eq!(rows::read_amount(&key[9..])?, number);
        let mut position = rows::list(rows::TOKEN, &id, number);
        let capacity = position.capacity();
        position.push(u8::MAX);
        assert_eq!(position.capacity(), capacity);
        assert_eq!(&position[33..41], &number.to_be_bytes());

        let balance = rows::Balance {
            amount: number.max(1),
            first_box: number,
            ordinal: u32::MAX,
        };
        assert_eq!(rows::Balance::decode(&balance.encode())?, balance);
        for template in [None, Some(id)] {
            let b = rows::LiveBox {
                number,
                value: u64::MAX,
                inclusion: 128,
                creation: 127,
                length: u32::MAX,
                address: id,
                template,
                tokens: (0..128).map(|i| ([i; 32], number.max(1))).collect(),
            };
            assert_eq!(rows::LiveBox::decode(&b.encode())?, b);
        }
    }
    Ok(())
}

#[test]
fn project_the_first_five_blocks_and_rewind() {
    let blocks = blocks();
    let mut window = Window::new(Tip::default(), usize::MAX);
    for block in &blocks {
        window.apply(&Empty, &GENESIS, block.source()).unwrap();
    }
    let old = window.layers().clone();
    let memory = window.memory();
    let fork = window.at(1).unwrap();
    window.rollback(fork.anchor).unwrap();
    assert_eq!(window.tip(), fork);
    for block in &blocks[1..] {
        window.apply(&Empty, &GENESIS, block.source()).unwrap();
    }
    assert_eq!(old, *window.layers());
    assert_eq!(window.memory(), memory);
}

#[test]
fn partial_seals_preserve_the_newest_change_and_rollback_budget() -> std::io::Result<()> {
    // A sentinel distinguishes a miss in the resident window from a deletion.
    struct Fallback;
    impl Live for Fallback {
        fn live(&self, _: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
            Ok(Some(vec![0xff]))
        }
    }
    let blocks = blocks();
    for split in 1..blocks.len() {
        let mut window = Window::new(Tip::default(), usize::MAX);
        for b in &blocks {
            window.apply(&Empty, &GENESIS, b.source())?;
        }
        let pinned = window.layers().clone();
        let base = pinned[split - 1].tip;
        window.sealed(base)?;
        for end in (split..=blocks.len()).rev() {
            let tip = pinned[end - 1].tip;
            if end < blocks.len() {
                window.rollback(tip.anchor)?;
            }
            assert_eq!(window.tip(), tip);
            assert_eq!(window.base(), base);
            let tail = pinned.range(split..end);
            assert_eq!(
                window.memory(),
                tail.clone().map(|layer| layer.memory()).sum::<usize>()
            );
            for k in pinned.iter().flat_map(|layer| layer.live.keys()) {
                let expected = tail.clone().rev().find_map(|layer| layer.live.get(k));
                let expected = match expected {
                    Some(value) => value.clone(),
                    None => Fallback.live(k)?,
                };
                assert_eq!(window.read(&Fallback, k)?, expected);
            }
        }
    }
    Ok(())
}

#[test]
fn the_first_two_blocks_reproduce_the_independent_directory_and_run() -> std::io::Result<()> {
    use ergo_storage::index::{run::RunWriter, DirectoryWriter};
    let blocks = blocks();
    let mut window = Window::new(Tip::default(), usize::MAX);
    for b in &blocks[..2] {
        window.apply(&Empty, &GENESIS, b.source())?;
    }
    let first = &window.layers()[0];
    let second = &window.layers()[1];
    let span = first.span().join(second.span())?;
    let path = tempfile::tempdir()?;
    let mut directory = DirectoryWriter::create(&path.path().join("blocks"), span)?;
    let mut run = RunWriter::create(&path.path().join("rows"), span)?;
    let mut rows = std::collections::BTreeMap::new();
    for layer in window.layers() {
        directory.push(&layer.block)?;
        for (key, value) in &layer.history {
            assert!(rows.insert(key, value).is_none());
        }
        for (key, value) in &layer.live {
            if let Some(value) = value {
                rows.insert(key, value);
            } else {
                rows.remove(key);
            }
        }
    }
    assert_eq!(rows.len(), 34);
    for (k, v) in rows {
        run.push(k, Some(v))?;
    }
    assert_eq!(
        directory.finish()?.seal.hash(),
        ergo_storage::hash(include_bytes!(
            "../../../test-vectors/storage-v1/directory.idx"
        ))
    );
    assert_eq!(
        run.finish()?.seal.hash(),
        ergo_storage::hash(include_bytes!("../../../test-vectors/storage-v1/run.idx"))
    );
    // Both inputs record number zero. Only height two spends a numbered box.
    let spent = rows::list(rows::SPENT, &[], 0);
    assert!(!first.history.contains_key(&spent));
    assert_eq!(second.history[&spent], [1, 0]);
    Ok(())
}

#[test]
fn direct_and_whole_reads_use_original_ranges_including_nonminimal_counts() {
    for count_at in [None, Some(33), Some(68), Some(69), Some(70)] {
        let mut block = blocks().remove(0);
        if let Some(at) = count_at {
            block.transactions[at] |= 128;
            block.transactions.insert(at + 1, 0);
        }
        let layer = project(&Empty, Tip::default(), &GENESIS, block.source()).unwrap();
        let (row, range) = layer.block.transaction(0).unwrap();
        assert_eq!(row.direct, count_at.is_none());
        assert_eq!(row.api_len, 341);
        assert_eq!(row.wire_len, 341 + u32::from(count_at.is_some()));
        let bytes = &block.transactions[range.start as usize..range.end as usize];
        let read = |bytes: &[u8], row| inspect_transaction(bytes, 1, &layer.block.head, row);
        assert_eq!(read(bytes, row).unwrap().output_candidates.len(), 2);
        let mut mismatched = row.clone();
        mismatched.id[31] ^= 1;
        assert!(read(bytes, &mismatched).is_err());
        let mut bad = row.clone();
        bad.outputs[0] += 1;
        bad.outputs[1] -= 1;
        assert!(read(bytes, &bad).is_err());
        assert!(read(&bytes[..bytes.len() - 1], row).is_err());
        assert!(read(&[bytes, &[0]].concat(), row).is_err());
    }
}

#[test]
fn the_wrong_branch_root_or_missing_live_rows_never_publish() {
    let mut blocks = blocks();
    let mut window = Window::new(Tip::default(), usize::MAX);
    assert!(window.apply(&Empty, &[], blocks[0].source()).is_err());
    assert!(window.apply(&Empty, &GENESIS, blocks[1].source()).is_err());
    window.apply(&Empty, &GENESIS, blocks[0].source()).unwrap();
    let tip = window.tip();
    let old = window.layers().clone();
    assert!(project(&Empty, tip, &GENESIS, blocks[1].source()).is_err());
    assert!(window
        .rollback(ergo_storage::index::Anchor {
            height: 1,
            head: [1; 32]
        })
        .is_err());
    assert!(window
        .sealed(Tip {
            next_box: 100,
            ..tip
        })
        .is_err());
    blocks[1].transactions[3] ^= 1;
    assert!(window.apply(&Empty, &GENESIS, blocks[1].source()).is_err());
    blocks[1].transactions[3] ^= 1;
    // Alter the ID of the input while keeping the transaction parseable.
    blocks[1].transactions[34] ^= 1;
    let err = window
        .apply(&Empty, &GENESIS, blocks[1].source())
        .unwrap_err();
    assert!(err.to_string().contains("transactions root"));
    assert_eq!(window.tip(), tip);
    assert_eq!(*window.layers(), old);
    window.sealed(tip).unwrap();
    assert_eq!(window.memory(), 0);
    assert!(window.layers().is_empty());
    // The pinned layer must stay readable, but no key in the window
    // can still point to it after the complete seal.
    for key in old[0].live.keys() {
        assert_eq!(window.read(&Empty, key).unwrap(), None);
    }
    assert!(window.rollback(Tip::default().anchor).is_err());
    assert_eq!(old[0].block.head, tip.anchor.head);
}

fn make_block(previous: Tip, txs: Vec<ergo_ser::transaction::Transaction>, version: u8) -> Fixture {
    use ergo_primitives::{
        digest::{Digest32, ModifierId},
        reader::VlqReader,
        writer::VlqWriter,
    };
    use ergo_ser::{
        block_transactions::{write_block_transactions_with_version, BlockTransactions},
        header::{read_header, write_header},
        transaction::transaction_id,
    };
    let mut header = read_header(&mut VlqReader::new(&blocks()[0].header)).unwrap();
    header.height = previous.anchor.height + 1;
    header.parent_id = ModifierId::from_bytes(previous.anchor.head);
    header.version = version;
    let ids: Vec<_> = txs.iter().map(|tx| transaction_id(tx).unwrap()).collect();
    let ids: Vec<_> = ids.iter().map(|id| id.as_bytes().as_slice()).collect();
    let witness: Vec<_> = txs
        .iter()
        .map(|tx| {
            let mut bytes = Vec::new();
            for i in &tx.inputs {
                bytes.extend_from_slice(&i.spending_proof.proof);
            }
            ergo_storage::hash(&bytes)
        })
        .collect();
    let witness: Vec<_> = witness.iter().map(|w| &w[1..]).collect();
    header.transactions_root = Digest32::from_bytes(ergo_crypto::merkle::transactions_root(
        &ids,
        header.commits_to_witnesses().then_some(&witness),
    ));
    let mut writer = VlqWriter::new();
    write_header(&mut writer, &header).unwrap();
    let header = writer.result();
    let section = BlockTransactions {
        header_id: ModifierId::from_bytes(ergo_storage::hash(&header)),
        transactions: txs,
    };
    let mut writer = VlqWriter::new();
    write_block_transactions_with_version(&mut writer, &section, version).unwrap();
    Fixture {
        header,
        transactions: writer.result(),
    }
}

#[test]
fn intra_block_spends_cancel_only_live_entries_and_reset_token_positions() -> std::io::Result<()> {
    use crate::test_fixtures::{box_id, candidate, input, token_id, tree_id, TREE_A};
    use ergo_ser::{token::Token, transaction::Transaction};
    let k = token_id();
    let owner = *tree_id(TREE_A).as_bytes();
    let token = |amount| Token {
        token_id: k,
        amount,
    };
    let mint = Transaction {
        inputs: vec![input(k)],
        data_inputs: vec![],
        output_candidates: vec![
            candidate(TREE_A, vec![token(40)]),
            candidate(TREE_A, vec![token(2)]),
        ],
    };
    let first = box_id(&mint, 0);
    let second = box_id(&mint, 1);
    let transfer = Transaction {
        inputs: vec![input(first), input(second)],
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_A, vec![token(42)])],
    };
    let last = box_id(&transfer, 0);
    let block = make_block(Tip::default(), vec![mint, transfer], 1);
    let layer = project(&Empty, Tip::default(), &[*k.as_bytes()], block.source())?;
    let live = |key: Vec<u8>| layer.live[&key].as_ref().unwrap();
    assert_eq!(layer.block.transactions[1].inputs[1].number, 1);
    assert_eq!(layer.history[&rows::list(rows::SPENT, &[], 1)], [1, 1]);
    assert!(!layer
        .live
        .contains_key(&rows::key(rows::BOX, first.as_bytes())));
    assert!(!layer.live.contains_key(&rows::rent(1, 1)));
    assert_eq!(
        layer
            .history
            .keys()
            .filter(|key| key[0] == rows::ACTIVITY)
            .count(),
        2
    );
    let b = rows::LiveBox::decode(live(rows::key(rows::BOX, last.as_bytes())))?;
    assert_eq!(b.tokens, [(*k.as_bytes(), 42)]);
    let metadata = rows::Metadata::decode(live(rows::key(rows::METADATA, k.as_bytes())))?;
    assert_eq!(metadata.emission, 42);
    assert_eq!(&metadata.creating_box, first.as_bytes());
    let balance = rows::Balance::decode(live(rows::balance(&owner, k.as_bytes())))?;
    assert_eq!(
        balance,
        rows::Balance {
            amount: 42,
            first_box: 2,
            ordinal: 0
        }
    );
    Ok(())
}

#[test]
fn a_spent_prefix_row_cannot_reappear_when_a_balance_is_recreated() -> std::io::Result<()> {
    use crate::test_fixtures::{box_id, candidate, input, token_id, tree_id, TREE_A, TREE_B};
    use ergo_ser::{token::Token, transaction::Transaction};

    let id = token_id();
    let genesis = [*id.as_bytes()];
    let send = |from, to| Transaction {
        inputs: vec![input(from)],
        data_inputs: vec![],
        output_candidates: vec![candidate(
            to,
            vec![Token {
                token_id: id,
                amount: 37,
            }],
        )],
    };
    let mint = send(id, TREE_A);
    let original = box_id(&mint, 0);
    let first = make_block(Tip::default(), vec![mint], 1);
    let base = project(&Empty, Tip::default(), &genesis, first.source())?;
    let transfer = send(original, TREE_B);
    let intermediate = box_id(&transfer, 0);
    let back = send(intermediate, TREE_A);

    // A second spend must see the tombstone, even though the prefix still
    // contains the box. A rejected block leaves the prefix intact.
    let bad = make_block(base.tip, vec![transfer.clone(), send(original, TREE_A)], 1);
    let good = make_block(base.tip, vec![transfer, back], 1);
    let mut window = Window::new(Tip::default(), 1 << 20);
    window.apply(&Empty, &genesis, first.source())?;
    assert!(window.apply(&Empty, &genesis, bad.source()).is_err());
    assert_eq!(window.tip(), base.tip);
    window.apply(&Empty, &genesis, good.source())?;
    let layer = window.layers().back().unwrap();
    assert_eq!(layer.live[&rows::key(rows::BOX, original.as_bytes())], None);
    assert!(!layer
        .live
        .contains_key(&rows::key(rows::BOX, intermediate.as_bytes())));
    let balance = |owner| rows::balance(tree_id(owner).as_bytes(), id.as_bytes());
    assert_eq!(layer.live[&balance(TREE_B)], None);
    let slot = layer.live[&balance(TREE_A)].as_deref().unwrap();
    assert_eq!(
        rows::Balance::decode(slot)?,
        rows::Balance {
            amount: 37,
            first_box: 2,
            ordinal: 0
        }
    );
    window.rollback(base.tip.anchor)?;
    assert_eq!(window.layers().back().unwrap().live, base.live);
    Ok(())
}

#[test]
fn sealed_prefix_and_layer_lookup_agree_across_large_owner_lists() -> std::io::Result<()> {
    use crate::test_fixtures::{token_id, tree_id, TREE_A, TREE_B};
    struct Base(std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>);
    impl Live for Base {
        fn live(&self, key: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.0.get(key).cloned().flatten())
        }
    }
    let mut window = Window::new(Tip::default(), usize::MAX);
    let mut chain = crate::test_fixtures::blocks(false).into_iter();
    let first = make_block(Tip::default(), chain.next().unwrap(), 1);
    let genesis = [*token_id().as_bytes()];
    window.apply(&Empty, &genesis, first.source())?;
    let base = Base(window.layers()[0].live.clone());
    let tip = window.tip();
    let second = make_block(tip, chain.next().unwrap(), 1);
    window.apply(&Empty, &genesis, second.source())?;
    let tail = window.layers()[1].clone();
    assert_eq!(
        tail.block.transactions[0]
            .inputs
            .iter()
            .map(|i| i.number)
            .collect::<Vec<_>>(),
        [0, 1, 511, 512, 1023, 1024]
    );
    window.sealed(tip)?;
    let read = |tree| rows::balance(tree_id(tree).as_bytes(), token_id().as_bytes());
    assert_eq!(
        rows::Balance::decode(&window.read(&base, &read(TREE_A))?.unwrap())?.amount,
        1094
    );
    assert_eq!(
        rows::Balance::decode(&window.read(&base, &read(TREE_B))?.unwrap())?.amount,
        6
    );
    window.rollback(tip.anchor)?;
    assert!(window.read(&base, &read(TREE_B))?.is_none());
    window.apply(&base, &genesis, second.source())?;
    assert_eq!(tail, window.layers()[0]);
    Ok(())
}

#[test]
fn version_two_checks_witnesses_in_the_header_context() {
    use crate::test_fixtures::{candidate, input, token_id, TREE_A};
    use ergo_ser::{
        input::{ContextExtension, SpendingProof},
        transaction::Transaction,
    };
    let mut signed = input(token_id());
    signed.spending_proof =
        SpendingProof::new(vec![4, 3, 1, 9, 9, 2, 7, 3], ContextExtension::empty()).unwrap();
    let tx = Transaction {
        inputs: vec![signed],
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_A, vec![])],
    };
    let mut block = make_block(Tip::default(), vec![tx], 2);
    let project_block = |block: &Fixture| {
        project(
            &Empty,
            Tip::default(),
            &[*token_id().as_bytes()],
            block.source(),
        )
    };
    let layer = project_block(&block).unwrap();
    assert_eq!(layer.block.version, 2);
    let at = block
        .transactions
        .windows(8)
        .position(|b| b == [4, 3, 1, 9, 9, 2, 7, 3])
        .unwrap();
    block.transactions[at] ^= 1;
    assert!(project_block(&block)
        .unwrap_err()
        .to_string()
        .contains("transactions root"));
}

mod follow;
mod history;
mod seal;
mod spill;
