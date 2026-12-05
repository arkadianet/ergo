//! Shared fixtures for spill-storage and schema-migration tests: a small
//! chain whose address, template and token lists all spill, and a dump of
//! every table for exact comparisons.

use std::collections::BTreeMap;

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::ergo_tree::read_ergo_tree;
use ergo_ser::input::{ContextExtension, Input, SpendingProof};
use ergo_ser::register::AdditionalRegisters;
use ergo_ser::token::Token;
use ergo_ser::transaction::{transaction_id, Transaction};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};

use crate::apply::{apply_block_with_derivation, IndexerBlock, TemplateKey};
use crate::scratch::BlockApplyScratch;
use crate::segment_id::tree_hash_from_bytes;
use crate::store::{IndexerMeta, IndexerStore};
use crate::token::IndexedToken;

/// P2PK trees for the keys G, 2G and 3G.
pub(crate) const TREE_A: &str =
    "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
pub(crate) const TREE_B: &str =
    "0008cd02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
pub(crate) const TREE_C: &str =
    "0008cd02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

/// The token minted in block 1.
pub(crate) fn token_id() -> Digest32 {
    Digest32::from_bytes([0x11; 32])
}

pub(crate) fn tree_id(tree: &str) -> Digest32 {
    tree_hash_from_bytes(&hex::decode(tree).unwrap())
}

pub(crate) fn candidate(tree: &str, tokens: Vec<Token>) -> ErgoBoxCandidate {
    let bytes = hex::decode(tree).unwrap();
    let tree = read_ergo_tree(&mut VlqReader::new(&bytes)).unwrap();
    ErgoBoxCandidate::new(1_000_000, tree, 1, tokens, AdditionalRegisters::empty()).unwrap()
}

pub(crate) fn input(id: Digest32) -> Input {
    Input {
        box_id: id,
        spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
    }
}

pub(crate) fn box_id(tx: &Transaction, index: u16) -> Digest32 {
    ErgoBox {
        candidate: tx.output_candidates[index as usize].clone(),
        transaction_id: transaction_id(tx).unwrap(),
        index,
    }
    .box_id()
    .unwrap()
}

fn token(amount: u64) -> Vec<Token> {
    vec![Token {
        token_id: token_id(),
        amount,
    }]
}

/// Block 1 mints the token onto 1,100 `TREE_A` outputs, so that tree's address,
/// template and token lists each spill two pages. With `others`, block 2
/// creates 600 outputs to each of `TREE_B` and `TREE_C`, which spill one page of
/// their own lists. The last block spends `TREE_A` boxes from both spilled pages
/// and the head.
pub(crate) fn blocks(others: bool) -> Vec<Vec<Transaction>> {
    let mint = Transaction {
        inputs: vec![input(token_id())],
        data_inputs: vec![],
        output_candidates: (0..1100).map(|_| candidate(TREE_A, token(1))).collect(),
    };
    let mut chain = vec![vec![mint.clone()]];
    if others {
        let fund = Transaction {
            inputs: vec![input(box_id(&mint, 1099))],
            data_inputs: vec![],
            output_candidates: (0..600)
                .map(|_| candidate(TREE_B, vec![]))
                .chain((0..600).map(|_| candidate(TREE_C, vec![])))
                .collect(),
        };
        chain.push(vec![fund]);
    }
    let spend = Transaction {
        inputs: [0, 1, 511, 512, 1023, 1024]
            .into_iter()
            .map(|i| input(box_id(&mint, i)))
            .collect(),
        data_inputs: vec![],
        output_candidates: vec![candidate(TREE_B, token(6))],
    };
    chain.push(vec![spend]);
    chain
}

pub(crate) fn block(txs: &[Transaction], height: usize) -> IndexerBlock<'_> {
    IndexerBlock {
        height: height as i32,
        header_id: Digest32::from_bytes([height as u8; 32]),
        transactions: txs,
    }
}

/// Apply `chain` to a fresh index at `path`, deriving template ids with
/// `template_key`.
pub(crate) fn build(
    path: &std::path::Path,
    chain: &[Vec<Transaction>],
    template_key: TemplateKey,
) -> IndexerStore {
    let (store, _) = IndexerStore::open(path).unwrap();
    let mut checkpoint = IndexerMeta::empty();
    for (i, txs) in chain.iter().enumerate() {
        let write = store.begin_write().unwrap();
        let applied = apply_block_with_derivation(
            &write,
            store.rollback_window(),
            &checkpoint,
            &block(txs, i + 1),
            &mut BlockApplyScratch::new(),
            template_key,
            IndexedToken::from_box,
        )
        .unwrap();
        write.commit().unwrap();
        checkpoint = applied.meta;
    }
    store
}

pub(crate) type Rows = BTreeMap<String, Vec<(Vec<u8>, Vec<u8>)>>;

/// Every row of every table.
pub(crate) fn snapshot(store: &IndexerStore) -> Rows {
    let read = store.db().begin_read().unwrap();
    read.list_tables()
        .unwrap()
        .map(|handle| {
            let name = handle.name().to_owned();
            let rows = match name.as_str() {
                "indexer_meta" => read
                    .open_table(TableDefinition::<&str, &[u8]>::new(&name))
                    .unwrap()
                    .iter()
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value().as_bytes().to_vec(), v.value().to_vec())
                    })
                    .collect(),
                "indexer_undo" => read
                    .open_table(TableDefinition::<u64, &[u8]>::new(&name))
                    .unwrap()
                    .iter()
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value().to_be_bytes().to_vec(), v.value().to_vec())
                    })
                    .collect(),
                "unspent_by_creation_height" => read
                    .open_table(TableDefinition::<(u32, i64), &[u8]>::new(&name))
                    .unwrap()
                    .iter()
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        let (height, index) = k.value();
                        (
                            [height.to_be_bytes(), [0; 4]]
                                .concat()
                                .into_iter()
                                .chain(index.to_be_bytes())
                                .collect(),
                            v.value().to_vec(),
                        )
                    })
                    .collect(),
                _ => read
                    .open_table(TableDefinition::<&[u8], &[u8]>::new(&name))
                    .unwrap()
                    .iter()
                    .unwrap()
                    .map(|r| {
                        let (k, v) = r.unwrap();
                        (k.value().to_vec(), v.value().to_vec())
                    })
                    .collect(),
            };
            (name, rows)
        })
        .collect()
}
