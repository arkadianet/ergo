//! BlockTransactions identifiers from ergo-core 6.0.7 and mainnet headers.

#[test]
fn mainnet_section_commits_to_proofs_beyond_the_first_input() {
    use ergo_primitives::{reader::VlqReader, writer::VlqWriter};
    use ergo_ser::block_transactions::{write_block_transactions_with_version, BlockTransactions};
    use ergo_ser::header::{header_id_from_bytes, read_header};
    use ergo_ser::modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS};
    use ergo_ser::transaction::{read_transaction, transaction_id};
    use ergo_sync::coordinator::verify_section_modifier_id;

    // A v2 block with six transactions, including a four-input spend.
    let row = |file: &str| {
        let text = std::fs::read_to_string(format!("../test-vectors/mainnet/{file}.json")).unwrap();
        serde_json::from_str::<Vec<serde_json::Value>>(&text)
            .unwrap()
            .into_iter()
            .find(|row| row["height"] == 417_797)
            .unwrap()
    };
    let bytes = |v: &serde_json::Value| hex::decode(v["bytes"].as_str().unwrap()).unwrap();
    let raw = bytes(&row("headers_v1v2_parity_curated"));
    let header = read_header(&mut VlqReader::new(&raw)).unwrap();
    let header_id = header_id_from_bytes(&raw).unwrap();
    let kind = TYPE_BLOCK_TRANSACTIONS;
    let id = compute_section_id(
        kind,
        header_id.as_bytes(),
        header.transactions_root.as_bytes(),
    );
    let mut block = BlockTransactions {
        header_id,
        transactions: row("blocks_417785_417800")["transactions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tx| read_transaction(&mut VlqReader::new(&bytes(tx))).unwrap())
            .collect(),
    };
    let check = |section: &BlockTransactions| {
        let mut writer = VlqWriter::new();
        write_block_transactions_with_version(&mut writer, section, header.version).unwrap();
        verify_section_modifier_id(kind, &id, writer.as_slice())
    };
    check(&block).unwrap();

    let spend = &mut block.transactions[5];
    let original = transaction_id(spend).unwrap();
    spend.inputs[3].spending_proof.proof.push(1);
    // Proof bytes do not change a transaction ID. They do change its witness.
    assert_eq!(transaction_id(spend).unwrap(), original);
    assert!(check(&block).unwrap_err().contains("section_id mismatch"));
}

#[test]
fn reference_transaction_section_identifiers() {
    use ergo_primitives::reader::VlqReader;
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::block_transactions::{
        read_block_transactions, write_block_transactions_with_version,
    };
    use ergo_sync::coordinator::verify_section_modifier_id;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("test-vectors/reference-6.0.7/serialization");
    for file in ["relations", "transaction-encodings"] {
        let oracle = std::fs::read_to_string(root.join(format!("{file}.jvm-ids.tsv"))).unwrap();
        for line in oracle.lines() {
            let row: Vec<_> = line.split('\t').collect();
            if row[1] == "EXC" {
                continue;
            }
            let fields: std::collections::BTreeMap<_, _> = row[2]
                .split_whitespace()
                .map(|field| field.split_once('=').unwrap())
                .collect();
            for version in [1, 4] {
                let bytes =
                    hex::decode(fields[format!("section{version}.bytes").as_str()]).unwrap();
                let id: [u8; 32] = hex::decode(fields[format!("section{version}.id").as_str()])
                    .unwrap()
                    .try_into()
                    .unwrap();
                verify_section_modifier_id(102, &id, &bytes).unwrap();
                assert!(verify_section_modifier_id(102, &[0; 32], &bytes).is_err());
                let bt = read_block_transactions(&mut VlqReader::new(&bytes)).unwrap();
                let mut w = VlqWriter::new();
                write_block_transactions_with_version(&mut w, &bt, version).unwrap();
                assert_eq!(
                    hex::encode(w.result()),
                    fields[format!("section{version}.canonical").as_str()],
                    "{}",
                    row[0]
                );
            }
        }
    }
}
