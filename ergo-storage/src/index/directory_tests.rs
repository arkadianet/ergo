use super::{
    positions::{Block, Input, Transaction},
    *,
};
use crate::{hash, seal::Seal, PAGE};
use std::fs::File;
use tempfile::tempdir;

const SAMPLE: &[u8] = include_bytes!("../../../test-vectors/storage-v1/directory.idx");

fn copy(bytes: &[u8], pages: u32) -> Result<Directory> {
    use std::io::Write;
    let mut file = tempfile::tempfile()?;
    file.write_all(bytes)?;
    Directory::open(Reader::from_file(
        file,
        Descriptor {
            kind: Kind::Directory,
            first: 1,
            last: 2,
            seal: Seal::new(pages, hash(bytes))?,
        },
    )?)
}

#[test]
fn mainnet_inputs_and_outputs_have_exact_wire_positions() -> Result<()> {
    let d = copy(SAMPLE, 3)?;
    let t = tempdir()?;
    let path = t.path().join("temp");
    let mut writer = DirectoryWriter::create(&path, d.span())?;
    d.inspect(1000, |x| {
        assert_eq!(x.first_box, u64::from(x.height - 1) * 2);
        assert_eq!(x.first_tx, u64::from(x.height - 1));
        assert_eq!(x.block.sizes()?, (374, 2));
        let (tx, range) = x.block.transaction(0)?;
        let p = tx.positions(range.start)?.unwrap();
        assert_eq!(range, 33..374);
        assert_eq!(p.input(0)?, 34..68);
        assert_eq!(p.data_inputs, 68..69);
        assert_eq!(p.token_table, 70..70);
        assert_eq!(p.output(0)?, 71..311);
        assert_eq!(p.output(1)?, 311..374);
        assert!(p.output(2).is_err());
        assert!(p.input(1).is_err());
        assert_eq!(tx.inputs[0].number, 0);
        assert_eq!(d.by_tx(x.first_tx, 1000)?, x);
        assert_eq!(d.by_box(x.first_box + 1, 1000)?, x);
        writer.push(&x.block)
    })?;
    let desc = writer.finish()?;
    assert_eq!(desc.seal.hash(), hash(SAMPLE));
    assert_eq!(std::fs::read(path)?, SAMPLE);
    assert!(d.by_box(4, 1000).is_err());
    assert!(d.by_tx(2, 1000).is_err());
    assert!(d.get(2, 1).is_err());
    assert!(d.get(0, 1000).is_err());
    Ok(())
}

#[test]
fn full_group_spans_two_locator_pages_and_many_payload_boundaries() -> Result<()> {
    let tmp = tempdir()?;
    let path = tmp.path().join("d");
    let mut block = copy(SAMPLE, 3)?.get(1, 1000)?.block;
    let span = Span {
        first: 513,
        last: 1024,
        head: hash(&1024u32.to_le_bytes()),
        first_tx: 7,
        tx_count: 512,
        first_box: 107,
        box_count: 1024,
    };
    let mut w = DirectoryWriter::create(&path, span)?;
    for height in span.first..=span.last {
        block.head = hash(&height.to_le_bytes());
        block.transactions[0].inputs[0].number = u64::MAX - u64::from(height);
        w.push(&block)?;
    }
    let desc = w.finish()?;
    let dir = Directory::open(Reader::from_file(File::open(&path)?, desc)?)?;
    dir.inspect(1024, |x| {
        assert_eq!(x.block.head, hash(&x.height.to_le_bytes()));
        assert_eq!(
            x.block.transactions[0].inputs[0].number,
            u64::MAX - u64::from(x.height)
        );
        assert_eq!(dir.by_box(x.first_box, 1024)?, x);
        assert_eq!(dir.by_tx(x.first_tx, 1024)?, x);
        Ok(())
    })?;
    assert!(dir.by_tx(span.first_tx - 1, 1024).is_err());
    assert!(dir.by_box(span.first_box - 1, 1024).is_err());
    Ok(())
}

#[test]
fn unknown_layout_noncanonical_counts_and_overlaps_are_rejected() -> Result<()> {
    let b = copy(SAMPLE, 3)?.get(1, 1000)?.block;
    let bytes = b.encode()?;
    for i in 0..bytes.len() {
        assert!(Block::decode(&bytes[..i]).is_err());
    }
    let mut bad = bytes.clone();
    bad[71] = 2;
    assert!(Block::decode(&bad).is_err());
    let mut bad = bytes.clone();
    bad.splice(34..35, [129, 0]);
    assert!(Block::decode(&bad).is_err());
    let mut tx = Transaction {
        wire_len: 39,
        api_len: 39,
        id: [6; 32],
        direct: true,
        tokens: 0,
        outputs: vec![1],
        inputs: vec![Input {
            length: 34,
            number: 0,
        }],
    };
    assert!(tx.positions(0)?.is_some());
    assert!(tx.positions(u32::MAX).is_err());
    tx.wire_len += 1;
    assert!(tx.positions(0).is_err());
    tx.direct = false;
    assert!(tx.positions(0)?.is_none());
    tx.tokens = u32::MAX;
    assert!(tx.positions(0).is_err());
    tx.tokens = 0;
    tx.outputs.push(u32::MAX);
    assert!(tx.positions(0).is_err());
    Ok(())
}

#[test]
fn page_crc_and_logical_record_checks_are_independent() -> Result<()> {
    for i in [
        0,
        4,
        8,
        9,
        10,
        14,
        200,
        PAGE - 1,
        PAGE + 7,
        PAGE + 14,
        PAGE * 2 + 14,
    ] {
        let mut b = SAMPLE.to_vec();
        b[i] ^= 1;
        assert!(copy(&b, 3).is_err());
    }
    // A plausible locator and CRC can still disagree with the transaction
    // or output count of the first block.
    for (field, count) in [(4, 0), (8, 1)] {
        let mut b = SAMPLE.to_vec();
        b[PAGE + 12 + 12 + field] = count;
        let crc = crc32fast::hash(&b[PAGE..PAGE * 2 - 4]);
        b[PAGE * 2 - 4..PAGE * 2].copy_from_slice(&crc.to_le_bytes());
        assert!(copy(&b, 3)?.get(1, 1024).is_err());
    }
    Ok(())
}
