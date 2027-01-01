//! Reproduce the initial local block dictionary with Zstd 1.6.0.
//!
//! Run with a detached pre-upgrade archival state database and a fresh
//! output path. Only public, header-derived mainnet sections are sampled.
//! Wallet and node-local records are never inputs to training.
use ergo_primitives::{digest::blake2b256, reader::VlqReader};
use ergo_ser::{header::read_header, modifier_id::ExpectedSections};
use redb::{Database, ReadableDatabase, TableDefinition};
use std::io::Write;

const HASH: &str = "b1f0a5b28a03848b31a7c81a116de78bad07278c5fa1885ed32f2e16d7556b24";
const START: u64 = 1_900_000 - 2_048;
const STOP: u64 = 1_900_000;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), Some(output), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: train_block_dictionary STATE_COPY NEW_OUTPUT".into());
    };
    let database = Database::builder()
        .set_cache_size(96 << 20)
        .open_read_only(path)?;
    let tx = database.begin_read()?;
    let chain = tx.open_table(TableDefinition::<u64, &[u8]>::new("chain_index"))?;
    let headers = tx.open_table(TableDefinition::<&[u8], &[u8]>::new("headers"))?;
    let sections = tx.open_table(TableDefinition::<&[u8], &[u8]>::new("block_sections"))?;
    let mut samples = Vec::new();
    let mut previous = None;
    for height in START..STOP {
        let id: [u8; 32] = chain
            .get(height)?
            .ok_or("missing height")?
            .value()
            .try_into()?;
        let raw = headers.get(id.as_slice())?.ok_or("missing header")?;
        let header = read_header(&mut VlqReader::new(raw.value()))?;
        if blake2b256(raw.value()).as_bytes() != &id
            || u64::from(header.height) != height
            || previous.is_some_and(|parent| &parent != header.parent_id.as_bytes())
        {
            return Err("inconsistent applied chain".into());
        }
        previous = Some(id);
        let ids = ExpectedSections::from_header(
            &id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        for section in [ids.transactions_id, ids.extension_id, ids.ad_proofs_id] {
            let raw = sections
                .get(section.as_slice())?
                .ok_or("missing public section")?;
            if !raw.value().starts_with(&id) {
                return Err("wrong parent for section".into());
            }
            samples.push(raw.value().to_vec());
        }
    }
    let bytes = zstd::dict::from_samples(&samples, 112 * 1024)?;
    let digest = hex::encode(blake2b256(&bytes).as_bytes());
    if digest != HASH {
        return Err(format!("unexpected dictionary hash {digest}").into());
    }
    let mut file = std::fs::File::create_new(output)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    println!("{} verified bytes, {digest}", bytes.len());
    Ok(())
}
