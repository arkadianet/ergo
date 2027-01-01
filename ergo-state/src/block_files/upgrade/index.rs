//! Read-only preflight before dropping a derived database. A height
//! watermark alone cannot establish that the intervening rows exist.
use super::*;
use crate::{
    maintenance::{inspect_tip, NodeReader},
    store::{sections, CHAIN_INDEX, HEADERS},
};
use ergo_primitives::reader::VlqReader;
use ergo_ser::{
    header::read_header,
    modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS},
};

/// Under the data-directory lock, check the state root record and its
/// committed header, the old index's anchor and every transactions section
/// needed for a rebuild. The indexer checks transaction roots during replay.
pub fn check_index_source(
    path: &Path,
    expected_state_type: &str,
    genesis: Option<Id>,
    indexed: (u32, Id),
    mut progress: impl FnMut(u32, u32) -> Result<()>,
) -> Result<(u32, Id)> {
    require_settled(path)?;
    if !swap::regular(path)? {
        return Err(bad("missing state database for index rebuild"));
    }
    let db = Database::builder()
        .set_cache_size(CACHE)
        .open_read_only(path)?;
    let tx = db.begin_read()?;
    let tip = inspect_tip(&tx)?;
    let (height, head) = crate::reader::committed_tip_in(&tx)?
        .ok_or_else(|| bad("missing applied tip for index rebuild"))?;
    if tip
        .state_type
        .as_deref()
        .is_some_and(|kind| kind != expected_state_type)
        || tip.state_root.is_none()
        || tip.height != height
        || indexed.0 > height
        || (indexed.0 == 0 && indexed.1 != [0; 32])
    {
        return Err(bad("state cannot cover the old index"));
    }
    if let Some(root) = tx.open_table(STATE_META)?.get("root")? {
        let raw = root.value();
        let id = raw
            .get(38..46)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_be_bytes)
            .ok_or_else(|| bad("missing UTXO root id"))?;
        if NodeReader::open_offline(path, &tx)?.get(id)?.is_none() {
            return Err(bad("missing UTXO root node"));
        }
    }
    progress(0, height)?;
    if height == 0 {
        return Ok((height, head));
    }
    let files = BlockFiles::offline(&tx, path)?;
    let sections = sections::open_with(&tx, files.as_deref())?;
    let chain = tx.open_table(CHAIN_INDEX)?;
    let headers = tx.open_table(HEADERS)?;
    let mut parent = [0; 32];
    for h in 1..=height {
        let id: Id = chain
            .get(u64::from(h))?
            .and_then(|row| row.value().try_into().ok())
            .ok_or_else(|| bad(&format!("missing applied header at {h}")))?;
        if (h == indexed.0 && indexed.1 != id)
            || (h == 1 && genesis.is_some_and(|first| first != id))
            || (h == height && head != id)
        {
            return Err(bad(&format!("index rebuild anchor mismatch at {h}")));
        }
        let bytes = headers
            .get(id.as_slice())?
            .ok_or_else(|| bad(&format!("missing header bytes at {h}")))?;
        let mut reader = VlqReader::new(bytes.value());
        let header =
            read_header(&mut reader).map_err(|_| bad(&format!("invalid header at {h}")))?;
        if header.height != h || header.parent_id.as_bytes() != &parent || hash(bytes.value()) != id
        {
            return Err(bad(&format!("applied branch mismatch at {h}")));
        }
        let key = compute_section_id(
            TYPE_BLOCK_TRANSACTIONS,
            &id,
            header.transactions_root.as_bytes(),
        );
        if !sections
            .get(&key)?
            .is_some_and(|row| row.len() > 32 && row.starts_with(&id))
        {
            return Err(bad(&format!(
                "transactions unavailable for index rebuild at {h}"
            )));
        }
        parent = id;
        if h.is_multiple_of(512) || h == height {
            progress(h, height)?;
        }
    }
    Ok((height, head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StateStore;

    #[test]
    fn a_rebuild_requires_the_original_branch_and_every_transactions_section() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let mut state = StateStore::open(&path)?;
        state.initialize_genesis(&[([1; 32], vec![1; 40])])?;
        let db = state.db_arc();
        let head = crate::maintenance::test_set_tip(&db, 1);
        let key = compute_section_id(TYPE_BLOCK_TRANSACTIONS, &head, &[2; 32]);
        let put = |bytes: &[u8]| -> Result<()> {
            let tx = crate::begin_write_qr(&db)?;
            tx.open_table(BLOCK_SECTIONS)?
                .insert(key.as_slice(), bytes)?;
            tx.commit()?;
            Ok(())
        };
        put(&[8; 38])?;
        drop((state, db));
        let check = |first, old| check_index_source(&path, "utxo", Some(first), old, |_, _| Ok(()));
        assert!(check(head, (1, head)).is_err());
        {
            let db = Database::open(&path)?;
            let tx = crate::begin_write_qr(&db)?;
            let mut bytes = head.to_vec();
            bytes.extend([1, 2]);
            tx.open_table(BLOCK_SECTIONS)?
                .insert(key.as_slice(), bytes.as_slice())?;
            tx.commit()?;
        }
        assert_eq!(check(head, (1, head))?, (1, head));
        assert_eq!(check(head, (0, [0; 32]))?, (1, head));
        assert!(check([9; 32], (1, head)).is_err());
        assert!(check(head, (1, [8; 32])).is_err());
        assert!(check(head, (2, head)).is_err());
        assert!(matches!(
            check_index_source(&path, "utxo", None, (0, [0; 32]), |_, _| Err(
                StateError::OperatorInterrupted
            )),
            Err(StateError::OperatorInterrupted)
        ));
        {
            let db = Database::open(&path)?;
            let tx = crate::begin_write_qr(&db)?;
            tx.open_table(BLOCK_SECTIONS)?.remove(key.as_slice())?;
            tx.commit()?;
        }
        assert!(check(head, (1, head)).is_err());
        Ok(())
    }
}
