//! Lifting stored rejections that were made under other validation rules.
use super::*;
use crate::rejections;

/// A header's id and height.
pub(crate) type HeaderAt = ([u8; 32], u32);

impl HeaderSectionTables {
    /// Lift the validation marks (`pow_validity == 3`) that this version did
    /// not make itself, and move the best header to the branch with the most
    /// total work that can then be followed.
    ///
    /// Each mark is lifted at most once per rules epoch: a block that fails
    /// again is recorded under [`crate::VALIDATION_RULES_EPOCH`], and such a
    /// record keeps its mark, with every block above it. Proof-of-work marks
    /// are never lifted, and a block keeps its mark, with those above it, when
    /// its stored header is damaged or fails its proof of work.
    ///
    /// Only blocks a node could switch to are looked at: roots from the lowest
    /// height the applied chain can be rolled back to up to `window` blocks
    /// above the applied tip, and the marked blocks above each. One write
    /// transaction covers everything. Returns the `(id, height)` of each lifted
    /// block, lowest height first, and the new chain state when the best header
    /// moved.
    pub(crate) fn lift_outdated_rejections(
        &self,
        chain: &ChainStateMeta,
        limits: &BranchLimits<'_>,
        window: u32,
    ) -> Result<(Vec<HeaderAt>, Option<ChainStateMeta>), StateError> {
        let mut lifted: Vec<HeaderAt> = Vec::new();
        if self.batching {
            return Err(StateError::InvalidPrecondition {
                what: "lift_outdated_rejections: a header batch is active",
            });
        }
        {
            let tx = self.db.begin_read()?;
            let meta_table = match tx.open_table(HEADER_META) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok((lifted, None)),
                Err(e) => return Err(e.into()),
            };
            let heights = match tx.open_table(HEADERS_BY_HEIGHT) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok((lifted, None)),
                Err(e) => return Err(e.into()),
            };
            let highest_root = chain
                .best_full_block_height
                .saturating_add(window)
                .saturating_add(1);
            let mut below: HashSet<[u8; 32]> = HashSet::new();
            let mut height = limits.reorg_floor;
            while let Some(next) = height.checked_add(1) {
                height = next;
                if height > highest_root && below.is_empty() {
                    break;
                }
                let mut here = HashSet::new();
                for id in read_height_index_ids(&heights, height)? {
                    let Some(meta) = get_meta_from_table(&meta_table, &id)? else {
                        continue;
                    };
                    if meta.pow_validity != 3 {
                        continue;
                    }
                    let parent_usable = below.contains(&meta.parent_id)
                        || (height == 1 && meta.parent_id == [0; 32])
                        || get_meta_from_table(&meta_table, &meta.parent_id)?
                            .is_some_and(|parent| parent.pow_validity == 1);
                    if !parent_usable || rejections::is_current(&tx, &id)? {
                        continue;
                    }
                    let header = match preflight::stored_header(&tx, &id) {
                        Ok(header) => header,
                        Err(StateError::ClearInvalidRefused { .. }) => continue,
                        Err(e) => return Err(e),
                    };
                    if header.height == height
                        && header.parent_id.as_bytes() == &meta.parent_id
                        && ergo_crypto::pow::verify_pow_solution(&header).is_ok()
                    {
                        here.insert(id);
                        lifted.push((id, height));
                    }
                }
                below = here;
            }
        }
        if lifted.is_empty() {
            return Ok((lifted, None));
        }

        let ids: HashSet<[u8; 32]> = lifted.iter().map(|&(id, _)| id).collect();
        let best = self
            .best_header_among(chain, limits, |id, meta| {
                meta.pow_validity == 1 || ids.contains(id)
            })?
            .filter(|(_, _, score)| {
                BigUint::from_bytes_be(score) > BigUint::from_bytes_be(&chain.best_header_score)
            });

        let write = crate::begin_write_qr(&self.db)?;
        let mut moved = None;
        {
            let mut meta_table = write.open_table(HEADER_META)?;
            for (id, _) in &lifted {
                let mut meta = get_meta_from_table(&meta_table, id)?.ok_or_else(|| {
                    StateError::DbCorruption {
                        table: "header_meta",
                        key: hex::encode(id),
                        reason: "row missing while its mark is lifted".into(),
                    }
                })?;
                meta.pow_validity = 1;
                meta_table.insert(id.as_slice(), meta.serialize().as_slice())?;
                rejections::forget(&write, id)?;
            }
            if let Some((id, height, score)) = best {
                let mut after = chain.clone();
                after.best_header_id = id;
                after.best_header_height = height;
                after.best_header_score = score;
                persist_header_chain_state(&mut write.open_table(CHAIN_STATE_META)?, &after)?;
                let mut index = write.open_table(HEADER_CHAIN_INDEX)?;
                remove_index_rows_above(&mut index, chain.best_header_height)?;
                repoint_best_header_indexes(
                    &mut index,
                    &mut write.open_table(HEADERS_BY_HEIGHT)?,
                    &meta_table,
                    id,
                    height,
                    chain.best_header_height,
                    dense_floor(chain),
                )?;
                moved = Some(after);
            }
        }
        write.commit()?;
        Ok((lifted, moved))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StateStore;
    use crate::test_helpers::{age_rejection_records, recovery_chain, recovery_header};
    use tempfile::TempDir;

    fn open(dir: &TempDir) -> StateStore {
        StateStore::open(&dir.path().join("db")).unwrap()
    }

    fn validity(store: &StateStore, id: &[u8; 32]) -> u8 {
        store.get_header_meta(id).unwrap().unwrap().pow_validity
    }

    // ----- happy path -----

    #[test]
    fn marks_of_an_earlier_version_are_lifted_once() {
        for keep_records in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = open(&dir);
            let [genesis, anchor, root, middle, tip] = recovery_chain(&mut store);
            store.invalidate_validation_branch(root).unwrap();
            assert_eq!(store.chain_state().best_header_id, anchor);
            age_rejection_records(&store.db_arc(), keep_records);
            store.shutdown_cleanly().unwrap();
            drop(store);

            let mut store = open(&dir);
            assert_eq!(
                store.lift_outdated_rejections().unwrap(),
                [(root, 3), (middle, 4), (tip, 5)]
            );
            assert_eq!(store.chain_state().best_header_id, tip);
            assert_eq!(store.chain_state().best_header_height, 5);
            assert_eq!(store.chain_state().best_full_block_id, anchor);
            store.shutdown_cleanly().unwrap();
            drop(store);

            let mut store = open(&dir);
            assert_eq!(store.chain_state().best_header_id, tip);
            for (height, id) in [genesis, anchor, root, middle, tip].iter().enumerate() {
                assert_eq!(validity(&store, id), 1);
                assert_eq!(
                    store.get_header_id_at_height(height as u32 + 1).unwrap(),
                    Some(*id)
                );
            }
            // A block that fails again is this version's own verdict.
            store.invalidate_validation_branch(root).unwrap();
            store.shutdown_cleanly().unwrap();
            drop(store);
            let mut store = open(&dir);
            assert!(store.lift_outdated_rejections().unwrap().is_empty());
            assert!(store.is_durably_invalid(&root).unwrap());
            assert!(store.is_durably_invalid(&tip).unwrap());
            assert_eq!(store.chain_state().best_header_id, anchor);
        }
    }

    #[test]
    fn a_lighter_branch_is_lifted_without_moving_the_best_header() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let [_, anchor, _, _, tip] = recovery_chain(&mut store);
        let side = recovery_header(&mut store, anchor, 3, 200, false, true);
        store.invalidate_validation_branch(side).unwrap();
        age_rejection_records(&store.db_arc(), true);
        assert_eq!(store.lift_outdated_rejections().unwrap(), [(side, 3)]);
        assert_eq!(validity(&store, &side), 1);
        assert_eq!(store.chain_state().best_header_id, tip);
    }

    // ----- error paths -----

    #[test]
    fn proof_of_work_marks_stay_with_the_blocks_above_them() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let [_, anchor, _, _, tip] = recovery_chain(&mut store);
        let root = recovery_header(&mut store, anchor, 3, 280, false, true);
        let marked = recovery_header(&mut store, root, 4, 300, false, true);
        let above_marked = recovery_header(&mut store, marked, 5, 320, false, true);
        // An earlier version could store a validation mark over a proof-of-work
        // mark, so the proof itself decides.
        let bad_proof = recovery_header(&mut store, root, 4, 340, false, false);
        let above_bad_proof = recovery_header(&mut store, bad_proof, 5, 360, false, true);
        store.mark_pow_invalid(&marked).unwrap();
        store.invalidate_validation_branch(root).unwrap();
        age_rejection_records(&store.db_arc(), true);

        assert_eq!(store.lift_outdated_rejections().unwrap(), [(root, 3)]);
        assert_eq!(validity(&store, &root), 1);
        assert_eq!(validity(&store, &marked), 2);
        for id in [above_marked, bad_proof, above_bad_proof] {
            assert_eq!(validity(&store, &id), 3);
        }
        assert_eq!(store.chain_state().best_header_id, root);
        assert!(!store.is_durably_invalid(&tip).unwrap());
    }

    #[test]
    fn a_verdict_of_this_version_stays_below_and_above_an_older_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let [_, _, root, middle, tip] = recovery_chain(&mut store);
        store.invalidate_validation_branch(root).unwrap();
        age_rejection_records(&store.db_arc(), true);
        store.invalidate_validation_branch(middle).unwrap();
        assert_eq!(store.lift_outdated_rejections().unwrap(), [(root, 3)]);
        assert_eq!(store.chain_state().best_header_id, root);
        assert_eq!(validity(&store, &middle), 3);
        assert_eq!(validity(&store, &tip), 3);
        assert!(store.lift_outdated_rejections().unwrap().is_empty());
    }

    #[test]
    fn a_branch_below_the_rollback_window_keeps_its_marks() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        store.set_rollback_window(1);
        let [genesis, _, _, _, tip] = recovery_chain(&mut store);
        let old = recovery_header(&mut store, genesis, 2, 900, false, true);
        let root = store.root_digest();
        for height in 3..=5 {
            let id = store.get_header_id_at_height(height).unwrap().unwrap();
            store
                .apply_block_unchecked_for_test(height, &id, &root, &[])
                .unwrap();
        }
        store.invalidate_validation_branch(old).unwrap();
        age_rejection_records(&store.db_arc(), true);
        assert!(store.lift_outdated_rejections().unwrap().is_empty());
        assert_eq!(validity(&store, &old), 3);
        assert_eq!(store.chain_state().best_header_id, tip);
    }

    #[test]
    fn a_failed_write_leaves_marks_records_and_best_header() {
        use crate::store::CHAIN_STATE_META;
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let [_, anchor, root, _, _] = recovery_chain(&mut store);
        store.invalidate_validation_branch(root).unwrap();
        age_rejection_records(&store.db_arc(), true);
        let db = store.db_arc();
        let tx = db.begin_write().unwrap();
        tx.open_table(CHAIN_STATE_META)
            .unwrap()
            .insert("chain_state", &[0u8][..])
            .unwrap();
        tx.commit().unwrap();
        assert!(store.lift_outdated_rejections().is_err());
        assert_eq!(validity(&store, &root), 3);
        assert_eq!(store.chain_state().best_header_id, anchor);
        let read = db.begin_read().unwrap();
        assert!(rejections::validation_rejection(&read, &root)
            .unwrap()
            .is_some());
    }
}
