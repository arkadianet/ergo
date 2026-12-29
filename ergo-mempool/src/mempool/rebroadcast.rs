//! The re-announcement half of the tip recheck: which surviving transactions
//! are advertised again, and in which order.

use std::collections::HashSet;
use std::time::Instant;

use ergo_primitives::digest::Digest32;

use super::Mempool;
use crate::admission::{TipContext, Validator};
use crate::types::{MempoolAction, TxId};

/// Transactions announced in one round, unless `rebroadcast_count` is larger.
/// The rest of a longer chain follows once its first transactions are
/// confirmed. Scala 6.0.9 `MempoolAuditor.MaxAnnouncedPerRound`.
const MAX_ANNOUNCED_PER_ROUND: usize = 100;

/// Boxes looked up in the UTXO set in one round.
const MAX_BOX_LOOKUPS_PER_ROUND: usize = 4096;

/// A pooled transaction and its boxes: first the ones it spends, then the ones
/// it reads.
struct Candidate {
    id: TxId,
    boxes: Vec<Digest32>,
    spent: usize,
}

impl Mempool {
    /// Announce again up to `rebroadcast_count` of `passed`, the transactions
    /// that passed this recheck, with the pooled transactions they build on.
    ///
    /// Parents go first, and a transaction is left out when a parent is: a peer
    /// declines one whose inputs it does not know, and does not ask for it
    /// again before the next block. The least recently announced transactions
    /// are chosen, and one that could not be announced has had its turn as
    /// well, so that every one gets a turn. Scala 6.0.9
    /// `MempoolAuditor.rebroadcastTransactions`, which chooses at random.
    pub(super) fn rebroadcast<V: Validator>(
        &mut self,
        passed: Vec<TxId>,
        now: Instant,
        tip_ctx: &TipContext<'_>,
        validator: &V,
    ) -> Vec<MempoolAction> {
        let count = self.config.rebroadcast_count;
        if count == 0 {
            return Vec::new();
        }
        // A later removal of the pass can have taken a passed transaction along.
        let mut chosen: Vec<(Instant, TxId)> = passed
            .iter()
            .filter_map(|id| Some((self.pool.announced_at(id)?, *id)))
            .collect();
        chosen.sort_by_key(|(announced_at, _)| *announced_at);
        chosen.truncate(count);
        let passed: HashSet<TxId> = passed.into_iter().collect();

        let limit = count.max(MAX_ANNOUNCED_PER_ROUND);
        let version = tip_ctx.tx_context.activated_script_version;
        let mut lookups = 0;
        let mut seen: HashSet<TxId> = HashSet::new();
        let mut announced: HashSet<TxId> = HashSet::new();
        let mut actions = Vec::new();
        for (_, root) in chosen {
            for candidate in self.with_ancestors_parents_first(root, &mut seen, validator, version)
            {
                if announced.len() >= limit {
                    break;
                }
                // The recheck found every box of a transaction that passed it,
                // and a transaction leaves the pool with the one it spends an
                // output of, but not with one it only reads an output of. The
                // others are ancestors, mostly left for a later pass.
                let checked = passed.contains(&candidate.id);
                let in_place = candidate.boxes.iter().enumerate().all(|(i, box_id)| {
                    if let Some(parent) = self.pool.parent_for_output(box_id) {
                        return announced.contains(&parent);
                    }
                    if checked && i < candidate.spent {
                        return true;
                    }
                    lookups += 1;
                    lookups <= MAX_BOX_LOOKUPS_PER_ROUND && tip_ctx.utxo.get_box(box_id).is_some()
                });
                if !in_place {
                    continue;
                }
                announced.insert(candidate.id);
                self.pool.touch_announced(&candidate.id, now);
                actions.push(MempoolAction::BroadcastInv {
                    tx_id: candidate.id,
                    except: None,
                });
            }
            self.pool.touch_announced(&root, now);
        }
        actions
    }

    /// `root` after its pooled ancestors, every transaction after those it
    /// spends or reads an output of, without the ones `seen` already holds. The
    /// walk goes up to `max_family_depth` generations.
    fn with_ancestors_parents_first<V: Validator>(
        &self,
        root: TxId,
        seen: &mut HashSet<TxId>,
        validator: &V,
        version: u8,
    ) -> Vec<Candidate> {
        let mut ordered = Vec::new();
        let mut stack: Vec<(Candidate, usize)> = Vec::new();
        let mut enter = |id: TxId, stack: &mut Vec<(Candidate, usize)>| {
            if !seen.insert(id) {
                return;
            }
            let Some(entry) = self.pool.get(&id) else {
                return;
            };
            // Without its data inputs a transaction's parents are not known.
            if let Ok(structure) = validator.peek_structure(&entry.bytes, version) {
                let mut boxes = entry.inputs.clone();
                let spent = boxes.len();
                boxes.extend(structure.data_input_box_ids);
                stack.push((Candidate { id, boxes, spent }, 0));
            }
        };
        enter(root, &mut stack);
        while let Some((candidate, next)) = stack.last_mut() {
            if let Some(box_id) = candidate.boxes.get(*next) {
                *next += 1;
                let parent = self.pool.parent_for_output(box_id);
                if let Some(parent) = parent.filter(|_| stack.len() <= self.config.max_family_depth)
                {
                    enter(parent, &mut stack);
                }
            } else if let Some((candidate, _)) = stack.pop() {
                ordered.push(candidate);
            }
        }
        ordered
    }
}
