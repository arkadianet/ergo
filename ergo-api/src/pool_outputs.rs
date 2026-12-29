//! Boxes created by pooled transactions, with the keys the unconfirmed views
//! look them up by.
//!
//! The keys are those the extra index gives the same boxes once they are in a
//! block. They are derived once for a pool, on the first request that needs
//! them, and not once per request.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use ergo_indexer_types::{BoxId, TemplateHash, TokenId, TreeHash};
use ergo_primitives::digest::blake2b256;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::ergo_tree::template_hash_from_bytes;

type Lookup = HashMap<ergo_primitives::digest::Digest32, Vec<BoxId>>;

/// Boxes by the hash of their script.
struct Trees {
    /// The bytes the box is written with, as the extra index files it.
    written: Lookup,
    /// The bytes the transaction carries.
    received: Lookup,
}

/// Pool outputs by box id, script, script template and token.
#[derive(Default)]
pub struct PoolOutputIndex {
    boxes: Arc<HashMap<BoxId, ErgoBox>>,
    by_tree: OnceLock<Trees>,
    by_template: OnceLock<Lookup>,
    by_token: OnceLock<Lookup>,
    /// Templates of the scripts in the pool. Finding one means reading the
    /// script, so the index of the next pool starts with them.
    templates: Arc<Mutex<HashMap<TreeHash, TemplateHash>>>,
}

impl PoolOutputIndex {
    pub fn new(boxes: Arc<HashMap<BoxId, ErgoBox>>) -> Self {
        Self {
            boxes,
            ..Self::default()
        }
    }

    /// The index over `boxes`, keeping what the index of an earlier pool found
    /// out about its scripts.
    pub fn following(boxes: Arc<HashMap<BoxId, ErgoBox>>, earlier: &Self) -> Self {
        Self {
            templates: Arc::clone(&earlier.templates),
            ..Self::new(boxes)
        }
    }

    pub fn boxes(&self) -> &Arc<HashMap<BoxId, ErgoBox>> {
        &self.boxes
    }

    /// Outputs with this script.
    pub fn with_tree(&self, tree: &TreeHash) -> impl Iterator<Item = (&BoxId, &ErgoBox)> {
        let trees = self.trees();
        self.select(&trees.written, tree)
            .chain(self.select(&trees.received, tree))
    }

    /// Outputs whose script has this template.
    pub fn with_template(
        &self,
        template: &TemplateHash,
    ) -> impl Iterator<Item = (&BoxId, &ErgoBox)> {
        self.select(self.templates(), template)
    }

    /// Outputs that hold this token.
    pub fn with_token(&self, token: &TokenId) -> impl Iterator<Item = (&BoxId, &ErgoBox)> {
        let by_token = self.by_token.get_or_init(|| {
            let mut lookup = Lookup::new();
            for (id, ergo_box) in self.boxes.iter() {
                for token in &ergo_box.candidate.tokens {
                    let boxes = lookup.entry(token.token_id).or_default();
                    // A box may list a token more than once.
                    if boxes.last() != Some(id) {
                        boxes.push(*id);
                    }
                }
            }
            lookup
        });
        self.select(by_token, token)
    }

    fn select<'a>(
        &'a self,
        lookup: &'a Lookup,
        key: &ergo_primitives::digest::Digest32,
    ) -> impl Iterator<Item = (&'a BoxId, &'a ErgoBox)> {
        lookup
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(|id| self.boxes.get_key_value(id))
    }

    fn trees(&self) -> &Trees {
        self.by_tree.get_or_init(|| {
            let mut trees = Trees {
                written: Lookup::new(),
                received: Lookup::new(),
            };
            let file = |lookup: &mut Lookup, script: &[u8], id: &BoxId| {
                lookup.entry(blake2b256(script)).or_default().push(*id);
            };
            for (id, ergo_box) in self.boxes.iter() {
                let written = ergo_box.candidate.serialized_ergo_tree_bytes();
                let received = ergo_box.candidate.ergo_tree_bytes();
                file(&mut trees.written, written, id);
                if received != written {
                    file(&mut trees.received, received, id);
                }
            }
            trees
        })
    }

    fn templates(&self) -> &Lookup {
        self.by_template.get_or_init(|| {
            let mut known = self
                .templates
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut lookup = Lookup::new();
            let mut current = HashMap::new();
            for (tree, ids) in &self.trees().written {
                let template = known.get(tree).copied().unwrap_or_else(|| {
                    // As the extra index: a script that cannot be read counts as
                    // its own template.
                    ids.first()
                        .and_then(|id| self.boxes.get(id))
                        .map(|b| b.candidate.serialized_ergo_tree_bytes())
                        .and_then(|script| template_hash_from_bytes(script).ok())
                        .map_or(*tree, TemplateHash::from_bytes)
                });
                current.insert(*tree, template);
                lookup.entry(template).or_default().extend(ids);
            }
            *known = current;
            lookup
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::Digest32;
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::ergo_box::read_ergo_box;

    /// Value 1, the given script, height 0, the given tokens with amount 1, no
    /// registers, and `n` as transaction id.
    fn pool_box(n: u8, tree: &[u8], tokens: &[u8]) -> (BoxId, ErgoBox) {
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(tree);
        bytes.extend_from_slice(&[0, tokens.len() as u8]);
        for token in tokens {
            bytes.extend_from_slice(&[*token; 32]);
            bytes.push(1);
        }
        bytes.push(0);
        bytes.extend_from_slice(&[n; 32]);
        bytes.push(0);
        let ergo_box = read_ergo_box(&mut VlqReader::new(&bytes)).unwrap();
        (ergo_box.box_id().unwrap(), ergo_box)
    }

    /// `sigmaProp(true)` with the constant segregated or not, and with the
    /// other constant: two scripts of one template and a third.
    const SEGREGATED_TRUE: &[u8] = &[0x10, 1, 1, 1, 0xd1, 0x73, 0];
    const SEGREGATED_FALSE: &[u8] = &[0x10, 1, 1, 0, 0xd1, 0x73, 0];
    const INLINE: &[u8] = &[0, 8, 0xd3];

    fn ids<'a>(found: impl Iterator<Item = (&'a BoxId, &'a ErgoBox)>) -> Vec<u8> {
        let mut ids: Vec<u8> = found.map(|(_, b)| b.transaction_id.as_bytes()[0]).collect();
        ids.sort_unstable();
        ids
    }

    fn index(boxes: impl IntoIterator<Item = (BoxId, ErgoBox)>) -> PoolOutputIndex {
        PoolOutputIndex::new(Arc::new(boxes.into_iter().collect()))
    }

    #[test]
    fn boxes_are_found_by_script_template_and_token() {
        let index = index([
            pool_box(1, SEGREGATED_TRUE, &[7]),
            pool_box(2, SEGREGATED_FALSE, &[7, 8, 7]),
            pool_box(3, INLINE, &[]),
            pool_box(4, SEGREGATED_TRUE, &[]),
        ]);
        assert_eq!(ids(index.with_tree(&blake2b256(SEGREGATED_TRUE))), [1, 4]);
        assert_eq!(ids(index.with_tree(&blake2b256(INLINE))), [3]);
        let template =
            |tree: &[u8]| TemplateHash::from_bytes(template_hash_from_bytes(tree).unwrap());
        assert_eq!(template(SEGREGATED_TRUE), template(SEGREGATED_FALSE));
        assert_eq!(
            ids(index.with_template(&template(SEGREGATED_TRUE))),
            [1, 2, 4]
        );
        assert_eq!(ids(index.with_template(&template(INLINE))), [3]);
        assert_eq!(
            ids(index.with_token(&Digest32::from_bytes([7; 32]))),
            [1, 2]
        );
        assert!(ids(index.with_token(&Digest32::from_bytes([9; 32]))).is_empty());
    }

    #[test]
    fn the_next_pool_keeps_the_templates_it_still_needs() {
        let first = index([pool_box(1, SEGREGATED_TRUE, &[]), pool_box(2, INLINE, &[])]);
        let wanted = TemplateHash::from_bytes(template_hash_from_bytes(INLINE).unwrap());
        assert_eq!(ids(first.with_template(&wanted)), [2]);
        assert_eq!(first.templates.lock().unwrap().len(), 2);
        let next = PoolOutputIndex::following(
            Arc::new([pool_box(3, INLINE, &[])].into_iter().collect()),
            &first,
        );
        assert_eq!(ids(next.with_template(&wanted)), [3]);
        assert_eq!(next.templates.lock().unwrap().len(), 1);
    }
}
