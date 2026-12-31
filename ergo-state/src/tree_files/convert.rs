//! From the table of versions before 0.20 to the tree files.

use std::time::Instant;

use ergo_primitives::digest::Digest32;
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableHandle, WriteTransaction,
};
use tracing::info;

use super::base::Base;
use super::reader::expected_state;
use super::{BlockState, TreeFiles, STATE_TYPE};
use crate::avl::digest::{internal_label, leaf_label, root_digest};
use crate::avl::node::AvlNode;
use crate::store::{
    node_from_bytes, StateError, AVL_NODES, CHAIN_STATE_META, DATA_DIR_STATE_TYPE_KEY,
};

fn wrong(reason: impl Into<String>) -> StateError {
    StateError::DbCorruption {
        table: "avl_nodes",
        key: "conversion to tree files".into(),
        reason: reason.into(),
    }
}

/// Copy the tree out of `state.redb`, read the new files back, check that
/// their nodes hash to the state root in the header of the last block, and only
/// then let `state.redb` name them, in one durable commit. Before that commit
/// the directory is as it was, and the next start begins again. Does nothing
/// if there is no such table.
pub(crate) fn convert(db: &Database, files: &TreeFiles) -> Result<(), StateError> {
    let started = Instant::now();
    let txn = db.begin_read()?;
    let Some((height, root)) = expected_state(&txn)? else {
        return Ok(());
    };
    let table = txn.open_table(AVL_NODES)?;
    info!(
        height,
        nodes = table.len()?,
        path = %files.root.display(),
        "moving the state tree from state.redb to its own files, once; until it is checked, \
         state.redb stays as it is, and stopping the node only means to begin again",
    );
    // Checks the metadata against the header of the last block.
    let header_id = crate::maintenance::inspect_tip(&txn)?.header_id;
    let block = BlockState {
        height,
        header_id: hex::decode(header_id)
            .ok()
            .and_then(|id| id.try_into().ok())
            .ok_or_else(|| wrong("the id of the last block is not 32 bytes"))?,
        root,
    };
    let root_id = crate::store::committed_root_id(&txn)?;
    let new = files.create(block, |writer| {
        for row in table.iter()? {
            let (id, node) = row?;
            writer.push(id.value(), node.value())?;
        }
        Ok(())
    })?;
    let copied = started.elapsed();
    let (nodes, bytes) = {
        let index = new.store().index();
        let unused = check_tree(
            &Base::open(&index.base.path, &new.store().id)?,
            root_id,
            &root,
        )?;
        if unused > 0 {
            info!(unused, "some nodes of the old table belong to no state");
        }
        (index.base.node_count, index.base.bytes())
    };
    #[cfg(test)]
    super::tests::reached("converted, not named");
    drop(table);
    drop(txn);
    let write = crate::begin_write_qr(db)?;
    write
        .open_table(CHAIN_STATE_META)?
        .insert(DATA_DIR_STATE_TYPE_KEY, STATE_TYPE.as_bytes())?;
    files.replace(write, new)?;
    info!(
        height,
        nodes,
        mb = bytes >> 20,
        copy_seconds = copied.as_secs_f64(),
        seconds = started.elapsed().as_secs_f64(),
        "the state tree is in its own files and matches the header of the last block; versions \
         before 0.20 cannot open this data directory any more. The old table is removed step by \
         step, and new blocks use its place in state.redb",
    );
    Ok(())
}

struct Checked {
    ids: Vec<u64>,
    /// Label of each node, computed from its own bytes. A node of an old
    /// format does not have the labels of its children, which come first then.
    labels: Vec<Option<Digest32>>,
    /// Children and balance; a leaf has none.
    children: Vec<Option<(u64, u64, i8)>>,
}

/// Check that the nodes below `root_id` hash to `root` and are all there.
/// Returns how many others there are.
fn check_tree(base: &Base, root_id: u64, root: &[u8; 33]) -> Result<u64, StateError> {
    let blocks = base.blocks();
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let part = blocks.div_ceil(threads).max(1);
    let read = |range: std::ops::Range<usize>| -> Result<Checked, StateError> {
        let mut checked = Checked {
            ids: Vec::new(),
            labels: Vec::new(),
            children: Vec::new(),
        };
        base.scan(range, |id, node| {
            let (label, children) = match node_from_bytes(node)? {
                AvlNode::Leaf {
                    key,
                    value,
                    next_key,
                    ..
                } => (Some(leaf_label(&key, &value, &next_key)), None),
                AvlNode::Internal {
                    balance,
                    left,
                    right,
                    left_label,
                    right_label,
                    ..
                } => (
                    left_label
                        .zip(right_label)
                        .map(|(left, right)| internal_label(balance, &left, &right)),
                    Some((left, right, balance)),
                ),
            };
            checked.ids.push(id);
            checked.labels.push(label);
            checked.children.push(children);
            Ok(())
        })?;
        Ok(checked)
    };
    let parts = std::thread::scope(|scope| {
        let read = &read;
        let tasks: Vec<_> = (0..blocks)
            .step_by(part)
            .map(|from| scope.spawn(move || read(from..blocks.min(from + part))))
            .collect();
        tasks
            .into_iter()
            .map(|task| {
                task.join()
                    .map_err(|_| wrong("a thread that checks the tree panicked"))?
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    let ends: Vec<u64> = parts
        .iter()
        .map(|part| part.ids.last().copied().unwrap_or(0))
        .collect();
    let find = |id: u64| -> Result<(usize, usize), StateError> {
        let part = ends.partition_point(|end| *end < id);
        parts
            .get(part)
            .and_then(|found| found.ids.binary_search(&id).ok())
            .map(|at| (part, at))
            .ok_or_else(|| wrong(format!("node {id} is missing")))
    };
    // Each node after its children: label and height of what is done.
    enum Step {
        Visit(u64),
        Join(u64),
    }
    let mut todo = vec![Step::Visit(root_id)];
    let mut done: Vec<(Digest32, u8)> = Vec::new();
    let mut seen = 0u64;
    while let Some(step) = todo.pop() {
        match step {
            Step::Visit(id) => {
                let (part, at) = find(id)?;
                seen += 1;
                if seen > base.node_count {
                    return Err(wrong("the tree has a cycle"));
                }
                match parts[part].children[at] {
                    Some((left, right, _)) => {
                        todo.push(Step::Join(id));
                        todo.push(Step::Visit(right));
                        todo.push(Step::Visit(left));
                    }
                    None => {
                        let label = parts[part].labels[at].expect("a leaf has a label");
                        done.push((label, 0));
                    }
                }
            }
            Step::Join(id) => {
                let (part, at) = find(id)?;
                let (_, _, balance) = parts[part].children[at].expect("an internal node");
                let (right, right_height) = done.pop().expect("the right child is done");
                let (left, left_height) = done.pop().expect("the left child is done");
                let label = internal_label(balance, &left, &right);
                if parts[part].labels[at].is_some_and(|own| own != label) {
                    return Err(wrong(format!("a child of node {id} has another label")));
                }
                if i16::from(right_height) - i16::from(left_height) != i16::from(balance) {
                    return Err(wrong(format!("node {id} has another balance")));
                }
                let height = left_height.max(right_height).checked_add(1);
                let height = height.ok_or_else(|| wrong("the tree is too high"))?;
                done.push((label, height));
            }
        }
    }
    let (label, height) = done.pop().expect("the root is done");
    if root_digest(&label, height).as_bytes() != root {
        return Err(wrong("the nodes lead to another state root"));
    }
    Ok(base.node_count - seen)
}

/// Remove some rows of the old table with a commit that happens anyway, so
/// that its place is used again. `true` when nothing is left.
pub(crate) fn remove_old_rows(txn: &WriteTransaction, rows: usize) -> Result<bool, StateError> {
    if !txn
        .list_tables()?
        .any(|table| table.name() == AVL_NODES.name())
    {
        return Ok(true);
    }
    let mut table = txn.open_table(AVL_NODES)?;
    let last = match table.iter()?.nth(rows) {
        Some(row) => Some(row?.0.value()),
        None => None,
    };
    if let Some(last) = last {
        table.retain_in(..last, |_, _| false)?;
        return Ok(false);
    }
    drop(table);
    txn.delete_table(AVL_NODES)?;
    Ok(true)
}
