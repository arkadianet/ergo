//! The tree also needs a specific removal order for its CURRENT marker.
pub(super) use ergo_storage::fs::*;
use std::io::Result;
use std::path::Path;

/// Remove a directory of a tree with its files. Without the first one it is no
/// complete tree, and the next start removes what a crash leaves.
pub(super) fn remove_tree(dir: &Path) -> Result<()> {
    let first = dir.join(super::CURRENT);
    if first.exists() {
        remove_file(&first)?;
        sync_dir(dir)?;
    }
    for entry in std::fs::read_dir(dir)? {
        remove_file(&entry?.path())?;
    }
    remove_dir(dir)
}
