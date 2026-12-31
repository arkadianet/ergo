//! The state snapshot for other nodes, kept in a file.
//!
//! It is written from the read transaction of one [`CommittedSnapshot`], so
//! blocks can be applied meanwhile. The manifest and the chunks are the bytes
//! that [`SnapshotServer`](crate::avl::snapshot_codec::SnapshotServer) builds
//! in memory. Every label is computed from the leaves up and has to end at the
//! state root of the block.
//!
//! Layout: magic, chunks, manifest, one index row per chunk, footer. The
//! footer is at the end, so an incomplete file never opens.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ergo_primitives::digest::{blake2b256, Digest32};
use redb::ReadOnlyTable;

use super::{CommittedSnapshot, StateError, AVL_NODES};
use crate::avl::digest::{internal_label, leaf_label};
use crate::avl::node::{AvlNode, NodeId};
use crate::avl::snapshot_codec::{serialize_prover_node, ChildLabels, KEY_SIZE, LABEL_SIZE};

const MAGIC: &[u8; 16] = b"ergo utxo snap 1";
const EXTENSION: &str = "snapshot";
const PARTIAL_EXTENSION: &str = "partial";
const ROW_LEN: usize = 32 + 8 + 4 + 32;
const FOOTER_LEN: usize = 4 + 32 + (8 + 4 + 32) * 2 + 32;
/// Data is given to the disk in pieces, so that the commits of the databases
/// beside it never wait for the whole file.
const SYNC_EVERY: u64 = 16 << 20;

/// Why a snapshot file could not be written.
#[derive(Debug)]
pub enum SnapshotFileError {
    Io(io::Error),
    State(StateError),
    /// The caller's check asked to stop.
    Stopped(&'static str),
}

impl std::fmt::Display for SnapshotFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::State(error) => write!(f, "{error}"),
            Self::Stopped(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for SnapshotFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::State(error) => Some(error),
            Self::Stopped(_) => None,
        }
    }
}

impl From<io::Error> for SnapshotFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<StateError> for SnapshotFileError {
    fn from(error: StateError) -> Self {
        Self::State(error)
    }
}

impl From<redb::TableError> for SnapshotFileError {
    fn from(error: redb::TableError) -> Self {
        Self::State(error.into())
    }
}

impl From<redb::StorageError> for SnapshotFileError {
    fn from(error: redb::StorageError) -> Self {
        Self::State(error.into())
    }
}

/// Where a part of the file is, and the hash of its bytes.
#[derive(Clone, Copy)]
struct Part {
    offset: u64,
    len: u32,
    hash: [u8; 32],
}

impl Part {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
        out.extend_from_slice(&self.hash);
    }

    fn read(bytes: &mut &[u8]) -> io::Result<Self> {
        Ok(Self {
            offset: u64::from_be_bytes(take(bytes)?),
            len: u32::from_be_bytes(take(bytes)?),
            hash: take(bytes)?,
        })
    }

    fn load(&self, mut file: &File) -> io::Result<Vec<u8>> {
        file.seek(SeekFrom::Start(self.offset))?;
        let mut bytes = vec![0; self.len as usize];
        file.read_exact(&mut bytes)?;
        if blake2b256(&bytes).as_bytes() != &self.hash {
            return Err(damaged("the bytes do not match their hash"));
        }
        Ok(bytes)
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> io::Result<[u8; N]> {
    let (head, rest) = bytes
        .split_first_chunk::<N>()
        .ok_or_else(|| damaged("it is too short"))?;
    *bytes = rest;
    Ok(*head)
}

fn damaged(reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the snapshot file is damaged: {reason}"),
    )
}

/// A complete snapshot file. Only the places of the chunks are in memory.
pub struct SnapshotFile {
    path: PathBuf,
    file: File,
    height: u32,
    manifest_id: [u8; 32],
    manifest: Part,
    chunks: HashMap<[u8; 32], Part>,
}

impl SnapshotFile {
    /// Open a file that was written completely. The chunks are checked when
    /// they are read.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut magic = [0; MAGIC.len()];
        file.read_exact(&mut magic)?;
        let footer_at = len
            .checked_sub(FOOTER_LEN as u64)
            .filter(|at| *at >= MAGIC.len() as u64 && &magic == MAGIC)
            .ok_or_else(|| damaged("it has another format"))?;
        file.seek(SeekFrom::Start(footer_at))?;
        let mut footer = [0; FOOTER_LEN];
        file.read_exact(&mut footer)?;
        let (fields, hash) = footer.split_at(FOOTER_LEN - 32);
        if blake2b256(fields).as_bytes() != hash {
            return Err(damaged("its end is missing"));
        }
        let mut fields = fields;
        let height = u32::from_be_bytes(take(&mut fields)?);
        let manifest_id = take(&mut fields)?;
        let manifest = Part::read(&mut fields)?;
        let index = Part::read(&mut fields)?;
        if index.offset + u64::from(index.len) != footer_at {
            return Err(damaged("its index is not where it should be"));
        }
        let rows = index.load(&file)?;
        let mut chunks = HashMap::with_capacity(rows.len() / ROW_LEN);
        for mut row in rows.chunks(ROW_LEN) {
            chunks.insert(take(&mut row)?, Part::read(&mut row)?);
        }
        Ok(Self {
            path: path.to_owned(),
            file,
            height,
            manifest_id,
            manifest,
            chunks,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Height of the block after which the state was taken.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Root label of the state, without the tree height.
    pub fn manifest_id(&self) -> &[u8; 32] {
        &self.manifest_id
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn manifest_bytes(&self) -> io::Result<Vec<u8>> {
        self.manifest.load(&self.file)
    }

    /// The chunk with this root label, or `None` if the snapshot has no such.
    pub fn chunk_bytes(&self, subtree_id: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
        self.chunks
            .get(subtree_id)
            .map(|part| part.load(&self.file))
            .transpose()
    }

    /// Whether `path` is named like a complete (`Some(true)`) or an unfinished
    /// (`Some(false)`) snapshot file.
    pub fn is_complete_name(path: &Path) -> Option<bool> {
        match path.extension()?.to_str()? {
            EXTENSION => Some(true),
            PARTIAL_EXTENSION => Some(false),
            _ => None,
        }
    }
}

/// Removes the unfinished file unless it was renamed.
struct Partial(Option<PathBuf>);

impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct Output {
    file: BufWriter<File>,
    offset: u64,
    not_synced: u64,
}

impl Output {
    fn put(&mut self, bytes: &[u8]) -> io::Result<Part> {
        let len = u32::try_from(bytes.len()).map_err(|_| damaged("a part is too large"))?;
        self.file.write_all(bytes)?;
        let part = Part {
            offset: self.offset,
            len,
            hash: *blake2b256(bytes).as_bytes(),
        };
        self.offset += u64::from(len);
        self.not_synced += u64::from(len);
        if self.not_synced >= SYNC_EVERY {
            self.file.flush()?;
            self.file.get_ref().sync_data()?;
            self.not_synced = 0;
        }
        Ok(part)
    }
}

/// Stands in for the labels of an internal node until its children are read.
struct NoLabels;

impl ChildLabels for NoLabels {
    fn left_label(&self, _: &AvlNode) -> Result<Digest32, StateError> {
        Ok(Digest32::ZERO)
    }
    fn right_label(&self, _: &AvlNode) -> Result<Digest32, StateError> {
        Ok(Digest32::ZERO)
    }
}

struct Walk<'a> {
    nodes: ReadOnlyTable<u64, &'static [u8]>,
    out: Output,
    manifest_depth: u16,
    chunks: Vec<u8>,
    may_go_on: &'a mut dyn FnMut() -> Result<(), &'static str>,
}

impl Walk<'_> {
    /// Append the node and all below it to `bytes`, parent first, and return
    /// its label. The root has depth 1. In the manifest, the subtrees below
    /// its last level become chunks instead.
    fn node(
        &mut self,
        id: NodeId,
        depth: u16,
        in_manifest: bool,
        bytes: &mut Vec<u8>,
    ) -> Result<Digest32, SnapshotFileError> {
        let corrupt = |reason: &str| StateError::DbCorruption {
            table: "avl_nodes",
            key: hex::encode(id.to_be_bytes()),
            reason: reason.into(),
        };
        if depth > u16::from(u8::MAX) {
            return Err(corrupt("the tree is higher than it can be").into());
        }
        let node = match self.nodes.get(id)? {
            Some(row) => crate::store::node_from_bytes(row.value())?,
            None => return Err(corrupt("missing node during a state snapshot").into()),
        };
        bytes.extend_from_slice(&serialize_prover_node(&node, &NoLabels)?);
        let labels_at = bytes.len() - 2 * LABEL_SIZE;
        match &node {
            AvlNode::Leaf {
                key,
                value,
                next_key,
                ..
            } => Ok(leaf_label(key, value, next_key)),
            AvlNode::Internal {
                balance,
                left,
                right,
                left_label,
                right_label,
                ..
            } => {
                let mut labels = [Digest32::ZERO; 2];
                for (label, child) in labels.iter_mut().zip([*left, *right]) {
                    *label = if in_manifest && depth == self.manifest_depth {
                        self.chunk(child, depth + 1)?
                    } else {
                        self.node(child, depth + 1, in_manifest, bytes)?
                    };
                }
                let [l, r] = labels;
                if left_label.is_some_and(|x| x != l) || right_label.is_some_and(|x| x != r) {
                    return Err(corrupt("a child does not match its label").into());
                }
                bytes[labels_at..labels_at + LABEL_SIZE].copy_from_slice(l.as_bytes());
                bytes[labels_at + LABEL_SIZE..labels_at + 2 * LABEL_SIZE]
                    .copy_from_slice(r.as_bytes());
                Ok(internal_label(*balance, &l, &r))
            }
        }
    }

    fn chunk(&mut self, root: NodeId, depth: u16) -> Result<Digest32, SnapshotFileError> {
        (self.may_go_on)().map_err(SnapshotFileError::Stopped)?;
        let mut bytes = Vec::new();
        let label = self.node(root, depth, false, &mut bytes)?;
        let part = self.out.put(&bytes)?;
        self.chunks.extend_from_slice(label.as_bytes());
        part.write(&mut self.chunks);
        Ok(label)
    }
}

const _: () = assert!(KEY_SIZE == 32 && LABEL_SIZE == 32);

impl CommittedSnapshot {
    /// Height and root label of the state this snapshot holds.
    pub fn height_and_root(&self) -> (u32, [u8; 32]) {
        let mut label = [0; 32];
        label.copy_from_slice(&self.state_meta.root_digest[..32]);
        (self.state_meta.height, label)
    }

    /// Write the whole state into a snapshot file in `dir`, with one chunk in
    /// memory at a time. `may_go_on` is asked before each chunk. The file gets
    /// its name when it is complete and on disk; otherwise nothing is left.
    pub fn write_snapshot_file(
        &self,
        dir: &Path,
        manifest_depth: u8,
        may_go_on: &mut dyn FnMut() -> Result<(), &'static str>,
    ) -> Result<SnapshotFile, SnapshotFileError> {
        crate::avl::snapshot_codec::validate_manifest_depth(manifest_depth)?;
        may_go_on().map_err(SnapshotFileError::Stopped)?;
        let (height, manifest_id) = self.height_and_root();
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{height}.{EXTENSION}"));
        let partial_path = dir.join(format!("{height}.{PARTIAL_EXTENSION}"));
        // Declared before the file: closed first, then removed.
        let mut partial = Partial(Some(partial_path.clone()));
        let file = File::create(&partial_path)?;
        let mut walk = Walk {
            nodes: self.txn.open_table(AVL_NODES)?,
            out: Output {
                file: BufWriter::with_capacity(1 << 20, file),
                offset: 0,
                not_synced: 0,
            },
            manifest_depth: u16::from(manifest_depth),
            chunks: Vec::new(),
            may_go_on,
        };
        walk.out.put(MAGIC)?;
        let mut manifest = vec![self.state_meta.tree_height, manifest_depth];
        let root = walk.node(self.state_meta.root_node_id, 1, true, &mut manifest)?;
        if root.as_bytes() != &manifest_id {
            return Err(StateError::DbCorruption {
                table: "avl_nodes",
                key: hex::encode(manifest_id),
                reason: format!("the nodes lead to another state root at h={height}"),
            }
            .into());
        }
        let Walk {
            mut out, chunks, ..
        } = walk;
        let manifest = out.put(&manifest)?;
        let index = out.put(&chunks)?;
        let mut footer = Vec::with_capacity(FOOTER_LEN);
        footer.extend_from_slice(&height.to_be_bytes());
        footer.extend_from_slice(&manifest_id);
        manifest.write(&mut footer);
        index.write(&mut footer);
        let hash = blake2b256(&footer);
        footer.extend_from_slice(hash.as_bytes());
        out.put(&footer)?;
        let file = out.file.into_inner().map_err(|error| error.into_error())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&partial_path, &path)?;
        partial.0 = None;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(SnapshotFile::open(&path)?)
    }
}

#[cfg(test)]
mod tests;
