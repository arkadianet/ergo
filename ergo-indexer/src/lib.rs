//! Optional extra index over committed blocks.
//!
//! [`files`] follows applied blocks and serves queries from immutable
//! files and a reversible tail. [`IndexerWorker`] owns the background
//! thread. HTTP consumers depend only on [`ergo_indexer_types`].
//!
//! The `table-index-tests` feature keeps the old writer and query
//! implementation available for compatibility tests.

pub mod config;
pub mod events;
mod fields;
pub mod files;
mod jvm_int;
mod worker;

pub use config::IndexerConfig;
pub use events::{BlockChanges, BoxChange, BoxChangeKind, IndexerObserver};
pub use worker::IndexerWorker;

pub use ergo_indexer_types::{
    BalanceDto, BoxId, BoxOwner, HeaderId, IndexedBlockDto, IndexedBoxDto, IndexedErgoBox,
    IndexedErgoTransaction, IndexedTokenDto, IndexedTxDto, IndexerHaltReason, IndexerHealthDto,
    IndexerQuery, IndexerStatus, Page, Slice, SortDir, StorageRentEligibleDto, TemplateHash,
    TokenId, TreeHash, TxId,
};

#[cfg(feature = "table-index-tests")]
pub mod address;
#[cfg(feature = "table-index-tests")]
pub mod apply;
#[cfg(feature = "table-index-tests")]
pub mod error;
#[cfg(feature = "table-index-tests")]
pub mod handle;
#[cfg(feature = "table-index-tests")]
pub mod rebuild;
#[cfg(feature = "table-index-tests")]
pub mod rollback;
#[cfg(feature = "table-index-tests")]
pub mod scratch;
#[cfg(feature = "table-index-tests")]
pub mod segment;
#[cfg(feature = "table-index-tests")]
pub(crate) mod segment_buffer;
#[cfg(feature = "table-index-tests")]
pub mod segment_id;
#[cfg(feature = "table-index-tests")]
pub mod ser;
#[cfg(feature = "table-index-tests")]
pub(crate) mod spill;
#[cfg(feature = "table-index-tests")]
pub mod store;
#[cfg(feature = "table-index-tests")]
pub mod task;
#[cfg(feature = "table-index-tests")]
pub mod template;
#[cfg(test)]
#[cfg(feature = "table-index-tests")]
pub(crate) mod test_fixtures;
#[cfg(feature = "table-index-tests")]
pub mod token;

#[cfg(feature = "table-index-tests")]
pub use crate::{
    apply::{apply_block, apply_block_with_scratch, IndexerBlock},
    error::IndexerError,
    handle::IndexerHandle,
    rebuild::rebuild_secondary_indexes,
    rollback::rollback_one_block,
    scratch::BlockApplyScratch,
    segment_buffer::secondary_index_drift_skips,
    store::{
        IndexerMeta, IndexerStore, OpenOutcome, StoreHealthSnapshot, UndoEntry,
        INDEXER_SCHEMA_VERSION, ROLLBACK_WINDOW,
    },
    task::{
        ChainTip, IndexerChainSource, IndexerFullBlock, IndexerPoll, IndexerTask,
        MAX_SECTION_RETRIES,
    },
};
