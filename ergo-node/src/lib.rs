//! Library facade for the `ergo-node` binary.
//!
//! Exposes the runtime (`run`, `run_inner`, [`RunHandle`]) and the
//! supporting modules tests and embedders need. The binary
//! (`src/main.rs`) is a thin wrapper around [`run`].

mod activity;
pub mod anchor_map;
pub mod anchor_scheduler;
pub mod api_bridge;
pub mod api_key;
pub mod config;
pub mod data_upgrade;
pub mod decode_stack;
pub mod genesis;
pub mod incidents;
#[cfg(test)]
mod indexer_chain;
pub mod init;
pub mod maintenance;
pub mod mem_csv;
pub mod mem_probe;
pub mod mem_smaps;
pub mod metrics_counters;
pub mod mining_bridge;
pub mod node;
pub mod notifier;
pub mod peer_details;
pub mod peer_loop;
pub mod realtime_indexer_bridge;
pub mod realtime_mempool_bridge;
pub mod revalidate;
pub mod runtime_control;
pub mod snapshot;
pub mod tx_check;

pub use node::{run, run_inner, RunHandle};

pub(crate) mod webhook_store;
