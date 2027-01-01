//! Offline sync benchmark: feed the headers and blocks of a closed node
//! database (`--source`, opened read-only) through the production sync
//! executor into another database (`--target`), without a network.
//!
//! `headers` syncs headers in batches as peers deliver them, `blocks` stores
//! the sections of a download window and applies them, `tip` first takes the
//! last N blocks and their headers out of the target and then delivers them
//! one at a time as a synced node receives them. Each prints one JSON line
//! with wall time, CPU seconds, bytes written, durable flushes and peak memory
//! for the measured part. Only use databases made for this purpose.
use sha2::{Digest, Sha256};

use ergo_state::{chain::ChainStateMeta, store::StateStore, ChainStateRead, StateBackendKind};
use ergo_sync::{coordinator::Action, coordinator::SyncCoordinator, executor::SyncExecutor};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use std::{
    collections::BTreeMap,
    error::Error,
    path::{Path, PathBuf},
    time::Instant,
};

#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
type Bytes = TableDefinition<'static, &'static [u8], &'static [u8]>;

const HEADERS: Bytes = TableDefinition::new("headers");
const HEADER_META: Bytes = TableDefinition::new("header_meta");
const BLOCK_SECTIONS: Bytes = TableDefinition::new("block_sections");
const CHAIN: TableDefinition<u64, &[u8]> = TableDefinition::new("header_chain_index");
const APPLIED: TableDefinition<u64, &[u8]> = TableDefinition::new("chain_index");
const BY_HEIGHT: TableDefinition<u64, &[u8]> = TableDefinition::new("headers_by_height");
const SECTION_HEIGHT: TableDefinition<&[u8], u32> = TableDefinition::new("section_height_index");
const MODIFIER_TYPE: TableDefinition<&[u8], u8> = TableDefinition::new("modifier_type_index");
const CHAIN_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_state_meta");

#[derive(clap::Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Closed node database the headers and blocks are read from.
    #[arg(long, global = true)]
    source: Option<PathBuf>,
    /// Directory of the database that is written. Created with the genesis
    /// state if it does not exist.
    #[arg(long, global = true)]
    target: Option<PathBuf>,
    #[arg(long, global = true, default_value_t = 64)]
    avl_cache_mib: usize,
    #[arg(long, global = true, default_value_t = 128)]
    redb_cache_mib: usize,
    /// Heights up to this one skip script evaluation.
    #[arg(long, global = true)]
    checkpoint: Option<u32>,
    /// Blocks that can be rolled back again after they were applied.
    #[arg(long, global = true, default_value_t = 200)]
    rollback_window: u32,
}

#[derive(clap::Subcommand)]
enum Command {
    Headers {
        #[arg(long)]
        count: u32,
        #[arg(long, default_value_t = 400)]
        batch: usize,
    },
    Blocks {
        #[arg(long)]
        blocks: u32,
        #[arg(long, default_value_t = 192)]
        window: u32,
        /// Sections that arrive in one message.
        #[arg(long, default_value_t = 16)]
        message_sections: usize,
        #[arg(long, default_value_t = 500)]
        flush_interval: u32,
        /// Stop the process without any cleanup after this many blocks.
        #[arg(long)]
        abort_after: Option<u32>,
    },
    /// Roll the target back to a height, or by N blocks, and remove the
    /// sections above it.
    Rollback {
        #[arg(long, required_unless_present = "to")]
        blocks: Option<u32>,
        #[arg(long)]
        to: Option<u32>,
    },
    /// Open the target as a starting node does, index migrations included.
    Start,
    /// Compare the target with the source: every header, the applied chain and
    /// the state root of the applied tip.
    Check,
    /// Hash the nodes of the target's state tree, in the order of their ids.
    /// Reads the table of versions before 0.20 as well.
    Tree,
    Tip {
        #[arg(long)]
        blocks: u32,
        /// Pause between blocks, for work done after a block arrived.
        #[arg(long, default_value_t = 200)]
        pause_ms: u64,
    },
}

/// Id, bytes and modifier type.
type Section = ([u8; 32], Vec<u8>, u8);

struct Source {
    tx: redb::ReadTransaction,
}

impl Source {
    fn open(path: &Path) -> Result<Self> {
        let db = redb::Database::builder()
            .set_cache_size(32 << 20)
            .open_read_only(path)?;
        Ok(Self {
            tx: db.begin_read()?,
        })
    }

    fn header(&self, height: u32) -> Result<Option<([u8; 32], Vec<u8>)>> {
        let chain = self.tx.open_table(CHAIN)?;
        let Some(id) = chain.get(u64::from(height))? else {
            return Ok(None);
        };
        let id: [u8; 32] = id.value().try_into()?;
        let bytes = self
            .tx
            .open_table(HEADERS)?
            .get(id.as_slice())?
            .ok_or("source header")?
            .value()
            .to_vec();
        Ok(Some((id, bytes)))
    }

    /// Transactions and extension of a block.
    fn sections(&self, id: &[u8; 32], header: &[u8]) -> Result<Vec<Section>> {
        let table = self.tx.open_table(BLOCK_SECTIONS)?;
        let ids = section_ids(id, header)?;
        [(ids.transactions_id, 102u8), (ids.extension_id, 108u8)]
            .into_iter()
            .map(|(id, kind)| {
                let bytes = table.get(id.as_slice())?.ok_or("source section")?;
                Ok((id, bytes.value().to_vec(), kind))
            })
            .collect()
    }
}

fn section_ids(id: &[u8; 32], header: &[u8]) -> Result<ergo_ser::modifier_id::ExpectedSections> {
    let header =
        ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(header))?;
    Ok(ergo_ser::modifier_id::ExpectedSections::from_header(
        id,
        header.transactions_root.as_bytes(),
        header.extension_root.as_bytes(),
        header.ad_proofs_root.as_bytes(),
    ))
}

fn status_kib(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix(key)?.trim().split(' ').next()?.parse().ok())
        })
        .unwrap_or(0)
}

fn io_counter(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.trim().parse().ok())
        .unwrap_or(0)
}

/// `(utime + stime)` of a `/proc/.../stat` file in clock ticks (10 ms).
fn ticks(path: &str) -> Option<(String, u64)> {
    let text = std::fs::read_to_string(path).ok()?;
    let (head, tail) = text.rsplit_once(')')?;
    let name = head.split_once('(')?.1.to_string();
    let fields: Vec<&str> = tail.split_whitespace().collect();
    Some((
        name,
        fields[11].parse::<u64>().ok()? + fields[12].parse::<u64>().ok()?,
    ))
}

struct Usage {
    at: Instant,
    cpu: u64,
    /// Bytes given to write calls. The kernel's `write_bytes` counts whole
    /// folios of the page cache, up to 2 MiB for a changed page of 4 KiB.
    written: u64,
    write_bytes: u64,
    write_calls: u64,
    read_bytes: u64,
    threads: BTreeMap<String, (u64, u64)>,
}

impl Usage {
    fn now() -> Self {
        let io = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
        let mut threads: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for entry in std::fs::read_dir("/proc/self/task")
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = entry.path().display().to_string();
            if let Some((name, cpu)) = ticks(&format!("{path}/stat")) {
                let io = std::fs::read_to_string(format!("{path}/io")).unwrap_or_default();
                let slot = threads.entry(name).or_default();
                slot.0 += cpu;
                slot.1 += io_counter(&io, "wchar:");
            }
        }
        Self {
            at: Instant::now(),
            cpu: ticks("/proc/self/stat").map_or(0, |t| t.1),
            written: io_counter(&io, "wchar:"),
            write_bytes: io_counter(&io, "write_bytes:"),
            write_calls: io_counter(&io, "syscw:"),
            read_bytes: io_counter(&io, "read_bytes:"),
            threads,
        }
    }

    fn since(&self, units: u32) -> serde_json::Value {
        let now = Self::now();
        let written = now.written - self.written;
        let threads: serde_json::Map<String, serde_json::Value> = now
            .threads
            .iter()
            .map(|(name, (cpu, bytes))| {
                let before = self.threads.get(name).copied().unwrap_or_default();
                (
                    name.clone(),
                    serde_json::json!([
                        cpu.saturating_sub(before.0) as f64 / 100.0,
                        bytes.saturating_sub(before.1)
                    ]),
                )
            })
            .collect();
        serde_json::json!({
            "wall_s": now.at.duration_since(self.at).as_secs_f64(),
            "cpu_s": (now.cpu - self.cpu) as f64 / 100.0,
            "written": written,
            "written_per_unit": written / u64::from(units.max(1)),
            "write_bytes": now.write_bytes - self.write_bytes,
            "write_calls": now.write_calls - self.write_calls,
            "read_bytes": now.read_bytes - self.read_bytes,
            "peak_rss_kib": status_kib("VmHWM:"),
            "rss_kib": status_kib("VmRSS:"),
            "threads_cpu_s_and_written": threads,
        })
    }
}

/// What a node does at every start after opening its database.
fn fill_indexes(store: &StateStore) -> Result<()> {
    store.back_fill_modifier_type_index()?;
    store.back_fill_headers_by_height_index()?;
    store.back_fill_section_height_index()?;
    Ok(())
}

fn open(cli: &Cli) -> Result<StateStore> {
    let directory = cli.target.as_deref().ok_or("--target")?;
    let new = !directory.exists();
    std::fs::create_dir_all(directory)?;
    let mut store = StateStore::open_with_cache_budgets_launch_voting(
        &directory.join("state.redb"),
        cli.avl_cache_mib << 20,
        cli.redb_cache_mib << 20,
        ergo_validation::scala_launch(),
        ergo_chain_spec::VotingParams::mainnet(),
    )?;
    if new {
        store.initialize_genesis(&ergo_node::genesis::mainnet_genesis_boxes())?;
        fill_indexes(&store)?;
    }
    store.set_rollback_window(cli.rollback_window);
    Ok(store)
}

struct Node {
    store: StateBackendKind,
    executor: SyncExecutor,
    coordinator: SyncCoordinator,
}

impl Node {
    fn boot(cli: &Cli, source: &Source, ibd: Option<u32>) -> Result<Self> {
        let mut store = open(cli)?;
        if let Some(interval) = ibd {
            store.set_ibd_mode(true, interval)?;
        }
        store.enable_persist_pipeline(64)?;
        let store = StateBackendKind::Utxo(store);
        let mut executor = SyncExecutor::new(
            ergo_validation::context::ProtocolParams::mainnet_default(),
            ergo_crypto::difficulty::DifficultyParams::mainnet(),
        );
        let spec = ergo_chain_spec::ChainSpec::for_network(ergo_chain_spec::Network::Mainnet);
        executor.set_reemission_rules(spec.reemission.as_ref().map(|r| {
            ergo_validation::ReemissionRuleInputs {
                check_rules: true,
                emission: None,
                activation_height: r.activation_height,
                reemission_token_id: *r.reemission_token_id.as_bytes(),
                pay_to_reemission_tree: spec
                    .emission_script_trees()
                    .expect("mainnet emission scripts")
                    .pay_to_reemission,
            }
        }));
        if let Some(height) = cli.checkpoint {
            let id = source.header(height)?.ok_or("checkpoint header")?.0;
            executor.set_script_validation_checkpoint(Some((height, id)));
        }
        executor.hydrate_from_store(&store)?;
        executor.hydrate_block_context(&store)?;
        executor.load_header_index(&store)?;
        let coordinator = SyncCoordinator::new(store.chain_state_meta().best_full_block_height);
        Ok(Self {
            store,
            executor,
            coordinator,
        })
    }

    fn run(&mut self, actions: Vec<Action>) {
        let left = self.executor.execute_all(
            actions,
            &mut self.store,
            &mut self.coordinator,
            Instant::now(),
        );
        for action in left {
            if let Action::Penalize { penalty, .. } = action {
                panic!("a header was refused: {penalty:?}");
            }
        }
        self.executor.take_applied_blocks();
    }

    fn header_height(&self) -> u32 {
        self.store.chain_state_meta().best_header_height
    }

    fn block_height(&self) -> u32 {
        self.store.chain_state_meta().best_full_block_height
    }

    fn utxo(&mut self) -> Result<&mut StateStore> {
        Ok(self.store.as_utxo_mut().ok_or("UTXO store")?)
    }

    fn close(mut self) -> Result<String> {
        let store = self.utxo()?;
        store.flush_persist_pipeline()?;
        let root = hex::encode(store.root_digest().as_bytes());
        store.shutdown_cleanly()?;
        Ok(root)
    }
}

fn header_action(id: [u8; 32], header_bytes: Vec<u8>) -> Action {
    Action::ValidateHeader {
        peer: "127.0.0.1:9030".parse().expect("address"),
        modifier_id: id,
        header_bytes,
    }
}

fn section_actions(source: &Source, height: u32) -> Result<(Vec<Action>, [u8; 32], Vec<u8>)> {
    let (id, header) = source.header(height)?.ok_or("source ends here")?;
    let actions = source
        .sections(&id, &header)?
        .into_iter()
        .map(
            |(modifier_id, section_bytes, section_type)| Action::PersistSection {
                modifier_id,
                section_bytes,
                section_type,
            },
        )
        .collect();
    Ok((actions, id, header))
}

fn expected_root(header: &[u8]) -> Result<String> {
    let header =
        ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(header))?;
    Ok(hex::encode(header.state_root.as_bytes()))
}

/// Remove the sections of the blocks above `height`, so that they can be
/// delivered again: up to `sections_to` without their headers, or all of them
/// with their headers.
fn remove_above(path: &Path, height: u32, sections_to: Option<u32>) -> Result<()> {
    let db = redb::Database::open(path)?;
    let mut tx = db.begin_write()?;
    tx.set_quick_repair(true);
    {
        let mut chain = tx.open_table(CHAIN)?;
        let mut by_height = tx.open_table(BY_HEIGHT)?;
        let mut headers = tx.open_table(HEADERS)?;
        let mut metas = tx.open_table(HEADER_META)?;
        let mut sections = tx.open_table(BLOCK_SECTIONS)?;
        let mut section_height = tx.open_table(SECTION_HEIGHT)?;
        let mut types = tx.open_table(MODIFIER_TYPE)?;
        let above = by_height
            .range(u64::from(height) + 1..=sections_to.map_or(u64::MAX, u64::from))?
            .map(|row| Ok(row?.0.value()))
            .collect::<Result<Vec<u64>>>()?;
        for h in above {
            let ids = by_height.get(h)?.ok_or("height row")?.value().to_vec();
            if sections_to.is_none() {
                chain.remove(h)?;
                by_height.remove(h)?;
            }
            for id in ids.as_chunks::<32>().0 {
                let id = id.as_slice();
                let Some(bytes) = headers.get(id)?.map(|b| b.value().to_vec()) else {
                    continue;
                };
                if sections_to.is_none() {
                    headers.remove(id)?;
                    metas.remove(id)?;
                    types.remove(id)?;
                }
                let expected = section_ids(id.try_into()?, &bytes)?;
                for section in [
                    expected.transactions_id,
                    expected.extension_id,
                    expected.ad_proofs_id,
                ] {
                    sections.remove(section.as_slice())?;
                    types.remove(section.as_slice())?;
                    if sections_to.is_none() {
                        section_height.remove(section.as_slice())?;
                    }
                }
            }
        }
        if sections_to.is_none() {
            let mut state = tx.open_table(CHAIN_STATE)?;
            let row = state.get("chain_state")?.ok_or("chain state")?;
            let mut meta = ChainStateMeta::deserialize(row.value())?;
            drop(row);
            let id: [u8; 32] = chain
                .get(u64::from(height))?
                .ok_or("new tip")?
                .value()
                .try_into()?;
            let tip = ergo_state::chain::HeaderMeta::deserialize(
                metas.get(id.as_slice())?.ok_or("tip meta")?.value(),
            )?;
            meta.best_header_id = id;
            meta.best_header_height = height;
            meta.best_header_score = tip.cumulative_score;
            state.insert("chain_state", meta.serialize().as_slice())?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn hash_tree(path: &Path) -> Result<serde_json::Value> {
    let db = redb::Database::builder()
        .set_cache_size(64 << 20)
        .open_read_only(path)?;
    let tx = db.begin_read()?;
    let tip = ergo_state::maintenance::inspect_tip(&tx)?;
    let nodes = ergo_state::maintenance::NodeReader::open_offline(path, &tx)?;
    let mut hash = Sha256::new();
    let (mut count, mut bytes) = (0u64, 0u64);
    nodes.scan(|id, node| {
        hash.update(id.to_be_bytes());
        hash.update((node.len() as u64).to_be_bytes());
        hash.update(node);
        count += 1;
        bytes += node.len() as u64;
        Ok(())
    })?;
    Ok(
        serde_json::json!({"mode": "tree", "height": tip.height, "root": tip.state_root,
        "nodes": count, "bytes": bytes, "sha256": hex::encode(hash.finalize())}),
    )
}

fn check(cli: &Cli, source: &Source) -> Result<serde_json::Value> {
    let (headers, blocks, root) = {
        let mut store = open(cli)?;
        let state = store.chain_state();
        let heights = (state.best_header_height, state.best_full_block_height);
        let root = hex::encode(store.root_digest().as_bytes());
        store.shutdown_cleanly()?;
        (heights.0, heights.1, root)
    };
    let path = cli.target.as_ref().ok_or("--target")?.join("state.redb");
    let target = Source::open(&path)?;
    let report =
        serde_json::json!({"mode": "check", "headers": headers, "blocks": blocks, "root": root});
    if headers == 0 {
        return Ok(report);
    }
    let by_height = target.tx.open_table(BY_HEIGHT)?;
    let section_height = target.tx.open_table(SECTION_HEIGHT)?;
    // Written with the first block.
    let applied = (blocks > 0)
        .then(|| target.tx.open_table(APPLIED))
        .transpose()?;
    for height in 1..=headers {
        let expected = source.header(height)?.ok_or("source ends here")?;
        let wrong = |what: &str| format!("{what} at height {height}");
        if target.header(height)?.as_ref() != Some(&expected) {
            return Err(wrong("another header").into());
        }
        let row = by_height.get(u64::from(height))?;
        if row.map(|row| row.value()[..32] == expected.0) != Some(true) {
            return Err(wrong("another headers-by-height row").into());
        }
        let ids = section_ids(&expected.0, &expected.1)?;
        for id in [ids.transactions_id, ids.extension_id, ids.ad_proofs_id] {
            if section_height.get(id.as_slice())?.map(|h| h.value()) != Some(height) {
                return Err(wrong("no section height").into());
            }
        }
        let is_applied = match &applied {
            Some(applied) => applied
                .get(u64::from(height))?
                .is_some_and(|row| row.value() == expected.0),
            None => false,
        };
        if is_applied != (height <= blocks) {
            return Err(wrong("applied index and tip disagree").into());
        }
        if height <= blocks {
            target.sections(&expected.0, &expected.1)?;
        }
        if height == blocks && root != expected_root(&expected.1)? {
            return Err(wrong("another state root").into());
        }
    }
    Ok(report)
}

fn main() -> Result<()> {
    use clap::Parser;
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    let cli = Cli::parse();
    if matches!(cli.command, Command::Tree) {
        let path = cli.target.as_ref().ok_or("--target")?.join("state.redb");
        println!("{}", hash_tree(&path)?);
        return Ok(());
    }
    let source = Source::open(cli.source.as_deref().ok_or("--source")?)?;
    match cli.command {
        Command::Tree => unreachable!("done above"),
        Command::Headers { count, batch } => {
            let mut node = Node::boot(&cli, &source, Some(500))?;
            let from = node.header_height();
            let usage = Usage::now();
            let mut next = from + 1;
            while next <= from + count {
                let to = (next + batch as u32 - 1).min(from + count);
                let actions = (next..=to)
                    .map(|height| {
                        let (id, bytes) = source.header(height)?.ok_or("source ends here")?;
                        Ok(header_action(id, bytes))
                    })
                    .collect::<Result<Vec<_>>>()?;
                node.run(actions);
                if node.header_height() != to {
                    return Err(format!("stopped at {}, not {to}", node.header_height()).into());
                }
                next = to + 1;
            }
            let perf = node.executor.header_perf.take();
            let before_close = usage.since(count);
            node.close()?;
            println!(
                "{}",
                serde_json::json!({"mode": "headers", "from": from, "count": count, "batch": batch,
                    "usage": usage.since(count), "wall_before_close_s": before_close["wall_s"],
                    "phases_s": {"pow_wall": perf.pow_wall_ns as f64 / 1e9, "pow_cpu": perf.pow_cpu_ns as f64 / 1e9,
                        "finalize": perf.finalize_ns as f64 / 1e9, "flush": perf.flush_ns as f64 / 1e9}})
            );
        }
        Command::Start => {
            let usage = Usage::now();
            let store = open(&cli)?;
            fill_indexes(&store)?;
            println!(
                "{}",
                serde_json::json!({"mode": "start", "headers": store.chain_state().best_header_height, "usage": usage.since(1)})
            );
        }
        Command::Check => println!("{}", check(&cli, &source)?),
        Command::Rollback { blocks, to } => {
            let mut store = open(&cli)?;
            let from = store.height();
            let to = to.unwrap_or_else(|| from - blocks.unwrap_or(0));
            store.rollback_to(to)?;
            store.shutdown_cleanly()?;
            drop(store);
            let path = cli.target.as_ref().ok_or("--target")?.join("state.redb");
            // Sections of blocks that were not applied can lie above `from`.
            remove_above(&path, to, Some(from + 1000))?;
            println!(
                "{}",
                serde_json::json!({"mode": "rollback", "from": from, "to": to})
            );
        }
        Command::Blocks {
            blocks,
            window,
            message_sections,
            flush_interval,
            abort_after,
        } => {
            let mut node = Node::boot(&cli, &source, Some(flush_interval))?;
            let from = node.block_height();
            let usage = Usage::now();
            let (mut section_s, mut apply_s, mut read_s) = (0.0, 0.0, 0.0);
            let mut section_bytes_total = 0u64;
            let mut last_header = Vec::new();
            let mut next = from + 1;
            while next <= from + blocks {
                let to = (next + window - 1).min(from + blocks);
                let t = Instant::now();
                let mut actions = Vec::new();
                let mut first = None;
                for height in next..=to {
                    let (sections, id, header) = section_actions(&source, height)?;
                    actions.extend(sections);
                    first.get_or_insert(id);
                    last_header = header;
                }
                read_s += t.elapsed().as_secs_f64();
                let t = Instant::now();
                let mut actions = actions.into_iter().peekable();
                while actions.peek().is_some() {
                    let message: Vec<_> = actions.by_ref().take(message_sections).collect();
                    for action in &message {
                        if let Action::PersistSection { section_bytes, .. } = action {
                            section_bytes_total += section_bytes.len() as u64;
                        }
                    }
                    node.run(message);
                }
                section_s += t.elapsed().as_secs_f64();
                let t = Instant::now();
                node.run(vec![Action::AssembleBlock {
                    header_id: first.ok_or("empty window")?,
                }]);
                apply_s += t.elapsed().as_secs_f64();
                // Later sections can be left from a run that was stopped.
                let applied = node.block_height();
                if applied < to {
                    return Err(format!("stopped at {applied}, not {to}").into());
                }
                if abort_after.is_some_and(|n| applied - from >= n) {
                    eprintln!("aborting at {applied}");
                    std::process::abort();
                }
                if applied > to {
                    last_header = source.header(applied)?.ok_or("source ends here")?.1;
                }
                next = applied + 1;
            }
            let t = Instant::now();
            node.utxo()?.flush_persist_pipeline()?;
            let drain_s = t.elapsed().as_secs_f64();
            let perf = node.executor.block_perf.take();
            // Taken before the persist thread ends with the store.
            let threads = usage.since(blocks)["threads_cpu_s_and_written"].take();
            let root = node.close()?;
            let mut used = usage.since(blocks);
            used["threads_cpu_s_and_written"] = threads;
            if root != expected_root(&last_header)? {
                return Err("state root mismatch".into());
            }
            let s = |ns: u64| ns as f64 / 1e9;
            println!(
                "{}",
                serde_json::json!({"mode": "blocks", "from": from, "blocks": blocks, "txs": perf.txs,
                    "root": root, "section_bytes": section_bytes_total, "usage": used,
                    "phases_s": {"source_read": read_s, "store_sections": section_s, "apply_loop": apply_s,
                        "drain_queue": drain_s, "header_load": s(perf.header_load_ns),
                        "sections_load": s(perf.sections_load_ns), "proof": s(perf.proof_ns),
                        "parent_context": s(perf.parent_ctx_ns), "validate": s(perf.validate_ns),
                        "apply": s(perf.apply_ns), "process_block": s(perf.total_ns)}})
            );
        }
        Command::Tip { blocks, pause_ms } => {
            let path = cli.target.clone().ok_or("--target")?.join("state.redb");
            let from = {
                let mut store = open(&cli)?;
                let to = if store.chain_state().best_header_height == store.height() {
                    store.height() - blocks
                } else {
                    store.height()
                };
                store.rollback_to(to)?;
                store.shutdown_cleanly()?;
                to
            };
            remove_above(&path, from, None)?;
            let mut node = Node::boot(&cli, &source, None)?;
            let blocks_per_flush = ergo_state::persist::TIP_BLOCKS_PER_DURABLE_COMMIT;
            node.utxo()?.set_ibd_mode(false, blocks_per_flush)?;
            let reader = node.utxo()?.reader_handle();
            let usage = Usage::now();
            let mut last_header = Vec::new();
            let mut visible_ms = Vec::new();
            let mut section_bytes_total = 0u64;
            for height in from + 1..=from + blocks {
                let (sections, id, header) = section_actions(&source, height)?;
                node.run(vec![header_action(id, header.clone())]);
                for action in sections {
                    if let Action::PersistSection { section_bytes, .. } = &action {
                        section_bytes_total += section_bytes.len() as u64;
                    }
                    node.run(vec![action]);
                }
                let t = Instant::now();
                node.run(vec![Action::AssembleBlock { header_id: id }]);
                if node.block_height() != height {
                    return Err(format!("stopped at {}", node.block_height()).into());
                }
                let applied = t.elapsed().as_secs_f64() * 1e3;
                while reader.committed_tip()?.map(|tip| tip.0) != Some(height) {
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                visible_ms.push((applied, t.elapsed().as_secs_f64() * 1e3));
                last_header = header;
                std::thread::sleep(std::time::Duration::from_millis(pause_ms));
            }
            let threads = usage.since(blocks)["threads_cpu_s_and_written"].take();
            let root = node.close()?;
            let mut used = usage.since(blocks);
            used["threads_cpu_s_and_written"] = threads;
            if root != expected_root(&last_header)? {
                return Err("state root mismatch".into());
            }
            let quantiles = |mut v: Vec<f64>| {
                v.sort_by(f64::total_cmp);
                [v[v.len() / 2], v[v.len() * 9 / 10], v[v.len() - 1]]
            };
            println!(
                "{}",
                serde_json::json!({"mode": "tip", "from": from, "blocks": blocks, "root": root,
                    "section_bytes": section_bytes_total, "usage": used,
                    "applied_ms_p50_p90_max": quantiles(visible_ms.iter().map(|v| v.0).collect()),
                    "visible_ms_p50_p90_max": quantiles(visible_ms.iter().map(|v| v.1).collect())})
            );
        }
    }
    Ok(())
}
