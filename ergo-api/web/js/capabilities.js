// `[mempool]` has no `enabled` key (unknown keys fail config load), and the
// node also forces the mempool off without UTXO state.
const MEMPOOL_DISABLED = 'This node does not admit or retain pending transactions. Set disabled = false in the [mempool] configuration table and start without --mempool-disabled to use this view. Nodes with state_type = "digest" or verify_transactions = false in [node] keep the mempool off.';

// Missing capability fields on older nodes mean unknown, not disabled.
export function mempoolView(identity, syncState) {
  if (identity?.mempool_enabled === false) return { disabled: true, title: 'Mempool disabled', copy: MEMPOOL_DISABLED };
  if (identity?.mempool_enabled !== true) return { disabled: false, title: 'No pending transactions returned', copy: 'Mempool configuration is unconfirmed. These values do not establish that transaction admission is enabled.' };
  return { disabled: false, title: 'No pending transactions', copy: syncState === 'syncing' ? 'Your node is still syncing historical blocks. An empty local mempool does not mean the network has no transactions.' : "Your node's mempool is empty. New transactions will appear here as they arrive." };
}

export async function readIndexerCapability(client, identity) {
  if (identity?.extra_index_enabled === false) return { disabled: true, index: null };
  return { disabled: false, index: await client.indexerStatus() };
}

// The one reading of search-index state. Every page uses it, so the same
// response cannot be "ready" in one place and "unavailable" in another.
export function indexView({ indexer, health, identity, applied } = {}) {
  const target = indexer?.fullHeight ?? applied;
  const indexed = indexer?.indexedHeight;
  const percent = Number.isFinite(indexed) && indexed >= 0 && target > 0 ? Math.max(0, Math.min(100, indexed / target * 100)) : null;
  const view = (state, label, note) => ({ state, label, note, percent });
  if (indexer?.status === 'halted' || health?.status === 'halted') return view('error', 'Halted', health?.halt_reason ? `Reason: ${health.halt_reason}` : 'Address, box and token searches may be incomplete.');
  if (health?.repair?.pending) return view('repair', 'Repairing', 'Some searches may be incomplete until the repair finishes.');
  if (health?.repair?.skipped > 0) return view('repair', 'Incomplete', 'A repair had to skip some boxes. Search results may be incomplete.');
  if (identity?.extra_index_enabled === false) return view('disabled', 'Off', 'Address, box and token searches need the optional index.');
  if (!indexer) return view('unknown', 'Unavailable', 'The node has not reported an index status.');
  // An index with nothing to index reports "caught up"; that is not readiness.
  if (target === 0 || applied === 0) return view('waiting', 'Waiting for blocks', 'Indexing starts when the first block is applied.');
  // The two reads are separate, so around a new block one may lag the other.
  const healthy = health?.status === 'caught_up' || (health?.status === 'syncing' && target - health.indexed_height <= 3);
  if (indexer.status === 'caughtUp' && !healthy) return view('unknown', 'Unconfirmed', 'The index health check has not answered yet.');
  if (indexer.status === 'caughtUp' && percent === 100) return view('done', 'Ready', 'Address, box and token searches are ready.');
  if (percent == null) return view('unknown', 'Unavailable', 'The node has not reported an index height.');
  return view('progress', 'Indexing', 'Address, box and token searches are incomplete until it catches up.');
}

export function indexStatusCopy(disabled, stale, indexer) {
  if (disabled) return 'Search index disabled by configuration.';
  if (stale) return 'Search index status unavailable. Any retained index condition is last reported, not confirmed current.';
  if (indexer.status === 'caught_up') return indexer.full_height === 0 ? 'Search index: waiting for the first applied block.' : 'Search index: caught up.';
  return `Search index: ${indexer.status || 'unknown'}.`;
}

// Shown on the Mining page while mining is off. The setup wizard and the
// bundled config already have a [mining] table, and TOML refuses a second one.
export function miningGuide(network) {
  const first = network === 'mainnet' ? '9' : network ? '3' : '';
  return {
    intro: 'To hand out work to miners, set these values in the [mining] table of ergo-node.toml with your own reward address, then restart the node. Add the table if the file has none.',
    config: `[mining]\nenabled = true\nminer_reward_address = "${first}..."`,
    steps: [
      `Use an address from your own wallet${first ? `; on ${network} it starts with ${first}` : ''}. The node itself needs no wallet.`,
      'The node starts serving work once it is at the chain tip.',
      'GPU miners connect through a stratum server that asks this node for work.',
    ],
    linkText: 'Mining configuration reference ↗',
    link: 'https://github.com/arkadianet/ergo/blob/main/docs/configuration.md#mining',
  };
}
