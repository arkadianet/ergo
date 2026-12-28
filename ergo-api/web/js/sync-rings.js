// Sync progress as the dashboard shows it: the three measured stages, the one
// phase the node is working on now, and its rate and time left. Pure functions
// over API responses; overview.js paints them.
import { hasActiveNodeIssue, isConnecting } from './node-guidance.js';
import { indexView } from './capabilities.js';

const percentOf = (value, target) => Number.isFinite(value) && value >= 0 && target > 0
  ? Math.max(0, Math.min(100, value / target * 100)) : null;
const positive = (n) => Number.isFinite(n) && n > 0 ? n : null;

// Never round an incomplete stage up to 100%.
export function percentText(percent, digits = 2) {
  if (percent == null) return '—';
  const scale = 10 ** digits;
  return `${(Math.floor(percent * scale) / scale).toFixed(digits)}%`;
}

export function syncLayers({ status, sync, indexer, indexerHealth, identity, reachable, headerTarget }) {
  const height = status?.best_full_block_height ?? sync?.best_full_block_height;
  const headers = status?.best_header_height ?? sync?.best_header_height;
  const blocked = hasActiveNodeIssue(status);
  const headersDone = sync?.headers_chain_synced === true;
  // Until headers are complete, the network height is the honest block target.
  const target = headersDone ? headers : Math.max(headers || 0, headerTarget || 0);
  const blockPercent = percentOf(height, target);
  const index = indexView({ indexer, health: indexerHealth, identity, applied: height });
  // While blocks are missing, an index that holds every applied block is not
  // finished either. Both bars then measure the same way.
  if (['progress', 'done'].includes(index.state) && blockPercent != null && blockPercent < 100) {
    index.state = 'progress';
    index.percent = percentOf(indexer.indexedHeight, target);
  }
  const layers = [
    { id: 'headers', label: 'Headers', position: 'outer', height: headers, percent: headersDone ? 100 : percentOf(headers, headerTarget),
      state: headersDone ? 'done' : sync?.headers_chain_synced === false || headers === 0 ? (headerTarget ? 'progress' : 'discovering') : 'unknown' },
    { id: 'blocks', label: 'Blocks', position: 'middle', height, percent: blockPercent,
      state: blocked ? 'error' : (status?.sync_state === 'stalled' && height !== 0) || (status?.sync_state === 'disconnected' && !isConnecting(status)) ? 'paused' : status?.sync_state === 'at_tip' && !status?.bootstrap && blockPercent === 100 ? 'done' : height === 0 ? 'waiting' : blockPercent == null ? 'unknown' : 'progress' },
    { id: 'index', label: 'Search index', position: 'inner', height: indexer?.indexedHeight, percent: index.percent, state: index.state },
  ];
  const names = { done: 'Ready', discovering: 'Discovering', unknown: 'Unavailable', error: 'Needs attention', repair: 'Repair needed', disabled: 'Disabled', paused: 'Paused', stale: 'Last known', waiting: 'Not started' };
  for (const layer of layers) {
    if (layer.id === 'index' && layer.state === 'waiting') layer.text = 'Waiting for blocks';
    if (reachable === false) { layer.state = 'stale'; layer.text = names.stale; }
    layer.text ||= names[layer.state] || percentText(layer.percent);
  }
  return layers;
}

// Where the header chain should end. Peers report heights, so their median is
// used once enough of them do. Otherwise the best header's own timestamp says
// how many block intervals remain. Either way it is an estimate.
export function networkHeight({ position, tip, info, best }, now = Date.now()) {
  const local = positive(best) || 0;
  const median = positive(position?.median_peer_height);
  if (median && position.peers_sampled >= 3 && median > local) return { height: median, source: 'peers' };
  const stamp = positive(tip?.best_header?.timestamp_unix_ms);
  const at = positive(tip?.best_header?.height);
  if (stamp && at) {
    const interval = positive(info?.target_block_interval_ms) || 120000;
    const height = at + Math.max(0, Math.floor((now - stamp) / interval));
    return { height: Math.max(height, local), source: 'time' };
  }
  return null;
}

// Heights observed by this page. A decrease (reorg, restart), a different
// subject or a long gap starts over, so none of them can fake a rate.
export class ProgressMeter {
  constructor({ windowMs = 180000, gapMs = 60000, minimumMs = 10000 } = {}) {
    Object.assign(this, { windowMs, gapMs, minimumMs, key: null, samples: [], advancedAt: null, since: null });
  }
  record(key, value, now = Date.now()) {
    const last = this.samples.at(-1);
    if (key !== this.key || !Number.isFinite(value) || (last && (value < last.value || now - last.time > this.gapMs))) {
      this.key = key; this.samples = []; this.advancedAt = null; this.since = now;
      if (!Number.isFinite(value)) return;
    } else if (last && value > last.value) this.advancedAt = now;
    if (last && this.samples.length && now - last.time < 1000) return;
    this.samples.push({ value, time: now });
    this.samples = this.samples.filter((s) => now - s.time <= this.windowMs);
  }
  rate(now = Date.now()) {
    const first = this.samples[0], last = this.samples.at(-1);
    if (!first || now - last.time > this.gapMs || last.time - first.time < this.minimumMs) return null;
    const seconds = (last.time - first.time) / 1000;
    return { perSecond: (last.value - first.value) / seconds, seconds: Math.round(seconds) };
  }
  // How long this page has watched without seeing an advance, or null when its
  // observation is missing or too old to say.
  quietMs(now = Date.now()) {
    const last = this.samples.at(-1);
    return !last || now - last.time > this.gapMs ? null : now - (this.advancedAt ?? this.since);
  }
  advancing(now = Date.now()) { return this.advancedAt != null && now - this.advancedAt <= this.gapMs; }
}

// One meter for every page, so opening another page does not start over.
export const syncMeter = new ProgressMeter();

const LABELLED_STALL_MS = 60000;
const UNLABELLED_STALL_MS = 180000;
const FAR_BEHIND = 720; // blocks, about a day
const SNAPSHOT_SEARCH_MS = 300000;

// Whether the running step has stopped, judged by what this page has seen. After
// the first block the node's 'stalled' label can mean only that no block was
// applied recently, which is normal while headers arrive, so where this page
// has a number to watch the label just shortens the wait. A snapshot step with
// no number is judged by the label, which allows for phase changes and local
// work on the snapshot. The search for a snapshot is judged by its length once
// the headers are in: the label clears for a while with every new block.
//   none       nothing to watch
//   uncounted  the step reports no number to watch, and the node no stall
//   moving     the number rose within the last minute
//   checking   not watched for long enough
//   stopped    watched, and it did not move
export function stallState({ phase, status, meter = syncMeter }, now = Date.now()) {
  if (!phase || ['connect', 'tip', 'index'].includes(phase.id)) return 'none';
  if (phase.searchingSince > 0 && now - phase.searchingSince > SNAPSHOT_SEARCH_MS) return 'stopped';
  if (phase.value == null) return status?.sync_state === 'stalled' ? 'stopped' : 'uncounted';
  if (meter.key !== phase.id) return 'checking';
  if (meter.advancing(now)) return 'moving';
  const quiet = meter.quietMs(now);
  if (quiet == null) return 'checking';
  if (status?.sync_state === 'stalled') return quiet >= LABELLED_STALL_MS ? 'stopped' : 'checking';
  return quiet >= UNLABELLED_STALL_MS && (phase.unit === 'chunks' || phase.remaining > FAR_BEHIND) ? 'stopped' : 'checking';
}

export function timeLeft(remaining, perSecond) {
  if (!(remaining > 0) || !(perSecond > 0)) return null;
  const seconds = remaining / perSecond;
  if (seconds < 90) return 'about a minute';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `about ${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 10) return `about ${hours} h ${Math.floor(minutes % 60 / 5) * 5} min`;
  if (hours < 48) return `about ${Math.round(minutes / 60)} h`;
  return `about ${Math.round(minutes / 1440)} days`;
}

const PROOF_PHASES = {
  requesting: ['Requesting a chain proof', 'Peers are asked for a compact proof of the header chain.'],
  quorum_met: ['Checking the chain proof', 'Enough peers answered. The node is applying the proof it selected.'],
};
const SNAPSHOT_PHASES = {
  halted: ['Snapshot sync has halted', 'The node stopped the snapshot sync. Check the node logs before restarting.'],
  discovery: ['Looking for a snapshot', 'The node is asking peers which state snapshots they hold.'],
  manifest_requested: ['Requesting the snapshot manifest', 'Peers agree on a snapshot. The node is fetching its list of chunks.'],
  manifest_verified: ['Snapshot manifest checked', 'The manifest matches the block header. The chunk download starts next.'],
  downloading_chunks: ['Downloading the state snapshot', 'The snapshot holds every unspent box at one height. Blocks start after it is installed.'],
  reconstructing: ['Rebuilding the chain state', 'All chunks have arrived. The node is rebuilding the state tree from them.'],
  installing: ['Installing the chain state', 'The rebuilt state is being written to the database.'],
};
// The node publishes no status while it rebuilds and installs, so the last one
// still counts chunks. That can last minutes and is not a download that stopped.
const INSTALLING = ['Installing the chain state', 'The snapshot has arrived. The node is writing it to its database and sends no new figures until that is done, which can take minutes.'];
const installsSilently = (status, boot) => status.snapshot_age_ms > 8000 && boot.chunks_received >= 0.98 * boot.chunks_total;

// What the Overview says once every block is applied. The index may still be
// finishing the newest of them, and then searches are not complete.
export function tipCopy({ indexer, indexerHealth, identity, applied }) {
  const index = indexView({ indexer, health: indexerHealth, identity, applied });
  if (index.state === 'done') return 'Blocks and search index are current.';
  if (index.state === 'progress') return 'Blocks are current. The search index is finishing the newest ones.';
  return `Blocks are current. Search index: ${index.label.toLowerCase()}. ${index.note}`;
}

// The one thing the node is working on. `unit` names what is counted; a phase
// without a target has no percentage and says so instead of showing 0%.
export function syncPhase({ status, sync, indexer, indexerHealth, identity, tip, position, info }, now = Date.now()) {
  if (!status) return null;
  const headers = status.best_header_height ?? 0, blocks = status.best_full_block_height ?? 0;
  const network = networkHeight({ position, tip, info, best: headers }, now);
  const phase = (id, title, copy, value, target, unit, extra = {}) => ({
    id, title, copy, value, target, unit, percent: percentOf(value, target),
    remaining: target != null && Number.isFinite(value) ? Math.max(0, target - value) : null, network, ...extra,
  });
  if (isConnecting(status)) return phase('connect', 'Connecting to peers', 'The node has just started and is looking for peers. This usually takes a few seconds.', null, null, null);
  const boot = status.bootstrap;
  if (boot && boot.phase !== 'post_install_catchup' && boot.popow_phase !== 'abandoned') {
    const proof = PROOF_PHASES[boot.popow_phase];
    if (proof && !(boot.chunks_received > 0)) return phase('proof', ...proof, null, null, null);
    const downloading = boot.phase === 'downloading_chunks' && boot.chunks_total > 0;
    const counted = downloading && !installsSilently(status, boot);
    const [title, copy] = downloading && !counted ? INSTALLING
      : SNAPSHOT_PHASES[boot.phase] || ['Preparing the chain state', 'The node is syncing from a state snapshot.'];
    const arrived = (downloading && !counted) || ['reconstructing', 'installing'].includes(boot.phase);
    return phase('snapshot', title, copy, counted ? boot.chunks_received : null, counted ? boot.chunks_total : null, 'chunks',
      { boot, arrived, searchingSince: boot.phase === 'discovery' && sync?.headers_chain_synced ? boot.started_unix_ms : 0 });
  }
  const headersMissing = network ? network.height - headers : 0;
  // Close to the tip headers and blocks arrive together, so the header phase
  // only counts as its own step while a real backlog remains.
  if (sync?.headers_chain_synced !== true && (headersMissing > 720 || headers === 0)) {
    return phase('headers', headers ? 'Downloading block headers' : 'Looking for block headers', 'Headers come first. Blocks are downloaded and checked after them.',
      headers, network?.height ?? null, 'headers', { step: 1, steps: 2, approximate: true });
  }
  if (status.sync_state !== 'at_tip' || blocks < headers - 2) {
    // Nothing left to apply, yet not at the tip: newer headers are missing.
    if (blocks > 0 && blocks >= headers) return phase('blocks', 'Waiting for new headers', 'Every block this node knows of is applied. It is asking its peers for newer ones.',
      blocks, headers, 'blocks', { idle: true });
    return phase('blocks', 'Applying blocks', blocks ? 'The node is working through the chain in order.' : 'Headers are in place. The first blocks are on their way.',
      blocks, sync?.headers_chain_synced === false && network ? network.height : headers, 'blocks',
      boot ? {} : { step: 2, steps: 2 });
  }
  const index = indexView({ indexer, health: indexerHealth, identity, applied: blocks });
  // Every new block leaves the index a step behind for a second or two.
  if (index.state === 'progress' && (indexer.fullHeight ?? blocks) - indexer.indexedHeight > 3) {
    return phase('index', 'Building the search index', 'Blocks are at the chain tip. Address, box and token searches stay incomplete until the index catches up.',
      indexer.indexedHeight, indexer.fullHeight ?? blocks, 'blocks indexed');
  }
  return phase('tip', 'Your node is up to date', '', blocks, headers, 'blocks');
}
