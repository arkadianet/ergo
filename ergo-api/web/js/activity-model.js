// Pure interpretation of operator evidence. Log severity describes an occurrence,
// not a current health verdict. Only status/coded lifecycle evidence establishes
// recovery; neither silence nor a reconnect can do so.
import { blockRejectionState, isConnecting } from './node-guidance.js';

export const BUFFER_CAP = 2048;
const BYTE_CAP = 4 * 1024 * 1024;
const GROUP_WINDOW_MS = 5 * 60 * 1000;
const decimal = (v) => typeof v === 'string' && /^\d{1,20}$/.test(v) && BigInt(v) <= 18446744073709551615n;
const compare = (a, b) => BigInt(a.seq) < BigInt(b.seq) ? -1 : BigInt(a.seq) > BigInt(b.seq) ? 1 : 0;

export class ActivityBuffer {
  constructor() { this.clear(); }
  clear() {
    this.session = null; this.cursor = '0'; this.records = []; this.meta = null;
    this.gap = false; this.restarted = false; this.trimmed = false;
  }
  ingest(page) {
    if (!page || typeof page.session_id !== 'string' || !page.session_id ||
      !decimal(page.next_seq) || !decimal(page.latest_seq) || !decimal(page.oldest_seq) || !decimal(page.dropped_total) ||
      !Array.isArray(page.items) || page.items.length > 500 ||
      BigInt(page.next_seq) > BigInt(page.latest_seq) ||
      page.items.some(r => !r || !decimal(r.seq) || typeof r.message !== 'string' || typeof r.target !== 'string' ||
        !['INFO', 'WARN', 'ERROR'].includes(r.level) || !Number.isSafeInteger(r.unix_ms) || r.unix_ms < 0 || r.unix_ms > 8640000000000000 ||
        !r.fields || typeof r.fields !== 'object' || Array.isArray(r.fields) || BigInt(r.seq) > BigInt(page.next_seq))) {
      throw new Error('The node returned an invalid activity page. Retained evidence has not been replaced.');
    }
    const changed = this.session && this.session !== page.session_id;
    if (changed || page.reset) {
      this.records = []; this.cursor = '0'; this.gap = false; this.trimmed = false;
      this.restarted = true;
    }
    // A late/replayed page must never wind the cursor backwards.
    if (!changed && !page.reset && BigInt(page.next_seq) < BigInt(this.cursor)) return 0;
    this.session = page.session_id;
    const seen = new Set(this.records.map(r => r.seq));
    const fresh = page.items.filter(r => !seen.has(r.seq) && seen.add(r.seq));
    this.records = [...this.records, ...fresh].sort(compare);
    this.gap ||= !!page.gap;
    this.cursor = page.next_seq;
    this.meta = { ...page, items: undefined };
    // Bound browser memory independently of server retention and pagination.
    let bytes = 0;
    let start = this.records.length;
    for (; start > 0; start--) {
      const size = new TextEncoder().encode(JSON.stringify(this.records[start - 1])).length;
      if (bytes + size > BYTE_CAP || this.records.length - start >= BUFFER_CAP) break;
      bytes += size;
    }
    if (start > 0) { this.trimmed = true; this.records = this.records.slice(start); }
    return fresh.length;
  }
}

const subsystems = [
  ['wallet', 'Wallet'], ['mining', 'Mining'], ['indexer', 'Index'], ['p2p', 'Network'],
  ['mempool', 'Mempool'], ['sync', 'Sync'], ['state', 'Storage'], ['api', 'API'], ['sigma', 'Validation'], ['validation', 'Validation'],
];
// Height, reason and peer, so a row explains itself before it is opened and rows
// that differ only in the peer can be told apart.
function detailOf(fields) {
  const parts = [];
  if (Number.isFinite(fields.height)) parts.push(`Height ${fields.height}`);
  const reason = fields.reason ?? fields.error ?? fields.err;
  if (typeof reason === 'string' && reason) parts.push(reason);
  if (typeof fields.peer === 'string' && fields.peer) parts.push(`Peer ${fields.peer}`);
  return parts.join(' · ');
}

export function describeRecord(record) {
  const fields = record.fields || {};
  // A bare number is an internal code that means nothing to a reader; it stays
  // in the evidence.
  const code = String(fields.code || fields.event || '').replace(/^\d+$/, '');
  const condition = fields.code === 'node_condition' ? fields.condition : null;
  const state = condition && ['active', 'recovered'].includes(fields.state) ? fields.state : 'recorded';
  const subsystem = condition === 'network' ? 'Network' : condition === 'sync' ? 'Sync' : condition === 'block_rejection' ? 'Validation'
    : subsystems.find(([term]) => record.target.toLowerCase().includes(term))?.[1] || 'Node';
  let title = record.message || code.replaceAll('_', ' ') || 'Node event';
  if (code.startsWith('storage_error')) title = 'Storage operation failed';
  else if (code === 'ad_proofs_mismatch') title = 'Block proof did not match';
  title = title.charAt(0).toUpperCase() + title.slice(1);
  const routine = record.level === 'INFO' && ['heartbeat tick', 'node_gauges', 'chain progress'].includes(record.message);
  return { title, subsystem, code, state, routine, detail: detailOf(fields), level: record.level };
}

// Preserve identity and reason exactly. Only timing, size and counter mechanics are
// ignored in the grouping key; their original values remain in every record.
const volatile = new Set(['age_ms', 'elapsed_ms', 'duration_ms', 'latency_ms', 'attempt', 'retry_count', 'rel_ms', 'bytes', 'count']);
function fingerprint(record) {
  const fields = Object.entries(record.fields).filter(([k]) => !volatile.has(k)).sort(([a], [b]) => a.localeCompare(b));
  return JSON.stringify([record.target, record.level, record.message, fields]);
}

export function groupRecords(records) {
  const groups = [], latest = new Map();
  for (const record of [...records].sort(compare)) {
    const description = describeRecord(record);
    const key = fingerprint(record);
    let group = latest.get(key);
    // Never merge across a backwards wall clock or a lifecycle transition.
    if (!group || description.state !== 'recorded' || record.truncated || group.truncated ||
      record.unix_ms < group.last || record.unix_ms - group.first > GROUP_WINDOW_MS) {
      group = { ...description, id: record.seq, first: record.unix_ms, last: record.unix_ms, lastSeq: record.seq, records: [], truncated: !!record.truncated };
      groups.push(group); latest.set(key, group);
    }
    group.records.push(record); group.last = record.unix_ms; group.lastSeq = record.seq;
  }
  return groups.sort((a, b) => BigInt(a.lastSeq) > BigInt(b.lastSeq) ? -1 : 1);
}

export function filterRecords(records, filters, now = Date.now()) {
  const query = (filters.query || '').trim().toLowerCase();
  const minutes = Number(filters.minutes) || 0;
  return records.filter(record => {
    const d = describeRecord(record);
    return (!filters.level || (filters.level === 'highlights' ? d.level !== 'INFO' || d.state === 'recovered' : filters.level === 'attention' ? d.level !== 'INFO' : d.level === filters.level)) &&
      (!filters.subsystem || d.subsystem === filters.subsystem) &&
      (filters.routine || !d.routine) &&
      (!minutes || record.unix_ms >= now - minutes * 60000) &&
      (!query || `${d.title} ${d.code} ${record.target} ${JSON.stringify(record.fields)}`.toLowerCase().includes(query));
  });
}

// `stall` is stallState() from sync-rings.js, so this page and the Overview agree.
export function currentIssues(status, indexer, stall = status?.sync_state === 'stalled' ? 'stopped' : 'none') {
  status ||= {};
  const issues = [];
  const add = (id, title, detail, action, severity = 'error') => issues.push({ id, title, detail, action, severity });
  if (status.last_storage_error) add('storage', 'Storage needs attention', status.last_storage_error, 'Inspect disk space, permissions and the storage error before restarting. Preserve the file logs.');
  if (status.sync_wedged) add('fork', 'Chain sync is blocked', `The chain forks below the rollback window${status.sync_wedged.fork_below_height != null ? ` at height ${status.sync_wedged.fork_below_height}` : ''}.`, 'Review the deep-fork recovery procedure and node logs before resyncing.');
  if (status.apply_wedged) add('apply', 'Block processing is taking too long', 'The live processing threshold has been exceeded.', 'Inspect processing and storage evidence; a responsive API does not establish chain progress.');
  if (status.shadow?.diverged) add('shadow', 'Reference validation diverged', `${status.shadow.diverged.kind || 'Divergence'} at height ${status.shadow.diverged.height ?? 'unknown'}.`, 'Compare the full block IDs and reference-node evidence.');
  if (blockRejectionState(status) === 'unresolved') add('rejection', 'Block rejection needs review', status.last_block_apply_error.reason || 'The applied chain has not advanced beyond the rejected height.', 'Inspect the rejected block and its reason. Recovery requires applied blocks beyond the rejected height.');
  if (!isConnecting(status) && (status.peer_count === 0 || status.sync_state === 'disconnected')) add('network', 'No peer connections', 'The node cannot follow the network without connected peers.', 'Check the Peers page, network connectivity and configured peer addresses.', 'warn');
  if (stall === 'stopped') add('sync', 'Chain sync has stalled', 'No recent sync progress has been seen.', 'Check peer connectivity and block-processing warnings.', 'warn');
  if (indexer?.status === 'halted') add('index', 'Search indexing is halted', indexer.halt_reason || 'Chain search may be incomplete.', 'Inspect index errors and repair state. Block sync and indexing recover separately.');
  if (indexer?.repair?.pending) add('repair', 'Search index repair is running', 'Indexed results may be incomplete while repair is pending.', 'Watch index progress and retain any repair errors.', 'warn');
  if (indexer?.repair?.skipped > 0) add('skipped', 'Index repair skipped entries', `${indexer.repair.skipped} boxes were skipped.`, 'Inspect index diagnostics before relying on complete search results.', 'warn');
  return issues;
}

export function exportEvidence(records, metadata) {
  return [JSON.stringify({ type: 'activity-export', version: 1, ...metadata, recordCount: records.length }),
    ...records.map(record => JSON.stringify({ type: 'log', ...record }))].join('\n') + '\n';
}
