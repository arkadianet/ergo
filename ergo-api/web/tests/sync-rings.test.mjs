import { test } from 'node:test';
import assert from 'node:assert/strict';
import { syncLayers, networkHeight, syncPhase, ProgressMeter, timeLeft, percentText, stallState, tipCopy } from '../js/sync-rings.js';
import { nodeGuidance } from '../js/node-guidance.js';

const ready = { reachable: true, status: { sync_state: 'at_tip', best_full_block_height: 100, best_header_height: 100 }, sync: { headers_chain_synced: true }, indexerHealth: { status: 'caught_up' }, indexer: { status: 'caughtUp', indexedHeight: 100, fullHeight: 100 } };

test('the three bands only form a ready ring when all stages are ready', () => {
  assert.deepEqual(syncLayers(ready).map((r) => r.state), ['done', 'done', 'done']);
  const indexing = syncLayers({ ...ready, indexer: { status: 'syncing', indexedHeight: 80, fullHeight: 100 } });
  assert.equal(indexing[2].percent, 80);
  assert.equal(indexing[2].state, 'progress');
  assert.equal(indexing[2].text, '80.00%');
});

test('header discovery is unknown, and blocks and index measure against the same height', () => {
  const layers = syncLayers({ ...ready, status: { sync_state: 'syncing', best_header_height: 200, best_full_block_height: 100 }, sync: { headers_chain_synced: false }, indexer: { status: 'syncing', indexedHeight: 90, fullHeight: 100 } });
  assert.equal(layers[0].percent, null);
  assert.equal(layers[0].text, 'Discovering');
  assert.equal(layers[1].percent, 50);
  assert.equal(layers[2].percent, 45);
  const caughtUp = syncLayers({ ...ready, status: { sync_state: 'syncing', best_header_height: 200, best_full_block_height: 100 } });
  assert.deepEqual([caughtUp[2].state, caughtUp[2].text], ['progress', '50.00%']);
  assert.equal(syncLayers({})[1].percent, null);
});

test('stale, disabled, halted and repairing stages never claim completion', () => {
  assert.ok(syncLayers({ ...ready, reachable: false }).every((r) => r.state === 'stale'));
  assert.equal(syncLayers({ ...ready, identity: { extra_index_enabled: false } })[2].state, 'disabled');
  assert.equal(syncLayers({ ...ready, indexerHealth: { status: 'halted' } })[2].state, 'error');
  assert.equal(syncLayers({ ...ready, indexerHealth: { repair: { pending: true } } })[2].state, 'repair');
  assert.equal(syncLayers({ ...ready, status: { ...ready.status, apply_wedged: true } })[1].state, 'error');
  assert.notEqual(syncLayers({ ...ready, status: { ...ready.status, sync_state: 'syncing' } })[1].state, 'done');
});

test('rounding never turns incomplete measured progress into 100 percent', () => {
  const layers = syncLayers({ ...ready, indexer: { status: 'syncing', indexedHeight: 999999, fullHeight: 1000000 } });
  assert.equal(layers[2].text, '99.99%');
});

test('the block ring recovers only after applied blocks pass the rejection height', () => {
  const status = { ...ready.status, last_block_apply_error: { height: 100, age_ms: 10_800_000 } };
  assert.equal(syncLayers({ ...ready, status })[1].state, 'error');
  status.best_header_height = 101;
  assert.equal(syncLayers({ ...ready, status })[1].state, 'error');
  status.best_full_block_height = 101;
  assert.equal(syncLayers({ ...ready, status })[1].state, 'done');
  assert.equal(syncLayers({ ...ready, status: { ...status, apply_wedged: true } })[1].state, 'error');
  assert.equal(syncLayers({ ...ready, status, reachable: false })[1].state, 'stale');
});

test('a failed health read leaves the caught-up search ring unavailable', () => {
  const index = syncLayers({ ...ready, indexerHealth: null })[2];
  assert.equal(index.state, 'unknown');
  assert.equal(index.text, 'Unavailable');
});

const DAY = 86_400_000;
const syncing = (over = {}) => ({ status: { sync_state: 'syncing', best_header_height: 943_245, best_full_block_height: 0 }, sync: { headers_chain_synced: false },
  position: { median_peer_height: 1_944_459, peers_sampled: 36 }, identity: {}, ...over });

test('the header target is the peer median, or block times when too few peers answer', () => {
  const now = 1_700_000_000_000;
  assert.deepEqual(networkHeight({ position: { median_peer_height: 500, peers_sampled: 3 }, best: 100 }, now), { height: 500, source: 'peers' });
  const tip = { best_header: { height: 100, timestamp_unix_ms: now - DAY } };
  // A median from two peers, or one that is not ahead of us, proves nothing.
  for (const position of [{ median_peer_height: 500, peers_sampled: 2 }, { median_peer_height: 90, peers_sampled: 30 }, null]) {
    assert.deepEqual(networkHeight({ position, tip, info: { target_block_interval_ms: 120_000 }, best: 100 }, now), { height: 820, source: 'time' });
  }
  assert.equal(networkHeight({ best: 100 }, now), null);
});

test('a genesis sync measures headers against the network, not blocks against local headers', () => {
  const phase = syncPhase(syncing());
  assert.equal(phase.id, 'headers');
  assert.equal(phase.target, 1_944_459);
  assert.equal(phase.remaining, 1_944_459 - 943_245);
  assert.equal(Math.round(phase.percent), 49);
  const layers = syncLayers({ ...syncing(), headerTarget: phase.network.height });
  assert.equal(layers[0].text, '48.50%');
  assert.equal(layers[1].text, 'Not started');
  // The same without an answer from /sync, which a limited reader may miss.
  assert.equal(syncPhase({ ...syncing(), sync: null }).id, 'headers');
});

test('blocks follow headers, then the search index, then the tip', () => {
  const status = { sync_state: 'syncing', best_header_height: 1000, best_full_block_height: 400 };
  assert.deepEqual([syncPhase({ status, sync: { headers_chain_synced: true } })].map((p) => [p.id, p.target, p.percent]), [['blocks', 1000, 40]]);
  const tip = { sync_state: 'at_tip', best_header_height: 1000, best_full_block_height: 1000 };
  const index = { indexer: { status: 'syncing', indexedHeight: 600, fullHeight: 1000 }, indexerHealth: { status: 'syncing' } };
  assert.equal(syncPhase({ status: tip, sync: { headers_chain_synced: true }, ...index }).id, 'index');
  assert.equal(syncPhase({ status: tip, sync: { headers_chain_synced: true } }).id, 'tip');
  // One block behind right after a new block is not a phase of its own.
  const step = { indexer: { status: 'syncing', indexedHeight: 999, fullHeight: 1000 }, indexerHealth: { status: 'syncing', indexed_height: 999 } };
  assert.equal(syncPhase({ status: tip, sync: { headers_chain_synced: true }, ...step }).id, 'tip');
  assert.equal(syncPhase({}), null);
});

test('snapshot sync counts chunks and has no percentage before the download', () => {
  const boot = { phase: 'downloading_chunks', chunks_received: 4096, chunks_total: 16384, popow_phase: 'applied' };
  const status = { sync_state: 'stalled', best_header_height: 1_932_288, best_full_block_height: 0, bootstrap: boot };
  const phase = syncPhase({ status });
  assert.deepEqual([phase.id, phase.unit, phase.percent, phase.remaining], ['snapshot', 'chunks', 25, 12288]);
  assert.equal(syncPhase({ status: { ...status, bootstrap: { phase: 'discovery', chunks_received: 0, chunks_total: 0 } } }).percent, null);
  assert.equal(syncPhase({ status: { ...status, bootstrap: { phase: 'discovery', popow_phase: 'requesting' } } }).id, 'proof');
  assert.equal(syncPhase({ status: { ...status, bootstrap: { phase: 'post_install_catchup' } }, sync: { headers_chain_synced: true } }).id, 'blocks');
});

test('a rate needs ten seconds and never spans a restart, a phase change or a gap', () => {
  const meter = new ProgressMeter();
  meter.record('headers', 100, 0);
  meter.record('headers', 300, 5_000);
  assert.equal(meter.rate(5_000), null);
  meter.record('headers', 500, 10_000);
  assert.deepEqual(meter.rate(10_000), { perSecond: 40, seconds: 10 });
  assert.equal(meter.advancing(10_000), true);
  assert.equal(meter.advancing(80_000), false);
  for (const [key, value, at] of [['headers', 50, 15_000], ['blocks', 5000, 15_000], ['headers', 9000, 200_000]]) {
    const copy = Object.assign(new ProgressMeter(), { key: meter.key, samples: [...meter.samples], advancedAt: meter.advancedAt });
    copy.record(key, value, at);
    assert.equal(copy.samples.length, 1);
    assert.equal(copy.rate(at), null);
  }
});

const stalledBoot = (phase) => ({ sync_state: 'stalled', best_header_height: 1_932_288, best_full_block_height: 0, bootstrap: { phase, popow_phase: 'applied', chunks_received: 700, chunks_total: 16384 } });

test('a snapshot step with nothing to count follows the stall label', () => {
  const judge = (name, sync_state) => {
    const status = { ...stalledBoot(name), sync_state, peer_count: 4 };
    const stall = stallState({ phase: syncPhase({ status }), status, meter: new ProgressMeter() }, 600_000);
    return [stall, nodeGuidance({ reachable: true, status, stall })];
  };
  for (const name of ['discovery', 'manifest_requested', 'manifest_verified', 'reconstructing', 'installing']) {
    const [stall, guidance] = judge(name, 'syncing');
    assert.equal(stall, 'uncounted');
    assert.equal(guidance.tone, 'neutral');
  }
  assert.equal(judge('discovery', 'stalled')[1].title, 'No state snapshot found yet');
  assert.equal(judge('manifest_requested', 'stalled')[1].title, 'Investigate the sync stall');
});

test('a long search for a snapshot stays reported while new blocks clear the label', () => {
  const started = 1_000_000;
  const status = { ...stalledBoot('discovery'), sync_state: 'syncing' };
  status.bootstrap.started_unix_ms = started;
  const judge = (sync, now) => stallState({ phase: syncPhase({ status, sync }), status, meter: new ProgressMeter() }, now);
  assert.equal(judge({ headers_chain_synced: true }, started + 301_000), 'stopped');
  assert.equal(judge({ headers_chain_synced: true }, started + 200_000), 'uncounted');
  // Headers after the proof come first and may take a while.
  assert.equal(judge({ headers_chain_synced: false }, started + 900_000), 'uncounted');
});

test('a node that has just started is connecting, not cut off', () => {
  const status = { sync_state: 'disconnected', peer_count: 0, best_header_height: 100, best_full_block_height: 100, uptime_seconds_live: 5 };
  const phase = syncPhase({ status });
  assert.deepEqual([phase.id, phase.value], ['connect', null]);
  assert.equal(stallState({ phase, status, meter: new ProgressMeter() }), 'none');
  assert.equal(nodeGuidance({ reachable: true, status }).tone, 'neutral');
  status.uptime_seconds_live = 90;
  assert.notEqual(syncPhase({ status }).id, 'connect');
  assert.equal(nodeGuidance({ reachable: true, status }).title, 'Restore network connectivity');
});

test('with every known block applied the missing headers are named', () => {
  const status = { sync_state: 'syncing', peer_count: 4, best_header_height: 100, best_full_block_height: 100 };
  const phase = syncPhase({ status, sync: { headers_chain_synced: true } });
  assert.deepEqual([phase.idle, phase.title], [true, 'Waiting for new headers']);
});

test('before the first header the blocks have not started', () => {
  const layers = syncLayers({ status: { sync_state: 'syncing', best_header_height: 0, best_full_block_height: 0 }, sync: { headers_chain_synced: false } });
  assert.equal(layers[1].text, 'Not started');
  // The first status can arrive before the first answer about headers.
  assert.equal(syncLayers({ status: { best_header_height: 0, best_full_block_height: 0 } })[0].text, 'Discovering');
});

test('a stop is reported only after this page has watched it', () => {
  const status = stalledBoot('downloading_chunks');
  const phase = syncPhase({ status });
  const meter = new ProgressMeter();
  const at = (now, value, s = status) => { meter.record(phase.id, value, now); return stallState({ phase, status: s, meter }, now); };
  assert.equal(stallState({ phase, status, meter }, 0), 'checking');
  assert.equal(at(0, 700), 'checking');
  assert.equal(at(5_000, 700), 'checking');
  assert.equal(at(10_000, 740), 'moving');
  for (let now = 20_000; now <= 70_000; now += 10_000) assert.equal(at(now, 740), 'moving');
  assert.equal(at(80_000, 740), 'stopped');
  assert.equal(at(90_000, 741), 'moving');
  // A hidden tab saw nothing in between, so it starts over.
  assert.equal(stallState({ phase, status, meter }, 400_000), 'checking');
  assert.equal(at(400_000, 741), 'checking');
});

test('headers that stop far below the network are reported without the label', () => {
  const input = syncing({ status: { sync_state: 'syncing', best_header_height: 1_932_288, best_full_block_height: 1_932_287 } });
  const run = (phase) => {
    const meter = new ProgressMeter();
    let last;
    for (let now = 0; now <= 180_000; now += 10_000) {
      if (now === 180_000) assert.equal(last, 'checking');
      meter.record(phase.id, phase.value, now);
      last = stallState({ phase, status: input.status, meter }, now);
    }
    return last;
  };
  assert.equal(run(syncPhase(input)), 'stopped');
  // A few blocks short of the tip, three quiet minutes are ordinary.
  assert.equal(run(syncPhase({ status: { sync_state: 'syncing', best_header_height: 1000, best_full_block_height: 995 }, sync: { headers_chain_synced: true } })), 'checking');
});

test('time left is coarse and absent when nothing moves', () => {
  assert.equal(timeLeft(1000, 0), null);
  assert.equal(timeLeft(0, 10), null);
  assert.equal(timeLeft(600, 10), 'about a minute');
  assert.equal(timeLeft(24_000, 10), 'about 40 min');
  assert.equal(timeLeft(114_000, 10), 'about 3 h 10 min');
  assert.equal(timeLeft(3_456_000, 10), 'about 4 days');
  assert.equal(percentText(99.9999), '99.99%');
});

test('a node that installs a snapshot sends no status and is not called stopped', () => {
  // As seen on mainnet: the last status before the install, 50 seconds later.
  const last = { sync_state: 'syncing', peer_count: 45, best_header_height: 1_947_796, best_full_block_height: 0, snapshot_age_ms: 900,
    bootstrap: { phase: 'downloading_chunks', chunks_received: 16_383, chunks_total: 16_384 } };
  const sync = { headers_chain_synced: true };
  assert.equal(syncPhase({ status: last, sync }).value, 16_383);
  const status = { ...last, snapshot_age_ms: 51_658 };
  const phase = syncPhase({ status, sync });
  assert.equal(phase.title, 'Installing the chain state');
  assert.equal(phase.percent, null);
  assert.equal(phase.arrived, true);
  assert.equal(stallState({ phase, status, meter: new ProgressMeter() }, 600_000), 'uncounted');
  // An old status early in the download is not an install.
  const early = syncPhase({ status: { ...status, bootstrap: { ...status.bootstrap, chunks_received: 5_000 } }, sync });
  assert.equal(early.title, 'Downloading the state snapshot');
});

test('at the tip, the index is called current only once it is', () => {
  const state = (indexed, status = 'caughtUp') => ({ applied: 100, indexer: { status, indexedHeight: indexed, fullHeight: 100 }, indexerHealth: { status: status === 'caughtUp' ? 'caught_up' : status, indexed_height: indexed } });
  assert.equal(tipCopy(state(100)), 'Blocks and search index are current.');
  // The tip step allows the index three blocks. That is not "current".
  for (const indexed of [97, 99]) {
    assert.match(tipCopy(state(indexed, 'syncing')), /^Blocks are current\. The search index is finishing/);
  }
  assert.match(tipCopy({ applied: 100, identity: { extra_index_enabled: false } }), /Search index: off/);
});
