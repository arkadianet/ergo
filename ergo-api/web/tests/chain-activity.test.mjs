import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
const { summarizeBlocks, eventDescription, nodeEvents, createEventFeed } = await import('../js/chain-activity.js');
const { groupMiners } = await import('../js/miners.js');
const { ergText, difficultyText, hashrateText, agoText } = await import('../js/format.js');
const block = (height, ts = height * 120000) => ({ height, timestamp_unix_ms: ts, transaction_count: 2, size_bytes: 1000 });

test('sample totals and intervals describe the applied blocks', () => {
  const sample = summarizeBlocks([block(12), block(10), block(11)]);
  assert.deepEqual(sample.blocks.map((b) => b.height), [12, 11, 10]);
  assert.equal(sample.transactions, 6);
  assert.equal(sample.averageSize, 1000);
  assert.equal(sample.averageInterval, 120);
  assert.equal(sample.intervalCount, 2);
});

test('missing data is not rendered as zero activity', () => {
  for (const recent of [null, []]) {
    const sample = summarizeBlocks(recent);
    assert.equal(sample.transactions, null);
    assert.equal(sample.averageSize, null);
    assert.equal(sample.averageInterval, null);
  }
  const sample = summarizeBlocks([{ ...block(10), transaction_count: null, size_bytes: null }, block(9)]);
  assert.equal(sample.transactions, null);
  assert.equal(sample.averageSize, null);
  assert.equal(summarizeBlocks([{ ...block(10), transaction_count: 0, size_bytes: 0 }]).transactions, 0);
});

test('gaps, duplicate heights and backwards timestamps do not invent intervals', () => {
  const sample = summarizeBlocks([block(15), block(15), block(13), block(12, 2000000), block(11, 0)]);
  assert.equal(sample.blocks.length, 4);
  assert.equal(sample.intervalCount, 0);
  assert.equal(sample.averageInterval, null);
  const tail = summarizeBlocks(Array.from({ length: 20 }, (_, i) => block(i + 1)));
  assert.equal(tail.blocks.length, 10);
  assert.equal(tail.blocks[0].height, 20);
});

test('reorg details retain their meaning and diagnostic events remain explicit', () => {
  const reorg = eventDescription({ kind: 'reorg', height: 123, depth: 2, returned_txs_total: 0 });
  assert.match(reorg.detail, /2 blocks rolled back/);
  assert.match(reorg.detail, /0 transactions returned/);
  assert.doesNotMatch(eventDescription({ kind: 'reorg', height: 123 }).detail, /rolled back/);
  assert.equal(eventDescription({ kind: 'sync_wedged' }).tone, 'error');
  assert.equal(eventDescription({ kind: 'shadow_divergence' }).tone, 'error');
});

test('index events are worded and unknown details pass through', () => {
  assert.doesNotMatch(eventDescription({ kind: 'indexer_status', detail: 'caught_up' }).detail, /caught_up/);
  assert.equal(eventDescription({ kind: 'indexer_status', detail: 'halted' }).tone, 'error');
  assert.equal(eventDescription({ kind: 'indexer_status', detail: 'repairing 5' }).detail, 'repairing 5');
});

test('addresses of one pool count as one miner', () => {
  const groups = groupMiners([
    { address: '9giun3ba4ZnPvxYdXpk89XvwWkmWqJNQpGxgTRz932PajDPjE2z', pk: 'b', count: 16 },
    { address: '9unlabeled', pk: 'c', count: 40 },
    { address: '9gLHUWsNSjEi957E23ChviPKGnD76DoMuNg5ykjrvrvTBZTo5qv', pk: 'a', count: 120 },
    { address: null, pk: 'd', count: 1 }, { address: null, pk: 'e', count: 1 },
  ]);
  assert.deepEqual(groups.map((g) => [g.label, g.count, g.addresses]), [['HeroMiners', 136, 2], [null, 40, 1], [null, 1, 1], [null, 1, 1]]);
  assert.equal(groups[0].pk, 'a');
  assert.deepEqual(groupMiners(undefined), []);
});

test('amounts, difficulty and ages read as people write them', () => {
  assert.equal(ergText('97096056000000000', 0), '97,096,056 ERG');
  assert.equal(ergText('225862298456'), '225.8622 ERG');
  assert.equal(ergText('3000000000'), '3 ERG');
  assert.equal(difficultyText('54458440482816'), '54.46 T');
  assert.equal(hashrateText(4.8e11), '480.00 GH/s');
  const now = 1_800_000_000_000, day = 86_400_000;
  assert.equal(agoText(now - 65_000, now), '1m 5s ago');
  assert.equal(agoText(now - 12 * day, now), '12 days ago');
  assert.equal(agoText(now - 2033 * day, now), '5.5 years ago');
});

test('the event panel points to the block list only where there is one', () => {
  const element = () => ({ children: [], dataset: {}, textContent: '', append(...kids) { this.children.push(...kids); } });
  globalThis.document = { createElement: element };
  const text = (node) => [node.textContent, ...node.children.map(text)].join(' ');
  const event = { kind: 'peer_connected', addr: '203.0.113.7:9030', unix_ms: 1, seq: 1 };
  for (const feed of [{ items: [] }, { items: [event] }]) {
    assert.match(text(nodeEvents(feed, { hasBlocks: true })), /recent chain activity/);
    assert.doesNotMatch(text(nodeEvents(feed, { hasBlocks: false })), /shown above|listed under/);
  }
  assert.match(text(nodeEvents({ items: [event] }, { reachable: false })), /Last known data/);
  delete globalThis.document;
});

test('the event feed starts over with another node process', async () => {
  let history = [{ seq: 1, kind: 'a' }, { seq: 2, kind: 'b' }];
  const cursors = [];
  const read = createEventFeed(async (since) => {
    cursors.push(since);
    return history && { latest_seq: history.at(-1).seq, items: history.filter((e) => e.seq > since) };
  });
  const kinds = (feed) => feed.items.map((e) => e.kind).join('');
  assert.equal(kinds(await read(1000)), 'ab');
  history.push({ seq: 3, kind: 'c' });
  assert.equal(kinds(await read(1000)), 'abc');
  // Restarted, and already as far as the old cursor: only the process tells.
  history = [{ seq: 1, kind: 'x' }, { seq: 2, kind: 'y' }, { seq: 3, kind: 'z' }];
  assert.equal(kinds(await read(2000)), 'xyz');
  // A smaller number gives a restart away before the start time is known.
  history = [{ seq: 1, kind: 'n' }];
  assert.equal(kinds(await read(2000)), 'n');
  assert.deepEqual(cursors, [0, 2, 0, 3, 0]);
  // A failed read keeps the cursor.
  history = null;
  assert.equal(await read(2000), null);
  history = [{ seq: 1, kind: 'n' }, { seq: 2, kind: 'm' }];
  assert.equal(kinds(await read(2000)), 'nm');
});
