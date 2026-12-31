import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
const { summarizeRent, rentAccess, loadRentForecast, createRentSource } = await import('../js/storage-rent.js');
const height = 1_881_246;
const id = (n) => n.toString(16).padStart(64, '0');
const tip = { height, header_id: id(99) };
const indexer = { status: 'caught_up', indexed_height: height, full_height: height, repair: { pending: false, skipped: 0 } };
const context = { tip, indexer, identity: { extra_index_enabled: true }, reachable: true };
const box = (n, block, rent, tokens = []) => ({
  box_id: id(n), creation_height: height + block - 1_051_200, rent_owed: String(rent),
  collectable: true, assets: tokens.map((token) => ({ token_id: id(token), amount: 100 })),
});
const page = (items, total = items.length, next = null) => ({ ok: true, status: 200, data: { items, page: { next_cursor: next }, meta: { total } } });
const client = (read) => ({ storageRentMatures: read, sync: async () => ({ best_full_block: tip }), indexerStatus: async () => indexer });

test('rent totals use node estimates, include the next block once and deduplicate token IDs across the window', () => {
  const summary = summarizeRent([
    box(1, 1, 123_456_789, [10, 11]), box(2, 1, 1, [10]), box(3, 720, 20_000_000, [10, 12]),
    { ...box(4, 300, 0, [13]), collectable: false },
  ], height);
  assert.deepEqual(summary.next, { rent: 123_456_790n, boxes: 2, tokens: 2 });
  assert.deepEqual(summary.window, { rent: 143_456_790n, boxes: 4, tokens: 4 });
  assert.equal(summary.excluded, 1);
  assert.equal(summary.fromHeight, height + 1);
  assert.equal(summary.toHeight, height + 720);
});

test('overdue, out-of-window, duplicate and incomplete rows cannot produce an apparent total', () => {
  for (const rows of [
    [box(1, 0, 1)], [box(1, 721, 1)], [box(1, 1, 1), box(1, 2, 2)],
    [{ ...box(1, 1, 1), assets: undefined }], [{ ...box(1, 1, 1), rent_owed: null }],
    [{ ...box(1, 1, 1), collectable: false }],
  ]) assert.throws(() => summarizeRent(rows, height));
});

test('only a healthy current index allows the rent scan', () => {
  assert.equal(rentAccess(context), null);
  assert.equal(rentAccess({ ...context, reachable: false }), 'offline');
  assert.equal(rentAccess({ ...context, identity: { extra_index_enabled: false } }), 'disabled');
  assert.equal(rentAccess({ ...context, indexer: { ...indexer, status: 'syncing' } }), 'syncing');
  assert.equal(rentAccess({ ...context, indexer: { ...indexer, status: 'halted' } }), 'halted');
  assert.equal(rentAccess({ ...context, indexer: { ...indexer, repair: { skipped: 1 } } }), 'degraded');
  assert.equal(rentAccess({ ...context, indexer: { ...indexer, indexed_height: height - 1 } }), 'unavailable');
});

test('all pages are summed and a complete empty response is a real zero', async () => {
  const rows = Array.from({ length: 1025 }, (_, n) => box(n, n % 720 + 1, 1, [10000]));
  const offsets = [];
  const result = await loadRentForecast(client(async (from, to, cursor, limit) => {
    assert.equal(from, height + 1); assert.equal(to, height + 720);
    const offset = Number(cursor ?? 0);
    offsets.push(offset);
    const next = offset + limit < rows.length ? String(offset + limit) : null;
    return page(rows.slice(offset, offset + limit), rows.length, next);
  }), tip);
  assert.equal(result.state, 'ready');
  assert.equal(result.window.rent, 1025n);
  assert.equal(result.window.tokens, 1);
  assert.deepEqual(offsets, [0, 1000]);
  const empty = await loadRentForecast(client(async () => page([])), tip);
  assert.equal(empty.state, 'ready');
  assert.equal(empty.window.rent, 0n);
  assert.equal(empty.window.tokens, 0);
});

test('failed, truncated and oversized reads never display zero or partial totals', async () => {
  const unavailable = await loadRentForecast(client(async () => ({ ok: false, status: 503, reason: 'indexer_syncing' })), tip);
  assert.equal(unavailable.state, 'syncing');
  assert.equal('window' in unavailable, false);
  const truncated = await loadRentForecast(client(async () => page([], 3)), tip);
  assert.equal(truncated.state, 'changed');
  const large = await loadRentForecast(client(async () => page([], 20_000)), tip);
  assert.equal(large.state, 'large');
});

test('a reorg at the same height or newly incomplete index invalidates the computed totals', async () => {
  const api = client(async () => page([box(1, 1, 1)]));
  api.sync = async () => ({ best_full_block: { ...tip, header_id: id(100) } });
  assert.equal((await loadRentForecast(api, tip)).state, 'changed');
  api.sync = async () => ({ best_full_block: tip });
  api.indexerStatus = async () => ({ ...indexer, status: 'syncing' });
  assert.equal((await loadRentForecast(api, tip)).state, 'syncing');
});

test('success is cached per block identity and losing readiness invalidates an in-flight scan', async () => {
  let reads = 0;
  const api = client(async () => { reads++; return page([]); });
  const source = createRentSource(api, { refreshMs: 0 });
  await source.refresh(context);
  await source.refresh(context);
  assert.equal(reads, 1);
  assert.equal(source.get().state, 'ready');
  let finish;
  api.storageRentMatures = () => new Promise((resolve) => { finish = resolve; });
  const pending = source.refresh({ ...context, tip: { ...tip, header_id: id(100) } });
  await source.refresh({ ...context, indexer: { ...indexer, status: 'halted' } });
  finish(page([]));
  await pending;
  assert.equal(source.get().state, 'halted');
});

test('totals survive a briefly lagging index and new blocks without another read', async () => {
  let reads = 0;
  const source = createRentSource(client(async () => { reads++; return page([]); }));
  const totals = await source.refresh(context);
  assert.equal(totals.state, 'ready');
  const next = { ...tip, height: height + 1, header_id: id(101) };
  const lagging = { ...context, tip: next, indexer: { ...indexer, status: 'syncing', full_height: height + 1 } };
  assert.equal(await source.refresh(lagging), totals);
  assert.equal(await source.refresh({ ...context, tip: next, indexer: null }), totals);
  assert.equal(await source.refresh({ ...context, tip: next, indexer: { ...indexer, indexed_height: height + 1, full_height: height + 1 } }), totals);
  assert.equal(reads, 1);
  assert.equal((await source.refresh({ ...lagging, tip: { ...next, height: height + 500 } })).state, 'syncing');
  await source.refresh(context);
  assert.equal(reads, 2);
  for (const [change, state] of [[{ indexer: { ...indexer, status: 'halted' } }, 'halted'], [{ reachable: false }, 'offline'], [{ identity: { extra_index_enabled: false } }, 'disabled']]) {
    await source.refresh(context);
    assert.equal((await source.refresh({ ...context, ...change })).state, state);
  }
});

test('totals for a block that a reorg replaced are read again at once', async () => {
  let reads = 0, now = tip;
  const api = client(async () => { reads++; return page([]); });
  api.sync = async () => ({ best_full_block: now });
  const source = createRentSource(api);
  assert.equal((await source.refresh({ ...context, reorgs: 2 })).state, 'ready');
  // Another block at the same height.
  now = { ...tip, header_id: id(100) };
  assert.equal((await source.refresh({ ...context, tip: now, reorgs: 2 })).state, 'ready');
  assert.equal(reads, 2);
  // The chain also moved on, so only the node's count of reorgs tells.
  now = { height: height + 1, header_id: id(102) };
  const ahead = { ...indexer, indexed_height: height + 1, full_height: height + 1 };
  api.indexerStatus = async () => ahead;
  assert.equal((await source.refresh({ ...context, tip: now, indexer: ahead, reorgs: 3 })).height, height + 1);
  assert.equal(reads, 3);
  // The old totals do not stay up while the index follows the reorg.
  const lagging = { ...context, tip: { height: height + 1, header_id: id(103) }, indexer: { ...ahead, status: 'syncing' }, reorgs: 4 };
  assert.equal((await source.refresh(lagging)).state, 'syncing');
  assert.equal(reads, 3);
});
