import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Element, loadPage } from './page-harness.mjs';

function page({ asked = [], rent = [] } = {}) {
  const note = (name, value) => async () => { asked.push(name); return value; };
  return loadPage('overview.js', {
    createRentSource: () => ({ get: () => null, refresh: async (context) => { rent.push(context); return null; } }),
    createEventFeed: () => note('events', { latestSeq: 0, events: [] }),
    createChannelSub: () => ({ start() {}, stop() {} }),
    rentAccess: () => 'blocked',
    api: {
      identity: note('identity', { mining: false }),
      tip: note('tip', { best_full_block: { height: 10, header_id: 'aa' } }),
      recentBlocks: note('recent', []),
      chainPosition: note('position', {}), sync: note('sync', {}), host: note('host', {}),
      indexedHeight: note('index', null), indexerStatus: note('health', null), mempoolSummary: note('mempool', {}),
    },
  });
}

test('a reorg that leaves the height alone is read again', async () => {
  const asked = [], rent = [];
  const run = page({ asked, rent });
  const status = (reorgs) => ({ sync_state: 'at_tip', best_full_block_height: 10, reorgs_total: reorgs });
  run('onFast({ status, info: {} })', { status: status(3) });
  await run('onSlow()');
  await run('onSlow()');
  const reads = (name) => asked.filter((one) => one === name).length;
  assert.deepEqual([reads('tip'), reads('recent')], [1, 1]);
  run('onFast({ status, info: {} })', { status: status(4) });
  await run('onSlow()');
  assert.deepEqual([reads('tip'), reads('recent')], [2, 2]);
  assert.deepEqual(rent.map((context) => context.reorgs), [3, 3, 4]);
});

test('a missing tip does not claim that the chain has no blocks', () => {
  const run = page();
  const host = new Element();
  run('root = host; paintFacts = () => {}', { host });
  const line = host.querySelector('[data-s="lastblk"]');
  run('state.status = { best_full_block_height: 10 }; paintDerived()');
  assert.equal(line.textContent, '');
  run('state.status = { best_full_block_height: 0 }; paintDerived()');
  assert.equal(line.textContent, 'No block applied yet');
});
