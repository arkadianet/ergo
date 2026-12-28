import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Element, loadPage } from './page-harness.mjs';

function page({ asked = [], rent = [], rentBlocked = 'blocked', ...globals } = {}) {
  const note = (name, value) => async () => { asked.push(name); return value; };
  return loadPage('overview.js', {
    createRentSource: () => ({ get: () => null, refresh: async (context) => { rent.push(context); return null; } }),
    createEventFeed: () => note('events', { latestSeq: 0, events: [] }),
    createChannelSub: () => ({ start() {}, stop() {} }),
    rentAccess: () => rentBlocked,
    api: {
      identity: note('identity', { mining: false }),
      tip: note('tip', { best_full_block: { height: 10, header_id: 'aa' } }),
      recentBlocks: note('recent', []),
      chainPosition: note('position', {}), sync: note('sync', {}), host: note('host', {}),
      indexedHeight: note('index', null), indexerStatus: note('health', null), mempoolSummary: note('mempool', {}),
    },
    ...globals,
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

test('settings of the node are read again after a restart, and only then', async () => {
  const asked = [];
  const run = page({ asked });
  const slow = async (started) => {
    run('onFast({ status: { best_full_block_height: 10 }, info })', { info: { started_at_unix_ms: started } });
    await run('onSlow()');
    return asked.filter((one) => one === 'identity').length;
  };
  assert.deepEqual([await slow(1000), await slow(1000), await slow(2000), await slow(2000)], [1, 1, 2, 2]);
});

test('rent totals are not read before the count of reorgs they are kept by', async () => {
  const rent = [];
  const run = page({ rent, rentBlocked: null });
  run('rentInView = () => true');
  await run('onSlow()');
  assert.equal(rent.length, 0);
  run('onFast({ status: { best_full_block_height: 10, reorgs_total: 3 }, info: {} })');
  await run('onSlow()');
  assert.deepEqual(rent.map((context) => context.reorgs), [3]);
});

test('the focus holds the page still, but not a request for a key that was accepted', () => {
  const document = { createElement: () => new Element(), activeElement: null };
  const run = page({
    document, nodeEvents: () => new Element(),
    miningWorkState: (work) => (work.ok ? {} : { authorize: true }),
  });
  const host = new Element(), body = host.querySelector('.ov-body');
  body.querySelector = () => null; // no bar under the pointer
  const focus = (selector) => {
    const button = Object.assign(new Element(), { matches: (one) => one === selector });
    body.replaceChildren(button);
    document.activeElement = button;
    return () => { run('renderBody()'); return body.children.includes(button); };
  };
  run('root = host; state.miningWork = { ok: false }', { host });
  const asking = focus('.mining-work > button');
  assert.equal(asking(), true);
  run('state.miningWork = { ok: true }');
  assert.equal(asking(), false);
  assert.equal(focus('.ov-block-bar')(), true);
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
