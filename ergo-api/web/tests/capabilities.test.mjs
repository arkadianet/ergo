import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mempoolView, readIndexerCapability, indexStatusCopy, indexView, miningGuide } from '../js/capabilities.js';

test('configured disabled, enabled empty and unknown mempool states remain distinct', () => {
  const disabled = mempoolView({ mempool_enabled: false }, 'at_tip');
  assert.equal(disabled.disabled, true);
  assert.match(disabled.title, /disabled/i);
  assert.doesNotMatch(disabled.copy, /will appear/);
  // `[mempool]` rejects unknown keys; its switch is `disabled`.
  assert.match(disabled.copy, /disabled = false in the \[mempool\]/);
  assert.doesNotMatch(disabled.copy, /enabled = true/);
  assert.match(disabled.copy, /--mempool-disabled/);
  assert.match(disabled.copy, /state_type = "digest" or verify_transactions = false/);
  assert.match(mempoolView({ mempool_enabled: true }, 'at_tip').copy, /will appear/);
  assert.match(mempoolView({ mempool_enabled: true }, 'syncing').copy, /historical/);
  assert.match(mempoolView({}, 'at_tip').copy, /unconfirmed/);
});

test('disabled index is not polled or reported as unavailable; missing intent still probes', async () => {
  let calls = 0;
  const client = { indexerStatus: async () => { calls++; return null; } };
  assert.deepEqual(await readIndexerCapability(client, { extra_index_enabled: false }), { disabled: true, index: null });
  assert.equal(calls, 0);
  assert.match(indexStatusCopy(true, true, null), /disabled by configuration/);
  await readIndexerCapability(client, {});
  assert.equal(calls, 1);
  assert.match(indexStatusCopy(false, true, null), /unavailable/);
  assert.match(indexStatusCopy(false, false, { status: 'caught_up' }), /caught up/);
  assert.match(indexStatusCopy(false, false, { status: 'caught_up', full_height: 0 }), /waiting for the first/);
});

test('the mining guide is a pasteable [mining] table with a reward address', () => {
  for (const [network, first] of [['mainnet', '9'], ['testnet', '3'], [undefined, '']]) {
    const guide = miningGuide(network);
    assert.equal(guide.config, `[mining]\nenabled = true\nminer_reward_address = "${first}..."`);
    // The wizard and the bundled config already have this table.
    assert.match(guide.intro, /set these values in the \[mining\] table/);
  }
});

test('an index with nothing to index is waiting, not ready', () => {
  const caughtUp = (height) => ({ indexer: { status: 'caughtUp', indexedHeight: height, fullHeight: height }, health: { status: 'caught_up' }, applied: height });
  assert.equal(indexView(caughtUp(0)).state, 'waiting');
  assert.equal(indexView(caughtUp(100)).state, 'done');
  assert.equal(indexView({ ...caughtUp(100), health: null }).state, 'unknown');
  assert.equal(indexView({ ...caughtUp(100), identity: { extra_index_enabled: false } }).state, 'disabled');
  assert.equal(indexView({ ...caughtUp(100), health: { status: 'halted', halt_reason: 'x' } }).state, 'error');
  assert.equal(indexView({}).state, 'unknown');
});
