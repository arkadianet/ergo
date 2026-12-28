import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadPage } from './page-harness.mjs';

test('a key read that a restart overtook is dropped and asked again', async () => {
  const answers = [];
  const run = loadPage('miners.js', {
    getApiKey: () => 'key',
    api: { miningRewardPublicKey: () => new Promise((resolve) => answers.push(resolve)) },
  });
  const first = run('fetchOwnPk(true)');
  run('fetchOwnPk(true)');
  assert.equal(answers.length, 1, 'callers share one read');
  run('forgetOwnPk()');
  const second = run('fetchOwnPk(true)');
  assert.equal(answers.length, 2, 'the new process is asked at once');
  answers[0]({ rewardPubkey: 'old' });
  await first;
  assert.equal(run('ownPkHex()'), null);
  run('fetchOwnPk(true)');
  assert.equal(answers.length, 2, 'the late answer does not end the new read');
  answers[1]({ rewardPubkey: 'new' });
  assert.equal(await second, 'new');
  assert.equal(await run('fetchOwnPk(true)'), 'new');
  assert.equal(answers.length, 2, 'one read while the node runs');
});
