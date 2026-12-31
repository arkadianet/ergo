import { test } from 'node:test';
import assert from 'node:assert/strict';

let key = '';
globalThis.location = { search: '' };
globalThis.sessionStorage = { getItem: () => key || null, setItem() {}, removeItem() {} };
const { api } = await import('../js/api-client.js');

function answer(status, body) {
  const asked = [];
  // A refused key makes auth.js ask its probe routes; only the reads count here.
  globalThis.fetch = async (path) => { if (!/^\/(wallet\/status|api\/v1\/)/.test(path)) asked.push(path); return new Response(JSON.stringify(body), { status }); };
  return asked;
}

test('a node that opens its mining reads is read without a key', async () => {
  const asked = answer(200, { msg: 'aa', rewardAddress: '9f' });
  assert.equal((await api.miningCandidate()).ok, true);
  assert.equal((await api.miningCandidate()).data.msg, 'aa');
  assert.equal((await api.miningRewardAddress()).rewardAddress, '9f');
  assert.equal(asked.length, 3);
});

test('without a key a refusal is asked for once, and again after a key was used', async () => {
  const asked = answer(403, { reason: 'invalid.api-key' });
  for (let i = 0; i < 3; i++) {
    const result = await api.miningCandidate();
    assert.deepEqual([result.ok, result.status, result.reason], [false, 403, 'invalid.api-key']);
    assert.equal(await api.miningRewardAddress(), null);
    assert.equal(await api.miningRewardPublicKey(), null);
  }
  assert.deepEqual(asked, ['/mining/candidate', '/mining/rewardAddress', '/mining/rewardPublicKey']);
  key = 'k';
  await api.miningCandidate();
  await api.miningCandidate();
  assert.equal(asked.length, 5);
  key = '';
  await api.miningCandidate();
  await api.miningCandidate();
  assert.equal(asked.length, 6);
});

test('an unavailable candidate is not a refusal and is asked again', async () => {
  key = 'k'; answer(200, {}); await api.miningCandidate(); key = '';
  const asked = answer(503, { detail: 'not ready' });
  await api.miningCandidate();
  assert.equal((await api.miningCandidate()).status, 503);
  assert.equal(asked.length, 2);
});
