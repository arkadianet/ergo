import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
const { api, noteAnswer, requestsLimited, lookupJson } = await import('../js/api-client.js');

function answer(status, body, headers = {}) {
  const asked = [];
  globalThis.fetch = async (path) => { asked.push(path); return new Response(JSON.stringify(body), { status, headers }); };
  return asked;
}

test('a polled read waits as long as a 429 says; a lookup does not', async () => {
  const asked = answer(429, { reason: 'rate-limited' }, { 'retry-after': '60' });
  assert.equal(await api.indexedHeight(), null);
  assert.equal(await api.indexedHeight(), null);
  assert.deepEqual(asked, ['/blockchain/indexedHeight']);
  assert.equal(requestsLimited(), true);
  // Another route has its own answer to wait for.
  await api.emissionAt(1);
  assert.equal(asked.length, 2);
  await assert.rejects(lookupJson('/blockchain/indexedHeight'), { status: 429, message: 'rate-limited' });
  assert.equal(asked.length, 3);
});

test('an index status the reader asked for is sent in spite of the wait', async () => {
  answer(429, { reason: 'rate-limited' }, { 'retry-after': '60' });
  await api.indexedHeight(true);
  // An operator key entered in the meantime is exempt from the limit.
  const asked = answer(200, { status: 'caughtUp' });
  assert.equal(await api.indexedHeight(), null);
  assert.deepEqual(await api.indexedHeight(true), { status: 'caughtUp' });
  assert.equal(asked.length, 1);
  assert.deepEqual(await api.indexedHeight(), { status: 'caughtUp' }, 'the answer ends the wait');
});

test('an answer ends the wait, and an old refusal is not reported for ever', () => {
  const refused = { status: 429, headers: new Headers({ 'retry-after': '2' }) };
  const now = 1_000_000_000_000_000;
  noteAnswer('/a?x=1', refused, now);
  assert.equal(requestsLimited(now + 10_000), true);
  assert.equal(requestsLimited(now + 20_000), false);
  noteAnswer('/a?x=2', { status: 200 }, now);
  assert.equal(requestsLimited(now + 10_000), false);
});

test('storage-rent pages report the limit instead of a failure', async () => {
  answer(429, { reason: 'rate-limited' }, { 'retry-after': '1' });
  assert.equal((await api.storageRentMatures(1, 2, 0, 10)).status, 429);
});

test('a failed status read rejects with its code', async () => {
  answer(500, { reason: 'internal-error' });
  await assert.rejects(api.status(), { status: 500 });
  // A proxy or another program that has no such route is not a node.
  answer(404, { reason: 'not-found' });
  await assert.rejects(api.status(), { status: 404 });
});

test('a node without a search index is not asked about it on every tick', async () => {
  const asked = answer(404, { error: 404 });
  assert.equal(await api.indexerStatus(), null);
  assert.equal(await api.indexerStatus(), null);
  assert.deepEqual(asked, ['/api/v1/indexer/status']);
  assert.equal(requestsLimited(Date.now() + 60_000), false);
});
