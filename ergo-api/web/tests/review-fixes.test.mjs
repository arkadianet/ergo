import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
const storage = new Map();
globalThis.sessionStorage = {
  getItem: (k) => storage.get(k) ?? null,
  setItem: (k, v) => storage.set(k, v),
  removeItem: (k) => storage.delete(k),
};
globalThis.document = { createElement: () => ({ style: {}, setAttribute() {}, addEventListener() {}, replaceChildren() {} }) };

const explorer = await import('../js/explorer.js');
const { decimalize, amt, tokenAmt } = await import('../js/token-meta.js');
const { num } = await import('../js/format.js');
const { eventDescription } = await import('../js/chain-activity.js');
const auth = await import('../js/auth.js');
const { createChannelSub } = await import('../js/ws-client.js');

// ---- 1: the native index gate ----
test('the native 409 index gate is a verdict, not a failed lookup', () => {
  for (const reason of ['indexer_disabled', 'indexer_syncing', 'indexer_halted']) {
    assert.equal(explorer.lookupVerdict({ status: 409, message: reason }), 'gated');
  }
  assert.equal(explorer.lookupVerdict({ status: 409, message: 'duplicate' }), null);
  assert.equal(explorer.lookupVerdict({ status: 503, message: 'indexer-syncing' }), 'gated');
  assert.equal(explorer.lookupVerdict({ status: 429, message: 'rate_limited' }), null);
});

// ---- 2: the key check fits every scope ----
async function check(answers, key = 'k') {
  const asked = [];
  globalThis.fetch = async (path) => {
    asked.push(path);
    const [status, body] = answers[path] ?? [404, null];
    return { status, json: async () => body };
  };
  await auth.setApiKey('');
  asked.length = 0;
  await auth.setApiKey(key);
  return { state: auth.authState(), asked };
}
const refuse = [401, { error: { reason: 'unauthorized', message: 'bad key' } }];
test('a valid key of any scope is authorized, and 410 wallet_moved counts', async () => {
  assert.equal((await check({ '/wallet/status': [410, { reason: 'wallet_moved' }] })).state, 'authorized');
  assert.equal((await check({ '/wallet/status': [403, { reason: 'invalid.api-key' }], '/api/v1/node/config': [200, {}] })).state, 'authorized');
  assert.equal((await check({ '/wallet/status': refuse, '/api/v1/node/config': refuse, '/api/v1/mining/policy': [200, {}] })).state, 'authorized');
  assert.equal((await check({ '/wallet/status': refuse, '/api/v1/node/config': refuse, '/api/v1/mining/policy': refuse, '/api/v1/wallet/status': [410, {}] })).state, 'authorized');
});
test('a key is wrong only when every probe refused it', async () => {
  const all = Object.fromEntries(['/wallet/status', '/api/v1/node/config', '/api/v1/mining/policy', '/api/v1/wallet/status'].map((p) => [p, refuse]));
  assert.equal((await check(all)).state, 'invalid');
  assert.equal((await check({ ...all, '/api/v1/mining/policy': [503, {}] })).state, 'unverified');
  assert.equal((await check({ ...all, '/api/v1/mining/policy': [429, {}] })).state, 'unverified');
});
test('a node without a key hash is reported as not configured', async () => {
  assert.equal((await check({ '/wallet/status': [403, { reason: 'api-key-not-configured' }] })).state, 'unconfigured');
});

// ---- 3: exact amounts ----
test('string amounts keep every digit and carry no approximation mark', () => {
  const big = '18446744073709551615';
  assert.equal(amt(big), '18,446,744,073,709,551,615');
  assert.equal(amt('9007199254740993'), '9,007,199,254,740,993');
  assert.equal(decimalize(big, 2), '184,467,440,737,095,516.15');
  assert.equal(decimalize('9007199254740993', 9), '9,007,199.254740993');
  assert.equal(decimalize('5', 3), '0.005');
  assert.equal(decimalize(1234567, 3), '1,234.567');
  assert.equal(num(big), '18,446,744,073,709,551,615');
  assert.equal(num(1234), '1,234');
  assert.equal(num(null), '—');
  assert.doesNotMatch(tokenAmt('unknown', big), /≈/);
  assert.match(amt(1.5e300), /^≈/);
});

// ---- 8: both spellings of the index state ----
test('the index event reads caughtUp and caught_up alike', () => {
  for (const detail of ['caughtUp', 'caught_up']) {
    assert.equal(eventDescription({ kind: 'indexer_status', detail }).detail, 'Caught up with the applied blocks');
  }
});

// ---- 7: heartbeat answered with a ping ----
test('every heartbeat frame is answered with a ping', async () => {
  const sent = [];
  const sockets = [];
  globalThis.window = { location: { href: 'http://node.test/' } };
  globalThis.WebSocket = class {
    constructor() { this.handlers = {}; sockets.push(this); }
    addEventListener(type, fn) { this.handlers[type] = fn; }
    send(data) { sent.push(JSON.parse(data)); }
    close() {}
  };
  const seen = [];
  const sub = createChannelSub({ channels: ['mempool'], onEvent: (frame) => seen.push(frame.type) });
  sub.start();
  const [socket] = sockets;
  socket.handlers.open();
  socket.handlers.message({ data: JSON.stringify({ type: 'heartbeat', latest_seq: 1 }) });
  socket.handlers.message({ data: 'not json' });
  socket.handlers.message({ data: JSON.stringify({ type: 'event' }) });
  sub.stop();
  assert.deepEqual(sent.map((f) => f.op), ['subscribe', 'ping']);
  assert.deepEqual(seen, ['heartbeat', 'event']);
});
