import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Element, loadPage } from './page-harness.mjs';

function unlockedWallet() {
  const queues = [], maintenance = [];
  let key = 'operator-key';
  const run = loadPage('wallet.js', {
    getApiKey: () => key,
    lastingError: () => (error) => error,
    refusalText: String, retriedText: () => '',
    createPrivateMiningQueue: (host, { active }) => {
      const queue = { active, disposed: false, dispose() { queue.disposed = true; } };
      queues.push(queue);
      return queue;
    },
    createWalletMaintenance: () => ({ update: (status) => { maintenance.push(status.isUnlocked); return false; }, load() {}, refresh() {}, dispose() {}, isBusy: () => false }),
    api: { wallet: {
      lock: async () => ({ ok: true, status: 200 }),
      status: () => new Promise(() => {}), // the next refresh, which is seconds away
    } },
    host: new Element(),
  });
  run('root = host; walletStatus = { isUnlocked: true }; showPrivateQueue(); showMaintenance()');
  return { run, queues, maintenance, changeKey: (next) => { key = next; } };
}

test('the private mining queue keeps working after a lock and an unlock', async () => {
  const { run, queues } = unlockedWallet();
  assert.equal(queues.at(-1).active(), true);
  await run('lockWallet()');
  run('walletStatus = { isUnlocked: true }; showPrivateQueue()');
  assert.equal(queues.at(-1).disposed, false);
  assert.equal(queues.at(-1).active(), true, 'polling, refresh and import depend on this');
});

test('the queue ends with the operator key it was opened with', () => {
  const { run, queues, changeKey } = unlockedWallet();
  const [queue] = queues;
  changeKey('another-key');
  assert.equal(queue.active(), false);
  run('scrubSecrets(); showPrivateQueue()');
  assert.equal(queue.disposed, true);
  assert.equal(queues.at(-1).active(), true);
});

test('a lock closes the maintenance form at once', async () => {
  const { run, maintenance } = unlockedWallet();
  assert.deepEqual(maintenance, [true]);
  await run('lockWallet()');
  assert.deepEqual(maintenance, [true, false]);
});
