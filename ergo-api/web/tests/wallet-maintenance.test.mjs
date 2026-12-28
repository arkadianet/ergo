import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canCancelMaintenance, describeMaintenanceJob, earliestStart, eligibleFor, makeMaintenanceRequest, pendingMaintenance, recipientLines, rentAge, summarizeBoxes } from '../js/wallet-maintenance.js';
const owned = { boxId: 'aa'.repeat(32), value: '9007199254740993', assets: [{ tokenId: 'bb'.repeat(32), amount: '9007199254740993' }], status: { type: 'confirmed' }, provenance: { type: 'owned' } };
const reward = { ...owned, boxId: 'cc'.repeat(32), status: { type: 'immature', maturesAtHeight: 720 }, provenance: { type: 'minerReward' } };
test('maintenance pins the reviewed boxes and preserves amounts beyond JS safe integers', () => {
  const req = makeMaintenanceRequest('consolidate', [owned], 'tracked-address', '100', '820', '10', 'Consolidate');
  assert.deepEqual(req.task, { type: 'consolidate', boxIds: [owned.boxId], destination: 'tracked-address' });
  assert.equal(req.notBeforeHeight, 100); assert.equal(req.expiresAtHeight, 820);
  const totals = summarizeBoxes([owned, reward]);
  assert.equal(totals.nanoErg, '18014398509481986'); assert.equal(totals.tokens[0].amount, '18014398509481986');
  assert.equal(req.delivery, undefined);
});
test('immature rewards schedule from maturity while other operations require confirmed owned inputs', () => {
  assert.ok(eligibleFor('rewards', reward)); assert.ok(!eligibleFor('renew', reward));
  assert.ok(!eligibleFor('rewards', owned)); assert.ok(!eligibleFor('consolidate', { ...owned, status: { type: 'spent' } }));
  assert.throws(() => makeMaintenanceRequest('consolidate', [reward], 'address', 0, 100, 1, 'label'));
  const matured = { ...reward, boxId: 'dd'.repeat(32), status: { type: 'confirmed' } };
  assert.equal(earliestStart([matured, reward]), 720); assert.equal(earliestStart([matured]), 0);
  assert.throws(() => makeMaintenanceRequest('rewards', [reward, matured], 'address', 719, 1440, 1, 'label'), /mature at height 720/);
  assert.equal(makeMaintenanceRequest('rewards', [reward, matured], 'address', 720, 1440, 1, 'label').notBeforeHeight, 720);
});
test('a conflicted maintenance transaction remains cancellable before a rollback can revive it', () => {
  for (const state of ['waiting', 'waitingForWallet', 'prepared', 'queued', 'inCandidate', 'conflicted']) assert.ok(canCancelMaintenance(state), state);
  for (const state of ['mined', 'cancelled', 'expired', 'failed']) assert.ok(!canCancelMaintenance(state), state);
});
test('renewal approval has no destination override and rejects unbounded or ambiguous operations', () => {
  assert.deepEqual(makeMaintenanceRequest('renew', [owned], '', 100, 101, 1, 'renew').task, { type: 'renew', boxIds: [owned.boxId] });
  for (const [start, end, attempts] of [[100,100,1], [100,200,0], [100,200,101], ['1e2',200,1], [0,4294967296,1]]) assert.throws(() => makeMaintenanceRequest('renew', [owned], '', start, end, attempts, 'renew'));
  assert.throws(() => makeMaintenanceRequest('renew', [owned, owned], '', 0, 100, 1, 'renew'));
  assert.throws(() => makeMaintenanceRequest('renew', [], '', 0, 100, 1, 'renew'));
});
test('job review shows every payment recipient, amount, token and the schedule', () => {
  const intent = { outputs: [{ type: 'payment', address: 'recipient-one', value: '1500000000', assets: [{ tokenId: 'bb'.repeat(32), amount: '7' }] }, { type: 'payment', address: 'recipient-two', value: '1000000' }], fee: '0', inputs: { type: 'boxIds', boxIds: [owned.boxId] } };
  const payment = describeMaintenanceJob({ request: { label: 'pay', task: { type: 'send', intent }, notBeforeHeight: 10, expiresAtHeight: 20, maxAttempts: 1 } });
  assert.deepEqual({ kind: payment.kind, payment: payment.payment, inputs: payment.inputs, start: payment.start, expiry: payment.expiry }, { kind: 'Fixed payment', payment: true, inputs: 1, start: 10, expiry: 20 });
  assert.deepEqual(recipientLines(payment), [`Pays 1.5 ERG and 7 units of ${'bb'.repeat(32)} to recipient-one.`, 'Pays 0.001 ERG to recipient-two.']);
  const consolidation = describeMaintenanceJob({ request: { task: { type: 'consolidate', boxIds: [owned.boxId, reward.boxId], destination: 'tracked-address' }, notBeforeHeight: 1, expiresAtHeight: 2 } });
  assert.equal(consolidation.inputs, 2); assert.equal(consolidation.payment, false);
  assert.deepEqual(recipientLines(consolidation), ['All selected ERG and tokens go to tracked-address.']);
  assert.deepEqual(recipientLines(describeMaintenanceJob({ request: { task: { type: 'renew', boxIds: [owned.boxId] } } })), ['Each box returns to its current wallet recipient.']);
});
test('pending review counts jobs that can still sign and singles out payments', () => {
  const job = (state, type) => ({ state, request: { task: type === 'send' ? { type, intent: { outputs: [] } } : { type, boxIds: [] } } });
  const { pending, payments } = pendingMaintenance([job('waiting', 'send'), job('waitingForWallet', 'renew'), job('queued', 'send'), job('conflicted', 'send'), job('mined', 'send'), job('cancelled', 'send')]);
  assert.deepEqual(pending.map(item => item.state), ['waiting', 'waitingForWallet', 'queued']);
  assert.deepEqual(payments.map(item => item.state), ['waiting', 'queued']);
  assert.deepEqual(pendingMaintenance(undefined), { pending: [], payments: [] });
});
test('renewal age and rent height follow the declared creation height, not inclusion', () => {
  const box = { ...owned, creationHeight: 1_200_000, declaredCreationHeight: 100_000 };
  assert.equal(rentAge(box, 1_100_000), 'declared creation height 100000 · age 1000000 blocks · storage rent from height 1151200');
  assert.equal(rentAge({ ...box, declaredCreationHeight: null }, 1_100_000), 'declared creation height unknown');
});
test('boxes and addresses that failed to load are asked for again until they are there', async () => {
  const { Element, textOf, loadPage } = await import('./page-harness.mjs');
  const loaded = { ok: true, data: { items: [owned] } };
  const pages = [{ ok: false }, loaded, loaded], addresses = [{ ok: true, data: ['tracked'] }, { ok: false }, { ok: true, data: ['tracked'] }];
  const host = new Element();
  const run = loadPage('wallet-maintenance.js', {
    host, decimal: String, refusalText: () => 'refused', retriedText: (res, fallback) => fallback,
    api: { wallet: {
      boxes: async () => pages.shift(), addresses: async () => addresses.shift(), miningJobs: async () => ({ ok: true, data: { items: [] } }),
    } },
  });
  run('panel = createWalletMaintenance(host)', { panel: null });
  const unlocked = () => run('panel.update({ isUnlocked: true, walletHeight: 5 })');
  assert.equal(unlocked(), true);
  await run('panel.load()');
  assert.match(textOf(host), /Boxes unavailable/);
  assert.equal(unlocked(), true, 'the failed read is repeated');
  await run('panel.load()');
  assert.match(textOf(host), new RegExp(owned.boxId));
  assert.match(textOf(host), /Receiving addresses unavailable/);
  assert.match(textOf(host), /tracked/, 'the addresses of the earlier read stay');
  assert.equal(unlocked(), true);
  await run('panel.load()');
  assert.doesNotMatch(textOf(host), /unavailable/);
  assert.equal(unlocked(), false);
});

test('another page asked for during a retry still ends the failure note', async () => {
  const { Element, textOf, loadPage } = await import('./page-harness.mjs');
  const loaded = { ok: true, data: { items: [owned] } }, tracked = { ok: true, data: ['tracked'] };
  const host = new Element(), waiting = [];
  let answer = async () => ({ ok: false });
  const run = loadPage('wallet-maintenance.js', {
    host, decimal: String, refusalText: () => 'refused', retriedText: (res, fallback) => fallback,
    api: { wallet: {
      boxes: async () => loaded, addresses: () => answer(), miningJobs: async () => ({ ok: true, data: { items: [] } }),
    } },
  });
  run('panel = createWalletMaintenance(host)', { panel: null });
  const update = () => run('panel.update({ isUnlocked: true, walletHeight: 5 })');
  update();
  await run('panel.load()');
  assert.match(textOf(host), /Receiving addresses unavailable/);
  assert.equal(update(), true);
  answer = () => new Promise((resolve) => waiting.push(resolve));
  const retry = run('panel.load()');
  assert.equal(update(), false, 'a slow retry is not started over by the next poll');
  const next = run('panel.load()');
  assert.match(textOf(host), /Receiving addresses unavailable/, 'nothing has answered yet');
  for (const resolve of waiting) resolve(tracked);
  await Promise.all([retry, next]);
  assert.doesNotMatch(textOf(host), /unavailable/);
  assert.equal(update(), false);
  // A message about something else took the place of the note.
  answer = async () => ({ ok: false });
  await run('panel.load()');
  host.children[3].textContent = 'Job 7 approved.';
  answer = async () => tracked;
  await run('panel.load()');
  assert.match(textOf(host), /Job 7 approved/);
});
