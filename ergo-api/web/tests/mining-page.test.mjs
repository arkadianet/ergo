import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

globalThis.location = { search: '' };
const { miningWorkState } = await import('../js/mining-work.js');

// Execute the shipped mining page with inert elements and stub imports. These
// tests check what the page hands its panels, not browser layout or networking.
class Element {
  hidden = true;
  textContent = '';
  className = '';
  style = {};
  children = [];
  nodes = new Map();

  set innerHTML(_) {}
  querySelector(selector) {
    if (!this.nodes.has(selector)) this.nodes.set(selector, new Element());
    return this.nodes.get(selector);
  }
  querySelectorAll() { return []; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  contains(other) { return this === other || this.children.some((child) => child instanceof Element && child.contains(other)); }
  setAttribute() {}
  addEventListener() {}
}

function mountedPage() {
  const node = { mining: true, candidate: { ok: true, data: { msg: 'aa', template_seq: 1 } }, network: 'mainnet' };
  const refreshed = [];
  const context = vm.createContext({
    Date, Promise, Number, Math, String, Array, Object, Node: Element,
    document: { createElement: () => new Element(), activeElement: null },
    page: new Element(),
    subscribe() {}, CONFIGURE_API_KEY: '', miningGuide: () => ({ steps: [] }), copyBtn: () => new Element(), getApiKey: () => 'key', groupMiners: () => [],
    api: {
      identity: async () => ({ mining: node.mining }),
      tip: async () => null,
      info: async () => node.network && { network: node.network },
      miningCandidate: async () => node.candidate,
      miningRewardAddress: async () => ({ rewardAddress: await node.reward }),
    },
    makeTable: () => ({ update() {} }),
    erg: String, num: String, bytes: String, dur: String, truncMiddle: String, blockTime: String, ergText: String, difficultyText: String, hashrateText: String,
    minerNode: () => new Element(), poolLabel: () => '', fetchOwnPk() {}, ownPkHex: () => null,
    miningWorkState, miningWork: () => new Element(), miningReward: () => new Element(),
    createMiningInspector: () => ({ refresh: async (candidate) => { refreshed.push(candidate); } }),
    miningPolicy: () => new Element(),
  });
  const source = readFileSync(new URL('../js/mining.js', import.meta.url), 'utf8')
    .replace(/^import [\s\S]*?;\r?\n/gm, '')
    .replace(/^export /gm, '');
  vm.runInContext(source, context, { filename: 'mining.js' });
  vm.runInContext('mount(page)', context);
  const panel = context.page.querySelector('[data-you]');
  const status = (info) => vm.runInContext('onFast(tick)', Object.assign(context, { tick: { status: null, info } }));
  return { node, refreshed, panel, status, refresh: () => vm.runInContext('onSlow()', context), focus: (element) => { context.document.activeElement = element; } };
}

test('the inspector stops showing work once mining is disabled', async () => {
  const page = mountedPage();
  await page.refresh();
  assert.equal(page.refreshed.at(-1)?.data?.msg, 'aa');
  // The node restarted with mining disabled while the page stayed open.
  page.node.mining = false;
  await page.refresh();
  assert.equal(page.refreshed.at(-1), null, 'retired work is not presented as current');
});

test('polling leaves the setup guide and the focus in it alone', async () => {
  const page = mountedPage();
  Object.assign(page.node, { mining: false, network: null });
  await page.refresh();
  const guide = page.panel.children[1];
  page.focus(guide.children[1]);
  await page.refresh();
  assert.equal(page.panel.children[1], guide, 'the focused copy button is still there');
  // Another network means another reward address in the guide.
  page.node.network = 'testnet';
  await page.refresh();
  assert.notEqual(page.panel.children[1], guide);
  // Mining was turned on: the guide goes.
  page.node.mining = true;
  await page.refresh();
  assert.equal(page.panel.children.includes(guide), false);
});

test('focus keeps the panel as it is, but never work that is no longer served', async () => {
  const page = mountedPage();
  await page.refresh();
  const work = page.panel.children[1];
  page.focus(work);
  await page.refresh();
  assert.equal(page.panel.children[1], work);
  page.node.candidate = { ok: false, status: 403 };
  await page.refresh();
  const refusal = page.panel.children[1];
  assert.notEqual(refusal, work, 'retired work is cleared under the focus');
  // The refusal holds the button that asks for the key.
  page.focus(refusal);
  await page.refresh();
  assert.equal(page.panel.children[1], refusal);
  // The key was accepted, and there is no work yet.
  page.node.candidate = { ok: false, status: 503, reason: 'unavailable', detail: 'waiting for a recent block after startup' };
  await page.refresh();
  const waiting = page.panel.children[1];
  assert.notEqual(waiting, refusal, 'the page does not go on asking for a key');
  page.focus(waiting);
  await page.refresh();
  assert.equal(page.panel.children[1], waiting);
  // The same status and reason also stand for a failure that waiting does not end.
  page.node.candidate = { ok: false, status: 503, reason: 'unavailable', detail: 'no reward key' };
  await page.refresh();
  assert.notEqual(page.panel.children[1], waiting, 'the page does not go on promising a start');
  const failure = page.panel.children[1];
  page.focus(failure);
  page.node.candidate = { ok: false, status: 503, reason: 'unavailable', detail: 'mining cache unavailable' };
  await page.refresh();
  assert.notEqual(page.panel.children[1], failure, 'the text of the new failure replaces the old one');
});

const shownReward = (page) => page.panel.children.map((child) => child.children.at(-1)?.children?.[0]?.href).find((href) => href?.startsWith('#explorer/address/'));

test('the reward address is read again after a restart of the node', async () => {
  const page = mountedPage();
  const shown = () => shownReward(page);
  page.node.reward = '9first';
  page.status({ started_at_unix_ms: 1000 });
  await page.refresh();
  assert.equal(shown(), '#explorer/address/9first');
  page.node.reward = '9second';
  page.status({ started_at_unix_ms: 1000 });
  await page.refresh();
  assert.equal(shown(), '#explorer/address/9first', 'one read while the node runs');
  page.status({ started_at_unix_ms: 2000 });
  await page.refresh();
  assert.equal(shown(), '#explorer/address/9second');
});

test('an answer that a restart overtook does not bring the old reward address back', async () => {
  const page = mountedPage();
  page.status({ started_at_unix_ms: 1000 });
  let answer;
  page.node.reward = new Promise((resolve) => { answer = resolve; });
  const late = page.refresh();
  await new Promise(setImmediate);
  page.status({ started_at_unix_ms: 2000 });
  answer('9first');
  await late;
  assert.equal(shownReward(page), undefined);
  page.node.reward = '9second';
  await page.refresh();
  assert.equal(shownReward(page), '#explorer/address/9second');
});

test('the first answer about the process does not cost the reward address', async () => {
  const page = mountedPage();
  let answer;
  page.node.reward = new Promise((resolve) => { answer = resolve; });
  const first = page.refresh();
  await new Promise(setImmediate);
  page.status({ started_at_unix_ms: 1000 });
  answer('9first');
  await first;
  assert.equal(shownReward(page), '#explorer/address/9first');
});
