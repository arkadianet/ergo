import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
globalThis.sessionStorage = { getItem: () => null, removeItem() {} };
const { sealedWalletStatus } = await import('../js/wallet.js');

test('a sealed wallet daemon is shown as an initialized, locked wallet', () => {
  const sealed = sealedWalletStatus({ ok: true, status: 200, data: { isInitialized: true, isUnlocked: false, changeAddress: '', walletHeight: 0, error: '', sealed: true }, reason: null });
  assert.equal(sealed.isInitialized, true);
  assert.equal(sealed.isUnlocked, false);
  assert.match(sealed.error, /wallet password/);
});

test('other failures stay unavailable', () => {
  for (const res of [
    { ok: false, status: 503, data: { reason: 'node_unavailable' }, reason: 'node_unavailable' },
    { ok: false, status: 503, data: null, reason: null },
    { ok: false, status: 503, data: { reason: 'service.unavailable', code: 'wallet_sealed' }, reason: 'wallet_sealed' },
    { ok: true, status: 200, data: { isInitialized: true, isUnlocked: false }, reason: null },
    { ok: false, status: 0, data: null, reason: 'request-failed' },
  ]) assert.equal(sealedWalletStatus(res), null);
});

const { daemonLink, daemonLinkNote, walletCommands, commandNodeUrl } = await import('../js/moved-wallet.js');

test('the node wallet page links only to an http(s) daemon address it reported', () => {
  assert.equal(daemonLink({ reason: 'wallet_moved', address: 'http://127.0.0.1:3033' }), 'http://127.0.0.1:3033/');
  assert.equal(daemonLink({ reason: 'wallet_moved', address: 'https://wallet.example:8443/' }), 'https://wallet.example:8443/');
  for (const body of [
    { reason: 'wallet_moved' },
    { reason: 'wallet_moved', address: 'javascript:alert(1)' },
    { reason: 'wallet_moved', address: 'not a url' },
    { reason: 'wallet_moved', address: 42 },
    { reason: 'not_found', address: 'http://127.0.0.1:3033' },
    null,
  ]) assert.equal(daemonLink(body), null);
});

test('setup commands use an address the wallet daemon accepts on the node machine', () => {
  const at = (href) => commandNodeUrl(new URL(href));
  assert.deepEqual(at('http://node.lan:9053/'), { url: 'http://127.0.0.1:9053', guessed: true });
  assert.deepEqual(at('http://192.168.1.5/'), { url: 'http://127.0.0.1', guessed: true });
  // Names, not addresses: ergo-walletd refuses plain http to them.
  for (const name of ['127.node.example', '127.0.0.1.example', '127.0.0.1.nip.io']) {
    assert.deepEqual(at(`http://${name}:9099/`), { url: 'http://127.0.0.1:9099', guessed: true });
  }
  for (const origin of ['http://127.0.0.1:9063', 'http://localhost:9053', 'http://[::1]:9053', 'https://node.example']) {
    assert.deepEqual(at(origin), { url: origin, guessed: false });
  }
});

test('a loopback daemon address is explained to a remote viewer', () => {
  assert.match(daemonLinkNote('http://127.0.0.1:3033/', 'node.example'), /not the node at node\.example/);
  assert.match(daemonLinkNote('http://127.0.0.1:3033/', 'localhost'), /this computer/);
  assert.equal(daemonLinkNote('https://wallet.example/', 'node.example'), '');
});

test('the setup command carries this node address and shell line breaks', () => {
  assert.match(walletCommands('http://10.0.0.5:9053', 'mainnet').init, / \\\n  --node-url http:\/\/10\.0\.0\.5:9053 \\\n/);
  assert.match(walletCommands('http://127.0.0.1:9099', 'testnet').init, / \\\n  --network testnet \\\n/);
  assert.doesNotMatch(walletCommands('http://127.0.0.1:9099', 'mainnet').init, /--network/);
  // `init` writes a mainnet configuration unless told otherwise, so a network
  // that is not known must not read as mainnet. It refuses this value.
  for (const network of [undefined, null, 'devnet']) {
    assert.match(walletCommands('http://127.0.0.1:9099', network).init, / \\\n  --network mainnet-or-testnet \\\n/);
  }
  // The value goes into a command somebody pastes into a shell.
  assert.doesNotMatch(walletCommands('http://127.0.0.1:9099', 'x; rm').init, /rm/);
});

test('a failed lookup of the daemon address is not reported as a missing setting', async () => {
  const { Element, textOf, loadPage } = await import('./page-harness.mjs');
  let answer;
  const host = new Element();
  const run = loadPage('moved-wallet.js', {
    URL, location: new URL('http://127.0.0.1:9099/'), fetch: async () => answer(), host,
  });
  run('mount(host)');
  const shown = async (next) => {
    answer = next;
    await run('onShow()');
    return textOf(host.querySelector('[data-wallet-daemon]'));
  };
  const moved = (body) => () => ({ status: 410, json: async () => ({ reason: 'wallet_moved', ...body }) });
  assert.match(await shown(moved({})), /reports no address/);
  assert.match(await shown(moved({ address: 'http://127.0.0.1:3033' })), /Open the wallet page/);
  for (const failed of [() => { throw new Error('offline'); }, () => ({ status: 503 }), () => ({ status: 429 })]) {
    const text = await shown(failed);
    assert.match(text, /could not be read/);
    assert.doesNotMatch(text, /reports no address/);
  }
});

test('an incomplete setup command is explained from the start', async () => {
  const { Element, loadPage } = await import('./page-harness.mjs');
  const host = new Element();
  const run = loadPage('moved-wallet.js', { URL, location: new URL('http://127.0.0.1:9099/'), host });
  const note = host.querySelector('[data-network-note]');
  note.hidden = true;
  run('mount(host)');
  assert.equal(note.hidden, false);
  run("onFast({ info: { network: 'testnet' } })");
  assert.equal(note.hidden, true);
});
