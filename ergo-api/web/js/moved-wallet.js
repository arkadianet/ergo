// Wallet page. The node hosts no wallet: the wallet daemon, `ergo-walletd`,
// holds the keys and serves its own wallet page. New users come first; moving a
// wallet from an earlier release is a collapsed section. The public
// `GET /wallet/ui` answers `410 wallet_moved` with `[wallet] daemon_address`.
// This page cannot tell whether a daemon listens there (the content security
// policy keeps it from asking), so it says so instead of implying one does.
import { copyBtn } from './table.js';

let root = null;

// The rule of ergo-walletd. A name such as 127.node.example is no address.
const isLoopback = (host) => host === 'localhost' || host === '[::1]' || /^127(\.\d{1,3}){3}$/.test(host);

// What the reader should know before following the link, or '' for a plain one.
export function daemonLinkNote(link, pageHost) {
  if (!isLoopback(new URL(link).hostname)) return '';
  return isLoopback(pageHost)
    ? 'It opens once the daemon is running on this computer.'
    : `That address means the computer this browser runs on, not the node at ${pageHost}. Open it on the node's machine, or forward the port over SSH.`;
}

// The address of this node for a program on the node's own machine, where the
// commands run. ergo-walletd accepts plain http only to a loopback host, so a
// page opened over http from elsewhere gets the loopback form of its port.
export function commandNodeUrl({ protocol, hostname, origin, port }) {
  if (protocol !== 'http:' || isLoopback(hostname)) return { url: origin, guessed: false };
  return { url: `http://127.0.0.1${port ? `:${port}` : ''}`, guessed: true };
}

// Commands with this node's own address filled in. The daemon assumes mainnet
// unless it is told otherwise, and `init` does not ask the node. So while the
// network is not known, the command holds a value that `init` refuses.
const NETWORK_UNKNOWN = 'mainnet-or-testnet';
export function walletCommands(nodeUrl, network) {
  const flag = network === 'mainnet' ? '' : ` \\\n  --network ${network === 'testnet' ? network : NETWORK_UNKNOWN}`;
  return {
    init: `ergo-walletd init --config ~/ergo-walletd/walletd.toml \\\n  --data-dir ~/ergo-walletd/data \\\n  --node-url ${nodeUrl}${flag} \\\n  --tcp 127.0.0.1:3033`,
    run: 'ergo-walletd --config ~/ergo-walletd/walletd.toml',
    key: 'cat ~/ergo-walletd/wallet-api-key',
    adopt: 'ergo-walletd adopt --handoff <node data_dir>/wallet-handoff \\\n  --data-dir ~/ergo-walletd/data',
  };
}

// The daemon link, or null unless the node reported an http(s) address.
export function daemonLink(body) {
  if (body?.reason !== 'wallet_moved' || typeof body.address !== 'string') return null;
  try {
    const url = new URL(body.address);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null;
  } catch {
    return null;
  }
}

export function mount(el) {
  root = el;
  // Static template; the only dynamic text, the commands, goes in as textContent.
  el.innerHTML = `
    <div class="pg-head">
      <div>
        <h1 class="pg-title">Wallet</h1>
        <p class="pg-description">Keys, balances and payments live in a separate program, <code>ergo-walletd</code>, with its own page. The node never holds your keys, and mining works without a wallet.</p>
      </div>
    </div>
    <div class="wl-grid">
      <section class="panel">
        <div class="panel__head"><h2 class="panel__title">Set up a wallet</h2></div>
        <div class="panel__body">
          <p class="wl-wait" data-syncing hidden>Your node is still syncing. Balances and payments work once it is up to date, so it is best to create the wallet then.</p>
          <ol class="steps">
            <li><b>Create its configuration</b><p>Run this on the node's machine. <code>ergo-walletd</code> is in the same download as the node.</p><div data-command="init"></div><p data-node-url-note hidden></p><p data-network-note hidden>The node has not reported <code>mainnet</code> or <code>testnet</code> as its network, so this command is not complete. Put the right one in place of <code>${NETWORK_UNKNOWN}</code>, or wait until this page has read it from the node.</p></li>
            <li><b>Let it read this node</b><p>The command prints what to add to <code>ergo-node.toml</code>: an <code>[[api.security.keys]]</code> entry and the daemon's address. Add both and restart the node.</p></li>
            <li><b>Start it</b><div data-command="run"></div></li>
            <li><b>Open its page and create or restore your wallet</b><p>Choose <b>Authorize</b> there and paste the contents of <code>wallet-api-key</code>. This is a different key from the one this dashboard uses.</p><div data-command="key"></div></li>
          </ol>
          <details class="wl-move">
            <summary>Move a wallet that an earlier node release hosted</summary>
            <p>Run this first to take over the copy the node left behind, then follow the four steps above. Unlock with the wallet password you already use.</p>
            <div data-command="adopt"></div>
          </details>
          <p><a class="ex-link" href="https://github.com/arkadianet/ergo/blob/main/docs/wallet-setup.md" target="_blank" rel="noopener noreferrer">Full wallet setup guide ↗</a></p>
        </div>
      </section>
      <section class="panel">
        <div class="panel__head"><h2 class="panel__title">Already set up?</h2></div>
        <div class="panel__body" data-wallet-daemon><p>Looking up the wallet daemon's address…</p></div>
      </section>
    </div>`;
  const node = commandNodeUrl(location);
  const note = el.querySelector('[data-node-url-note]');
  note.hidden = !node.guessed;
  if (node.guessed) note.textContent = `${node.url} is the node as seen from its own machine, assuming its API uses the same port there. Change it if the API listens on another address or port.`;
  paintCommands();
}

let network = null;

function paintCommands() {
  const commands = walletCommands(commandNodeUrl(location).url, network);
  for (const slot of root.querySelectorAll('[data-command]')) {
    const text = commands[slot.dataset.command];
    const block = document.createElement('pre');
    block.className = 'code-block';
    block.append(Object.assign(document.createElement('code'), { textContent: text, tabIndex: 0 }), copyBtn(text));
    slot.replaceChildren(block);
  }
}

export function onFast({ status, info }) {
  if (status) root.querySelector('[data-syncing]').hidden = status.sync_state === 'at_tip';
  if (info?.network && info.network !== network) {
    network = info.network;
    paintCommands();
  }
  root.querySelector('[data-network-note]').hidden = network === 'mainnet' || network === 'testnet';
}

export async function onShow() {
  const target = root?.querySelector('[data-wallet-daemon]');
  if (!target) return;
  let link = null, answered = false;
  try {
    const r = await fetch('/wallet/ui', { cache: 'no-store', signal: AbortSignal.timeout(12000) });
    if (r.status === 410) { link = daemonLink(await r.json()); answered = true; }
  } catch {
    /* said below */
  }
  const p = (text) => Object.assign(document.createElement('p'), { textContent: text });
  if (!answered) {
    target.replaceChildren(p('The address of the wallet daemon could not be read from the node. Open this page again to retry.'));
    return;
  }
  if (!link) {
    target.replaceChildren(p('This node reports no address for a wallet daemon. Set daemon_address in the [wallet] table of ergo-node.toml to where the daemon listens.'));
    return;
  }
  const a = document.createElement('a');
  a.href = link;
  a.rel = 'noopener noreferrer';
  a.className = 'btn';
  a.textContent = 'Open the wallet page';
  const address = document.createElement('p');
  address.append(Object.assign(document.createElement('code'), { textContent: link }));
  const note = daemonLinkNote(link, location.hostname);
  target.replaceChildren(address, ...(note ? [p(note)] : []), a,
    p('The address comes from daemon_address in the [wallet] table of ergo-node.toml. This page cannot check whether a daemon is running there.'));
}
