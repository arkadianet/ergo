// Mining section: this node's mining state + the network mining landscape.
// Always visible — the network panels are meaningful on any node; the
// "Your node" panel shows an explicit disabled state when identity.mining
// is false. Network series follow the header tip; recently applied blocks
// follow the local full-block tip independently while syncing.
import { subscribe, CONFIGURE_API_KEY } from './auth.js';
import { api } from './api-client.js';
import { miningGuide } from './capabilities.js';
import { makeTable, copyBtn } from './table.js';
import { ergText, num, bytes, dur, truncMiddle, blockTime, difficultyText, hashrateText } from './format.js';
import { minerNode, poolLabel, fetchOwnPk, ownPkHex, groupMiners } from './miners.js';
import { miningWork, miningWorkState } from './mining-work.js';
import { miningReward } from './mining-reward.js';
import { createMiningInspector } from './mining-inspector.js';
import { miningPolicy } from './mining-policy.js';

const EPOCH = 128; // EIP-37 difficulty-adjustment period (blocks)

let els = null;
let recentTable = null;
let inspector = null;
let identity = null;
let candidate = null;
let candidateSeq = null;
let candidateSeqAt = null;
let rewardAddr = null;
let restarts = 0; // of the node, seen by this page
let info = null;
let tip = null;
let stats = null; // minerStats for the selected window
let emission = null;
let recentRows = [];
// Ids of the tips the figures below were read for. A reorg can replace a tip
// at the same height.
let lastFetchTip = null;
let lastRecentTip = null;
let distWindow = 720;
const TOP_MINERS = 10;
const MINER_PAGE = 25;
let minerLimit = TOP_MINERS;
let syncing = false;
let policyPanel = null;
let inspectorPanel = null;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// Label/value row (overview's .ov-kv vocabulary). `value` may be a Node.
function kvNode(label, value, color) {
  const r = el('div', 'ov-kv');
  const l = el('span', null, label);
  const v = el('span');
  if (value instanceof Node) v.append(value);
  else v.textContent = value == null ? '—' : String(value);
  if (color) v.style.color = color;
  r.append(l, v);
  return r;
}

// Steps to turn mining on, with a block to paste and its copy button.
function guideNode() {
  const guide = miningGuide(info?.network);
  const wrap = el('div', 'guide');
  wrap.append(el('p', null, guide.intro));
  const code = el('pre', 'code-block');
  const text = el('code', null, guide.config);
  text.tabIndex = 0;
  code.append(text, copyBtn(guide.config));
  wrap.append(code);
  const list = el('ul');
  for (const step of guide.steps) list.append(el('li', null, step));
  wrap.append(list);
  const link = el('a', 'ex-link', guide.linkText);
  link.href = guide.link; link.target = '_blank'; link.rel = 'noopener noreferrer';
  wrap.append(link);
  return wrap;
}

export function mount(elRoot) {
  elRoot.innerHTML = `
    <div class="pg-head">
      <div>
        <h1 class="pg-title">Mining</h1>
        <p class="pg-description">Your mining readiness and the network seen through your node's headers.</p>
        <span class="pg-count micro-label" data-sub></span>
      </div>
    </div>
    <p class="muted" data-configure-key hidden></p>
    <div class="mn-grid">
      <section class="panel">
        <div class="panel__head"><h2 class="panel__title">Your node</h2></div>
        <div class="panel__body" data-you></div>
      </section>
      <section class="panel">
        <div class="panel__head"><h2 class="panel__title">Network</h2></div>
        <div class="panel__body mn-network" data-net></div>
      </section>
      <section class="panel mn-full" data-inspector-panel>
        <div class="panel__head"><h2 class="panel__title">Candidate contents</h2></div>
        <div class="panel__body" data-inspector></div>
      </section>
      <section class="panel mn-full">
        <div class="panel__head">
          <h2 class="panel__title">Miner distribution</h2>
          <span class="mn-win" data-win></span>
        </div>
        <div class="panel__body" data-dist></div>
      </section>
      <section class="panel mn-full">
        <div class="panel__head"><h2 class="panel__title">Recently applied blocks</h2></div>
        <div class="panel__body" data-recent></div>
      </section>
    </div>`;
  subscribe((s) => {
    const guidance = elRoot.querySelector('[data-configure-key]');
    guidance.hidden = s !== 'unconfigured';
    guidance.textContent = CONFIGURE_API_KEY;
  });
  els = {
    sub: elRoot.querySelector('[data-sub]'),
    you: elRoot.querySelector('[data-you]'),
    net: elRoot.querySelector('[data-net]'),
    win: elRoot.querySelector('[data-win]'),
    dist: elRoot.querySelector('[data-dist]'),
    recent: elRoot.querySelector('[data-recent]'),
  };
  for (const w of [128, 720]) {
    const b = el('button', 'btn', `${w} blocks`);
    b.type = 'button';
    b.setAttribute('aria-pressed', String(w === distWindow));
    b.onclick = () => {
      if (distWindow === w) return;
      distWindow = w;
      for (const x of els.win.children) {
        x.setAttribute('aria-pressed', String(x.textContent === `${w} blocks`));
      }
      refetchStats();
    };
    els.win.append(b);
  }
  recentTable = makeTable(
    els.recent,
    [
      { key: 'height', label: 'Height', width: 90, render: (b) => blockLink(b, num(b.height)), sort: (b) => b.height },
      { key: 'age', label: 'Mined', width: 116, align: 'right', render: (b) => blockTime(b.timestamp_unix_ms), sort: (b) => -b.timestamp_unix_ms },
      { key: 'transaction_count', label: 'Txs', width: 60, align: 'right', sort: (b) => b.transaction_count },
      { key: 'size', label: 'Size', width: 80, align: 'right', render: (b) => bytes(b.size_bytes), sort: (b) => b.size_bytes },
      { key: 'miner', label: 'Miner', width: 150, render: (b) => minerNode(b.miner_address, b.miner_pk), sort: (b) => poolLabel(b.miner_address) || b.miner_address || '' },
      { key: 'id', label: 'Block ID', wideOnly: true, render: (b) => blockLink(b, truncMiddle(b.header_id, 8, 8)), sort: (b) => b.header_id },
    ],
    { rowKey: (b) => b.header_id, initialSort: { key: 'height', dir: -1 }, pageSize: 10, label: 'Recently applied blocks',
      emptyMessage: () => (tip?.best_header && !tip.best_full_block ? 'No block applied yet.' : 'Recent blocks have not been read yet.') },
  );
  inspector = createMiningInspector(elRoot.querySelector('[data-inspector]'));
  inspectorPanel = elRoot.querySelector('[data-inspector-panel]');
  policyPanel = miningPolicy();
  elRoot.querySelector('.mn-grid').append(policyPanel);
}

function blockLink(b, label) {
  const a = el('a', 'ex-link', label);
  a.href = `#explorer/block/${b.header_id}`;
  return a;
}

async function refetchStats() {
  // Window-race guard: a toggle can overlap onSlow's per-tip fetch (that
  // one runs outside this call), so commit a response only if the window
  // it was requested for is still the selected one at arrival time.
  const w = distWindow;
  const s = await api.minerStats(w);
  if (s && w === distWindow) {
    stats = s;
    render();
  }
}

export function onFast({ status, info: node }) {
  if (status) syncing = status.sync_state !== 'at_tip';
  // A restarted node may mine to another address.
  if (node && node.started_at_unix_ms !== info?.started_at_unix_ms) {
    if (info) restarts++;
    info = node;
    rewardAddr = null;
  }
}

export async function onSlow() {
  const askedAt = restarts;
  identity = await api.info();
  const miningOn = !!identity?.mining;
  if (miningOn) fetchOwnPk(true);
  const [tipNow, cand, rew] = await Promise.all([
    api.sync(),
    miningOn ? api.miningCandidate() : null,
    miningOn && !rewardAddr ? api.miningRewardAddress() : null,
  ]);
  if (tipNow) tip = tipNow;
  if (!info && identity?.network) info = identity;
  if (rew?.rewardAddress && askedAt === restarts) rewardAddr = rew.rewardAddress;
  // Work fetched while mining was enabled is retired once it is disabled.
  candidate = miningOn ? cand : null;
  if (cand?.ok && cand.data) {
    const identity = `${cand.data.msg}:${cand.data.template_seq}`;
    if (candidateSeq !== identity) {
      candidateSeq = identity;
      candidateSeqAt = Date.now();
    }
  } else {
    candidateSeq = null;
    candidateSeqAt = null;
  }

  // The inspector downloads in the background, and only for new work; the
  // network panels below need not wait for a candidate report.
  if (inspector) void inspector.refresh(candidate);

  // Network statistics are header-based. A historical full-block tip would
  // show an old block reward alongside today's difficulty while syncing.
  const header = tip?.best_header;
  if (header?.height && header.header_id !== lastFetchTip) {
    const w = distWindow;
    const [s, em] = await Promise.all([
      api.minerStats(w),
      api.emissionAt(header.height),
    ]);
    // Same window-race guard as refetchStats: don't let a stale-window
    // response (dispatched before a toggle) overwrite the fresh one.
    if (s && w === distWindow) stats = s;
    if (em) emission = em;
    if (s && em) lastFetchTip = header.header_id;
  }
  const applied = tip?.best_full_block;
  if (applied?.height && applied.header_id !== lastRecentTip) {
    const recent = await api.recentBlocks(32);
    if (Array.isArray(recent)) { recentRows = recent; lastRecentTip = applied.header_id; }
  }
  render();
}

let drawn = null; // what "Your node" shows now

function renderYourNode() {
  const work = miningWorkState(candidate);
  const view = typeof identity?.mining !== 'boolean' ? 'unknown'
    : !identity.mining ? `guide ${info?.network}` : work.candidate ? 'work' : `no work ${work.label} ${work.detail}`;
  // Keep what the reader is in stable during polling. A rebuild drops the focus,
  // and the guide never changes. Another view, such as work that is no longer
  // served or another reason for having none, replaces it at once.
  if (view === drawn && (!identity?.mining || els.you.contains(document.activeElement))) return;
  drawn = view;
  const workDetailsOpen = els.you.querySelector('.mining-work__details')?.open || false;
  els.you.replaceChildren();
  if (view === 'unknown') {
    els.you.append(el('p', 'muted', 'Mining configuration unavailable. Retrying…'));
  } else if (!identity.mining) {
    els.you.append(kvNode('Mining', 'Off', 'var(--tx2)'), guideNode());
  } else {
    els.you.append(kvNode('Mining', 'On', 'var(--green)'));
    els.you.append(miningWork(candidate, { observedAt: candidateSeqAt, detailsOpen: workDetailsOpen }));
    if (rewardAddr) {
      const a = el('a', 'ex-link', truncMiddle(rewardAddr, 10, 6));
      a.href = `#explorer/address/${rewardAddr}`;
      els.you.append(kvNode('Reward address', a));
    }
    if (stats && ownPkHex()) {
      const mine = stats.miners.find((m) => m.pk === ownPkHex());
      els.you.append(
        kvNode(`Your blocks · last ${num(stats.blocks)}`, String(mine?.count || 0), 'var(--tx2)'),
      );
    }
    const foot = el('div', 'ov-foot');
    foot.append(el('span', '', 'Matured rewards are spendable in your reward wallet.'));
    els.you.append(foot);
  }
}

function minerRow(label, count, total) {
  const row = el('li', 'mn-row');
  const name = el('span', 'mn-row__label');
  name.append(label);
  const bar = el('div', 'mn-bar');
  const fill = el('div', 'mn-bar__fill');
  // A full bar is every block in the window, so its length is the printed share.
  fill.style.width = `${total ? 100 * count / total : 0}%`;
  bar.append(fill);
  row.append(name, bar, el('span', 'mn-row__count', `${num(count)} · ${(100 * count / total).toFixed(1)}%`));
  return row;
}

function renderMiners() {
  // A rebuild would drop keyboard focus out of the list.
  if (els.dist.contains(document.activeElement)) return;
  els.dist.replaceChildren();
  const groups = groupMiners(stats?.miners);
  if (!groups.length) { els.dist.append(el('p', 'muted', 'No miner data yet.')); return; }
  const total = stats.blocks || groups.reduce((a, g) => a + g.count, 0);
  const share = (list) => `${(100 * list.reduce((a, g) => a + g.count, 0) / total).toFixed(1)}%`;
  const facts = el('dl', 'mn-facts');
  for (const [label, value] of [
    ['Largest share', share(groups.slice(0, 1))], ['Top 3 together', share(groups.slice(0, 3))],
    ['Miners and pools', num(groups.length)], ['Found one block', num(groups.filter((g) => g.count === 1).length)],
  ]) { const cell = el('div'); cell.append(el('dt', null, label), el('dd', null, value)); facts.append(cell); }
  const shown = groups.slice(0, minerLimit);
  const rest = groups.slice(minerLimit);
  const restCount = rest.reduce((a, g) => a + g.count, 0);
  const list = el('ol', 'mn-list');
  for (const g of shown) {
    const label = minerNode(g.address, g.pk, { head: 8, tail: 6 });
    if (g.addresses > 1) label.append(el('span', 'mn-row__note', `${g.addresses} addresses`));
    list.append(minerRow(label, g.count, total));
  }
  if (rest.length) {
    const row = minerRow(`${num(rest.length)} other miners`, restCount, total);
    row.classList.add('mn-row--rest');
    list.append(row);
  }
  const pager = el('div', 'dtable__pager');
  const button = (text, next) => {
    const b = el('button', 'btn btn--ghost', text);
    b.type = 'button';
    b.onclick = () => { minerLimit = next; b.blur(); renderMiners(); els.dist.querySelector('.dtable__pager button')?.focus({ preventScroll: true }); };
    pager.append(b);
  };
  if (rest.length) button(`Show ${Math.min(MINER_PAGE, rest.length)} more`, minerLimit + MINER_PAGE);
  if (minerLimit > TOP_MINERS) button('Show the top 10', TOP_MINERS);
  els.dist.append(facts, list, pager);
}

function render() {
  if (!els) return;
  // While headers are still arriving these figures describe that past height.
  const headerAge = Date.now() - (tip?.best_header?.timestamp_unix_ms || Infinity);
  const asOf = syncing && headerAge > 6 * 3_600_000
    ? `Chain figures are as of block ${num(tip.best_header.height)}, ${blockTime(tip.best_header.timestamp_unix_ms)}, not today's network.` : '';
  els.sub.textContent = asOf || (stats ? `${num(stats.blocks)} headers through height ${num(stats.tip_height)}` : '');
  const off = identity?.mining === false;
  if (inspectorPanel) inspectorPanel.hidden = off;
  if (policyPanel) policyPanel.hidden = off;
  renderYourNode();

  // ---- Network ----
  els.net.replaceChildren();
  const diffStr = tip?.best_header?.difficulty;
  // The exact decimal string can exceed 2^53; it stays in the tooltip.
  const difficulty = kvNode('Difficulty', difficultyText(diffStr));
  if (diffStr != null) difficulty.title = `Exact difficulty: ${diffStr}`;
  els.net.append(difficulty);
  const tgtS = Math.max(1, (info?.target_block_interval_ms ?? 120000) / 1000);
  if (diffStr != null) {
    els.net.append(kvNode('Estimated hashrate', hashrateText(Number(diffStr) / tgtS)));
  }
  const tipH = tip?.best_header?.height ?? 0;
  if (tipH) {
    const toGo = EPOCH - (tipH % EPOCH);
    els.net.append(kvNode('Header height', num(tipH)));
    els.net.append(kvNode('Next difficulty epoch', `${num(toGo)} ${toGo === 1 ? 'block' : 'blocks'} · about ${dur(Math.round(toGo * tgtS))}`));
  }
  if (emission) {
    els.net.append(miningReward(emission, 'header'));
    const issued = Number(emission.totalCoinsIssued);
    const remain = Number(emission.totalRemainCoins);
    if (issued > 0) {
      els.net.append(
        kvNode(
          'Supply issued',
          `${ergText(emission.totalCoinsIssued, 0)} · ${((100 * issued) / (issued + remain)).toFixed(2)}%`,
        ),
      );
    }
  }

  renderMiners();

  // ---- Recent blocks ----
  recentTable.update(recentRows);
}
