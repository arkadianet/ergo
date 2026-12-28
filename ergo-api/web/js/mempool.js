// Mempool page: honest capacity (slots = Scala-parity, prominent; bytes =
// local budget, subordinate) + weight policy + revalidation, a log-axis
// smoothed fee-distribution curve, and the tx table with an in-node
// detail drawer (inputs/outputs/tokens) via the tx-detail endpoint.
// Live updates come from WS `mempool`; HTTP is the 30s fallback + first paint.
import { api } from './api-client.js';
import { mempoolView } from './capabilities.js';
import { makeTable, copyBtn } from './table.js';
import { erg, num, bytes, ageMs, truncMiddle } from './format.js';
import { feeCurve } from './sparkline.js';
import { stats, logHistogram, logFrac } from './fee-stats.js';
import { createChannelSub } from './ws-client.js';

let root = null;
let table = null;
const detailCache = {}; // tx_id -> ApiTxDetail
const HTTP_FALLBACK_MS = 30_000;
let lastFullAt = 0;
let refreshTimer = null;
let refreshing = false;
let syncState = null;
let identity = null;
let lastTransactions = [];

const mempoolWs = createChannelSub({
  id: 'mempool-panel',
  channels: ['mempool'],
  onEvent(frame) {
    if (frame.type !== 'event' || frame.channel !== 'mempool') return;
    if (
      frame.event !== 'tx_accepted' &&
      frame.event !== 'tx_dropped' &&
      frame.event !== 'tx_confirmed'
    ) {
      return;
    }
    scheduleRefresh(150);
  },
});

function span(text, color) {
  const s = document.createElement('span');
  s.textContent = text;
  if (color) s.style.color = color;
  return s;
}

function txidNode(t) {
  const w = document.createElement('span');
  w.className = 'ex-hash';
  // Links into the explorer's tx view — the ungated detail route resolves
  // unconfirmed txs too, so the link works for pool entries. Row expansion
  // still works: the drawer toggle only fires outside `.copy`/anchor targets.
  const a = document.createElement('a');
  a.className = 'ex-link';
  a.href = `#explorer/tx/${t.tx_id}`;
  a.textContent = truncMiddle(t.tx_id, 10, 10);
  a.title = t.tx_id;
  w.append(a, ' ', copyBtn(t.tx_id));
  return w;
}

function srcText(t) {
  // The v1 API sends a flat source string, not the internal { kind, addr }.
  switch (t.source) {
    case 'peer': return 'peer';
    case 'api': return 'local · api';
    case 'public_api': return 'public api';
    case 'wallet': return 'local · wallet';
    case 'demoted_from_block': return 'from block';
    default: return 'unknown';
  }
}
function srcNode(t) {
  const isLocal = t.source === 'api' || t.source === 'wallet';
  return span(srcText(t), isLocal ? 'var(--green)' : 'var(--tx2)');
}

const COLS = [
  { key: 'tx_id', label: 'Transaction', primary: true, render: txidNode, sort: (r) => r.tx_id },
  // v1 amounts are base-10 strings (§1.1) — erg() takes the string exactly
  // (BigInt); sorting/stats coerce with Number().
  { key: 'fee', label: 'Fee, ERG', width: 84, primary: true, align: 'right', render: (r) => erg(r.fee), sort: (r) => Number(r.fee) },
  { key: 'feeb', label: 'Fee per byte', width: 76, primary: true, align: 'right', render: (r) => num(Number(r.fee_per_byte)), sort: (r) => Number(r.fee_per_byte) },
  { key: 'size', label: 'Size', width: 70, align: 'right', render: (r) => bytes(r.size_bytes), sort: (r) => r.size_bytes },
  { key: 'io', label: 'In/Out', width: 54, align: 'right', render: (r) => `${r.input_count}/${r.output_count}`, sort: (r) => r.input_count },
  { key: 'src', label: 'Source', width: 116, render: srcNode, sort: srcText },
  { key: 'age', label: 'Age', width: 54, align: 'right', render: (r) => ageMs(r.first_seen_age_ms), sort: (r) => r.first_seen_age_ms },
];

function ioRow(boxLike, withTokens) {
  const r = document.createElement('div');
  r.className = 'ov-kv';
  const a = document.createElement('span');
  a.textContent = boxLike.address ? truncMiddle(boxLike.address, 8, 6) : '(unresolved)';
  if (!boxLike.address) a.style.color = 'var(--tx3)';
  const v = document.createElement('span');
  v.textContent = erg(boxLike.value);
  r.append(a, v);
  const frag = document.createDocumentFragment();
  frag.append(r);
  if (withTokens && Array.isArray(boxLike.tokens)) {
    for (const tk of boxLike.tokens) {
      const tl = document.createElement('div');
      tl.className = 'mp-token';
      tl.textContent = `+ ${num(tk.amount)} ${truncMiddle(tk.token_id, 6, 4)}`;
      frag.append(tl);
    }
  }
  return frag;
}

function fillDetail(box, d) {
  box.replaceChildren();
  if (!d) {
    box.textContent = 'tx detail endpoint unavailable';
    box.style.color = 'var(--tx3)';
    return;
  }
  const grid = document.createElement('div');
  grid.className = 'drawer-grid';
  const col = (title, items, withTokens) => {
    const c = document.createElement('div');
    const h = document.createElement('div');
    h.className = 'micro-label';
    h.textContent = `${title} · ${items.length}`;
    c.append(h);
    for (const it of items) c.append(ioRow(it, withTokens));
    return c;
  };
  grid.append(col('Inputs', d.inputs || [], false), col('Outputs', d.outputs || [], true));
  box.append(grid);
}

function renderDetail(t) {
  const box = document.createElement('div');
  box.className = 'drawer-detail';
  if (t.tx_id in detailCache) {
    fillDetail(box, detailCache[t.tx_id]);
  } else {
    box.textContent = 'loading detail…';
    box.style.color = 'var(--tx3)';
    api.txDetail(t.tx_id).then((d) => {
      // A failed read is not kept, so opening the row again repeats it.
      if (d) detailCache[t.tx_id] = d;
      if (box.isConnected) {
        box.style.color = '';
        fillDetail(box, d);
      }
    });
  }
  return box;
}

export function mount(el) {
  root = el;
  el.innerHTML = `
    <div class="pg-head">
      <div>
        <h1 class="pg-title">Mempool</h1>
        <p class="pg-description">Unconfirmed transactions waiting to be included in a block.</p>
        <span class="pg-count micro-label" data-count></span>
      </div>
      <button class="btn btn--ghost" type="button" data-refresh>Refresh mempool</button>
    </div>
    <div class="banner banner--info" data-load-status role="status">Loading mempool data…</div>
    <div class="mp-cap">
      <div class="mp-cell">
        <div class="micro-label">Transaction capacity</div>
        <div class="mp-slot" data-slot>—</div>
        <div class="gauge" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" aria-label="mempool slots used"><div class="gauge__fill" data-slotfill></div></div>
      </div>
      <div class="mp-cell">
        <div class="micro-label">Memory budget</div>
        <div class="mp-byte" data-byte>—</div>
        <div class="gauge gauge--sub" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" aria-label="mempool bytes used"><div class="gauge__fill" data-bytefill></div></div>
      </div>
      <div class="mp-cell">
        <div class="micro-label">Admission policy</div>
        <div data-weight>—</div>
      </div>
      <div class="mp-cell">
        <div class="micro-label">Revalidation</div>
        <div class="mp-reval" data-reval>—</div>
        <div class="micro-label">pending</div>
      </div>
    </div>
    <div class="mp-fee" data-fee-panel hidden>
      <div class="mp-fee__row">
        <span class="micro-label">Fee per byte · nanoERG · logarithmic scale</span>
        <span class="micro-label" data-feestats></span>
      </div>
      <div class="mp-fee__curve" data-curve></div>
      <div class="mp-fee__axis"><span data-min></span><span data-max></span></div>
    </div>
    <div class="empty-state" data-empty hidden>
      <span class="empty-state__symbol" aria-hidden="true">0</span>
      <h2>No pending transactions</h2>
      <p data-empty-copy>Your node's mempool is empty. New transactions will appear here as they arrive.</p>
      <a class="btn btn--ghost" href="#explorer">Explore applied blocks →</a>
    </div>
    <div class="filter-bar" data-filters hidden>
      <label class="filter-bar__search">Find a transaction<input class="input" type="search" data-search placeholder="Transaction ID or source" autocomplete="off"></label>
      <button class="btn btn--ghost" type="button" data-clear-filter hidden>Clear search</button>
    </div>
    <div class="list-meta" data-list-meta hidden><span data-results role="status"></span><span>Fees in ERG · fee rate in nanoERG/byte</span></div>
    <div data-table hidden></div>`;
  table = makeTable(el.querySelector('[data-table]'), COLS, {
    rowKey: (r) => r.tx_id,
    renderDetail,
    initialSort: { key: 'feeb', dir: -1 },
    pageSize: 25,
    label: 'Pending transactions',
    emptyMessage: 'No transactions match this search. Clear the search to see all pending transactions.',
  });
  el.querySelector('[data-refresh]').addEventListener('click', fullRefresh);
  el.querySelector('[data-search]').addEventListener('input', filterTransactions);
  el.querySelector('[data-clear-filter]').addEventListener('click', () => {
    el.querySelector('[data-search]').value = '';
    el.querySelector('[data-search]').focus();
    filterTransactions();
  });
}

function filterTransactions() {
  const query = root.querySelector('[data-search]').value.trim().toLowerCase();
  const matches = lastTransactions.filter(t => [t.tx_id, srcText(t)].some(v => v.toLowerCase().includes(query)));
  root.querySelector('[data-clear-filter]').hidden = !query;
  root.querySelector('[data-results]').textContent = `${num(matches.length)} of ${num(lastTransactions.length)} loaded transactions`;
  table.update(matches);
}

export function onFast({ status }) {
  if (status) syncState = status.sync_state;
  const copy = root?.querySelector('[data-empty-copy]');
  if (copy) copy.textContent = mempoolView(identity, syncState).copy;
}

function weightLabel(wf) {
  if (wf == null) return '—';
  if (typeof wf === 'string') return wf === 'cost' ? 'Execution cost' : wf;
  return wf.kind || JSON.stringify(wf);
}

function scheduleRefresh(delayMs) {
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    // A hidden tab reads nothing; the next visible tick catches up.
    if (document.visibilityState === 'hidden') lastFullAt = 0;
    else fullRefresh();
  }, delayMs);
}

async function fullRefresh() {
  if (!root || refreshing) return;
  refreshing = true;
  const refresh = root.querySelector('[data-refresh]');
  refresh.disabled = true;
  refresh.textContent = 'Refreshing…';
  try {
    identity = await api.identity();
    const view = mempoolView(identity, syncState);
    root.querySelector('[data-empty] h2').textContent = view.title;
    root.querySelector('[data-empty-copy]').textContent = view.copy;
    root.querySelector('.mp-cap').hidden = view.disabled;
    if (view.disabled) {
      root.querySelector('[data-load-status]').hidden = true;
      root.querySelector('[data-count]').textContent = 'Disabled';
      root.querySelector('[data-empty]').hidden = false;
      for (const selector of ['[data-table]', '[data-filters]', '[data-list-meta]', '[data-fee-panel]']) root.querySelector(selector).hidden = true;
      lastTransactions = []; table.update([]);
      lastFullAt = Date.now();
      return;
    }
    const [summary, txWrap] = await Promise.all([api.mempoolSummary(), api.mempoolTransactions()]);
    const loadStatus = root.querySelector('[data-load-status]');
    if (!summary || !Array.isArray(txWrap?.items)) {
      // A failed read cannot establish that the current pool is empty.
      root.querySelector('[data-empty]').hidden = true;
      root.querySelector('[data-count]').textContent = 'Unavailable';
      loadStatus.className = 'banner banner--warn';
      loadStatus.textContent = 'Could not refresh mempool data. Any visible values are from the last successful read. Try Refresh mempool.';
      loadStatus.hidden = false;
      return;
    }
    loadStatus.hidden = true;
    const txs = (txWrap && txWrap.items) || []; // v1: mempool/transactions now returns {items,page}
    const empty = summary.size === 0 && txs.length === 0;
    root.querySelector('[data-empty]').hidden = !empty;
    root.querySelector('[data-table]').hidden = empty;
    root.querySelector('[data-filters]').hidden = empty;
    root.querySelector('[data-list-meta]').hidden = empty;
    root.querySelector('[data-fee-panel]').hidden = !txs.length;
    const set = (sel, t) => {
      const e = root.querySelector(sel);
      if (e) e.textContent = t;
    };
    const setW = (sel, pct) => {
      const e = root.querySelector(sel);
      if (!e) return;
      const clamped = Math.min(100, Math.max(0, pct));
      e.style.width = `${clamped}%`;
      // Mirror the fill into the parent gauge's aria-valuenow for screen readers.
      if (e.parentElement) e.parentElement.setAttribute('aria-valuenow', String(Math.round(clamped)));
    };

    root.querySelector('[data-count]').textContent = `${num(summary?.size ?? txs.length)} unconfirmed`;

    if (summary) {
      const slotPct = summary.capacity_count > 0 ? (summary.size / summary.capacity_count) * 100 : 0;
      set('[data-slot]', `${num(summary.size)} / ${num(summary.capacity_count)}  ·  ${slotPct.toFixed(0)}%`);
      setW('[data-slotfill]', slotPct);
      const bytePct = summary.capacity_bytes > 0 ? (summary.total_bytes / summary.capacity_bytes) * 100 : 0;
      set('[data-byte]', `${bytes(summary.total_bytes)} / ${bytes(summary.capacity_bytes)}  ·  ${bytePct.toFixed(0)}%`);
      setW('[data-bytefill]', bytePct);
      set('[data-reval]', num(summary.revalidation_pending));
    }
    set('[data-weight]', weightLabel(summary && summary.weight_function));

    // fee distribution
    const feeb = txs.map((t) => Number(t.fee_per_byte)).filter((v) => Number.isFinite(v));
    const curveHost = root.querySelector('[data-curve]');
    curveHost.replaceChildren();
    if (feeb.length) {
      const st = stats(feeb);
      const { counts, lo, hi } = logHistogram(feeb, 28);
      curveHost.append(feeCurve(counts, { medianFrac: logFrac(st.median, lo, hi) }));
      set('[data-feestats]', `median ${num(st.median)} · mode ${num(st.mode)} · mean ${num(Math.round(st.mean))}`);
      set('[data-min]', `min ${num(lo)}`);
      set('[data-max]', `max ${num(hi)}`);
    } else {
      set('[data-feestats]', '');
      set('[data-min]', '');
      set('[data-max]', '');
    }

    lastTransactions = txs;
    filterTransactions();
    lastFullAt = Date.now();
  } finally {
    refreshing = false;
    refresh.disabled = false;
    refresh.textContent = 'Refresh mempool';
  }
}

export function onShow() {
  mempoolWs.start();
  fullRefresh();
}

export function onHide() {
  mempoolWs.stop();
  if (refreshTimer) {
    clearTimeout(refreshTimer);
    refreshTimer = null;
  }
}

export async function onSlow() {
  // While WS is live, HTTP is only a 30s consistency fallback.
  if (mempoolWs.isConnected() && Date.now() - lastFullAt < HTTP_FALLBACK_MS) return;
  await fullRefresh();
}
