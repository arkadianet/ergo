// Overview: sync first, then operational metrics and detailed activity.
// The summary is patched in place; detailed panels use the slow tick.
import { api } from './api-client.js';
import { lineChart, barChart } from './chart.js';
import { num, bytes, dur, difficultyText, hashrateText } from './format.js';
import { subscribe, promptAuthorize } from './auth.js';
import { fetchOwnPk, ownPkHex } from './miners.js';
import { createChannelSub } from './ws-client.js';
import { blockRejectionState, hasActiveNodeIssue, nodeGuidance } from './node-guidance.js';
import { recentChain, nodeEvents, createEventFeed } from './chain-activity.js';
import { syncLayers, syncPhase, tipCopy, percentText, timeLeft, stallState, syncMeter as meter } from './sync-rings.js';
import { miningWork, miningWorkState } from './mining-work.js';
import { miningReward } from './mining-reward.js';
import { createRentSource, rentAccess, rentForecastView } from './storage-rent.js';

const rentSource = createRentSource(api);
const readEvents = createEventFeed(api.events);

const HISTORY_LEN = 60;
const WS_STALE_MS = 35_000;
const hist = { blockTimes: [], mempool: [], height: [], difficulty: [] };
const state = {
  status: null,
  info: null,
  tip: null,
  wsHeight: null,
  wsLastEventAt: 0,
  httpHeight: null,
  httpHeightAt: 0,
  identity: null,
  position: null,
  lastBlockMs: null,
  lastHeight: null,
  reachable: null,
};
let root = null;
let viewMode = localStorage.getItem('ergo.ovview') || 'cockpit';
let derivedTick = null;

// Which stage is running, from everything read so far. Heights pushed over the
// WebSocket are newer than the last status response, so they win.
function currentPhase() {
  // The status alone does not tell headers from blocks. Until the first round of
  // reads is in, the page says it is waiting instead of naming the wrong step.
  if (!state.status || !state._slow) return null;
  const applied = displayHeight();
  const status = applied == null ? state.status : { ...state.status, best_full_block_height: applied,
    best_header_height: Math.max(state.status.best_header_height ?? 0, applied) };
  return syncPhase({ ...state, ...state._slow, status });
}

function handleBlocksFrame(frame) {
  if (frame.type !== 'event' || frame.channel !== 'blocks') return;
  if (frame.event !== 'block_applied' && frame.event !== 'reorg') return;
  const h = frame.height ?? frame.data?.height;
  if (h == null) return;
  state.wsHeight = h;
  state.wsLastEventAt = Date.now();
  push(hist.height, h);
  onFast({ status: state.status, info: state.info });
  // At the tip a block is worth an immediate refresh. During sync blocks arrive
  // by the hundred and the regular tick is enough.
  if (state.status?.sync_state === 'at_tip' && !blockRefresh) blockRefresh = setTimeout(() => {
    blockRefresh = null;
    if (document.visibilityState !== 'hidden' && derivedTick) onSlow();
  }, 400);
}
let blockRefresh = null;

const blocksWs = createChannelSub({
  id: 'overview-blocks',
  channels: ['blocks'],
  onEvent: handleBlocksFrame,
});

/** Ages that can advance without a network round-trip (last block, uptime). */
function paintDerived() {
  if (!root) return;
  const tipMs = state.tip?.best_full_block?.timestamp_unix_ms ?? state.lastBlockMs;
  const ageS = tipMs ? Math.max(0, Math.floor((Date.now() - tipMs) / 1000)) : null;
  const historical = state.status?.sync_state !== 'at_tip' && ageS > 86400;
  setText('[data-label="lastblk"]', historical ? 'Local block date' : 'Local block age');
  setText('[data-k="lastblk"]', tipMs && historical
    ? new Date(tipMs).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
    : ageS != null ? dur(ageS) : '—');
  // Without a tip, only the height tells an empty chain from a failed read.
  setText('[data-s="lastblk"]', !tipMs ? (displayHeight() === 0 ? 'No block applied yet' : '') : historical ? 'Historical chain data' : 'Since this block was mined');
  const started = state.info?.started_at_unix_ms;
  if (started) {
    setText('[data-k="up"]', dur(Math.max(0, Math.floor((Date.now() - started) / 1000))));
  }
  paintFacts();
}

function startDerivedTick() {
  if (derivedTick) return;
  paintDerived();
  derivedTick = setInterval(paintDerived, 1000);
}

function stopDerivedTick() {
  if (!derivedTick) return;
  clearInterval(derivedTick);
  derivedTick = null;
}

// ---- domain formatters ----
function parseDiff(s) {
  const n = Number(s);
  return Number.isFinite(n) && n > 0 ? n : null;
}
function deriveHr(diff, info) {
  const s = Math.max(1, (info?.target_block_interval_ms ?? 120000) / 1000);
  return diff / s;
}
function push(buf, v) {
  if (v == null) return;
  buf.push(Number(v));
  if (buf.length > HISTORY_LEN) buf.shift();
}

const KPI = [
  ['peers', 'Connected peers', '#peers'],
  ['mp', 'Pending transactions', '#mempool'],
  ['lastblk', 'Local block age'],
  ['up', 'Node uptime'],
];

function setText(sel, t) {
  const e = root && root.querySelector(sel);
  if (e && e.textContent !== String(t)) e.textContent = t;
}

function wsHeightFresh(now = Date.now()) {
  // Freshness is time-based only: a reconnect must not revive a stale tip.
  return state.wsHeight != null && now - state.wsLastEventAt < WS_STALE_MS;
}

function noteHttpHeight(status) {
  const h = status?.best_full_block_height;
  if (h == null) return;
  const now = Date.now();
  state.httpHeight = h;
  state.httpHeightAt = now;
}

function displayHeight() {
  return wsHeightFresh() ? state.wsHeight : state.httpHeight ?? state.status?.best_full_block_height ?? null;
}

export function mount(el) {
  root = el;
  el.innerHTML = `
    <div class="pg-head pg-head--flush ov-top">
      <div>
        <h1 class="pg-title">Overview</h1>
        <div class="ov-ident" data-ident hidden>
          <span class="ov-ident__mode" data-ident-mode>—</span>
          <span class="ov-ident__chips" data-ident-chips></span>
        </div>
      </div>
      <div class="tabs ov-toggle" role="group" aria-label="overview view">
        <button class="tab" type="button" data-view="cockpit">Overview</button>
        <button class="tab" type="button" data-view="charts">Chain analytics</button>
      </div>
    </div>
    <section class="ov-sync" aria-label="Synchronization status" data-sync-tone="loading" data-size="full">
      <div class="ov-ring">
        <svg viewBox="0 0 120 120" aria-hidden="true"><circle class="ov-ring__base" cx="60" cy="60" r="52"/><circle class="ov-ring__value" data-ring cx="60" cy="60" r="52" pathLength="100" stroke-dasharray="0 100"/><path class="ov-ring__check" d="m40 61 14 14 27-29"/></svg>
        <strong data-sync-percent>—</strong>
      </div>
      <div class="ov-sync__summary">
        <div class="ov-sync__status" role="status" data-sync-label>Connecting to your node</div>
        <h2 data-sync-title>Waiting for sync status</h2>
        <p data-sync-copy>Progress will appear when the node responds.</p>
        <button class="btn btn--ghost ov-sync__action" type="button" data-guidance-action hidden></button>
      </div>
      <ol class="ov-stages" aria-label="Sync stages" data-stages></ol>
      <div class="ov-sync__progress" data-sync-measure hidden>
        <div class="ov-sync__counts"><strong data-k="value"></strong> <span data-sync-target></span></div>
        <div class="gauge" role="progressbar" aria-label="Progress of the current step" aria-valuemin="0" aria-valuemax="100" data-sync-progress><div class="gauge__fill" data-sync-fill></div></div>
      </div>
      <dl class="ov-sync__facts" data-sync-facts></dl>
      <p class="ov-sync__note" data-sync-note hidden></p>
    </section>
    <div class="ov-alerts" data-node-alerts role="status" hidden></div>
    <details class="ov-diagnostics" data-node-diagnostics hidden>
      <summary><span class="ov-diagnostics__title" data-diagnostics-title></span><span class="ov-diagnostics__meta" data-diagnostics-meta></span></summary>
      <div class="ov-diagnostics__body">
        <dl class="ov-diagnostics__status">
          <dt>API</dt><dd data-diagnostic-connection></dd><dt>Chain</dt><dd data-diagnostic-chain></dd>
          <dt>Headers</dt><dd data-diagnostic-headers></dd><dt>Applied</dt><dd data-diagnostic-applied></dd>
          <dt>Peers</dt><dd data-diagnostic-peers></dd><dt>Search index</dt><dd data-diagnostic-index></dd>
        </dl>
        <p class="ov-diagnostics__issues" data-diagnostic-issues></p>
        <p data-diagnostic-index-issues hidden></p>
        <section data-rejection-details hidden>
          <h3>Last block rejection</h3><p class="muted" data-rejection-meta></p>
          <p data-rejection-progress></p>
          <dl><dt>Block ID</dt><dd><code data-rejection-id></code></dd><dt>Reason</dt><dd data-rejection-reason></dd></dl>
          <p class="muted">Retained for diagnosis. Chain progress does not establish why this block was rejected; the node logs contain the validation context.</p>
        </section>
      </div>
    </details>
    <div class="kpi">
      ${KPI.map(
        ([k, l, href]) =>
          `<${href ? `a href="${href}"` : 'div'} class="kpi__t"><div class="micro-label"><span data-label="${k}">${l}</span>${href ? '<span aria-hidden="true">↗</span>' : ''}</div>` +
          `<div class="kpi__v" data-k="${k}">—</div>` +
          `<div class="kpi__s" data-s="${k}"></div></${href ? 'a' : 'div'}>`,
      ).join('')}
    </div>
    <div class="ov-body"></div>
    <div class="ov-prompt" data-auth-prompt hidden></div>`;
  el.querySelectorAll('.ov-toggle .tab').forEach((b) => {
    b.setAttribute('aria-pressed', String(b.dataset.view === viewMode));
    b.onclick = () => {
      viewMode = b.dataset.view;
      localStorage.setItem('ergo.ovview', viewMode);
      el.querySelectorAll('.ov-toggle .tab').forEach((x) =>
        x.setAttribute('aria-pressed', String(x.dataset.view === viewMode)),
      );
      renderBody();
    };
  });
  el.querySelector('[data-guidance-action]').onclick = () => {
    const destination = el.querySelector('[data-guidance-action]').dataset.destination;
    if (destination === 'diagnostics') {
      const details = el.querySelector('[data-node-diagnostics]');
      details.hidden = false;
      details.open = true;
      const summary = details.querySelector('summary');
      summary.focus({ preventScroll: true });
      summary.scrollIntoView({ block: 'start', behavior: 'instant' });
    } else if (destination) location.hash = destination;
  };
  // Authorize prompt: visible only while no api_key is set. Built once; the
  // subscription just toggles visibility as the auth state changes.
  const prompt = root.querySelector('[data-auth-prompt]');
  if (prompt) {
    const txt = document.createElement('span');
    txt.textContent = 'Read-only access. Authorize to see logs and mining work, or to change votes.';
    const btn = document.createElement('button');
    btn.className = 'btn btn--ghost btn--sm';
    btn.type = 'button';
    btn.textContent = 'Authorize';
    btn.addEventListener('click', promptAuthorize);
    prompt.append(txt, btn);
    subscribe((s) => {
      prompt.hidden = s !== 'none';
    });
  }
  renderBody();
  if (state.status) onFast({ status: state.status, info: state.info });
  // onSlow() reads the identity. Render the cached copy first so a re-entry
  // doesn't flash empty.
  if (state.identity) renderIdentity();
  blocksWs.start();
  startDerivedTick();
}

export function onShow() {
  blocksWs.start();
  startDerivedTick();
  if (state.status) onFast({ status: state.status, info: state.info });
}

export function onHide() {
  blocksWs.stop();
  stopDerivedTick();
}

// ---- node identity strip ----
// Settings of the node change only with a restart, so its process answers once.
const oncePerProcess = (name, read) => every(name, Infinity, state.info?.started_at_unix_ms, read);
async function fetchIdentity() {
  const id = await oncePerProcess('identity', api.identity);
  if (!id || id === state.identity) return;
  state.identity = id;
  renderIdentity();
}

function chip(label, on) {
  const c = document.createElement('span');
  c.className = `pill ${on ? 'pill--ok' : ''}`;
  c.textContent = `${label} ${on ? 'on' : 'off'}`;
  return c;
}

function renderIdentity() {
  if (!root) return;
  const wrap = root.querySelector('[data-ident]');
  const modeEl = root.querySelector('[data-ident-mode]');
  const chips = root.querySelector('[data-ident-chips]');
  if (!wrap || !modeEl || !chips) return;
  const id = state.identity;
  // No identity yet (fetch failed / in flight): keep the strip hidden
  // so the page never shows a half-rendered node descriptor.
  if (!id) {
    wrap.hidden = true;
    return;
  }
  wrap.hidden = false;
  const mode = id.mode || '—';
  modeEl.textContent = bootstrapRunning() ? mode.split(' · ').filter((part) => !part.endsWith('-bootstrapped')).join(' · ') : mode;
  chips.replaceChildren();
  chips.append(chip('Mining', !!id.mining), chip('Search index', !!id.extra_index_enabled));
  // verify-tx is the validation-core signal; flag it like the others.
  const vtx = document.createElement('span');
  vtx.className = `pill ${id.verify_transactions ? 'pill--ok' : 'pill--warn'}`;
  vtx.textContent = id.verify_transactions ? 'Transaction checks on' : 'Transaction checks off';
  chips.append(vtx);
  // How the chain state was obtained, once it is there. While the bootstrap is
  // still running the configuration alone proves nothing.
  if (id.utxo_bootstrap || id.nipopow_bootstrap) {
    const b = document.createElement('span');
    b.className = 'pill';
    b.textContent = bootstrapRunning() ? 'Snapshot sync running' : id.utxo_bootstrap ? 'Started from a state snapshot' : 'Started from a chain proof';
    chips.append(b);
  }
}

function bootstrapRunning() {
  const phase = state.status?.bootstrap?.phase;
  return !!phase && phase !== 'post_install_catchup';
}

// ---- KPI band (1 Hz) ----
export function onFast({ status, info, reachable, failure = 0 }) {
  if (reachable !== undefined) { state.reachable = reachable; state.failure = failure; }
  if (info?.started_at_unix_ms && state.info?.started_at_unix_ms && info.started_at_unix_ms !== state.info.started_at_unix_ms) {
    state.wsHeight = null;
    state.httpHeight = null;
  }
  const wasBootstrapping = bootstrapRunning();
  if (status) state.status = status;
  if (bootstrapRunning() !== wasBootstrapping) renderIdentity();
  if (info) state.info = info;
  const s = state.status;
  const i = state.info;
  if (!root) return;

  noteHttpHeight(s);
  const blkH = displayHeight();
  const phase = currentPhase();
  // Before /sync has answered once, the header step looks like the block step.
  if (state.reachable !== false && phase && (state._slow?.sync || s.bootstrap)) meter.record(phase.id, phase.value);
  const stall = stallState({ phase, status: s });
  const guidance = nodeGuidance({ reachable: state.reachable, status: s, indexer: state._slow?.indexer, indexerHealth: state._slow?.indexerHealth, identity: state.identity, stall });
  paintSync(phase, guidance, blkH, stall);
  paintAlerts(guidance);
  paintDerived();

  setText('[data-k="peers"]', num(s?.peer_count));
  const sampled = state.position?.peers_sampled;
  setText('[data-s="peers"]', sampled ? `${num(sampled)} report a chain height` : s ? 'Connected now' : '');

  setText('[data-k="mp"]', num(s?.mempool_size));
  const mp = state._slow?.mempool;
  setText('[data-s="mp"]', mp ? `${bytes(mp.total_bytes)} / ${bytes(mp.capacity_bytes)} capacity` : 'Awaiting mempool data');

  // Prefer boot timestamp so uptime advances between rare /info refreshes.
  if (i?.started_at_unix_ms) {
    setText('[data-k="up"]', dur(Math.max(0, Math.floor((Date.now() - i.started_at_unix_ms) / 1000))));
  } else {
    setText('[data-k="up"]', i ? dur(i.uptime_seconds) : '—');
  }
  setText('[data-s="up"]', 'Since last restart');
}

function paintAlerts(guidance) {
  const host = root.querySelector('[data-node-alerts]');
  if (!host) return;
  const s = state.status;
  const rejection = blockRejectionState(s);
  const alerts = [];
  if (s?.sync_wedged) alerts.push('Chain sync is blocked by a deep fork. Review the node logs and recovery procedure before taking action.');
  if (s?.apply_wedged) alerts.push('A block is taking longer than the node’s processing threshold. Inspect the node logs.');
  if (s?.last_storage_error) alerts.push(`Storage error reported: ${s.last_storage_error}`);
  if (rejection === 'unresolved') alerts.push(`Block validation rejected a block${s.last_block_apply_error.height != null ? ` at height ${num(s.last_block_apply_error.height)}` : ''}. Recovery is not yet confirmed. Review the rejection details below and the node logs.`);
  if (s?.shadow?.diverged) alerts.push('Shadow validation reports a chain divergence from the reference node. Review the validation logs.');
  const text = alerts.join('\n');
  if (host.textContent !== text) host.textContent = text;
  host.hidden = !alerts.length;
  const details = root.querySelector('[data-node-diagnostics]');
  details.hidden = rejection === 'none' && guidance?.destination !== 'diagnostics';
  if (details.hidden) return;
  const historical = rejection === 'historical';
  const onlyHistory = historical && guidance?.destination !== 'diagnostics';
  details.dataset.state = hasActiveNodeIssue(s) ? 'unresolved' : 'info';
  setText('[data-diagnostics-title]', onlyHistory ? 'Past block rejection · chain advanced' : 'Node diagnostics');
  setText('[data-diagnostics-meta]', onlyHistory ? `Height ${num(s.last_block_apply_error.height)} · details` : 'Status, progress & reported issues');
  setText('[data-diagnostic-connection]', state.reachable === false ? 'Unreachable · last reported values' : state.reachable === true ? 'Connected' : 'Unconfirmed');
  setText('[data-diagnostic-chain]', ({ at_tip: 'At chain tip', syncing: 'Syncing', stalled: 'Stalled', disconnected: 'Disconnected' })[s?.sync_state] || s?.sync_state || 'Unavailable');
  setText('[data-diagnostic-headers]', num(s?.best_header_height));
  setText('[data-diagnostic-applied]', num(s?.best_full_block_height));
  setText('[data-diagnostic-peers]', num(s?.peer_count));
  const index = state._slow?.indexerHealth;
  setText('[data-diagnostic-index]', index ? `${index.status === 'caughtUp' ? 'Ready' : index.status} · ${num(index.indexedHeight)} / ${num(index.fullHeight)} blocks` : 'Unavailable');
  const indexIssues = [];
  if (index?.haltReason) indexIssues.push(`Index halt reason: ${index.haltReason}.`);
  if (index?.repair?.pending) indexIssues.push(`Index repair in progress · ${num(index.repair.nextGi)} boxes processed.`);
  if (index?.repair?.skipped > 0) indexIssues.push(`Index repair skipped ${num(index.repair.skipped)} boxes. Review the indexer logs.`);
  setText('[data-diagnostic-index-issues]', indexIssues.join(' '));
  root.querySelector('[data-diagnostic-index-issues]').hidden = !indexIssues.length;
  const diagnosticIssues = [...alerts];
  if (s?.sync_wedged) diagnosticIssues.push(`Fork below height ${num(s.sync_wedged.fork_below_height)}; rollback window ${num(s.sync_wedged.max_rollback_depth)} blocks.`);
  if (s?.shadow?.diverged) diagnosticIssues.push(`Reference comparison: ${s.shadow.diverged.kind} at height ${num(s.shadow.diverged.height)}.`);
  setText('[data-diagnostic-issues]', diagnosticIssues.join('\n') || (state.reachable === false ? 'Connection unavailable; diagnostic values are from the last response.' : onlyHistory ? 'No active node processing alarm is reported.' : guidance?.detail || 'No additional diagnostic message was returned.'));
  root.querySelector('[data-rejection-details]').hidden = rejection === 'none';
  if (rejection === 'none') return;
  const error = s.last_block_apply_error;
  const age = Number.isFinite(error.age_ms) && error.age_ms >= 0 ? `${dur(Math.floor(error.age_ms / 1000))} ago` : 'Time unavailable';
  const count = s.block_apply_errors_total;
  setText('[data-rejection-meta]', `Height ${num(error.height)} · ${age}${Number.isSafeInteger(count) && count > 0 ? ` · ${num(count)} rejection${count === 1 ? '' : 's'} this session` : ''}`);
  setText('[data-rejection-progress]', historical
    ? `Last reported applied height: ${num(s.best_full_block_height)} — ${num(s.best_full_block_height - error.height)} blocks beyond this rejection. This past event is not an active sync warning.`
    : `Last reported applied height: ${num(s.best_full_block_height)}. Applied blocks have not been confirmed beyond the rejected height.`);
  setText('[data-rejection-id]', error.block_id || 'Unavailable');
  setText('[data-rejection-reason]', error.reason || 'No reason returned. Check the node logs.');
}

let heroPhase = null; // what paintFacts() measures between status responses

const TROUBLE = new Set(['unreachable', 'alarm', 'attention', 'stalled', 'disconnected']);

function paintSync(phase, guidance, applied, stall) {
  const s = state.status;
  const hero = root.querySelector('.ov-sync');
  const needsAction = guidance && (guidance.tone === 'warn' || guidance.tone === 'error' || guidance.destination === 'diagnostics');
  let tone = !phase ? 'loading' : phase.id === 'tip' ? 'at_tip' : phase.id === 'index' ? 'indexing' : 'syncing';
  let label = 'Connecting', title = 'Waiting for sync status', copy = 'Progress will appear when the node responds.';
  if (phase) {
    ({ title, copy } = phase);
    label = phase.id === 'tip' ? 'At chain tip' : phase.id === 'index' ? 'Blocks at chain tip' : phase.id === 'connect' ? 'Starting' : phase.id === 'snapshot' || phase.id === 'proof' ? 'Snapshot sync'
      : phase.step ? `Sync step ${phase.step} of ${phase.steps}` : 'Catching up';
  }
  if (s?.sync_state === 'stalled' && stall === 'checking') label = 'Checking progress';
  if (tone === 'at_tip') copy = tipCopy({ ...state._slow, identity: state.identity, applied });
  if (s?.bootstrap?.popow_phase === 'abandoned') copy = `The snapshot shortcut was abandoned: ${s.bootstrap.popow_abandon_reason || 'the chain proof could not be applied'}. Ordinary header sync continues.`;
  if (state.reachable === false) {
    const last = s ? ' These are the last values it sent.' : '';
    // A code is an answer: the node, or a proxy in front of it, is there.
    [tone, label, title, copy] = state.failure === 429
      ? ['unreachable', 'Requests limited', 'Your node asks this page to wait', `It limits requests from your address.${last} This page retries by itself.`]
      : state.failure >= 200 && state.failure < 300
        ? ['unreachable', 'API error', 'Your node cannot be read', `Something other than the node answered, perhaps a proxy or a sign-in page.${last} Reload the page to see it.`]
      : state.failure && state.failure !== 502 && state.failure !== 504
        ? ['unreachable', 'API error', 'Your node answers with an error', `Its status request returned HTTP ${state.failure}.${last} Check the node logs; this page retries by itself.`]
        : ['unreachable', 'Connection lost', 'Your node is unreachable', `Check that the node is running; this page reconnects by itself.${last}`];
  } else if (needsAction) {
    [tone, label, title, copy] = [guidance.tone === 'error' ? 'alarm' : 'attention', 'Needs attention', guidance.title, guidance.detail];
    if (stall === 'stopped' && guidance.title === 'Investigate the sync stall' && phase?.target) {
      title = `No new ${phase.unit} for ${dur(Math.floor((meter.quietMs() ?? 0) / 1000))}`;
      const at = phase.unit === 'chunks' ? `The snapshot download is at ${num(phase.value)} of ${num(phase.target)} chunks`
        : `${phase.id === 'headers' ? 'Header' : 'Block'} sync is at ${num(phase.value)} and the network at about ${num(phase.network?.height ?? phase.target)}`;
      copy = `${at}. Check the peer connections, then Activity & logs for the reason.`;
    }
  }
  const compact = tone === 'at_tip';
  hero.dataset.syncTone = tone;
  hero.dataset.size = compact ? 'compact' : 'full';
  setText('[data-sync-label]', label);
  setText('[data-sync-title]', title);
  setText('[data-sync-copy]', copy);
  const action = root.querySelector('[data-guidance-action]');
  action.hidden = !needsAction || !guidance.action || state.reachable === false;
  action.textContent = needsAction ? guidance.action || '' : '';
  action.dataset.destination = needsAction ? guidance.destination || '' : '';

  // In trouble, or with nothing left to count, a full ring would read as success.
  const settled = !compact && (phase?.id === 'tip' || !!phase?.idle);
  const percent = settled ? null : phase?.percent ?? null;
  const ring = root.querySelector('[data-ring]');
  ring.dataset.state = settled ? 'settled' : percent == null ? 'unknown' : 'measured';
  ring.setAttribute('stroke-dasharray', percent == null && !settled ? '1.5 3.5' : `${compact || settled ? 100 : percent} 100`);
  setText('[data-sync-percent]', settled ? (needsAction || state.reachable === false ? '!' : '…') : percent == null ? '—' : percentText(percent));
  const measure = root.querySelector('[data-sync-measure]');
  measure.hidden = compact || settled || phase?.value == null || !(phase.target > 0);
  if (!measure.hidden) {
    const about = phase.approximate ? 'about ' : '';
    setText('[data-k="value"]', num(phase.value));
    setText('[data-sync-target]', `of ${about}${num(phase.target)} ${phase.unit}`);
    root.querySelector('[data-sync-progress]').setAttribute('aria-valuenow', (Math.floor(percent * 100) / 100).toFixed(2));
    root.querySelector('[data-sync-fill]').style.width = `${percent}%`;
  }
  paintStages(phase, compact || !phase, applied);
  heroPhase = { phase, compact, trouble: TROUBLE.has(tone) };
}

function paintStages(phase, hidden, applied) {
  const host = root.querySelector('[data-stages]');
  host.hidden = hidden;
  if (hidden) return;
  const layers = syncLayers({ ...state, ...state._slow, status: { ...state.status, best_full_block_height: applied }, headerTarget: phase?.network?.height });
  if (phase?.id === 'snapshot' || phase?.id === 'proof') {
    layers.splice(1, 0, { id: 'snapshot', label: 'State snapshot', percent: phase.arrived ? 100 : phase.percent, state: 'progress', text: phase.arrived ? 'Installing' : phase.percent == null ? 'Preparing' : percentText(phase.percent) });
  }
  // Patch in place: this runs with every status response.
  if (host.children.length !== layers.length) {
    host.replaceChildren(...layers.map(() => {
      const row = document.createElement('li');
      row.innerHTML = '<span class="ov-stages__name"></span><span class="ov-stages__height"></span><span class="ov-stages__state"></span><span class="gauge" aria-hidden="true"><span class="gauge__fill"></span></span>';
      return row;
    }));
  }
  layers.forEach((layer, i) => {
    const row = host.children[i];
    const [name, height, stateText, gauge] = row.children;
    row.dataset.state = layer.state;
    name.textContent = layer.label;
    height.textContent = layer.height ? num(layer.height) : '';
    stateText.textContent = layer.text;
    gauge.firstChild.style.width = `${layer.state === 'disabled' ? 0 : layer.percent ?? 0}%`;
  });
}

// Rate and time left also move between status responses, so they are painted by
// the one-second tick.
function paintFacts() {
  const host = root?.querySelector('[data-sync-facts]');
  if (!host || !heroPhase) return;
  const { phase, compact, trouble } = heroPhase;
  const s = state.status;
  const facts = [];
  let note = '';
  if (compact) {
    facts.push(['Block height', num(displayHeight())]);
    if (s?.last_applied_height > 0 && s.last_apply_duration_ms != null) facts.push(['Last block applied in', `${num(s.last_apply_duration_ms)} ms`]);
  } else if (phase) {
    const pace = state.reachable === false ? null : meter.rate();
    const singular = phase.unit === 'blocks indexed' ? 'blocks' : phase.unit;
    if (phase.id === 'tip' || phase.idle) facts.push(['Block height', num(displayHeight())]);
    else if (phase.target > 0) {
      const speed = !pace ? 'Measuring…' : pace.perSecond > 0 ? `${pace.perSecond >= 20 ? num(Math.round(pace.perSecond)) : pace.perSecond.toFixed(1)} ${singular}/s` : `None in ${dur(pace.seconds)}`;
      facts.push(['Speed', state.reachable === false ? 'Unknown' : speed]);
      if (!trouble) facts.push(['Time left', timeLeft(phase.remaining, pace?.perSecond) || (pace ? 'Unknown' : 'Measuring…')]);
      facts.push(['Remaining', `${num(phase.remaining)} ${singular}`]);
    }
    if (phase.value == null && s?.bootstrap?.started_unix_ms > 0) facts.push(['Running for', dur(Math.max(0, Math.floor((Date.now() - s.bootstrap.started_unix_ms) / 1000)))]);
    if (phase.id === 'snapshot' && phase.boot) {
      if (phase.boot.snapshot_height > 0) facts.push(['Snapshot height', num(phase.boot.snapshot_height)]);
      if (phase.boot.voters > 0) facts.push(['Peers offering it', num(phase.boot.voters)]);
      if (phase.boot.manifest_id) facts.push(['Matches block header', phase.boot.trust_check_passed ? 'Yes' : 'Not checked yet']);
      note = 'The snapshot is checked against the state root in its block header. The node does not replay the blocks before it.';
    }
    const reached = phase.id === 'headers' ? state.tip?.best_header : phase.id === 'blocks' ? state.tip?.best_full_block : null;
    if (reached?.timestamp_unix_ms > 0) facts.push(['Chain date reached', new Date(reached.timestamp_unix_ms).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })]);
    if (phase.id === 'headers') note = `${phase.network?.source === 'peers' ? 'The target is the median height peers report' : 'The target is estimated from block times'}. Time left assumes the current speed and covers headers only; blocks take longer.`;
    if (phase.id === 'blocks' && phase.remaining > 5000) note = 'Time left assumes the current speed. Later blocks are larger, so it can take longer.';
  }
  while (host.children.length > facts.length) host.lastChild.remove();
  facts.forEach(([label, value], i) => {
    let cell = host.children[i];
    if (!cell) {
      cell = document.createElement('div');
      cell.append(document.createElement('dt'), document.createElement('dd'));
      host.append(cell);
    }
    if (cell.firstChild.textContent !== label) cell.firstChild.textContent = label;
    if (cell.lastChild.textContent !== value) cell.lastChild.textContent = value;
  });
  setText('[data-sync-note]', trouble ? '' : note);
  root.querySelector('[data-sync-note]').hidden = trouble || !note;
}

// ---- data ----
// Each read has its own pace: what changes with a block is read again when the
// height changes, slow-moving host data rarely. A failed read is retried on the
// next tick.
const reads = new Map();
async function every(name, ms, version, read) {
  const last = reads.get(name);
  const now = Date.now();
  if (last?.value != null && last.version === version && now - last.at < ms) return last.value;
  const value = await read();
  reads.set(name, { value, version, at: now });
  return value;
}

// Names the applied chain for the reads that change with it. A reorg can replace
// blocks and leave the height as it was.
const chainVersion = () => `${displayHeight()}:${state.status?.reorgs_total}`;

function rentInView() {
  const box = root?.querySelector('.ov-rent')?.getBoundingClientRect();
  return !!box && box.height > 0 && box.top < innerHeight && box.bottom > 0;
}

export async function onSlow() {
  await fetchIdentity();
  const miningOn = !!state.identity?.mining;
  if (miningOn) fetchOwnPk(true);
  const atTip = state.status?.sync_state === 'at_tip';
  const chain = chainVersion();
  const [tip, position, sync, indexer, indexerHealth, mempool, recent, host, events, candidate, rewardAddr] =
    await Promise.all([
      every('tip', atTip ? 30_000 : 3_000, chain, api.tip),
      every('position', atTip ? 60_000 : 8_000, null, api.chainPosition),
      api.sync(),
      api.indexedHeight(),
      api.indexerStatus(),
      every('mempool', 8_000, state.status?.mempool_size, api.mempoolSummary),
      every('recent', 60_000, atTip ? chain : Math.floor(Date.now() / 8_000), () => api.recentBlocks(10)),
      every('host', 20_000, null, api.host),
      every('events', 8_000, state.info?.started_at_unix_ms, () => readEvents(state.info?.started_at_unix_ms)),
      miningOn ? api.miningCandidate() : null,
      miningOn ? oncePerProcess('reward', api.miningRewardAddress) : null,
    ]);
  if (position) state.position = position;
  if (tip) state.tip = tip;
  if (rewardAddr?.rewardAddress) state.miningReward = rewardAddr.rewardAddress;
  if (miningOn) state.miningWork = candidate;
  if (candidate?.ok && candidate.data) {
    const work = candidate.data;
    // Track template turnover so the panel can show "refreshed Xs ago" —
    // template_seq bumps whenever the node rebuilds work for the miner.
    const identity = `${work.msg}:${work.template_seq}`;
    if (state.miningSeq !== identity) {
      state.miningSeq = identity;
      state.miningSeqAt = Date.now();
    }
  } else if (miningOn) {
    state.miningSeq = null;
    state.miningSeqAt = null;
  }

  // Mining-panel enrichment (mining nodes only): refetch the 720-block
  // miner fold + emission facts once per full-block tip advance — a 4s
  // cadence would hammer a 720-header fold for data that only changes
  // per block (same discipline as refreshChartData).
  if (miningOn) {
    const mtip = tip?.best_full_block;
    if (mtip?.height && mtip.header_id !== state.minerStatsAt) {
      state.minerStatsAt = mtip.header_id;
      api.minerStats(720).then((s) => {
        if (s) state.minerStats = s;
      });
      api.emissionAt(mtip.height).then((e) => {
        if (e) state.emission = e;
      });
    }
  }

  // history buffers
  if (state.status) {
    push(hist.height, state.status.best_full_block_height);
    push(hist.mempool, state.status.mempool_size);
  }
  if (tip?.best_full_block) {
    const h = tip.best_full_block.height;
    const ms = tip.best_full_block.timestamp_unix_ms;
    if (state.lastHeight != null && h > state.lastHeight && state.lastBlockMs != null) {
      const dt = (ms - state.lastBlockMs) / 1000;
      if (dt > 0 && dt < 36000) push(hist.blockTimes, dt);
    }
    state.lastHeight = h;
    state.lastBlockMs = ms;
  }
  const diff = parseDiff(tip?.best_header?.difficulty);
  if (diff != null) push(hist.difficulty, diff);

  // Lists keep their last answer through a failed read; the page already says
  // when the connection is lost. Index health is never carried over.
  const kept = state._slow || {};
  // Without /sync the header step cannot be told from the block step.
  state._slow = { sync: sync ?? kept.sync, indexer, indexerHealth, mempool: mempool ?? kept.mempool, recent: recent ?? kept.recent, host: host ?? kept.host, events: events ?? kept.events };
  renderBody();
  const rent = { tip: tip?.best_full_block, reorgs: state.status?.reorgs_total, indexer: indexerHealth, identity: state.identity, reachable: state.reachable };
  const forecast = rentSource.get();
  // Reading the rent window costs about a megabyte, so it happens only while the
  // panel is on screen, and only once the count of reorgs that the totals are
  // kept by is known. The source itself limits how often.
  if (rentAccess(rent) || (state.status && rentInView())) {
    rentSource.refresh(rent).then((next) => { if (next !== forecast) renderBody(); });
  }
  // Charts view: refresh the server-history series when the tip advanced.
  if (viewMode === 'charts') refreshChartData();
  // refresh KPI subs that depend on slow data
  if (state.status) onFast({ status: state.status, info: state.info });
}

function panel(title, openHash, openLabel = 'View all ↗') {
  const p = document.createElement('section');
  p.className = 'panel ov-panel';
  const head = document.createElement('div');
  head.className = 'panel__head';
  const t = document.createElement('h2');
  t.className = 'panel__title';
  t.textContent = title;
  head.append(t);
  if (openHash) {
    const a = document.createElement('a');
    a.className = 'ov-open';
    a.href = openHash;
    a.textContent = openLabel;
    head.append(a);
  }
  const body = document.createElement('div');
  body.className = 'panel__body ov-panel__body';
  p.append(head, body);
  return { panel: p, body };
}

function pipeRow(label, valTxt, frac, color) {
  const row = document.createElement('div');
  row.className = 'pipe';
  const l = document.createElement('span');
  l.className = 'pipe__l';
  l.textContent = label;
  const v = document.createElement('span');
  v.className = 'pipe__v';
  v.textContent = valTxt;
  const g = document.createElement('div');
  g.className = 'gauge';
  const pct = Math.round(Math.max(0, Math.min(100, frac * 100)));
  g.setAttribute('role', 'progressbar');
  g.setAttribute('aria-valuemin', '0');
  g.setAttribute('aria-valuemax', '100');
  g.setAttribute('aria-valuenow', String(pct));
  g.setAttribute('aria-label', label);
  const f = document.createElement('div');
  f.className = 'gauge__fill';
  f.style.width = `${Math.max(0, Math.min(100, frac * 100))}%`;
  if (color) f.style.background = color;
  g.append(f);
  row.append(l, v, g);
  return row;
}

function kv(label, value, color) {
  const r = document.createElement('div');
  r.className = 'ov-kv';
  const l = document.createElement('span');
  l.textContent = label;
  const v = document.createElement('span');
  v.textContent = value;
  if (color) v.style.color = color;
  r.append(l, v);
  return r;
}

function networkContext() {
  const context = document.createElement('div');
  context.className = 'ov-chain-context ov-network-context';
  const diff = parseDiff(state.tip?.best_header?.difficulty);
  context.append(
    kv('Header difficulty', difficultyText(diff)),
    kv('Est. network hashrate', diff != null ? hashrateText(deriveHr(diff, state.info)) : '—'),
  );
  return context;
}

function renderBody() {
  if (!root) return;
  const host = root.querySelector('.ov-body');
  if (!host) return;
  // Keyboard-safe rebuild: replacing the subtree while focus is inside it
  // dumps the user's focus to <body> on every 4s tick (the body now holds
  // links — recent blocks, mining reward, event heights). Defer the rebuild
  // until the focus has left; stale figures lose to keyboard usability. But the
  // button that asks for the operator key goes once the key is accepted.
  const focused = host.contains(document.activeElement) ? document.activeElement : null;
  const answered = focused?.matches('.mining-work > button') && !miningWorkState(state.miningWork).authorize;
  if (!answered && (focused || host.querySelector('.ov-block-bar:hover'))) return;
  const workDetailsOpen = host.querySelector('.mining-work__details')?.open || false;
  const rentDetailsOpen = host.querySelector('.ov-rent__explanation')?.open || false;
  host.replaceChildren();
  if (viewMode === 'charts') {
    renderCharts(host);
    return;
  }
  const slow = state._slow || {};
  const hasBlocks = (displayHeight() ?? 0) > 0;
  const grid = document.createElement('div');
  grid.className = 'ov-workspace';
  const column = () => {
    const c = document.createElement('div');
    c.className = 'ov-column';
    grid.append(c);
    return c;
  };
  const operations = column();
  const activity = column();
  host.append(grid);

  if (hasBlocks) {
    const { panel: p, body } = panel('Recent chain activity', '#explorer', 'Open explorer ↗');
    p.classList.add('ov-chain-panel');
    body.append(recentChain(slow.recent, state));
    activity.append(p);
  }

  // Index maintenance: only when there is something an operator needs to see.
  const ih = slow.indexerHealth;
  if (ih?.status === 'halted' || ih?.repair?.pending || ih?.repair?.skipped > 0) {
    const { panel: p, body } = panel('Search index maintenance');
    if (ih.status === 'halted') body.append(kv('Halted', ih.haltReason || 'Unknown reason', 'var(--red)'));
    if (ih.repair?.pending) {
      const total = ih.totals?.boxes ?? 0;
      const done = ih.repair.nextGi;
      body.append(done != null && total > 0
        ? pipeRow('Repair', `${num(done)} / ${num(total)}`, done / total, 'var(--yellow)')
        : kv('Repair', 'Queued; clearing old entries', 'var(--yellow)'));
    } else if (ih.repair?.skipped > 0) body.append(kv('Repair', `Finished; ${num(ih.repair.skipped)} boxes skipped`, 'var(--yellow)'));
    operations.append(p);
  }

  if (state.identity) {
    const { panel: p, body } = panel('Mining & network', '#mining', 'Open mining ↗');
    if (state.identity.mining) {
      const midTrunc = (t, head, tail) => (t && t.length > head + tail + 1 ? `${t.slice(0, head)}…${t.slice(-tail)}` : t || '—');
      body.append(miningWork(state.miningWork, { observedAt: state.miningSeqAt, detailsOpen: workDetailsOpen }));
      if (state.miningReward) {
        const a = document.createElement('a');
        a.className = 'ex-link';
        a.href = `#explorer/address/${state.miningReward}`;
        a.textContent = midTrunc(state.miningReward, 10, 6);
        const r = kv('Reward address', '');
        r.lastChild.append(a);
        body.append(r);
      }
      if (state.emission) body.append(miningReward(state.emission, 'local'));
      if (state.minerStats && ownPkHex()) {
        const mine = state.minerStats.miners.find((mm) => mm.pk === ownPkHex());
        body.append(kv(`Your blocks · last ${num(state.minerStats.blocks)}`, String(mine?.count || 0), 'var(--tx2)'));
      }
    } else body.append(kv('Mining', 'Off', 'var(--tx2)'));
    body.append(networkContext());
    operations.append(p);
  }

  {
    const { panel: p, body } = panel('Node resources');
    const h = slow.host;
    body.append(
      kv('Memory in use', bytes(h?.rss_bytes)),
      kv('Free disk space', bytes(h?.disk_free_bytes)),
      kv('Chain database', bytes(h?.state_db_bytes)),
      kv('Search index database', bytes(h?.index_db_bytes)),
    );
    if (slow.sync && state.status?.sync_state !== 'at_tip') body.append(kv('Blocks being downloaded', num(slow.sync.pending_blocks)));
    p.classList.add('ov-resources');
    host.append(p);
  }

  if (hasBlocks) activity.append(rentForecastView(rentSource.get(), rentDetailsOpen));
  {
    const { panel: p, body } = panel('Node events', '#activity', 'Open activity & logs ↗');
    p.classList.add('ov-event-panel');
    body.append(nodeEvents(slow.events, { reachable: state.reachable, hasBlocks }));
    (hasBlocks ? operations : activity).append(p);
  }
}

// ---- charts view: real server-history charts (built once, updated in place
// so hover state and DOM survive the 4 s renderBody rebuild) ----

const charts = {
  wrap: null,
  diff: null,
  hr: null,
  intervals: null,
  fees: null,
  lastFetchHeight: 0,
  inFlight: false,
};

function chartCard(title, chart) {
  const card = document.createElement('section');
  card.className = 'panel';
  const head = document.createElement('div');
  head.className = 'panel__head';
  const t = document.createElement('h2');
  t.className = 'panel__title';
  t.textContent = title;
  head.append(t);
  const body = document.createElement('div');
  body.className = 'panel__body';
  body.append(chart.el);
  card.append(head, body);
  return card;
}

function buildCharts() {
  charts.diff = lineChart({
    color: 'var(--purple)',
    xFmt: (h) => num(h),
    yFmt: difficultyText,
    label: 'network difficulty',
  });
  charts.hr = lineChart({
    color: 'var(--orange)',
    xFmt: (h) => num(h),
    yFmt: hashrateText,
    label: 'estimated hashrate',
  });
  charts.intervals = barChart({
    color: 'var(--green)',
    yFmt: (v) => `${num(v)} blocks`,
    label: 'block-interval distribution',
  });
  charts.fees = barChart({
    color: 'var(--blue)',
    yFmt: (v) => `${num(v)} tx`,
    label: 'mempool wait-time histogram',
  });
  charts.wrap = document.createElement('div');
  charts.wrap.className = 'ov-charts';
  charts.wrap.append(
    chartCard('Difficulty · last 720 blocks', charts.diff),
    chartCard('Est. hashrate · last 720 blocks', charts.hr),
    chartCard('Block intervals · last 720 blocks', charts.intervals),
    chartCard('Mempool age histogram · waiting tx', charts.fees),
  );
}

// Bucket consecutive-block timestamp deltas into a readable histogram.
const INTERVAL_BINS = [
  ['<30s', 0, 30],
  ['30–60s', 30, 60],
  ['1–2m', 60, 120],
  ['2–3m', 120, 180],
  ['3–5m', 180, 300],
  ['5–10m', 300, 600],
  ['>10m', 600, Infinity],
];

async function refreshChartData() {
  const tipH = state.status?.best_full_block_height ?? 0;
  // Difficulty/intervals only change on a new block — skip refetch otherwise.
  const needSeries = tipH > 0 && tipH !== charts.lastFetchHeight;
  if (charts.inFlight) return;
  charts.inFlight = true;
  try {
    const [series, histo] = await Promise.all([
      needSeries ? api.difficultyHistory(720) : null,
      api.poolHistogram(12, 3_600_000),
    ]);
    if (series?.points?.length) {
      charts.lastFetchHeight = tipH;
      const pts = series.points;
      // difficulty is a STRING on the wire because it can exceed 2^53 —
      // Number() here is a DELIBERATE approximate parse: charts are visual,
      // a sub-ppm rounding above 2^53 is invisible at pixel scale. Exact
      // rendering (the explorer block view) keeps the string verbatim.
      charts.diff.update(pts.map((p) => ({ x: p.height, y: Number(p.difficulty) })));
      // Estimated hashrate = difficulty / target interval — same derivation
      // as the KPI band (deriveHr), applied per point.
      const tgtS = Math.max(1, (state.info?.target_block_interval_ms ?? 120000) / 1000);
      charts.hr.update(pts.map((p) => ({ x: p.height, y: Number(p.difficulty) / tgtS })));
      const bins = INTERVAL_BINS.map(([label]) => ({ label, value: 0 }));
      for (let i = 1; i < pts.length; i++) {
        const dt = (pts[i].timestamp_unix_ms - pts[i - 1].timestamp_unix_ms) / 1000;
        if (!(dt >= 0)) continue;
        const bi = INTERVAL_BINS.findIndex(([, lo, hi]) => dt >= lo && dt < hi);
        if (bi >= 0) bins[bi].value += 1;
      }
      charts.intervals.update(bins);
    }
    if (Array.isArray(histo)) {
      // bins+1 wait-time buckets of {nTxns, totalFee}, oldest-waiting last.
      const stepMin = 3_600_000 / 12 / 60_000;
      charts.fees.update(
        histo.map((b, i) => ({
          label: i < 12 ? `${Math.round(i * stepMin)}–${Math.round((i + 1) * stepMin)}m` : `>${Math.round(12 * stepMin)}m`,
          value: b.nTxns ?? 0,
        })),
      );
    }
  } finally {
    charts.inFlight = false;
  }
}

function renderCharts(host) {
  if (!charts.wrap) {
    buildCharts();
    refreshChartData();
  }
  host.append(charts.wrap);
}
