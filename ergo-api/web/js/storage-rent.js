import { ergText, num, counted } from './format.js';

const STORAGE_PERIOD = 1_051_200;
export const RENT_WINDOW = 720;
const PAGE_SIZE = 1_000;
const MAX_BOXES = 16_384;
const RETRY_MS = 30_000;
const REFRESH_MS = 600_000;
const INDEX_LAG = 10;
const idPattern = /^[0-9a-f]{64}$/i;
const tipKey = (tip) => `${tip?.height}:${tip?.header_id}`;

export function rentAccess({ tip, indexer, identity, reachable }) {
  if (reachable === false) return 'offline';
  if (identity?.extra_index_enabled === false) return 'disabled';
  if (indexer?.status === 'halted') return 'halted';
  if (indexer?.repair?.pending || indexer?.repair?.skipped > 0 || indexer?.repair?.drift_skips > 0) return 'degraded';
  if (indexer?.status === 'syncing') return 'syncing';
  if (indexer?.status !== 'caught_up' || !Number.isSafeInteger(tip?.height) || tip.height < 0 || tip.height > 0xffff_ffff - RENT_WINDOW ||
      !idPattern.test(tip.header_id ?? '') || indexer.indexed_height !== tip.height ||
      indexer.full_height !== tip.height) return 'unavailable';
  return null;
}

// Sum the node's consensus-aware rent_owed, never box balances or fee × size.
// Token IDs describe holdings in maturing boxes, not a miner token payout.
export function summarizeRent(items, height) {
  const next = { rent: 0n, boxes: 0, tokens: new Set() };
  const window = { rent: 0n, boxes: 0, tokens: new Set() };
  const seen = new Set();
  let excluded = 0;
  for (const box of items) {
    const boxId = String(box.box_id ?? '').toLowerCase();
    const maturity = box.creation_height + STORAGE_PERIOD;
    if (!idPattern.test(boxId) || seen.has(boxId) ||
        !Number.isSafeInteger(box.creation_height) || box.creation_height < 0 ||
        maturity < height + 1 || maturity > height + RENT_WINDOW ||
        !/^\d+$/.test(box.rent_owed ?? '') ||
        typeof box.collectable !== 'boolean' || !Array.isArray(box.assets) ||
        box.assets.some((asset) => !idPattern.test(asset.token_id ?? '')) ||
        (!box.collectable && box.rent_owed !== '0')) throw new Error('invalid-rent-data');
    seen.add(boxId);
    if (!box.collectable) excluded++;
    for (const bucket of maturity === height + 1 ? [next, window] : [window]) {
      bucket.rent += BigInt(box.rent_owed);
      bucket.boxes++;
      box.assets.forEach((asset) => bucket.tokens.add(asset.token_id.toLowerCase()));
    }
  }
  return {
    height, fromHeight: height + 1, toHeight: height + RENT_WINDOW, excluded,
    next: { ...next, tokens: next.tokens.size },
    window: { ...window, tokens: window.tokens.size },
  };
}

export async function loadRentForecast(api, tip) {
  const rows = [];
  let total = null;
  let cursor = null;
  const started = Date.now();
  do {
    if (Date.now() - started > 20_000) return { state: 'busy' };
    const response = await api.storageRentMatures(tip.height + 1, tip.height + RENT_WINDOW, cursor, PAGE_SIZE);
    if (!response?.ok) {
      const reason = response?.reason;
      return { state: reason === 'indexer_syncing' ? 'syncing' : reason === 'indexer_halted' ? 'halted' : response?.status === 404 ? 'unsupported' : response?.status === 429 ? 'limited' : 'unavailable' };
    }
    const page = response.data;
    if (!Array.isArray(page?.items) || !Number.isSafeInteger(page.meta?.total) || page.meta.total < 0 ||
        (total != null && page.meta.total !== total) || page.items.length > PAGE_SIZE) return { state: 'changed' };
    total = page.meta.total;
    if (total > MAX_BOXES) return { state: 'large', boxes: total };
    if (rows.length + page.items.length > total || (page.items.length === 0 && rows.length < total)) return { state: 'changed' };
    rows.push(...page.items);
    cursor = page.page?.next_cursor ?? null;
    if (!cursor && rows.length < total) return { state: 'changed' };
  } while (rows.length < total);
  // Offset pages and token lookups are separate database reads. Reject a
  // moving chain (including a same-height reorg), rather than mix snapshots.
  const [after, indexer] = await Promise.all([api.sync(), api.indexerStatus()]);
  if (tipKey(after?.best_full_block) !== tipKey(tip)) return { state: 'changed' };
  const blocked = rentAccess({ tip, indexer });
  if (blocked) return { state: blocked };
  try { return { state: 'ready', ...summarizeRent(rows, tip.height), headerId: tip.header_id, asOf: Date.now() }; }
  catch { return { state: 'unavailable' }; }
}

// The index is a block or so behind for a moment after every block, and single
// reads can fail. Neither makes totals for an earlier block wrong.
function passing(blocked, { tip, indexer }) {
  if (blocked !== 'syncing' && blocked !== 'unavailable') return false;
  return !Number.isSafeInteger(tip?.height) || !Number.isSafeInteger(indexer?.indexed_height) ||
    Math.abs(tip.height - indexer.indexed_height) <= INDEX_LAG;
}

// A completed scan is good for `refreshMs`; the totals name their block. A
// failed one retries after a pause. The last totals stay up through a refresh, a
// failed read or a briefly lagging index, but not beyond three refresh periods,
// and never once the index is halted, disabled, incomplete or unreachable, or
// once a reorg may have replaced their block. `reorgs` in the context is the
// node's count of them.
export function createRentSource(api, { refreshMs = REFRESH_MS } = {}) {
  let value = { state: 'idle' }, key = null, pending = null, generation = 0, attemptedAt = 0;
  const keepable = () => value.state === 'ready' && Date.now() - value.asOf < 3 * refreshMs;
  const replaced = ({ tip, reorgs }) => value.state === 'ready' &&
    (reorgs !== value.reorgs || (tip?.height <= value.height && tip.header_id !== value.headerId));
  return {
    get: () => value,
    refresh(context) {
      if (replaced(context)) {
        generation++; key = null; pending = null;
        value = { state: 'loading' };
      }
      const blocked = rentAccess(context);
      if (blocked) {
        if (keepable() && passing(blocked, context)) return Promise.resolve(value);
        generation++; key = null; pending = null;
        value = { state: blocked };
        return Promise.resolve(value);
      }
      const nextKey = tipKey(context.tip);
      if (value.state === 'ready' && Date.now() - value.asOf < refreshMs) return Promise.resolve(value);
      if (key === nextKey) {
        if (pending) return pending;
        if (Date.now() - attemptedAt < RETRY_MS) return Promise.resolve(value);
      }
      key = nextKey;
      const request = ++generation;
      attemptedAt = Date.now();
      if (!keepable()) value = { state: 'loading' };
      pending = loadRentForecast(api, context.tip).catch(() => ({ state: 'unavailable' })).then((result) => {
        if (generation === request) {
          const transient = ['changed', 'busy', 'unavailable', 'limited', 'syncing'].includes(result.state);
          if (!(transient && keepable())) value = { ...result, reorgs: context.reorgs };
          pending = null;
        }
        return value;
      });
      return pending;
    },
  };
}

const states = {
  idle: ['Not read yet', 'Rent totals are read while this panel is on screen.'],
  loading: ['Calculating', 'Reading the upcoming rent window…'],
  syncing: ['Waiting for index', 'Rent and token totals will appear automatically when the search index catches up.'],
  disabled: ['Index required', 'Enable the extra index to calculate rent and token totals.'],
  halted: ['Index halted', 'Resolve the reported index issue before rent totals can be calculated.'],
  degraded: ['Index incomplete', 'Index repair or skipped entries prevent reliable rent totals.'],
  offline: ['Node offline', 'Reconnect to the node to calculate the upcoming rent window.'],
  unavailable: ['Unavailable', 'The node has not returned a complete, current rent window. Retrying automatically.'],
  limited: ['Requests limited', 'The node limits requests from your address. Retrying automatically.'],
  unsupported: ['API unavailable', 'This node does not expose the rent-maturity API.'],
  changed: ['Chain changed', 'The chain changed during the read. Recalculating on the next refresh.'],
  busy: ['Calculation paused', 'This window took too long to read. Retrying automatically.'],
  large: ['Window too large', `This window exceeds the dashboard’s ${num(MAX_BOXES)}-box scan limit. Partial totals are not shown.`],
};

export function rentForecastView(forecast, detailsOpen = false) {
  const e = (tag, cls, text) => {
    const element = document.createElement(tag);
    if (cls) element.className = cls;
    if (text != null) element.textContent = text;
    return element;
  };
  const ready = forecast?.state === 'ready';
  const root = e('section', 'panel ov-rent');
  root.setAttribute('aria-label', 'Upcoming storage rent');
  const head = e('div', 'ov-rent__head');
  head.append(e('h2', 'panel__title', 'Upcoming storage rent'), e('span', 'ov-rent__status', ready ? `As of block ${num(forecast.height)} · refreshed every 10 min` : states[forecast?.state]?.[0] || 'Unavailable'));
  const metrics = e('div', 'ov-rent__metrics');
  const amount = (nano) => ergText(nano);
  const metric = (label, value, detail) => {
    const cell = e('div', 'ov-rent__metric');
    cell.append(e('span', 'ov-rent__label', label), e('strong', 'ov-rent__value', value), e('span', 'ov-rent__detail', detail));
    metrics.append(cell);
  };
  metric(ready ? `Maturing at block ${num(forecast.fromHeight)}` : 'Maturing at the next block', ready ? amount(forecast.next.rent) : '—', ready ? `${counted(forecast.next.boxes, 'box', 'boxes')} · ${counted(forecast.next.tokens, 'distinct token')}` : 'Newly eligible at the next local height');
  metric('Maturing within 720 blocks', ready ? amount(forecast.window.rent) : '—', ready ? `${counted(forecast.window.boxes, 'box', 'boxes')} · to block ${num(forecast.toHeight)}` : 'Includes the next block');
  metric('Tokens in those boxes', ready ? num(forecast.window.tokens) : '—', 'Distinct token IDs within 720 blocks');
  root.append(head, metrics);
  if (!ready) root.append(e('p', 'ov-rent__notice', states[forecast?.state]?.[1] || states.unavailable[1]));
  const details = e('details', 'ov-rent__explanation');
  details.open = detailsOpen;
  details.append(e('summary', null, 'Eligibility estimates · how to read these figures'));
  details.append(e('p', null, 'Newly eligible boxes only; already-overdue rent is excluded. The 720-block window includes the next block. Amounts use currently unspent boxes and the node’s latest known storage-rent parameters. Spending or parameter changes can alter them; collection is not guaranteed.'));
  details.append(e('p', null, 'Distinct tokens counts each token ID once across the window, including tokens in boxes that are impractical to collect. It measures token types held in those boxes, not token units or a guaranteed miner payout. Rent amounts use the node’s collectable estimate before transaction costs.'));
  if (ready && forecast.excluded) details.append(e('p', null, `${counted(forecast.excluded, 'box is', 'boxes are')} flagged as impractical to collect and left out of the ERG estimate.`));
  root.append(details);
  return root;
}
