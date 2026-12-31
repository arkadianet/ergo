// Best-effort telemetry reads resolve failed requests to null. Entity lookups, mining work and wallet reads
// preserve response status/reason so authorization failures stay distinguishable
// from unavailable data. The API key (if set) is read per-call.
//
// auth.report() lets the Authorize chip re-verify opportunistically: a 403
// with an auth reason updates the state; a 2xx from a *gated* request confirms it
// (a 2xx from a public read proves nothing — see auth.js).
import { getApiKey, report } from './auth.js';

// Entity lookups distinguish an authoritative 404 from a failed read. The
// best-effort telemetry getter below retains its existing nullable interface.
export class ReadError extends Error {
  constructor(status, reason) {
    super(reason || 'request failed');
    this.name = 'ReadError';
    this.status = status;
  }
}

// A node limits how much one client address may ask of some routes and answers
// 429 above that. A polled read then waits as long as the node says instead of
// adding to the load; a lookup the reader started is always sent. An operator key
// lifts the limit, so a wait holds only for the key it was given to.
const waits = new Map(); // route -> { until: time from which it may be asked again, key }
const LIMIT_SHOWN_MS = 15_000;
const routeOf = (path) => path.split('?')[0];
export function noteAnswer(path, response, now = Date.now(), key = getApiKey()) {
  for (const [route, { until }] of waits) if (until + LIMIT_SHOWN_MS < now) waits.delete(route);
  if (response.status !== 429) { waits.delete(routeOf(path)); return; }
  const seconds = Number(response.headers?.get('retry-after'));
  waits.set(routeOf(path), { until: now + 1000 * Math.min(300, Math.max(1, Number.isFinite(seconds) ? seconds : 5)), key });
}
// The reason of a refusal: `error.reason` from the native API, `code` from the
// daemon's Scala-compatible routes, whose `reason` is only a class of errors, and
// `reason` from the node's.
const reasonOf = (body) => body?.error?.reason ?? body?.code ?? body?.reason;
const applies = (wait) => wait?.key === getApiKey();
function mustWait(path, now = Date.now()) {
  const wait = waits.get(routeOf(path));
  return applies(wait) && wait.until > now;
}
// Whether a read was refused for that reason and has not been answered since.
export const requestsLimited = (now = Date.now()) => [...waits.values()].some((wait) => applies(wait) && wait.until + LIMIT_SHOWN_MS > now);

export async function lookupJson(path) {
  const headers = {};
  const key = getApiKey();
  if (key) headers['api_key'] = key;
  let r;
  try {
    r = await fetch(path, { cache: 'no-store', redirect: 'error', headers, signal: AbortSignal.timeout(12000) });
  } catch {
    throw new ReadError(0, 'request failed');
  }
  noteAnswer(path, r, Date.now(), key);
  // Failure envelopes carry the reason callers distinguish (auth, index gate).
  const error = r.ok || r.status === 404 ? null : await r.clone().json().catch(() => null);
  report(r.status, false, key, reasonOf(error));
  if (r.status === 404) return null;
  if (!r.ok) throw new ReadError(r.status, reasonOf(error) || `HTTP ${r.status}`);
  try {
    const data = await r.json();
    if (data == null) throw new Error('empty response');
    return data;
  } catch {
    throw new ReadError(r.status, 'invalid JSON response');
  }
}

async function getJson(path) {
  if (mustWait(path)) return null;
  try { return await lookupJson(path); }
  catch { return null; }
}

// A node without the search index has no route for its height, and says
// `indexer_disabled` when asked for its health. That answer holds
// until the node is restarted with one, so a polled read asks once a minute.
// `fresh` is for a read the reader started: it is always sent.
const ABSENT_MS = 60_000;
const absent = new Map();
async function getIndexStatus(path, fresh) {
  if (!fresh && (mustWait(path) || (absent.get(path) ?? 0) > Date.now())) return null;
  try {
    const status = await lookupJson(path);
    if (status) absent.delete(path);
    else absent.set(path, Date.now() + ABSENT_MS);
    return status;
  } catch (error) {
    if (error.message === 'indexer_disabled') absent.set(path, Date.now() + ABSENT_MS);
    return null;
  }
}

// Public rent reads retain readiness errors instead of turning them into zero.
async function getRentPage(fromHeight, toHeight, cursor, limit) {
  const path = '/api/v1/boxes/storage-rent';
  if (mustWait(path)) return { ok: false, status: 429, data: null, reason: 'rate_limited' };
  try {
    const r = await fetch(`${path}?from_height=${fromHeight}&to_height=${toHeight}&limit=${limit}&order=asc${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, {
      cache: 'no-store', signal: AbortSignal.timeout(12000),
    });
    noteAnswer(path, r);
    const data = await r.json().catch(() => null);
    return { ok: r.ok, status: r.status, data, reason: reasonOf(data) ?? null };
  } catch { return { ok: false, status: 0, data: null, reason: 'request-failed' }; }
}

// Mining reads need the operator key unless the node sets
// allow_unauthenticated_legacy_mining. So without a key each route is asked, and
// a refusal is remembered until a key has been used instead of being repeated.
const refused = new Map();
function knownRefusal(path, key) {
  if (key) { refused.clear(); return null; }
  return refused.get(path) || null;
}
function rememberRefusal(path, key, status, reason) {
  if (!key && status === 403) refused.set(path, { ok: false, status, data: null, reason: reason ?? null, detail: null });
}

async function getMiningFact(path) {
  const key = getApiKey();
  if (knownRefusal(path, key)) return null;
  try { return await lookupJson(path); }
  catch (error) {
    rememberRefusal(path, key, error.status, error.message);
    return null;
  }
}

// Preserve the response envelope so a 403 cannot masquerade as the node having
// no candidate (503).
async function getMiningCandidate() {
  const key = getApiKey();
  const known = knownRefusal('/mining/candidate', key);
  if (known) return known;
  try {
    const r = await fetch('/mining/candidate', {
      cache: 'no-store', redirect: 'error', headers: key ? { api_key: key } : {}, signal: AbortSignal.timeout(12000),
    });
    const data = await r.json().catch(() => null);
    report(r.status, true, key, data?.reason);
    rememberRefusal('/mining/candidate', key, r.status, data?.reason);
    // An in-flight response for an old key must not expose its work after
    // authorization is cleared or replaced in this tab.
    if (key !== getApiKey()) return null;
    return { ok: r.ok, status: r.status, data, reason: data?.reason ?? null, detail: data?.detail ?? null };
  } catch {
    return { ok: false, status: 0, data: null, reason: 'request-failed', detail: null };
  }
}

// POST a JSON body with the operator's api_key (auth-gated writes). Resolves to
// `{ ok, status, detail }` so callers can surface the precise rejection (403
// missing/invalid key, 409 mining disabled, 400 bad target) in the UI.
async function postJson(path, body) {
  try {
    const headers = { 'content-type': 'application/json' };
    const key = getApiKey();
    if (key) headers['api_key'] = key;
    const r = await fetch(path, { method: 'POST', redirect: 'error', headers, body: JSON.stringify(body) });
    const error = r.ok ? null : await r.clone().json().catch(() => null);
    report(r.status, true, key, reasonOf(error));
    if (r.ok) return { ok: true, status: r.status };
    let detail = null;
    try {
      const body = await r.json();
      detail = body.error?.message ?? body.detail;
    } catch {
      /* non-JSON error body */
    }
    return { ok: false, status: r.status, detail };
  } catch (e) {
    return { ok: false, status: 0, detail: String(e) };
  }
}

// Wallet routes need the raw status + the {reason|detail} envelope (403 ->
// re-authorize, wallet_locked, etc.), so they don't use getJson/postJson.
// Returns { ok, status, data, reason }; reports status to auth (gated).
async function walletReq(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  const key = getApiKey();
  if (key) headers['api_key'] = key;
  try {
    const r = await fetch(path, { cache: 'no-store', redirect: 'error', ...(opts.method ? {} : { signal: AbortSignal.timeout(12000) }), ...opts, headers });
    let data = null;
    let reason = null;
    const text = await r.text();
    if (text) {
      try {
        data = JSON.parse(text);
        reason = reasonOf(data) || data.detail || null;
      } catch {
        /* non-JSON body */
      }
    }
    // A 2xx whose body is not JSON is not the node's answer (a proxy's page), so it proves no key.
    if (!(r.ok && text && data === null)) report(r.status, true, key, reasonOf(data));
    if (key !== getApiKey()) return { ok: false, status: 0, data: null, reason: 'Authorization changed. Try again.' };
    return { ok: r.ok, status: r.status, data, reason };
  } catch (e) {
    return { ok: false, status: 0, data: null, reason: String(e) };
  }
}

function walletPost(path, body) {
  return walletReq(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

// Sync state, both tips, download progress and the position against the peers.
// Every node has them, so "not found" is an error here and not an answer.
// Rejects with a ReadError, so an error answer is not taken for a lost node.
async function getStatus() {
  const status = await lookupJson('/api/v1/node/sync');
  if (!status) throw new ReadError(404, 'not found');
  return status;
}

const itemsOf = async (path) => (await getJson(path))?.items ?? null;

// The parameters are public; the operator's own targets need the key. Without
// them `configured_votes` is null.
// Read with the key's answer reported, so a refusal shows in the key state.
async function ownVotes() {
  const r = await walletReq('/api/v1/voting/operator-votes');
  return r.ok ? r.data?.items ?? null : null;
}

async function getVotes() {
  const key = getApiKey();
  const [votes, own] = await Promise.all([
    getJson('/api/v1/voting/votes'),
    key ? ownVotes() : null,
  ]);
  // The public read can finish after the operator has changed or cleared the key.
  return votes && { ...votes, configured_votes: key === getApiKey() ? own : null };
}

export const api = {
  status: getStatus,
  // The same as `status`, or null when the read fails.
  sync: () => getJson('/api/v1/node/sync'),
  // Version, network, mode and features.
  info: () => getJson('/api/v1/node/info'),
  host: () => getJson('/api/v1/node/host'),
  indexedHeight: (fresh = false) => getIndexStatus('/blockchain/indexedHeight', fresh),
  // Operator health superset of indexedHeight (self-repair markers + totals).
  // Null without an index — the UI reads that as "extra-index disabled".
  indexerStatus: () => getIndexStatus('/api/v1/indexer/status'),
  recentBlocks: (n = 10) => itemsOf(`/api/v1/chain/blocks?limit=${n}`),
  // Operator event feed (bounded ring tail). `since` = last-seen seq.
  events: (since = 0) => getJson(`/api/v1/events${since ? `?since=${since}` : ''}`),
  // Structured logs share the operator gate and stale-key response protection.
  activity: (session, since = '0') => walletReq(`/api/v1/diagnostics/activity?limit=256${session ? `&session=${encodeURIComponent(session)}&since=${encodeURIComponent(since)}` : ''}`),
  // Mining surface — routes mount only when mining is wired (404 = off).
  // candidate is cheap on repeat calls (same-tip template cache node-side).
  miningCandidate: getMiningCandidate,
  miningCandidateDetails: (msg, sequence) => walletReq(`/api/v1/mining/candidate-details?msg=${encodeURIComponent(msg)}&template_seq=${encodeURIComponent(sequence)}`),
  miningHistory: () => walletReq('/api/v1/mining/history'),
  miningRewardAddress: () => getMiningFact('/mining/rewardAddress'),
  miningRewardPublicKey: () => getMiningFact('/mining/rewardPublicKey'),
  // Network mining landscape: last-`window` headers folded by miner pk,
  // addresses derived server-side.
  minerStats: (window = 720) => getJson(`/api/v1/mining/miner-stats?window=${window}`),
  // Emission schedule facts at a height ({minerReward, reemitted, …} nanoERG).
  emissionAt: (height) => getJson(`/emission/at/${height}`),
  storageRentMatures: getRentPage,
  difficultyHistory: (b = 60) => itemsOf(`/api/v1/stats/difficulty?limit=${b}`),
  // Mempool wait-time histogram: bins+1 buckets of {nTxns, totalFee}.
  poolHistogram: (bins = 10, maxtimeMs = 3_600_000) =>
    getJson(`/transactions/poolHistogram?bins=${bins}&maxtime=${maxtimeMs}`),
  peers: () => itemsOf('/api/v1/network/peers?limit=1024'),
  mempoolSummary: () => getJson('/api/v1/mempool/summary'),
  mempoolTransactions: () => getJson('/api/v1/mempool/transactions?limit=200'),
  txDetail: (id) => getJson(`/api/v1/transactions/${id}`),
  votes: getVotes,
  votesHistory: () => getJson('/api/v1/voting/history'),
  // Auth-gated write: `votes` is the full desired set (replaces current).
  setVotes: (votes) => postJson('/api/v1/voting/operator-votes', { votes }),
  // Wallet section: api_key-gated; each returns { ok, status, data, reason }.
  // /lock and /deriveNextKey are GET routes (see ergo-api wallet/mod.rs).
  wallet: {
    status: () => walletReq('/wallet/status'),
    boxes: (offset = 0, limit = 100) => walletReq(`/api/v1/wallet/boxes?offset=${offset}&limit=${limit}`),
    miningJobs: () => walletReq('/api/v1/wallet/mining-jobs'),
    createMiningJob: (request) => walletPost('/api/v1/wallet/mining-jobs', request),
    cancelMiningJob: (id) => walletPost(`/api/v1/wallet/mining-jobs/${encodeURIComponent(id)}/cancel`, {}),
    init: (body) => walletPost('/wallet/init', body),
    restore: (body) => walletPost('/wallet/restore', body),
    unlock: (pass) => walletPost('/wallet/unlock', { pass }),
    lock: () => walletReq('/wallet/lock'),
    balances: () => walletReq('/wallet/balances'),
    balance: () => walletReq('/api/v1/wallet/balance?includeUnconfirmed=true'),
    transactions: (offset = 0, limit = 12) => walletReq(`/api/v1/wallet/transactions?offset=${offset}&limit=${limit}`),
    build: (intent) => walletPost('/api/v1/wallet/transactions/build', intent),
    sign: (unsignedTransaction) => walletPost('/api/v1/wallet/transactions/sign', { unsignedTransaction }),
    submitSigned: (signedTransaction, delivery = 'broadcast', privateOptions = null) => walletPost('/api/v1/wallet/transactions/send', { type: 'signed', signedTransaction, delivery, privateOptions }),
    privateTransactions: () => walletReq('/api/v1/mining/private-transactions'),
    importPrivate: (signedTransactionHex, options = {}) => walletPost('/api/v1/mining/private-transactions', { signed_transaction_hex: signedTransactionHex, options }),
    cancelPrivate: (txId) => walletPost(`/api/v1/mining/private-transactions/${encodeURIComponent(txId)}/cancel`, {}),
    addresses: () => walletReq('/wallet/addresses'),
    deriveNextKey: () => walletReq('/wallet/deriveNextKey'),
    updateChangeAddress: (address) => walletPost('/wallet/updateChangeAddress', { address }),
    send: (requests) => walletPost('/wallet/payment/send', requests),
    // Native endpoint: sweep matured miner-reward boxes into one P2PK output,
    // EIP-27-correct (burns the re-emission token, pays pay-to-reemission).
    retrieveRewards: (body) => walletPost('/api/v1/wallet/rewards/retrieve', body),
  },
};

export { getJson };
