// Single source of truth for the operator api_key and its verification state.
//
// The key lives in this tab's sessionStorage (never disk) and is sent as the
// `api_key` request header by api-client.js (and the wallet section). It is
// NOT the wallet password — that unlocks the wallet server-side and stays in
// the wallet flow.
//
// Verification: a key carries one scope, so verify() asks one api_key-gated read
// per scope (see PROBES) — a 2xx or the node's 410 `wallet_moved` => valid; a
// key is invalid only when every probe refused it. Other gated calls confirm/deny opportunistically via
// report(). Public reads return 200 even with a bad key, so a 200 from them is
// NOT treated as proof; only an auth rejection or a 2xx from a *gated*
// call flips the state.
const KEY = 'ergo.apikey';
export const CONFIGURE_API_KEY = 'Configure [api.security] api_key_hash, then restart';
const LEGACY = 'ergo_api_key'; // pre-unification wallet slot

// One-time migration: MOVE a legacy wallet key into the unified slot, then
// remove the legacy slot so clearing the key can never resurrect the old value.
(function migrateLegacyKey() {
  try {
    const legacy = sessionStorage.getItem(LEGACY);
    if (legacy) {
      if (!sessionStorage.getItem(KEY)) sessionStorage.setItem(KEY, legacy);
      sessionStorage.removeItem(LEGACY);
    }
  } catch {
    /* sessionStorage blocked — nothing to migrate */
  }
})();

// none: no key set · checking: probe in flight · authorized: probe 200 ·
// unconfigured: no server hash · invalid: rejected key · unverified: inconclusive ·
// wait: the node limits wrong keys from this address.
let state = 'none';
let rechecking = false;
const subs = new Set();

export function getApiKey() {
  try {
    return sessionStorage.getItem(KEY) || '';
  } catch {
    return '';
  }
}

// Server configuration is independent of the key stored in this tab.
export function authState() {
  return state === 'unconfigured' ? state : (getApiKey() ? state : 'none');
}

export function subscribe(fn) {
  subs.add(fn);
  fn(authState());
  return () => subs.delete(fn);
}

function setState(s) {
  if (s === state) return;
  state = s;
  const snap = authState();
  for (const fn of subs) fn(snap);
}

// Opportunistic re-verify from api-client / wallet calls. `gated` marks a call
// the server actually auth-checks; a 2xx there confirms the key, whereas a 2xx
// from a public endpoint proves nothing. Only auth-specific reasons reject a key.
// `keyUsed` is the api_key the request was sent with; a response that arrives
// after the operator changed the key is ignored so it can't mislabel the new
// key (e.g. key A's 403 marking key B invalid).
export function report(status, gated = false, keyUsed, reason) {
  const key = getApiKey();
  if (keyUsed !== undefined && keyUsed !== key) return;
  if (status === 403 && reason === 'api-key-not-configured') {
    setState('unconfigured');
    return;
  }
  if ((status === 403 && reason === 'invalid.api-key') || (status === 401 && reason === 'unauthorized')) {
    if (state === 'unconfigured') return;
    if (!key) { setState('none'); return; }
    // A key of one scope is refused like a wrong key on a route of another, so
    // a refusal alone proves nothing: ask a route of every scope before saying so.
    if (state === 'invalid' || state === 'wait') return;
    if (!rechecking) { rechecking = true; verify(true).finally(() => { rechecking = false; }); }
    return;
  }
  if (!key) return;
  if (gated && status >= 200 && status < 300 && state !== 'authorized') {
    setState('authorized');
  }
}

// A key may carry one scope only (master, operator, mining, wallet), and the
// node answers a key outside the route's scope like a wrong key. So each probe
// is a cheap read of another scope, and a key is `invalid` only when every one
// of them refused it. `/wallet/status` goes first: on a node it answers 410
// `wallet_moved` once the key is accepted (the wallet lives in ergo-walletd).
const PROBES = ['/api/v1/node/config', '/api/v1/mining/policy', '/api/v1/wallet/status'];

// An answer counts only when it is the node's own: no redirect (a redirect with
// the key would hand it to another site), a JSON object, and for 410 and 409 the
// node's reason. A proxy's login page or its own 409/410 proves nothing.
async function probe(path, probeKey) {
  const r = await fetch(path, { cache: 'no-store', redirect: 'error', headers: probeKey ? { api_key: probeKey } : {} });
  const body = await r.json().catch(() => null);
  const own = !r.redirected && body !== null && typeof body === 'object' && !Array.isArray(body);
  const reason = body?.error?.reason ?? body?.reason ?? body?.code;
  const message = body?.error?.message ?? body?.message ?? body?.detail ?? '';
  const retry = Number(r.headers?.get?.('retry-after'));
  return { status: r.status, own, reason, message, retry: Number.isFinite(retry) && retry > 0 ? retry : null };
}

let waitSeconds = null;

// The probes of one check are asked one after the other, and the first answer
// that proves the key ends it: every wrong key the node sees uses one of the
// few tries it allows an address.
async function verify(quiet = false) {
  const probeKey = getApiKey();
  if (probeKey && !quiet) setState('checking');
  try {
    let refusals = 0;
    for (const path of PROBES) {
      const { status, own, reason, message, retry } = await probe(path, probeKey);
      if (probeKey !== getApiKey()) return; // a newer setApiKey superseded this probe
      if (status === 429) { // too many wrong keys: another probe would only extend the wait
        waitSeconds = retry;
        setState('wait');
        return;
      }
      if (!own) { setState('unverified'); return; } // not the node's answer
      // The server has no key configured: nothing to verify against.
      if ((status === 403 || status === 401) && (reason === 'api-key-not-configured' || /API key not configured/i.test(message))) {
        setState('unconfigured');
        return;
      }
      const accepted = (status >= 200 && status < 300)
        || (status === 410 && reason === 'wallet_moved')
        || (status === 409 && typeof reason === 'string');
      if (accepted) {
        setState(probeKey ? 'authorized' : 'none');
        return;
      }
      if (status === 401 || status === 403) refusals++;
      else { setState('unverified'); return; } // 404, 5xx: no verdict
    }
    setState(refusals > 0 ? 'invalid' : 'unverified');
  } catch {
    if (probeKey === getApiKey()) setState('unverified');
  }
}

export async function setApiKey(v) {
  const key = (v || '').trim();
  try {
    if (key) sessionStorage.setItem(KEY, key);
    else sessionStorage.removeItem(KEY);
    sessionStorage.removeItem(LEGACY);
  } catch {
    /* ignore storage errors */
  }
  if (!key && state !== 'unconfigured') setState('none');
  await verify();
}

const LABELS = {
  unconfigured: 'API key not configured',
  none: 'Authorize',
  checking: 'Checking…',
  authorized: 'Authorized',
  invalid: 'Invalid key',
  unverified: 'Key set',
  wait: 'Wait, then retry',
};
const DOT = {
  unconfigured: 'var(--yellow)',
  none: 'var(--tx3)',
  checking: 'var(--yellow)',
  authorized: 'var(--green)',
  invalid: 'var(--red)',
  unverified: 'var(--blue)',
  wait: 'var(--yellow)',
};
const TITLES = {
  unconfigured: CONFIGURE_API_KEY,
  none: 'No api_key set — click to authorize operator actions',
  checking: 'Verifying the api_key…',
  authorized: 'api_key verified — operator actions enabled',
  invalid: 'api_key rejected (403) — click to re-enter',
  unverified: 'api_key set but unverified (status probe unreachable)',
  wait: 'Too many wrong keys from this address. Wait before the next try.',
};

function renderChip(chip, s) {
  const dot = document.createElement('span');
  dot.textContent = '●';
  dot.style.color = DOT[s];
  dot.setAttribute('aria-hidden', 'true');
  const label = document.createElement('span');
  label.textContent = LABELS[s];
  chip.replaceChildren(dot, label);
  chip.setAttribute('aria-label', `Authorization: ${LABELS[s]}`);
  chip.title = s === 'wait' && waitSeconds ? `${TITLES[s]} (about ${waitSeconds} s)` : TITLES[s];
}

// Set by initAuth so other surfaces (the Overview prompt, voting hint) can open
// the Authorize dialog without reaching into the DOM themselves.
let dialogEl = null;
let inputEl = null;

// Open the Authorize dialog (prefilled with the current key, if any).
export function promptAuthorize() {
  if (!dialogEl) return;
  inputEl.value = getApiKey();
  dialogEl.showModal();
}

// Wire the shell lock chip + its dialog. The dialog template is static (no
// untrusted interpolation); the field value is assigned via the DOM.
export function initAuth(chip, dialog) {
  dialog.innerHTML = `
    <form method="dialog" class="dialog__body">
      <h3 class="micro-label">Authorize</h3>
      <p class="dialog__note">The operator <code>api_key</code> authorizes protected
        features (logs, mining, voting). This tab keeps it until you close it, and
        sends it as the <code>api_key</code> request header. This is not the wallet password.</p>
      <p class="dialog__note" data-configure-key hidden></p>
      <label>api_key
        <input id="auth-key" class="input" type="password" autocomplete="off"
               spellcheck="false"></label>
      <div class="dialog__actions">
        <button class="btn btn--primary" value="save" type="submit">Save</button>
        <button class="btn btn--danger" value="clear" type="submit">Clear</button>
        <button class="btn" value="cancel" type="submit">Close</button>
      </div>
    </form>`;
  const input = dialog.querySelector('#auth-key');
  dialogEl = dialog;
  inputEl = input;
  chip.addEventListener('click', promptAuthorize);
  dialog.addEventListener('close', () => {
    const v = dialog.returnValue;
    if (v === 'save') setApiKey(input.value);
    else if (v === 'clear') setApiKey('');
    input.value = ''; // don't leave the key in the DOM after the dialog closes
  });
  subscribe((s) => {
    renderChip(chip, s);
    const guidance = dialog.querySelector('[data-configure-key]');
    guidance.hidden = s !== 'unconfigured';
    guidance.textContent = CONFIGURE_API_KEY;
  });
  verify(); // Detect missing server configuration even before a key is entered.
}
