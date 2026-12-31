// Pure display formatters. No DOM, no I/O — testable in isolation.
export const NANO = 1_000_000_000n;

export function erg(nanoErg) {
  if (nanoErg == null) return '—';
  const n = BigInt(nanoErg);
  const whole = n / NANO;
  const frac = (n % NANO).toString().padStart(9, '0');
  return `${whole.toLocaleString('en-US')}.${frac}`.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '.0');
}

// Text somebody else chose (a peer's or a token's name) without the characters
// that reorder or hide what stands next to it: controls, direction marks and
// everything Unicode displays as nothing.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
export const plainText = (text) => (typeof text === 'string' ? text.replace(/[\t\n\r]+/g, ' ').replace(HIDDEN, '') : text);

export function bytes(b) {
  if (b == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = Number(b);
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 && i ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}

export function truncMiddle(s, head = 6, tail = 6) {
  if (!s || s.length <= head + tail + 1) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

// Parse a decimal-ERG string into exact BigInt nanoErg (9 dp), no float. Throws
// on malformed input or more than 9 fractional digits. Used by wallet send so a
// large amount is never silently corrupted by `Number * 1e9`.
export function nanoErgFromDecimal(str) {
  const s = String(str).trim();
  if (!/^\d+(\.\d+)?$/.test(s)) throw new Error('not a decimal number');
  const [whole, frac = ''] = s.split('.');
  if (frac.length > 9) throw new Error('more than 9 decimal places');
  return BigInt(whole) * NANO + BigInt((frac + '000000000').slice(0, 9));
}

export function ageMs(ms) {
  if (ms == null) return '—';
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

export function num(n) {
  if (n == null) return '—';
  // An integer string or BigInt keeps every digit; a Number cannot above 2^53.
  if (typeof n === 'bigint' || (typeof n === 'string' && /^-?\d+$/.test(n.trim()))) return BigInt(typeof n === 'string' ? n.trim() : n).toLocaleString('en-US');
  return Number(n).toLocaleString('en-US');
}

// Historical blocks are easier to place by date than by thousands of days.
export function blockTime(timestamp, now = Date.now()) {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return '—';
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  return seconds < 86400 ? `${dur(seconds)} ago` : new Date(timestamp).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

// Coarse duration from seconds: "42s" / "6m 4s" / "3h 12m" / "6d 4h".
export function dur(s) {
  if (s == null) return '—';
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

// ERG for display: grouped, at most `places` decimals, truncated not rounded.
export function ergText(nanoErg, places = 4) {
  if (nanoErg == null) return '—';
  const n = BigInt(nanoErg);
  const whole = (n / NANO).toLocaleString('en-US');
  const frac = (n % NANO).toString().padStart(9, '0').slice(0, places).replace(/0+$/, '');
  return `${whole}${frac ? `.${frac}` : ''} ERG`;
}

function scaled(value, units) {
  let v = Number(value);
  if (value == null || !Number.isFinite(v) || v <= 0) return '—';
  let i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(2)} ${units[i]}`.trim();
}
// Approximate by design; callers put the exact decimal string in a tooltip.
export const difficultyText = (d) => scaled(d, ['', 'K', 'M', 'G', 'T', 'P', 'E', 'Z', 'Y']);
export const hashrateText = (h) => scaled(h, ['H/s', 'kH/s', 'MH/s', 'GH/s', 'TH/s', 'PH/s', 'EH/s']);

// "1 box", "2 boxes".
export const counted = (n, one, many = `${one}s`) => `${num(n)} ${n === 1 ? one : many}`;

// Elapsed time for people: "4m 10s ago", "12 days ago", "5.6 years ago".
export function agoText(timestamp, now = Date.now()) {
  if (!Number.isFinite(timestamp) || timestamp <= 0) return '—';
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  const days = seconds / 86400;
  if (days < 1) return `${dur(seconds)} ago`;
  if (days < 60) return `${counted(Math.floor(days), 'day')} ago`;
  if (days < 730) return `${counted(Math.floor(days / 30.44), 'month')} ago`;
  return `${(Math.floor(days / 36.525) / 10).toFixed(1)} years ago`;
}

if (new URLSearchParams(location.search).has('selftest')) {
  const eq = (a, b, m) => console.assert(a === b, `format ${m}: ${a} !== ${b}`);
  eq(erg(1_500_000_000n), '1.5', 'erg 1.5');
  eq(erg(1_250_000n), '0.00125', 'erg sub');
  eq(erg(5_000_000_000n), '5.0', 'erg whole');
  eq(bytes(3_355_443), '3.2 MB', 'bytes');
  eq(truncMiddle('a'.repeat(64)), 'aaaaaa…aaaaaa', 'trunc');
  eq(ageMs(42_000), '42s', 'age s');
  eq(ageMs(7_400_000), '2h', 'age h');
  eq(String(nanoErgFromDecimal('1.5')), '1500000000', 'nanoErg 1.5');
  eq(String(nanoErgFromDecimal('0.00125')), '1250000', 'nanoErg sub');
  eq(String(nanoErgFromDecimal('5')), '5000000000', 'nanoErg whole');
  let threw = false;
  try {
    nanoErgFromDecimal('1.2345678901');
  } catch {
    threw = true;
  }
  console.assert(threw, 'format nanoErg >9dp should throw');
  console.log('format.js selftest done');
}
