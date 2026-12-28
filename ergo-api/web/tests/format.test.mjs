import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
const { erg, plainText, agoText, counted } = await import('../js/format.js');

test('ERG amounts are exact and grouped', () => {
  assert.equal(erg('615360000000000'), '615,360.0');
  assert.equal(erg(1_250_000n), '0.00125');
  assert.equal(erg('97739924000000000000001'), '97,739,924,000,000.000000001');
  assert.equal(erg(null), '—');
});

test('names lose the characters that reorder or hide the text next to them', () => {
  assert.equal(plainText('SigUSD‮ ​⁦dcba'), 'SigUSD dcba');
  assert.equal(plainText('two\nlines\u0007'), 'two lines');
  assert.equal(plainText('日本 😀 é'), '日本 😀 é');
  // Direction marks, joiners, fillers and tags that draw nothing.
  const hidden = [0x061c, 0x00ad, 0x034f, 0x115f, 0x180e, 0x200b, 0x202e, 0x2028, 0x2060, 0x2067, 0x206e, 0x3164, 0xfeff, 0xffa0, 0xe0041];
  for (const code of hidden) assert.equal(plainText(`a${String.fromCodePoint(code)}b`), 'ab', code.toString(16));
  assert.equal(plainText(undefined), undefined);
});

test('one of something is singular', () => {
  const now = 1_800_000_000_000, day = 86_400_000;
  assert.equal(agoText(now - day, now), '1 day ago');
  assert.equal(agoText(now - 60 * day, now), '1 month ago');
  assert.equal(agoText(now - 62 * day, now), '2 months ago');
  assert.deepEqual([0, 1, 1200].map((n) => counted(n, 'box', 'boxes')), ['0 boxes', '1 box', '1,200 boxes']);
});
