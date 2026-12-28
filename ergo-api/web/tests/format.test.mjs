import { test } from 'node:test';
import assert from 'node:assert/strict';

globalThis.location = { search: '' };
const { erg, plainText } = await import('../js/format.js');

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
  assert.equal(plainText(undefined), undefined);
});
