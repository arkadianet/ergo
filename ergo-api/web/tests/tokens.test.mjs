import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const css = readFileSync(new URL('../tokens.css', import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');

// The declarations of the first rule for `selector` at or after `from`.
function rule(selector, from = 0) {
  const start = css.indexOf(`${selector} {`, from);
  assert.ok(start >= 0, selector);
  const body = css.slice(css.indexOf('{', start) + 1, css.indexOf('}', start));
  return new Map(body.split(';').map((line) => line.trim()).filter(Boolean)
    .map((line) => [line.slice(0, line.indexOf(':')), line.slice(line.indexOf(':') + 1).trim().replace(/\s+/g, ' ')]));
}

// `value` with every light-dark(a, b) replaced by its light (0) or dark (1) side.
function side(value, which) {
  for (;;) {
    const start = value.indexOf('light-dark(');
    if (start < 0) return value;
    const parts = [''];
    let depth = 0, end = start + 'light-dark('.length;
    for (; depth || value[end] !== ')'; end++) {
      if (value[end] === '(') depth++;
      if (value[end] === ')') depth--;
      if (value[end] === ',' && !depth) parts.push('');
      else parts[parts.length - 1] += value[end];
    }
    value = value.slice(0, start) + parts[which].trim() + value.slice(end + 1);
  }
}

test('browsers without light-dark() get the same colours', () => {
  const pairs = [...rule(':root')].filter(([, value]) => value.includes('light-dark('));
  assert.ok(pairs.length > 15);
  const fallback = css.indexOf('@supports not (color: light-dark(');
  assert.ok(fallback > 0 && fallback < css.indexOf('.theme-hc {'), 'high contrast must come after the fallback');
  for (const [selector, which] of [[':root', 1], ['.theme-light', 0]]) {
    const plain = rule(selector, fallback);
    for (const [name, value] of pairs) assert.equal(plain.get(name), side(value, which), `${selector} ${name}`);
    assert.equal(plain.get('color-scheme'), which ? 'dark' : 'light');
  }
});
