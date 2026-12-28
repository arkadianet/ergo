import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// A browser from before light-dark() on a system that prefers light.
const matches = new Set(['(prefers-color-scheme: light)']);
globalThis.CSS = { supports: () => false };
globalThis.matchMedia = (query) => ({ get matches() { return matches.has(query); }, addEventListener() {} });
globalThis.localStorage = { getItem: () => null };
globalThis.sessionStorage = { getItem: () => null, removeItem() {} };
globalThis.document = { documentElement: { className: 'theme-system' }, body: { classList: { toggle() {} } } };
const { applyPrefs } = await import('../js/settings.js');
const shownTheme = () => document.documentElement.className;

test('the system theme is resolved where the stylesheet cannot', () => {
  applyPrefs();
  assert.equal(shownTheme(), 'theme-light');
});

test("the wallet daemon's page resolves it too", () => {
  const source = readFileSync(new URL('../../../ergo-walletd/src/full_api/ui/app.js', import.meta.url), 'utf8')
    .replace(/^import .*;\r?\n/gm, '');
  const start = () => {
    document.documentElement.className = 'theme-system';
    vm.runInNewContext(source, {
      applyPrefs, initAuth() {}, wallet: { mount() {}, onShow() {}, onSlow() {} },
      document: { querySelector() {} }, window: { addEventListener() {} }, setInterval() {},
    });
    return shownTheme();
  };
  assert.equal(start(), 'theme-light');
  matches.delete('(prefers-color-scheme: light)');
  assert.equal(start(), 'theme-dark');
  matches.add('(prefers-contrast: more)');
  assert.equal(start(), 'theme-hc');
  matches.clear();
});

test('the API page follows the system until a theme is chosen', () => {
  const page = readFileSync(new URL('../swagger-native.html', import.meta.url), 'utf8');
  const [, script] = page.match(/<script>([\s\S]*?ergo\.prefs[\s\S]*?)<\/script>/);
  for (const [saved, theme] of [[null, 'theme-system'], ['{"theme":"light"}', 'theme-light']]) {
    const root = { className: page.match(/<html[^>]* class="([^"]*)"/)[1] };
    vm.runInNewContext(script, { document: { documentElement: root }, localStorage: { getItem: () => saved } });
    assert.equal(root.className, theme);
  }
});
