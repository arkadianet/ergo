// Runs a shipped page module with inert elements and stubbed imports, for tests
// of what a page asks for and says. Layout and networking are not covered.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

export class Element {
  hidden = false;
  textContent = '';
  className = '';
  value = '';
  style = {};
  dataset = {};
  children = [];
  options = [];
  nodes = new Map();
  classList = { add() {}, remove() {}, toggle() {}, contains: () => false };

  set innerHTML(_) {}
  querySelector(selector) {
    if (!this.nodes.has(selector)) this.nodes.set(selector, new Element());
    return this.nodes.get(selector);
  }
  querySelectorAll() { return []; }
  closest() { return this; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  contains(other) { return this === other || this.children.some((child) => child instanceof Element && child.contains(other)); }
  setAttribute() {}
  addEventListener() {}
  remove() {}
  focus() {}
}

// All text below `node`, in order.
export const textOf = (node) => (node instanceof Element ? [node.textContent, ...node.children.map(textOf)].join(' ') : String(node ?? ''));

// `run('expression')` evaluates inside the module, so it reaches what the module
// does not export. `globals` replaces its imports and the browser.
export function loadPage(file, globals = {}) {
  const context = vm.createContext({
    Date, Promise, Node: Element, setTimeout, clearTimeout, AbortSignal,
    setInterval: () => 0, clearInterval() {},
    document: { createElement: () => new Element(), activeElement: null, body: null, visibilityState: 'visible' },
    localStorage: { getItem: () => null, setItem() {} },
    num: String, bytes: String, dur: String, erg: String, ergText: String,
    truncMiddle: String, blockTime: String, agoText: String, plainText: String,
    copyBtn: () => new Element(),
    ...globals,
  });
  const source = readFileSync(new URL(file, new URL('../js/', import.meta.url)), 'utf8')
    .replace(/^import [\s\S]*?;\r?\n/gm, '')
    .replace(/^export (?=async|function|const|let|class)/gm, '');
  vm.runInContext(source, context, { filename: file });
  return (expression, values = {}) => vm.runInContext(expression, Object.assign(context, values));
}
