import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Element, loadPage } from './page-harness.mjs';

test('a failed read of recent blocks is not shown as an empty chain', async () => {
  const tables = [];
  let blocks = [{ height: 7, header_id: 'aa' }];
  const run = loadPage('explorer.js', {
    location: { hash: '' },
    api: { recentBlocks: async () => blocks, indexedHeight: async () => ({ status: 'caughtUp' }) },
    fetchOwnPk: async () => null,
    makeTable: (host, columns, options) => {
      const table = { rows: [], message: options.emptyMessage, update(rows) { this.rows = rows; } };
      tables.push(table);
      return table;
    },
    host: new Element(),
  });
  run('mount(host)');
  await run("renderHome(seq)");
  assert.equal(tables.at(-1).rows.length, 1);
  // Back from a block: a new table, and this time the read fails.
  blocks = null;
  await run('homeHost.isConnected = false, renderHome(seq)');
  assert.equal(tables.length, 2);
  assert.deepEqual([...tables.at(-1).rows], []);
  assert.match(tables.at(-1).message(), /could not be read/);
  // A chain without blocks still says so.
  blocks = [];
  await run('homeHost.isConnected = true, onSlow()');
  assert.match(tables.at(-1).message(), /No block applied yet/);
});
