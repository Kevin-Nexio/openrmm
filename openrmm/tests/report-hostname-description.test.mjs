import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';
import { i18nSandbox } from './i18n-sandbox.mjs';

// The device list, the reports and patch compliance all show the hostname the
// OS reports, so they label it alike in every language, and every report shows
// the Description an operator gave each device beside its hostname.

test('every console language labels the hostname and description columns consistently', async () => {
  const sb = await i18nSandbox();
  const strings = sb.window.LOCALE_STRINGS;
  const locales = Object.keys(strings);
  assert.ok(locales.length >= 9, `expected every console language, got ${locales.join(', ')}`);
  for (const locale of locales) {
    assert.equal(strings[locale]['rep.col.hostname'], strings[locale]['devices.col.hostname'], `${locale}: the reports' hostname column`);
    assert.equal(strings[locale]['patches.col.host'], strings[locale]['devices.col.hostname'], `${locale}: the patch compliance hostname column`);
    assert.equal(strings[locale]['rep.col.description'], strings[locale]['common.description'], `${locale}: the reports' description column`);
  }
});

test('every report shows the description right after the hostname, in the table, search and CSV', async () => {
  const src = await readFile(new URL('../src/screens-reports.jsx', import.meta.url), 'utf8');
  const start = src.indexOf('const REPORT_COLUMNS = {');
  const end = src.indexOf('\nconst colLabel', start);
  assert.ok(start >= 0 && end > start, 'REPORT_COLUMNS not found');
  const sandbox = {
    React: { createElement: (type, props, ...children) => ({ type, props: props || {}, children }) },
    t: (k) => k, timeAgo: () => '', fmtTime: () => '', window: { osProductName: (p) => p },
    OsIcon: 'OsIcon', StatusPill: 'StatusPill', fmtBytes: () => '',
  };
  vm.createContext(sandbox);
  vm.runInContext(transformSync(src.slice(start, end).replace('const REPORT_COLUMNS', 'globalThis.REPORT_COLUMNS'), { loader: 'jsx' }).code, sandbox);
  const columns = sandbox.REPORT_COLUMNS;
  for (const report of ['software', 'hardware', 'machines']) {
    const keys = columns[report].map((c) => c.key);
    const at = keys.indexOf('hostname');
    assert.ok(at >= 0, `${report}: no hostname column`);
    assert.equal(keys[at + 1], 'description', `${report}: the description follows the hostname`);
    const col = columns[report][at + 1];
    assert.equal(col.text({ description: 'Front desk PC' }), 'Front desk PC', `${report}: the description is its text, for search and CSV`);
    assert.equal(col.text({}), '', `${report}: a device without one exports an empty cell`);
    assert.equal(col.cell({ description: 'Front desk PC' }), 'Front desk PC');
    assert.notEqual(col.cell({}), undefined, `${report}: a device without one shows a dash`);
  }
});
