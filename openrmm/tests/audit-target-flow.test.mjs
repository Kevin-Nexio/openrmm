import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

const source = await readFile(new URL('../src/screens-jobs.jsx', import.meta.url), 'utf8');
const code = source.slice(source.indexOf('function AuditScreen('), source.indexOf('window.JobsScreen ='));
const uiSource = await readFile(new URL('../src/ui.jsx', import.meta.url), 'utf8');
const csvCode = uiSource.slice(uiSource.indexOf('const CSV_FORMULA_PREFIX'), uiSource.indexOf('// downloadText saves'));
// The detail column's text comes from labels.jsx; run the real one.
const labelsSource = await readFile(new URL('../src/labels.jsx', import.meta.url), 'utf8');
const detailCode = labelsSource.slice(labelsSource.indexOf('function auditDetailText('), labelsSource.indexOf('// Short weekday name'));
const id = '47e4ba8d-56e9-41cf-91bb-daa70e9371eb';
function render(entries) {
  const downloads = [];
  const sandbox = {
    React: { createElement: (type, props, ...children) => ({ type, props: props || {}, children }) },
    useState: (initial) => [initial, () => {}], useAuth: () => ({ can: () => false }),
    useToast: () => ({ success() {}, error(msg) { throw new Error(msg); } }),
    useDeviceMap: () => ({ 'live-agent': { hostname: 'LIVE-HOST' } }),
    useQuery: ([key]) => ({ data: key === 'audit' ? { entries, total: entries.length } : {} }),
    api: { listAudit: async () => ({ entries, total: entries.length }) },
    t: (k) => k, tEnum: (k, v) => v, cx: (...v) => v.filter(Boolean).join(' '), fmtTime: (v) => v,
    ACTION_META: {}, auditActionLabel: (v) => v,
    downloadText: (...args) => downloads.push(args),
    ...Object.fromEntries(['Page', 'PageHeader', 'Card', 'Field', 'Select', 'Input', 'Button', 'Icon', 'EmptyState'].map((k) => [k, k])),
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(csvCode + detailCode + transformSync(code, { loader: 'jsx' }).code, sandbox);
  const tree = sandbox.AuditScreen();
  const find = (n, fn, out = []) => {
    if (!n || typeof n !== 'object') return out;
    if (fn(n)) out.push(n);
    (n.children || []).flat(Infinity).forEach((c) => find(c, fn, out));
    return out;
  };
  return { tree, downloads, find };
}

test('acknowledged alert audit targets use snapshot or legacy label and retain the UUID', async () => {
  const entries = [
    { id: 'a', action: 'alert.ack', target: id, detail: { hostname: 'ORIGINAL-HOST' }, target_label: 'RENAMED-HOST' },
    { id: 'b', action: 'alert.ack', target: id, detail: { version: 2 }, target_label: 'LAB-WINDOWS' },
    { id: 'c', action: 'alert.ack', target: 'deleted-alert', detail: { name: 'System health alert' } },
    { id: 'd', action: 'alert.ack', target: 'unresolvable-alert', detail: {} },
    { id: 'e', action: 'device.update', target: 'live-agent', detail: {} },
  ];
  const ui = render(entries);
  const targets = ui.find(ui.tree, (n) => n.type === 'td' && entries.some((e) => n.props.title === e.target));
  assert.deepEqual(targets.map((n) => n.children[0]), ['ORIGINAL-HOST', 'LAB-WINDOWS', 'System health alert', 'unresolvable-alert', 'LIVE-HOST']);
  assert.equal(targets[0].props.title, id);
  const exportButton = ui.find(ui.tree, (n) => n.type === 'Button' && n.props.icon === 'download')[0];
  await exportButton.props.onClick();
  assert.equal(ui.downloads.length, 1);
  assert.ok(ui.downloads[0][1].includes('"LAB-WINDOWS","' + id + '"'));
  assert.ok(ui.downloads[0][1].includes('"ORIGINAL-HOST","' + id + '"'));
});


test('account entries name a deleted account by its snapshotted username', async () => {
  const deleted = '6464fea2-50e4-42dc-b7a1-06bc72c0f0e9';
  const entries = [
    { id: 'del', action: 'user.delete', target: deleted, detail: { username: 'tecnico-aurora' } },
    { id: 'new', action: 'user.create', target: deleted, detail: { username: 'tecnico-aurora', role: 'tech', scopes: 1, full_access: false } },
    // Address changes record the account as "user".
    { id: 'mail', action: 'user.email.update', target: 'f5a96c12-ae3e-46f5-85ed-44ed0aad5e65', detail: { user: 'lab324-f', email: 'f@lab324.test' } },
    // An account entry with no name snapshot keeps the UUID.
    { id: 'bare', action: 'user.email.verify', target: 'bare-account', detail: null },
    // Only account entries read these fields: elsewhere they are not the target.
    { id: 'other', action: 'settings.update', target: id, detail: { username: 'smtp-sender', user: 'someone' } },
  ];
  const ui = render(entries);
  const targets = ui.find(ui.tree, (n) => n.type === 'td' && entries.some((e) => n.props.title === e.target));
  assert.deepEqual(targets.map((n) => n.children[0]), ['tecnico-aurora', 'tecnico-aurora', 'lab324-f', 'bare-account', id]);
  assert.equal(targets[0].props.title, deleted, 'the UUID stays on hover');
  await ui.find(ui.tree, (n) => n.type === 'Button' && n.props.icon === 'download')[0].props.onClick();
  assert.ok(ui.downloads[0][1].includes('"tecnico-aurora","' + deleted + '"'), 'the CSV keeps name and UUID');
});

test('audit CSV guards snapshots, legacy labels and other columns without mutating the audit entry', async () => {
  const entries = [
    { id: 'snapshot', action: 'alert.ack', target: id, actor: '=1+1', detail: { hostname: '=1+1' } },
    { id: 'legacy', action: 'alert.resolve', target: id, detail: { version: 2 }, target_label: '  @SUM(A1)' },
    { id: 'ordinary', action: 'alert.suppress', target: id, detail: { hostname: 'WINDOWS-TEST' } },
  ];
  const before = JSON.stringify(entries);
  const ui = render(entries);
  await ui.find(ui.tree, (n) => n.type === 'Button' && n.props.icon === 'download')[0].props.onClick();
  const csv = ui.downloads[0][1];
  assert.ok(csv.includes('"\'=1+1","' + id + '"'));
  assert.ok(csv.includes('"\'  @SUM(A1)","' + id + '"'));
  assert.ok(csv.includes('"WINDOWS-TEST","' + id + '"'));
  assert.ok(csv.includes(',"\'=1+1",'), 'actor text is guarded too');
  assert.equal(JSON.stringify(entries), before, 'only the exported representation changes');
});

test('the Target ID field lines up with the others and keeps Export CSV beside it', () => {
  const ui = render([]);
  const field = ui.find(ui.tree, (n) => n.type === 'Field' && n.props.label === 'audit.targetId')[0];
  // A hint line under the input made this field taller than its neighbours, so
  // bottom alignment lifted its label and box. It is the input's tooltip now.
  assert.equal(field.props.hint, undefined);
  const input = ui.find(field, (n) => n.type === 'Input')[0];
  assert.equal(input.props.title, 'audit.targetIdHint');
  // Field and Export CSV share one group, so the bar wraps them together.
  const group = ui.find(ui.tree, (n) => n.type === 'div' && (n.children || []).flat(Infinity).includes(field))[0];
  assert.ok(group, 'the Target ID field sits in its own group');
  assert.ok(ui.find(group, (n) => n.type === 'Button' && n.props.icon === 'download').length === 1, 'Export CSV is in the same group');
});

test('the detail cell receives the full detail text, not a shortened one', () => {
  const long = Array.from({ length: 40 }, (_, i) => 'k' + i).join(',');
  const ui = render([{ id: 'long', action: 'policy.update', target: id, detail: { policy: 'Baseline', ids: long } }]);
  const cell = ui.find(ui.tree, (n) => n.type === 'td' && (n.children || []).some((c) => c && typeof c.type === 'function' && c.type.name === 'AuditDetail'))[0];
  assert.ok(cell, 'the detail cell renders AuditDetail');
  assert.equal(cell.children[0].props.text, 'policy: Baseline · ids: ' + long);
});

function renderDetail(text, [open, clipped]) {
  const states = [open, clipped];
  const sandbox = {
    React: { createElement: (type, props, ...children) => ({ type, props: props || {}, children }), Fragment: 'Fragment', useLayoutEffect: () => {} },
    useState: () => [states.shift(), () => {}], useRef: () => ({ current: null }),
    t: (k) => k, useAuth: () => ({}),
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(transformSync(code, { loader: 'jsx' }).code, sandbox);
  return sandbox.AuditDetail({ text });
}

test('a long detail is clamped to two lines and only a cut one offers Expand details', () => {
  const flat = (n) => (n.children || []).flat(Infinity).filter(Boolean);
  const fitting = renderDetail('version: 2', [false, false]);
  assert.equal(flat(fitting)[0].props.className, 'line-clamp-2');
  assert.equal(flat(fitting).length, 1, 'no button when nothing is cut');

  const cut = renderDetail('x'.repeat(500), [false, true]);
  const expand = flat(cut).find((n) => n.type === 'button');
  assert.equal(expand.props['aria-expanded'], false);
  assert.deepEqual(flat(expand), ['audit.expandDetail']);

  const open = renderDetail('x'.repeat(500), [true, true]);
  assert.equal(flat(open)[0].props.className, undefined, 'the whole detail shows when expanded');
  const collapse = flat(open).find((n) => n.type === 'button');
  assert.equal(collapse.props['aria-expanded'], true);
  assert.deepEqual(flat(collapse), ['audit.collapseDetail']);

  assert.equal(renderDetail('', [false, false]), null, 'an empty detail renders nothing');
});
