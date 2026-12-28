import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';
import { i18nSandbox } from './i18n-sandbox.mjs';

// The configuration and proposal entries, end to end on the audit screen: the
// entries are shaped exactly as the server writes them (api_config_audit.go,
// ai/tools_*.go) and run through the real AuditScreen, the real labels and the
// real English locale.
const i18n = await i18nSandbox('src/labels.jsx');
const source = await readFile(new URL('../src/screens-jobs.jsx', import.meta.url), 'utf8');
const screen = source.slice(source.indexOf('function AuditScreen('), source.indexOf('window.JobsScreen ='));
const uiSource = await readFile(new URL('../src/ui.jsx', import.meta.url), 'utf8');
const csvCode = uiSource.slice(uiSource.indexOf('const CSV_FORMULA_PREFIX'), uiSource.indexOf('// downloadText saves'));

const admin = '0d1f6c8e-6d2b-4f62-9a57-1c7c1b0f2a11';
const agent = 'bb0397c9-ed56-43b2-8758-43a557b7d06e';
const check = '038d11f0-6dc7-45f6-88d2-52b6ca7869ac';
const task = 'b272fdf3-95cc-4385-b8a0-717a65081150';
const client = '5f0c5b8e-3a0e-4f7c-9d1e-2b6a7c8d9e01';
const proposal = 'e2a8c4f1-7b3d-4c59-8e6a-9f1b2c3d4e5f';
const operation = '9c7e5a3b-1d2f-4e6a-8b0c-2d4f6a8b0c1e';
const site = '7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';

const entries = [
  { id: '1', actor: admin, action: 'check.create', target: check, detail: { name: 'Spooler running', type: 'winservice', interval_sec: 60, enabled: true, targets: 1, agent_id: agent } },
  { id: '2', actor: admin, action: 'check.update', target: check, detail: { name: 'Spooler running', type: 'winservice', changed: ['interval_sec'], enabled: true } },
  { id: '3', actor: admin, action: 'task.update', target: task, detail: { name: 'Restart Spooler', changed: ['trigger_cooldown_sec', 'trigger_max_runs'], enabled: true } },
  { id: '4', actor: admin, action: 'task.delete', target: task, detail: { name: 'Restart Spooler', schedule_kind: 'on_check_failure' } },
  { id: '5', actor: admin, action: 'device.update', target: agent, detail: { hostname: 'WINDOWS-TEST', changed: ['note'] } },
  { id: '6', actor: admin, action: 'client.update', target: client, detail: { name: 'Acme Ltd', previous_name: 'Acme' } },
  { id: '7', actor: 'ai:' + admin, action: 'task.propose', target: task, detail: { name: 'Restart Spooler', shell: 'powershell', schedule_kind: 'on_check_failure', timeout_sec: 300, trigger_checks: 1 } },
  { id: '8', actor: 'ai:' + admin, action: 'check.edit.propose', target: proposal, detail: { name: 'Spooler running', target_id: check, fields: ['interval_sec'] } },
  { id: '9', actor: 'ai:' + admin, action: 'script_variable.propose', target: 'SMTP_HOST', detail: { name: 'SMTP_HOST', secret: false } },
  { id: '10', actor: 'ai:' + admin, action: 'device_operation.propose', target: operation, detail: { operation: 'move', devices: 3, site_id: site } },
];

function render(rows, locale = 'en') {
  i18n.setLocale(locale);
  const downloads = [];
  const sandbox = {
    React: { createElement: (type, props, ...children) => ({ type, props: props || {}, children }) },
    useState: (initial) => [initial, () => {}],
    useAuth: () => ({ can: () => true }),
    useToast: () => ({ success() {}, error(msg) { throw new Error(msg); } }),
    useDeviceMap: () => ({}),
    useQuery: ([key]) => ({ data: key === 'audit' ? { entries: rows, total: rows.length } : key === 'users' ? { users: [{ id: admin, username: 'lab-admin' }] } : {} }),
    api: { listAudit: async () => ({ entries: rows, total: rows.length }) },
    t: i18n.t, tEnum: i18n.tEnum, cx: (...v) => v.filter(Boolean).join(' '), fmtTime: (v) => v,
    ACTION_META: {},
    auditActionLabel: i18n.window.auditActionLabel,
    auditDetailText: i18n.window.auditDetailText,
    downloadText: (...args) => downloads.push(args),
    ...Object.fromEntries(['Page', 'PageHeader', 'Card', 'Field', 'Select', 'Input', 'Button', 'Icon', 'EmptyState'].map((k) => [k, k])),
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(csvCode + transformSync(screen, { loader: 'jsx' }).code, sandbox);
  const tree = sandbox.AuditScreen();
  const find = (n, fn, out = []) => {
    if (!n || typeof n !== 'object') return out;
    if (fn(n)) out.push(n);
    (n.children || []).flat(Infinity).forEach((c) => find(c, fn, out));
    return out;
  };
  const text = (n) => (typeof n === 'string' || typeof n === 'number' ? String(n) : (n?.children || []).flat(Infinity).map(text).join(''));
  // One row per entry, in order; a row's cells are time, actor, action,
  // target and detail.
  const table = find(tree, (n) => n.type === 'tr' && rows.some((e) => e.id === n.props.key)).map((tr) => {
    const [, actor, action, target, detail] = (tr.children || []).flat(Infinity).filter((c) => c && c.type === 'td');
    return { actor: text(actor), action: text(action), target: text(target), targetTitle: target.props.title, detail: detail.children.flat(Infinity)[0].props.text };
  });
  return { tree, find, table, downloads };
}

test('configuration and proposal entries read as words on the English audit screen', () => {
  const { table } = render(entries);
  assert.equal(table.length, entries.length);
  assert.deepEqual(table.map((r) => r.action), [
    'Check created', 'Check updated', 'Scheduled task updated', 'Scheduled task deleted', 'Device updated',
    'Client updated', 'Scheduled task proposed', 'Check edit proposed', 'Script variable proposed', 'Device operation proposed',
  ]);
  // A person by name; the assistant as "AI · <the person it acted for>".
  assert.deepEqual(table.map((r) => r.actor), [...Array(6).fill('lab-admin'), ...Array(4).fill('AI · lab-admin')]);
});

test('the target shows the object by name and the detail lists what changed, never repeating it', () => {
  const { table } = render(entries);
  assert.deepEqual(table.map((r) => r.target), [
    'Spooler running', 'Spooler running', 'Restart Spooler', 'Restart Spooler', 'WINDOWS-TEST',
    'Acme Ltd', 'Restart Spooler', 'Spooler running', 'SMTP_HOST', operation,
  ]);
  assert.deepEqual(table.map((r) => r.targetTitle), entries.map((e) => e.target), 'the id stays on hover');
  assert.deepEqual(table.map((r) => r.detail), [
    `type: winservice · interval_sec: 60 · enabled: true · targets: 1 · agent_id: ${agent}`,
    'type: winservice · changed: ["interval_sec"] · enabled: true',
    'changed: ["trigger_cooldown_sec","trigger_max_runs"] · enabled: true',
    'schedule_kind: on_check_failure',
    'changed: ["note"]',
    'previous_name: Acme',
    'shell: powershell · schedule_kind: on_check_failure · timeout_sec: 300 · trigger_checks: 1',
    `target_id: ${check} · fields: ["interval_sec"]`,
    'secret: false',
    `operation: move · devices: 3 · site_id: ${site}`,
  ]);
});

test('the CSV keeps the name and the id of an object that no longer exists', async () => {
  const ui = render(entries);
  await ui.find(ui.tree, (n) => n.type === 'Button' && n.props.icon === 'download')[0].props.onClick();
  const csv = ui.downloads[0][1];
  assert.ok(csv.includes(`"Restart Spooler","${task}"`), 'deleted task: name and id');
  assert.ok(csv.includes('changed: [""trigger_cooldown_sec"",""trigger_max_runs""]'), 'the CSV carries the whole detail, quotes doubled');
});

// An edit proposal has its own label in every language: composed from
// resource and verb it read "Check edit proposal proposed" (and the same
// repetition elsewhere).
test('edit proposals read as one phrase in every console language', () => {
  for (const locale of ['en', 'pt-BR', 'es', 'de', 'zh-CN', 'ja', 'ru', 'ko', 'ms']) {
    i18n.setLocale(locale);
    for (const kind of ['script', 'check', 'task', 'policy', 'patch_policy']) {
      const action = `${kind}.edit.propose`;
      const label = i18n.window.auditActionLabel(action);
      const composed = i18n.t('audit.format', { resource: i18n.tEnum('audit.res', `${kind}.edit`), verb: i18n.tEnum('audit.verb', 'propose') });
      assert.notEqual(label, composed, `${locale}: ${action} is composed`);
      assert.notEqual(label, action.replace(/\./g, ' '), `${locale}: ${action} has no label`);
    }
  }
  i18n.setLocale('en');
});
