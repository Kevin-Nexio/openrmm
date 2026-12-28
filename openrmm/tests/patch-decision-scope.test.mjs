import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';
import { scopeGlobals } from './scope-tree-helpers.mjs';

// Patches > Catalog asks where every approval, retry and decline applies, shows
// the devices it reaches, and lets an approval leave devices out. Nothing is
// chosen beforehand.

const source = await readFile(new URL('../src/screens-patches.jsx', import.meta.url), 'utf8');
const code = transformSync(source.slice(0, source.indexOf('function PoliciesTab(')), { loader: 'jsx' }).code;

const device = (n, extra = {}) => ({ agent_id: 'd' + n, hostname: 'PC-' + n, client_id: 'c1', client: 'Acme', site_id: 's1', site: 'Main', status: 'missing', decide_client: true, decide_site: true, ...extra });
const inFinance = { group_id: 'g1', group: 'Finance', decide_group: true };
const other = { client_id: 'c2', client: 'Globex', site_id: 's2' };
const upgrade = { id: 'p-up', title: 'Windows 11, version 25H2', identifier: 'KB5054156', os: 'windows', classification: 'upgrade', os_version: true, approval: 'pending', pending_count: 3 };
const fix = { id: 'p-fix', title: 'Cumulative update', identifier: 'KB5050001', os: 'windows', classification: 'security', approval: 'pending', pending_count: 3 };

// Renders the Catalog with its dialog. Each component keeps state of its own.
function harness({ patches = [upgrade, fix], decideFleet = true, devices = [], refuse, gate } = {}) {
  const calls = [], emitted = [], toasts = [], stores = new Map();
  let current;
  const component = (type, props) => {
    const parent = current, id = type.name;
    if (!stores.has(id)) stores.set(id, []);
    current = { state: stores.get(id), cursor: 0 };
    try { return type(props); } finally { current = parent; }
  };
  const sandbox = {
    ...scopeGlobals(),
    React: { createElement(type, props, ...children) { return typeof type === 'function' ? component(type, { ...props, children }) : { type, props: props || {}, children }; }, Fragment: 'Fragment' },
    useState(initial) { const c = current, i = c.cursor++; if (!(i in c.state)) c.state[i] = typeof initial === 'function' ? initial() : initial; return [c.state[i], (v) => { c.state[i] = typeof v === 'function' ? v(c.state[i]) : v; }]; },
    useAuth: () => ({ can: () => true }),
    useToast: () => ({ success: (...a) => toasts.push(a), error: (...a) => toasts.push(a), info() {} }),
    useQuery: ([key]) => ({ loading: false, data: key === 'catalog' ? { patches } : { devices, decide_fleet: decideFleet } }),
    api: { async approvePatch(id, body) { if (refuse) throw new Error(refuse); calls.push([id, { ...body, ...(body.except_agent_ids && { except_agent_ids: [...body.except_agent_ids] }) }]); if (gate) await gate; return { devices: 1 }; } },
    useMemo: (fn) => fn(), useEffect() {}, useRef: (value) => ({ current: value }),
    localStorage: { getItem: () => null, setItem() {} },
    t: (key, values) => key + (values ? JSON.stringify(values) : ''), tn: (key, n) => n + ' devices', tEnum: (key, value) => key + '.' + value,
    cx: (...args) => args.filter(Boolean).join(' '), Date,
    window: { dataBus: { emit: (k) => emitted.push(k) }, osFamily: () => 'Windows' },
    ...Object.fromEntries(['Card', 'Button', 'Icon', 'Input', 'Select', 'Skeleton', 'EmptyState', 'OsIcon', 'Modal', 'Field', 'Combobox'].map((name) => [name, name])),
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  let tree;
  const find = (node, predicate, results = []) => { if (!node || typeof node !== 'object') return results; if (predicate(node)) results.push(node); (node.children || []).flat(Infinity).forEach((child) => find(child, predicate, results)); return results; };
  const text = (node) => typeof node === 'string' || typeof node === 'number' ? String(node) : (node?.children || []).flat(Infinity).map(text).join(' ');
  const render = () => { tree = component(sandbox.CatalogTab, {}); return tree; };
  const row = (id) => find(tree, (n) => n.type === 'tr' && n.props.key === id)[0];
  const dialog = () => find(tree, (n) => n.props?.role === 'dialog')[0];
  const button = (node, label) => find(node, (n) => n.type === 'Button' && text(n).startsWith(label))[0];
  const within = (predicate) => find(dialog(), predicate);
  const inputs = (type) => within((n) => n.type === 'input' && n.props.type === type);
  const input = (type, value) => { const i = inputs(type).find((n) => n.props.value === value); assert.ok(i, `no ${type} ${value}`); return i; };
  const search = (label) => within((n) => n.type === 'Input' && n.props['aria-label'] === label)[0].props;
  const tree_ = () => within((n) => n.type === 'ScopeTree')[0].props;
  const region = (prop) => text(within((n) => n.props[prop] !== undefined)[0]);
  return {
    calls, emitted, toasts, render, dialog, text,
    click(id, label) { button(row(id), label).props.onClick(); return render(); },
    // The keys the tree lets the person choose, and what is chosen.
    scopes: () => [...(tree_().everyone ? ['global:'] : []), ...[...tree_().org.index.nodes.values()].filter(tree_().pickable).map((n) => n.key)],
    chosen: () => tree_().selected[0],
    path: (key) => tree_().org.index.nodes.get(key),
    choose(key) { assert.ok(this.scopes().includes(key), 'cannot choose ' + key); tree_().onChange([key]); render(); },
    devices: () => [...inputs('checkbox').map((n) => (n.props.checked ? '' : '-') + n.props.value)],
    toggle(id) { input('checkbox', id).props.onChange(); render(); },
    find(label, value) { search(label).onChange({ target: { value } }); render(); },
    list: () => region('data-decision-scope'),
    summary: () => region('aria-live'),
    more(n) { within((b) => b.type === 'Button' && text(b).startsWith('inv.showMore'))[n].props.onClick(); render(); },
    submit: () => within((n) => n.type === 'Button').at(-1),
    async confirm() { await within((n) => n.type === 'Button').at(-1).props.onClick(); render(); },
  };
}

const approve = (extra) => ({ scope_type: '', scope_id: '', decision: 'approve', ...extra });

test('approving asks where, with nothing chosen beforehand', async () => {
  const ui = harness({ devices: [device(1), device(2), device(3, other)] });
  ui.render();
  ui.click('p-fix', 'action.approve');
  assert.equal(ui.calls.length, 0, 'opening the dialog decides nothing');
  assert.equal(ui.chosen(), undefined);
  assert.match(ui.list(), /patches\.decide\.choose/);
  assert.equal(ui.submit().props.disabled, true);
  await ui.confirm();
  assert.equal(ui.calls.length, 0, 'nothing is sent without a choice');
  ui.choose('global:');
  assert.equal(ui.chosen(), 'global:');
  assert.doesNotMatch(ui.text(ui.dialog()), /upgradeNote|macosNote/);
  assert.deepEqual(ui.devices(), ['d1', 'd2', 'd3']);
  assert.match(ui.text(ui.submit()), /approveFor\{"devices":"3 devices"\}/);
  assert.match(ui.summary(), /leaveOut.*laterApprove/);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-fix', approve({ confirm_fleet: true })]]);
  assert.deepEqual(ui.emitted, ['patches']);
  assert.equal(ui.dialog(), undefined);
  assert.match(ui.toasts[0][1], /changed\{"devices":"1 devices"\} patches\.approvedHint/);
});

test('a device can be left out of an approval', async () => {
  const ui = harness({ devices: [device(1), device(2), device(3, other)] });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  ui.toggle('d2');
  assert.deepEqual(ui.devices(), ['d1', '-d2', 'd3']);
  assert.match(ui.summary(), /leftOut\{"list":"PC-2"\}/);
  assert.match(ui.list(), /PC-2 +Acme · Main +patches\.decide\.willDecline/);
  assert.match(ui.text(ui.submit()), /approveFor\{"devices":"2 devices"\}/);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-fix', approve({ confirm_fleet: true, except_agent_ids: ['d2'] })]]);
});

test('only the devices of the chosen scope are left out', async () => {
  const ui = harness({ devices: [device(1), device(2), device(3, other)] });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  ui.toggle('d1');
  ui.toggle('d3');
  ui.choose('client:c1');
  assert.deepEqual(ui.devices(), ['-d1', 'd2']);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-fix', { scope_type: 'client', scope_id: 'c1', decision: 'approve', except_agent_ids: ['d1'] }]]);
});

test('an approval keeps at least one device', () => {
  const ui = harness({ devices: [device(1), device(2)] });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  ui.toggle('d1');
  ui.toggle('d2');
  assert.match(ui.summary(), /patches\.decide\.keepOne/);
  assert.equal(ui.submit().props.disabled, true);
  ui.toggle('d2');
  assert.equal(ui.submit().props.disabled, false);
});

test('a new version of Windows or macOS explains what approving does, and a department can be chosen', async () => {
  const macos = { id: 'p-mac', title: 'macOS Tahoe 26.7.5', identifier: 'macOS Tahoe 26.7.5-25G450', os: 'darwin', classification: 'other', os_version: true, approval: 'pending', pending_count: 3 };
  const ui = harness({ patches: [upgrade, macos], devices: [device(1, inFinance), device(2), device(3, other)] });
  ui.render();
  ui.click('p-mac', 'action.approve');
  assert.match(ui.text(ui.dialog()), /patches\.decide\.macosNote/);
  assert.equal(ui.chosen(), undefined);

  const win = harness({ devices: [device(1, inFinance), device(2), device(3, other)] });
  win.render();
  win.click('p-up', 'action.approve');
  assert.match(win.text(win.dialog()), /patches\.decide\.upgradeNote/);
  assert.equal(win.chosen(), undefined);
  assert.deepEqual(win.scopes(), ['global:', 'client:c1', 'client:c2', 'site:s1', 'site:s2', 'group:g1', 'agent:d1', 'agent:d2', 'agent:d3']);
  // Each place is under its own, with the devices the decision reaches.
  assert.equal(win.path('client:c1').devices, 2);
  assert.deepEqual([win.path('group:g1').name, win.path('group:g1').parent.name, win.path('group:g1').parent.parent.name], ['Finance', 'Main', 'Acme']);
  assert.equal(win.path('agent:d1').parent.key, 'group:g1');
  assert.deepEqual([win.path('site:s1').name, win.path('site:s2').name, win.path('site:s2').parent.name], ['Main', 'Main', 'Globex'], 'two sites of the same name');
  win.choose('group:g1');
  assert.deepEqual(win.devices(), ['d1']);
  assert.match(win.text(win.dialog()), /patches\.decide\.scope : +pol\.groupInSite\{"name":"Finance","site":"Acme · Main"\}/);
  await win.confirm();
  assert.deepEqual(win.calls, [['p-up', { scope_type: 'group', scope_id: 'g1', decision: 'approve' }]]);
});

test('retrying lists the devices where the install failed', async () => {
  const failed = { ...fix, approval: 'approved', pending_count: 0, failed_count: 1, installed_count: 1 };
  const ui = harness({ patches: [failed], devices: [device(1, { status: 'failed' }), device(2, { status: 'approved' }), device(3, { ...other, status: 'installing' })] });
  ui.render();
  ui.click('p-fix', 'patches.retry');
  assert.match(ui.text(ui.dialog()), /patches\.decide\.retryTitle/);
  assert.deepEqual(ui.scopes(), ['global:', 'client:c1', 'site:s1', 'agent:d1'], 'places without a failed install are not offered');
  assert.equal(ui.chosen(), undefined);
  ui.choose('agent:d1');
  assert.deepEqual(ui.devices(), [], 'one device is not left out of itself');
  assert.doesNotMatch(ui.summary(), /later|leaveOut/);
  assert.match(ui.text(ui.submit()), /retryFor/);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-fix', { scope_type: 'agent', scope_id: 'd1', decision: 'approve' }]]);
});

test('an approval names the devices whose decline it replaces, and keeps the ones declined by themselves', async () => {
  const mixed = { ...fix, approval: 'partial', declined_count: 2 };
  const ui = harness({ patches: [mixed], devices: [device(1), device(2, { status: 'excluded' }), device(3, { status: 'excluded', declined: true })] });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('client:c1');
  assert.deepEqual(ui.devices(), ['-d3', 'd1', 'd2'], 'the device declined by itself is listed first and left out');
  assert.match(ui.summary(), /leftOut\{"list":"PC-3"\}/);
  assert.match(ui.summary(), /wasDeclined\{"list":"PC-2"\}/);
  ui.toggle('d3');
  assert.match(ui.summary(), /wasDeclined\{"list":"PC-3, PC-2"\}/);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-fix', { scope_type: 'client', scope_id: 'c1', decision: 'approve' }]]);
});

test('declining asks too, and names the approvals it replaces', async () => {
  const ui = harness({ devices: [device(1, { status: 'approved' }), device(2)] });
  ui.render();
  ui.click('p-up', 'patches.decline');
  assert.doesNotMatch(ui.text(ui.dialog()), /upgradeNote/);
  ui.choose('site:s1');
  assert.deepEqual(ui.devices(), [], 'a decline leaves nobody out');
  assert.match(ui.summary(), /wasApproved\{"list":"PC-1"\}.*laterDecline/);
  assert.match(ui.text(ui.submit()), /declineFor\{"devices":"2 devices"\}/);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-up', { scope_type: 'site', scope_id: 's1', decision: 'decline' }]]);
});

test('a decline is offered while every device is installed or installing', async () => {
  const running = { ...upgrade, approval: 'approved', pending_count: 0, installing_count: 1, installed_count: 1 };
  const ui = harness({ patches: [running], devices: [device(1, { status: 'installed' }), device(2, { status: 'installing' })] });
  ui.render();
  ui.click('p-up', 'patches.decline');
  assert.deepEqual(ui.scopes(), ['global:', 'client:c1', 'site:s1']);
  ui.choose('client:c1');
  assert.match(ui.list(), /patches\.decide\.nothing/);
  assert.match(ui.summary(), /laterDecline/);
  assert.match(ui.text(ui.submit()), /^patches\.decline$/);
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-up', { scope_type: 'client', scope_id: 'c1', decision: 'decline' }]]);
});

test('a restricted user chooses within the scopes they may decide for', async () => {
  const ui = harness({ decideFleet: false, devices: [device(1, { ...inFinance, decide_client: false, decide_site: false })] });
  ui.render();
  ui.click('p-fix', 'action.approve');
  assert.deepEqual(ui.scopes(), ['group:g1', 'agent:d1']);
  assert.equal(ui.path('group:g1').parent.parent.name, 'Acme', 'the client only opens');
  assert.equal(ui.chosen(), undefined);
  ui.choose('group:g1');
  await ui.confirm();
  assert.deepEqual(ui.calls, [['p-fix', { scope_type: 'group', scope_id: 'g1', decision: 'approve' }]]);
});

test('a refused decision stays on screen with the reason', async () => {
  const ui = harness({ devices: [device(1)], refuse: 'scope is outside your access scope' });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  await ui.confirm();
  assert.match(ui.text(ui.dialog()), /scope is outside your access scope/);
  assert.equal(ui.emitted.length, 0);
});

test('a decision is sent once', async () => {
  let open;
  const ui = harness({ devices: [device(1)], gate: new Promise((resolve) => { open = resolve; }) });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  const first = ui.confirm();
  ui.render();
  assert.equal(ui.submit().props.disabled, true);
  await ui.confirm();
  open();
  await first;
  assert.equal(ui.calls.length, 1);
});

test('a search never hides what the decision is for', () => {
  const ui = harness({ devices: Array.from({ length: 140 }, (_, i) => device(i + 1)) });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  assert.equal(ui.devices().length, 100);
  ui.more(0);
  assert.equal(ui.devices().length, 140);
  ui.find('nav.devices', 'PC-77');
  assert.deepEqual(ui.devices(), ['d77']);
  assert.match(ui.text(ui.dialog()), /nav\.devices +1 +\/ +140/);
  assert.match(ui.text(ui.submit()), /140 devices/);

  ui.choose('agent:d99');
  assert.match(ui.text(ui.dialog()), /patches\.decide\.scope : +pol\.groupInSite\{"name":"PC-99","site":"Acme · Main"\}/, 'the footer names it, whatever the tree shows');
});

test('long lists of names are cut with a count, and equal names say where they are', () => {
  const ui = harness({ devices: Array.from({ length: 12 }, (_, i) => device(i + 1, i > 9 ? { ...other, hostname: 'PC-1' } : {})) });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  for (const n of [1, 11]) ui.toggle('d' + n);
  assert.match(ui.summary(), /leftOut\{"list":"pol\.groupInSite\{\\"name\\":\\"PC-1\\",\\"site\\":\\"Acme · Main\\"\}, pol\.groupInSite\{\\"name\\":\\"PC-1\\",\\"site\\":\\"Globex · Main\\"\}"\}/);
  for (const n of [2, 3, 4, 5, 6, 7, 8, 9]) ui.toggle('d' + n);
  assert.match(ui.summary(), /site\.andMore.*"n\\":2/);
});

test('more devices than one approval can leave out', () => {
  const ui = harness({ devices: Array.from({ length: 502 }, (_, i) => device(i + 1, i ? { status: 'excluded', declined: true } : {})) });
  ui.render();
  ui.click('p-fix', 'action.approve');
  ui.choose('global:');
  assert.match(ui.summary(), /tooMany\{"n":500\}/);
  assert.equal(ui.submit().props.disabled, true);
});
