import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';
import { scopeGlobals } from './scope-tree-helpers.mjs';

// Policy targeting in the console (RFC #258): the device page shows the role
// policy assignments filter on and lets an administrator correct it on any OS;
// assignments show their filters; the device list filters by role.
const devices = await readFile(new URL('../src/screens-devices.jsx', import.meta.url), 'utf8');
const rmm = await readFile(new URL('../src/screens-rmm.jsx', import.meta.url), 'utf8');
const rmm2 = await readFile(new URL('../src/screens-rmm2.jsx', import.meta.url), 'utf8');
const slice = (src, from, to) => src.slice(src.indexOf(from), src.indexOf(to));

function render(code, component, props) {
  const calls = [];
  const states = []; let cursor = 0;
  const sandbox = {
    ...scopeGlobals(),
    React: { createElement(type, p, ...children) { return typeof type === 'function' ? type({ ...p, children }) : { type, props: p || {}, children }; } },
    useState(initial) { const i = cursor++; if (!(i in states)) states[i] = initial; return [states[i], (v) => { states[i] = v; }]; },
    useToast: () => ({ success() {}, error() {} }), t: (key, vars) => (vars ? key + ' ' + JSON.stringify(vars) : key),
    DEVICE_ROLES: ['workstation', 'server'], window: { dataBus: { emit() {} } }, Select: 'Select',
    api: new Proxy({}, { get: (_, name) => async (...args) => { calls.push([name, ...args]); } }),
  };
  vm.createContext(sandbox); vm.runInContext(transformSync(code, { loader: 'jsx' }).code, sandbox);
  const tree = sandbox[component](props);
  const walk = (pred, node, out = []) => { if (!node || typeof node !== 'object') return out; if (pred(node)) out.push(node); (node.children || []).flat(Infinity).forEach((c) => walk(pred, c, out)); return out; };
  return { tree, calls, find: (pred) => walk(pred, tree), text: JSON.stringify(tree) };
}

test('a Mac is shown as detected and can be corrected to a server, or back to detection', async () => {
  const code = slice(devices, 'function DeviceRole(', 'function DeviceDetail(');
  const mac = { id: 'd1', os: 'darwin', os_role: 'workstation', role_override: '', role: 'workstation' };
  const ui = render(code, 'DeviceRole', { device: mac, canEdit: true });
  const select = ui.find((n) => n.type === 'Select')[0];
  assert.ok(ui.text.includes('device.roleFollow') && ui.text.includes('target.role.workstation'), 'the detected role is named');
  const options = ui.find((n) => n.type === 'option').map((n) => n.props.value);
  assert.deepEqual(options, ['', 'workstation', 'server'], 'any OS can be set to either role');
  await select.props.onChange({ target: { value: 'server' } });
  await select.props.onChange({ target: { value: '' } });
  assert.deepEqual(JSON.parse(JSON.stringify(ui.calls)), [['setDeviceRole', 'd1', 'server'], ['setDeviceRole', 'd1', '']]);
  const linux = render(code, 'DeviceRole', { device: { id: 'd2', os: 'linux', os_role: '', role_override: '', role: '' }, canEdit: false });
  assert.equal(linux.find((n) => n.type === 'Select').length, 0, 'read-only without devices.manage');
  assert.ok(linux.text.includes('device.roleUnknown'), 'Linux shows that no role is set');
});

test('assignment filters are offered and shown, and the device list filters by role', () => {
  const chips = render(slice(rmm, 'function TargetChips(', '// TaskReview shows'), 'TargetChips', { os: 'windows', role: 'server' });
  assert.ok(chips.text.includes('target.os.windows') && chips.text.includes('target.role.server'));
  assert.equal(render(slice(rmm, 'function TargetChips(', '// TaskReview shows'), 'TargetChips', { os: '', role: '' }).tree, null, 'no filter, no chips');
  const detail = rmm2.slice(rmm2.indexOf('function PolicyDetail('));
  assert.match(detail, /<TargetSelects os=\{addOs\} role=\{addRole\}/);
  assert.match(detail, /label=\{t\('pol\.addAssignment'\)\} action=\{t\('pol\.assign'\)\} everyone=\{t\('pol\.globalOption'\)\}/);
  assert.match(detail, /value: 'exclusions', label: t\('pol\.tab\.exclusions'\)/);
  assert.match(devices, /if \(roleF !== 'all' && \(d\.role \|\| 'none'\) !== roleF\) return false;/);
});

// The Exceptions tab of a policy: a client, a site, a department or a device
// can be left out, chosen in the same tree as an assignment, and each exception
// says what it is, where it is and how many devices it leaves out.
function policyDetail(exclusions, assignments = [], loaded = {}) {
  const states = []; const calls = []; let cursor = 0;
  const data = {
    'pol-asg': { assignments }, 'pol-excl': { exclusions },
  };
  const devMap = { d1: { id: 'd1', hostname: 'ALPHA', site_id: 's1', group_id: 'g1' }, d2: { id: 'd2', hostname: 'BETA', site_id: 's1' }, d3: { id: 'd3', hostname: 'GAMMA', site_id: 's2' } };
  const names = ['Combobox', 'Button', 'Icon', 'Drawer', 'ConfirmDialog', 'ReviewModal', 'TargetSelects', 'TargetChips', 'Tabs', 'Toggle', 'Card', 'Badge', 'TaskReview', 'CheckReview', 'ProposalBadge', 'PolicyOffBadge',
    'PolicyActivation', 'EmptyState', 'Skeleton', 'Modal', 'Field', 'Input', 'Select', 'OsIcon', 'EditProposalsPanel', 'TaskEditor', 'CheckEditor', 'AppliesTo', 'SharedAttachPicker', 'IconButton'];
  const byMethod = { listAssignments: 'pol-asg', listPolicyAssignments: 'pol-asg', listPolicyExclusions: 'pol-excl' };
  const sandbox = {
    ...scopeGlobals({ clients: [{ id: 'c1', name: 'Acme' }, { id: 'c2', name: 'Globex' }], sites: [{ id: 's1', name: 'Main office', client_id: 'c1' }, { id: 's2', name: 'Plant', client_id: 'c1' }],
      groups: [{ id: 'g1', name: 'Finance', site_id: 's1' }], devices: Object.values(devMap) }),
    React: { Fragment: 'Fragment', createElement(type, p, ...children) { return typeof type === 'function' ? type({ ...p, children }) : { type, props: p || {}, children }; } },
    useState(initial) { const i = cursor++; if (!(i in states)) states[i] = typeof initial === 'function' ? initial() : initial; return [states[i], (v) => { states[i] = typeof v === 'function' ? v(states[i]) : v; }]; },
    useEffect() {}, useMemo: (fn) => fn(), useRef: (v) => ({ current: v }),
    useQuery: (key, fn) => { let method; const probe = sandbox.api; sandbox.api = new Proxy({}, { get: (_, name) => () => { method = name; return { then() { return this; }, catch() { return this; } }; } }); try { fn(); } finally { sandbox.api = probe; } return { data: data[byMethod[method]], loading: false }; },
    useAuth: () => ({ can: () => true }), useToast: () => ({ success() {}, error() {}, info() {} }),
    useDeviceMap: () => devMap,
    t: (key, vars) => (vars ? key + ' ' + JSON.stringify(vars) : key), tEnum: (ns, v) => ns + '.' + v, tn: (k, n) => k + '=' + n,
    cx: (...v) => v.filter(Boolean).join(' '), asList: (v) => (Array.isArray(v) ? v : []), awaitingReview: () => false, timeAgo: (v) => v, taskSchedule: () => '',
    api: new Proxy({}, { get: (_, name) => async (...args) => { calls.push(JSON.parse(JSON.stringify([name, ...args]))); return {}; } }),
    ...Object.fromEntries(names.map((n) => [n, n])),
  };
  sandbox.window = { dataBus: { emit() {} } };
  const org = { ...sandbox.useScopeOrg(), ...loaded }; sandbox.useScopeOrg = () => org;
  vm.createContext(sandbox);
  vm.runInContext(transformSync(slice(rmm, 'function ScopeBadge(', '// TaskReview shows') + slice(rmm2, 'function PolicyDetail(', '/* ============================ CLIENTS'), { loader: 'jsx' }).code, sandbox);
  let tree;
  const render = () => { cursor = 0; tree = sandbox.PolicyDetail({ policy: { id: 'p1', name: 'Base', enabled: true }, onClose() {}, onSaved() {} }); return tree; };
  const walk = (pred, node, out = []) => { if (!node || typeof node !== 'object') return out; if (pred(node)) out.push(node); (node.children || []).flat(Infinity).forEach((c) => walk(pred, c, out)); return out; };
  const find = (pred) => walk(pred, tree);
  const text = (node) => (typeof node === 'string' ? node : (node?.children || []).flat(Infinity).map(text).filter(Boolean).join('|'));
  render();
  find((n) => n.type === 'Tabs')[0].props.onChange('exclusions'); render();
  return { calls, render, find, text, tab(value) { find((n) => n.type === 'Tabs')[0].props.onChange(value); render(); } };
}

test('a policy can leave out a client, a site, a department or a device', async () => {
  const ui = policyDetail([{ scope_type: 'site', scope_id: 's2', name: 'Plant' }]);
  const adder = ui.find((n) => n.type === 'ScopeAdder' && n.props.label === 'pol.addExclusion')[0].props;
  assert.equal(adder.pickable, undefined, 'any place in the tree');
  assert.equal(adder.everyone, undefined, 'every device cannot be left out');
  assert.deepEqual([[...adder.taken], adder.takenCovers], [['site:s2'], true], 'what is already left out is locked, with its devices');
  for (const [scope_type, scope_id] of [['client', 'c1'], ['site', 's1'], ['group', 'g1'], ['agent', 'd1']]) await adder.onAdd({ scope_type, scope_id });
  assert.deepEqual(ui.calls, [['client', 'c1'], ['site', 's1'], ['group', 'g1'], ['agent', 'd1']].map(([scope_type, scope_id]) => ['addPolicyExclusion', 'p1', { scope_type, scope_id }]));
});

test('an assignment is chosen in the tree, and only the same OS and role count as already assigned', async () => {
  const ui = policyDetail([], [{ id: 'a1', scope_type: 'site', scope_id: 's1', os: '', role: '' }, { id: 'a2', scope_type: 'client', scope_id: 'c1', os: 'windows', role: '' }]);
  ui.tab('assign');
  const adder = () => ui.find((n) => n.type === 'ScopeAdder' && n.props.label === 'pol.addAssignment')[0].props;
  assert.deepEqual([...adder().taken], ['site:s1']);
  assert.equal(adder().takenCovers, undefined);
  assert.match(ui.find((n) => n.type === 'ScopePlace').map(ui.text).join(), /^Acme ▸ Main office,Acme$/, 'a site reads with its client');
  ui.find((n) => n.type === 'TargetSelects')[0].props.onOs('windows'); ui.render();
  assert.deepEqual([...adder().taken], ['client:c1']);
  await adder().onAdd({ scope_type: 'group', scope_id: 'g1' });
  assert.deepEqual(ui.calls, [['createAssignment', 'p1', { scope_type: 'group', scope_id: 'g1', os: 'windows', role: '' }]]);
});

test('each exception of a policy shows its kind, its name and how many devices it leaves out', async () => {
  const ui = policyDetail([{ scope_type: 'client', scope_id: 'c1', name: 'Acme' }, { scope_type: 'client', scope_id: 'c2', name: 'Globex' }, { scope_type: 'site', scope_id: 's1', name: 'Main office' },
    { scope_type: 'group', scope_id: 'g1', name: 'Finance' }, { scope_type: 'agent', scope_id: 'd9', agent_id: 'd9', hostname: 'OLD-PC', name: 'OLD-PC' }]);
  const rows = ui.find((n) => n.type === 'span' && n.props.className?.startsWith('flex-1 min-w-0 flex flex-wrap'));
  assert.deepEqual(rows.map(ui.text), ['pol.scope.client|Acme|bulk.devices=3', 'pol.scope.client|Globex|bulk.devices=0', 'pol.scope.site|Acme ▸ Main office|bulk.devices=2',
    'pol.scope.group|Acme ▸ Main office ▸ Finance|bulk.devices=1', 'pol.scope.agent|OLD-PC'], 'a device needs no count, and one the list does not have reads by the name the server sent');
  await ui.find((n) => n.type === 'button' && n.props['aria-label'] === 'pol.includeBack')[2].props.onClick();
  assert.deepEqual(ui.calls.map((c) => [c[0], c[1], c[2].scope_type, c[2].scope_id]), [['removePolicyExclusion', 'p1', 'site', 's1']]);
});

test('an exception shows no number of devices until every list has loaded', () => {
  const count = (loaded) => policyDetail([{ scope_type: 'client', scope_id: 'c1', name: 'Acme' }], [], loaded).find((n) => n.type === 'span' && /bulk\.devices/.test(n.children.join(''))).length;
  assert.deepEqual([count({}), count({ loading: true }), count({ error: new Error('no answer') })], [1, 0, 0]);
});
