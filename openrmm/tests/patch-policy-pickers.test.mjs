import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';
import { scopeGlobals } from './scope-tree-helpers.mjs';

// Patches ▸ Policies ▸ Assigned to / exceptions: a fleet can have hundreds of
// clients, sites and devices, some of the same name, so both are chosen in the
// tree. The assignment tree offers every scope the API accepts for a patch policy
// (every device, client, site, device), and each row reads with its client and site.
// An exception can be a client, a site, a department or a device.
const src = await readFile(new URL('../src/screens-patches.jsx', import.meta.url), 'utf8');
const rmm = await readFile(new URL('../src/screens-rmm.jsx', import.meta.url), 'utf8');
const code = rmm.slice(rmm.indexOf('function ScopeBadge('), rmm.indexOf('// TaskReview shows'))
  + src.slice(src.indexOf('function PolicyAssignments('), src.indexOf('window.PatchesScreen = PatchesScreen;'));

function harness({ fail = [] } = {}) {
  const states = [], calls = [], emitted = []; let cursor = 0;
  const data = {
    'patch-assign': { assignments: [{ id: 'a1', scope_type: 'agent', scope_id: 'dev-1', os: '', role: '' }, { id: 'a2', scope_type: 'client', scope_id: 'c1', os: 'windows', role: 'server' }] },
    clients: { clients: [{ id: 'c1', name: 'Acme' }, { id: 'c2', name: 'Globex' }] },
    sites: { sites: [{ id: 's1', name: 'Main office', client_id: 'c1' }] },
    groups: { groups: [{ id: 'g1', name: 'Finance', site_id: 's1' }, { id: 'g2', name: 'Lab', site_id: 's1' }] },
    'patch-excl': { exclusions: [{ scope_type: 'group', scope_id: 'g1', name: 'Finance' }, { agent_id: 'dev-2', hostname: 'ALPHA-WS', scope_type: 'agent', scope_id: 'dev-2', name: 'ALPHA-WS' }] },
  };
  const sandbox = {
    ...scopeGlobals({ ...data.clients, ...data.sites, ...data.groups, devices: [{ id: 'dev-1', hostname: 'SMOKE-PC', site_id: 's1', group_id: 'g1' }, { id: 'dev-2', hostname: 'ALPHA-WS' }, { id: 'dev-3', hostname: 'BETA-SRV' }] }),
    React: { createElement(type, props, ...children) { return typeof type === 'function' ? type({ ...props, children }) : { type, props: props || {}, children }; } },
    useState(initial) { const i = cursor++; if (!(i in states)) states[i] = typeof initial === 'function' ? initial() : initial; return [states[i], (v) => { states[i] = typeof v === 'function' ? v(states[i]) : v; }]; },
    useAuth: () => ({ can: () => true }),
    useToast: () => ({ error(...args) { calls.push({ name: 'toast.error', args }); } }),
    useQuery: (key) => ({ data: data[key[0]] }),
    t: (key, vars) => (vars ? key + ' ' + JSON.stringify(vars) : key), tEnum: (ns, v) => ns + '.' + v, tn: (key, n) => key + '=' + n, cx: (...v) => v.filter(Boolean).join(' '),
    window: { dataBus: { emit(name) { emitted.push(name); } } },
    api: Object.fromEntries(['listPatchAssignments', 'listClients', 'listSites', 'listGroups', 'listPatchPolicyExclusions', 'addPatchAssignment', 'addPatchPolicyExclusion', 'removePatchPolicyExclusion', 'deletePatchAssignment']
      .map((name) => [name, async (...args) => { calls.push({ name, args: JSON.parse(JSON.stringify(args)) }); if (fail.includes(name)) throw new Error('refused'); return {}; }])),
    ...Object.fromEntries(['Field', 'Icon', 'Button', 'Select', 'Combobox', 'TargetChips', 'TargetSelects'].map((name) => [name, name])),
  };
  vm.createContext(sandbox);
  vm.runInContext(transformSync(code, { loader: 'jsx' }).code, sandbox);
  let tree;
  const render = () => { cursor = 0; tree = sandbox.PolicyAssignments({ policyId: 'pp-1' }); return tree; };
  const find = (node, predicate, out = []) => { if (!node || typeof node !== 'object') return out; if (predicate(node)) out.push(node); (node.children || []).flat(Infinity).forEach((child) => find(child, predicate, out)); return out; };
  const text = (node) => (typeof node === 'string' ? node : (node?.children || []).flat(Infinity).map(text).join(''));
  render();
  return { calls, emitted, render, find: (predicate) => find(tree, predicate), text: () => text(tree) };
}

const adders = (ui) => ui.find((n) => n.type === 'ScopeAdder').map((n) => n.props);

test('both are chosen in the tree, with every scope a patch policy takes', () => {
  const ui = harness();
  assert.equal(ui.find((n) => n.type === 'Select' || n.type === 'Combobox').length, 0, 'no flat list of clients, sites or devices is left');
  const [assign, exclude] = adders(ui);
  assert.equal(assign.label, 'patchpol.addAssignment');
  assert.equal(assign.everyone, 'pol.globalOption');
  const pickable = (tree) => [...tree.org.index.nodes.values()].filter(tree.pickable || (() => true)).map((n) => n.key);
  assert.deepEqual(pickable(assign), ['client:c1', 'client:c2', 'site:s1', 'agent:dev-1', 'agent:dev-2', 'agent:dev-3'], 'a patch policy is not assigned to a department');
  assert.deepEqual([...assign.taken], ['agent:dev-1'], 'the client has it only for Windows servers, so it can get it for every device');
  assert.equal(assign.takenCovers, undefined, 'a device in an assigned client can still have an assignment of its own');
  assert.equal(exclude.label, 'pol.addExclusion');
  assert.equal(exclude.everyone, undefined, 'every device cannot be left out');
  assert.ok(pickable(exclude).includes('group:g2'));
  assert.deepEqual([[...exclude.taken], exclude.takenCovers], [['group:g1', 'agent:dev-2'], true], 'what is already left out is locked, with what is in it');
});

test('each row reads with its client and site, and says how many devices an exception leaves out', () => {
  const ui = harness();
  const text = (node) => (typeof node === 'string' ? node : (node?.children || []).flat(Infinity).map(text).filter(Boolean).join('|'));
  const rows = ui.find((n) => n.type === 'span' && n.props.className?.startsWith('flex-1 min-w-0 flex flex-wrap'));
  assert.deepEqual(rows.map(text), ['pol.scope.group|Acme ▸ Main office ▸ Finance|bulk.devices=1', 'pol.scope.agent|fleetTree.noSite ▸ ALPHA-WS']);
  assert.match(ui.text(), /Acme ▸ Main office ▸ Finance ▸ SMOKE-PC/, 'the device assignment');
});

test('each place chosen is sent, with the OS and role of an assignment', async () => {
  const ui = harness();
  const filters = ui.find((n) => n.type === 'TargetSelects')[0].props;
  filters.onOs('windows'); filters.onRole('server'); ui.render();
  assert.deepEqual([...adders(ui)[0].taken], ['client:c1'], 'now the client already has it');
  await adders(ui)[0].onAdd({ scope_type: 'agent', scope_id: 'dev-3' });
  assert.deepEqual(ui.calls.find((c) => c.name === 'addPatchAssignment')?.args, ['pp-1', { scope_type: 'agent', scope_id: 'dev-3', os: 'windows', role: 'server' }]);
  await adders(ui)[1].onAdd({ scope_type: 'group', scope_id: 'g2' });
  assert.deepEqual(ui.calls.find((c) => c.name === 'addPatchPolicyExclusion')?.args, ['pp-1', { scope_type: 'group', scope_id: 'g2' }]);
  assert.deepEqual(ui.emitted, [], 'the lists reload once, at the end');
  adders(ui)[0].onDone(); adders(ui)[1].onDone();
  assert.deepEqual(ui.emitted, ['patch-assign', 'patch-assign']);
});

// The rows' own buttons: an exception is put back by its type and id, an
// assignment is removed by id, and the lists reload. A refusal is shown, and nothing
// reloads as though it had worked.
test('an exception is put back and an assignment removed, and a refusal is shown', async () => {
  const ui = harness();
  const putBack = ui.find((n) => n.type === 'button' && n.props['aria-label'] === 'pol.includeBack');
  assert.equal(putBack.length, 2, 'one button per exception');
  await putBack[0].props.onClick();
  await putBack[1].props.onClick();
  assert.deepEqual(ui.calls.filter((c) => c.name === 'removePatchPolicyExclusion').map((c) => [c.args[0], c.args[1].scope_type, c.args[1].scope_id]),
    [['pp-1', 'group', 'g1'], ['pp-1', 'agent', 'dev-2']]);
  const removers = ui.find((n) => n.type === 'button' && !n.props['aria-label']);
  assert.equal(removers.length, 2, 'one button per assignment');
  await removers[1].props.onClick();
  assert.deepEqual(ui.calls.find((c) => c.name === 'deletePatchAssignment')?.args, ['a2']);
  assert.deepEqual(ui.emitted, ['patch-assign', 'patch-assign', 'patch-assign']);

  const refused = harness({ fail: ['removePatchPolicyExclusion', 'deletePatchAssignment'] });
  await refused.find((n) => n.type === 'button' && n.props['aria-label'] === 'pol.includeBack')[0].props.onClick();
  await refused.find((n) => n.type === 'button' && !n.props['aria-label'])[0].props.onClick();
  assert.deepEqual(refused.calls.filter((c) => c.name === 'toast.error').map((c) => c.args), [['common.failed', 'refused'], ['common.failed', 'refused']]);
  assert.deepEqual(refused.emitted, []);
});
