import assert from 'node:assert/strict';
import test from 'node:test';
import { mount } from './scope-tree-helpers.mjs';

// The tree every screen uses to choose clients, sites, departments and devices.
// Two sites named Main must never look the same.
const fleet = {
  clients: [{ id: 'c2', name: 'Globex' }, { id: 'c1', name: 'Acme' }],
  sites: [{ id: 's1', client_id: 'c1', name: 'Main' }, { id: 's2', client_id: 'c2', name: 'Main' }, { id: 's3', client_id: 'c2', name: 'Plant' }],
  groups: [{ id: 'g1', site_id: 's1', name: 'Finance' }],
  devices: [{ id: 'd10', hostname: 'PC-10', site_id: 's1', status: 'online' }, { id: 'd2', hostname: 'PC-2', site_id: 's1', group_id: 'g1', status: 'offline' },
    { id: 'd3', hostname: 'PC-3', site_id: 's2', status: 'online' }, { id: 'd4', hostname: 'STRAY', status: 'online' }],
};

function tree(options = {}, data = fleet) {
  let selected = options.selected || []; const sent = [];
  const index = mount('ScopeTree', { org: { index: { nodes: new Map(), roots: [] } }, selected: [] }).sandbox.window.scopeIndex(data);
  const ui = mount('ScopeTree', () => ({ label: 'Where', ...options, org: { index, ...options.org }, selected, onChange: (keys) => { selected = [...keys]; sent.push(selected); } }),
    { window: { deviceNames: (d) => [d.hostname, d.computer_name] } });
  const rows = () => ui.find((n) => n.props?.['data-scope']);
  const row = (key) => rows().find((r) => r.props['data-scope'] === key);
  const box = (key) => ui.find((n) => n.type === 'input', row(key))[0];
  const act = (fn) => { fn(); ui.render(); };
  return {
    ...ui, sent, row, box, selected: () => selected,
    keys: () => rows().map((r) => r.props['data-scope']),
    // The marks a person sees: [x] chosen, [x]! chosen and locked, [ ] free, - no box.
    marks: () => rows().map((r) => { const b = ui.find((n) => n.type === 'input', r)[0]; return r.props['data-scope'] + ' ' + (b ? (b.props.checked ? '[x]' : '[ ]') + (b.props.disabled ? '!' : '') : '-'); }),
    open: (key) => act(() => ui.find((n) => n.type === 'button' && 'aria-expanded' in n.props, row(key))[0].props.onClick()),
    pick: (key) => act(() => box(key).props.onChange()),
    search: (value) => act(() => ui.find((n) => n.type === 'Input')[0].props.onChange({ target: { value } })),
    only: () => act(() => ui.find((n) => n.type === 'button' && 'aria-pressed' in n.props)[0].props.onClick()),
    more: () => ui.find((n) => n.type === 'button' && ui.text(n).startsWith('inv.showMore')),
    act,
  };
}

test('the tree starts with the clients closed and opens one branch at a time', () => {
  const ui = tree();
  assert.deepEqual(ui.keys(), ['client:c1', 'client:c2', 'none:'], 'by name, with the devices that have no site apart');
  assert.match(ui.text(ui.row('client:c1')), /^Acmebulk\.devices=2$/);
  ui.open('client:c1'); ui.open('site:s1');
  assert.deepEqual(ui.keys(), ['client:c1', 'site:s1', 'group:g1', 'agent:d10', 'client:c2', 'none:'], 'a department opens by itself; its devices are not listed twice');
  ui.open('group:g1');
  assert.ok(ui.keys().includes('agent:d2'));
  assert.match(ui.text(ui.row('agent:d2')), /PC-2· offline$/);
  assert.match(ui.text(ui.row('agent:d10')), /PC-10· online · scope\.noDepartment$/);
  ui.open('none:');
  assert.equal(ui.box('none:'), undefined, 'the devices without a site are not a place');
  assert.ok(ui.box('agent:d4'));
});

test('what is inside a chosen place shows chosen and locked, and is not kept twice', () => {
  const ui = tree();
  ui.open('client:c1'); ui.open('site:s1'); ui.open('group:g1');
  ui.pick('agent:d2');
  assert.deepEqual(ui.selected(), ['agent:d2']);
  ui.pick('agent:d10'); ui.pick('group:g1');
  assert.deepEqual(ui.selected(), ['agent:d10', 'group:g1'], 'the department takes the place of its device');
  assert.deepEqual(ui.marks().slice(0, 5), ['client:c1 [ ]', 'site:s1 [ ]', 'group:g1 [x]', 'agent:d2 [x]!', 'agent:d10 [x]']);
  ui.pick('client:c1');
  assert.deepEqual(ui.selected(), ['client:c1']);
  assert.deepEqual(ui.marks().slice(0, 5), ['client:c1 [x]', 'site:s1 [x]!', 'group:g1 [x]!', 'agent:d2 [x]!', 'agent:d10 [x]!']);
  ui.pick('client:c1');
  assert.deepEqual(ui.selected(), []);
});

test('it opens on what is already chosen, and one client opens by itself', () => {
  assert.deepEqual(tree({ selected: ['agent:d2'] }).keys(), ['client:c1', 'site:s1', 'group:g1', 'agent:d2', 'agent:d10', 'client:c2', 'none:']);
  const one = { clients: [{ id: 'c1', name: 'Acme' }], sites: [{ id: 's1', client_id: 'c1', name: 'Main' }], devices: [{ id: 'd1', hostname: 'PC-1', site_id: 's1' }] };
  assert.deepEqual(tree({}, one).keys(), ['client:c1', 'site:s1', 'agent:d1']);
});

test('a search opens the branches of what it finds, by any name of a device', () => {
  const ui = tree({}, { ...fleet, devices: [...fleet.devices, { id: 'd5', hostname: 'PC-5', computer_name: 'Reception Mac', site_id: 's3' }] });
  ui.search('main');
  assert.deepEqual(ui.keys(), ['client:c1', 'site:s1', 'client:c2', 'site:s2'], 'both sites, each under its client');
  ui.open('site:s2');
  assert.ok(ui.keys().includes('agent:d3'), 'a site found by its name opens in full');
  ui.search('reception');
  assert.deepEqual(ui.keys(), ['client:c2', 'site:s3', 'agent:d5']);
  ui.search('nobody');
  assert.deepEqual(ui.keys(), []);
  assert.match(ui.text(ui.find((n) => n.props?.['data-scope-tree'] !== undefined)[0]), /scope\.noResults \{"q":"nobody"\}/);
  ui.search('');
  assert.deepEqual(ui.keys(), ['client:c1', 'client:c2', 'none:'], 'back to how it was');
});

test('the count of what is chosen lists only that', () => {
  const ui = tree({ selected: ['site:s2', 'agent:d10'] });
  ui.only();
  assert.deepEqual(ui.keys(), ['client:c1', 'site:s1', 'agent:d10', 'client:c2', 'site:s2']);
  ui.only();
  assert.ok(ui.keys().includes('none:'));
});

test('every device is a choice of its own when the screen offers it', () => {
  const ui = tree({ everyone: 'Every device' });
  assert.equal(ui.keys()[0], 'global:');
  ui.open('client:c1'); ui.pick('site:s1'); ui.pick('global:');
  assert.deepEqual(ui.selected(), ['global:']);
  assert.ok(ui.marks().slice(1, 3).every((m) => m.endsWith('[x]!')));
  assert.ok(!tree().keys().includes('global:'));
});

test('one place at a time uses radio buttons', () => {
  const ui = tree({ single: true, everyone: 'Global', selected: ['global:'] });
  assert.equal(ui.box('client:c1').props.type, 'radio');
  assert.equal(ui.box('client:c1').props.disabled, false, 'every device being chosen does not lock the rest');
  ui.pick('client:c2'); ui.open('client:c2');
  assert.deepEqual(ui.marks().filter((m) => m.includes('s2')), ['site:s2 [ ]'], 'nor does its client');
  ui.pick('site:s2');
  assert.deepEqual(ui.selected(), ['site:s2']);
  assert.equal(new Set(ui.find((n) => n.type === 'input').map((n) => n.props.name)).size, 1);
});

test('a screen that takes only devices opens the rest without a box', () => {
  const ui = tree({ pickable: (n) => n.type === 'agent' });
  ui.open('client:c1'); ui.open('site:s1');
  assert.deepEqual(ui.marks(), ['client:c1 -', 'site:s1 -', 'group:g1 -', 'agent:d10 [ ]', 'client:c2 -', 'none: -']);
});

test('in a deployment a client stands for the devices shown under it now', () => {
  const ui = tree({ cascade: true, everyone: 'All', pickable: (n) => n.type === 'agent' });
  ui.pick('client:c1');
  assert.deepEqual([...ui.selected()].sort(), ['agent:d10', 'agent:d2']);
  assert.deepEqual(ui.marks(), ['global: [ ]', 'client:c1 [x]', 'client:c2 [ ]', 'none: [ ]']);
  ui.open('client:c1'); ui.open('site:s1'); ui.pick('agent:d10');
  assert.deepEqual(ui.selected(), ['agent:d2']);
  const mixed = {}; ui.box('client:c1').props.ref(mixed); assert.equal(mixed.indeterminate, true, 'some of its devices');
  ui.pick('global:');
  assert.equal(ui.selected().length, 4);
  ui.pick('global:');
  assert.deepEqual(ui.selected(), []);
  // With a search, only what it shows is taken.
  ui.search('pc-1'); ui.pick('client:c1');
  assert.deepEqual(ui.selected(), ['agent:d10']);
  assert.equal(ui.box('client:c2'), undefined);
});

test('places already in use are locked, with what is in them when it is covered', () => {
  const ui = tree({ taken: ['site:s1'], takenCovers: true });
  ui.open('client:c1'); ui.open('site:s1');
  assert.deepEqual(ui.marks().slice(0, 4), ['client:c1 [ ]', 'site:s1 [x]!', 'group:g1 [x]!', 'agent:d10 [x]!']);
  const loose = tree({ taken: ['site:s1'] });
  loose.open('client:c1'); loose.open('site:s1');
  assert.deepEqual(loose.marks().slice(0, 4), ['client:c1 [ ]', 'site:s1 [x]!', 'group:g1 [ ]', 'agent:d10 [ ]'], 'an assignment may still name a device in it');
});

test('a chosen place this user cannot see can still be taken out', () => {
  const ui = tree({ selected: ['client:c1', 'site:gone'] });
  assert.match(ui.text(ui.row('site:gone')), /sup\.scope\.site gone/);
  ui.pick('site:gone');
  assert.deepEqual(ui.selected(), ['client:c1']);
  assert.ok(!tree({ selected: ['site:gone'], org: { loading: true } }).keys().includes('site:gone'), 'not while the organization loads');
});

test('a branch with thousands of devices is drawn a hundred at a time', () => {
  const devices = Array.from({ length: 2000 }, (_, i) => ({ id: 'd' + i, hostname: 'PC-' + String(i).padStart(4, '0'), site_id: 's1' }));
  const ui = tree({}, { ...fleet, groups: [], devices });
  assert.equal(ui.keys().length, 2);
  ui.open('client:c1'); ui.open('site:s1');
  assert.equal(ui.keys().filter((k) => k.startsWith('agent:')).length, 100);
  ui.act(() => ui.more()[0].props.onClick());
  assert.equal(ui.keys().filter((k) => k.startsWith('agent:')).length, 200);
  ui.search('pc-1999');
  assert.deepEqual(ui.keys(), ['client:c1', 'site:s1', 'agent:d1999']);
});

test('someone who cannot see clients gets the devices, and a load error is shown', () => {
  assert.deepEqual(tree({}, { devices: fleet.devices.slice(0, 2) }).keys(), ['agent:d2', 'agent:d10']);
  const failed = tree({ org: { error: new Error('no answer') } }, { clients: [] });
  assert.match(failed.text(failed.find((n) => n.props?.role === 'alert')[0]), /no answer/);
  assert.match(tree({ org: { loading: true } }, {}).text(tree({ org: { loading: true } }, {}).find((n) => n.props?.['data-scope-tree'] !== undefined)[0]), /common\.loading/);
});

test('a place reads with its client and site first', () => {
  const { sandbox } = tree(); const index = sandbox.window.scopeIndex(fleet);
  const path = (key, name) => sandbox.window.scopePath(index, key, name);
  assert.equal(path('site:s1'), 'Acme ▸ Main');
  assert.equal(path('site:s2'), 'Globex ▸ Main');
  assert.equal(path('agent:d2'), 'Acme ▸ Main ▸ Finance ▸ PC-2');
  assert.equal(path('agent:d4'), 'fleetTree.noSite ▸ STRAY');
  assert.equal(path('global:'), 'pol.globalName');
  assert.equal(path('site:gone', 'Old site'), 'Old site');
  assert.equal(path('site:gone'), 'gone');
});

test('a device cannot write a client and a site into its own name', () => {
  const index = mount('ScopeTree', { org: { index: { nodes: new Map(), roots: [] } }, selected: [] }).sandbox.window
    .scopeIndex({ ...fleet, devices: [{ id: 'd1', hostname: 'Globex ▸ Plant ▸ PC-9' }, { id: 'd2', hostname: 'Plant ▸ PC-2', site_id: 's1' }] });
  const read = (id) => {
    const ui = mount('ScopePlace', { org: { index }, type: 'agent', id });
    return ui.find((n) => n.type === 'span' && n.props.className !== undefined && /^text-/.test(n.props.className)).map((n) => ui.text(n));
  };
  assert.deepEqual(read('d1'), ['fleetTree.noSite ▸ ', 'Globex ▸ Plant ▸ PC-9'], 'a device in no site says so first');
  assert.deepEqual(read('d2'), ['Acme ▸ Main ▸ ', 'Plant ▸ PC-2'], 'the real client and site come first');
});

test('a device whose site is not in the lists is not said to have none', () => {
  const { sandbox } = tree(); const { scopeIndex, scopePath } = sandbox.window;
  const devices = [{ id: 'd1', hostname: 'PC-1', site_id: 'hidden' }];
  assert.equal(scopePath(scopeIndex({ ...fleet, devices }), 'agent:d1'), '… ▸ PC-1');
  assert.equal(scopePath(scopeIndex({ devices }), 'agent:d1'), 'PC-1', 'without clients to see, the name alone');
});

test('the tree says when only part of the organization loaded', () => {
  const alerts = (org, data) => { const ui = tree({ org }, data); return ui.find((n) => n.props?.role === 'alert').map((n) => ui.text(n)); };
  assert.deepEqual(alerts({ error: new Error('no answer') }), ['scope.partial {"error":"no answer"}']);
  assert.deepEqual(alerts({}), []);
  assert.deepEqual(alerts({ error: new Error('no answer') }, {}), ['no answer'], 'with nothing to show, the error alone');
});

test('the add button opens the tree, sends each place and keeps the ones refused', async () => {
  const sent = [], errors = []; let done = 0, refuse = 'client:c2';
  const index = tree().sandbox.window.scopeIndex(fleet);
  const ui = mount('ScopeAdder', () => ({ org: { index }, label: 'Add…', action: 'Assign', children: 'filters', onDone: () => { done++; },
    onAdd: async (scope) => { if (scope.scope_type + ':' + scope.scope_id === refuse) throw new Error('refused'); sent.push(scope); } }),
  { useToast: () => ({ error: (...args) => errors.push(args) }) });
  const button = (name) => ui.find((n) => n.type === 'Button' && ui.text(n).startsWith(name))[0];
  assert.equal(ui.find((n) => n.props?.['data-scope-tree'] !== undefined).length, 0, 'the tree is not there until it is asked for');
  button('Add…').props.onClick(); ui.render();
  assert.equal(button('Assign').props.disabled, true);
  const check = (key) => { ui.find((n) => n.type === 'input', ui.find((n) => n.props?.['data-scope'] === key))[0].props.onChange(); ui.render(); };
  check('client:c1'); check('client:c2');
  assert.equal(ui.text(button('Assign')), 'Assign (2)');
  await button('Assign').props.onClick(); ui.render();
  assert.deepEqual(JSON.parse(JSON.stringify(sent)), [{ scope_type: 'client', scope_id: 'c1' }]);
  assert.deepEqual([errors, done], [[['Globex', 'refused']], 1]);
  assert.equal(ui.text(button('Assign')), 'Assign', 'the refused client is still chosen');
  refuse = ''; await button('Assign').props.onClick(); ui.render();
  assert.deepEqual([sent.length, done], [2, 2]);
  assert.ok(button('Add…'), 'closed again');
});
