import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

// Patches > Catalog says what the approval badge leaves out: how many devices
// are undecided or declined, whom a decision is for, and, in a panel of its
// own, which clients and devices are on each side.

const source = await readFile(new URL('../src/screens-patches.jsx', import.meta.url), 'utf8');
const code = transformSync(source.slice(0, source.indexOf('function PoliciesTab(')), { loader: 'jsx' }).code;
const fleetTree = transformSync(await readFile(new URL('../src/fleet-tree.jsx', import.meta.url), 'utf8'), { loader: 'jsx' }).code;

const device = (n, status, extra = {}) => ({ agent_id: 'd' + n, hostname: 'PC-' + n, client_id: 'c1', client: 'Acme', site_id: 's1', site: 'Main', status, ...extra });
const globex = { client_id: 'c2', client: 'Globex', site_id: 's2', site: 'Lisbon' };
const one = (name) => ({ count: 1, name });

function harness({ patches = [], devices = [], decisions = [], can = () => true, query } = {}) {
  const stores = new Map(), asked = [];
  let current;
  const component = (type, props) => {
    const parent = current, id = type.name + (props.patch?.id || props.p?.id || '');
    if (!stores.has(id)) stores.set(id, []);
    current = { state: stores.get(id), cursor: 0 };
    try { return type(props); } finally { current = parent; }
  };
  const sandbox = {
    React: { createElement(type, props, ...children) { return typeof type === 'function' ? component(type, { ...props, children }) : { type, props: props || {}, children }; }, Fragment: 'Fragment' },
    useState(initial) { const c = current, i = c.cursor++; if (!(i in c.state)) c.state[i] = typeof initial === 'function' ? initial() : initial; return [c.state[i], (v) => { c.state[i] = typeof v === 'function' ? v(c.state[i]) : v; }]; },
    useAuth: () => ({ can }), useToast: () => ({}),
    useQuery: ([key, id]) => { if (key === 'catalog') return { data: { patches } }; asked.push(id); return query || { data: { devices, decisions } }; },
    useMemo: (fn) => fn(), useEffect() {}, useRef: (value) => ({ current: value }),
    localStorage: { getItem: () => null, setItem() {} },
    t: (key, values) => key + (values ? JSON.stringify(values) : ''), tn: (key, n) => key + '=' + n, tEnum: (key, value) => key + '.' + value,
    cx: (...args) => args.filter(Boolean).join(' '), Date, api: {},
    window: { osFamily: () => 'Windows' },
    ...Object.fromEntries(['Card', 'Button', 'Icon', 'Input', 'Select', 'Skeleton', 'EmptyState', 'OsIcon', 'Modal', 'Drawer', 'Tabs'].map((name) => [name, name])),
  };
  vm.createContext(sandbox);
  vm.runInContext('{' + fleetTree + '}', sandbox);
  vm.runInContext(code, sandbox);
  let tree;
  const find = (node, predicate, results = []) => { if (!node || typeof node !== 'object') return results; if (predicate(node)) results.push(node); (node.children || []).flat(Infinity).forEach((child) => find(child, predicate, results)); return results; };
  const text = (node) => (typeof node === 'string' || typeof node === 'number' ? String(node) : (node?.children || []).flat(Infinity).map(text).join(' ')).replace(/\s+/g, ' ').trim();
  // Twice: a new tab, search or view resets the page while rendering.
  const render = () => { component(sandbox.CatalogTab, {}); tree = component(sandbox.CatalogTab, {}); };
  const panel = () => find(tree, (n) => n.type === 'Drawer')[0];
  const tabs = () => find(panel(), (n) => n.type === 'Tabs')[0];
  render();
  return {
    asked, text, panel, summary: (p) => sandbox.approvalSummary(p),
    toggles: (id) => find(tree, (n) => n.type === 'button' && n.props['data-approval-details'] === id),
    open(id) { this.toggles(id)[0].props.onClick(); render(); },
    close() { panel().props.onClose(); render(); },
    counts: () => tabs().props.tabs.map((tab) => tab.value + ' ' + tab.count).join(', '),
    tab: () => tabs().props.value,
    choose(value) { tabs().props.onChange(value); render(); },
    // Each line of the list: a client, site or department, or a device.
    lines: () => find(panel(), (n) => n.type === 'tr' && (n.props['data-fleet-group'] || n.props['data-agent-id'])).map(text),
    fold(label) { find(panel(), (n) => n.type === 'button' && 'aria-expanded' in n.props && text(n).includes(label))[0].props.onClick({ stopPropagation() {} }); render(); },
    view(mode) { find(panel(), (n) => n.type === 'button' && text(n) === 'fleetTree.' + mode)[0].props.onClick(); render(); },
    next() { find(panel(), (n) => n.type === 'Button' && n.props.title === 'rep.nextPage')[0].props.onClick(); render(); },
    search(value) { find(panel(), (n) => n.type === 'Input')[0].props.onChange({ target: { value } }); render(); },
  };
}

test('the summary says what the badge does not', () => {
  const { summary } = harness();
  const none = { count: 0 };
  const row = (approval, extra = {}) => ({ approval, fleet_decision: '', approved_for: none, declined_for: none, without_decision_count: 0, ...extra });
  assert.equal(summary(row('pending', { pending_count: 4 })), 'patches.approval.undecided=4');
  assert.equal(summary(row('partial', { pending_count: 96, declined_count: 8, approved_count: 3 })), 'patches.approval.undecided=96 · patches.approval.declined=8');
  assert.equal(summary(row('partial', { declined_count: 1, installed_count: 3 })), 'patches.approval.declined=1');

  assert.equal(summary(row('approved', { fleet_decision: 'approve' })), 'patches.decide.fleet');
  assert.equal(summary(row('approved', { fleet_decision: 'approve', declined_for: one('PC-9') })), 'patches.approval.fleetExcept');
  assert.equal(summary(row('approved', { approved_for: one('Acme') })), 'patches.approval.only{"name":"Acme"}');
  assert.equal(summary(row('approved', { approved_for: { count: 3 } })), 'patches.approval.places=3');
  assert.equal(summary(row('approved', { approved_for: one('Acme'), fleet_decision: 'decline' })), 'patches.approval.only{"name":"Acme"}');
  assert.equal(summary(row('declined', { declined_for: one('Finance') })), 'patches.approval.only{"name":"Finance"}');
  assert.equal(summary(row('declined', { fleet_decision: 'decline' })), 'patches.decide.fleet');

  // Devices a policy approved are outside the decision, so it is not "only".
  assert.equal(summary(row('approved', { approved_for: one('Acme'), without_decision_count: 2 })), 'patches.approval.details');
  assert.equal(summary(row('approved', { without_decision_count: 5 })), 'patches.approval.automatic');
  // Installed everywhere before it was declined.
  assert.equal(summary(row('approved', { fleet_decision: 'decline' })), 'patches.approval.details');
  // A server from before these fields.
  assert.equal(summary({ approval: 'approved', approved_count: 2 }), 'patches.approval.details');
});

test('a row opens a panel with the devices on each side, and asks for them only then', () => {
  const ui = harness({
    patches: [{ id: 'p1', title: 'Update', approval: 'partial', pending_count: 2, declined_count: 1, installed_count: 1, failed_count: 1 }, { id: 'p2', title: 'Other', approval: 'pending', pending_count: 1 }],
    devices: [device(1, 'installed'), device(2, 'missing'), device(3, 'missing', globex), device(4, 'excluded', { group_id: 'g1', group: 'Finance' }), device(5, 'failed'), device(6, 'missing', { client_id: '', client: '', site_id: '', site: '' })],
    decisions: [{ scope_type: '', scope_id: '', name: '', where: '', decision: 'decline' }, { scope_type: 'site', scope_id: 's1', name: 'Main', where: 'Acme', decision: 'approve' }],
  });
  assert.deepEqual(ui.asked, []);
  assert.equal(ui.panel(), undefined);
  assert.equal(ui.toggles('p1')[0].props['aria-haspopup'], 'dialog');
  assert.match(ui.toggles('p1')[0].props['aria-label'], /undecided=2.*declined=1.*detailsFor\{"name":"Update"\}/);
  ui.open('p1');
  assert.deepEqual([...new Set(ui.asked)], ['p1']);
  assert.match(ui.text(ui.panel()), /Update.*patches\.col\.devices : patch\.status\.missing 2 · patch\.status\.failed 1/);
  assert.equal(ui.counts(), 'undecided 3, declined 1, approved 2, decisions 2');
  // It opens on the devices without a decision, by client and site.
  assert.equal(ui.tab(), 'undecided');
  assert.deepEqual(ui.lines(), ['devices.col.client Acme devices.agentCount=1', 'devices.col.site Main devices.agentCount=1', 'PC-2',
    'devices.col.client Globex devices.agentCount=1', 'devices.col.site Lisbon devices.agentCount=1', 'PC-3',
    'devices.col.client fleetTree.noClient devices.agentCount=1', 'devices.col.site fleetTree.noSite devices.agentCount=1', 'PC-6']);
  ui.fold('Acme');
  assert.deepEqual(ui.lines().slice(0, 2), ['devices.col.client Acme devices.agentCount=1', 'devices.col.client Globex devices.agentCount=1']);

  ui.choose('declined');
  assert.deepEqual(ui.lines(), ['devices.col.client Acme devices.agentCount=1', 'devices.col.site Main devices.agentCount=1', 'devices.col.department Finance devices.agentCount=1', 'PC-4'],
    'a client closed on one tab stays open on another');
  ui.choose('approved');
  assert.deepEqual(ui.lines().slice(2), ['PC-1 patch.status.installed', 'PC-5 patch.status.failed']);
  ui.view('flat');
  assert.deepEqual(ui.lines(), ['PC-1 Acme Main — patch.status.installed', 'PC-5 Acme Main — patch.status.failed']);
  ui.choose('decisions');
  assert.match(ui.text(ui.panel()), /patches\.approval\.later patch\.approval\.declined patches\.decide\.fleet patch\.approval\.approved Main sup\.scope\.site · Acme/);
  ui.close();
  assert.equal(ui.panel(), undefined);
});

test('two thousand devices open with the clients closed, a page at a time, and can be searched', () => {
  const devices = Array.from({ length: 1999 }, (_, i) => device(i, 'missing')).concat(device(9000, 'missing', globex));
  const ui = harness({ patches: [{ id: 'p1', title: 'Update', approval: 'pending', pending_count: 2000 }], devices });
  ui.open('p1');
  assert.deepEqual(ui.lines(), ['devices.col.client Acme devices.agentCount=1999', 'devices.col.client Globex devices.agentCount=1']);
  ui.fold('Acme');
  assert.equal(ui.lines().filter((line) => line.startsWith('PC-')).length, 100);
  assert.match(ui.text(ui.panel()), /rep\.showing\{"range":"1–100","total":1999\}/);
  ui.next();
  assert.match(ui.text(ui.panel()), /rep\.showing\{"range":"101–200","total":1999\}/);
  ui.search('lisbon');
  assert.deepEqual(ui.lines(), ['devices.col.client Globex devices.agentCount=1', 'devices.col.site Lisbon devices.agentCount=1', 'PC-9000']);
  ui.search('nobody');
  assert.match(ui.text(ui.panel()), /ui\.noMatches/);
  ui.search('');
  assert.equal(ui.lines()[0], 'devices.col.client Acme devices.agentCount=1999');
});

test('one client is not closed, however many devices it has', () => {
  const ui = harness({ patches: [{ id: 'p1', title: 'Update', approval: 'pending', pending_count: 60 }], devices: Array.from({ length: 60 }, (_, i) => device(i, 'missing')) });
  ui.open('p1');
  assert.equal(ui.lines().filter((line) => line.startsWith('PC-')).length, 60);
});

test('recorded decisions are listed a page at a time and can be searched; an automatic approval says so', () => {
  const decisions = Array.from({ length: 130 }, (_, i) => ({ scope_type: 'agent', scope_id: 'd' + i, name: 'PC-' + i, where: i === 7 ? 'Globex · Lisbon' : 'Acme · Main', decision: 'decline' }));
  const ui = harness({ patches: [{ id: 'p1', title: 'Update', approval: 'declined', declined_count: 9 }], devices: [], decisions });
  ui.open('p1');
  assert.equal(ui.tab(), 'decisions', 'no device has the patch now');
  assert.equal(ui.text(ui.panel()).match(/sup\.scope\.agent/g).length, 100);
  ui.next();
  assert.equal(ui.text(ui.panel()).match(/sup\.scope\.agent/g).length, 30);
  ui.search('lisbon');
  assert.match(ui.text(ui.panel()), /PC-7 sup\.scope\.agent · Globex · Lisbon/);
  assert.equal(ui.text(ui.panel()).match(/sup\.scope\.agent/g).length, 1);

  const auto = harness({ patches: [{ id: 'p1', title: 'Update', approval: 'approved', approved_count: 1 }], devices: [device(1, 'approved')] });
  auto.open('p1');
  assert.equal(auto.tab(), 'approved');
  auto.choose('decisions');
  assert.match(auto.text(auto.panel()), /patches\.approval\.automaticInfo/);
});

test('someone who can only view patches opens the details, and an error is shown', () => {
  const options = { patches: [{ id: 'p1', title: 'Update', approval: 'approved', approved_count: 1 }], can: (p) => p === 'patches.view' };
  const ui = harness({ ...options, devices: [device(1, 'approved')] });
  ui.open('p1');
  assert.ok(ui.lines().some((line) => line.startsWith('PC-1')));
  const failing = harness({ ...options, query: { error: new Error('no answer') } });
  failing.open('p1');
  assert.match(failing.text(failing.panel()), /no answer/);
});
