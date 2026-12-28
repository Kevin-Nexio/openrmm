import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

const source = await readFile(new URL('../src/notification-routing.jsx', import.meta.url), 'utf8');
const screens = await readFile(new URL('../src/screens-rmm2.jsx', import.meta.url), 'utf8');
const users = [{ id: 'a', username: 'Alice', email: 'alice@example.test' }, { id: 'b', username: 'Bob', email: 'bob@example.test' }];
const initial = () => ({ local: { version: 0, mode: 'inherit', user_ids: [], recipients: [], unavailable_count: 0 }, effective: { mode: 'selected', source_name: 'Client A', recipients: [users[0]], unavailable_count: 1 } });
function harness({ canManage = true, canAlerts = true, initialGetError, optionUsers = users } = {}) {
  const states = [], effects = [], calls = [];
  const timers = new Map();
  let nextTimer = 1;
  let cursor = 0, tree, server = initial(), getError = initialGetError, updateError, optionsError, pendingEffects = [];
  const sandbox = {
    React: { createElement: (type, props, ...children) => ({ type, props: props || {}, children }) },
    setTimeout(fn, ms) { const id = nextTimer++; timers.set(id, { fn, ms }); return id; },
    clearTimeout(id) { timers.delete(id); },
    useState(initial) { const i = cursor++; if (!(i in states)) states[i] = typeof initial === 'function' ? initial() : initial; return [states[i], (v) => { states[i] = typeof v === 'function' ? v(states[i]) : v; }]; },
    useRef(initial) { const i = cursor++; if (!(i in states)) states[i] = { current: initial }; return states[i]; },
    useEffect(fn, deps) { const i = cursor++; const old = effects[i]; if (!old || JSON.stringify(old.deps) !== JSON.stringify(deps)) { old?.cleanup?.(); effects[i] = { deps }; pendingEffects.push(() => { effects[i].cleanup = fn(); }); } },
    useAuth: () => ({ can: (perm) => (perm === 'clients.manage' ? canManage : perm === 'alerts.manage' ? canAlerts : false) }),
    t: (key, args) => key + (args ? JSON.stringify(args) : ''), formatList: (a) => a.join(', '), window: { dataBus: { emit() {} } },
    api: {
      async getNotificationRouting(...args) { calls.push(['get', ...args]); if (getError) throw getError; return structuredClone(server); },
      async notificationRouteRecipients(...args) { calls.push(['options', ...args]); if (optionsError) throw optionsError; return { recipients: optionUsers.filter((u) => u.username.toLowerCase().includes(args[2].toLowerCase())), has_more: false }; },
      async updateNotificationRouting(...args) { calls.push(['put', ...JSON.parse(JSON.stringify(args))]); if (updateError) throw updateError; const body = args[2]; server.local = { ...server.local, ...body, version: server.local.version + 1, recipients: users.filter((u) => body.user_ids.includes(u.id)) }; return structuredClone(server); },
    },
    ...Object.fromEntries(['Button', 'Skeleton', 'Field', 'Select', 'Input'].map((s) => [s, s])),
  };
  vm.createContext(sandbox); vm.runInContext(transformSync(source, { loader: 'jsx' }).code, sandbox);
  const walk = (n, fn) => !n || typeof n !== 'object' ? [] : [...(fn(n) ? [n] : []), ...(n.children || []).flat(Infinity).flatMap((c) => walk(c, fn))];
  const render = () => { cursor = 0; tree = sandbox.NotificationRoutingPanel({ scopeType: 'site', scopeId: 'site-a' }); const next = pendingEffects; pendingEffects = []; next.forEach((fn) => fn()); };
  const runTimers = () => { const pending = [...timers.entries()]; timers.clear(); for (const [, t] of pending) t.fn(); };
  const flush = async ({ fireTimers = true } = {}) => {
    for (let i = 0; i < 4; i++) {
      if (fireTimers && timers.size) runTimers();
      await new Promise((resolve) => setImmediate(resolve));
      render();
    }
  };
  const find = (fn) => walk(tree, fn);
  const button = (text) => find((n) => n.type === 'Button' && n.children.includes(text))[0];
  render();
  return { calls, timers, runTimers, flush, render, find, button, text: () => JSON.stringify(tree),
    mode: (mode) => { find((n) => n.type === 'Select')[0].props.onChange({ target: { value: mode } }); render(); },
    search: (q) => { find((n) => n.type === 'Input')[0].props.onChange({ target: { value: q } }); render(); },
    pick: (i, checked) => { find((n) => n.type === 'input')[i].props.onChange({ target: { checked } }); render(); },
    errors: (update, options, get) => { updateError = update; optionsError = options; getError = get; }, setServer: (data) => { server = data; },
  };
}

test('Client/Site routes select authorized accounts, preserve searched selections and explicitly return to inheritance', async () => {
  const ui = harness(); await ui.flush(); assert.match(ui.text(), /Client A/);
  assert.equal(ui.calls.filter((c) => c[0] === 'options').length, 0, 'inherit mode does not eagerly fetch recipient options');
  ui.mode('selected'); await ui.flush();
  assert.equal(ui.button('action.save').props.disabled, true);
  ui.pick(0, true); ui.search('bob'); await ui.flush(); assert.match(ui.text(), /alice@example.test/);
  ui.pick(1, true);
  await Promise.all([ui.button('action.save').props.onClick(), ui.button('action.save').props.onClick()]); await ui.flush();
  assert.equal(ui.calls.filter((c) => c[0] === 'put').length, 1, 'duplicate submit is guarded synchronously');
  assert.deepEqual(ui.calls.find((c) => c[0] === 'put')[3], { expected_version: 0, mode: 'selected', user_ids: ['a', 'b'] });
  ui.mode('inherit'); await ui.button('action.save').props.onClick(); await ui.flush();
  assert.deepEqual(ui.calls.filter((c) => c[0] === 'put').at(-1)[3], { expected_version: 1, mode: 'inherit', user_ids: [] });
});

test('rapid search input is debounced into a single recipient query', async () => {
  const ui = harness(); await ui.flush();
  ui.mode('selected'); await ui.flush();
  const before = ui.calls.filter((c) => c[0] === 'options').length;
  ui.search('b');
  ui.search('bo');
  ui.search('bob');
  await ui.flush({ fireTimers: false });
  assert.equal(ui.calls.filter((c) => c[0] === 'options').length, before, 'intermediate keystrokes do not fire immediately');
  await ui.flush({ fireTimers: true });
  const after = ui.calls.filter((c) => c[0] === 'options');
  assert.equal(after.length, before + 1, 'debounced keystrokes coalesce into one request');
  assert.equal(after.at(-1)[3], 'bob');
});

test('conflict retains edits until explicit reload and unavailable selections have an explicit save warning', async () => {
  const ui = harness(); const data = initial(); data.local = { version: 4, mode: 'selected', user_ids: ['a'], recipients: [users[0]], unavailable_count: 1 }; ui.setServer(data); await ui.flush();
  // Initial request raced the supplied fixture; explicit reload obtains it.
  ui.button('routing.reload').props.onClick(); await ui.flush(); assert.match(ui.text(), /routing.removeUnavailable/);
  assert.equal(ui.button('action.save').props.disabled, false, 'announced cleanup can save the unchanged valid selection');
  ui.pick(1, true); ui.errors({ status: 409 }); await ui.button('action.save').props.onClick(); await ui.flush();
  assert.match(ui.text(), /routing.conflict/); assert.equal(ui.find((n) => n.type === 'input' && n.props.checked).length, 2);
  assert.equal(ui.button('action.save').props.disabled, true);
  ui.button('routing.reload').props.onClick(); await ui.flush(); assert.equal(ui.find((n) => n.type === 'input' && n.props.checked).length, 1);
});

test('missing permission makes no requests, 403 on load avoids options fetch, and scope denial removes prior labels', async () => {
  const viewer = harness({ canManage: false }); await viewer.flush(); assert.deepEqual(viewer.calls, []);
  const orgOnly = harness({ canManage: true, canAlerts: false }); await orgOnly.flush(); assert.deepEqual(orgOnly.calls, []);
  const deniedOnLoad = harness({ initialGetError: { status: 403 } });
  await deniedOnLoad.flush();
  assert.match(deniedOnLoad.text(), /routing.denied/);
  assert.equal(deniedOnLoad.calls.filter((c) => c[0] === 'options').length, 0, '403 on initial load does not also fetch options');
  const ui = harness(); await ui.flush(); ui.mode('selected'); await ui.flush(); ui.pick(0, true); ui.errors(undefined, { status: 403 }); ui.search('denied'); await ui.flush();
  assert.match(ui.text(), /routing.denied/); assert.doesNotMatch(ui.text(), /alice@example.test|bob@example.test|Client A/); assert.equal(ui.button('action.save'), undefined);
  assert.match(screens, /key=\{'client:' \+ client.id\}/); assert.match(screens, /key=\{'site:' \+ site.id\}/);
});

test('selected accounts outside the editor scope are reported apart from unavailable ones and kept on save', async () => {
  const ui = harness(); const data = initial();
  data.local = { version: 2, mode: 'selected', user_ids: ['a'], recipients: [users[0]], hidden_count: 1, unavailable_count: 0 };
  data.effective = { mode: 'selected', source_name: 'Site A', recipients: [users[0]], hidden_count: 1, unavailable_count: 0 };
  ui.setServer(data); await ui.flush();
  ui.button('routing.reload').props.onClick(); await ui.flush();
  const shows = (s) => ui.find((n) => (n.children || []).flat(Infinity).includes(s)).length > 0;
  assert.ok(shows('routing.hidden{"n":1}'), 'effective recipients outside the scope are counted as still receiving');
  assert.ok(shows('routing.keepHidden{"n":1}'), 'the selection says those accounts stay selected');
  assert.ok(shows('routing.limit{"n":2}'), 'kept accounts count toward the limit');
  assert.doesNotMatch(ui.text(), /routing\.removeUnavailable|routing\.noEffective|routing\.unavailable/);
  assert.equal(ui.button('action.save').props.disabled, true, 'kept accounts alone are not a change');
  ui.pick(0, false);
  assert.ok(shows('routing.limit{"n":1}'));
  assert.equal(ui.button('action.save').props.disabled, false, 'an editor may keep only the accounts outside its view');
  await ui.button('action.save').props.onClick(); await ui.flush();
  assert.deepEqual(ui.calls.filter((c) => c[0] === 'put').at(-1)[3], { expected_version: 2, mode: 'selected', user_ids: [] });
});

test('accounts without a visible address show the username only', async () => {
  const names = [{ id: 'a', username: 'Alice' }, { id: 'b', username: 'Bob' }];
  const ui = harness({ optionUsers: names }); const data = initial();
  data.effective = { mode: 'selected', source_name: 'Client A', recipients: [names[0]], hidden_count: 0, unavailable_count: 0 };
  ui.setServer(data); await ui.flush();
  ui.button('routing.reload').props.onClick(); await ui.flush();
  ui.mode('selected'); await ui.flush();
  assert.match(ui.text(), /Alice/); assert.match(ui.text(), /Bob/);
  assert.doesNotMatch(ui.text(), /undefined|\(\)|@/);
});
