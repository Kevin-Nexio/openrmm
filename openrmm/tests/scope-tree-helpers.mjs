import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

const source = transformSync(await readFile(new URL('../src/scope-tree.jsx', import.meta.url), 'utf8'), { loader: 'jsx' }).code;
const say = (key, vars) => (vars ? key + ' ' + JSON.stringify(vars) : key);

// A renderer just big enough for the console's components: every component keeps
// its own state by its place in the tree, so one can appear and go away.
export function mount(name, props, globals = {}) {
  const slots = new Map(); let hooks, cursor;
  const slot = (make) => { const at = cursor++; if (!(at in hooks)) hooks[at] = make(); return at; };
  const React = { Fragment: 'Fragment', createElement: (type, p, ...children) => ({ type, props: { ...p, children }, children }) };
  const sandbox = {
    React,
    useState: (initial) => { const own = hooks, at = slot(() => (typeof initial === 'function' ? initial() : initial)); return [own[at], (v) => { own[at] = typeof v === 'function' ? v(own[at]) : v; }]; },
    useRef: (initial) => hooks[slot(() => ({ current: initial }))],
    useMemo: (fn, deps) => { const own = hooks, at = slot(() => ({})); if (!own[at].deps || deps.some((d, i) => !Object.is(d, own[at].deps[i]))) own[at] = { deps, value: fn() }; return own[at].value; },
    useEffect() {}, t: say, tn: (key, n) => key + '=' + n, statusLabel: (s) => s, cx: (...v) => v.filter(Boolean).join(' '),
    useAuth: () => ({ can: () => true }), useToast: () => ({ success() {}, error() {}, info() {} }),
    Icon: 'Icon', OsIcon: 'OsIcon', Input: 'Input', Button: 'Button', ...globals,
  };
  sandbox.window = globals.window || {};
  vm.createContext(sandbox); vm.runInContext('{' + source + '\n}', sandbox);
  Object.assign(sandbox, sandbox.window);
  const resolve = (node, path) => {
    if (Array.isArray(node)) return node.map((n, i) => resolve(n, path + '/' + (n?.props?.key ?? i)));
    if (!node || typeof node !== 'object') return node;
    if (typeof node.type === 'function') {
      const at = path + '<' + node.type.name; if (!slots.has(at)) slots.set(at, []);
      seen.add(at); hooks = slots.get(at); cursor = 0;
      return resolve(node.type(node.props), at);
    }
    return { ...node, children: resolve(node.children, path + '/' + (node.type || '')) };
  };
  let tree, seen;
  const render = () => {
    seen = new Set(); tree = resolve(React.createElement(typeof name === 'string' ? sandbox[name] : name, typeof props === 'function' ? props() : props), '');
    for (const at of slots.keys()) if (!seen.has(at)) slots.delete(at);
    return tree;
  };
  const walk = (pred, node, out) => {
    if (Array.isArray(node)) node.forEach((n) => walk(pred, n, out));
    else if (node && typeof node === 'object') { if (pred(node)) out.push(node); walk(pred, node.children, out); }
    return out;
  };
  const find = (pred, ...from) => walk(pred, from.length ? from[0] : tree, []);
  const text = (node) => (Array.isArray(node) ? node.map(text).join('') : node && typeof node === 'object' ? text(node.children) : typeof node === 'string' || typeof node === 'number' ? String(node) : '');
  render();
  return { render, find, text, sandbox };
}

// What a screen's own test needs from the tree: the keys, the paths and the
// names, with the tree itself left as an element whose props can be read.
export function scopeGlobals({ clients = [], sites = [], groups = [], devices = [] } = {}) {
  const sandbox = { window: {}, t: say, tn: (key, n) => key + '=' + n };
  vm.createContext(sandbox); vm.runInContext('{' + source + '\n}', sandbox);
  const { scopeIndex, scopeKey, scopeOf, scopePath } = sandbox.window;
  const org = { index: scopeIndex({ clients, sites, groups, devices }), loading: false, error: null };
  const ScopePlace = ({ org: from, type, id, name }) => ({ type: 'ScopePlace', props: {}, children: [scopePath(from.index, scopeKey(type, id), name)] });
  return { scopeIndex, scopeKey, scopeOf, scopePath, useScopeOrg: () => org, ScopePlace, ScopeName: ({ type, id, name }) => ScopePlace({ org, type, id, name }), ScopeTree: 'ScopeTree', ScopeAdder: 'ScopeAdder' };
}
