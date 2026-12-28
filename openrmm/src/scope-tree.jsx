/* The organization as a tree to choose from: Client > Site > Department >
   device. Every screen that asks where something applies uses it, so two sites
   of the same name are told apart by the client they are under. A place is a key,
   "type:id" as the API names a scope; "global:" is every device. */
const SCOPE_BRANCH_ROWS = 100; // rows under one branch before "Show more"
const SCOPE_ICONS = { global: 'grid', client: 'building', site: 'pin', group: 'building', agent: 'devices' };
const EVERY_DEVICE = 'global:';

const scopeKey = (type, id) => type + ':' + (id || '');
const scopeOf = (key) => { const i = key.indexOf(':'); return { scope_type: key.slice(0, i), scope_id: key.slice(i + 1) }; };

// scopeIndex links each client, site, department and device to its parent. A
// device without a site, or whose site this user cannot see, goes in a branch of
// its own; a user who cannot see clients gets the devices alone.
function scopeIndex({ clients = [], sites = [], groups = [], devices = [] }) {
  const nodes = new Map(), roots = [];
  const put = (type, id, name, parent, data) => {
    const node = { key: scopeKey(type, id), type, id, name: name || id, data, parent: nodes.get(parent) || null, children: [], devices: 0 };
    nodes.set(node.key, node);
    (node.parent ? node.parent.children : roots).push(node);
    return node;
  };
  clients.forEach((c) => put('client', c.id, c.name, '', c));
  sites.forEach((s) => put('site', s.id, s.name, scopeKey('client', s.client_id), s));
  groups.forEach((g) => put('group', g.id, g.name, scopeKey('site', g.site_id), g));
  devices.forEach((d) => {
    const department = scopeKey('group', d.group_id);
    const node = put('agent', d.id, d.hostname, nodes.has(department) ? department : scopeKey('site', d.site_id), d);
    for (let up = node.parent; up; up = up.parent) up.devices++;
  });
  // Departments come before the devices that have none.
  const sort = (list) => list.sort((a, b) => (a.type === 'agent') - (b.type === 'agent')
    || a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true }));
  nodes.forEach((node) => sort(node.children));
  const places = sort(roots.filter((n) => n.type !== 'agent')), rest = sort(roots.filter((n) => n.type === 'agent'));
  if (!places.length || !rest.length) return { nodes, roots: places.length ? places : rest, devices: devices.length };
  const apart = { key: 'none:', type: '', id: '', name: t('fleetTree.noSite'), parent: null, children: rest, devices: rest.length };
  rest.forEach((node) => { node.parent = apart; });
  return { nodes, roots: [...places, apart], devices: devices.length };
}

// useScopeOrg loads what the tree shows. devMap is the screen's own device map,
// when it has one, so the devices are not fetched twice.
function useScopeOrg(devMap) {
  const { can } = useAuth();
  const org = can('clients.view');
  const clientsQ = useQuery(['scope-clients'], () => (org ? api.listClients() : Promise.resolve({ clients: [] })), { invalidateOn: ['org'] });
  const sitesQ = useQuery(['scope-sites'], () => (org ? api.listSites() : Promise.resolve({ sites: [] })), { invalidateOn: ['org'] });
  const groupsQ = useQuery(['scope-groups'], () => (org ? api.listGroups() : Promise.resolve({ groups: [] })), { invalidateOn: ['groups', 'org'] });
  const devicesQ = useQuery(['scope-devices'], () => (!devMap && can('devices.view') ? api.listDevices() : Promise.resolve({ devices: [] })), { invalidateOn: ['devices'] });
  const devices = devMap || devicesQ.data?.devices;
  const index = useMemo(() => scopeIndex({ clients: clientsQ.data?.clients, sites: sitesQ.data?.sites, groups: groupsQ.data?.groups, devices: Array.isArray(devices) ? devices : Object.values(devices || {}) }),
    [clientsQ.data, sitesQ.data, groupsQ.data, devices]);
  const all = [clientsQ, sitesQ, groupsQ, devicesQ];
  return { index, loading: all.some((q) => q.loading), error: all.find((q) => q.error)?.error || null };
}

const scopeAbove = (node) => { const up = []; for (let p = node?.parent; p; p = p.parent) up.unshift(p); return up; };

// scopeNames is the name of a place after the names of what it is in. A device
// picks its own hostname, so one in no site says that first: a "▸" in its name
// never reads as its client and site. "…" is a site this user cannot see, or
// one that has not loaded.
function scopeNames(index, key, fallback) {
  if (key === EVERY_DEVICE) return [t('pol.globalName')];
  const node = index.nodes.get(key);
  if (!node) return [fallback || scopeOf(key).scope_id];
  return [...scopeAbove(node).map((p) => (p.type || !node.data.site_id ? p.name : '…')), node.name];
}

// scopePath is the same in one text: "Acme ▸ Main ▸ Finance".
const scopePath = (index, key, fallback) => scopeNames(index, key, fallback).join(' ▸ ');

// ScopePlace writes a place in a list, its client and site first.
function ScopePlace({ org, type, id, name }) {
  const names = scopeNames(org.index, scopeKey(type, id), name), own = names.pop();
  return <span className="min-w-0 [overflow-wrap:anywhere]">{names.length > 0 && <span className="text-muted">{names.join(' ▸ ')} ▸ </span>}<span className="text-ink">{own}</span></span>;
}

// ScopeName is ScopePlace for a screen that has not loaded the organization.
const NO_DEVICES = [];
function ScopeName(props) {
  return <ScopePlace org={useScopeOrg(NO_DEVICES)} {...props} />;
}

function ScopeRow({ node, depth, box, name, checked, mixed, disabled, hint, count, open, onOpen, onPick }) {
  const text = <>{node.data?.os ? <OsIcon os={node.data.os} size={13} className="text-muted shrink-0" /> : <Icon name={SCOPE_ICONS[node.type] || 'devices'} size={13} className="text-muted shrink-0" />}
    <span className={cx('text-[12.5px] truncate', disabled ? 'text-faint' : 'text-ink')} title={node.name}>{node.name}</span>
    {hint && <span className="text-[10.5px] text-faint whitespace-nowrap">· {hint}</span>}
    {count > 0 && <span className="ms-auto ps-2 text-[10.5px] text-faint tabular whitespace-nowrap">{tn('bulk.devices', count)}</span>}</>;
  const arrow = <Icon name={open ? 'chevdown' : 'chevright'} size={14} />;
  const line = 'flex flex-1 min-w-0 items-center gap-1.5 py-1 text-left';
  return (
    <div data-scope={node.key} className={cx('flex items-center gap-1.5 pe-2 hover:bg-elevated rounded-sm', `tree-depth-${depth}`)}>
      {/* A branch that cannot be chosen here opens from anywhere on its line. */}
      {!box ? <button type="button" aria-expanded={!!open} onClick={onOpen} className={line}><span className="w-4 text-faint">{arrow}</span>{text}</button> : <>
        {onOpen ? <button type="button" aria-expanded={!!open} aria-label={node.name} onClick={onOpen} className="w-4 text-faint hover:text-ink">{arrow}</button> : <span className="w-4 shrink-0" />}
        <label className={cx(line, disabled ? 'cursor-default' : 'cursor-pointer')}>
          <input type={box} name={name} checked={checked} disabled={disabled} onChange={onPick} ref={(el) => { if (el) el.indeterminate = !!mixed && !checked; }}
            className="h-3.5 w-3.5 shrink-0 accent-brand disabled:opacity-50" />{text}
        </label>
      </>}
    </div>
  );
}

/* ScopeTree chooses places. selected is a list of keys and onChange gets the new
   one. What is in a chosen place shows chosen too and cannot be changed by
   itself, as in a user's access scope.
     pickable  which nodes can be chosen; the others only open (default: all)
     everyone  adds "every device" at the top, with this name
     single    one place at a time
     cascade   chooses devices: a client, site or department stands for the
               devices shown under it now
     taken     places already in use, shown chosen and locked; with takenCovers,
               what is inside them too
     height    how tall the list gets before it scrolls.
   It takes the width it is given: a long name never widens the form it is in. */
function ScopeTree({ org, label, selected, onChange, pickable = () => true, everyone, single, cascade, taken = [], takenCovers, disabled, className, height = 'max-h-72' }) {
  const { index } = org;
  const [q, setQ] = useState('');
  const [only, setOnly] = useState(false);     // show just what is chosen
  const [opened, setOpened] = useState({});    // filter -> { key: open or closed by hand }
  const [more, setMore] = useState({});        // branch -> rows shown
  const [name] = useState(() => 'scope-' + Math.random().toString(36).slice(2));
  const [first] = useState(selected);          // what the tree opens on
  const on = new Set(selected), used = new Set(taken);
  const needle = q.trim().toLowerCase();
  const matches = (node) => (node.type === 'agent' && window.deviceNames ? window.deviceNames(node.data) : [node.name]).some((n) => String(n || '').toLowerCase().includes(needle));
  const filtering = !!needle || only;
  // A filter keeps what matches and the branches it is in, already open.
  const shown = new Set(), holds = new Set();
  if (filtering) {
    index.nodes.forEach((node) => {
      if ((needle && !matches(node)) || (only && !on.has(node.key))) return;
      shown.add(node.key);
      scopeAbove(node).forEach((up) => { shown.add(up.key); holds.add(up.key); });
    });
  }
  const startsOpen = useMemo(() => {
    const keys = new Set(first.flatMap((key) => scopeAbove(index.nodes.get(key)).map((up) => up.key)));
    // A branch that is the only one opens by itself.
    for (let list = index.roots; list.length === 1 && list[0].children.length; list = list[0].children) keys.add(list[0].key);
    return keys;
  }, [index]);
  const view = (only ? 'only' : '') + '\n' + needle;
  const isOpen = (key) => opened[view]?.[key] ?? (filtering ? holds : startsOpen).has(key);
  const setOpen = (key) => setOpened({ ...opened, [view]: { ...opened[view], [key]: !isOpen(key) } });
  // Inside a branch that matches the search by its own name, everything shows.
  const inside = (node, whole) => whole || (!!needle && !only && !!node.type && matches(node));
  const listed = (list, whole) => (filtering && !whole ? list.filter((n) => shown.has(n.key)) : list);
  const leaves = (list, whole) => listed(list, whole).flatMap((n) => (n.type === 'agent' ? (pickable(n) && !used.has(n.key) ? [n.key] : []) : leaves(n.children, inside(n, whole))));
  const chosenIn = new Set(single ? [] : selected.flatMap((key) => scopeAbove(index.nodes.get(key)).map((up) => up.key)));

  const pick = (node, devices) => {
    if (single) return onChange([node.key]);
    if (devices) {
      const set = new Set(devices);
      return onChange(devices.every((key) => on.has(key)) ? selected.filter((key) => !set.has(key)) : [...new Set([...selected, ...devices])]);
    }
    if (on.has(node.key)) return onChange(selected.filter((key) => key !== node.key));
    // What is in the place just chosen no longer has to be chosen by itself.
    const within = (key) => node.key === EVERY_DEVICE || scopeAbove(index.nodes.get(key)).some((up) => up.key === node.key);
    return onChange([...selected.filter((key) => !within(key)), node.key]);
  };
  const row = (node, depth, covered, devices, extra) => {
    const locked = covered || used.has(node.key);
    const checked = locked || (devices ? devices.length > 0 && devices.every((key) => on.has(key)) : on.has(node.key));
    const box = single ? 'radio' : 'checkbox';
    return <ScopeRow node={node} depth={depth} name={single ? name : undefined} box={(devices || (node.type && pickable(node))) && box}
      checked={checked} mixed={devices ? devices.some((key) => on.has(key)) : chosenIn.has(node.key)} disabled={disabled || locked || devices?.length === 0} onPick={() => pick(node, devices)} {...extra} />;
  };
  const branch = (list, depth, covered, whole, parent) => {
    const rows = listed(list, whole), limit = more[parent] || SCOPE_BRANCH_ROWS;
    const departments = list.some((n) => n.type === 'group');
    return <>
      {rows.slice(0, limit).map((node) => {
        if (node.type === 'agent') return <React.Fragment key={node.key}>{row(node, depth, covered, null, { hint: [node.data.status && statusLabel(node.data.status), departments && t('scope.noDepartment')].filter(Boolean).join(' · ') })}</React.Fragment>;
        const all = inside(node, whole), open = isOpen(node.key), under = covered || covers(node.key);
        const empty = !node.children.length;
        return <div key={node.key}>
          {row(node, depth, covered, cascade ? leaves(node.children, all) : null, { hint: node.type === 'group' && t('org.department'), count: node.devices, open, onOpen: empty && node.type && pickable(node) && !cascade ? undefined : () => setOpen(node.key) })}
          {open && (empty ? <div className={cx('text-[11px] text-faint py-1', `tree-empty-depth-${Math.min(depth + 1, 2)}`)}>{t(node.type === 'client' ? 'scope.noSites' : 'scope.nothingUnder')}</div>
            : <div role="group" aria-label={node.name}>{branch(node.children, depth + 1, under, all, node.key)}</div>)}
        </div>;
      })}
      {rows.length > limit && <button type="button" onClick={() => setMore({ ...more, [parent]: limit + SCOPE_BRANCH_ROWS })} className={cx('py-1 text-[11.5px] text-brandhi hover:underline', `tree-empty-depth-${Math.min(Math.max(depth, 1), 2)}`)}>{t('inv.showMore', { n: Math.min(SCOPE_BRANCH_ROWS, rows.length - limit) })}</button>}
    </>;
  };
  // With one choice, the places inside it stay free: they are other choices.
  const covers = (key) => (!single && on.has(key)) || (!!takenCovers && used.has(key));
  // A chosen place that is gone, or that this user cannot see, can still be
  // taken out.
  const unknown = single || org.loading ? [] : selected.filter((key) => key !== EVERY_DEVICE && !index.nodes.has(key));
  const every = everyone && !needle && !only ? { key: EVERY_DEVICE, type: 'global', name: everyone } : null;
  const total = listed(index.roots, false).length + unknown.length;
  return (
    <div role={single ? 'radiogroup' : 'group'} aria-label={label} data-scope-tree="" className={cx('contain-inline-size rounded-xl border border-line overflow-hidden', className)}>
      <div className="flex items-center gap-2 p-2 border-b border-line">
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('scope.search')} aria-label={t('scope.search')} className="text-[12px] h-8" />
        {!single && <button type="button" aria-pressed={only} disabled={!only && !selected.length} onClick={() => setOnly(!only)}
          className={cx('h-8 shrink-0 rounded-lg border px-2.5 text-[11.5px] whitespace-nowrap tabular', only ? 'border-brand bg-brandsoft text-ink' : 'border-line2 text-muted enabled:hover:text-ink')}>{t('scope.selected', { n: selected.length })}</button>}
      </div>
      {org.error && total > 0 && <div role="alert" className="px-3 py-1.5 border-b border-line text-[11.5px] text-warn">{t('scope.partial', { error: org.error.message })}</div>}
      <div className={cx('overflow-y-auto scroll-area p-1', height)}>
        {org.loading && !total ? <div className="p-3 text-center text-faint text-[12px]">{t('common.loading')}</div>
          : org.error && !total ? <div role="alert" className="p-3 text-center text-bad text-[12px]">{org.error.message}</div> : <>
            {every && row(every, 0, false, cascade ? leaves(index.roots, false) : null, { count: index.devices })}
            {branch(index.roots, 0, covers(EVERY_DEVICE), false, '')}
            {unknown.map((key) => { const s = scopeOf(key); return <React.Fragment key={key}>{row({ key, type: s.scope_type, name: t('sup.scope.' + s.scope_type) + ' ' + s.scope_id }, 0, false, null)}</React.Fragment>; })}
            {!total && <div className="p-3 text-center text-faint text-[12px]">{filtering ? (needle ? t('scope.noResults', { q: q.trim() }) : t('ui.noMatches')) : t('scope.noCompanies')}</div>}
          </>}
      </div>
    </div>
  );
}

/* ScopeAdder adds places to a list: a button that opens the tree, with what
   applies the choice under it. onAdd gets one scope at a time; a place that
   could not be added stays chosen, so it can be tried again; onDone runs once
   when any was added. */
function ScopeAdder({ label, action, icon = 'plus', onAdd, onDone, children, ...tree }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [keys, setKeys] = useState([]);
  const [busy, setBusy] = useState(false);
  const close = () => { setOpen(false); setKeys([]); };
  const add = async () => {
    setBusy(true);
    const left = [];
    for (const key of keys) {
      try { await onAdd(scopeOf(key)); } catch (e) { left.push(key); toast.error(scopePath(tree.org.index, key), e.message); }
    }
    setBusy(false); setKeys(left);
    if (left.length < keys.length) onDone?.();
    if (!left.length) setOpen(false);
  };
  if (!open) return <Button variant="secondary" icon="plus" onClick={() => setOpen(true)}>{label}</Button>;
  return (
    <div className="space-y-2.5">
      <ScopeTree {...tree} label={label} selected={keys} onChange={setKeys} disabled={busy} />
      <div className="flex flex-wrap items-center gap-2">
        {children}
        <div className="ms-auto flex gap-2">
          <Button variant="ghost" onClick={close} disabled={busy}>{t('action.cancel')}</Button>
          <Button variant="primary" icon={icon} loading={busy} disabled={!keys.length || busy} onClick={add}>{action}{keys.length > 1 ? ` (${keys.length})` : ''}</Button>
        </div>
      </div>
    </div>
  );
}

Object.assign(window, { useScopeOrg, scopeIndex, scopeKey, scopeOf, scopePath, ScopePlace, ScopeName, ScopeTree, ScopeAdder });
