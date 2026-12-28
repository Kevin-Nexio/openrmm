/* Docker snapshots are observations, never container controls. Errors preserve
   the last successful server snapshot, visibly marked stale. */

// An engine was found here, now or before.
function dockerFound(host) { return ['available', 'unavailable'].includes(host.status) || !!host.last_success_at; }

function dockerMetricBytes(value) {
  if (value == null) return t('docker.noSample');
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0; let n = value;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return new Intl.NumberFormat(getLocale(), { maximumFractionDigits: 1 }).format(n) + ' ' + units[i];
}

function dockerMatches(container, query, state, health) {
  const needle = query.trim().toLowerCase();
  return (!needle || [container.name, container.image, container.compose_project, container.compose_service].some((v) => (v || '').toLowerCase().includes(needle)))
    && (!state || container.state === state) && (!health || container.health === health);
}

// Missing observations are not evidence of an empty Docker engine.
function dockerEmptyState(hosts = [], filtered = false) {
  if (filtered) return ['docker.empty', 'docker.emptyHint'];
  if (hosts.every((h) => !h.last_success_at && h.status === 'unknown'))
    return ['docker.awaitingData', 'docker.awaitingDataHint'];
  if (hosts.every((h) => !h.last_success_at && h.status !== 'available'))
    return ['docker.collectionUnavailable', 'docker.collectionUnavailableHint'];
  return ['docker.noContainers', 'docker.noContainersHint'];
}

// Filter changes and overlapping polls must not let an older response replace
// the selected view. Failed HTTP access hides prior data; collection errors are
// normal, authorized 200 responses with last-success metadata from the server.
function useDockerQuery(key, fetcher) {
  const ref = useRef(fetcher); ref.current = fetcher;
  const [state, setState] = useState({ key, loading: true });
  useEffect(() => {
    let closed = false; let serial = 0;
    const load = async () => {
      const current = ++serial;
      try { const data = await ref.current(); if (!closed && current === serial) setState({ key, data, loading: false }); }
      catch (error) { if (!closed && current === serial) setState({ key, error, loading: false }); }
    };
    load(); const timer = setInterval(load, 30000);
    return () => { closed = true; clearInterval(timer); };
  }, [key]);
  return state.key === key ? state : { key, loading: true };
}

function DockerCollection({ host }) {
  return <div className="rounded-lg border border-line px-3 py-2 text-[12px] space-y-1" data-docker-collection={host.status}>
    <div className="flex flex-wrap gap-2 items-center"><strong>{host.description || host.hostname}</strong><span className={host.stale ? 'text-warn' : 'text-ok'}>{t('docker.collection.' + host.status)}</span>{host.stale && host.last_success_at && <span className="text-warn">{t('docker.stale')}</span>}</div>
    {host.error_code && <p className="text-muted">{t('docker.error.' + host.error_code)}</p>}
    <p className="text-faint">{host.last_success_at ? t('docker.lastSuccess', { when: timeAgo(host.last_success_at) }) : t('docker.neverReceived')}{host.last_attempt_at ? ' · ' + t('docker.lastAttempt', { when: timeAgo(host.last_attempt_at) }) : ''}</p>
  </div>;
}

function DockerFilters({ query, setQuery, state, setState, health, setHealth }) {
  return <div className="flex flex-wrap gap-2 mb-3">
    <Input aria-label={t('docker.search')} placeholder={t('docker.search')} value={query} onChange={(e) => setQuery(e.target.value)} maxLength={256} className="min-w-0 flex-1 min-w-[180px]" />
    <Select aria-label={t('docker.state')} value={state} onChange={(e) => setState(e.target.value)} className="w-auto"><option value="">{t('docker.allStates')}</option>{['running', 'restarting', 'paused', 'exited', 'created', 'removing', 'dead'].map((v) => <option key={v} value={v}>{t('docker.state.' + v)}</option>)}</Select>
    <Select aria-label={t('docker.health')} value={health} onChange={(e) => setHealth(e.target.value)} className="w-auto"><option value="">{t('docker.allHealth')}</option>{['healthy', 'unhealthy', 'starting', 'none'].map((v) => <option key={v} value={v}>{t('docker.health.' + v)}</option>)}</Select>
  </div>;
}

function DockerContainers({ rows, fleet = false, stale = false, navigate, hosts = [], filtered = false }) {
  if (!rows.length) { const [title, hint] = dockerEmptyState(hosts, filtered); return <EmptyState icon="container" title={t(title)} msg={t(hint)} />; }
  const columns = [...(fleet ? ['host'] : []), 'container', 'image', 'state', 'health', 'cpu', 'memory', 'restarts', 'compose', 'started'];
  return <div className="max-w-full overflow-x-auto rounded-lg border border-line">
    <table className="w-full text-[12px] min-w-[950px]" aria-label={t('docker.containers')}>
      <thead><tr className="text-left text-faint bg-elevated/50">{columns.map((v) => <th key={v} className="px-3 py-2 font-medium">{t('docker.' + v)}</th>)}</tr></thead>
      <tbody className="divide-y divide-line">{rows.map((c) => <tr key={(c.agent_id || '') + c.id} className={stale || c.stale ? 'text-muted' : 'text-ink'} data-docker-name={c.name} data-stale={stale || c.stale ? 'true' : 'false'}>
        {fleet && <td className="px-3 py-3 max-w-[180px] truncate"><button className="hover:text-brandhi" onClick={() => navigate?.('devices', { deviceId: c.agent_id })}>{c.description || c.hostname}</button></td>}
        <td className="px-3 py-3 max-w-[180px]"><span className="font-medium" title={c.id}>{c.name}</span>{(stale || c.stale) && <div className="text-warn text-[10px]">{t('docker.stale')}</div>}</td>
        <td className="px-3 py-3 max-w-[230px] truncate mono" title={c.image}>{c.image}</td>
        <td className="px-3 py-3"><span className={stale || c.stale ? '' : c.state === 'running' ? 'text-ok' : 'text-warn'}>{t('docker.state.' + c.state)}</span></td>
        <td className="px-3 py-3"><span className={!stale && !c.stale && c.health === 'unhealthy' ? 'text-bad' : ''}>{t('docker.health.' + c.health)}</span></td>
        <td className="px-3 py-3 tabular whitespace-nowrap">{c.cpu_percent == null ? t('docker.noSample') : new Intl.NumberFormat(getLocale(), { maximumFractionDigits: 1 }).format(c.cpu_percent) + '%'}</td>
        <td className="px-3 py-3 tabular whitespace-nowrap">{dockerMetricBytes(c.memory_used_bytes)} / {dockerMetricBytes(c.memory_limit_bytes)}</td>
        <td className="px-3 py-3 tabular">{c.restart_count}</td>
        <td className="px-3 py-3 max-w-[180px] truncate" title={[c.compose_project, c.compose_service].filter(Boolean).join(' / ')}>{[c.compose_project, c.compose_service].filter(Boolean).join(' / ') || t('docker.none')}</td>
        <td className="px-3 py-3 whitespace-nowrap">{c.started_at ? timeAgo(c.started_at) : t('docker.neverStarted')}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}

function DeviceDocker({ id }) {
  const [query, setQuery] = useState(''); const [state, setState] = useState(''); const [health, setHealth] = useState('');
  const result = useDockerQuery('device-docker:' + id, () => api.getDeviceDocker(id));
  if (result.loading) return <Spinner />;
  if (result.error) return <EmptyState title={t('docker.loadFailed')} msg={result.error.message} />;
  const host = result.data;
  return <div className="min-w-0 space-y-3"><DockerCollection host={host} /><p className="text-[12px] text-faint">{t('docker.samplesHint')}</p><DockerFilters {...{ query, setQuery, state, setState, health, setHealth }} /><DockerContainers rows={(host.containers || []).filter((c) => dockerMatches(c, query, state, health))} stale={host.stale} hosts={[host]} filtered={!!(query.trim() || state || health)} /></div>;
}

// DockerPlace narrows the list to one client, site or department.
const DOCKER_EVERYWHERE = 'global:';
const DOCKER_NO_DEVICES = [];
function DockerPlace({ place, onChange }) {
  const [open, setOpen] = useState(false);
  const org = window.useScopeOrg(DOCKER_NO_DEVICES);
  const name = place === DOCKER_EVERYWHERE ? t('pol.globalName') : window.scopePath(org.index, place);
  return <div className="mb-3 max-w-xl space-y-2">
    <button type="button" aria-expanded={open} aria-label={t('docker.place') + ': ' + name} onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 h-9 rounded-lg border border-line2 bg-panel px-3 text-left text-[13px] text-ink hover:border-line">
      <Icon name="building" size={14} className="shrink-0 text-faint" /><span className="min-w-0 flex-1 truncate">{name}</span><Icon name={open ? 'chevdown' : 'chevright'} size={14} className="shrink-0 text-faint" />
    </button>
    {open && <window.ScopeTree org={org} label={t('docker.place')} single everyone={t('pol.globalName')} selected={[place]} onChange={([key]) => { onChange(key); setOpen(false); }} />}
  </div>;
}

function DockerScreen({ navigate }) {
  const { can } = useAuth();
  const [query, setQueryRaw] = useState(''); const [state, setStateRaw] = useState(''); const [health, setHealthRaw] = useState(''); const [place, setPlaceRaw] = useState(DOCKER_EVERYWHERE); const [offset, setOffset] = useState(0);
  const first = (set) => (v) => { set(v); setOffset(0); };
  const setQuery = first(setQueryRaw); const setState = first(setStateRaw); const setHealth = first(setHealthRaw); const setPlace = first(setPlaceRaw);
  const [scope, id] = place === DOCKER_EVERYWHERE ? [] : [place.slice(0, place.indexOf(':')), place.slice(place.indexOf(':') + 1)];
  const key = JSON.stringify({ query, state, health, place, offset });
  const result = useDockerQuery(key, () => api.listDocker({ q: query, state, health, scope, id, limit: 100, offset }));
  const data = result.data;
  return <div className="p-3 sm:p-5 max-w-[1600px] mx-auto min-w-0">
    <p className="text-muted text-[13px] mb-4">{t('docker.samplesHint')}</p>
    {can('clients.view') && <DockerPlace place={place} onChange={setPlace} />}
    <DockerFilters {...{ query, setQuery, state, setState, health, setHealth }} />
    {result.loading ? <Spinner /> : result.error ? <EmptyState title={t('docker.loadFailed')} msg={result.error.message} /> : <>
      <div className="flex items-center justify-between gap-2 mb-3 text-[12px] text-muted"><span>{t('docker.total', { count: data.total })}</span><div className="flex gap-2"><Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>{t('docker.previous')}</Button><Button size="sm" disabled={offset + data.containers.length >= data.total} onClick={() => setOffset(offset + 100)}>{t('docker.next')}</Button></div></div>
      <DockerContainers rows={data.containers} fleet navigate={navigate} hosts={data.hosts} filtered={!!(query.trim() || state || health || scope || offset)} />
      {data.hosts.length > 0 && <details className="mt-4 rounded-lg border border-line p-3"><summary className="cursor-pointer text-[13px] font-medium">{t('docker.collectionTitle', { count: data.hosts_total })}</summary>
        {data.hosts.length < data.hosts_total && <p className="mt-2 text-[12px] text-faint">{t('docker.hostsShown', { shown: data.hosts.length, count: data.hosts_total })}</p>}
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2 mt-3">{data.hosts.map((host) => <DockerCollection key={host.agent_id} host={host} />)}</div></details>}
    </>}
  </div>;
}

Object.assign(window, { DockerScreen, DeviceDocker, dockerFound });
