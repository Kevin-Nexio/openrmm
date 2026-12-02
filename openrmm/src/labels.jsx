// Labels computed from what the server sends, in the console's language. Plain
// JS (no JSX) so the tests can run it next to the i18n runtime; the screens
// reach it through window, like every other shared file here.

// An audit action ('job.approve') in the console's language: a whole-action
// entry when the table has one, otherwise resource and verb put together by the
// locale's own format — so Portuguese can say "Política · alteração" where a
// composed "Política atualizado" would get the gender wrong. Parts the table
// does not know stay as they came, so a newer server's action still reads.
function auditActionLabel(action) {
  const a = String(action || '');
  const whole = tEnum('audit.action', a);
  if (whole !== a) return whole;
  const i = a.lastIndexOf('.');
  if (i < 0) return a;
  const res = a.slice(0, i), verb = a.slice(i + 1);
  const r = tEnum('audit.res', res), v = tEnum('audit.verb', verb);
  if (r === res && v === verb) return a.replace(/\./g, ' ');
  return t('audit.format', { resource: r, verb: v });
}

// An audit entry's detail as one line of "key: value" pairs. On screen the
// pairs that only repeat the Target column (the device's hostname and its id on
// a remote session, a variable's name) are left out: they pushed the detail
// that matters onto a third line. The CSV keeps every pair.
function auditDetailText(detail, repeated = []) {
  const skip = new Set(repeated.filter((v) => v != null && v !== '').map(String));
  return Object.entries(detail || {})
    .filter(([, v]) => !(typeof v !== 'object' && skip.has(String(v))))
    .map(([k, v]) => `${k}: ${v !== null && typeof v === 'object' ? JSON.stringify(v) : v}`)
    .join(' · ');
}

// Short weekday name in the console's language, index 0 = Sunday — the
// numbering the server stores (Go's time.Weekday). 4 January 2026 was a Sunday.
function weekdayShort(i) {
  return new Date(Date.UTC(2026, 0, 4 + Number(i))).toLocaleDateString(getLocale(), { weekday: 'short', timeZone: 'UTC' });
}

// An interval in seconds as the console shows it: seconds under a minute,
// minutes under an hour, whole hours after that when it divides evenly.
function fmtInterval(sec) {
  const s = Number(sec) || 0;
  if (s < 60) return t('unit.sec', { n: s });
  if (s < 3600 || s % 3600 !== 0) return t('unit.min', { n: Math.round(s / 60) });
  return t('unit.hour', { n: s / 3600 });
}

// deviceNames are every name a device is found by: the hostname shown, the
// hostname its OS reports and a Mac's Computer Name, so a search finds a Mac
// by either name whichever one the console shows (devices.macos_name).
function deviceNames(d) {
  return [...new Set([d?.hostname, d?.reported_hostname, d?.computer_name].filter(Boolean))];
}

window.auditActionLabel = auditActionLabel;
window.auditDetailText = auditDetailText;
window.weekdayShort = weekdayShort;
window.fmtInterval = fmtInterval;
window.deviceNames = deviceNames;
