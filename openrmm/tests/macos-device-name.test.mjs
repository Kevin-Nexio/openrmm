import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { i18nSandbox } from './i18n-sandbox.mjs';

// On some networks a Mac's hostname is a name the network gives it; devices.macos_name
// lets an administrator name Macs by the Computer Name set on them instead.
// Whichever one is shown, a search finds the Mac by either name.

const labels = await readFile(new URL('../src/labels.jsx', import.meta.url), 'utf8');
const devices = await readFile(new URL('../src/screens-devices.jsx', import.meta.url), 'utf8');
const settings = await readFile(new URL('../src/screens-rmm2.jsx', import.meta.url), 'utf8');
const deviceNames = new Function(labels.slice(labels.indexOf('function deviceNames('), labels.indexOf('\nwindow.auditActionLabel')) + '\nreturn deviceNames;')();

test('a device is found by every name it has, each once', () => {
  assert.deepEqual(deviceNames({ hostname: 'Front Desk iMac', reported_hostname: 'imac.localdomain', computer_name: 'Front Desk iMac' }),
    ['Front Desk iMac', 'imac.localdomain']);
  assert.deepEqual(deviceNames({ hostname: 'imac.localdomain', reported_hostname: 'imac.localdomain', computer_name: 'Front Desk iMac' }),
    ['imac.localdomain', 'Front Desk iMac']);
  // A Windows or Linux device, or one from a server that predates the option.
  assert.deepEqual(deviceNames({ hostname: 'WIN-01' }), ['WIN-01']);
  assert.deepEqual(deviceNames({ hostname: 'WIN-01', reported_hostname: 'WIN-01', computer_name: '' }), ['WIN-01']);
  assert.deepEqual(deviceNames(null), []);
});

test('the device list and every device picker search every name', async () => {
  const uses = devices.match(/window\.deviceNames\(d\)\.some\(/g) || [];
  assert.equal(uses.length, 1, 'the list goes through deviceNames');
  assert.match(await readFile(new URL('../src/scope-tree.jsx', import.meta.url), 'utf8'), /window\.deviceNames\(node\.data\)/, 'and so does the tree the pickers use');
  assert.doesNotMatch(devices, /d\.hostname\.toLowerCase\(\)\.includes\(/, 'no search matches the shown hostname alone');
});

test('the settings offer the option only to a server that has it, and send it', () => {
  assert.match(settings, /macos_name: c\.devices\?\.macos_name \|\| 'hostname'/, 'an older server reads as the default');
  assert.match(settings, /\.\.\.\(c\.devices \? \{ devices: \{ macos_name: form\.macos_name, docker_monitoring: form\.docker_monitoring \} \} : \{\}\)/, 'sent only to a server that knows it');
  assert.match(settings, /\{c\.devices && <Card/, 'the card shows only when the server has the option');
  assert.match(settings, /<option value="hostname">\{t\('cfg\.macosNameHostname'\)\}<\/option><option value="computer_name">\{t\('cfg\.macosNameComputer'\)\}<\/option>/);
});

test('every console language names the option', async () => {
  const sb = await i18nSandbox();
  for (const [locale, s] of Object.entries(sb.window.LOCALE_STRINGS)) {
    for (const key of ['cfg.devices', 'cfg.macosName', 'cfg.macosNameHint', 'cfg.macosNameHostname', 'cfg.macosNameComputer']) {
      assert.ok(s[key] && s[key].trim(), `${locale}: ${key}`);
    }
  }
});
