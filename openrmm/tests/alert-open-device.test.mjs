import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

// An alert about a device opens that device, on the tab that shows what failed.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFile(path.join(root, file), 'utf8');

test('alert detail opens the device panel, behind devices.view', async () => {
  const source = await read('src/screens-rmm.jsx');
  assert.match(source, /a\.agent_id && can\('devices\.view'\) && onOpenDevice && <Button[^>]*data-alert-open-device onClick=\{\(\) => onOpenDevice\(a\.agent_id, alertDeviceTab\(a, can\)\)\}>\{t\('site\.openDevice'\)\}/);
  assert.match(source, /onOpenDevice=\{\(id, tab\) => \{ setDetailID\(null\); setOpenDevice\(\{ id, tab \}\); \}\}/);
  assert.match(source, /<window\.DevicePanel id=\{openDevice\.id\} initialTab=\{openDevice\.tab\}/);
  const devices = await read('src/screens-devices.jsx');
  assert.match(devices, /window\.DevicePanel = DevicePanel;/);
  assert.match(devices, /function DeviceDetail\(\{ id, onClose, navigate, sites, clients, initialTab \}\)/);
  assert.match(devices, /useState\(initialTab \|\| 'inventory'\)/);
});

test('the tab an alert opens follows what it is about and what the user may see', async () => {
  const source = await read('src/screens-rmm.jsx');
  const fn = source.match(/function alertDeviceTab\(a, can\) \{[\s\S]*?\n\}/);
  assert.ok(fn, 'alertDeviceTab moved; update this test');
  const alertDeviceTab = vm.runInNewContext(`(${fn[0]})`);
  const all = () => true;
  const none = () => false;
  assert.equal(alertDeviceTab({ condition_key: 'patch_failure' }, all), 'patches');
  assert.equal(alertDeviceTab({ condition_key: 'patch_failure' }, none), 'inventory');
  assert.equal(alertDeviceTab({ condition_key: 'job:task:1' }, all), 'jobs');
  assert.equal(alertDeviceTab({ condition_key: 'job:task:1' }, none), 'inventory');
  assert.equal(alertDeviceTab({ condition_key: 'connectivity' }, all), 'inventory');
});

test('the device Patches tab shows the error of a failed update', async () => {
  const devices = await read('src/screens-devices.jsx');
  assert.match(devices, /\{p\.status === 'failed' && p\.error && <div data-patch-error[^>]*>\{p\.error\}<\/div>\}/);
});
