import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// A Mac reports every mount, and the inventory's Storage card listed them all:
// a long internal volume path pushed the card's text out of its box, devfs and
// autofs showed as 0 GB with an empty bar, and the system's APFS volumes
// repeated the startup disk six times. The adapter is plain JavaScript inside a
// JSX file, so it is read out by source and run.
async function loadAdapter() {
  const source = await readFile(path.join(root, 'src', 'mockapi.jsx'), 'utf8');
  const start = source.indexOf('const INVENTORY_PSEUDO_FS');
  const adapter = source.indexOf('function adaptInventory(');
  const end = source.indexOf('\n}\n', adapter) + 3;
  assert.ok(start > 0 && adapter > start && end > adapter, 'the storage helpers stay right above adaptInventory in mockapi.jsx');
  const sandbox = { window: { osProductName: (p) => p, osLabel: (o) => o } };
  vm.createContext(sandbox);
  vm.runInContext(source.slice(start, end) + '\nthis.inventoryVolumes = inventoryVolumes; this.inventoryGB = inventoryGB; this.adaptInventory = adaptInventory;', sandbox);
  return sandbox;
}

const GB137 = 137229197312;
// What a macOS 15 agent reports (lab Mac, 2026-12-01).
const macDisks = [
  { mount: '/', fstype: 'apfs', total_bytes: GB137, used_percent: 28.545839561341296 },
  { mount: '/dev', fstype: 'devfs', total_bytes: 195584, used_percent: 100 },
  { mount: '/System/Volumes/Preboot', fstype: 'apfs', total_bytes: GB137, used_percent: 28.545839561341296 },
  { mount: '/System/Volumes/VM', fstype: 'apfs', total_bytes: GB137, used_percent: 28.545839561341296 },
  { mount: '/System/Volumes/Update', fstype: 'apfs', total_bytes: GB137, used_percent: 28.545839561341296 },
  { mount: '/System/Volumes/Data', fstype: 'apfs', total_bytes: GB137, used_percent: 28.545839561341296 },
  { mount: '/System/Library/AssetsV2/com_apple_MobileAsset_PKITrustStore/purpose_auto/6dd55b0d06633a00de6f57ccb910a66a5ba2409a.asset/.AssetData', fstype: 'apfs', total_bytes: 4194304, used_percent: 24.90234375 },
  { mount: '/System/Volumes/Data/home', fstype: 'autofs', total_bytes: 0, used_percent: 0 },
  { mount: '/System/Volumes/Update/mnt1', fstype: 'apfs', total_bytes: GB137, used_percent: 28.545839561341296 },
  { mount: '/Volumes/Backup', fstype: 'apfs', total_bytes: 500e9, used_percent: 90 },
  { mount: '/Volumes/USB', fstype: 'msdos', total_bytes: 512e6, used_percent: 50 },
];

test('a Mac shows its startup disk once and its external volumes', async () => {
  const { inventoryVolumes } = await loadAdapter();
  assert.deepEqual(inventoryVolumes(macDisks, 'darwin').map((d) => d.mount), ['/', '/Volumes/Backup', '/Volumes/USB']);
});

test('Windows and Linux disks are listed as before', async () => {
  const { inventoryVolumes } = await loadAdapter();
  const windows = [{ mount: 'C:', fstype: 'NTFS', total_bytes: 255e9, used_percent: 40 }, { mount: 'D:', fstype: 'NTFS', total_bytes: 1e12, used_percent: 5 }];
  const linux = [{ mount: '/', fstype: 'ext4', total_bytes: 100e9, used_percent: 30 }, { mount: '/boot', fstype: 'vfat', total_bytes: 536e6, used_percent: 2 }, { mount: '/System/data', fstype: 'xfs', total_bytes: 50e9, used_percent: 10 }];
  assert.deepEqual(inventoryVolumes(windows, 'windows').map((d) => d.mount), ['C:', 'D:']);
  // A /System path is only the Mac's own system volumes on a Mac.
  assert.deepEqual(inventoryVolumes(linux, 'linux').map((d) => d.mount), ['/', '/boot', '/System/data']);
});

test('an Ubuntu device shows its disk, not one image per installed snap', async () => {
  const { inventoryVolumes } = await loadAdapter();
  // What an Ubuntu 26.04 agent reports (lab, 2026-11-26).
  const ubuntu = [
    { mount: '/', fstype: 'ext4', total_bytes: 26.24e9, used_percent: 41.7 },
    { mount: '/snap/bare/5', fstype: 'squashfs', total_bytes: 131072, used_percent: 100 },
    { mount: '/snap/firefox/9113', fstype: 'squashfs', total_bytes: 0.3e9, used_percent: 100 },
    { mount: '/snap/core24/2124', fstype: 'squashfs', total_bytes: 0.07e9, used_percent: 100 },
    { mount: '/snap/gnome-46-2404/177', fstype: 'squashfs', total_bytes: 0.65e9, used_percent: 100 },
    { mount: '/snap/snapd/28254', fstype: 'squashfs', total_bytes: 0.05e9, used_percent: 100 },
    { mount: '/snap/snapd/28332', fstype: 'squashfs', total_bytes: 0.03e9, used_percent: 100 },
  ];
  assert.deepEqual(inventoryVolumes(ubuntu, 'linux').map((d) => d.mount), ['/']);
  assert.equal(inventoryVolumes(null, 'linux').length, 0);
});

test('sizes read in GB with a decimal below 10 GB, and the bar uses the reported percent', async () => {
  const { inventoryGB, adaptInventory } = await loadAdapter();
  assert.equal(inventoryGB(GB137), 137);
  assert.equal(inventoryGB(512e6), 0.5);
  assert.equal(inventoryGB(undefined), undefined);
  const inv = adaptInventory({ agent_id: 'a', data: { os: 'darwin', platform: 'darwin', disks: macDisks } });
  const disks = JSON.parse(JSON.stringify(inv.data.disks));
  assert.deepEqual(disks, [
    { mount: '/', fs: 'apfs', total_gb: 137, free_gb: 98, used_pct: 29 },
    { mount: '/Volumes/Backup', fs: 'apfs', total_gb: 500, free_gb: 50, used_pct: 90 },
    { mount: '/Volumes/USB', fs: 'msdos', total_gb: 0.5, free_gb: 0.3, used_pct: 50 },
  ]);
  // The raw JSON view keeps every mount the agent reported.
  assert.equal(inv.data.raw.disks.length, macDisks.length);
});

test('a long mount path stays inside the Storage card', async () => {
  const view = await readFile(path.join(root, 'src', 'screens-devices.jsx'), 'utf8');
  const card = view.slice(view.indexOf("<InventorySection title={t('inv.storage')}"), view.indexOf("<InventorySection title={t('inv.network')}"));
  assert.match(card, /className="mono text-ink min-w-0 truncate" title=/, 'the mount path shrinks with an ellipsis and shows whole on hover');
  assert.match(card, /className="text-muted shrink-0 whitespace-nowrap"/, 'the free space keeps its width on one line');
  assert.match(card, /usedPct != null && <progress/, 'no bar without a usage figure');
  assert.doesNotMatch(card, /1 - dk\.free_gb \/ dk\.total_gb\) \* 100\);/, 'no division by a zero size');
});
