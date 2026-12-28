import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// A policy's name and description used to be write-once: the screen could create
// one and delete it, and nothing in between. Fixing a typo in a policy assigned
// across the fleet meant rebuilding it, losing its checks, tasks and assignments.
test('a policy can be renamed and re-described from the drawer', async () => {
  const api = await readFile(path.join(root, 'src/mockapi.jsx'), 'utf8');
  assert.match(api, /updatePolicy\(id, body\) \{ return PUT\('\/api\/policies\/' \+ id, body\); \}/,
    'the client needs an updatePolicy that PUTs to the policy');

  const source = await readFile(path.join(root, 'src/screens-rmm2.jsx'), 'utf8');
  const detail = source.slice(source.indexOf('function PolicyDetail('), source.indexOf('/* ============================ CLIENTS & SITES'));
  const tree = await readFile(path.join(root, 'src/scope-tree.jsx'), 'utf8');
  // Listing departments reads the org tree, which viewers without clients.view
  // may not see.
  assert.match(tree, /const org = can\('clients\.view'\);/);
  assert.match(tree, /org \? api\.listGroups\(\) : Promise\.resolve\(\{ groups: \[\] \}\)/);
  // The tree offers every kind of place unless a screen narrows it. The scope is
  // sent with the assignment's OS and role filters (RFC #258).
  const adder = detail.slice(detail.indexOf("label={t('pol.addAssignment')}"), detail.indexOf('</ScopeAdder>'));
  assert.doesNotMatch(adder, /pickable/, 'the tree must offer departments');
  assert.match(adder, /api\.createAssignment\(policy\.id, \{ \.\.\.scope, os: addOs, role: addRole \}\)/);
  // Departments of the same name on two sites are told apart by the path.
  assert.match(detail, /<ScopePlace org=\{org\} type=\{a\.scope_type\} id=\{a\.scope_id\} \/>/,
    'a department assignment must read by name, not id');

  // tEnum('pol.scope', a.scope_type) builds the key at run time, so the static
  // i18n scan cannot see it.
  for (const lang of ['en', 'pt-BR', 'es', 'de', 'ja', 'zh-CN']) {
    const table = await readFile(path.join(root, `src/locales/${lang}.jsx`), 'utf8');
    for (const key of ['pol.scope.group', 'sup.scope.group', 'pol.groupInSite']) {
      assert.match(table, new RegExp(`'${key.replaceAll('.', '\\.')}': '[^']+'`), `${lang} lacks ${key}`);
    }
    assert.match(table, /'pol\.groupInSite': '[^']*\{name\}[^']*\{site\}[^']*'/, `${lang} pol.groupInSite needs {name} and {site}`);
  }
});
