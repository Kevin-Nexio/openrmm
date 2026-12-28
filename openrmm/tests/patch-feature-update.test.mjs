import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';

// Windows feature updates have a classification of their own, "upgrade". The
// console shows it, and the auto-approve picker never offers it: the server
// refuses a policy that lists it, since a new Windows version installs only on
// a person's approval.
const src = await readFile(new URL('../src/screens-patches.jsx', import.meta.url), 'utf8');

function constant(name) {
  const start = src.indexOf('const ' + name + ' =');
  assert.notEqual(start, -1, name + ' is defined');
  const end = src.indexOf(';\n', start);
  const sandbox = {};
  vm.runInNewContext(src.slice(start, end + 1).replace('const ' + name, 'this.value'), sandbox);
  return sandbox.value;
}

test('the auto-approve picker does not offer feature updates', () => {
  const classes = constant('PATCH_CLASSES');
  assert.ok(classes.includes('other'));
  assert.ok(!classes.includes('upgrade'));
});

test('a feature update has a badge style of its own', () => {
  const styles = constant('PATCH_CLASS_STYLE');
  assert.equal(typeof styles.upgrade, 'string');
  assert.notEqual(styles.upgrade, styles.other);
});

test('every locale names the classification and says it is never auto-approved', async () => {
  for (const locale of ['de', 'en', 'es', 'ja', 'ko', 'ms', 'pt-BR', 'ru', 'zh-CN']) {
    const text = await readFile(new URL('../src/locales/' + locale + '.jsx', import.meta.url), 'utf8');
    assert.match(text, /'patch\.class\.upgrade': ['"][^'"]+['"]/, locale);
    const hint = text.match(/'patchpol\.autoClassesHint': (['"])(.*?)\1/);
    assert.ok(hint && hint[2].includes('Windows'), locale + ' hint mentions Windows feature updates');
  }
});
