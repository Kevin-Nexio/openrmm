import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

// A parameter's list of values is typed one key at a time. Rebuilding the text
// from the parsed list on every keystroke used to drop a comma or a space as
// soon as it was typed, so "a, b" or "two words" could only be pasted.
async function field(initial, disabled = false) {
  const source = await readFile(new URL('../src/screens-rmm2.jsx', import.meta.url), 'utf8');
  const start = source.indexOf('function parseParamValues(');
  const end = source.indexOf('// The values a script accepts', start);
  const { code } = transformSync(source.slice(start, end), { loader: 'jsx' });
  const states = [];
  let cursor = 0;
  const sandbox = {
    React: { createElement: (type, props, ...children) => ({ type, props, children }) },
    useState(init) {
      const i = cursor++;
      if (!(i in states)) states[i] = init;
      return [states[i], (v) => { states[i] = v; }];
    },
    t: (key) => key,
    Input: 'Input',
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  let values = initial;
  const render = () => {
    cursor = 0;
    return sandbox.ParamValuesInput({ values, disabled, onChange: (v) => { values = v; } });
  };
  return {
    shown: () => render().props.value,
    disabled: () => render().props.disabled,
    values: () => [...values],
    type(text) {
      for (const ch of text) render().props.onChange({ target: { value: render().props.value + ch } });
    },
    blur: () => render().props.onBlur(),
    setValues: (v) => { values = v; },
  };
}

test('a list of values can be typed key by key, commas and spaces included', async () => {
  const f = await field([]);
  f.type('remote, maintenance, two words');
  assert.equal(f.shown(), 'remote, maintenance, two words');
  assert.deepEqual(f.values(), ['remote', 'maintenance', 'two words']);
});

test('leaving the field shows the list tidied', async () => {
  const f = await field([]);
  f.type(' a ,b,, c ,');
  assert.deepEqual(f.values(), ['a', 'b', 'c']);
  f.blur();
  assert.equal(f.shown(), 'a, b, c');
});

test('the saved list is shown as it is, and a change made elsewhere replaces the typed text', async () => {
  const f = await field(['on', 'off']);
  assert.equal(f.shown(), 'on, off');
  f.type(',');
  assert.equal(f.shown(), 'on, off,');
  f.setValues(['x']); // the script was reloaded while the field had focus
  assert.equal(f.shown(), 'x');
});

// A script the person may not edit (no scripts.manage, or variables they may
// not bind) shows its list in a field they cannot type into.
test('a read-only editor shows the list in a disabled field', async () => {
  const f = await field(['on', 'off'], true);
  assert.equal(f.shown(), 'on, off');
  assert.equal(f.disabled(), true);
});
