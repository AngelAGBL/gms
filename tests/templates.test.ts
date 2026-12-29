import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-tpl-'));
const pub = path.join(tmp, 'public');
const outside = path.join(tmp, 'outside');
fs.mkdirSync(path.join(pub, 'posts', 'sub'), { recursive: true });
fs.mkdirSync(outside);
fs.writeFileSync(path.join(outside, 'secret.gmi'), 's');
const w = (rel: string, data = 'x') => fs.writeFileSync(path.join(pub, rel), data);
w('posts/a.gmi');
w('posts/b.gmi');
w('posts/index.gmi');
w('posts/+x.gmi');
w('posts/.styles.ts');
w('posts/.tmp-titan-1');
w('posts/note.txt');
fs.symlinkSync(path.join(outside, 'secret.gmi'), path.join(pub, 'posts', 'evil.gmi'));
fs.symlinkSync(outside, path.join(pub, 'linkdir'));
const old = new Date('2020-01-01T00:00:00Z');
const recent = new Date('2024-06-01T00:00:00Z');
fs.utimesSync(path.join(pub, 'posts', 'a.gmi'), old, old);
fs.utimesSync(path.join(pub, 'posts', 'b.gmi'), recent, recent);

process.env.PUBLIC_DIR = pub;
const { renderTemplate, createIo } = await import('../src/templates/render.ts');
const { registerHandlebarsHelpers } = await import('../src/templates/handlebars.ts');
registerHandlebarsHelpers();

after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const render = (src: string) => renderTemplate(`k:${Math.random()}`, src, {});

test('sortLinks sorts newest first by mtime, missing file is epoch', async () => {
  const out = await render('{{{sortLinks "/posts/a.gmi,A" "/posts/b.gmi,B" "/nope.gmi,N"}}}');
  const lines = out.split('\n');
  assert.equal(lines.length, 3);
  assert.match(lines[0], /^=> \/posts\/b\.gmi B \(/);
  assert.match(lines[1], /^=> \/posts\/a\.gmi A \(/);
  assert.equal(lines[2], '=> /nope.gmi N (Thu Jan 01 1970)');
});

test('listGmiFiles lists only plain .gmi files', async () => {
  const out = await render('{{{listGmiFiles "posts"}}}');
  const names = out.split('\n').map((l) => l.split(' ')[2]).sort();
  assert.deepEqual(names, ['a', 'b']);
  assert.match(out, /^=> \/posts\/[ab]\.gmi [ab] \(\w{3} \w{3} \d{2} \d{4}\)/);
  assert.doesNotMatch(out, /index|\+x|styles|tmp-titan|evil|note/);
});

test('listGmiFiles excludes currentFile', async () => {
  const out = await render('{{{listGmiFiles "posts" "posts/a.gmi"}}}');
  assert.deepEqual(out.split('\n').map((l) => l.split(' ')[2]), ['b']);
});

test('traversal, symlinked directories and missing directories give empty output', async () => {
  for (const d of ['../outside', 'linkdir', 'nope', '/etc', 'posts/../../outside'])
    assert.equal(await render(`{{{listGmiFiles "${d}"}}}`), '', d);
});

test('sortLinks never reports times of reserved files, symlinks or traversal', async () => {
  const out = await render('{{{sortLinks "/posts/+x.gmi,R" "/posts/evil.gmi,E" "/../outside/secret.gmi,T"}}}');
  for (const l of out.split('\n')) assert.match(l, /\(Thu Jan 01 1970\)$/);
});

test('rendering does not use synchronous fs calls', async () => {
  const fsMod = (await import('node:fs')).default;
  const { statSync, readdirSync } = fsMod;
  const boom = () => {
    throw new Error('sync fs used');
  };
  (fsMod as any).statSync = boom;
  (fsMod as any).readdirSync = boom;
  try {
    const out = await render('{{{sortLinks "/posts/a.gmi,A"}}}|{{{listGmiFiles "posts"}}}');
    assert.match(out, /=> \/posts\/a\.gmi A \(/);
    assert.match(out, /=> \/posts\/b\.gmi b \(/);
  } finally {
    (fsMod as any).statSync = statSync;
    (fsMod as any).readdirSync = readdirSync;
  }
});

test('templates without I/O helpers render once; edits take effect', async () => {
  assert.equal(await renderTemplate('same', 'a{{x}}', { x: 1 }), 'a1');
  assert.equal(await renderTemplate('same', 'b{{x}}', { x: 2 }), 'b2');
});

test('the 65th I/O operation returns empty', async () => {
  const io = createIo();
  for (let i = 0; i < 64; i++) io.get(`k${i}`, async () => i);
  assert.equal(io.get('k64', async () => 64), undefined);
  assert.equal(io.hasPending(), true);
  await io.settle();
  assert.equal(io.get('k64', async () => 64), undefined);
  assert.equal(io.get('k3', async () => 0), 3);
});
