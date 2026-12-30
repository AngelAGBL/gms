import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-sp-'));
const pub = path.join(tmp, 'public');
const outside = path.join(tmp, 'outside');
fs.mkdirSync(path.join(pub, 'dir'), { recursive: true });
fs.mkdirSync(outside);
fs.writeFileSync(path.join(pub, 'dir', 'a.gmi'), 'x');
fs.symlinkSync(outside, path.join(pub, 'link'));
fs.symlinkSync(path.join(pub, 'dir', 'a.gmi'), path.join(pub, 'leaf'));
process.env.PUBLIC_DIR = pub;
const mod = await import('../src/utils/safe-path.ts');

after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const code = async (p: string) => {
  try {
    await mod.resolveSafePath(p);
    return 'ok';
  } catch (e) {
    return (e as { code: string }).code;
  }
};

test('normal paths', async () => {
  assert.equal(await code('dir/a.gmi'), 'ok');
  assert.equal(await code('dir/new/file.gmi'), 'ok');
  assert.equal(await code(''), 'ok');
});

test('rejects malformed paths', async () => {
  for (const p of ['..', 'a/../b', '../x', '%2e%2e', 'a//b', '/a', 'a/', 'a\\b', 'a\0b', 'a\nb', '.', 'a/./b'])
    if (p === '%2e%2e') assert.equal(await code(p), 'ok'); // literal name once decoded by caller
    else assert.equal(await code(p), 'BAD_PATH', p);
});

test('rejects reserved names', async () => {
  for (const p of ['+x', 'dir/+x/y', '.styles.ts', 'd/.matchers.js', '.tmp-titan-x'])
    assert.equal(await code(p), 'FORBIDDEN', p);
});

test('rejects symlinks', async () => {
  assert.equal(await code('link/x.gmi'), 'FORBIDDEN');
  assert.equal(await code('link'), 'FORBIDDEN');
  assert.equal(await code('leaf'), 'FORBIDDEN');
});

test('depth and length limits', async () => {
  assert.equal(await code('a/b/c/d/e/f/g/h'), 'ok');
  assert.equal(await code('a/b/c/d/e/f/g/h/i'), 'BAD_PATH');
  assert.equal(await code('x'.repeat(256)), 'BAD_PATH');
  assert.equal(await code(('x'.repeat(100) + '/').repeat(6) + 'y'), 'BAD_PATH');
});

test('helpers', () => {
  assert.equal(mod.encodePathForUrl('a b/ü?#'), 'a%20b/%C3%BC%3F%23');
  assert.equal(mod.sanitizeLabel('a\r\nb'), 'a  b');
  assert.equal(mod.sanitizeLabel('a\u202Eb'), 'a b');
});
test('escapeLinkTarget', () => {
  assert.equal(mod.escapeLinkTarget('plain-name_1.gmi'), 'plain-name_1.gmi');
  assert.equal(mod.escapeLinkTarget('ü ñ.gmi'), 'ü%20ñ.gmi');
  assert.equal(mod.escapeLinkTarget('a b\t%\n\u2028c'), 'a%20b%09%25%0A%E2%80%A8c');
});
test('isShadowedPath', () => {
  for (const p of ['admin', 'admin/x', 'Admin', 'ADMIN/a/b']) assert.equal(mod.isShadowedPath(p), true, p);
  for (const p of ['', 'a/admin', 'administrator', 'admin2/x', 'x']) assert.equal(mod.isShadowedPath(p), false, p);
});
test('isShadowedPath with a custom admin path', () => {
  assert.equal(mod.isShadowedPath('Panel/x', 'panel'), true);
  assert.equal(mod.isShadowedPath('panel', 'panel'), true);
  assert.equal(mod.isShadowedPath('admin/x', 'panel'), false);
  assert.equal(mod.isShadowedPath('panel2/x', 'panel'), false);
});
test('splitSafeSegments options (allowReserved, maxDepth)', async () => {
  assert.throws(() => mod.splitSafeSegments('a/+x'), { code: 'FORBIDDEN' });
  assert.deepEqual(mod.splitSafeSegments('a/+x', { allowReserved: true }), ['a', '+x']);
  const deep = Array(10).fill('d').join('/');
  assert.throws(() => mod.splitSafeSegments(deep), { code: 'BAD_PATH' });
  assert.equal(mod.splitSafeSegments(deep, { maxDepth: 10 }).length, 10);
  assert.throws(() => mod.splitSafeSegments('a/../b', { allowReserved: true }), { code: 'BAD_PATH' });
  assert.equal(await code('dir/+x'), 'FORBIDDEN');
  assert.equal((await mod.resolveSafePath('dir/+x', { allowReserved: true })).rel, 'dir/+x');
});
test('isCodeName and allowCode never lift tmp names or the admin root', async () => {
  for (const n of ['+x', '+x.gmi.ts', '.styles.ts', '.matchers.mjs']) assert.equal(mod.isCodeName(n), true, n);
  for (const n of ['x', '.tmp-titan-x', '.styles.txt']) assert.equal(mod.isCodeName(n), false, n);
  const c = async (p: string) => {
    try {
      await mod.resolveSafePath(p, { allowCode: true });
      return 'ok';
    } catch (e) {
      return (e as { code: string }).code;
    }
  };
  assert.equal(await c('dir/+x.ts'), 'ok');
  assert.equal(await c('.styles.ts'), 'ok');
  assert.equal(await c('.tmp-titan-x'), 'FORBIDDEN');
  assert.equal(await c('dir/.tmp-titan-x'), 'FORBIDDEN');
  assert.equal(await c('admin/+x.ts'), 'FORBIDDEN');
  assert.equal(await c('ADMIN/+x.ts'), 'FORBIDDEN');
  assert.equal(await c('ADMIN/x.ts'), 'ok');
});
