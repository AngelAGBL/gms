import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-files-'));
const pub = path.join(tmp, 'public');
fs.mkdirSync(path.join(pub, 'd'), { recursive: true });
fs.mkdirSync(path.join(tmp, 'outside'));
fs.symlinkSync(path.join(tmp, 'outside'), path.join(pub, 'esc'));
fs.writeFileSync(path.join(pub, '+hidden.gmi'), 'secret');
process.env.PUBLIC_DIR = pub;
const f = await import('../src/services/files.ts');
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const err = async (p: Promise<unknown>) => {
  try {
    await p;
    return 'ok';
  } catch (e) {
    return (e as { code: string }).code;
  }
};

test('write creates parents, overwrites, leaves no tmp', async () => {
  await f.writeAtomic('a/b/c.gmi', 'one');
  assert.equal(fs.readFileSync(path.join(pub, 'a/b/c.gmi'), 'utf-8'), 'one');
  await f.writeAtomic('a/b/c.gmi', 'two');
  assert.equal(fs.readFileSync(path.join(pub, 'a/b/c.gmi'), 'utf-8'), 'two');
  assert.deepEqual(fs.readdirSync(path.join(pub, 'a/b')), ['c.gmi']);
});

test('failed commit removes tmp file', async () => {
  fs.mkdirSync(path.join(pub, 'dirtarget'));
  assert.equal(await err(f.writeAtomic('dirtarget', 'x')), 'IS_DIR');
  const p = await f.beginWrite('late.gmi');
  fs.mkdirSync(path.join(pub, 'late.gmi')); // target becomes a dir mid-write
  assert.equal(await err(f.commitWrite(p)), 'IS_DIR');
  assert.deepEqual(fs.readdirSync(pub).filter((n) => n.startsWith('.tmp-')), []);
  const q = await f.beginWrite('abort.gmi');
  await f.abortWrite(q);
  assert.deepEqual(fs.readdirSync(pub).filter((n) => n.startsWith('.tmp-')), []);
});

test('escape attempts throw', async () => {
  assert.equal(await err(f.writeAtomic('../x', 'x')), 'BAD_PATH');
  assert.equal(await err(f.writeAtomic('esc/x.gmi', 'x')), 'FORBIDDEN');
  assert.equal(await err(f.writeAtomic('+x.gmi', 'x')), 'FORBIDDEN');
  assert.equal(await err(f.moveEntry('a', '../out')), 'BAD_PATH');
  assert.equal(await err(f.removeEntry('esc')), 'FORBIDDEN');
  assert.deepEqual(fs.readdirSync(path.join(tmp, 'outside')), []);
});

test('mv does not overwrite; rm refuses non-empty dir', async () => {
  await f.writeAtomic('m1.gmi', '1');
  await f.writeAtomic('m2.gmi', '2');
  assert.equal(await err(f.moveEntry('m1.gmi', 'm2.gmi')), 'EXISTS');
  await f.moveEntry('m1.gmi', 'sub/m3.gmi');
  assert.equal(fs.existsSync(path.join(pub, 'm1.gmi')), false);
  assert.equal(fs.readFileSync(path.join(pub, 'sub/m3.gmi'), 'utf-8'), '1');
  assert.equal(await err(f.moveEntry('a', 'a/b/inside')), 'BAD_PATH');
  assert.equal(await err(f.removeEntry('a')), 'NOT_EMPTY');
  await f.removeEntry('m2.gmi');
  assert.equal(await err(f.removeEntry('m2.gmi')), 'NOT_FOUND');
});

test('listing hides reserved and symlinks; mkdir/createFile', async () => {
  await f.makeDir('newdir');
  assert.equal(await err(f.makeDir('newdir')), 'EXISTS');
  await f.createFile('newdir/x.gmi');
  assert.equal(await err(f.createFile('newdir/x.gmi')), 'EXISTS');
  const names = (await f.listDir('')).map((e) => e.name);
  assert.ok(names.includes('newdir'));
  assert.ok(!names.includes('esc'));
  assert.ok(!names.includes('+hidden.gmi'));
  const r = await f.readFileLimited('a/b/c.gmi', 2);
  assert.equal(r.data.toString(), 'tw');
  assert.equal(r.truncated, true);
  const st = await f.sitePublicStats();
  assert.ok(st.files >= 2);
});
test('atomic write keeps the file mode of the replaced file', async () => {
  await f.writeAtomic('mode.gmi', 'a');
  fs.chmodSync(path.join(pub, 'mode.gmi'), 0o600);
  await f.writeAtomic('mode.gmi', 'b');
  assert.equal(fs.statSync(path.join(pub, 'mode.gmi')).mode & 0o777, 0o600);
  await f.writeAtomic('mode-new.gmi', 'c');
  assert.equal(fs.statSync(path.join(pub, 'mode-new.gmi')).mode & 0o777, 0o644 & ~process.umask());
});
test('concurrent appends keep every line and leave no tmp', async () => {
  await f.writeAtomic('log.txt', 'start');
  await Promise.all(Array.from({ length: 20 }, (_, i) => f.appendLine('log.txt', `line ${i}`, 1024 * 1024)));
  const lines = fs.readFileSync(path.join(pub, 'log.txt'), 'utf-8').trimEnd().split('\n');
  assert.equal(lines.length, 21);
  assert.equal(lines[0], 'start');
  assert.deepEqual(new Set(lines.slice(1)), new Set(Array.from({ length: 20 }, (_, i) => `line ${i}`)));
  assert.deepEqual(fs.readdirSync(pub).filter((n) => n.startsWith('.tmp-')), []);
  assert.equal(await err(f.appendLine('missing.txt', 'x', 100)), 'NOT_FOUND');
  assert.equal(await err(f.appendLine('log.txt', 'x', 3)), 'BAD_PATH');
});
const { config } = await import('../src/config/server.ts');
const rootP = { root: true, caps: new Set(['code.write']) } as never;
const adminP = { root: false, caps: new Set(['files.write']) } as never;
test('codeGrantFor only for root with the switch on', () => {
  assert.ok(f.codeGrantFor(rootP));
  assert.equal(f.codeGrantFor(adminP), undefined);
  assert.equal(f.codeGrantFor(null), undefined);
  const saved = config.adminCodeEdit;
  config.adminCodeEdit = false;
  try {
    assert.equal(f.codeGrantFor(rootP), undefined);
  } finally {
    config.adminCodeEdit = saved;
  }
});
test('code names need a grant for every operation', async () => {
  const g = f.codeGrantFor(rootP);
  assert.equal(await err(f.writeAtomic('r/+x.ts', 'a')), 'FORBIDDEN');
  assert.equal(await err(f.writeAtomic('r/+x.ts', 'a', g)), 'ok');
  assert.equal(await err(f.writeAtomic('r/.styles.ts', 'a', g)), 'ok');
  assert.equal(await err(f.createFile('r/+y.ts')), 'FORBIDDEN');
  assert.equal(await err(f.statEntry('r/+x.ts')), 'FORBIDDEN');
  assert.ok(await f.statEntry('r/+x.ts', g));
  assert.equal(await err(f.readFileLimited('r/+x.ts', 10)), 'FORBIDDEN');
  assert.equal((await f.readFileLimited('r/+x.ts', 10, g)).data.toString(), 'a');
  assert.deepEqual((await f.listDir('r')).map((e) => e.name), []);
  assert.deepEqual((await f.listDir('r', g)).map((e) => e.name).sort(), ['+x.ts', '.styles.ts']);
  await f.appendLine('r/+x.ts', 'b', 1000, g);
  assert.equal(await err(f.appendLine('r/+x.ts', 'b', 1000)), 'FORBIDDEN');
  assert.equal(await err(f.moveEntry('r/+x.ts', 'r/z.txt')), 'FORBIDDEN');
  assert.equal(await err(f.moveEntry('r/+x.ts', 'r/z.txt', g)), 'ok');
  assert.equal(await err(f.moveEntry('r/z.txt', 'r/+x.ts')), 'FORBIDDEN');
  assert.equal(await err(f.removeEntry('r/.styles.ts')), 'FORBIDDEN');
  assert.equal(await err(f.removeEntry('r/.styles.ts', g)), 'ok');
});
test('grant never lifts tmp names or the admin root; directory moves carry code', async () => {
  const g = f.codeGrantFor(rootP);
  assert.equal(await err(f.writeAtomic('.tmp-titan-abc', 'x', g)), 'FORBIDDEN');
  assert.equal(await err(f.writeAtomic('admin/+x.ts', 'x', g)), 'FORBIDDEN');
  await f.writeAtomic('mv/sub/+r.ts', 'x', g);
  assert.equal(await err(f.moveEntry('mv', 'mv2')), 'FORBIDDEN');
  assert.equal(await err(f.moveEntry('mv', 'mv2', g)), 'ok');
});
