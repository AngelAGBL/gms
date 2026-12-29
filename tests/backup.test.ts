import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { execFileSync } from 'node:child_process';

const { BackupError, backupName, isBackupBusy, isBackupName, startBackup, walkSite } = await import('../src/services/backup.ts');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-bk-'));
const root = path.join(tmp, 'public');
const outside = path.join(tmp, 'outside');
fs.mkdirSync(path.join(root, 'dir', 'sub'), { recursive: true });
fs.mkdirSync(path.join(root, 'empty'));
fs.mkdirSync(outside);
fs.writeFileSync(path.join(root, 'index.gmi'), '# Hi\n');
fs.writeFileSync(path.join(root, 'dir', 'a.gmi'), 'aaaa');
fs.writeFileSync(path.join(root, 'dir', 'sub', '+route.gmi'), 'xx');
fs.writeFileSync(path.join(root, '.styles.ts'), 'export {}');
fs.writeFileSync(path.join(root, '.tmp-titan-abc'), 'partial');
fs.writeFileSync(path.join(outside, 'secret'), 'SECRET');
fs.symlinkSync(outside, path.join(root, 'link'));
fs.symlinkSync(path.join(root, 'index.gmi'), path.join(root, 'leaf'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

let haveTools = true;
try {
  for (const b of ['tar', 'xz']) execFileSync(b, ['--version'], { stdio: 'ignore' });
} catch {
  haveTools = false;
  console.error('\n!!! tar or xz not found: backup stream tests are SKIPPED !!!\n');
}
const skipTools = haveTools ? false : 'tar or xz not installed';

test('isBackupName accepts only public-YYYY-MM-DD.tar.xz', () => {
  assert.ok(isBackupName('public-2025-01-31.tar.xz'));
  assert.ok(isBackupName(backupName(new Date('2025-03-04T23:59:59Z'))));
  assert.equal(backupName(new Date('2025-03-04T23:59:59Z')), 'public-2025-03-04.tar.xz');
  for (const bad of ['', 'public.tar.xz', 'public-2025-1-31.tar.xz', 'public-2025-01-31.tar.gz', '../public-2025-01-31.tar.xz', 'public-2025-01-31.tar.xz/x', 'xpublic-2025-01-31.tar.xz', 'public-2025-01-31.tar.xz\n']) {
    assert.ok(!isBackupName(bad), JSON.stringify(bad));
  }
});

test('walkSite counts, includes reserved files, skips symlinks and temp uploads', async () => {
  const w = await walkSite(root);
  assert.equal(w.files, 4);
  assert.equal(w.bytes, 5 + 4 + 2 + 9);
  assert.equal(w.reserved, 2);
  assert.equal(w.reservedBytes, 2 + 9);
  assert.equal(w.symlinks, 2);
  assert.ok(w.entries.includes('dir/sub/+route.gmi'));
  assert.ok(w.entries.includes('.styles.ts'));
  assert.ok(w.entries.includes('empty'));
  assert.ok(!w.entries.some((e) => e.includes('link') || e === 'leaf' || e.includes('.tmp-titan-')));
});

test('walkSite refuses trees deeper than MAX_DEPTH + 2', async () => {
  const deep = path.join(tmp, 'deep');
  fs.mkdirSync(path.join(deep, ...Array(12).fill('d')), { recursive: true });
  await assert.rejects(walkSite(deep), (e: unknown) => e instanceof BackupError && e.code === 'LIMIT');
});

function collect(sink: PassThrough): Promise<Buffer> {
  const chunks: Buffer[] = [];
  sink.on('data', (c) => chunks.push(c));
  return new Promise((resolve) => sink.on('end', () => resolve(Buffer.concat(chunks))));
}

test('startBackup streams a valid tar.xz, calls onStart once and releases the lock', { skip: skipTools }, async () => {
  const w = await walkSite(root);
  const sink = new PassThrough();
  const out = collect(sink);
  let starts = 0;
  const p = startBackup(sink, root, w.entries, { maxBytes: 1 << 20, timeoutMs: 20_000 }, () => starts++);
  assert.ok(isBackupBusy());
  await assert.rejects(
    startBackup(new PassThrough(), root, w.entries, { maxBytes: 1 << 20, timeoutMs: 20_000 }, () => {}),
    (e: unknown) => e instanceof BackupError && e.code === 'BUSY'
  );
  const { bytes } = await p;
  sink.end();
  const buf = await out;
  assert.equal(starts, 1);
  assert.equal(bytes, buf.length);
  assert.ok(!isBackupBusy());
  const archive = path.join(tmp, 'a.tar.xz');
  fs.writeFileSync(archive, buf);
  const names = execFileSync('tar', ['-tJf', archive]).toString().split('\n').filter(Boolean);
  assert.ok(names.includes('dir/sub/+route.gmi'));
  assert.ok(!names.some((n) => n.includes('link') || n.includes('.tmp-titan-')));
});

test('startBackup enforces the output cap and releases the lock', { skip: skipTools }, async () => {
  const big = path.join(tmp, 'big');
  fs.mkdirSync(big);
  fs.writeFileSync(path.join(big, 'r.bin'), (await import('node:crypto')).randomBytes(300_000));
  const sink = new PassThrough();
  sink.resume();
  await assert.rejects(
    startBackup(sink, big, ['r.bin'], { maxBytes: 1000, timeoutMs: 20_000 }, () => {}),
    (e: unknown) => e instanceof BackupError && e.code === 'CAP'
  );
  assert.ok(!isBackupBusy());
});

test('startBackup fails with the lock released when the sink closes', { skip: skipTools }, async () => {
  const big = path.join(tmp, 'big2');
  fs.mkdirSync(big);
  fs.writeFileSync(path.join(big, 'r.bin'), (await import('node:crypto')).randomBytes(3_000_000));
  const sink = new PassThrough({ highWaterMark: 1024 });
  const p = startBackup(sink, big, ['r.bin'], { maxBytes: 1 << 30, timeoutMs: 20_000 }, () => setImmediate(() => sink.destroy()));
  await assert.rejects(p, (e: unknown) => e instanceof BackupError && e.code === 'CLIENT');
  assert.ok(!isBackupBusy());
});
