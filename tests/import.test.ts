import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { config } from '../src/config/server.ts';
import { IMPORT_DIR_NAME } from '../src/constants.ts';
import {
  ImportError,
  analyze,
  apply,
  beginUpload,
  discard,
  env,
  getStaged,
  listBackups,
  openBackup,
  recover,
  resetState,
  type FsOps,
} from '../src/services/import.ts';
import * as T from './tar-builder.ts';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-import-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const realOps: FsOps = { ...env.fsOps };
let n = 0;
let root = '';
beforeEach(() => {
  resetState();
  env.cfg = { ...config.import };
  env.fsOps = { ...realOps };
  env.now = () => Date.now();
  root = path.join(tmp, `site${n++}`);
  fs.mkdirSync(root);
});
const put = (rel: string, content: string, mode = 0o644) => {
  const p = path.join(root, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content, { mode });
  fs.chmodSync(p, mode);
};
function makeSite() {
  put('index.gmi', 'old index');
  put('keep.gmi', 'untouched');
  put('docs/a.gmi', 'old a', 0o600);
  fs.mkdirSync(path.join(root, 'empty'));
}
const archive = () =>
  T.tar(
    T.file('index.gmi', 'new index'),
    T.dir('docs'),
    T.file('docs/a.gmi', 'new a'),
    T.file('docs/b/c.gmi', 'new c'),
    T.dir('fresh/sub')
  );
/** Hash of the whole tree (paths, types, modes, content) excluding the work dir. */
function hashTree(dir = root): string {
  const h = crypto.createHash('sha256');
  const visit = (rel: string) => {
    for (const name of fs.readdirSync(path.join(dir, rel)).sort()) {
      if (name === IMPORT_DIR_NAME && !rel) continue;
      const r = rel ? `${rel}/${name}` : name;
      const st = fs.lstatSync(path.join(dir, r));
      h.update(`${r}\0${st.isSymbolicLink() ? 'l' : st.isDirectory() ? 'd' : 'f'}\0${st.mode & 0o777}\0`);
      if (st.isSymbolicLink()) h.update(fs.readlinkSync(path.join(dir, r)));
      else if (st.isDirectory()) visit(r);
      else h.update(fs.readFileSync(path.join(dir, r)));
    }
  };
  visit('');
  return h.digest('hex');
}
const work = () => path.join(root, IMPORT_DIR_NAME);
async function stage(buf: Buffer, compressed = T.xz(buf)) {
  const up = await beginUpload(root);
  await up.fh.write(compressed);
  await up.commit();
}
async function analyzed(buf: Buffer) {
  await stage(buf);
  const a = await analyze(root);
  assert.equal(a.status, 'ok');
  return a;
}
async function go(buf: Buffer, signal?: AbortSignal) {
  const a = await analyzed(buf);
  return apply(root, `import ${a.sha8}`, signal);
}
const failCode = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof ImportError, String(e));
    return e.code;
  }
  return 'none';
};
/** Wraps fsOps: counts calls and fails (or crashes from) the Nth one. */
function injectFail(k: number, mode: 'once' | 'crash') {
  let count = 0;
  const wrap =
    <A extends unknown[]>(fn: (...a: A) => Promise<void>) =>
    async (...a: A) => {
      count++;
      if (count === k || (mode === 'crash' && count > k)) throw new Error('injected');
      return fn(...a);
    };
  env.fsOps = {
    rename: wrap(realOps.rename),
    mkdir: wrap(realOps.mkdir),
    unlink: wrap(realOps.unlink),
    rmdir: wrap(realOps.rmdir),
  };
  return () => count;
}
test('merge applies new and overwritten files, keeps the rest, normalizes modes', async () => {
  makeSite();
  const r = await go(archive());
  assert.equal(r.files, 3);
  assert.equal(r.overwritten, 2);
  assert.equal(r.created, 1);
  const read = (p: string) => fs.readFileSync(path.join(root, p), 'utf-8');
  assert.equal(read('index.gmi'), 'new index');
  assert.equal(read('docs/a.gmi'), 'new a');
  assert.equal(read('docs/b/c.gmi'), 'new c');
  assert.equal(read('keep.gmi'), 'untouched');
  assert.ok(fs.statSync(path.join(root, 'fresh/sub')).isDirectory());
  assert.ok(fs.statSync(path.join(root, 'empty')).isDirectory());
  assert.equal(fs.statSync(path.join(root, 'docs/a.gmi')).mode & 0o7777, 0o644);
  assert.equal(getStaged(), null);
  for (const leftover of ['archive.tar.xz', 'stage', 'trash', 'journal']) {
    assert.equal(fs.existsSync(path.join(work(), leftover)), false, leftover);
  }
});
test('pre-apply backup has the old content and is restorable; retention keeps N', async () => {
  makeSite();
  const before = hashTree();
  await go(archive());
  const list = await listBackups(root);
  assert.equal(list.length, 1);
  assert.match(list[0].name, /^pre-import-\d{8}-\d{6}\.tar\.xz$/);
  assert.equal(fs.statSync(path.join(work(), 'backups', list[0].name)).mode & 0o777, 0o600);
  const dest = path.join(tmp, 'restore');
  fs.mkdirSync(dest);
  const x = spawnSync('tar', ['-xJf', path.join(work(), 'backups', list[0].name), '-C', dest]);
  assert.equal(x.status, 0);
  assert.equal(hashTree(dest), before);
  const { stream, size } = await openBackup(root, list[0].name);
  assert.equal(size, list[0].size);
  stream.destroy();
  assert.equal(await failCode(openBackup(root, '../x')), 'BAD_NAME');
  assert.equal(await failCode(openBackup(root, 'pre-import-20200101-000000.tar.xz')), 'NOT_FOUND');
  env.cfg.keepBackups = 2;
  await go(T.tar(T.file('two.gmi', '2')));
  await go(T.tar(T.file('three.gmi', '3')));
  await go(T.tar(T.file('four.gmi', '4')));
  assert.equal((await listBackups(root)).length, 2);
});
test('a failure at every step rolls back to an identical tree', async () => {
  makeSite();
  const before = hashTree();
  const count = injectFail(0, 'once');
  await go(archive());
  const total = count();
  assert.ok(total >= 8, `forward steps ${total}`);
  fs.rmSync(root, { recursive: true });
  for (let k = 1; k <= total; k++) {
    resetState();
    fs.mkdirSync(root);
    makeSite();
    assert.equal(hashTree(), before);
    injectFail(k, 'once');
    const a = await analyzed(archive());
    assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'ROLLED_BACK', `step ${k}`);
    assert.equal(hashTree(), before, `step ${k}`);
    assert.equal(fs.existsSync(path.join(work(), 'stage')), false);
    assert.equal(fs.existsSync(path.join(work(), 'trash')), false);
    assert.equal(fs.existsSync(path.join(work(), 'journal')), false);
    assert.ok(getStaged(), 'archive stays staged');
    fs.rmSync(root, { recursive: true });
  }
  fs.mkdirSync(root);
});
test('recover() undoes journals cut after D, B and P lines (and a partial line)', async () => {
  makeSite();
  const before = hashTree();
  const count = injectFail(0, 'once');
  await go(archive());
  const total = count();
  fs.rmSync(root, { recursive: true });
  const seen = new Set<string>();
  for (let k = 1; k <= total; k++) {
    resetState();
    fs.mkdirSync(root);
    makeSite();
    injectFail(k, 'crash');
    const a = await analyzed(archive());
    assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'ROLLBACK_FAILED', `step ${k}`);
    const lines = fs.readFileSync(path.join(work(), 'journal'), 'utf-8').trim().split('\n');
    seen.add(lines[lines.length - 1][0]);
    env.fsOps = { ...realOps };
    await recover(root);
    assert.equal(hashTree(), before, `step ${k}`);
    assert.deepEqual(fs.readdirSync(work()), ['backups']);
    fs.rmSync(root, { recursive: true });
  }
  assert.deepEqual([...seen].sort(), ['B', 'D', 'P']);
  fs.mkdirSync(root);
  makeSite();
  fs.mkdirSync(path.join(root, 'newdir'));
  fs.mkdirSync(work(), { mode: 0o700 });
  fs.writeFileSync(path.join(work(), 'journal'), 'D newdir\nD keep.gm', { mode: 0o600 });
  fs.writeFileSync(path.join(work(), 'upload-ab.part'), 'x');
  await recover(root);
  assert.equal(fs.existsSync(path.join(root, 'newdir')), false);
  assert.ok(fs.existsSync(path.join(root, 'keep.gmi')));
  assert.equal(fs.existsSync(path.join(work(), 'upload-ab.part')), false);
  await recover(path.join(tmp, 'does-not-exist'));
});
test('after ROLLBACK_FAILED a further apply or discard keeps trash/ and the journal, and recover() restores', async () => {
  makeSite();
  const before = hashTree();
  const count = injectFail(0, 'once');
  await go(archive());
  const total = count();
  fs.rmSync(root, { recursive: true });
  resetState();
  fs.mkdirSync(root);
  makeSite();
  injectFail(total - 2, 'crash');
  const a = await analyzed(archive());
  assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'ROLLBACK_FAILED');
  const snap = () => ({
    journal: fs.readFileSync(path.join(work(), 'journal'), 'utf-8'),
    trash: fs.readdirSync(path.join(work(), 'trash')).sort(),
    stage: fs.existsSync(path.join(work(), 'stage')),
  });
  const first = snap();
  assert.ok(first.trash.length > 0, 'trash holds originals');
  for (const text of ['wrong', `import ${a.sha8}`]) {
    assert.equal(await failCode(apply(root, text)), 'ROLLBACK_FAILED');
    assert.deepEqual(snap(), first);
  }
  assert.equal(await failCode(discard(root)), 'ROLLBACK_FAILED');
  assert.deepEqual(snap(), first);
  env.fsOps = { ...realOps };
  await recover(root);
  assert.equal(hashTree(), before);
});
test('recover() leaves a committed journal alone and keeps backups', async () => {
  makeSite();
  await go(archive());
  const after1 = hashTree();
  fs.writeFileSync(path.join(work(), 'journal'), 'D docs\nCOMMIT\n');
  await recover(root);
  assert.equal(hashTree(), after1);
  assert.equal((await listBackups(root)).length, 1);
});
test('analysis reports blocked clashes and apply refuses them', async () => {
  fs.mkdirSync(path.join(root, 'd'));
  fs.symlinkSync(os.tmpdir(), path.join(root, 'link'));
  put('f', 'file');
  const before = hashTree();
  await stage(T.tar(T.file('link/a', '1'), T.file('d', '2'), T.dir('f'), T.file('ok.gmi', '3')));
  const a = await analyze(root);
  assert.equal(a.status, 'blocked');
  assert.equal(a.counts.blocked, 3);
  assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'BLOCKED');
  assert.equal(hashTree(), before);
});
test('invalid archives are reported and cannot be applied', async () => {
  await stage(T.tar(T.file('a', '1'), T.symlink('b', 'a')));
  const a = await analyze(root);
  assert.equal(a.status, 'invalid');
  assert.equal(a.error?.code, 'BAD_TYPE');
  assert.equal(await failCode(apply(root, 'import 00000000')), 'NOT_ANALYZED');
});
test('reserved names are skipped by default and applied with allowRouteFiles; admin and temp never', async () => {
  const buf = T.tar(
    T.file('+route.ts', 'x'),
    T.file('sub/.styles.ts', 'x'),
    T.file('Admin/secret.gmi', 'x'),
    T.file('.tmp-titan-zz', 'x'),
    T.file('ok.gmi', 'x')
  );
  await stage(buf);
  const a = await analyze(root);
  assert.equal(a.counts.skipped, 4);
  assert.equal(a.counts.files, 1);
  await apply(root, `import ${a.sha8}`);
  assert.deepEqual(fs.readdirSync(root).sort(), [IMPORT_DIR_NAME, 'ok.gmi']);
  env.cfg.allowRouteFiles = true;
  resetState();
  await stage(buf);
  const b = await analyze(root);
  assert.equal(b.counts.skipped, 2);
  assert.equal(b.counts.files, 3);
  const r = await apply(root, `import ${b.sha8}`);
  assert.equal(r.skipped, 2);
  assert.deepEqual(fs.readdirSync(root).sort(), ['+route.ts', IMPORT_DIR_NAME, 'ok.gmi', 'sub']);
  assert.ok(fs.existsSync(path.join(root, 'sub/.styles.ts')));
});
test('explicit allowRoute overrides the env flag; the analysis cache is keyed by it', async () => {
  const buf = T.tar(T.file('+route.ts', 'x'), T.file('ok.gmi', 'x'));
  env.cfg.allowRouteFiles = true;
  resetState();
  await stage(buf);
  // Env flag on but the applier is not root (effective false): routes are skipped.
  const off = await analyze(root, undefined, { allowRoute: false });
  assert.equal(off.counts.skipped, 1);
  // Same staged archive, other permission: recomputed, not served from the cache.
  const on = await analyze(root, undefined, { allowRoute: true });
  assert.equal(on.counts.skipped, 0);
  assert.equal(on.counts.files, 2);
  // Applying with a different permission than the analysis is refused.
  assert.equal(await failCode(apply(root, `import ${on.sha8}`, undefined, { allowRoute: false })), 'NOT_ANALYZED');
  const again = await analyze(root, undefined, { allowRoute: false });
  await apply(root, `import ${again.sha8}`, undefined, { allowRoute: false });
  assert.ok(!fs.existsSync(path.join(root, '+route.ts')));
  assert.ok(fs.existsSync(path.join(root, 'ok.gmi')));
});
test('wrong confirmation, wrong sha, expired staging', async () => {
  makeSite();
  const before = hashTree();
  const a = await analyzed(archive());
  assert.equal(await failCode(apply(root, 'import 00000000')), 'CONFIRM');
  assert.equal(await failCode(apply(root, '')), 'CONFIRM');
  assert.equal(await failCode(apply(root, `import ${a.sha8} `)), 'CONFIRM');
  const swap = spawnSync('xz', ['--compress', '--stdout', '--check=none'], { input: archive() });
  fs.writeFileSync(path.join(work(), 'archive.tar.xz'), swap.stdout);
  assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'MISMATCH');
  assert.equal(hashTree(), before);
  assert.deepEqual(fs.readdirSync(work()).sort(), ['archive.tar.xz']);
  const t0 = Date.now();
  env.now = () => t0 + env.cfg.stageTtlMs + 1;
  assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'EXPIRED');
  assert.equal(getStaged(), null);
  assert.equal(fs.existsSync(path.join(work(), 'archive.tar.xz')), false);
  assert.equal(await failCode(analyze(root)), 'EXPIRED');
});
test('getStaged() deletes an archive older than the TTL', async () => {
  await stage(archive());
  assert.ok(getStaged());
  const t0 = Date.now();
  env.now = () => t0 + env.cfg.stageTtlMs + 1;
  assert.equal(getStaged(), null);
  assert.equal(fs.existsSync(path.join(work(), 'archive.tar.xz')), false);
});
test('a second apply or upload while busy is refused', async () => {
  makeSite();
  const a = await analyzed(archive());
  const first = apply(root, `import ${a.sha8}`);
  assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'BUSY');
  assert.equal(await failCode(beginUpload(root)), 'BUSY');
  assert.equal(await failCode(analyze(root)), 'BUSY');
  assert.equal(await failCode(discard(root)), 'BUSY');
  await first;
  const up = await beginUpload(root);
  assert.equal(await failCode(beginUpload(root)), 'BUSY');
  await up.abort();
  assert.deepEqual(fs.readdirSync(work()).filter((f) => f.endsWith('.part')), []);
  const again = await beginUpload(root);
  await again.abort();
});
test('abort before the first journal entry stops the apply; afterwards it is ignored', async () => {
  makeSite();
  const before = hashTree();
  const a = await analyzed(archive());
  const early = new AbortController();
  early.abort();
  assert.equal(await failCode(apply(root, `import ${a.sha8}`, early.signal)), 'ABORTED');
  assert.equal(hashTree(), before);
  for (const f of ['stage', 'trash', 'journal']) assert.equal(fs.existsSync(path.join(work(), f)), false, f);
  const late = new AbortController();
  env.fsOps = {
    ...realOps,
    mkdir: (p, m) => {
      late.abort();
      return realOps.mkdir(p, m);
    },
  };
  const r = await apply(root, `import ${a.sha8}`, late.signal);
  assert.equal(r.files, 3);
  assert.equal(fs.readFileSync(path.join(root, 'index.gmi'), 'utf-8'), 'new index');
});
test('upload commit rejects non-xz bytes and deletes them', async () => {
  const up = await beginUpload(root);
  await up.fh.write(Buffer.from('this is not xz data'));
  assert.equal(await failCode(up.commit()), 'NOT_XZ');
  assert.deepEqual(fs.readdirSync(work()), []);
  assert.equal(getStaged(), null);
  const short = await beginUpload(root);
  await short.fh.write(Buffer.from([0xfd, 0x37]));
  assert.equal(await failCode(short.commit()), 'NOT_XZ');
});
test('a new upload replaces an unapplied archive and its analysis', async () => {
  const a = await analyzed(T.tar(T.file('one', '1')));
  await stage(T.tar(T.file('two', '2'), T.file('three', '3')));
  const b = await analyze(root);
  assert.notEqual(a.sha8, b.sha8);
  assert.equal(b.counts.files, 2);
  assert.equal(await failCode(apply(root, `import ${a.sha8}`)), 'CONFIRM');
  await discard(root);
  assert.equal(getStaged(), null);
});
test('analysis writes nothing outside the work dir', async () => {
  makeSite();
  const before = hashTree();
  await stage(archive());
  const a = await analyze(root);
  assert.equal(a.counts.overwrite, 2);
  assert.equal(a.counts.created, 1);
  assert.equal(hashTree(), before);
  assert.deepEqual(fs.readdirSync(work()), ['archive.tar.xz']);
  assert.equal((await analyze(root)).sha8, a.sha8);
});
