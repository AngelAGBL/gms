import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ImportError,
  classifyImportPath,
  computeUnpackedLimit,
  parseTar,
  readXz,
  type ImportLimits,
  type ParseProgress,
  type TarSink,
} from '../src/services/import-tar.ts';
import * as T from './tar-builder.ts';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-itar-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const limits = (o: Partial<ImportLimits> = {}): ImportLimits => ({
  compressedSize: 1000,
  maxUnpackedBytes: 1024 ** 3,
  maxFileBytes: 256 * 1024 ** 2,
  maxEntries: 1000,
  maxRatio: 200,
  timeoutMs: 20_000,
  allowRoute: false,
  ...o,
});

async function* chunks(buf: Buffer, size = 700): AsyncGenerator<Buffer> {
  for (let i = 0; i < buf.length; i += size) yield buf.subarray(i, i + size);
}

interface Result {
  events: string[];
  files: Record<string, string>;
  error?: ImportError;
  progress: ParseProgress;
}

async function run(buf: Buffer, o: Partial<ImportLimits> = {}): Promise<Result> {
  const events: string[] = [];
  const files: Record<string, string> = {};
  let cur = '';
  const sink: TarSink = {
    dir: (p) => void events.push(`dir:${p}`),
    fileStart: (p) => {
      cur = p;
      files[p] = '';
      events.push(`file:${p}`);
    },
    fileData: (c) => void (files[cur] += c.toString()),
    fileEnd: () => {},
    skipped: (reason, p) => void events.push(`skip:${reason}:${p}`),
  };
  const progress = { ended: false };
  try {
    await parseTar(chunks(buf), sink, limits(o), progress);
    return { events, files, progress };
  } catch (e) {
    assert.ok(e instanceof ImportError, `unexpected error ${String(e)}`);
    return { events, files, error: e, progress };
  }
}

const code = async (buf: Buffer, o: Partial<ImportLimits> = {}) => (await run(buf, o)).error?.code ?? 'ok';

test('classifyImportPath table', () => {
  const c = (p: string, o: { allowRoute?: boolean; isDir?: boolean } = {}) => {
    const r = classifyImportPath(p, { allowRoute: o.allowRoute ?? false, isDir: o.isDir });
    return r.kind === 'ok' ? 'ok' : r.kind === 'skip' ? `skip:${r.reason}` : 'invalid';
  };
  assert.equal(c('a/b.gmi'), 'ok');
  assert.equal(c('caf\u00e9/\u00f1and\u00fa.gmi'), 'ok');
  assert.equal(c('./a'), 'ok');
  assert.equal(c('./a/', { isDir: true }), 'ok');
  assert.equal(c('./', { isDir: true }), 'skip:ROOT');
  assert.equal(c('../a'), 'invalid');
  assert.equal(c('a/../b'), 'invalid');
  assert.equal(c('a/..'), 'invalid');
  assert.equal(c('/etc/passwd'), 'invalid');
  assert.equal(c('a//b'), 'invalid');
  assert.equal(c('//a'), 'invalid');
  assert.equal(c('a/./b'), 'invalid');
  assert.equal(c('a\\b'), 'invalid');
  assert.equal(c('a\u0001b'), 'invalid');
  assert.equal(c('a\u007fb'), 'invalid');
  assert.equal(c('a\u0085b'), 'invalid');
  assert.equal(c('a\u202eb'), 'invalid');
  assert.equal(c('a\u2028b'), 'invalid');
  assert.equal(c('a\uFFFDb'), 'invalid');
  assert.equal(c('a/'), 'invalid', 'trailing slash on a file');
  assert.equal(c(''), 'invalid');
  assert.equal(c('x'.repeat(513)), 'invalid');
  assert.equal(c(Array(100).fill('abcde').join('/').slice(0, 512)), 'invalid');
  assert.equal(c('x'.repeat(256)), 'invalid');
  assert.equal(c('x'.repeat(255)), 'ok');
  assert.equal(c(Array(10).fill('d').join('/')), 'ok');
  assert.equal(c(Array(11).fill('d').join('/')), 'invalid');
  // structural violations win over skip rules
  assert.equal(c('admin/../x'), 'invalid');
  assert.equal(c('+x/../y'), 'invalid');
  // policy skips
  assert.equal(c('+x'), 'skip:RESERVED_ROUTE');
  assert.equal(c('a/+x'), 'skip:RESERVED_ROUTE');
  assert.equal(c('+dir/a'), 'skip:RESERVED_ROUTE');
  assert.equal(c('.styles.ts'), 'skip:RESERVED_ROUTE');
  assert.equal(c('a/.matchers.mjs'), 'skip:RESERVED_ROUTE');
  assert.equal(c('.styles.css'), 'ok');
  assert.equal(c('Admin/x'), 'skip:ADMIN_ROOT');
  assert.equal(c('ADMIN', { isDir: true }), 'skip:ADMIN_ROOT');
  assert.equal(c('admin'), 'skip:ADMIN_ROOT');
  assert.equal(c('sub/admin/x'), 'ok');
  assert.equal(c('.tmp-titan-x'), 'skip:TEMP');
  assert.equal(c('a/.tmp-titan-import/b'), 'skip:TEMP');
  // opt-in applies only to route files
  assert.equal(c('+x', { allowRoute: true }), 'ok');
  assert.equal(c('.styles.ts', { allowRoute: true }), 'ok');
  assert.equal(c('.matchers.mjs', { allowRoute: true }), 'ok');
  assert.equal(c('admin/x', { allowRoute: true }), 'skip:ADMIN_ROOT');
  assert.equal(c('.tmp-titan-x', { allowRoute: true }), 'skip:TEMP');
});

test('classifyImportPath skips only the configured admin root', () => {
  const k = (p: string) => {
    const r = classifyImportPath(p, { allowRoute: false, adminPath: 'panel' });
    return r.kind === 'ok' ? 'ok' : r.kind === 'skip' ? `skip:${r.reason}` : 'invalid';
  };
  assert.equal(k('Panel/x'), 'skip:ADMIN_ROOT');
  assert.equal(k('admin/x'), 'ok');
});
test('computeUnpackedLimit uses the smaller of the cap and the ratio bound', () => {
  const l = { maxUnpackedBytes: 1024 ** 3, maxRatio: 200 };
  assert.deepEqual(computeUnpackedLimit(100, l), { limit: 16 * 1024 ** 2, code: 'RATIO' });
  assert.deepEqual(computeUnpackedLimit(1024 ** 2, l), { limit: 200 * 1024 ** 2, code: 'RATIO' });
  assert.deepEqual(computeUnpackedLimit(100 * 1024 ** 2, l), { limit: 1024 ** 3, code: 'TOO_BIG' });
  assert.deepEqual(computeUnpackedLimit(100, { maxUnpackedBytes: 1024, maxRatio: 200 }), {
    limit: 1024,
    code: 'TOO_BIG',
  });
});

test('regular files, directories and implicit parents', async () => {
  const r = await run(
    T.tar(T.dir('./'), T.dir('./a'), T.file('./a/x.gmi', 'hello'), T.file('b/y.gmi', 'x'.repeat(600)), T.file('empty'))
  );
  assert.equal(r.error, undefined);
  assert.ok(r.progress.ended);
  assert.deepEqual(r.events, ['dir:a', 'file:a/x.gmi', 'file:b/y.gmi', 'file:empty']);
  assert.equal(r.files['a/x.gmi'], 'hello');
  assert.equal(r.files['b/y.gmi'].length, 600);
  assert.equal(r.files['empty'], '');
});

test('policy skips are reported and their data is consumed', async () => {
  const r = await run(
    T.tar(T.file('+x', 'code'), T.dir('admin'), T.file('admin/a', 'q'), T.file('.tmp-titan-z', 'z'), T.file('ok', 'k'))
  );
  assert.equal(r.error, undefined);
  assert.deepEqual(r.events, [
    'skip:RESERVED_ROUTE:+x',
    'skip:ADMIN_ROOT:admin',
    'skip:ADMIN_ROOT:admin/a',
    'skip:TEMP:.tmp-titan-z',
    'file:ok',
  ]);
  const on = await run(T.tar(T.file('+x', 'code')), { allowRoute: true });
  assert.deepEqual(on.events, ['file:+x']);
});

test('every non-file type makes the archive invalid', async () => {
  assert.equal(await code(T.tar(T.symlink('l', 'x'))), 'BAD_TYPE');
  assert.equal(await code(T.tar(T.hardlink('h', 'x'))), 'BAD_TYPE');
  assert.equal(await code(T.tar(T.chardev('c'))), 'BAD_TYPE');
  assert.equal(await code(T.tar(T.blockdev('b'))), 'BAD_TYPE');
  assert.equal(await code(T.tar(T.fifo('f'))), 'BAD_TYPE');
  for (const type of ['7', 'K', 'S', 'D', 'M', 'N', 'V', 'Z']) {
    assert.equal(await code(T.tar(T.entry({ name: 'x', type }))), 'BAD_TYPE', type);
  }
  // nothing after the bad entry is reported
  const r = await run(T.tar(T.file('a', '1'), T.symlink('l', 'x'), T.file('b', '2')));
  assert.deepEqual(r.events, ['file:a']);
});

test('path violations inside an archive are BAD_PATH', async () => {
  for (const name of ['../x', '/abs', 'a//b', 'a/./b', 'a\\b', 'a\u202eb']) {
    assert.equal(await code(T.tar(T.entry({ name }, Buffer.from('x')))), 'BAD_PATH', name);
  }
  assert.equal(await code(T.tar(T.gnuLong('x'.repeat(513)), T.file('short'))), 'BAD_PATH');
  assert.equal(await code(T.tar(T.gnuLong('../escape'), T.file('short'))), 'BAD_PATH');
  assert.equal(await code(T.tar(T.pax({ path: '../escape' }), T.file('short'))), 'BAD_PATH');
  assert.equal(await code(T.tar(T.entry({ rawName: Buffer.from([0x62, 0xff, 0xfe]) }))), 'BAD_PATH');
  assert.equal(await code(T.tar(T.file(Array(11).fill('d').join('/') + '/f'))), 'BAD_PATH');
  assert.equal(await code(T.tar(T.file('+x/../y'))), 'BAD_PATH');
});

test('long names via GNU L and via pax round-trip', async () => {
  const long = Array(4).fill('d'.repeat(60)).join('/') + '/file.gmi';
  assert.ok(long.length > 100);
  const viaL = await run(T.tar(T.gnuLong(long), T.file('short', 'L')));
  assert.deepEqual(viaL.events, [`file:${long}`]);
  assert.equal(viaL.files[long], 'L');
  const viaP = await run(T.tar(T.pax({ path: long }), T.file('short', 'P')));
  assert.deepEqual(viaP.events, [`file:${long}`]);
  assert.equal(viaP.files[long], 'P');
  const uni = 'caf\u00e9/\u00f1and\u00fa.gmi';
  assert.deepEqual((await run(T.tar(T.pax({ path: uni }), T.file('s', 'u')))).events, [`file:${uni}`]);
});

test('ustar prefix is used only with the ustar magic', async () => {
  const withPrefix = (magic: 'ustar' | 'gnu' | 'none') =>
    run(T.tar(T.entry({ name: 'f.gmi', prefix: 'pre/dir', magic }, Buffer.from('x'))));
  assert.deepEqual((await withPrefix('ustar')).events, ['file:pre/dir/f.gmi']);
  assert.deepEqual((await withPrefix('gnu')).events, ['file:f.gmi']);
  assert.deepEqual((await withPrefix('none')).events, ['file:f.gmi']);
});

test('pax global headers are ignored, pax size overrides, sparse is rejected', async () => {
  const g = await run(T.tar(T.pax({ path: '../evil' }, 'g'), T.file('a', 'x')));
  assert.deepEqual(g.events, ['file:a']);
  const sized = await run(T.tar(T.pax({ size: '3' }), T.entry({ name: 'a', size: 0 }, Buffer.from('abc'))));
  assert.equal(sized.files['a'], 'abc');
  assert.equal(await code(T.tar(T.pax({ 'GNU.sparse.major': '1' }), T.file('a'))), 'BAD_TYPE');
  assert.equal(await code(T.tar(T.pax({ 'GNU.sparse.size': '1' }, 'g'), T.file('a'))), 'BAD_TYPE');
  assert.equal(await code(T.tar(T.pax({ size: '-1' }), T.file('a'))), 'BAD_TAR');
});

test('metadata sizes are capped and malformed metadata is rejected', async () => {
  const hugeL = T.entry({ name: '././@LongLink', type: 'L' }, Buffer.alloc(4097, 0x61));
  assert.equal(await code(T.tar(hugeL, T.file('a'))), 'BAD_TAR');
  const hugeX = T.entry({ name: 'PaxHeader', type: 'x' }, Buffer.alloc(65537, 0x61));
  assert.equal(await code(T.tar(hugeX, T.file('a'))), 'BAD_TAR');
  assert.equal(await code(T.tar(T.entry({ name: 'x', type: 'x' }, Buffer.from('zz path=a\n')), T.file('a'))), 'BAD_TAR');
  assert.equal(await code(T.tar(T.gnuLong('a'), T.gnuLong('b'), T.file('c'))), 'BAD_TAR');
  assert.equal(await code(T.tar(T.gnuLong('a'))), 'BAD_TAR', 'metadata followed by the end');
});

test('duplicates and file/dir clashes', async () => {
  assert.equal(await code(T.tar(T.file('a', '1'), T.file('a', '2'))), 'DUPLICATE');
  assert.equal(await code(T.tar(T.dir('d'), T.dir('d'))), 'DUPLICATE');
  assert.equal(await code(T.tar(T.file('./a'), T.file('a'))), 'DUPLICATE');
  assert.equal(await code(T.tar(T.file('a'), T.file('a/b'))), 'CONFLICT');
  assert.equal(await code(T.tar(T.file('a'), T.dir('a'))), 'CONFLICT');
  assert.equal(await code(T.tar(T.dir('a'), T.file('a'))), 'CONFLICT');
  assert.equal(await code(T.tar(T.file('a/b'), T.file('a'))), 'CONFLICT');
  assert.equal(await code(T.tar(T.file('a/b/c'), T.dir('a'), T.file('a/d'))), 'ok');
});

test('header validation: dir size, checksum, octal, base-256', async () => {
  assert.equal(await code(T.tar(T.entry({ name: 'd/', type: '5', size: 5 }, Buffer.from('12345')))), 'BAD_TAR');
  assert.equal(await code(T.tar(T.entry({ name: 'd/', size: 0 }))), 'BAD_PATH', 'type 0 with a trailing slash is a bad file name');
  assert.equal(await code(T.tar(T.entry({ name: 'a', badChecksum: true }, Buffer.from('x')))), 'BAD_TAR');
  assert.equal(await code(T.tar(T.entry({ name: 'a', size: '0000000089\0\0' }))), 'BAD_TAR');
  const b256 = T.header({ name: 'a' });
  b256[124] = 0x80;
  // recompute checksum for the modified header
  b256.fill(0x20, 148, 156);
  let sum = 0;
  for (const x of b256) sum += x;
  b256.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
  assert.equal(await code(T.tar(b256)), 'BAD_TAR');
  // a NUL typeflag with a trailing slash is a directory, without one a file
  const nul = (name: string) => T.entry({ name, type: '\0' });
  assert.deepEqual((await run(T.tar(nul('d/'), nul('f')))).events, ['dir:d', 'file:f']);
  // bytes after the name's NUL must be NUL
  const dirty = T.header({ name: 'a' });
  dirty[10] = 0x62;
  dirty.fill(0x20, 148, 156);
  sum = 0;
  for (const x of dirty) sum += x;
  dirty.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
  assert.equal(await code(T.tar(dirty)), 'BAD_TAR');
});

test('end of archive: truncation, missing end blocks, trailing data', async () => {
  const good = T.tar(T.file('a', 'x'.repeat(700)));
  assert.equal(await code(good), 'ok');
  assert.equal(await code(good.subarray(0, 512 + 100)), 'TRUNCATED', 'inside file data');
  assert.equal(await code(good.subarray(0, 300)), 'TRUNCATED', 'inside a header');
  assert.equal(await code(Buffer.concat([T.file('a', 'x')])), 'TRUNCATED', 'no end blocks');
  assert.equal(await code(Buffer.concat([T.file('a', 'x'), T.end(1)])), 'TRUNCATED', 'one end block');
  assert.equal(await code(Buffer.alloc(0)), 'TRUNCATED');
  const garbage = Buffer.concat([good, Buffer.from('x')]);
  assert.equal(await code(garbage), 'BAD_TAR');
  const farGarbage = Buffer.concat([T.file('a'), T.end(), Buffer.alloc(100_000), Buffer.from([1])]);
  assert.equal(await code(farGarbage), 'BAD_TAR');
  assert.equal(await code(Buffer.concat([T.file('a'), T.end(), T.end(4)])), 'ok');
  assert.equal(await code(Buffer.concat([T.file('a'), T.end(1), T.file('b')])), 'BAD_TAR', 'one end block then data');
});

test('declared size over the limit is rejected before data is consumed', async () => {
  let pulled = 0;
  async function* endless(): AsyncGenerator<Buffer> {
    yield T.header({ name: 'big', size: 100 * 1024 ** 2 });
    for (;;) {
      pulled++;
      yield Buffer.alloc(65536);
      if (pulled > 10_000) return;
    }
  }
  const sink: TarSink = { dir() {}, fileStart() {}, fileData() {}, fileEnd() {}, skipped() {} };
  await assert.rejects(parseTar(endless(), sink, limits({ maxFileBytes: 1024 ** 3 })), (e: ImportError) => e.code === 'RATIO');
  assert.equal(pulled, 0, 'no data chunk was requested');
  pulled = 0;
  await assert.rejects(
    parseTar(endless(), sink, limits({ maxFileBytes: 1024 ** 3, maxUnpackedBytes: 1024 ** 2 })),
    (e: ImportError) => e.code === 'TOO_BIG'
  );
  assert.equal(pulled, 0);
});

test('limits: sum of sizes, per-file, entries, ratio vs TOO_BIG', async () => {
  const kb = (n: number) => Buffer.alloc(n * 1024, 0x61);
  const two = T.tar(T.file('a', kb(600)), T.file('b', kb(600)));
  assert.equal(await code(two, { maxUnpackedBytes: 1000 * 1024 }), 'TOO_BIG');
  assert.equal(await code(two, { maxUnpackedBytes: 1300 * 1024 }), 'ok');
  assert.equal(await code(T.tar(T.file('a', kb(600))), { maxFileBytes: 500 * 1024 }), 'TOO_BIG');
  // skipped entries count toward the sum
  assert.equal(await code(T.tar(T.file('+x', kb(600)), T.file('a', kb(600))), { maxUnpackedBytes: 1000 * 1024 }), 'TOO_BIG');
  const many = T.tar(...Array.from({ length: 5 }, (_, i) => T.file(`f${i}`, 'x')));
  assert.equal(await code(many, { maxEntries: 5 }), 'ok');
  assert.equal(await code(many, { maxEntries: 4 }), 'TOO_MANY');
  // metadata and skipped headers count too
  assert.equal(await code(T.tar(T.gnuLong('a'.repeat(120)), T.file('s')), { maxEntries: 1 }), 'TOO_MANY');
  assert.equal(await code(T.tar(T.file('+x'), T.file('+y')), { maxEntries: 1 }), 'TOO_MANY');
  // 20 MiB over 16 MiB floor: ratio bound (small archive) vs fixed cap
  const big = T.tar(T.file('a', Buffer.alloc(20 * 1024 ** 2)));
  assert.equal(await code(big, { compressedSize: 1000 }), 'RATIO');
  assert.equal(await code(big, { compressedSize: 1000, maxUnpackedBytes: 10 * 1024 ** 2 }), 'TOO_BIG');
  assert.equal(await code(big, { compressedSize: 1024 ** 2 }), 'ok');
});

// --- readXz -----------------------------------------------------------------

const children = () => {
  const r = spawnSync('pgrep', ['-P', String(process.pid)], { encoding: 'utf8' });
  return r.stdout.trim().split('\n').filter(Boolean);
};
const until = async (fn: () => boolean, ms = 6000) => {
  const t = Date.now();
  while (!fn()) {
    if (Date.now() - t > ms) return false;
    await new Promise((r) => setTimeout(r, 25));
  }
  return true;
};
const write = (name: string, data: Buffer) => {
  const p = path.join(tmp, name);
  fs.writeFileSync(p, data);
  return p;
};
async function runXz(file: string, o: Partial<ImportLimits> = {}, signal?: AbortSignal) {
  const lim = limits({ compressedSize: fs.statSync(file).size, ...o });
  const events: string[] = [];
  const progress = { ended: false };
  const sink: TarSink = {
    dir: (p) => void events.push(`dir:${p}`),
    fileStart: (p) => void events.push(`file:${p}`),
    fileData() {},
    fileEnd() {},
    skipped() {},
  };
  try {
    await parseTar(readXz(file, lim, signal, progress), sink, lim, progress);
    return { events, code: 'ok' };
  } catch (e) {
    assert.ok(e instanceof ImportError, String(e));
    return { events, code: e.code };
  }
}

test('readXz: valid archive round trip', async () => {
  const f = write('ok.tar.xz', T.xz(T.tar(T.dir('a'), T.file('a/x', 'hi'))));
  const r = await runXz(f);
  assert.equal(r.code, 'ok');
  assert.deepEqual(r.events, ['dir:a', 'file:a/x']);
  assert.ok(await until(() => children().length === 0));
});

test('readXz: not xz, empty and short files are NOT_XZ', async () => {
  assert.equal((await runXz(write('plain.tar.xz', T.tar(T.file('a'))))).code, 'NOT_XZ');
  assert.equal((await runXz(write('empty.tar.xz', Buffer.alloc(0)))).code, 'NOT_XZ');
  assert.equal((await runXz(write('short.tar.xz', Buffer.from([0xfd, 0x37])))).code, 'NOT_XZ');
  const gz = spawnSync('gzip', ['-c'], { input: T.tar(T.file('a')) }).stdout;
  assert.equal((await runXz(write('gz.tar.xz', gz))).code, 'NOT_XZ');
  assert.equal(children().length, 0);
});

test('readXz: truncated and corrupt xz', async () => {
  const data = T.tar(T.file('a', Buffer.from(Array.from({ length: 50_000 }, (_, i) => (i * 7919) % 251))));
  const x = T.xz(data);
  assert.equal((await runXz(write('trunc.tar.xz', x.subarray(0, x.length - 40)))).code, 'TRUNCATED');
  assert.equal((await runXz(write('trunc2.tar.xz', x.subarray(0, 100)))).code, 'TRUNCATED');
  const bad = Buffer.from(x);
  bad[Math.floor(bad.length / 2)] ^= 0xff;
  assert.ok(['TRUNCATED', 'CORRUPT', 'BAD_TAR'].includes((await runXz(write('bad.tar.xz', bad))).code));
  // a tar that ends cleanly followed by garbage after the xz stream: xz fails after the end was seen
  const trail = Buffer.concat([T.xz(T.tar(T.file('a', 'x'))), Buffer.from('garbage-after-stream')]);
  assert.ok(['CORRUPT', 'TRUNCATED'].includes((await runXz(write('trail.tar.xz', trail))).code));
  assert.ok(await until(() => children().length === 0));
});

test('readXz: unpacked bomb is stopped by the limits and leaves no child', async () => {
  const f = write('bomb.tar.xz', T.xz(T.tar(T.file('z', Buffer.alloc(40 * 1024 ** 2)))));
  const r = await runXz(f, {});
  assert.equal(r.code, 'RATIO');
  // lying header: tiny declared size but endless zeros after the end blocks hit the stream cap
  const lying = write('lie.tar.xz', T.xz(Buffer.concat([T.tar(T.file('a', 'x')), Buffer.alloc(40 * 1024 ** 2)])));
  const r2 = await runXz(lying, { maxEntries: 10 });
  assert.ok(['RATIO', 'TOO_BIG'].includes(r2.code), r2.code);
  assert.ok(await until(() => children().length === 0));
});

test('readXz: timeout kills xz', async () => {
  const f = write('slow.tar.xz', T.xz(T.tar(T.file('z', Buffer.alloc(30 * 1024 ** 2)))));
  const lim = limits({ compressedSize: 1024 ** 3, timeoutMs: 100 });
  let code = 'ok';
  try {
    for await (const c of readXz(f, lim)) {
      void c;
      await new Promise((r) => setTimeout(r, 150));
    }
  } catch (e) {
    code = (e as ImportError).code;
  }
  assert.equal(code, 'TIMEOUT');
  assert.ok(await until(() => children().length === 0));
});

test('readXz: abort kills xz', async () => {
  const f = write('abort.tar.xz', T.xz(T.tar(T.file('z', Buffer.alloc(30 * 1024 ** 2)))));
  const ac = new AbortController();
  const lim = limits({ compressedSize: 1024 ** 3 });
  let code = 'ok';
  try {
    for await (const c of readXz(f, lim, ac.signal)) {
      void c;
      ac.abort();
      await new Promise((r) => setTimeout(r, 50));
    }
  } catch (e) {
    code = (e as ImportError).code;
  }
  assert.equal(code, 'ABORTED');
  assert.ok(await until(() => children().length === 0));
  // already aborted: nothing is spawned
  const pre = AbortSignal.abort();
  await assert.rejects(readXz(f, lim, pre).next(), (e: ImportError) => e.code === 'ABORTED');
  assert.equal(children().length, 0);
});

test('readXz: consumer stops early without leaving a child', async () => {
  const f = write('early.tar.xz', T.xz(T.tar(T.file('z', Buffer.alloc(30 * 1024 ** 2)))));
  const lim = limits({ compressedSize: 1024 ** 3 });
  for await (const c of readXz(f, lim)) {
    void c;
    break;
  }
  assert.ok(await until(() => children().length === 0));
});
