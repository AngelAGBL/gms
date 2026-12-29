import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { connect, titan, titanLine } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';
import * as tb from './tar-builder.ts';
// The rollback path of the apply (a failure at every step restores a byte-identical tree) needs fault
// injection, so it is covered in tests/import.test.ts, not here.
type Cert = { cert: string; key: string; fp: string };
let haveTools = true;
try {
  for (const b of ['tar', 'xz', 'pgrep']) execFileSync(b, ['--version'], { stdio: 'ignore' });
} catch {
  haveTools = false;
  console.error('\n!!! tar, xz or pgrep not found: import integration tests are SKIPPED !!!\n');
}
const BACKUP_URL = `/admin/backup/public-${new Date().toISOString().slice(0, 10)}.tar.xz`;
const TOKEN = 'integration-token-0123456789';
/** Hash of every regular file, ignoring the reserved work files (`.tmp-titan-*`). */
function hashTree(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const visit = (rel: string) => {
    for (const name of fs.readdirSync(path.join(dir, rel)).sort()) {
      if (name.startsWith('.tmp-titan-')) continue;
      const r = rel ? `${rel}/${name}` : name;
      const st = fs.lstatSync(path.join(dir, r));
      if (st.isDirectory()) visit(r);
      else if (st.isFile()) out[r] = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, r))).digest('hex');
    }
  };
  visit('');
  return out;
}
const children = (pid: number): string => {
  try {
    return execFileSync('pgrep', ['-P', String(pid)]).toString().trim();
  } catch {
    return '';
  }
};
const until = async (fn: () => boolean, ms = 10_000, step = 100) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return true;
    await new Promise((r) => setTimeout(r, step));
  }
  return fn();
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const archive = (...parts: Buffer[]) => tb.xz(tb.tar(...parts));
const sha8 = (data: Buffer) => crypto.createHash('sha256').update(data).digest('hex').slice(0, 8);
/** Writes a tar.xz with one `n`-byte file of zeros without holding it in memory. */
async function bigArchive(file: string, n: number): Promise<void> {
  const xz = spawn('xz', ['--compress', '--stdout', '-0'], { stdio: ['pipe', 'pipe', 'ignore'] });
  const out = fs.createWriteStream(file);
  xz.stdout.pipe(out);
  const done = new Promise<void>((resolve) => out.once('close', () => resolve()));
  xz.stdin.write(tb.header({ name: 'big/zeros.bin', size: n }));
  const chunk = Buffer.alloc(1 << 20);
  for (let left = n; left > 0; left -= chunk.length) {
    if (!xz.stdin.write(left >= chunk.length ? chunk : chunk.subarray(0, left))) await new Promise((r) => xz.stdin.once('drain', r));
  }
  xz.stdin.end(Buffer.concat([Buffer.alloc((512 - (n % 512)) % 512), tb.end(), Buffer.alloc(8192)]));
  await done;
}
for (const mode of ['normal', 'proxy'] as const) {
  describe(`import integration (${mode} mode)`, { skip: skip || (haveTools ? false : 'tar, xz or pgrep missing') }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-iimp-'));
    let main: Server, route: Server, small: Server, ttl: Server, off: Server, source: Server, big: Server;
    let rootCert: Cert, strangerCert: Cert;
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { conn, G } = makeClient(mode, () => main);
    const page = async (s: Server = main) => (await G('/admin/import', cert(rootCert), s)).body.toString();
    const up = (data: Buffer, s: Server = main, extra: Record<string, unknown> = {}) =>
      titan({ ...conn(s), path: '/admin/import', data, ...cert(rootCert), ...extra } as never);
    const confirmUrl = (hash: string) => `/admin/import/apply?${encodeURIComponent(`import ${hash}`)}`;
    /** Uploads, expects 30, and returns the short hash shown by the preview. */
    const stage = async (data: Buffer, s: Server = main) => {
      const res = await up(data, s);
      assert.equal(res.status, 30, res.header);
      return sha8(data);
    };
    const discard = async (s: Server = main) => assert.equal((await G('/admin/import/discard', cert(rootCert), s)).status, 30);
    const invalidCode = async (data: Buffer, s: Server = main): Promise<string> => {
      await stage(data, s);
      const body = await page(s);
      const m = /Invalid archive \(code (\w+), entry (-?\d+)\)/.exec(body);
      assert.ok(m, body);
      assert.ok(!body.includes('/admin/import/apply'), 'no apply link for an invalid archive');
      await discard(s);
      return m[1];
    };
    const partFiles = (s: Server) => {
      const dir = path.join(s.pub, '.tmp-titan-import');
      return fs.existsSync(dir) ? fs.readdirSync(dir).filter((n) => n.endsWith('.part')) : [];
    };
    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      [rootCert, strangerCert] = ['root', 'stranger'].map((n) => makeCert(tmpRoot, n)) as Cert[];
      const env = {
        ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
        ADMIN_CERT_FINGERPRINTS: rootCert.fp,
        ADMIN_TOKEN: TOKEN,
      };
      main = await startServer(env, tmpRoot, 'main', serverCert);
      route = await startServer({ ...env, IMPORT_ALLOW_ROUTE_FILES: 'true' }, tmpRoot, 'route', serverCert);
      small = await startServer(
        { ...env, IMPORT_MAX_SIZE: '3000', IMPORT_MAX_ENTRIES: '5', IMPORT_MAX_UNPACKED_BYTES: '1000000' },
        tmpRoot,
        'small',
        serverCert
      );
      ttl = await startServer({ ...env, IMPORT_STAGE_TTL_MS: '1500' }, tmpRoot, 'ttl', serverCert);
      off = await startServer({ ...env, IMPORT_ENABLED: 'false' }, tmpRoot, 'off', serverCert);
      source = await startServer(env, tmpRoot, 'source', serverCert);
      big = await startServer({ ...env, IMPORT_MAX_RATIO: '10000', IMPORT_MAX_FILE_BYTES: '1073741824', IMPORT_TIMEOUT_MS: '120000' }, tmpRoot, 'big', serverCert);
      fs.mkdirSync(path.join(source.pub, 'docs', 'deep'), { recursive: true });
      fs.writeFileSync(path.join(source.pub, 'docs', 'a.gmi'), '# A\nhello\n');
      fs.writeFileSync(path.join(source.pub, 'docs', 'deep', 'b.txt'), 'bbb'.repeat(500));
      fs.writeFileSync(path.join(source.pub, 'img.bin'), crypto.randomBytes(3000));
      fs.writeFileSync(path.join(source.pub, '+route.gmi'), 'reserved source');
      fs.writeFileSync(path.join(source.pub, '.tmp-titan-x'), 'partial upload');
    });
    after(async () => {
      await Promise.all([main, route, small, ttl, off, source, big].map((s) => s?.stop()));
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('round trip: a backup of server A imported into server B; reserved files only with the opt-in', async () => {
      const bk = await G(BACKUP_URL, cert(rootCert), source);
      assert.equal(bk.header, '20 application/x-xz');
      const expected = hashTree(source.pub);
      for (const [srv, withRoute] of [[main, false], [route, true]] as const) {
        const hash = await stage(bk.body, srv);
        const body = await page(srv);
        assert.match(body, new RegExp(`Archive short hash: ${hash}`));
        assert.match(body, /=> \/admin\/import\/apply /);
        assert.match(body, /=> \/admin\/import\/discard /);
        assert.match(body, /Overwrites \d+ files and creates \d+ new ones/);
        if (withRoute) assert.match(body, /IMPORT_ALLOW_ROUTE_FILES is on/);
        else assert.match(body, /Skipped: 1/);
        assert.equal((await G('/admin/import/apply', cert(rootCert), srv)).status, 10);
        const res = await G(confirmUrl(hash), cert(rootCert), srv);
        assert.equal(res.header, '30 /admin/import?done-iapply', res.header);
        const want = { ...expected };
        if (!withRoute) delete want['+route.gmi'];
        assert.deepEqual(hashTree(srv.pub), want);
        const after = await page(srv);
        assert.match((await G('/admin/import?done-iapply', cert(rootCert), srv)).body.toString(), /✔ Import applied\./);
        assert.match(after, /applied, \d+ files/);
        assert.match(after, /No archive is waiting\./);
      }
    });

    test('rejected archives: every unsafe construct makes the whole archive invalid and applies nothing', async () => {
      const before = hashTree(main.pub);
      const cases: Array<[string, Buffer, RegExp]> = [
        ['traversal', archive(tb.file('a.gmi', 'x'), tb.file('../evil.gmi', 'x')), /^BAD_PATH$/],
        ['absolute', archive(tb.file('/etc/evil.gmi', 'x')), /^BAD_PATH$/],
        ['symlink', archive(tb.symlink('l', '/etc')), /^BAD_TYPE$/],
        ['hardlink', archive(tb.file('a.gmi', 'x'), tb.hardlink('b.gmi', 'a.gmi')), /^BAD_TYPE$/],
        ['char device', archive(tb.chardev('dev')), /^BAD_TYPE$/],
        ['fifo', archive(tb.fifo('pipe')), /^BAD_TYPE$/],
        ['ratio bomb', archive(tb.file('zeros.bin', Buffer.alloc(40 * 1024 * 1024))), /^RATIO$/],
        ['random bytes with the xz magic', Buffer.concat([Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), crypto.randomBytes(2000)]), /^(CORRUPT|TRUNCATED)$/],
        ['truncated xz', archive(tb.file('a.gmi', crypto.randomBytes(5000))).subarray(0, 150), /^(CORRUPT|TRUNCATED)$/],
        ['truncated tar', tb.xz(Buffer.concat([tb.file('a.gmi', 'hello'), tb.header({ name: 'b.gmi', size: 5000 })])), /^(TRUNCATED|BAD_TAR|CORRUPT)$/],
      ];
      for (const [name, data, code] of cases) {
        const got = await invalidCode(data);
        assert.match(got, code, name);
        assert.equal(partFiles(main).length, 0);
      }
      assert.deepEqual(hashTree(main.pub), before);
      assert.ok(!fs.existsSync(path.join(main.pub, '..', 'evil.gmi')));
    });

    test('limits: size bomb and entries bomb on the small server, over-size upload answers 59', async () => {
      assert.equal(await invalidCode(archive(tb.file('big.bin', Buffer.alloc(2_000_000))), small), 'TOO_BIG');
      const many = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => tb.file(`f${i}.gmi`, 'x'));
      assert.equal(await invalidCode(archive(...many), small), 'TOO_MANY');
      const res = await up(Buffer.concat([Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), crypto.randomBytes(4000)]), small);
      assert.equal(res.status, 59, res.header);
      assert.equal(partFiles(small).length, 0);
      assert.match(await page(small), /No archive is waiting\./);
    });

    test('not an xz archive and an empty body answer 59 at upload, nothing staged', async () => {
      assert.equal((await up(Buffer.from('this is not an archive at all'))).status, 59);
      assert.equal((await up(zlibGzip())).status, 59);
      assert.equal((await up(Buffer.alloc(0))).status, 59);
      assert.match(await page(), /No archive is waiting\./);
      assert.equal(partFiles(main).length, 0);
    });

    test('reserved names and the root admin folder are skipped; +name is applied only with the opt-in', async () => {
      const data = archive(
        tb.file('ok/page.gmi', '# ok'),
        tb.file('+hook.gmi', 'route code'),
        tb.file('.styles.ts', 'x'),
        tb.file('admin/pwn.gmi', 'x'),
        tb.file('Admin/pwn2.gmi', 'x'),
        tb.file('.tmp-titan-evil', 'x'),
        tb.file('sub/admin/keep.gmi', 'inner admin is fine')
      );
      for (const [srv, withRoute] of [[main, false], [route, true]] as const) {
        const hash = await stage(data, srv);
        const body = await page(srv);
        assert.match(body, /root admin folder: 2/);
        assert.match(body, /temporary \.tmp-titan-\* files: 1/);
        if (!withRoute) assert.match(body, /reserved files \(\+route, \.styles, \.matchers\): 2/);
        else assert.ok(!/reserved files \(/.test(body));
        assert.equal((await G(confirmUrl(hash), cert(rootCert), srv)).status, 30);
        assert.equal(fs.readFileSync(path.join(srv.pub, 'ok/page.gmi'), 'utf8'), '# ok');
        assert.equal(fs.existsSync(path.join(srv.pub, '+hook.gmi')), withRoute);
        assert.equal(fs.existsSync(path.join(srv.pub, '.styles.ts')), withRoute);
        for (const n of ['admin', 'Admin', '.tmp-titan-evil']) assert.ok(!fs.existsSync(path.join(srv.pub, n)), n);
        assert.ok(fs.existsSync(path.join(srv.pub, 'sub/admin/keep.gmi')));
      }
    });

    test('access control: no certificate 60, stranger 61, token alone 60, token with a stranger 61; nothing is staged', async () => {
      const data = archive(tb.file('x.gmi', 'x'));
      const strangerOpts = cert(strangerCert);
      assert.equal((await G('/admin/import')).status, 60);
      assert.equal((await G('/admin/import/apply')).status, 60);
      assert.equal((await G('/admin/import/discard')).status, 60);
      assert.equal((await G('/admin/import', strangerOpts)).status, 61);
      assert.equal((await G('/admin/import/apply', strangerOpts)).status, 61);
      assert.equal((await G('/admin/import/discard', strangerOpts)).status, 61);
      assert.equal((await G('/admin/import/backup/pre-import-20240101-000000.tar.xz', strangerOpts)).status, 61);
      assert.equal((await titan({ ...conn(main), path: '/admin/import', data })).status, 60);
      assert.equal((await titan({ ...conn(main), path: '/admin/import', data, ...strangerOpts })).status, 61);
      assert.equal((await titan({ ...conn(main), path: '/admin/import', data, token: TOKEN })).status, 60);
      assert.equal((await titan({ ...conn(main), path: '/admin/import', data, token: TOKEN, ...strangerOpts })).status, 61);
      assert.equal((await titan({ ...conn(main), path: '/admin/import', data, token: 'wrong-wrong-wrong-wrong', ...strangerOpts })).status, 61);
      assert.match(await page(), /No archive is waiting\./);
      assert.equal(partFiles(main).length, 0);
    });

    test('Titan paths: a named upload is accepted, other admin/import paths and a disabled import answer 50', async () => {
      const data = archive(tb.file('named/x.gmi', 'x'));
      const named = await titan({ ...conn(main), path: '/admin/import/my-site_1.0.tar.xz', data, ...cert(rootCert) });
      assert.equal(named.status, 30);
      assert.match(named.header, /^30 gemini:\/\/localhost(:\d+)?\/admin\/import$/);
      await discard();
      for (const p of ['/admin/import/site.tar.gz', '/admin/import/a/b.tar.xz', '/admin/Import', '/admin/import/x.tar.xz/y']) {
        assert.equal((await titan({ ...conn(main), path: p, data, ...cert(rootCert) })).status, 50, p);
      }
      assert.equal((await up(data, off)).status, 50);
      assert.match(await page(off), /Import is disabled\./);
      assert.equal((await G('/admin/import/apply', cert(rootCert), off)).status, 50);
      assert.equal((await G('/admin/import/discard', cert(rootCert), off)).status, 50);
      assert.equal((await G('/admin/import/other', cert(rootCert))).status, 51);
      assert.equal((await G('/admin/import/backup', cert(rootCert))).status, 51);
      assert.equal((await G('/admin/import/backup/evil.tar.xz', cert(rootCert))).status, 51);
      assert.equal((await G('/admin/import/backup/pre-import-20240101-000000.tar.xz', cert(rootCert))).status, 51);
    });

    test('a second upload while one is in flight answers 40, apply during an upload answers 40, a client disconnect leaves no .part', async () => {
      const data = archive(tb.file('keep.gmi', 'keep'));
      const hash = await stage(data);
      const before = hashTree(main.pub);
      const slow = await connect({ ...conn(main), ...cert(rootCert) });
      slow.write(titanLine({ ...conn(main), path: '/admin/import', data: Buffer.alloc(0), declaredSize: 100_000 }));
      slow.write(Buffer.concat([Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), Buffer.alloc(1000)]));
      assert.ok(await until(() => partFiles(main).length === 1, 5000, 20), 'part file exists');
      assert.equal((await up(data)).status, 40);
      assert.equal((await G(confirmUrl(hash), cert(rootCert))).status, 40);
      assert.match(await page(), /An upload is in progress\./);
      assert.deepEqual(hashTree(main.pub), before);
      slow.destroy();
      assert.ok(await until(() => partFiles(main).length === 0), 'part file removed after the disconnect');
      assert.equal((await up(data)).status, 30, 'the next upload works');
      await discard();
    });

    test('a wrong or missing confirmation answers 59 and changes nothing; the right one applies, backs up and offers the backup', async () => {
      await fs.promises.writeFile(path.join(main.pub, 'over.gmi'), 'OLD CONTENT');
      const data = archive(tb.file('over.gmi', 'NEW CONTENT'), tb.file('fresh/new.gmi', 'fresh'));
      const hash = await stage(data);
      const before = hashTree(main.pub);
      const prompt = await G('/admin/import/apply', cert(rootCert));
      assert.equal(prompt.status, 10);
      assert.ok(prompt.header.includes(hash));
      for (const wrong of ['yes', 'import', `import ${hash.replace(/./, (c) => (c === 'a' ? 'b' : 'a'))}`, `Import ${hash}`, `import ${hash} `.repeat(2)]) {
        const res = await G(`/admin/import/apply?${encodeURIComponent(wrong)}`, cert(rootCert));
        assert.equal(res.status, 59, wrong);
      }
      assert.deepEqual(hashTree(main.pub), before);
      assert.match(await page(), new RegExp(`Archive short hash: ${hash}`), 'still staged');
      assert.equal((await G(confirmUrl(hash), cert(rootCert))).header, '30 /admin/import?done-iapply');
      assert.equal(fs.readFileSync(path.join(main.pub, 'over.gmi'), 'utf8'), 'NEW CONTENT');
      assert.equal(fs.readFileSync(path.join(main.pub, 'fresh/new.gmi'), 'utf8'), 'fresh');
      const body = await page();
      const link = /=> (\/admin\/import\/backup\/pre-import-\d{8}-\d{6}\.tar\.xz) /.exec(body);
      assert.ok(link, body);
      const dl = await G(link[1], cert(rootCert));
      assert.equal(dl.header, '20 application/x-xz');
      const f = path.join(tmpRoot, `pre-${mode}.tar.xz`);
      fs.writeFileSync(f, dl.body);
      const dest = path.join(tmpRoot, `pre-${mode}`);
      fs.mkdirSync(dest);
      execFileSync('tar', ['-xJf', f, '-C', dest]);
      assert.equal(fs.readFileSync(path.join(dest, 'over.gmi'), 'utf8'), 'OLD CONTENT');
      assert.ok(!fs.existsSync(path.join(dest, 'fresh')));
      assert.equal((await G(link[1])).status, 60);
      // The archive was consumed: applying again finds nothing.
      assert.equal((await G(confirmUrl(hash), cert(rootCert))).status, 40);
    });

    test('an unapplied archive expires: the page says so and apply answers 40', async () => {
      const data = archive(tb.file('late.gmi', 'late'));
      const hash = await stage(data, ttl);
      assert.match(await page(ttl), /Archive short hash/);
      await sleep(2000);
      assert.equal((await G(confirmUrl(hash), cert(rootCert), ttl)).status, 40);
      assert.match(await page(ttl), /expired/);
      assert.ok(!fs.existsSync(path.join(ttl.pub, 'late.gmi')));
      assert.ok(!fs.existsSync(path.join(ttl.pub, '.tmp-titan-import', 'archive.tar.xz')));
    });

    test('a disconnect during analysis or apply kills xz, leaves no stage dir and does not touch the site', async () => {
      const file = path.join(tmpRoot, `big-${mode}.tar.xz`);
      await bigArchive(file, 400 * 1024 * 1024);
      const data = fs.readFileSync(file);
      assert.ok(data.length < 3_000_000, 'the archive is small, the content is not');
      const hash = await stage(data, big);
      const before = hashTree(big.pub);
      const work = path.join(big.pub, '.tmp-titan-import');
      const pid = big.proc.pid!;
      // Analysis (page): disconnect as soon as xz runs.
      let s = await connect({ ...conn(big), ...cert(rootCert) });
      s.write('gemini://localhost/admin/import\r\n');
      assert.ok(await until(() => children(pid) !== '', 15_000, 10), 'xz is running during the analysis');
      s.destroy();
      assert.ok(await until(() => children(pid) === ''), 'no child left after the analysis disconnect');
      // The lock is released: the full analysis now completes and is cached.
      assert.match(await page(big), new RegExp(`Archive short hash: ${hash}`));
      // Apply: disconnect during the extraction.
      s = await connect({ ...conn(big), ...cert(rootCert) });
      s.write(`gemini://localhost${confirmUrl(hash)}\r\n`);
      assert.ok(await until(() => children(pid) !== '', 15_000, 10), 'xz is running during the extraction');
      s.destroy();
      assert.ok(await until(() => children(pid) === '', 15_000), 'no child left after the apply disconnect');
      assert.ok(await until(() => !fs.existsSync(path.join(work, 'stage'))), 'stage dir removed');
      assert.deepEqual(hashTree(big.pub), before);
      assert.ok(!fs.existsSync(path.join(big.pub, 'big')));
      assert.equal((await G('/admin/import/discard', cert(rootCert), big)).status, 30);
      assert.match(await page(big), /No archive is waiting\./);
    });

    test('the output has no fingerprints, tokens, file names or entry names', async () => {
      const secretName = 'secret-entry-name-7431.gmi';
      const data = archive(tb.file(`dir-7431/${secretName}`, 'x'), tb.file('+secret-route-7431.gmi', 'x'));
      const hash = await stage(data);
      await page();
      await G(confirmUrl(hash), cert(rootCert));
      await G('/admin/import', cert(strangerCert));
      const hex = rootCert.fp.replace(/:/g, '');
      for (const srv of [main, route, small, ttl, big]) {
        const out = srv.output();
        for (const secret of [rootCert.fp, hex, hex.toLowerCase(), strangerCert.fp, strangerCert.fp.replace(/:/g, ''), TOKEN, secretName, 'secret-route-7431', 'dir-7431', 'evil.gmi', 'pwn']) {
          assert.ok(!out.includes(secret), secret);
        }
      }
      assert.match(main.output(), /Titan import upload: \d+ bytes via cert/);
      assert.match(main.output(), /Import applied: \d+ files, \d+ dirs, \d+ overwritten/);
      assert.match(main.output(), /Import: enabled/);
      assert.match(route.output(), /IMPORT_ALLOW_ROUTE_FILES=true/);
      assert.ok(!main.output().includes('IMPORT_ALLOW_ROUTE_FILES=true'));
    });
  });
}
function zlibGzip(): Buffer {
  return Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}
