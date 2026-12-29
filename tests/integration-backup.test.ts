import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { connect } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';

type Cert = { cert: string; key: string; fp: string };
const NAME = `public-${new Date().toISOString().slice(0, 10)}.tar.xz`;
const URL_PATH = `/admin/backup/${NAME}`;

let haveTools = true;
try {
  for (const b of ['tar', 'xz', 'pgrep']) execFileSync(b, ['--version'], { stdio: 'ignore' });
} catch {
  haveTools = false;
  console.error('\n!!! tar, xz or pgrep not found: backup integration tests are SKIPPED !!!\n');
}

function hashTree(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const visit = (rel: string) => {
    for (const name of fs.readdirSync(path.join(dir, rel)).sort()) {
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
const until = async (fn: () => boolean, ms = 8000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return fn();
};

for (const mode of ['normal', 'proxy'] as const) {
  describe(`backup integration (${mode} mode)`, { skip: skip || (haveTools ? false : 'tar, xz or pgrep missing') }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-ibk-'));
    let srv: Server, capped: Server, confirm: Server;
    let rootCert: Cert, strangerCert: Cert;
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { conn, G } = makeClient(mode, () => srv);
    const outside = path.join(tmpRoot, 'outside');

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      [rootCert, strangerCert] = ['root', 'stranger'].map((n) => makeCert(tmpRoot, n)) as Cert[];
      const env = {
        ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
        ADMIN_CERT_FINGERPRINTS: rootCert.fp,
      };
      srv = await startServer(env, tmpRoot, 'main', serverCert);
      capped = await startServer({ ...env, BACKUP_MAX_BYTES: '10' }, tmpRoot, 'capped', serverCert);
      confirm = await startServer({ ...env, BACKUP_CONFIRM_BYTES: '1' }, tmpRoot, 'confirm', serverCert);
      fs.mkdirSync(outside);
      fs.writeFileSync(path.join(outside, 'marker.txt'), 'MARKER-OUTSIDE-PUBLIC');
      for (const s of [srv, capped, confirm]) {
        fs.mkdirSync(path.join(s.pub, 'docs', 'deep'), { recursive: true });
        fs.writeFileSync(path.join(s.pub, 'docs', 'a.gmi'), '# A\nhello\n');
        fs.writeFileSync(path.join(s.pub, 'docs', 'deep', 'b.txt'), 'bbb'.repeat(500));
        fs.writeFileSync(path.join(s.pub, '+route.gmi'), 'reserved source');
        fs.writeFileSync(path.join(s.pub, '.tmp-titan-x'), 'partial upload');
        fs.symlinkSync(outside, path.join(s.pub, 'escape'));
      }
    });
    after(async () => {
      await Promise.all([srv?.stop(), capped?.stop(), confirm?.stop()]);
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    /** Raw request that keeps the socket so a test can disconnect mid-download. */
    const open = async (server: Server) => {
      const s = await connect({ ...conn(server), ...cert(rootCert) });
      s.write(`gemini://localhost${URL_PATH}\r\n`);
      return s;
    };

    test('download extracts and matches public/, without symlink targets or temp files', async () => {
      const res = await G(URL_PATH, cert(rootCert));
      assert.equal(res.header, '20 application/x-xz');
      const archive = path.join(tmpRoot, 'dl.tar.xz');
      fs.writeFileSync(archive, res.body);
      const dest = path.join(tmpRoot, 'extracted');
      fs.mkdirSync(dest);
      execFileSync('tar', ['-xJf', archive, '-C', dest]);
      const got = hashTree(dest);
      const expected = hashTree(srv.pub);
      delete expected['.tmp-titan-x'];
      assert.deepEqual(got, expected);
      assert.ok('+route.gmi' in got);
      assert.ok(!fs.existsSync(path.join(dest, 'escape')));
      assert.ok(!('.tmp-titan-x' in got));
      assert.ok(!res.body.includes('MARKER-OUTSIDE-PUBLIC'));
      fs.rmSync(dest, { recursive: true });
    });

    test('info page shows counts, reserved warning, symlinks and the download link', async () => {
      const res = await G('/admin/backup', cert(rootCert));
      assert.equal(res.status, 20);
      const body = res.body.toString();
      assert.match(body, /^\* Files: \d+ /m);
      assert.match(body, /Includes 1 reserved files/);
      assert.match(body, /Symbolic links skipped: 1/);
      assert.ok(body.includes(`=> /admin/backup/${NAME} `));
      assert.match(body, /=> \/admin\/backup /, 'nav link');
      assert.match((await G('/admin/', cert(rootCert))).body.toString(), /=> \/admin\/backup /);
      assert.match((await G('/admin/files/', cert(rootCert))).body.toString(), /=> \/admin\/backup /);
      assert.match((await G('/admin/help', cert(rootCert))).body.toString(), /\/admin\/backup/);
    });

    test('access control and names', async () => {
      assert.equal((await G(URL_PATH)).status, 60);
      assert.equal((await G('/admin/backup')).status, 60);
      assert.equal((await G(URL_PATH, cert(strangerCert))).status, 61);
      for (const bad of ['/admin/backup/public.tar.xz', '/admin/backup/public-2025-1-1.tar.xz', '/admin/backup/x', `${URL_PATH}/extra`]) {
        assert.equal((await G(bad, cert(rootCert))).status, 51, bad);
      }
    });

    test('BACKUP_MAX_BYTES below the site size answers 50', async () => {
      const res = await G(URL_PATH, cert(rootCert), capped);
      assert.equal(res.status, 50);
    });

    test('BACKUP_CONFIRM_BYTES asks first; yes downloads, other text answers 59', async () => {
      const ask = await G(URL_PATH, cert(rootCert), confirm);
      assert.equal(ask.status, 10);
      assert.match(ask.header, /yes/);
      assert.equal((await G(`${URL_PATH}?no`, cert(rootCert), confirm)).status, 59);
      const ok = await G(`${URL_PATH}?yes`, cert(rootCert), confirm);
      assert.equal(ok.header, '20 application/x-xz');
      assert.ok(ok.body.length > 100);
    });

    test('a disconnect mid-download leaves no tar/xz child and a new backup works', async () => {
      const big = path.join(srv.pub, 'big.bin');
      fs.writeFileSync(big, crypto.randomBytes(20 * 1024 * 1024));
      try {
        const s = await open(srv);
        await new Promise<void>((resolve) => s.once('data', () => resolve()));
        assert.ok(children(srv.proc.pid!) !== '', 'tar/xz running during the download');
        s.destroy();
        assert.ok(await until(() => children(srv.proc.pid!) === ''), 'children of the server are gone');
        assert.ok(await until(() => /Admin backup aborted \(CLIENT\)/.test(srv.output())), 'abort is logged');
        fs.rmSync(big);
        const res = await G(URL_PATH, cert(rootCert));
        assert.equal(res.status, 20);
      } finally {
        fs.rmSync(big, { force: true });
      }
    });

    test('a second concurrent backup answers 40', async () => {
      const big = path.join(srv.pub, 'big.bin');
      fs.writeFileSync(big, crypto.randomBytes(20 * 1024 * 1024));
      try {
        const s = await open(srv);
        await new Promise<void>((resolve) => s.once('data', () => resolve()));
        s.pause();
        const second = await G(URL_PATH, cert(rootCert));
        assert.equal(second.status, 40);
        s.destroy();
        assert.ok(await until(() => children(srv.proc.pid!) === ''));
      } finally {
        fs.rmSync(big, { force: true });
      }
      assert.equal((await G(URL_PATH, cert(rootCert))).status, 20);
    });

    test('the output has no addresses, fingerprints or file names', () => {
      const out = srv.output();
      assert.match(out, /Admin backup: \d+ files, \d+ bytes/);
      const hex = rootCert.fp.replace(/:/g, '');
      for (const secret of [rootCert.fp, hex, hex.toLowerCase(), 'docs/a.gmi']) assert.ok(!out.includes(secret), secret);
    });
  });
}
