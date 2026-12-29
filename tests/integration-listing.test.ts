import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';
const TOKEN = 'integration-listing-token-0123456789';
for (const mode of ['normal', 'proxy'] as const) {
  describe(`admin file listing and shadowed root admin entry (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-lst-'));
    let srv: Server;
    let adminCert: { cert: string; key: string; fp: string };
    const { T, G } = makeClient(mode, () => srv);
    const cert = (c: { cert: string; key: string }) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const A = async (p: string, input = '') => G(`/admin${p}${input ? '?' + input : ''}`, cert(adminCert));
    const body = async (p: string) => (await A(p)).body.toString();
    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      adminCert = makeCert(tmpRoot, 'admin');
      srv = await startServer(
        { ...(mode === 'proxy' ? { PROXY: 'true' } : {}), ADMIN_TOKEN: TOKEN, ADMIN_CERT_FINGERPRINTS: adminCert.fp },
        tmpRoot, 'main', serverCert
      );
      fs.mkdirSync(path.join(srv.pub, 'admin'));
      fs.writeFileSync(path.join(srv.pub, 'admin', 'x'), 'leftover');
    });
    after(async () => {
      await srv?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });
    test('the root listing shows the shadowed admin entry with a warning', async () => {
      const root = await body('/files/');
      assert.match(root, /\/admin\/files\/admin\/ .* admin\/ ⚠ shadowed/);
      assert.match(root, /public\/admin is never served/);
      const inside = await body('/files/admin/');
      assert.match(inside, /public\/admin is never served/);
      const file = await body('/files/admin/x');
      assert.match(file, /public\/admin is never served/);
      assert.ok(!/Open on the site/.test(file), 'no site link for shadowed paths');
      assert.match(file, /\/admin\/view\/admin\/x/);
    });
    test('the panel refuses to create content under admin', async () => {
      for (const [p, q] of [
        ['/do/mkdir/', 'admin'],
        ['/do/mkdir/', 'Admin/sub'],
        ['/do/mkfile/', 'admin/y.gmi'],
        ['/do/mkfile/admin', 'z.gmi'],
        ['/do/write/admin/x', 'new'],
        ['/do/write/admin/new.gmi', 'new'],
        ['/do/append/admin/x', 'more'],
        ['/do/mv/index.gmi', 'admin/index.gmi'],
      ]) {
        const r = await A(p, q);
        assert.equal(r.status, 50, `${p}?${q} -> ${r.header}\n${srv.output().slice(-600)}`);
      }
      assert.deepEqual(fs.readdirSync(path.join(srv.pub, 'admin')), ['x']);
      assert.equal(fs.readFileSync(path.join(srv.pub, 'admin', 'x'), 'utf-8'), 'leftover');
      assert.ok(fs.existsSync(path.join(srv.pub, 'index.gmi')));
    });
    test('Titan cannot write under admin, plain or through the raw view', async () => {
      assert.equal((await T('/admin/view/admin/x', 'x', cert(adminCert))).status, 50);
      assert.equal((await T('/admin/view/Admin/new', 'x', cert(adminCert))).status, 50);
      assert.equal((await T('/admin/x', 'x', { token: TOKEN })).status, 50);
      assert.equal(fs.readFileSync(path.join(srv.pub, 'admin', 'x'), 'utf-8'), 'leftover');
      // Ordinary raw-view writes keep working.
      assert.equal((await T('/admin/view/ok.gmi', 'ok', cert(adminCert))).status, 30);
    });
    test('the entry can still be deleted from the panel', async () => {
      assert.equal((await A('/do/rm/admin/x', 'x')).status, 30);
      assert.equal((await A('/do/rm/admin', 'admin')).status, 30);
      assert.equal(fs.existsSync(path.join(srv.pub, 'admin')), false);
      assert.ok(!/⚠ shadowed/.test(await body('/files/')));
    });
  });
}
