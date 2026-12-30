import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';

describe('integration (maintenance mode, admin panel only)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-mt-'));
  let srv: Server;
  let admin: { cert: string; key: string; fp: string };
  const PAGE = '# 🚧 En mantenimiento 🏗️\n';
  const cert = () => ({ cert: fs.readFileSync(admin.cert), key: fs.readFileSync(admin.key) });
  const G = (p: string, withCert = false) =>
    gemini({ host: 'localhost', port: srv.port, url: `gemini://localhost${p}`, ...(withCert ? cert() : {}) } as never);

  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    const serverCert = makeCert(tmpRoot, 'server');
    admin = makeCert(tmpRoot, 'admin');
    // MAINTENANCE in the environment must have no effect: the mode is panel-only.
    srv = await startServer({ ADMIN_CERT_FINGERPRINTS: admin.fp, MAINTENANCE: 'true' }, tmpRoot, 'main', serverCert);
    fs.mkdirSync(path.join(srv.pub, '.well-known'), { recursive: true });
    fs.writeFileSync(path.join(srv.pub, '.well-known', 'security.txt'), 'Contact: x\n');
    fs.writeFileSync(path.join(srv.pub, 'robots.txt'), 'User-agent: *\nDisallow: /private\n');
    fs.writeFileSync(path.join(srv.pub, 'favicon.txt'), '🚀\n');
  });
  after(async () => {
    await srv?.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  test('off by default; env and config cannot enable it', async () => {
    assert.equal((await G('/')).body.toString(), '# Hello\n');
  });

  test('the panel page needs a certificate and shows the switch', async () => {
    assert.equal((await G('/admin/maintenance')).status, 60);
    assert.equal((await G('/admin/do/maintenance/on')).status, 60);
    const r = await G('/admin/maintenance', true);
    assert.equal(r.status, 20);
    assert.match(r.body.toString(), /\/admin\/do\/maintenance\/on/);
    assert.match((await G('/admin/', true)).body.toString(), /=> \/admin\/maintenance /);
  });

  test('turning it on shows the page everywhere except /.well-known; the panel keeps working; off restores', async () => {
    const on = await G('/admin/do/maintenance/on', true);
    assert.equal(on.status, 30);
    assert.match(on.header, /\/admin\/maintenance/);
    for (const p of ['/', '/index.gmi', '/nope', '/a/b/c', '/?q=1']) {
      const r = await G(p);
      assert.equal(r.status, 20, p);
      assert.match(r.header, /^20 text\/gemini/);
      assert.equal(r.body.toString(), PAGE, p);
    }
    const wk = await G('/.well-known/security.txt');
    assert.equal(wk.status, 20);
    assert.equal(wk.body.toString(), 'Contact: x\n');
    assert.equal((await G('/.well-known/missing')).status, 51);
    assert.equal((await G('/.well-known-x')).body.toString(), PAGE);
    // Crawler files keep working; look-alikes and other paths do not.
    assert.equal((await G('/robots.txt')).body.toString(), 'User-agent: *\nDisallow: /private\n');
    assert.equal((await G('/favicon.txt')).body.toString(), '🚀\n');
    assert.equal((await G('/security.txt')).status, 51);
    assert.equal((await G('/sub/robots.txt')).body.toString(), PAGE);
    assert.equal((await G('/robots.txt.bak')).body.toString(), PAGE);
    const state = await G('/admin/maintenance', true);
    assert.match(state.body.toString(), /ON/);
    assert.match(state.body.toString(), /\/admin\/do\/maintenance\/off/);

    assert.equal((await G('/admin/do/maintenance/off', true)).status, 30);
    assert.equal((await G('/')).body.toString(), '# Hello\n');
  });

  test('only on or off is accepted', async () => {
    assert.equal((await G('/admin/do/maintenance/maybe', true)).status, 59);
    assert.equal((await G('/admin/do/maintenance/', true)).status, 59);
  });
});
