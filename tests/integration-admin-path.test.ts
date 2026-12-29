import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { titan, gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';
describe('integration (ADMIN_PATH)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-ap-'));
  let srv: Server;
  let adminCert: { cert: string; key: string; fp: string };
  let otherCert: { cert: string; key: string; fp: string };
  let serverCert: { cert: string; key: string };
  const cert = (c: { cert: string; key: string }) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
  const G = (p: string, extra: Record<string, unknown> = {}) =>
    gemini({ host: 'localhost', port: srv.port, url: `gemini://localhost${p}`, ...extra } as never);
  const A = (p: string) => G(p, cert(adminCert));
  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    adminCert = makeCert(tmpRoot, 'admin');
    otherCert = makeCert(tmpRoot, 'other');
    srv = await startServer({ ADMIN_PATH: 'panel-x1', ADMIN_CERT_FINGERPRINTS: adminCert.fp }, tmpRoot, 'main', serverCert);
  });
  after(async () => {
    await srv?.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });
  test('an invalid ADMIN_PATH stops the server before it starts', async () => {
    for (const bad of ['a/b', '', '..']) {
      await assert.rejects(startServer({ ADMIN_PATH: bad }, tmpRoot, 'bad', serverCert), /Configuration error: ADMIN_PATH/);
    }
  });
  test('the panel lives under ADMIN_PATH and requires an authorized certificate', async () => {
    assert.equal((await G('/panel-x1')).status, 60);
    assert.equal((await G('/panel-x1/files/', cert(otherCert))).status, 61);
    const r = await A('/panel-x1');
    assert.equal(r.status, 20);
    const body = r.body.toString();
    assert.match(body, /=> \/panel-x1\/files\//);
    assert.doesNotMatch(body, /\/admin\b/);
  });
  test('links, redirects and help texts follow ADMIN_PATH', async () => {
    const files = await A('/panel-x1/files/');
    assert.equal(files.status, 20);
    assert.doesNotMatch(files.body.toString(), /\/admin\b/);
    const help = await A('/panel-x1/help');
    assert.equal(help.status, 20);
    assert.match(help.body.toString(), /\/panel-x1\/view\/dir\/file\.gmi/);
    assert.match(help.body.toString(), /\/panel-x1\/import/);
    assert.doesNotMatch(help.body.toString(), /\/admin\b/);
    const w = await A('/panel-x1/do/write/created.gmi?hello');
    assert.match(w.header, /^30 \/panel-x1\/files\//);
    assert.equal(fs.readFileSync(path.join(srv.pub, 'created.gmi'), 'utf-8'), 'hello');
  });
  test('the old /admin path is an ordinary path and reveals nothing', async () => {
    for (const p of ['/admin', '/admin/', '/admin/files/', '/admin/view/x']) {
      for (const extra of [{}, cert(adminCert)]) {
        const r = await G(p, extra);
        assert.equal(r.status, 51, p);
      }
    }
    fs.mkdirSync(path.join(srv.pub, 'admin'));
    fs.writeFileSync(path.join(srv.pub, 'admin', 'index.gmi'), '# Plain admin dir\n');
    const r = await G('/admin/');
    assert.equal(r.status, 20);
    assert.match(r.body.toString(), /Plain admin dir/);
  });
  test('Titan: admin/view is a plain path, <ADMIN_PATH>/view edits the site, public/<ADMIN_PATH> is never served', async () => {
    const opts = { host: 'localhost', port: srv.port, ...cert(adminCert) };
    const plain = await titan({ ...opts, path: '/admin/view/new.gmi', data: Buffer.from('plain') } as never);
    assert.match(plain.header, /^30 /);
    assert.equal(fs.readFileSync(path.join(srv.pub, 'admin', 'view', 'new.gmi'), 'utf-8'), 'plain');
    const view = await titan({ ...opts, path: '/panel-x1/view/new.gmi', data: Buffer.from('viewed') } as never);
    assert.match(view.header, /^30 /);
    assert.equal(fs.readFileSync(path.join(srv.pub, 'new.gmi'), 'utf-8'), 'viewed');
    fs.mkdirSync(path.join(srv.pub, 'panel-x1'));
    fs.writeFileSync(path.join(srv.pub, 'panel-x1', 'secret.gmi'), 'hidden');
    const r = await A('/panel-x1/secret.gmi');
    assert.notEqual(r.body.toString(), 'hidden');
    const other = await G('/panel-x1/secret.gmi');
    assert.equal(other.status, 60);
  });
});
