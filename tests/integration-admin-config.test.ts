import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { titan, gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';

describe('integration (admin settings in config.yml)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-adc-'));
  let serverCert: { cert: string; key: string };
  let adminCert: { cert: string; key: string; fp: string };
  const started: Server[] = [];
  const cert = (c: { cert: string; key: string }) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
  const start = async (name: string, yml: string, env: Record<string, string> = {}) => {
    const f = path.join(tmpRoot, `${name}.yml`);
    fs.writeFileSync(f, yml);
    const s = await startServer({ CONFIG_FILE: f, ADMIN_CERT_FINGERPRINTS: adminCert.fp, ...env }, tmpRoot, name, serverCert);
    started.push(s);
    return s;
  };
  const G = (s: Server, p: string, extra: Record<string, unknown> = {}) =>
    gemini({ host: 'localhost', port: s.port, url: `gemini://localhost${p}`, ...extra } as never);
  before(() => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    adminCert = makeCert(tmpRoot, 'admin');
  });
  after(async () => {
    await Promise.all(started.map((s) => s.stop()));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  test('admin.path from the file renames the panel', async () => {
    const s = await start('path', 'admin:\n  path: filepanel\n');
    assert.equal((await G(s, '/filepanel')).status, 60);
    assert.equal((await G(s, '/filepanel', cert(adminCert))).status, 20);
    assert.equal((await G(s, '/admin', cert(adminCert))).status, 51);
  });

  test('env ADMIN_PATH beats the file', async () => {
    const s = await start('envpath', 'admin:\n  path: filepanel\n', { ADMIN_PATH: 'envpanel' });
    assert.equal((await G(s, '/envpanel', cert(adminCert))).status, 20);
    assert.equal((await G(s, '/filepanel', cert(adminCert))).status, 51);
  });

  test('ADMIN_ENABLED=false beats admin.enabled: true, and true beats false', async () => {
    const off = await start('envoff', 'admin:\n  enabled: true\n', { ADMIN_ENABLED: 'false' });
    assert.equal((await G(off, '/admin', cert(adminCert))).status, 51);
    const on = await start('envon', 'admin:\n  enabled: false\n', { ADMIN_ENABLED: 'true' });
    assert.equal((await G(on, '/admin', cert(adminCert))).status, 20);
  });

  test('a disabled panel answers like a missing path, serves public/admin and treats Titan admin paths as plain', async () => {
    const s = await start('off', 'admin:\n  enabled: false\n', { ADMIN_TOKEN: 'a-long-enough-token-1234' });
    const missing = await G(s, '/zzz', cert(adminCert));
    assert.equal(missing.status, 51);
    for (const p of ['/admin', '/admin/', '/admin/stats', '/admin/files/', '/admin/logs', '/admin/import', '/admin/backup']) {
      const r = await G(s, p, cert(adminCert));
      assert.equal(r.status, missing.status, p);
      assert.equal(r.header, missing.header, p);
    }
    fs.mkdirSync(path.join(s.pub, 'admin'));
    fs.writeFileSync(path.join(s.pub, 'admin', 'index.gmi'), '# Plain admin dir\n');
    const r = await G(s, '/admin/');
    assert.equal(r.status, 20);
    assert.match(r.body.toString(), /Plain admin dir/);
    const opts = { host: 'localhost', port: s.port };
    const denied = await titan({ ...opts, path: '/admin/view/x.gmi', data: Buffer.from('x') } as never);
    const deniedPlain = await titan({ ...opts, path: '/other/x.gmi', data: Buffer.from('x') } as never);
    assert.equal(denied.header, deniedPlain.header);
    assert.doesNotMatch(denied.header, /^30 /);
    const ok = await titan({ ...opts, path: '/admin/view/x.gmi', data: Buffer.from('plain'), token: 'a-long-enough-token-1234' } as never);
    assert.match(ok.header, /^30 /);
    assert.equal(fs.readFileSync(path.join(s.pub, 'admin', 'view', 'x.gmi'), 'utf-8'), 'plain');
    assert.match(s.output(), /Admin panel: disabled by config/);
    assert.match(s.output(), /only authorize plain Titan uploads/);
  });

  test('invalid ADMIN_ENABLED or admin.* values stop startup', async () => {
    await assert.rejects(start('badenv', '', { ADMIN_ENABLED: 'yes' }), /Configuration error: ADMIN_ENABLED must be true or false/);
    await assert.rejects(start('badfile', 'admin:\n  path: a/b\n'), /Configuration error: badfile\.yml: admin\.path/);
  });
});
