import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';
describe('integration (config file)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-cfg-'));
  let serverCert: { cert: string; key: string };
  let adminCert: { cert: string; key: string; fp: string };
  const started: Server[] = [];
  const cfgFile = (name: string, text: string) => {
    const f = path.join(tmpRoot, `${name}.yml`);
    fs.writeFileSync(f, text);
    return f;
  };
  const start = async (name: string, yml: string, env: Record<string, string> = {}) => {
    const s = await startServer({ CONFIG_FILE: cfgFile(name, yml), ...env }, tmpRoot, name, serverCert);
    started.push(s);
    return s;
  };
  const G = (s: Server, p: string, host = 'localhost', extra: Record<string, unknown> = {}) =>
    gemini({ host: 'localhost', port: s.port, url: `gemini://${host}${p}`, ...extra } as never);
  before(() => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    adminCert = makeCert(tmpRoot, 'admin');
  });
  after(async () => {
    for (const s of started) await s.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });
  test('server settings come from the file, and env wins', async () => {
    const yml = 'server:\n  language: es\n  domains: [localhost, example.test]\n';
    const s = await start('lang', yml, { LANGUAGE: '', DOMAINS: '' });
    assert.match(s.output(), /Config file: .*lang\.yml \(0 routes\)/);
    assert.match((await G(s, '/')).header, /lang=es/);
    assert.equal((await G(s, '/', 'example.test')).status, 20);
    const e = await start('envwins', yml, { LANGUAGE: 'fr', DOMAINS: 'localhost' });
    assert.match((await G(e, '/')).header, /lang=fr/);
    assert.equal((await G(e, '/', 'example.test')).status, 53);
  });
  test('a missing CONFIG_FILE starts normally (a warning when explicit)', async () => {
    const s = await startServer({ CONFIG_FILE: path.join(tmpRoot, 'missing.yml') }, tmpRoot, 'missing', serverCert);
    started.push(s);
    assert.match(s.output(), /CONFIG_FILE .*missing\.yml does not exist/);
    assert.equal((await G(s, '/')).status, 20);
    const d = await startServer({}, tmpRoot, 'default', serverCert);
    started.push(d);
    assert.doesNotMatch(d.output(), /Config file|CONFIG_FILE/);
    assert.equal((await G(d, '/')).status, 20);
  });
  test('an invalid file stops the server with the key path', async () => {
    const cases: Array<[string, RegExp]> = [
      ['server:\n  prot: 1\n', /Configuration error: config\.yml: server\.prot: unknown key/],
      ['routes:\n  - host: nope.example\n', /Configuration error: config\.yml: routes\[0\]\.host/],
      ['routes:\n  - path: /panel/x\n', /routes\[0\]\.path: cannot be under the admin path/],
      ['routes:\n  - type: proxy\n    upstream: gemini://localhost:39651\n', /routes\[0\]\.upstream: points at this server/],
      ['a: [\n', /Configuration error: config\.yml: invalid YAML/],
    ];
    for (const [i, [yml, re]] of cases.entries()) {
      const dir = path.join(tmpRoot, `inv${i}`);
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'config.yml'), yml);
      await assert.rejects(
        startServer({ CONFIG_FILE: path.join(dir, 'config.yml'), ADMIN_PATH: 'panel', PORT: '39651' }, tmpRoot, `bad${i}`, serverCert),
        re
      );
    }
  });
  test('route root, static and dynamic types, per-host routes', async () => {
    const yml = `
routes:
  - host: 127.0.0.1
    path: /only
    root: hostroot
  - path: /blog
    root: sites/blog
  - path: /st
    type: static
  - path: /dy
    type: dynamic
`;
    const s = await start('routes', yml, { DOMAINS: 'localhost,127.0.0.1', ADMIN_CERT_FINGERPRINTS: adminCert.fp });
    const w = (rel: string, data: string) => {
      fs.mkdirSync(path.dirname(path.join(s.pub, rel)), { recursive: true });
      fs.writeFileSync(path.join(s.pub, rel), data);
    };
    w('sites/blog/index.gmi', '# Blog index');
    w('sites/blog/post.gmi', '# Post');
    w('sites/blog/+secret.gmi', 'no');
    w('hostroot/index.gmi', '# Host only');
    w('st/page.gmi', 'static page');
    w('st/+run.js', 'export default () => "dynamic";');
    w('dy/page.gmi', 'static in dy');
    w('dy/+run.js', 'export default () => "dynamic run";');
    w('+top.js', 'export default () => "top dynamic";');
    w('.styles.ts', 'x');
    const body = async (p: string, host?: string, extra = {}) => {
      const r = await G(s, p, host, extra);
      return `${r.status}:${r.body.toString()}`;
    };
    assert.match(await body('/blog/'), /^20:# Blog index/);
    assert.match(await body('/blog'), /^20:# Blog index/);
    assert.match(await body('/blog/post.gmi'), /^20:# Post/);
    assert.match(await body('/blog/+secret.gmi'), /^51/);
    assert.match(await body('/blog/missing.gmi'), /^51/);
    assert.match(await body('/blogger'), /^51/);
    assert.match(await body('/only/', '127.0.0.1'), /^20:# Host only/);
    assert.match(await body('/only/', 'localhost'), /^51/);
    assert.match(await body('/st/page.gmi'), /^20:static page/);
    assert.match(await body('/st/run'), /^51/);
    assert.match(await body('/dy/run'), /^20:dynamic run/);
    assert.match(await body('/dy/page.gmi'), /^51/);
    assert.match(await body('/'), /^20:# Hello/);
    assert.match(await body('/top'), /^20:top dynamic/);
    assert.match(await body('/.styles.ts'), /^51/);
    // routes never shadow the panel
    assert.equal((await G(s, '/admin')).status, 60);
    assert.equal((await G(s, '/admin/files/', 'localhost', { cert: fs.readFileSync(adminCert.cert), key: fs.readFileSync(adminCert.key) })).status, 20);
  });
});
