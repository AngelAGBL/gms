import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';
describe('integration (default host `_`)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-dh-'));
  let serverCert: { cert: string; key: string };
  let upstreamCert: { cert: string; key: string; fp: string };
  let fake: net.Server;
  let upPort = 0;
  const started: Server[] = [];
  const begin = async (name: string, env: Record<string, string>, yml?: string) => {
    if (yml !== undefined) {
      const f = path.join(tmpRoot, `${name}.yml`);
      fs.writeFileSync(f, yml);
      env = { ...env, CONFIG_FILE: f };
    }
    const s = await startServer(env, tmpRoot, name, serverCert);
    started.push(s);
    return s;
  };
  const G = (s: Server, p: string, host: string) => gemini({ host: 'localhost', port: s.port, url: `gemini://${host}${p}` } as never);
  /** Sends a raw request line to the server (the client library would connect to the URL host). */
  const raw = (s: Server, line: string) =>
    new Promise<string>((resolve, reject) => {
      const t = tls.connect({ host: '127.0.0.1', port: s.port, rejectUnauthorized: false }, () => t.write(line));
      let out = '';
      t.on('data', (d) => (out += d));
      t.on('end', () => resolve(out));
      t.on('error', reject);
    });
  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    upstreamCert = makeCert(tmpRoot, 'upstream');
    const opts = { key: fs.readFileSync(upstreamCert.key), cert: fs.readFileSync(upstreamCert.cert) };
    fake = net.createServer((sock) => {
      sock.on('error', () => {});
      const t = new tls.TLSSocket(sock, { isServer: true, ...opts });
      t.on('error', () => {});
      t.once('data', () => t.end('20 text/gemini\r\n# From upstream\n'));
    });
    await new Promise<void>((r) => fake.listen(0, '127.0.0.1', r));
    upPort = (fake.address() as net.AddressInfo).port;
  });
  after(async () => {
    for (const s of started) await s.stop();
    fake.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });
  const up = () => `upstream: gemini://127.0.0.1:${upPort}\n    tls_fingerprint: "${upstreamCert.fp}"\n`;
  test('DOMAINS=localhost,_ serves unlisted hosts from public/; missing files give 51; listed host unchanged', async () => {
    const s = await begin('env', { DOMAINS: 'localhost,_' });
    assert.equal((await G(s, '/', 'other.test')).status, 20);
    assert.equal((await G(s, '/', 'other.test')).body.toString(), '# Hello\n');
    assert.equal((await G(s, '/nothing.gmi', 'other.test')).status, 51);
    assert.equal((await G(s, '/', '203.0.113.9')).status, 20);
    assert.equal((await G(s, '/', 'localhost')).status, 20);
    assert.equal((await G(s, '/nothing.gmi', 'localhost')).status, 51);
    assert.match(s.output(), /Default host \(_\): requests for hosts not in localhost are served from public\//);
  });
  test('YAML server.domains with _ behaves the same', async () => {
    const s = await begin('yaml', { DOMAINS: '' }, 'server:\n  domains: [localhost, _]\n');
    assert.equal((await G(s, '/', 'other.test')).status, 20);
    assert.equal((await G(s, '/', 'localhost')).status, 20);
  });
  test('without _ an unlisted host is still refused (53) and no default-host log line', async () => {
    const s = await begin('without', {});
    assert.equal((await G(s, '/', 'other.test')).status, 53);
    assert.equal((await G(s, '/', 'localhost')).status, 20);
    assert.doesNotMatch(s.output(), /Default host \(_\)/);
  });
  test('DOMAINS=_ alone starts and serves every host', async () => {
    const s = await begin('alone', { DOMAINS: '_' });
    assert.equal((await G(s, '/', 'anything.test')).status, 20);
    assert.match(s.output(), /not in none are served from public\//);
  });
  test('a duplicate _ is a startup configuration error', async () => {
    await assert.rejects(begin('dup', { DOMAINS: '_,localhost,_' }), /Configuration error: _ \(default host\) is listed more than once/);
    await assert.rejects(begin('rhost', { DOMAINS: 'localhost,_' }, 'routes:\n  - host: _\n'), /not a valid host name or wildcard/);
  });
  test('the admin prefix is 51 on the default host (even with public content), the panel logic stays on listed hosts', async () => {
    const s = await begin('adm', { DOMAINS: 'localhost,_' });
    fs.mkdirSync(path.join(s.pub, 'admin'));
    fs.writeFileSync(path.join(s.pub, 'admin', 'index.gmi'), '# shadowed\n');
    assert.equal((await G(s, '/admin', 'other.test')).status, 51);
    assert.equal((await G(s, '/admin/stats', 'other.test')).status, 51);
    assert.equal((await G(s, '/admin/', 'other.test')).status, 51);
    assert.equal((await G(s, '/admin', 'localhost')).status, 50);
    const c = await begin('admc', { DOMAINS: 'localhost,_', ADMIN_PATH: 'secret' });
    fs.mkdirSync(path.join(c.pub, 'secret'));
    fs.writeFileSync(path.join(c.pub, 'secret', 'index.gmi'), '# shadowed\n');
    assert.equal((await G(c, '/secret', 'other.test')).status, 51);
    assert.equal((await G(c, '/secret/', 'other.test')).status, 51);
    assert.equal((await G(c, '/secret', 'localhost')).status, 50);
    assert.equal((await G(c, '/', 'other.test')).status, 20);
  });
  test('admin.enabled: false reserves nothing, so /admin is served from public/', async () => {
    const s = await begin('noadm', { DOMAINS: '' }, 'admin:\n  enabled: false\nserver:\n  domains: [localhost, _]\n');
    fs.mkdirSync(path.join(s.pub, 'admin'));
    fs.writeFileSync(path.join(s.pub, 'admin', 'index.gmi'), '# public admin\n');
    const r = await G(s, '/admin/', 'other.test');
    assert.equal(r.status, 20);
    assert.equal(r.body.toString(), '# public admin\n');
  });
  test('Titan to an unlisted host is refused (53)', async () => {
    const s = await begin('titan', { DOMAINS: 'localhost,_', ADMIN_TOKEN: 'a-long-enough-token-1234' });
    const out = await raw(s, 'titan://other.test/x.gmi;mime=text/gemini;size=2;token=a-long-enough-token-1234\r\nhi');
    assert.match(out, /^53 /);
  });
  test('precedence: exact route host, then wildcard routes, then _; host-less routes do not apply to _', async () => {
    const s = await begin(
      'prec',
      { DOMAINS: '' },
      `server:\n  domains: [localhost, e.test, _]\nroutes:\n  - host: e.test\n    type: proxy\n    ${up()}  - host: "*.w.test"\n    type: proxy\n    ${up()}  - path: /p\n    type: proxy\n    ${up()}`
    );
    assert.equal((await G(s, '/', 'e.test')).body.toString(), '# From upstream\n');
    assert.equal((await G(s, '/', 'x.w.test')).body.toString(), '# From upstream\n');
    assert.equal((await G(s, '/', 'other.test')).body.toString(), '# Hello\n');
    assert.equal((await G(s, '/p', 'localhost')).body.toString(), '# From upstream\n');
    assert.equal((await G(s, '/p', 'other.test')).status, 51);
  });
});
