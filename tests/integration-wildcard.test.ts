import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';
describe('integration (wildcard hosts)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-wild-'));
  let serverCert: { cert: string; key: string };
  let upstreamCert: { cert: string; key: string; fp: string };
  let fake: net.Server;
  let upPort = 0;
  const started: Server[] = [];
  const start = async (name: string, yml: string) => {
    const f = path.join(tmpRoot, `${name}.yml`);
    fs.writeFileSync(f, yml);
    const s = await startServer({ CONFIG_FILE: f }, tmpRoot, name, serverCert);
    started.push(s);
    return s;
  };
  const G = (s: Server, p: string, host: string) => gemini({ host: 'localhost', port: s.port, url: `gemini://${host}${p}` } as never);
  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    upstreamCert = makeCert(tmpRoot, 'upstream');
    const opts = { key: fs.readFileSync(upstreamCert.key), cert: fs.readFileSync(upstreamCert.cert) };
    fake = net.createServer((raw) => {
      raw.on('error', () => {});
      const t = new tls.TLSSocket(raw, { isServer: true, ...opts });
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
  test('an unlisted host is served by a matching wildcard route; unmatched stays 53', async () => {
    const s = await start('wild', 'routes:\n  - host: "*.wild.test"\n    type: static\n');
    assert.equal((await G(s, '/', 'a.wild.test')).status, 20);
    assert.equal((await G(s, '/', 'A.WILD.test')).status, 20);
    assert.equal((await G(s, '/', 'wild.test')).status, 53);
    assert.equal((await G(s, '/', 'a.b.wild.test')).status, 53);
    assert.equal((await G(s, '/', 'other.test')).status, 53);
    assert.equal((await G(s, '/', 'localhost')).status, 20);
  });
  test('a path-scoped catch-all only claims its path; path "" claims everything', async () => {
    const scoped = await start('scoped', 'routes:\n  - host: "*"\n    path: /pub\n    type: files\n');
    assert.equal((await G(scoped, '/', 'any.test')).status, 53);
    assert.equal((await G(scoped, '/pub/nothing', 'any.test')).status, 51);
    const all = await start('all', 'routes:\n  - host: "*"\n    type: files\n');
    assert.equal((await G(all, '/', 'any.test')).status, 20);
    assert.equal((await G(all, '/', 'localhost')).status, 20);
  });
  test('the admin panel is never served on an unlisted host', async () => {
    const s = await start('adm', 'routes:\n  - host: "*"\n    type: files\n');
    assert.equal((await G(s, '/admin', 'any.test')).status, 53);
    assert.equal((await G(s, '/admin/files/', 'any.test')).status, 53);
    assert.equal((await G(s, '/admin', 'localhost')).status, 50);
  });
  test('a wildcard proxy route reaches the upstream', async () => {
    const s = await start('wproxy', `routes:\n  - host: "*.p.test"\n    type: proxy\n    upstream: gemini://127.0.0.1:${upPort}\n    tls_fingerprint: "${upstreamCert.fp}"\n`);
    const r = await G(s, '/', 'x.p.test');
    assert.equal(r.status, 20);
    assert.equal(r.body.toString(), '# From upstream\n');
    assert.equal((await G(s, '/', 'q.test')).status, 53);
  });
});
