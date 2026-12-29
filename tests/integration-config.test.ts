import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { gemini } from '../scripts/titan-client.ts';
import { parseProxyV1Header, parseProxyV2Header } from '../src/protocol/proxy.ts';
import { PROXY_V2_SIGNATURE } from '../src/constants.ts';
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
  describe('reverse proxy', () => {
    interface Seen {
      line: string;
      proxy?: { srcAddress: string; dstPort: number } | null;
    }
    let upstreamCert: { cert: string; key: string; fp: string };
    let fake: net.Server;
    let upPort = 0;
    let seen: Seen[] = [];
    let behavior: (line: string, sock: tls.TLSSocket) => void = () => {};
    let expectProxy = false;
    before(async () => {
      upstreamCert = makeCert(tmpRoot, 'upstream');
      const opts = { key: fs.readFileSync(upstreamCert.key), cert: fs.readFileSync(upstreamCert.cert) };
      fake = net.createServer((raw) => {
        raw.on('error', () => {});
        let preamble: Seen['proxy'];
        let buf = Buffer.alloc(0);
        const upgrade = (rest: Buffer) => {
          raw.removeAllListeners('readable');
          if (rest.length > 0) raw.unshift(rest);
          const t = new tls.TLSSocket(raw, { isServer: true, ...opts });
          t.on('error', () => {});
          let data = '';
          t.on('data', (d) => {
            data += d;
            if (data.includes('\r\n')) {
              t.removeAllListeners('data');
              seen.push({ line: data.slice(0, data.indexOf('\r\n')), proxy: preamble });
              behavior(data.slice(0, data.indexOf('\r\n')), t);
            }
          });
          if (rest.length > 0) setImmediate(() => raw.emit('readable'));
        };
        if (!expectProxy) return upgrade(Buffer.alloc(0));
        raw.on('readable', () => {
          let chunk: Buffer | null;
          while ((chunk = raw.read()) !== null) {
            buf = Buffer.concat([buf, chunk]);
            if (buf.subarray(0, 12).equals(PROXY_V2_SIGNATURE) && buf.length >= 16) {
              const r = parseProxyV2Header(buf);
              if (r.headerLength) {
                preamble = r.info;
                return upgrade(buf.subarray(r.headerLength));
              }
            } else if (buf.subarray(0, 6).toString() === 'PROXY ' && buf.includes('\r\n')) {
              const end = buf.indexOf('\r\n');
              preamble = parseProxyV1Header(buf.subarray(0, end).toString());
              return upgrade(buf.subarray(end + 2));
            }
          }
        });
      });
      await new Promise<void>((r) => fake.listen(0, '127.0.0.1', r));
      upPort = (fake.address() as net.AddressInfo).port;
    });
    after(() => fake.close());
    const reply = (text: string | Buffer) => (_l: string, sock: tls.TLSSocket) => sock.end(text);
    const upstreamYml = (extra = '', path = '/gem') =>
      `routes:\n  - path: ${path}\n    type: proxy\n    upstream: gemini://127.0.0.1:${upPort}\n${extra}`;
    const pin = () => `    tls_fingerprint: "${upstreamCert.fp}"\n`;
    const fp = (c: { cert: string }) => c.cert;
    void fp;
    test('a pinned upstream is relayed, with the host rewritten and the query kept', async () => {
      const s = await start('px-pin', upstreamYml(pin()));
      seen = [];
      behavior = reply('20 text/gemini\r\n# From upstream\n');
      const r = await G(s, '/gem/a/b.gmi?x=1&y=%20z');
      assert.equal(r.header, '20 text/gemini');
      assert.equal(r.body.toString(), '# From upstream\n');
      assert.deepEqual(seen.map((x) => x.line), [`gemini://127.0.0.1:${upPort}/gem/a/b.gmi?x=1&y=%20z`]);
      assert.equal(seen[0].proxy, undefined);
      assert.equal((await G(s, '/gem')).status, 20);
      assert.equal(seen[1].line, `gemini://127.0.0.1:${upPort}/gem`);
    });
    test('TLS policy: wrong pin, default CA verification and tls_insecure', async () => {
      behavior = reply('20 text/gemini\r\nok');
      const wrongPin = await start('px-wrong', upstreamYml(`    tls_fingerprint: "${'AA:'.repeat(31)}AA"\n`));
      assert.equal((await G(wrongPin, '/gem/x')).header, '43 Upstream unavailable');
      const ca = await start('px-ca', upstreamYml());
      assert.equal((await G(ca, '/gem/x')).header, '43 Upstream unavailable');
      const insecure = await start('px-insecure', upstreamYml('    tls_insecure: true\n'));
      assert.match(insecure.output(), /tls_insecure is on/);
      assert.equal((await G(insecure, '/gem/x')).body.toString(), 'ok');
    });
    test('send_proxy_protocol v1 and v2 deliver the client address; none sends no header', async () => {
      behavior = reply('20 text/gemini\r\nok');
      expectProxy = true;
      try {
        for (const v of ['v1', 'v2']) {
          const s = await start(`px-${v}`, upstreamYml(`    send_proxy_protocol: ${v}\n${pin()}`));
          seen = [];
          assert.equal((await G(s, '/gem/p')).status, 20, v);
          assert.match(seen[0].proxy?.srcAddress ?? '', /^(127\.0\.0\.1|0000:0000:0000:0000:0000:0000:0000:0001|::1)$/, v);
          assert.equal(seen[0].proxy?.dstPort, upPort, v);
        }
      } finally {
        expectProxy = false;
      }
      const none = await start('px-none', upstreamYml(pin()));
      seen = [];
      assert.equal((await G(none, '/gem/p')).status, 20);
      assert.equal(seen[0].proxy, undefined);
    });
    test('size cap, timeout, unreachable upstream, concurrency-safe errors', async () => {
      const capped = await start('px-cap', upstreamYml(`    max_response_bytes: 2048\n${pin()}`));
      behavior = reply('20 text/plain\r\n' + 'x'.repeat(10_000));
      const r = await G(capped, '/gem/big');
      assert.equal(r.header, '20 text/plain');
      assert.equal(r.body.length, 2048);
      const slow = await start('px-slow', upstreamYml(`    timeout_ms: 300\n${pin()}`));
      behavior = () => {};
      const t0 = Date.now();
      assert.equal((await G(slow, '/gem/slow')).header, '43 Upstream unavailable');
      assert.ok(Date.now() - t0 < 5000);
      const dead = net.createServer();
      await new Promise<void>((res) => dead.listen(0, '127.0.0.1', res));
      const deadPort = (dead.address() as net.AddressInfo).port;
      await new Promise<void>((res) => dead.close(() => res()));
      const un = await start('px-dead', `routes:\n  - path: /gem\n    type: proxy\n    upstream: gemini://127.0.0.1:${deadPort}\n    tls_insecure: true\n`);
      assert.equal((await G(un, '/gem/x')).header, '43 Upstream unavailable');
      behavior = reply('garbage without a status line\r\n');
      const badHeader = await start('px-bad', upstreamYml(pin()));
      assert.equal((await G(badHeader, '/gem/x')).header, '43 Upstream unavailable');
    });
    test('a 3x answer is relayed unchanged and not followed', async () => {
      const s = await start('px-redir', upstreamYml(pin()));
      seen = [];
      behavior = reply('31 gemini://elsewhere.example/new\r\n');
      const r = await G(s, '/gem/old');
      assert.equal(r.header, '31 gemini://elsewhere.example/new');
      assert.equal(seen.length, 1);
    });
    test('requests that are too long for the upstream get 59', async () => {
      const s = await start('px-long', upstreamYml(pin()));
      seen = [];
      const r = await G(s, '/gem/' + 'a'.repeat(1000));
      assert.equal(r.status, 59);
      assert.equal(seen.length, 0);
    });
    test('the client cannot choose the upstream; logs hold no query or client certificate data', async () => {
      const s = await start('px-log', upstreamYml(pin()), { ADMIN_CERT_FINGERPRINTS: adminCert.fp });
      seen = [];
      behavior = reply('20 text/gemini\r\nok');
      assert.equal((await G(s, '/gem/x', 'evil.example')).status, 53);
      assert.equal((await G(s, '/gem/x', 'localhost@evil.example')).status, 53);
      assert.equal((await G(s, '/gem/x', 'localhost:7')).status, 20);
      assert.equal((await G(s, '/gem/y?token=SECRETQUERY', 'localhost', { cert: fs.readFileSync(adminCert.cert), key: fs.readFileSync(adminCert.key) })).status, 20);
      assert.ok(seen.every((x) => x.line.startsWith(`gemini://127.0.0.1:${upPort}/`)));
      const out = s.output();
      assert.match(out, /Proxy localhost\/gem\/y -> 127\.0\.0\.1:\d+: 20/);
      assert.doesNotMatch(out, /SECRETQUERY|token=/);
      assert.ok(!out.toUpperCase().includes(adminCert.fp.replaceAll(':', '')));
      assert.ok(!out.toUpperCase().includes(adminCert.fp));
      assert.ok(!out.includes('evil.example:'));
    });
    test('routes do not reach the panel or other paths', async () => {
      const s = await start('px-other', upstreamYml(pin()));
      seen = [];
      assert.equal((await G(s, '/other')).status, 51);
      assert.equal((await G(s, '/admin')).status, 50); // panel disabled here, and never proxied
      assert.equal(seen.length, 0);
    });
  });
});
