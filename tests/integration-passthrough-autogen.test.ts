import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { PROXY_V2_SIGNATURE } from '../src/constants.ts';
import { parseProxyV2Header } from '../src/protocol/proxy.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';

const WARN = 'No TLS certificate found: generated a self-signed one';

/** The pass-through-only setup of a proxy host: no operator certificate, nothing but a pass-through route. */
describe('integration (pass-through without operator certificates)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-ptag-'));
  const certDir = path.join(tmpRoot, 'etc', 'certs'); // does not exist yet
  const live = { key: path.join(certDir, 'server.key'), cert: path.join(certDir, 'server.crt') };
  let upstreamCert: { cert: string; key: string; fp: string };
  let fake: net.Server;
  let upPort = 0;
  const seen: Array<{ srcPort: number; sni?: string }> = [];
  const started: Server[] = [];

  const start = async (name: string, yml: string) => {
    const f = path.join(tmpRoot, `${name}.yml`);
    fs.writeFileSync(f, yml);
    const s = await startServer({ CONFIG_FILE: f, DOMAINS: '' }, tmpRoot, name, live);
    started.push(s);
    return s;
  };
  const yml = (extra = '') => `admin:
  enabled: false
server:
  language: en
  proxy_protocol: false
${extra}routes:
  - host: cronv.com
    type: proxy
    upstream: gemini://127.0.0.1:${upPort}
    tls_mode: passthrough
    send_proxy_protocol: v2
    proxy_fields: [client_ip, client_port, sni]
`;
  const ask = (port: number, servername: string, url: string) =>
    new Promise<{ data: string; localPort: number; fp: string }>((resolve) => {
      let data = '';
      let localPort = 0;
      let fp = '';
      const s = tls.connect({ host: '127.0.0.1', port, servername, rejectUnauthorized: false });
      const t = setTimeout(() => s.destroy(), 8000);
      s.on('connect', () => (localPort = s.localPort ?? 0));
      s.on('secureConnect', () => {
        fp = s.getPeerCertificate().fingerprint256;
        s.write(`${url}\r\n`);
      });
      s.on('data', (d) => (data += d));
      s.on('error', () => {});
      s.on('close', () => {
        clearTimeout(t);
        resolve({ data, localPort, fp });
      });
    });

  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    upstreamCert = makeCert(tmpRoot, 'upstream');
    const opts = { key: fs.readFileSync(upstreamCert.key), cert: fs.readFileSync(upstreamCert.cert) };
    fake = net.createServer((raw) => {
      raw.on('error', () => {});
      raw.once('data', (first) => {
        // Expect a PROXY v2 header (all in the first segment on loopback) followed by the ClientHello.
        assert.ok(first.subarray(0, 12).equals(PROXY_V2_SIGNATURE), 'PROXY v2 signature first');
        const r = parseProxyV2Header(first);
        const info = r.info as { srcPort: number };
        let sni: string | undefined;
        let i = 16 + 12;
        while (i < r.headerLength) {
          const len = first.readUInt16BE(i + 1);
          if (first[i] === 0x02) sni = first.subarray(i + 3, i + 3 + len).toString();
          i += 3 + len;
        }
        seen.push({ srcPort: info.srcPort, sni });
        const rest = first.subarray(r.headerLength);
        const t = new tls.TLSSocket(raw, { isServer: true, ...opts });
        t.on('error', () => {});
        raw.unshift(rest);
        t.once('data', () => {
          t.write('20 text/gemini\r\n');
          t.end('upstream');
        });
      });
    });
    await new Promise<void>((r) => fake.listen(0, '127.0.0.1', r));
    upPort = (fake.address() as net.AddressInfo).port;
  });
  after(async () => {
    for (const s of started) await s.stop();
    fake.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  test('starts without certificates and relays by SNI; other SNI gets the generated cert and 53', async () => {
    const s = await start('a', yml());
    const out = s.output();
    assert.equal(out.split(WARN).length, 2);
    assert.ok(out.includes(live.key) && out.includes(live.cert));
    assert.ok(!out.includes('BEGIN'));
    const generated = new crypto.X509Certificate(fs.readFileSync(live.cert)).fingerprint256;
    assert.ok(out.includes(generated));

    // cronv.com: relayed untouched, the upstream certificate reaches the client
    const a = await ask(s.port, 'cronv.com', 'gemini://cronv.com/');
    assert.match(a.data, /^20 text\/gemini\r\nupstream$/);
    assert.equal(a.fp, upstreamCert.fp);
    assert.notEqual(a.fp, generated);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].sni, 'cronv.com');
    assert.equal(seen[0].srcPort, a.localPort);

    // any other SNI: terminated with the generated certificate; no default host yet -> 53
    const b = await ask(s.port, 'other.example', 'gemini://other.example/');
    assert.equal(b.fp, generated);
    assert.match(b.data, /^53 /);
    assert.equal(seen.length, 1);
  });

  test('restart reuses the generated certificate; `_` serves everything else from public/', async () => {
    const before = new crypto.X509Certificate(fs.readFileSync(live.cert)).fingerprint256;
    const s = await start('b', yml('  domains: [_]\n'));
    assert.ok(!s.output().includes(WARN));
    const r = await ask(s.port, 'other.example', 'gemini://other.example/');
    assert.equal(r.fp, before);
    assert.match(r.data, /^20 text\/gemini/);
    assert.match(r.data, /# Hello/);
    // the pass-through host still relays
    assert.match((await ask(s.port, 'cronv.com', 'gemini://cronv.com/')).data, /^20 text\/gemini\r\nupstream$/);
  });
});
