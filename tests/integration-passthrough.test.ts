import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { proxyHeader } from '../scripts/titan-client.ts';
import { PROXY_V2_SIGNATURE } from '../src/constants.ts';
import { parseProxyV1Header, parseProxyV2Header } from '../src/protocol/proxy.ts';
import { skip, haveOpenssl, makeCert, startServer, freePort, type Server } from './helpers.ts';
interface Seen {
  v1?: { srcAddress: string; srcPort: number } | null;
  v2?: { srcAddress: string; srcPort: number; dstPort: number } | null;
  tlvs: Array<{ type: number; value: Buffer }>;
  /** First byte after the PROXY header (0x16 = the ClientHello follows it). */
  afterHeader?: number;
  hadHeader: boolean;
  sni?: string;
}
interface Reply {
  data: string;
  closed: boolean;
  secure: boolean;
  localPort: number;
}
describe('integration (TLS pass-through)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-pt-'));
  let serverCert: { cert: string; key: string };
  let clientCert: { cert: string; key: string; fp: string };
  let upstreamCert: { cert: string; key: string; fp: string };
  let fake: net.Server;
  let upPort = 0;
  let deadPort = 0;
  let seen: Seen[] = [];
  const started: Server[] = [];
  const start = async (name: string, yml: string, env: Record<string, string> = {}) => {
    const f = path.join(tmpRoot, `${name}.yml`);
    fs.writeFileSync(f, yml);
    const s = await startServer({ CONFIG_FILE: f, ...env }, tmpRoot, name, serverCert);
    started.push(s);
    return s;
  };
  const pt = (host: string, extra = '', port = upPort) =>
    `  - host: "${host}"\n    type: proxy\n    tls_mode: passthrough\n    upstream: gemini://127.0.0.1:${port}\n${extra}`;
  /** Raw TLS exchange: sends `url` after the handshake and collects the answer until close. */
  const ask = (
    port: number,
    servername: string | undefined,
    url = 'gemini://x/',
    extra: tls.ConnectionOptions = {},
    payload?: Buffer
  ) =>
    new Promise<Reply>((resolve) => {
      let data = '';
      let secure = false;
      let localPort = 0;
      const done = (closed: boolean) => {
        clearTimeout(t);
        s.destroy();
        resolve({ data, closed, secure, localPort });
      };
      const s = tls.connect({ host: '127.0.0.1', port, servername, rejectUnauthorized: false, ...extra });
      const t = setTimeout(() => done(false), 8000);
      s.on('connect', () => (localPort = s.localPort ?? 0));
      s.on('secureConnect', () => {
        secure = true;
        s.write(payload ?? `${url}\r\n`);
      });
      s.on('data', (d) => (data += d));
      s.on('error', () => {});
      s.on('close', () => done(true));
    });
  const settle = () => new Promise((r) => setTimeout(r, 300));
  const withCert = () => ({ cert: fs.readFileSync(clientCert.cert), key: fs.readFileSync(clientCert.key) });
  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    clientCert = makeCert(tmpRoot, 'client');
    upstreamCert = makeCert(tmpRoot, 'upstream');
    deadPort = await freePort();
    const opts = { key: fs.readFileSync(upstreamCert.key), cert: fs.readFileSync(upstreamCert.cert) };
    fake = net.createServer((raw) => {
      raw.on('error', () => {});
      let buf = Buffer.alloc(0);
      const entry: Seen = { tlvs: [], hadHeader: false };
      let skip = 0;
      raw.on('readable', () => {
        let chunk: Buffer | null;
        while ((chunk = raw.read()) !== null) {
          buf = Buffer.concat([buf, chunk]);
          let rest: Buffer | undefined;
          if (skip > 0) {
            // header already parsed, waiting for the first byte after it
            if (buf.length > skip) rest = buf.subarray(skip);
            else continue;
          } else if (buf[0] === 0x16) {
            rest = buf;
          } else if (buf.length >= 16 && buf.subarray(0, 12).equals(PROXY_V2_SIGNATURE)) {
            const r = parseProxyV2Header(buf);
            if (!r.headerLength) continue;
            entry.hadHeader = true;
            entry.v2 = r.info as Seen['v2'];
            let i = 16 + (buf[13] >> 4 === 1 ? 12 : 36);
            while (i < r.headerLength) {
              const len = buf.readUInt16BE(i + 1);
              entry.tlvs.push({ type: buf[i], value: buf.subarray(i + 3, i + 3 + len) });
              i += 3 + len;
            }
            skip = r.headerLength;
            if (buf.length === skip) continue;
            rest = buf.subarray(skip);
          } else if (buf.subarray(0, 6).toString() === 'PROXY ' && buf.includes('\r\n')) {
            const end = buf.indexOf('\r\n');
            entry.hadHeader = true;
            entry.v1 = parseProxyV1Header(buf.subarray(0, end).toString());
            skip = end + 2;
            if (buf.length === skip) continue;
            rest = buf.subarray(skip);
          }
          if (!rest) continue;
          entry.afterHeader = rest[0];
          raw.removeAllListeners('readable');
          if (rest.length > 0) raw.unshift(rest);
          const t = new tls.TLSSocket(raw, { isServer: true, requestCert: true, rejectUnauthorized: false, ...opts });
          t.on('error', () => {});
          t.once('data', () => {
            entry.sni = t.servername || undefined;
            seen.push(entry);
            const c = t.getPeerCertificate();
            t.write('20 text/gemini\r\n');
            t.end(c && c.fingerprint256 ? `fp:${c.fingerprint256}` : 'fp:none');
          });
          if (rest.length > 0) setImmediate(() => raw.emit('readable'));
          return;
        }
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
  const tlv = (e: Seen, type: number) => e.tlvs.find((t) => t.type === type)?.value;
  test('SNI routing; client certificate untouched; listed domain still terminates', async () => {
    const s = await start('route', `routes:\n${pt('pt.test')}${pt('*.wild.test')}`);
    seen = [];
    const a = await ask(s.port, 'PT.test');
    assert.match(a.data, /^20 text\/gemini\r\nfp:none$/);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].sni, 'PT.test'); // the hello is replayed untouched
    assert.equal(seen[0].hadHeader, false);
    const b = await ask(s.port, 'pt.test', 'gemini://x/', withCert());
    assert.ok(b.data.endsWith(`fp:${clientCert.fp}`), b.data);
    assert.ok(!s.output().includes(clientCert.fp));
    // wildcard: exactly one label
    assert.match((await ask(s.port, 'x.wild.test')).data, /^20 /);
    assert.match((await ask(s.port, 'wild.test', 'gemini://wild.test/')).data, /^53 /);
    assert.match((await ask(s.port, 'a.b.wild.test', 'gemini://a.b.wild.test/')).data, /^53 /);
    // listed domain terminates locally and serves the site
    const l = await ask(s.port, 'localhost', 'gemini://localhost/');
    assert.match(l.data, /^20 text\/gemini/);
    assert.match(l.data, /# Hello/);
    // unlisted host without a pass-through match: terminated, 53
    assert.match((await ask(s.port, 'unlisted.test', 'gemini://unlisted.test/')).data, /^53 /);
    assert.match((await ask(s.port, undefined, 'gemini://x/')).data, /^53 /);
    assert.equal(seen.length, 3);
    assert.match(s.output(), /Pass-through: pt\.test -> 127\.0\.0\.1:/);
  });
  test('PROXY v2 header with selected fields arrives before the ClientHello', async () => {
    const s = await start('v2', `routes:\n${pt('pt.test', '    send_proxy_protocol: v2\n    proxy_fields: [client_ip, client_port, sni]\n')}`);
    seen = [];
    const r = await ask(s.port, 'Pt.Test');
    assert.match(r.data, /^20 /);
    const e = seen[0];
    assert.equal(e.afterHeader, 0x16);
    assert.match(e.v2!.srcAddress, /^(127\.0\.0\.1|0000:0000:0000:0000:0000:0000:0000:0001)$/);
    assert.equal(e.v2!.srcPort, r.localPort);
    assert.equal(e.v2!.dstPort, upPort);
    assert.deepEqual(e.tlvs.map((t) => t.type), [0x02]);
    assert.equal(tlv(e, 0x02)!.toString(), 'pt.test');
    assert.equal(e.sni, 'Pt.Test'); // replayed untouched; the PROXY TLV is normalized
  });
  test('PROXY v2 without client_port or sni carries neither', async () => {
    const s = await start('v2min', `routes:\n${pt('pt.test', '    send_proxy_protocol: v2\n')}`);
    seen = [];
    assert.match((await ask(s.port, 'pt.test')).data, /^20 /);
    assert.equal(seen[0].v2!.srcPort, 0);
    assert.equal(seen[0].tlvs.length, 0);
  });
  test('PROXY v1 header before the ClientHello', async () => {
    const s = await start('v1', `routes:\n${pt('pt.test', '    send_proxy_protocol: v1\n    proxy_fields: [client_ip, client_port]\n')}`);
    seen = [];
    const r = await ask(s.port, 'pt.test');
    assert.match(r.data, /^20 /);
    assert.equal(seen[0].afterHeader, 0x16);
    assert.equal(seen[0].v1!.srcPort, r.localPort);
    assert.match(seen[0].v1!.srcAddress, /^127\.0\.0\.1$/);
  });
  test('incoming PROXY mode: the upstream header carries the real client source', async () => {
    const s = await start('incoming', `server:\n  proxy_protocol: true\nroutes:\n${pt('pt.test', '    send_proxy_protocol: v2\n    proxy_fields: [client_ip, client_port, sni]\n')}`);
    const viaProxy = (servername: string, version: 'v1' | 'v2', url: string) =>
      new Promise<string>((resolve) => {
        let data = '';
        const raw = net.connect(s.port, '127.0.0.1', () => {
          raw.write(proxyHeader(version, '198.51.100.9', s.port));
          const c = tls.connect({ socket: raw, servername, rejectUnauthorized: false });
          c.on('secureConnect', () => c.write(`${url}\r\n`));
          c.on('data', (d) => (data += d));
          c.on('error', () => {});
          c.on('close', () => resolve(data));
        });
        raw.on('error', () => {});
      });
    for (const version of ['v2', 'v1'] as const) {
      seen = [];
      assert.match(await viaProxy('pt.test', version, 'gemini://x/'), /^20 /);
      assert.equal(seen[0].v2!.srcAddress, '198.51.100.9');
      assert.equal(seen[0].v2!.srcPort, 54321);
      assert.equal(tlv(seen[0], 0x02)!.toString(), 'pt.test');
    }
    // terminated branch still works behind PROXY
    assert.match(await viaProxy('localhost', 'v2', 'gemini://localhost/'), /# Hello/);
  });
  test('catch-all `*`: missing SNI and any unlisted host relay; listed domain terminates', async () => {
    const s = await start('catchall', `routes:\n${pt('*')}`);
    seen = [];
    assert.match((await ask(s.port, undefined)).data, /^20 /);
    assert.equal(seen[0].sni, undefined);
    assert.match((await ask(s.port, 'whatever.example')).data, /^20 /);
    assert.equal(seen.length, 2);
    assert.match((await ask(s.port, 'localhost', 'gemini://localhost/')).data, /# Hello/);
    assert.equal(seen.length, 2);
  });
  test('without `*`, a missing SNI is terminated; a terminating wildcard wins its tier', async () => {
    const s = await start('tiers', `routes:\n${pt('*')}  - host: "*.term.test"\n    type: static\n`);
    seen = [];
    assert.match((await ask(s.port, 'x.term.test', 'gemini://x.term.test/')).data, /# Hello/);
    assert.equal(seen.length, 0);
    assert.match((await ask(s.port, 'other.test')).data, /^20 /);
    assert.equal(seen.length, 1);
  });
  test('garbage, oversize and slow hellos are closed; the server survives', async () => {
    const s = await start('bad', `routes:\n${pt('pt.test')}`);
    const closes = (bytes: Buffer, end = false) =>
      new Promise<number>((resolve) => {
        const t0 = Date.now();
        const c = net.connect(s.port, '127.0.0.1', () => {
          c.write(bytes);
          if (end) c.end();
        });
        c.on('error', () => {});
        c.on('close', () => resolve(Date.now() - t0));
        setTimeout(() => {
          c.destroy();
          resolve(-1);
        }, 14_000);
      });
    assert.ok((await closes(Buffer.from('GET / HTTP/1.1\r\n\r\n'))) >= 0);
    assert.ok((await closes(Buffer.from([0x16, 0x03, 0x01, 0x40, 0x01, 1, 2, 3]))) >= 0);
    assert.ok((await closes(Buffer.concat([Buffer.from([0x16, 0x03, 0x01, 0x3f, 0xff, 0x01, 0, 0x3f, 0xfb]), Buffer.alloc(30000, 1)]))) >= 0);
    // partial hello, then silence: closed by the 10 s timer
    const ms = await closes(Buffer.from([0x16, 0x03, 0x01, 0x00, 0xff, 0x01]));
    assert.ok(ms >= 9000 && ms < 13_000, `closed after ${ms} ms`);
    assert.equal(s.proc.exitCode, null);
    assert.match((await ask(s.port, 'pt.test')).data, /^20 /);
    assert.match((await ask(s.port, 'localhost', 'gemini://localhost/')).data, /# Hello/);
  });
  test('max_request_bytes cuts the relay; a small request still works', async () => {
    const s = await start('reqcap', `routes:\n${pt('pt.test', '    max_request_bytes: 4000\n')}`);
    const ok = await ask(s.port, 'pt.test');
    assert.match(ok.data, /^20 /);
    const big = await ask(s.port, 'pt.test', 'gemini://x/', {}, Buffer.from(`gemini://x/${'a'.repeat(10000)}\r\n`));
    assert.equal(big.data, '');
    assert.equal(big.closed, true);
  });
  test('max_response_bytes cuts the relay', async () => {
    const s = await start('respcap', `routes:\n${pt('pt.test', '    max_response_bytes: 1024\n')}`);
    const r = await ask(s.port, 'pt.test');
    assert.equal(r.data, '');
    assert.equal(r.closed, true);
    await settle();
    assert.match(s.output(), /response too large/);
  });
  test('unreachable upstream closes the client', async () => {
    const s = await start('dead', `routes:\n${pt('pt.test', '', deadPort)}`);
    const r = await ask(s.port, 'pt.test');
    assert.equal(r.secure, false);
    assert.equal(r.closed, true);
    await settle();
    assert.match(s.output(), /Passthrough pt\.test -> 127\.0\.0\.1:\d+: upstream ECONNREFUSED/);
    assert.equal(s.proc.exitCode, null);
  });
  test('startup rejects invalid pass-through routes', async () => {
    const bad: Array<[string, RegExp]> = [
      [`routes:\n${pt('pt.test', '    path: /x\n')}`, /routes\[0\]\.path: not allowed when tls_mode is passthrough/],
      [`routes:\n${pt('pt.test', `    tls_fingerprint: "${upstreamCert.fp}"\n`)}`, /routes\[0\]\.tls_fingerprint: not allowed when tls_mode is passthrough/],
      [`routes:\n${pt('pt.test', '    send_proxy_protocol: v2\n    proxy_fields: [client_cert_fingerprint]\n')}`, /proxy_fields\[0\]: "client_cert_fingerprint" is not available/],
      [`routes:\n${pt('localhost')}`, /routes\[0\]\.host: is a served domain/],
    ];
    let n = 0;
    for (const [yml, re] of bad) {
      const f = path.join(tmpRoot, `bad${n}.yml`);
      fs.writeFileSync(f, yml);
      await assert.rejects(startServer({ CONFIG_FILE: f }, tmpRoot, `badstart${n++}`, serverCert), (e: Error) => re.test(e.message));
    }
  });
});
