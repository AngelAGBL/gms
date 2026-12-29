import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { gemini } from '../scripts/titan-client.ts';
import { PROXY_V2_SIGNATURE } from '../src/constants.ts';
import { parseProxyV1Header, parseProxyV2Header } from '../src/protocol/proxy.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';

interface Seen {
  v1?: { srcAddress: string; srcPort: number } | null;
  v2?: { srcAddress: string; srcPort: number; dstPort: number } | null;
  tlvs: Array<{ type: number; value: Buffer }>;
}

describe('integration (proxy_fields)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-pf-'));
  let serverCert: { cert: string; key: string };
  let clientCert: { cert: string; key: string; fp: string };
  let upstreamCert: { cert: string; key: string; fp: string };
  let fake: net.Server;
  let upPort = 0;
  let seen: Seen[] = [];
  const started: Server[] = [];

  const start = async (name: string, yml: string) => {
    const f = path.join(tmpRoot, `${name}.yml`);
    fs.writeFileSync(f, yml);
    const s = await startServer({ CONFIG_FILE: f }, tmpRoot, name, serverCert);
    started.push(s);
    return s;
  };
  const route = (proxy: string) =>
    `routes:\n  - path: /gem\n    type: proxy\n    upstream: gemini://127.0.0.1:${upPort}\n    tls_fingerprint: "${upstreamCert.fp}"\n${proxy}`;
  const get = (s: Server, extra: Record<string, unknown> = {}) =>
    gemini({ host: 'localhost', port: s.port, url: 'gemini://localhost/gem/x', ...extra } as never);

  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    serverCert = makeCert(tmpRoot, 'server');
    clientCert = makeCert(tmpRoot, 'client');
    upstreamCert = makeCert(tmpRoot, 'upstream');
    const opts = { key: fs.readFileSync(upstreamCert.key), cert: fs.readFileSync(upstreamCert.cert) };
    fake = net.createServer((raw) => {
      raw.on('error', () => {});
      let buf = Buffer.alloc(0);
      const entry: Seen = { tlvs: [] };
      raw.on('readable', () => {
        let chunk: Buffer | null;
        while ((chunk = raw.read()) !== null) {
          buf = Buffer.concat([buf, chunk]);
          let rest: Buffer | undefined;
          if (buf.length >= 16 && buf.subarray(0, 12).equals(PROXY_V2_SIGNATURE)) {
            const r = parseProxyV2Header(buf);
            if (!r.headerLength) continue;
            entry.v2 = r.info as Seen['v2'];
            let i = 16 + (buf[13] >> 4 === 1 ? 12 : 36);
            while (i < r.headerLength) {
              const len = buf.readUInt16BE(i + 1);
              entry.tlvs.push({ type: buf[i], value: buf.subarray(i + 3, i + 3 + len) });
              i += 3 + len;
            }
            rest = buf.subarray(r.headerLength);
          } else if (buf.subarray(0, 6).toString() === 'PROXY ' && buf.includes('\r\n')) {
            const end = buf.indexOf('\r\n');
            entry.v1 = parseProxyV1Header(buf.subarray(0, end).toString());
            rest = buf.subarray(end + 2);
          }
          if (!rest) continue;
          raw.removeAllListeners('readable');
          if (rest.length > 0) raw.unshift(rest);
          const t = new tls.TLSSocket(raw, { isServer: true, ...opts });
          t.on('error', () => {});
          t.once('data', () => {
            seen.push(entry);
            t.end('20 text/gemini\r\nok');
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

  test('v2 with all fields, client certificate presented', async () => {
    const s = await start(
      'all',
      route(
        '    send_proxy_protocol: v2\n    proxy_fields: [client_ip, client_port, sni, tls_version, tls_cipher, client_cert_cn, client_cert_fingerprint]\n'
      )
    );
    seen = [];
    const r = await get(s, { cert: fs.readFileSync(clientCert.cert), key: fs.readFileSync(clientCert.key) });
    assert.equal(r.status, 20);
    assert.equal(seen.length, 1);
    const e = seen[0];
    assert.match(e.v2!.srcAddress, /^(127\.0\.0\.1|0000:0000:0000:0000:0000:0000:0000:0001)$/);
    assert.ok(e.v2!.srcPort > 0 && e.v2!.srcPort < 65536 && e.v2!.srcPort !== s.port);
    assert.equal(e.v2!.dstPort, upPort);
    assert.deepEqual(e.tlvs.map((t) => t.type), [0x02, 0x20, 0xe0]);
    assert.equal(tlv(e, 0x02)!.toString(), 'localhost');
    const fp = clientCert.fp.replaceAll(':', '');
    assert.equal(tlv(e, 0xe0)!.toString(), fp);
    const ssl = tlv(e, 0x20)!;
    assert.equal(ssl[0], 0x03);
    assert.equal(ssl.readUInt32BE(1), 1);
    const sub: Record<number, string> = {};
    for (let i = 5; i < ssl.length; ) {
      const len = ssl.readUInt16BE(i + 1);
      sub[ssl[i]] = ssl.subarray(i + 3, i + 3 + len).toString();
      i += 3 + len;
    }
    assert.equal(sub[0x21], 'TLSv1.3');
    assert.equal(sub[0x22], 'client');
    assert.match(sub[0x23], /^TLS_/);
    // The fingerprint and CN never reach the server output.
    assert.ok(!s.output().includes(fp));
    assert.ok(!s.output().toUpperCase().includes(clientCert.fp));
  });

  test('without a client certificate the certificate TLVs are omitted', async () => {
    const s = await start('nocert', route('    send_proxy_protocol: v2\n    proxy_fields: [sni, tls_version, client_cert_fingerprint]\n'));
    seen = [];
    assert.equal((await get(s)).status, 20);
    const e = seen[0];
    assert.equal(tlv(e, 0xe0), undefined);
    assert.equal(e.v2!.srcPort, 0);
    assert.equal(e.v2!.srcAddress, '0.0.0.0');
    assert.equal(tlv(e, 0x20)![0], 0x01);
  });

  test('v1 with client_port carries the real port', async () => {
    const s = await start('v1', route('    send_proxy_protocol: v1\n    proxy_fields: [client_ip, client_port]\n'));
    seen = [];
    assert.equal((await get(s)).status, 20);
    assert.ok(seen[0].v1!.srcPort > 0);
    assert.match(seen[0].v1!.srcAddress, /^(127\.0\.0\.1|::1)$/);
  });

  test('without proxy_fields the header is unchanged (client ip, port 0, no TLVs)', async () => {
    const s = await start('default', route('    send_proxy_protocol: v2\n'));
    seen = [];
    assert.equal((await get(s)).status, 20);
    assert.equal(seen[0].v2!.srcPort, 0);
    assert.deepEqual(seen[0].tlvs, []);
    assert.match(seen[0].v2!.srcAddress, /^(127\.0\.0\.1|0000:0000:0000:0000:0000:0000:0000:0001)$/);
  });
});
