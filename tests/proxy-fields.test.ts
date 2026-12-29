import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildProxyV1Header, buildProxyV2Header, buildUpstreamProxyHeader, parseProxyV2Header } from '../src/protocol/proxy.ts';
import { MAX_PROXY_V2_SIZE } from '../src/constants.ts';
import { DEFAULT_PROXY_FIELDS, PROXY_FIELDS, type ProxyField } from '../src/config/proxy-fields.ts';

const FP = 'AB'.repeat(32);
const ctx = {
  clientIp: '203.0.113.7',
  clientPort: 54321,
  dst: '192.0.2.1',
  dstPort: 1965,
  sni: 'Example.Org',
  tlsVersion: 'TLSv1.3',
  tlsCipher: 'TLS_AES_256_GCM_SHA384',
  certCn: 'alice',
  certFingerprint: FP,
};

/** Test-side TLV reader: returns the TLV list after the addresses of a v2 header. */
function tlvs(buf: Buffer): Array<{ type: number; value: Buffer }> {
  const total = 16 + buf.readUInt16BE(14);
  assert.equal(total, buf.length, 'length field covers the whole header');
  const addr = (buf[13] >> 4) === 1 ? 12 : (buf[13] >> 4) === 2 ? 36 : 0;
  return readTlvs(buf.subarray(16 + addr));
}
function readTlvs(b: Buffer): Array<{ type: number; value: Buffer }> {
  const out = [];
  let i = 0;
  while (i < b.length) {
    const len = b.readUInt16BE(i + 1);
    out.push({ type: b[i], value: b.subarray(i + 3, i + 3 + len) });
    i += 3 + len;
  }
  assert.equal(i, b.length);
  return out;
}

test('default fields reproduce the previous header byte for byte', () => {
  const old1 = buildProxyV1Header({ src: ctx.clientIp, dst: ctx.dst, srcPort: 0, dstPort: 1965 });
  const old2 = buildProxyV2Header({ src: ctx.clientIp, dst: ctx.dst, srcPort: 0, dstPort: 1965 });
  assert.deepEqual(buildUpstreamProxyHeader('v1', DEFAULT_PROXY_FIELDS, ctx), old1);
  assert.deepEqual(buildUpstreamProxyHeader('v2', DEFAULT_PROXY_FIELDS, ctx), old2);
  const v6 = { ...ctx, clientIp: '2001:db8::1', dst: '::1' };
  assert.deepEqual(
    buildUpstreamProxyHeader('v2', DEFAULT_PROXY_FIELDS, v6),
    buildProxyV2Header({ src: '2001:db8::1', dst: '::1', srcPort: 0, dstPort: 1965 })
  );
});

test('client_port and unselected client_ip', () => {
  const h = buildUpstreamProxyHeader('v2', ['client_ip', 'client_port'], ctx);
  assert.equal(parseProxyV2Header(h).info?.srcPort, 54321);
  const noIp = parseProxyV2Header(buildUpstreamProxyHeader('v2', ['client_port'], ctx)).info!;
  assert.equal(noIp.srcAddress, '0.0.0.0');
  assert.equal(noIp.srcPort, 54321);
  const none = parseProxyV2Header(buildUpstreamProxyHeader('v2', ['sni'], ctx)).info!;
  assert.equal(none.srcAddress, '0.0.0.0');
  assert.equal(none.srcPort, 0);
  const v6 = parseProxyV2Header(buildUpstreamProxyHeader('v2', ['sni'], { ...ctx, dst: '::1' })).info!;
  assert.equal(v6.srcAddress, '0000:0000:0000:0000:0000:0000:0000:0000');
  assert.equal(buildUpstreamProxyHeader('v1', ['client_port'], ctx).toString(), 'PROXY TCP4 0.0.0.0 192.0.2.1 54321 1965\r\n');
  assert.equal(buildUpstreamProxyHeader('v1', ['client_ip', 'client_port'], ctx).toString(), 'PROXY TCP4 203.0.113.7 192.0.2.1 54321 1965\r\n');
  assert.equal(buildUpstreamProxyHeader('v1', ['client_ip'], ctx).toString(), 'PROXY TCP4 203.0.113.7 192.0.2.1 0 1965\r\n');
});

test('IPv6 client with TLVs keeps a consistent length', () => {
  const h = buildUpstreamProxyHeader('v2', PROXY_FIELDS, { ...ctx, clientIp: '2001:db8::9', dst: '2001:db8::1' });
  assert.equal(h[13], 0x21);
  const t = tlvs(h);
  assert.deepEqual(t.map((x) => x.type), [0x02, 0x20, 0xe0]);
});

test('each TLV field', () => {
  const only = (f: ProxyField) => tlvs(buildUpstreamProxyHeader('v2', [f], ctx));
  const sni = only('sni');
  assert.deepEqual(sni.map((x) => x.type), [0x02]);
  assert.equal(sni[0].value.toString(), 'example.org');

  const ssl = (f: ProxyField, c = ctx) => {
    const t = tlvs(buildUpstreamProxyHeader('v2', [f], c));
    assert.equal(t.length, f === 'client_cert_fingerprint' ? 2 : 1);
    assert.equal(t[0].type, 0x20);
    const v = t[0].value;
    return { client: v[0], verify: v.readUInt32BE(1), sub: readTlvs(v.subarray(5)), top: t };
  };
  const ver = ssl('tls_version');
  assert.deepEqual(ver.sub.map((x) => [x.type, x.value.toString()]), [[0x21, 'TLSv1.3']]);
  assert.equal(ver.verify, 1);
  const cip = ssl('tls_cipher');
  assert.deepEqual(cip.sub.map((x) => [x.type, x.value.toString()]), [[0x23, 'TLS_AES_256_GCM_SHA384']]);
  const cn = ssl('client_cert_cn');
  assert.deepEqual(cn.sub.map((x) => [x.type, x.value.toString()]), [[0x22, 'alice']]);
  assert.equal(cn.client, 0x03);
  const fp = ssl('client_cert_fingerprint');
  assert.equal(fp.top[1].type, 0xe0);
  assert.equal(fp.top[1].value.toString(), FP);
  assert.match(fp.top[1].value.toString(), /^[0-9A-F]{64}$/);
  assert.equal(fp.sub.length, 0);
});

test('SSL flags without a client certificate; unknown values are omitted', () => {
  const noCert = { ...ctx, certCn: undefined, certFingerprint: undefined };
  const t = tlvs(buildUpstreamProxyHeader('v2', ['tls_version', 'client_cert_cn', 'client_cert_fingerprint'], noCert));
  assert.deepEqual(t.map((x) => x.type), [0x20]);
  assert.equal(t[0].value[0], 0x01);
  assert.deepEqual(readTlvs(t[0].value.subarray(5)).map((x) => x.type), [0x21]);
  assert.deepEqual(tlvs(buildUpstreamProxyHeader('v2', ['sni'], { ...ctx, sni: undefined })), []);
});

test('canonical order does not depend on the list order', () => {
  const a = buildUpstreamProxyHeader('v2', ['client_cert_fingerprint', 'tls_cipher', 'sni', 'client_ip'], ctx);
  const b = buildUpstreamProxyHeader('v2', ['client_ip', 'sni', 'tls_cipher', 'client_cert_fingerprint'], ctx);
  assert.deepEqual(a, b);
  assert.deepEqual(tlvs(a).map((x) => x.type), [0x02, 0x20, 0xe0]);
  const sub = readTlvs(tlvs(buildUpstreamProxyHeader('v2', ['client_cert_cn', 'tls_cipher', 'tls_version'], ctx))[0].value.subarray(5));
  assert.deepEqual(sub.map((x) => x.type), [0x21, 0x22, 0x23]);
});

test('values are cut at 255 bytes without splitting a character', () => {
  const t = tlvs(buildUpstreamProxyHeader('v2', ['client_cert_cn'], { ...ctx, certCn: 'x'.repeat(300) }));
  assert.equal(readTlvs(t[0].value.subarray(5))[0].value.length, 255);
  const cn = readTlvs(tlvs(buildUpstreamProxyHeader('v2', ['client_cert_cn'], { ...ctx, certCn: 'é'.repeat(200) }))[0].value.subarray(5))[0].value;
  assert.equal(cn.length, 254);
  assert.equal(cn.toString(), 'é'.repeat(127));
  const s = tlvs(buildUpstreamProxyHeader('v2', ['sni'], { ...ctx, sni: 'a'.repeat(400) }));
  assert.equal(s[0].value.length, 255);
});

test('a LOCAL header carries TLVs and a consistent length', () => {
  const h = buildUpstreamProxyHeader('v2', ['sni'], { ...ctx, clientIp: 'unknown', dst: 'not-an-ip' });
  assert.equal(h[12], 0x20);
  assert.equal(16 + h.readUInt16BE(14), h.length);
  assert.deepEqual(readTlvs(h.subarray(16)).map((x) => x.type), [0x02]);
  assert.deepEqual(parseProxyV2Header(h), { info: null, headerLength: h.length });
});

test('a realistic header with every field fits MAX_PROXY_V2_SIZE', () => {
  const h = buildUpstreamProxyHeader('v2', PROXY_FIELDS, {
    ...ctx,
    clientIp: '2001:db8::9',
    dst: '2001:db8::1',
    sni: 'gemini.example.org',
    certCn: 'a realistic common name',
  });
  assert.ok(h.length <= MAX_PROXY_V2_SIZE, String(h.length));
  assert.equal(parseProxyV2Header(h).headerLength, h.length);
});
