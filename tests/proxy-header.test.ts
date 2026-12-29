import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildProxyV1Header, buildProxyV2Header, parseProxyV1Header, parseProxyV2Header } from '../src/protocol/proxy.ts';
import { MAX_PROXY_V1_SIZE, MAX_PROXY_V2_SIZE, PROXY_V2_SIGNATURE } from '../src/constants.ts';
const expand6 = (a: string) => a.match(/.{1,4}/g)!.join(':');
test('v1 round trip for IPv4 and IPv6', () => {
  const v4 = buildProxyV1Header({ src: '203.0.113.7', dst: '192.0.2.1', srcPort: 0, dstPort: 1965 });
  assert.equal(v4.toString(), 'PROXY TCP4 203.0.113.7 192.0.2.1 0 1965\r\n');
  assert.deepEqual(parseProxyV1Header(v4.toString().slice(0, -2)), { srcAddress: '203.0.113.7', dstAddress: '192.0.2.1', srcPort: 0, dstPort: 1965 });
  const v6 = buildProxyV1Header({ src: '2001:db8::1', dst: '::1', srcPort: 0, dstPort: 1965 });
  assert.equal(v6.toString(), 'PROXY TCP6 2001:db8::1 ::1 0 1965\r\n');
  assert.ok(v6.length <= MAX_PROXY_V1_SIZE);
  const max = buildProxyV1Header({ src: 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', dst: 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', srcPort: 65535, dstPort: 65535 });
  assert.ok(max.length <= MAX_PROXY_V1_SIZE);
});
test('v2 round trip for IPv4 and IPv6', () => {
  const v4 = buildProxyV2Header({ src: '203.0.113.7', dst: '192.0.2.1', srcPort: 0, dstPort: 1965 });
  assert.deepEqual(parseProxyV2Header(v4), { info: { srcAddress: '203.0.113.7', dstAddress: '192.0.2.1', srcPort: 0, dstPort: 1965 }, headerLength: v4.length });
  const v6 = buildProxyV2Header({ src: '2001:db8::1', dst: '::1', srcPort: 0, dstPort: 1965 });
  const p = parseProxyV2Header(v6);
  assert.equal(p.headerLength, v6.length);
  assert.equal(p.info?.srcAddress, expand6('20010db8000000000000000000000001'));
  assert.equal(p.info?.dstAddress, expand6('00000000000000000000000000000001'));
  assert.equal(p.info?.dstPort, 1965);
  assert.ok(v6.length <= MAX_PROXY_V2_SIZE);
});
test('IPv4-mapped sources become IPv4; mixed families are mapped to IPv6', () => {
  assert.equal(buildProxyV1Header({ src: '::ffff:198.51.100.2', dst: '192.0.2.1', srcPort: 1, dstPort: 2 }).toString(), 'PROXY TCP4 198.51.100.2 192.0.2.1 1 2\r\n');
  const mixed = buildProxyV2Header({ src: '2001:db8::5', dst: '192.0.2.1', srcPort: 1, dstPort: 2 });
  assert.equal(parseProxyV2Header(mixed).info?.dstAddress, expand6('00000000000000000000ffffc0000201'));
});
test('unknown sources give UNKNOWN (v1) and LOCAL (v2)', () => {
  for (const src of ['unknown', '', 'not-an-ip']) {
    assert.equal(buildProxyV1Header({ src, dst: '192.0.2.1', srcPort: 0, dstPort: 1965 }).toString(), 'PROXY UNKNOWN\r\n');
    const local = buildProxyV2Header({ src, dst: '192.0.2.1', srcPort: 0, dstPort: 1965 });
    assert.deepEqual(parseProxyV2Header(local), { info: null, headerLength: 16 });
  }
});

test('v2 headers whose length is shorter than the address block are consumed without throwing', () => {
  const hdr = (famProto: number, len: number) => {
    const b = Buffer.alloc(16 + len);
    PROXY_V2_SIGNATURE.copy(b, 0);
    b[12] = 0x21;
    b[13] = famProto;
    b.writeUInt16BE(len, 14);
    return b;
  };
  assert.deepEqual(parseProxyV2Header(hdr(0x11, 0)), { info: null, headerLength: 16 });
  assert.deepEqual(parseProxyV2Header(hdr(0x11, 11)), { info: null, headerLength: 27 });
  assert.deepEqual(parseProxyV2Header(hdr(0x21, 35)), { info: null, headerLength: 51 });
  assert.equal(parseProxyV2Header(hdr(0x11, 12)).info?.srcAddress, '0.0.0.0');
});
test('hex-form IPv4-mapped IPv6 addresses keep their address in the header', () => {
  assert.equal(buildProxyV1Header({ src: '::ffff:c0a8:1', dst: '::1', srcPort: 1, dstPort: 2 }).toString(), 'PROXY TCP6 ::ffff:c0a8:1 ::1 1 2\r\n');
  assert.equal(buildProxyV1Header({ src: '::ffff:1.2.3.4', dst: '5.6.7.8', srcPort: 1, dstPort: 2 }).toString(), 'PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n');
});
