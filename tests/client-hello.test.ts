import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
const { parseClientHello, normalizeSni } = await import('../src/protocol/client-hello.ts');
const { CLIENT_HELLO_MAX_BYTES } = await import('../src/constants.ts');
/** First bytes a real TLS client sends (captured from tls.connect). */
function capture(opts: tls.ConnectionOptions): Promise<Buffer> {
  return new Promise((resolve) => {
    const server = net.createServer((s) => {
      s.once('data', (d) => {
        s.destroy();
        server.close();
        resolve(d);
      });
      s.on('error', () => {});
    });
    server.listen(0, () => {
      const c = tls.connect({ host: '127.0.0.1', port: (server.address() as net.AddressInfo).port, ...opts });
      c.on('error', () => {});
    });
  });
}
interface Hello {
  sni?: Buffer | null;
  extensions?: Buffer[];
  suites?: number;
  versionMajor?: number;
  sessionId?: number;
  compression?: number;
}
const u16 = (n: number) => Buffer.from([n >> 8, n & 0xff]);
const ext = (type: number, data: Buffer) => Buffer.concat([u16(type), u16(data.length), data]);
const sniExt = (...entries: [number, Buffer][]) => {
  const list = Buffer.concat(entries.map(([t, n]) => Buffer.concat([Buffer.from([t]), u16(n.length), n])));
  return ext(0, Buffer.concat([u16(list.length), list]));
};
/** Handshake message (type + 3-byte length + body). */
function handshake(h: Hello = {}): Buffer {
  const exts = h.extensions ?? (h.sni ? [sniExt([0, h.sni])] : []);
  const suites = Buffer.alloc(h.suites ?? 4, 0x13);
  const extBlock = Buffer.concat(exts);
  const body = Buffer.concat([
    Buffer.from([h.versionMajor ?? 3, 3]),
    Buffer.alloc(32, 1),
    Buffer.from([h.sessionId ?? 0]),
    Buffer.alloc(h.sessionId ?? 0, 2),
    u16(suites.length),
    suites,
    Buffer.from([h.compression ?? 1]),
    Buffer.alloc(h.compression ?? 1, 0),
    ...(exts.length ? [u16(extBlock.length), extBlock] : []),
  ]);
  return Buffer.concat([Buffer.from([1, 0, body.length >> 8, body.length & 0xff]), body]);
}
const record = (payload: Buffer, type = 0x16, major = 3) => Buffer.concat([Buffer.from([type, major, 1]), u16(payload.length), payload]);
const hello = (h: Hello = {}) => record(handshake(h));
const sni = (name: string) => Buffer.from(name, 'latin1');
test('real tls.connect ClientHello: SNI extracted', async () => {
  const buf = await capture({ servername: 'Real.Example.org' });
  assert.deepEqual(parseClientHello(buf), { kind: 'ok', sni: 'real.example.org' });
});
test('real ClientHello without servername (IP host): no SNI', async () => {
  const buf = await capture({});
  assert.deepEqual(parseClientHello(buf), { kind: 'ok' });
});
test('real ClientHello truncated at every offset is incomplete', async () => {
  const buf = await capture({ servername: 'cut.example.org' });
  for (let i = 0; i < buf.length; i++) {
    assert.equal(parseClientHello(buf.subarray(0, i)).kind, 'incomplete', `offset ${i}`);
  }
  assert.equal(parseClientHello(buf).kind, 'ok');
});
test('hand-built hello: lowercase, trailing dot, IP literal, no SNI', () => {
  assert.deepEqual(parseClientHello(hello({ sni: sni('Host.Example.ORG') })), { kind: 'ok', sni: 'host.example.org' });
  assert.deepEqual(parseClientHello(hello({ sni: sni('host.example.org.') })), { kind: 'ok', sni: 'host.example.org' });
  assert.deepEqual(parseClientHello(hello({ sni: sni('192.0.2.1') })), { kind: 'ok' });
  assert.deepEqual(parseClientHello(hello({ sni: sni('2001:db8::1') })), { kind: 'ok' });
  assert.deepEqual(parseClientHello(hello()), { kind: 'ok' });
  assert.deepEqual(parseClientHello(hello({ extensions: [ext(10, Buffer.from([0, 2, 0, 23]))] })), { kind: 'ok' });
});
test('hand-built hello truncated at every offset is incomplete', () => {
  const buf = hello({ sni: sni('a.example.org'), sessionId: 32 });
  for (let i = 0; i < buf.length; i++) assert.equal(parseClientHello(buf.subarray(0, i)).kind, 'incomplete', `offset ${i}`);
});
test('handshake fragmented over records (down to 1 byte per record)', () => {
  const hs = handshake({ sni: sni('frag.example.org') });
  const three = Buffer.concat([record(hs.subarray(0, 3)), record(hs.subarray(3, 10)), record(hs.subarray(10))]);
  assert.deepEqual(parseClientHello(three), { kind: 'ok', sni: 'frag.example.org' });
  assert.equal(parseClientHello(three.subarray(0, three.length - 1)).kind, 'incomplete');
  const small = handshake({ sni: sni('x.org'), suites: 2 });
  const parts = [...Array(7).keys()].map((i) => record(small.subarray(i, i + 1)));
  parts.push(record(small.subarray(7)));
  assert.deepEqual(parseClientHello(Buffer.concat(parts)), { kind: 'ok', sni: 'x.org' });
});
test('more than 8 records is invalid', () => {
  const hs = handshake({ sni: sni('x.org'), suites: 2 });
  const parts = [...Array(9).keys()].map((i) => record(hs.subarray(i, i + 1)));
  parts.push(record(hs.subarray(9)));
  assert.equal(parseClientHello(Buffer.concat(parts)).kind, 'invalid');
});
test('wrong record type, version, handshake type', () => {
  assert.equal(parseClientHello(Buffer.from('GET / HTTP/1.1\r\n\r\n')).kind, 'invalid');
  assert.equal(parseClientHello(Buffer.from([0x17])).kind, 'invalid');
  assert.equal(parseClientHello(record(handshake(), 0x15)).kind, 'invalid');
  assert.equal(parseClientHello(record(handshake(), 0x16, 2)).kind, 'invalid');
  assert.equal(parseClientHello(hello({ versionMajor: 2 })).kind, 'invalid');
  const hs = handshake();
  hs[0] = 2;
  assert.equal(parseClientHello(record(hs)).kind, 'invalid');
});
test('oversize record, handshake and buffer', () => {
  assert.equal(parseClientHello(Buffer.from([0x16, 3, 1, 0x40, 0x01])).kind, 'invalid');
  assert.equal(parseClientHello(Buffer.from([0x16, 3, 1, 0, 0])).kind, 'invalid');
  const big = Buffer.from([1, 0, 0x40, 0x01]);
  assert.equal(parseClientHello(record(Buffer.concat([big, Buffer.alloc(10)]))).kind, 'invalid');
  const full = Buffer.concat([Buffer.from([1, 0, 0x3f, 0xfc]), Buffer.alloc(0x3ffc)]);
  const many = Buffer.concat([record(full.subarray(0, 5000)), record(full.subarray(5000, 10000)), record(full.subarray(10000))]);
  assert.equal(parseClientHello(many.subarray(0, 10010)).kind, 'incomplete');
  assert.equal(parseClientHello(Buffer.concat([Buffer.from([0x16, 3, 1, 0x3f, 0xff]), Buffer.alloc(CLIENT_HELLO_MAX_BYTES, 1)])).kind, 'invalid');
});
test('data after the ClientHello in the same handshake is invalid', () => {
  const hs = Buffer.concat([handshake(), Buffer.from([0])]);
  assert.equal(parseClientHello(record(hs)).kind, 'invalid');
});
test('malformed extensions', () => {
  const s = sniExt([0, sni('a.org')]);
  // extension length claims more than present
  const bad = Buffer.concat([u16(0), u16(500), Buffer.from([0, 1, 0])]);
  assert.equal(parseClientHello(hello({ extensions: [bad] })).kind, 'invalid');
  // list length inconsistent
  const inconsistent = ext(0, Buffer.concat([u16(50), Buffer.from([0]), u16(1), Buffer.from('a')]));
  assert.equal(parseClientHello(hello({ extensions: [inconsistent] })).kind, 'invalid');
  // name length beyond the list
  const longName = ext(0, Buffer.concat([u16(6), Buffer.from([0]), u16(40), Buffer.from('abc')]));
  assert.equal(parseClientHello(hello({ extensions: [longName] })).kind, 'invalid');
  // extensions block not tiling exactly (trailing byte)
  const hs = handshake({ extensions: [s] });
  const withTrailing = Buffer.concat([hs, Buffer.from([0])]);
  withTrailing[3] += 1;
  assert.equal(parseClientHello(record(withTrailing)).kind, 'invalid');
  // one dangling byte inside the extension block
  const dangling = handshake({ extensions: [s, Buffer.from([0])] });
  assert.equal(parseClientHello(record(dangling)).kind, 'invalid');
});
test('duplicate server_name extension, empty list, empty name', () => {
  const s = sniExt([0, sni('a.org')]);
  assert.equal(parseClientHello(hello({ extensions: [s, s] })).kind, 'invalid');
  assert.equal(parseClientHello(hello({ extensions: [ext(0, u16(0))] })).kind, 'invalid');
  assert.equal(parseClientHello(hello({ extensions: [sniExt([0, Buffer.alloc(0)])] })).kind, 'invalid');
});
test('only the first host_name counts; other name types are skipped', () => {
  const two = sniExt([0, sni('first.org')], [0, sni('second.org')]);
  assert.deepEqual(parseClientHello(hello({ extensions: [two] })), { kind: 'ok', sni: 'first.org' });
  const other = sniExt([7, sni('x')], [0, sni('after.org')]);
  assert.deepEqual(parseClientHello(hello({ extensions: [other] })), { kind: 'ok', sni: 'after.org' });
  assert.deepEqual(parseClientHello(hello({ extensions: [sniExt([7, sni('only')])] })), { kind: 'ok' });
});
test('bad host_name characters are invalid', () => {
  for (const n of ['a b.org', 'a/b.org', 'a\u0000.org', 'ä.org', '..']) {
    assert.equal(parseClientHello(hello({ sni: sni(n) })).kind, 'invalid', n);
  }
  assert.equal(parseClientHello(hello({ sni: sni('a'.repeat(256)) })).kind, 'invalid');
});
test('odd cipher_suites length, bad session_id, empty compression', () => {
  assert.equal(parseClientHello(hello({ suites: 3 })).kind, 'invalid');
  assert.equal(parseClientHello(hello({ suites: 0 })).kind, 'invalid');
  assert.equal(parseClientHello(hello({ sessionId: 33 })).kind, 'invalid');
  assert.equal(parseClientHello(hello({ compression: 0 })).kind, 'invalid');
});
test('normalizeSni', () => {
  assert.equal(normalizeSni('A.B.'), 'a.b');
  assert.equal(normalizeSni('a_b.org'), 'a_b.org');
  assert.equal(normalizeSni('1.2.3.4'), undefined);
  assert.equal(normalizeSni(''), undefined);
  assert.equal(normalizeSni('.'), undefined);
  assert.equal(normalizeSni('a b'), undefined);
});
