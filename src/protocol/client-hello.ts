import net from 'node:net';
import { CLIENT_HELLO_MAX_BYTES } from '../constants.ts';
export type ClientHelloResult =
  | { kind: 'incomplete' }
  | { kind: 'invalid'; reason: string }
  | { kind: 'ok'; sni?: string };
const MAX_RECORD = 16_384;
const MAX_HANDSHAKE = 16_384;
const MAX_RECORDS = 8;
const SNI_CHARS_RE = /^[a-z0-9_.-]+$/;
const invalid = (reason: string): ClientHelloResult => ({ kind: 'invalid', reason });
/**
 * Lowercases, removes one trailing dot and checks the name (letters, digits, `-`, `_`, `.`; at most
 * 255 characters). Returns undefined for an empty, malformed or IP-literal name (an IP is not a
 * valid SNI, so it counts as "no SNI").
 */
export function normalizeSni(name: string): string | undefined {
  let n = name.toLowerCase();
  if (n.endsWith('.')) n = n.slice(0, -1);
  if (n === '' || n.length > 255 || !SNI_CHARS_RE.test(n) || n.startsWith('.') || n.includes('..') || net.isIP(n)) return undefined;
  return n;
}
/** Bounds-checked reader: any read past the end throws RangeError. */
class Reader {
  pos = 0;
  private readonly b: Buffer;
  private readonly end: number;
  constructor(b: Buffer) {
    this.b = b;
    this.end = b.length;
  }
  get left(): number {
    return this.end - this.pos;
  }
  u8(): number {
    if (this.left < 1) throw new RangeError('short');
    return this.b[this.pos++];
  }
  u16(): number {
    if (this.left < 2) throw new RangeError('short');
    const v = this.b.readUInt16BE(this.pos);
    this.pos += 2;
    return v;
  }
  bytes(n: number): Buffer {
    if (n < 0 || this.left < n) throw new RangeError('short');
    const v = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return v;
  }
}
/** Parses the server_name extension body; the first host_name wins, no host_name means no SNI. */
function parseServerName(data: Buffer): ClientHelloResult {
  const r = new Reader(data);
  const listLen = r.u16();
  if (listLen !== r.left || listLen === 0) return invalid('bad server_name list');
  let host: Buffer | undefined;
  while (r.left > 0) {
    const type = r.u8();
    const name = r.bytes(r.u16());
    if (type === 0 && host === undefined) host = name;
  }
  if (host === undefined) return { kind: 'ok' };
  if (host.length === 0) return invalid('empty host_name');
  const text = host.toString('latin1');
  if (net.isIP(text.toLowerCase().replace(/\.$/, ''))) return { kind: 'ok' };
  const sni = normalizeSni(text);
  return sni === undefined ? invalid('bad host_name') : { kind: 'ok', sni };
}
function parseBody(body: Buffer): ClientHelloResult {
  const r = new Reader(body);
  if (r.u8() !== 3) return invalid('bad client_version');
  r.u8();
  r.bytes(32);
  if (r.bytes(r.u8()).length > 32) return invalid('bad session_id');
  const suites = r.u16();
  if (suites < 2 || suites % 2 !== 0) return invalid('bad cipher_suites');
  r.bytes(suites);
  if (r.bytes(r.u8()).length < 1) return invalid('bad compression_methods');
  if (r.left === 0) return { kind: 'ok' };
  const extLen = r.u16();
  if (extLen !== r.left) return invalid('bad extensions length');
  let result: ClientHelloResult | undefined;
  while (r.left > 0) {
    const type = r.u16();
    const data = r.bytes(r.u16());
    if (type === 0) {
      if (result) return invalid('duplicate server_name');
      result = parseServerName(data);
      if (result.kind === 'invalid') return result;
    }
  }
  return result ?? { kind: 'ok' };
}
/**
 * Extracts the SNI from the start of a TLS connection. Handshake messages split over several
 * records are reassembled. `incomplete` means "read more bytes"; anything else is final.
 */
export function parseClientHello(buf: Buffer): ClientHelloResult {
  try {
    const result = scan(buf);
    if (result.kind === 'incomplete' && buf.length >= CLIENT_HELLO_MAX_BYTES) return invalid('too large');
    return result;
  } catch (e) {
    if (e instanceof RangeError) return invalid('truncated field');
    throw e;
  }
}
function scan(buf: Buffer): ClientHelloResult {
  const chunks: Buffer[] = [];
  let have = 0;
  let want = -1;
  let pos = 0;
  for (let records = 0; ; records++) {
    if (buf.length < pos + 5) {
      if (buf.length >= pos + 1 && buf[pos] !== 0x16) return invalid('not a TLS handshake');
      if (buf.length >= pos + 2 && buf[pos + 1] !== 3) return invalid('bad record version');
      return { kind: 'incomplete' };
    }
    if (records >= MAX_RECORDS) return invalid('too many records');
    if (buf[pos] !== 0x16) return invalid('not a TLS handshake');
    if (buf[pos + 1] !== 3) return invalid('bad record version');
    const len = buf.readUInt16BE(pos + 3);
    if (len === 0 || len > MAX_RECORD) return invalid('bad record length');
    if (buf.length < pos + 5 + len) return { kind: 'incomplete' };
    chunks.push(buf.subarray(pos + 5, pos + 5 + len));
    have += len;
    pos += 5 + len;
    const hs = Buffer.concat(chunks);
    if (want < 0 && have >= 4) {
      if (hs[0] !== 0x01) return invalid('not a ClientHello');
      want = (hs[1] << 16) | (hs[2] << 8) | hs[3];
      if (want > MAX_HANDSHAKE) return invalid('handshake too large');
    }
    if (want >= 0 && have > 4 + want) return invalid('data after ClientHello');
    if (want >= 0 && have === 4 + want) return parseBody(hs.subarray(4));
    if (have > 4 + MAX_HANDSHAKE) return invalid('handshake too large');
  }
}
