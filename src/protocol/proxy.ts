import net from 'node:net';
import { PROXY_V2_SIGNATURE } from '../constants.ts';
import {
  PP2_SUBTYPE_SSL_CIPHER,
  PP2_SUBTYPE_SSL_CN,
  PP2_SUBTYPE_SSL_VERSION,
  PP2_TYPE_AUTHORITY,
  PP2_TYPE_CUSTOM_CERT_FINGERPRINT,
  PP2_TYPE_SSL,
  type ProxyField,
} from '../config/proxy-fields.ts';
import type { ProxyInfo } from '../types.ts';

/**
 * Parses a PROXY protocol v1 header (text format).
 * @returns The connection info, or null if the line is malformed.
 */
export function parseProxyV1Header(line: string): ProxyInfo | null {
  const parts = line.split(' ');
  if (parts.length !== 6 || parts[0] !== 'PROXY') {
    return null;
  }

  return {
    srcAddress: parts[2],
    dstAddress: parts[3],
    srcPort: parseInt(parts[4]),
    dstPort: parseInt(parts[5]),
  };
}

/**
 * Parses a PROXY protocol v2 header (binary format).
 * @returns The parsed info (may be null for unsupported families) and the
 *          total header length (0 when more data is still needed).
 */
export function parseProxyV2Header(buffer: Buffer): {
  info: ProxyInfo | null;
  headerLength: number;
} {
  if (buffer.length < 16) {
    return { info: null, headerLength: 0 };
  }
  if (!buffer.subarray(0, 12).equals(PROXY_V2_SIGNATURE)) {
    return { info: null, headerLength: 0 };
  }

  const verCmd = buffer[12];
  const famProto = buffer[13];
  const len = buffer.readUInt16BE(14);
  const headerLength = 16 + len;

  if (buffer.length < headerLength) {
    return { info: null, headerLength: 0 };
  }
  // Only the PROXY command (0x01) carries address info; LOCAL (0x00) does not.
  if ((verCmd & 0x0f) !== 0x01) {
    return { info: null, headerLength };
  }

  const family = (famProto & 0xf0) >> 4;
  // A length shorter than the address block would read past the header.
  if ((family === 0x01 && len < 12) || (family === 0x02 && len < 36)) {
    return { info: null, headerLength };
  }
  let info: ProxyInfo | null = null;

  if (family === 0x01) {
    // IPv4
    info = {
      srcAddress: `${buffer[16]}.${buffer[17]}.${buffer[18]}.${buffer[19]}`,
      dstAddress: `${buffer[20]}.${buffer[21]}.${buffer[22]}.${buffer[23]}`,
      srcPort: buffer.readUInt16BE(24),
      dstPort: buffer.readUInt16BE(26),
    };
  } else if (family === 0x02) {
    // IPv6
    info = {
      srcAddress:
        buffer.subarray(16, 32).toString('hex').match(/.{1,4}/g)?.join(':') || '',
      dstAddress:
        buffer.subarray(32, 48).toString('hex').match(/.{1,4}/g)?.join(':') || '',
      srcPort: buffer.readUInt16BE(48),
      dstPort: buffer.readUInt16BE(50),
    };
  }

  return { info, headerLength };
}
export interface ProxyHeaderAddresses {
  /** Real client address (any string; non-IP values produce an UNKNOWN/LOCAL header). */
  src: string;
  dst: string;
  srcPort: number;
  dstPort: number;
}
const normalizeIp = (addr: string): { family: 4 | 6; addr: string } | null => {
  const bare = addr.split('%')[0];
  const mapped = bare.replace(/^::ffff:/i, '');
  const a = net.isIPv4(mapped) ? mapped : bare;
  if (net.isIPv4(a)) return { family: 4, addr: a };
  if (net.isIPv6(a)) return { family: 6, addr: a };
  return null;
};
/** Resolves both ends to one common family (an IPv4 address is mapped when the other end is IPv6). */
function resolveEnds(h: ProxyHeaderAddresses): { family: 4 | 6; src: string; dst: string } | null {
  const s = normalizeIp(h.src);
  const d = normalizeIp(h.dst);
  if (!s || !d) return null;
  if (s.family === d.family) return { family: s.family, src: s.addr, dst: d.addr };
  const map = (x: { family: 4 | 6; addr: string }) => (x.family === 6 ? x.addr : `::ffff:${x.addr}`);
  return { family: 6, src: map(s), dst: map(d) };
}
const port16 = (n: number): number => (Number.isInteger(n) && n >= 0 && n <= 65535 ? n : 0);
/** Builds a PROXY protocol v1 header line (`PROXY UNKNOWN` when an address is not an IP). */
export function buildProxyV1Header(h: ProxyHeaderAddresses): Buffer {
  const ends = resolveEnds(h);
  if (!ends) return Buffer.from('PROXY UNKNOWN\r\n', 'latin1');
  const proto = ends.family === 4 ? 'TCP4' : 'TCP6';
  return Buffer.from(`PROXY ${proto} ${ends.src} ${ends.dst} ${port16(h.srcPort)} ${port16(h.dstPort)}\r\n`, 'latin1');
}
const ipBytes = (addr: string, family: 4 | 6): Buffer => {
  if (family === 4) return Buffer.from(addr.split('.').map(Number));
  // Expand IPv6 (with `::` and an optional dotted tail) to 16 bytes.
  let a = addr;
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (tail) {
    const b = tail[1].split('.').map(Number);
    a = a.slice(0, a.length - tail[1].length) + ((b[0] << 8) | b[1]).toString(16) + ':' + ((b[2] << 8) | b[3]).toString(16);
  }
  const [head, rest] = a.split('::');
  const h = head ? head.split(':') : [];
  const r = rest === undefined ? [] : rest ? rest.split(':') : [];
  const groups = rest === undefined ? h : [...h, ...Array(8 - h.length - r.length).fill('0'), ...r];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g, 16), i * 2));
  return out;
};
export interface ProxyTlv {
  type: number;
  value: Buffer;
}

const encodeTlv = (t: ProxyTlv): Buffer => {
  const out = Buffer.alloc(3 + t.value.length);
  out[0] = t.type;
  out.writeUInt16BE(t.value.length, 1);
  t.value.copy(out, 3);
  return out;
};

/** Builds a PROXY protocol v2 header (a LOCAL header when an address is not an IP), with optional TLVs. */
export function buildProxyV2Header(h: ProxyHeaderAddresses, tlvs: ProxyTlv[] = []): Buffer {
  const extra = Buffer.concat(tlvs.map(encodeTlv));
  const ends = resolveEnds(h);
  if (!ends) {
    const local = Buffer.alloc(16);
    PROXY_V2_SIGNATURE.copy(local, 0);
    local[12] = 0x20; // version 2, LOCAL
    local.writeUInt16BE(extra.length, 14);
    return Buffer.concat([local, extra]);
  }
  const addrLen = ends.family === 4 ? 4 : 16;
  const header = Buffer.alloc(16 + addrLen * 2 + 4);
  PROXY_V2_SIGNATURE.copy(header, 0);
  header[12] = 0x21; // version 2, PROXY
  header[13] = ends.family === 4 ? 0x11 : 0x21; // TCP over IPv4 / IPv6
  header.writeUInt16BE(addrLen * 2 + 4 + extra.length, 14);
  ipBytes(ends.src, ends.family).copy(header, 16);
  ipBytes(ends.dst, ends.family).copy(header, 16 + addrLen);
  header.writeUInt16BE(port16(h.srcPort), 16 + addrLen * 2);
  header.writeUInt16BE(port16(h.dstPort), 18 + addrLen * 2);
  return Buffer.concat([header, extra]);
}

export interface UpstreamProxyContext {
  clientIp: string;
  clientPort: number;
  dst: string;
  dstPort: number;
  sni?: string;
  tlsVersion?: string;
  tlsCipher?: string;
  certCn?: string;
  /** Uppercase hex SHA-256 of the client certificate, without colons. */
  certFingerprint?: string;
}

/** UTF-8 bytes of `value`, cut to 255 bytes without splitting a character. */
const tlvText = (value: string): Buffer => {
  const b = Buffer.from(value, 'utf8');
  if (b.length <= 255) return b;
  let end = 255;
  while (end > 0 && (b[end] & 0xc0) === 0x80) end--;
  return b.subarray(0, end);
};

/**
 * Builds the PROXY header sent to a proxy route's upstream, carrying only the selected fields.
 * Unselected address = unspecified address of the destination's family, unselected port = 0.
 * TLVs (v2 only) are in canonical order (0x02, 0x20, 0xE0) and omitted when the value is unknown.
 */
export function buildUpstreamProxyHeader(
  version: 'v1' | 'v2',
  fields: readonly ProxyField[],
  ctx: UpstreamProxyContext
): Buffer {
  const has = (f: ProxyField) => fields.includes(f);
  let src = ctx.clientIp;
  if (!has('client_ip')) {
    const d = normalizeIp(ctx.dst);
    src = d ? (d.family === 4 ? '0.0.0.0' : '::') : ctx.clientIp;
  }
  const addresses: ProxyHeaderAddresses = {
    src,
    dst: ctx.dst,
    srcPort: has('client_port') ? ctx.clientPort : 0,
    dstPort: ctx.dstPort,
  };
  if (version === 'v1') return buildProxyV1Header(addresses);

  const tlvs: ProxyTlv[] = [];
  if (has('sni') && ctx.sni) tlvs.push({ type: PP2_TYPE_AUTHORITY, value: tlvText(ctx.sni.toLowerCase()) });
  if (has('tls_version') || has('tls_cipher') || has('client_cert_cn') || has('client_cert_fingerprint')) {
    const sub: ProxyTlv[] = [];
    if (has('tls_version') && ctx.tlsVersion) sub.push({ type: PP2_SUBTYPE_SSL_VERSION, value: tlvText(ctx.tlsVersion) });
    if (has('client_cert_cn') && ctx.certCn) sub.push({ type: PP2_SUBTYPE_SSL_CN, value: tlvText(ctx.certCn) });
    if (has('tls_cipher') && ctx.tlsCipher) sub.push({ type: PP2_SUBTYPE_SSL_CIPHER, value: tlvText(ctx.tlsCipher) });
    const fixed = Buffer.alloc(5);
    // client: SSL (0x01) plus "client presented a certificate" (0x02). verify = 1: certificates are
    // not validated against a CA, so 0 ("verified") would be a false claim.
    fixed[0] = ctx.certFingerprint || ctx.certCn ? 0x03 : 0x01;
    fixed.writeUInt32BE(1, 1);
    tlvs.push({ type: PP2_TYPE_SSL, value: Buffer.concat([fixed, ...sub.map(encodeTlv)]) });
  }
  if (has('client_cert_fingerprint') && ctx.certFingerprint) {
    tlvs.push({ type: PP2_TYPE_CUSTOM_CERT_FINGERPRINT, value: tlvText(ctx.certFingerprint) });
  }
  return buildProxyV2Header(addresses, tlvs);
}
