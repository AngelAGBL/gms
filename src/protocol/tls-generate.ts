import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import path from 'path';

/** Raised when a certificate pair cannot be generated or must not be overwritten. Never contains key material. */
export class TlsGenerateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TlsGenerateError';
  }
}

export interface SelfSigned {
  keyPem: string;
  certPem: string;
}

// --- Minimal DER builder (just enough for a self-signed leaf certificate) ---
const der = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  const n = body.length;
  let len: Buffer;
  if (n < 0x80) len = Buffer.from([n]);
  else if (n < 0x100) len = Buffer.from([0x81, n]);
  else len = Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const seq = (...p: Buffer[]) => der(0x30, ...p);
const set = (...p: Buffer[]) => der(0x31, ...p);
const ctx = (n: number, ...p: Buffer[]) => der(0xa0 + n, ...p);
const int = (b: Buffer) => der(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
const oid = (s: string) => {
  const [a, b, ...rest] = s.split('.').map(Number);
  const out = [a * 40 + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = Math.floor(n / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return der(0x06, Buffer.from(out));
};
const utf8 = (s: string) => der(0x0c, Buffer.from(s, 'utf8'));
const bool = (v: boolean) => der(0x01, Buffer.from([v ? 0xff : 0]));
const octets = (b: Buffer) => der(0x04, b);
const bits = (b: Buffer) => der(0x03, Buffer.concat([Buffer.from([0]), b]));
const time = (d: Date) => {
  const iso = d.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  return d.getUTCFullYear() < 2050 ? der(0x17, Buffer.from(iso.slice(2) + 'Z')) : der(0x18, Buffer.from(iso + 'Z'));
};
const ext = (id: string, critical: boolean, value: Buffer) =>
  seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));

const DAY_MS = 86_400_000;
const NAME_RE = /^[A-Za-z0-9.-]{1,253}$/;
const isName = (n: string) => NAME_RE.test(n) && !net.isIP(n);

/** Builds a fresh EC P-256 key and a self-signed certificate (-1 day .. +3650 days). */
export function generateSelfSigned(names: readonly string[], now: Date = new Date()): SelfSigned {
  const dns: string[] = [];
  for (const raw of names) {
    const n = raw.toLowerCase();
    if (isName(n) && !dns.includes(n) && dns.length < 20) dns.push(n);
  }
  if (!dns.includes('localhost')) dns.push('localhost');
  const first = names.map((n) => n.toLowerCase()).find(isName);
  const cn = first && first.length <= 64 ? first : 'localhost';

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial.every((b) => b === 0)) serial[15] = 1;

  const sigAlg = seq(oid('1.2.840.10045.4.3.2'));
  const name = seq(set(seq(oid('2.5.4.3'), utf8(cn))));
  const san = seq(
    ...dns.map((d) => der(0x82, Buffer.from(d, 'ascii'))),
    der(0x87, Buffer.from([127, 0, 0, 1])),
    der(0x87, Buffer.from('00000000000000000000000000000001', 'hex'))
  );
  const tbs = seq(
    ctx(0, int(Buffer.from([2]))),
    int(serial),
    sigAlg,
    name,
    seq(time(new Date(now.getTime() - DAY_MS)), time(new Date(now.getTime() + 3650 * DAY_MS))),
    name,
    spki,
    ctx(
      3,
      seq(
        ext('2.5.29.19', true, seq()), // basicConstraints CA:FALSE
        ext('2.5.29.15', true, der(0x03, Buffer.from([7, 0x80]))), // keyUsage digitalSignature (7 unused bits)
        ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))), // extKeyUsage serverAuth
        ext('2.5.29.17', false, san)
      )
    )
  );
  const signature = crypto.sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' });
  const certDer = seq(tbs, sigAlg, bits(signature));
  const b64 = certDer.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  // Fail closed on a builder bug.
  const x = new crypto.X509Certificate(certPem);
  if (!x.checkPrivateKey(privateKey)) throw new TlsGenerateError('internal error: generated certificate does not match its key');
  return { keyPem, certPem };
}

const exists = (p: string): boolean => {
  try {
    fs.lstatSync(p);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
};

export type EnsureResult = { generated: false } | { generated: true; fingerprint256: string; validTo: string };

/**
 * Makes sure a key/cert pair exists. Both present: nothing is touched. Neither: a self-signed pair
 * is generated and published exclusively (never overwrites). Only one: refuses.
 */
export function ensureTlsPair(keyPath: string, certPath: string, names: readonly string[]): EnsureResult {
  let hasKey: boolean;
  let hasCert: boolean;
  try {
    hasKey = exists(keyPath);
    hasCert = exists(certPath);
  } catch (error) {
    throw new TlsGenerateError(`cannot inspect ${keyPath} / ${certPath}: ${(error as NodeJS.ErrnoException).code ?? 'error'}`);
  }
  if (hasKey && hasCert) return { generated: false };
  if (hasKey !== hasCert) {
    const [have, missing] = hasKey ? [keyPath, certPath] : [certPath, keyPath];
    throw new TlsGenerateError(
      `${have} exists but ${missing} does not: refusing to overwrite: provide both files or delete the other`
    );
  }

  const pair = generateSelfSigned(names);
  const hint = (dir: string) => `set TLS_KEY and TLS_CERT to a writable location or mount a writable volume at ${dir}`;
  const tmps: string[] = [];
  let keyPublished = false;
  const tmpFor = (target: string) => {
    const dir = path.dirname(target);
    const t = path.join(dir, `.gms-tls-${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp`);
    tmps.push(t);
    return t;
  };
  try {
    for (const p of [keyPath, certPath]) {
      try {
        fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o755 });
      } catch (error) {
        throw new TlsGenerateError(`cannot create ${path.dirname(p)} (${(error as NodeJS.ErrnoException).code}): ${hint(path.dirname(p))}`);
      }
    }
    const keyTmp = tmpFor(keyPath);
    const certTmp = tmpFor(certPath);
    try {
      fs.writeFileSync(keyTmp, pair.keyPem, { flag: 'wx', mode: 0o600 });
      fs.writeFileSync(certTmp, pair.certPem, { flag: 'wx', mode: 0o644 });
    } catch (error) {
      throw new TlsGenerateError(`cannot write in ${path.dirname(keyPath)} (${(error as NodeJS.ErrnoException).code}): ${hint(path.dirname(keyPath))}`);
    }
    try {
      fs.linkSync(keyTmp, keyPath);
      keyPublished = true;
      fs.linkSync(certTmp, certPath);
    } catch (error) {
      if (keyPublished) fs.rmSync(keyPath, { force: true });
      keyPublished = false;
      const code = (error as NodeJS.ErrnoException).code;
      throw new TlsGenerateError(
        code === 'EEXIST'
          ? `${keyPath} or ${certPath} appeared while generating: refusing to overwrite: provide both files or delete the other`
          : `cannot publish the certificate pair (${code}): ${hint(path.dirname(keyPath))}`
      );
    }
  } finally {
    for (const t of tmps) fs.rmSync(t, { force: true });
  }
  const x = new crypto.X509Certificate(pair.certPem);
  return { generated: true, fingerprint256: x.fingerprint256, validTo: x.validTo };
}
