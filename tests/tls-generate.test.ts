import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { ensureTlsPair, generateSelfSigned, TlsGenerateError } from '../src/protocol/tls-generate.ts';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'gms-gen-'));
const DAY = 86_400_000;

describe('generateSelfSigned', () => {
  const now = new Date();
  const { keyPem, certPem } = generateSelfSigned(['Example.org', '_', '10.0.0.1', 'example.org', 'a.test'], now);
  const x = new crypto.X509Certificate(certPem);

  test('parses as X.509 with CN and SAN', () => {
    assert.match(x.subject, /CN=example\.org/);
    for (const s of ['DNS:example.org', 'DNS:a.test', 'DNS:localhost', 'IP Address:127.0.0.1', 'IP Address:0:0:0:0:0:0:0:1']) {
      assert.ok(x.subjectAltName!.includes(s), `${s} in ${x.subjectAltName}`);
    }
    assert.ok(!x.subjectAltName!.includes('_'));
    assert.ok(!x.subjectAltName!.includes('10.0.0.1'));
    assert.equal(x.subjectAltName!.split('DNS:example.org').length, 2, 'deduplicated');
  });

  test('CN falls back to localhost', () => {
    assert.match(new crypto.X509Certificate(generateSelfSigned([]).certPem).subject, /CN=localhost/);
    assert.match(new crypto.X509Certificate(generateSelfSigned(['_']).certPem).subject, /CN=localhost/);
  });

  test('validity is -1 day to +3650 days and not a CA', () => {
    const from = new Date(x.validFrom).getTime();
    const to = new Date(x.validTo).getTime();
    assert.ok(Math.abs(from - (now.getTime() - DAY)) < 2000);
    assert.ok(Math.abs(to - (now.getTime() + 3650 * DAY)) < 2000);
    assert.equal(x.ca, false);
  });

  test('key matches, is EC P-256, and works in a TLS context', () => {
    const key = crypto.createPrivateKey(keyPem);
    assert.ok(x.checkPrivateKey(key));
    assert.equal(key.asymmetricKeyType, 'ec');
    assert.equal(key.asymmetricKeyDetails?.namedCurve, 'prime256v1');
    assert.ok(x.verify(x.publicKey));
    tls.createSecureContext({ key: keyPem, cert: certPem });
  });
});

describe('ensureTlsPair', () => {
  const paths = (dir: string) => ({ key: path.join(dir, 'c', 'server.key'), cert: path.join(dir, 'c', 'server.crt') });
  const fpOf = (f: string) => new crypto.X509Certificate(fs.readFileSync(f)).fingerprint256;

  test('creates the directory and files with the right modes, no temp leftovers', () => {
    const dir = tmp();
    const p = paths(dir);
    const r = ensureTlsPair(p.key, p.cert, ['example.org']);
    assert.equal(r.generated, true);
    assert.equal(fs.statSync(p.key).mode & 0o777, 0o600);
    assert.equal(fs.statSync(p.cert).mode & 0o777, 0o644);
    assert.equal(fs.statSync(path.dirname(p.key)).mode & 0o777, 0o755);
    assert.deepEqual(fs.readdirSync(path.dirname(p.key)).sort(), ['server.crt', 'server.key']);
    if (r.generated) assert.equal(r.fingerprint256, fpOf(p.cert));
    assert.ok(!r.generated || !JSON.stringify(r).includes('PRIVATE'));
  });

  test('second call reuses the pair without rewriting it', () => {
    const dir = tmp();
    const p = paths(dir);
    ensureTlsPair(p.key, p.cert, []);
    const before = [fs.readFileSync(p.key), fs.readFileSync(p.cert), fs.statSync(p.key).mtimeMs, fs.statSync(p.cert).mtimeMs];
    const fp = fpOf(p.cert);
    assert.deepEqual(ensureTlsPair(p.key, p.cert, []), { generated: false });
    assert.deepEqual([fs.readFileSync(p.key), fs.readFileSync(p.cert), fs.statSync(p.key).mtimeMs, fs.statSync(p.cert).mtimeMs], before);
    assert.equal(fpOf(p.cert), fp);
  });

  for (const which of ['key', 'cert'] as const) {
    test(`refuses when only the ${which} exists and writes nothing`, () => {
      const dir = tmp();
      const p = paths(dir);
      fs.mkdirSync(path.dirname(p.key), { recursive: true });
      fs.writeFileSync(p[which], 'keep me');
      assert.throws(() => ensureTlsPair(p.key, p.cert, []), (e: Error) => e instanceof TlsGenerateError && /refusing to overwrite/.test(e.message));
      assert.deepEqual(fs.readdirSync(path.dirname(p.key)), [path.basename(p[which])]);
      assert.equal(fs.readFileSync(p[which], 'utf8'), 'keep me');
    });
  }

  test('a dangling symlink counts as existing', () => {
    const dir = tmp();
    const p = paths(dir);
    fs.mkdirSync(path.dirname(p.key), { recursive: true });
    fs.symlinkSync(path.join(dir, 'nowhere'), p.key);
    assert.throws(() => ensureTlsPair(p.key, p.cert, []), TlsGenerateError);
    assert.ok(!fs.existsSync(p.cert));
  });

  test('a cert that cannot be published removes the key again', () => {
    const dir = tmp();
    const p = paths(dir);
    fs.mkdirSync(path.dirname(p.key), { recursive: true });
    // cert path is a directory in a different, missing place: make the link fail with ENOENT
    const cert = path.join(dir, 'other', 'deeper', 'server.crt');
    const orig = fs.linkSync;
    let n = 0;
    (fs as any).linkSync = (a: string, b: string) => {
      if (++n === 2) throw Object.assign(new Error('x'), { code: 'EIO' });
      return orig(a, b);
    };
    try {
      assert.throws(() => ensureTlsPair(p.key, cert, []), TlsGenerateError);
    } finally {
      (fs as any).linkSync = orig;
    }
    assert.ok(!fs.existsSync(p.key));
    assert.deepEqual(fs.readdirSync(path.dirname(p.key)), []);
    assert.deepEqual(fs.readdirSync(path.dirname(cert)), []);
  });

  test('unwritable directory gives an error with a hint', { skip: process.getuid?.() === 0 && 'running as root' }, () => {
    const dir = tmp();
    fs.chmodSync(dir, 0o500);
    try {
      assert.throws(
        () => ensureTlsPair(path.join(dir, 'k', 'server.key'), path.join(dir, 'k', 'server.crt'), []),
        (e: Error) => e instanceof TlsGenerateError && /TLS_KEY and TLS_CERT/.test(e.message) && !e.message.includes('PRIVATE')
      );
    } finally {
      fs.chmodSync(dir, 0o700);
    }
  });
});
