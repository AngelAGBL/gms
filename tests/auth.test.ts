import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  authenticate, safeEqual, checkRate, recordFail, resetRateLimits,
  normalizeFingerprint,
} from '../src/services/auth.ts';
import { isTrustedSource, parseFingerprints, parsePositiveInt, parseTrustedSources } from '../src/config/server.ts';

const FP = 'AB'.repeat(32);
const fpColon = FP.match(/../g)!.join(':').toLowerCase();
const noCert = { getPeerCertificate: () => ({}) as never };
const withCert = (fp: string) => ({ getPeerCertificate: () => ({ fingerprint256: fp }) as never });
const settings = { adminToken: 'x'.repeat(20), adminFingerprints: [FP], adminEnabled: true };

test('safeEqual', () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abd'), false);
  assert.equal(safeEqual('abc', 'abcd'), false);
  assert.equal(safeEqual('', 'a'), false);
});

test('token auth', () => {
  assert.deepEqual(authenticate({ socket: noCert, token: settings.adminToken }, settings), { ok: true, method: 'token' });
  assert.equal(authenticate({ socket: noCert, token: 'wrong' }, settings).ok, false);
  assert.equal(authenticate({ socket: noCert, token: 'x' }, settings).ok, false);
  const r = authenticate({ socket: noCert, token: '' }, settings);
  assert.equal(r.ok === false && r.reason, 'no-credentials');
});

test('disabled when nothing configured', () => {
  const off = { adminToken: '', adminFingerprints: [], adminEnabled: false };
  const r = authenticate({ socket: noCert, token: 'anything-long-enough-1' }, off);
  assert.equal(r.ok === false && r.reason, 'disabled');
  // token path never matches an empty configured token
  const fpOnly = { adminToken: '', adminFingerprints: [FP], adminEnabled: true };
  assert.equal(authenticate({ socket: noCert, token: '' }, fpOnly).ok, false);
  assert.equal(authenticate({ socket: noCert, token: 'a' }, fpOnly).ok, false);
});

test('fingerprints', () => {
  assert.equal(normalizeFingerprint(fpColon), FP);
  assert.deepEqual(authenticate({ socket: withCert(fpColon) }, settings), { ok: true, method: 'cert' });
  const bad = authenticate({ socket: withCert('CD'.repeat(32)) }, settings);
  assert.equal(bad.ok === false && bad.reason, 'unauthorized');
  assert.deepEqual(parseFingerprints(`${fpColon}, nonsense,,${FP}`), { valid: [FP, FP], invalid: 1 });
});

test('env parsing', () => {
  assert.equal(parsePositiveInt(undefined, 5), 5);
  assert.equal(parsePositiveInt('-1', 5), 5);
  assert.equal(parsePositiveInt('0', 5), 5);
  assert.equal(parsePositiveInt('abc', 5), 5);
  assert.equal(parsePositiveInt('999', 5, 100), 100);
});

test('rate limit', () => {
  resetRateLimits();
  const t = 1_000_000;
  for (let i = 0; i < 5; i++) {
    assert.equal(checkRate('1.2.3.4', t), 0);
    recordFail('1.2.3.4', t);
  }
  assert.ok(checkRate('1.2.3.4', t + 1000) > 0);
  assert.equal(checkRate('5.6.7.8', t), 0);
  assert.equal(checkRate('1.2.3.4', t + 61_000), 0);
});


test('PROXY_TRUSTED_SOURCES parsing and matching', () => {
  const t = parseTrustedSources('10.0.0.0/8, 192.0.2.7, ::1, 2001:db8::/32, nope, 10.0.0.0/33, 1.2.3.4/8/9,,');
  assert.equal(t.valid, 4);
  assert.equal(t.invalid, 3);
  assert.equal(isTrustedSource(t, '10.20.30.40'), true);
  assert.equal(isTrustedSource(t, '::ffff:10.1.1.1'), true);
  assert.equal(isTrustedSource(t, '192.0.2.7'), true);
  assert.equal(isTrustedSource(t, '192.0.2.8'), false);
  assert.equal(isTrustedSource(t, '::1'), true);
  assert.equal(isTrustedSource(t, '2001:db8::5'), true);
  assert.equal(isTrustedSource(t, '2001:db9::5'), false);
  assert.equal(isTrustedSource(t, undefined), false);
  assert.equal(isTrustedSource(t, 'garbage'), false);
  assert.equal(parseTrustedSources(undefined).valid, 0);
});
