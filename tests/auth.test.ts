import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  authenticate, safeEqual, checkRate, recordFail, resetRateLimits,
  createSession, validateSession, resetSessions, normalizeFingerprint,
} from '../src/services/auth.ts';
import { parseFingerprints, parsePositiveInt } from '../src/config/server.ts';
import { ADMIN_MAX_SESSIONS, ADMIN_SESSION_MAX_MS, ADMIN_SESSION_TTL_MS } from '../src/constants.ts';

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

test('sessions', () => {
  resetSessions();
  const t = 5_000_000;
  const sid = createSession(t)!;
  assert.ok(sid.length >= 43);
  assert.equal(validateSession(sid, t + 1000), true);
  assert.equal(validateSession('nope', t), false);
  // sliding: still valid after repeated touches, but not after idle TTL
  assert.equal(validateSession(sid, t + ADMIN_SESSION_TTL_MS - 1), true);
  assert.equal(validateSession(sid, t + 2 * ADMIN_SESSION_TTL_MS), false);
  // absolute max
  const s2 = createSession(t)!;
  for (let x = t; x < t + ADMIN_SESSION_MAX_MS; x += ADMIN_SESSION_TTL_MS - 1) validateSession(s2, x);
  assert.equal(validateSession(s2, t + ADMIN_SESSION_MAX_MS + 1), false);
  // cap
  resetSessions();
  for (let i = 0; i < ADMIN_MAX_SESSIONS; i++) assert.ok(createSession(t));
  assert.equal(createSession(t), null);
});
