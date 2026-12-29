import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { haveOpenssl, makeCert } from './helpers.ts';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-tlsu-'));
const skip = haveOpenssl() ? false : 'openssl not available';
const initial = skip ? null : makeCert(dir, 'initial');
if (initial) {
  process.env.TLS_KEY = initial.key;
  process.env.TLS_CERT = initial.cert;
}
const { startTlsReloader, getTlsOptions, validateTlsPair } = skip ? ({} as never) : await import('../src/protocol/tls.ts');
const { parseReloadInterval } = await import('../src/config/server.ts');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
describe('TLS reloader', { skip }, () => {
  const key = path.join(dir, 'r.key');
  const crt = path.join(dir, 'r.crt');
  const seed = makeCert(dir, 'seed');
  fs.copyFileSync(seed.key, key);
  fs.copyFileSync(seed.cert, crt);
  const applied: Buffer[] = [];
  const r = startTlsReloader({ keyPath: key, certPath: crt, intervalMs: 50, retryDelayMs: 50, retries: 2, apply: (o) => applied.push(o.cert) });
  test('applies a valid new pair and updates getTlsOptions()', async () => {
    const next = makeCert(dir, 'next');
    fs.copyFileSync(next.cert, crt);
    fs.copyFileSync(next.key, key);
    await sleep(400);
    assert.equal(applied.length, 1);
    assert.deepEqual(getTlsOptions().cert, fs.readFileSync(next.cert));
    assert.equal(getTlsOptions().requestCert, true);
    assert.equal(getTlsOptions().rejectUnauthorized, false);
  });
  test('keeps the previous pair when the new one is garbage or mismatched', async () => {
    const before = getTlsOptions();
    fs.writeFileSync(crt, 'garbage');
    await sleep(400);
    const a = makeCert(dir, 'a');
    const b = makeCert(dir, 'b');
    fs.copyFileSync(a.cert, crt);
    fs.copyFileSync(b.key, key);
    await sleep(400);
    assert.equal(getTlsOptions(), before);
    assert.equal(applied.length, 1);
    // fixing the pair recovers
    fs.copyFileSync(b.cert, crt);
    await sleep(400);
    assert.equal(applied.length, 2);
  });
  test('validateTlsPair rejects mismatches without echoing key material', () => {
    const a = makeCert(dir, 'v1');
    const b = makeCert(dir, 'v2');
    assert.throws(() => validateTlsPair(fs.readFileSync(b.key), fs.readFileSync(a.cert)), (e: Error) => /does not match/.test(e.message) && !e.message.includes('PRIVATE'));
    assert.throws(() => validateTlsPair(Buffer.from('x'), fs.readFileSync(a.cert)), /could not be parsed/);
    assert.throws(() => validateTlsPair(fs.readFileSync(a.key), Buffer.from('x')), /not a valid/);
  });
  test('stop() ends polling', async () => {
    r.stop();
    const n = applied.length;
    const c = makeCert(dir, 'late');
    fs.copyFileSync(c.cert, crt);
    fs.copyFileSync(c.key, key);
    await sleep(300);
    assert.equal(applied.length, n);
  });
});
describe('TLS_RELOAD_INTERVAL_MS parsing', () => {
  test('default, disable, clamp', () => {
    assert.equal(parseReloadInterval(undefined), 10_000);
    assert.equal(parseReloadInterval('0'), 0);
    assert.equal(parseReloadInterval('5'), 100);
    assert.equal(parseReloadInterval('abc'), 10_000);
    assert.equal(parseReloadInterval('999999999'), 3_600_000);
  });
});
