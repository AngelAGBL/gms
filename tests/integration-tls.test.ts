import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { connect, exchange } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
for (const mode of ['normal', 'proxy'] as const) {
  describe(`TLS certificate reload (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-tls-'));
    const live = { key: path.join(tmpRoot, 'live', 'server.key'), cert: path.join(tmpRoot, 'live', 'server.crt') };
    let srv: Server;
    const { conn } = makeClient(mode, () => srv);
    const put = (file: string, from: string) => fs.writeFileSync(file, fs.readFileSync(from), { mode: 0o600 });
    const install = (c: { key: string; cert: string }) => {
      put(live.cert, c.cert);
      put(live.key, c.key);
    };
    /** Fingerprint of the certificate a NEW connection sees. */
    const seen = async (): Promise<string> => {
      const s = await connect(conn(srv));
      const fp = s.getPeerCertificate().fingerprint256;
      s.destroy();
      return fp;
    };
    const waitFor = async (fp: string, ms = 8000) => {
      const end = Date.now() + ms;
      while (Date.now() < end) {
        if ((await seen()) === fp) return;
        await sleep(100);
      }
      assert.equal(await seen(), fp, 'certificate was not reloaded in time');
    };
    const count = (needle: string) => srv.output().split(needle).length - 1;
    let c1: ReturnType<typeof makeCert>;
    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      fs.mkdirSync(path.dirname(live.key), { recursive: true });
      c1 = makeCert(tmpRoot, 'c1');
      install(c1);
      srv = await startServer(
        { TLS_RELOAD_INTERVAL_MS: '200', ...(mode === 'proxy' ? { PROXY: 'true' } : {}) },
        tmpRoot, 'main', live
      );
    });
    after(async () => {
      await srv?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });
    test('serves the initial certificate', async () => {
      assert.equal(await seen(), c1.fp);
      assert.match(srv.output(), /TLS certificate reload: checking every 200 ms/);
    });
    test('reload: new clients see the new certificate, open connections are not cut', async () => {
      const held = await connect(conn(srv)); // established before the change
      const c2 = makeCert(tmpRoot, 'c2');
      assert.notEqual(c2.fp, c1.fp);
      install(c2);
      await waitFor(c2.fp);
      assert.match(srv.output(), /TLS certificate reloaded/);
      assert.ok(srv.output().includes('SHA-256'));
      assert.ok(!srv.output().includes('PRIVATE KEY'));
      assert.equal(held.getPeerCertificate().fingerprint256, c1.fp);
      assert.equal(held.destroyed, false);
      const reply = await new Promise<string>((resolve, reject) => {
        let out = '';
        held.on('data', (d) => (out += d));
        held.on('end', () => resolve(out));
        held.on('error', reject);
        held.write('gemini://localhost/\r\n');
      });
      assert.match(reply, /^20 /);
    });
    test('an invalid certificate and a mismatched pair keep the previous one', async () => {
      const before = await seen();
      const warns = count('TLS certificate change ignored');
      fs.writeFileSync(live.cert, 'not a certificate\n');
      await sleep(4500); // 200 ms poll + 3 retries of 1 s
      assert.equal(await seen(), before);
      assert.equal(count('TLS certificate change ignored'), warns + 1);
      const a = makeCert(tmpRoot, 'm1');
      const b = makeCert(tmpRoot, 'm2');
      put(live.cert, a.cert);
      put(live.key, b.key); // key of another certificate
      await sleep(4500);
      assert.equal(await seen(), before);
      assert.equal(count('TLS certificate change ignored'), warns + 2);
      assert.match(srv.output(), /does not match the certificate/);
      assert.ok(!srv.output().includes('PRIVATE KEY'));
      assert.ok(!srv.output().includes(fs.readFileSync(b.key, 'utf8').split('\n')[1]!), 'key material leaked in logs');
      // The server keeps working with the previous context.
      assert.match((await exchange({ ...conn(srv), timeoutMs: 5000 }, 'gemini://localhost/\r\n')).header, /^20 /);
    });
    test('atomic replacement by rename is detected', async () => {
      const c3 = makeCert(tmpRoot, 'c3');
      const stage = path.join(tmpRoot, 'live', 'stage');
      for (const [from, to] of [[c3.key, live.key], [c3.cert, live.cert]] as const) {
        fs.writeFileSync(stage, fs.readFileSync(from), { mode: 0o600 });
        fs.renameSync(stage, to);
      }
      await waitFor(c3.fp);
    });
    test('key and certificate updated at different times', async () => {
      const c4 = makeCert(tmpRoot, 'c4');
      const warns = count('TLS certificate change ignored');
      put(live.cert, c4.cert); // certificate first: the pair is inconsistent for a moment
      await sleep(600);
      assert.notEqual(await seen(), c4.fp);
      put(live.key, c4.key);
      await waitFor(c4.fp);
      assert.equal(count('TLS certificate change ignored'), warns, 'the transient mismatch must not warn');
    });
    test('key file permissions are never changed', () => {
      fs.chmodSync(live.key, 0o600);
      const c5 = makeCert(tmpRoot, 'c5');
      put(live.cert, c5.cert);
      put(live.key, c5.key);
      assert.equal(fs.statSync(live.key).mode & 0o777, 0o600);
    });
  });
}
