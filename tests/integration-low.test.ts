import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { connect, exchange, titanLine } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';
const TOKEN = crypto.randomBytes(24).toString('hex');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
for (const mode of ['normal', 'proxy'] as const) {
  describe(`titan limits, log redaction, proxy trust (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-low-'));
    let srv: Server; // idle 500 ms, one concurrent upload
    let slow: Server; // total timeout 800 ms, idle 5 s
    const extra: Server[] = [];
    let adminCert: { cert: string; key: string; fp: string };
    let serverCert: { cert: string; key: string };
    const { conn, T, G } = makeClient(mode, () => srv);
    const cert = (c: { cert: string; key: string }) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const tmpLeft = (s: Server) => {
      const found: string[] = [];
      const walk = (d: string) => {
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
          if (e.name.startsWith('.tmp-titan-')) found.push(e.name);
          if (e.isDirectory()) walk(path.join(d, e.name));
        }
      };
      walk(s.pub);
      return found;
    };
    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      serverCert = makeCert(tmpRoot, 'server');
      adminCert = makeCert(tmpRoot, 'admin');
      const common: Record<string, string> = {
        ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
        ADMIN_TOKEN: TOKEN,
        ADMIN_CERT_FINGERPRINTS: adminCert.fp,
        TITAN_MAX_SIZE: '1024',
      };
      srv = await startServer(
        { ...common, TITAN_IDLE_TIMEOUT_MS: '500', TITAN_TIMEOUT_MS: '30000', TITAN_MAX_CONCURRENT: '1' },
        tmpRoot, 'main', serverCert
      );
      slow = await startServer({ ...common, TITAN_IDLE_TIMEOUT_MS: '5000', TITAN_TIMEOUT_MS: '800' }, tmpRoot, 'slow', serverCert);
    });
    after(async () => {
      await srv?.stop();
      await slow?.stop();
      for (const s of extra) await s.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });
    test('idle timeout: a stalled upload answers 40 and leaves no temp file', async () => {
      const started = Date.now();
      const r = await T('/idle.txt', '0123456789', { token: TOKEN, declaredSize: 100 });
      assert.equal(r.status, 40);
      assert.ok(Date.now() - started < 5000);
      assert.equal(fs.existsSync(path.join(srv.pub, 'idle.txt')), false);
      assert.deepEqual(tmpLeft(srv), []);
    });
    test('total timeout: a slow trickle that never idles is cut with 40', async () => {
      const o = { ...conn(slow), path: '/trickle.txt', data: Buffer.alloc(0), declaredSize: 100, token: TOKEN };
      let timer: NodeJS.Timeout | undefined;
      const started = Date.now();
      const r = await exchange(o, titanLine(o) + 'x', (socket) => {
        timer = setInterval(() => socket.writable && socket.write('y'), 200);
      });
      clearInterval(timer);
      assert.equal(r.status, 40);
      assert.ok(Date.now() - started < 4000, 'cut by the total deadline, not the idle one');
      assert.equal(fs.existsSync(path.join(slow.pub, 'trickle.txt')), false);
      assert.deepEqual(tmpLeft(slow), []);
    });
    test('TITAN_MAX_CONCURRENT=1: a second concurrent upload answers 44', async () => {
      const held = T('/hold.txt', 'x', { token: TOKEN, declaredSize: 100 });
      await sleep(150);
      const second = await T('/second.txt', 'x', { token: TOKEN });
      assert.equal(second.status, 44);
      assert.equal((await held).status, 40);
      assert.deepEqual(tmpLeft(srv), []);
    });
    test('clients that connect and vanish do not leak slots or temp files', async () => {
      for (let i = 0; i < 8; i++) {
        const o = { ...conn(srv), path: `/ghost${i}.txt`, data: Buffer.alloc(0), declaredSize: 100, token: TOKEN };
        const s = await connect(o);
        s.on('error', () => {});
        s.write(titanLine(o));
        s.destroy();
      }
      await sleep(700);
      const ok = await T('/after-ghosts.txt', 'fine', { token: TOKEN });
      assert.equal(ok.status, 30, ok.header);
      assert.equal(fs.readFileSync(path.join(srv.pub, 'after-ghosts.txt'), 'utf-8'), 'fine');
      assert.deepEqual(tmpLeft(srv), []);
    });
    test('the Admin request log line redacts the approval prefix', async () => {
      const prefix = 'ABCDEF0123456789';
      await G(`/admin/do/uapprove/${prefix}`, cert(adminCert));
      await sleep(300);
      const out = srv.output();
      assert.match(out, /Admin request: \/admin\/do\/uapprove\/\[redacted\]/);
      assert.ok(!out.includes(prefix));
    });
    if (mode === 'proxy') {
      test('PROXY_TRUSTED_SOURCES: an untrusted socket address is closed, a trusted one works', async () => {
        const common = { PROXY: 'true' };
        const untrusted = await startServer({ ...common, PROXY_TRUSTED_SOURCES: '203.0.113.0/24, 2001:db8::/32' }, tmpRoot, 'untrusted', serverCert);
        const trusted = await startServer({ ...common, PROXY_TRUSTED_SOURCES: '127.0.0.1, ::1' }, tmpRoot, 'trusted', serverCert);
        extra.push(untrusted, trusted);
        const blocked = await G('/index.gmi', {}, untrusted).then((r) => r.status, () => 0);
        assert.equal(blocked, 0);
        // The child's log line can arrive after the socket is closed; poll briefly.
        for (let i = 0; i < 40 && !/PROXY header from untrusted source/.test(untrusted.output()); i++) await sleep(50);
        assert.match(untrusted.output(), /PROXY header from untrusted source/);
        assert.equal((await G('/index.gmi', {}, trusted)).status, 20);
      });
    }
  });
}
