import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';
import { MongoClient } from 'mongodb';
import { onlyDuplicateKeyErrors } from '../src/services/logs.ts';
import { connect, exchange } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, MONGO, type Server } from './helpers.ts';

type Cert = { cert: string; key: string; fp: string };
const TOKEN = 'integration-logs-token-0123456789';
const LIVE_MS = 1500;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => crypto.randomBytes(5).toString('hex');
const count = (hay: string, needle: string) => hay.split(needle).length - 1;
/** Lines inside the first preformatted block of a history page. */
function fenced(body: string): string[] {
  const lines = body.split('\n');
  const open = lines.indexOf('```');
  return open < 0 ? [] : lines.slice(open + 1, lines.indexOf('```', open + 1));
}

/** TCP forwarder in front of MongoDB that can be shut down mid-test. */
async function forwarder(target: string) {
  const u = new URL(target);
  const sockets = new Set<net.Socket>();
  const server = net.createServer((c) => {
    const up = net.connect(Number(u.port || 27017), u.hostname);
    sockets.add(c);
    sockets.add(up);
    c.pipe(up).pipe(c);
    const kill = () => { c.destroy(); up.destroy(); };
    c.on('error', kill);
    up.on('error', kill);
    c.on('close', kill);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as net.AddressInfo).port;
  return {
    url: `mongodb://127.0.0.1:${port}`,
    close: () => new Promise<void>((r) => {
      for (const s of sockets) s.destroy();
      server.close(() => r());
    }),
  };
}

for (const mode of ['normal', 'proxy'] as const) {
  describe(`logs integration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-il-'));
    let srv: Server;
    let dsrv: Server; // MongoDB behind the forwarder
    let fwd: Awaited<ReturnType<typeof forwarder>>;
    let rootCert: Cert, strangerCert: Cert, dRoot: Cert;
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { conn, G, T } = makeClient(mode, () => srv);
    const down = makeClient(mode, () => dsrv);
    const A = (p: string, input = '') => G(`/admin/logs${p}${input ? '?' + input : ''}`, cert(rootCert));
    const hex = () => rootCert.fp.replace(/:/g, '').toUpperCase();

    /** Opens /admin/logs/live and collects the stream. */
    async function openLive(extra: Record<string, unknown> = {}) {
      const socket: tls.TLSSocket = await connect({ ...conn(srv, { ...cert(rootCert), ...extra }) });
      let data = '';
      let closed = false;
      socket.on('data', (d) => (data += d));
      socket.on('close', () => (closed = true));
      socket.on('error', () => {});
      socket.write('gemini://localhost/admin/logs/live\r\n');
      const waitFor = async (re: RegExp, ms = 4000) => {
        const end = Date.now() + ms;
        while (Date.now() < end) {
          if (re.test(data)) return true;
          await sleep(50);
        }
        return false;
      };
      return { socket, text: () => data, isClosed: () => closed, waitFor };
    }

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      [rootCert, strangerCert, dRoot] = ['root', 'stranger', 'droot'].map((n) => makeCert(tmpRoot, n)) as Cert[];
      const common: Record<string, string> = {
        ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
        ADMIN_TOKEN: TOKEN,
        LOGS_LIVE_MAX_CLIENTS: '2',
        LOGS_LIVE_MAX_MS: String(LIVE_MS),
      };
      srv = await startServer({ ...common, ADMIN_CERT_FINGERPRINTS: rootCert.fp }, tmpRoot, 'main', serverCert);
      fwd = await forwarder(MONGO!);
      dsrv = await startServer({ ...common, ADMIN_CERT_FINGERPRINTS: dRoot.fp, MONGO_URL: fwd.url }, tmpRoot, 'down', serverCert);
    });
    after(async () => {
      await srv?.stop();
      await dsrv?.stop();
      await fwd?.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('only authenticated admins reach any logs route', async () => {
      for (const p of ['/admin/logs/', '/admin/logs/history/all/0', '/admin/logs/live', '/admin/logs/find']) {
        assert.equal((await G(p)).status, 60, p);
        assert.equal((await G(p, cert(strangerCert))).status, 61, p);
      }
      const hub = await A('/');
      assert.equal(hub.status, 20);
      const body = hub.body.toString();
      assert.match(body, /=> \/admin\/logs\/live/);
      assert.match(body, /=> \/admin\/logs\/history\/error\/0/);
      assert.match((await G('/admin/', cert(rootCert))).body.toString(), /=> \/admin\/logs\//);
    });

    test('history shows requests with filters and pagination; secrets, queries and fingerprints are hidden', async () => {
      const m = `zzpg${rand()}`;
      const secret = `secretq${rand()}`;
      for (let i = 0; i < 30; i++) await G(`/${m}-${i}${i === 0 ? '?' + secret : ''}`);
      assert.equal((await T('/up.gmi', 'data', { token: TOKEN })).status, 30);
      await G('/admin/', cert(rootCert));

      const all = (await A('/history/all/0')).body.toString();
      assert.match(all, /^=> \/admin\/logs\/history\/all\/1 /m, 'next page link');
      assert.ok(!/history\/all\/-/.test(all));
      assert.match((await A('/history/all/1')).body.toString(), /=> \/admin\/logs\/history\/all\/0 /);
      for (const body of [all, (await A('/history/all/1')).body.toString(), (await A('/history/warn/0')).body.toString()]) {
        assert.ok(!body.includes(TOKEN), 'token');
        assert.ok(!body.includes(secret), 'query');
        assert.ok(!body.toUpperCase().includes(hex().slice(0, 16)), 'fingerprint prefix');
        assert.ok(!/titan:\/\/(?!\[redacted\])/.test(body), 'titan url');
      }
      const filtered = (await A('/history/all/0', m)).body.toString();
      assert.equal(fenced(filtered).length, 50, 'a full page (60 matching lines)');
      assert.match(filtered, /=> \/admin\/logs\/history\/all\/1\?/, 'next link keeps the filter');
      assert.equal(fenced((await A('/history/all/1', m)).body.toString()).length, 10);
      const warn = (await A('/history/warn/0', m)).body.toString();
      assert.equal(fenced(warn).length, 30);
      assert.ok(!/ INFO /.test(warn));
      assert.match(warn, / WARN Not found: /);
      assert.match(warn, /history\/all\/0\?/);
      assert.equal(fenced((await A('/history/error/0', m)).body.toString()).length, 0);
      assert.equal(fenced((await A('/history/warn/0', m.toUpperCase())).body.toString()).length, 30, 'case-insensitive');
    });

    test('bad levels, pages and filters are rejected; find prompts and redirects', async () => {
      assert.equal((await A('/history/nope/0')).status, 59);
      assert.equal((await A('/history/all/201')).status, 59);
      assert.equal((await A('/history/all/x')).status, 59);
      assert.equal((await A('/history/all/0', 'a'.repeat(65))).status, 59);
      assert.equal((await A('/history/all/0', '%E0%A4%A')).status, 59);
      assert.equal((await A('/nowhere')).status, 51);
      assert.equal((await A('/find')).status, 10);
      const r = await A('/find', 'hello%20world');
      assert.equal(r.header, '30 /admin/logs/history/all/0?hello%20world');
    });

    test('injected escape and newline sequences cannot forge log lines', async () => {
      const m = `zzinj${rand()}`;
      await exchange(conn(srv), `gemini://localhost/${m}\u001b[31m\u0007\nFORGED 99 line\r\n`);
      await exchange(conn(srv), `gemini://local\u001b[31m\u0007\nhost-${m}/x\r\n`);
      const body = (await A('/history/all/0')).body.toString();
      assert.ok(!/[\u001b\u0007\r]/.test(body.replace(/\r\n/g, '\n')), 'no control characters');
      const lines = fenced(body);
      assert.ok(lines.length > 0);
      assert.ok(lines.every((l) => /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+ (TRACE|DEBUG|INFO|WARN|ERROR|FATAL) /.test(l)), 'every line has the standard prefix');
    });

    test('viewing logs does not add log lines', async () => {
      const m = `zzview${rand()}`;
      await G(`/${m}`);
      await sleep(100);
      const before = count(srv.output(), m);
      assert.ok(before >= 1);
      const body = (await A('/history/all/0', m)).body.toString();
      assert.ok(body.includes(m));
      await A('/history/all/0');
      await A('/');
      const lv = await openLive();
      assert.ok(await lv.waitFor(/^20 /));
      assert.ok(await lv.waitFor(new RegExp(m)));
      lv.socket.destroy();
      await sleep(300);
      assert.equal(count(srv.output(), m), before, 'marker is not logged again by viewing');
      assert.ok(!/Admin request: \/admin\/logs/.test(srv.output()), 'logs requests are not logged at info');
    });

    test('live stream: backlog, new lines, clean close at the time limit', async () => {
      const m = `zzlive${rand()}`;
      await G(`/${m}-before`);
      const lv = await openLive();
      assert.ok(await lv.waitFor(/^20 text\/plain/));
      assert.ok(await lv.waitFor(new RegExp(`${m}-before`)), 'backlog');
      const t0 = Date.now();
      await G(`/${m}-after`);
      assert.ok(await lv.waitFor(new RegExp(`${m}-after`), 2000), 'new line while open');
      const end = Date.now() + 6000;
      while (!lv.isClosed() && Date.now() < end) await sleep(50);
      assert.ok(lv.isClosed(), 'closed by the server');
      assert.ok(Date.now() - t0 > 100 && Date.now() - t0 < LIVE_MS + 3000);
      assert.ok(!/[\u001b\u0007]/.test(lv.text()));
    });

    test('live limits: per address, total, and slots freed on disconnect', async () => {
      const a = await openLive({ proxySrc: '198.51.100.201' });
      assert.ok(await a.waitFor(/^20 /));
      // Same address again: refused.
      const same = await exchange(conn(srv, { ...cert(rootCert), proxySrc: '198.51.100.201' }), 'gemini://localhost/admin/logs/live\r\n');
      assert.equal(same.status, 44);
      assert.equal(same.header, '44 5');
      if (mode === 'proxy') {
        const b = await openLive({ proxySrc: '198.51.100.202' });
        assert.ok(await b.waitFor(/^20 /));
        const third = await exchange(conn(srv, { ...cert(rootCert), proxySrc: '198.51.100.203' }), 'gemini://localhost/admin/logs/live\r\n');
        assert.equal(third.status, 44, 'over the total limit');
        b.socket.destroy();
      }
      a.socket.destroy();
      await sleep(400);
      const again = await openLive({ proxySrc: '198.51.100.201' });
      assert.ok(await again.waitFor(/^20 /), 'slot freed after the client disconnected');
      again.socket.destroy();
      await sleep(200);
    });

    test('MongoDB persistence and ring fallback when MongoDB goes away', async () => {
      const dc = cert(dRoot);
      const m = `zzdb${rand()}`;
      await down.G(`/${m}-1`);
      const viaDb = (await down.G('/admin/logs/history/all/0?' + m, dc)).body.toString();
      assert.match(viaDb, /MongoDB/, 'served from MongoDB');
      assert.equal(fenced(viaDb).length, 2);
      await fwd.close();
      await down.G(`/${m}-2`);
      const t0 = Date.now();
      const r = await down.G('/admin/logs/history/all/0?' + m, dc);
      assert.equal(r.status, 20);
      assert.ok(Date.now() - t0 < 9000);
      const body = r.body.toString();
      assert.ok(body.includes(`${m}-2`) && body.includes(`${m}-1`), 'ring has both');
      assert.match(body, /memory|memoria/);
    });
  });
}

describe('real MongoDB duplicate-key error shape', { skip }, () => {
  test('insertMany ordered:false with an existing _id is recognized as duplicate-only', async () => {
    const client = new MongoClient(MONGO!);
    const db = `gemfw_dup_${rand()}`;
    try {
      await client.connect();
      const col = client.db(db).collection<{ _id: number; v: number }>('t');
      await col.insertMany([{ _id: 1, v: 1 }, { _id: 2, v: 2 }], { ordered: false });
      let caught: unknown;
      try {
        await col.insertMany([{ _id: 2, v: 2 }, { _id: 3, v: 3 }], { ordered: false });
      } catch (error) {
        caught = error;
      }
      assert.ok(caught, 'a duplicate must throw');
      assert.equal(onlyDuplicateKeyErrors(caught), true);
      assert.equal(await col.countDocuments(), 3);
    } finally {
      await client.db(db).dropDatabase().catch(() => {});
      await client.close();
    }
  });
});
