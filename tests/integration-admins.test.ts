import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { skip, haveOpenssl, makeCert, makeClient, startServer, MONGO, type Server } from './helpers.ts';

type Cert = { cert: string; key: string; fp: string };
const hex = (c: Cert) => c.fp.replace(/:/g, '').toUpperCase();
const enc = encodeURIComponent;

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
  describe(`admins integration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-ia-'));
    let srv: Server;
    let dsrv: Server; // MongoDB behind the forwarder
    let fwd: Awaited<ReturnType<typeof forwarder>>;
    let rootCert: Cert, aliceCert: Cert, bobCert: Cert, carolCert: Cert, strangerCert: Cert, viewerCert: Cert, dRoot: Cert, dStored: Cert;
    let serverCert: { cert: string; key: string };
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { G, T } = makeClient(mode, () => srv);
    const down = makeClient(mode, () => dsrv);
    const as = (c: Cert, p: string, input = '') => G(`/admin${p}${input ? '?' + input : ''}`, cert(c));
    const add = (by: Cert, c: Cert, label: string, role = 'viewer') => as(by, '/do/uadd', enc(`${c.fp} ${role} ${label}`));
    const read = (p: string) => fs.readFileSync(path.join(srv.pub, p)).toString();
    const idOf = async (label: string) => {
      const body = (await as(rootCert, '/users')).body.toString();
      const m = new RegExp(`=> /admin/do/udel/([0-9a-f]{24}) [^\\n]*${label}`).exec(body);
      return m?.[1];
    };

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      serverCert = makeCert(tmpRoot, 'server');
      [rootCert, aliceCert, bobCert, carolCert, strangerCert, viewerCert, dRoot, dStored] =
        ['root', 'alice', 'bob', 'carol', 'stranger', 'viewer', 'droot', 'dstored'].map((n) => makeCert(tmpRoot, n));
      const common: Record<string, string> = { ...(mode === 'proxy' ? { PROXY: 'true' } : {}), ADMINS_CACHE_TTL_MS: '300' };
      srv = await startServer({ ...common, ADMIN_CERT_FINGERPRINTS: rootCert.fp }, tmpRoot, 'main', serverCert);
      fwd = await forwarder(MONGO!);
      dsrv = await startServer(
        { ...common, ADMIN_CERT_FINGERPRINTS: dRoot.fp, MONGO_URL: fwd.url },
        tmpRoot, 'down', serverCert
      );
    });
    after(async () => {
      await srv?.stop();
      await dsrv?.stop();
      await fwd?.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('env root is listed as root with no delete link; users page needs a certificate', async () => {
      assert.equal((await G('/admin/users')).status, 60);
      assert.equal((await G('/admin/users', cert(strangerCert))).status, 61);
      const r = await as(rootCert, '/users');
      assert.equal(r.status, 20);
      const body = r.body.toString();
      assert.match(body, /root \(env\)/);
      assert.ok(!body.includes('/admin/do/udel/'));
      assert.match(body, /\/admin\/users/);
      assert.match((await as(rootCert, '/')).body.toString(), /=> \/admin\/users /);
      assert.match((await as(rootCert, '/status')).body.toString(), /Administrators: 1 root \(env\), 0 stored/);
    });

    test('adding: prompt, invalid, duplicate and env duplicate', async () => {
      assert.equal((await as(rootCert, '/do/uadd')).status, 10);
      assert.equal((await as(rootCert, '/do/uadd', enc('nothex viewer alice'))).status, 59);
      assert.equal((await as(rootCert, '/do/uadd', enc(`${aliceCert.fp} viewer ${'x'.repeat(41)}`))).status, 59);
      assert.equal((await add(rootCert, rootCert, 'dup')).status, 59);
      const ok = await add(rootCert, aliceCert, 'alice', 'admin');
      assert.equal(ok.header, '30 /admin/users?done-uadd');
      assert.equal((await add(rootCert, aliceCert, 'again')).status, 59);
      const body = (await as(rootCert, '/users', 'done-uadd')).body.toString();
      assert.match(body, /Administrator added/);
      assert.match(body, /alice/);
      assert.match(body, / by root\)/);
      assert.match((await as(rootCert, '/status')).body.toString(), /1 root \(env\), 1 stored/);
    });

    test('stored admin opens /admin and Titan (plain and view)', async () => {
      assert.equal((await as(aliceCert, '/')).status, 20);
      const plain = await T('/alice-plain.gmi', 'plain', cert(aliceCert));
      assert.equal(plain.status, 30);
      assert.equal(read('alice-plain.gmi'), 'plain');
      const view = await T('/admin/view/index.gmi', 'via view', cert(aliceCert));
      assert.equal(view.status, 30);
      assert.equal(read('index.gmi'), 'via view');
    });

    test('self-removal and env removal are refused; mismatch and bad ids too', async () => {
      const id = await idOf('alice');
      assert.ok(id);
      assert.equal((await as(aliceCert, `/do/udel/${id}`)).status, 59);
      assert.equal((await as(rootCert, '/do/udel/root', enc('root (env)'))).status, 59);
      assert.equal((await as(rootCert, '/do/udel/notanid', enc('x'))).status, 59);
      assert.equal((await as(rootCert, '/do/udel/000000000000000000000000')).status, 51);
      assert.equal((await as(rootCert, `/do/udel/${id}`)).status, 10);
      assert.equal((await as(rootCert, `/do/udel/${id}`, enc('wrong'))).status, 59);
      assert.equal((await as(aliceCert, '/')).status, 20);
    });

    test('a stored admin can add another admin; removal revokes at once and after the TTL', async () => {
      assert.equal((await add(aliceCert, bobCert, 'bob')).status, 30);
      assert.match((await as(rootCert, '/users')).body.toString(), / by alice\)/);
      const id = (await idOf('bob'))!;
      assert.equal((await as(aliceCert, `/do/udel/${id}`, enc('bob'))).header, '30 /admin/users?done-udel');
      assert.equal((await as(bobCert, '/')).status, 61);
      assert.equal((await T('/bob.gmi', 'x', cert(bobCert))).status, 61);
      assert.equal((await T('/admin/view/index.gmi', 'x', cert(bobCert))).status, 61);
      await new Promise((r) => setTimeout(r, 400));
      assert.equal((await as(bobCert, '/')).status, 61);
      assert.equal(fs.existsSync(path.join(srv.pub, 'bob.gmi')), false);
    });

    test('rejected fingerprints show a 16-hex prefix only and need a matching prefix to approve', async () => {
      assert.equal((await as(carolCert, '/')).status, 61);
      assert.equal((await T('/admin/view/index.gmi', 'x', cert(viewerCert))).status, 61);
      const body = (await as(rootCert, '/users')).body.toString();
      const carol = hex(carolCert).slice(0, 16);
      const viewer = hex(viewerCert).slice(0, 16);
      assert.ok(body.includes(carol) && body.includes(viewer));
      assert.ok(!body.includes(hex(carolCert)) && !body.includes(hex(viewerCert).slice(0, 17)));
      assert.match(body, new RegExp(`/admin/do/uapprove/${carol}`));
      assert.equal((await as(carolCert, '/')).status, 61); // never auto-approved
      assert.equal((await as(rootCert, `/do/uapprove/${carol}`)).status, 10);
      assert.equal((await as(rootCert, `/do/uapprove/${carol}`, enc(`${viewer} viewer carol`))).status, 59);
      assert.equal((await as(rootCert, '/do/uapprove/DEADBEEF', enc('DEADBEEF viewer x'))).status, 59);
      assert.equal((await as(rootCert, `/do/uapprove/${carol.slice(0, 8)}`)).status, 59); // short prefix refused
      assert.equal((await as(rootCert, `/do/uapprove/${carol}`, enc(`${carol} viewer carol`))).header, '30 /admin/users?done-uapprove');
      assert.equal((await as(carolCert, '/')).status, 20);
      assert.ok(!(await as(rootCert, '/users')).body.toString().includes(`/uapprove/${carol}`));
    });

    test('Mongo down: stored admins get 61, env admins work, writes answer 40', { timeout: 60_000 }, async () => {
      const D = (c: Cert, p: string, input = '') => down.G(`/admin${p}${input ? '?' + input : ''}`, cert(c), dsrv);
      assert.equal((await D(dRoot, '/do/uadd', enc(`${dStored.fp} viewer stored`))).status, 30);
      assert.equal((await D(dStored, '/')).status, 20);
      assert.equal((await down.T('/d1.gmi', 'x', cert(dStored))).status, 30);
      await fwd.close();
      await new Promise((r) => setTimeout(r, 450));
      assert.equal((await D(dStored, '/')).status, 61);
      assert.equal((await down.T('/d2.gmi', 'x', cert(dStored))).status, 61);
      assert.equal((await down.T('/admin/view/index.gmi', 'x', cert(dStored))).status, 61);
      assert.equal(fs.existsSync(path.join(dsrv.pub, 'd2.gmi')), false);
      assert.equal((await D(dRoot, '/')).status, 20);
      assert.equal((await down.T('/d3.gmi', 'x', cert(dRoot))).status, 30);
      assert.equal((await D(dRoot, '/do/uadd', enc(`${rootCert.fp} viewer nope`))).status, 40);
      const users = await D(dRoot, '/users');
      assert.equal(users.status, 20);
      assert.match(users.body.toString(), /Database unavailable/);
    });

    test('logs and audit never contain fingerprints (full or 16-hex prefix)', async () => {
      assert.match((await as(rootCert, '/log')).body.toString(), /admin-add admin:alice/);
      await new Promise((r) => setTimeout(r, 200));
      for (const [s, who] of [[srv, 'alice'], [dsrv, 'stored']] as const) {
        const out = s.output().toLowerCase();
        assert.ok(out.includes(`admin admin-add: ${who}`));
        for (const c of [rootCert, aliceCert, bobCert, carolCert, strangerCert, viewerCert, dRoot, dStored]) {
          const h = hex(c).toLowerCase();
          assert.ok(!out.includes(h) && !out.includes(c.fp.toLowerCase()), 'fingerprint leaked in logs: ' + out.split('\n').filter((l) => l.includes(h.slice(0, 8))).join('|').slice(0, 400));
          assert.ok(!out.includes(h.slice(0, 16)), 'fingerprint prefix leaked in logs');
        }
      }
      const log = (await as(rootCert, '/log')).body.toString().toLowerCase();
      for (const c of [aliceCert, carolCert]) assert.ok(!log.includes(hex(c).slice(0, 16).toLowerCase()));
    });
  });
}
