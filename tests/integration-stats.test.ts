import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';

type Cert = { cert: string; key: string; fp: string };
const TOKEN = 'integration-stats-token-0123456789';

for (const mode of ['normal', 'proxy'] as const) {
  describe(`stats integration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-ist-'));
    let srv: Server;
    let rootCert: Cert, strangerCert: Cert;
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { G, T } = makeClient(mode, () => srv);
    const stats = async (p = '') => G(`/admin/stats${p}`, cert(rootCert));
    const requests = (body: string) => Number(/^\* Public requests: (\d+)$/m.exec(body)?.[1]);

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      [rootCert, strangerCert] = ['root', 'stranger'].map((n) => makeCert(tmpRoot, n)) as Cert[];
      srv = await startServer(
        { ...(mode === 'proxy' ? { PROXY: 'true' } : {}), ADMIN_TOKEN: TOKEN, ADMIN_CERT_FINGERPRINTS: rootCert.fp },
        tmpRoot, 'main', serverCert
      );
    });
    after(async () => {
      await srv?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('only authenticated admins reach the stats pages', async () => {
      for (const p of ['', '/24h', '/7d', '/30d', '/1y']) {
        assert.equal((await G(`/admin/stats${p}`)).status, 60, p);
        assert.equal((await G(`/admin/stats${p}`, cert(strangerCert))).status, 61, p);
      }
    });

    test('shows counts, top route, statuses and Titan uploads for every period', async () => {
      for (let i = 0; i < 3; i++) assert.equal((await G('/')).status, 20);
      assert.equal((await G('/missing-page')).status, 51);
      assert.equal((await T('/up.gmi', 'hello', { token: TOKEN })).status, 30);
      for (const p of ['', '/24h', '/7d', '/30d']) {
        const res = await stats(p);
        assert.equal(res.status, 20, p);
        const body = res.body.toString();
        assert.ok(requests(body) >= 5, `${p}: ${requests(body)}`);
        assert.match(body, /^```$/m, 'preformatted blocks');
        assert.match(body, /^\/ +[█▉▊▋▌▍▎▏]+ *\d+$/m, 'top route bar for /');
        assert.match(body, /^51 +[█▉▊▋▌▍▎▏]*/m, 'status distribution');
        assert.match(body, /^\* Titan uploads: 1 /m);
        assert.match(body, /=> \/admin\/stats\/(24h|7d|30d) /);
        assert.match(body, /=> \/admin\/stats /, 'nav link');
        assert.match(body, /^RSS /m);
      }
      assert.match((await G('/admin/', cert(rootCert))).body.toString(), /=> \/admin\/stats /);
      assert.match((await G('/admin/help', cert(rootCert))).body.toString(), /\/admin\/stats/);
    });

    test('the page shows client addresses (memory only) but no fingerprint or token', async () => {
      await G('/another');
      const body = (await stats('/30d')).body.toString();
      const hex = rootCert.fp.replace(/:/g, '');
      assert.match(body, /Top client addresses/);
      for (const secret of [rootCert.fp, hex, hex.toLowerCase(), TOKEN]) {
        assert.ok(!body.includes(secret), `leaked ${secret}`);
      }
    });

    test('unknown periods answer 51 and viewing stats does not change the public counters', async () => {
      assert.equal((await stats('/1y')).status, 51);
      assert.equal((await stats('/24h/extra')).status, 51);
      const first = requests((await stats()).body.toString());
      const second = requests((await stats('/7d')).body.toString());
      const third = requests((await stats('/24h')).body.toString());
      assert.equal(first, second);
      assert.equal(second, third);
      assert.equal((await G('/')).status, 20);
      assert.equal(requests((await stats()).body.toString()), first + 1);
    });
  });
}
