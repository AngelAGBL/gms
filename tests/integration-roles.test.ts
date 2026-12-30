import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';
import { MongoClient } from 'mongodb';
import { connect, titanLine } from '../scripts/titan-client.ts';
import { capsOf, type Capability } from '../src/services/roles.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, MONGO, type Server } from './helpers.ts';
type Cert = { cert: string; key: string; fp: string };
const TOKEN = 'integration-roles-token-0123456789';
const enc = encodeURIComponent;
const hex = (c: Cert) => c.fp.replace(/:/g, '').toUpperCase();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** [path, capability needed, status when allowed] for every panel route. */
const ROUTES: Array<[string, Capability | null, number]> = [
  ['/', null, 20],
  ['/help', null, 20],
  ['/whoami', null, 20],
  ['/files/', 'files.read', 20],
  ['/view/index.gmi', 'files.read', 20],
  ['/comments', 'comments.moderate', 20],
  ['/users', 'users.manage', 20],
  ['/logs/', 'logs.view', 20],
  ['/logs/history/all/0', 'logs.view', 20],
  ['/log', 'logs.view', 20],
  ['/stats', 'stats.view', 20],
  ['/status', 'stats.view', 20],
  ['/backup', 'backup.create', 20],
  ['/import', 'import.apply', 20],
  ['/maintenance', 'maintenance.toggle', 20],
];
for (const mode of ['normal', 'proxy'] as const) {
  describe(`roles integration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-ir-'));
    const dbName = `gms_test_roles_${crypto.randomBytes(4).toString('hex')}`;
    let srv: Server;
    let gate: Server; // ADMIN_PATH=gate
    let nomongo: Server;
    let mongo: MongoClient;
    let root: Cert, admin: Cert, admin2: Cert, operator: Cert, editor: Cert, viewer: Cert, legacy: Cert, broken: Cert, stranger: Cert, newbie: Cert, gview: Cert;
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { conn, G, T } = makeClient(mode, () => srv);
    const as = (c: Cert, p: string, input = '', server: Server = srv, base = '/admin') =>
      G(`${base}${p}${input ? '?' + input : ''}`, cert(c), server);
    const roleOf = (name: string) => (name === 'legacy' ? 'admin' : name === 'broken' ? 'none' : name);
    const idOf = async (label: string) => {
      const body = (await as(root, '/users')).body.toString();
      return new RegExp(`=> /admin/do/udel/([0-9a-f]{24}) [^\\n]*${label}`).exec(body)?.[1];
    };
    const logHex = [] as string[];
    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      const names = ['root', 'admin', 'admin2', 'operator', 'editor', 'viewer', 'legacy', 'broken', 'stranger', 'newbie', 'gview'];
      [root, admin, admin2, operator, editor, viewer, legacy, broken, stranger, newbie, gview] = names.map((n) => makeCert(tmpRoot, n)) as Cert[];
      logHex.push(...[root, admin, admin2, operator, editor, viewer, legacy, broken, stranger, newbie, gview].map(hex));
      const common: Record<string, string> = {
        ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
        ADMINS_CACHE_TTL_MS: '300',
        LOGS_REAUTH_MS: '1000',
        ADMIN_TOKEN: TOKEN,
      };
      srv = await startServer({ ...common, ADMIN_CERT_FINGERPRINTS: root.fp, MONGO_DB: dbName }, tmpRoot, 'main', serverCert);
      gate = await startServer({ ...common, ADMIN_CERT_FINGERPRINTS: root.fp, ADMIN_PATH: 'gate' }, tmpRoot, 'gate', serverCert);
      nomongo = await startServer({ ...common, ADMIN_CERT_FINGERPRINTS: root.fp, MONGO_ENABLED: 'false' }, tmpRoot, 'nomongo', serverCert);
      // Roles are assigned through the panel; legacy (no role field) and broken (stored `root`) entries go straight to MongoDB.
      for (const [c, role, label] of [[admin, 'admin', 'admin'], [admin2, 'admin', 'admin2'], [operator, 'operator', 'operator'], [editor, 'editor', 'editor'], [viewer, 'viewer', 'viewer']] as const) {
        const r = await as(root, '/do/uadd', enc(`${c.fp} ${role} ${label}`));
        assert.equal(r.status, 30, `${label}: ${r.header}`);
      }
      mongo = new MongoClient(MONGO!);
      await mongo.connect();
      const col = mongo.db(dbName).collection('admins');
      await col.insertMany([
        { label: 'legacy', fingerprint: hex(legacy), createdAt: new Date(), createdBy: 'root' },
        { label: 'broken', fingerprint: hex(broken), createdAt: new Date(), createdBy: 'root', role: 'root' },
      ]);
      await sleep(400);
    });
    after(async () => {
      await mongo?.close();
      await srv?.stop();
      await gate?.stop();
      await nomongo?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });
    test('every role against every panel route: allowed exactly by its capabilities', async () => {
      const principals: Array<[string, Cert]> = [
        ['root', root], ['admin', admin], ['operator', operator], ['editor', editor], ['viewer', viewer], ['legacy', legacy], ['broken', broken],
      ];
      for (const [name, c] of principals) {
        const caps = capsOf(roleOf(name));
        for (const [p, cap, okStatus] of ROUTES) {
          const r = await as(c, p);
          const allowed = cap === null || caps.has(cap);
          assert.equal(r.status, allowed ? okStatus : 61, `${name} ${p}: ${r.header}`);
          if (!allowed) assert.equal(r.header, '61 Not authorised', `${name} ${p}`);
        }
      }
      assert.equal((await as(stranger, '/files/')).status, 61);
      assert.equal((await G('/admin/files/')).status, 60);
    });
    test('every role against every do/ action: allowed exactly by its capabilities', async () => {
      const viewerId = (await idOf('viewer'))!;
      assert.ok(viewerId);
      const ACTIONS: Array<[string, Capability]> = [
        ['/do/write/m.gmi', 'files.write'],
        ['/do/append/index.gmi', 'files.write'],
        ['/do/mkfile/', 'files.write'],
        ['/do/mkdir/', 'files.write'],
        ['/do/mv/index.gmi', 'files.delete'],
        ['/do/rm/index.gmi', 'files.delete'],
        ['/do/uadd', 'users.manage'],
        ['/do/uapprove/0123456789ABCDEF', 'users.manage'],
        [`/do/udel/${viewerId}`, 'users.manage'],
        [`/do/urole/${viewerId}`, 'users.manage'],
        ['/do/cdel/x', 'comments.moderate'],
      ];
      for (const name of ['root', 'admin', 'operator', 'editor', 'viewer', 'legacy', 'broken']) {
        const c = { root, admin, operator, editor, viewer, legacy, broken }[name]!;
        const caps = capsOf(roleOf(name));
        for (const [p, cap] of ACTIONS) {
          const r = await as(c, p);
          assert.equal(r.status, caps.has(cap) ? 10 : 61, `${name} ${p}: ${r.header}`);
        }
        assert.equal((await as(c, '/do/nope')).status, 51, `${name} unknown action`);
      }
      // maintenance last: it has an effect (turning it off is harmless)
      for (const name of ['root', 'admin', 'operator', 'editor', 'viewer']) {
        const c = { root, admin, operator, editor, viewer }[name]!;
        const r = await as(c, '/do/maintenance/off');
        assert.equal(r.status, capsOf(name).has('maintenance.toggle') ? 30 : 61, name);
      }
    });
    test('links on the dashboard and the role line follow the role', async () => {
      const v = (await as(viewer, '/')).body.toString();
      assert.match(v, /role: viewer/);
      assert.match(v, /=> \/admin\/files\//);
      assert.doesNotMatch(v, /\/admin\/users|\/admin\/maintenance|\/admin\/import|\/admin\/backup|\/admin\/comments|\/admin\/logs|do\/mkfile/);
      const e = (await as(editor, '/')).body.toString();
      assert.match(e, /do\/mkfile/);
      assert.match(e, /=> \/admin\/comments/);
      assert.doesNotMatch(e, /\/admin\/users|\/admin\/stats/);
      const r = (await as(root, '/')).body.toString();
      for (const l of ['files/', 'users', 'logs/', 'stats', 'maintenance', 'backup', 'import', 'status', 'log ', 'whoami', 'help']) assert.ok(r.includes(`/admin/${l}`), l);
      const file = (await as(viewer, '/files/index.gmi')).body.toString();
      assert.doesNotMatch(file, /do\/write|do\/append|do\/mv|do\/rm/);
      assert.match((await as(editor, '/files/index.gmi')).body.toString(), /do\/write/);
    });
    test('whoami and help show the role, never a fingerprint', async () => {
      const w = (await as(operator, '/whoami')).body.toString();
      assert.match(w, /Role: operator/);
      assert.match(w, /✔ maintenance\.toggle/);
      assert.match(w, /✖ users\.manage/);
      for (const h of logHex) assert.ok(!w.includes(h));
      const h = (await as(viewer, '/help')).body.toString();
      assert.match(h, /\* editor: files\.read, files\.write, files\.delete, titan\.upload, comments\.moderate/);
      assert.match((await as(legacy, '/whoami')).body.toString(), /Role: admin/);
      assert.match((await as(broken, '/whoami')).body.toString(), /Role: none/);
    });
    test('stored admins without role keep access as admin, root or unknown stored roles get nothing', async () => {
      const users = (await as(root, '/users')).body.toString();
      assert.match(users, /legacy: [0-9A-F]{64} \(role admin,/);
      assert.match(users, /broken: [0-9A-F]{64} \(role none,/);
      const doc = await mongo.db(dbName).collection('admins').findOne({ label: 'legacy' });
      assert.equal(doc?.role, undefined); // no rewrite
      assert.equal((await as(legacy, '/users')).status, 20);
      assert.equal((await as(broken, '/files/')).status, 61);
      assert.equal((await T('/broken.gmi', 'x', cert(broken))).status, 61);
    });
    test('no role can assign more than it has, change its own role, or create users.manage holders unless root', async () => {
      const adminFp = (c: Cert, role: string, label: string) => enc(`${c.fp} ${role} ${label}`);
      assert.equal((await as(admin, '/do/uadd', adminFp(newbie, 'admin', 'n'))).status, 61);
      assert.equal((await as(admin, '/do/uadd', adminFp(newbie, 'root', 'n'))).status, 59);
      assert.equal((await as(admin, '/do/uadd', adminFp(newbie, 'boss', 'n'))).status, 59);
      assert.equal((await as(admin, '/do/uadd', enc(`${newbie.fp} n`))).status, 59); // role is required
      assert.equal((await as(editor, '/do/uadd', adminFp(newbie, 'viewer', 'n'))).status, 61);
      assert.equal((await as(root, '/do/uadd', adminFp(newbie, 'root', 'n'))).status, 59); // root is never stored
      assert.equal((await as(root, '/do/uadd', adminFp(root, 'viewer', 'n'))).status, 59);
      assert.equal((await as(admin, '/do/uadd', adminFp(newbie, 'editor', 'newbie'))).header, '30 /admin/users?done-uadd');
      const id = (await idOf('newbie'))!;
      const admin2Id = (await idOf('admin2'))!;
      const adminId = (await idOf('admin'))!;
      assert.equal((await as(admin, `/do/urole/${id}`, 'admin')).status, 61);
      assert.equal((await as(admin, `/do/urole/${id}`, 'root')).status, 59);
      assert.equal((await as(admin, `/do/urole/${id}`, 'viewer')).header, '30 /admin/users?done-urole');
      assert.equal((await as(admin, `/do/urole/${adminId}`, 'viewer')).status, 59); // own role
      assert.equal((await as(admin, `/do/urole/${admin2Id}`, 'viewer')).status, 61); // peers with users.manage: root only
      assert.equal((await as(admin, `/do/udel/${admin2Id}`, enc('admin2'))).status, 61);
      assert.equal((await as(admin, `/do/udel/${adminId}`, enc('admin'))).status, 59); // self
      assert.equal((await as(root, `/do/urole/${id}`, 'admin')).status, 30);
      assert.equal((await as(root, `/do/urole/${id}`, 'superuser')).status, 59);
      assert.equal((await as(root, `/do/urole/${id}`, 'viewer')).status, 30);
      assert.equal((await as(root, `/do/udel/${id}`, enc('newbie'))).status, 30);
      // approve: only roles the actor may hand out
      assert.equal((await as(stranger, '/')).status, 61);
      const prefix = hex(stranger).slice(0, 16);
      assert.equal((await as(admin, `/do/uapprove/${prefix}`, enc(`${prefix} admin s`))).status, 61);
      assert.equal((await as(admin, `/do/uapprove/${prefix}`, enc(`${prefix} viewer stranger`))).status, 30);
      assert.equal((await as(stranger, '/files/')).status, 20);
      const users = (await as(root, '/users')).body.toString();
      assert.doesNotMatch(users, /newbie/);
    });
    test('the users page shows roles and only what the actor may manage', async () => {
      const r = (await as(root, '/users')).body.toString();
      assert.match(r, /operator: [0-9A-F]{64} \(role operator,/);
      assert.match(r, /do\/urole\//);
      const a = (await as(admin, '/users')).body.toString();
      assert.match(a, /Roles you can assign: operator, editor, viewer/);
      const admin2Id = (await idOf('admin2'))!;
      assert.ok(!a.includes(`/do/udel/${admin2Id}`));
      assert.ok(a.includes(`/do/udel/${(await idOf('editor'))!}`));
    });
    test('Titan: plain, view and import need titan.upload, files.write and import.apply', async () => {
      const certs = { root, admin, operator, editor, legacy, broken } as Record<string, Cert>;
      for (const [name, c] of Object.entries(certs)) {
        const caps = capsOf(roleOf(name));
        const plain = await T(`/t-${name}.gmi`, 'p', cert(c));
        assert.equal(plain.status, caps.has('titan.upload') ? 30 : 61, `plain ${name}: ${plain.header}`);
        assert.equal(fs.existsSync(path.join(srv.pub, `t-${name}.gmi`)), caps.has('titan.upload'), `plain file ${name}`);
        const view = await T(`/admin/view/v-${name}.gmi`, 'v', cert(c));
        assert.equal(view.status, caps.has('files.write') ? 30 : 61, `view ${name}: ${view.header}`);
        const imp = await T('/admin/import', 'not an xz archive', cert(c));
        assert.equal(imp.status, caps.has('import.apply') ? 59 : 61, `import ${name}: ${imp.header}`);
      }
      const v = await T('/t-viewer.gmi', 'p', cert(viewer));
      assert.equal(v.status, 61);
    });
    test('Titan token keeps plain upload only', async () => {
      assert.equal((await T('/by-token.gmi', 'tok', { token: TOKEN })).status, 30);
      assert.equal(fs.readFileSync(path.join(srv.pub, 'by-token.gmi'), 'utf-8'), 'tok');
      assert.equal((await T('/admin/view/by-token.gmi', 'tok', { token: TOKEN })).status, 60);
      assert.equal((await T('/admin/import', 'tok', { token: TOKEN })).status, 60);
      assert.equal((await T('/by-token2.gmi', 'tok', { token: 'wrong-token-0123456789-wrong' })).status, 61);
    });
    test('Titan: a role revoked while the body is still arriving aborts the upload', async () => {
      const id = (await idOf('editor'))!;
      const body = Buffer.from('x'.repeat(400));
      const line = titanLine({ ...conn(srv), path: '/midway.gmi', data: body });
      const socket: tls.TLSSocket = await connect({ ...conn(srv, cert(editor)) });
      let out = '';
      socket.on('data', (d) => (out += d));
      socket.on('error', () => {});
      socket.write(line);
      socket.write(body.subarray(0, 100));
      await sleep(300);
      assert.equal((await as(root, `/do/urole/${id}`, 'viewer')).status, 30);
      socket.write(body.subarray(100));
      for (let i = 0; i < 60 && !out.includes('\r\n'); i++) await sleep(50);
      socket.destroy();
      assert.match(out, /^61 /);
      assert.equal(fs.existsSync(path.join(srv.pub, 'midway.gmi')), false);
      // a role change takes effect at once for the panel too
      assert.equal((await as(editor, '/do/write/zz.gmi')).status, 61);
      assert.equal((await as(root, `/do/urole/${id}`, 'editor')).status, 30);
      assert.equal((await as(editor, '/do/write/zz.gmi')).status, 10);
    });
    test('live logs stop after the role loses logs.view', { timeout: 30_000 }, async () => {
      const id = (await idOf('operator'))!;
      const socket: tls.TLSSocket = await connect({ ...conn(srv, cert(operator)) });
      let data = '';
      let closed = false;
      socket.on('data', (d) => (data += d));
      socket.on('close', () => (closed = true));
      socket.on('error', () => {});
      socket.write('gemini://localhost/admin/logs/live\r\n');
      for (let i = 0; i < 60 && !data.startsWith('20 '); i++) await sleep(50);
      assert.match(data, /^20 text\/plain/);
      assert.equal((await as(root, `/do/urole/${id}`, 'viewer')).status, 30);
      for (let i = 0; i < 120 && !closed; i++) await sleep(50);
      assert.equal(closed, true, 'stream still open after the role lost logs.view');
      socket.destroy();
      assert.equal((await as(viewer, '/logs/live')).status, 61);
      assert.equal((await as(root, `/do/urole/${id}`, 'operator')).status, 30);
    });
    test('ADMIN_PATH=gate: the same rules apply under the custom path', async () => {
      assert.equal((await as(root, '/do/uadd', enc(`${gview.fp} viewer gview`), gate, '/gate')).status, 30);
      await sleep(400);
      assert.equal((await as(gview, '/files/', '', gate, '/gate')).status, 20);
      assert.equal((await as(gview, '/users', '', gate, '/gate')).header, '61 Not authorised');
      assert.equal((await as(gview, '/do/write/x.gmi', '', gate, '/gate')).status, 61);
      const body = (await as(gview, '/', '', gate, '/gate')).body.toString();
      assert.match(body, /=> \/gate\/files\//);
      assert.doesNotMatch(body, /\/admin\b|\/gate\/users/);
      assert.equal((await as(root, '/users', '', gate, '/gate')).status, 20);
      assert.equal((await T('/gate-t.gmi', 'x', { ...cert(gview) })).status, 61); // wrong server (srv): unknown there
    });
    test('without MongoDB only root exists: users page says so and offers no management links', async () => {
      const r = await as(root, '/users', '', nomongo);
      assert.equal(r.status, 20);
      const body = r.body.toString();
      assert.match(body, /Without MongoDB only the root \(env\) administrators exist/);
      assert.doesNotMatch(body, /do\/uadd|do\/urole|do\/udel|do\/uapprove/);
      assert.equal((await as(stranger, '/users', '', nomongo)).status, 61);
      assert.equal((await as(root, '/do/uadd', enc(`${stranger.fp} viewer s`), nomongo)).status, 40);
      assert.equal((await as(stranger, '/', '', nomongo)).status, 61);
      assert.equal((await as(root, '/whoami', '', nomongo)).status, 20);
    });
    test('audit page and server output never carry a full fingerprint', async () => {
      const log = (await as(root, '/log')).body.toString();
      assert.match(log, /admin-add/);
      assert.match(log, /admin-role/);
      const output = srv.output() + gate.output() + nomongo.output();
      for (const h of logHex) {
        assert.ok(!log.includes(h), 'audit page');
        assert.ok(!output.includes(h), 'server output');
        assert.ok(!output.includes(h.match(/../g)!.join(':')), 'server output (colons)');
      }
    });
  });
}
