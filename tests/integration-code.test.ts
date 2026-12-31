import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { skip, haveOpenssl, makeCert, makeClient, startServer, MONGO, type Server } from './helpers.ts';
import * as tb from './tar-builder.ts';
type Cert = { cert: string; key: string; fp: string };
const TOKEN = 'integration-code-token-0123456789';
const enc = encodeURIComponent;
const hex = (c: Cert) => c.fp.replace(/:/g, '').toUpperCase();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const CODE_NAMES = ['+x.ts', '+x.py', '.styles.ts', '.matchers.ts'];
const BODY = 'export default () => "secret-body-marker";';
const ROLES = ['admin', 'operator', 'editor', 'viewer'] as const;
for (const mode of ['normal', 'proxy'] as const) {
  describe(`root-only code files (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-ic-'));
    const dbName = `gms_test_code_${crypto.randomBytes(4).toString('hex')}`;
    let srv: Server; // ADMIN_IMPORT + route files allowed, switch on (default)
    let off: Server; // ADMIN_CODE_EDIT=false
    let root: Cert;
    const roleCert = {} as Record<(typeof ROLES)[number], Cert>;
    let all: Cert[] = [];
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { conn, G, T } = makeClient(mode, () => srv);
    const as = (c: Cert, p: string, input = '', server: Server = srv) => G(`/admin${p}${input ? '?' + input : ''}`, cert(c), server);
    /** Typed panel confirmation: first line = base name, then the content or destination. */
    const typed = (name: string, rest: string) => enc(`${name}\n${rest}`);
    const exists = (rel: string, server: Server = srv) => fs.existsSync(path.join(server.pub, rel));
    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      root = makeCert(tmpRoot, 'root') as Cert;
      for (const r of ROLES) roleCert[r] = makeCert(tmpRoot, r) as Cert;
      all = [root, ...ROLES.map((r) => roleCert[r])];
      const common: Record<string, string> = {
        ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
        ADMINS_CACHE_TTL_MS: '300',
        ADMIN_TOKEN: TOKEN,
        ADMIN_CERT_FINGERPRINTS: root.fp,
        IMPORT_ALLOW_ROUTE_FILES: 'true',
      };
      srv = await startServer({ ...common, MONGO_DB: dbName }, tmpRoot, 'main', serverCert);
      off = await startServer({ ...common, ADMIN_CODE_EDIT: 'false' }, tmpRoot, 'off', serverCert);
      for (const r of ROLES) {
        const res = await as(root, '/do/uadd', enc(`${roleCert[r].fp} ${r} ${r}`));
        assert.equal(res.status, 30, `${r}: ${res.header}`);
      }
      await sleep(400);
    });
    after(async () => {
      await srv?.stop();
      await off?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });
    for (const name of CODE_NAMES) {
      test(`root creates, edits, appends, renames and deletes ${name} in the panel`, async () => {
        // Without the typed confirmation nothing is written (prompt first, then wrong first line).
        let r = await as(root, `/do/write/${enc(name)}`);
        assert.equal(r.status, 10, r.header);
        assert.match(r.header, /CODE FILE/);
        r = await as(root, `/do/write/${enc(name)}`, enc(BODY));
        assert.equal(r.status, 59, r.header);
        r = await as(root, `/do/write/${enc(name)}`, typed('wrong', BODY));
        assert.equal(r.status, 59, r.header);
        assert.ok(!exists(name));
        r = await as(root, `/do/write/${enc(name)}`, typed(name, BODY));
        assert.equal(r.status, 30, r.header);
        assert.equal(fs.readFileSync(path.join(srv.pub, name), 'utf-8'), BODY);
        // Shown to root with the warning; plain read path works.
        const page = (await as(root, `/files/${enc(name)}`)).body.toString();
        assert.match(page, /Code file/);
        assert.ok((await as(root, '/files/')).body.toString().includes(name));
        assert.equal((await as(root, `/view/${enc(name)}`)).status, 20);
        // Append needs the confirmation too.
        assert.equal((await as(root, `/do/append/${enc(name)}`, enc('// more'))).status, 59);
        assert.equal((await as(root, `/do/append/${enc(name)}`, typed(name, '// more'))).status, 30);
        assert.match(fs.readFileSync(path.join(srv.pub, name), 'utf-8'), /\/\/ more\n$/);
        // Rename needs it; a non-code destination too, since the source is code.
        const to = name.replace(/^[+.]/, 'r');
        assert.equal((await as(root, `/do/mv/${enc(name)}`, enc(to))).status, 59);
        assert.ok(exists(name));
        assert.equal((await as(root, `/do/mv/${enc(name)}`, typed(name, to))).status, 30);
        assert.ok(!exists(name) && exists(to));
        // And back: a non-code source going to a code name needs the confirmation as well.
        assert.equal((await as(root, `/do/mv/${enc(to)}`, enc(name))).status, 59);
        assert.equal((await as(root, `/do/mv/${enc(to)}`, typed(to, name))).status, 30);
        assert.ok(exists(name) && !exists(to));
        // Delete: type the name, with a warning in the prompt.
        r = await as(root, `/do/rm/${enc(name)}`);
        assert.equal(r.status, 10);
        assert.match(r.header, /CODE FILE/);
        assert.equal((await as(root, `/do/rm/${enc(name)}`, enc('nope'))).status, 59);
        assert.equal((await as(root, `/do/rm/${enc(name)}`, enc(name))).status, 30);
        assert.ok(!exists(name));
      });
    }
    test('mkfile of a code name by root: one typed line creates it empty, after the warning', async () => {
      let r = await as(root, '/do/mkfile/');
      assert.equal(r.status, 10, r.header);
      assert.match(r.header, /server privileges/);
      assert.match(r.header, /tmp\.js/);
      for (const name of CODE_NAMES) {
        r = await as(root, '/do/mkfile/', enc(name));
        assert.equal(r.status, 30, `${name}: ${r.header}`);
        assert.match(r.header, /\/files\//);
        assert.equal(fs.readFileSync(path.join(srv.pub, name), 'utf-8'), '', name);
        // The existing file is never overwritten, even when it has content.
        fs.writeFileSync(path.join(srv.pub, name), BODY);
        r = await as(root, '/do/mkfile/', enc(name));
        assert.equal(r.status, 59, `${name}: ${r.header}`);
        assert.match(r.header, /Already exists/);
        assert.equal(fs.readFileSync(path.join(srv.pub, name), 'utf-8'), BODY, `${name} was overwritten`);
        fs.rmSync(path.join(srv.pub, name));
      }
      // Nested names create their parents; the empty file is edited with the existing confirmed flow.
      assert.equal((await as(root, '/do/mkfile/', enc('dm/+n.ts'))).status, 30);
      assert.equal(fs.readFileSync(path.join(srv.pub, 'dm/+n.ts'), 'utf-8'), '');
      assert.equal((await as(root, '/do/write/dm/%2Bn.ts', typed('+n.ts', BODY))).status, 30);
      assert.equal(fs.readFileSync(path.join(srv.pub, 'dm/+n.ts'), 'utf-8'), BODY);
      // Same through a directory given in the path, and a plain mkfile keeps working.
      assert.equal((await as(root, '/do/mkfile/dm', enc('+o.ts'))).status, 30);
      assert.ok(exists('dm/+o.ts'));
      assert.equal((await as(root, '/do/mkfile/', enc('plain-mk.gmi'))).status, 30);
      assert.ok(exists('plain-mk.gmi'));
      // Invalid names, the shadowed admin root and the temp prefix are refused and create nothing.
      for (const bad of ['+a/../b.ts', 'admin/+x.ts', '.tmp-titan-abc', '+' + 'x'.repeat(300)]) {
        const e = await as(root, '/do/mkfile/', enc(bad));
        assert.ok([50, 59].includes(e.status), `${bad.slice(0, 12)}: ${e.header}`);
      }
      assert.ok(!exists('admin') && !exists('b.ts') && !exists('.tmp-titan-abc'));
      // The listing offers the code-file link to root only.
      assert.match((await as(root, '/files/')).body.toString(), /New code file \(root\)/);
    });
    test('mkfile of a code name by a stored admin: specific message, no creation links', async () => {
      for (const role of ROLES) {
        const r = await as(roleCert[role], '/do/mkfile/', enc('+mm.ts'));
        if (role === 'admin' || role === 'editor') {
          assert.equal(r.status, 50, `${role}: ${r.header}`);
          assert.match(r.header, /root administrator/);
          assert.doesNotMatch(r.header, /ADMIN_CODE_EDIT/);
        } else {
          assert.equal(r.status, 61, `${role}: ${r.header}`); // no files.write at all
        }
        assert.ok(!exists('+mm.ts'));
      }
      const page = (await as(roleCert.admin, '/files/')).body.toString();
      assert.doesNotMatch(page, /code file|do\/write\/%2B/i);
      const missing = (await as(roleCert.admin, '/files/%2Bnope.ts')).body.toString();
      assert.doesNotMatch(missing, /do\/write/);
      assert.doesNotMatch((await as(roleCert.admin, '/help')).body.toString(), /New code file/);
    });
    test('ADMIN_CODE_EDIT=false: mkfile of a code name says it is disabled, even for root', async () => {
      const r = await as(root, '/do/mkfile/', enc('+m2.ts'), off);
      assert.equal(r.status, 50, r.header);
      assert.match(r.header, /disabled/);
      assert.ok(!exists('+m2.ts', off));
      assert.doesNotMatch((await as(root, '/files/', '', off)).body.toString(), /New code file/);
    });
    test('root writes code with Titan, plain and admin/view', async () => {
      for (const [p, rel] of [['/+t1.gmi.ts', '+t1.gmi.ts'], ['/admin/view/+t2.ts', '+t2.ts'], ['/admin/view/.styles.ts', '.styles.ts'], ['/sub/.matchers.ts', 'sub/.matchers.ts']] as const) {
        const r = await T(p, BODY, cert(root));
        assert.equal(r.status, 30, `${p}: ${r.header}`);
        assert.equal(fs.readFileSync(path.join(srv.pub, rel), 'utf-8'), BODY);
        const again = await T(p, BODY + '\n// v2', cert(root));
        assert.equal(again.status, 30, `${p} overwrite`);
      }
      assert.deepEqual(fs.readdirSync(srv.pub).filter((n) => n.startsWith('.tmp-')), []);
    });
    test('a route created by the panel or Titan is served', async () => {
      const code = 'export default () => "# served-by-code";';
      assert.equal((await as(root, '/do/write/%2Bserved.ts', typed('+served.ts', code))).status, 30);
      const r = await G('/served');
      assert.equal(r.status, 20, r.header);
      assert.match(r.body.toString(), /served-by-code/);
      await T('/+served2.ts', 'export default () => "# via-titan";', cert(root));
      assert.match((await G('/served2')).body.toString(), /via-titan/);
    });
    for (const role of ROLES) {
      test(`stored ${role} cannot touch code names by panel, Titan or view`, async () => {
        const c = roleCert[role];
        // A seed owned by root, to try to read, change, move and delete.
        assert.equal((await T('/+seed.ts', 'export default () => "seed";', cert(root))).status, 30);
        const seed = fs.readFileSync(path.join(srv.pub, '+seed.ts'), 'utf-8');
        const attempts: string[][] = [
          ['/do/write/%2Bn.ts', typed('+n.ts', BODY)],
          ['/do/write/%2Bseed.ts', typed('+seed.ts', BODY)],
          ['/do/append/%2Bseed.ts', typed('+seed.ts', 'x')],
          ['/do/mv/%2Bseed.ts', typed('+seed.ts', 'out.txt')],
          ['/do/mv/index.gmi', enc('+moved.ts')],
          ['/do/rm/%2Bseed.ts', enc('+seed.ts')],
          ['/do/mkfile/', enc('+m.ts')],
          ['/files/%2Bseed.ts', ''],
          ['/view/%2Bseed.ts', ''],
        ];
        for (const [p, input] of attempts) {
          const r = await as(c, p, input);
          assert.ok(r.status === 61 || r.status === 50, `${role} ${p}: ${r.header}`);
          assert.ok(!r.body.toString().includes('"seed"'), `${role} ${p} leaked`);
        }
        const titanTargets = ['/+n.ts', '/admin/view/+n.ts', '/admin/view/.styles.ts', '/d/.matchers.js'];
        for (const p of titanTargets) {
          const r = await T(p, BODY, cert(c));
          assert.ok(r.status === 50 || r.status === 61, `${role} titan ${p}: ${r.header}`);
        }
        assert.equal(fs.readFileSync(path.join(srv.pub, '+seed.ts'), 'utf-8'), seed);
        assert.ok(!exists('+n.ts') && !exists('+moved.ts') && !exists('out.txt'));
        assert.ok(!(await as(c, '/files/')).body.toString().includes('+seed.ts'));
      });
    }
    test('a stored admin cannot move a directory that holds code', async () => {
      assert.equal((await T('/carry/+c.ts', BODY, cert(root))).status, 30);
      const r = await as(roleCert.admin, '/do/mv/carry', enc('carried'));
      assert.ok(r.status === 50 || r.status === 61, r.header);
      assert.ok(exists('carry/+c.ts') && !exists('carried'));
      assert.equal((await as(root, '/do/mv/carry', enc('carried'))).status, 30);
      assert.ok(exists('carried/+c.ts'));
    });
    test('the token never writes code names', async () => {
      for (const p of ['/+tok.ts', '/admin/view/+tok.ts', '/.styles.js']) {
        const r = await T(p, BODY, { token: TOKEN });
        assert.ok([50, 60].includes(r.status), `${p}: ${r.header}`);
      }
      assert.ok(!exists('+tok.ts') && !exists('.styles.js'));
      // The token still uploads plain files.
      assert.equal((await T('/tok-ok.gmi', 'ok', { token: TOKEN })).status, 30);
    });
    test('tmp names and the admin root stay forbidden for root', async () => {
      for (const p of ['/.tmp-titan-abc', '/admin/view/.tmp-titan-abc', '/admin/view/admin/+x.ts', '/Admin/+x.ts', '/admin/+x.ts']) {
        const r = await T(p, BODY, cert(root));
        assert.equal(r.status, 50, `${p}: ${r.header}`);
      }
      const r = await as(root, '/do/write/admin/%2Bx.ts', typed('+x.ts', BODY));
      assert.ok(r.status === 50, r.header);
      assert.ok(!exists('admin') && !exists('Admin') && !exists('.tmp-titan-abc'));
    });
    test('ADMIN_CODE_EDIT=false blocks root in panel, Titan and view', async () => {
      assert.equal((await T('/+off.ts', BODY, { ...cert(root), ...conn(off) })).status, 50);
      assert.equal((await T('/admin/view/+off.ts', BODY, { ...cert(root), ...conn(off) })).status, 50);
      const w = await as(root, '/do/write/%2Boff.ts', typed('+off.ts', BODY), off);
      assert.equal(w.status, 50, w.header);
      assert.ok(!exists('+off.ts', off));
      const f = await as(root, '/files/', '', off);
      assert.equal(f.status, 20);
      assert.ok(!f.body.toString().includes('code'));
      assert.equal((await as(root, '/view/%2Boff.ts', '', off)).status === 20, false);
      // Non-code editing keeps working for root.
      assert.equal((await T('/plain.gmi', 'x', { ...cert(root), ...conn(off) })).status, 30);
    });
    describe('import', () => {
      const archive = () => tb.xz(tb.tar(tb.file('+imp.ts', BODY), tb.file('ok-imp.gmi', 'x')));
      const importAs = async (c: Cert, server: Server) => {
        const data = archive();
        const up = await T('/admin/import', data, { ...cert(c), ...conn(server) });
        assert.equal(up.status, 30, up.header);
        const sha8 = crypto.createHash('sha256').update(data).digest('hex').slice(0, 8);
        const r = await as(c, '/import/apply', enc(`import ${sha8}`), server);
        assert.equal(r.status, 30, r.header);
      };
      test('IMPORT_ALLOW_ROUTE_FILES only applies for root with the switch on', async () => {
        // A stored admin applies the archive: the route file is skipped.
        await importAs(roleCert.admin, srv);
        assert.ok(exists('ok-imp.gmi'));
        assert.ok(!exists('+imp.ts'));
        // Switch off: root is skipped too.
        await importAs(root, off);
        assert.ok(exists('ok-imp.gmi', off));
        assert.ok(!exists('+imp.ts', off));
        // Root with the switch on: the route file is applied.
        await importAs(root, srv);
        assert.ok(exists('+imp.ts'));
      });
    });
    test('audit has code entries without fingerprints or content', async () => {
      const log = (await as(root, '/log')).body.toString();
      for (const a of ['code-write', 'code-append', 'code-move', 'code-delete', 'titan-code-write', 'code-denied']) {
        assert.ok(log.includes(a), `audit ${a}`);
      }
      for (const text of [log, srv.output(), off.output()]) {
        for (const c of all) {
          assert.ok(!text.includes(hex(c)) && !text.toUpperCase().includes(hex(c)), 'fingerprint leaked');
        }
        assert.ok(!text.includes('secret-body-marker'), 'content leaked');
      }
    });
  });
}
