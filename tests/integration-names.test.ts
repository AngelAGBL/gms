import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';

type Cert = { cert: string; key: string; fp: string };
const TOKEN = 'integration-names-token-0123456789';
const enc = encodeURIComponent;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const NAMES = ['tmp.js', 'tmp.mjs', 'tmp.ts', 'tmp.py', 'tmp.sh', 'ejemplo.js'];
const REPORT = process.env.NAMES_REPORT;

for (const mode of ['normal', 'proxy'] as const) {
  describe(`file names that look like code (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-in-'));
    let srv: Server;
    let root: Cert;
    let editor: Cert;
    const cert = (c: Cert) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const { G, T } = makeClient(mode, () => srv);
    const as = (c: Cert, p: string, input = '') => G(`/admin${p}${input ? '?' + input : ''}`, cert(c));
    const exists = (rel: string) => fs.existsSync(path.join(srv.pub, rel));

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const serverCert = makeCert(tmpRoot, 'server');
      root = makeCert(tmpRoot, 'root') as Cert;
      editor = makeCert(tmpRoot, 'editor') as Cert;
      srv = await startServer(
        {
          ...(mode === 'proxy' ? { PROXY: 'true' } : {}),
          ADMINS_CACHE_TTL_MS: '300',
          ADMIN_TOKEN: TOKEN,
          ADMIN_CERT_FINGERPRINTS: root.fp,
          MONGO_DB: `gms_test_names_${crypto.randomBytes(4).toString('hex')}`,
        },
        tmpRoot,
        'main',
        serverCert
      );
      const r = await as(root, '/do/uadd', enc(`${editor.fp} editor editor`));
      assert.equal(r.status, 30, r.header);
      await sleep(400);
    });
    after(async () => {
      await srv?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    for (const [who, get] of [['root', () => root], ['editor', () => editor]] as const) {
      test(`${who}: tmp.js and similar names are created by mkfile, write and Titan`, async () => {
        const c = get();
        const rows: string[] = [];
        for (const name of NAMES) {
          // A directory per actor keeps the same base name creatable for both.
          const d = `${who}/`;
          const via: Array<[string, () => Promise<{ status: number; header: string }>, string]> = [
            ['mkfile', () => as(c, '/do/mkfile/', enc(d + name)), d + name],
            ['write', () => as(c, `/do/write/${d}${enc("w-" + name)}`, enc('content')), d + 'w-' + name],
            ['titan', () => T(`/${d}t-${name}`, 'content', cert(c)), d + 't-' + name],
            ['titan-view', () => T(`/admin/view/${d}v-${name}`, 'content', cert(c)), d + 'v-' + name],
          ];
          for (const [how, run, rel] of via) {
            const r = await run();
            rows.push(`${mode} ${who} ${how} ${name}: ${r.header.trim()} exists=${exists(rel)}`);
            assert.equal(r.status, 30, `${who} ${how} ${name}: ${r.header}`);
            assert.ok(exists(rel), `${who} ${how} ${name} not created`);
          }
        }
        if (REPORT) fs.appendFileSync(REPORT, rows.join('\n') + '\n');
      });
    }

    test('tmp.js is served as a static file and never executed', async () => {
      const src = 'export default () => "# executed-marker";\n';
      assert.equal((await as(root, '/do/write/stat.js', enc(src))).status, 30);
      const r = await G('/stat.js');
      assert.equal(r.status, 20, r.header);
      assert.match(r.header, /text\/javascript|application\/javascript/);
      assert.equal(r.body.toString(), src);
      // An empty file made by mkfile is served too (empty body).
      assert.equal((await as(root, '/do/mkfile/', enc('empty.js'))).status, 30);
      const e = await G('/empty.js');
      assert.equal(e.status, 20, e.header);
      assert.equal(e.body.length, 0);
      // Titan with size 0.
      assert.equal((await T('/zero.js', '', cert(root))).status, 30);
      assert.equal((await G('/zero.js')).status, 20);
      // The panel views, edits, renames and deletes it like any file.
      assert.equal((await as(editor, '/do/append/stat.js', enc('// more'))).status, 30);
      assert.equal((await as(editor, '/files/stat.js')).status, 20);
      assert.equal((await as(editor, '/view/stat.js')).status, 20);
      assert.equal((await as(editor, '/do/mv/stat.js', enc('stat2.js'))).status, 30);
      assert.equal((await as(editor, '/do/rm/stat2.js', enc('stat2.js'))).status, 30);
    });
    test('+tmp.js is a route file: root only, the editor gets a clear 50', async () => {
      const rows: string[] = [];
      for (const [who, c] of [['root', root], ['editor', editor]] as const) {
        const mk = await as(c, '/do/mkfile/', enc('+tmp.js'));
        const wr = await as(c, '/do/write/%2Btmp.js', enc('+tmp.js\nexport default () => "x";'));
        const ti = await T('/+tmp.js', 'x', cert(c));
        const tv = await T('/admin/view/+tmp.js', 'x', cert(c));
        if (who === 'editor') {
          for (const r of [mk, wr]) {
            assert.equal(r.status, 50, r.header);
            assert.match(r.header, /root administrator/);
            assert.match(r.header, /tmp\.js is a normal file/);
          }
          assert.equal(ti.status, 50);
          assert.equal(tv.status, 50);
        } else {
          assert.equal(mk.status, 30, mk.header);
          assert.match(mk.header, /\/files\//);
          for (const r of [wr, ti, tv]) assert.equal(r.status, 30, r.header);
          assert.ok(exists('+tmp.js'));
        }
        rows.push(`${mode} ${who} +tmp.js mkfile: ${mk.header.trim()}`, `${mode} ${who} +tmp.js write: ${wr.header.trim()}`, `${mode} ${who} +tmp.js titan: ${ti.header.trim()}`, `${mode} ${who} +tmp.js titan-view: ${tv.header.trim()}`);
      }
      if (REPORT) fs.appendFileSync(REPORT, rows.join('\n') + '\n');
    });
  });
}
