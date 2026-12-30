import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';
describe('public serving: static files, templates and dynamic routes', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-pub-'));
  let srv: Server;
  const { G } = makeClient('normal', () => srv);
  const w = (rel: string, data: string | Buffer) => {
    const f = path.join(srv.pub, rel);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, data);
    return f;
  };
  const get = async (p: string) => {
    const r = await G(p);
    return { status: r.status, header: r.header, body: r.body.toString() };
  };
  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    srv = await startServer({}, tmpRoot, 'main', makeCert(tmpRoot, 'server'));
    w('page.gmi', 'old');
    w('+page.gmi', 'plus wins');
    w('tpl.hbs', 'year={{year}}');
    w('tpl2.gmi', 'y2={{year}}');
    w('only.hbs', 'only {{year}}');
    fs.mkdirSync(path.join(srv.pub, 'dir'));
    w('blob.bin', Buffer.from([0x00, 0x01]));
    w('links/a.gmi', 'a');
    w('links/b.gmi', 'b');
    w('list.gmi', '{{{sortLinks "/links/a.gmi,A" "/missing.gmi,M"}}}\n{{{listGmiFiles "links"}}}\n{{{listGmiFiles "nope"}}}');
    w('links/+hidden.gmi', 'h');
    fs.symlinkSync(path.join(srv.pub, 'links', 'a.gmi'), path.join(srv.pub, 'links', 'sym.gmi'));
    w('list2.gmi', '{{{listGmiFiles "links"}}}');
    w('users/[id]/+index.ts', 'export default (ctx: any) => `id=${ctx.params.id}`;');
    w('docs/+[...rest].ts', 'export default (ctx: any) => `rest=${ctx.params.rest}`;');
    w('ctx.gmi', '{{path}}|{{query}}|{{host}}|{{#if client}}cn={{client.cn}} fp={{client.fingerprint}}{{else}}anon{{/if}}');
    w('blog/post.gmi', '{{{breadcrumbs}}}');
    w('_header.gmi', '# {{host}} header');
    w('_footer.gmi', 'footer {{year}}');
    w('inc.gmi', '{{{include "_header.gmi"}}}\nbody\n{{{include "/_footer.gmi"}}}\n{{{include "../x.gmi"}}}{{{include "+hello.js"}}}');
    w('feed/one.gmi', '# First');
    fs.utimesSync(path.join(srv.pub, 'feed', 'one.gmi'), new Date('2025-02-03T10:00:00Z'), new Date('2025-02-03T10:00:00Z'));
    w('feed/two.gmi', 'plain');
    fs.utimesSync(path.join(srv.pub, 'feed', 'two.gmi'), new Date('2026-01-01T10:00:00Z'), new Date('2026-01-01T10:00:00Z'));
    w('feed/+hidden.gmi', '# no');
    w('feedpage.gmi', '{{{feed "feed"}}}');
    w('+hello.js', 'export default () => "hello one";');
  });
  after(async () => {
    await srv?.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });
  const year = String(new Date().getFullYear());
  test('+page.gmi wins over the literal file', async () => {
    const r = await get('/page.gmi');
    assert.equal(r.status, 20);
    assert.equal(r.body, 'plus wins');
  });
  test('templates render, .hbs fallback works, directories and missing paths are 51', async () => {
    assert.equal((await get('/tpl.hbs')).body, `year=${year}`);
    assert.equal((await get('/tpl2.gmi')).body, `y2=${year}`);
    assert.equal((await get('/only')).body, `only ${year}`);
    assert.equal((await get('/dir')).status, 51);
    assert.equal((await get('/missing')).status, 51);
  });
  test('non-template files are served unrendered', async () => {
    const r = await G('/blob.bin');
    assert.equal(r.status, 20);
    assert.deepEqual([...r.body], [0x00, 0x01]);
  });
  test('link and listing helpers render', async () => {
    const r = await get('/list.gmi');
    assert.equal(r.status, 20);
    assert.match(r.body, /=> \/links\/a\.gmi A \(/);
    assert.match(r.body, new RegExp(`=> /missing\\.gmi M \\(${new Date(0).toDateString()}\\)`));
    assert.match(r.body, /=> \/links\/a\.gmi a \(/);
    assert.match(r.body, /=> \/links\/b\.gmi b \(/);
  });
  test('listings skip reserved files and symlinks', async () => {
    const r = await get('/list2.gmi');
    assert.equal(r.status, 20);
    assert.doesNotMatch(r.body, /hidden|sym/);
    assert.match(r.body, /=> \/links\/a\.gmi a \(/);
  });
  test('request context variables render, with and without a client certificate', async () => {
    const anon = await get('/ctx.gmi?a%20b');
    assert.equal(anon.status, 20);
    assert.equal(anon.body, '/ctx.gmi|a b|localhost|anon');
    const id = makeCert(tmpRoot, 'alice');
    const r = await G('/ctx.gmi', { cert: fs.readFileSync(id.cert), key: fs.readFileSync(id.key) });
    assert.equal(r.body.toString(), `/ctx.gmi||localhost|cn=alice fp=${id.fp}`);
    assert.ok(!srv.output().includes(id.fp), 'fingerprint must not appear in server output');
  });
  test('breadcrumbs render the request path', async () => {
    assert.equal((await get('/blog/post.gmi')).body, '=> / home\n=> /blog/ blog\n=> /blog/post.gmi post.gmi');
  });
  test('include renders shared fragments and refuses forbidden ones', async () => {
    const r = await get('/inc.gmi');
    assert.equal(r.status, 20);
    assert.equal(r.body, `# localhost header\nbody\nfooter ${year}\n`);
  });
  test('feed lists a directory newest first', async () => {
    const r = await get('/feedpage.gmi');
    assert.equal(r.body, '=> /feed/two.gmi 2026-01-01 two\n=> /feed/one.gmi 2025-02-03 First');
  });
  test('dynamic routes', async () => {
    assert.equal((await get('/users/42/')).body, 'id=42');
    assert.equal((await get('/docs/a/b')).body, 'rest=a/b');
    assert.equal((await get('/hello')).body, 'hello one');
  });
  test('reserved names are not served', async () => {
    assert.equal((await get('/+hello.js')).status, 51);
    assert.equal((await get('/.styles.ts')).status, 51);
  });
  test('edited route modules and templates take effect on the next request', async () => {
    const f = w('+hello.js', 'export default () => "hello two";');
    const t = new Date(Date.now() + 5000);
    fs.utimesSync(f, t, t);
    assert.equal((await get('/hello')).body, 'hello two');
    w('tpl.hbs', 'changed {{year}}');
    assert.equal((await get('/tpl.hbs')).body, `changed ${year}`);
  });
});
