import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { titan, gemini, exchange } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';

for (const mode of ['normal', 'proxy'] as const) {
  describe(`integration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-it-'));
    const TOKEN = crypto.randomBytes(24).toString('hex');
    let srv: Server;
    let off: Server; // no credentials configured
    let tokenOnly: Server; // ADMIN_TOKEN only, no fingerprints
    let adminCert: { cert: string; key: string; fp: string };
    let otherCert: { cert: string; key: string; fp: string };
    let thirdCert: { cert: string; key: string; fp: string };
    let serverCert: { cert: string; key: string };
    let outside: string;

    const { conn, T, G } = makeClient(mode, () => srv);
    const cert = (c: { cert: string; key: string }) => ({ cert: fs.readFileSync(c.cert), key: fs.readFileSync(c.key) });
    const read = (p: string) => fs.readFileSync(path.join(srv.pub, p));
    const tmpLeft = () => {
      const found: string[] = [];
      const walk = (d: string) => {
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
          if (e.name.startsWith('.tmp-titan-')) found.push(e.name);
          if (e.isDirectory()) walk(path.join(d, e.name));
        }
      };
      walk(srv.pub);
      return found;
    };
    // Authorized certificate: no login, no session id in any URL.
    const A = (p: string, input = '') => G(`/admin${p}${input ? '?' + input : ''}`, cert(adminCert));

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      serverCert = makeCert(tmpRoot, 'server');
      adminCert = makeCert(tmpRoot, 'admin');
      otherCert = makeCert(tmpRoot, 'other');
      thirdCert = makeCert(tmpRoot, 'third');
      const common: Record<string, string> = mode === 'proxy' ? { PROXY: 'true' } : {};
      srv = await startServer(
        // ADMIN_CODE_EDIT=false: these tests pin the content confinement (reserved names refused even for root); root code editing is in integration-code.test.ts.
        { ...common, ADMIN_TOKEN: TOKEN, ADMIN_CERT_FINGERPRINTS: adminCert.fp, TITAN_MAX_SIZE: '1024', TITAN_TIMEOUT_MS: '1500', ADMIN_CODE_EDIT: 'false' },
        tmpRoot, 'main', serverCert
      );
      off = await startServer({ ...common }, tmpRoot, 'off', serverCert);
      tokenOnly = await startServer({ ...common, ADMIN_TOKEN: TOKEN }, tmpRoot, 'tokenonly', serverCert);
      outside = path.join(srv.root, 'outside');
      fs.mkdirSync(outside);
      fs.symlinkSync(outside, path.join(srv.pub, 'link'));
      fs.mkdirSync(path.join(srv.pub, 'adir'));
      fs.writeFileSync(path.join(srv.pub, '+route.gmi'), 'secret');
    });

    after(async () => {
      await srv?.stop();
      await off?.stop();
      await tokenOnly?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('plain gemini request still works', async () => {
      const r = await G('/index.gmi');
      assert.equal(r.status, 20);
      assert.match(r.body.toString(), /# Hello/);
    });

    test('titan upload with token, binary body, no tmp left', async () => {
      const data = crypto.randomBytes(900);
      const r = await T('/up/new%20file.bin', data, { token: TOKEN, mime: 'application/octet-stream' });
      assert.equal(r.header, `30 gemini://localhost:${srv.port}/up/new%20file.bin`);
      assert.deepEqual(read('up/new file.bin'), data);
      assert.deepEqual(tmpLeft(), []);
    });

    test('titan edit existing file and empty body', async () => {
      await T('/edit.gmi', 'one', { token: TOKEN });
      const r = await T('/edit.gmi', 'two!', { token: TOKEN });
      assert.equal(r.status, 30);
      assert.equal(read('edit.gmi').toString(), 'two!');
      assert.equal((await T('/empty.txt', '', { token: TOKEN })).status, 30);
      assert.equal(read('empty.txt').length, 0);
    });

    test('titan with authorized certificate', async () => {
      const r = await T('/bycert.gmi', 'cert', cert(adminCert));
      assert.equal(r.status, 30);
      assert.equal(read('bycert.gmi').toString(), 'cert');
    });

    test('titan auth failures', async () => {
      assert.equal((await T('/x1.gmi', 'a', { token: 'wrong-token-value' })).status, 61);
      assert.equal((await T('/x2.gmi', 'a')).status, 60);
      assert.equal((await T('/x3.gmi', 'a', cert(otherCert))).status, 61);
      for (const f of ['x1.gmi', 'x2.gmi', 'x3.gmi']) assert.equal(fs.existsSync(path.join(srv.pub, f)), false);
    });

    test('titan size limits and body mismatch', async () => {
      const big = await T('/big.bin', Buffer.alloc(2000), { token: TOKEN });
      assert.equal(big.status, 59);
      assert.equal(fs.existsSync(path.join(srv.pub, 'big.bin')), false);

      const longer = await T('/longer.txt', '0123456789', { token: TOKEN, declaredSize: 5 });
      assert.equal(longer.status, 59);
      assert.equal(fs.existsSync(path.join(srv.pub, 'longer.txt')), false);

      // Declared 100 bytes, sends 10, keeps the connection open: total deadline => 40.
      const short = await T('/short.txt', '0123456789', { token: TOKEN, declaredSize: 100 });
      assert.equal(short.status, 40);
      assert.equal(fs.existsSync(path.join(srv.pub, 'short.txt')), false);
      assert.deepEqual(tmpLeft(), []);
    });

    test('titan per-address concurrency cap answers 44 while slots are held', async () => {
      const same = { ...conn(srv), proxySrc: '198.51.100.250' };
      const stalled = (name: string) =>
        titan({ ...same, path: `/${name}.txt`, data: Buffer.from('x'), declaredSize: 100, token: TOKEN });
      const held = [stalled('c1'), stalled('c2')];
      await new Promise((r) => setTimeout(r, 400));
      const third = await stalled('c3');
      assert.equal(third.status, 44);
      assert.deepEqual((await Promise.all(held)).map((r) => r.status), [40, 40]);
      assert.deepEqual(tmpLeft(), []);
    });
    test('titan malformed requests', async () => {
      assert.equal((await exchange(conn(srv), `titan://localhost:${srv.port}/m.txt;size=zz;token=${TOKEN}\r\n`)).status, 59);
    });

    test('titan traversal, symlink, reserved and directory targets are blocked', async () => {
      for (const p of ['/../escape.txt', '/%2e%2e/escape.txt', '/a/%2e%2e/%2e%2e/escape.txt', '/a%2f..%2fescape.txt', '/a%5c..%5cescape.txt']) {
        const r = await T(p, 'pwn', { token: TOKEN });
        assert.ok([50, 59].includes(r.status), `${p} -> ${r.header}`);
      }
      assert.equal((await T('/link/pwn.txt', 'pwn', { token: TOKEN })).status, 50);
      assert.equal((await T('/+route.gmi', 'pwn', { token: TOKEN })).status, 50);
      assert.equal((await T('/d/+x/y.txt', 'pwn', { token: TOKEN })).status, 50);
      assert.equal((await T('/.styles.ts', 'pwn', { token: TOKEN })).status, 50);
      assert.equal((await T('/adir', 'pwn', { token: TOKEN })).status, 50);
      assert.deepEqual(fs.readdirSync(outside), []);
      assert.equal(fs.existsSync(path.join(srv.root, 'escape.txt')), false);
      assert.equal(read('+route.gmi').toString(), 'secret');
    });

    test('titan disabled without credentials; /admin disabled (50) with a clear message', async () => {
      const r = await titan({ ...conn(off), path: '/x.gmi', data: Buffer.from('a'), token: TOKEN });
      assert.equal(r.status, 50);
      for (const [p, extra] of [['/admin', {}], ['/admin/view/x', cert(adminCert)], ['/admin', cert(otherCert)]] as const) {
        const a = await G(p, extra, off);
        assert.equal(a.status, 50, p);
        assert.match(a.header, /ADMIN_CERT_FINGERPRINTS/);
      }
      assert.equal(fs.existsSync(path.join(off.pub, 'x.gmi')), false);
    });

    test('ADMIN_TOKEN alone keeps Titan working but leaves /admin disabled', async () => {
      const up = await titan({ ...conn(tokenOnly), path: '/viatoken.gmi', data: Buffer.from('tok'), token: TOKEN });
      assert.equal(up.status, 30);
      assert.equal(fs.readFileSync(path.join(tokenOnly.pub, 'viatoken.gmi'), 'utf-8'), 'tok');
      for (const [p, extra] of [['/admin', {}], [`/admin?${TOKEN}`, cert(otherCert)], ['/admin/files/', cert(adminCert)]] as const) {
        const a = await G(p, extra, tokenOnly);
        assert.equal(a.status, 50, p);
        assert.match(a.header, /ADMIN_CERT_FINGERPRINTS/);
      }
    });

    test('admin without a client certificate answers 60', async () => {
      for (const p of ['/admin', `/admin?${TOKEN}`, '/admin/files/', '/admin/view/index.gmi', '/admin/do/write/x.gmi?a'])
        assert.equal((await G(p)).header, '60 Client certificate required', p);
    });

    test('admin with an unauthorized certificate answers 61 and there is no token login', async () => {
      for (const own of [cert(otherCert), cert(thirdCert)]) {
        for (const p of ['/admin', '/admin/', `/admin?${TOKEN}`, '/admin/files/', '/admin/view/index.gmi', '/admin/do/write/new.gmi?x', '/admin/logout', '/admin/s/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/'])
          assert.equal((await G(p, own)).header, '61 Certificate not authorised', p);
      }
      assert.equal(fs.existsSync(path.join(srv.pub, 'new.gmi')), false);
    });

    test('admin with an authorized certificate needs no login and no id in URLs', async () => {
      const r = await A('');
      assert.equal(r.status, 20);
      const body = r.body.toString();
      assert.match(body, /=> \/admin\/files\//);
      assert.doesNotMatch(body, /\/admin\/s\/|logout|(^|\n)=> \/admin\/[A-Za-z0-9_-]{20,}/);
      for (const p of ['/', '/files/', '/files/index.gmi', '/view/index.gmi']) {
        const page = await A(p);
        assert.equal(page.status, 20, p);
        assert.doesNotMatch(page.body.toString(), /\/admin\/s\/|logout/, p);
      }
      assert.equal((await A('/view/index.gmi')).body.toString(), '# Hello\n');
      // The old /admin/s/<id>/ scheme and logout are plain unknown routes now.
      assert.equal((await A('/logout')).status, 51);
      assert.equal((await A('/s/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/')).status, 51);
    });

    test('admin file management flow', async () => {
      assert.equal((await A('/do/mkdir/')).header.startsWith('10 '), true);
      assert.equal((await A('/do/mkdir/', 'docs')).header, `30 /admin/files/docs/?done-mkdir`);
      assert.equal((await A('/do/mkfile/docs', 'note.gmi')).header, `30 /admin/files/docs/note.gmi?done-mkfile`);
      assert.equal((await A('/do/write/docs/note.gmi', 'hello%5Cnworld')).status, 30);
      assert.equal(read('docs/note.gmi').toString(), 'hello\nworld');
      assert.equal((await A('/do/append/docs/note.gmi', 'more')).status, 30);
      assert.equal(read('docs/note.gmi').toString(), 'hello\nworld\nmore\n');

      const view = await A('/files/docs/note.gmi');
      assert.equal(view.status, 20);
      assert.match(view.body.toString(), /```\nhello\nworld\nmore\n\n```/);
      const list = await A('/files/docs');
      assert.match(list.body.toString(), /files\/docs\/note\.gmi 📄 note\.gmi \(\d+ B\)/);
      assert.ok(!list.body.toString().includes('/admin/view/'), 'listings carry no view raw links');
      assert.match(view.body.toString(), /\/admin\/view\/docs\/note\.gmi 👁 (View raw|Ver sin procesar)/);
      assert.match((await A('/files/docs/note.gmi?done-write')).body.toString(), /✔ /);
      assert.ok(!(await A('/files/docs/note.gmi')).body.toString().includes('✔'));
      const root = (await A('/files/')).body.toString();
      assert.match(root, /📁 docs\//);

      const raw = await A('/view/docs/note.gmi');
      assert.equal(raw.header, '20 text/plain; charset=utf-8');
      assert.equal(raw.body.toString(), 'hello\nworld\nmore\n');

      assert.equal((await A('/do/mv/docs/note.gmi', 'docs/renamed.gmi')).status, 30);
      assert.equal(fs.existsSync(path.join(srv.pub, 'docs/note.gmi')), false);
      assert.equal((await A('/do/mv/docs/renamed.gmi', 'index.gmi')).status, 59); // no overwrite

      assert.equal((await A('/do/rm/docs/renamed.gmi')).header.startsWith('10 '), true);
      assert.equal((await A('/do/rm/docs/renamed.gmi', 'wrong')).status, 59);
      assert.equal(fs.existsSync(path.join(srv.pub, 'docs/renamed.gmi')), true);
      assert.equal((await A('/do/rm/docs/renamed.gmi', 'renamed.gmi')).status, 30);
      assert.equal(fs.existsSync(path.join(srv.pub, 'docs/renamed.gmi')), false);
      assert.equal((await A('/do/rm/docs', 'docs')).status, 30);
    });

    test('admin has no titan:// links and view serves plain text', async () => {
      for (const p of ['/', '/files/', '/files/index.gmi', '/files/missing.gmi']) {
        assert.ok(!(await A(p)).body.toString().includes('=> titan://'), p);
      }
      await T('/ctl.gmi', '```\n# x\u001b[31m\n=> gemini://e/ p', { token: TOKEN });
      const v = await A('/view/ctl.gmi');
      assert.equal(v.header, '20 text/plain; charset=utf-8');
      assert.equal(v.body.toString(), '```\n# x[31m\n=> gemini://e/ p');
      assert.equal((await A('/view/+route.gmi')).status, 50);
      assert.equal((await A('/view/')).status, 59);
    });
    test('admin raw view neutralizes gemtext fences and rejects bad paths', async () => {
      await T('/evil.gmi', '```\n=> gemini://evil/ pwn\n```', { token: TOKEN });
      const view = (await A('/files/evil.gmi')).body.toString();
      assert.match(view, /\n ```\n=> gemini:\/\/evil\/ pwn\n ```\n/);
      // The URL parser already collapses `%2e%2e` segments, so this never reaches /files.
      assert.ok([51, 59].includes((await A('/files/%2e%2e/x')).status));
      assert.equal((await A('/files/a%2f..%2fb')).status, 59);
      assert.equal((await A('/do/write/+route.gmi', 'x')).status, 50);
      assert.equal((await A('/do/write/link/x.gmi', 'x')).status, 50);
      assert.equal((await A('/files/+route.gmi')).status, 50);
      assert.equal(read('+route.gmi').toString(), 'secret');
      assert.deepEqual(fs.readdirSync(outside), []);
      assert.equal((await A('/files/missing.gmi')).status, 20);
    });

    test('/admin/raw and /admin/dl are gone (51) and nothing links to them', async () => {
      for (const p of ['/raw/x', '/raw/', '/raw', '/dl/index.gmi', '/dl/']) assert.equal((await A(p)).status, 51, p);
      await A('/do/mkdir/', 'lk');
      await A('/do/mkfile/lk', 'f.gmi');
      for (const p of ['/', '/files/', '/files/lk/', '/files/lk/f.gmi', '/files/index.gmi', '/files/missing.gmi', '/status', '/help', '/log', '/comments']) {
        const b = (await A(p)).body.toString();
        assert.doesNotMatch(b, /\/admin\/(raw|dl)\b/, p);
      }
    });

    test('file detail shows size, modified, type and the actions; directories show metadata', async () => {
      const d = (await A('/files/index.gmi')).body.toString();
      assert.match(d, /Size: 8 B \(8 bytes\)/);
      assert.match(d, /Modified: \d{4}-\d\d-\d\dT/);
      assert.match(d, /Type: text\/gemini/);
      for (const a of ['do/write/index.gmi', 'do/append/index.gmi', 'do/mv/index.gmi', 'do/rm/index.gmi', 'view/index.gmi']) {
        assert.ok(d.includes(`=> /admin/${a} `), a);
      }
      assert.ok(d.includes('=> /index.gmi '));
      const dir = (await A('/files/')).body.toString();
      assert.match(dir, /Modified: \d{4}-/);
      assert.match(dir, /\d+ directories, \d+ files/);
      assert.equal((await A('/files/missing-thing.gmi')).status, 20);
    });

    test('view streams binary files byte-exact and never as text/*', async () => {
      const bin = Buffer.concat([Buffer.from([0, 255, 27, 91, 49, 109]), crypto.randomBytes(300)]);
      fs.writeFileSync(path.join(srv.pub, 'pic.png'), bin);
      fs.writeFileSync(path.join(srv.pub, 'bad.gmi'), Buffer.from([0x23, 0x20, 0xff, 0x1b, 0x5b, 0x31, 0x6d]));
      fs.writeFileSync(path.join(srv.pub, 'big.txt'), Buffer.alloc(1024 * 1024 + 10, 0x61));
      const png = await A('/view/pic.png');
      assert.equal(png.header, '20 image/png');
      assert.deepEqual(png.body, bin);
      const bad = await A('/view/bad.gmi');
      assert.equal(bad.header, '20 application/octet-stream');
      assert.deepEqual(bad.body, fs.readFileSync(path.join(srv.pub, 'bad.gmi')));
      const big = await A('/view/big.txt');
      assert.equal(big.header, '20 application/octet-stream');
      assert.equal(big.body.length, 1024 * 1024 + 10);
      assert.equal((await A('/view/adir')).status, 59);
    });

    test('titan on /admin/view/<path> edits public/<path> with a certificate only', async () => {
      fs.writeFileSync(path.join(srv.pub, 'tv.gmi'), 'old');
      const r = await T('/admin/view/tv.gmi', 'new body', { ...cert(adminCert), mime: 'text/plain' });
      assert.equal(r.header, `30 gemini://localhost:${srv.port}/admin/view/tv.gmi`);
      assert.equal(read('tv.gmi').toString(), 'new body');
      assert.equal((await T('/admin/view/tv.gmi', '# g', { ...cert(adminCert), mime: 'text/gemini' })).status, 30);
      assert.equal(read('tv.gmi').toString(), '# g');
      const bytes = Buffer.from([0xff, 0x00, 0x1b, 0x0d, 0x0a]);
      assert.equal((await T('/admin/view/tv.bin', bytes, cert(adminCert))).status, 30);
      assert.deepEqual(read('tv.bin'), bytes);
      // New file in new directories, at the exact path.
      assert.equal((await T('/admin/view/n1/n2/new%20f.gmi', 'x', cert(adminCert))).status, 30);
      assert.equal(read('n1/n2/new f.gmi').toString(), 'x');
      // A target below admin/ would never be served: refused (see integration-listing tests).
      assert.equal((await T('/admin/view/admin/inner.gmi', 'in', cert(adminCert))).status, 50);
      assert.equal(fs.existsSync(path.join(srv.pub, 'admin')), false);
      assert.deepEqual(tmpLeft(), []);
      assert.match((await A('/log')).body.toString(), /titan-view-write tv\.gmi/);
    });

    test('titan on the view without a valid certificate changes nothing', async () => {
      fs.writeFileSync(path.join(srv.pub, 'guard.gmi'), 'keep');
      assert.equal((await T('/admin/view/guard.gmi', 'x')).status, 60);
      assert.equal((await T('/admin/view/guard.gmi', 'x', cert(otherCert))).status, 61);
      assert.equal((await T('/admin/view/guard.gmi', 'x', { token: TOKEN })).status, 60);
      assert.equal((await T('/admin/view/guard.gmi', 'x', { token: TOKEN, ...cert(otherCert) })).status, 61);
      assert.equal(read('guard.gmi').toString(), 'keep');
      // The token never counts for the view, so wrong tokens are not rate limited either.
      for (let i = 0; i < 8; i++) assert.equal((await T('/admin/view/guard.gmi', 'x', { token: `bad-token-${i}-abcdefgh` })).status, 60);
      // The panel is off: no Titan on the view, even with the token.
      assert.equal((await titan({ ...conn(tokenOnly), path: '/admin/view/z.gmi', data: Buffer.from('a'), token: TOKEN })).status, 50);
      assert.equal(fs.existsSync(path.join(tokenOnly.pub, 'z.gmi')), false);
    });

    test('titan under /admin outside the view is denied and nothing leaves public/', async () => {
      for (const p of ['/admin/files/x', '/admin/x', '/admin', '/ADMIN/view/x', '/Admin/view/x', '/admin/view', '/admin/raw/x', '/admin/do/write/x', '/admin/logs/x']) {
        for (const auth of [cert(adminCert), { token: TOKEN }]) {
          const r = await T(p, 'pwn', auth);
          assert.equal(r.status, 50, p);
        }
      }
      assert.equal(fs.existsSync(path.join(srv.pub, 'admin', 'x')), false);
      assert.equal(fs.existsSync(path.join(srv.pub, 'x')), false);
      assert.equal(fs.existsSync(path.join(srv.pub, 'ADMIN')), false);
    });

    test('titan on the view keeps path confinement, size and reserved-name rules', async () => {
      const c = cert(adminCert);
      for (const p of ['/admin/view/../escape.txt', '/admin/view/%2e%2e/escape.txt', '/admin/view/a/%2e%2e/%2e%2e/escape.txt', '/admin/view/a%2f..%2fescape.txt', '/admin/view/a%5c..%5cescape.txt']) {
        const r = await T(p, 'pwn', c);
        assert.ok([50, 59].includes(r.status), `${p} -> ${r.header}`);
      }
      assert.equal((await T('/admin/view/+route.gmi', 'pwn', c)).status, 50);
      assert.equal((await T('/admin/view/link/x', 'pwn', c)).status, 50);
      assert.equal((await T('/admin/view/adir', 'pwn', c)).status, 50);
      assert.equal((await T('/admin/view/d/+x/y.txt', 'pwn', c)).status, 50);
      assert.equal((await T('/admin/view/huge.bin', Buffer.alloc(2000), c)).status, 59);
      assert.equal(fs.existsSync(path.join(srv.pub, 'huge.bin')), false);
      assert.deepEqual(fs.readdirSync(outside), []);
      assert.equal(fs.existsSync(path.join(srv.root, 'escape.txt')), false);
      assert.equal(read('+route.gmi').toString(), 'secret');
      assert.deepEqual(tmpLeft(), []);
    });

    test('admin extra pages', async () => {
      for (const p of ['/comments', '/status', '/help', '/log']) {
        const r = await A(p);
        assert.equal(r.status, 20, p);
      }
      const status = (await A('/status')).body.toString();
      assert.match(status, new RegExp(`PROXY mode: ${mode === 'proxy' ? 'yes' : 'no'}`));
      assert.ok(!status.includes(TOKEN));
      assert.match((await A('/help')).body.toString(), /titan-client\.ts/);
      assert.match((await A('/log')).body.toString(), /titan-upload/);
      assert.equal((await A('/do/cdel/000000000000000000000000', 'yes')).status, 51);
    });

    test('rate limit after repeated bad tokens, per real client address', async () => {
      let seen44 = false;
      const proxySrc = '192.0.2.99';
      const base = mode === 'proxy' ? { proxy: 'v1' as const, proxySrc } : {};
      for (let i = 0; i < 7 && !seen44; i++) {
        const r = await titan({ ...conn(srv), ...base, path: '/rl.txt', data: Buffer.from('a'), token: `bad-token-${i}-abcdefgh` });
        if (r.status === 44) seen44 = true;
        else assert.equal(r.status, 61);
      }
      assert.ok(seen44, 'expected 44 slow down');
      // Even the right token is refused while limited.
      const r = await titan({ ...conn(srv), ...base, path: '/rl.txt', data: Buffer.from('a'), token: TOKEN });
      assert.equal(r.status, 44);
      assert.equal(fs.existsSync(path.join(srv.pub, 'rl.txt')), false);
      if (mode === 'proxy') {
        // A different real address is not affected.
        const ok = await titan({ ...conn(srv), proxy: 'v2', proxySrc: '192.0.2.100', path: '/rl2.txt', data: Buffer.from('a'), token: TOKEN });
        assert.equal(ok.status, 30);
      }
    });

    test('server logs never contain the token or certificate fingerprints', async () => {
      await gemini({ ...conn(srv), ...cert(otherCert), url: `gemini://evil.example/admin/?${TOKEN}` });
      await G(`/admin?${TOKEN}`, cert(otherCert));
      await new Promise((r) => setTimeout(r, 200));
      const out = srv.output().toLowerCase();
      assert.ok(out.includes('titan upload:'));
      assert.ok(!out.includes('admin login'));
      assert.ok(!out.includes(TOKEN), 'token leaked in logs');
      for (const c of [adminCert, otherCert, thirdCert]) {
        const hex = c.fp.replace(/:/g, '').toLowerCase();
        assert.ok(!out.includes(hex) && !out.includes(c.fp.toLowerCase()), 'fingerprint leaked in logs');
        assert.ok(!out.includes(hex.slice(0, 16)), 'fingerprint prefix leaked in logs');
      }
      assert.ok(!out.includes('bad-token-value-123'));
      if (mode === 'proxy') assert.match(out, /198\.51\.100\./);
    });
  });
}
