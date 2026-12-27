import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { titan, gemini, exchange, type ConnectOptions } from '../scripts/titan-client.ts';

const MONGO = process.env.TEST_MONGO_URL;
const ROOT = path.resolve(import.meta.dirname, '..');
const skip = MONGO ? false : 'TEST_MONGO_URL not set (the server needs MongoDB); skipping integration tests';

function haveOpenssl(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

function makeCert(dir: string, name: string): { cert: string; key: string; fp: string } {
  const key = path.join(dir, `${name}.key`);
  const cert = path.join(dir, `${name}.crt`);
  execFileSync(
    'openssl',
    ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-subj', `/CN=${name}`, '-days', '2'],
    { stdio: 'ignore' }
  );
  const x = new crypto.X509Certificate(fs.readFileSync(cert));
  return { cert, key, fp: x.fingerprint256 };
}

interface Server {
  port: number;
  pub: string;
  root: string;
  proc: ChildProcess;
  output: () => string;
  stop: () => Promise<void>;
}

async function startServer(env: Record<string, string>, tmpRoot: string, label: string, serverCert: { cert: string; key: string }): Promise<Server> {
  const root = path.join(tmpRoot, label);
  const pub = path.join(root, 'public');
  fs.mkdirSync(pub, { recursive: true });
  fs.writeFileSync(path.join(pub, 'index.gmi'), '# Hello\n');
  const port = await freePort();
  let out = '';
  const proc = spawn('node', ['src/app.ts'], {
    cwd: ROOT,
    env: {
      PATH: process.env.PATH ?? '',
      PORT: String(port),
      PUBLIC_DIR: pub,
      MONGO_URL: MONGO!,
      MONGO_DB: `gemfw_test_${crypto.randomBytes(4).toString('hex')}`,
      TLS_KEY: serverCert.key,
      TLS_CERT: serverCert.cert,
      DOMAINS: 'localhost',
      LANGUAGE: 'en',
      ...env,
    },
  });
  proc.stdout!.on('data', (d) => (out += d));
  proc.stderr!.on('data', (d) => (out += d));
  await new Promise<void>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`server did not start:\n${out}`)), 20_000);
    const iv = setInterval(() => {
      if (out.includes('Gemini server started')) {
        clearTimeout(t);
        clearInterval(iv);
        resolve();
      }
    }, 50);
    proc.once('exit', () => reject(new Error(`server exited early:\n${out}`)));
  });
  return {
    port, pub, root, proc, output: () => out,
    stop: () => new Promise((resolve) => {
      proc.once('exit', () => resolve());
      proc.kill('SIGTERM');
    }),
  };
}


for (const mode of ['normal', 'proxy'] as const) {
  describe(`integration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gemfw-it-'));
    const TOKEN = crypto.randomBytes(24).toString('hex');
    let srv: Server;
    let off: Server; // no credentials configured
    let tokenOnly: Server; // ADMIN_TOKEN only, no fingerprints
    let adminCert: { cert: string; key: string; fp: string };
    let otherCert: { cert: string; key: string; fp: string };
    let thirdCert: { cert: string; key: string; fp: string };
    let serverCert: { cert: string; key: string };
    let outside: string;

    // In proxy mode the client prepends a PROXY header (alternating v1/v2).
    let n = 0;
    const conn = (server: Server, extra: Partial<ConnectOptions> = {}): ConnectOptions => ({
      host: 'localhost',
      port: server.port,
      proxy: mode === 'proxy' ? (n++ % 2 === 0 ? 'v1' : 'v2') : undefined,
      // Distinct fake source per call so the per-address rate limiter does not bleed over.
      proxySrc: mode === 'proxy' ? `198.51.100.${(n % 200) + 1}` : undefined,
      ...extra,
    });
    const T = (p: string, data: string | Buffer, extra: Record<string, unknown> = {}) =>
      titan({ ...conn(srv), path: p, data: Buffer.from(data), ...extra } as never);
    const G = (p: string, extra: Partial<ConnectOptions> = {}, server = srv) =>
      gemini({ ...conn(server, extra), url: `gemini://localhost${p}` });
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
    // Authorized certificate: no login, no id in any URL.
    const A = (p: string, input = '') => G(`/admin${p}${input ? '?' + input : ''}`, cert(adminCert));

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      serverCert = makeCert(tmpRoot, 'server');
      adminCert = makeCert(tmpRoot, 'admin');
      otherCert = makeCert(tmpRoot, 'other');
      thirdCert = makeCert(tmpRoot, 'third');
      const common: Record<string, string> = mode === 'proxy' ? { PROXY: 'true' } : {};
      srv = await startServer(
        { ...common, ADMIN_TOKEN: TOKEN, ADMIN_CERT_FINGERPRINTS: adminCert.fp, TITAN_MAX_SIZE: '1024', TITAN_TIMEOUT_MS: '1500' },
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
      for (const [p, extra] of [['/admin', {}], ['/admin/raw/x', cert(adminCert)], ['/admin', cert(otherCert)]] as const) {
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
      for (const p of ['/admin', `/admin?${TOKEN}`, '/admin/files/', '/admin/raw/', '/admin/view/index.gmi', '/admin/do/write/x.gmi?a'])
        assert.equal((await G(p)).header, '60 Client certificate required', p);
    });

    test('admin with an unauthorized certificate answers 61 and there is no token login', async () => {
      for (const own of [cert(otherCert), cert(thirdCert)]) {
        for (const p of ['/admin', '/admin/', `/admin?${TOKEN}`, '/admin/files/', '/admin/raw/', '/admin/view/index.gmi', '/admin/do/write/new.gmi?x', '/admin/logout', '/admin/s/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/'])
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
      for (const p of ['/', '/files/', '/raw/', '/raw/index.gmi', '/view/index.gmi']) {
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
      assert.equal((await A('/do/mkdir/', 'docs')).header, `30 /admin/files/docs?done-mkdir`);
      assert.equal((await A('/do/mkfile/docs', 'note.gmi')).header, `30 /admin/raw/docs/note.gmi?done-mkfile`);
      assert.equal((await A('/do/write/docs/note.gmi', 'hello%5Cnworld')).status, 30);
      assert.equal(read('docs/note.gmi').toString(), 'hello\nworld');
      assert.equal((await A('/do/append/docs/note.gmi', 'more')).status, 30);
      assert.equal(read('docs/note.gmi').toString(), 'hello\nworld\nmore\n');

      const view = await A('/raw/docs/note.gmi');
      assert.equal(view.status, 20);
      assert.match(view.body.toString(), /```\nhello\nworld\nmore\n\n```/);
      const list = await A('/files/docs');
      assert.match(list.body.toString(), /raw\/docs\/note\.gmi 📄 note\.gmi \(\d+ B\)/);
      assert.match(list.body.toString(), /view\/docs\/note\.gmi 👁 (View raw|Ver sin procesar): note\.gmi/);
      assert.match((await A('/raw/docs/note.gmi?done-write')).body.toString(), /✔ /);
      assert.ok(!(await A('/raw/docs/note.gmi')).body.toString().includes('✔'));
      const rawRoot = (await A('/raw/')).body.toString();
      assert.match(rawRoot, /📁 docs\//);
      assert.equal((await A('/raw/docs')).header, `30 /admin/files/docs/`);

      const dl = await A('/dl/docs/note.gmi');
      assert.equal(dl.header, '20 text/gemini; charset=utf-8');
      assert.equal(dl.body.toString(), 'hello\nworld\nmore\n');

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

    test('admin has no titan:// links and view raw serves plain text', async () => {
      for (const p of ['/', '/files/', '/raw/', '/raw/index.gmi', '/raw/missing.gmi']) {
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
      const view = (await A('/raw/evil.gmi')).body.toString();
      assert.match(view, /\n ```\n=> gemini:\/\/evil\/ pwn\n ```\n/);
      // The URL parser already collapses `%2e%2e` segments, so this never reaches /raw.
      assert.ok([51, 59].includes((await A('/raw/%2e%2e/x')).status));
      assert.equal((await A('/raw/a%2f..%2fb')).status, 59);
      assert.equal((await A('/do/write/+route.gmi', 'x')).status, 50);
      assert.equal((await A('/do/write/link/x.gmi', 'x')).status, 50);
      assert.equal((await A('/raw/+route.gmi')).status, 50);
      assert.equal(read('+route.gmi').toString(), 'secret');
      assert.deepEqual(fs.readdirSync(outside), []);
      assert.equal((await A('/raw/missing.gmi')).status, 20);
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
