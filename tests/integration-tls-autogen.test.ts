import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { connect, exchange } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, ROOT, MONGO, freePort, type Server } from './helpers.ts';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const WARN = 'No TLS certificate found: generated a self-signed one';

for (const mode of ['normal', 'proxy'] as const) {
  describe(`TLS certificate autogeneration (${mode} mode)`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-autogen-'));
    const dir = path.join(tmpRoot, 'certs', 'nested'); // does not exist yet
    const live = { key: path.join(dir, 'server.key'), cert: path.join(dir, 'server.crt') };
    const env = { TLS_RELOAD_INTERVAL_MS: '100', ...(mode === 'proxy' ? { PROXY: 'true' } : {}) };
    let srv: Server;
    const { conn, G } = makeClient(mode, () => srv);
    const seen = async (): Promise<string> => {
      const s = await connect(conn(srv));
      const fp = s.getPeerCertificate().fingerprint256;
      s.destroy();
      return fp;
    };
    let fp1 = '';

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      srv = await startServer(env, tmpRoot, 'a', live);
    });
    after(async () => {
      await srv?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('starts without certificates, logs the warn once without key material', async () => {
      const out = srv.output();
      assert.equal(out.split(WARN).length, 2);
      assert.ok(out.includes(live.key) && out.includes(live.cert));
      assert.match(out, /SHA-256 ([0-9A-F]{2}:){31}[0-9A-F]{2}, expires /);
      assert.ok(!out.includes('BEGIN'));
      fp1 = await seen();
      assert.ok(out.includes(fp1), 'logged fingerprint is the served one');
      assert.equal(fs.statSync(live.key).mode & 0o777, 0o600);
      assert.match((await G('/')).header, /^20 /);
    });

    test('restart reuses the same certificate without the warn', async () => {
      await srv.stop();
      srv = await startServer(env, tmpRoot, 'b', live);
      assert.equal(await seen(), fp1);
      assert.ok(!srv.output().includes(WARN));
    });

    test('reload still works after replacing the generated pair', async () => {
      const c = makeCert(tmpRoot, 'repl');
      for (const [from, to] of [[c.key, live.key], [c.cert, live.cert]] as const) {
        const stage = path.join(dir, 'stage');
        fs.writeFileSync(stage, fs.readFileSync(from), { mode: 0o600 });
        fs.renameSync(stage, to);
      }
      const end = Date.now() + 8000;
      while (Date.now() < end && (await seen()) !== c.fp) await sleep(100);
      assert.equal(await seen(), c.fp);
      assert.match((await exchange({ ...conn(srv), timeoutMs: 5000 }, 'gemini://localhost/\r\n')).header, /^20 /);
    });
  });
}

describe('TLS autogeneration refusal', { skip }, () => {
  test('only a key present: exits early with `TLS error:` and leaves the key untouched', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-autogen-'));
    try {
      const d = path.join(tmpRoot, 'c');
      fs.mkdirSync(d);
      fs.writeFileSync(path.join(d, 'server.key'), 'keep me');
      const r = spawnSync('node', ['src/app.ts'], {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 20_000,
        env: {
          PATH: process.env.PATH ?? '',
          PORT: String(await freePort()),
          PUBLIC_DIR: tmpRoot,
          MONGO_URL: MONGO!,
          TLS_KEY: path.join(d, 'server.key'),
          TLS_CERT: path.join(d, 'server.crt'),
          DOMAINS: 'localhost',
        },
      });
      assert.equal(r.status, 1);
      assert.match(r.stderr, /TLS error: .*refusing to overwrite/);
      assert.equal(fs.readFileSync(path.join(d, 'server.key'), 'utf8'), 'keep me');
      assert.deepEqual(fs.readdirSync(d), ['server.key']);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
