import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { titan, gemini, type ConnectOptions } from '../scripts/titan-client.ts';

export const MONGO = process.env.TEST_MONGO_URL;
export const ROOT = path.resolve(import.meta.dirname, '..');
if (!MONGO) {
  console.error('\n!!! TEST_MONGO_URL is not set: ALL integration tests are being SKIPPED (start MongoDB and set TEST_MONGO_URL) !!!\n');
}
export const skip = MONGO ? false : 'TEST_MONGO_URL not set (the server needs MongoDB); skipping integration tests';

export function haveOpenssl(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

export function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

export function makeCert(dir: string, name: string): { cert: string; key: string; fp: string } {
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

export interface Server {
  port: number;
  pub: string;
  root: string;
  proc: ChildProcess;
  output: () => string;
  stop: () => Promise<void>;
}

export async function startServer(env: Record<string, string>, tmpRoot: string, label: string, serverCert: { cert: string; key: string }): Promise<Server> {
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
      ...(process.env.TZ ? { TZ: process.env.TZ } : {}),
      PORT: String(port),
      PUBLIC_DIR: pub,
      MONGO_URL: MONGO!,
      MONGO_DB: `gms_test_${crypto.randomBytes(4).toString('hex')}`,
      TLS_KEY: serverCert.key,
      TLS_CERT: serverCert.cert,
      DOMAINS: 'localhost',
      LANGUAGE: 'en',
      LOG_FILE: 'off',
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
    proc.once('exit', () => {
      clearTimeout(t);
      clearInterval(iv);
      reject(new Error(`server exited early:\n${out}`));
    });
  });
  return {
    port, pub, root, proc, output: () => out,
    stop: () => new Promise((resolve) => {
      proc.once('exit', () => resolve());
      proc.kill('SIGTERM');
    }),
  };
}

/**
 * Client wrappers for a test mode. In proxy mode each connection gets a PROXY header
 * (alternating v1/v2) with a distinct fake source so per-address limits do not bleed over.
 * `getSrv` is read lazily because servers start in `before`.
 */
export function makeClient(mode: 'normal' | 'proxy', getSrv: () => Server) {
  let n = 0;
  const conn = (server: Server, extra: Partial<ConnectOptions> = {}): ConnectOptions => ({
    host: 'localhost',
    port: server.port,
    proxy: mode === 'proxy' ? (n++ % 2 === 0 ? 'v1' : 'v2') : undefined,
    proxySrc: mode === 'proxy' ? `198.51.100.${(n % 200) + 1}` : undefined,
    ...extra,
  });
  const T = (p: string, data: string | Buffer, extra: Record<string, unknown> = {}) =>
    titan({ ...conn(getSrv()), path: p, data: Buffer.from(data), ...extra } as never);
  const G = (p: string, extra: Partial<ConnectOptions> = {}, server: Server = getSrv()) =>
    gemini({ ...conn(server, extra), url: `gemini://localhost${p}` });
  return { conn, T, G };
}
