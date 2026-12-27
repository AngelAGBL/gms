/**
 * Minimal Gemini/Titan test client.
 *
 *   node scripts/titan-client.ts titan --host H --port P --path /x.gmi --file F
 *        [--mime M] [--token T] [--cert C --key K] [--proxy v1|v2]
 *   node scripts/titan-client.ts gemini gemini://H/path [--port P] [--cert C --key K] [--proxy v1|v2]
 *
 * The token is read from --token or the TITAN_TOKEN environment variable and
 * is never printed. The server certificate is not verified (self-signed).
 * `--path` is used verbatim, so percent-encode special characters yourself.
 */
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';

export interface ConnectOptions {
  host: string;
  port: number;
  cert?: string | Buffer;
  key?: string | Buffer;
  /** Prepend a PROXY protocol header of this version before the TLS handshake. */
  proxy?: 'v1' | 'v2';
  /** Source address advertised in the PROXY header. */
  proxySrc?: string;
  timeoutMs?: number;
}

export interface Response {
  /** First response line without CRLF (e.g. `30 gemini://...`). */
  header: string;
  status: number;
  body: Buffer;
}

export function proxyHeader(version: 'v1' | 'v2', src: string, dstPort: number): Buffer {
  if (version === 'v1') {
    return Buffer.from(`PROXY TCP4 ${src} 127.0.0.1 54321 ${dstPort}\r\n`);
  }
  const sig = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
  const addr = Buffer.alloc(12);
  Buffer.from(src.split('.').map(Number)).copy(addr, 0);
  Buffer.from([127, 0, 0, 1]).copy(addr, 4);
  addr.writeUInt16BE(54321, 8);
  addr.writeUInt16BE(dstPort, 10);
  return Buffer.concat([sig, Buffer.from([0x21, 0x11, 0x00, 0x0c]), addr]);
}

/** Opens a TLS connection (optionally behind a PROXY header). */
export function connect(opts: ConnectOptions): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const tlsOpts: tls.ConnectionOptions = {
      rejectUnauthorized: false,
      servername: opts.host,
      cert: opts.cert,
      key: opts.key,
    };
    if (opts.proxy) {
      const raw = net.connect(opts.port, opts.host, () => {
        raw.write(proxyHeader(opts.proxy!, opts.proxySrc ?? '203.0.113.7', opts.port));
        const s = tls.connect({ ...tlsOpts, socket: raw });
        s.once('secureConnect', () => resolve(s));
        s.once('error', reject);
      });
      raw.once('error', reject);
    } else {
      const s = tls.connect({ ...tlsOpts, host: opts.host, port: opts.port });
      s.once('secureConnect', () => resolve(s));
      s.once('error', reject);
    }
  });
}

/**
 * Sends `payload` and collects the response until the server closes the
 * connection or `timeoutMs` passes. `after` runs once the payload is written.
 */
export async function exchange(
  opts: ConnectOptions,
  payload: Buffer | string,
  after?: (socket: tls.TLSSocket) => void
): Promise<Response> {
  const socket = await connect(opts);
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      const all = Buffer.concat(chunks);
      const i = all.indexOf('\r\n');
      const header = (i === -1 ? all : all.subarray(0, i)).toString('utf-8');
      resolve({
        header,
        status: Number(header.slice(0, 2)) || 0,
        body: i === -1 ? Buffer.alloc(0) : all.subarray(i + 2),
      });
    };
    const timer = setTimeout(finish, opts.timeoutMs ?? 10_000);
    socket.on('data', (c) => chunks.push(c));
    socket.on('end', finish);
    socket.on('close', finish);
    socket.on('error', finish);
    socket.write(payload, () => after?.(socket));
  });
}

export interface TitanOptions extends ConnectOptions {
  path: string;
  data: Buffer;
  mime?: string;
  token?: string;
  /** Override the declared size (for negative tests). */
  declaredSize?: number;
}

export function titanLine(o: TitanOptions): string {
  const size = o.declaredSize ?? o.data.length;
  // Encode characters that would break the line (`;`, `?`, spaces, UTF-8...); existing %XX escapes are kept.
  const encPath = o.path.replace(/[^A-Za-z0-9._~%\/-]/g, (c) => encodeURIComponent(c));
  let line = `titan://${o.host}:${o.port}${encPath}`;
  if (o.mime) line += `;mime=${o.mime}`;
  line += `;size=${size}`;
  if (o.token) line += `;token=${encodeURIComponent(o.token)}`;
  return line + '\r\n';
}

export function titan(o: TitanOptions): Promise<Response> {
  return exchange(o, Buffer.concat([Buffer.from(titanLine(o)), o.data]));
}

export function gemini(o: ConnectOptions & { url: string }): Promise<Response> {
  return exchange(o, `${o.url}\r\n`);
}

function parseArgs(argv: string[]): { cmd: string; positional: string[]; flags: Record<string, string> } {
  const [cmd = '', ...rest] = argv;
  const flags: Record<string, string> = {};
  const positional: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    if (rest[i].startsWith('--')) flags[rest[i].slice(2)] = rest[++i] ?? '';
    else positional.push(rest[i]);
  }
  return { cmd, positional, flags };
}

async function main() {
  const { cmd, positional, flags } = parseArgs(process.argv.slice(2));
  const conn: ConnectOptions = {
    host: flags.host ?? 'localhost',
    port: Number(flags.port ?? 1965),
    cert: flags.cert ? fs.readFileSync(flags.cert) : undefined,
    key: flags.key ? fs.readFileSync(flags.key) : undefined,
    proxy: flags.proxy === 'v1' || flags.proxy === 'v2' ? flags.proxy : undefined,
  };
  let res: Response;
  if (cmd === 'titan') {
    if (!flags.path || !flags.file) throw new Error('titan requires --path and --file');
    res = await titan({
      ...conn,
      path: flags.path,
      data: fs.readFileSync(flags.file),
      mime: flags.mime,
      token: flags.token ?? process.env.TITAN_TOKEN,
    });
  } else if (cmd === 'gemini') {
    const url = positional[0];
    if (!url) throw new Error('gemini requires a URL');
    const u = new URL(url);
    res = await gemini({ ...conn, host: flags.host ?? u.hostname, port: Number(flags.port ?? (u.port || 1965)), url });
  } else {
    console.error('usage: titan-client.ts titan|gemini ... (see file header)');
    process.exit(2);
  }
  console.log(res.header);
  if (res.body.length > 0) process.stdout.write(res.body);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error(String(e instanceof Error ? e.message : e));
    process.exit(1);
  });
}
