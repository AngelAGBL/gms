/**
 * Large-file transfer benchmark for the static server and the two relays.
 *
 *   node scripts/bench-transfer.ts [--size-mib 200] [--throttled-size-mib 64] [--reps 5] [--warmup 1]
 *        [--scenarios direct,passthrough,proxy] [--networks loopback,throttled]
 *        [--rate-mib 25] [--latency-ms 20] [--label NAME] [--out results.json] [--md results.md]
 *        [--compare baseline.json] [--keep] [--verbose]
 *
 * Scenarios (the client always downloads gemini://localhost/dl/big.bin):
 *   direct       client -> gms serving the file from public/
 *   passthrough  client -> gms (tls_mode: passthrough route) -> second gms serving the file
 *   proxy        client -> gms (normal type: proxy route)    -> second gms serving the file
 * Networks:
 *   loopback     straight to the entry server
 *   throttled    through a built-in TCP throttle (bytes/s limit on the download direction plus a
 *                one-way delay in both directions); no root or tc needed
 *
 * Every server is a real child process (`node src/app.ts`), so CPU and memory come from
 * /proc (Linux only). Each cell does `--warmup` discarded transfers, then `--reps` measured ones; the
 * reported value is the median, with the min/max and the relative spread (IQR / median) next to it.
 * `--compare` prints the median change against an earlier JSON file. Relay scenarios count the TLS
 * bytes against max_response_bytes (hard cap 256 MiB), so --size-mib is limited to 255.
 * The test file is random data generated in a temp directory that is removed at the end.
 */
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import pino from 'pino';

const MIB = 1024 * 1024;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCENARIOS = ['direct', 'passthrough', 'proxy'] as const;
const NETWORKS = ['loopback', 'throttled'] as const;
type Scenario = (typeof SCENARIOS)[number];
type Network = (typeof NETWORKS)[number];
const URL_PATH = '/dl/big.bin';
const PASS_HOST = 'pass.local';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' }, pino.destination(2));

export interface BenchOptions {
  sizeMib: number;
  throttledSizeMib: number;
  reps: number;
  warmup: number;
  scenarios: Scenario[];
  networks: Network[];
  rateMib: number;
  latencyMs: number;
  label: string;
}

export interface ServerUsage {
  role: string;
  cpuSec: number;
  rssPeakMiB: number;
  rssDeltaMiB: number;
}

export interface RunResult {
  bytes: number;
  throughputMiBs: number;
  ttfbMs: number;
  totalMs: number;
  cpuSec: number;
  rssPeakMiB: number;
  rssDeltaMiB: number;
  clientCpuSec: number;
  servers: ServerUsage[];
}

export type Metric = 'throughputMiBs' | 'ttfbMs' | 'totalMs' | 'cpuSec' | 'rssPeakMiB' | 'rssDeltaMiB' | 'clientCpuSec';
export const METRICS: Metric[] = ['throughputMiBs', 'ttfbMs', 'totalMs', 'cpuSec', 'rssPeakMiB', 'rssDeltaMiB', 'clientCpuSec'];

export interface Stat {
  median: number;
  min: number;
  max: number;
  /** Interquartile range divided by the median: a rough noise indicator. */
  spread: number;
}

export interface CellResult {
  scenario: Scenario;
  network: Network;
  sizeMiB: number;
  runs: RunResult[];
  stats: Record<Metric, Stat>;
}

export interface BenchReport {
  meta: {
    label: string;
    date: string;
    commit: string;
    node: string;
    cpu: string;
    cores: number;
    platform: string;
    options: BenchOptions;
  };
  results: CellResult[];
}

export function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return NaN;
  const pos = (sorted.length - 1) * p;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}

export function summarize(values: number[]): Stat {
  const sorted = [...values].sort((a, b) => a - b);
  const median = percentile(sorted, 0.5);
  const iqr = percentile(sorted, 0.75) - percentile(sorted, 0.25);
  return { median, min: sorted[0], max: sorted[sorted.length - 1], spread: median ? iqr / median : 0 };
}

// ---------------------------------------------------------------------------------------------
// /proc sampling
// ---------------------------------------------------------------------------------------------
const CLK_TCK = (() => {
  try {
    return Number(execFileSync('getconf', ['CLK_TCK']).toString().trim()) || 100;
  } catch {
    return 100;
  }
})();

function cpuSeconds(pid: number): number {
  const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  // Fields after the ")" that closes the command name: state is field 3, utime 14, stime 15.
  const rest = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
  return (Number(rest[11]) + Number(rest[12])) / CLK_TCK;
}

function rssMiB(pid: number): number {
  const m = /VmRSS:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${pid}/status`, 'utf8'));
  return m ? Number(m[1]) / 1024 : 0;
}

// ---------------------------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------------------------
interface Server {
  role: string;
  port: number;
  child: ChildProcess;
  stderr: string[];
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** True once the server answers a Gemini request (any status) on this port for this SNI. */
function probe(port: number, servername: string): Promise<boolean> {
  return new Promise((resolve) => {
    const s = tls.connect({ host: '127.0.0.1', port, servername, rejectUnauthorized: false });
    const done = (ok: boolean) => {
      s.destroy();
      resolve(ok);
    };
    s.setTimeout(3000, () => done(false));
    s.on('error', () => done(false));
    s.once('secureConnect', () => s.write('gemini://localhost/\r\n'));
    s.once('data', () => done(true));
  });
}

async function startServer(
  role: string,
  dir: string,
  opts: { publicDir: string; routes?: unknown[]; verbose: boolean; sni: string }
): Promise<Server> {
  const port = await freePort();
  const configFile = path.join(dir, `${role}.yml`);
  fs.writeFileSync(configFile, JSON.stringify({ routes: opts.routes ?? [] }));
  const certDir = path.join(dir, 'certs');
  const child = spawn(process.execPath, ['src/app.ts'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      DOMAINS: 'localhost',
      PUBLIC_DIR: opts.publicDir,
      CONFIG_FILE: configFile,
      TLS_KEY: path.join(certDir, 'server.key'),
      TLS_CERT: path.join(certDir, 'server.crt'),
      LOG_FILE: 'off',
      MONGO_ENABLED: 'false',
      ADMIN_PATH: 'admin',
      NODE_NO_WARNINGS: '1',
    },
    stdio: ['ignore', opts.verbose ? 'inherit' : 'ignore', 'pipe'],
  });
  const stderr: string[] = [];
  child.stderr!.on('data', (d: Buffer) => {
    stderr.push(d.toString());
    if (stderr.length > 50) stderr.shift();
    if (opts.verbose) process.stderr.write(d);
  });
  let exited = false;
  child.once('exit', () => (exited = true));
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (exited) throw new Error(`${role} server exited early:\n${stderr.join('')}`);
    if (await probe(port, opts.sni)) return { role, port, child, stderr };
    await sleep(150);
  }
  child.kill('SIGKILL');
  throw new Error(`${role} server did not start:\n${stderr.join('')}`);
}

async function stopServer(s: Server): Promise<void> {
  if (s.child.exitCode !== null) return;
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => s.child.kill('SIGKILL'), 3000);
    s.child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
    s.child.kill('SIGTERM');
  });
}

// ---------------------------------------------------------------------------------------------
// Throttle: a TCP middle box limiting download bytes/s and delaying both directions
// ---------------------------------------------------------------------------------------------
interface Throttle {
  port: number;
  close: () => Promise<void>;
}

const THROTTLE_MAX_QUEUED = 2 * MIB;

/** Delays and rate-limits the chunks of one direction, keeping their order. */
function pipeShaped(from: net.Socket, to: net.Socket, latencyMs: number, bytesPerSec: number): void {
  const queue: { at: number; data: Buffer }[] = [];
  let queued = 0;
  let nextFree = 0;
  let timer: NodeJS.Timeout | undefined;
  let ended = false;
  const pump = () => {
    timer = undefined;
    const now = Date.now();
    while (queue.length > 0 && queue[0].at <= now) {
      const item = queue.shift()!;
      queued -= item.data.length;
      if (!to.destroyed) to.write(item.data);
    }
    if (queued < THROTTLE_MAX_QUEUED && !from.destroyed) from.resume();
    if (queue.length > 0) timer = setTimeout(pump, Math.max(1, queue[0].at - Date.now()));
    else if (ended && !to.destroyed) to.end();
  };
  from.on('data', (data: Buffer) => {
    const now = Date.now();
    const start = Math.max(now, nextFree);
    nextFree = Number.isFinite(bytesPerSec) ? start + (data.length / bytesPerSec) * 1000 : now;
    queue.push({ at: Math.max(now + latencyMs, nextFree + latencyMs), data });
    queued += data.length;
    if (queued >= THROTTLE_MAX_QUEUED) from.pause();
    if (!timer) timer = setTimeout(pump, Math.max(1, queue[0].at - now));
  });
  from.on('end', () => {
    ended = true;
    if (!timer) pump();
  });
}

async function startThrottle(targetPort: number, rateMib: number, latencyMs: number): Promise<Throttle> {
  const sockets = new Set<net.Socket>();
  const server = net.createServer((client) => {
    const upstream = net.connect({ host: '127.0.0.1', port: targetPort });
    sockets.add(client).add(upstream);
    client.setNoDelay(true);
    upstream.setNoDelay(true);
    const kill = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on('error', kill);
    upstream.on('error', kill);
    client.on('close', kill);
    // The upstream closing is not a reason to kill the client: its queued bytes are still in flight.
    upstream.on('close', () => {
      if (!client.writableEnded) setTimeout(kill, 30_000).unref();
    });
    pipeShaped(client, upstream, latencyMs, Infinity);
    pipeShaped(upstream, client, latencyMs, rateMib * MIB);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as net.AddressInfo;
  return {
    port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------
interface Download {
  bytes: number;
  ttfbMs: number;
  transferMs: number;
  totalMs: number;
}

function download(port: number, servername: string, expected: number): Promise<Download> {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port, servername, rejectUnauthorized: false });
    let t0 = 0;
    let tFirst = 0;
    let received = 0;
    let headerLen = -1;
    let head = Buffer.alloc(0);
    let settled = false;
    const fail = (e: Error) => {
      if (settled) return;
      settled = true;
      s.destroy();
      reject(e);
    };
    s.setNoDelay(true);
    s.on('error', fail);
    s.once('secureConnect', () => {
      t0 = performance.now();
      s.write(`gemini://localhost${URL_PATH}\r\n`);
    });
    s.on('data', (chunk: Buffer) => {
      if (headerLen < 0) {
        head = Buffer.concat([head, chunk]);
        const end = head.indexOf('\r\n');
        if (end === -1) return;
        const header = head.toString('latin1', 0, end);
        if (!header.startsWith('20 ')) return fail(new Error(`unexpected response header: ${header.slice(0, 80)}`));
        headerLen = end + 2;
        tFirst = performance.now();
        received = head.length - headerLen;
        head = Buffer.alloc(0);
        return;
      }
      received += chunk.length;
    });
    s.on('close', () => {
      if (settled) return;
      settled = true;
      const tEnd = performance.now();
      if (headerLen < 0) return reject(new Error('connection closed before a response header'));
      if (received !== expected) return reject(new Error(`received ${received} bytes, expected ${expected}`));
      resolve({ bytes: received, ttfbMs: tFirst - t0, transferMs: tEnd - tFirst, totalMs: tEnd - t0 });
    });
  });
}

// ---------------------------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------------------------
function writeTestFile(file: string, sizeBytes: number): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const fd = fs.openSync(file, 'w');
  try {
    const block = crypto.randomBytes(MIB);
    let left = sizeBytes;
    while (left > 0) {
      const n = Math.min(left, block.length);
      fs.writeSync(fd, block, 0, n);
      left -= n;
    }
  } finally {
    fs.closeSync(fd);
  }
}

interface Stack {
  /** Port the client talks to, SNI it sends, servers whose usage is measured. */
  port: number;
  sni: string;
  servers: Server[];
  stop: () => Promise<void>;
}

async function buildStack(scenario: Scenario, network: Network, dir: string, publicDir: string, o: BenchOptions, verbose: boolean): Promise<Stack> {
  const emptyDir = path.join(dir, 'front-public');
  fs.mkdirSync(emptyDir, { recursive: true });
  const servers: Server[] = [];
  const stops: (() => Promise<void>)[] = [];
  const stack = async (): Promise<Stack> => {
    const upstream = await startServer('upstream', dir, { publicDir, verbose, sni: 'localhost' });
    servers.push(upstream);
    let entry = upstream;
    let sni = 'localhost';
    // Big enough for the largest file; the idle timeout stays far above any throttled stall.
    const limits = { max_response_bytes: 256 * MIB, idle_timeout_ms: 60_000, total_timeout_ms: 3_600_000, timeout_ms: 10_000 };
    if (scenario === 'passthrough') {
      sni = PASS_HOST;
      entry = await startServer('front', dir, {
        publicDir: emptyDir,
        verbose,
        sni,
        routes: [{ host: PASS_HOST, type: 'proxy', tls_mode: 'passthrough', upstream: `gemini://127.0.0.1:${upstream.port}`, max_request_bytes: 1 * MIB, ...limits }],
      });
      servers.unshift(entry);
    } else if (scenario === 'proxy') {
      entry = await startServer('front', dir, {
        publicDir: emptyDir,
        verbose,
        sni,
        routes: [{ path: '/dl', type: 'proxy', upstream: `gemini://localhost:${upstream.port}`, tls_insecure: true, ...limits }],
      });
      servers.unshift(entry);
    }
    let port = entry.port;
    if (network === 'throttled') {
      const t = await startThrottle(entry.port, o.rateMib, o.latencyMs);
      stops.push(t.close);
      port = t.port;
    }
    return { port, sni, servers, stop: async () => {} };
  };
  try {
    const s = await stack();
    return { ...s, stop: async () => { for (const f of stops) await f(); await Promise.all(servers.map(stopServer)); } };
  } catch (e) {
    for (const f of stops) await f();
    await Promise.all(servers.map(stopServer));
    throw e;
  }
}

async function measure(stack: Stack, sizeBytes: number): Promise<RunResult> {
  const pids = stack.servers.map((s) => s.child.pid!);
  const cpu0 = pids.map(cpuSeconds);
  const rss0 = pids.map(rssMiB);
  const peak = [...rss0];
  const sampler = setInterval(() => {
    pids.forEach((pid, i) => {
      try {
        peak[i] = Math.max(peak[i], rssMiB(pid));
      } catch {
        /* process gone */
      }
    });
  }, 25);
  const client0 = process.cpuUsage();
  let d: Download;
  try {
    d = await download(stack.port, stack.sni, sizeBytes);
  } finally {
    clearInterval(sampler);
  }
  const client = process.cpuUsage(client0);
  const servers: ServerUsage[] = pids.map((pid, i) => {
    peak[i] = Math.max(peak[i], rssMiB(pid));
    return { role: stack.servers[i].role, cpuSec: cpuSeconds(pid) - cpu0[i], rssPeakMiB: peak[i], rssDeltaMiB: peak[i] - rss0[i] };
  });
  return {
    bytes: d.bytes,
    throughputMiBs: d.bytes / MIB / (d.transferMs / 1000),
    ttfbMs: d.ttfbMs,
    totalMs: d.totalMs,
    cpuSec: servers.reduce((a, s) => a + s.cpuSec, 0),
    rssPeakMiB: servers.reduce((a, s) => a + s.rssPeakMiB, 0),
    rssDeltaMiB: servers.reduce((a, s) => a + s.rssDeltaMiB, 0),
    clientCpuSec: (client.user + client.system) / 1e6,
    servers,
  };
}

export async function runBench(o: BenchOptions, verbose = false, keep = false): Promise<BenchReport> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-bench-'));
  const publicDir = path.join(dir, 'public');
  const results: CellResult[] = [];
  try {
    const sizes = new Map<number, string>();
    for (const net_ of o.networks) {
      const sizeMiB = net_ === 'throttled' ? o.throttledSizeMib : o.sizeMib;
      if (sizes.has(sizeMiB)) continue;
      const file = path.join(publicDir + `-${sizeMiB}`, 'dl', 'big.bin');
      logger.info(`Generating ${sizeMiB} MiB test file`);
      writeTestFile(file, sizeMiB * MIB);
      sizes.set(sizeMiB, path.join(publicDir + `-${sizeMiB}`));
    }
    for (const network of o.networks) {
      const sizeMiB = network === 'throttled' ? o.throttledSizeMib : o.sizeMib;
      for (const scenario of o.scenarios) {
        logger.info(`Cell ${scenario}/${network}: ${sizeMiB} MiB, ${o.warmup} warmup + ${o.reps} runs`);
        const stack = await buildStack(scenario, network, dir, sizes.get(sizeMiB)!, o, verbose);
        const runs: RunResult[] = [];
        try {
          for (let i = 0; i < o.warmup + o.reps; i++) {
            const r = await measure(stack, sizeMiB * MIB);
            const warm = i < o.warmup;
            logger.info(`  ${warm ? 'warmup' : `run ${i - o.warmup + 1}`}: ${r.throughputMiBs.toFixed(1)} MiB/s, ttfb ${r.ttfbMs.toFixed(1)} ms, cpu ${r.cpuSec.toFixed(2)} s, rss +${r.rssDeltaMiB.toFixed(1)} MiB`);
            if (!warm) runs.push(r);
            await sleep(300);
          }
        } finally {
          await stack.stop();
        }
        const stats = Object.fromEntries(METRICS.map((m) => [m, summarize(runs.map((r) => r[m]))])) as Record<Metric, Stat>;
        results.push({ scenario, network, sizeMiB, runs, stats });
      }
    }
  } finally {
    if (keep) logger.info(`Kept ${dir}`);
    else fs.rmSync(dir, { recursive: true, force: true });
  }
  let commit = 'unknown';
  try {
    commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT }).toString().trim();
    if (execFileSync('git', ['status', '--porcelain', '--', 'src'], { cwd: ROOT }).toString().trim()) commit += '+dirty';
  } catch {
    /* not a repository */
  }
  return {
    meta: {
      label: o.label,
      date: new Date().toISOString(),
      commit,
      node: process.version,
      cpu: os.cpus()[0]?.model ?? 'unknown',
      cores: os.cpus().length,
      platform: `${os.platform()} ${os.release()}`,
      options: o,
    },
    results,
  };
}

// ---------------------------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------------------------
const f1 = (n: number) => n.toFixed(1);

export function renderMarkdown(report: BenchReport, baseline?: BenchReport): string {
  const m = report.meta;
  const lines = [
    `# Transfer benchmark: ${m.label}`,
    '',
    `Commit ${m.commit}, ${m.date}, node ${m.node}, ${m.cores} x ${m.cpu}, ${m.platform}.`,
    `${m.options.reps} measured runs per cell (after ${m.options.warmup} discarded), median shown. ` +
      `Throttled: ${m.options.rateMib} MiB/s download limit, ${m.options.latencyMs} ms one-way delay. ` +
      `CPU and memory are summed over every gms process in the path; the client (this script) is not included.`,
    '',
    '| Scenario | Network | Size MiB | MiB/s | TTFB ms | Server CPU s | RSS peak MiB | RSS growth MiB | Spread (IQR/median of MiB/s) |',
    '|---|---|---:|---:|---:|---:|---:|---:|---:|',
  ];
  for (const r of report.results) {
    const s = r.stats;
    const b = baseline?.results.find((x) => x.scenario === r.scenario && x.network === r.network);
    const delta = (k: Metric) => (b && b.stats[k].median ? ` (${pct(s[k].median, b.stats[k].median)})` : '');
    lines.push(
      `| ${r.scenario} | ${r.network} | ${r.sizeMiB} | ${f1(s.throughputMiBs.median)}${delta('throughputMiBs')} | ${f1(s.ttfbMs.median)}${delta('ttfbMs')} | ` +
        `${s.cpuSec.median.toFixed(2)}${delta('cpuSec')} | ${f1(s.rssPeakMiB.median)}${delta('rssPeakMiB')} | ${f1(s.rssDeltaMiB.median)}${delta('rssDeltaMiB')} | ${(s.throughputMiBs.spread * 100).toFixed(1)}% |`
    );
  }
  if (baseline) lines.push('', `Percentages are the change against "${baseline.meta.label}" (${baseline.meta.commit}).`);
  return lines.join('\n') + '\n';
}

function pct(now: number, before: number): string {
  const p = ((now - before) / before) * 100;
  return `${p >= 0 ? '+' : ''}${p.toFixed(1)}%`;
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------
function list<T extends string>(raw: string, allowed: readonly T[], what: string): T[] {
  const items = raw.split(',').map((x) => x.trim()).filter(Boolean);
  for (const i of items) if (!(allowed as readonly string[]).includes(i)) throw new Error(`unknown ${what} "${i}" (allowed: ${allowed.join(', ')})`);
  if (items.length === 0) throw new Error(`no ${what} given`);
  return items as T[];
}

function num(raw: string, name: string, min: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) throw new Error(`--${name} must be a number from ${min} to ${max}`);
  return n;
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      'size-mib': { type: 'string', default: '200' },
      'throttled-size-mib': { type: 'string', default: '64' },
      reps: { type: 'string', default: '5' },
      warmup: { type: 'string', default: '1' },
      scenarios: { type: 'string', default: SCENARIOS.join(',') },
      networks: { type: 'string', default: NETWORKS.join(',') },
      'rate-mib': { type: 'string', default: '25' },
      'latency-ms': { type: 'string', default: '20' },
      label: { type: 'string', default: 'bench' },
      out: { type: 'string' },
      md: { type: 'string' },
      compare: { type: 'string' },
      keep: { type: 'boolean', default: false },
      verbose: { type: 'boolean', default: false },
      help: { type: 'boolean', default: false },
    },
  });
  if (values.help) {
    console.log(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('*/')[0].replace(/^\/\*\*\n|^ \* ?/gm, ''));
    return;
  }
  const options: BenchOptions = {
    sizeMib: num(values['size-mib']!, 'size-mib', 1, 255),
    throttledSizeMib: num(values['throttled-size-mib']!, 'throttled-size-mib', 1, 255),
    reps: num(values.reps!, 'reps', 1, 100),
    warmup: num(values.warmup!, 'warmup', 0, 20),
    scenarios: list(values.scenarios!, SCENARIOS, 'scenario'),
    networks: list(values.networks!, NETWORKS, 'network'),
    rateMib: num(values['rate-mib']!, 'rate-mib', 0.1, 100_000),
    latencyMs: num(values['latency-ms']!, 'latency-ms', 0, 5000),
    label: values.label!,
  };
  const baseline = values.compare ? (JSON.parse(fs.readFileSync(values.compare, 'utf8')) as BenchReport) : undefined;
  const report = await runBench(options, values.verbose, values.keep);
  const md = renderMarkdown(report, baseline);
  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, JSON.stringify(report, null, 2) + '\n');
  }
  if (values.md) {
    fs.mkdirSync(path.dirname(path.resolve(values.md)), { recursive: true });
    fs.writeFileSync(values.md, md);
  }
  console.log(md);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(
    () => process.exit(0),
    (e) => {
      logger.error(e instanceof Error ? e.message : String(e));
      process.exit(1);
    }
  );
}
