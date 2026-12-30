import crypto from 'node:crypto';
import type { Collection } from 'mongodb';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import type { StatsDoc } from '../config/database.ts';
import {
  STATS_FLUSH_INTERVAL_MS,
  STATS_MAX_CLIENTS_PER_DAY,
  STATS_MAX_ROUTES_PER_DAY,
  STATS_TOP_CLIENTS,
  STATS_MAX_UNIQUE_PER_DAY,
  STATS_PERSIST_ROUTES,
  STATS_SAMPLE_INTERVAL_MS,
  STATS_SAMPLE_RING,
} from '../constants.ts';
import { downsample } from '../utils/charts.ts';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const MAX_ROUTE_LENGTH = 200;
export const OTHER_ROUTE = '(other)';
export const NOT_FOUND_ROUTE = '(not found)';
/** Upper bounds (exclusive) of the response size histogram; the last bucket is open. */
export const SIZE_LABELS = ['<1K', '<10K', '<100K', '<1M', '<10M', '>=10M'];
const SIZE_LIMITS = [1024, 10 * 1024, 100 * 1024, 1024 * 1024, 10 * 1024 * 1024];

export type StatsPeriod = '24h' | '7d' | '30d';
export const STATS_PERIODS: readonly StatsPeriod[] = ['24h', '7d', '30d'];

/** Additive counters of one hour. */
export interface Bucket {
  requests: number;
  admin: number;
  errors: number;
  bytes: number;
  titan: number;
  titanBytes: number;
  /** Count per status code (`0` = no status line was written). */
  status: Record<string, number>;
  sizes: number[];
}

/** Per-day route counters and the unique-client set (hashes are never persisted). */
interface DayState {
  routes: Map<string, number>;
  other: number;
  notFound: number;
  unique: Set<string>;
  uniqueOverflow: number;
  /** Requests per real client address. Memory only: never persisted, never logged. Bounded. */
  clients: Map<string, number>;
  /** Unique count persisted by an earlier run of the same day. */
  uniqueBase: number;
}

export interface PersistedDay {
  day: string;
  routes: Array<[string, number]>;
  other: number;
  notFound: number;
  unique: number;
}

/** Storage adapter (see `createMongoStatsStore`). Every method may reject; the collector tolerates it. */
export interface StatsStore {
  loadHours(sinceMs: number): Promise<Array<{ hour: number; bucket: Bucket }>>;
  loadDays(sinceMs: number): Promise<PersistedDay[]>;
  saveHours(deltas: Array<{ hour: number; bucket: Bucket }>): Promise<void>;
  saveDays(days: PersistedDay[]): Promise<void>;
}

export interface Sample {
  t: number;
  rss: number;
  heap: number;
  /** CPU use since the previous sample, in percent of one core. */
  cpu: number;
}

export interface StatsSnapshot {
  period: StatsPeriod;
  generatedAt: number;
  /** One point per hour (24h) or per UTC day (7d, 30d), oldest first. */
  series: Array<{ t: number; requests: number }>;
  totals: {
    requests: number;
    admin: number;
    errors: number;
    bytes: number;
    titan: number;
    titanBytes: number;
    /** Sum of the per-day unique client counts of the days covered. */
    unique: number;
    /** True when a per-day cap was hit (the count is a lower bound). */
    uniqueAtLeast: boolean;
  };
  status: Array<[string, number]>;
  sizes: Array<[string, number]>;
  routes: Array<[string, number]>;
  /** Busiest client addresses (real IPs, in memory since the last start). */
  clients: Array<[string, number]>;
  process: { now: Sample | null; rss: number[]; cpu: number[] };
  persistent: boolean;
}

export interface RequestRecord {
  /** Status code of the first line written (0 when none). */
  status: number;
  bytes: number;
  /** Client address; only a keyed hash is kept. */
  address: string;
  /** Path without query, used only when the status is 20 or 51. */
  route?: string;
  /** Admin traffic is counted in a separate counter and excluded from the charts. */
  admin?: boolean;
}

const emptyBucket = (): Bucket => ({
  requests: 0, admin: 0, errors: 0, bytes: 0, titan: 0, titanBytes: 0, status: {}, sizes: SIZE_LABELS.map(() => 0),
});
function addBucket(into: Bucket, from: Bucket): void {
  into.requests += from.requests;
  into.admin += from.admin;
  into.errors += from.errors;
  into.bytes += from.bytes;
  into.titan += from.titan;
  into.titanBytes += from.titanBytes;
  for (const [k, v] of Object.entries(from.status)) into.status[k] = (into.status[k] ?? 0) + v;
  from.sizes.forEach((v, i) => (into.sizes[i] = (into.sizes[i] ?? 0) + v));
}
const dayKey = (ms: number): string => new Date(ms).toISOString().slice(0, 10).replace(/-/g, '');
export const dayStart = (key: string): number => Date.UTC(+key.slice(0, 4), +key.slice(4, 6) - 1, +key.slice(6, 8));
const emptyDay = (): DayState => ({ routes: new Map(), other: 0, notFound: 0, unique: new Set(), uniqueOverflow: 0, clients: new Map(), uniqueBase: 0 });

export interface CollectorOptions {
  now?: () => number;
  retentionDays?: number;
  /** Test hook for process sampling. */
  readProcess?: () => { rss: number; heap: number; cpuMicros: number };
}

export class StatsCollector {
  private readonly now: () => number;
  private readonly retentionMs: number;
  private readonly readProcess: () => { rss: number; heap: number; cpuMicros: number };
  /** Random per-process key: client hashes cannot be reversed or correlated across restarts. */
  private readonly key = crypto.randomBytes(32);
  private hours = new Map<number, Bucket>();
  /** Hours loaded from the store at startup (read-only, merged when reading). */
  private base = new Map<number, Bucket>();
  private pending = new Map<number, Bucket>();
  private days = new Map<string, DayState>();
  private dirtyDays = new Set<string>();
  private samples: Sample[] = [];
  private lastCpu: { micros: number; at: number } | null = null;
  private store: StatsStore | null = null;
  private failing = false;
  private flushing: Promise<void> | null = null;
  private timers: NodeJS.Timeout[] = [];
  readonly startedAt: number;

  constructor(opts: CollectorOptions = {}) {
    this.now = opts.now ?? Date.now;
    this.retentionMs = (opts.retentionDays ?? config.statsRetentionDays) * DAY;
    this.readProcess =
      opts.readProcess ??
      (() => {
        const m = process.memoryUsage();
        const c = process.cpuUsage();
        return { rss: m.rss, heap: m.heapUsed, cpuMicros: c.user + c.system };
      });
    this.startedAt = this.now();
  }

  // --- Recording ------------------------------------------------------------------------------

  private bucketFor(hour: number): [Bucket, Bucket] {
    let live = this.hours.get(hour);
    if (!live) {
      live = emptyBucket();
      this.hours.set(hour, live);
      this.prune();
    }
    let pend = this.pending.get(hour);
    if (!pend) {
      pend = emptyBucket();
      this.pending.set(hour, pend);
    }
    return [live, pend];
  }

  private each(hour: number, fn: (b: Bucket) => void): void {
    for (const b of this.bucketFor(hour)) fn(b);
  }

  private dayFor(ms: number): DayState {
    const key = dayKey(ms);
    let d = this.days.get(key);
    if (!d) {
      d = emptyDay();
      this.days.set(key, d);
    }
    this.dirtyDays.add(key);
    return d;
  }

  private hashAddress(address: string): string {
    return crypto.createHmac('sha256', this.key).update(address).digest().subarray(0, 8).toString('hex');
  }

  private countClient(ms: number, address: string): void {
    const day = this.dayFor(ms);
    // Real address, memory only, for the "top client addresses" chart; capped per day.
    if (day.clients.has(address) || day.clients.size < STATS_MAX_CLIENTS_PER_DAY) {
      day.clients.set(address, (day.clients.get(address) ?? 0) + 1);
    }
    const h = this.hashAddress(address);
    if (day.unique.has(h)) return;
    if (day.unique.size < STATS_MAX_UNIQUE_PER_DAY) day.unique.add(h);
    else day.uniqueOverflow++;
  }

  /** Counts one public request (or, with `admin`, one panel request in its own counter). */
  recordRequest(r: RequestRecord): void {
    const ms = this.now();
    const hour = Math.floor(ms / HOUR) * HOUR;
    if (r.admin) {
      this.each(hour, (b) => b.admin++);
      return;
    }
    const code = String(r.status);
    const bytes = Math.max(0, Math.floor(r.bytes));
    const size = r.status === 20 ? SIZE_LIMITS.findIndex((l) => bytes < l) : -1;
    this.each(hour, (b) => {
      b.requests++;
      b.bytes += bytes;
      b.status[code] = (b.status[code] ?? 0) + 1;
      if (r.status >= 40 || r.status === 0) b.errors++;
      if (r.status === 20) b.sizes[size === -1 ? SIZE_LIMITS.length : size]++;
    });
    this.countClient(ms, r.address);
    const day = this.dayFor(ms);
    if (r.status === 51) {
      day.notFound++;
    } else if (r.status === 20 && r.route !== undefined) {
      const route = r.route.slice(0, MAX_ROUTE_LENGTH);
      if (day.routes.has(route) || day.routes.size < STATS_MAX_ROUTES_PER_DAY) {
        day.routes.set(route, (day.routes.get(route) ?? 0) + 1);
      } else {
        day.other++;
      }
    }
  }

  /** Counts a Titan request: a rejection (`status` >= 40) or an upload (`30`) with its body size. */
  recordTitan(r: { status: number; bytes?: number; address: string; admin?: boolean }): void {
    if (r.admin) return this.recordRequest({ status: r.status, bytes: 0, address: r.address, admin: true });
    const ms = this.now();
    const hour = Math.floor(ms / HOUR) * HOUR;
    const code = String(r.status);
    const upload = r.status === 30 ? Math.max(0, Math.floor(r.bytes ?? 0)) : 0;
    this.each(hour, (b) => {
      b.requests++;
      b.status[code] = (b.status[code] ?? 0) + 1;
      if (r.status >= 40) b.errors++;
      if (r.status === 30) {
        b.titan++;
        b.titanBytes += upload;
      }
    });
    this.countClient(ms, r.address);
  }

  /** Counts one panel request without any other detail. */
  recordAdmin(): void {
    this.each(Math.floor(this.now() / HOUR) * HOUR, (b) => b.admin++);
  }

  /** Drops hours and days older than the retention window. */
  private prune(): void {
    const cutoff = this.now() - this.retentionMs;
    for (const map of [this.hours, this.base, this.pending]) {
      for (const h of map.keys()) if (h + HOUR <= cutoff) map.delete(h);
    }
    for (const k of this.days.keys()) {
      if (dayStart(k) + DAY <= cutoff) {
        this.days.delete(k);
        this.dirtyDays.delete(k);
      }
    }
  }

  // --- Process samples ------------------------------------------------------------------------

  sample(): void {
    const at = this.now();
    const p = this.readProcess();
    let cpu = 0;
    if (this.lastCpu && at > this.lastCpu.at) {
      cpu = Math.max(0, ((p.cpuMicros - this.lastCpu.micros) / ((at - this.lastCpu.at) * 1000)) * 100);
    }
    this.lastCpu = { micros: p.cpuMicros, at };
    this.samples.push({ t: at, rss: p.rss, heap: p.heap, cpu });
    if (this.samples.length > STATS_SAMPLE_RING) this.samples.splice(0, this.samples.length - STATS_SAMPLE_RING);
  }

  // --- Reading --------------------------------------------------------------------------------

  private hourly(hour: number): Bucket {
    const out = emptyBucket();
    const b = this.base.get(hour);
    const l = this.hours.get(hour);
    if (b) addBucket(out, b);
    if (l) addBucket(out, l);
    return out;
  }

  getSnapshot(period: StatsPeriod): StatsSnapshot {
    const now = this.now();
    const curHour = Math.floor(now / HOUR) * HOUR;
    const dayCount = period === '24h' ? 1 : period === '7d' ? 7 : 30;
    const total = emptyBucket();
    const series: StatsSnapshot['series'] = [];
    if (period === '24h') {
      for (let i = 23; i >= 0; i--) {
        const hour = curHour - i * HOUR;
        const b = this.hourly(hour);
        addBucket(total, b);
        series.push({ t: hour, requests: b.requests });
      }
    } else {
      const today = Math.floor(now / DAY) * DAY;
      for (let i = dayCount - 1; i >= 0; i--) {
        const start = today - i * DAY;
        let requests = 0;
        for (let h = 0; h < 24; h++) {
          const b = this.hourly(start + h * HOUR);
          addBucket(total, b);
          requests += b.requests;
        }
        series.push({ t: start, requests });
      }
    }
    // Routes and unique clients are per UTC day: today for 24h, the last N days otherwise.
    const routes = new Map<string, number>();
    const clients = new Map<string, number>();
    let unique = 0;
    let atLeast = false;
    let other = 0;
    let notFound = 0;
    for (let i = 0; i < dayCount; i++) {
      const d = this.days.get(dayKey(now - i * DAY));
      if (!d) continue;
      for (const [r, n] of d.routes) routes.set(r, (routes.get(r) ?? 0) + n);
      for (const [a, n] of d.clients) clients.set(a, (clients.get(a) ?? 0) + n);
      other += d.other;
      notFound += d.notFound;
      unique += Math.max(d.uniqueBase, d.unique.size + d.uniqueOverflow);
      if (d.uniqueOverflow > 0) atLeast = true;
    }
    const top = [...routes].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 10);
    if (notFound > 0) top.push([NOT_FOUND_ROUTE, notFound]);
    if (other > 0) top.push([OTHER_ROUTE, other]);
    const cutoff = now - DAY;
    const recent = this.samples.filter((s) => s.t >= cutoff);
    return {
      period,
      generatedAt: now,
      series,
      totals: {
        requests: total.requests, admin: total.admin, errors: total.errors, bytes: total.bytes,
        titan: total.titan, titanBytes: total.titanBytes, unique, uniqueAtLeast: atLeast,
      },
      status: Object.entries(total.status).sort((a, b) => (a[0] < b[0] ? -1 : 1)),
      sizes: SIZE_LABELS.map((l, i) => [l, total.sizes[i] ?? 0] as [string, number]),
      routes: top,
      clients: [...clients].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, STATS_TOP_CLIENTS),
      process: {
        now: this.samples[this.samples.length - 1] ?? null,
        rss: downsample(recent.map((s) => s.rss), 48),
        cpu: downsample(recent.map((s) => s.cpu), 48),
      },
      persistent: this.store !== null && !this.failing,
    };
  }

  // --- Persistence ----------------------------------------------------------------------------

  /** Enables persistence: loads stored hours and days, then flushes deltas periodically. */
  async attachStore(store: StatsStore): Promise<void> {
    this.store = store;
    const since = this.now() - this.retentionMs;
    try {
      for (const { hour, bucket } of await store.loadHours(since)) {
        const into = this.base.get(hour) ?? emptyBucket();
        addBucket(into, bucket);
        this.base.set(hour, into);
      }
      for (const p of await store.loadDays(since)) {
        const d = this.days.get(p.day) ?? emptyDay();
        for (const [r, n] of p.routes) d.routes.set(r, Math.max(d.routes.get(r) ?? 0, n));
        d.other = Math.max(d.other, p.other);
        d.notFound = Math.max(d.notFound, p.notFound);
        d.uniqueBase = Math.max(d.uniqueBase, p.unique);
        this.days.set(p.day, d);
      }
    } catch {
      this.warnFailing();
    }
  }

  detachStore(): void {
    this.store = null;
  }

  private warnFailing(): void {
    if (!this.failing) {
      this.failing = true;
      logger.warn('MongoDB statistics persistence failing; statistics are kept in memory only');
    }
  }

  /** Writes the pending deltas. Failures never throw; the deltas are kept for the next try. */
  flush(): Promise<void> {
    if (!this.store) return Promise.resolve();
    if (this.flushing) return this.flushing;
    const store = this.store;
    const hours = [...this.pending].filter(([, b]) => b.requests || b.admin || b.titan);
    const dayKeys = [...this.dirtyDays];
    this.pending = new Map();
    this.dirtyDays = new Set();
    this.flushing = (async () => {
      try {
        if (hours.length > 0) await store.saveHours(hours.map(([hour, bucket]) => ({ hour, bucket })));
        if (dayKeys.length > 0) {
          await store.saveDays(
            dayKeys.flatMap((day) => {
              const d = this.days.get(day);
              if (!d) return [];
              const routes = [...d.routes].sort((a, b) => b[1] - a[1]).slice(0, STATS_PERSIST_ROUTES);
              return [{ day, routes, other: d.other, notFound: d.notFound, unique: Math.max(d.uniqueBase, d.unique.size + d.uniqueOverflow) }];
            })
          );
        }
        if (this.failing) logger.info('MongoDB statistics persistence recovered');
        this.failing = false;
      } catch {
        this.warnFailing();
        // Put the deltas back so the next flush retries them.
        for (const [hour, bucket] of hours) {
          const into = this.pending.get(hour) ?? emptyBucket();
          addBucket(into, bucket);
          this.pending.set(hour, into);
        }
        for (const k of dayKeys) this.dirtyDays.add(k);
      } finally {
        this.flushing = null;
      }
    })();
    return this.flushing;
  }

  /** Starts the unref'd sampler and flush timers (idempotent). */
  start(): void {
    if (this.timers.length > 0) return;
    this.sample();
    const sampler = setInterval(() => this.sample(), STATS_SAMPLE_INTERVAL_MS);
    const flusher = setInterval(() => void this.flush(), STATS_FLUSH_INTERVAL_MS);
    sampler.unref();
    flusher.unref();
    this.timers = [sampler, flusher];
  }

  stop(): void {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
  }
}

// --- MongoDB adapter ----------------------------------------------------------------------------

const COUNTERS = ['requests', 'admin', 'errors', 'bytes', 'titan', 'titanBytes'] as const;

/** MongoDB adapter: hourly docs `h:<ms>` get `$inc` deltas; day docs `d:<YYYYMMDD>` get routes as `[route, n]` pairs. */
export function createMongoStatsStore(col: Collection<StatsDoc>): StatsStore {
  return {
    async loadHours(sinceMs) {
      const docs = await col.find({ kind: 'h', hour: { $gte: new Date(sinceMs) } }).toArray();
      return docs.map((d) => {
        const bucket = emptyBucket();
        for (const k of COUNTERS) bucket[k] = Number(d[k] ?? 0) || 0;
        for (const [code, n] of Object.entries((d.st ?? {}) as Record<string, number>)) bucket.status[code] = Number(n) || 0;
        bucket.sizes = SIZE_LABELS.map((_, i) => Number(d[`sz${i}`] ?? 0) || 0);
        return { hour: d.hour.getTime(), bucket };
      });
    },
    async loadDays(sinceMs) {
      const docs = await col.find({ kind: 'd', hour: { $gte: new Date(sinceMs - DAY) } }).toArray();
      return docs.map((d) => ({
        day: dayKey(d.hour.getTime()),
        routes: ((d.routes ?? []) as Array<[string, number]>).map(([r, n]) => [String(r), Number(n) || 0] as [string, number]),
        other: Number(d.other ?? 0) || 0,
        notFound: Number(d.notFound ?? 0) || 0,
        unique: Number(d.unique ?? 0) || 0,
      }));
    },
    async saveHours(deltas) {
      await col.bulkWrite(
        deltas.map(({ hour, bucket }) => {
          const inc: Record<string, number> = {};
          for (const k of COUNTERS) if (bucket[k]) inc[k] = bucket[k];
          for (const [code, n] of Object.entries(bucket.status)) if (n) inc[`st.${code}`] = n;
          bucket.sizes.forEach((n, i) => { if (n) inc[`sz${i}`] = n; });
          return {
            updateOne: {
              filter: { _id: `h:${hour}` },
              update: { $inc: inc, $setOnInsert: { kind: 'h', hour: new Date(hour) } } as never,
              upsert: true,
            },
          };
        }),
        { ordered: false }
      );
    },
    async saveDays(days) {
      await col.bulkWrite(
        days.map((d) => ({
          updateOne: {
            filter: { _id: `d:${d.day}` },
            update: {
              $set: { routes: d.routes, other: d.other, notFound: d.notFound },
              $max: { unique: d.unique },
              $setOnInsert: { kind: 'd', hour: new Date(dayStart(d.day)) },
            } as never,
            upsert: true,
          },
        })),
        { ordered: false }
      );
    },
  };
}

// --- Process-wide collector ---------------------------------------------------------------------

export const stats = new StatsCollector();
export const recordRequest = (r: RequestRecord): void => stats.recordRequest(r);
export const recordTitan = (r: Parameters<StatsCollector['recordTitan']>[0]): void => stats.recordTitan(r);
export const recordAdmin = (): void => stats.recordAdmin();
export const getSnapshot = (period: StatsPeriod): StatsSnapshot => stats.getSnapshot(period);
export const attachStatsStore = (store: StatsStore): Promise<void> => stats.attachStore(store);
export const flushStats = (): Promise<void> => stats.flush();
