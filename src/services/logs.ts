import { Writable } from 'node:stream';
import { ObjectId, type Collection } from 'mongodb';
import { LOGS_RING_SIZE } from '../constants.ts';
import { config } from '../config/server.ts';
import type { LogDoc } from '../config/database.ts';

// This module is imported by the logger: it must never import the logger (or the database
// at runtime) and never log by itself.

const MAX_LINE = 500;
const FLUSH_INTERVAL_MS = 2000;
const QUEUE_CAP = 1000;
const DB_TIMEOUT_MS = 1500;

export interface LogEntry {
  ts: Date;
  time: string;
  /** pino level number (30 info, 40 warn, 50 error...). */
  level: number;
  msg: string;
}
export type HistoryLevel = 'all' | 'warn' | 'error';
export const HISTORY_LEVELS: readonly HistoryLevel[] = ['all', 'warn', 'error'];
const MIN_LEVEL: Record<HistoryLevel, number> = { all: 0, warn: 40, error: 50 };

const LEVEL_NAMES: Record<number, string> = { 10: 'TRACE', 20: 'DEBUG', 30: 'INFO', 40: 'WARN', 50: 'ERROR', 60: 'FATAL' };
export const levelName = (level: number): string => LEVEL_NAMES[level] ?? String(level);

// --- Redaction -------------------------------------------------------------------------------

const ANSI_OSC = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)?/g;
const ANSI_CSI = /\u001b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_OTHER = /\u001b[@-Z\\-_]/g;
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

/**
 * Makes untrusted text safe to store and show: strips ANSI sequences, replaces control and
 * line-separator characters with spaces, hides Titan URLs, query strings, tokens,
 * fingerprints (and any long hex run) and caps the length.
 */
export function redactLogText(input: string): string {
  let s = String(input)
    .replace(ANSI_OSC, ' ')
    .replace(ANSI_CSI, ' ')
    .replace(ANSI_OTHER, ' ')
    .replace(CONTROL, ' ');
  const token = config.adminToken;
  if (token) s = s.split(token).join('[redacted]');
  s = s
    .replace(/titan:\/\/\S*/gi, 'titan://[redacted]')
    .replace(/token=\S*/gi, '[redacted]')
    .replace(/(?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2}/g, '[redacted]')
    .replace(/[0-9A-Fa-f]{32,}/g, '[redacted]')
    .replace(/(?<=\S)\?\S+/g, '?[redacted]');
  return s.length > MAX_LINE ? s.slice(0, MAX_LINE) + '…' : s;
}

/** One output line for an entry (re-sanitized on read; cannot open or close a ``` fence). */
export function renderLine(e: LogEntry): string {
  const line = `${redactLogText(e.time)} ${levelName(e.level)} ${redactLogText(e.msg)}`;
  return line.startsWith('```') ? ' ' + line : line;
}

// --- Ring, subscribers, persistence ------------------------------------------------------------

const ring: LogEntry[] = [];
const subscribers = new Set<(e: LogEntry) => void>();
const queue: LogEntry[] = [];
let persistence: LogPersistence | null = null;
let timer: NodeJS.Timeout | null = null;
let flushing: Promise<void> | null = null;
let failing = false;

export interface LogPersistence {
  insertMany(docs: LogEntry[]): Promise<void>;
  find(query: { level: HistoryLevel; text: string; skip: number; limit: number }): Promise<LogEntry[]>;
}

/** Stores an already-redacted entry: ring, live subscribers and the MongoDB queue. */
export function ingest(entry: LogEntry): void {
  ring.push(entry);
  if (ring.length > LOGS_RING_SIZE) ring.shift();
  for (const fn of subscribers) {
    try {
      fn(entry);
    } catch {
      /* a broken subscriber must not break logging */
    }
  }
  if (persistence) {
    queue.push(entry);
    if (queue.length > QUEUE_CAP) queue.shift();
  }
}

/** Parses one pino JSON line (or plain text) into a redacted entry; null for an empty line. */
export function parseLogLine(line: string): LogEntry | null {
  if (!line.trim()) return null;
  let level = 30;
  let time = '';
  let msg = line;
  try {
    const o = JSON.parse(line) as { level?: unknown; time?: unknown; msg?: unknown };
    if (typeof o.level === 'number') level = o.level;
    if (typeof o.time === 'string') time = o.time;
    msg = typeof o.msg === 'string' ? o.msg : '';
  } catch {
    /* not JSON: keep as an info line */
  }
  if (!time) time = new Date().toISOString();
  return { ts: new Date(), time: redactLogText(time), level, msg: redactLogText(msg) };
}
/** Parses one pino JSON line (or plain text), redacts it and ingests it. */
export function ingestLine(line: string): void {
  const entry = parseLogLine(line);
  if (entry) ingest(entry);
}

/** Writable for pino.multistream: one JSON line per write. */
export const logSink = new Writable({
  write(chunk: Buffer | string, _enc, cb) {
    try {
      for (const line of chunk.toString().split('\n')) ingestLine(line);
    } catch {
      /* never fail the logger */
    }
    cb();
  },
});

export function subscribe(fn: (e: LogEntry) => void): () => void {
  subscribers.add(fn);
  return () => subscribers.delete(fn);
}
export const subscriberCount = (): number => subscribers.size;

/** Last `n` entries, oldest first. */
export function recent(n: number): LogEntry[] {
  return ring.slice(-n);
}

/** Test helper. */
export function resetLogsForTests(): void {
  ring.length = 0;
  queue.length = 0;
  subscribers.clear();
  detachPersistence();
}

function withTimeout<T>(p: Promise<T>): Promise<T> {
  p.catch(() => {});
  let t: NodeJS.Timeout;
  const timeout = new Promise<never>((_, reject) => {
    t = setTimeout(() => reject(new Error('timeout')), DB_TIMEOUT_MS);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(t));
}

/** Writes the queued entries; on failure they are requeued (bounded) and retried later. */
export function flushLogs(): Promise<void> {
  if (flushing) return flushing;
  if (!persistence || queue.length === 0) return Promise.resolve();
  const batch = queue.splice(0, queue.length);
  const p = persistence;
  flushing = withTimeout(Promise.resolve().then(() => p.insertMany(batch)))
    .then(() => {
      if (failing) process.stderr.write('MongoDB log persistence recovered\n');
      failing = false;
    })
    .catch(() => {
      queue.unshift(...batch);
      if (queue.length > QUEUE_CAP) queue.splice(0, queue.length - QUEUE_CAP);
      if (!failing) process.stderr.write('MongoDB log persistence failing; entries are kept in memory only\n');
      failing = true;
    })
    .finally(() => {
      flushing = null;
    });
  return flushing;
}

/** Enables MongoDB persistence (call after the database is connected). */
export function attachPersistence(p: LogPersistence): void {
  persistence = p;
  if (timer) clearInterval(timer);
  timer = setInterval(() => void flushLogs(), FLUSH_INTERVAL_MS);
  timer.unref();
}
export function detachPersistence(): void {
  persistence = null;
  failing = false;
  if (timer) clearInterval(timer);
  timer = null;
}

// Each entry gets one _id the first time it is persisted. A batch that timed out here may still
// succeed in MongoDB; when it is requeued and sent again, the same _id makes the retry a duplicate
// key (ignored) instead of a second row.
const entryIds = new WeakMap<LogEntry, ObjectId>();
const idFor = (e: LogEntry): ObjectId => {
  let id = entryIds.get(e);
  if (!id) entryIds.set(e, (id = new ObjectId()));
  return id;
};
const DUPLICATE_KEY = 11000;
/** True when a bulk-write error consists only of duplicate-key errors (rows already stored). */
export function onlyDuplicateKeyErrors(err: unknown): boolean {
  const w = (err as { writeErrors?: unknown } | null)?.writeErrors;
  const list = Array.isArray(w) ? (w as Array<{ code?: unknown }>) : w ? [w as { code?: unknown }] : [];
  return list.length > 0 && list.every((x) => x.code === DUPLICATE_KEY);
}
/** MongoDB adapter for `attachPersistence`. */
export function createMongoPersistence(col: Collection<LogDoc>): LogPersistence {
  return {
    async insertMany(docs) {
      try {
        await col.insertMany(docs.map((d) => ({ _id: idFor(d), ts: d.ts, time: d.time, level: d.level, msg: d.msg })), { ordered: false });
      } catch (err) {
        if (!onlyDuplicateKeyErrors(err)) throw err;
      }
    },
    async find({ level, text, skip, limit }) {
      const filter: Record<string, unknown> = {};
      if (MIN_LEVEL[level] > 0) filter.level = { $gte: MIN_LEVEL[level] };
      if (text) filter.msg = { $regex: escapeRegex(text), $options: 'i' };
      const docs = await col.find(filter).sort({ ts: -1, _id: -1 }).skip(skip).limit(limit).toArray();
      return docs.map((d) => ({ ts: d.ts, time: d.time, level: d.level, msg: d.msg }));
    },
  };
}

export const escapeRegex = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export interface HistoryQuery {
  level: HistoryLevel;
  text: string;
  page: number;
  pageSize: number;
}
export interface HistoryResult {
  entries: LogEntry[];
  hasMore: boolean;
  source: 'mongo' | 'memory';
}

function fromRing({ level, text, page, pageSize }: HistoryQuery): HistoryResult {
  const needle = text.toLowerCase();
  const min = MIN_LEVEL[level];
  const matches: LogEntry[] = [];
  const start = page * pageSize;
  for (let i = ring.length - 1; i >= 0 && matches.length <= start + pageSize; i--) {
    const e = ring[i]!;
    if (e.level < min) continue;
    if (needle && !e.msg.toLowerCase().includes(needle)) continue;
    matches.push(e);
  }
  return { entries: matches.slice(start, start + pageSize), hasMore: matches.length > start + pageSize, source: 'memory' };
}

/** Newest first. Reads MongoDB when available, else (or on any error) the in-memory ring. */
export async function queryHistory(q: HistoryQuery): Promise<HistoryResult> {
  if (persistence) {
    try {
      await flushLogs();
      const p = persistence;
      const rows = await withTimeout(Promise.resolve().then(() => p.find({ level: q.level, text: q.text, skip: q.page * q.pageSize, limit: q.pageSize + 1 })));
      return { entries: rows.slice(0, q.pageSize), hasMore: rows.length > q.pageSize, source: 'mongo' };
    } catch {
      /* fall back to the ring */
    }
  }
  return fromRing(q);
}
