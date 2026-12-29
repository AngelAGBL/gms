/**
 * Multi-pass template rendering with asynchronous prefetch.
 *
 * Handlebars helpers must be synchronous, but helpers such as `sortLinks` and
 * `listGmiFiles` need filesystem data. Calling `fs.statSync`/`readdirSync` inside
 * a helper would block the event loop (and every other connection) on each
 * request. Instead, every render gets an `io` store in the Handlebars data frame:
 * a helper asks `io.get(key, loader)`. If the value is already resolved it is
 * returned; otherwise the loader is recorded as pending and the helper returns
 * `undefined` (rendered as empty). After each pass the pending loaders are awaited
 * with the async `fs/promises` API and the template is rendered again, until a
 * pass leaves nothing pending or MAX_PASSES is reached.
 *
 * A template without I/O helpers renders exactly once. Helpers have no side
 * effects, so repeated passes are safe. Rejected alternatives: scanning the
 * template source for literal helper arguments (misses dynamic arguments) and a
 * TTL/mtime cache (the first request after a change still needs sync I/O or
 * serves stale output, and needs invalidation).
 *
 * Bounds: at most MAX_IO_OPS distinct operations per render, directory listings
 * read at most MAX_DIR_ENTRIES entries. All paths go through `resolveSafePath`
 * (no traversal, symlinks or reserved names, nothing outside public/).
 */
import fs from 'fs/promises';
import path from 'path';
import Handlebars from 'handlebars';
import logger from '../config/logger.ts';
import { resolveSafePath, isReservedPart, sanitizeLabel } from '../utils/safe-path.ts';

export const MAX_INCLUDE_DEPTH = 4;
export const MAX_PASSES = MAX_INCLUDE_DEPTH + 2;
export const MAX_IO_OPS = 64;
export const MAX_DIR_ENTRIES = 1000;
export const TEMPLATE_CACHE_MAX = 256;
export const MAX_INCLUDES = 32;
export const MAX_INCLUDE_BYTES = 64 * 1024;
export const MAX_FEED_LIMIT = 200;
export const DEFAULT_FEED_LIMIT = 50;
const FEED_TITLE_BYTES = 4096;

export interface FileTimes {
  mtime: Date;
  birthtime: Date;
}
export interface DirEntry extends FileTimes {
  name: string;
}

export interface Io {
  /** Returns the resolved value for `key`, or undefined while it is pending (or over the cap). */
  get<T>(key: string, loader: () => Promise<T>): T | undefined;
  /** True when loaders were requested that have not been awaited yet. */
  hasPending(): boolean;
  /** Awaits every pending loader. Loader failures resolve to null. */
  settle(): Promise<void>;
}

export function createIo(maxOps = MAX_IO_OPS): Io {
  const resolved = new Map<string, unknown>();
  const pending = new Map<string, () => Promise<unknown>>();
  let warned = false;
  return {
    get<T>(key: string, loader: () => Promise<T>): T | undefined {
      if (resolved.has(key)) return resolved.get(key) as T;
      if (pending.has(key)) return undefined;
      if (resolved.size + pending.size >= maxOps) {
        if (!warned) {
          warned = true;
          logger.warn(`Template exceeded ${maxOps} I/O operations in one render; extra operations ignored`);
        }
        return undefined;
      }
      pending.set(key, loader);
      return undefined;
    },
    hasPending: () => pending.size > 0,
    async settle() {
      const batch = [...pending];
      pending.clear();
      await Promise.all(
        batch.map(async ([key, loader]) => {
          try {
            resolved.set(key, await loader());
          } catch {
            resolved.set(key, null);
          }
        })
      );
    },
  };
}

/** Strips leading and trailing slashes so URL-style paths become safe-path input. */
export const toRel = (p: string): string => p.replace(/^\/+/, '').replace(/\/+$/, '');

/** mtime/birthtime of a file or directory under public/, or null if rejected or missing. */
export async function statTimes(rel: string): Promise<FileTimes | null> {
  try {
    const { full } = await resolveSafePath(toRel(rel), { mustExist: true });
    const st = await fs.lstat(full);
    return { mtime: st.mtime, birthtime: st.birthtime };
  } catch {
    return null;
  }
}

/**
 * Regular, non-reserved, non-symlink files of a directory (at most MAX_DIR_ENTRIES), or null.
 * With `suffix`, only names ending in it are considered, and only those are `lstat`ed.
 */
export async function listDir(rel: string, suffix = ''): Promise<DirEntry[] | null> {
  try {
    const { full } = await resolveSafePath(toRel(rel), { mustExist: true });
    if (!(await fs.lstat(full)).isDirectory()) return null;
    const dirents = await fs.readdir(full, { withFileTypes: true });
    const names = dirents
      .filter((d) => d.isFile() && !isReservedPart(d.name) && d.name.endsWith(suffix))
      .map((d) => d.name)
      .sort()
      .slice(0, MAX_DIR_ENTRIES);
    const entries = await Promise.all(
      names.map(async (name): Promise<DirEntry | null> => {
        try {
          const st = await fs.lstat(path.join(full, name));
          if (st.isSymbolicLink() || !st.isFile()) return null;
          return { name, mtime: st.mtime, birthtime: st.birthtime };
        } catch {
          return null;
        }
      })
    );
    return entries.filter((e): e is DirEntry => e !== null);
  } catch {
    return null;
  }
}
/** Reads a `.gmi`/`.hbs` fragment (at most MAX_INCLUDE_BYTES, utf-8) under public/, or null. */
export async function loadFragment(rel: string): Promise<string | null> {
  try {
    const clean = toRel(rel);
    if (!/\.(gmi|hbs)$/.test(clean)) return null;
    const { full } = await resolveSafePath(clean, { mustExist: true });
    const st = await fs.lstat(full);
    if (!st.isFile() || st.size > MAX_INCLUDE_BYTES) return null;
    return await fs.readFile(full, 'utf-8');
  } catch {
    return null;
  }
}

export interface FeedEntry {
  name: string;
  mtime: Date;
  title: string;
}

/** Newest-first `.gmi` files of a directory (index.gmi excluded) with their titles, or null. */
export async function loadFeed(rel: string, limit: number): Promise<FeedEntry[] | null> {
  const dir = toRel(rel);
  const entries = await listDir(dir, '.gmi');
  if (!entries) return null;
  const picked = entries
    .filter((e) => e.name.endsWith('.gmi') && e.name !== 'index.gmi')
    .sort((a, b) => b.mtime.getTime() - a.mtime.getTime() || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .slice(0, Math.max(0, Math.min(limit, MAX_FEED_LIMIT)));
  return Promise.all(
    picked.map(async (e) => ({ name: e.name, mtime: e.mtime, title: await readTitle(dir ? `${dir}/${e.name}` : e.name, e.name) }))
  );
}

/** First `# ` heading within the first 4 KiB of the file, else the filename without `.gmi`. */
async function readTitle(rel: string, name: string): Promise<string> {
  const fallback = name.replace(/\.gmi$/, '');
  try {
    const { full } = await resolveSafePath(rel, { mustExist: true });
    const fh = await fs.open(full, 'r');
    try {
      const buf = Buffer.alloc(FEED_TITLE_BYTES);
      const { bytesRead } = await fh.read(buf, 0, FEED_TITLE_BYTES, 0);
      const m = /^# +(.+)$/m.exec(buf.subarray(0, bytesRead).toString('utf-8'));
      return (m && sanitizeLabel(m[1])) || fallback;
    } finally {
      await fh.close();
    }
  } catch {
    return fallback;
  }
}

/** Compiled templates keyed by `cacheKey`; reused only while the source is unchanged. */
const templateCache = new Map<string, { src: string; fn: HandlebarsTemplateDelegate }>();

/** Compiles `src` through the shared cache (the key is reused only while `src` is unchanged). */
export function compileCached(cacheKey: string, src: string): HandlebarsTemplateDelegate {
  const hit = templateCache.get(cacheKey);
  if (hit?.src === src) return hit.fn;
  const fn = Handlebars.compile(src);
  if (templateCache.size >= TEMPLATE_CACHE_MAX) templateCache.clear();
  templateCache.set(cacheKey, { src, fn });
  return fn;
}

/** Handlebars data frame for one pass: `includes` is the per-pass include counter. */
const makeFrame = (data: Record<string, unknown>, io: Io) => ({ root: data, io, depth: 0, includes: { count: 0 } });

/**
 * Renders `src` with `data`, resolving helper I/O across up to MAX_PASSES passes.
 * Throws on compile/render errors (the caller decides the fallback).
 */
export async function renderTemplate(
  cacheKey: string,
  src: string,
  data: Record<string, unknown>,
  io: Io = createIo()
): Promise<string> {
  let entry = templateCache.get(cacheKey);
  const cached = entry?.src === src;
  if (!entry || !cached) entry = { src, fn: Handlebars.compile(src) };
  let out = '';
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    out = entry.fn(data, { data: makeFrame(data, io) });
    if (!io.hasPending()) break;
    await io.settle();
    if (pass === MAX_PASSES - 1) out = entry.fn(data, { data: makeFrame(data, io) });
  }
  // Handlebars compiles lazily: only cache a template once a render succeeded.
  if (!cached) {
    if (templateCache.size >= TEMPLATE_CACHE_MAX) templateCache.clear();
    templateCache.set(cacheKey, entry);
  }
  return out;
}
