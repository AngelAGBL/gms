import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { TMP_PREFIX } from '../constants.ts';
import { config } from '../config/server.ts';
import { MAX_DEPTH, MAX_PATH_BYTES, MAX_SEGMENT_BYTES, splitSafeSegments } from '../utils/safe-path.ts';

const KILL_GRACE_MS = 2000;
const BLOCK = 512;
const MIN_UNPACKED = 16 * 1024 * 1024;
const MAX_LONGNAME = 4096;
const MAX_PAX = 64 * 1024;
const XZ_MAGIC = Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);

export type ImportErrorCode =
  | 'NOT_XZ'
  | 'CORRUPT'
  | 'TRUNCATED'
  | 'BAD_TAR'
  | 'BAD_TYPE'
  | 'BAD_PATH'
  | 'DUPLICATE'
  | 'CONFLICT'
  | 'TOO_BIG'
  | 'RATIO'
  | 'TOO_MANY'
  | 'TIMEOUT'
  | 'ABORTED'
  | 'IO'
  | 'BUSY'
  | 'CONFIRM'
  | 'MISMATCH'
  | 'EXPIRED'
  | 'NO_ARCHIVE'
  | 'NOT_ANALYZED'
  | 'BLOCKED'
  | 'BACKUP'
  | 'BACKUP_BUSY'
  | 'ROLLED_BACK'
  | 'ROLLBACK_FAILED'
  | 'BAD_NAME'
  | 'NOT_FOUND';

/** Failure while reading an archive. `entryIndex` is the 0-based header index (-1 when not tied to one). Never carries names. */
export class ImportError extends Error {
  code: ImportErrorCode;
  entryIndex: number;
  constructor(code: ImportErrorCode, entryIndex = -1) {
    super(code);
    this.code = code;
    this.entryIndex = entryIndex;
  }
}

export interface ImportLimits {
  /** Size of the .tar.xz file, used by the ratio rule. */
  compressedSize: number;
  maxUnpackedBytes: number;
  maxFileBytes: number;
  maxEntries: number;
  maxRatio: number;
  /** Time cap of one xz pass. */
  timeoutMs: number;
  /** Extract `+name`, `.styles.*` and `.matchers.*` instead of skipping them. */
  allowRoute: boolean;
}

/** Effective unpacked limit `min(maxUnpackedBytes, max(16 MiB, compressedSize * maxRatio))` and the code to report when exceeded. */
export function computeUnpackedLimit(
  compressedSize: number,
  limits: Pick<ImportLimits, 'maxUnpackedBytes' | 'maxRatio'>
): { limit: number; code: 'RATIO' | 'TOO_BIG' } {
  const byRatio = Math.max(MIN_UNPACKED, compressedSize * limits.maxRatio);
  if (byRatio < limits.maxUnpackedBytes) return { limit: byRatio, code: 'RATIO' };
  return { limit: limits.maxUnpackedBytes, code: 'TOO_BIG' };
}

/** Cap on the total bytes read from xz: data limit plus header/padding overhead plus 1 MiB. */
export function streamByteCap(limits: ImportLimits): number {
  return computeUnpackedLimit(limits.compressedSize, limits).limit + limits.maxEntries * 1536 + 1024 * 1024;
}

export type SkipReason = 'RESERVED_ROUTE' | 'ADMIN_ROOT' | 'TEMP' | 'ROOT';

export type ImportPathResult =
  | { kind: 'ok'; path: string; segments: string[] }
  | { kind: 'skip'; reason: SkipReason; path: string }
  | { kind: 'invalid'; reason: string };

const BAD_CHARS = /[\u0000-\u001F\u007F-\u009F\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069\\]/;
const isRouteName = (n: string) => n.startsWith('+') || /^\.(styles|matchers)\.(ts|js|mjs)$/.test(n);

/**
 * Applies the path rules to a raw archive path. Structural problems are `invalid` and checked on
 * the whole path first; policy skips come after. One leading `./` run and (for directories) one
 * trailing `/` are stripped. `isDir` marks directory entries.
 */
export function classifyImportPath(
  raw: string,
  opts: { allowRoute: boolean; isDir?: boolean; adminPath?: string | null }
): ImportPathResult {
  if (typeof raw !== 'string' || raw === '') return { kind: 'invalid', reason: 'EMPTY' };
  if (raw.startsWith('/')) return { kind: 'invalid', reason: 'ABSOLUTE' };
  let p = raw;
  while (p.startsWith('./')) p = p.slice(2);
  if (opts.isDir && p.endsWith('/')) p = p.slice(0, -1);
  if (p === '') {
    return opts.isDir ? { kind: 'skip', reason: 'ROOT', path: '' } : { kind: 'invalid', reason: 'EMPTY' };
  }
  if (BAD_CHARS.test(p) || p.includes('\uFFFD')) return { kind: 'invalid', reason: 'CHARS' };
  if (Buffer.byteLength(p, 'utf-8') > MAX_PATH_BYTES) return { kind: 'invalid', reason: 'TOO_LONG' };
  const parts = p.split('/');
  if (parts.length > MAX_DEPTH + 2) return { kind: 'invalid', reason: 'TOO_DEEP' };
  for (const seg of parts) {
    if (seg === '' || seg === '.' || seg === '..') return { kind: 'invalid', reason: 'SEGMENT' };
    if (Buffer.byteLength(seg, 'utf-8') > MAX_SEGMENT_BYTES) return { kind: 'invalid', reason: 'TOO_LONG' };
  }
  let segments: string[];
  try {
    segments = splitSafeSegments(p, { allowReserved: true, maxDepth: MAX_DEPTH + 2 });
  } catch {
    return { kind: 'invalid', reason: 'PATH' };
  }
  const reserved = opts.adminPath !== undefined ? opts.adminPath : config.adminPanelDisabled ? null : config.adminPath;
  if (reserved !== null && segments[0].toLowerCase() === reserved.toLowerCase()) return { kind: 'skip', reason: 'ADMIN_ROOT', path: p };
  if (segments.some((s) => s.startsWith(TMP_PREFIX))) return { kind: 'skip', reason: 'TEMP', path: p };
  if (!opts.allowRoute && segments.some(isRouteName)) return { kind: 'skip', reason: 'RESERVED_ROUTE', path: p };
  return { kind: 'ok', path: p, segments };
}

export interface TarSink {
  dir(path: string, index: number): void | Promise<void>;
  fileStart(path: string, size: number, index: number): void | Promise<void>;
  fileData(chunk: Buffer): void | Promise<void>;
  fileEnd(): void | Promise<void>;
  skipped(reason: SkipReason, path: string, isDir: boolean, size: number, index: number): void | Promise<void>;
}

export interface ParseProgress {
  /** Set once the two end blocks were read. */
  ended: boolean;
}

export interface ParseSummary {
  /** Headers read, including metadata records. */
  entries: number;
  files: number;
  dirs: number;
  skipped: number;
  /** Sum of declared sizes of data entries (files, including skipped ones). */
  bytes: number;
}

/** Pull reader over an async chunk source. */
class Reader {
  private it: AsyncIterator<Buffer>;
  private buf: Buffer = Buffer.alloc(0);
  private done = false;
  index = -1;
  constructor(source: AsyncIterable<Buffer>) {
    this.it = source[Symbol.asyncIterator]();
  }
  private async fill(): Promise<boolean> {
    if (this.done) return false;
    const r = await this.it.next();
    if (r.done) {
      this.done = true;
      return false;
    }
    this.buf = this.buf.length ? Buffer.concat([this.buf, r.value]) : r.value;
    return true;
  }
  /** Exactly n bytes; null when the source ended before the first byte; TRUNCATED when it ended inside. */
  async take(n: number): Promise<Buffer | null> {
    while (this.buf.length < n) {
      if (!(await this.fill())) {
        if (this.buf.length === 0) return null;
        throw new ImportError('TRUNCATED', this.index);
      }
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }
  async *data(n: number): AsyncGenerator<Buffer> {
    let left = n;
    while (left > 0) {
      if (this.buf.length === 0 && !(await this.fill())) throw new ImportError('TRUNCATED', this.index);
      const k = Math.min(left, this.buf.length);
      const out = this.buf.subarray(0, k);
      this.buf = this.buf.subarray(k);
      left -= k;
      yield out;
    }
  }
  async skip(n: number): Promise<void> {
    for await (const _ of this.data(n)) void _;
  }
  /** Everything after the end blocks must be zero bytes. */
  async expectZeros(): Promise<void> {
    for (;;) {
      if (this.buf.some((b) => b !== 0)) throw new ImportError('BAD_TAR', this.index);
      this.buf = Buffer.alloc(0);
      if (!(await this.fill())) return;
    }
  }
  async close(): Promise<void> {
    try {
      await this.it.return?.();
    } catch {
      /* the source already failed */
    }
  }
}

const isZero = (b: Buffer) => {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
};

/** Strict octal field (digits, optional surrounding spaces/NULs). Base-256 and anything else is rejected. */
function parseOctal(field: Buffer, index: number, leadingSpaces = false): number {
  if (field[0] & 0x80) throw new ImportError('BAD_TAR', index);
  let s = field.toString('latin1').replace(/[\0 ]+$/, '');
  if (leadingSpaces) s = s.replace(/^ +/, '');
  if (!/^[0-7]{1,12}$/.test(s)) throw new ImportError('BAD_TAR', index);
  return parseInt(s, 8);
}

const decoder = new TextDecoder('utf-8', { fatal: true });
function decodeUtf8(b: Buffer, index: number): string {
  try {
    return decoder.decode(b);
  } catch {
    throw new ImportError('BAD_PATH', index);
  }
}

/** NUL-terminated string field: bytes after the first NUL must be NUL. */
function cString(b: Buffer, index: number): Buffer {
  let end = b.indexOf(0);
  if (end === -1) end = b.length;
  for (let i = end; i < b.length; i++) if (b[i] !== 0) throw new ImportError('BAD_TAR', index);
  return b.subarray(0, end);
}

function parsePax(data: Buffer, index: number): { path?: string; size?: number } {
  const out: { path?: string; size?: number } = {};
  let pos = 0;
  while (pos < data.length) {
    const sp = data.indexOf(0x20, pos);
    if (sp === -1) throw new ImportError('BAD_TAR', index);
    const lenStr = data.toString('latin1', pos, sp);
    if (!/^[1-9][0-9]{0,6}$/.test(lenStr)) throw new ImportError('BAD_TAR', index);
    const len = Number(lenStr);
    if (pos + len > data.length || len < sp - pos + 4 || data[pos + len - 1] !== 0x0a) {
      throw new ImportError('BAD_TAR', index);
    }
    const rec = data.subarray(sp + 1, pos + len - 1);
    const eq = rec.indexOf(0x3d);
    if (eq < 1) throw new ImportError('BAD_TAR', index);
    const key = decodeUtf8(rec.subarray(0, eq), index);
    const value = rec.subarray(eq + 1);
    if (key.startsWith('GNU.sparse.')) throw new ImportError('BAD_TYPE', index);
    if (key === 'path') out.path = decodeUtf8(value, index);
    else if (key === 'size') {
      const s = value.toString('latin1');
      if (!/^[0-9]{1,15}$/.test(s)) throw new ImportError('BAD_TAR', index);
      out.size = Number(s);
    }
    pos += len;
  }
  return out;
}

/**
 * Parses a tar stream (ustar, GNU long names, pax) and reports entries to `sink`. Only regular
 * files and directories are accepted; anything else, any malformed header and any limit overflow
 * throws ImportError. Declared sizes are checked before a file's data is read.
 */
export async function parseTar(
  source: AsyncIterable<Buffer>,
  sink: TarSink,
  limits: ImportLimits,
  progress?: ParseProgress
): Promise<ParseSummary> {
  const { limit, code: limitCode } = computeUnpackedLimit(limits.compressedSize, limits);
  const r = new Reader(source);
  const summary: ParseSummary = { entries: 0, files: 0, dirs: 0, skipped: 0, bytes: 0 };
  const kinds = new Map<string, 'f' | 'd'>();
  const implicit = new Set<string>();
  let longName: string | null = null;
  let pax: { path?: string; size?: number } | null = null;
  try {
    for (;;) {
      const h = await r.take(BLOCK);
      if (h === null) throw new ImportError('TRUNCATED', r.index);
      if (isZero(h)) {
        const h2 = await r.take(BLOCK);
        if (h2 === null) throw new ImportError('TRUNCATED', r.index);
        if (!isZero(h2) || longName !== null || pax !== null) throw new ImportError('BAD_TAR', r.index);
        if (progress) progress.ended = true;
        await r.expectZeros();
        return summary;
      }
      const index = summary.entries++;
      r.index = index;
      if (summary.entries > limits.maxEntries) throw new ImportError('TOO_MANY', index);

      const stored = parseOctal(h.subarray(148, 156), index, true);
      let sum = 0;
      for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
      if (sum !== stored) throw new ImportError('BAD_TAR', index);

      const type = h[156];
      let size = parseOctal(h.subarray(124, 136), index);

      if (type === 0x4c || type === 0x78 || type === 0x67) {
        // GNU long name (L), pax extended (x), pax global (g)
        const max = type === 0x4c ? MAX_LONGNAME : MAX_PAX;
        if (size === 0 || size > max) throw new ImportError('BAD_TAR', index);
        const padded = Math.ceil(size / BLOCK) * BLOCK;
        const body = await r.take(padded);
        if (body === null) throw new ImportError('TRUNCATED', index);
        const content = body.subarray(0, size);
        if (type === 0x4c) {
          if (longName !== null) throw new ImportError('BAD_TAR', index);
          longName = decodeUtf8(cString(content, index), index);
        } else if (type === 0x78) {
          if (pax !== null) throw new ImportError('BAD_TAR', index);
          pax = parsePax(content, index);
        } else {
          parsePax(content, index);
        }
        continue;
      }

      const isFileType = type === 0x30 || type === 0;
      if (!isFileType && type !== 0x35) throw new ImportError('BAD_TYPE', index);

      // Name: ustar prefix only when the magic is exactly "ustar\0".
      let name: string;
      if (pax?.path !== undefined) name = pax.path;
      else if (longName !== null) name = longName;
      else {
        let n = decodeUtf8(cString(h.subarray(0, 100), index), index);
        if (h.toString('latin1', 257, 263) === 'ustar\0') {
          const prefix = decodeUtf8(cString(h.subarray(345, 500), index), index);
          if (prefix !== '') n = `${prefix}/${n}`;
        }
        name = n;
      }
      if (pax?.size !== undefined) size = pax.size;
      longName = null;
      pax = null;

      const isDir = type === 0x35 || (type === 0 && name.endsWith('/'));
      if (isDir && size !== 0) throw new ImportError('BAD_TAR', index);

      const res = classifyImportPath(name, { allowRoute: limits.allowRoute, isDir });
      if (res.kind === 'invalid') throw new ImportError('BAD_PATH', index);

      if (!isDir) {
        if (size > limits.maxFileBytes) throw new ImportError('TOO_BIG', index);
        summary.bytes += size;
        if (summary.bytes > limit) throw new ImportError(limitCode, index);
      }

      if (res.kind === 'skip') {
        if (res.reason !== 'ROOT') {
          summary.skipped++;
          await sink.skipped(res.reason, res.path, isDir, size, index);
        }
        await r.skip(Math.ceil(size / BLOCK) * BLOCK);
        continue;
      }

      const kind = isDir ? 'd' : 'f';
      for (let i = 1; i < res.segments.length; i++) {
        const anc = res.segments.slice(0, i).join('/');
        if (kinds.get(anc) === 'f') throw new ImportError('CONFLICT', index);
        if (!kinds.has(anc)) implicit.add(anc);
      }
      const prev = kinds.get(res.path);
      if (prev !== undefined) throw new ImportError(prev === kind ? 'DUPLICATE' : 'CONFLICT', index);
      if (!isDir && implicit.has(res.path)) throw new ImportError('CONFLICT', index);
      kinds.set(res.path, kind);
      implicit.delete(res.path);

      if (isDir) {
        summary.dirs++;
        await sink.dir(res.path, index);
        continue;
      }
      summary.files++;
      await sink.fileStart(res.path, size, index);
      for await (const chunk of r.data(size)) await sink.fileData(chunk);
      await sink.fileEnd();
      await r.skip(Math.ceil(size / BLOCK) * BLOCK - size);
    }
  } finally {
    await r.close();
  }
}

/**
 * Streams the decompressed bytes of an xz file. Fixed argv, no shell, minimal environment, stdin
 * from the file. The magic bytes are checked first (NOT_XZ). Time cap, abort and the byte cap kill
 * the child (SIGTERM, then SIGKILL after 2 s). A non-zero xz exit is TRUNCATED when `progress`
 * says the tar end was not reached, else CORRUPT.
 */
export async function* readXz(
  archivePath: string,
  limits: ImportLimits,
  signal?: AbortSignal,
  progress?: ParseProgress
): AsyncGenerator<Buffer> {
  if (signal?.aborted) throw new ImportError('ABORTED');
  let head = Buffer.alloc(XZ_MAGIC.length);
  try {
    const fh = await fs.promises.open(archivePath, 'r');
    try {
      const { bytesRead } = await fh.read(head, 0, head.length, 0);
      head = head.subarray(0, bytesRead);
    } finally {
      await fh.close();
    }
  } catch {
    throw new ImportError('IO');
  }
  if (!head.equals(XZ_MAGIC)) throw new ImportError('NOT_XZ');

  const cap = streamByteCap(limits);
  const capCode = computeUnpackedLimit(limits.compressedSize, limits).code;
  const env = { PATH: process.env.PATH ?? '/usr/bin:/bin', LC_ALL: 'C' };
  const child = spawn(
    'xz',
    ['--decompress', '--stdout', '--format=xz', '--memlimit-decompress=256MiB', '-T1'],
    { stdio: ['pipe', 'pipe', 'ignore'], env }
  );
  const input = fs.createReadStream(archivePath);
  let failure: ImportError | null = null;
  const kill = () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    child.kill('SIGTERM');
    setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }, KILL_GRACE_MS).unref();
  };
  const fail = (code: ImportErrorCode) => {
    failure ??= new ImportError(code);
    kill();
  };
  const exited = new Promise<number | null>((resolve) => {
    child.once('close', (code) => resolve(code));
    child.once('error', () => {
      fail('IO');
      resolve(null);
    });
  });
  child.stdin.on('error', () => {});
  input.on('error', () => fail('IO'));
  input.pipe(child.stdin);
  const timer = setTimeout(() => fail('TIMEOUT'), limits.timeoutMs);
  const onAbort = () => fail('ABORTED');
  signal?.addEventListener('abort', onAbort, { once: true });
  let total = 0;
  try {
    for await (const chunk of child.stdout as AsyncIterable<Buffer>) {
      if (failure) throw failure;
      total += chunk.length;
      if (total > cap) {
        fail(capCode);
        throw failure;
      }
      yield chunk;
    }
    const code = await exited;
    if (failure) throw failure;
    if (code !== 0) throw new ImportError(progress?.ended ? 'CORRUPT' : 'TRUNCATED');
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
    input.destroy();
    kill();
  }
}
