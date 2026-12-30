import crypto from 'node:crypto';
import fsSync, { constants as fsc } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { IMPORT_DIR_NAME } from '../constants.ts';
import { config } from '../config/server.ts';
import { BackupError, startBackup, walkSite } from './backup.ts';
import { safeEqual } from './auth.ts';
import {
  ImportError,
  parseTar,
  readXz,
  type ImportLimits,
  type ParseProgress,
  type SkipReason,
  type TarSink,
} from './import-tar.ts';
export { ImportError } from './import-tar.ts';
const BACKUP_RE = /^pre-import-\d{8}-\d{6}\.tar\.xz$/;
const XZ_MAGIC = Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
const SAMPLE_MAX = 20;
const SAMPLE_CUT = 80;
const SWEEP_MS = 60_000;
/** Filesystem moves of the journaled apply. Tests replace them to fail the Nth operation. */
export interface FsOps {
  rename(from: string, to: string): Promise<void>;
  mkdir(p: string, mode: number): Promise<void>;
  unlink(p: string): Promise<void>;
  rmdir(p: string): Promise<void>;
}
/** Replaceable pieces: file system moves, clock and settings (tests only; production uses the defaults). */
export const env = {
  fsOps: {
    rename: (a, b) => fs.rename(a, b),
    mkdir: async (p, mode) => {
      await fs.mkdir(p, { mode });
    },
    unlink: (p) => fs.unlink(p),
    rmdir: (p) => fs.rmdir(p),
  } as FsOps,
  now: () => Date.now(),
  cfg: { ...config.import },
  backupLimits: { maxBytes: config.backupMaxBytes, timeoutMs: config.backupTimeoutMs },
};
export interface Staged {
  size: number;
  stagedAt: number;
}
export interface AnalysisResult {
  status: 'ok' | 'blocked' | 'invalid';
  sha8: string;
  counts: {
    dirs: number;
    files: number;
    bytes: number;
    skipped: number;
    overwrite: number;
    created: number;
    blocked: number;
    skippedByReason: Partial<Record<SkipReason, number>>;
  };
  samples: {
    skipped: string[];
    overwrite: string[];
    created: string[];
    blocked: string[];
  };
  error?: { code: string; index: number };
}
export interface ApplyResult {
  files: number;
  dirs: number;
  bytes: number;
  overwritten: number;
  created: number;
  skipped: number;
}
export interface LastResult {
  at: number;
  code: string;
  result?: ApplyResult;
}
type Busy = 'upload' | 'analyze' | 'apply' | null;
const state: {
  busy: Busy;
  root: string | null;
  staged: Staged | null;
  analysis: (AnalysisResult & { sha: string; allowRoute: boolean }) | null;
  expired: boolean;
  lastResult: LastResult | null;
} = { busy: null, root: null, staged: null, analysis: null, expired: false, lastResult: null };
/** Clears in-memory state (tests). */
export function resetState(): void {
  state.busy = null;
  state.root = null;
  state.staged = null;
  state.analysis = null;
  state.expired = false;
  state.lastResult = null;
}
export function getState() {
  return {
    busy: state.busy,
    staged: state.staged ? { ...state.staged } : null,
    expired: state.expired,
    analysis: state.analysis,
    lastResult: state.lastResult,
  };
}
function lock(kind: Exclude<Busy, null>): void {
  if (state.busy) throw new ImportError('BUSY');
  state.busy = kind;
}
const unlock = () => {
  state.busy = null;
};
const workDir = (root: string) => path.join(root, IMPORT_DIR_NAME);
/** Creates (0700) or validates the work dir: a real directory, never a symlink. */
async function ensureWorkDir(root: string): Promise<string> {
  const d = workDir(root);
  try {
    await fs.mkdir(d, { mode: 0o700 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw new ImportError('IO');
  }
  const st = await fs.lstat(d).catch(() => null);
  if (!st || !st.isDirectory() || st.isSymbolicLink()) throw new ImportError('IO');
  if ((st.mode & 0o077) !== 0) await fs.chmod(d, 0o700);
  return d;
}
async function ensureSub(root: string, name: string): Promise<string> {
  const p = path.join(await ensureWorkDir(root), name);
  try {
    await fs.mkdir(p, { mode: 0o700 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw new ImportError('IO');
  }
  const st = await fs.lstat(p);
  if (!st.isDirectory()) throw new ImportError('IO');
  return p;
}
const journalExists = (root: string) =>
  fs.lstat(path.join(workDir(root), 'journal')).then(
    () => true,
    (e: NodeJS.ErrnoException) => e.code !== 'ENOENT'
  );
const rmAll = (p: string) => fs.rm(p, { recursive: true, force: true });
async function removeStaged(root: string): Promise<void> {
  await fs.rm(path.join(workDir(root), 'archive.tar.xz'), { force: true });
  state.staged = null;
  state.analysis = null;
}
// ---------------------------------------------------------------- upload
export interface UploadHandle {
  fh: fs.FileHandle;
  commit(): Promise<void>;
  abort(): Promise<void>;
}
/** Opens the upload part file and takes the lock. commit() or abort() releases it. */
export async function beginUpload(root: string): Promise<UploadHandle> {
  lock('upload');
  let part = '';
  let fh: fs.FileHandle | null = null;
  try {
    const dir = await ensureWorkDir(root);
    part = path.join(dir, `upload-${crypto.randomBytes(8).toString('hex')}.part`);
    fh = await fs.open(part, fsc.O_CREAT | fsc.O_EXCL | fsc.O_RDWR | fsc.O_NOFOLLOW, 0o600);
  } catch (e) {
    unlock();
    throw e instanceof ImportError ? e : new ImportError('IO');
  }
  const handle = fh;
  let done = false;
  const finish = async (): Promise<void> => {
    done = true;
    await handle.close().catch(() => {});
  };
  return {
    fh: handle,
    async commit() {
      if (done) throw new ImportError('IO');
      try {
        await handle.sync();
        const head = Buffer.alloc(XZ_MAGIC.length);
        const { bytesRead } = await handle.read(head, 0, head.length, 0);
        const size = (await handle.stat()).size;
        await finish();
        if (bytesRead !== XZ_MAGIC.length || !head.equals(XZ_MAGIC)) {
          await fs.unlink(part).catch(() => {});
          throw new ImportError('NOT_XZ');
        }
        await fs.chmod(part, 0o600);
        await fs.rename(part, path.join(workDir(root), 'archive.tar.xz'));
        state.root = root;
        state.staged = { size, stagedAt: env.now() };
        state.analysis = null;
        state.expired = false;
      } catch (e) {
        await finish();
        await fs.unlink(part).catch(() => {});
        throw e instanceof ImportError ? e : new ImportError('IO');
      } finally {
        unlock();
      }
    },
    async abort() {
      if (done) return;
      await finish();
      await fs.unlink(part).catch(() => {});
      unlock();
    },
  };
}
// ---------------------------------------------------------------- expiry
/** The staged archive, or null. An expired one is deleted (unless a pass is running and `held` is false). */
export function getStaged(held = false): Staged | null {
  const s = state.staged;
  if (!s) return null;
  if (env.now() - s.stagedAt <= env.cfg.stageTtlMs) return { ...s };
  if ((state.busy && !held) || !state.root) return null;
  fsSync.rmSync(path.join(workDir(state.root), 'archive.tar.xz'), { force: true });
  state.staged = null;
  state.analysis = null;
  state.expired = true;
  return null;
}
/** Checks the expiry every 60 s while no pass is running. */
export function startSweeper(): NodeJS.Timeout {
  const t = setInterval(() => {
    if (!state.busy) getStaged();
  }, SWEEP_MS);
  t.unref();
  return t;
}
function requireStaged(): Staged {
  const s = getStaged(true);
  if (s) return s;
  throw new ImportError(state.expired ? 'EXPIRED' : 'NO_ARCHIVE');
}
// ---------------------------------------------------------------- shared helpers
const printable = (s: string) => s.replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '?').slice(0, SAMPLE_CUT);
/** Effective route-file permission: callers pass the env flag AND root AND ADMIN_CODE_EDIT; the bare env flag is the default. */
export interface RouteOpts {
  allowRoute?: boolean;
}
function limitsFor(size: number, allowRoute: boolean): ImportLimits {
  const c = env.cfg;
  return {
    compressedSize: size,
    maxUnpackedBytes: c.maxUnpackedBytes,
    maxFileBytes: c.maxFileBytes,
    maxEntries: c.maxEntries,
    maxRatio: c.maxRatio,
    timeoutMs: c.timeoutMs,
    allowRoute,
  };
}
async function sha256File(file: string, signal?: AbortSignal): Promise<string> {
  const h = crypto.createHash('sha256');
  const stream = fsSync.createReadStream(file, { signal });
  try {
    for await (const chunk of stream) h.update(chunk as Buffer);
  } catch {
    throw new ImportError(signal?.aborted ? 'ABORTED' : 'IO');
  }
  return h.digest('hex');
}
type Target = 'new' | 'overwrite' | 'exists' | 'blocked';
/** lstat of every component of `segments` under `root`: what writing a file or dir there would do. */
async function inspectTarget(root: string, segments: string[], isDir: boolean): Promise<Target> {
  let cur = root;
  for (let i = 0; i < segments.length; i++) {
    cur = path.join(cur, segments[i]);
    let st;
    try {
      st = await fs.lstat(cur);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return 'new';
      return 'blocked';
    }
    if (st.isSymbolicLink()) return 'blocked';
    const last = i === segments.length - 1;
    if (!last) {
      if (!st.isDirectory()) return 'blocked';
      continue;
    }
    if (isDir) return st.isDirectory() ? 'exists' : 'blocked';
    return st.isFile() ? 'overwrite' : 'blocked';
  }
  return 'new';
}
// ---------------------------------------------------------------- analysis
/** Dry run: parses the staged archive, writes nothing outside the work dir. Result is cached per archive. */
export async function analyze(root: string, signal?: AbortSignal, opts: RouteOpts = {}): Promise<AnalysisResult> {
  lock('analyze');
  try {
    const allowRoute = opts.allowRoute ?? env.cfg.allowRouteFiles;
    const staged = requireStaged();
    // The cached analysis is only valid for the route-file permission it was computed with.
    if (state.analysis && state.analysis.allowRoute === allowRoute) return state.analysis;
    const file = path.join(workDir(root), 'archive.tar.xz');
    const res: AnalysisResult & { sha: string; allowRoute: boolean } = {
      sha: '',
      allowRoute,
      status: 'ok',
      sha8: '',
      counts: { dirs: 0, files: 0, bytes: 0, skipped: 0, overwrite: 0, created: 0, blocked: 0, skippedByReason: {} },
      samples: { skipped: [], overwrite: [], created: [], blocked: [] },
    };
    const sample = (list: string[], name: string) => {
      if (list.length < SAMPLE_MAX) list.push(printable(name));
    };
    const target = async (p: string, isDir: boolean) => {
      const r = await inspectTarget(root, p.split('/'), isDir);
      if (r === 'blocked') {
        res.counts.blocked++;
        sample(res.samples.blocked, p);
      } else if (r === 'overwrite') {
        res.counts.overwrite++;
        sample(res.samples.overwrite, p);
      } else if (r === 'new' && !isDir) {
        res.counts.created++;
        sample(res.samples.created, p);
      }
    };
    const sink: TarSink = {
      async dir(p) {
        res.counts.dirs++;
        await target(p, true);
      },
      async fileStart(p, size) {
        res.counts.files++;
        res.counts.bytes += size;
        await target(p, false);
      },
      fileData() {},
      fileEnd() {},
      skipped(reason, p) {
        res.counts.skipped++;
        res.counts.skippedByReason[reason] = (res.counts.skippedByReason[reason] ?? 0) + 1;
        sample(res.samples.skipped, `${reason} ${p}`);
      },
    };
    const progress: ParseProgress = { ended: false };
    const limits = limitsFor(staged.size, allowRoute);
    try {
      const [sha] = await Promise.all([
        sha256File(file, signal),
        parseTar(readXz(file, limits, signal, progress), sink, limits, progress),
      ]);
      res.sha = sha;
      res.sha8 = sha.slice(0, 8);
      if (res.counts.blocked > 0) res.status = 'blocked';
    } catch (e) {
      if (!(e instanceof ImportError)) throw new ImportError('IO');
      if (e.code === 'ABORTED') throw e;
      res.status = 'invalid';
      res.error = { code: e.code, index: e.entryIndex };
      res.sha = '';
    }
    state.analysis = res;
    return res;
  } finally {
    unlock();
  }
}
// ---------------------------------------------------------------- apply
const pad2 = (n: number) => String(n).padStart(2, '0');
function stamp(d: Date): string {
  return `${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}-${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}`;
}
/** Creates each missing directory step by step without following symlinks. */
async function mkdirsNoFollow(base: string, segments: string[]): Promise<void> {
  let cur = base;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    const st = await fs.lstat(cur).catch((e: NodeJS.ErrnoException) => {
      if (e.code === 'ENOENT') return null;
      throw e;
    });
    if (st === null) await fs.mkdir(cur, { mode: 0o755 });
    else if (!st.isDirectory() || st.isSymbolicLink()) throw new ImportError('IO');
  }
}
interface Extracted {
  files: { path: string; size: number }[];
  dirs: string[];
  bytes: number;
}
function stageSink(stage: string, out: Extracted): { sink: TarSink; closeOpen(): Promise<void> } {
  let fh: fs.FileHandle | null = null;
  let want = 0;
  let got = 0;
  return {
    async closeOpen() {
      await fh?.close().catch(() => {});
      fh = null;
    },
    sink: {
      async dir(p) {
        await mkdirsNoFollow(stage, p.split('/'));
        out.dirs.push(p);
      },
      async fileStart(p, size) {
        const segs = p.split('/');
        await mkdirsNoFollow(stage, segs.slice(0, -1));
        fh = await fs.open(path.join(stage, p), fsc.O_CREAT | fsc.O_EXCL | fsc.O_WRONLY | fsc.O_NOFOLLOW, 0o644);
        await fh.chmod(0o644);
        want = size;
        got = 0;
        out.files.push({ path: p, size });
      },
      async fileData(chunk) {
        let off = 0;
        while (off < chunk.length) {
          const { bytesWritten } = await fh!.write(chunk, off, chunk.length - off);
          off += bytesWritten;
        }
        got += chunk.length;
      },
      async fileEnd() {
        if (got !== want) throw new ImportError('BAD_TAR');
        await fh!.close();
        fh = null;
        out.bytes += want;
      },
      skipped() {},
    },
  };
}
/** Walks the stage with lstat: only regular single-link files and directories are allowed. */
async function verifyStage(stage: string, work: string, want: Extracted): Promise<{ files: string[]; dirs: string[] }> {
  const realWork = await fs.realpath(work);
  const realStage = await fs.realpath(stage);
  if (!realStage.startsWith(realWork + path.sep)) throw new ImportError('IO');
  const files: string[] = [];
  const dirs: string[] = [];
  let bytes = 0;
  const visit = async (rel: string) => {
    const names = (await fs.readdir(path.join(stage, rel))).sort();
    for (const n of names) {
      const r = rel ? `${rel}/${n}` : n;
      const st = await fs.lstat(path.join(stage, r));
      if (st.isSymbolicLink()) throw new ImportError('IO');
      if (st.isDirectory()) {
        dirs.push(r);
        await visit(r);
      } else if (st.isFile() && st.nlink === 1) {
        files.push(r);
        bytes += st.size;
      } else throw new ImportError('IO');
    }
  };
  await visit('');
  const wantFiles = new Set(want.files.map((f) => f.path));
  if (files.length !== want.files.length || bytes !== want.bytes || !files.every((f) => wantFiles.has(f))) {
    throw new ImportError('IO');
  }
  const have = new Set(dirs);
  if (!want.dirs.every((d) => have.has(d))) throw new ImportError('IO');
  return { files, dirs };
}
async function listBackupNames(root: string): Promise<string[]> {
  try {
    return (await fs.readdir(path.join(workDir(root), 'backups'))).filter((n) => BACKUP_RE.test(n)).sort().reverse();
  } catch {
    return [];
  }
}
/** Streams a tar.xz of the current site to backups/ (opened wx, 0600) and applies the retention. */
async function preApplyBackup(root: string): Promise<void> {
  const dir = await ensureSub(root, 'backups');
  const walk = await walkSite(root).catch(() => {
    throw new ImportError('BACKUP');
  });
  let when = env.now();
  let file = '';
  let sink: fsSync.WriteStream | null = null;
  for (let i = 0; i < 10 && !sink; i++, when += 1000) {
    file = path.join(dir, `pre-import-${stamp(new Date(when))}.tar.xz`);
    const fd = await fs.open(file, fsc.O_CREAT | fsc.O_EXCL | fsc.O_WRONLY | fsc.O_NOFOLLOW, 0o600).catch((e: NodeJS.ErrnoException) => {
      if (e.code === 'EEXIST') return null;
      throw new ImportError('BACKUP');
    });
    if (fd) sink = fd.createWriteStream();
  }
  if (!sink) throw new ImportError('BACKUP');
  try {
    await startBackup(sink, root, walk.entries, env.backupLimits, () => {});
    await new Promise<void>((resolve, reject) => {
      sink!.once('error', reject);
      sink!.once('close', () => resolve());
      sink!.end();
    });
  } catch (e) {
    sink.destroy();
    await fs.unlink(file).catch(() => {});
    throw new ImportError(e instanceof BackupError && e.code === 'BUSY' ? 'BACKUP_BUSY' : 'BACKUP');
  }
  for (const old of (await listBackupNames(root)).slice(env.cfg.keepBackups)) {
    await fs.unlink(path.join(dir, old)).catch(() => {});
  }
}
/** Undoes a journal in reverse. Lines without a final newline were never acted upon and are ignored. */
async function undoJournal(root: string): Promise<void> {
  const work = workDir(root);
  const text = await fs.readFile(path.join(work, 'journal'), 'utf-8').catch(() => '');
  const lines = text.split('\n').slice(0, -1);
  if (lines.includes('COMMIT')) return;
  for (const line of lines.reverse()) {
    const kind = line[0];
    const rest = line.slice(2);
    if (kind === 'P') {
      const staged = await fs.lstat(path.join(work, 'stage', rest)).catch(() => null);
      if (staged === null) await env.fsOps.unlink(path.join(root, rest)).catch(ignoreMissing);
    } else if (kind === 'B') {
      const sp = rest.indexOf(' ');
      const n = rest.slice(0, sp);
      const rel = rest.slice(sp + 1);
      if (!/^\d+$/.test(n)) throw new ImportError('ROLLBACK_FAILED');
      const from = path.join(work, 'trash', n);
      if (await fs.lstat(from).catch(() => null)) await env.fsOps.rename(from, path.join(root, rel));
    } else if (kind === 'D') {
      await env.fsOps.rmdir(path.join(root, rest)).catch((e: NodeJS.ErrnoException) => {
        if (e.code !== 'ENOENT' && e.code !== 'ENOTEMPTY') throw e;
      });
    }
  }
}
const ignoreMissing = (e: NodeJS.ErrnoException) => {
  if (e.code !== 'ENOENT') throw e;
};
async function fsyncDir(p: string): Promise<void> {
  const fh = await fs.open(p, fsc.O_RDONLY | fsc.O_DIRECTORY);
  try {
    await fh.sync();
  } finally {
    await fh.close();
  }
}
async function journaledMerge(
  root: string,
  work: string,
  stage: string,
  tree: { files: string[]; dirs: string[] }
): Promise<{ overwritten: number }> {
  const journalPath = path.join(work, 'journal');
  const trash = await ensureSub(root, 'trash');
  // Preflight: nothing is changed if any target clashes now.
  for (const d of tree.dirs) if ((await inspectTarget(root, d.split('/'), true)) === 'blocked') throw new ImportError('BLOCKED');
  for (const f of tree.files) if ((await inspectTarget(root, f.split('/'), false)) === 'blocked') throw new ImportError('BLOCKED');
  const jh = await fs.open(journalPath, fsc.O_CREAT | fsc.O_EXCL | fsc.O_WRONLY | fsc.O_NOFOLLOW, 0o600);
  await fsyncDir(work).catch(() => {});
  const touched = new Set<string>([work, trash, stage]);
  let overwritten = 0;
  const log = async (line: string) => {
    await jh.write(line + '\n');
    await jh.sync();
  };
  try {
    const ensureDirs = async (segs: string[]) => {
      let cur = '';
      for (const s of segs) {
        cur = cur ? `${cur}/${s}` : s;
        const abs = path.join(root, cur);
        const st = await fs.lstat(abs).catch(() => null);
        if (st === null) {
          await log(`D ${cur}`);
          await env.fsOps.mkdir(abs, 0o755);
        } else if (!st.isDirectory()) throw new ImportError('BLOCKED');
      }
    };
    for (const d of tree.dirs) await ensureDirs(d.split('/'));
    for (const f of tree.files) {
      const segs = f.split('/');
      await ensureDirs(segs.slice(0, -1));
      const abs = path.join(root, f);
      const st = await fs.lstat(abs).catch(() => null);
      if (st !== null) {
        if (!st.isFile()) throw new ImportError('BLOCKED');
        const n = ++overwritten;
        await log(`B ${n} ${f}`);
        await env.fsOps.rename(abs, path.join(trash, String(n)));
      }
      await log(`P ${f}`);
      await env.fsOps.rename(path.join(stage, f), abs);
      touched.add(path.dirname(abs)).add(path.dirname(path.join(stage, f)));
    }
    for (const d of touched) await fsyncDir(d).catch(() => {});
    await log('COMMIT');
  } catch (e) {
    await jh.close().catch(() => {});
    try {
      await undoJournal(root);
    } catch {
      throw new ImportError('ROLLBACK_FAILED');
    }
    await rmAll(stage).catch(() => {});
    await rmAll(trash).catch(() => {});
    await fs.rm(journalPath, { force: true });
    throw new ImportError(e instanceof ImportError && e.code === 'BLOCKED' ? 'BLOCKED' : 'ROLLED_BACK');
  }
  await jh.close().catch(() => {});
  return { overwritten };
}
/**
 * Applies the analyzed archive as a merge. Needs the confirmation text `import <sha8>`. The abort
 * signal is honored until the first journal entry and ignored afterwards.
 */
export async function apply(root: string, confirmText: string, signal?: AbortSignal, opts: RouteOpts = {}): Promise<ApplyResult> {
  lock('apply');
  const allowRoute = opts.allowRoute ?? env.cfg.allowRouteFiles;
  const work = workDir(root);
  const stage = path.join(work, 'stage');
  try {
    // A kept journal means a failed rollback: trash/ and stage/ hold the only copies, recover() needs them.
    if (await journalExists(root)) throw new ImportError('ROLLBACK_FAILED');
    const staged = requireStaged();
    const analysis = state.analysis;
    if (!analysis || analysis.status === 'invalid') throw new ImportError('NOT_ANALYZED');
    if (analysis.allowRoute !== allowRoute) throw new ImportError('NOT_ANALYZED');
    if (analysis.status === 'blocked') throw new ImportError('BLOCKED');
    if (!safeEqual(confirmText, `import ${analysis.sha8}`)) throw new ImportError('CONFIRM');
    await ensureWorkDir(root);
    await rmAll(stage);
    await rmAll(path.join(work, 'trash'));
    await fs.mkdir(stage, { mode: 0o700 });
    const file = path.join(work, 'archive.tar.xz');
    const limits = limitsFor(staged.size, allowRoute);
    const out: Extracted = { files: [], dirs: [], bytes: 0 };
    const progress: ParseProgress = { ended: false };
    const { sink, closeOpen } = stageSink(stage, out);
    let summary;
    let sha: string;
    try {
      [sha, summary] = await Promise.all([
        sha256File(file, signal),
        parseTar(readXz(file, limits, signal, progress), sink, limits, progress),
      ]);
    } catch (e) {
      await closeOpen();
      throw e instanceof ImportError ? e : new ImportError('IO');
    }
    if (sha !== analysis.sha) throw new ImportError('MISMATCH');
    if (
      out.files.length !== analysis.counts.files ||
      out.bytes !== analysis.counts.bytes ||
      out.dirs.length !== analysis.counts.dirs ||
      summary.skipped !== analysis.counts.skipped
    ) {
      throw new ImportError('MISMATCH');
    }
    const tree = await verifyStage(stage, work, out);
    if (signal?.aborted) throw new ImportError('ABORTED');
    await preApplyBackup(root);
    if (signal?.aborted) throw new ImportError('ABORTED');
    const { overwritten } = await journaledMerge(root, work, stage, tree);
    const result: ApplyResult = {
      files: out.files.length,
      dirs: out.dirs.length,
      bytes: out.bytes,
      overwritten,
      created: out.files.length - overwritten,
      skipped: summary.skipped,
    };
    await rmAll(path.join(work, 'trash')).catch(() => {});
    await rmAll(stage).catch(() => {});
    await fs.rm(path.join(work, 'journal'), { force: true }).catch(() => {});
    await removeStaged(root).catch(() => {});
    state.lastResult = { at: env.now(), code: 'OK', result };
    return result;
  } catch (e) {
    const code = e instanceof ImportError ? e.code : 'IO';
    state.lastResult = { at: env.now(), code };
    if (code !== 'ROLLBACK_FAILED' && !(await journalExists(root))) {
      await rmAll(stage).catch(() => {});
      await rmAll(path.join(work, 'trash')).catch(() => {});
    }
    throw e instanceof ImportError ? e : new ImportError('IO');
  } finally {
    unlock();
  }
}
// ---------------------------------------------------------------- discard, backups, recovery
/** Deletes the staged archive. */
export async function discard(root: string): Promise<void> {
  lock('apply');
  try {
    if (await journalExists(root)) throw new ImportError('ROLLBACK_FAILED');
    await removeStaged(root);
    await rmAll(path.join(workDir(root), 'stage'));
  } finally {
    unlock();
  }
}
export interface BackupInfo {
  name: string;
  size: number;
  mtime: number;
}
/** Pre-import backups, newest first. */
export async function listBackups(root: string): Promise<BackupInfo[]> {
  const out: BackupInfo[] = [];
  for (const name of await listBackupNames(root)) {
    const st = await fs.lstat(path.join(workDir(root), 'backups', name)).catch(() => null);
    if (st?.isFile()) out.push({ name, size: st.size, mtime: st.mtimeMs });
  }
  return out;
}
/** Opens a backup for download. The name must match the fixed pattern and be a regular file. */
export async function openBackup(root: string, name: string): Promise<{ stream: fsSync.ReadStream; size: number }> {
  if (!BACKUP_RE.test(name)) throw new ImportError('BAD_NAME');
  const p = path.join(workDir(root), 'backups', name);
  const st = await fs.lstat(p).catch(() => null);
  if (!st || !st.isFile()) throw new ImportError('NOT_FOUND');
  const fh = await fs.open(p, fsc.O_RDONLY | fsc.O_NOFOLLOW).catch(() => {
    throw new ImportError('NOT_FOUND');
  });
  return { stream: fh.createReadStream(), size: st.size };
}
/** Startup: undoes an unfinished journal, then deletes everything in the work dir except backups/. */
export async function recover(root: string): Promise<void> {
  const work = workDir(root);
  const st = await fs.lstat(work).catch(() => null);
  if (st === null) return;
  if (!st.isDirectory() || st.isSymbolicLink()) throw new ImportError('IO');
  try {
    await undoJournal(root);
  } catch {
    throw new ImportError('ROLLBACK_FAILED');
  }
  for (const n of await fs.readdir(work)) {
    if (n === 'backups') continue;
    await rmAll(path.join(work, n));
  }
  resetState();
}
