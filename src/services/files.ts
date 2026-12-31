import fs from 'fs/promises';
import { constants as fsc, createReadStream, type ReadStream } from 'fs';
import crypto from 'crypto';
import path from 'path';
import { config } from '../config/server.ts';
import { TMP_PREFIX } from '../constants.ts';
import type { Principal } from './roles.ts';
import {
  MAX_DEPTH,
  PUBLIC_ROOT,
  SafePathError,
  isCodeName,
  isReservedPart,
  resolveSafePath,
  splitSafeSegments,
} from '../utils/safe-path.ts';

export type FileErrorCode =
  | 'BAD_PATH'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'EXISTS'
  | 'IS_DIR'
  | 'NOT_EMPTY'
  | 'IO';

export class FileError extends Error {
  code: FileErrorCode;
  constructor(code: FileErrorCode, message?: string) {
    super(message ?? code);
    this.code = code;
  }
}

export interface DirEntry {
  name: string;
  isDir: boolean;
  size: number;
}

export interface EntryStat {
  isDir: boolean;
  size: number;
  mtime: Date;
}

const grantBrand = Symbol('CodeGrant');
/** Opaque proof that the caller may touch code names (`+x`, `.styles.*`, `.matchers.*`). */
export interface CodeGrant {
  readonly [grantBrand]: true;
}
/**
 * The only way to obtain a {@link CodeGrant}: a root principal while ADMIN_CODE_EDIT is on.
 * Returns undefined otherwise, which keeps every function in its default (code names refused).
 */
export function codeGrantFor(principal: Pick<Principal, 'root' | 'caps'> | null | undefined): CodeGrant | undefined {
  if (!principal || !principal.root || !principal.caps.has('code.write') || !config.adminCodeEdit) return undefined;
  return Object.freeze({ [grantBrand]: true as const });
}

/** Resolves a path, mapping path errors to FileError. */
async function resolve(rel: string, mustExist = false, grant?: CodeGrant) {
  try {
    return await resolveSafePath(rel, { mustExist, allowCode: grant !== undefined });
  } catch (error) {
    if (error instanceof SafePathError) {
      if (mustExist && error.message === 'Path does not exist') throw new FileError('NOT_FOUND');
      throw new FileError(error.code, error.message);
    }
    throw new FileError('IO');
  }
}

function mapIo(error: unknown): FileError {
  if (error instanceof FileError) return error;
  switch ((error as NodeJS.ErrnoException).code) {
    case 'ENOENT':
      return new FileError('NOT_FOUND');
    case 'EEXIST':
      return new FileError('EXISTS');
    case 'EISDIR':
      return new FileError('IS_DIR');
    case 'ENOTEMPTY':
      return new FileError('NOT_EMPTY');
    case 'ELOOP':
      return new FileError('FORBIDDEN', 'Symlinks are not allowed');
    case 'ENOTDIR':
      return new FileError('BAD_PATH', 'Not a directory');
    default:
      return new FileError('IO');
  }
}

async function lstatOrNull(p: string) {
  try {
    return await fs.lstat(p);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw mapIo(error);
  }
}

export async function statEntry(rel: string, grant?: CodeGrant): Promise<EntryStat | null> {
  const { full } = await resolve(rel, false, grant);
  const st = await lstatOrNull(full);
  if (!st) return null;
  if (st.isSymbolicLink()) throw new FileError('FORBIDDEN', 'Symlinks are not allowed');
  return { isDir: st.isDirectory(), size: st.size, mtime: st.mtime };
}

/** Lists a directory: directories first, hiding reserved names and symlinks. */
export async function listDir(rel: string, grant?: CodeGrant): Promise<DirEntry[]> {
  const { full } = await resolve(rel, true, grant);
  try {
    const entries = await fs.readdir(full, { withFileTypes: true });
    const out: DirEntry[] = [];
    for (const e of entries) {
      if ((isReservedPart(e.name) && !(grant && isCodeName(e.name))) || e.isSymbolicLink()) continue;
      if (!e.isDirectory() && !e.isFile()) continue;
      let size = 0;
      if (e.isFile()) {
        try {
          size = (await fs.lstat(path.join(full, e.name))).size;
        } catch {
          continue;
        }
      }
      out.push({ name: e.name, isDir: e.isDirectory(), size });
    }
    out.sort((a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name));
    return out;
  } catch (error) {
    throw mapIo(error);
  }
}

/** Reads at most `max` bytes of a regular file; `truncated` if it is larger. */
export async function readFileLimited(
  rel: string,
  max: number,
  grant?: CodeGrant
): Promise<{ data: Buffer; size: number; truncated: boolean }> {
  const { full } = await resolve(rel, true, grant);
  let fh;
  try {
    fh = await fs.open(full, fsc.O_RDONLY | fsc.O_NOFOLLOW);
    const st = await fh.stat();
    if (st.isDirectory()) throw new FileError('IS_DIR');
    const len = Math.min(st.size, max);
    const buf = Buffer.alloc(len);
    const { bytesRead } = await fh.read(buf, 0, len, 0);
    return { data: buf.subarray(0, bytesRead), size: st.size, truncated: st.size > max };
  } catch (error) {
    throw mapIo(error);
  } finally {
    await fh?.close();
  }
}

/** Opens a file for streaming download. */
export async function openDownload(rel: string, grant?: CodeGrant): Promise<{ stream: ReadStream; size: number }> {
  const { full } = await resolve(rel, true, grant);
  let fh;
  try {
    fh = await fs.open(full, fsc.O_RDONLY | fsc.O_NOFOLLOW);
    const st = await fh.stat();
    if (st.isDirectory()) throw new FileError('IS_DIR');
    const stream = createReadStream(full, { fd: fh, autoClose: true });
    return { stream, size: st.size };
  } catch (error) {
    await fh?.close().catch(() => {});
    throw mapIo(error);
  }
}

/** Creates the parent directories of `rel` (bounded by the path depth limit). */
async function ensureParents(rel: string, grant?: CodeGrant): Promise<void> {
  const segments = splitSafeSegments(rel, { allowCode: grant !== undefined });
  if (segments.length > MAX_DEPTH) throw new FileError('BAD_PATH');
  const parent = segments.slice(0, -1).join('/');
  const { full } = await resolve(parent, false, grant);
  try {
    await fs.mkdir(full, { recursive: true });
  } catch (error) {
    throw mapIo(error);
  }
}

export interface PendingWrite {
  fh: import('fs/promises').FileHandle;
  tmp: string;
  target: string;
  rel: string;
  /** Permission bits to keep (those of the file being replaced, else 0644). */
  mode: number;
  grant?: CodeGrant;
}

/**
 * Starts an atomic write: creates missing parents and opens an exclusive
 * temp file next to the target. Finish with {@link commitWrite} or
 * {@link abortWrite}.
 */
export async function beginWrite(rel: string, grant?: CodeGrant): Promise<PendingWrite> {
  const { full, rel: norm } = await resolve(rel, false, grant);
  if (norm === '') throw new FileError('BAD_PATH');
  const existing = await lstatOrNull(full);
  if (existing?.isDirectory()) throw new FileError('IS_DIR');
  if (existing?.isSymbolicLink()) throw new FileError('FORBIDDEN');
  await ensureParents(norm, grant);
  const tmp = path.join(path.dirname(full), TMP_PREFIX + crypto.randomBytes(8).toString('hex'));
  try {
    const fh = await fs.open(
      tmp,
      fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW,
      0o644
    );
    return { fh, tmp, target: full, rel: norm, mode: existing ? existing.mode & 0o777 : 0o644, grant };
  } catch (error) {
    throw mapIo(error);
  }
}

/** Closes the temp file and renames it over the target. */
export async function commitWrite(p: PendingWrite): Promise<void> {
  try {
    await p.fh.close();
    // Re-validate right before the rename (paths could have changed meanwhile).
    const { full } = await resolve(p.rel, false, p.grant);
    const st = await lstatOrNull(full);
    if (full !== p.target || st?.isDirectory() || st?.isSymbolicLink()) {
      throw new FileError(st?.isDirectory() ? 'IS_DIR' : 'FORBIDDEN');
    }
    await fs.chmod(p.tmp, p.mode);
    await fs.rename(p.tmp, p.target);
  } catch (error) {
    await fs.unlink(p.tmp).catch(() => {});
    throw mapIo(error);
  }
  await syncDir(path.dirname(p.target));
}
/** Best-effort fsync of a directory so a rename survives a crash. Errors are ignored. */
async function syncDir(dir: string): Promise<void> {
  let fh;
  try {
    fh = await fs.open(dir, fsc.O_RDONLY);
    await fh.sync();
  } catch {
    // Not supported on every filesystem.
  } finally {
    await fh?.close().catch(() => {});
  }
}

/** Closes and removes the temp file. Never throws. */
export async function abortWrite(p: PendingWrite): Promise<void> {
  await p.fh.close().catch(() => {});
  await fs.unlink(p.tmp).catch(() => {});
}

/** Writes `data` to `rel` atomically (temp file + rename). */
export async function writeAtomic(rel: string, data: Buffer | string, grant?: CodeGrant): Promise<void> {
  const p = await beginWrite(rel, grant);
  try {
    await p.fh.writeFile(data);
    await p.fh.sync();
  } catch (error) {
    await abortWrite(p);
    throw mapIo(error);
  }
  await commitWrite(p);
}

const appendQueues = new Map<string, Promise<unknown>>();
/**
 * Appends `text` plus a newline to a file (adding a newline first when the file does not end with
 * one). Appends to the same path run one after another so none is lost (single process).
 * Throws BAD_PATH when the existing file is larger than `maxExisting`.
 */
export function appendLine(rel: string, text: string, maxExisting: number, grant?: CodeGrant): Promise<void> {
  const key = rel.split('/').filter(Boolean).join('/');
  const prev = appendQueues.get(key) ?? Promise.resolve();
  const run = prev.catch(() => {}).then(async () => {
    const st = await statEntry(rel, grant);
    if (!st) throw new FileError('NOT_FOUND');
    if (st.isDir) throw new FileError('IS_DIR');
    if (st.size > maxExisting) throw new FileError('BAD_PATH', 'File too large');
    const { data } = await readFileLimited(rel, maxExisting, grant);
    const sep = data.length > 0 && data[data.length - 1] !== 0x0a ? '\n' : '';
    await writeAtomic(rel, Buffer.concat([data, Buffer.from(sep + text + '\n', 'utf-8')]), grant);
  });
  appendQueues.set(key, run);
  void run.then(
    () => appendQueues.get(key) === run && appendQueues.delete(key),
    () => appendQueues.get(key) === run && appendQueues.delete(key)
  );
  return run;
}
/** Creates an empty file; fails with EXISTS if something is already there. Code names need a {@link CodeGrant}. */
export async function createFile(rel: string, grant?: CodeGrant): Promise<void> {
  const { full, rel: norm } = await resolve(rel, false, grant);
  if (norm === '') throw new FileError('BAD_PATH');
  await ensureParents(norm, grant);
  try {
    const fh = await fs.open(
      full,
      fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW,
      0o644
    );
    await fh.close();
  } catch (error) {
    throw mapIo(error);
  }
}

export async function makeDir(rel: string): Promise<void> {
  const { full, rel: norm } = await resolve(rel);
  if (norm === '') throw new FileError('BAD_PATH');
  if (await lstatOrNull(full)) throw new FileError('EXISTS');
  await ensureParents(norm);
  try {
    await fs.mkdir(full);
  } catch (error) {
    throw mapIo(error);
  }
}

/** Deletes a file or an empty directory. */
export async function removeEntry(rel: string, grant?: CodeGrant): Promise<void> {
  const { full, rel: norm } = await resolve(rel, true, grant);
  if (norm === '') throw new FileError('BAD_PATH');
  try {
    const st = await fs.lstat(full);
    if (st.isSymbolicLink()) throw new FileError('FORBIDDEN');
    if (st.isDirectory()) await fs.rmdir(full);
    else await fs.unlink(full);
  } catch (error) {
    throw mapIo(error);
  }
}

/** True when a code name exists anywhere below `dir`; unreadable or too deep trees count as true (fail closed). */
async function subtreeHasCode(dir: string, depth: number): Promise<boolean> {
  if (depth > MAX_DEPTH + 2) return true;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return true;
  }
  for (const e of entries) {
    if (isCodeName(e.name)) return true;
    if (e.isDirectory() && (await subtreeHasCode(path.join(dir, e.name), depth + 1))) return true;
  }
  return false;
}
/** Moves/renames without overwriting an existing target. */
export async function moveEntry(fromRel: string, toRel: string, grant?: CodeGrant): Promise<void> {
  const from = await resolve(fromRel, true, grant);
  const to = await resolve(toRel, false, grant);
  if (from.rel === '' || to.rel === '') throw new FileError('BAD_PATH');
  if (to.rel === from.rel || to.rel.startsWith(from.rel + '/')) {
    throw new FileError('BAD_PATH', 'Cannot move into itself');
  }
  try {
    const st = await fs.lstat(from.full);
    if (st.isSymbolicLink()) throw new FileError('FORBIDDEN');
    if (await lstatOrNull(to.full)) throw new FileError('EXISTS');
    // A directory move would carry its code files along: that needs the grant too.
    if (st.isDirectory() && !grant && (await subtreeHasCode(from.full, 0))) throw new FileError('FORBIDDEN', 'Reserved name');
    await ensureParents(to.rel, grant);
    if (st.isDirectory()) {
      await fs.rename(from.full, to.full);
    } else {
      // link() fails with EEXIST instead of overwriting, closing the race.
      await fs.link(from.full, to.full);
      await fs.unlink(from.full);
    }
  } catch (error) {
    throw mapIo(error);
  }
}

/** Removes orphaned temp files left by a crash. Best effort, bounded walk. */
export async function sweepTempFiles(): Promise<number> {
  let removed = 0;
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > MAX_DEPTH + 2) return;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) await walk(p, depth + 1);
      else if (e.isFile() && e.name.startsWith(TMP_PREFIX)) {
        if (await fs.unlink(p).then(() => true, () => false)) removed++;
      }
    }
  };
  await walk(PUBLIC_ROOT, 0);
  return removed;
}
/** Counts regular files and bytes under public/ (bounded walk, no symlinks). */
export async function sitePublicStats(): Promise<{ files: number; bytes: number }> {
  let files = 0;
  let bytes = 0;
  const limit = 100_000;
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > MAX_DEPTH + 2 || files >= limit) return;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (isReservedPart(e.name) || e.isSymbolicLink()) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) await walk(p, depth + 1);
      else if (e.isFile()) {
        try {
          bytes += (await fs.lstat(p)).size;
          files++;
        } catch {
          // File vanished while walking.
        }
      }
    }
  };
  await walk(PUBLIC_ROOT, 0);
  return { files, bytes };
}
