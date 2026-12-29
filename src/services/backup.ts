import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { Writable } from 'node:stream';
import { TMP_PREFIX } from '../constants.ts';
import { MAX_DEPTH, PUBLIC_ROOT } from '../utils/safe-path.ts';

export const BACKUP_MAX_ENTRIES = 100_000;
const KILL_GRACE_MS = 2000;
const NAME_RE = /^public-\d{4}-\d{2}-\d{2}\.tar\.xz$/;

export type BackupErrorCode = 'LIMIT' | 'BUSY' | 'SPAWN' | 'FAILED' | 'CAP' | 'TIMEOUT' | 'CLIENT';

/** Failure of a backup. `started` is true once the compressed stream began (the reply header was sent). */
export class BackupError extends Error {
  code: BackupErrorCode;
  started: boolean;
  constructor(code: BackupErrorCode, started = false) {
    super(code);
    this.code = code;
    this.started = started;
  }
}

/** True for `public-YYYY-MM-DD.tar.xz`. */
export function isBackupName(name: string): boolean {
  return NAME_RE.test(name);
}

/** Download name for a date, in UTC. */
export function backupName(now = new Date()): string {
  return `public-${now.toISOString().slice(0, 10)}.tar.xz`;
}

export interface SiteWalk {
  /** Paths relative to the root (directories and files), in walk order. */
  entries: string[];
  files: number;
  bytes: number;
  /** Files whose name starts with `+` or are `.styles`/`.matchers` modules (site source, included). */
  reserved: number;
  reservedBytes: number;
  /** Symbolic links skipped. */
  symlinks: number;
}

const isReservedName = (n: string) => n.startsWith('+') || /^\.(styles|matchers)\.(ts|js|mjs)$/.test(n);

/**
 * Lists everything to archive under `root` with `lstat`: symlinks are skipped (counted), in-flight
 * uploads are skipped, `+route` and `.styles`/`.matchers` files are included. Throws
 * BackupError('LIMIT') above 100000 entries or deeper than MAX_DEPTH + 2.
 */
export async function walkSite(root: string = PUBLIC_ROOT): Promise<SiteWalk> {
  const out: SiteWalk = { entries: [], files: 0, bytes: 0, reserved: 0, reservedBytes: 0, symlinks: 0 };
  const visit = async (dirRel: string, depth: number) => {
    if (depth > MAX_DEPTH + 2) throw new BackupError('LIMIT');
    const names = await fs.readdir(path.join(root, dirRel));
    names.sort();
    for (const name of names) {
      if (name.startsWith(TMP_PREFIX)) continue;
      const rel = dirRel ? `${dirRel}/${name}` : name;
      const st = await fs.lstat(path.join(root, rel));
      if (st.isSymbolicLink()) {
        out.symlinks++;
        continue;
      }
      if (!st.isDirectory() && !st.isFile()) continue;
      if (out.entries.length >= BACKUP_MAX_ENTRIES) throw new BackupError('LIMIT');
      out.entries.push(rel);
      if (st.isDirectory()) {
        await visit(rel, depth + 1);
        continue;
      }
      out.files++;
      out.bytes += st.size;
      if (isReservedName(name)) {
        out.reserved++;
        out.reservedBytes += st.size;
      }
    }
  };
  await visit('', 1);
  return out;
}

export interface BackupLimits {
  maxBytes: number;
  timeoutMs: number;
}

let busy = false;
export const isBackupBusy = () => busy;

/**
 * Streams `tar | xz` of `entries` (relative to `root`) into `sink`. No shell and no temporary
 * files: fixed argv, a minimal environment, and the NUL-separated list on tar's stdin. `onStart`
 * runs just before the first compressed chunk is written (send the reply header there). Any
 * failure, the time or size cap, or the sink closing kills both children. One run at a time.
 */
export function startBackup(
  sink: Writable,
  root: string,
  entries: string[],
  limits: BackupLimits,
  onStart: () => void
): Promise<{ bytes: number }> {
  if (busy) return Promise.reject(new BackupError('BUSY'));
  busy = true;
  const env = { PATH: process.env.PATH ?? '/usr/bin:/bin', LC_ALL: 'C' };
  return new Promise<{ bytes: number }>((resolve, reject) => {
    let started = false;
    let settled = false;
    let bytes = 0;
    let closed = 0;
    let tarCode: number | null = null;
    let xzCode: number | null = null;
    let timer: NodeJS.Timeout | undefined;
    const children: ChildProcess[] = [];

    const killAll = () => {
      for (const c of children) {
        if (c.exitCode !== null || c.signalCode !== null) continue;
        c.kill('SIGTERM');
        setTimeout(() => {
          if (c.exitCode === null && c.signalCode === null) c.kill('SIGKILL');
        }, KILL_GRACE_MS).unref();
      }
    };
    const onSinkClose = () => fail('CLIENT');
    const finish = () => {
      clearTimeout(timer);
      sink.off('close', onSinkClose);
      busy = false;
    };
    function fail(code: BackupErrorCode) {
      if (settled) return;
      settled = true;
      killAll();
      finish();
      reject(new BackupError(code, started));
    }

    const tar = spawn(
      'tar',
      ['-C', root, '--create', '--file=-', '--null', '--no-recursion', '--numeric-owner', '--files-from=-'],
      { stdio: ['pipe', 'pipe', 'ignore'], env }
    );
    const xz = spawn('xz', ['--compress', '--stdout', '-T1', '-6', '--memlimit-compress=256MiB'], {
      stdio: ['pipe', 'pipe', 'ignore'],
      env,
    });
    children.push(tar, xz);

    sink.once('close', onSinkClose);
    timer = setTimeout(() => fail('TIMEOUT'), limits.timeoutMs);
    for (const c of children) c.once('error', () => fail('SPAWN'));
    for (const s of [tar.stdin!, xz.stdin!, tar.stdout!, xz.stdout!]) s.on('error', () => {});

    tar.stdout!.pipe(xz.stdin!);
    tar.stdin!.end(Buffer.from(entries.map((e) => e + '\0').join('')));

    xz.stdout!.on('data', (chunk: Buffer) => {
      if (settled) return;
      bytes += chunk.length;
      if (bytes > limits.maxBytes) return fail('CAP');
      if (!started) {
        started = true;
        onStart();
      }
      if (!sink.write(chunk)) {
        xz.stdout!.pause();
        sink.once('drain', () => xz.stdout!.resume());
      }
    });

    const onClose = (which: 'tar' | 'xz') => (code: number | null) => {
      if (which === 'tar') tarCode = code;
      else xzCode = code;
      if (++closed < 2 || settled) return;
      if (tarCode !== 0 || xzCode !== 0 || !started) return fail('FAILED');
      settled = true;
      finish();
      resolve({ bytes });
    };
    tar.once('close', onClose('tar'));
    xz.once('close', onClose('xz'));
  });
}
