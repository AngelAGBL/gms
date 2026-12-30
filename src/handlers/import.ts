import type tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { StatusCode } from '../constants.ts';
import { t } from '../utils/i18n.ts';
import { PUBLIC_ROOT, sanitizeLabel } from '../utils/safe-path.ts';
import { audit } from '../services/auth.ts';
import { codeGrantFor } from '../services/files.ts';
import type { Capability, Principal } from '../services/roles.ts';
import { ImportError } from '../services/import-tar.ts';
import {
  analyze,
  apply,
  discard,
  getStaged,
  getState,
  listBackups,
  openBackup,
  type AnalysisResult,
} from '../services/import.ts';

// Log lines and audit entries carry counts and error codes only: never entry names, content or fingerprints.
const L = (s: string) => sanitizeLabel(s);
const size = (bytes: number) => {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let v = bytes;
  let u = -1;
  do {
    v /= 1024;
    u++;
  } while (v >= 1024 && u < units.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u]}`;
};

/** What the handler needs from admin.ts (kept as an object to avoid an import cycle). */
export interface ImportCtx {
  socket: tls.TLSSocket;
  base: string;
  address: string;
  hostname: string;
  send(status: number, meta: string): void;
  page(lines: string[]): void;
  head(title: string): string[];
  sec(key: string): string[];
  navLinks(): string[];
  flash(input: string): string[];
  /** Whoever is acting (the whole section already needs import.apply). */
  principal: Principal;
  can(cap: Capability): boolean;
}

/** Aborts when the client socket closes; `dispose` removes the listener. */
function socketAbort(socket: tls.TLSSocket): { signal: AbortSignal; dispose: () => void } {
  const ac = new AbortController();
  const onClose = () => ac.abort();
  socket.once('close', onClose);
  return { signal: ac.signal, dispose: () => socket.removeListener('close', onClose) };
}

export async function handleImport(c: ImportCtx, tail: string[], input: string): Promise<void> {
  const [sub, ...rest] = tail;
  if (sub === undefined) return importPage(c, input);
  if (!config.import.enabled) return c.send(StatusCode.PERMANENT_FAILURE, t('imp_disabled'));
  if (sub === 'apply' && rest.length === 0) return importApply(c, input);
  if (sub === 'discard' && rest.length === 0) return importDiscard(c);
  if (sub === 'backup' && rest.length === 1) return backupDownload(c, rest[0]);
  return c.send(StatusCode.NOT_FOUND, 'Not Found');
}

/** Route/style files are imported only when IMPORT_ALLOW_ROUTE_FILES is on AND the applier is root AND ADMIN_CODE_EDIT is on. */
function routeAllowed(c: ImportCtx): boolean {
  return config.import.allowRouteFiles && codeGrantFor(c.principal) !== undefined;
}
async function importPage(c: ImportCtx, input: string): Promise<void> {
  const allowRoute = routeAllowed(c);
  const lines = [...c.head(t('imp_title')), '', t('imp_intro'), '', ...c.flash(input)];
  if (!config.import.enabled) {
    lines.push(`⚠ ${t('imp_disabled')}`, ...c.navLinks());
    return c.page(lines);
  }
  const i = config.import;
  const host = L(c.hostname);
  lines.push(
    ...c.sec('imp_sec_upload'),
    t('imp_upload_how'),
    '```',
    `titan://${host}:${config.port}/${config.adminPath}/import`,
    '```',
    `* ${t('imp_limits', size(i.maxSize), size(i.maxUnpackedBytes), i.maxEntries, Math.round(i.stageTtlMs / 60000))}`,
    t('imp_merge_note')
  );
  if (allowRoute) lines.push('', `⚠ ${t('imp_route_warn')}`);
  lines.push(...c.sec('imp_sec_archive'));
  const busy = getState().busy;
  const staged = getStaged();
  if (busy === 'upload') lines.push(t('imp_uploading'));
  else if (busy === 'apply') lines.push(t('imp_busy'));
  else if (!staged) lines.push(t(getState().expired ? 'imp_expired' : 'imp_empty'));
  else {
    const { signal, dispose } = socketAbort(c.socket);
    let res: AnalysisResult | null = null;
    try {
      const cached = getState().analysis?.allowRoute === allowRoute;
      res = await analyze(PUBLIC_ROOT, signal, { allowRoute });
      if (!cached) {
        audit('import-preview', '-', 'cert', c.address);
        logger.info(`Import preview: ${res.status}, ${res.counts.files} files, ${res.counts.dirs} dirs via cert from ${c.address}`);
      }
    } catch (error) {
      if (!(error instanceof ImportError)) throw error;
      if (error.code === 'ABORTED') return;
      lines.push(t(error.code === 'BUSY' ? 'imp_busy' : error.code === 'EXPIRED' ? 'imp_expired' : 'imp_failed', error.code));
    } finally {
      dispose();
    }
    if (res) lines.push(...previewLines(c, res));
  }
  const last = getState().lastResult;
  if (last) {
    lines.push(...c.sec('imp_sec_last'));
    const when = new Date(last.at).toISOString();
    if (last.result) {
      const r = last.result;
      lines.push(`* ${t('imp_last_ok', when, r.files, r.dirs, r.overwritten, r.created, r.skipped)}`);
    } else lines.push(`* ${t('imp_last_fail', when, last.code)}`);
  }
  const backups = await listBackups(PUBLIC_ROOT).catch(() => []);
  lines.push(...c.sec('imp_sec_backups'), t('imp_backups_intro', i.keepBackups));
  if (backups.length === 0) lines.push(t('imp_backups_none'));
  for (const b of backups) {
    lines.push(`=> ${c.base}/import/backup/${b.name} 💾 ${b.name} (${size(b.size)}, ${new Date(b.mtime).toISOString()})`);
  }
  lines.push(...c.navLinks());
  c.page(lines);
}

function previewLines(c: ImportCtx, r: AnalysisResult): string[] {
  const n = r.counts;
  if (r.status === 'invalid') {
    return [`⚠ ${t('imp_invalid', r.error?.code ?? '?', r.error?.index ?? -1)}`, '', `=> ${c.base}/import/discard 🗑 ${t('imp_discard')}`];
  }
  const out = [
    `* ${t('imp_sha', r.sha8)}`,
    `* ${t('imp_counts', n.files, n.dirs, size(n.bytes))}`,
    `* ${t('imp_effect', n.overwrite, n.created)}`,
  ];
  const reasons = Object.entries(n.skippedByReason);
  if (reasons.length > 0) {
    out.push(`* ${t('imp_skipped', n.skipped)}`);
    for (const [reason, count] of reasons) out.push(`  * ${t('imp_reason_' + reason)}: ${count}`);
    for (const s of r.samples.skipped) out.push(`> ${L(s)}`);
  }
  if (routeAllowed(c)) out.push('', `⚠ ${t('imp_route_warn')}`);
  if (r.status === 'blocked') {
    out.push('', `⚠ ${t('imp_blocked', n.blocked)}`);
    for (const s of r.samples.blocked) out.push(`> ${L(s)}`);
  } else {
    out.push('', `=> ${c.base}/import/apply ✅ ${t('imp_apply')}`);
  }
  out.push(`=> ${c.base}/import/discard 🗑 ${t('imp_discard')}`);
  return out;
}

/** CONFIRM is a bad request (59); every other failure is temporary (40) and names only the code. */
function failMeta(code: string): [number, string] {
  if (code === 'CONFIRM') return [StatusCode.BAD_REQUEST, t('confirm_mismatch')];
  return [StatusCode.TEMPORARY_FAILURE, t('imp_failed', code)];
}

async function importApply(c: ImportCtx, rawInput: string): Promise<void> {
  const { signal, dispose } = socketAbort(c.socket);
  try {
    const res = await analyze(PUBLIC_ROOT, signal, { allowRoute: routeAllowed(c) });
    if (res.status !== 'ok') {
      return c.send(StatusCode.TEMPORARY_FAILURE, t('imp_failed', res.status === 'blocked' ? 'BLOCKED' : 'NOT_ANALYZED'));
    }
    if (rawInput === '') return c.send(StatusCode.INPUT, L(t('p_import_apply', res.sha8)));
    let text: string;
    try {
      text = decodeURIComponent(rawInput).trim();
    } catch {
      return c.send(StatusCode.BAD_REQUEST, t('err_bad'));
    }
    const r = await apply(PUBLIC_ROOT, text, signal, { allowRoute: routeAllowed(c) });
    logger.info(`Import applied: ${r.files} files, ${r.dirs} dirs, ${r.overwritten} overwritten via cert from ${c.address}`);
    audit('import-apply', '-', 'cert', c.address);
    c.send(StatusCode.REDIRECT_TEMPORARY, `${c.base}/import?done-iapply`);
  } catch (error) {
    if (!(error instanceof ImportError)) throw error;
    if (error.code === 'ABORTED') return;
    if (error.code !== 'CONFIRM' && error.code !== 'BUSY') {
      logger.warn(`Import failed (${error.code}) via cert from ${c.address}`);
      audit('import-failed', '-', 'cert', c.address);
    }
    const [status, meta] = failMeta(error.code);
    c.send(status, meta);
  } finally {
    dispose();
  }
}

async function importDiscard(c: ImportCtx): Promise<void> {
  try {
    await discard(PUBLIC_ROOT);
  } catch (error) {
    if (!(error instanceof ImportError)) throw error;
    return c.send(StatusCode.TEMPORARY_FAILURE, t('imp_failed', error.code));
  }
  logger.info(`Import discarded via cert from ${c.address}`);
  audit('import-discard', '-', 'cert', c.address);
  c.send(StatusCode.REDIRECT_TEMPORARY, `${c.base}/import?done-idiscard`);
}

async function backupDownload(c: ImportCtx, name: string): Promise<void> {
  let opened;
  try {
    opened = await openBackup(PUBLIC_ROOT, name);
  } catch (error) {
    if (error instanceof ImportError && (error.code === 'BAD_NAME' || error.code === 'NOT_FOUND')) {
      return c.send(StatusCode.NOT_FOUND, 'Not Found');
    }
    throw error;
  }
  const { stream } = opened;
  c.send(StatusCode.SUCCESS, 'application/x-xz');
  if (c.socket.destroyed) {
    stream.destroy();
    return;
  }
  await new Promise<void>((resolve) => {
    stream.on('error', () => {
      c.socket.destroy();
      resolve();
    });
    stream.on('end', () => resolve());
    c.socket.once('close', () => {
      stream.destroy();
      resolve();
    });
    stream.pipe(c.socket, { end: false });
  });
}
