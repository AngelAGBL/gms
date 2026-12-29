import type tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { database } from '../config/database.ts';
import { StatusCode } from '../constants.ts';
import { getMimeType } from '../utils/mime.ts';
import { t } from '../utils/i18n.ts';
import { encodePathForUrl, isShadowedPath, sanitizeLabel, splitSafeSegments } from '../utils/safe-path.ts';
import { isAllowedDomain } from '../utils/validation.ts';
import { audit, authenticateEffective, getAudit } from '../services/auth.ts';
import {
  FileError,
  appendLine,
  createFile,
  listDir,
  makeDir,
  moveEntry,
  openDownload,
  readFileLimited,
  removeEntry,
  sitePublicStats,
  statEntry,
  writeAtomic,
} from '../services/files.ts';
import {
  AdminError,
  addAdmin,
  approveRejected,
  APPROVE_PREFIX_LEN,
  getEffectiveEntries,
  labelForFingerprint,
  listAdmins,
  listRejected,
  recordRejected,
  removeAdmin,
} from '../services/admins.ts';
import { safeEqual } from '../services/auth.ts';
import { handleLogs } from './logs.ts';
import { handleImport } from './import.ts';
import { getSnapshot, STATS_PERIODS, type StatsPeriod } from '../services/stats.ts';
import { barRows, sparkline } from '../utils/charts.ts';
import { BackupError, backupName, isBackupBusy, isBackupName, startBackup, walkSite } from '../services/backup.ts';
import { PUBLIC_ROOT } from '../utils/safe-path.ts';
import { countComments, deleteCommentById, listAllComments } from '../services/comments.ts';

const VIEW_LIMIT = 64 * 1024;
const VIEW_RAW_LIMIT = 1024 * 1024;
const APPEND_MAX_EXISTING = 8 * 1024 * 1024;
const COMMENTS_PER_PAGE = 20;
const startedAt = Date.now();

class InputError extends Error {}

/** Percent-decodes URL segments into a relative path; rejects smuggled separators. */
function decodeParts(parts: string[]): string {
  const out: string[] = [];
  for (const raw of parts) {
    if (raw === '') continue;
    let seg: string;
    try {
      seg = decodeURIComponent(raw);
    } catch {
      throw new InputError('bad encoding');
    }
    if (seg.includes('/') || seg.includes('\\')) throw new InputError('bad segment');
    out.push(seg);
  }
  return out.join('/');
}

/** Decodes the query string and expands `\n` and `\\` escapes. */
function decodeInput(input: string): string {
  let text: string;
  try {
    text = decodeURIComponent(input);
  } catch {
    throw new InputError('bad encoding');
  }
  return text.replace(/\\([n\\])/g, (_, c: string) => (c === 'n' ? '\n' : '\\'));
}

const parentOf = (rel: string) => rel.split('/').slice(0, -1).join('/');
const baseName = (rel: string) => rel.split('/').pop() ?? '';
const join = (dir: string, name: string) => (dir ? `${dir}/${name}` : name);
const enc = (rel: string) => encodePathForUrl(rel);
const L = (s: string) => sanitizeLabel(s);

/** Neutralizes lines that would toggle preformatting inside a ``` block. */
function fenceSafe(text: string): string {
  return text
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '')
    .split('\n')
    .map((l) => (l.startsWith('```') ? ' ' + l : l))
    .join('\n');
}

function isText(buf: Buffer): boolean {
  if (buf.includes(0)) return false;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

function send(socket: tls.TLSSocket, status: number, meta: string) {
  socket.write(`${status} ${meta.replace(/[\r\n]/g, ' ')}\r\n`);
}

function page(socket: tls.TLSSocket, lines: string[]) {
  send(socket, StatusCode.SUCCESS, `text/gemini; charset=utf-8; lang=${config.lang}`);
  socket.write(lines.join('\n') + '\n');
}

function fileErrorReply(socket: tls.TLSSocket, error: unknown) {
  if (error instanceof FileError) {
    switch (error.code) {
      case 'BAD_PATH':
        return send(socket, StatusCode.BAD_REQUEST, t('err_bad'));
      case 'FORBIDDEN':
        return send(socket, StatusCode.PERMANENT_FAILURE, t('err_forbidden'));
      case 'NOT_FOUND':
        return send(socket, StatusCode.NOT_FOUND, t('err_notfound'));
      case 'EXISTS':
        return send(socket, StatusCode.BAD_REQUEST, t('err_exists'));
      case 'IS_DIR':
        return send(socket, StatusCode.BAD_REQUEST, t('err_isdir'));
      case 'NOT_EMPTY':
        return send(socket, StatusCode.BAD_REQUEST, t('err_notempty'));
      default:
        return send(socket, StatusCode.TEMPORARY_FAILURE, t('err_io'));
    }
  }
  logger.error(`Admin error: ${error}`);
  send(socket, StatusCode.TEMPORARY_FAILURE, t('err_io'));
}

interface Ctx {
  socket: tls.TLSSocket;
  base: string;
  address: string;
  hostname: string;
  /** Fingerprint of the authenticated certificate (never logged or shown). */
  fingerprint: string | null;
}

/**
 * Handles `/admin` requests.
 *
 * @param pathname Request path without leading slash, still percent-encoded.
 * @param input Raw (percent-encoded) query string, never logged.
 */
export async function handleAdmin(
  socket: tls.TLSSocket,
  pathname: string,
  input: string,
  clientAddress: string,
  hostname: string
): Promise<void> {
  // Fail closed: without authorized fingerprints the panel is off (a token never opens it).
  if (!config.adminPanelEnabled) {
    return send(socket, StatusCode.PERMANENT_FAILURE, t('err_admin_disabled'));
  }

  const rest = pathname.split('/').filter((p) => p).slice(1);

  // Access is by client certificate only: its SHA-256 fingerprint must be in ADMIN_CERT_FINGERPRINTS.
  const auth = await authenticateEffective({ socket });
  if (!auth.ok) {
    if (auth.certPresented) recordRejected(auth.fingerprint);
    if (auth.reason === 'no-credentials') {
      return send(socket, StatusCode.CLIENT_CERTIFICATE_REQUIRED, 'Client certificate required');
    }
    return send(socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, 'Certificate not authorised');
  }

  const ctx: Ctx = { socket, base: '/admin', address: clientAddress, hostname, fingerprint: auth.fingerprint };
  try {
    await route(ctx, rest, input);
  } catch (error) {
    if (error instanceof InputError) return send(socket, StatusCode.BAD_REQUEST, t('err_bad'));
    if (error instanceof AdminError) return adminErrorReply(socket, error);
    fileErrorReply(socket, error);
  }
}

const FLASH_RE = /^done-(write|append|mkfile|mkdir|mv|rm|cdel|uadd|udel|uapprove|idiscard|iapply)$/;
/** Suffix for redirects: the target page shows a result line for it. */
const done = (action: string) => `?done-${action}`;
/** Result line for a `?done-<action>` query (whitelisted, never echoes input). */
function flashLines(input: string): string[] {
  const m = FLASH_RE.exec(input);
  return m ? [`✔ ${t('done_' + m[1])}`, ''] : [];
}
/** Human readable size (B, KiB, MiB, GiB). */
export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let v = bytes;
  let u = -1;
  do {
    v /= 1024;
    u++;
  } while (v >= 1024 && u < units.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u]}`;
}
function icon(name: string, isDir: boolean): string {
  if (isDir) return '📁';
  const mime = getMimeType(name);
  if (mime.startsWith('text/')) return '📄';
  if (mime.startsWith('image/')) return '🖼';
  return '📦';
}
/** Links to every ancestor of `rel` (root included), for `files/` pages. */
function breadcrumbs(c: Ctx, rel: string): string[] {
  const parts = rel ? rel.split('/') : [];
  const out = [t('crumbs'), `=> ${c.base}/files/ / (${t('root')})`];
  for (let i = 1; i < parts.length; i++) {
    const sub = parts.slice(0, i).join('/');
    out.push(`=> ${c.base}/files/${enc(sub)}/ ${L('/' + sub)}`);
  }
  return out;
}
/** Section heading plus one-line description. */
const sec = (key: string) => ['', `## ${t(key)}`];
/** Consistent navigation block shown at the end of every page. */
function navLinks(c: Ctx, skipDashboard = false): string[] {
  return [
    '',
    `## ${t('nav')}`,
    ...(skipDashboard ? [] : [`=> ${c.base}/ 🏠 ${t('dashboard')}`]),
    `=> ${c.base}/files/ 📁 ${t('files')}`,
    `=> ${c.base}/comments 💬 ${t('comments')}`,
    `=> ${c.base}/users 👤 ${t('users')}`,
    `=> ${c.base}/logs/ 📜 ${t('logs')}`,
    `=> ${c.base}/stats 📈 ${t('stats')}`,
    `=> ${c.base}/backup 💾 ${t('backup')}`,
    `=> ${c.base}/import 📥 ${t('import')}`,
    `=> ${c.base}/status 📊 ${t('status')}`,
    `=> ${c.base}/log 🕘 ${t('log')}`,
    `=> ${c.base}/help ❓ ${t('help')}`,
  ];
}
/** Titles repeat on every page: "# <title>" and the access line. */
const head = (c: Ctx, title: string) => [`# ${title}`, t('signed_in', t('m_cert'))];
async function route(c: Ctx, rest: string[], input: string): Promise<void> {
  const [section, ...tail] = rest;
  switch (section) {
    case undefined:
      return page(c.socket, [
        ...head(c, t('title')),
        ...sec('sec_files'),
        `=> ${c.base}/files/ 📁 ${t('files')}`,
        `=> ${c.base}/do/mkfile/ ➕ ${t('new_file')}`,
        ...sec('sec_comments'),
        `=> ${c.base}/comments 💬 ${t('comments')}`,
        ...sec('sec_users'),
        `=> ${c.base}/users 👤 ${t('users')}`,
        ...sec('sec_logs'),
        `=> ${c.base}/logs/ 📜 ${t('logs')}`,
        ...sec('sec_state'),
        `=> ${c.base}/stats 📈 ${t('stats')}`,
        `=> ${c.base}/backup 💾 ${t('backup')}`,
        `=> ${c.base}/import 📥 ${t('import')}`,
        `=> ${c.base}/status 📊 ${t('status')}`,
        `=> ${c.base}/log 🕘 ${t('log')}`,
        ...sec('sec_help'),
        `=> ${c.base}/help ❓ ${t('help')}`,
      ]);
    case 'files':
      return filesPage(c, decodeParts(tail), input);
    case 'do':
      return doAction(c, tail[0], tail.slice(1), input);
    case 'view':
      return viewRaw(c, decodeParts(tail));
    case 'comments':
      return commentsPage(c, tail[0], input);
    case 'users':
      return usersPage(c, input);
    case 'logs':
      return handleLogs(logsCtx(c), tail, input);
    case 'stats':
      if (tail.length > 1 || (tail[0] !== undefined && !STATS_PERIODS.includes(tail[0] as StatsPeriod))) {
        return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
      }
      return statsPage(c, (tail[0] as StatsPeriod | undefined) ?? '24h');
    case 'backup':
      if (tail.length === 0) return backupPage(c);
      if (tail.length > 1 || !isBackupName(tail[0])) return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
      return backupDownload(c, input);
    case 'import':
      return handleImport(importCtx(c), tail, input);
    case 'status':
      return statusPage(c);
    case 'log':
      return logPage(c);
    case 'help':
      return helpPage(c);
    default:
      return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
  }
}

function importCtx(c: Ctx) {
  return {
    socket: c.socket,
    base: c.base,
    address: c.address,
    hostname: c.hostname,
    send: (status: number, meta: string) => send(c.socket, status, meta),
    page: (lines: string[]) => page(c.socket, lines),
    head: (title: string) => head(c, title),
    sec,
    navLinks: () => navLinks(c),
    flash: flashLines,
  };
}

function logsCtx(c: Ctx) {
  return {
    socket: c.socket,
    base: c.base,
    address: c.address,
    fingerprint: c.fingerprint,
    send: (status: number, meta: string) => send(c.socket, status, meta),
    page: (lines: string[]) => page(c.socket, lines),
    head: (title: string) => head(c, title),
    sec,
    navLinks: () => navLinks(c),
  };
}

async function filesPage(c: Ctx, rel: string, input = ''): Promise<void> {
  const st = await statEntry(rel);
  const p = enc(rel);
  if (!st) {
    return page(c.socket, [
      ...head(c, L(t('missing', rel))),
      '',
      ...(isShadowedPath(rel) ? [`⚠ ${t('shadow_warn')}`, ''] : []),
      ...breadcrumbs(c, parentOf(rel)),
      ...sec('sec_actions'),
      ...(isShadowedPath(rel) ? [] : [`=> ${c.base}/do/write/${p} ➕ ${t('create_here')}`]),
      ...navLinks(c),
    ]);
  }
  return st.isDir ? dirPage(c, rel, st.mtime, input) : filePage(c, rel, st, input);
}
async function dirPage(c: Ctx, dir: string, mtime: Date, input: string): Promise<void> {
  const entries = await listDir(dir);
  const dirs = entries.filter((e) => e.isDir).length;
  const shadowWarn = isShadowedPath(dir) || (dir === '' && entries.some((e) => isShadowedPath(e.name)));
  const lines = [
    ...head(c, L(t('dir_title', dir))),
    '',
    ...flashLines(input),
    ...(shadowWarn ? [`⚠ ${t('shadow_warn')}`, ''] : []),
    ...breadcrumbs(c, dir),
    ...sec('sec_info'),
    `* ${t('modified', mtime.toISOString())}`,
    `* ${t('counts', dirs, entries.length - dirs)}`,
    ...sec('sec_actions'),
    `=> ${c.base}/do/mkfile/${enc(dir)} ➕ ${t('new_file')}`,
    `=> ${c.base}/do/mkdir/${enc(dir)} 📁 ${t('new_dir')}`,
    ...(dir === '' ? [`=> ${c.base}/backup 💾 ${t('backup')}`, `=> ${c.base}/import 📥 ${t('import')}`] : []),
    ...sec('sec_contents'),
    '',
  ];
  if (entries.length === 0) lines.push(t('empty_dir'));
  for (const e of entries) {
    const p = enc(join(dir, e.name));
    const name = L(e.name);
    const mark = dir === '' && isShadowedPath(e.name) ? ` ${t('shadowed')}` : '';
    if (e.isDir) lines.push(`=> ${c.base}/files/${p}/ ${icon(e.name, true)} ${name}/${mark}`);
    else lines.push(`=> ${c.base}/files/${p} ${icon(e.name, false)} ${name} (${formatSize(e.size)})${mark}`);
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}
async function filePage(c: Ctx, rel: string, st: { size: number; mtime: Date }, input: string): Promise<void> {
  const p = enc(rel);
  const lines = [
    ...head(c, L(t('file_title', rel))),
    '',
    ...flashLines(input),
    ...(isShadowedPath(rel) ? [`⚠ ${t('shadow_warn')}`, ''] : []),
    ...breadcrumbs(c, parentOf(rel)),
    ...sec('sec_info'),
    `* ${t('size_line', formatSize(st.size), st.size)}`,
    `* ${t('modified', st.mtime.toISOString())}`,
    `* ${t('type_line', getMimeType(rel))}`,
    ...sec('sec_content'),
  ];
  if (st.size <= VIEW_LIMIT) {
    const { data } = await readFileLimited(rel, VIEW_LIMIT);
    if (isText(data)) lines.push('```', fenceSafe(data.toString('utf-8')), '```');
    else lines.push(t('binary_or_big', VIEW_LIMIT));
  } else {
    lines.push(t('binary_or_big', VIEW_LIMIT));
  }
  lines.push(...sec('sec_actions'));
  lines.push(
    `=> ${c.base}/do/write/${p} ✏ ${t('replace')}`,
    `=> ${c.base}/do/append/${p} ➕ ${t('append')}`,
    `=> ${c.base}/do/mv/${p} ↪ ${t('rename')}`,
    `=> ${c.base}/do/rm/${p} 🗑 ${t('delete')}`,
    `=> ${c.base}/view/${p} 👁 ${t('view_raw')}`,
    ...(isShadowedPath(rel) ? [] : [`=> /${p} 🌐 ${t('open_site')}`]),
    '',
    t('view_dl_note')
  );
  lines.push(...navLinks(c));
  page(c.socket, lines);
}
/**
 * Raw file content. Valid UTF-8 text up to VIEW_RAW_LIMIT is sent as text/plain with control
 * characters stripped. Anything else is streamed byte-exact; text/* and unknown types are
 * sent as application/octet-stream so a terminal client never interprets escape bytes.
 */
async function viewRaw(c: Ctx, rel: string): Promise<void> {
  if (rel === '') return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
  const st = await statEntry(rel);
  if (!st) throw new FileError('NOT_FOUND');
  if (st.isDir) throw new FileError('IS_DIR');
  if (st.size <= VIEW_RAW_LIMIT) {
    const { data } = await readFileLimited(rel, VIEW_RAW_LIMIT);
    if (isText(data)) {
      send(c.socket, StatusCode.SUCCESS, 'text/plain; charset=utf-8');
      c.socket.write(data.toString('utf-8').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, ''));
      return;
    }
  }
  const { stream } = await openDownload(rel);
  const mime = getMimeType(rel);
  send(c.socket, StatusCode.SUCCESS, mime.startsWith('text/') || !mime ? 'application/octet-stream' : mime);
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

function recordWrite(c: Ctx, action: string, rel: string) {
  logger.info(`Admin ${action}: ${rel} via cert from ${c.address}`);
  audit(action, rel, 'cert', c.address);
}

/** Label of the signed-in admin, for `createdBy`. */
async function actorLabel(c: Ctx): Promise<string> {
  return c.fingerprint ? labelForFingerprint(c.fingerprint) : 'unknown';
}
/** Audit and log an admin-management action; only the label is recorded. */
function recordAdminAudit(c: Ctx, action: string, label: string) {
  logger.info(`Admin ${action}: ${label} via cert from ${c.address}`);
  audit(action, `admin:${label}`, 'cert', c.address);
}
function adminErrorReply(socket: tls.TLSSocket, error: AdminError) {
  switch (error.code) {
    case 'DB':
      return send(socket, StatusCode.TEMPORARY_FAILURE, t('err_db'));
    case 'NOT_FOUND':
      return send(socket, StatusCode.NOT_FOUND, t('err_notfound'));
    case 'INVALID_FP':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_fp'));
    case 'INVALID_LABEL':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_label'));
    case 'DUPLICATE':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_dup'));
    case 'LIMIT':
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_limit'));
    default:
      return send(socket, StatusCode.BAD_REQUEST, t('err_admin_nomatch'));
  }
}
async function usersPage(c: Ctx, input: string): Promise<void> {
  let entries;
  let dbDown = false;
  try {
    entries = await listAdmins();
  } catch (error) {
    if (!(error instanceof AdminError)) throw error;
    dbDown = true;
    entries = (await getEffectiveEntries()).filter((e) => e.root);
  }
  const lines = [...head(c, t('users')), t('users_intro'), '', ...flashLines(input)];
  if (dbDown) lines.push(`⚠ ${t('err_db')}`, '');
  lines.push(...sec('sec_admins'), '');
  for (const e of entries) {
    if (e.root) lines.push(`* ${t('user_root', e.fingerprint)}`);
    else {
      lines.push(`* ${t('user_row', L(e.label), e.fingerprint, e.createdAt?.toISOString() ?? '', L(e.createdBy))}`);
      lines.push(`=> ${c.base}/do/udel/${encodeURIComponent(e.id ?? '')} 🗑 ${t('user_remove', L(e.label))}`);
    }
  }
  lines.push(...sec('sec_actions'), `=> ${c.base}/do/uadd ➕ ${t('user_add')}`);
  const rej = listRejected();
  lines.push(...sec('sec_rejected'), t('rejected_intro', rej.length), '');
  if (rej.length === 0) lines.push(t('rejected_none'));
  for (const r of rej) {
    lines.push(`* ${t('rejected_row', r.prefix, r.count, r.lastSeen.toISOString())}`);
    lines.push(`=> ${c.base}/do/uapprove/${r.prefix} ✔ ${t('user_approve', r.prefix)}`);
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}
async function doAction(c: Ctx, action: string | undefined, pathParts: string[], rawInput: string): Promise<void> {
  const rel = action === 'cdel' ? '' : decodeParts(pathParts);
  const ask = (key: string, ...args: Array<string | number>) =>
    send(c.socket, StatusCode.INPUT, L(t(key, ...args)));
  const redirect = (to: string) => send(c.socket, StatusCode.REDIRECT_TEMPORARY, to);
  const has = rawInput !== '';
  const value = () => decodeInput(rawInput);
  /** Content under public/admin would never be served: refuse to create it. */
  const noShadow = (target: string) => {
    if (isShadowedPath(target)) throw new FileError('FORBIDDEN');
  };

  switch (action) {
    case 'write': {
      if (rel === '') throw new InputError('path');
      noShadow(rel);
      if (!has) return ask('p_write');
      await writeAtomic(rel, value());
      recordWrite(c, 'write', rel);
      return redirect(`${c.base}/files/${enc(rel)}${done('write')}`);
    }
    case 'append': {
      if (rel === '') throw new InputError('path');
      noShadow(rel);
      if (!has) return ask('p_append');
      try {
        await appendLine(rel, value(), APPEND_MAX_EXISTING);
      } catch (error) {
        if (error instanceof FileError && error.code === 'BAD_PATH' && error.message === 'File too large') {
          return send(c.socket, StatusCode.BAD_REQUEST, t('too_big_edit'));
        }
        throw error;
      }
      recordWrite(c, 'append', rel);
      return redirect(`${c.base}/files/${enc(rel)}${done('append')}`);
    }
    case 'mkfile':
    case 'mkdir': {
      if (!has) return ask(action === 'mkfile' ? 'p_mkfile' : 'p_mkdir', rel || '');
      const name = value().replace(/^\/+/, '');
      const target = join(rel, name);
      noShadow(target);
      if (action === 'mkfile') await createFile(target);
      else await makeDir(target);
      recordWrite(c, action, target);
      return redirect(`${c.base}/files/${enc(target)}${action === 'mkfile' ? '' : '/'}${done(action)}`);
    }
    case 'mv': {
      if (rel === '') throw new InputError('path');
      if (!has) return ask('p_mv');
      const dest = value().replace(/^\/+/, '');
      noShadow(dest);
      await moveEntry(rel, dest);
      const st = await statEntry(dest);
      recordWrite(c, 'mv', `${rel} -> ${dest}`);
      return redirect(`${c.base}/files/${enc(dest)}${st?.isDir ? '/' : ''}${done('mv')}`);
    }
    case 'rm': {
      if (rel === '') throw new InputError('path');
      const name = baseName(rel);
      if (!has) return ask('p_rm', name);
      if (value() !== name) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      await removeEntry(rel);
      recordWrite(c, 'rm', rel);
      return redirect(`${c.base}/files/${enc(parentOf(rel))}${done('rm')}`);
    }
    case 'uadd': {
      if (!has) return ask('p_uadd');
      const [fp = '', ...words] = value().trim().split(/\s+/);
      const entry = await addAdmin(fp, words.join(' '), await actorLabel(c));
      recordAdminAudit(c, 'admin-add', entry.label);
      return redirect(`${c.base}/users${done('uadd')}`);
    }
    case 'udel': {
      const id = pathParts[0] ?? '';
      if (!/^[0-9a-f]{24}$/i.test(id)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      const entry = (await listAdmins()).find((a) => a.id === id);
      if (!entry) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      if (c.fingerprint && safeEqual(entry.fingerprint, c.fingerprint)) {
        return send(c.socket, StatusCode.BAD_REQUEST, t('err_admin_self'));
      }
      if (!has) return ask('p_udel', entry.label);
      if (value() !== entry.label) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      await removeAdmin(id);
      recordAdminAudit(c, 'admin-remove', entry.label);
      return redirect(`${c.base}/users${done('udel')}`);
    }
    case 'uapprove': {
      const prefix = (pathParts[0] ?? '').toUpperCase();
      if (!new RegExp(`^[0-9A-F]{${APPROVE_PREFIX_LEN}}$`).test(prefix)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      if (!has) return ask('p_uapprove', prefix);
      const [typed = '', ...words] = value().trim().split(/\s+/);
      if (typed.toUpperCase() !== prefix) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      const entry = await approveRejected(prefix, words.join(' '), await actorLabel(c));
      recordAdminAudit(c, 'admin-approve', entry.label);
      return redirect(`${c.base}/users${done('uapprove')}`);
    }
    case 'cdel': {
      const id = pathParts[0] ?? '';
      if (!has) return ask('p_cdel');
      if (value().trim().toLowerCase() !== 'yes') return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      const ok = await deleteCommentById(id);
      if (!ok) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      recordWrite(c, 'comment-delete', id.slice(0, 24));
      return redirect(`${c.base}/comments${done('cdel')}`);
    }
    default:
      return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
  }
}

async function commentsPage(c: Ctx, pageArg: string | undefined, input = ''): Promise<void> {
  const pageNum = pageArg !== undefined && /^\d{1,6}$/.test(pageArg) ? Number(pageArg) : 0;
  const total = await countComments();
  const pages = Math.max(1, Math.ceil(total / COMMENTS_PER_PAGE));
  const items = await listAllComments(pageNum * COMMENTS_PER_PAGE, COMMENTS_PER_PAGE);
  const lines = [...head(c, t('comments')), t('comments_title', pageNum + 1, pages, total), '', ...flashLines(input)];
  if (items.length === 0) lines.push(t('no_comments'));
  for (const it of items) {
    const when = it.timestamp instanceof Date ? it.timestamp.toISOString() : '';
    lines.push(`* ${L(it.username)} (${when}) /${L(it.filePath)}`, `> ${L(it.comment)}`);
    lines.push(`=> ${c.base}/do/cdel/${encodeURIComponent(it.id)} 🗑 ${t('delete_comment')}`, '');
  }
  if (pageNum > 0) lines.push(`=> ${c.base}/comments/${pageNum - 1} ${t('newer')}`);
  if (pageNum + 1 < pages) lines.push(`=> ${c.base}/comments/${pageNum + 1} ${t('older')}`);
  page(c.socket, lines);
}

async function statusPage(c: Ctx): Promise<void> {
  const [files, comments] = await Promise.all([sitePublicStats(), countComments()]);
  const yn = (b: boolean) => t(b ? 'yes' : 'no');
  const effective = await getEffectiveEntries();
  const adminCounts = { root: effective.filter((e) => e.root).length, stored: effective.filter((e) => !e.root).length };
  page(c.socket, [
    ...head(c, t('status')),
    ...sec('sec_server'),
    `* ${t('st_uptime', Math.round((Date.now() - startedAt) / 1000))}`,
    `* ${t('st_node', process.version)}`,
    `* ${t('st_lang', L(config.lang))}`,
    `* ${t('st_domains', L(config.allowedDomains.join(', ')))}`,
    `* ${t('st_port', String(config.port))}`,
    `* ${t('st_proxy', yn(config.proxyEnabled))}`,
    ...sec('sec_security'),
    `* ${t('st_titan', config.titanMaxSize, config.titanTimeoutMs)}`,
    `* ${t('st_auth', config.adminFingerprints.length, yn(config.adminToken !== ''))}`,
    `* ${t('st_admins', adminCounts.root, adminCounts.stored)}`,
    ...sec('sec_data'),
    `* ${t('st_mongo', yn(database.isConnected()))}`,
    `* ${t('st_comments', comments)}`,
    `* ${t('st_files', files.files, formatSize(files.bytes))}`,
    ...navLinks(c),
  ]);
}

function logPage(c: Ctx) {
  const entries = getAudit();
  const lines = [...head(c, t('log')), t('log_title'), ''];
  if (entries.length === 0) lines.push(t('log_empty'));
  for (const e of entries) {
    lines.push(`* ${e.time} ${L(e.action)} ${L(e.path)} [${L(e.method)}] ${L(e.address)}`);
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}

const pad2 = (n: number) => String(n).padStart(2, '0');
const pct = (n: number, total: number) => (total > 0 ? ` (${((n / total) * 100).toFixed(1)}%)` : '');
function fmtDuration(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : h > 0 ? `${h}h ${m}m` : `${m}m ${seconds % 60}s`;
}
/** Text block (inside ```): every line is stripped of control characters and fence markers. */
const block = (lines: string[]) => ['```', fenceSafe(lines.join('\n')), '```'];
const BAR_WIDTH = 30;

async function statsPage(c: Ctx, period: StatsPeriod): Promise<void> {
  const snap = getSnapshot(period);
  const [files, comments, admins] = await Promise.all([sitePublicStats(), countComments(), getEffectiveEntries()]);
  const tot = snap.totals;
  const periodLinks = STATS_PERIODS.map((p) => (p === period ? `* ${t('stats_period_' + p)} ●` : `=> ${c.base}/stats/${p} ${t('stats_period_' + p)}`));
  const label = (ts: number) => {
    const d = new Date(ts);
    return period === '24h' ? `${pad2(d.getUTCHours())}:00` : `${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
  };
  const requestRows = snap.series.map((p) => [label(p.t), p.requests] as [string, number]);
  const routeRows = snap.routes.map(([r, n]) => [r.length > 40 ? r.slice(0, 39) + '…' : r, n] as [string, number]).map(([r, n]) => [L(r), n] as [string, number]);
  const statusRows = snap.status.map(([code, n]) => [code === '0' ? t('stats_nostatus') : code, n] as [string, number]);
  const proc = snap.process;
  const mib = (b: number) => `${(b / 1048576).toFixed(1)} MiB`;
  const totalReq = Math.max(1, tot.requests);
  page(c.socket, [
    ...head(c, t('stats')),
    '',
    t('stats_intro'),
    ...sec('stats_sec_period'),
    ...periodLinks,
    ...sec('stats_sec_summary'),
    `* ${t('stats_uptime', fmtDuration(Math.round((Date.now() - startedAt) / 1000)))}`,
    `* ${t('stats_requests', tot.requests)}`,
    `* ${t('stats_admin', tot.admin)}`,
    `* ${t('stats_errors', tot.errors)}${pct(tot.errors, totalReq)}`,
    `* ${t(period === '24h' ? 'stats_unique_day' : 'stats_unique_sum', (tot.uniqueAtLeast ? '≥ ' : '') + tot.unique)}`,
    `* ${t('stats_titan', tot.titan, formatSize(tot.titanBytes))}`,
    `* ${t('stats_bytes', formatSize(tot.bytes))}`,
    ...sec('stats_sec_requests'),
    ...block([...barRows(requestRows, { width: BAR_WIDTH }), '', sparkline(snap.series.map((p) => p.requests))]),
    ...sec('stats_sec_status'),
    ...(statusRows.length ? block(barRows(statusRows, { width: BAR_WIDTH })) : [t('stats_none')]),
    ...sec('stats_sec_routes'),
    ...(routeRows.length ? block(barRows(routeRows, { width: BAR_WIDTH })) : [t('stats_none')]),
    ...sec('stats_sec_sizes'),
    ...block(barRows(snap.sizes, { width: BAR_WIDTH })),
    ...sec('stats_sec_process'),
    `* ${t('stats_proc_now', proc.now ? mib(proc.now.rss) : '-', proc.now ? mib(proc.now.heap) : '-', proc.now ? proc.now.cpu.toFixed(1) : '-')}`,
    ...(proc.rss.length
      ? block([`RSS ${sparkline(proc.rss)} max ${mib(Math.max(...proc.rss))}`, `CPU ${sparkline(proc.cpu)} max ${Math.max(...proc.cpu).toFixed(1)}%`])
      : []),
    t('stats_proc_note'),
    ...sec('sec_data'),
    `* ${t('st_comments', comments)}`,
    `* ${t('st_admins', admins.filter((e) => e.root).length, admins.filter((e) => !e.root).length)}`,
    `* ${t('st_files', files.files, formatSize(files.bytes))}`,
    '',
    t(snap.persistent ? 'stats_store_db' : 'stats_store_mem', config.statsRetentionDays),
    ...navLinks(c),
  ]);
}
async function backupPage(c: Ctx): Promise<void> {
  const w = await walkSite(PUBLIC_ROOT).catch((error) => {
    if (error instanceof BackupError) return null;
    throw error;
  });
  const name = backupName();
  const lines = [...head(c, t('backup')), '', t('backup_intro'), ...sec('sec_info')];
  if (!w) lines.push(`⚠ ${t('backup_toobig_walk')}`);
  else {
    lines.push(
      `* ${t('backup_files', w.files, formatSize(w.bytes))}`,
      `* ${t('backup_symlinks', w.symlinks)}`,
      `* ${t('backup_limits', formatSize(config.backupMaxBytes), Math.round(config.backupTimeoutMs / 1000), formatSize(config.backupConfirmBytes))}`
    );
    if (w.reserved > 0) lines.push('', `⚠ ${t('backup_reserved', w.reserved, formatSize(w.reservedBytes))}`);
    lines.push(...sec('sec_actions'));
    if (isBackupBusy()) lines.push(t('backup_busy'));
    else if (w.bytes > config.backupMaxBytes) lines.push(`⚠ ${t('backup_too_big', formatSize(w.bytes), formatSize(config.backupMaxBytes))}`);
    else lines.push(`=> ${c.base}/backup/${name} 💾 ${t('backup_download', name)}`);
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}
/** Streams `public/` as tar.xz. The header is sent with the first compressed chunk. */
async function backupDownload(c: Ctx, rawInput: string): Promise<void> {
  if (isBackupBusy()) return send(c.socket, StatusCode.TEMPORARY_FAILURE, t('backup_busy'));
  let w;
  try {
    w = await walkSite(PUBLIC_ROOT);
  } catch (error) {
    if (error instanceof BackupError) return send(c.socket, StatusCode.PERMANENT_FAILURE, t('backup_toobig_walk'));
    throw error;
  }
  if (w.bytes > config.backupMaxBytes) {
    return send(c.socket, StatusCode.PERMANENT_FAILURE, L(t('backup_too_big', formatSize(w.bytes), formatSize(config.backupMaxBytes))));
  }
  if (w.bytes > config.backupConfirmBytes) {
    if (rawInput === '') return send(c.socket, StatusCode.INPUT, L(t('p_backup', formatSize(w.bytes))));
    if (!safeEqual(decodeInput(rawInput).trim().toLowerCase(), 'yes')) {
      return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
    }
  }
  try {
    const { bytes } = await startBackup(
      c.socket,
      PUBLIC_ROOT,
      w.entries,
      { maxBytes: config.backupMaxBytes, timeoutMs: config.backupTimeoutMs },
      () => send(c.socket, StatusCode.SUCCESS, 'application/x-xz')
    );
    logger.info(`Admin backup: ${w.files} files, ${w.bytes} bytes, ${bytes} compressed via cert from ${c.address}`);
    audit('backup', 'public', 'cert', c.address);
  } catch (error) {
    if (!(error instanceof BackupError)) throw error;
    logger.warn(`Admin backup aborted (${error.code}) after ${error.started ? 'start' : 'no output'}`);
    if (error.code === 'CLIENT') return;
    if (error.started) return void c.socket.destroy();
    send(c.socket, StatusCode.TEMPORARY_FAILURE, t(error.code === 'BUSY' ? 'backup_busy' : 'backup_failed'));
  }
}
function helpPage(c: Ctx) {
  const host = L(c.hostname);
  const port = String(config.port);
  page(c.socket, [
    ...head(c, t('help_title')),
    '',
    t('help_intro', config.titanMaxSize),
    '',
    t('help_cli'),
    '```',
    `TITAN_TOKEN=... node scripts/titan-client.ts titan --host ${host} --port ${port} --path /dir/file.gmi --file ./file.gmi`,
    '```',
    t('help_cert'),
    '```',
    `node scripts/titan-client.ts titan --host ${host} --port ${port} --path /img/logo.png --file ./logo.png --mime image/png --cert client.crt --key client.key`,
    '```',
    t('help_raw'),
    '```',
    `{ printf 'titan://${host}/dir/file.gmi;mime=text/gemini;size=%s;token=%s\\r\\n' "$(wc -c < file.gmi)" "$TITAN_TOKEN"; cat file.gmi; } | openssl s_client -quiet -connect ${host}:${port}`,
    '```',
    '',
    t('help_view', host),
    '```',
    `node scripts/titan-client.ts titan --host ${host} --port ${port} --path /admin/view/dir/file.gmi --file ./file.gmi --cert client.crt --key client.key`,
    '```',
    '',
    t('help_auth'),
    '',
    t('help_status'),
    '',
    t('help_stats'),
    '',
    t('help_backup'),
    '',
    t('help_import'),
    '```',
    `node scripts/titan-client.ts titan --host ${host} --port ${port} --path /admin/import --file ./site.tar.xz --cert client.crt --key client.key`,
    '```',
    ...navLinks(c),
  ]);
}
