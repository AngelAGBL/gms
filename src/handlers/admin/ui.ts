import type tls from 'tls';
import logger from '../../config/logger.ts';
import { config } from '../../config/server.ts';
import { StatusCode } from '../../constants.ts';
import { getMimeType } from '../../utils/mime.ts';
import { t } from '../../utils/i18n.ts';
import { encodePathForUrl, sanitizeLabel } from '../../utils/safe-path.ts';
import { audit } from '../../services/auth.ts';
import { labelForFingerprint } from '../../services/admins.ts';
import { can, type Capability, type Principal } from '../../services/roles.ts';

export class InputError extends Error {}

/** Percent-decodes URL segments into a relative path; rejects smuggled separators. */
export function decodeParts(parts: string[]): string {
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
export function decodeInput(input: string): string {
  let text: string;
  try {
    text = decodeURIComponent(input);
  } catch {
    throw new InputError('bad encoding');
  }
  return text.replace(/\\([n\\])/g, (_, c: string) => (c === 'n' ? '\n' : '\\'));
}

export const parentOf = (rel: string) => rel.split('/').slice(0, -1).join('/');

export const baseName = (rel: string) => rel.split('/').pop() ?? '';

export const join = (dir: string, name: string) => (dir ? `${dir}/${name}` : name);

export const enc = (rel: string) => encodePathForUrl(rel);

export const L = (s: string) => sanitizeLabel(s);

/** Neutralizes lines that would toggle preformatting inside a ``` block. */
export function fenceSafe(text: string): string {
  return text
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '')
    .split('\n')
    .map((l) => (l.startsWith('```') ? ' ' + l : l))
    .join('\n');
}

export function isText(buf: Buffer): boolean {
  if (buf.includes(0)) return false;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

export function send(socket: tls.TLSSocket, status: number, meta: string) {
  socket.write(`${status} ${meta.replace(/[\r\n]/g, ' ')}\r\n`);
}

export function page(socket: tls.TLSSocket, lines: string[]) {
  send(socket, StatusCode.SUCCESS, `text/gemini; charset=utf-8; lang=${config.lang}`);
  socket.write(lines.join('\n') + '\n');
}

export interface Ctx {
  socket: tls.TLSSocket;
  base: string;
  address: string;
  hostname: string;
  /** Fingerprint of the authenticated certificate (never logged or shown). */
  fingerprint: string | null;
  /** Who is acting and what they may do. Resolved once per request from the certificate. */
  principal: Principal;
}

const FLASH_RE = /^done-(write|append|mkfile|mkdir|mv|rm|cdel|maint|uadd|udel|uapprove|urole|idiscard|iapply)$/;

/** Suffix for redirects: the target page shows a result line for it. */
export const done = (action: string) => `?done-${action}`;

/** Result line for a `?done-<action>` query (whitelisted, never echoes input). */
export function flashLines(input: string): string[] {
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

export function icon(name: string, isDir: boolean): string {
  if (isDir) return '📁';
  const mime = getMimeType(name);
  if (mime.startsWith('text/')) return '📄';
  if (mime.startsWith('image/')) return '🖼';
  return '📦';
}

/** Links to every ancestor of `rel` (root included), for `files/` pages. */
export function breadcrumbs(c: Ctx, rel: string): string[] {
  const parts = rel ? rel.split('/') : [];
  const out = [t('crumbs'), `=> ${c.base}/files/ / (${t('root')})`];
  for (let i = 1; i < parts.length; i++) {
    const sub = parts.slice(0, i).join('/');
    out.push(`=> ${c.base}/files/${enc(sub)}/ ${L('/' + sub)}`);
  }
  return out;
}

/** Section heading plus one-line description. */
export const sec = (key: string) => ['', `## ${t(key)}`];

/** Link lines shown only when the principal holds the capability (`null` = everyone). */
const navEntries = (c: Ctx): Array<[Capability | null, string]> => [
  ['files.read', `=> ${c.base}/files/ 📁 ${t('files')}`],
  ['comments.moderate', `=> ${c.base}/comments 💬 ${t('comments')}`],
  ['users.manage', `=> ${c.base}/users 👤 ${t('users')}`],
  ['logs.view', `=> ${c.base}/logs/ 📜 ${t('logs')}`],
  ['stats.view', `=> ${c.base}/stats 📈 ${t('stats')}`],
  ['backup.create', `=> ${c.base}/backup 💾 ${t('backup')}`],
  ['import.apply', `=> ${c.base}/import 📥 ${t('import')}`],
  ['stats.view', `=> ${c.base}/status 📊 ${t('status')}`],
  ['logs.view', `=> ${c.base}/log 🕘 ${t('log')}`],
  [null, `=> ${c.base}/whoami 🪪 ${t('whoami')}`],
  [null, `=> ${c.base}/help ❓ ${t('help')}`],
];
/** Consistent navigation block shown at the end of every page (only links the principal may use). */
export function navLinks(c: Ctx, skipDashboard = false): string[] {
  return [
    '',
    `## ${t('nav')}`,
    ...(skipDashboard ? [] : [`=> ${c.base}/ 🏠 ${t('dashboard')}`]),
    ...navEntries(c).filter(([cap]) => cap === null || can(c.principal, cap)).map(([, line]) => line),
  ];
}
/** Titles repeat on every page: "# <title>" and the access line. */
export const head = (c: Ctx, title: string) => [`# ${title}`, t('signed_in', t('m_cert')) + ` · ${t('role_line', c.principal.role)}`];

export function recordWrite(c: Ctx, action: string, rel: string) {
  logger.info(`Admin ${action}: ${rel} via cert from ${c.address}`);
  audit(action, rel, 'cert', c.address);
}

/** Label of the signed-in admin, for `createdBy`. */
export async function actorLabel(c: Ctx): Promise<string> {
  return c.fingerprint ? labelForFingerprint(c.fingerprint) : 'unknown';
}

/** Audit and log an admin-management action; only the label is recorded. */
export function recordAdminAudit(c: Ctx, action: string, label: string) {
  logger.info(`Admin ${action}: ${label} via cert from ${c.address}`);
  audit(action, `admin:${label}`, 'cert', c.address);
}
