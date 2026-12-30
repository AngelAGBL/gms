import type tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { StatusCode } from '../constants.ts';
import { t } from '../utils/i18n.ts';
import { authenticateEffective } from '../services/auth.ts';
import { FileError } from '../services/files.ts';
import { AdminError, recordRejected } from '../services/admins.ts';
import { handleLogs } from './logs.ts';
import { handleImport } from './import.ts';
import { STATS_PERIODS, type StatsPeriod } from '../services/stats.ts';
import { isBackupName } from '../services/backup.ts';
import { InputError, decodeParts, send, page, type Ctx, flashLines, sec, navLinks, head } from './admin/ui.ts';
import { filesPage, viewRaw } from './admin/files.ts';
import { doAction } from './admin/actions.ts';
import { usersPage, commentsPage, adminErrorReply, whoamiPage } from './admin/accounts.ts';
import { can, type Capability } from '../services/roles.ts';
import { maintenancePage, statusPage, logPage, statsPage, backupPage, backupDownload, helpPage } from './admin/monitoring.ts';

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

/**
 * Handles requests under the admin prefix (ADMIN_PATH, default `admin`).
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

  // Certificate auth always carries a principal (authenticateEffective fails closed otherwise).
  if (!auth.principal) return send(socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, 'Certificate not authorised');
  const ctx: Ctx = { socket, base: `/${config.adminPath}`, address: clientAddress, hostname, fingerprint: auth.fingerprint, principal: auth.principal };
  try {
    await route(ctx, rest, input);
  } catch (error) {
    if (error instanceof InputError) return send(socket, StatusCode.BAD_REQUEST, t('err_bad'));
    if (error instanceof AdminError) return adminErrorReply(socket, error);
    fileErrorReply(socket, error);
  }
}

/** Capability each panel section needs. `do` is checked per action in doAction; sections not listed need none. */
const SECTION_CAP: Readonly<Record<string, Capability>> = {
  files: 'files.read',
  view: 'files.read',
  comments: 'comments.moderate',
  users: 'users.manage',
  logs: 'logs.view',
  stats: 'stats.view',
  backup: 'backup.create',
  import: 'import.apply',
  maintenance: 'maintenance.toggle',
  status: 'stats.view',
  log: 'logs.view',
};
/** Dashboard block: heading and links, shown only when at least one link is allowed. */
function dashSection(c: Ctx, heading: string, links: Array<[Capability, string]>): string[] {
  const shown = links.filter(([cap]) => can(c.principal, cap)).map(([, l]) => l);
  return shown.length === 0 ? [] : [...sec(heading), ...shown];
}
async function route(c: Ctx, rest: string[], input: string): Promise<void> {
  const [section, ...tail] = rest;
  const needed = section !== undefined && Object.hasOwn(SECTION_CAP, section) ? SECTION_CAP[section] : null;
  if (needed && !can(c.principal, needed)) return send(c.socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, t('err_no_permission'));
  switch (section) {
    case undefined:
      return page(c.socket, [
        ...head(c, t('title')),
        ...dashSection(c, 'sec_files', [
          ['files.read', `=> ${c.base}/files/ 📁 ${t('files')}`],
          ['files.write', `=> ${c.base}/do/mkfile/ ➕ ${t('new_file')}`],
        ]),
        ...dashSection(c, 'sec_comments', [['comments.moderate', `=> ${c.base}/comments 💬 ${t('comments')}`]]),
        ...dashSection(c, 'sec_users', [['users.manage', `=> ${c.base}/users 👤 ${t('users')}`]]),
        ...dashSection(c, 'sec_logs', [['logs.view', `=> ${c.base}/logs/ 📜 ${t('logs')}`]]),
        ...dashSection(c, 'sec_state', [
          ['stats.view', `=> ${c.base}/stats 📈 ${t('stats')}`],
          ['maintenance.toggle', `=> ${c.base}/maintenance 🚧 ${t('maintenance')}`],
          ['backup.create', `=> ${c.base}/backup 💾 ${t('backup')}`],
          ['import.apply', `=> ${c.base}/import 📥 ${t('import')}`],
          ['stats.view', `=> ${c.base}/status 📊 ${t('status')}`],
          ['logs.view', `=> ${c.base}/log 🕘 ${t('log')}`],
        ]),
        ...sec('sec_help'),
        `=> ${c.base}/whoami 🪪 ${t('whoami')}`,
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
    case 'maintenance':
      return maintenancePage(c, input);
    case 'status':
      return statusPage(c);
    case 'log':
      return logPage(c);
    case 'help':
      return helpPage(c);
    case 'whoami':
      return whoamiPage(c);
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
    principal: c.principal,
    can: (cap: Capability) => can(c.principal, cap),
  };
}

function logsCtx(c: Ctx) {
  return {
    socket: c.socket,
    base: c.base,
    address: c.address,
    fingerprint: c.fingerprint,
    principal: c.principal,
    send: (status: number, meta: string) => send(c.socket, status, meta),
    page: (lines: string[]) => page(c.socket, lines),
    head: (title: string) => head(c, title),
    sec,
    navLinks: () => navLinks(c),
  };
}
