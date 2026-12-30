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
import { usersPage, commentsPage, adminErrorReply } from './admin/accounts.ts';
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

  const ctx: Ctx = { socket, base: `/${config.adminPath}`, address: clientAddress, hostname, fingerprint: auth.fingerprint };
  try {
    await route(ctx, rest, input);
  } catch (error) {
    if (error instanceof InputError) return send(socket, StatusCode.BAD_REQUEST, t('err_bad'));
    if (error instanceof AdminError) return adminErrorReply(socket, error);
    fileErrorReply(socket, error);
  }
}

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
        `=> ${c.base}/maintenance 🚧 ${t('maintenance')}`,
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
    case 'maintenance':
      return maintenancePage(c, input);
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
