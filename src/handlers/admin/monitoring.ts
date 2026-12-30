import logger from '../../config/logger.ts';
import { config } from '../../config/server.ts';
import { database } from '../../config/database.ts';
import { StatusCode, STATS_MAX_CLIENTS_PER_DAY } from '../../constants.ts';
import { t } from '../../utils/i18n.ts';
import { audit, getAudit } from '../../services/auth.ts';
import { sitePublicStats } from '../../services/files.ts';
import { getEffectiveEntries } from '../../services/admins.ts';
import { safeEqual } from '../../services/auth.ts';
import { getSnapshot, STATS_PERIODS, type StatsPeriod } from '../../services/stats.ts';
import { barRows, sparkline } from '../../utils/charts.ts';
import { BackupError, backupName, isBackupBusy, startBackup, walkSite } from '../../services/backup.ts';
import { PUBLIC_ROOT } from '../../utils/safe-path.ts';
import { countComments } from '../../services/comments.ts';
import { ROLES, type RoleName } from '../../services/roles.ts';
import { decodeInput, L, fenceSafe, send, page, type Ctx, formatSize, sec, navLinks, head, flashLines } from './ui.ts';
import { isMaintenance } from '../../runtime/maintenance.ts';

const startedAt = Date.now();

export async function statusPage(c: Ctx): Promise<void> {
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
    `* ${t('st_domains', L([...config.allowedDomains, ...(config.defaultHost ? ['_'] : [])].join(', ')))}`,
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

export function logPage(c: Ctx) {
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

export function maintenancePage(c: Ctx, input = ''): void {
  const on = isMaintenance();
  page(c.socket, [
    ...head(c, t('maintenance')),
    '',
    t('maint_intro'),
    '',
    ...flashLines(input),
    on ? t('maint_state_on') : t('maint_state_off'),
    '',
    on ? `=> ${c.base}/do/maintenance/off ✅ ${t('maint_turn_off')}` : `=> ${c.base}/do/maintenance/on 🚧 ${t('maint_turn_on')}`,
    ...navLinks(c),
  ]);
}

export async function statsPage(c: Ctx, period: StatsPeriod): Promise<void> {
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
  const clientRows = snap.clients.map(([a, n]) => [L(a), n] as [string, number]);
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
    ...sec('stats_sec_clients'),
    ...(clientRows.length ? block(barRows(clientRows, { width: BAR_WIDTH })) : [t('stats_none')]),
    t('stats_clients_note', STATS_MAX_CLIENTS_PER_DAY),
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

export async function backupPage(c: Ctx): Promise<void> {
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
export async function backupDownload(c: Ctx, rawInput: string): Promise<void> {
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

export function helpPage(c: Ctx) {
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
    `node scripts/titan-client.ts titan --host ${host} --port ${port} --path ${c.base}/view/dir/file.gmi --file ./file.gmi --cert client.crt --key client.key`,
    '```',
    '',
    t('help_auth'),
    ...sec('help_roles_title'),
    t('help_roles'),
    '',
    ...(Object.keys(ROLES) as RoleName[]).map((r) => `* ${r}: ${ROLES[r].join(', ')}`),
    '',
    t('help_code'),
    '',
    ...(c.principal?.root ? [t('help_code_howto'), ''] : []),
    t('help_status'),
    '',
    t('help_stats'),
    '',
    t('help_backup'),
    '',
    t('help_import'),
    '```',
    `node scripts/titan-client.ts titan --host ${host} --port ${port} --path ${c.base}/import --file ./site.tar.xz --cert client.crt --key client.key`,
    '```',
    ...navLinks(c),
  ]);
}
