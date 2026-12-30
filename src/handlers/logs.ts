import type tls from 'tls';
import { config } from '../config/server.ts';
import { StatusCode } from '../constants.ts';
import { t } from '../utils/i18n.ts';
import { resolvePrincipal } from '../services/admins.ts';
import { can, type Principal } from '../services/roles.ts';
import {
  HISTORY_LEVELS,
  queryHistory,
  recent,
  redactLogText,
  renderLine,
  subscribe,
  type HistoryLevel,
  type LogEntry,
} from '../services/logs.ts';

// Nothing in this module logs: viewing logs must not create log lines, and the streamed or
// listed content is never written anywhere else. Open/close of streams are not logged either.

const PAGE_SIZE = 50;
const MAX_PAGE = 200;
const MAX_TEXT = 64;
const BACKLOG = 50;
const FLUSH_MS = 250;
const MAX_BUFFER_LINES = 200;
const MAX_WRITABLE = 64 * 1024;

/** What the handler needs from admin.ts (kept as an object to avoid an import cycle). */
export interface LogsCtx {
  socket: tls.TLSSocket;
  base: string;
  address: string;
  /** Fingerprint of the authenticated certificate. */
  fingerprint: string | null;
  principal: Principal;
  send(status: number, meta: string): void;
  page(lines: string[]): void;
  head(title: string): string[];
  sec(key: string): string[];
  navLinks(): string[];
}

let liveTotal = 0;
const liveByAddress = new Map<string, number>();

/** Decodes and validates the filter text from a raw query; null when invalid. */
function parseText(rawInput: string): string | null {
  let text: string;
  try {
    text = decodeURIComponent(rawInput);
  } catch {
    return null;
  }
  text = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').trim();
  return text.length <= MAX_TEXT ? text : null;
}

export async function handleLogs(c: LogsCtx, tail: string[], input: string): Promise<void> {
  const [sub, ...rest] = tail;
  switch (sub) {
    case undefined:
      return hub(c);
    case 'live':
      return rest.length === 0 ? live(c) : c.send(StatusCode.NOT_FOUND, 'Not Found');
    case 'history':
      return history(c, rest, input);
    case 'find': {
      if (input === '') return c.send(StatusCode.INPUT, t('p_logfind', MAX_TEXT));
      const text = parseText(input);
      if (text === null) return c.send(StatusCode.BAD_REQUEST, t('err_bad'));
      return c.send(StatusCode.REDIRECT_TEMPORARY, `${c.base}/logs/history/all/0${text ? '?' + encodeURIComponent(text) : ''}`);
    }
    default:
      return c.send(StatusCode.NOT_FOUND, 'Not Found');
  }
}

function hub(c: LogsCtx): void {
  c.page([
    ...c.head(t('logs')),
    t('logs_intro'),
    ...c.sec('sec_logs'),
    `=> ${c.base}/logs/live 🔴 ${t('logs_live')}`,
    `=> ${c.base}/logs/history/all/0 📜 ${t('logs_history_all')}`,
    `=> ${c.base}/logs/history/warn/0 ⚠ ${t('logs_history_warn')}`,
    `=> ${c.base}/logs/history/error/0 ⛔ ${t('logs_history_error')}`,
    `=> ${c.base}/logs/find 🔎 ${t('logs_find')}`,
    ...c.sec('sec_help'),
    t('logs_help', config.logsLiveMaxClients, Math.round(config.logsLiveMaxMs / 1000)),
    ...c.navLinks(),
  ]);
}

async function history(c: LogsCtx, rest: string[], input: string): Promise<void> {
  const [lvl = '', pageArg = '0', ...extra] = rest;
  if (extra.length > 0 || !HISTORY_LEVELS.includes(lvl as HistoryLevel) || !/^\d{1,3}$/.test(pageArg)) {
    return c.send(StatusCode.BAD_REQUEST, t('err_bad'));
  }
  const page = Number(pageArg);
  const text = parseText(input);
  if (page > MAX_PAGE || text === null) return c.send(StatusCode.BAD_REQUEST, t('err_bad'));
  const level = lvl as HistoryLevel;

  const result = await queryHistory({ level, text, page, pageSize: PAGE_SIZE });
  const q = text ? '?' + encodeURIComponent(text) : '';
  const link = (l: string, p: number) => `${c.base}/logs/history/${l}/${p}${q}`;
  const lines = [
    ...c.head(t('logs')),
    t('logs_history_title', level, page + 1, redactLogText(text) || '-', t(result.source === 'mongo' ? 'logs_src_db' : 'logs_src_mem')),
    '',
    `=> ${c.base}/logs/ ${t('logs_hub')}`,
    ...HISTORY_LEVELS.filter((l) => l !== level).map((l) => `=> ${link(l, 0)} ${t('logs_history_' + l)}`),
    `=> ${c.base}/logs/find 🔎 ${t('logs_find')}`,
    '',
  ];
  if (result.entries.length === 0) lines.push(t('logs_none'));
  else lines.push('```', ...result.entries.map(renderLine), '```');
  if (page > 0) lines.push(`=> ${link(level, page - 1)} ${t('newer')}`);
  if (result.hasMore && page < MAX_PAGE) lines.push(`=> ${link(level, page + 1)} ${t('older')}`);
  lines.push(...c.navLinks());
  c.page(lines);
}

/** Streams the log as text/plain until the client leaves, the time limit hits or access is revoked. */
async function live(c: LogsCtx): Promise<void> {
  const { socket } = c;
  if (liveTotal >= config.logsLiveMaxClients || (liveByAddress.get(c.address) ?? 0) >= 1) {
    return c.send(StatusCode.SLOW_DOWN, '5');
  }
  liveTotal++;
  liveByAddress.set(c.address, (liveByAddress.get(c.address) ?? 0) + 1);

  let buffer: string[] = [];
  let skipped = 0;
  const timers: NodeJS.Timeout[] = [];
  let unsubscribe: () => void = () => {};
  let released = false;

  await new Promise<void>((resolve) => {
    const finish = () => {
      if (released) return;
      released = true;
      for (const tm of timers) {
        clearInterval(tm);
        clearTimeout(tm);
      }
      unsubscribe();
      liveTotal--;
      const n = (liveByAddress.get(c.address) ?? 1) - 1;
      if (n > 0) liveByAddress.set(c.address, n);
      else liveByAddress.delete(c.address);
      socket.off('close', finish);
      socket.off('error', finish);
      resolve();
    };
    socket.on('close', finish);
    socket.on('error', finish);

    const stop = () => {
      // Clean close: handleRequest ends the socket once this promise resolves.
      finish();
    };
    const tooSlow = () => socket.writableLength > MAX_WRITABLE;
    const write = (text: string) => {
      if (socket.destroyed || !socket.writable) return finish();
      if (tooSlow()) {
        socket.destroy();
        return finish();
      }
      socket.write(text);
    };

    c.send(StatusCode.SUCCESS, 'text/plain; charset=utf-8');
    const backlog = recent(BACKLOG).map(renderLine);
    if (backlog.length > 0) write(backlog.join('\n') + '\n');

    unsubscribe = subscribe((e: LogEntry) => {
      if (buffer.length >= MAX_BUFFER_LINES) skipped++;
      else buffer.push(renderLine(e));
    });
    timers.push(
      setInterval(() => {
        if (buffer.length === 0 && skipped === 0) return;
        const out = (skipped > 0 ? [`[${skipped} lines skipped]`] : []).concat(buffer);
        buffer = [];
        skipped = 0;
        write(out.join('\n') + '\n');
      }, FLUSH_MS),
      setTimeout(stop, config.logsLiveMaxMs),
      setInterval(() => {
        void stillAuthorized(c.fingerprint).then((ok) => {
          if (!ok) stop();
        });
      }, config.logsReauthMs)
    );
  });
}

/** Re-resolves the principal from the certificate: a revoked admin or a role without logs.view stops the stream. */
async function stillAuthorized(fingerprint: string | null): Promise<boolean> {
  if (!fingerprint || !config.adminPanelEnabled) return false;
  return can(await resolvePrincipal(fingerprint), 'logs.view');
}
