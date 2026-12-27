import type tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { database } from '../config/database.ts';
import { StatusCode } from '../constants.ts';
import { getMimeType } from '../utils/mime.ts';
import { t } from '../utils/i18n.ts';
import { encodePathForUrl, sanitizeLabel, splitSafeSegments } from '../utils/safe-path.ts';
import { isAllowedDomain } from '../utils/validation.ts';
import {
  audit,
  authenticate,
  checkRate,
  createSession,
  destroySession,
  getAudit,
  recordFail,
  validateSession,
} from '../services/auth.ts';
import {
  FileError,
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
import { countComments, deleteCommentById, listAllComments } from '../services/comments.ts';

const VIEW_LIMIT = 64 * 1024;
const APPEND_MAX_EXISTING = 8 * 1024 * 1024;
const COMMENTS_PER_PAGE = 20;
const SID_RE = /^[A-Za-z0-9_-]{43}$/;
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
  method: string;
  address: string;
  hostname: string;
  sid: string | null;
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
  if (!config.adminEnabled) return send(socket, StatusCode.NOT_FOUND, 'Not Found');

  let rest = pathname.split('/').filter((p) => p).slice(1);
  let sid: string | null = null;
  if (rest[0] === 's') {
    sid = rest[1] && SID_RE.test(rest[1]) ? rest[1] : '';
    rest = rest.slice(2);
  }

  // 1. Authorized client certificate, 2. session id, 3. token login.
  const certAuth = authenticate({ socket });
  let method: string | null = null;
  let base = '/admin';
  if (certAuth.ok) {
    method = 'cert';
  } else if (config.adminToken && sid && validateSession(sid)) {
    method = 'token';
    base = `/admin/s/${sid}`;
  }

  if (!method) {
    if (!config.adminToken) {
      const certPresented = !certAuth.ok && certAuth.certPresented;
      return certPresented
        ? send(socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, 'Certificate not authorised')
        : send(socket, StatusCode.CLIENT_CERTIFICATE_REQUIRED, 'Client certificate required');
    }
    if (rest.length > 0 || sid !== null) return send(socket, StatusCode.REDIRECT_TEMPORARY, '/admin');
    if (input === '') return send(socket, StatusCode.INPUT_SENSITIVE, t('p_login'));
    const wait = checkRate(clientAddress);
    if (wait > 0) return send(socket, StatusCode.SLOW_DOWN, String(wait));
    let token: string;
    try {
      token = decodeURIComponent(input);
    } catch {
      return send(socket, StatusCode.BAD_REQUEST, t('err_bad'));
    }
    const res = authenticate({ socket, token });
    if (!res.ok) {
      recordFail(clientAddress);
      logger.warn(`Admin login failed from ${clientAddress}`);
      return send(socket, StatusCode.INPUT_SENSITIVE, t('bad_token'));
    }
    const newSid = createSession();
    if (!newSid) return send(socket, StatusCode.TEMPORARY_FAILURE, t('err_sessions'));
    logger.info(`Admin login (token) from ${clientAddress}`);
    return send(socket, StatusCode.REDIRECT_TEMPORARY, `/admin/s/${newSid}/`);
  }

  const ctx: Ctx = { socket, base, method, address: clientAddress, hostname, sid: base === '/admin' ? null : sid };
  try {
    await route(ctx, rest, input);
  } catch (error) {
    if (error instanceof InputError) return send(socket, StatusCode.BAD_REQUEST, t('err_bad'));
    fileErrorReply(socket, error);
  }
}

const TITAN_DEFAULT_PORT = 1965;
const TITAN_MIME_RE = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i;
const FLASH_RE = /^done-(write|append|mkfile|mkdir|mv|rm|cdel)$/;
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
/**
 * Builds a token-less `titan://` link for `rel` (a file path, not a directory),
 * or null when Titan is off or the host/path is not acceptable. Never carries
 * credentials: clients authenticate with their certificate or add `;token=` themselves.
 */
function titanUrl(c: Ctx, rel: string, mime?: string): string | null {
  if (!config.adminEnabled || rel === '' || !isAllowedDomain(c.hostname)) return null;
  if (!/^[A-Za-z0-9.-]+$/.test(c.hostname)) return null;
  try {
    splitSafeSegments(rel);
  } catch {
    return null;
  }
  const port = config.port !== TITAN_DEFAULT_PORT ? `:${config.port}` : '';
  const m = mime && TITAN_MIME_RE.test(mime) ? `;mime=${mime}` : '';
  return `titan://${c.hostname}${port}/${enc(rel)}${m}`;
}
/** Titan link to create a new file inside directory `dir` (the client edits the name). */
function titanUploadHere(c: Ctx, dir: string): string | null {
  return titanUrl(c, join(dir, t('new_name')), 'text/gemini');
}
/** Links to every ancestor of `rel` (root included), for `files/` or `raw/` pages. */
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
    `=> ${c.base}/status 📊 ${t('status')}`,
    `=> ${c.base}/log 🕘 ${t('log')}`,
    `=> ${c.base}/help ❓ ${t('help')}`,
    ...(c.sid ? [`=> ${c.base}/logout 🚪 ${t('logout')}`] : []),
  ];
}
/** Titles repeat on every page: "# <title>" and the access line. */
const head = (c: Ctx, title: string) => [`# ${title}`, t('signed_in', c.method === 'cert' ? t('m_cert') : t('m_token'))];
async function route(c: Ctx, rest: string[], input: string): Promise<void> {
  const [section, ...tail] = rest;
  switch (section) {
    case undefined:
      return page(c.socket, [
        ...head(c, t('title')),
        ...sec('sec_files'),
        `=> ${c.base}/files/ 📁 ${t('files')}`,
        `=> ${c.base}/raw/ 📝 ${t('raw_entry')}`,
        `=> ${c.base}/do/mkfile/ ➕ ${t('new_file')}`,
        ...(titanUploadHere(c, '') ? [`=> ${titanUploadHere(c, '')} ⬆ ${t('upload_here')}`] : []),
        ...sec('sec_comments'),
        `=> ${c.base}/comments 💬 ${t('comments')}`,
        ...sec('sec_state'),
        `=> ${c.base}/status 📊 ${t('status')}`,
        `=> ${c.base}/log 🕘 ${t('log')}`,
        ...sec('sec_help'),
        `=> ${c.base}/help ❓ ${t('help')}`,
        ...(c.sid ? ['', `=> ${c.base}/logout 🚪 ${t('logout')}`] : []),
      ]);
    case 'files':
      return filesPage(c, decodeParts(tail), input);
    case 'raw':
      return rawPage(c, decodeParts(tail), input);
    case 'do':
      return doAction(c, tail[0], tail.slice(1), input);
    case 'dl':
      return download(c, decodeParts(tail));
    case 'comments':
      return commentsPage(c, tail[0], input);
    case 'status':
      return statusPage(c);
    case 'log':
      return logPage(c);
    case 'help':
      return helpPage(c);
    case 'logout':
      if (c.sid) destroySession(c.sid);
      return send(c.socket, StatusCode.REDIRECT_TEMPORARY, '/admin');
    default:
      return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
  }
}

async function filesPage(c: Ctx, dir: string, input = '', rawEntry = false): Promise<void> {
  const st = await statEntry(dir);
  if (st && !st.isDir) return send(c.socket, StatusCode.REDIRECT_TEMPORARY, `${c.base}/raw/${enc(dir)}`);
  const entries = await listDir(dir);
  const dirs = entries.filter((e) => e.isDir).length;
  const lines = [
    ...head(c, L(t(rawEntry ? 'raw_root_title' : 'dir_title', dir))),
    '',
    ...flashLines(input),
    ...breadcrumbs(c, dir),
    ...sec('sec_actions'),
    `=> ${c.base}/do/mkfile/${enc(dir)} ➕ ${t('new_file')}`,
    `=> ${c.base}/do/mkdir/${enc(dir)} 📁 ${t('new_dir')}`,
  ];
  const up = titanUploadHere(c, dir);
  if (up) lines.push(`=> ${up} ⬆ ${t('upload_here')}`, t('upload_hint', t('new_name')));
  lines.push(...sec('sec_contents'), t('counts', dirs, entries.length - dirs), '');
  if (entries.length === 0) lines.push(t('empty_dir'));
  for (const e of entries) {
    const p = enc(join(dir, e.name));
    const name = L(e.name);
    if (e.isDir) lines.push(`=> ${c.base}/files/${p}/ ${icon(e.name, true)} ${name}/`);
    else lines.push(`=> ${c.base}/raw/${p} ${icon(e.name, false)} ${name} (${formatSize(e.size)})`);
    if (!e.isDir && isEditableText(e.name, e.size)) {
      const tu = titanUrl(c, join(dir, e.name), getMimeType(e.name));
      if (tu) lines.push(`=> ${tu} ✎ ${t('edit_titan')}: ${name}`);
    }
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}
/** Text files small enough to be edited as a whole through a Titan client. */
function isEditableText(name: string, size: number): boolean {
  return getMimeType(name).startsWith('text/') && size <= config.titanMaxSize;
}
async function rawPage(c: Ctx, rel: string, input = ''): Promise<void> {
  if (rel === '') return filesPage(c, '', input, true);
  const st = await statEntry(rel);
  const p = enc(rel);
  const parent = parentOf(rel);
  if (!st) {
    const tu = titanUrl(c, rel, getMimeType(rel));
    return page(c.socket, [
      ...head(c, L(t('missing', rel))),
      '',
      ...breadcrumbs(c, parent),
      ...sec('sec_actions'),
      `=> ${c.base}/do/write/${p} ➕ ${t('create_here')}`,
      ...(tu ? [`=> ${tu} ⬆ ${t('create_titan')}`, t('titan_note')] : []),
      ...navLinks(c),
    ]);
  }
  if (st.isDir) return send(c.socket, StatusCode.REDIRECT_TEMPORARY, `${c.base}/files/${p}/`);
  const lines = [
    ...head(c, L(t('raw_title', rel))),
    '',
    ...flashLines(input),
    ...breadcrumbs(c, parent),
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
  const tu = titanUrl(c, rel, getMimeType(rel));
  if (tu) lines.push(`=> ${tu} ✎ ${isEditableText(rel, st.size) ? t('edit_titan') : t('replace_titan')}`, t('titan_note'));
  lines.push(
    `=> ${c.base}/do/write/${p} ✏ ${t('replace')}`,
    `=> ${c.base}/do/append/${p} ➕ ${t('append')}`,
    `=> ${c.base}/do/mv/${p} ↪ ${t('rename')}`,
    `=> ${c.base}/do/rm/${p} 🗑 ${t('delete')}`,
    `=> ${c.base}/dl/${p} ⬇ ${t('download')}`,
    `=> /${p} 🌐 ${t('open_site')}`
  );
  const up = titanUploadHere(c, parent);
  if (up) lines.push(`=> ${up} ⬆ ${t('upload_here')}`);
  lines.push(...navLinks(c));
  page(c.socket, lines);
}
async function download(c: Ctx, rel: string): Promise<void> {
  if (rel === '') return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
  const { stream } = await openDownload(rel);
  const mime = getMimeType(rel);
  send(c.socket, StatusCode.SUCCESS, mime.startsWith('text/') ? `${mime}; charset=utf-8` : mime);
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
  logger.info(`Admin ${action}: ${rel} via ${c.method} from ${c.address}`);
  audit(action, rel, c.method, c.address);
}

async function doAction(c: Ctx, action: string | undefined, pathParts: string[], rawInput: string): Promise<void> {
  const rel = action === 'cdel' ? '' : decodeParts(pathParts);
  const ask = (key: string, ...args: Array<string | number>) =>
    send(c.socket, StatusCode.INPUT, L(t(key, ...args)));
  const redirect = (to: string) => send(c.socket, StatusCode.REDIRECT_TEMPORARY, to);
  const has = rawInput !== '';
  const value = () => decodeInput(rawInput);

  switch (action) {
    case 'write': {
      if (rel === '') throw new InputError('path');
      if (!has) return ask('p_write');
      await writeAtomic(rel, value());
      recordWrite(c, 'write', rel);
      return redirect(`${c.base}/raw/${enc(rel)}${done('write')}`);
    }
    case 'append': {
      if (rel === '') throw new InputError('path');
      if (!has) return ask('p_append');
      const st = await statEntry(rel);
      if (!st) throw new FileError('NOT_FOUND');
      if (st.isDir) throw new FileError('IS_DIR');
      if (st.size > APPEND_MAX_EXISTING) return send(c.socket, StatusCode.BAD_REQUEST, t('too_big_edit'));
      const { data } = await readFileLimited(rel, APPEND_MAX_EXISTING);
      const sep = data.length > 0 && data[data.length - 1] !== 0x0a ? '\n' : '';
      await writeAtomic(rel, Buffer.concat([data, Buffer.from(sep + value() + '\n', 'utf-8')]));
      recordWrite(c, 'append', rel);
      return redirect(`${c.base}/raw/${enc(rel)}${done('append')}`);
    }
    case 'mkfile':
    case 'mkdir': {
      if (!has) return ask(action === 'mkfile' ? 'p_mkfile' : 'p_mkdir', rel || '');
      const name = value().replace(/^\/+/, '');
      const target = join(rel, name);
      if (action === 'mkfile') await createFile(target);
      else await makeDir(target);
      recordWrite(c, action, target);
      return redirect(`${c.base}/${action === 'mkfile' ? 'raw' : 'files'}/${enc(target)}${done(action)}`);
    }
    case 'mv': {
      if (rel === '') throw new InputError('path');
      if (!has) return ask('p_mv');
      const dest = value().replace(/^\/+/, '');
      await moveEntry(rel, dest);
      const st = await statEntry(dest);
      recordWrite(c, 'mv', `${rel} -> ${dest}`);
      return redirect(`${c.base}/${st?.isDir ? 'files' : 'raw'}/${enc(dest)}${st?.isDir ? '/' : ''}${done('mv')}`);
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
    `* ${t('st_auth', yn(config.adminToken !== ''), config.adminFingerprints.length)}`,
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
    t('help_status'),
    ...sec('sec_links'),
    t('help_links'),
    t('help_links_token'),
    ...navLinks(c),
  ]);
}
