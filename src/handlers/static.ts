import fs from 'fs';
import type { FileHandle } from 'fs/promises';
import path from 'path';
import type tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { StatusCode } from '../constants.ts';
import { getMimeType } from '../utils/mime.ts';
import { detectCharset } from '../utils/charset.ts';
import { getClientCertificate, getClientCertInfo } from '../utils/certificate.ts';
import { normalizeFingerprint } from '../config/common.ts';
import { renderTemplate } from '../templates/render.ts';
import { registerHandlebarsHelpers } from '../templates/handlebars.ts';
import { getComments, addComment, formatComments } from '../services/comments.ts';
import { PUBLIC_ROOT, sanitizeLabel } from '../utils/safe-path.ts';
import type { GeminiSocket } from '../types.ts';
import { addUnsentBytes } from './unsent.ts';

// Register Handlebars helpers once when this module loads.
registerHandlebarsHelpers();


/** Template tag that opts a page into the comments system. */
const COMMENTS_TAG = '{{{comments}}}';

/** Guards against path traversal escaping the public directory. */
function isInsidePublic(fullPath: string): boolean {
  return fullPath === PUBLIC_ROOT || fullPath.startsWith(PUBLIC_ROOT + path.sep);
}

/** Lstats a path (links are not followed), resolving to null on any error (missing, unreadable, ...). */
const statOrNull = (p: string): Promise<fs.Stats | null> => fs.promises.lstat(p).catch(() => null);
let realRootCache: Promise<string> | undefined;
/**
 * True when no directory between PUBLIC_ROOT and the file's parent is a link, so the file cannot
 * be reached through a symlinked directory. The file itself is checked with lstat/O_NOFOLLOW.
 */
async function parentsAreReal(fullPath: string): Promise<boolean> {
  try {
    const parent = path.dirname(fullPath);
    realRootCache ??= fs.promises.realpath(PUBLIC_ROOT);
    const expected = path.join(await realRootCache, path.relative(PUBLIC_ROOT, parent));
    return (await fs.promises.realpath(parent)) === expected;
  } catch {
    return false;
  }
}
interface ResolvedFile {
  fullPath: string;
  /** Path used for comment lookups; updated when a `+page.gmi` is matched. */
  pathname: string;
}

/**
 * Resolves a request path to a file on disk, trying in order:
 *   1. `+page.gmi` (template with priority)
 *   2. the literal file
 *   3. the literal file with a `.hbs` extension
 *
 * @returns The resolved file, or null when nothing matches.
 */
async function resolveStaticFile(pathname: string): Promise<ResolvedFile | null> {
  if (pathname.endsWith('/') || pathname === '') {
    pathname = path.join(pathname, 'index.gmi');
  }
  // 1. Try +page.gmi (highest priority).
  const cleanPath = pathname.replace(/\.(gmi|hbs)$/, '');
  const pathParts = cleanPath.split('/').filter((p) => p);
  const lastIndex = pathParts.length - 1;
  pathParts[lastIndex] = '+' + pathParts[lastIndex] + '.gmi';
  const plusFilePath = pathParts.join('/');
  const plusFullPath = path.resolve(PUBLIC_ROOT, plusFilePath);
  if (isInsidePublic(plusFullPath) && (await statOrNull(plusFullPath))?.isFile() && (await parentsAreReal(plusFullPath))) {
    return { fullPath: plusFullPath, pathname: '/' + plusFilePath };
  }
  // 2. Try the literal file, then 3. the same path with `.hbs`.
  let fullPath = path.resolve(PUBLIC_ROOT, pathname);
  let stat = await statOrNull(fullPath);
  if (!stat) {
    const hbsStat = await statOrNull(fullPath + '.hbs');
    if (hbsStat) {
      fullPath = fullPath + '.hbs';
      stat = hbsStat;
    }
  }
  if (!isInsidePublic(fullPath) || !stat?.isFile() || !(await parentsAreReal(fullPath))) return null;
  return { fullPath, pathname };
}
/**
 * Handles comment interactions for comment-enabled `.gmi` pages.
 *
 * @param commentKey     Stable key for storing/loading comments (resolved path).
 * @param redirectTarget Original request path to redirect back to after posting.
 * @param fileContent    The already-read file content, to avoid a second read.
 * @returns true if a response was written (and the socket should be closed),
 *          false to continue serving the page normally.
 */
async function handleCommentInteraction(
  socket: GeminiSocket,
  commentKey: string,
  redirectTarget: string,
  input: string,
  fileContent: string
): Promise<boolean> {
  if (!commentKey.endsWith('.gmi') || !input) return false;
  if (!fileContent.includes(COMMENTS_TAG)) return false;

  const clientCert = getClientCertificate(socket);
  if (!clientCert) {
    socket.write(`${StatusCode.CLIENT_CERTIFICATE_REQUIRED} Certificate needed\r\n`);
    socket.end();
    return true;
  }

  // `?input` requests the comment-entry prompt.
  if (input === 'input') {
    socket.write(`${StatusCode.INPUT} Escribe tu comentario\r\n`);
    socket.end();
    return true;
  }

  // Any other query string is a submitted comment.
  let commentText: string;
  try {
    commentText = decodeURIComponent(input);
  } catch {
    socket.write(`${StatusCode.BAD_REQUEST} Bad Request: malformed input\r\n`);
    socket.end();
    return true;
  }

  const fingerprint = normalizeFingerprint(getClientCertInfo(socket)?.fingerprint ?? '') ?? undefined;
  const saved = await addComment(commentKey, clientCert, commentText, fingerprint);
  if (!saved) {
    socket.write(`${StatusCode.TEMPORARY_FAILURE} Could not save comment, try again\r\n`);
    socket.end();
    return true;
  }

  // Redirect back to the original (clean) request path.
  socket.write(`${StatusCode.REDIRECT_TEMPORARY} /${redirectTarget}\r\n`);
  socket.end();
  return true;
}

const MAX_CONTEXT_PATH = 1024;
const MAX_CONTEXT_CN = 128;

/** Control-character-free, length-capped string for template output. */
const cleanValue = (value: string, max: number): string => sanitizeLabel(value.slice(0, max));

/**
 * Request values exposed to templates. Strings are sanitized so `{{{ }}}` cannot
 * inject lines. `client` is undefined without a client certificate.
 */
export function buildRequestContext(
  socket: GeminiSocket,
  pathname: string,
  input: string,
  hostname: string
) {
  let query = input;
  try {
    query = decodeURIComponent(input);
  } catch {
    // Malformed escapes: keep the raw query.
  }
  const info = getClientCertInfo(socket);
  return {
    path: cleanValue('/' + pathname, MAX_CONTEXT_PATH),
    query: cleanValue(query, MAX_CONTEXT_PATH),
    host: cleanValue(hostname, MAX_CONTEXT_CN),
    client: info
      ? {
          cn: cleanValue(info.cn, MAX_CONTEXT_CN),
          fingerprint: cleanValue(info.fingerprint, MAX_CONTEXT_CN),
        }
      : undefined,
  };
}

/**
 * Renders file content, processing it as a Handlebars template for `.gmi`/`.hbs`
 * files and injecting comments when the page opts in.
 *
 * @param contentStr The decoded file content; only used when `isTemplate`.
 */
async function renderContent(
  fullPath: string,
  pathname: string,
  rawContent: Buffer,
  contentStr: string,
  isTemplate: boolean,
  context: object
): Promise<string | Buffer> {
  if (!isTemplate) return rawContent;
  let commentsHtml = '';
  if (contentStr.includes(COMMENTS_TAG)) {
    commentsHtml = formatComments(await getComments(pathname));
  }
  try {
    const now = new Date();
    const out = await renderTemplate(fullPath, contentStr, {
      date: now.toISOString(),
      year: now.getFullYear(),
      comments: commentsHtml,
      ...context,
    });
    return out;
  } catch (error) {
    logger.error(`Handlebars compilation error in ${fullPath}: ${error}`);
    return contentStr; // Serve raw content as a last resort.
  }
}
/** Builds the Gemini content-type meta string for a response. `sample` is the file start (or all of it). */
function buildContentType(mimeType: string, sample: Buffer): string {
  let contentType = mimeType;
  const charset = detectCharset(sample, mimeType);
  if (charset) contentType += `; charset=${charset}`;
  if (mimeType === 'text/gemini') contentType += `; lang=${config.lang}`;
  return contentType;
}

/** Chunk size of streamed files (256 KiB measured ~25% faster than 64 KiB on loopback; 128 KiB to 1 MiB are equal). */
const STREAM_CHUNK_BYTES = 256 * 1024;
/**
 * Bytes of a streamed file used to detect its charset. Files up to this size get exactly the same
 * result as before; for larger text files only the start decides (a UTF-8 sequence cut by the
 * sample end is ignored, but invalid bytes further on are not seen).
 */
export const CHARSET_SAMPLE_BYTES = 64 * 1024;

/** Drops an incomplete UTF-8 sequence at the end of a sample cut from a longer file. */
function trimPartialUtf8(sample: Buffer): Buffer {
  let i = sample.length - 1;
  for (let back = 0; back < 4 && i >= 0; back++, i--) {
    const b = sample[i]!;
    if ((b & 0xc0) === 0x80) continue; // continuation byte, keep looking for the lead byte
    const need = b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : b >= 0xc0 ? 2 : 1;
    return need > sample.length - i ? sample.subarray(0, i) : sample;
  }
  return sample;
}

/**
 * Sends `size` bytes of an open file with backpressure, then ends the socket output. The stream and
 * file descriptor are closed on completion, client disconnect, socket error, idle or total timeout.
 * Resolves when done; never rejects. A file that shrinks while being read destroys the socket so
 * the client sees a truncated transfer instead of a normal end.
 */
function streamFile(gemini: GeminiSocket, fh: FileHandle, size: number, fullPath: string): Promise<void> {
  // Real connections are TLS sockets; the narrow GeminiSocket type does not expose events.
  const socket = gemini as unknown as tls.TLSSocket;
  const stream = fs.createReadStream('', {
    fd: fh,
    start: 0,
    end: size - 1,
    highWaterMark: STREAM_CHUNK_BYTES,
    autoClose: true,
  });
  return new Promise<void>((resolve) => {
    let sent = 0;
    let flushed = 0;
    let done = false;
    let idle: NodeJS.Timeout | undefined;
    const total = setTimeout(() => finish('total time limit reached', true), config.staticMaxMs);
    const armIdle = () => {
      clearTimeout(idle);
      idle = setTimeout(() => finish('client stopped reading', true), config.staticIdleTimeoutMs);
    };
    function finish(reason: string | null, abort: boolean, level: 'debug' | 'error' | 'warn' = 'debug') {
      if (done) return;
      done = true;
      // Chunks accepted by the socket but not flushed are discarded by the close: do not count them as sent.
      addUnsentBytes(socket, sent - flushed);
      clearTimeout(total);
      clearTimeout(idle);
      socket.off('close', onClose);
      socket.off('drain', onDrain);
      stream.destroy();
      if (abort && !socket.destroyed) socket.destroy();
      if (reason) logger[level](`Static file ${fullPath}: ${reason}`);
      resolve();
    }
    const onClose = () => finish('client disconnected', false);
    const onDrain = () => {
      clearTimeout(idle);
      if (!done) stream.resume();
    };
    socket.on('close', onClose);
    stream.on('data', (chunk: string | Buffer) => {
      if (done) return;
      sent += chunk.length;
      const len = chunk.length;
      const ok = socket.write(chunk, (err) => {
        if (!err) flushed += len;
      });
      if (!ok) {
        stream.pause();
        armIdle();
        socket.once('drain', onDrain);
      }
    });
    stream.on('error', (error) => finish(`read error: ${error}`, true, 'error'));
    stream.on('end', () => {
      if (done) return;
      if (sent < size) {
        finish(`file shrank while serving (${sent} of ${size} bytes sent)`, true, 'warn');
        return;
      }
      // Let the buffered tail flush before reporting completion, still bounded by the idle timer.
      armIdle();
      socket.end(() => finish(null, false));
    });
  });
}

/**
 * Serves a static file from the public directory, with `+page.gmi` priority,
 * Handlebars templating, and the comments system. Templates (`.gmi`/`.hbs`) up to
 * STATIC_TEMPLATE_MAX_BYTES are rendered in memory; bigger ones and every other file are streamed.
 *
 * @returns true if the request was handled, false to fall through to a 51.
 */
export async function serveStaticFile(
  socket: GeminiSocket,
  pathname: string,
  input: string,
  hostname: string
): Promise<boolean> {
  const originalPathname = pathname;
  const resolved = await resolveStaticFile(pathname);
  if (!resolved) return false;
  const { fullPath } = resolved;
  const commentKey = resolved.pathname;
  const isTemplate = fullPath.endsWith('.hbs') || fullPath.endsWith('.gmi');
  const mimeType = getMimeType(fullPath);
  let rawContent: Buffer | undefined;
  let fh: FileHandle | undefined;
  let size = 0;
  try {
    // O_NOFOLLOW: a link swapped in after the lstat is refused; O_NONBLOCK: a FIFO cannot hang the open.
    fh = await fs.promises.open(
      fullPath,
      fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK
    );
    // One fstat on the open descriptor decides the path, so the size matches what is read.
    const st = await fh.stat();
    if (!st.isFile()) {
      await fh.close();
      return false;
    }
    size = st.size;
    if (isTemplate && size <= config.staticTemplateMaxBytes) {
      rawContent = await fh.readFile();
      await fh.close();
      fh = undefined;
    } else if (isTemplate) {
      logger.warn(
        `Template ${fullPath} is ${size} bytes (limit ${config.staticTemplateMaxBytes}): served as plain text without rendering`
      );
    }
  } catch (error) {
    await fh?.close().catch(() => {});
    logger.error(`Error reading file ${fullPath}: ${error}`);
    return false;
  }

  if (!rawContent) {
    // Streaming path: only a start sample is read for the charset.
    const file = fh!;
    let header: string;
    try {
      let sample: Buffer = Buffer.alloc(0);
      if (size > 0) {
        const buf: Buffer = Buffer.alloc(Math.min(size, CHARSET_SAMPLE_BYTES));
        const { bytesRead } = await file.read(buf, 0, buf.length, 0);
        sample = buf.subarray(0, bytesRead);
        if (size > CHARSET_SAMPLE_BYTES) sample = trimPartialUtf8(sample);
      }
      header = `${StatusCode.SUCCESS} ${buildContentType(mimeType, sample)}\r\n`;
    } catch (error) {
      await file.close().catch(() => {});
      logger.error(`Error reading file ${fullPath}: ${error}`);
      return false;
    }
    if (socket.destroyed) {
      await file.close().catch(() => {});
      return true;
    }
    socket.write(header);
    if (size === 0) {
      await file.close().catch(() => {});
      return true;
    }
    await streamFile(socket, file, size, fullPath);
    return true;
  }

  const contentStr = rawContent.toString('utf-8');
  // Comment interactions only apply to comment-enabled .gmi templates.
  if (await handleCommentInteraction(socket, commentKey, originalPathname, input, contentStr)) {
    return true;
  }
  try {
    const rendered = await renderContent(
      fullPath,
      commentKey,
      rawContent,
      contentStr,
      true,
      buildRequestContext(socket, originalPathname, input, hostname)
    );
    const buffer = typeof rendered === 'string' ? Buffer.from(rendered, 'utf-8') : rendered;
    const contentType = buildContentType(mimeType, buffer);
    socket.write(`${StatusCode.SUCCESS} ${contentType}\r\n`);
    socket.write(buffer);
    return true;
  } catch (error) {
    logger.error(`Error serving file ${fullPath}: ${error}`);
    return false;
  }
}
