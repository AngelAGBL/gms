import fs from 'fs';
import path from 'path';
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

// Register Handlebars helpers once when this module loads.
registerHandlebarsHelpers();


/** Template tag that opts a page into the comments system. */
const COMMENTS_TAG = '{{{comments}}}';

/** Guards against path traversal escaping the public directory. */
function isInsidePublic(fullPath: string): boolean {
  return fullPath === PUBLIC_ROOT || fullPath.startsWith(PUBLIC_ROOT + path.sep);
}

/** Stats a path, resolving to null on any error (missing, unreadable, ...). */
const statOrNull = (p: string): Promise<fs.Stats | null> => fs.promises.stat(p).catch(() => null);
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
  if (isInsidePublic(plusFullPath) && (await statOrNull(plusFullPath))?.isFile()) {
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
  if (!isInsidePublic(fullPath) || !stat?.isFile()) return null;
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
/** Builds the Gemini content-type meta string for a response. */
function buildContentType(mimeType: string, buffer: Buffer): string {
  let contentType = mimeType;
  const charset = detectCharset(buffer, mimeType);
  if (charset) contentType += `; charset=${charset}`;
  if (mimeType === 'text/gemini') contentType += `; lang=${config.lang}`;
  return contentType;
}

/**
 * Serves a static file from the public directory, with `+page.gmi` priority,
 * Handlebars templating, and the comments system.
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

  let rawContent: Buffer;
  try {
    rawContent = await fs.promises.readFile(fullPath);
  } catch (error) {
    logger.error(`Error reading file ${fullPath}: ${error}`);
    return false;
  }

  const isTemplate = fullPath.endsWith('.hbs') || fullPath.endsWith('.gmi');
  const contentStr = isTemplate ? rawContent.toString('utf-8') : '';

  // Comment interactions only apply to comment-enabled .gmi templates.
  if (
    isTemplate &&
    (await handleCommentInteraction(socket, commentKey, originalPathname, input, contentStr))
  ) {
    return true;
  }

  try {
    const rendered = await renderContent(
      fullPath,
      commentKey,
      rawContent,
      contentStr,
      isTemplate,
      buildRequestContext(socket, originalPathname, input, hostname)
    );
    const buffer = typeof rendered === 'string' ? Buffer.from(rendered, 'utf-8') : rendered;

    const mimeType = getMimeType(fullPath);
    const contentType = buildContentType(mimeType, buffer);

    socket.write(`${StatusCode.SUCCESS} ${contentType}\r\n`);
    socket.write(buffer);

    return true;
  } catch (error) {
    logger.error(`Error serving file ${fullPath}: ${error}`);
    return false;
  }
}
