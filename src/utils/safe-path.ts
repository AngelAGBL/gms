import fs from 'fs/promises';
import path from 'path';
import { config } from '../config/server.ts';
import { TMP_PREFIX } from '../constants.ts';

/** Absolute path to the public/ directory (same formula as the static handler). */
export const PUBLIC_ROOT = path.resolve(
  path.dirname(new URL(import.meta.url).pathname),
  '../../',
  config.publicDir
);

export const MAX_PATH_BYTES = 512;
export const MAX_SEGMENT_BYTES = 255;
export const MAX_DEPTH = 8;

export type SafePathCode = 'BAD_PATH' | 'FORBIDDEN';

/** Error raised for paths that are malformed or not allowed. */
export class SafePathError extends Error {
  code: SafePathCode;
  constructor(code: SafePathCode, message: string) {
    super(message);
    this.code = code;
  }
}

/**
 * True for names that are never served, listed or written:
 * `+name` route sources, `.styles`/`.matchers` modules and in-flight uploads.
 */
export function isReservedPart(part: string): boolean {
  return (
    part.startsWith('+') ||
    /^\.(styles|matchers)\.(ts|js|mjs)$/.test(part) ||
    part.startsWith(TMP_PREFIX)
  );
}

/**
 * True for route and module sources (`+name`, `.styles.*`, `.matchers.*`): code the server
 * imports. In-flight uploads (TMP_PREFIX) are reserved but are not code names.
 */
export function isCodeName(part: string): boolean {
  return isReservedPart(part) && !part.startsWith(TMP_PREFIX);
}

/**
 * True when `rel` lives under a root entry named like the admin prefix (any case). That prefix
 * (ADMIN_PATH, default `admin`) is the panel, so such content is never served.
 */
export function isShadowedPath(rel: string, adminPath: string | null = config.adminPanelDisabled ? null : config.adminPath): boolean {
  if (adminPath === null) return false;
  return rel.split('/')[0].toLowerCase() === adminPath.toLowerCase();
}
export interface ResolveOptions {
  /** Fail with BAD_PATH if the final path does not exist. */
  mustExist?: boolean;
  /** Accept reserved names (`+x`, `.styles.*`, `.tmp-titan-*`). Only for trusted internal callers. */
  allowReserved?: boolean;
  /** Accept code names only; never lifts TMP_PREFIX nor the shadowed admin root. Needs a CodeGrant (services/files.ts). */
  allowCode?: boolean;
}

export interface SplitOptions {
  allowReserved?: boolean;
  allowCode?: boolean;
  /** Maximum number of segments (default MAX_DEPTH). */
  maxDepth?: number;
}

export interface ResolvedPath {
  /** Normalized path relative to public/ ('' for the root). */
  rel: string;
  /** Absolute path on disk. */
  full: string;
}

/** Validates the syntax of a relative path and returns its segments. */
export function splitSafeSegments(rel: string, opts: SplitOptions = {}): string[] {
  if (typeof rel !== 'string') throw new SafePathError('BAD_PATH', 'Invalid path');
  if (rel === '') return [];
  if (/[\u0000-\u001F\u007F\\]/.test(rel) || rel.includes('\uFFFD')) {
    throw new SafePathError('BAD_PATH', 'Invalid characters in path');
  }
  if (Buffer.byteLength(rel, 'utf-8') > MAX_PATH_BYTES) {
    throw new SafePathError('BAD_PATH', 'Path too long');
  }
  const segments = rel.split('/');
  if (segments.length > (opts.maxDepth ?? MAX_DEPTH)) throw new SafePathError('BAD_PATH', 'Path too deep');
  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') {
      throw new SafePathError('BAD_PATH', 'Invalid path segment');
    }
    if (Buffer.byteLength(seg, 'utf-8') > MAX_SEGMENT_BYTES) {
      throw new SafePathError('BAD_PATH', 'Path segment too long');
    }
    if (!opts.allowReserved && isReservedPart(seg) && !(opts.allowCode && isCodeName(seg))) throw new SafePathError('FORBIDDEN', 'Reserved name');
  }
  return segments;
}

/**
 * Resolves a (already percent-decoded) relative path confined to public/.
 * Rejects traversal, reserved names and any symlink along the path.
 */
export async function resolveSafePath(
  rel: string,
  options: ResolveOptions = {}
): Promise<ResolvedPath> {
  const segments = splitSafeSegments(rel, { allowReserved: options.allowReserved, allowCode: options.allowCode });
  const normalized = segments.join('/');
  if (options.allowCode && isShadowedPath(normalized) && segments.some(isCodeName)) throw new SafePathError('FORBIDDEN', 'Reserved name');
  const rootReal = await fs.realpath(PUBLIC_ROOT);
  let current = PUBLIC_ROOT;
  let exists = true;
  for (const seg of segments) {
    current = path.join(current, seg);
    let st;
    try {
      st = await fs.lstat(current);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        exists = false;
        break;
      }
      throw new SafePathError('BAD_PATH', 'Cannot access path');
    }
    if (st.isSymbolicLink()) throw new SafePathError('FORBIDDEN', 'Symlinks are not allowed');
  }
  // Deepest existing ancestor must really live inside public/.
  let ancestor = PUBLIC_ROOT;
  for (const seg of segments) {
    const next = path.join(ancestor, seg);
    try {
      await fs.lstat(next);
    } catch {
      break;
    }
    ancestor = next;
  }
  const ancestorReal = await fs.realpath(ancestor);
  if (ancestorReal !== rootReal && !ancestorReal.startsWith(rootReal + path.sep)) {
    throw new SafePathError('FORBIDDEN', 'Path escapes public directory');
  }
  if (options.mustExist && !exists) throw new SafePathError('BAD_PATH', 'Path does not exist');
  return { rel: normalized, full: path.join(PUBLIC_ROOT, ...segments) };
}

/** Percent-encodes each segment of a relative path for use in a URL. */
export function encodePathForUrl(rel: string): string {
  return rel
    .split('/')
    .filter((s) => s !== '')
    .map((s) => encodeURIComponent(s))
    .join('/');
}

/** Strips control characters so text is safe on a single gemtext line. */
export function sanitizeLabel(text: string): string {
  return text.replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, ' ').trim();
}
/**
 * Makes a file or directory name safe inside the URL part of a `=>` link line: percent-encodes
 * whitespace, control characters, line/paragraph separators and `%`. Other characters are kept.
 */
export function escapeLinkTarget(text: string): string {
  return text.replace(/[\s\u0000-\u001F\u007F-\u009F\u2028\u2029%]/g, (c) => encodeURIComponent(c));
}
