import Handlebars from 'handlebars';
import fs from 'fs';
import path from 'path';
import logger from '../config/logger.ts';
import { PUBLIC_ROOT, sanitizeLabel, escapeLinkTarget } from '../utils/safe-path.ts';
import {
  statTimes,
  listDir,
  toRel,
  loadFragment,
  loadFeed,
  compileCached,
  MAX_INCLUDE_DEPTH,
  MAX_INCLUDES,
  MAX_FEED_LIMIT,
  DEFAULT_FEED_LIMIT,
  type Io,
} from './render.ts';
import { ANSI, parseAnsiStyles, transformUnicode } from '../utils/styles.ts';


const splitStyles = (styles: string): string[] => styles.split(' ').map((s) => s.trim());

/**
 * Renders a list of links as Gemini link lines, sorted newest-first.
 */
const renderSortedLinks = (
  links: Array<{ url: string; name: string; time: Date }>
): string =>
  links
    .slice()
    .sort((a, b) => b.time.getTime() - a.time.getTime())
    .map((link) => `=> ${link.url} ${link.name} (${link.time.toDateString()})`)
    .join('\n');

/** Finite number for numbers and numeric strings, else undefined. */
const toNumber = (v: unknown): number | undefined => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : undefined;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return undefined;
};

/**
 * Orders two values: numerically when both are numbers or numeric strings,
 * lexically when both are strings, otherwise undefined (comparison is false).
 */
const compare = (a: unknown, b: unknown): number | undefined => {
  const na = toNumber(a);
  const nb = toNumber(b);
  if (na !== undefined && nb !== undefined) return na - nb;
  if (typeof a === 'string' && typeof b === 'string') return a < b ? -1 : a > b ? 1 : 0;
  return undefined;
};

/** Drops the trailing Handlebars options object from helper arguments. */
const valuesOf = (args: any[]): any[] => args.slice(0, -1);

/** Percent-decodes a path segment, keeping it raw on malformed escapes. */
const decodeSegment = (segment: string): string => {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
};

export function registerHandlebarsHelpers(): void {
  Handlebars.registerHelper('eq', (a: unknown, b: unknown) => a === b);
  Handlebars.registerHelper('ne', (a: unknown, b: unknown) => a !== b);
  Handlebars.registerHelper('gt', (a: unknown, b: unknown) => (compare(a, b) ?? NaN) > 0);
  Handlebars.registerHelper('gte', (a: unknown, b: unknown) => (compare(a, b) ?? NaN) >= 0);
  Handlebars.registerHelper('lt', (a: unknown, b: unknown) => (compare(a, b) ?? NaN) < 0);
  Handlebars.registerHelper('lte', (a: unknown, b: unknown) => (compare(a, b) ?? NaN) <= 0);
  Handlebars.registerHelper('and', (...args: any[]) => valuesOf(args).every(Boolean));
  Handlebars.registerHelper('or', (...args: any[]) => valuesOf(args).some(Boolean));
  Handlebars.registerHelper('not', (value: unknown) => !value);

  /**
   * Navigation trail for the requested path (`path` in the template data).
   * Usage: {{{breadcrumbs}}} or {{{breadcrumbs "start"}}} (root label, default "home").
   * Directories get a trailing slash so they resolve to their index.gmi.
   */
  Handlebars.registerHelper('breadcrumbs', function (...args: any[]) {
    const options = args[args.length - 1];
    const rootLabel = typeof args[0] === 'string' && args.length > 1 ? sanitizeLabel(args[0]) : 'home';
    const requested = options?.data?.root?.path;
    const segments = (typeof requested === 'string' ? requested : '/').split('/').filter(Boolean);
    const isDirectory = typeof requested === 'string' && requested.endsWith('/');
    const lines = [`=> / ${rootLabel || 'home'}`];
    let href = '';
    segments.forEach((segment, i) => {
      href += '/' + segment;
      const last = i === segments.length - 1;
      const url = last && !isDirectory ? href : href + '/';
      lines.push(`=> ${url} ${sanitizeLabel(decodeSegment(segment)) || segment}`);
    });
    return new Handlebars.SafeString(lines.join('\n'));
  });

  /**
   * Includes a shared gemtext fragment (`.gmi`/`.hbs` under public/), rendered
   * with the current context plus the hash arguments.
   * Usage: {{{include "header.gmi"}}} or {{{include "box.gmi" title="Hi"}}}
   * Limits: depth MAX_INCLUDE_DEPTH, MAX_INCLUDES per render, 64 KiB per file.
   */
  Handlebars.registerHelper('include', function (this: any, file: unknown, options: any) {
    const io: Io | undefined = options?.data?.io;
    if (!io || typeof file !== 'string') return '';
    const depth: number = options.data.depth ?? 0;
    const counter: { count: number } | undefined = options.data.includes;
    if (depth >= MAX_INCLUDE_DEPTH || !counter || counter.count >= MAX_INCLUDES) {
      logger.warn(`include skipped (depth or count limit): ${sanitizeLabel(file.slice(0, 200))}`);
      return '';
    }
    const rel = toRel(file);
    const src = io.get(`frag:${rel}`, () => loadFragment(rel));
    if (src === undefined) return '';
    if (src === null) {
      logger.warn(`include failed: ${sanitizeLabel(file.slice(0, 200))}`);
      return '';
    }
    counter.count++;
    try {
      const fn = compileCached(`include:${rel}`, src);
      const ctx = { ...(this && typeof this === 'object' ? this : {}), ...options.hash };
      const frame = { ...options.data, depth: depth + 1 };
      return new Handlebars.SafeString(fn(ctx, { data: frame }));
    } catch (error) {
      logger.warn(`include failed: ${sanitizeLabel(file.slice(0, 200))}`);
      return '';
    }
  });

  /**
   * Lists the `.gmi` files of a directory as dated links, newest first (mtime).
   * Usage: {{{feed "blog"}}} or {{{feed "blog" limit=20}}}  (default 50, max 200)
   * Line format: => /blog/post.gmi 2026-05-12 Title
   */
  Handlebars.registerHelper('feed', function (directory: unknown, options: any) {
    const io: Io | undefined = options?.data?.io;
    if (!io || typeof directory !== 'string') return '';
    const requested = Math.floor(Number(options.hash?.limit));
    const limit = Number.isFinite(requested) && requested >= 1 ? Math.min(requested, MAX_FEED_LIMIT) : DEFAULT_FEED_LIMIT;
    const dir = toRel(directory);
    const entries = io.get(`feed:${dir}:${limit}`, () => loadFeed(dir, limit));
    if (!entries) return '';
    return new Handlebars.SafeString(
      entries.map((e) => `=> ${dir ? `/${dir.split('/').map(escapeLinkTarget).join('/')}` : ''}/${escapeLinkTarget(e.name)} ${e.mtime.toISOString().slice(0, 10)} ${e.title}`).join('\n')
    );
  });

  /**
   * ANSI styling helper.
   * Usage: {{#ansi "bold f#ff0000"}}text{{/ansi}}
   */
  Handlebars.registerHelper('ansi', function (this: any, styles: string, options) {
    const codes = parseAnsiStyles(splitStyles(styles));
    return new Handlebars.SafeString(codes + options.fn(this) + ANSI.reset);
  });

  /**
   * Unicode styling helper.
   * Usage: {{#unicode "bold"}}text{{/unicode}}
   */
  Handlebars.registerHelper('unicode', function (this: any, styles: string, options) {
    const transformed = transformUnicode(options.fn(this), splitStyles(styles));
    return new Handlebars.SafeString(transformed);
  });

  /**
   * Renders explicit links sorted by file modification time (newest first).
   *
   * Each argument is a `"url,name"` pair, e.g.
   * {{{sortLinks "/doc.gmi,Doc" "/page.gmi,Page"}}}
   */
  Handlebars.registerHelper('sortLinks', function (...args: any[]) {
    const options = args[args.length - 1];
    const io: Io | undefined = options?.data?.io;
    const inputs = args.slice(0, -1); // Drop the Handlebars options object.
    if (!io || inputs.length === 0) return '';
    try {
      const links = [];
      for (const pair of inputs) {
        const [url, name] = String(pair).split(',').map((s: string) => s.trim());
        if (!url || !name) continue;
        const st = io.get(`stat:${toRel(url)}`, () => statTimes(url));
        links.push({ url, name, time: st ? st.mtime : new Date(0) });
      }
      return new Handlebars.SafeString(renderSortedLinks(links));
    } catch (error) {
      logger.error(`Error in sortLinks helper: ${error}`);
      return '';
    }
  });

  /**
   * Lists `.gmi` files from a directory as Gemini links, newest first.
   * Usage: {{{listGmiFiles "posts" "posts/index.gmi"}}}
   *
   * @param directory   Directory path relative to public/.
   * @param currentFile Optional file to exclude from the listing.
   */
  Handlebars.registerHelper('listGmiFiles', function (directory: string, ...rest: any[]) {
    const options = rest[rest.length - 1];
    const io: Io | undefined = options?.data?.io;
    const currentFile = typeof rest[0] === 'string' ? rest[0] : undefined;
    if (!io || typeof directory !== 'string') return '';
    try {
      const dir = toRel(directory);
      const entries = io.get(`dir:${dir}:.gmi`, () => listDir(dir, '.gmi'));
      if (!entries) return '';
      const isExcluded = (file: string): boolean => {
        if (file === 'index.gmi') return true;
        if (!currentFile) return false;
        return path.join(directory, file) === currentFile || file === currentFile;
      };
      const links = entries
        .filter((e) => e.name.endsWith('.gmi') && !isExcluded(e.name))
        .map((e) => ({
          url: '/' + path.join(directory, e.name).replace(/\\/g, '/').split('/').map(escapeLinkTarget).join('/'),
          name: sanitizeLabel(e.name.replace(/\.gmi$/, '')),
          time: e.birthtime,
        }));
      return new Handlebars.SafeString(renderSortedLinks(links));
    } catch (error) {
      logger.error(`Error listing .gmi files from ${directory}: ${error}`);
      return '';
    }
  });
}

/** Candidate filenames for the developer-defined helpers module. */
const USER_STYLES_FILES = ['.styles.ts', '.styles.js', '.styles.mjs'];

/**
 * Loads developer-defined Handlebars helpers from `public/.styles.ts` (or
 * `.js`/`.mjs`), if present. The module's default export receives the shared
 * Handlebars instance and registers helpers on it:
 *
 * ```ts
 * export default function (handlebars) {
 *   handlebars.registerHelper('shout', (s) => String(s).toUpperCase());
 * }
 * ```
 */
export async function registerUserHelpers(): Promise<void> {
  for (const file of USER_STYLES_FILES) {
    const fullPath = path.resolve(PUBLIC_ROOT, file);
    if (!fs.existsSync(fullPath)) continue;

    try {
      // Cache-bust on mtime so edits are picked up across restarts/reloads.
      const moduleUrl = `${fullPath}?v=${fs.statSync(fullPath).mtimeMs}`;
      const module = await import(moduleUrl);
      const register = module.default ?? module.register;

      if (typeof register !== 'function') {
        logger.warn(`${file} does not export a function; no custom helpers loaded`);
        return;
      }

      register(Handlebars);
      logger.info(`Loaded custom Handlebars helpers from ${file}`);
    } catch (error) {
      logger.error(`Error loading custom helpers from ${file}: ${error}`);
    }
    return;
  }
}
