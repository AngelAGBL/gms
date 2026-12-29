import Handlebars from 'handlebars';
import fs from 'fs';
import path from 'path';
import logger from '../config/logger.ts';
import { PUBLIC_ROOT } from '../utils/safe-path.ts';
import { statTimes, listDir, toRel, type Io } from './render.ts';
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

export function registerHandlebarsHelpers(): void {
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
      const entries = io.get(`dir:${dir}`, () => listDir(dir));
      if (!entries) return '';
      const isExcluded = (file: string): boolean => {
        if (file === 'index.gmi') return true;
        if (!currentFile) return false;
        return path.join(directory, file) === currentFile || file === currentFile;
      };
      const links = entries
        .filter((e) => e.name.endsWith('.gmi') && !isExcluded(e.name))
        .map((e) => ({
          url: '/' + path.join(directory, e.name).replace(/\\/g, '/'),
          name: e.name.replace(/\.gmi$/, ''),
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
