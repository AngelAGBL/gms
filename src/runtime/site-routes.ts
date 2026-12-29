import net from 'node:net';
import { ConfigError } from '../config/common.ts';
import type { FileRoute } from '../config/file.ts';
import { isShadowedPath, splitSafeSegments } from '../utils/safe-path.ts';
export type SiteRoute = FileRoute;
export interface RouteContext {
  /** Final list of served domains. */
  domains: string[];
  /** Admin panel prefix, or null when the panel is disabled (nothing reserved). */
  adminPath: string | null;
  /** Port this server listens on. */
  port: number;
}
const LOOPBACK_NAMES = new Set(['localhost', '0.0.0.0', '::', '::1']);
const isLoopbackHost = (host: string): boolean =>
  LOOPBACK_NAMES.has(host) || host.endsWith('.localhost') || (net.isIPv4(host) && host.startsWith('127.')) || host.startsWith('::ffff:127.');
const bad = (i: number, key: string, reason: string) => new ConfigError(`config.yml: routes[${i}].${key}: ${reason}`);
/**
 * Context checks on the parsed routes: hosts must be served domains, no route may sit under the
 * admin prefix or reach reserved/shadowed names, and a proxy must not point at this server.
 */
export function validateRoutes(routes: SiteRoute[], ctx: RouteContext): SiteRoute[] {
  const domains = ctx.domains.map((d) => d.toLowerCase());
  routes.forEach((r, i) => {
    if (r.host !== undefined && !domains.includes(r.host)) throw bad(i, 'host', 'is not one of the served domains (DOMAINS)');
    if (r.path !== '') {
      try {
        splitSafeSegments(r.path);
      } catch {
        throw bad(i, 'path', 'contains a reserved name');
      }
      if (isShadowedPath(r.path, ctx.adminPath)) throw bad(i, 'path', 'cannot be under the admin path (ADMIN_PATH)');
    }
    if (r.root) {
      try {
        splitSafeSegments(r.root);
      } catch {
        throw bad(i, 'root', 'contains a reserved name');
      }
      if (isShadowedPath(r.root, ctx.adminPath)) throw bad(i, 'root', 'cannot be under the admin path (ADMIN_PATH)');
    }
    if (r.type === 'proxy' && r.upstream) {
      const { host, port } = r.upstream;
      if (port === ctx.port && (domains.includes(host) || isLoopbackHost(host))) {
        throw bad(i, 'upstream', 'points at this server (proxy loop)');
      }
    }
  });
  return routes;
}
let active: SiteRoute[] = [];
/** Installs the validated routes (called once at startup). */
export function setSiteRoutes(routes: SiteRoute[]): void {
  active = routes;
}
export function getSiteRoutes(): SiteRoute[] {
  return active;
}
/** First route whose host and path prefix (at a segment boundary) match. `pathname` has no leading slash. */
export function matchSiteRoute(routes: SiteRoute[], hostname: string, pathname: string): SiteRoute | undefined {
  const host = hostname.toLowerCase();
  return routes.find(
    (r) =>
      (r.host === undefined || r.host === host) &&
      (r.path === '' || pathname === r.path || pathname.startsWith(`${r.path}/`))
  );
}
/**
 * Path handed to the static/dynamic handlers. Without `root` it is unchanged; with `root` the route
 * prefix is replaced by it (`/blog/x` -> `sites/blog/x`, bare prefix -> `sites/blog/`).
 */
export function rewritePath(route: SiteRoute, pathname: string): string {
  if (route.root === undefined) return pathname;
  const rest = pathname.slice(route.path.length).replace(/^\/+/, '');
  const base = route.root === '' ? '' : `${route.root}/`;
  return base + rest;
}
