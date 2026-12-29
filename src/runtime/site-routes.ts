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
/** `*` or `*.example.org` (syntax is enforced by the config parser). */
export const isWildcardHost = (h: string): boolean => h === '*' || h.startsWith('*.');
/** 0 = exact name, 1 = `*.suffix`, 2 = catch-all `*`. */
export const hostTier = (h: string): 0 | 1 | 2 => (h === '*' ? 2 : h.startsWith('*.') ? 1 : 0);
/** Case-insensitive; `*.x` matches exactly one extra label (`x` itself and `a.b.x` do not). */
export function matchHostPattern(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase();
  const h = host.toLowerCase();
  if (p === '*') return true;
  if (!p.startsWith('*.')) return p === h;
  const suffix = p.slice(1); // ".x"
  return h.length > suffix.length && h.endsWith(suffix) && !h.slice(0, -suffix.length).includes('.');
}
const bad = (i: number, key: string, reason: string) => new ConfigError(`config.yml: routes[${i}].${key}: ${reason}`);
/**
 * Context checks on the parsed routes: hosts must be served domains, no route may sit under the
 * admin prefix or reach reserved/shadowed names, and a proxy must not point at this server.
 */
export function validateRoutes(routes: SiteRoute[], ctx: RouteContext): SiteRoute[] {
  const domains = ctx.domains.map((d) => d.toLowerCase());
  routes.forEach((r, i) => {
    if (r.tlsMode === 'passthrough') {
      if (!isWildcardHost(r.host!) && domains.includes(r.host!)) throw bad(i, 'host', 'is a served domain (DOMAINS) and cannot also be passed through');
      if (routes.some((o, j) => j !== i && o.host === r.host)) throw bad(i, 'host', 'is also used by another route (a pass-through host must be unique)');
    } else if (r.host !== undefined && !isWildcardHost(r.host) && !domains.includes(r.host)) {
      throw bad(i, 'host', 'is not one of the served domains (DOMAINS)');
    }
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
const pathMatches = (r: SiteRoute, pathname: string): boolean =>
  r.path === '' || pathname === r.path || pathname.startsWith(`${r.path}/`);
/** First route whose host and path prefix (at a segment boundary) match. `pathname` has no leading slash. Wildcard routes are ignored (see matchWildcardRoute). */
export function matchSiteRoute(routes: SiteRoute[], hostname: string, pathname: string): SiteRoute | undefined {
  const host = hostname.toLowerCase();
  return routes.find(
    (r) =>
      r.tlsMode !== 'passthrough' && (r.host === undefined || (!isWildcardHost(r.host) && r.host === host)) && pathMatches(r, pathname)
  );
}
/** For hosts not in server.domains: first matching `*.x` route, else first matching `*` route. */
export function matchWildcardRoute(routes: SiteRoute[], hostname: string, pathname: string): SiteRoute | undefined {
  for (const tier of [1, 2]) {
    const hit = routes.find((r) => r.host !== undefined && hostTier(r.host) === tier && r.tlsMode !== 'passthrough' && matchHostPattern(r.host, hostname) && pathMatches(r, pathname));
    if (hit) return hit;
  }
  return undefined;
}
/**
 * Route that takes a connection by SNI before TLS is terminated. Served domains always terminate.
 * Otherwise the best host pattern (exact, then `*.x`, then `*`; first in file order inside a tier)
 * decides, and the route is returned only when it is pass-through. A missing or IP-literal SNI can
 * only match `*`.
 */
export function selectSniRoute(routes: SiteRoute[], domains: string[], sni?: string): SiteRoute | undefined {
  const name = sni?.toLowerCase();
  if (name !== undefined && domains.some((d) => d.toLowerCase() === name)) return undefined;
  const hit =
    name === undefined
      ? routes.find((r) => r.host === '*')
      : [0, 1, 2].map((tier) => routes.find((r) => r.host !== undefined && hostTier(r.host) === tier && matchHostPattern(r.host, name))).find(Boolean);
  return hit?.tlsMode === 'passthrough' ? hit : undefined;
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
