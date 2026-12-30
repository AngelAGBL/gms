import logger from '../config/logger.ts';
import { MAX_HOSTNAME_LENGTH, StatusCode } from '../constants.ts';
import { isAllowedDomain } from '../utils/validation.ts';
import { serveStaticFile } from './static.ts';
import { serveDynamicRoute } from './dynamic.ts';
import { handleAdmin } from './admin.ts';
import { config } from '../config/server.ts';
import { isReservedPart } from '../utils/safe-path.ts';
import { proxyToUpstream } from '../runtime/upstream.ts';
import { getSiteRoutes, matchSiteRoute, matchWildcardRoute, rewritePath } from '../runtime/site-routes.ts';
import { isMaintenance, isMaintenanceExempt, MAINTENANCE_PAGE } from '../runtime/maintenance.ts';
import { recordRequest } from '../services/stats.ts';
import type tls from 'tls';
import type { GeminiSocket } from '../types.ts';
import { getUnsentBytes } from './unsent.ts';

/**
 * Hides the id/fingerprint-prefix segment of `<adminPath>/do/{udel,uapprove,cdel}/<x>` so it never
 * reaches the info log (the add/remove audit lines are logged separately and carry labels only).
 */
export function redactAdminPath(pathname: string, adminPath: string = config.adminPath): string {
  const escaped = adminPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return pathname.replace(new RegExp(`^(${escaped}/do/(?:udel|uapprove|urole|cdel))/[^/]*`), '$1/[redacted]');
}
/**
 * Handles an incoming Gemini protocol request: validates the URL, enforces
 * domain/path policy, and dispatches to a dynamic route or static file.
 *
 * @param clientAddress The real client address (resolved from PROXY when used).
 */
export async function handleRequest(
  socket: GeminiSocket,
  data: Buffer | string,
  clientAddress: string = socket.remoteAddress ?? 'unknown'
): Promise<void> {
  // Statistics: remember the first status line and count the bytes written, without changing the write.
  let status = 0;
  let bytes = 0;
  let route: string | undefined;
  let adminPath = false;
  let countable = true;
  const originalWrite = socket.write;
  socket.write = function (this: unknown, ...args: unknown[]) {
    const chunk = args[0];
    if (typeof chunk === 'string' || chunk instanceof Uint8Array) {
      if (status === 0) {
        const m = /^(\d{2}) /.exec(typeof chunk === 'string' ? chunk.slice(0, 3) : Buffer.from(chunk.subarray(0, 3)).toString('latin1'));
        if (m) status = Number(m[1]);
      }
      bytes += typeof chunk === 'string' ? Buffer.byteLength(chunk) : chunk.length;
    }
    return (originalWrite as (...a: unknown[]) => boolean).apply(this, args);
  } as typeof socket.write;
  try {
    // The URL class normalizes the path for us, which also guards against
    // path traversal — no manual normalization needed.
    const url = new URL(data.toString().trim());
    const hostname = url.hostname;
    // Strip all leading slashes: `//` would otherwise leave an absolute path
    // (e.g. `/index.gmi`), escaping the public dir on resolve and 404-ing.
    const pathname = url.pathname.replace(/^\/+/, '');
    const input = url.search.slice(1);

    if (hostname.length > MAX_HOSTNAME_LENGTH) {
      socket.write(`${StatusCode.BAD_REQUEST} Bad Request: Hostname too long\r\n`);
      logger.error(`Rejected hostname (too long): ${hostname.slice(0, 64)}`);
      return;
    }

    // Hosts outside server.domains are only answered by a wildcard/catch-all route (never the admin panel).
    const listed = isAllowedDomain(hostname);
    const wild = listed ? undefined : matchWildcardRoute(getSiteRoutes(), hostname, pathname);
    const panelPrefix = config.adminPanelDisabled ? null : config.adminPath;
    const underAdmin = panelPrefix !== null && (pathname === panelPrefix || pathname.startsWith(`${panelPrefix}/`));
    const defaultHost = !listed && config.defaultHost && (!wild || underAdmin);
    if (defaultHost && underAdmin) {
      // Never the panel, and not the public/<ADMIN_PATH> content shadowed on listed hosts.
      socket.write(`${StatusCode.NOT_FOUND} Not Found\r\n`);
      logger.warn(`Not found: ${pathname}`);
      return;
    }
    if (!listed && !defaultHost && (!wild || underAdmin)) {
      socket.write(`${StatusCode.PROXY_REQUEST_REFUSED} Proxy request refused\r\n`);
      // Host only: the query may carry secrets.
      logger.error(`Rejected domain: ${hostname}`);
      return;
    }

    // The admin panel takes priority over any public/<ADMIN_PATH> content. Its queries can
    // hold typed input (file contents), so only the path is logged.
    route = '/' + pathname;
    const panel = config.adminPath;
    if (listed && !config.adminPanelDisabled && (pathname === panel || pathname.startsWith(`${panel}/`))) {
      adminPath = true;
      // The statistics page itself never changes the statistics.
      countable = !(pathname === `${panel}/stats` || pathname.startsWith(`${panel}/stats/`));
      // The log viewer is not logged at info (viewing logs must not create log lines).
      const quiet = pathname === `${panel}/logs` || pathname.startsWith(`${panel}/logs/`);
      (quiet ? logger.debug : logger.info).call(logger, `Admin request: /${redactAdminPath(pathname)} from ${clientAddress}`);
      await handleAdmin(socket as tls.TLSSocket, pathname, input, clientAddress, hostname);
      return;
    }
    // Maintenance mode: everything except /.well-known (and the admin panel above) gets the page.
    if (isMaintenance() && !isMaintenanceExempt(pathname)) {
      socket.write(`${StatusCode.SUCCESS} text/gemini; charset=utf-8; lang=${config.lang}\r\n${MAINTENANCE_PAGE}`);
      return;
    }
    // Config-file routes (first match wins) pick the handler and may map the path under a root.
    const siteRoute = listed ? matchSiteRoute(getSiteRoutes(), hostname, pathname) : defaultHost ? undefined : wild;
    if (siteRoute?.type === 'proxy') {
      // The proxy logs host, path and status itself: no query, no client certificate data.
      await proxyToUpstream(socket as tls.TLSSocket, siteRoute, { hostname, pathname, rawQuery: input, clientAddress });
      return;
    }
    logger.info(`Requested: ${url}, from: ${clientAddress}`);
    const servePath = siteRoute ? rewritePath(siteRoute, pathname) : pathname;
    // Reserved files are never served directly:
    //  - `+name` route sources (modules/scripts)
    //  - the `.styles` / `.matchers` config modules
    // Other dotfiles (e.g. `.well-known/...`) are served normally.
    const pathParts = servePath.split('/').filter((p) => p);
    if (pathParts.some(isReservedPart)) {
      socket.write(`${StatusCode.NOT_FOUND} Not Found\r\n`);
      return;
    }
    const type = siteRoute?.type ?? 'files';
    // Dynamic routes take precedence over static files.
    const served =
      (type !== 'static' && (await serveDynamicRoute(socket, servePath, input))) ||
      (type !== 'dynamic' && (await serveStaticFile(socket, servePath, input, hostname)));
    if (!served) {
      socket.write(`${StatusCode.NOT_FOUND} Not Found\r\n`);
      logger.warn(`Not found: ${pathname}`);
    }
  } catch (error) {
    logger.error(`Error processing request: ${error}`);
  } finally {
    if (countable) {
      try {
        recordRequest({ status, bytes: Math.max(0, bytes - getUnsentBytes(socket)), address: clientAddress, route, admin: adminPath });
      } catch (error) {
        logger.debug(`Could not record statistics: ${error}`);
      }
    }
    socket.end();
  }
}
