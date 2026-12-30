/**
 * Maintenance mode: runtime state toggled only from the admin panel (never from env or the config
 * file). Kept in memory, so a restart ends it.
 */
let on = false;
export const isMaintenance = (): boolean => on;
export function setMaintenance(value: boolean): void {
  on = value;
}
/** Root files crawlers and security researchers expect (`pathname` has no leading slash). */
const EXEMPT_FILES = new Set(['robots.txt', 'favicon.txt', 'security.txt']);
/**
 * Paths that keep working in maintenance mode: `/.well-known` (and below), `/robots.txt`,
 * `/favicon.txt` and `/security.txt`, so crawlers keep their rules and checks keep working.
 */
export const isMaintenanceExempt = (pathname: string): boolean =>
  pathname === '.well-known' || pathname.startsWith('.well-known/') || EXEMPT_FILES.has(pathname);
/** Body served to every other request while maintenance mode is on. */
export const MAINTENANCE_PAGE = '# 🚧 En mantenimiento 🏗️\n';
