import fs from 'fs';
import net from 'net';
import { ConfigError, normalizeFingerprint } from './common.ts';
import { loadConfigFile, type FileConfig } from './file.ts';
export { ConfigError, normalizeFingerprint };
/** Parses ADMIN_CERT_FINGERPRINTS; invalid entries are counted, not kept. */
export function parseFingerprints(raw: string | undefined): { valid: string[]; invalid: number } {
  const valid: string[] = [];
  let invalid = 0;
  for (const entry of (raw ?? '').split(',')) {
    if (!entry.trim()) continue;
    const fp = normalizeFingerprint(entry);
    if (fp) valid.push(fp);
    else invalid++;
  }
  return { valid, invalid };
}

export const DEFAULT_TLS_KEY = '/etc/gms/certs/server.key';
export const DEFAULT_TLS_CERT = '/etc/gms/certs/server.crt';

/**
 * Key/cert paths. TLS_KEY/TLS_CERT override each. Legacy bridge: with no TLS_* env, no file at the
 * new defaults and both `server.key` and `server.crt` in the working directory, those are used.
 */
export function resolveTlsPaths(
  env: Record<string, string | undefined>,
  exists: (p: string) => boolean = fs.existsSync
): { keyPath: string; certPath: string; legacy: boolean } {
  if (!env.TLS_KEY && !env.TLS_CERT) {
    if (!exists(DEFAULT_TLS_KEY) && !exists(DEFAULT_TLS_CERT) && exists('server.key') && exists('server.crt')) {
      return { keyPath: 'server.key', certPath: 'server.crt', legacy: true };
    }
  }
  return { keyPath: env.TLS_KEY || DEFAULT_TLS_KEY, certPath: env.TLS_CERT || DEFAULT_TLS_CERT, legacy: false };
}

export interface TrustedSources {
  list: net.BlockList;
  valid: number;
  invalid: number;
}
/** Parses a comma list of IPs and CIDRs (v4 or v6) into a BlockList; invalid entries are counted. */
export function parseTrustedSources(raw: string | undefined): TrustedSources {
  const list = new net.BlockList();
  let valid = 0;
  let invalid = 0;
  for (const part of (raw ?? '').split(',')) {
    const entry = part.trim();
    if (!entry) continue;
    const [addr, bits, extra] = entry.split('/');
    const family = net.isIPv4(addr) ? 'ipv4' : net.isIPv6(addr) ? 'ipv6' : null;
    const max = family === 'ipv4' ? 32 : 128;
    if (!family || extra !== undefined) {
      invalid++;
    } else if (bits === undefined) {
      list.addAddress(addr, family);
      valid++;
    } else if (/^\d{1,3}$/.test(bits) && Number(bits) <= max) {
      list.addSubnet(addr, Number(bits), family);
      valid++;
    } else {
      invalid++;
    }
  }
  return { list, valid, invalid };
}
/** True when `address` is in the trusted set (IPv4-mapped IPv6 addresses are normalized). */
export function isTrustedSource(trusted: TrustedSources, address: string | undefined): boolean {
  if (!address) return false;
  const a = address.replace(/^::ffff:/i, '');
  const family = net.isIPv4(a) ? 'ipv4' : net.isIPv6(a) ? 'ipv6' : null;
  return family !== null && trusted.list.check(a, family);
}
const ADMIN_TOKEN_MIN_LENGTH = 16;
const TITAN_DEFAULT_MAX_SIZE = 10 * 1024 * 1024;
const TITAN_HARD_MAX_SIZE = 512 * 1024 * 1024;
const TITAN_DEFAULT_TIMEOUT_MS = 120_000;

/** Parses a positive integer env value, falling back to `fallback`. */
export function parsePositiveInt(raw: string | undefined, fallback: number, max = Infinity): number {
  if (!raw || !/^\d+$/.test(raw.trim())) return fallback;
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n) || n <= 0) return fallback;
  return Math.min(n, max);
}

export const DEFAULT_LOG_FILE = '/var/log/gms/gms.log';
/** LOG_FILE: unset gives the standard path; `off`, `false`, `none` or `0` disable file logging. */
export function parseLogFile(raw: string | undefined): string | null {
  const v = raw?.trim();
  if (v === undefined || v === '') return DEFAULT_LOG_FILE;
  return ['off', 'false', 'none', '0'].includes(v.toLowerCase()) ? null : v;
}
/** TLS_RELOAD_INTERVAL_MS: "0" disables; otherwise 100..3600000 ms (default 10000). */
export function parseReloadInterval(raw: string | undefined): number {
  if (raw !== undefined && raw.trim() === '0') return 0;
  return Math.max(100, parsePositiveInt(raw, 10_000, 3_600_000));
}
/** Prints a startup ConfigError as `Configuration error: ...` and exits; other errors are rethrown. */
function failOnConfigError<T>(build: () => T): T {
  try {
    return build();
  } catch (error) {
    if (!(error instanceof ConfigError)) throw error;
    console.error(`Configuration error: ${error.message}`);
    process.exit(1);
  }
}
const ADMIN_PATH_RE = /^[A-Za-z0-9_-]{1,64}$/;
/**
 * ADMIN_PATH: the single URL segment of the admin panel. Unset gives `admin`; set but empty or
 * invalid (anything other than 1-64 of `A-Za-z0-9_-`) is a ConfigError.
 */
export function parseAdminPath(raw: string | undefined): string {
  if (raw === undefined) return 'admin';
  const value = raw.trim();
  if (!ADMIN_PATH_RE.test(value)) {
    throw new ConfigError(
      'ADMIN_PATH must be a single path segment of 1-64 characters from A-Z a-z 0-9 _ - (no slashes, dots or spaces); unset it to use "admin"'
    );
  }
  return value;
}
export interface AdminSettings {
  path: string;
  enabled: boolean;
  /** Master switch for writing route/code files (root only); false blocks everyone. */
  codeEdit: boolean;
}
/**
 * Admin panel settings. ADMIN_PATH / ADMIN_ENABLED / ADMIN_CODE_EDIT (when defined) beat the `admin:` file section,
 * which beats the defaults (`admin`, enabled). ADMIN_ENABLED accepts only `true` or `false`.
 */
export function mergeAdminSettings(env: Record<string, string | undefined>, file: FileConfig['admin'] = {}): AdminSettings {
  let enabled = file.enabled ?? true;
  if (env.ADMIN_ENABLED !== undefined) {
    const v = env.ADMIN_ENABLED.trim();
    if (v !== 'true' && v !== 'false') throw new ConfigError('ADMIN_ENABLED must be true or false');
    enabled = v === 'true';
  }
  let codeEdit = file.code_edit ?? true;
  if (env.ADMIN_CODE_EDIT !== undefined) {
    const v = env.ADMIN_CODE_EDIT.trim();
    if (v !== 'true' && v !== 'false') throw new ConfigError('ADMIN_CODE_EDIT must be true or false');
    codeEdit = v === 'true';
  }
  return { path: env.ADMIN_PATH !== undefined ? parseAdminPath(env.ADMIN_PATH) : (file.path ?? 'admin'), enabled, codeEdit };
}
export interface ServerSettings {
  allowedDomains: string[];
  /** `_` was listed in the domains: unlisted hosts are served from the public dir (nginx `server_name _`). */
  defaultHost: boolean;
  publicDir: string;
  port: string | number;
  lang: string;
  proxyEnabled: boolean;
  /** Raw comma list for parseTrustedSources, or undefined. */
  proxyTrustedRaw: string | undefined;
}
type Env = Record<string, string | undefined>;
/**
 * Precedence for the `server` settings: environment variable (when set) over config file over
 * built-in default. DOMAINS/PORT/LANGUAGE/PUBLIC_DIR/PROXY_TRUSTED_SOURCES count as set when
 * non-empty; PROXY when defined, so PROXY=false overrides `proxy_protocol: true`.
 */
export function mergeServerSettings(env: Env, file: FileConfig['server'] = {}): ServerSettings {
  const listed = env.DOMAINS ? env.DOMAINS.split(',').map((d) => d.trim()) : (file.domains ?? ['localhost']);
  const underscores = listed.filter((d) => d === '_').length;
  if (underscores > 1) throw new ConfigError('_ (default host) is listed more than once');
  return {
    allowedDomains: listed.filter((d) => d !== '_'),
    defaultHost: underscores === 1,
    publicDir: env.PUBLIC_DIR || file.public_dir || 'public',
    port: env.PORT || file.port || 1965,
    lang: env.LANGUAGE || file.language || 'en',
    proxyEnabled: env.PROXY !== undefined ? env.PROXY === 'true' : (file.proxy_protocol ?? false),
    proxyTrustedRaw: env.PROXY_TRUSTED_SOURCES || file.proxy_trusted_sources?.join(','),
  };
}
/** CONFIG_FILE (default /etc/gms/config.yml). A missing default file is fine; the file is YAML. */
const configFilePath = process.env.CONFIG_FILE || '/etc/gms/config.yml';
const configFileExplicit = Boolean(process.env.CONFIG_FILE);
const loadedFile = failOnConfigError(() => loadConfigFile(configFilePath));
const settings = failOnConfigError(() => mergeServerSettings(process.env, loadedFile?.config.server));
const proxyTrusted = parseTrustedSources(settings.proxyTrustedRaw);
const rawAdminToken = process.env.ADMIN_TOKEN ?? '';
const fingerprints = parseFingerprints(process.env.ADMIN_CERT_FINGERPRINTS);
const adminToken = rawAdminToken.length >= ADMIN_TOKEN_MIN_LENGTH ? rawAdminToken : '';

const adminSettings = failOnConfigError(() => mergeAdminSettings(process.env, loadedFile?.config.admin));
const adminPath = adminSettings.path;
export const config = {
  /** URL segment of the admin panel (ADMIN_PATH, default `admin`). */
  adminPath,
  /** ADMIN_ENABLED=false / `admin.enabled: false`: the admin prefix does not exist at all. */
  adminPanelDisabled: !adminSettings.enabled,
  allowedDomains: settings.allowedDomains,
  /** `_` in the domains: hosts not listed are served from the public dir (admin panel and Titan excluded). */
  defaultHost: settings.defaultHost,
  publicDir: settings.publicDir,
  port: settings.port,
  lang: settings.lang,
  proxyEnabled: settings.proxyEnabled,
  /** Config file (CONFIG_FILE); `loaded` is false when it does not exist. */
  configFile: { path: configFilePath, explicit: configFileExplicit, loaded: loadedFile !== null },
  /** `routes:` of the config file as parsed; validated by validateRoutes at startup. */
  fileRoutes: loadedFile?.config.routes ?? [],
  /** `admin.mongodb` from the config file (env MONGO_ENABLED wins). */
  fileMongo: loadedFile?.config.admin.mongodb,
  /** PROXY_TRUSTED_SOURCES: only these socket addresses may send a PROXY header (null = any). */
  proxyTrustedSources: proxyTrusted.valid > 0 || proxyTrusted.invalid > 0 ? proxyTrusted : null,
  /** IANA timezone for log timestamps (e.g. "America/Mexico_City"). */
  logTimezone: process.env.LOG_TIMEZONE || process.env.TZ || 'UTC',
  /** LOG_FILE: path of the persistent log file; `off` (or `false`/`none`) disables it. */
  logFile: parseLogFile(process.env.LOG_FILE),
  /** Rotate when the file reaches this size (default 10 MiB) and keep this many old files (default 5). */
  logMaxBytes: parsePositiveInt(process.env.LOG_MAX_BYTES, 10 * 1024 * 1024, 1024 ** 3),
  logMaxFiles: parsePositiveInt(process.env.LOG_MAX_FILES, 5, 100),
  /** Shared secret for Titan only (empty = unset or too short). Never log it. */
  adminToken,
  /** Authorized client certificate SHA-256 fingerprints (uppercase hex), for the admin panel and Titan. */
  adminFingerprints: fingerprints.valid,
  /** Titan is enabled only when some credential (token or fingerprint) is configured. */
  adminEnabled: adminToken !== '' || fingerprints.valid.length > 0,
  /** The admin panel needs at least one authorized certificate fingerprint (the token never opens it). */
  adminPanelEnabled: fingerprints.valid.length > 0 && adminSettings.enabled,
  /** Root may write route and code files (`+x`, `.styles.*`, `.matchers.*`); false blocks everyone. */
  adminCodeEdit: adminSettings.codeEdit,
  /** Startup diagnostics about ignored credentials (no secret values). */
  adminWarnings: {
    tokenTooShort: rawAdminToken !== '' && adminToken === '',
    invalidFingerprints: fingerprints.invalid,
  },
  titanMaxSize: parsePositiveInt(process.env.TITAN_MAX_SIZE, TITAN_DEFAULT_MAX_SIZE, TITAN_HARD_MAX_SIZE),
  /** Max time without incoming body bytes during a Titan upload. */
  titanIdleTimeoutMs: parsePositiveInt(process.env.TITAN_IDLE_TIMEOUT_MS, 30_000, 600_000),
  /** Max simultaneous Titan uploads (all clients). */
  titanMaxConcurrent: parsePositiveInt(process.env.TITAN_MAX_CONCURRENT, 4, 64),
  titanTimeoutMs: parsePositiveInt(process.env.TITAN_TIMEOUT_MS, TITAN_DEFAULT_TIMEOUT_MS),
  /** How long the stored-admin list is cached (revocation delay). */
  adminsCacheTtlMs: parsePositiveInt(process.env.ADMINS_CACHE_TTL_MS, 5000, 60000),
  /** Live log stream limits: concurrent viewers (total) and maximum stream duration. */
  logsLiveMaxClients: parsePositiveInt(process.env.LOGS_LIVE_MAX_CLIENTS, 3, 10),
  logsLiveMaxMs: parsePositiveInt(process.env.LOGS_LIVE_MAX_MS, 600_000, 3_600_000),
  /** How often a live log stream re-checks that its admin still holds logs.view. */
  logsReauthMs: Math.max(1000, parsePositiveInt(process.env.LOGS_REAUTH_MS, 30_000, 300_000)),
  /** Days of hourly/daily statistics kept (memory and MongoDB TTL). */
  statsRetentionDays: parsePositiveInt(process.env.STATS_RETENTION_DAYS, 30, 90),
  /** Static files: largest .gmi/.hbs rendered in memory (bigger ones stream unrendered), and streaming time limits. */
  staticTemplateMaxBytes: parsePositiveInt(process.env.STATIC_TEMPLATE_MAX_BYTES, 4 * 1024 * 1024, 64 * 1024 * 1024),
  staticIdleTimeoutMs: Math.max(1000, parsePositiveInt(process.env.STATIC_IDLE_TIMEOUT_MS, 30_000, 600_000)),
  staticMaxMs: Math.max(1000, parsePositiveInt(process.env.STATIC_MAX_MS, 600_000, 3_600_000)),
  /** Site backup (tar.xz): max source and compressed bytes, time cap, and size above which a confirmation is asked. */
  backupMaxBytes: parsePositiveInt(process.env.BACKUP_MAX_BYTES, 1024 ** 3, 16 * 1024 ** 3),
  backupTimeoutMs: parsePositiveInt(process.env.BACKUP_TIMEOUT_MS, 600_000, 3_600_000),
  backupConfirmBytes: parsePositiveInt(process.env.BACKUP_CONFIRM_BYTES, 104_857_600),
  /** tar.xz site import (<ADMIN_PATH>/import). Disabled only by IMPORT_ENABLED=false. */
  import: {
    enabled: process.env.IMPORT_ENABLED !== 'false',
    maxSize: parsePositiveInt(process.env.IMPORT_MAX_SIZE, 268_435_456, 2 * 1024 ** 3),
    maxUnpackedBytes: parsePositiveInt(process.env.IMPORT_MAX_UNPACKED_BYTES, 1024 ** 3, 16 * 1024 ** 3),
    maxFileBytes: parsePositiveInt(process.env.IMPORT_MAX_FILE_BYTES, 268_435_456, 4 * 1024 ** 3),
    maxEntries: parsePositiveInt(process.env.IMPORT_MAX_ENTRIES, 100_000, 1_000_000),
    maxRatio: parsePositiveInt(process.env.IMPORT_MAX_RATIO, 200, 10_000),
    /** Time cap per pass (analysis and extraction). */
    timeoutMs: parsePositiveInt(process.env.IMPORT_TIMEOUT_MS, 300_000, 3_600_000),
    uploadTimeoutMs: parsePositiveInt(process.env.IMPORT_UPLOAD_TIMEOUT_MS, 600_000, 3_600_000),
    stageTtlMs: parsePositiveInt(process.env.IMPORT_STAGE_TTL_MS, 1_800_000, 86_400_000),
    keepBackups: parsePositiveInt(process.env.IMPORT_KEEP_BACKUPS, 3, 20),
    /** Only the literal 'true' lets an archive write +routes, .styles and .matchers (remote code execution). */
    allowRouteFiles: process.env.IMPORT_ALLOW_ROUTE_FILES === 'true',
  },
  tls: {
    ...resolveTlsPaths(process.env),
    /** How often the key/cert files are checked for changes (ms). 0 disables reloading. */
    reloadIntervalMs: parseReloadInterval(process.env.TLS_RELOAD_INTERVAL_MS),
  },
};
