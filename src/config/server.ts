import net from 'net';

/** Normalizes a SHA-256 fingerprint to 64 uppercase hex chars, or null if invalid. */
export function normalizeFingerprint(value: string): string | null {
  const hex = value.trim().replace(/:/g, '').toUpperCase();
  return /^[0-9A-F]{64}$/.test(hex) ? hex : null;
}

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

/** TLS_RELOAD_INTERVAL_MS: "0" disables; otherwise 100..3600000 ms (default 10000). */
export function parseReloadInterval(raw: string | undefined): number {
  if (raw !== undefined && raw.trim() === '0') return 0;
  return Math.max(100, parsePositiveInt(raw, 10_000, 3_600_000));
}
/** Invalid configuration: reported once at startup without a stack trace. */
export class ConfigError extends Error {}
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
const proxyTrusted = parseTrustedSources(process.env.PROXY_TRUSTED_SOURCES);
const rawAdminToken = process.env.ADMIN_TOKEN ?? '';
const fingerprints = parseFingerprints(process.env.ADMIN_CERT_FINGERPRINTS);
const adminToken = rawAdminToken.length >= ADMIN_TOKEN_MIN_LENGTH ? rawAdminToken : '';

const adminPath = failOnConfigError(() => parseAdminPath(process.env.ADMIN_PATH));
export const config = {
  /** URL segment of the admin panel (ADMIN_PATH, default `admin`). */
  adminPath,
  allowedDomains: process.env.DOMAINS
    ? process.env.DOMAINS.split(',').map((d) => d.trim())
    : ['localhost'],
  publicDir: process.env.PUBLIC_DIR || 'public',
  port: process.env.PORT || 1965,
  lang: process.env.LANGUAGE || 'en',
  proxyEnabled: process.env.PROXY === 'true',
  /** PROXY_TRUSTED_SOURCES: only these socket addresses may send a PROXY header (null = any). */
  proxyTrustedSources: proxyTrusted.valid > 0 || proxyTrusted.invalid > 0 ? proxyTrusted : null,
  /** IANA timezone for log timestamps (e.g. "America/Mexico_City"). */
  logTimezone: process.env.LOG_TIMEZONE || process.env.TZ || 'UTC',
  /** Shared secret for Titan only (empty = unset or too short). Never log it. */
  adminToken,
  /** Authorized client certificate SHA-256 fingerprints (uppercase hex), for the admin panel and Titan. */
  adminFingerprints: fingerprints.valid,
  /** Titan is enabled only when some credential (token or fingerprint) is configured. */
  adminEnabled: adminToken !== '' || fingerprints.valid.length > 0,
  /** The admin panel needs at least one authorized certificate fingerprint (the token never opens it). */
  adminPanelEnabled: fingerprints.valid.length > 0,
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
  /** Days of hourly/daily statistics kept (memory and MongoDB TTL). */
  statsRetentionDays: parsePositiveInt(process.env.STATS_RETENTION_DAYS, 30, 90),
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
    keyPath: process.env.TLS_KEY || 'server.key',
    certPath: process.env.TLS_CERT || 'server.crt',
    /** How often the key/cert files are checked for changes (ms). 0 disables reloading. */
    reloadIntervalMs: parseReloadInterval(process.env.TLS_RELOAD_INTERVAL_MS),
  },
};
