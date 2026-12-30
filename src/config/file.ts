import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { parse } from 'yaml';
import { ConfigError, normalizeFingerprint } from './common.ts';
import { DEFAULT_PROXY_FIELDS, PROXY_FIELDS, TERMINATION_ONLY, V1_FIELDS, type ProxyField } from './proxy-fields.ts';
import { DEFAULT_PASSTHROUGH_MAX_REQUEST_BYTES, MAX_PASSTHROUGH_MAX_REQUEST_BYTES, UPSTREAM_IDLE_TIMEOUT_MS, UPSTREAM_TOTAL_TIMEOUT_MS } from '../constants.ts';
/** Config files larger than this are refused. */
export const MAX_CONFIG_BYTES = 256 * 1024;
export const MAX_ROUTES = 64;
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000;
export const MAX_UPSTREAM_TIMEOUT_MS = 60_000;
export const DEFAULT_UPSTREAM_MAX_BYTES = 10 * 1024 * 1024;
export const MAX_UPSTREAM_MAX_BYTES = 256 * 1024 * 1024;
export const DEFAULT_UPSTREAM_PORT = 1965;
/** Ranges of `idle_timeout_ms` and `total_timeout_ms` (defaults are UPSTREAM_IDLE/TOTAL_TIMEOUT_MS). */
export const MIN_RELAY_TIMEOUT_MS = 1_000;
export const MAX_RELAY_IDLE_TIMEOUT_MS = 600_000;
export const MAX_RELAY_TOTAL_TIMEOUT_MS = 3_600_000;
export type RouteType = 'files' | 'static' | 'dynamic' | 'proxy';
export type SendProxy = 'none' | 'v1' | 'v2';
export type TlsMode = 'terminate' | 'passthrough';
/** The `server:` section: every key is optional; env variables take precedence. */
export interface FileServer {
  domains?: string[];
  port?: number;
  language?: string;
  public_dir?: string;
  proxy_protocol?: boolean;
  proxy_trusted_sources?: string[];
}
/** The `admin:` section: panel path and on/off switch; env ADMIN_PATH / ADMIN_ENABLED take precedence. */
export interface FileAdmin {
  path?: string;
  enabled?: boolean;
  /** Enables MongoDB (comments, stored admins, persisted logs/stats); env MONGO_ENABLED wins. */
  mongodb?: boolean;
  /** Root may write route and code files; env ADMIN_CODE_EDIT wins (default true). */
  code_edit?: boolean;
}
/** One entry of `routes:` after structural validation (defaults applied). */
export interface FileRoute {
  /** Lowercase host, or undefined for every served domain. */
  host?: string;
  /** Segments of the path prefix joined by `/` ('' = whole site). */
  path: string;
  type: RouteType;
  /** Subdirectory of public/ (segments joined by `/`). Not for proxy routes. */
  root?: string;
  /** Proxy only: normalized upstream. */
  upstream?: { host: string; port: number };
  sendProxyProtocol: SendProxy;
  /** Proxy only: fields carried in the PROXY header (default: client_ip). */
  proxyFields: readonly ProxyField[];
  /** Proxy only: pinned SHA-256 fingerprint (64 uppercase hex). */
  tlsFingerprint?: string;
  tlsInsecure: boolean;
  /** Proxy only: `passthrough` relays the raw TLS stream chosen by SNI (no path rules, no Gemini). */
  tlsMode: TlsMode;
  timeoutMs: number;
  maxResponseBytes: number;
  /** Proxy only: max time without upstream bytes (`idle_timeout_ms`). */
  idleTimeoutMs: number;
  /** Proxy only: max duration of one relayed response or connection (`total_timeout_ms`). */
  totalTimeoutMs: number;
  /** Pass-through only: client->upstream byte cap (includes the replayed ClientHello). */
  maxRequestBytes: number;
}
export interface FileConfig {
  server: FileServer;
  admin: FileAdmin;
  routes: FileRoute[];
}
type Obj = Record<string, unknown>;
/** `*` (catch-all) or `*.<hostname>` (one extra leftmost label); the suffix must be a plain DNS name. */
const WILDCARD_SUFFIX_RE = /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$/;
const isWildcardPattern = (h: string): boolean =>
  h === '*' || (h.startsWith('*.') && WILDCARD_SUFFIX_RE.test(h.slice(2)) && !net.isIP(h.slice(2)));
const HOST_RE = /^[A-Za-z0-9._:[\]-]{1,255}$/;
const SEGMENT_RE = /^[A-Za-z0-9._~-]{1,255}$/;
const ADMIN_PATH_FILE_RE = /^[A-Za-z0-9_-]{1,64}$/;
const LANG_RE = /^[A-Za-z0-9_-]{1,35}$/;
const MAX_SEGMENTS = 8;
/** Name for messages: the file name only, never the content. */
const fail = (src: string, key: string, reason: string): ConfigError =>
  new ConfigError(`${src}: ${key || '(file)'}: ${reason}`);
function asObject(v: unknown, src: string, key: string): Obj {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw fail(src, key, 'must be a mapping');
  return v as Obj;
}
function checkKeys(o: Obj, allowed: string[], src: string, key: string): void {
  for (const k of Object.keys(o)) {
    if (!allowed.includes(k)) throw fail(src, key ? `${key}.${k}` : k, 'unknown key');
  }
}
function asString(v: unknown, src: string, key: string, max = 1024): string {
  if (typeof v !== 'string' || v.trim() === '') throw fail(src, key, 'must be a non-empty string');
  if (v.length > max || /[\u0000-\u001F\u007F]/.test(v)) throw fail(src, key, 'invalid characters or too long');
  return v.trim();
}
function asInt(v: unknown, src: string, key: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) {
    throw fail(src, key, `must be an integer from ${min} to ${max}`);
  }
  return v;
}
function asList(v: unknown, src: string, key: string, max: number): unknown[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > max) {
    throw fail(src, key, `must be a non-empty list of at most ${max} items`);
  }
  return v;
}
/** True for an IP or an IP/prefix (v4 or v6), like PROXY_TRUSTED_SOURCES entries. */
function isValidSource(entry: string): boolean {
  const [addr, bits, extra] = entry.split('/');
  const family = net.isIPv4(addr) ? 32 : net.isIPv6(addr) ? 128 : 0;
  if (!family || extra !== undefined) return false;
  return bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) <= family);
}
function parseAdmin(v: unknown, src: string): FileAdmin {
  const o = asObject(v, src, 'admin');
  checkKeys(o, ['path', 'enabled', 'mongodb', 'code_edit'], src, 'admin');
  const out: FileAdmin = {};
  if (o.path !== undefined) {
    const p = typeof o.path === 'string' ? o.path.trim() : '';
    if (!ADMIN_PATH_FILE_RE.test(p)) {
      throw fail(src, 'admin.path', 'must be a single path segment of 1-64 characters from A-Z a-z 0-9 _ - (no slashes, dots or spaces)');
    }
    out.path = p;
  }
  if (o.enabled !== undefined) {
    if (typeof o.enabled !== 'boolean') throw fail(src, 'admin.enabled', 'must be true or false');
    out.enabled = o.enabled;
  }
  if (o.mongodb !== undefined) {
    if (typeof o.mongodb !== 'boolean') throw fail(src, 'admin.mongodb', 'must be true or false');
    out.mongodb = o.mongodb;
  }
  if (o.code_edit !== undefined) {
    if (typeof o.code_edit !== 'boolean') throw fail(src, 'admin.code_edit', 'must be true or false');
    out.code_edit = o.code_edit;
  }
  return out;
}
function parseServer(v: unknown, src: string): FileServer {
  const o = asObject(v, src, 'server');
  checkKeys(o, ['domains', 'port', 'language', 'public_dir', 'proxy_protocol', 'proxy_trusted_sources'], src, 'server');
  const out: FileServer = {};
  if (o.domains !== undefined) {
    out.domains = asList(o.domains, src, 'server.domains', 64).map((d, i) => {
      const s = asString(d, src, `server.domains[${i}]`, 255);
      if (s !== '_' && !HOST_RE.test(s)) throw fail(src, `server.domains[${i}]`, 'not a valid host name');
      return s;
    });
  }
  if (o.port !== undefined) out.port = asInt(o.port, src, 'server.port', 1, 65535);
  if (o.language !== undefined) {
    const l = asString(o.language, src, 'server.language', 35);
    if (!LANG_RE.test(l)) throw fail(src, 'server.language', 'must be a language tag such as "en" or "es-MX"');
    out.language = l;
  }
  if (o.public_dir !== undefined) out.public_dir = asString(o.public_dir, src, 'server.public_dir', 1024);
  if (o.proxy_protocol !== undefined) {
    if (typeof o.proxy_protocol !== 'boolean') throw fail(src, 'server.proxy_protocol', 'must be true or false');
    out.proxy_protocol = o.proxy_protocol;
  }
  if (o.proxy_trusted_sources !== undefined) {
    out.proxy_trusted_sources = asList(o.proxy_trusted_sources, src, 'server.proxy_trusted_sources', 256).map((e, i) => {
      const s = asString(e, src, `server.proxy_trusted_sources[${i}]`, 64);
      if (!isValidSource(s)) throw fail(src, `server.proxy_trusted_sources[${i}]`, 'not an IP address or CIDR');
      return s;
    });
  }
  return out;
}
/** Plain URL-style path made only of simple segments ('/blog/x' -> 'blog/x'; '/' -> ''). */
function parsePrefix(v: unknown, src: string, key: string, mustStartWithSlash: boolean): string {
  const raw = asString(v, src, key, 512);
  if (mustStartWithSlash && !raw.startsWith('/')) throw fail(src, key, 'must start with "/"');
  const trimmed = raw.replace(/^\/+/, '').replace(/\/+$/, '');
  if (trimmed === '') return '';
  const segments = trimmed.split('/');
  if (segments.length > MAX_SEGMENTS) throw fail(src, key, 'path too deep');
  for (const seg of segments) {
    if (!SEGMENT_RE.test(seg) || seg === '.' || seg === '..') {
      throw fail(src, key, 'segments may only contain letters, digits and . _ ~ - (and not be "." or "..")');
    }
  }
  return segments.join('/');
}
function parseUpstream(v: unknown, src: string, key: string): { host: string; port: number } {
  const raw = asString(v, src, key, 255);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw fail(src, key, 'not a valid URL (expected gemini://host[:port])');
  }
  if (url.protocol !== 'gemini:') throw fail(src, key, 'scheme must be gemini://');
  if (url.username || url.password || raw.includes('@')) throw fail(src, key, 'must not contain credentials');
  if (raw.includes('?') || raw.includes('#') || url.search || url.hash) throw fail(src, key, 'must not contain a query or fragment');
  if (url.pathname !== '' && url.pathname !== '/') throw fail(src, key, 'must not contain a path');
  const host = url.hostname.toLowerCase().replace(/^\[(.*)\]$/, '$1');
  if (host === '' || !(net.isIP(host) || /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host))) {
    throw fail(src, key, 'invalid host');
  }
  let port = DEFAULT_UPSTREAM_PORT;
  if (url.port !== '') {
    port = Number(url.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw fail(src, key, 'invalid port');
  }
  return { host, port };
}
const PROXY_ONLY = ['upstream', 'send_proxy_protocol', 'proxy_fields', 'tls_mode', 'tls_fingerprint', 'tls_insecure', 'timeout_ms', 'max_response_bytes', 'max_request_bytes', 'idle_timeout_ms', 'total_timeout_ms'];
function parseRoute(v: unknown, src: string, key: string): FileRoute {
  const o = asObject(v, src, key);
  checkKeys(o, ['host', 'path', 'type', 'root', ...PROXY_ONLY], src, key);
  const type: RouteType = o.type === undefined ? 'files' : (o.type as RouteType);
  if (!['files', 'static', 'dynamic', 'proxy'].includes(type)) {
    throw fail(src, `${key}.type`, 'must be one of files, static, dynamic, proxy');
  }
  const route: FileRoute = {
    path: o.path === undefined ? '' : parsePrefix(o.path, src, `${key}.path`, true),
    type,
    sendProxyProtocol: 'none',
    proxyFields: DEFAULT_PROXY_FIELDS,
    tlsInsecure: false,
    tlsMode: 'terminate',
    timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS,
    maxResponseBytes: DEFAULT_UPSTREAM_MAX_BYTES,
    idleTimeoutMs: UPSTREAM_IDLE_TIMEOUT_MS,
    totalTimeoutMs: UPSTREAM_TOTAL_TIMEOUT_MS,
    maxRequestBytes: DEFAULT_PASSTHROUGH_MAX_REQUEST_BYTES,
  };
  if (o.host !== undefined) {
    const h = asString(o.host, src, `${key}.host`, 255);
    if (h === '_' || (!isWildcardPattern(h) && !HOST_RE.test(h))) throw fail(src, `${key}.host`, 'not a valid host name or wildcard (`*` or `*.example.org`)');
    route.host = h.toLowerCase();
  }
  if (type !== 'proxy') {
    for (const k of PROXY_ONLY) if (o[k] !== undefined) throw fail(src, `${key}.${k}`, 'only allowed when type is proxy');
    if (o.root !== undefined) route.root = parsePrefix(o.root, src, `${key}.root`, false);
    return route;
  }
  if (o.root !== undefined) throw fail(src, `${key}.root`, 'not allowed when type is proxy');
  if (o.upstream === undefined) throw fail(src, `${key}.upstream`, 'required when type is proxy');
  route.upstream = parseUpstream(o.upstream, src, `${key}.upstream`);
  if (o.send_proxy_protocol !== undefined) {
    if (!['none', 'v1', 'v2'].includes(o.send_proxy_protocol as string)) {
      throw fail(src, `${key}.send_proxy_protocol`, 'must be none, v1 or v2');
    }
    route.sendProxyProtocol = o.send_proxy_protocol as SendProxy;
  }
  if (o.tls_mode !== undefined) {
    if (o.tls_mode !== 'terminate' && o.tls_mode !== 'passthrough') throw fail(src, `${key}.tls_mode`, 'must be terminate or passthrough');
    route.tlsMode = o.tls_mode;
  }
  const passthrough = route.tlsMode === 'passthrough';
  if (passthrough) {
    if (route.host === undefined) throw fail(src, `${key}.host`, 'required when tls_mode is passthrough (the route is chosen by SNI)');
    if (route.path !== '') throw fail(src, `${key}.path`, 'not allowed when tls_mode is passthrough (TLS is not decrypted, so paths cannot be matched)');
    for (const k of ['tls_fingerprint', 'tls_insecure']) {
      if (o[k] !== undefined) throw fail(src, `${key}.${k}`, 'not allowed when tls_mode is passthrough (the client talks TLS to the upstream directly)');
    }
  } else if (o.max_request_bytes !== undefined) {
    throw fail(src, `${key}.max_request_bytes`, 'only allowed when tls_mode is passthrough');
  }
  if (o.proxy_fields !== undefined) {
    const k = `${key}.proxy_fields`;
    if (route.sendProxyProtocol === 'none') throw fail(src, k, 'requires send_proxy_protocol: v1 or v2');
    const names = asList(o.proxy_fields, src, k, 8).map((f, i) => asString(f, src, `${k}[${i}]`, 64));
    names.forEach((f, i) => {
      if (!(PROXY_FIELDS as readonly string[]).includes(f)) {
        throw fail(src, `${k}[${i}]`, `unknown field "${f}" (allowed: ${PROXY_FIELDS.join(', ')})`);
      }
      if (names.indexOf(f) !== i) throw fail(src, `${k}[${i}]`, `duplicate field "${f}"`);
      if (route.sendProxyProtocol === 'v1' && !V1_FIELDS.includes(f as ProxyField)) {
        throw fail(src, `${k}[${i}]`, `"${f}" needs send_proxy_protocol: v2 (v1 carries only ${V1_FIELDS.join(', ')})`);
      }
      if (passthrough && TERMINATION_ONLY.includes(f as ProxyField)) {
        throw fail(src, `${k}[${i}]`, `"${f}" is not available when tls_mode is passthrough (TLS is not terminated)`);
      }
    });
    route.proxyFields = names as ProxyField[];
  }
  if (o.tls_insecure !== undefined) {
    if (typeof o.tls_insecure !== 'boolean') throw fail(src, `${key}.tls_insecure`, 'must be true or false');
    route.tlsInsecure = o.tls_insecure;
  }
  if (o.tls_fingerprint !== undefined) {
    const fp = normalizeFingerprint(asString(o.tls_fingerprint, src, `${key}.tls_fingerprint`, 128));
    if (!fp) throw fail(src, `${key}.tls_fingerprint`, 'must be a SHA-256 fingerprint (64 hex digits, colons allowed)');
    if (route.tlsInsecure) throw fail(src, `${key}.tls_fingerprint`, 'cannot be combined with tls_insecure: true');
    route.tlsFingerprint = fp;
  }
  if (o.timeout_ms !== undefined) route.timeoutMs = asInt(o.timeout_ms, src, `${key}.timeout_ms`, 100, MAX_UPSTREAM_TIMEOUT_MS);
  if (o.max_response_bytes !== undefined) {
    route.maxResponseBytes = asInt(o.max_response_bytes, src, `${key}.max_response_bytes`, 1024, MAX_UPSTREAM_MAX_BYTES);
  }
  if (o.idle_timeout_ms !== undefined) {
    route.idleTimeoutMs = asInt(o.idle_timeout_ms, src, `${key}.idle_timeout_ms`, MIN_RELAY_TIMEOUT_MS, MAX_RELAY_IDLE_TIMEOUT_MS);
  }
  if (o.total_timeout_ms !== undefined) {
    route.totalTimeoutMs = asInt(o.total_timeout_ms, src, `${key}.total_timeout_ms`, MIN_RELAY_TIMEOUT_MS, MAX_RELAY_TOTAL_TIMEOUT_MS);
  }
  if (route.totalTimeoutMs < route.idleTimeoutMs) {
    const k = o.total_timeout_ms !== undefined ? 'total_timeout_ms' : 'idle_timeout_ms';
    throw fail(src, `${key}.${k}`, `total_timeout_ms (${route.totalTimeoutMs}) must be >= idle_timeout_ms (${route.idleTimeoutMs})`);
  }
  if (o.max_request_bytes !== undefined) {
    route.maxRequestBytes = asInt(o.max_request_bytes, src, `${key}.max_request_bytes`, 1024, MAX_PASSTHROUGH_MAX_REQUEST_BYTES);
  }
  return route;
}
/**
 * Parses and structurally validates the YAML text. The schema is strict: unknown keys, wrong types
 * and out-of-range values are ConfigErrors naming the key. Checks that need the final domain list,
 * ADMIN_PATH or the served port happen in `validateRoutes`.
 */
export function parseConfigFile(text: string, source = 'config.yml'): FileConfig {
  let doc: unknown;
  try {
    doc = parse(text, { maxAliasCount: 10, uniqueKeys: true });
  } catch (error) {
    const msg = error instanceof Error ? error.message.split('\n')[0] : 'parse error';
    throw new ConfigError(`${source}: invalid YAML: ${msg}`);
  }
  if (doc === null || doc === undefined) return { server: {}, admin: {}, routes: [] };
  const root = asObject(doc, source, '');
  checkKeys(root, ['server', 'admin', 'routes'], source, '');
  const server = root.server === undefined ? {} : parseServer(root.server, source);
  const admin = root.admin === undefined ? {} : parseAdmin(root.admin, source);
  let routes: FileRoute[] = [];
  if (root.routes !== undefined) {
    if (!Array.isArray(root.routes)) throw fail(source, 'routes', 'must be a list');
    if (root.routes.length > MAX_ROUTES) throw fail(source, 'routes', `at most ${MAX_ROUTES} routes`);
    routes = root.routes.map((r, i) => parseRoute(r, source, `routes[${i}]`));
  }
  return { server, admin, routes };
}
export interface LoadedConfigFile {
  config: FileConfig;
  path: string;
}
/**
 * Reads and parses the config file. A missing file returns null; any other problem (directory,
 * unreadable, too large, invalid) is a ConfigError that names the path but never echoes content.
 */
export function loadConfigFile(file: string): LoadedConfigFile | null {
  const name = path.basename(file);
  let st: fs.Stats;
  try {
    st = fs.statSync(file);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return null;
    throw new ConfigError(`${file}: cannot read the config file (${code ?? 'error'})`);
  }
  if (!st.isFile()) throw new ConfigError(`${file}: not a regular file`);
  if (st.size > MAX_CONFIG_BYTES) throw new ConfigError(`${file}: larger than ${MAX_CONFIG_BYTES} bytes`);
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf-8');
  } catch (error) {
    throw new ConfigError(`${file}: cannot read the config file (${(error as NodeJS.ErrnoException).code ?? 'error'})`);
  }
  return { config: parseConfigFile(text, name), path: file };
}
