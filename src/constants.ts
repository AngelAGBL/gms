/**
 * Gemini protocol response status codes.
 * See: https://geminiprotocol.net/docs/protocol-specification.gmi
 */
export const StatusCode = {
  INPUT: 10,
  INPUT_SENSITIVE: 11,
  SUCCESS: 20,
  REDIRECT_TEMPORARY: 30,
  TEMPORARY_FAILURE: 40,
  SERVER_UNAVAILABLE: 41,
  PROXY_ERROR: 43,
  SLOW_DOWN: 44,
  PERMANENT_FAILURE: 50,
  NOT_FOUND: 51,
  PROXY_REQUEST_REFUSED: 53,
  BAD_REQUEST: 59,
  CLIENT_CERTIFICATE_REQUIRED: 60,
  CERTIFICATE_NOT_AUTHORISED: 61,
} as const;

/** Gemini request scheme. */
export const GEMINI_PROTOCOL = 'gemini://';

/** A request line is `gemini://` plus at least one more character. */
export const MIN_VALID_REQUEST_LENGTH = GEMINI_PROTOCOL.length + 1;

/** Gemini protocol: max 1024 bytes URL + trailing `\r\n`. */
export const MAX_REQUEST_SIZE = 1026;

/** Idle timeout for a single request, in milliseconds. */
export const REQUEST_TIMEOUT = 30_000;

/** Maximum allowed hostname length. */
export const MAX_HOSTNAME_LENGTH = 255;

/** PROXY protocol limits and markers. */
export const PROXY_V1_PREFIX = 'PROXY ';
export const PROXY_V2_SIGNATURE = Buffer.from([
  0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
]);
export const MAX_PROXY_V1_SIZE = 108;
export const MAX_PROXY_V2_SIZE = 512;

/** Dynamic script-route execution limits (DoS protection). */
export const SCRIPT_TIMEOUT = 10_000;
export const SCRIPT_MAX_BUFFER = 2 * 1024 * 1024; // 2 MiB of captured stdout.

/** Titan (upload) request scheme and limits. */
export const TITAN_PROTOCOL = 'titan://';
export const MAX_TITAN_CONCURRENT = 4;
/** Failed Titan token attempts allowed per client address per window. */
export const ADMIN_MAX_FAILS = 5;
export const ADMIN_FAIL_WINDOW_MS = 60_000;
/** Prefix of in-flight temporary upload files (hidden from listing/serving). */
export const TMP_PREFIX = '.tmp-titan-';
/** Work directory of the tar.xz import, directly under public/ (reserved prefix: never served, listed or backed up). */
export const IMPORT_DIR_NAME = TMP_PREFIX + 'import';

/** Server logs: in-memory ring size and MongoDB retention (TTL index). */
export const LOGS_RING_SIZE = 2000;
export const LOGS_RETENTION_DAYS = 7;
/** Statistics: process sample cadence, flush cadence and in-memory caps. */
export const STATS_SAMPLE_INTERVAL_MS = 60_000;
export const STATS_FLUSH_INTERVAL_MS = 60_000;
export const STATS_SAMPLE_RING = 1440;
export const STATS_MAX_ROUTES_PER_DAY = 300;
export const STATS_MAX_UNIQUE_PER_DAY = 5000;
export const STATS_MAX_CLIENTS_PER_DAY = 5000;
export const STATS_TOP_CLIENTS = 10;
export const STATS_PERSIST_ROUTES = 100;
export const STATS_DEFAULT_RETENTION_DAYS = 30;
export const STATS_MAX_RETENTION_DAYS = 90;
/** Reverse proxy (config-file `type: proxy` routes) limits. */
export const MAX_UPSTREAM_CONCURRENT = 64;
/** Max time one proxied response may take in total. */
export const UPSTREAM_TOTAL_TIMEOUT_MS = 120_000;
/** Max time without bytes from the upstream while relaying. */
export const UPSTREAM_IDLE_TIMEOUT_MS = 30_000;
/** Status line of a Gemini response: `<2 digits> <meta up to 1024 bytes>\r\n`. */
export const MAX_UPSTREAM_HEADER = 1029;
/** Max request line sent to an upstream (URL bytes without CRLF). */
export const MAX_UPSTREAM_REQUEST = 1024;
/** TLS pass-through (config-file `tls_mode: passthrough` routes). */
/** Largest ClientHello buffer the SNI reader keeps (16384-byte handshake + record headers). */
export const CLIENT_HELLO_MAX_BYTES = 20_480;
/** Absolute time a client has to send a complete ClientHello. */
export const CLIENT_HELLO_TIMEOUT_MS = 10_000;
/** Connections peeking at a ClientHello plus relayed pass-through connections. */
export const MAX_PASSTHROUGH_CONCURRENT = 256;
/** Default and maximum client->upstream bytes per pass-through connection (`max_request_bytes`). */
export const DEFAULT_PASSTHROUGH_MAX_REQUEST_BYTES = 16 * 1024 * 1024;
export const MAX_PASSTHROUGH_MAX_REQUEST_BYTES = 512 * 1024 * 1024;
