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
/** Admin sessions (token login): sliding TTL, absolute lifetime and cap. */
export const ADMIN_SESSION_TTL_MS = 30 * 60_000;
export const ADMIN_SESSION_MAX_MS = 8 * 60 * 60_000;
export const ADMIN_MAX_SESSIONS = 50;
/** Failed credential attempts allowed per client address per window. */
export const ADMIN_MAX_FAILS = 5;
export const ADMIN_FAIL_WINDOW_MS = 60_000;
/** Prefix of in-flight temporary upload files (hidden from listing/serving). */
export const TMP_PREFIX = '.tmp-titan-';
