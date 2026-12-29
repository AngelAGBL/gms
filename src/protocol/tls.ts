import crypto from 'crypto';
import fs from 'fs';
import tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { ensureTlsPair, TlsGenerateError } from './tls-generate.ts';
/**
 * TLS options for the Gemini server.
 *
 * `requestCert` enables optional client certificates (mTLS), and
 * `rejectUnauthorized` is false because Gemini uses TOFU-style certs that are
 * not validated against a CA.
 */
export interface TlsOptions {
  key: Buffer;
  cert: Buffer;
  requestCert: true;
  rejectUnauthorized: false;
}
/** Public, non-sensitive facts about a certificate (for logs). */
export interface CertInfo {
  validTo: string;
  fingerprint256: string;
  /** Set when the certificate is expired or not yet valid (still usable). */
  warning: string | null;
}
/**
 * Reads the key/cert pair and checks that both parse and match. Throws on any problem; error
 * messages never contain key material.
 */
export function loadTlsPair(keyPath: string, certPath: string): { key: Buffer; cert: Buffer; info: CertInfo } {
  const key = fs.readFileSync(keyPath);
  const cert = fs.readFileSync(certPath);
  return { key, cert, info: validateTlsPair(key, cert) };
}
/** Throws if the pair is unusable (unparsable, or the key does not belong to the certificate). */
export function validateTlsPair(key: Buffer, cert: Buffer): CertInfo {
  let x509: crypto.X509Certificate;
  try {
    x509 = new crypto.X509Certificate(cert);
  } catch {
    throw new Error('certificate is not a valid PEM/DER X.509 certificate');
  }
  let privateKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey(key);
  } catch {
    throw new Error('private key could not be parsed (wrong format or encrypted)');
  }
  if (!x509.checkPrivateKey(privateKey)) throw new Error('private key does not match the certificate');
  // Final check with the exact context the server will use.
  try {
    tls.createSecureContext({ key, cert });
  } catch {
    throw new Error('certificate and key were rejected by the TLS library');
  }
  return { validTo: x509.validTo, fingerprint256: x509.fingerprint256, warning: certValidityWarning(x509.validFrom, x509.validTo, new Date()) };
}
/** Warning text when the certificate is expired or not yet valid at `now`, else null. */
export function certValidityWarning(validFrom: string | Date, validTo: string | Date, now: Date): string | null {
  const from = new Date(validFrom).getTime();
  const to = new Date(validTo).getTime();
  if (Number.isFinite(to) && now.getTime() > to) return `certificate expired on ${new Date(to).toISOString()}`;
  if (Number.isFinite(from) && now.getTime() < from) return `certificate is not valid before ${new Date(from).toISOString()}`;
  return null;
}
if (config.tls.legacy) {
  logger.warn(
    '⚠  Using server.key/server.crt from the working directory (old default); move them to /etc/gms/certs or set TLS_KEY/TLS_CERT'
  );
}
// Generation happens only here, once, before the first load (never from the reloader).
try {
  const made = ensureTlsPair(config.tls.keyPath, config.tls.certPath, config.allowedDomains);
  if (made.generated) {
    logger.warn(
      `⚠  No TLS certificate found: generated a self-signed one (key: ${config.tls.keyPath}, cert: ${config.tls.certPath}, SHA-256 ${made.fingerprint256}, expires ${made.validTo}). Browsers/clients will trust it on first use only; mount your own with TLS_KEY / TLS_CERT.`
    );
  }
} catch (error) {
  if (!(error instanceof TlsGenerateError)) throw error;
  console.error(`TLS error: ${error.message}`);
  process.exit(1);
}
// Initial load: a failure here throws and aborts startup, as before (fail closed).
const initial = loadTlsPair(config.tls.keyPath, config.tls.certPath);
if (initial.info.warning) logger.warn(`⚠  TLS certificate problem: ${initial.info.warning}`);
let current: TlsOptions = { key: initial.key, cert: initial.cert, requestCert: true, rejectUnauthorized: false };
/** The options for the next connection. Always call this per connection; never cache the result. */
export function getTlsOptions(): TlsOptions {
  return current;
}
/** Digest of the on-disk pair, or null when it cannot be read. Used only to detect changes. */
function digestFiles(keyPath: string, certPath: string): string | null {
  try {
    return crypto
      .createHash('sha256')
      .update(fs.readFileSync(keyPath))
      .update('\0')
      .update(fs.readFileSync(certPath))
      .digest('hex');
  } catch {
    return null;
  }
}
export interface TlsReloader {
  /** Runs one detection pass now (also used by the timer). */
  check(): void;
  stop(): void;
}
export interface TlsReloaderOptions {
  keyPath: string;
  certPath: string;
  /** Polling interval in ms; 0 disables reloading. */
  intervalMs: number;
  /** Called with the new options after they validated; must apply them (e.g. setSecureContext). */
  apply: (options: TlsOptions) => void;
  /** Delay between quiet retries while the pair is inconsistent (cert and key are rarely replaced together). */
  retryDelayMs?: number;
  retries?: number;
}
/**
 * Polls the key and cert files and swaps in the new pair when it changes.
 *
 * Detection is a content digest of both files re-read every `intervalMs`, so it works for in-place
 * edits, atomic replacement by rename, symlink swaps (Kubernetes-style) and directory bind mounts,
 * where `fs.watch` on a single file is unreliable. A changed pair that does not validate (half
 * updated, mismatched, unreadable) is retried quietly a few times, then reported once with a
 * warning; the previous context stays in use. A later change is detected again by its new digest.
 */
export function startTlsReloader(opts: TlsReloaderOptions): TlsReloader {
  const retryDelay = opts.retryDelayMs ?? 1000;
  const maxRetries = opts.retries ?? 3;
  let applied = digestFiles(opts.keyPath, opts.certPath);
  let reportedFailure: string | null = null;
  let retryTimer: NodeJS.Timeout | null = null;
  let attempts = 0;
  let stopped = false;
  const clearRetry = () => {
    if (retryTimer) clearTimeout(retryTimer);
    retryTimer = null;
  };
  const attempt = (digest: string | null) => {
    retryTimer = null;
    if (stopped) return;
    // Files moved on while waiting: restart from the new state.
    const now = digestFiles(opts.keyPath, opts.certPath);
    if (now !== digest) {
      attempts = 0;
      return check();
    }
    try {
      const pair = loadTlsPair(opts.keyPath, opts.certPath);
      const next: TlsOptions = { key: pair.key, cert: pair.cert, requestCert: true, rejectUnauthorized: false };
      opts.apply(next);
      current = next;
      applied = digest;
      reportedFailure = null;
      attempts = 0;
      logger.info(`🔐 TLS certificate reloaded (expires ${pair.info.validTo}, SHA-256 ${pair.info.fingerprint256})`);
      if (pair.info.warning) logger.warn(`⚠  TLS certificate problem (still applied): ${pair.info.warning}`);
    } catch (error) {
      if (attempts < maxRetries) {
        attempts++;
        logger.debug(`TLS reload attempt ${attempts} failed: ${(error as Error).message}`);
        retryTimer = setTimeout(() => attempt(digest), retryDelay);
        retryTimer.unref();
        return;
      }
      attempts = 0;
      if (reportedFailure !== digest) {
        reportedFailure = digest;
        logger.warn(
          `⚠  TLS certificate change ignored, keeping the previous one: ${(error as Error).message} (key: ${opts.keyPath}, cert: ${opts.certPath})`
        );
      }
    }
  };
  const check = () => {
    if (stopped || retryTimer) return;
    const digest = digestFiles(opts.keyPath, opts.certPath);
    if (digest === null) {
      // Mid-replacement (file briefly missing) or unreadable: wait for the next pass.
      logger.debug('TLS reload: key or certificate not readable right now');
      return;
    }
    if (digest === applied) {
      // Back to the working pair: a later identical bad pair must be reported again.
      reportedFailure = null;
      return;
    }
    if (digest === reportedFailure) return;
    attempts = 0;
    attempt(digest);
  };
  const timer = opts.intervalMs > 0 ? setInterval(check, opts.intervalMs) : null;
  timer?.unref();
  return {
    check,
    stop() {
      stopped = true;
      if (timer) clearInterval(timer);
      clearRetry();
    },
  };
}
