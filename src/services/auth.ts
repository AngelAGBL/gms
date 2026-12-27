import crypto from 'crypto';
import type tls from 'tls';
import { config, normalizeFingerprint } from '../config/server.ts';
import {
  ADMIN_FAIL_WINDOW_MS,
  ADMIN_MAX_FAILS,
  ADMIN_MAX_SESSIONS,
  ADMIN_SESSION_MAX_MS,
  ADMIN_SESSION_TTL_MS,
} from '../constants.ts';

export { normalizeFingerprint };

/** Constant-time string comparison; hashing first hides length differences. */
export function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a, 'utf-8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf-8').digest();
  return crypto.timingSafeEqual(ha, hb);
}

/** Returns the normalized SHA-256 fingerprint of the client cert, or null. */
export function getCertFingerprint(socket: Pick<tls.TLSSocket, 'getPeerCertificate'>): string | null {
  if (typeof socket.getPeerCertificate !== 'function') return null;
  const cert = socket.getPeerCertificate();
  if (!cert || Object.keys(cert).length === 0 || !cert.fingerprint256) return null;
  return normalizeFingerprint(cert.fingerprint256);
}

export type AuthResult =
  | { ok: true; method: 'cert' | 'token' }
  | { ok: false; reason: 'disabled' | 'no-credentials' | 'unauthorized'; certPresented: boolean };

export interface AuthSettings {
  adminToken: string;
  adminFingerprints: string[];
  adminEnabled: boolean;
}

/**
 * Checks a client certificate first, then the shared token.
 * Every secret comparison runs in constant time over all configured values.
 */
export function authenticate(
  args: { socket: Pick<tls.TLSSocket, 'getPeerCertificate'>; token?: string },
  settings: AuthSettings = config
): AuthResult {
  if (!settings.adminEnabled) return { ok: false, reason: 'disabled', certPresented: false };
  const fp = getCertFingerprint(args.socket);
  if (fp) {
    let match = false;
    for (const allowed of settings.adminFingerprints) {
      if (safeEqual(fp, allowed)) match = true;
    }
    if (match) return { ok: true, method: 'cert' };
  }
  const token = args.token;
  if (token !== undefined && token !== '') {
    if (settings.adminToken && safeEqual(token, settings.adminToken)) {
      return { ok: true, method: 'token' };
    }
    return { ok: false, reason: 'unauthorized', certPresented: fp !== null };
  }
  return fp
    ? { ok: false, reason: 'unauthorized', certPresented: true }
    : { ok: false, reason: 'no-credentials', certPresented: false };
}

// --- Failure rate limiter (per real client address) ---------------------------

const failures = new Map<string, number[]>();

function recent(addr: string, now: number): number[] {
  const list = (failures.get(addr) ?? []).filter((t) => now - t < ADMIN_FAIL_WINDOW_MS);
  if (list.length > 0) failures.set(addr, list);
  else failures.delete(addr);
  return list;
}

/** Seconds to wait if `addr` is rate limited, else 0. */
export function checkRate(addr: string, now: number = Date.now()): number {
  const list = recent(addr, now);
  if (list.length < ADMIN_MAX_FAILS) return 0;
  return Math.max(1, Math.ceil((list[0] + ADMIN_FAIL_WINDOW_MS - now) / 1000));
}

export function recordFail(addr: string, now: number = Date.now()): void {
  const list = recent(addr, now);
  list.push(now);
  failures.set(addr, list);
  if (failures.size > 10_000) {
    for (const key of failures.keys()) recent(key, now);
  }
}

export function resetRateLimits(): void {
  failures.clear();
}

// --- Sessions -----------------------------------------------------------------

interface Session {
  created: number;
  last: number;
}
const sessions = new Map<string, Session>();

function pruneSessions(now: number): void {
  for (const [sid, s] of sessions) {
    if (now - s.last > ADMIN_SESSION_TTL_MS || now - s.created > ADMIN_SESSION_MAX_MS) {
      sessions.delete(sid);
    }
  }
}

/** Creates a session id, or null when the session cap is reached. */
export function createSession(now: number = Date.now()): string | null {
  pruneSessions(now);
  if (sessions.size >= ADMIN_MAX_SESSIONS) return null;
  const sid = crypto.randomBytes(32).toString('base64url');
  sessions.set(sid, { created: now, last: now });
  return sid;
}

export function validateSession(sid: string, now: number = Date.now()): boolean {
  pruneSessions(now);
  // Look up by hashed key comparison would be overkill: ids are 256-bit random.
  const s = sessions.get(sid);
  if (!s) return false;
  s.last = now;
  return true;
}

export function destroySession(sid: string): void {
  sessions.delete(sid);
}

export function resetSessions(): void {
  sessions.clear();
}

// --- Audit ring ---------------------------------------------------------------

export interface AuditEntry {
  time: string;
  action: string;
  path: string;
  method: string;
  address: string;
}
const AUDIT_MAX = 100;
const auditRing: AuditEntry[] = [];

export function audit(action: string, path: string, method: string, address: string): void {
  auditRing.push({ time: new Date().toISOString(), action, path, method, address });
  if (auditRing.length > AUDIT_MAX) auditRing.shift();
}

export function getAudit(): AuditEntry[] {
  return [...auditRing].reverse();
}
