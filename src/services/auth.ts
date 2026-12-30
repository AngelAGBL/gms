import crypto from 'crypto';
import type tls from 'tls';
import { config, normalizeFingerprint } from '../config/server.ts';
import { getEffectiveFingerprints, resolvePrincipal } from './admins.ts';
import type { Principal } from './roles.ts';
import { ADMIN_FAIL_WINDOW_MS, ADMIN_MAX_FAILS } from '../constants.ts';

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
 * Checks a client certificate first, then the shared token (Titan only: the
 * /admin panel calls this without a token, so it accepts certificates only).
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

/** `principal` is set for certificate auth only; a token never has one (Titan plain upload only). */
export type EffectiveAuthResult = AuthResult & { fingerprint: string | null; principal: Principal | null };

/**
 * Like `authenticate`, but accepts env fingerprints plus the stored admins (cached, fail
 * closed when MongoDB is unavailable). `fingerprint` is the presented certificate, for
 * `recordRejected`; never log it.
 */
export async function authenticateEffective(
  args: { socket: Pick<tls.TLSSocket, 'getPeerCertificate'>; token?: string },
  settings: AuthSettings = config
): Promise<EffectiveAuthResult> {
  const adminFingerprints = settings.adminEnabled ? await getEffectiveFingerprints() : settings.adminFingerprints;
  const result = authenticate(args, { ...settings, adminFingerprints });
  const fingerprint = getCertFingerprint(args.socket);
  if (!result.ok || result.method !== 'cert') return { ...result, fingerprint, principal: null };
  const principal = await resolvePrincipal(fingerprint);
  // Fail closed: a certificate accepted above must also resolve to a principal.
  if (!principal) return { ok: false, reason: 'unauthorized', certPresented: true, fingerprint, principal: null };
  return { ...result, fingerprint, principal };
}

// --- Titan token failure rate limiter (per real client address) ---------------------------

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
