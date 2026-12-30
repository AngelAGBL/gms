import { ObjectId } from 'mongodb';
import { config, normalizeFingerprint } from '../config/server.ts';
import { database } from '../config/database.ts';
import { sanitizeLabel } from '../utils/safe-path.ts';
import logger from '../config/logger.ts';
import { safeEqual } from './auth.ts';
import {
  DEFAULT_STORED_ROLE, NO_ROLE, canAssign, canManage, capsOf, isAssignableRole, type Principal,
} from './roles.ts';
export const MAX_STORED_ADMINS = 50;
export const MAX_LABEL_LENGTH = 40;
export const MAX_REJECTED = 20;
const DB_TIMEOUT_MS = 1500;

export type AdminErrorCode = 'INVALID_FP' | 'INVALID_LABEL' | 'DUPLICATE' | 'LIMIT' | 'DB' | 'NOT_FOUND' | 'NO_MATCH' | 'INVALID_ROLE' | 'FORBIDDEN_ROLE' | 'SELF';

export class AdminError extends Error {
  code: AdminErrorCode;
  constructor(code: AdminErrorCode) {
    super(code);
    this.code = code;
  }
}

export interface AdminEntry {
  /** Document id for stored admins, `null` for env roots. */
  id: string | null;
  label: string;
  /** 64 uppercase hex chars. Admin-only pages may show it; logs never do. */
  fingerprint: string;
  root: boolean;
  /** Effective role: `root` for env admins, the stored role (default `admin`), or `none` when the stored value is invalid. */
  role: string;
  createdAt: Date | null;
  createdBy: string;
}

export interface StoredAdmin {
  id: string;
  label: string;
  fingerprint: string;
  createdAt: Date;
  createdBy: string;
  /** Raw stored value; undefined for entries created before roles existed. */
  role?: string;
}
/** Storage seam (MongoDB by default, replaceable in unit tests). */
export interface AdminStore {
  list(): Promise<StoredAdmin[]>;
  /** Throws AdminError('DUPLICATE') when the fingerprint already exists. */
  insert(doc: Omit<StoredAdmin, 'id'>): Promise<StoredAdmin>;
  remove(id: string): Promise<boolean>;
  setRole(id: string, role: string): Promise<boolean>;
}

const mongoStore: AdminStore = {
  async list() {
    if (!database.isConnected()) return []; // MongoDB disabled: only ADMIN_CERT_FINGERPRINTS admins exist
    const docs = await database.getAdminsCollection().find().sort({ createdAt: 1 }).limit(MAX_STORED_ADMINS + 10).toArray();
    return docs.map((d) => ({ id: String(d._id), label: d.label, fingerprint: d.fingerprint, createdAt: d.createdAt, createdBy: d.createdBy, role: d.role }));
  },
  async insert(doc) {
    try {
      const r = await database.getAdminsCollection().insertOne({ ...doc });
      return { ...doc, id: String(r.insertedId) };
    } catch (error) {
      if ((error as { code?: number }).code === 11000) throw new AdminError('DUPLICATE');
      throw error;
    }
  },
  async remove(id) {
    if (!ObjectId.isValid(id)) return false;
    const r = await database.getAdminsCollection().deleteOne({ _id: new ObjectId(id) });
    return r.deletedCount === 1;
  },
  async setRole(id, role) {
    if (!ObjectId.isValid(id)) return false;
    const r = await database.getAdminsCollection().updateOne({ _id: new ObjectId(id) }, { $set: { role } });
    return r.matchedCount === 1;
  },
};

let store: AdminStore = mongoStore;

/** Test seam: inject a fake store (or `null` for MongoDB) and clear caches and the rejected ring. */
export function setAdminStoreForTests(fake: AdminStore | null): void {
  store = fake ?? mongoStore;
  cache = null;
  inflight = null;
  rejected.clear();
}

/** Races `p` against a timeout; the loser promise never causes an unhandled rejection. */
function withTimeout<T>(p: Promise<T>, ms = DB_TIMEOUT_MS): Promise<T> {
  p.catch(() => {});
  let timer: NodeJS.Timeout;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new AdminError('DB')), ms);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

/** Runs a store call with a timeout; every failure becomes AdminError('DB'). */
async function db<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await withTimeout(Promise.resolve().then(fn));
  } catch (error) {
    if (error instanceof AdminError) throw error;
    throw new AdminError('DB');
  }
}

export function sanitizeAdminLabel(raw: string): string {
  return sanitizeLabel(raw);
}

export function isValidLabel(label: string): boolean {
  return label.length >= 1 && label.length <= MAX_LABEL_LENGTH && sanitizeLabel(label) === label;
}

const envEntries = (): AdminEntry[] =>
  config.adminFingerprints.map((fingerprint) => ({
    id: null, label: 'root (env)', fingerprint, root: true, role: 'root', createdAt: null, createdBy: 'root',
  }));
/** Stored role resolved at read time: missing means the default role; `root` or unknown values get no capabilities. */
export function effectiveStoredRole(raw: string | undefined): string {
  if (raw === undefined) return DEFAULT_STORED_ROLE;
  return isAssignableRole(raw) ? raw : NO_ROLE;
}
const toEntry = (a: StoredAdmin): AdminEntry => ({
  id: a.id, label: a.label, fingerprint: a.fingerprint, root: false, role: effectiveStoredRole(a.role),
  createdAt: a.createdAt, createdBy: a.createdBy,
});

// --- Cache of stored admins (fail closed) --------------------------------------------
let cache: { at: number; stored: StoredAdmin[] } | null = null;
let inflight: Promise<StoredAdmin[]> | null = null;

async function storedCached(): Promise<StoredAdmin[]> {
  const now = Date.now();
  if (cache && now - cache.at < config.adminsCacheTtlMs) return cache.stored;
  if (!inflight) {
    inflight = db(() => store.list())
      .then((stored) => {
        cache = { at: Date.now(), stored };
        return stored;
      })
      .catch(() => {
        // Fail closed: drop the DB list (env admins keep working) and retry after the TTL.
        cache = { at: Date.now(), stored: [] };
        return [] as StoredAdmin[];
      })
      .finally(() => {
        inflight = null;
      });
  }
  return inflight;
}

/** Env roots plus cached stored admins. Stored admins only count while the panel is enabled. */
export async function getEffectiveEntries(): Promise<AdminEntry[]> {
  const env = envEntries();
  if (!config.adminPanelEnabled) return env;
  return [...env, ...(await storedCached()).map(toEntry)];
}

export async function getEffectiveFingerprints(): Promise<string[]> {
  return (await getEffectiveEntries()).map((e) => e.fingerprint);
}

/** Label of the admin owning `fingerprint` (for audit), or `root` for env admins. */
export async function labelForFingerprint(fingerprint: string): Promise<string> {
  const e = (await getEffectiveEntries()).find((x) => x.fingerprint === fingerprint);
  return e ? (e.root ? 'root' : e.label) : 'unknown';
}

/** Fresh list (env roots then stored). Throws AdminError('DB') when MongoDB is unavailable. */
export async function listAdmins(): Promise<AdminEntry[]> {
  const stored = await db(() => store.list());
  cache = { at: Date.now(), stored };
  return [...envEntries(), ...stored.map(toEntry)];
}

/**
 * Stores a new admin. The assignment rules live here so no caller can bypass them: `actor` must
 * hold users.manage and may only hand out roles {@link canAssign} allows (never `root`).
 */
export async function addAdmin(rawFingerprint: string, rawLabel: string, rawRole: string, createdBy: string, actor: Principal): Promise<AdminEntry> {
  if (!config.adminPanelEnabled) throw new AdminError('NOT_FOUND');
  const fingerprint = normalizeFingerprint(rawFingerprint);
  if (!fingerprint) throw new AdminError('INVALID_FP');
  const label = sanitizeLabel(rawLabel) || 'admin';
  if (!isValidLabel(label)) throw new AdminError('INVALID_LABEL');
  if (!isAssignableRole(rawRole)) throw new AdminError('INVALID_ROLE');
  if (!canAssign(actor, rawRole)) throw new AdminError('FORBIDDEN_ROLE');
  if (config.adminFingerprints.includes(fingerprint)) throw new AdminError('DUPLICATE');
  const stored = await db(() => store.list());
  if (stored.some((s) => s.fingerprint === fingerprint)) throw new AdminError('DUPLICATE');
  if (stored.length >= MAX_STORED_ADMINS) throw new AdminError('LIMIT');
  const created = await db(() => store.insert({ label, fingerprint, createdAt: new Date(), createdBy, role: rawRole }));
  cache = { at: Date.now(), stored: [...stored, created] };
  return toEntry(created);
}
async function findStored(id: string): Promise<StoredAdmin> {
  const stored = await db(() => store.list());
  const target = stored.find((s) => s.id === id);
  if (!target) throw new AdminError('NOT_FOUND');
  return target;
}
const isSelf = (target: StoredAdmin, actor: Principal) => safeEqual(target.fingerprint, actor.fingerprint);
export async function removeAdmin(id: string, actor: Principal): Promise<void> {
  const target = await findStored(id);
  if (isSelf(target, actor)) throw new AdminError('SELF');
  if (!canManage(actor, effectiveStoredRole(target.role))) throw new AdminError('FORBIDDEN_ROLE');
  const ok = await db(() => store.remove(id));
  if (!ok) throw new AdminError('NOT_FOUND');
  if (cache) cache = { at: cache.at, stored: cache.stored.filter((s) => s.id !== id) };
}
/** Changes the role of a stored admin: not your own, only roles you may manage and assign. */
export async function changeRole(id: string, rawRole: string, actor: Principal): Promise<AdminEntry> {
  if (!isAssignableRole(rawRole)) throw new AdminError('INVALID_ROLE');
  const target = await findStored(id);
  if (isSelf(target, actor)) throw new AdminError('SELF');
  if (!canManage(actor, effectiveStoredRole(target.role)) || !canAssign(actor, rawRole)) throw new AdminError('FORBIDDEN_ROLE');
  const ok = await db(() => store.setRole(id, rawRole));
  if (!ok) throw new AdminError('NOT_FOUND');
  const updated: StoredAdmin = { ...target, role: rawRole };
  if (cache) cache = { at: cache.at, stored: cache.stored.map((s) => (s.id === id ? updated : s)) };
  return toEntry(updated);
}
const warnedInvalid = new Set<string>();
/**
 * Who is behind `fingerprint`. Env fingerprints are compared first, each in constant time with
 * no early exit, and give `root`. A stored admin gets its stored role. Only the certificate
 * feeds this: nothing from the request body, query or Titan parameters.
 */
export async function resolvePrincipal(fingerprint: string | null): Promise<Principal | null> {
  if (!fingerprint) return null;
  let rootMatch = false;
  for (const allowed of config.adminFingerprints) if (safeEqual(fingerprint, allowed)) rootMatch = true;
  if (rootMatch) return { fingerprint, label: 'root', role: 'root', root: true, caps: capsOf('root') };
  if (!config.adminPanelEnabled) return null;
  let found: StoredAdmin | null = null;
  for (const s of await storedCached()) if (safeEqual(fingerprint, s.fingerprint)) found = s;
  if (!found) return null;
  const role = effectiveStoredRole(found.role);
  if (role === NO_ROLE && !warnedInvalid.has(found.id)) {
    warnedInvalid.add(found.id);
    logger.warn(`Stored admin "${sanitizeLabel(found.label)}" has an invalid role; it has no capabilities`);
  }
  return { fingerprint, label: found.label, role, root: false, caps: capsOf(role) };
}
// --- Rejected fingerprints (memory only, bounded, never auto-approved) ---------------
/** Hex characters of a rejected fingerprint shown and required to approve it (16 = 64 bits). */
export const APPROVE_PREFIX_LEN = 16;
interface RejectedState { firstSeen: number; lastSeen: number; count: number }
const rejected = new Map<string, RejectedState>();

/** Remembers an unlisted certificate that presented itself (ring of MAX_REJECTED). */
export function recordRejected(fingerprint: string | null, now: number = Date.now()): void {
  if (!fingerprint) return;
  const cur = rejected.get(fingerprint);
  if (cur) {
    cur.lastSeen = now;
    cur.count++;
    return;
  }
  if (rejected.size >= MAX_REJECTED) {
    let oldest: string | null = null;
    for (const [fp, s] of rejected) if (oldest === null || s.lastSeen < rejected.get(oldest)!.lastSeen) oldest = fp;
    if (oldest !== null) rejected.delete(oldest);
  }
  rejected.set(fingerprint, { firstSeen: now, lastSeen: now, count: 1 });
}

export interface RejectedView { prefix: string; firstSeen: Date; lastSeen: Date; count: number }

/** Newest first, {@link APPROVE_PREFIX_LEN}-hex prefix only (never the full fingerprint). */
export function listRejected(): RejectedView[] {
  return [...rejected.entries()]
    .map(([fp, s]) => ({ prefix: fp.slice(0, APPROVE_PREFIX_LEN), firstSeen: new Date(s.firstSeen), lastSeen: new Date(s.lastSeen), count: s.count }))
    .sort((a, b) => b.lastSeen.getTime() - a.lastSeen.getTime());
}

/** Stores the rejected fingerprint whose full {@link APPROVE_PREFIX_LEN}-hex prefix matches exactly one ring entry. */
export async function approveRejected(prefix: string, label: string, role: string, createdBy: string, actor: Principal): Promise<AdminEntry> {
  const p = prefix.toUpperCase();
  if (!new RegExp(`^[0-9A-F]{${APPROVE_PREFIX_LEN}}$`).test(p)) throw new AdminError('NO_MATCH');
  const matches = [...rejected.keys()].filter((fp) => fp.startsWith(p));
  if (matches.length !== 1) throw new AdminError('NO_MATCH');
  const entry = await addAdmin(matches[0], label, role, createdBy, actor);
  rejected.delete(matches[0]);
  return entry;
}
