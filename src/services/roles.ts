/** Capabilities and fixed roles of the admin panel and Titan. Roles are code, never configurable. */
export const CAPABILITIES = [
  'files.read',
  'files.write',
  'files.delete',
  'titan.upload',
  'comments.moderate',
  'stats.view',
  'logs.view',
  'backup.create',
  'import.apply',
  'maintenance.toggle',
  'users.manage',
  'code.write',
] as const;
export type Capability = (typeof CAPABILITIES)[number];
export type RoleName = 'root' | 'admin' | 'operator' | 'editor' | 'viewer';
/** Role of a stored entry whose value is `root` or unknown: authenticated but without capabilities. */
export const NO_ROLE = 'none';
export const ROLES: Readonly<Record<RoleName, readonly Capability[]>> = {
  root: CAPABILITIES,
  admin: CAPABILITIES.filter((c) => c !== 'code.write'),
  operator: ['files.read', 'stats.view', 'logs.view', 'backup.create', 'import.apply', 'maintenance.toggle'],
  editor: ['files.read', 'files.write', 'files.delete', 'titan.upload', 'comments.moderate'],
  viewer: ['files.read', 'stats.view'],
};
/** Role of stored admins that have no `role` field (created before roles existed). */
export const DEFAULT_STORED_ROLE: RoleName = 'admin';
/** Roles that can be stored and assigned: everything except `root`. */
export const ASSIGNABLE_ROLES: readonly RoleName[] = ['admin', 'operator', 'editor', 'viewer'];
export function isAssignableRole(role: unknown): role is RoleName {
  return typeof role === 'string' && (ASSIGNABLE_ROLES as readonly string[]).includes(role);
}
/** Capabilities of a role; unknown values give none. */
export function capsOf(role: string | undefined): ReadonlySet<Capability> {
  if (role === undefined || !Object.prototype.hasOwnProperty.call(ROLES, role)) return new Set();
  return new Set(ROLES[role as RoleName]);
}
/** Who is acting: derived only from the TLS client certificate. */
export interface Principal {
  /** Presented certificate fingerprint. Never log or show it. */
  fingerprint: string;
  label: string;
  /** A RoleName or {@link NO_ROLE}. */
  role: string;
  /** True only for fingerprints listed in ADMIN_CERT_FINGERPRINTS. */
  root: boolean;
  caps: ReadonlySet<Capability>;
}
export const can = (p: Pick<Principal, 'caps'> | null | undefined, cap: Capability): boolean => !!p && p.caps.has(cap);
/** True when a non-root actor may hand out (or manage) `targetRole`. */
function delegable(actor: Pick<Principal, 'caps'>, targetRole: string): boolean {
  if (!isAssignableRole(targetRole) || !actor.caps.has('users.manage')) return false;
  const target = capsOf(targetRole);
  if (target.has('users.manage') || target.has('code.write')) return false;
  for (const c of target) if (!actor.caps.has(c)) return false;
  return target.size < actor.caps.size;
}
/** May `actor` give `targetRole` to a stored admin? `root` is never assignable. */
export function canAssign(actor: Pick<Principal, 'caps' | 'root'>, targetRole: string): boolean {
  if (!isAssignableRole(targetRole)) return false;
  return actor.root ? actor.caps.has('users.manage') : delegable(actor, targetRole);
}
/** May `actor` change or remove a stored admin that currently has `currentRole`? */
export function canManage(actor: Pick<Principal, 'caps' | 'root'>, currentRole: string): boolean {
  if (actor.root) return actor.caps.has('users.manage');
  return delegable(actor, currentRole);
}
