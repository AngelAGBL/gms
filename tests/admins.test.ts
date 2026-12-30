import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { config } from '../src/config/server.ts';
import {
  AdminError, APPROVE_PREFIX_LEN, addAdmin, approveRejected, getEffectiveFingerprints, listAdmins, listRejected,
  recordRejected, removeAdmin, setAdminStoreForTests, changeRole, resolvePrincipal, isValidLabel, MAX_REJECTED, MAX_STORED_ADMINS,
  type AdminStore, type StoredAdmin,
} from '../src/services/admins.ts';
import { authenticateEffective } from '../src/services/auth.ts';
import { capsOf, type Principal } from '../src/services/roles.ts';

const ENV_FP = 'AA'.repeat(32);
const principal = (role: string, fingerprint: string, root = false): Principal => ({ fingerprint, label: role, role, root, caps: capsOf(role) });
const ROOT = principal('root', ENV_FP, true);
const fp = (n: number) => n.toString(16).toUpperCase().padStart(2, '0').repeat(32);
const saved = { fps: config.adminFingerprints, panel: config.adminPanelEnabled, enabled: config.adminEnabled, ttl: config.adminsCacheTtlMs };

class FakeStore implements AdminStore {
  docs: StoredAdmin[] = [];
  mode: 'ok' | 'throw' | 'hang' = 'ok';
  lists = 0;
  private gate() {
    if (this.mode === 'throw') return Promise.reject(new Error('down'));
    if (this.mode === 'hang') return new Promise<never>(() => {});
    return null;
  }
  async list() {
    this.lists++;
    return this.gate() ?? [...this.docs];
  }
  async insert(doc: Omit<StoredAdmin, 'id'>) {
    const g = this.gate();
    if (g) return g as never;
    if (this.docs.some((d) => d.fingerprint === doc.fingerprint)) throw new AdminError('DUPLICATE');
    const s = { ...doc, id: String(this.docs.length + 1).padStart(24, '0') };
    this.docs.push(s);
    return s;
  }
  async setRole(id: string, role: string) {
    const g = this.gate();
    if (g) return g as never;
    const d = this.docs.find((x) => x.id === id);
    if (d) d.role = role;
    return !!d;
  }
  async remove(id: string) {
    const g = this.gate();
    if (g) return g as never;
    const n = this.docs.length;
    this.docs = this.docs.filter((d) => d.id !== id);
    return this.docs.length < n;
  }
}

let store: FakeStore;
beforeEach(() => {
  config.adminFingerprints = [ENV_FP];
  config.adminPanelEnabled = true;
  config.adminEnabled = true;
  config.adminsCacheTtlMs = 50;
  store = new FakeStore();
  setAdminStoreForTests(store);
});
afterEach(() => {
  Object.assign(config, { adminFingerprints: saved.fps, adminPanelEnabled: saved.panel, adminEnabled: saved.enabled, adminsCacheTtlMs: saved.ttl });
  setAdminStoreForTests(null);
});
const code = async (p: Promise<unknown>) => {
  try { await p; } catch (e) { return (e as AdminError).code; }
  return 'none';
};

test('label validation', () => {
  assert.equal(isValidLabel('ok name'), true);
  assert.equal(isValidLabel(''), false);
  assert.equal(isValidLabel('x'.repeat(41)), false);
  assert.equal(isValidLabel('a\nb'), false);
});

test('add accepts colons/lowercase, rejects invalid and duplicate fingerprints', async () => {
  const colon = fp(1).match(/../g)!.join(':').toLowerCase();
  const e = await addAdmin(colon, 'alice', 'viewer', 'root', ROOT);
  assert.equal(e.fingerprint, fp(1));
  assert.equal(await code(addAdmin('zz', 'x', 'viewer', 'root', ROOT)), 'INVALID_FP');
  assert.equal(await code(addAdmin(fp(2), 'x'.repeat(41), 'viewer', 'root', ROOT)), 'INVALID_LABEL');
  assert.equal(await code(addAdmin(fp(1), 'dup', 'viewer', 'root', ROOT)), 'DUPLICATE');
  assert.equal(await code(addAdmin(ENV_FP, 'env', 'viewer', 'root', ROOT)), 'DUPLICATE');
  assert.equal((await addAdmin(fp(3), '', 'viewer', 'root', ROOT)).label, 'admin');
});

test('stored admin limit', async () => {
  for (let i = 0; i < MAX_STORED_ADMINS; i++) await addAdmin(fp(i + 10), `a${i}`, 'viewer', 'root', ROOT);
  assert.equal(await code(addAdmin(fp(200), 'over', 'viewer', 'root', ROOT)), 'LIMIT');
});

test('env admins are listed as root and cannot be removed by id', async () => {
  const list = await listAdmins();
  assert.equal(list[0].root, true);
  assert.equal(list[0].id, null);
  assert.equal(await code(removeAdmin('000000000000000000000099', ROOT)), 'NOT_FOUND');
  assert.deepEqual(await getEffectiveFingerprints(), [ENV_FP]);
});

test('stored admins count only when the panel is enabled (no zero-admin state)', async () => {
  await addAdmin(fp(1), 'alice', 'viewer', 'root', ROOT);
  assert.deepEqual(await getEffectiveFingerprints(), [ENV_FP, fp(1)]);
  config.adminPanelEnabled = false;
  config.adminFingerprints = [];
  assert.deepEqual(await getEffectiveFingerprints(), []);
  assert.equal(await code(addAdmin(fp(2), 'x', 'viewer', 'root', ROOT)), 'NOT_FOUND');
});

test('cache: one store read per TTL, updated at once on add/remove', async () => {
  await getEffectiveFingerprints();
  await getEffectiveFingerprints();
  assert.equal(store.lists, 1);
  const e = await addAdmin(fp(1), 'alice', 'viewer', 'root', ROOT);
  assert.ok((await getEffectiveFingerprints()).includes(fp(1)));
  await removeAdmin(e.id!, ROOT);
  assert.ok(!(await getEffectiveFingerprints()).includes(fp(1)));
  await new Promise((r) => setTimeout(r, 70));
  await getEffectiveFingerprints();
  assert.ok(store.lists >= 2);
});

test('revocation made elsewhere is seen after the TTL', async () => {
  await addAdmin(fp(1), 'alice', 'viewer', 'root', ROOT);
  store.docs = [];
  assert.ok((await getEffectiveFingerprints()).includes(fp(1)));
  await new Promise((r) => setTimeout(r, 70));
  assert.ok(!(await getEffectiveFingerprints()).includes(fp(1)));
});

test('fail closed: throwing store drops stored admins, env keeps working', async () => {
  await addAdmin(fp(1), 'alice', 'viewer', 'root', ROOT);
  store.mode = 'throw';
  await new Promise((r) => setTimeout(r, 70));
  assert.deepEqual(await getEffectiveFingerprints(), [ENV_FP]);
  assert.equal(await code(listAdmins()), 'DB');
  assert.equal(await code(addAdmin(fp(2), 'x', 'viewer', 'root', ROOT)), 'DB');
});

test('fail closed: hanging store times out', { timeout: 10_000 }, async () => {
  await addAdmin(fp(1), 'alice', 'viewer', 'root', ROOT);
  store.mode = 'hang';
  await new Promise((r) => setTimeout(r, 70));
  const t0 = Date.now();
  assert.deepEqual(await getEffectiveFingerprints(), [ENV_FP]);
  assert.ok(Date.now() - t0 < 4000);
  assert.equal(await code(removeAdmin('000000000000000000000001', ROOT)), 'DB');
});

test('authenticateEffective accepts stored admin and reports presented fingerprint', async () => {
  await addAdmin(fp(1), 'alice', 'viewer', 'root', ROOT);
  const sock = (f: string) => ({ getPeerCertificate: () => ({ fingerprint256: f }) as never });
  const ok = await authenticateEffective({ socket: sock(fp(1)) });
  assert.equal(ok.ok, true);
  const bad = await authenticateEffective({ socket: sock(fp(9)) });
  assert.equal(bad.ok, false);
  assert.equal(bad.fingerprint, fp(9));
});

test('rejected ring is bounded at 20 and never auto-approves', async () => {
  for (let i = 0; i < 30; i++) recordRejected(fp(i + 1), 1000 + i);
  const list = listRejected();
  assert.equal(list.length, MAX_REJECTED);
  assert.ok(list.every((r) => r.prefix.length === APPROVE_PREFIX_LEN));
  assert.ok(!(await getEffectiveFingerprints()).includes(fp(30)));
  assert.equal(store.docs.length, 0);
  recordRejected(fp(30), 5000);
  assert.equal(listRejected().find((r) => r.prefix === fp(30).slice(0, APPROVE_PREFIX_LEN))!.count, 2);
  recordRejected(null);
  assert.equal(listRejected().length, MAX_REJECTED);
});

test('approve needs a prefix matching exactly one ring entry', async () => {
  recordRejected(fp(1));
  assert.equal(await code(approveRejected('DEADBEEF', 'x', 'viewer', 'root', ROOT)), 'NO_MATCH');
  // a short (8-hex) prefix of a real entry is no longer enough
  assert.equal(await code(approveRejected(fp(1).slice(0, 8), 'x', 'viewer', 'root', ROOT)), 'NO_MATCH');
  assert.equal(await code(approveRejected(fp(1), 'x', 'viewer', 'root', ROOT)), 'NO_MATCH');
  assert.equal(await code(approveRejected('0101', 'x', 'viewer', 'root', ROOT)), 'NO_MATCH');
  const e = await approveRejected(fp(1).slice(0, APPROVE_PREFIX_LEN).toLowerCase(), 'bob', 'viewer', 'root', ROOT);
  assert.equal(e.fingerprint, fp(1));
  assert.equal(listRejected().length, 0);
  assert.ok((await getEffectiveFingerprints()).includes(fp(1)));
  const ambiguous = "AB".repeat(APPROVE_PREFIX_LEN / 2);
  recordRejected(ambiguous + 'C'.repeat(64 - APPROVE_PREFIX_LEN));
  recordRejected(ambiguous + 'D'.repeat(64 - APPROVE_PREFIX_LEN));
  assert.equal(await code(approveRejected(ambiguous, 'x', 'viewer', 'root', ROOT)), 'NO_MATCH');
});

// --- roles -------------------------------------------------------------------
const ADMIN = (n: number) => principal('admin', fp(n));
test('stored admins without role resolve to admin; no database rewrite', async () => {
  store.docs.push({ id: '0'.repeat(23) + '1', label: 'old', fingerprint: fp(1), createdAt: new Date(), createdBy: 'root' });
  const p = await resolvePrincipal(fp(1));
  assert.equal(p?.role, 'admin');
  assert.equal(p?.root, false);
  assert.ok(p!.caps.has('users.manage'));
  assert.ok(!p!.caps.has('code.write'));
  assert.equal(store.docs[0].role, undefined);
  assert.equal((await listAdmins()).find((e) => e.fingerprint === fp(1))!.role, 'admin');
});
test('resolvePrincipal: env fingerprint is root, unknown is null, stored root/unknown roles have no capabilities', async () => {
  store.docs.push({ id: '0'.repeat(23) + '1', label: 'fake', fingerprint: fp(1), createdAt: new Date(), createdBy: 'x', role: 'root' });
  store.docs.push({ id: '0'.repeat(23) + '2', label: 'odd', fingerprint: fp(2), createdAt: new Date(), createdBy: 'x', role: 'superuser' });
  assert.equal((await resolvePrincipal(ENV_FP))?.root, true);
  assert.equal(await resolvePrincipal(fp(9)), null);
  assert.equal(await resolvePrincipal(null), null);
  for (const n of [1, 2]) {
    const p = await resolvePrincipal(fp(n));
    assert.equal(p?.root, false);
    assert.equal(p?.caps.size, 0);
  }
  config.adminPanelEnabled = false;
  assert.equal(await resolvePrincipal(fp(1)), null);
});
test('addAdmin enforces the assignment rules inside the service', async () => {
  assert.equal(await code(addAdmin(fp(1), 'x', 'root', 'root', ROOT)), 'INVALID_ROLE');
  assert.equal(await code(addAdmin(fp(1), 'x', 'boss', 'root', ROOT)), 'INVALID_ROLE');
  assert.equal((await addAdmin(fp(1), 'adm', 'admin', 'root', ROOT)).role, 'admin');
  assert.equal(await code(addAdmin(fp(2), 'x', 'admin', 'adm', ADMIN(1))), 'FORBIDDEN_ROLE');
  assert.equal((await addAdmin(fp(2), 'ed', 'editor', 'adm', ADMIN(1))).role, 'editor');
  for (const role of ['editor', 'operator', 'viewer']) {
    assert.equal(await code(addAdmin(fp(3), 'x', 'viewer', 'ed', principal(role, fp(2)))), 'FORBIDDEN_ROLE', role);
  }
  assert.equal(store.docs.length, 2);
});
test('changeRole: no self change, no escalation, admin-role entries only by root', async () => {
  const adm = await addAdmin(fp(1), 'adm', 'admin', 'root', ROOT);
  const ed = await addAdmin(fp(2), 'ed', 'editor', 'root', ROOT);
  assert.equal(await code(changeRole(adm.id!, 'viewer', principal('admin', fp(1)))), 'SELF');
  assert.equal(await code(changeRole(adm.id!, 'viewer', principal('root', fp(1), true))), 'SELF');
  assert.equal(await code(changeRole(ed.id!, 'admin', ADMIN(1))), 'FORBIDDEN_ROLE');
  assert.equal(await code(changeRole(ed.id!, 'root', ROOT)), 'INVALID_ROLE');
  assert.equal(await code(changeRole(adm.id!, 'viewer', principal('admin', fp(7)))), 'FORBIDDEN_ROLE');
  assert.equal((await changeRole(ed.id!, 'operator', ADMIN(1))).role, 'operator');
  assert.equal((await resolvePrincipal(fp(2)))?.role, 'operator');
  assert.equal((await changeRole(ed.id!, 'admin', ROOT)).role, 'admin');
  assert.equal(await code(changeRole('0'.repeat(24), 'viewer', ROOT)), 'NOT_FOUND');
});
test('removeAdmin: admin cannot remove admins or itself; root can; a viewer cannot remove anyone', async () => {
  const adm = await addAdmin(fp(1), 'adm', 'admin', 'root', ROOT);
  const ed = await addAdmin(fp(2), 'ed', 'editor', 'root', ROOT);
  assert.equal(await code(removeAdmin(adm.id!, ADMIN(1))), 'SELF');
  assert.equal(await code(removeAdmin(adm.id!, ADMIN(5))), 'FORBIDDEN_ROLE');
  assert.equal(await code(removeAdmin(ed.id!, principal('viewer', fp(9)))), 'FORBIDDEN_ROLE');
  await removeAdmin(ed.id!, ADMIN(1));
  await removeAdmin(adm.id!, ROOT);
  assert.equal(store.docs.length, 0);
});
test('approveRejected needs a role and the same rules', async () => {
  recordRejected(fp(1));
  assert.equal(await code(approveRejected(fp(1).slice(0, 16), 'x', 'root', 'root', ROOT)), 'INVALID_ROLE');
  assert.equal(await code(approveRejected(fp(1).slice(0, 16), 'x', 'admin', 'a', ADMIN(5))), 'FORBIDDEN_ROLE');
  assert.equal((await approveRejected(fp(1).slice(0, 16), 'x', 'viewer', 'a', ADMIN(5))).role, 'viewer');
});
