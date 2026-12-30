import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ASSIGNABLE_ROLES, CAPABILITIES, DEFAULT_STORED_ROLE, ROLES, canAssign, canManage, capsOf, isAssignableRole,
  type Capability, type RoleName,
} from '../src/services/roles.ts';
const actor = (role: RoleName) => ({ caps: capsOf(role), root: role === 'root' });
test('role matrix', () => {
  assert.equal(CAPABILITIES.length, 12);
  assert.deepEqual([...capsOf('root')].sort(), [...CAPABILITIES].sort());
  assert.deepEqual([...capsOf('admin')].sort(), CAPABILITIES.filter((c) => c !== 'code.write').sort());
  assert.deepEqual([...capsOf('operator')].sort(), ['backup.create', 'files.read', 'import.apply', 'logs.view', 'maintenance.toggle', 'stats.view']);
  assert.deepEqual([...capsOf('editor')].sort(), ['comments.moderate', 'files.delete', 'files.read', 'files.write', 'titan.upload']);
  assert.deepEqual([...capsOf('viewer')].sort(), ['files.read', 'stats.view']);
});
test('code.write belongs to root only; users.manage to root and admin', () => {
  for (const role of Object.keys(ROLES) as RoleName[]) {
    assert.equal(capsOf(role).has('code.write'), role === 'root', role);
    assert.equal(capsOf(role).has('users.manage'), role === 'root' || role === 'admin', role);
  }
});
test('unknown or missing roles have no capabilities', () => {
  for (const r of [undefined, '', 'none', 'superuser', '__proto__', 'constructor', 'toString']) assert.equal(capsOf(r).size, 0, String(r));
});
test('default stored role is admin and root is not assignable', () => {
  assert.equal(DEFAULT_STORED_ROLE, 'admin');
  assert.equal(isAssignableRole('root'), false);
  assert.equal(isAssignableRole('nope'), false);
  assert.equal(isAssignableRole(undefined), false);
  assert.deepEqual([...ASSIGNABLE_ROLES], ['admin', 'operator', 'editor', 'viewer']);
});
test('root assigns and manages every stored role, never root', () => {
  for (const r of ASSIGNABLE_ROLES) {
    assert.equal(canAssign(actor('root'), r), true, r);
    assert.equal(canManage(actor('root'), r), true, r);
  }
  assert.equal(canAssign(actor('root'), 'root'), false);
  assert.equal(canManage(actor('root'), 'none'), true);
});
test('admin assigns only strictly smaller roles without users.manage or code.write', () => {
  const a = actor('admin');
  for (const r of ['editor', 'operator', 'viewer'] as const) {
    assert.equal(canAssign(a, r), true, r);
    assert.equal(canManage(a, r), true, r);
  }
  for (const r of ['admin', 'root', 'none', 'x']) {
    assert.equal(canAssign(a, r), false, r);
    assert.equal(canManage(a, r), false, r);
  }
});
test('roles without users.manage assign and manage nothing', () => {
  for (const role of ['operator', 'editor', 'viewer'] as const) {
    for (const r of [...ASSIGNABLE_ROLES, 'root']) {
      assert.equal(canAssign(actor(role), r), false, `${role}->${r}`);
      assert.equal(canManage(actor(role), r), false, `${role}->${r}`);
    }
  }
});
test('no non-root assignment ever grants a capability the actor lacks', () => {
  for (const role of Object.keys(ROLES) as RoleName[]) {
    if (role === 'root') continue;
    for (const target of ASSIGNABLE_ROLES) {
      if (!canAssign(actor(role), target)) continue;
      for (const c of capsOf(target) as Set<Capability>) assert.ok(capsOf(role).has(c), `${role}->${target}:${c}`);
    }
  }
});
