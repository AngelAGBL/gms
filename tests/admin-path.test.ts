import { test } from 'node:test';
import assert from 'node:assert/strict';
const { parseAdminPath, ConfigError } = await import('../src/config/server.ts');
test('ADMIN_PATH defaults to admin when unset', () => {
  assert.equal(parseAdminPath(undefined), 'admin');
});
test('ADMIN_PATH accepts a safe single segment and trims it', () => {
  assert.equal(parseAdminPath('x'), 'x');
  assert.equal(parseAdminPath('Panel_9-z'), 'Panel_9-z');
  assert.equal(parseAdminPath('a'.repeat(64)), 'a'.repeat(64));
  assert.equal(parseAdminPath('  panel \n'), 'panel');
});
test('ADMIN_PATH rejects empty and unsafe values with a clear error', () => {
  const bad = ['', '   ', 'a'.repeat(65), 'a/b', '/a', 'a/', 'a.b', '..', '.well-known', '+x', '%61', 'ñandú', 'a\u0000b', 'a\nb', 'a b', 'a\\b'];
  for (const v of bad) {
    assert.throws(() => parseAdminPath(v), (e: unknown) => e instanceof ConfigError && /ADMIN_PATH/.test(e.message), JSON.stringify(v));
  }
});
