import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveTlsPaths } from '../src/config/server.ts';

const NEW = { keyPath: '/etc/gms/certs/server.key', certPath: '/etc/gms/certs/server.crt' };
const files = (...f: string[]) => (p: string) => f.includes(p);

describe('resolveTlsPaths', () => {
  test('defaults to /etc/gms/certs', () => {
    assert.deepEqual(resolveTlsPaths({}, files()), { ...NEW, legacy: false });
  });
  test('TLS_KEY and TLS_CERT override each independently', () => {
    assert.deepEqual(resolveTlsPaths({ TLS_KEY: '/k' }, files()), { keyPath: '/k', certPath: NEW.certPath, legacy: false });
    assert.deepEqual(resolveTlsPaths({ TLS_CERT: '/c' }, files()), { keyPath: NEW.keyPath, certPath: '/c', legacy: false });
  });
  test('legacy bridge needs both legacy files, no env and no new-default file', () => {
    assert.deepEqual(resolveTlsPaths({}, files('server.key', 'server.crt')), { keyPath: 'server.key', certPath: 'server.crt', legacy: true });
    assert.equal(resolveTlsPaths({}, files('server.key')).legacy, false);
    assert.equal(resolveTlsPaths({}, files('server.crt')).legacy, false);
    assert.equal(resolveTlsPaths({ TLS_KEY: '/k' }, files('server.key', 'server.crt')).legacy, false);
    assert.equal(resolveTlsPaths({ TLS_CERT: '/c' }, files('server.key', 'server.crt')).legacy, false);
    assert.equal(resolveTlsPaths({}, files('server.key', 'server.crt', NEW.keyPath)).legacy, false);
    assert.equal(resolveTlsPaths({}, files('server.key', 'server.crt', NEW.certPath)).legacy, false);
  });
});
