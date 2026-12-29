import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildMongoUrl } from '../src/utils/mongo-url.ts';

test('buildMongoUrl: default host without auth', () => {
  assert.equal(buildMongoUrl({}), 'mongodb://mongo:27017');
});
test('buildMongoUrl: MONGO_URL wins over the parts', () => {
  assert.equal(buildMongoUrl({ MONGO_URL: 'mongodb://x:1', MONGO_USER: 'u', MONGO_HOST: 'h' }), 'mongodb://x:1');
});
test('buildMongoUrl: user and password are encoded', () => {
  assert.equal(
    buildMongoUrl({ MONGO_HOST: 'db:27018', MONGO_USER: 'a@b', MONGO_PASS: 'p:/w' }),
    'mongodb://a%40b:p%3A%2Fw@db:27018/?authSource=admin',
  );
});
test('buildMongoUrl: password without user is ignored', () => {
  assert.equal(buildMongoUrl({ MONGO_PASS: 'x' }), 'mongodb://mongo:27017');
});

import { mongoEnabled } from '../src/utils/mongo-url.ts';

test('mongoEnabled: off by default, on with MONGO_HOST/MONGO_URL or MONGO_ENABLED=true', () => {
  assert.equal(mongoEnabled({}), false);
  assert.equal(mongoEnabled({ MONGO_HOST: 'db:27017' }), true);
  assert.equal(mongoEnabled({ MONGO_URL: 'mongodb://x' }), true);
  assert.equal(mongoEnabled({ MONGO_ENABLED: 'true' }), true);
  assert.equal(mongoEnabled({ MONGO_ENABLED: 'TRUE' }), true);
  assert.equal(mongoEnabled({ MONGO_ENABLED: 'false', MONGO_HOST: 'db' }), false);
  assert.equal(mongoEnabled({ MONGO_USER: 'u' }), false);
});

test('mongoEnabled: config file value sits between MONGO_ENABLED and the implicit rule', () => {
  assert.equal(mongoEnabled({}, true), true);
  assert.equal(mongoEnabled({ MONGO_HOST: 'db' }, false), false);
  assert.equal(mongoEnabled({ MONGO_ENABLED: 'false' }, true), false);
  assert.equal(mongoEnabled({ MONGO_ENABLED: 'true' }, false), true);
});
