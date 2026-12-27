import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { MongoClient } from 'mongodb';

const MONGO = process.env.TEST_MONGO_URL;
const skip = MONGO ? false : 'TEST_MONGO_URL not set; skipping session tests';
const DB = `gemfw_sessions_${crypto.randomBytes(4).toString('hex')}`;
if (MONGO) {
  process.env.MONGO_URL = MONGO;
  process.env.MONGO_DB = DB;
}
const { database, ADMIN_SESSIONS_COLLECTION, ADMIN_SESSIONS_TTL_INDEX } = await import('../src/config/database.ts');
const { createSession, validateSession, destroySession, resetSessions, sessionKey } = await import('../src/services/auth.ts');
const { ADMIN_MAX_SESSIONS, ADMIN_SESSION_MAX_MS, ADMIN_SESSION_TTL_MS } = await import('../src/constants.ts');

const fpOf = (n: number | string) => crypto.createHash('sha256').update(String(n)).digest('hex').toUpperCase();

describe('admin sessions in MongoDB', { skip }, () => {
  before(async () => {
    await database.connect();
  });
  after(async () => {
    const c = new MongoClient(MONGO!);
    await c.connect();
    await c.db(DB).dropDatabase();
    await c.close();
    await database.disconnect();
  });

  test('create, validate and ignore other fingerprints', async () => {
    await resetSessions();
    const t = 5_000_000;
    assert.equal(await createSession(fpOf('a'), t), true);
    assert.equal(await validateSession(fpOf('a'), t + 1000), true);
    assert.equal(await validateSession(fpOf('b'), t + 1000), false);
  });

  test('stores only a hash, with a TTL index', async () => {
    await resetSessions();
    await createSession(fpOf('hash'));
    const docs = await database.getAdminSessionsCollection().find({}).toArray();
    assert.equal(docs.length, 1);
    assert.equal(docs[0]._id, sessionKey(fpOf('hash')));
    assert.ok(!JSON.stringify(docs).toLowerCase().includes(fpOf('hash').toLowerCase()));
    const idx = await database.getAdminSessionsCollection().indexes();
    const ttl = idx.find((i) => i.name === ADMIN_SESSIONS_TTL_INDEX);
    assert.equal(ttl?.expireAfterSeconds, 0);
    assert.equal(ADMIN_SESSIONS_COLLECTION, 'admin_sessions');
  });

  test('idle expiry (sliding) and absolute maximum', async () => {
    await resetSessions();
    const t = 5_000_000;
    await createSession(fpOf('idle'), t);
    assert.equal(await validateSession(fpOf('idle'), t + ADMIN_SESSION_TTL_MS - 1), true);
    assert.equal(await validateSession(fpOf('idle'), t + 2 * ADMIN_SESSION_TTL_MS), false);

    await createSession(fpOf('max'), t);
    for (let x = t; x < t + ADMIN_SESSION_MAX_MS; x += ADMIN_SESSION_TTL_MS - 1) {
      assert.equal(await validateSession(fpOf('max'), x), true);
    }
    assert.equal(await validateSession(fpOf('max'), t + ADMIN_SESSION_MAX_MS + 1), false);
  });

  test('logout (destroy) revokes only that fingerprint', async () => {
    await resetSessions();
    await createSession(fpOf('x'));
    await createSession(fpOf('y'));
    await destroySession(fpOf('x'));
    assert.equal(await validateSession(fpOf('x')), false);
    assert.equal(await validateSession(fpOf('y')), true);
  });

  test('session cap; renewing an existing fingerprint is allowed; expired ones free a slot', async () => {
    await resetSessions();
    const t = 5_000_000;
    for (let i = 0; i < ADMIN_MAX_SESSIONS; i++) assert.equal(await createSession(fpOf(i), t), true);
    assert.equal(await createSession(fpOf('new'), t), false);
    assert.equal(await validateSession(fpOf('new'), t), false);
    assert.equal(await createSession(fpOf(0), t), true);
    assert.equal(await createSession(fpOf('new'), t + ADMIN_SESSION_TTL_MS + 1), true);
  });

  test('fails closed (throws) when MongoDB is not connected', async () => {
    await database.disconnect();
    try {
      await assert.rejects(createSession(fpOf('down')));
      await assert.rejects(validateSession(fpOf('down')));
      await assert.rejects(destroySession(fpOf('down')));
    } finally {
      await database.connect();
    }
  });
});
