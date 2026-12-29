import { describe, test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

const TOKEN = 'unit-test-secret-token-1234567890';
process.env.ADMIN_TOKEN = TOKEN;
const logs = await import('../src/services/logs.ts');
const { redactLogText, ingestLine, queryHistory, recent, resetLogsForTests, attachPersistence, flushLogs, subscribe } = logs;

const FP = 'AB'.repeat(32);
const FP_COLON = Array.from({ length: 32 }, () => 'CD').join(':');
const line = (level: number, msg: string) => JSON.stringify({ level, time: '2024-01-01 00:00:00 UTC', msg });

describe('redactLogText', () => {
  test('hides the admin token, token= values and titan URLs', () => {
    const out = redactLogText(`x ${TOKEN} token=abc123 titan://h/p;size=3;token=zzz y`);
    assert.ok(!out.includes(TOKEN) && !out.includes('abc123') && !out.includes('zzz'));
    assert.match(out, /titan:\/\/\[redacted\]/);
  });
  test('hides 64-hex, colon fingerprints and long hex runs', () => {
    const out = redactLogText(`a ${FP} b ${FP_COLON} c ${'f'.repeat(32)} d ${'0a'.repeat(8)}`);
    assert.ok(!/[0-9A-Fa-f]{32}/.test(out) && !out.includes('CD:CD'));
    assert.ok(out.includes('0a0a0a0a0a0a0a0a'));
  });
  test('hides query strings but keeps normal punctuation', () => {
    const out = redactLogText('Requested: gemini://localhost/x?secret=1&b=2, from: 1.2.3.4 ok?');
    assert.ok(!out.includes('secret') && out.includes('?[redacted]'));
    assert.ok(out.endsWith('ok?'));
  });
  test('neutralizes ANSI, control chars, CR/LF and U+2028', () => {
    const out = redactLogText('a\u001b[31mred\u001b[0m\r\nFAKE\u2028line\u001b]0;title\u0007\u0000z\u202eend');
    assert.ok(!/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202e]/.test(out), JSON.stringify(out));
    assert.ok(!out.includes('[31m') && !out.includes('title'));
  });
  test('caps the length', () => {
    assert.equal(redactLogText('x'.repeat(5000)).length, 501);
  });
});

describe('ring, filters and pagination', () => {
  beforeEach(() => resetLogsForTests());

  test('ring keeps the last 2000 entries', () => {
    for (let i = 0; i < 2100; i++) ingestLine(line(30, `m${i}`));
    const all = recent(5000);
    assert.equal(all.length, 2000);
    assert.equal(all[0]!.msg, 'm100');
    assert.equal(all[1999]!.msg, 'm2099');
  });

  test('level, text (case-insensitive, regex escaped) and pagination, newest first', async () => {
    for (let i = 0; i < 120; i++) ingestLine(line(i % 10 === 0 ? 50 : i % 5 === 0 ? 40 : 30, `Item ${i} a.b(c`));
    ingestLine(line(30, 'axb(c plain'));
    const p0 = await queryHistory({ level: 'all', text: '', page: 0, pageSize: 50 });
    assert.equal(p0.entries.length, 50);
    assert.equal(p0.hasMore, true);
    assert.equal(p0.entries[0]!.msg, 'axb(c plain');
    assert.equal(p0.source, 'memory');
    const p2 = await queryHistory({ level: 'all', text: '', page: 2, pageSize: 50 });
    assert.equal(p2.entries.length, 21);
    assert.equal(p2.hasMore, false);
    const warn = await queryHistory({ level: 'warn', text: '', page: 0, pageSize: 50 });
    assert.ok(warn.entries.every((e) => e.level >= 40));
    assert.equal(warn.entries.length, 24);
    const err = await queryHistory({ level: 'error', text: '', page: 0, pageSize: 50 });
    assert.equal(err.entries.length, 12);
    const txt = await queryHistory({ level: 'all', text: 'ITEM 7 ', page: 0, pageSize: 50 });
    assert.ok(txt.entries.length >= 1 && txt.entries.every((e) => /item 7 /i.test(e.msg)));
    const esc = await queryHistory({ level: 'all', text: 'a.b(c', page: 0, pageSize: 200 });
    assert.equal(esc.entries.length, 120, 'literal match, the dot is not a wildcard');
    const none = await queryHistory({ level: 'all', text: '.*', page: 0, pageSize: 50 });
    assert.equal(none.entries.length, 0);
  });

  test('subscribers get new entries until they unsubscribe', () => {
    const got: string[] = [];
    const off = subscribe((e) => got.push(e.msg));
    ingestLine(line(30, 'one'));
    off();
    ingestLine(line(30, 'two'));
    assert.deepEqual(got, ['one']);
  });

  test('non-JSON lines become info entries', () => {
    ingestLine('plain \u001b[31mtext');
    assert.equal(recent(1)[0]!.level, 30);
    assert.ok(!recent(1)[0]!.msg.includes('\u001b'));
  });
});

describe('persistence', () => {
  beforeEach(() => resetLogsForTests());

  test('flushes batches, reads history from the store and falls back to the ring on errors', async () => {
    const stored: unknown[] = [];
    let failFind = false;
    attachPersistence({
      insertMany: async (docs) => void stored.push(...docs),
      find: async () => {
        if (failFind) throw new Error('down');
        return [{ ts: new Date(), time: 't', level: 30, msg: 'from db' }];
      },
    });
    ingestLine(line(30, 'queued'));
    const r = await queryHistory({ level: 'all', text: '', page: 0, pageSize: 50 });
    assert.equal(stored.length, 1, 'history flushes pending entries first');
    assert.equal(r.source, 'mongo');
    assert.equal(r.entries[0]!.msg, 'from db');
    failFind = true;
    const r2 = await queryHistory({ level: 'all', text: '', page: 0, pageSize: 50 });
    assert.equal(r2.source, 'memory');
    assert.equal(r2.entries[0]!.msg, 'queued');
  });

  test('failed writes are retried and the queue is bounded at 1000', async () => {
    let up = false;
    const stored: unknown[] = [];
    attachPersistence({
      insertMany: async (docs) => {
        if (!up) throw new Error('down');
        stored.push(...docs);
      },
      find: async () => [],
    });
    for (let i = 0; i < 1500; i++) ingestLine(line(30, `q${i}`));
    await flushLogs();
    assert.equal(stored.length, 0);
    up = true;
    await flushLogs();
    assert.equal(stored.length, 1000);
  });
});
describe('Mongo adapter: timeout then success does not duplicate rows', () => {
  test('requeued entries are re-sent with the same _id and duplicate-key errors are ignored', async () => {
    resetLogsForTests();
    const rows = new Map<string, unknown>();
    let slow = true;
    const fakeCol = {
      insertMany: async (docs: Array<{ _id: { toHexString(): string } }>) => {
        const dups: Array<{ code: number }> = [];
        for (const d of docs) {
          const id = d._id.toHexString();
          if (rows.has(id)) dups.push({ code: 11000 });
          else rows.set(id, d);
        }
        if (slow) await new Promise((r) => setTimeout(r, 2000)); // outlasts the 1.5 s timeout; rows are stored
        if (dups.length) throw Object.assign(new Error('E11000'), { code: 11000, writeErrors: dups });
      },
    };
    attachPersistence(logs.createMongoPersistence(fakeCol as never));
    ingestLine(line(30, 'one'));
    ingestLine(line(30, 'two'));
    await flushLogs(); // times out -> requeued, but Mongo has both rows
    assert.equal(rows.size, 2);
    slow = false;
    await flushLogs(); // retry hits duplicate keys only -> treated as success
    assert.equal(rows.size, 2, 'no duplicate rows');
    await flushLogs();
    ingestLine(line(30, 'three'));
    await flushLogs();
    assert.equal(rows.size, 3);
  });
  test('only duplicate-key bulk errors are swallowed', () => {
    assert.equal(logs.onlyDuplicateKeyErrors({ writeErrors: [{ code: 11000 }] }), true);
    assert.equal(logs.onlyDuplicateKeyErrors({ writeErrors: [{ code: 11000 }, { code: 2 }] }), false);
    assert.equal(logs.onlyDuplicateKeyErrors(new Error('x')), false);
  });
});
describe('admin request logging', () => {
  test('ids and fingerprint prefixes of /admin/do/* are redacted', async () => {
    const { redactAdminPath } = await import('../src/handlers/request.ts');
    assert.equal(redactAdminPath('admin/do/uapprove/0123456789ABCDEF'), 'admin/do/uapprove/[redacted]');
    assert.equal(redactAdminPath('admin/do/udel/0123456789abcdef01234567'), 'admin/do/udel/[redacted]');
    assert.equal(redactAdminPath('admin/do/cdel/0123456789abcdef01234567'), 'admin/do/cdel/[redacted]');
    assert.equal(redactAdminPath('admin/do/rm/docs/a.gmi'), 'admin/do/rm/docs/a.gmi');
  });
  test('redaction follows a custom admin path', async () => {
    const { redactAdminPath } = await import('../src/handlers/request.ts');
    assert.equal(redactAdminPath('panel/do/udel/abc', 'panel'), 'panel/do/udel/[redacted]');
    assert.equal(redactAdminPath('admin/do/udel/abc', 'panel'), 'admin/do/udel/abc');
    assert.equal(redactAdminPath('a-b/do/cdel/abc', 'a-b'), 'a-b/do/cdel/[redacted]');
  });
});
