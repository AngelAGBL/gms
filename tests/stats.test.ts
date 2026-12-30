import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { StatsCollector, type StatsStore, type Bucket, type PersistedDay } from '../src/services/stats.ts';

const HOUR = 3_600_000;
const T0 = Date.UTC(2025, 0, 15, 10, 30, 0);
function make(opts: { retentionDays?: number } = {}) {
  let now = T0;
  const c = new StatsCollector({ now: () => now, retentionDays: opts.retentionDays ?? 30 });
  return { c, advance: (ms: number) => (now += ms), set: (ms: number) => (now = ms) };
}
const req = (address = '203.0.113.7', route = '/a.gmi', status = 20, bytes = 100) => ({ status, bytes, address, route });

describe('stats collector', () => {
  test('buckets requests by hour and counts statuses, errors and bytes', () => {
    const { c, advance } = make();
    c.recordRequest(req());
    c.recordRequest(req('203.0.113.8', '/b.gmi', 51, 20));
    advance(HOUR);
    c.recordRequest(req());
    const s = c.getSnapshot('24h');
    assert.equal(s.series.length, 24);
    assert.equal(s.series[23]!.requests, 1);
    assert.equal(s.series[22]!.requests, 2);
    assert.equal(s.totals.requests, 3);
    assert.equal(s.totals.errors, 1);
    assert.equal(s.totals.bytes, 220);
    assert.deepEqual(s.status, [['20', 2], ['51', 1]]);
  });
  test('admin requests use their own counter and stay out of the public charts', () => {
    const { c } = make();
    c.recordRequest({ status: 20, bytes: 500, address: '1.1.1.1', admin: true });
    c.recordAdmin();
    const s = c.getSnapshot('24h');
    assert.equal(s.totals.admin, 2);
    assert.equal(s.totals.requests, 0);
    assert.equal(s.totals.bytes, 0);
    assert.equal(s.totals.unique, 0);
  });
  test('size histogram and Titan uploads', () => {
    const { c } = make();
    c.recordRequest(req('1.1.1.1', '/s', 20, 500));
    c.recordRequest(req('1.1.1.1', '/m', 20, 50_000));
    c.recordRequest(req('1.1.1.1', '/h', 20, 20 * 1024 * 1024));
    c.recordTitan({ status: 30, bytes: 1234, address: '1.1.1.2' });
    c.recordTitan({ status: 61, address: '1.1.1.2' });
    c.recordTitan({ status: 30, bytes: 99, address: '1.1.1.2', admin: true });
    const s = c.getSnapshot('24h');
    assert.deepEqual(s.sizes.map(([, n]) => n), [1, 0, 1, 0, 0, 1]);
    assert.equal(s.totals.titan, 1);
    assert.equal(s.totals.titanBytes, 1234);
    assert.equal(s.totals.admin, 1);
  });
  test('routes: only 20 replies, 51 aggregated, cap with (other)', () => {
    const { c } = make();
    for (let i = 0; i < 305; i++) c.recordRequest(req('1.1.1.1', `/r${i}`));
    c.recordRequest(req('1.1.1.1', '/r0'));
    c.recordRequest(req('1.1.1.1', '/missing-1', 51));
    c.recordRequest(req('1.1.1.1', '/missing-2', 51));
    c.recordRequest(req('1.1.1.1', '/err', 40));
    const s = c.getSnapshot('24h');
    assert.deepEqual(s.routes[0], ['/r0', 2]);
    assert.deepEqual(s.routes.find(([r]) => r === '(not found)'), ['(not found)', 2]);
    assert.deepEqual(s.routes.find(([r]) => r === '(other)'), ['(other)', 5]);
    assert.ok(!s.routes.some(([r]) => r === '/missing-1' || r === '/err'));
    assert.ok(s.routes.length <= 12);
  });
  test('unique clients: per day, capped; raw addresses only in the in-memory top list', () => {
    const { c } = make();
    c.recordRequest(req('203.0.113.7'));
    c.recordRequest(req('203.0.113.7'));
    c.recordRequest(req('2001:db8::1'));
    let s = c.getSnapshot('24h');
    assert.equal(s.totals.unique, 2);
    assert.equal(s.totals.uniqueAtLeast, false);
    // Real addresses appear only in `clients` (memory), nowhere else in the snapshot.
    const { clients, ...rest } = s;
    assert.deepEqual(clients, [['203.0.113.7', 2], ['2001:db8::1', 1]]);
    const json = JSON.stringify(rest);
    assert.ok(!json.includes('203.0.113.7') && !json.includes('2001:db8'));
    for (let i = 0; i < 5100; i++) c.recordRequest(req(`10.0.${i >> 8}.${i & 255}`));
    s = c.getSnapshot('24h');
    assert.ok(s.totals.unique >= 5000);
    assert.equal(s.totals.uniqueAtLeast, true);
    assert.ok(!JSON.stringify({ ...s, clients: [] }).includes('10.0.'));
  });
  test('7d and 30d series are daily and sum hourly buckets', () => {
    const { c, advance } = make();
    c.recordRequest(req());
    advance(24 * HOUR);
    c.recordRequest(req());
    c.recordRequest(req());
    const w = c.getSnapshot('7d');
    assert.equal(w.series.length, 7);
    assert.equal(w.series[6]!.requests, 2);
    assert.equal(w.series[5]!.requests, 1);
    assert.equal(w.totals.requests, 3);
    assert.equal(c.getSnapshot('30d').series.length, 30);
    assert.equal(c.getSnapshot('24h').totals.requests, 2);
  });
  test('retention pruning drops old hours and days', () => {
    const { c, advance } = make({ retentionDays: 2 });
    c.recordRequest(req());
    advance(3 * 24 * HOUR);
    c.recordRequest(req());
    const s = c.getSnapshot('30d');
    assert.equal(s.totals.requests, 1);
  });
  test('process samples compute CPU percent and are bounded', () => {
    let cpu = 0;
    let now = T0;
    const c = new StatsCollector({ now: () => now, readProcess: () => ({ rss: 1000, heap: 500, cpuMicros: cpu }) });
    c.sample();
    now += 60_000;
    cpu += 6_000_000; // 6 s of CPU in 60 s
    c.sample();
    const s = c.getSnapshot('24h');
    assert.equal(s.process.now?.rss, 1000);
    assert.ok(Math.abs(s.process.now!.cpu - 10) < 0.001);
    for (let i = 0; i < 2000; i++) { now += 60_000; c.sample(); }
    assert.ok(c.getSnapshot('24h').process.rss.length <= 48);
  });
  test('works without a store: flush resolves and nothing is persistent', async () => {
    const { c } = make();
    c.recordRequest(req());
    await c.flush();
    assert.equal(c.getSnapshot('24h').persistent, false);
  });
});

function memoryStore() {
  const saved: Array<{ hour: number; bucket: Bucket }> = [];
  const days: PersistedDay[] = [];
  let fail = false;
  const store: StatsStore = {
    loadHours: async () => saved.map((x) => structuredClone(x)),
    loadDays: async () => days.map((x) => structuredClone(x)),
    saveHours: async (d) => { if (fail) throw new Error('down'); saved.push(...structuredClone(d)); },
    saveDays: async (d) => { if (fail) throw new Error('down'); days.splice(0, days.length, ...structuredClone(d)); },
  };
  return { store, saved, days, setFail: (v: boolean) => (fail = v) };
}

describe('stats persistence', () => {
  test('flush stores deltas, a new collector loads them without double counting', async () => {
    const m = memoryStore();
    const a = make();
    await a.c.attachStore(m.store);
    a.c.recordRequest(req('1.1.1.1', '/x'));
    a.c.recordRequest(req('1.1.1.2', '/x'));
    await a.c.flush();
    assert.equal(m.saved.length, 1);
    assert.equal(m.saved[0]!.bucket.requests, 2);
    await a.c.flush();
    assert.equal(m.saved.length, 1, 'no new deltas, nothing written');
    const b = make();
    await b.c.attachStore(m.store);
    b.c.recordRequest(req('1.1.1.3', '/x'));
    const s = b.c.getSnapshot('24h');
    assert.equal(s.totals.requests, 3);
    assert.deepEqual(s.routes[0], ['/x', 3]);
    assert.ok(s.totals.unique >= 2);
    assert.equal(s.persistent, true);
  });
  test('a failing store never throws and the deltas are retried', async () => {
    const m = memoryStore();
    const { c } = make();
    await c.attachStore(m.store);
    m.setFail(true);
    c.recordRequest(req());
    await assert.doesNotReject(c.flush());
    assert.equal(c.getSnapshot('24h').persistent, false);
    assert.equal(m.saved.length, 0);
    m.setFail(false);
    c.recordRequest(req());
    await c.flush();
    assert.equal(m.saved.reduce((n, x) => n + x.bucket.requests, 0), 2);
    assert.equal(c.getSnapshot('24h').totals.requests, 2);
  });
  test('a store that fails on load leaves the collector working', async () => {
    const { c } = make();
    await assert.doesNotReject(c.attachStore({
      loadHours: async () => { throw new Error('x'); },
      loadDays: async () => [],
      saveHours: async () => {},
      saveDays: async () => {},
    }));
    c.recordRequest(req());
    assert.equal(c.getSnapshot('24h').totals.requests, 1);
  });
});
