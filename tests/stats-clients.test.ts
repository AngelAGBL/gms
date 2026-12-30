import { test } from 'node:test';
import assert from 'node:assert/strict';

const { StatsCollector } = await import('../src/services/stats.ts');
const { STATS_MAX_CLIENTS_PER_DAY, STATS_TOP_CLIENTS } = await import('../src/constants.ts');

const rec = (c: InstanceType<typeof StatsCollector>, address: string, n = 1) => {
  for (let i = 0; i < n; i++) c.recordRequest({ status: 20, bytes: 10, address, route: '/' });
};

test('snapshot lists the busiest client addresses, descending, capped', () => {
  const c = new StatsCollector({ now: () => Date.UTC(2026, 0, 10, 12) });
  rec(c, '198.51.100.7', 5);
  rec(c, '203.0.113.9', 2);
  rec(c, '2001:db8::1', 3);
  for (let i = 0; i < 20; i++) rec(c, `192.0.2.${i}`, 1);
  const top = c.getSnapshot('24h').clients;
  assert.equal(top.length, STATS_TOP_CLIENTS);
  assert.deepEqual(top.slice(0, 3), [['198.51.100.7', 5], ['2001:db8::1', 3], ['203.0.113.9', 2]]);
});

test('Titan requests count too; panel requests do not', () => {
  const c = new StatsCollector({ now: () => Date.UTC(2026, 0, 10, 12) });
  c.recordTitan({ status: 30, bytes: 5, address: '198.51.100.7' });
  c.recordRequest({ status: 20, bytes: 1, address: '198.51.100.8', admin: true });
  assert.deepEqual(c.getSnapshot('24h').clients, [['198.51.100.7', 1]]);
});

test('longer periods add the days and tracking is bounded per day', () => {
  let now = Date.UTC(2026, 0, 10, 12);
  const c = new StatsCollector({ now: () => now });
  rec(c, '198.51.100.7', 2);
  now += 24 * 3600_000;
  rec(c, '198.51.100.7', 3);
  assert.equal(c.getSnapshot('24h').clients[0][1], 3);
  assert.equal(c.getSnapshot('7d').clients[0][1], 5);
  for (let i = 0; i < STATS_MAX_CLIENTS_PER_DAY + 50; i++) rec(c, `10.${(i >> 8) & 255}.${i & 255}.1`);
  rec(c, '198.51.100.7');
  assert.equal(c.getSnapshot('24h').clients[0][0], '198.51.100.7', 'already tracked addresses keep counting past the cap');
});
