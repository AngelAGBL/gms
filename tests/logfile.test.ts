import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const { RotatingFile, fileLine } = await import('../src/services/logfile.ts');
const { parseLogFile, DEFAULT_LOG_FILE } = await import('../src/config/server.ts');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-lf-'));
const wait = () => new Promise((r) => setTimeout(r, 50));

test('parseLogFile: standard path by default, off switches', () => {
  assert.equal(parseLogFile(undefined), DEFAULT_LOG_FILE);
  assert.equal(DEFAULT_LOG_FILE, '/var/log/gms/gms.log');
  assert.equal(parseLogFile(''), DEFAULT_LOG_FILE);
  assert.equal(parseLogFile('/tmp/x.log'), '/tmp/x.log');
  for (const v of ['off', 'OFF', 'false', 'none', '0']) assert.equal(parseLogFile(v), null);
});

test('fileLine renders a redacted text line and skips empty input', () => {
  const raw = JSON.stringify({ level: 40, time: '2026-01-02 03:04:05 UTC', msg: 'got titan://h/p?token=abc and \u001b[31mred\u001b[0m' });
  const line = fileLine(raw)!;
  assert.match(line, /^2026-01-02 03:04:05 UTC WARN /);
  assert.ok(!line.includes('token=abc') && !line.includes('\u001b'));
  assert.equal(fileLine('   '), null);
});

test('RotatingFile creates the directory, appends and survives a reopen', async () => {
  const file = path.join(tmp, 'a', 'b', 'gms.log');
  const f = new RotatingFile(file, 1024, 3);
  assert.equal(f.open(), true);
  f.write('one');
  f.close();
  await wait();
  const g = new RotatingFile(file, 1024, 3);
  assert.equal(g.open(), true);
  g.write('two');
  g.close();
  await wait();
  assert.equal(fs.readFileSync(file, 'utf8'), 'one\ntwo\n');
  assert.equal(fs.statSync(file).mode & 0o777, 0o640 & ~process.umask());
});

test('RotatingFile rotates by size and keeps at most maxFiles old files', async () => {
  const file = path.join(tmp, 'rot', 'gms.log');
  const f = new RotatingFile(file, 100, 2);
  assert.equal(f.open(), true);
  for (let i = 0; i < 12; i++) f.write(`line-${String(i).padStart(2, '0')}-${'x'.repeat(30)}`);
  f.close();
  await wait();
  const files = fs.readdirSync(path.dirname(file)).sort();
  assert.deepEqual(files, ['gms.log', 'gms.log.1', 'gms.log.2']);
  const all = files.map((n) => fs.readFileSync(path.join(path.dirname(file), n), 'utf8')).join('');
  assert.ok(all.includes('line-11-'), 'the newest line is kept');
  assert.ok(!all.includes('line-00-'), 'the oldest lines were dropped');
  for (const n of files) assert.ok(fs.statSync(path.join(path.dirname(file), n)).size <= 100 + 50);
});

test('RotatingFile reports an unwritable location once and never throws', () => {
  const blocker = path.join(tmp, 'blocker');
  fs.writeFileSync(blocker, 'x');
  const errors: string[] = [];
  const f = new RotatingFile(path.join(blocker, 'sub', 'gms.log'), 100, 2, (m) => errors.push(m));
  assert.equal(f.open(), false);
  f.write('ignored');
  f.write('ignored');
  assert.equal(errors.length, 1);
  assert.match(errors[0], /^Log file disabled \(/);
});

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
