import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { skip, makeCert } from './helpers.ts';
const { buildUpstreamRequest, isValidResponseHeader, proxyToUpstream, activeUpstreams } = await import('../src/runtime/upstream.ts');
const { parseConfigFile } = await import('../src/config/file.ts');
const route = (up: string) => parseConfigFile(`routes:\n  - type: proxy\n    upstream: ${up}\n`).routes[0];
test('the request line uses only the configured host and port', () => {
  assert.equal(buildUpstreamRequest(route('gemini://up.example'), 'a/b.gmi', ''), 'gemini://up.example/a/b.gmi\r\n');
  assert.equal(buildUpstreamRequest(route('gemini://up.example:1966'), '', 'q=1'), 'gemini://up.example:1966/?q=1\r\n');
  assert.equal(buildUpstreamRequest(route('gemini://[::1]:1966'), 'x', ''), 'gemini://[::1]:1966/x\r\n');
});
test('over-long upstream requests are refused', () => {
  const r = route('gemini://up.example');
  assert.ok(buildUpstreamRequest(r, 'a'.repeat(1004), '') !== null);
  assert.equal(buildUpstreamRequest(r, 'a'.repeat(1005), ''), null);
});
test('response header validation', () => {
  const ok = (s: string) => isValidResponseHeader(Buffer.from(s, 'latin1'));
  assert.ok(ok('20 text/gemini\r\n'));
  assert.ok(ok('31 gemini://x/\r\n'));
  assert.ok(ok('60 \r\n'));
  assert.ok(ok('20\r\n'));
  assert.ok(ok('69 x\r\n'));
  assert.ok(ok('20 ' + 'a'.repeat(1024) + '\r\n'));
  assert.ok(!ok('20 ' + 'a'.repeat(1025) + '\r\n'));
  for (const bad of ['70 x\r\n', '00 x\r\n', '2 x\r\n', '200 x\r\n', '20 x\n', '20x\r\n', 'HTTP/1.1 200\r\n', '20 a\u0000b\r\n', '20 a\rb\r\n', '20 a\nb\r\n']) {
    assert.ok(!ok(bad), JSON.stringify(bad));
  }
});

test('idle and total timeouts cut a stalled or trickling upstream', { skip }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-up-'));
  const c = makeCert(dir, 'up');
  const opts = { key: fs.readFileSync(c.key), cert: fs.readFileSync(c.cert) };
  let mode: 'stall' | 'trickle' = 'stall';
  const up = tls.createServer(opts, (s) => {
    s.on('error', () => {});
    s.once('data', () => {
      s.write('20 text/gemini\r\n');
      if (mode === 'trickle') {
        const t = setInterval(() => s.write('x'), 30);
        s.on('close', () => clearInterval(t));
      }
    });
  });
  await new Promise<void>((r) => up.listen(0, '127.0.0.1', r));
  const port = (up.address() as net.AddressInfo).port;
  const r = { ...route(`gemini://127.0.0.1:${port}`), tlsInsecure: true } as ReturnType<typeof route>;
  const run = async (limits: { idleMs?: number; totalMs?: number }) => {
    const srv = net.createServer();
    const accepted = new Promise<net.Socket>((res) => srv.once('connection', res));
    await new Promise<void>((res) => srv.listen(0, '127.0.0.1', res));
    const remote = net.connect((srv.address() as net.AddressInfo).port, '127.0.0.1');
    remote.on('error', () => {});
    let got = '';
    remote.on('data', (d) => (got += d));
    const local = await accepted;
    local.on('error', () => {});
    const t0 = Date.now();
    const status = await proxyToUpstream(local as never, r, { hostname: 'h', pathname: 'p', rawQuery: '', clientAddress: '127.0.0.1' }, limits);
    const elapsed = Date.now() - t0;
    assert.equal(activeUpstreams(), 0);
    local.destroy();
    remote.destroy();
    srv.close();
    return { status, elapsed, got };
  };
  try {
    mode = 'stall';
    const idle = await run({ idleMs: 150 });
    assert.equal(idle.status, 20);
    assert.ok(idle.elapsed >= 100 && idle.elapsed < 1500, `idle elapsed ${idle.elapsed}`);
    assert.ok(idle.got.startsWith('20 text/gemini\r\n'));
    mode = 'trickle';
    const total = await run({ idleMs: 5000, totalMs: 250 });
    assert.equal(total.status, 20);
    assert.ok(total.elapsed >= 200 && total.elapsed < 1500, `total elapsed ${total.elapsed}`);
    // Route-configured timeouts (no explicit limits) are used the same way.
    Object.assign(r, { idleTimeoutMs: 5000, totalTimeoutMs: 250 });
    const viaRoute = await run({});
    assert.equal(viaRoute.status, 20);
    assert.ok(viaRoute.elapsed >= 200 && viaRoute.elapsed < 1500, `route total elapsed ${viaRoute.elapsed}`);
  } finally {
    up.close();
  }
});
