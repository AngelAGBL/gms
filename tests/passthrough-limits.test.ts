import { describe, test, mock } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { MAX_PASSTHROUGH_CONCURRENT } from '../src/constants.ts';
import { acquirePassthroughSlot, releasePassthroughSlot, activePassthroughs, relayPassthrough } from '../src/protocol/passthrough.ts';
import type { SiteRoute } from '../src/runtime/site-routes.ts';

describe('pass-through limits', () => {
  test('cap rejects the connection over the limit and slots are released', () => {
    assert.equal(activePassthroughs(), 0);
    for (let i = 0; i < MAX_PASSTHROUGH_CONCURRENT; i++) assert.equal(acquirePassthroughSlot(), true);
    assert.equal(activePassthroughs(), MAX_PASSTHROUGH_CONCURRENT);
    assert.equal(acquirePassthroughSlot(), false);
    assert.equal(activePassthroughs(), MAX_PASSTHROUGH_CONCURRENT);
    for (let i = 0; i < MAX_PASSTHROUGH_CONCURRENT; i++) releasePassthroughSlot();
    assert.equal(activePassthroughs(), 0);
    releasePassthroughSlot();
    assert.equal(activePassthroughs(), 0);
    assert.equal(acquirePassthroughSlot(), true);
    releasePassthroughSlot();
  });

  test('connect timeout closes both sockets and releases the slot', async () => {
    const fakeUpstream = new net.Socket();
    const m = mock.method(net, 'connect', () => fakeUpstream);
    try {
      const client = new net.Socket();
      assert.equal(acquirePassthroughSlot(), true);
      const route = { upstream: { host: '127.0.0.1', port: 1 }, timeoutMs: 50, sendProxyProtocol: 'none', maxRequestBytes: 1024, maxResponseBytes: 1024 } as unknown as SiteRoute;
      relayPassthrough(client, route, { hello: Buffer.alloc(0), clientAddress: '127.0.0.1', clientPort: 1 });
      assert.equal(activePassthroughs(), 1);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(activePassthroughs(), 0);
      assert.equal(client.destroyed, true);
      assert.equal(fakeUpstream.destroyed, true);
    } finally {
      m.mock.restore();
    }
  });

  describe('relay against real sockets', () => {
    const route = { upstream: { host: '127.0.0.1', port: 0 }, timeoutMs: 2000, sendProxyProtocol: 'none', maxRequestBytes: 1 << 26, maxResponseBytes: 1 << 26 } as unknown as SiteRoute;
    const info = { hello: Buffer.from('hello'), clientAddress: '127.0.0.1', clientPort: 1 };
    const listen = (srv: net.Server) => new Promise<number>((r) => srv.listen(0, '127.0.0.1', () => r((srv.address() as net.AddressInfo).port)));
    // A client socket connected to a throwaway server that hands the relay its server-side end.
    async function pair() {
      const srv = net.createServer();
      const accepted = new Promise<net.Socket>((r) => srv.once('connection', r));
      const port = await listen(srv);
      const remote = net.connect(port, '127.0.0.1');
      const local = await accepted;
      remote.on('error', () => {});
      local.on('error', () => {});
      return { local, remote, close: () => { remote.destroy(); local.destroy(); srv.close(); } };
    }
    const waitFor = async (cond: () => boolean, ms = 3000) => {
      const end = Date.now() + ms;
      while (!cond() && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
      assert.ok(cond(), 'condition not met in time');
    };

    test('the idle timeout cuts a silent upstream and releases the slot', async () => {
      const up = net.createServer((s) => s.on('error', () => {}));
      const upPort = await listen(up);
      const { local, remote, close } = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        const t0 = Date.now();
        relayPassthrough(local, { ...route, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info, { idleMs: 150 });
        await waitFor(() => activePassthroughs() === 0);
        const elapsed = Date.now() - t0;
        assert.ok(elapsed >= 100 && elapsed < 1500, `elapsed ${elapsed}`);
        assert.equal(local.destroyed, true);
        await waitFor(() => remote.destroyed);
      } finally {
        close();
        up.close();
      }
    });

    test('the total timeout cuts a connection that keeps trickling bytes', async () => {
      const up = net.createServer((s) => {
        s.on('error', () => {});
        const t = setInterval(() => s.write('x'), 30);
        s.on('close', () => clearInterval(t));
      });
      const upPort = await listen(up);
      const { local, remote, close } = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        const t0 = Date.now();
        relayPassthrough(local, { ...route, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info, { idleMs: 5000, totalMs: 250 });
        remote.resume();
        await waitFor(() => activePassthroughs() === 0);
        const elapsed = Date.now() - t0;
        assert.ok(elapsed >= 200 && elapsed < 1500, `elapsed ${elapsed}`);
        assert.equal(local.destroyed, true);
        await waitFor(() => remote.destroyed);
      } finally {
        close();
        up.close();
      }
    });

    test('a large response is delivered in full when the upstream closes while a slow client still reads', async () => {
      const size = 8 * 1024 * 1024;
      const up = net.createServer((s) => {
        s.on('error', () => {});
        s.once('data', () => s.end(Buffer.alloc(size, 7)));
      });
      const upPort = await listen(up);
      const { local, remote, close } = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        relayPassthrough(local, { ...route, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info);
        remote.pause();
        let got = 0;
        remote.on('data', (c) => (got += c.length));
        const ended = new Promise<void>((r) => remote.once('close', () => r()));
        await new Promise((r) => setTimeout(r, 300));
        remote.resume();
        await ended;
        assert.equal(got, size);
        await waitFor(() => activePassthroughs() === 0);
      } finally {
        close();
        up.close();
      }
    });
    // Upstream that trickles one byte every 30 ms; the route's timeouts (no `limits` argument) decide.
    async function trickle(timeouts: { idleTimeoutMs: number; totalTimeoutMs: number }, holdMs: number) {
      const up = net.createServer((s) => {
        s.on('error', () => {});
        const t = setInterval(() => s.write('x'), 30);
        s.on('close', () => clearInterval(t));
      });
      const upPort = await listen(up);
      const { local, remote, close } = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        const t0 = Date.now();
        relayPassthrough(local, { ...route, ...timeouts, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info);
        remote.resume();
        while (activePassthroughs() !== 0 && Date.now() - t0 < holdMs) await new Promise((r) => setTimeout(r, 10));
        return { cut: activePassthroughs() === 0, elapsed: Date.now() - t0 };
      } finally {
        close();
        up.close();
        await waitFor(() => activePassthroughs() === 0);
      }
    }
    test('route.totalTimeoutMs: a small value cuts a slow transfer, a large one does not', async () => {
      const small = await trickle({ idleTimeoutMs: 1000, totalTimeoutMs: 250 }, 1500);
      assert.equal(small.cut, true);
      assert.ok(small.elapsed >= 200 && small.elapsed < 1500, `elapsed ${small.elapsed}`);
      const large = await trickle({ idleTimeoutMs: 1000, totalTimeoutMs: 60_000 }, 700);
      assert.equal(large.cut, false);
    });
    test('route.idleTimeoutMs cuts a silent upstream; the limits argument overrides the route', async () => {
      const up = net.createServer((s) => s.on('error', () => {}));
      const upPort = await listen(up);
      const a = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        const t0 = Date.now();
        relayPassthrough(a.local, { ...route, idleTimeoutMs: 150, totalTimeoutMs: 60_000, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info);
        await waitFor(() => activePassthroughs() === 0);
        const elapsed = Date.now() - t0;
        assert.ok(elapsed >= 100 && elapsed < 1500, `elapsed ${elapsed}`);
      } finally {
        a.close();
      }
      const b = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        const t0 = Date.now();
        relayPassthrough(b.local, { ...route, idleTimeoutMs: 60_000, totalTimeoutMs: 60_000, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info, { idleMs: 150 });
        await waitFor(() => activePassthroughs() === 0);
        assert.ok(Date.now() - t0 < 1500);
      } finally {
        b.close();
        up.close();
      }
    });
    test('size limits still apply with custom timeouts', async () => {
      const up = net.createServer((s) => {
        s.on('error', () => {});
        s.once('data', () => s.write(Buffer.alloc(4096, 1)));
      });
      const upPort = await listen(up);
      const { local, remote, close } = await pair();
      try {
        assert.equal(acquirePassthroughSlot(), true);
        let got = 0;
        remote.on('data', (c) => (got += c.length));
        relayPassthrough(local, { ...route, maxResponseBytes: 1024, idleTimeoutMs: 60_000, totalTimeoutMs: 60_000, upstream: { host: '127.0.0.1', port: upPort } } as SiteRoute, info);
        await waitFor(() => activePassthroughs() === 0);
        assert.ok(got <= 1024);
        assert.equal(local.destroyed, true);
      } finally {
        close();
        up.close();
      }
    });
  });
});
