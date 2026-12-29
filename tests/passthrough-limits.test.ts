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
});
