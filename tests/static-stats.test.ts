import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-sstats-'));
const pub = path.join(tmp, 'public');
fs.mkdirSync(pub, { recursive: true });
fs.writeFileSync(path.join(pub, 'big.bin'), Buffer.alloc(64 * 1024 * 1024, 7));
process.env.PUBLIC_DIR = pub;
const { serveStaticFile } = await import('../src/handlers/static.ts');
const { getUnsentBytes } = await import('../src/handlers/unsent.ts');
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test('bytes buffered but discarded on disconnect are reported as unsent', async () => {
  let server!: net.Server;
  const accepted = new Promise<net.Socket>((resolve) => {
    server = net.createServer(resolve).listen(0, '127.0.0.1');
  });
  await new Promise((r) => server.once('listening', r));
  const client = net.connect((server.address() as net.AddressInfo).port, '127.0.0.1');
  client.pause(); // never reads: the server buffer fills up
  client.on('error', () => {});
  const sock = await accepted;
  sock.on('error', () => {});
  let written = 0;
  const w = sock.write;
  sock.write = function (this: net.Socket, ...a: unknown[]) {
    const c = a[0];
    if (c instanceof Uint8Array) written += c.length;
    return (w as (...x: unknown[]) => boolean).apply(this, a);
  } as typeof sock.write;
  const serving = serveStaticFile(sock as never, 'big.bin', '', 'localhost');
  await new Promise((r) => setTimeout(r, 500));
  client.destroy(); // disconnect mid-transfer
  await serving;
  const unsent = getUnsentBytes(sock);
  assert.ok(written > 0);
  assert.ok(unsent > 0, 'buffered backlog is not counted as sent');
  assert.ok(unsent <= written);
  // What stays counted as sent is bounded by what could fit in kernel/socket buffers, far below the file size.
  assert.ok(written - unsent < 32 * 1024 * 1024, `counted ${written - unsent}`);
  server.close();
});
