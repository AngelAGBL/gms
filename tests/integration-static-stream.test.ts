import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { connect } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, makeClient, startServer, type Server } from './helpers.ts';

const MiB = 1024 * 1024;
const BIG = 64 * MiB;
const rssMiB = (pid: number) => {
  const m = /VmRSS:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${pid}/status`, 'utf-8'));
  return Number(m![1]) / 1024;
};
const fdCount = (pid: number) => fs.readdirSync(`/proc/${pid}/fd`).length;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(cond: () => boolean, ms = 8000): Promise<boolean> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (cond()) return true;
    await sleep(50);
  }
  return cond();
}

for (const mode of ['normal', 'proxy'] as const) {
  describe(`static streaming (${mode})`, { skip }, () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `gms-stream-${mode}-`));
    let srv: Server;
    let tight: Server;
    const { G, conn } = makeClient(mode, () => srv);
    const w = (s: Server, rel: string, data: string | Buffer) => {
      const f = path.join(s.pub, rel);
      fs.mkdirSync(path.dirname(f), { recursive: true });
      fs.writeFileSync(f, data);
      return f;
    };
    let bigHash = '';

    /** Downloads a path hashing the body on the fly (nothing is buffered). */
    async function download(p: string, s: Server = srv) {
      const sock = await connect(conn(s));
      return new Promise<{ header: string; bytes: number; sha: string }>((resolve) => {
        const hash = crypto.createHash('sha256');
        let head = Buffer.alloc(0);
        let headerDone = false;
        let header = '';
        let bytes = 0;
        sock.on('data', (c: Buffer) => {
          if (!headerDone) {
            head = Buffer.concat([head, c]);
            const i = head.indexOf('\r\n');
            if (i === -1) return;
            headerDone = true;
            header = head.subarray(0, i).toString();
            c = head.subarray(i + 2);
          }
          bytes += c.length;
          hash.update(c);
        });
        const end = () => resolve({ header, bytes, sha: hash.digest('hex') });
        sock.once('close', end);
        sock.write(`gemini://localhost${p}\r\n`);
      });
    }

    before(async () => {
      if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
      const cert = makeCert(tmpRoot, 'server');
      const common: Record<string, string> = mode === 'proxy' ? { PROXY: 'true' } : {};
      srv = await startServer({ ...common }, tmpRoot, 'main', cert);
      tight = await startServer(
        { ...common, STATIC_IDLE_TIMEOUT_MS: '1500', STATIC_TEMPLATE_MAX_BYTES: '2048' },
        tmpRoot,
        'tight',
        cert
      );
      const hash = crypto.createHash('sha256');
      for (const s of [srv, tight]) {
        const fd = fs.openSync(path.join(s.pub, 'big.bin'), 'w');
        const block = crypto.randomBytes(MiB);
        for (let i = 0; i < 64; i++) {
          fs.writeSync(fd, block);
          if (s === srv) hash.update(block);
        }
        fs.closeSync(fd);
      }
      bigHash = hash.digest('hex');
    });
    after(async () => {
      await srv?.stop();
      await tight?.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    });

    test('64 MiB file arrives with the same hash and a plain header', async () => {
      const r = await download('/big.bin');
      assert.equal(r.header, '20 application/octet-stream');
      assert.equal(r.bytes, BIG);
      assert.equal(r.sha, bigHash);
    });

    test('files around the 256 KiB read-chunk boundaries arrive byte for byte', async () => {
      const K = 1024;
      for (const size of [256 * K - 1, 256 * K, 256 * K + 1, 512 * K, 700 * K + 3]) {
        const data = crypto.randomBytes(size);
        w(srv, `edge-${size}.bin`, data);
        const r = await download(`/edge-${size}.bin`);
        assert.equal(r.header, '20 application/octet-stream');
        assert.equal(r.bytes, size);
        assert.equal(r.sha, crypto.createHash('sha256').update(data).digest('hex'));
      }
    });
    test('concurrent downloads keep server memory far below the total size', async () => {
      await G('/index.gmi');
      const pid = srv.proc.pid!;
      const base = rssMiB(pid);
      let peak = base;
      const iv = setInterval(() => (peak = Math.max(peak, rssMiB(pid))), 25);
      const results = await Promise.all([1, 2, 3, 4].map(() => download('/big.bin')));
      clearInterval(iv);
      for (const r of results) assert.equal(r.sha, bigHash);
      const growth = peak - base;
      console.log(`[memory ${mode}] 4 x 64 MiB: base ${base.toFixed(0)} MiB, peak ${peak.toFixed(0)} MiB, growth ${growth.toFixed(0)} MiB`);
      assert.ok(growth < 100, `RSS grew ${growth} MiB for 256 MiB of downloads`);
    });

    test('client disconnect mid-transfer releases the stream and descriptor', async () => {
      await G('/index.gmi');
      const pid = srv.proc.pid!;
      const before = fdCount(pid);
      for (let i = 0; i < 5; i++) {
        const sock = await connect(conn(srv));
        let got = 0;
        await new Promise<void>((resolve) => {
          sock.on('data', (c: Buffer) => {
            got += c.length;
            if (got > MiB) {
              sock.destroy();
              resolve();
            }
          });
          sock.write('gemini://localhost/big.bin\r\n');
        });
      }
      assert.ok(await until(() => fdCount(pid) <= before), `fds ${fdCount(pid)} > ${before}`);
      assert.equal((await G('/index.gmi')).status, 20);
    });

    test('a client that does not read is cut by the idle timeout without growing memory', async () => {
      await G('/index.gmi', {}, tight);
      const pid = tight.proc.pid!;
      const baseFds = fdCount(pid);
      const baseRss = rssMiB(pid);
      const socks = [];
      for (let i = 0; i < 4; i++) {
        const sock = await connect(conn(tight));
        sock.pause();
        sock.write('gemini://localhost/big.bin\r\n');
        socks.push(sock);
      }
      await sleep(700);
      assert.ok(fdCount(pid) > baseFds, 'file descriptors are open while the transfer is stalled');
      assert.ok(rssMiB(pid) - baseRss < 60, `RSS grew ${rssMiB(pid) - baseRss} MiB with 4 stalled clients`);
      assert.ok(await until(() => fdCount(pid) <= baseFds, 8000), `fds ${fdCount(pid)} > ${baseFds}`);
      assert.ok(rssMiB(pid) - baseRss < 60);
      for (const s of socks) s.destroy();
    });

    test('a file truncated during the transfer ends the connection and frees the descriptor', async () => {
      const f = w(srv, 'shrink.bin', crypto.randomBytes(BIG));
      await G('/index.gmi');
      const pid = srv.proc.pid!;
      const before = fdCount(pid);
      const sock = await connect(conn(srv));
      let got = 0;
      let closed = false;
      sock.once('close', () => (closed = true));
      sock.pause();
      sock.write('gemini://localhost/shrink.bin\r\n');
      await sleep(500);
      fs.truncateSync(f, MiB);
      sock.on('data', (c: Buffer) => (got += c.length));
      sock.resume();
      assert.ok(await until(() => closed), 'connection closes');
      assert.ok(got < BIG, `received ${got} of ${BIG}`);
      assert.ok(await until(() => fdCount(pid) <= before));
    });

    test('MIME and charset match the previous behavior for small files', async () => {
      w(srv, 'a.txt', 'plain ascii\n');
      w(srv, 'u.txt', 'canción ñ\n');
      w(srv, 'l.txt', Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x0a]));
      w(srv, 'bom.txt', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('x')]));
      w(srv, 'e.txt', '');
      w(srv, 'p.json', '{"a":1}');
      w(srv, 'p.png', Buffer.from([0x89, 0x50]));
      const hdr = async (p: string) => (await G(p)).header;
      assert.equal(await hdr('/a.txt'), '20 text/plain; charset=us-ascii');
      assert.equal(await hdr('/u.txt'), '20 text/plain; charset=utf-8');
      assert.equal(await hdr('/l.txt'), '20 text/plain; charset=iso-8859-1');
      assert.equal(await hdr('/bom.txt'), '20 text/plain; charset=utf-8');
      assert.equal(await hdr('/e.txt'), '20 text/plain; charset=us-ascii');
      assert.equal((await hdr('/p.json')).startsWith('20 application/json; charset=us-ascii'), true);
      assert.equal(await hdr('/p.png'), '20 image/png');
      const empty = await G('/e.txt');
      assert.equal(empty.body.length, 0);
    });

    test('a large UTF-8 text file is detected as UTF-8 even if the sample cuts a character', async () => {
      w(srv, 'big.txt', Buffer.from('a' + 'ñ'.repeat(40000)));
      const r = await G('/big.txt');
      assert.equal(r.header, '20 text/plain; charset=utf-8');
      assert.equal(r.body.length, 1 + 80000);
    });

    test('small templates render as before; templates over the cap stream unrendered', async () => {
      const year = String(new Date().getFullYear());
      w(tight, 'small.gmi', 'y={{year}}');
      w(tight, 'huge.gmi', '{{year}}\n' + 'x'.repeat(5000));
      w(tight, 'huge.hbs', '{{year}}\n' + 'x'.repeat(5000));
      const s = await G('/small.gmi', {}, tight);
      assert.equal(s.header, '20 text/gemini; charset=us-ascii; lang=en');
      assert.equal(s.body.toString(), `y=${year}`);
      const h = await G('/huge.gmi', {}, tight);
      assert.equal(h.header, '20 text/gemini; charset=us-ascii; lang=en');
      assert.equal(h.body.toString(), '{{year}}\n' + 'x'.repeat(5000));
      assert.match(tight.output(), /served as plain text without rendering/);
      const hh = await G('/huge.hbs', {}, tight);
      assert.equal(hh.body.subarray(0, 9).toString(), '{{year}}\n');
    });

    test('missing, reserved, directory and escaping paths still answer 51', async () => {
      w(srv, '+route.js', 'export default () => "x"');
      fs.mkdirSync(path.join(srv.pub, 'adir'), { recursive: true });
      for (const p of ['/nope.bin', '/+route.js', '/.styles.ts', '/adir', '/%2e%2e/x']) {
        assert.equal((await G(p)).status, 51, p);
      }
    });

    test('symlinks (file, outside file, symlinked directory) answer 51', async () => {
      w(srv, 'real.txt', 'hello');
      fs.mkdirSync(path.join(srv.pub, 'realdir'), { recursive: true });
      w(srv, 'realdir/in.txt', 'inside');
      const outside = path.join(srv.pub, '..', 'outside-secret.txt');
      fs.writeFileSync(outside, 'secret');
      fs.symlinkSync(path.join(srv.pub, 'real.txt'), path.join(srv.pub, 'link.txt'));
      fs.symlinkSync(outside, path.join(srv.pub, 'out.txt'));
      fs.symlinkSync(path.join(srv.pub, 'realdir'), path.join(srv.pub, 'dirlink'));
      assert.equal((await G('/real.txt')).status, 20);
      for (const p of ['/link.txt', '/out.txt', '/dirlink/in.txt']) {
        assert.equal((await G(p)).status, 51, p);
      }
    });
  });
}
