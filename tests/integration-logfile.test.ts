import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gemini } from '../scripts/titan-client.ts';
import { skip, haveOpenssl, makeCert, startServer, type Server } from './helpers.ts';

describe('integration (persistent log file)', { skip }, () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-lg-'));
  const logFile = path.join(tmpRoot, 'logs', 'gms.log');
  let srv: Server;

  before(async () => {
    if (!haveOpenssl()) throw new Error('openssl is required for integration tests');
    srv = await startServer({ LOG_FILE: logFile }, tmpRoot, 'main', makeCert(tmpRoot, 'server'));
  });
  after(async () => {
    await srv?.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  test('startup and requests are written to the file, redacted, one text line each', async () => {
    assert.equal((await gemini({ host: 'localhost', port: srv.port, url: 'gemini://localhost/?secret=1' } as never)).status, 20);
    await new Promise((r) => setTimeout(r, 300));
    const text = fs.readFileSync(logFile, 'utf8');
    assert.match(text, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ INFO .*Gemini server started/m);
    assert.match(text, /INFO Requested: /);
    assert.ok(!text.includes('secret=1'), 'queries are redacted');
    assert.ok(!text.includes('"level"'), 'plain text, not JSON');
    assert.ok(text.endsWith('\n'));
  });
});
