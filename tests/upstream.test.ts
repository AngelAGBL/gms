import { test } from 'node:test';
import assert from 'node:assert/strict';
const { buildUpstreamRequest, isValidResponseHeader } = await import('../src/runtime/upstream.ts');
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
