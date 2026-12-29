import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-tpl-'));
const pub = path.join(tmp, 'public');
const outside = path.join(tmp, 'outside');
fs.mkdirSync(path.join(pub, 'posts', 'sub'), { recursive: true });
fs.mkdirSync(outside);
fs.writeFileSync(path.join(outside, 'secret.gmi'), 's');
const w = (rel: string, data = 'x') => fs.writeFileSync(path.join(pub, rel), data);
w('posts/a.gmi');
w('posts/b.gmi');
w('posts/index.gmi');
w('posts/+x.gmi');
w('posts/.styles.ts');
w('posts/.tmp-titan-1');
w('posts/note.txt');
fs.symlinkSync(path.join(outside, 'secret.gmi'), path.join(pub, 'posts', 'evil.gmi'));
fs.symlinkSync(outside, path.join(pub, 'linkdir'));
const old = new Date('2020-01-01T00:00:00Z');
const recent = new Date('2024-06-01T00:00:00Z');
fs.utimesSync(path.join(pub, 'posts', 'a.gmi'), old, old);
fs.utimesSync(path.join(pub, 'posts', 'b.gmi'), recent, recent);

process.env.PUBLIC_DIR = pub;
const { renderTemplate, createIo } = await import('../src/templates/render.ts');
const { registerHandlebarsHelpers } = await import('../src/templates/handlebars.ts');
registerHandlebarsHelpers();

after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const render = (src: string) => renderTemplate(`k:${Math.random()}`, src, {});

test('sortLinks sorts newest first by mtime, missing file is epoch', async () => {
  const out = await render('{{{sortLinks "/posts/a.gmi,A" "/posts/b.gmi,B" "/nope.gmi,N"}}}');
  const lines = out.split('\n');
  assert.equal(lines.length, 3);
  assert.match(lines[0], /^=> \/posts\/b\.gmi B \(/);
  assert.match(lines[1], /^=> \/posts\/a\.gmi A \(/);
  assert.equal(lines[2], '=> /nope.gmi N (Thu Jan 01 1970)');
});

test('listGmiFiles lists only plain .gmi files', async () => {
  const out = await render('{{{listGmiFiles "posts"}}}');
  const names = out.split('\n').map((l) => l.split(' ')[2]).sort();
  assert.deepEqual(names, ['a', 'b']);
  assert.match(out, /^=> \/posts\/[ab]\.gmi [ab] \(\w{3} \w{3} \d{2} \d{4}\)/);
  assert.doesNotMatch(out, /index|\+x|styles|tmp-titan|evil|note/);
});

test('listGmiFiles excludes currentFile', async () => {
  const out = await render('{{{listGmiFiles "posts" "posts/a.gmi"}}}');
  assert.deepEqual(out.split('\n').map((l) => l.split(' ')[2]), ['b']);
});

test('traversal, symlinked directories and missing directories give empty output', async () => {
  for (const d of ['../outside', 'linkdir', 'nope', '/etc', 'posts/../../outside'])
    assert.equal(await render(`{{{listGmiFiles "${d}"}}}`), '', d);
});

test('sortLinks never reports times of reserved files, symlinks or traversal', async () => {
  const out = await render('{{{sortLinks "/posts/+x.gmi,R" "/posts/evil.gmi,E" "/../outside/secret.gmi,T"}}}');
  for (const l of out.split('\n')) assert.match(l, /\(Thu Jan 01 1970\)$/);
});

test('rendering does not use synchronous fs calls', async () => {
  const fsMod = (await import('node:fs')).default;
  const { statSync, readdirSync } = fsMod;
  const boom = () => {
    throw new Error('sync fs used');
  };
  (fsMod as any).statSync = boom;
  (fsMod as any).readdirSync = boom;
  try {
    const out = await render('{{{sortLinks "/posts/a.gmi,A"}}}|{{{listGmiFiles "posts"}}}');
    assert.match(out, /=> \/posts\/a\.gmi A \(/);
    assert.match(out, /=> \/posts\/b\.gmi b \(/);
  } finally {
    (fsMod as any).statSync = statSync;
    (fsMod as any).readdirSync = readdirSync;
  }
});

test('templates without I/O helpers render once; edits take effect', async () => {
  assert.equal(await renderTemplate('same', 'a{{x}}', { x: 1 }), 'a1');
  assert.equal(await renderTemplate('same', 'b{{x}}', { x: 2 }), 'b2');
});

test('the 65th I/O operation returns empty', async () => {
  const io = createIo();
  for (let i = 0; i < 64; i++) io.get(`k${i}`, async () => i);
  assert.equal(io.get('k64', async () => 64), undefined);
  assert.equal(io.hasPending(), true);
  await io.settle();
  assert.equal(io.get('k64', async () => 64), undefined);
  assert.equal(io.get('k3', async () => 0), 3);
});
const { getClientCertificate, getClientCertInfo } = await import('../src/utils/certificate.ts');
const { default: logger } = await import('../src/config/logger.ts');
const { buildRequestContext } = await import('../src/handlers/static.ts');
const sock = (cert: unknown) => ({ getPeerCertificate: () => cert }) as any;
test('getClientCertInfo handles missing, empty and partial certificates', () => {
  assert.equal(getClientCertInfo({} as any), null);
  assert.equal(getClientCertInfo(sock({})), null);
  assert.deepEqual(getClientCertInfo(sock({ subject: { CN: 'bob' }, fingerprint256: 'AB:CD' })), { cn: 'bob', fingerprint: 'AB:CD' });
  assert.deepEqual(getClientCertInfo(sock({ subject: { CN: ['x', 'y'] }, fingerprint256: 'AB' })), { cn: 'x', fingerprint: 'AB' });
  assert.deepEqual(getClientCertInfo(sock({ subject: {}, fingerprint256: 'AB' })), { cn: '', fingerprint: 'AB' });
});
test('getClientCertificate never logs the fingerprint', () => {
  const lines: string[] = [];
  const orig = logger.debug;
  (logger as any).debug = (m: unknown) => lines.push(String(m));
  try {
    getClientCertificate(sock({ subject: { CN: 'bob' }, fingerprint: 'SECRET:FP', fingerprint256: 'SECRET:FP256' }));
  } finally {
    (logger as any).debug = orig;
  }
  assert.ok(lines.length > 0);
  assert.doesNotMatch(lines.join('\n'), /SECRET/);
});
test('buildRequestContext sanitizes, decodes and caps values', () => {
  const none = buildRequestContext({} as any, 'a/b.gmi', 'x%20y', 'example.org');
  assert.deepEqual(none, { path: '/a/b.gmi', query: 'x y', host: 'example.org', client: undefined });
  assert.equal(buildRequestContext({} as any, '', '%E0%A4%A', 'h').query, '%E0%A4%A');
  const ctx = buildRequestContext(sock({ subject: { CN: 'a\nb' + 'c'.repeat(300) }, fingerprint256: 'AB:CD' }), 'p\n.gmi', 'q%0Ax', 'h');
  assert.equal(ctx.path, '/p .gmi');
  assert.equal(ctx.query, 'q x');
  assert.equal(ctx.client?.cn.length, 128);
  assert.doesNotMatch(ctx.client!.cn, /\n/);
  assert.equal(ctx.client?.fingerprint, 'AB:CD');
  assert.equal(buildRequestContext({} as any, 'a'.repeat(3000), '', 'h').path.length, 1024);
});
test('request context variables render; client is falsy without certificate', async () => {
  const ctx = buildRequestContext({} as any, 'x.gmi', 'a%20b', 'example.org');
  const out = await renderTemplate('ctx', '{{path}}|{{query}}|{{host}}|{{#if client}}yes{{else}}no{{/if}}', ctx);
  assert.equal(out, '/x.gmi|a b|example.org|no');
});
const tpl = (src: string, data: Record<string, unknown> = {}) => renderTemplate(`k:${Math.random()}`, src, data);
const cmp = (name: string, a: string, b: string) => tpl(`{{#if (${name} ${a} ${b})}}T{{else}}F{{/if}}`, { n2: 2, s2: '2', n10: 10, s10: '10', sa: 'a', sb: 'b', nul: null });
test('eq and ne are strict', async () => {
  assert.equal(await cmp('eq', 'n2', 'n2'), 'T');
  assert.equal(await cmp('eq', 's2', 'n2'), 'F');
  assert.equal(await cmp('ne', 's2', 'n2'), 'T');
  assert.equal(await cmp('eq', 'nul', 'missing'), 'F');
  assert.equal(await cmp('eq', 'missing', 'missing'), 'T');
});
test('gt gte lt lte compare numbers, numeric strings and strings', async () => {
  assert.equal(await cmp('gt', 'n10', 's2'), 'T'); // numeric, not lexical
  assert.equal(await cmp('gt', 's10', 's2'), 'T');
  assert.equal(await cmp('lt', 'n2', 'n10'), 'T');
  assert.equal(await cmp('gte', 's2', 'n2'), 'T');
  assert.equal(await cmp('lte', 'n10', 'n2'), 'F');
  assert.equal(await cmp('lt', 'sa', 'sb'), 'T');
  assert.equal(await cmp('gt', 'sa', 'sb'), 'F');
  assert.equal(await cmp('gte', 'sa', 'sa'), 'T');
  for (const op of ['gt', 'gte', 'lt', 'lte']) {
    assert.equal(await cmp(op, 'nul', 'n2'), 'F', op);
    assert.equal(await cmp(op, 'missing', 'n2'), 'F', op);
    assert.equal(await cmp(op, 'sa', 'n2'), 'F', op);
  }
});
test('and, or, not combine and nest', async () => {
  const d = { n: 3, s: 'y', z: 0 };
  assert.equal(await tpl('{{#if (and n s)}}T{{else}}F{{/if}}', d), 'T');
  assert.equal(await tpl('{{#if (and n s z)}}T{{else}}F{{/if}}', d), 'F');
  assert.equal(await tpl('{{#if (or z missing s)}}T{{else}}F{{/if}}', d), 'T');
  assert.equal(await tpl('{{#if (or z missing)}}T{{else}}F{{/if}}', d), 'F');
  assert.equal(await tpl('{{#if (not z)}}T{{else}}F{{/if}}', d), 'T');
  assert.equal(await tpl('{{#if (and (gt n 1) (not (eq s "x")))}}T{{else}}F{{/if}}', d), 'T');
  assert.equal(await tpl('{{#if (and (gt n 5) (not (eq s "x")))}}T{{else}}F{{/if}}', d), 'F');
  assert.equal(await tpl('{{#if (eq host "x")}}T{{else}}F{{/if}}', { host: 'x' }), 'T');
});
const crumbs = (p: string, args = '') => tpl(`{{{breadcrumbs${args}}}}`, { path: p });
test('breadcrumbs', async () => {
  assert.equal(await crumbs('/'), '=> / home');
  assert.equal(await tpl('{{{breadcrumbs}}}', {}), '=> / home');
  assert.equal(await crumbs('/blog/post.gmi'), '=> / home\n=> /blog/ blog\n=> /blog/post.gmi post.gmi');
  assert.equal(await crumbs('/blog/'), '=> / home\n=> /blog/ blog');
  assert.equal(await crumbs('/a%20b/c.gmi'), '=> / home\n=> /a%20b/ a b\n=> /a%20b/c.gmi c.gmi');
  assert.equal(await crumbs('/blog/x.gmi', ' "start"'), '=> / start\n=> /blog/ blog\n=> /blog/x.gmi x.gmi');
  assert.equal(await crumbs('/a%0Ab/x', ' "s\nt"'), '=> / s t\n=> /a%0Ab/ a b\n=> /a%0Ab/x x');
});
