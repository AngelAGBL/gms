import { test, after, mock } from 'node:test';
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
  assert.equal(lines[2], `=> /nope.gmi N (${new Date(0).toDateString()})`);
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
  for (const l of out.split('\n')) assert.match(l, new RegExp(`\\(${new Date(0).toDateString()}\\)$`));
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
// include and feed
const big = (n: number) => 'x'.repeat(n);
fs.mkdirSync(path.join(pub, 'inc'), { recursive: true });
w('inc/header.gmi', 'H:{{title}}:{{path}}');
w('inc/box.hbs', '[{{title}}]');
w('inc/nest1.gmi', 'N1({{{include "inc/nest2.gmi"}}})');
w('inc/nest2.gmi', 'N2({{{include "/inc/header.gmi"}}})');
w('inc/self.gmi', 'S{{{include "inc/self.gmi"}}}');
w('inc/twice.gmi', 'T{{{include "inc/twice.gmi"}}}{{{include "inc/twice.gmi"}}}');
w('inc/list.gmi', '{{{listGmiFiles "posts"}}}');
w('inc/big.gmi', big(64 * 1024 + 1));
w('inc/ok64.gmi', big(64 * 1024));
w('inc/+secret.gmi', 'secret');
w('inc/.styles.ts', 'secret');
w('inc/data.txt', 'text');
w('inc/.tmp-titan-1', 'tmp');
fs.symlinkSync(path.join(outside, 'secret.gmi'), path.join(pub, 'inc', 'link.gmi'));
const inc = (file: string, ctx: Record<string, unknown> = {}) => tpl(`{{{include "${file}"}}}`, ctx);
test('include renders a fragment with the page context and hash args', async () => {
  assert.equal(await inc('inc/header.gmi', { title: 'T', path: '/p' }), 'H:T:/p');
  assert.equal(await inc('/inc/header.gmi', { title: 'T' }), 'H:T:');
  assert.equal(await tpl('{{{include "inc/header.gmi" title="Hi"}}}', { title: 'T', path: '/p' }), 'H:Hi:/p');
  assert.equal(await tpl('{{{include "inc/box.hbs" title="Hi"}}}'), '[Hi]');
});
test('include output is not HTML-escaped and nests', async () => {
  assert.equal(await tpl('{{{include "inc/box.hbs" title="a&b"}}}'), '[a&amp;b]');
  assert.equal(await inc('inc/nest1.gmi', { title: 'T' }), 'N1(N2(H:T:))');
});
test('a self-including fragment terminates', async () => {
  assert.equal(await inc('inc/self.gmi'), 'SSSS');
  const out = await inc('inc/twice.gmi');
  assert.ok(out.length > 0 && out.length < 200);
});
test('include refuses traversal, reserved, symlink, bad extension, missing and oversized files', async () => {
  for (const f of ['../outside/secret.gmi', 'inc/../../outside/secret.gmi', '/etc/passwd', 'inc/+secret.gmi', 'inc/.styles.ts', 'inc/.tmp-titan-1', 'inc/link.gmi', 'linkdir/secret.gmi', 'inc/data.txt', 'inc/nope.gmi', 'inc/big.gmi'])
    assert.equal(await inc(f), '', f);
  assert.equal((await inc('inc/ok64.gmi')).length, 64 * 1024);
});
test('include resolves nested I/O helpers across passes', async () => {
  const out = await inc('inc/list.gmi');
  assert.deepEqual(out.split('\n').map((l) => l.split(' ')[2]).sort(), ['a', 'b']);
});
test('edits to an included fragment show on the next render', async () => {
  w('inc/edit.gmi', 'one');
  assert.equal(await inc('inc/edit.gmi'), 'one');
  w('inc/edit.gmi', 'two');
  assert.equal(await inc('inc/edit.gmi'), 'two');
});
test('include stops after 32 includes per render', async () => {
  w('inc/one.gmi', 'x');
  const out = await tpl('{{{include "inc/one.gmi"}}}'.repeat(40));
  assert.equal(out, 'x'.repeat(32));
});
test('include logs sanitized paths', async () => {
  const warn = mock.method(logger, 'warn', () => {});
  try {
    await inc('a\nb\u001b[31m.gmi');
    assert.ok(warn.mock.calls.length > 0);
    for (const c of warn.mock.calls) assert.doesNotMatch(String(c.arguments[0]), /[\u0000-\u001F\u007F]/);
  } finally {
    warn.mock.restore();
  }
});
fs.mkdirSync(path.join(pub, 'blog', 'deep'), { recursive: true });
const wb = (name: string, data: string, d: string) => {
  w(`blog/${name}`, data);
  const t = new Date(d);
  fs.utimesSync(path.join(pub, 'blog', name), t, t);
};
wb('new.gmi', '# Newest post\nbody', '2026-05-12T23:59:59Z');
wb('old.gmi', 'no heading here', '2025-01-02T00:00:00Z');
wb('tie-b.gmi', '#nospace\n# B title', '2024-03-04T12:00:00Z');
wb('tie-a.gmi', '# A title\n# second', '2024-03-04T12:00:00Z');
wb('index.gmi', '# Index', '2030-01-01T00:00:00Z');
wb('note.txt', '# no', '2030-01-01T00:00:00Z');
wb('+hidden.gmi', '# no', '2030-01-01T00:00:00Z');
wb('.tmp-titan-9', '# no', '2030-01-01T00:00:00Z');
fs.symlinkSync(path.join(outside, 'secret.gmi'), path.join(pub, 'blog', 'sym.gmi'));
test('feed lists newest first with UTC date and heading title', async () => {
  assert.equal(
    await tpl('{{{feed "blog"}}}'),
    [
      '=> /blog/new.gmi 2026-05-12 Newest post',
      '=> /blog/old.gmi 2025-01-02 old',
      '=> /blog/tie-a.gmi 2024-03-04 A title',
      '=> /blog/tie-b.gmi 2024-03-04 B title',
    ].join('\n')
  );
  assert.equal(await tpl('{{{feed "/blog/"}}}'), await tpl('{{{feed "blog"}}}'));
});
test('feed honors limit and clamps it', async () => {
  assert.equal((await tpl('{{{feed "blog" limit=2}}}')).split('\n').length, 2);
  assert.equal((await tpl('{{{feed "blog" limit=9999}}}')).split('\n').length, 4);
  assert.equal((await tpl('{{{feed "blog" limit=0}}}')).split('\n').length, 4);
  assert.equal((await tpl('{{{feed "blog" limit="x"}}}')).split('\n').length, 4);
});
test('feed never lists reserved, symlinked, non-gmi files; bad dirs give empty output', async () => {
  const out = await tpl('{{{feed "blog"}}}');
  assert.doesNotMatch(out, /index|hidden|tmp-titan|sym|note/);
  for (const d of ['nope', '../outside', 'linkdir', '/etc', 'blog/deep'])
    assert.equal(await tpl(`{{{feed "${d}"}}}`), '', d);
});
test('feed truncates at 200 entries', async () => {
  fs.mkdirSync(path.join(pub, 'many'));
  for (let i = 0; i < 205; i++) w(`many/p${i}.gmi`, `# P${i}`);
  assert.equal((await tpl('{{{feed "many" limit=500}}}')).split('\n').length, 200);
});
test('feed and listGmiFiles escape file names in link lines', async () => {
  fs.mkdirSync(path.join(pub, 'esc'));
  w('esc/my post.gmi', '# Spaced');
  w('esc/50%\tx.gmi', '# Pct');
  w('esc/plain.gmi', '# Plain');
  for (const out of [await tpl('{{{feed "esc"}}}'), await tpl('{{{listGmiFiles "esc"}}}')]) {
    const lines = out.split('\n');
    assert.equal(lines.length, 3);
    for (const l of lines) assert.match(l, /^=> \/esc\/\S+ \S/, l);
    assert.ok(lines.some((l) => l.startsWith('=> /esc/my%20post.gmi ')));
    assert.ok(lines.some((l) => l.startsWith('=> /esc/50%25%09x.gmi ')));
    assert.ok(lines.some((l) => l.startsWith('=> /esc/plain.gmi ')));
  }
});
