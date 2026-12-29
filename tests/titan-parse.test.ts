import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyTitanPath, parseTitanLine } from '../src/handlers/titan.ts';

const bad = (l: string) => assert.equal(parseTitanLine(l).ok, false, l);

test('valid request', () => {
  const r = parseTitanLine('titan://Localhost:1965/dir/a%20b.gmi;mime=text/gemini;size=12;token=abc-DEF_1.2~3');
  assert.ok(r.ok);
  if (r.ok) {
    assert.deepEqual(r.request, {
      host: 'localhost', port: 1965, rel: 'dir/a b.gmi', size: 12, mime: 'text/gemini', token: 'abc-DEF_1.2~3',
    });
  }
  const z = parseTitanLine('titan://localhost/x;size=0');
  assert.ok(z.ok && z.request.size === 0 && z.request.port === null);
});

test('size problems', () => {
  bad('titan://localhost/x');
  bad('titan://localhost/x;size=01');
  bad('titan://localhost/x;size=-1');
  bad('titan://localhost/x;size=');
  bad('titan://localhost/x;size=12345678901234567');
  bad('titan://localhost/x;size=1.5');
});

test('parameter problems', () => {
  bad('titan://localhost/x;size=1;size=2');
  bad('titan://localhost/x;size=1;foo=bar');
  bad('titan://localhost/x;size=1;mime=nope');
  bad('titan://localhost/x;size=1;token=a%zz');
  bad('titan://localhost/x;size=1;token=');
  bad('titan://localhost/x;size=1;;');
  bad('titan://localhost/x;size=1;novalue');
});

test('url problems', () => {
  bad('titan://localhost/x?q=1;size=1');
  bad('titan://localhost/x;size=1#frag');
  bad('titan://localhost:99999/x;size=1');
  bad('titan://localhost:0/x;size=1');
  bad('titan://localhost:abc/x;size=1');
  bad('titan://localhost/dir/;size=1');
  bad('titan://localhost;size=1');
  bad('titan://localhost/;size=1');
  bad('titan://localhost/a//b;size=1');
  bad('titan://localhost/a%zz;size=1');
  bad('titan:///x;size=1');
});

test('path tricks decode into rejected or safe values', () => {
  // `..` and encoded variants survive parsing as literal segments; the safe-path
  // layer rejects them. Encoded separators are rejected here.
  const dd = parseTitanLine('titan://localhost/%2e%2e/x;size=1');
  assert.ok(dd.ok && dd.request.rel === '../x');
  bad('titan://localhost/a%2f..%2fb;size=1');
  bad('titan://localhost/a%5cb;size=1');
  const plus = parseTitanLine('titan://localhost/%2Bname;size=1');
  assert.ok(plus.ok && plus.request.rel === '+name');
});

test('token is percent-decoded', () => {
  const r = parseTitanLine('titan://localhost/x;size=1;token=a%2Bb%2F%3D');
  assert.ok(r.ok);
  assert.equal(r.request.token, 'a+b/=');
});

test('classifyTitanPath with a custom admin path', () => {
  assert.deepEqual(classifyTitanPath('panel/view/a.gmi', 'panel'), { kind: 'view', rel: 'a.gmi' });
  assert.equal(classifyTitanPath('panel/import', 'panel').kind, 'import');
  assert.equal(classifyTitanPath('Panel/x', 'panel').kind, 'denied');
  assert.deepEqual(classifyTitanPath('admin/view/a.gmi', 'panel'), { kind: 'plain', rel: 'admin/view/a.gmi' });
  assert.equal(classifyTitanPath('admin/import', 'panel').kind, 'plain');
});
test('classifyTitanPath', () => {
  assert.deepEqual(classifyTitanPath('a/b.gmi'), { kind: 'plain', rel: 'a/b.gmi' });
  assert.deepEqual(classifyTitanPath('administrator/x'), { kind: 'plain', rel: 'administrator/x' });
  assert.deepEqual(classifyTitanPath('admin/view/a/b.gmi'), { kind: 'view', rel: 'a/b.gmi' });
  assert.deepEqual(classifyTitanPath('admin/view/admin/x'), { kind: 'view', rel: 'admin/x' });
  assert.deepEqual(classifyTitanPath('admin/import'), { kind: 'import', rel: 'admin/import' });
  assert.deepEqual(classifyTitanPath('admin/import/site-1.0_a.tar.xz'), { kind: 'import', rel: 'admin/import/site-1.0_a.tar.xz' });
  const badImport = [
    'admin/import/site.tar.gz', 'admin/import/site.TAR.XZ', 'admin/import/.tar.xz', 'admin/import/a b.tar.xz', 'admin/import/a/b.tar.xz',
    'admin/import/' + 'a'.repeat(101) + '.tar.xz', 'admin/Import', 'Admin/import', 'ADMIN/import/x.tar.xz', 'admin/import/x.tar.xz/y', 'admin/import/',
  ];
  for (const p of badImport) assert.equal(classifyTitanPath(p).kind, 'denied', p);
  for (const p of ['admin', 'admin/x', 'admin/view', 'admin/files/x', 'admin/raw/x', 'ADMIN/view/x', 'Admin/view/x', 'admin/View/x']) {
    assert.equal(classifyTitanPath(p).kind, 'denied', p);
  }
});
