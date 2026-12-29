import { test } from 'node:test';
import assert from 'node:assert/strict';
const { matchSiteRoute, matchWildcardRoute, matchHostPattern, hostTier, isWildcardHost, rewritePath } = await import('../src/runtime/site-routes.ts');
const { parseConfigFile } = await import('../src/config/file.ts');
const routes = parseConfigFile(`
routes:
  - host: Blog.Example
    path: /blog
    root: sites/blog
  - path: /blog
    type: static
  - path: /files
    root: /
  - type: dynamic
`).routes;
test('host match is case-insensitive and first match wins', () => {
  assert.equal(matchSiteRoute(routes, 'blog.example', 'blog/x')?.type, 'files');
  assert.equal(matchSiteRoute(routes, 'BLOG.EXAMPLE', 'blog')?.root, 'sites/blog');
  assert.equal(matchSiteRoute(routes, 'other.example', 'blog/x')?.type, 'static');
});
test('path matches at a segment boundary', () => {
  assert.equal(matchSiteRoute(routes, 'other.example', 'blogger')?.type, 'dynamic');
  assert.equal(matchSiteRoute(routes, 'other.example', 'blog/')?.type, 'static');
  assert.equal(matchSiteRoute(routes, 'x', '')?.type, 'dynamic');
  assert.equal(matchSiteRoute([], 'x', 'a'), undefined);
});
test('rewritePath maps the prefix to root', () => {
  const r = routes[0];
  assert.equal(rewritePath(r, 'blog/x/y.gmi'), 'sites/blog/x/y.gmi');
  assert.equal(rewritePath(r, 'blog'), 'sites/blog/');
  assert.equal(rewritePath(r, 'blog/'), 'sites/blog/');
  assert.equal(rewritePath(routes[1], 'blog/x'), 'blog/x');
  assert.equal(rewritePath(routes[2], 'files/a.gmi'), 'a.gmi');
  assert.equal(rewritePath(routes[2], 'files'), '');
});

test('matchHostPattern: one label only, case-insensitive', () => {
  assert.equal(matchHostPattern('*.example.org', 'a.example.org'), true);
  assert.equal(matchHostPattern('*.Example.org', 'A.EXAMPLE.org'), true);
  assert.equal(matchHostPattern('*.example.org', 'example.org'), false);
  assert.equal(matchHostPattern('*.example.org', 'a.b.example.org'), false);
  assert.equal(matchHostPattern('*.example.org', 'aexample.org'), false);
  assert.equal(matchHostPattern('*', 'anything.at.all'), true);
  assert.equal(matchHostPattern('a.org', 'A.org'), true);
});
test('hostTier and isWildcardHost', () => {
  assert.deepEqual(['a.org', '*.a.org', '*'].map(hostTier), [0, 1, 2]);
  assert.deepEqual(['a.org', '*.a.org', '*'].map(isWildcardHost), [false, true, true]);
});
test('wildcard beats catch-all regardless of file order; first match inside a tier', () => {
  const r = parseConfigFile(`
routes:
  - host: "*"
    type: static
  - host: "*.W.test"
    path: /x
    type: dynamic
  - host: "*.w.test"
    type: files
`).routes;
  assert.equal(matchWildcardRoute(r, 'a.w.test', 'x/y')?.type, 'dynamic');
  assert.equal(matchWildcardRoute(r, 'a.w.test', 'z')?.type, 'files');
  assert.equal(matchWildcardRoute(r, 'w.test', 'z')?.type, 'static');
  assert.equal(matchWildcardRoute(r, 'a.b.w.test', 'z')?.type, 'static');
  assert.equal(matchWildcardRoute([], 'a', ''), undefined);
  const scoped = parseConfigFile('routes:\n  - host: "*"\n    path: /only\n').routes;
  assert.equal(matchWildcardRoute(scoped, 'h', 'other'), undefined);
  assert.ok(matchWildcardRoute(scoped, 'h', 'only/a'));
});
test('matchSiteRoute ignores wildcard routes', () => {
  const r = parseConfigFile('routes:\n  - host: "*"\n    type: static\n  - host: "*.a.test"\n    type: dynamic\n').routes;
  assert.equal(matchSiteRoute(r, 'x.a.test', 'p'), undefined);
  assert.equal(matchSiteRoute(r, 'whatever', 'p'), undefined);
});
