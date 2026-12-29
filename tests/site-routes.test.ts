import { test } from 'node:test';
import assert from 'node:assert/strict';
const { matchSiteRoute, rewritePath } = await import('../src/runtime/site-routes.ts');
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
