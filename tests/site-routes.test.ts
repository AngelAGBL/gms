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
const { selectSniRoute, validateRoutes } = await import('../src/runtime/site-routes.ts');
const P = (host: string, extra = '') => `  - host: "${host}"\n    type: proxy\n    upstream: gemini://up.example\n    tls_mode: passthrough\n${extra}`;
const T = (host: string) => `  - host: "${host}"\n    type: static\n`;
const sel = (yaml: string, sni?: string) => {
  const r = parseConfigFile(yaml === '' ? 'routes: []' : `routes:\n${yaml}`).routes;
  const hit = selectSniRoute(r, ['served.org'], sni);
  return hit ? r.indexOf(hit) : undefined;
};
test('selectSniRoute precedence matrix', () => {
  // served domain always terminates, even with a catch-all pass-through
  assert.equal(sel(P('*'), 'served.org'), undefined);
  assert.equal(sel(P('*'), 'SERVED.org'), undefined);
  // exact > wildcard > catch-all
  assert.equal(sel(P('*') + P('*.a.test') + P('x.a.test'), 'x.a.test'), 2);
  assert.equal(sel(P('*') + P('*.a.test') + P('x.a.test'), 'y.a.test'), 1);
  assert.equal(sel(P('*') + P('*.a.test') + P('x.a.test'), 'other.test'), 0);
  assert.equal(sel(P('*') + P('*.a.test') + P('x.a.test'), 'X.A.TEST'), 2);
  // a terminating route that wins its tier means terminate (undefined)
  assert.equal(sel(T('*.a.test') + P('*'), 'y.a.test'), undefined);
  assert.equal(sel(T('*') + P('*.a.test'), 'y.a.test'), 1);
  assert.equal(sel(T('*'), 'anything'), undefined);
  // first in file order inside a tier
  assert.equal(sel(P('*.a.test') + P('*.A.test'), 'y.a.test'), 0);
  // wildcard is one label only
  assert.equal(sel(P('*.a.test'), 'a.test'), undefined);
  assert.equal(sel(P('*.a.test'), 'p.q.a.test'), undefined);
  // missing SNI: only `*`
  assert.equal(sel(P('*.a.test') + P('x.test'), undefined), undefined);
  assert.equal(sel(P('*.a.test') + P('*'), undefined), 1);
  assert.equal(sel(T('*'), undefined), undefined);
  assert.equal(sel('', 'x.test'), undefined);
});
test('pass-through routes are ignored by the request matchers', () => {
  const r = parseConfigFile(`routes:\n${P('*.a.test')}${P('*')}${P('ext.test')}  - path: /x\n    type: dynamic\n`).routes;
  assert.equal(matchWildcardRoute(r, 'q.a.test', 'x'), undefined);
  assert.equal(matchSiteRoute(r, 'ext.test', 'x')?.type, 'dynamic');
  assert.equal(matchSiteRoute(r, 'ext.test', 'y'), undefined);
});
test('validateRoutes: pass-through host uniqueness', () => {
  const ctx = { domains: ['served.org'], adminPath: 'admin', port: 1965 };
  assert.throws(() => validateRoutes(parseConfigFile(`routes:\n${P('served.org')}`).routes, ctx), /served domain/);
  assert.throws(() => validateRoutes(parseConfigFile(`routes:\n${P('*')}${P('*')}`).routes, ctx), /used by another route/);
  assert.equal(validateRoutes(parseConfigFile(`routes:\n${P('*')}${P('*.x.test')}${P('y.test')}`).routes, ctx).length, 3);
});
