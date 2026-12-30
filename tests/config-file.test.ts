import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const { parseConfigFile, loadConfigFile, MAX_CONFIG_BYTES } = await import('../src/config/file.ts');
const { mergeServerSettings, mergeAdminSettings, ConfigError } = await import('../src/config/server.ts');
const { validateRoutes } = await import('../src/runtime/site-routes.ts');
const FP = 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89';
const ctx = { domains: ['example.org', 'Other.Org'], adminPath: 'panel', port: 1965 };
const err = (text: string) => {
  try {
    validateRoutes(parseConfigFile(text).routes, ctx);
  } catch (e) {
    assert.ok(e instanceof ConfigError, String(e));
    return e.message;
  }
  assert.fail(`accepted: ${text}`);
};
test('a full valid file parses', () => {
  const fc = parseConfigFile(`
server:
  domains: [example.org, other.org]
  port: 1966
  language: es-MX
  public_dir: site
  proxy_protocol: true
  proxy_trusted_sources: [10.0.0.0/8, "::1"]
routes:
  - host: example.org
    path: /blog/
    root: sites/blog
  - path: /api
    type: dynamic
  - path: /gemlog
    type: proxy
    upstream: gemini://Backend.internal:1966
    send_proxy_protocol: v2
    tls_fingerprint: "${FP}"
    timeout_ms: 5000
    max_response_bytes: 2048
`);
  assert.equal(fc.server.port, 1966);
  assert.deepEqual(fc.server.proxy_trusted_sources, ['10.0.0.0/8', '::1']);
  assert.equal(fc.routes.length, 3);
  assert.equal(fc.routes[0].path, 'blog');
  assert.equal(fc.routes[0].root, 'sites/blog');
  assert.equal(fc.routes[0].type, 'files');
  const p = fc.routes[2];
  assert.deepEqual(p.upstream, { host: 'backend.internal', port: 1966 });
  assert.equal(p.sendProxyProtocol, 'v2');
  assert.equal(p.tlsFingerprint, FP.replaceAll(':', ''));
  assert.equal(validateRoutes(fc.routes, ctx).length, 3);
});
test('proxy_fields: default and valid lists', () => {
  const base = 'routes:\n  - type: proxy\n    upstream: gemini://x\n';
  assert.deepEqual(parseConfigFile(base).routes[0].proxyFields, ['client_ip']);
  assert.deepEqual(parseConfigFile(base + '    send_proxy_protocol: v2\n').routes[0].proxyFields, ['client_ip']);
  const all = 'client_ip, client_port, sni, tls_version, tls_cipher, client_cert_cn, client_cert_fingerprint';
  assert.deepEqual(parseConfigFile(`${base}    send_proxy_protocol: v2\n    proxy_fields: [${all}]\n`).routes[0].proxyFields, all.split(', '));
  assert.deepEqual(parseConfigFile(`${base}    send_proxy_protocol: v1\n    proxy_fields: [client_port, client_ip]\n`).routes[0].proxyFields, ['client_port', 'client_ip']);
});
test('empty files and empty mappings change nothing', () => {
  for (const t of ['', '# only a comment\n', '{}', 'server: {}\nroutes: []']) {
    const fc = parseConfigFile(t);
    assert.deepEqual(fc.server, {});
    assert.deepEqual(fc.routes, []);
  }
});
test('upstream defaults', () => {
  const r = parseConfigFile('routes:\n  - type: proxy\n    upstream: gemini://up.example\n').routes[0];
  assert.deepEqual(r.upstream, { host: 'up.example', port: 1965 });
  assert.equal(r.timeoutMs, 10_000);
  assert.equal(r.maxResponseBytes, 10 * 1024 * 1024);
  assert.equal(r.idleTimeoutMs, 30_000);
  assert.equal(r.totalTimeoutMs, 120_000);
  assert.equal(r.sendProxyProtocol, 'none');
  assert.equal(r.tlsInsecure, false);
});
test('invalid files name the key', () => {
  const bad: Array<[string, RegExp]> = [
    ['server: 3', /server: must be a mapping/],
    ['servr: {}', /servr: unknown key/],
    ['server:\n  prot: 1', /server\.prot: unknown key/],
    ['server:\n  port: 0', /server\.port/],
    ['server:\n  port: "1965"', /server\.port/],
    ['server:\n  domains: []', /server\.domains/],
    ['server:\n  domains: ["a/b"]', /server\.domains\[0\]/],
    ['server:\n  language: "en\\nx"', /server\.language/],
    ['server:\n  proxy_protocol: "yes please"', /server\.proxy_protocol/],
    ['server:\n  proxy_trusted_sources: [nope]', /proxy_trusted_sources\[0\]/],
    ['server:\n  proxy_trusted_sources: ["10.0.0.0/33"]', /proxy_trusted_sources\[0\]/],
    ['routes: {}', /routes: must be a list/],
    ['routes:\n  - type: nope', /routes\[0\]\.type/],
    ['routes:\n  - path: blog', /routes\[0\]\.path: must start/],
    ['routes:\n  - path: /a/../b', /routes\[0\]\.path/],
    ['routes:\n  - path: /a%20b', /routes\[0\]\.path/],
    ['routes:\n  - path: /+x', /routes\[0\]\.path/],
    ['routes:\n  - root: ../x', /routes\[0\]\.root/],
    ['routes:\n  - type: static\n    upstream: gemini://x', /routes\[0\]\.upstream: only allowed/],
    ['routes:\n  - type: proxy\n    root: a\n    upstream: gemini://x', /routes\[0\]\.root: not allowed/],
    ['routes:\n  - type: proxy', /routes\[0\]\.upstream: required/],
    ['routes:\n  - type: proxy\n    upstream: https://x', /scheme/],
    ['routes:\n  - type: proxy\n    upstream: gemini://u:p@x', /credentials/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x/?q=1', /query/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x/#f', /query or fragment/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x/path', /path/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x:0', /upstream/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x:70000', /upstream/],
    ['routes:\n  - type: proxy\n    upstream: gemini://', /upstream/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v3', /send_proxy_protocol/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    tls_fingerprint: abc', /tls_fingerprint/],
    [`routes:\n  - type: proxy\n    upstream: gemini://x\n    tls_fingerprint: "${FP}"\n    tls_insecure: true`, /tls_fingerprint: cannot be combined/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    timeout_ms: 60001', /timeout_ms/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    max_response_bytes: 268435457', /max_response_bytes/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    proxy_fields: [client_ip]', /proxy_fields: requires send_proxy_protocol/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: none\n    proxy_fields: [client_ip]', /proxy_fields: requires send_proxy_protocol/],
    ['routes:\n  - type: static\n    proxy_fields: [client_ip]', /proxy_fields: only allowed when type is proxy/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v2\n    proxy_fields: []', /proxy_fields: must be a non-empty list/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v2\n    proxy_fields: client_ip', /proxy_fields: must be a non-empty list/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v2\n    proxy_fields: [a, b, c, d, e, f, g, h, i]', /proxy_fields: must be a non-empty list of at most 8/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v2\n    proxy_fields: [client_ip, client_ip]', /proxy_fields\[1\]: duplicate field "client_ip"/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v2\n    proxy_fields: [nope]', /proxy_fields\[0\]: unknown field "nope" \(allowed: client_ip, client_port, sni, tls_version/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v2\n    proxy_fields: [1]', /proxy_fields\[0\]/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v1\n    proxy_fields: [client_ip, sni]', /proxy_fields\[1\]: "sni" needs send_proxy_protocol: v2/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    send_proxy_protocol: v1\n    proxy_fields: [client_cert_fingerprint]', /proxy_fields\[0\]/],
    ['a: [1\n', /invalid YAML/],
    ['a: 1\na: 2\n', /invalid YAML/],
  ];
  for (const [text, re] of bad) {
    assert.throws(() => parseConfigFile(text), (e: unknown) => e instanceof ConfigError && re.test(e.message), `${text} -> ${re}`);
  }
});
test('at most 64 routes and a bounded alias count', () => {
  const route = '  - path: /a\n';
  assert.equal(parseConfigFile('routes:\n' + route.repeat(64)).routes.length, 64);
  assert.throws(() => parseConfigFile('routes:\n' + route.repeat(65)), /at most 64/);
  const aliases = 'x: &a [1]\nroutes: [' + Array(20).fill('*a').join(',') + ']\n';
  assert.throws(() => parseConfigFile(aliases), ConfigError);
});
test('context checks: host, admin prefix, reserved names, shadowing, loops', () => {
  assert.match(err('routes:\n  - host: nope.org'), /routes\[0\]\.host/);
  assert.match(err('routes:\n  - path: /Panel/x'), /admin path/);
  assert.match(err('routes:\n  - path: /panel'), /admin path/);
  assert.match(err('routes:\n  - root: panel/x'), /root/);
  assert.match(err('routes:\n  - root: .styles.ts'), /reserved/);
  assert.match(err('routes:\n  - path: /.tmp-titan-x'), /reserved/);
  assert.match(err('routes:\n  - type: proxy\n    upstream: gemini://example.org'), /loop/);
  assert.match(err('routes:\n  - type: proxy\n    upstream: gemini://localhost:1965'), /loop/);
  assert.match(err('routes:\n  - type: proxy\n    upstream: gemini://127.0.0.1'), /loop/);
  assert.match(err('routes:\n  - type: proxy\n    upstream: gemini://[::1]'), /loop/);
  // other ports or hosts are fine
  validateRoutes(parseConfigFile('routes:\n  - type: proxy\n    upstream: gemini://localhost:1966\n  - type: proxy\n    upstream: gemini://up.example\n').routes, ctx);
  validateRoutes(parseConfigFile('routes:\n  - host: OTHER.org\n  - path: /administrator\n').routes, ctx);
});
test('precedence: env over file over default', () => {
  const file = { domains: ['f.org'], port: 2000, language: 'es', public_dir: 'fp', proxy_protocol: true, proxy_trusted_sources: ['10.0.0.1'] };
  const none = mergeServerSettings({}, undefined);
  assert.deepEqual([none.allowedDomains, none.port, none.lang, none.publicDir, none.proxyEnabled, none.proxyTrustedRaw], [['localhost'], 1965, 'en', 'public', false, undefined]);
  const f = mergeServerSettings({}, file);
  assert.deepEqual([f.allowedDomains, f.port, f.lang, f.publicDir, f.proxyEnabled, f.proxyTrustedRaw], [['f.org'], 2000, 'es', 'fp', true, '10.0.0.1']);
  const e = mergeServerSettings(
    { DOMAINS: 'a.org, b.org', PORT: '3000', LANGUAGE: 'fr', PUBLIC_DIR: 'ep', PROXY: 'false', PROXY_TRUSTED_SOURCES: '1.2.3.4' },
    file
  );
  assert.deepEqual([e.allowedDomains, e.port, e.lang, e.publicDir, e.proxyEnabled, e.proxyTrustedRaw], [['a.org', 'b.org'], '3000', 'fr', 'ep', false, '1.2.3.4']);
  assert.equal(mergeServerSettings({ PROXY: 'true' }, {}).proxyEnabled, true);
  assert.equal(mergeServerSettings({ DOMAINS: '', PORT: '' }, file).port, 2000);
});
test('default host `_`: split out of the domains, at most once, never a route host', () => {
  const env = mergeServerSettings({ DOMAINS: 'a.org, _' }, {});
  assert.deepEqual([env.allowedDomains, env.defaultHost], [['a.org'], true]);
  const f = mergeServerSettings({}, { domains: ['a.org', '_'] });
  assert.deepEqual([f.allowedDomains, f.defaultHost], [['a.org'], true]);
  assert.deepEqual([mergeServerSettings({ DOMAINS: '_' }, {}).allowedDomains, mergeServerSettings({ DOMAINS: '_' }, {}).defaultHost], [[], true]);
  assert.equal(mergeServerSettings({}, undefined).defaultHost, false);
  assert.throws(() => mergeServerSettings({ DOMAINS: '_,a.org,_' }, {}), /_ \(default host\) is listed more than once/);
  assert.throws(() => mergeServerSettings({}, { domains: ['_', '_'] }), /listed more than once/);
  assert.deepEqual(parseConfigFile('server:\n  domains: [a.org, _]\n').server?.domains, ['a.org', '_']);
  assert.throws(() => parseConfigFile('server:\n  domains: ["*"]\n'), /not a valid host name/);
  assert.throws(() => parseConfigFile('routes:\n  - host: _\n'), /not a valid host name or wildcard/);
});
test('loadConfigFile: missing, directory, oversize, unreadable content', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gms-cf-'));
  try {
    assert.equal(loadConfigFile(path.join(dir, 'nope.yml')), null);
    assert.equal(loadConfigFile(path.join(dir, 'nope', 'deeper.yml')), null);
    assert.throws(() => loadConfigFile(dir), /not a regular file/);
    const big = path.join(dir, 'big.yml');
    fs.writeFileSync(big, '#'.repeat(MAX_CONFIG_BYTES + 1));
    assert.throws(() => loadConfigFile(big), /larger than/);
    const ok = path.join(dir, 'ok.yml');
    fs.writeFileSync(ok, 'server:\n  language: es\n');
    assert.equal(loadConfigFile(ok)?.config.server.language, 'es');
    const secret = path.join(dir, 'secret.yml');
    fs.writeFileSync(secret, 'server:\n  port: SUPERSECRETVALUE\n');
    assert.throws(() => loadConfigFile(secret), (e: unknown) => e instanceof ConfigError && /secret\.yml: server\.port/.test(e.message) && !/SUPERSECRET/.test(e.message));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
test('config/config.example.yml stays valid', () => {
  const text = fs.readFileSync(path.join(import.meta.dirname, '..', 'config', 'config.example.yml'), 'utf-8');
  const fc = parseConfigFile(text, 'config.example.yml');
  const routes = validateRoutes(fc.routes, { domains: ['example.org'], adminPath: 'admin', port: 1965 });
  assert.equal(routes.length, 5);
  assert.deepEqual(routes.map((r) => r.type), ['files', 'static', 'dynamic', 'proxy', 'proxy']);
});

test('admin: section parses, defaults to {} and rejects bad values', () => {
  assert.deepEqual(parseConfigFile('').admin, {});
  assert.deepEqual(parseConfigFile('routes: []').admin, {});
  assert.deepEqual(parseConfigFile('admin: {}').admin, {});
  assert.deepEqual(parseConfigFile('admin:\n  path: " Panel_1 "\n  enabled: false').admin, { path: 'Panel_1', enabled: false });
  const bad: [string, RegExp][] = [
    ['admin: 3', /config\.yml: admin: must be a mapping/],
    ['admin:\n  pth: x', /config\.yml: admin\.pth: unknown key/],
    ['admin:\n  path: a/b', /config\.yml: admin\.path: /],
    ['admin:\n  path: ""', /config\.yml: admin\.path: /],
    ['admin:\n  path: 5', /config\.yml: admin\.path: /],
    ['admin:\n  path: ' + JSON.stringify('a'.repeat(65)), /config\.yml: admin\.path: /],
    ['admin:\n  code_edit: "no"', /config\.yml: admin\.code_edit: must be true or false/],
    ['admin:\n  enabled: "no"', /config\.yml: admin\.enabled: must be true or false/],
    ['admin:\n  mongodb: "yes"', /config\.yml: admin\.mongodb: must be true or false/],
  ];
  for (const [t, re] of bad) assert.throws(() => parseConfigFile(t), (e: unknown) => e instanceof ConfigError && re.test(e.message), t);
});

test('mergeAdminSettings: env > file > default', () => {
  assert.deepEqual(mergeAdminSettings({}, undefined), { path: 'admin', enabled: true, codeEdit: true });
  assert.deepEqual(mergeAdminSettings({}, { path: 'p1', enabled: false }), { path: 'p1', enabled: false, codeEdit: true });
  assert.deepEqual(mergeAdminSettings({ ADMIN_PATH: 'p2', ADMIN_ENABLED: 'true' }, { path: 'p1', enabled: false }), { path: 'p2', enabled: true, codeEdit: true });
  assert.equal(mergeAdminSettings({ ADMIN_ENABLED: 'false' }, { enabled: true }).enabled, false);
  assert.equal(mergeAdminSettings({}, { code_edit: false }).codeEdit, false);
  assert.equal(mergeAdminSettings({ ADMIN_CODE_EDIT: 'true' }, { code_edit: false }).codeEdit, true);
  assert.equal(mergeAdminSettings({ ADMIN_CODE_EDIT: 'false' }, {}).codeEdit, false);
  for (const v of ['', '1', 'yes', 'TRUE']) assert.throws(() => mergeAdminSettings({ ADMIN_CODE_EDIT: v }, {}), /ADMIN_CODE_EDIT must be true or false/, v);
  assert.throws(() => mergeAdminSettings({ ADMIN_PATH: '' }, { path: 'p1' }), /ADMIN_PATH/);
  for (const v of ['', 'yes', '1', 'TRUE']) {
    assert.throws(() => mergeAdminSettings({ ADMIN_ENABLED: v }, {}), /ADMIN_ENABLED must be true or false/, v);
  }
});

test('validateRoutes with adminPath null reserves nothing', () => {
  const fc = parseConfigFile('routes:\n  - path: /admin/x\n    root: admin');
  assert.throws(() => validateRoutes(fc.routes, { ...ctx, adminPath: 'admin' }), /admin path/);
  assert.equal(validateRoutes(fc.routes, { ...ctx, adminPath: null }).length, 1);
});

test('wildcard hosts: accepted syntax is exempt from the served-domain check', () => {
  for (const h of ['*', '*.example.org', '*.Sub.Example.org', '*.localhost']) {
    const r = validateRoutes(parseConfigFile(`routes:\n  - host: "${h}"\n`).routes, ctx);
    assert.equal(r[0].host, h.toLowerCase());
  }
});
test('wildcard hosts: bad patterns are rejected', () => {
  for (const h of ['**', 'a.*', '*.*.x', '*.', '*.127.0.0.1', '*.example.org:1965', '*x.y', '*.a..b', '*.-a.org', '*.[::1]']) {
    assert.match(err(`routes:\n  - host: "${h}"\n`), /routes\[0\]\.host: not a valid host name/, h);
  }
  assert.match(err('routes:\n  - host: nolisted.org\n'), /not one of the served domains/);
});
const PT = 'routes:\n  - type: proxy\n    upstream: gemini://up.example:1965\n    tls_mode: passthrough\n';
test('tls_mode: passthrough parses with defaults and options', () => {
  const r = parseConfigFile(`${PT}    host: "*.pt.test"\n    send_proxy_protocol: v2\n    proxy_fields: [client_ip, client_port, sni]\n    max_request_bytes: 2048\n    max_response_bytes: 4096\n`).routes[0];
  assert.equal(r.tlsMode, 'passthrough');
  assert.equal(r.maxRequestBytes, 2048);
  assert.equal(r.maxResponseBytes, 4096);
  assert.deepEqual(r.proxyFields, ['client_ip', 'client_port', 'sni']);
  const d = parseConfigFile(`${PT}    host: a.pt.test\n`).routes[0];
  assert.equal(d.maxRequestBytes, 16 * 1024 * 1024);
  assert.equal(parseConfigFile('routes:\n  - type: proxy\n    upstream: gemini://x\n').routes[0].tlsMode, 'terminate');
});
test('tls_mode: passthrough rejections each have their own message', () => {
  const bad: Array<[string, RegExp]> = [
    [PT, /routes\[0\]\.host: required when tls_mode is passthrough/],
    [`${PT}    host: a.test\n    path: /x\n`, /routes\[0\]\.path: not allowed when tls_mode is passthrough/],
    [`${PT}    host: a.test\n    root: x\n`, /routes\[0\]\.root: not allowed/],
    [`${PT}    host: a.test\n    tls_fingerprint: "${FP}"\n`, /routes\[0\]\.tls_fingerprint: not allowed when tls_mode is passthrough/],
    [`${PT}    host: a.test\n    tls_insecure: true\n`, /routes\[0\]\.tls_insecure: not allowed when tls_mode is passthrough/],
    [`${PT}    host: a.test\n    send_proxy_protocol: v2\n    proxy_fields: [tls_version]\n`, /proxy_fields\[0\]: "tls_version" is not available when tls_mode is passthrough/],
    [`${PT}    host: a.test\n    send_proxy_protocol: v2\n    proxy_fields: [client_ip, tls_cipher]\n`, /proxy_fields\[1\]: "tls_cipher" is not available/],
    [`${PT}    host: a.test\n    send_proxy_protocol: v2\n    proxy_fields: [client_cert_cn]\n`, /proxy_fields\[0\]: "client_cert_cn" is not available/],
    [`${PT}    host: a.test\n    send_proxy_protocol: v2\n    proxy_fields: [client_cert_fingerprint]\n`, /proxy_fields\[0\]: "client_cert_fingerprint" is not available/],
    [`${PT}    host: a.test\n    max_request_bytes: 10\n`, /max_request_bytes/],
    [`${PT}    host: a.test\n    max_request_bytes: 536870913\n`, /max_request_bytes/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    max_request_bytes: 2048', /routes\[0\]\.max_request_bytes: only allowed when tls_mode is passthrough/],
    ['routes:\n  - type: proxy\n    upstream: gemini://x\n    tls_mode: nope', /routes\[0\]\.tls_mode: must be terminate or passthrough/],
    ['routes:\n  - type: static\n    tls_mode: passthrough', /routes\[0\]\.tls_mode: only allowed when type is proxy/],
  ];
  for (const [text, re] of bad) {
    assert.throws(() => parseConfigFile(text), (e: unknown) => e instanceof ConfigError && re.test(e.message), `${text} -> ${re}`);
  }
});
test('pass-through context checks', () => {
  assert.match(err(`${PT}    host: example.org\n`), /routes\[0\]\.host: is a served domain/);
  assert.match(err(`${PT}    host: "*.pt.test"\n  - host: "*.pt.test"\n    type: static\n`), /routes\[0\]\.host: is also used/);
  assert.match(err(`${PT}    host: ext.test\n  - host: ext.test\n    type: static\n`), /is also used/);
  assert.match(err(`${PT}    host: ext.test\n  - type: proxy\n    upstream: gemini://up.example\n    tls_mode: passthrough\n    host: ext.test\n`), /is also used/);
  assert.match(err(`${PT.replace('up.example', 'localhost')}    host: ext.test\n`), /loop/);
  assert.match(err('routes:\n  - host: ext.test\n    type: static\n'), /not one of the served domains/);
  // allowed: exact external host, wildcard, catch-all, next to terminating routes
  validateRoutes(parseConfigFile(`${PT}    host: ext.test\n  - host: "*.pt.test"\n    type: proxy\n    upstream: gemini://up.example\n    tls_mode: passthrough\n  - host: "*"\n    type: proxy\n    upstream: gemini://up.example\n    tls_mode: passthrough\n  - host: other.org\n    type: static\n`).routes, ctx);
});

test('admin.mongodb is parsed as a boolean', () => {
  assert.equal(parseConfigFile('admin:\n  mongodb: true\n', 'config.yml').admin.mongodb, true);
  assert.equal(parseConfigFile('admin:\n  mongodb: false\n', 'config.yml').admin.mongodb, false);
  assert.equal(parseConfigFile('admin: {}\n', 'config.yml').admin.mongodb, undefined);
});

test('idle_timeout_ms and total_timeout_ms: defaults, valid values and size limits untouched', () => {
  const base = 'routes:\n  - type: proxy\n    upstream: gemini://x\n';
  const pt = parseConfigFile(`${PT}    host: a.pt.test\n`).routes[0];
  assert.equal(pt.idleTimeoutMs, 30_000);
  assert.equal(pt.totalTimeoutMs, 120_000);
  const r = parseConfigFile(`${PT}    host: a.pt.test\n    idle_timeout_ms: 60000\n    total_timeout_ms: 1800000\n    max_request_bytes: 2048\n    max_response_bytes: 4096\n`).routes[0];
  assert.equal(r.idleTimeoutMs, 60_000);
  assert.equal(r.totalTimeoutMs, 1_800_000);
  assert.equal(r.maxRequestBytes, 2048);
  assert.equal(r.maxResponseBytes, 4096);
  const n = parseConfigFile(`${base}    idle_timeout_ms: 1000\n    total_timeout_ms: 1000\n`).routes[0];
  assert.equal(n.idleTimeoutMs, 1000);
  assert.equal(n.totalTimeoutMs, 1000);
  const mx = parseConfigFile(`${base}    idle_timeout_ms: 600000\n    total_timeout_ms: 3600000\n`).routes[0];
  assert.equal(mx.totalTimeoutMs, 3_600_000);
  assert.equal(parseConfigFile(`${base}    total_timeout_ms: 900000\n`).routes[0].idleTimeoutMs, 30_000);
  assert.equal(parseConfigFile(`${base}    idle_timeout_ms: 5000\n`).routes[0].totalTimeoutMs, 120_000);
});
test('idle_timeout_ms and total_timeout_ms rejections', () => {
  const base = 'routes:\n  - type: proxy\n    upstream: gemini://x\n';
  const bad: Array<[string, RegExp]> = [
    [`${base}    idle_timeout_ms: 999`, /routes\[0\]\.idle_timeout_ms/],
    [`${base}    idle_timeout_ms: 600001`, /routes\[0\]\.idle_timeout_ms/],
    [`${base}    idle_timeout_ms: abc`, /routes\[0\]\.idle_timeout_ms/],
    [`${base}    total_timeout_ms: 999`, /routes\[0\]\.total_timeout_ms/],
    [`${base}    total_timeout_ms: 3600001`, /routes\[0\]\.total_timeout_ms/],
    [`${base}    idle_timeout_ms: 20000\n    total_timeout_ms: 10000`, /total_timeout_ms: total_timeout_ms \(10000\) must be >= idle_timeout_ms \(20000\)/],
    [`${base}    idle_timeout_ms: 200000`, /idle_timeout_ms: total_timeout_ms \(120000\) must be >= idle_timeout_ms \(200000\)/],
    ['routes:\n  - type: static\n    idle_timeout_ms: 5000', /idle_timeout_ms: only allowed when type is proxy/],
    ['routes:\n  - type: files\n    total_timeout_ms: 5000', /total_timeout_ms: only allowed when type is proxy/],
  ];
  for (const [text, re] of bad) assert.throws(() => parseConfigFile(text), re, text);
});
