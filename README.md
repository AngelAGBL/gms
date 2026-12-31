# gms

A dead simple gemini server-side framework written in TypeScript with Bun, featuring MongoDB-powered comments system.

## Features

- 🚀 Server-side Gemini protocol implementation
- 📝 Handlebars templating for dynamic content
- 💬 MongoDB-powered comments system with client certificates
- 🎨 Built-in helpers: ansi and unicode styling
- 🐳 Fully containerized with Docker Compose
- 🔒 TLS/SSL support with client certificate authentication
- 🛡️ Built-in security: DoS protection, request size limits, timeouts
- 🧭 Optional YAML config file: host/path routes for static and dynamic content and a reverse proxy to Gemini upstreams
- 🔀 TLS pass-through by SNI: relay selected hosts to an upstream without decrypting (`tls_mode: passthrough`)
- 🕵 Renamable admin URL prefix (`ADMIN_PATH` or `admin.path`, default `admin`; can be disabled with `ADMIN_ENABLED=false`)
- 🐳 Rootless container image (non-root user `node`)
- ⚡ Fast and lightweight with Bun runtime

## Quick Start

### Using Docker Compose (Recommended)

The default Containerfile uses Node.js for full PROXY protocol support:

```bash
docker compose up -d
```

This will start:
- Gemini server on port 1965 (PROXY mode is off unless you set `PROXY`)
- MongoDB for comments storage

View logs:
```bash
docker compose logs -f
```

### Prebuilt image

Every push to `main` (and every `v*` tag) is built by GitHub Actions and
published to the GitHub Container Registry:

```bash
docker pull ghcr.io/angelagbl/gms:latest
```

Tags include `latest` (default branch), the branch name, the commit SHA, and
semver tags for `v*` releases.

### Development

For development with PROXY support (Node.js):
```bash
npm install
TLS_KEY=./certs/server.key TLS_CERT=./certs/server.crt npm run dev   # generated on first start, reused after
```

For development without PROXY (Bun - faster):
```bash
bun install
TLS_KEY=./certs/server.key TLS_CERT=./certs/server.crt bun run dev
```

## Project Structure

```tree
.
├── config/
│   └── config.example.yml # Sample server configuration file
├── public/                 # Static files and Gemini content
│   ├── index.gmi          # Homepage
│   └── *.gmi              # Your Gemini pages
├── src/
│   ├── app.ts             # Bootstrap: connect DB, start server, shutdown
│   ├── constants.ts       # Protocol status codes, limits and timeouts
│   ├── types.ts           # Shared TypeScript types
│   ├── config/            # Configuration
│   │   ├── database.ts    # MongoDB connection
│   │   ├── logger.ts      # Logging setup
│   │   ├── server.ts      # Server/env configuration (env > config file > default)
│   │   ├── file.ts        # config.yml loader and strict schema validation
│   │   └── common.ts      # ConfigError, fingerprint normalization
│   ├── protocol/          # Transport layer
│   │   ├── tls.ts         # TLS options and certificate reload
│   │   ├── proxy.ts       # PROXY protocol v1/v2 parsing and building
│   │   ├── client-hello.ts # Bounded TLS ClientHello parser (SNI)
│   │   ├── passthrough.ts # Raw TLS relay to an upstream (tls_mode: passthrough)
│   │   └── connection.ts  # TLS socket, PROXY and SNI routing of raw connections
│   ├── handlers/          # Request handling
│   │   ├── request.ts     # Main router
│   │   ├── static.ts      # Static file serving + comments
│   │   ├── dynamic.ts     # Dynamic routes (modules + scripts)
│   │   ├── titan.ts       # Titan uploads
│   │   ├── admin.ts       # Admin CMS panel under ADMIN_PATH (routing, auth)
│   │   ├── admin/         # Panel pages and actions
│   │   │   ├── ui.ts          # Shared helpers, page chrome, audit
│   │   │   ├── files.ts       # File browser and raw view
│   │   │   ├── actions.ts     # <ADMIN_PATH>/do/* write actions
│   │   │   ├── accounts.ts    # Users and comments pages
│   │   │   └── monitoring.ts  # Status, log, stats, backup, help
│   │   └── logs.ts        # <ADMIN_PATH>/logs (hub, live, history)
│   ├── runtime/           # Dynamic route resolution + execution
│   │   ├── routing.ts     # SvelteKit-style route matching
│   │   ├── scripts.ts     # Runs .py/.sh/.bash/.zsh routes
│   │   ├── site-routes.ts # Config-file routes: validation, host/path matching, root rewrite
│   │   └── upstream.ts    # Reverse proxy to Gemini upstreams
│   ├── templates/         # Templating
│   │   ├── handlebars.ts  # Built-in + user Handlebars helpers
│   │   └── render.ts      # Render passes, include/feed disk I/O
│   ├── services/          # Business logic
│   │   ├── comments.ts    # Comments management
│   │   ├── auth.ts        # Token/certificate auth, Titan rate limit, audit log
│   │   ├── admins.ts      # Administrators stored in MongoDB, rejected-fingerprint ring
│   │   ├── logs.ts        # Log redaction, ring buffer, MongoDB persistence, history queries
│   │   ├── backup.ts      # Site backup (tar.xz stream)
│   │   ├── import.ts      # tar.xz import: staging, journaled merge, rollback
│   │   ├── import-tar.ts  # tar parser and import path policy
│   │   ├── stats.ts       # Hourly statistics collector, optional MongoDB persistence
│   │   └── files.ts       # Safe file operations confined to public/
│   └── utils/             # Pure helpers
│       ├── charset.ts     # Charset detection
│       ├── charts.ts      # Text charts (bars, sparklines)
│       ├── mime.ts        # MIME type lookup
│       ├── styles.ts      # ANSI + Unicode text styling
│       ├── certificate.ts # Client certificate extraction
│       ├── safe-path.ts   # Path confinement to public/
│       ├── i18n.ts        # Admin UI texts (es/en)
│       └── validation.ts  # Request/domain validation
├── Containerfile          # Rootless image (user node)
└── compose.yml            # Docker Compose configuration
```

## Comments System

The framework includes a powerful comments system that works with client certificates.

### Enable Comments on a Page

Add the `{{{comments}}}` tag to any `.gmi` file:

```gemini
# My Page

Content here...

{{{comments}}}

=> ?input Write a comment
```

### How It Works

1. **View comments**: Access `page.gmi` to see all comments
2. **Comment form**: Access `page.gmi?input`
   - Without certificate: Returns `60 Certificate needed`
   - With certificate: Returns `10 Write your comment`
3. **Submit comment**: Access `page.gmi?your_comment_here`
   - Saves comment and redirects to original page

### Telling authors apart
The name shown is the Common Name of the client certificate, and anyone can choose any CN. Each new comment also stores the SHA-256 fingerprint of the author's certificate, and the page shows a short tag taken from it: `👤 Ana #3F9A21 - ...`. The same certificate always gets the same tag, two certificates named `Ana` get different tags. The tag is only the first 6 hex digits of the fingerprint, so it is not a proof of identity and it links a person's comments across the whole site. `/admin/comments` also shows the full fingerprint, visible to administrators only. Comments written before this change have no tag. The fingerprint is never written to logs.

## Handlebars Helpers

### Built-in Helpers

- `{{ansi}}` - ANSI color codes
- `{{unicode}}` - Unicode characters
- `{{date}}` - Current ISO date
- `{{year}}` - Current year
- `{{{comments}}}` - Comments section (when enabled)
- `{{path}}` - Requested path with a leading `/` (e.g. `/blog/post.gmi`)
- `{{query}}` - Query string, percent-decoded (raw if the escapes are malformed)
- `{{host}}` - Hostname of the request
- `{{client.cn}}`, `{{client.fingerprint}}` - Common Name and SHA-256 fingerprint
  (`AB:CD:...`, the form used by `ADMIN_CERT_FINGERPRINTS`) of the client
  certificate. `client` is undefined without a certificate, so
  `{{#if client}}...{{/if}}` works. The fingerprint is never written to the logs.

Request values have control characters replaced by spaces and are capped
(path and query 1024 characters, host, `cn` and fingerprint 128), so they are
safe to use with `{{{ }}}`.

Helpers that read the disk (paths are relative to `public/`; symlinks, reserved
files such as `+x.gmi` or `.styles.ts`, and anything outside `public/` are
ignored):

- `{{{sortLinks "/a.gmi,Title A" "/b.gmi,Title B"}}}` - Link lines sorted by file
  modification time, newest first. A missing file counts as 1970.
- `{{{listGmiFiles "posts" "posts/index.gmi"}}}` - Links to the `.gmi` files of a
  directory, newest first by creation time. `index.gmi` and the optional second
  argument are left out.
- `{{{breadcrumbs}}}` or `{{{breadcrumbs "start"}}}` - Navigation trail for
  `{{path}}`, with the root labelled `home` or the given text. For
  `/blog/post.gmi` it renders `=> / home`, `=> /blog/ blog` and
  `=> /blog/post.gmi post.gmi`. Directories end in `/` (unlike `=> /blog blog`)
  because only a trailing-slash URL maps to `index.gmi`.

- `{{{include "header.gmi"}}}` - Renders a shared fragment (a `.gmi` or `.hbs`
  file under `public/`, leading `/` optional) with the current page context.
  Extra arguments are merged into the context:
  `{{{include "box.gmi" title="Hi"}}}`. The result is not escaped. Limits: 4
  levels of nesting (a fragment that includes itself stops at that depth), 32
  includes per page, 64 KiB per fragment. A missing, oversized or forbidden file
  renders nothing and logs a warning with the path only. It is a helper and not a
  Handlebars partial because partials must be registered before rendering, are
  global, and would bypass the path rules above.
- `{{{feed "blog"}}}` or `{{{feed "blog" limit=20}}}` - One link per `.gmi` file
  of a directory, newest first by modification time (UTC date, ties by name):
  `=> /blog/post.gmi 2026-05-12 Title`. The title is the first `# ` heading in
  the first 4 KiB of the file, or the file name without `.gmi`. `index.gmi` is
  left out. `limit` defaults to 50 and is capped at 200.

Disk helpers share the same limits: at most 64 disk operations per page (the
rest render nothing) and 1000 directory entries read per listing. A directory
listing only inspects (`lstat`) the `.gmi` files it needs, and `feed` reads at
most 200 titles (4 KiB each), so one page costs a bounded amount of disk work.
`feed` and `listGmiFiles` percent-encode spaces, control characters and `%` in
file names inside the link URL, so a file name can never break a link line.

Comparison and logic helpers, for use inside `{{#if}}`:

- `(eq a b)`, `(ne a b)` - strict equality and inequality.
- `(gt a b)`, `(gte a b)`, `(lt a b)`, `(lte a b)` - numeric when both values are
  numbers or numeric strings, string order when both are strings, otherwise false.
- `(and a b ...)`, `(or a b ...)`, `(not a)` - logic on truthiness.

```gemini
{{#if (and client (eq host "example.org"))}}Hello {{client.cn}}{{else}}Hello guest{{/if}}
```

### Example

```gemini
# Welcome to {{year}}

Current date: {{date}}

{{ansi "bold italic f#ff3a3a b#111111"}}This text is on red{{ansi}}

{{unicode "bold"}}This text is written with unicode bold characters{{unicode}}

{{comments}}
```

## Configuration

### Environment Variables
- `DOMAINS` - Comma-separated host names this server answers for (default: `localhost`; other hosts get `53`). Add `_` (like nginx `server_name _`) to serve every other host from `public/`, see [Default host](#default-host-_)
- `PORT` - Listening port (default: `1965`)
- `PUBLIC_DIR` - Directory with the site (default: `public`)
- `CONFIG_FILE` - Path of the YAML configuration file (default: `/etc/gms/config.yml`). A missing file is fine. See [Configuration file](#configuration-file)

- `MONGO_ENABLED` - `true` or `false`. MongoDB is optional: without it the server starts and serves normally, comments are off (`{{{comments}}}` renders empty), only `ADMIN_CERT_FINGERPRINTS` administrators exist, and logs and statistics stay in memory. When unset, `admin.mongodb` from the config file decides; without it, MongoDB is enabled only if `MONGO_URL` or `MONGO_HOST` is set; `MONGO_ENABLED=true` alone uses `mongo:27017`. When enabled and unreachable at startup, the server stops
- `MONGO_URL` - Full MongoDB connection URL. When set, `MONGO_HOST`, `MONGO_USER` and `MONGO_PASS` are ignored
- `MONGO_HOST` - MongoDB `host[:port]` (default: `mongo:27017`)
- `MONGO_USER` / `MONGO_PASS` - MongoDB credentials, authenticated against the `admin` database. Without `MONGO_USER` the connection has no authentication. Special characters are percent-encoded for you
- `MONGO_DB` - Database name (default: `gemini_comments`)
- `LANGUAGE` - Language tag advertised for `text/gemini` responses (default: `en`)
- `LOG_FILE` - Persistent log file (default: `/var/log/gms/gms.log`; `off`, `false`, `none` or `0` disable it). Besides stdout, every log line is appended to this file as plain text (`<time> <LEVEL> <message>`), already redacted like `/admin/logs` (tokens, fingerprints, query strings and control characters never reach the file; client addresses do, as they do on stdout). The directory is created when missing. If it cannot be written (for example a development run as a normal user) the server prints one warning to stderr and carries on with stdout only
- `LOG_MAX_BYTES` / `LOG_MAX_FILES` - Size at which the file rotates (default `10485760` = 10 MiB, max 1 GiB) and how many rotated files are kept (default `5`, max `100`): `gms.log` becomes `gms.log.1`, then `.2`, and so on; the oldest is deleted. In the container `/var/log/gms` is a volume owned by the `node` user (uid 1000); mount it to keep the logs (`./logs:/var/log/gms:z`, and for rootless podman `podman unshare chown 1000:1000 logs`)
- `LOG_TIMEZONE` - IANA timezone for log timestamps, e.g. `America/Mexico_City` (default: `UTC`, falls back to `TZ`)
- `PROXY` - Enable PROXY protocol mode (default: `false`)
  - Set to `true` to enable PROXY protocol v1 and v2 support
  - When enabled, the server parses PROXY headers then establishes TLS
  - Client certificates (mTLS) are fully supported
- `PROXY_TRUSTED_SOURCES` - Comma-separated IPs and CIDRs (`10.0.0.1, 192.168.0.0/16, ::1`) allowed to send a PROXY header. With `PROXY=true`, a connection from any other socket address is closed. **Set it whenever `PROXY=true`**: without it any client can forge its address (used for rate limits and per-address caps). Unset keeps the old behavior (trust every source); invalid entries are ignored with a warning
- `ADMIN_PATH` - URL prefix of the admin panel (default: `admin`, so `gemini://host/admin`). Use it to move the panel off a well-known path, for example `ADMIN_PATH=$(openssl rand -hex 12)`. It must be one segment of 1 to 64 characters from `A-Z a-z 0-9 _ -`; leading and trailing whitespace is trimmed. A value that is set but empty, or has a `/`, a dot, a `%`, a space or non-ASCII characters, stops the server at startup with `Configuration error: ADMIN_PATH ...`. Unset keeps `admin`. The prefix drives every panel URL: pages, links and redirects, the Titan paths (`titan://host/<ADMIN_PATH>/view/<path>`, `titan://host/<ADMIN_PATH>/import`), backup, import and log URLs, the reserved root folder in `public/` and the help texts. Examples in this README use the default `admin`. When it is changed, `/admin` is an ordinary path: it is served from `public/admin` if that exists and otherwise answers `51`, and Titan to `/admin/...` is a normal upload. A route in the config file cannot start with the admin prefix. Matching is exact-case; a root `public/<ADMIN_PATH>` entry (any case) is shadowed and never served. This only hides the URL: anyone who guesses it still needs an authorized client certificate, which stays the real protection.
- `ADMIN_ENABLED` - `false` removes the admin panel completely (default `true`; any other value stops startup with `ADMIN_ENABLED must be true or false`). With the panel disabled, `/admin` and everything under it (`stats`, `files`, `view`, `import`, `backup`, `logs`) answer exactly like any missing path, the `admin` folder name is free to use in `public/`, and Titan to `/admin/...` is a plain upload. `ADMIN_TOKEN` and `ADMIN_CERT_FINGERPRINTS` still authorize plain Titan uploads, and a startup warning says so when fingerprints are set.

Both settings can also be set in the `admin:` section of the config file (`admin.path`, `admin.enabled`). Precedence is the environment variable, then the file, then the default.
`admin.mongodb: true|false` in the same section turns MongoDB on or off from the file. `MONGO_ENABLED` wins over it; without either, MongoDB is on only if `MONGO_URL` or `MONGO_HOST` is set. Connection details (`MONGO_HOST`, `MONGO_USER`, `MONGO_PASS`, `MONGO_DB`, `MONGO_URL`) stay in the environment.
- `ADMIN_TOKEN` - Shared secret (min. 16 characters) for Titan uploads only (`token=`). It never opens `/admin`. Shorter values are ignored. Generate one with `openssl rand -hex 24`
- `ADMIN_CERT_FINGERPRINTS` - Comma-separated SHA-256 fingerprints of client certificates allowed to use `/admin` (the only way in) and Titan (`AB:CD:...` or plain hex)
- `TITAN_MAX_SIZE` - Maximum Titan upload body in bytes (default: `10485760`, hard cap 512 MiB)
- `TITAN_TIMEOUT_MS` - Total time allowed to receive a Titan body (default: `120000`)
- `TITAN_IDLE_TIMEOUT_MS` - Longest pause without body bytes during a Titan upload (default: `30000`, max `600000`)
- `TITAN_MAX_CONCURRENT` - Maximum simultaneous Titan uploads (default: `4`, max `64`; additionally 2 per client address)
- `ADMINS_CACHE_TTL_MS` - How long the list of administrators stored in MongoDB is cached (default: `5000`, max `60000`). Adding or removing an admin in this process takes effect at once; other instances see it after this time
- `LOGS_LIVE_MAX_CLIENTS` - Maximum simultaneous live log viewers (default: `3`, max `10`; additionally 1 per client address)
- `LOGS_LIVE_MAX_MS` - Maximum duration of a live log stream before it is closed cleanly (default: `600000`, max `3600000`)
- `LOGS_REAUTH_MS` - How often a live log stream checks again that its administrator still holds `logs.view` (default: `30000`, min `1000`, max `300000`)
- `ADMIN_CODE_EDIT` - `true` or `false` (anything else stops startup). The switch that lets root administrators write route and code files (`+name`, `.styles.*`, `.matchers.*`) from the panel, Titan and import. `false` stops everyone, root included (default: `true`; config file `admin.code_edit`). See "Code files" under Admin panel
- `TLS_KEY` / `TLS_CERT` - Paths of the server private key and certificate (default: `/etc/gms/certs/server.key` / `/etc/gms/certs/server.crt`, one directory). If neither file exists at startup, a self-signed pair is generated there and a warning is logged; see [TLS certificate reload](#tls-certificate-reload). An old `server.key` / `server.crt` pair in the working directory is still used when no variable is set and the new default files do not exist (a warning asks you to move it)
- `STATS_RETENTION_DAYS` - Days of hourly and daily statistics kept, in memory and in MongoDB (default: `30`, max `90`)
- `STATIC_TEMPLATE_MAX_BYTES` - Largest `.gmi`/`.hbs` rendered in memory; bigger ones are streamed unrendered with a warning (default: `4194304`, max 64 MiB)
- `STATIC_IDLE_TIMEOUT_MS` - A static file transfer is cut when the client does not read for this long (default: `30000`, min `1000`, max `600000`)
- `STATIC_MAX_MS` - Maximum total time of one static file transfer (default: `600000`, min `1000`, max `3600000`)
- `BACKUP_MAX_BYTES` - Largest site (uncompressed) and largest archive the backup will handle (default: `1073741824`, max 16 GiB)
- `BACKUP_TIMEOUT_MS` - Time cap of one backup (default: `600000`, max `3600000`)
- `BACKUP_CONFIRM_BYTES` - Above this uncompressed size the backup asks for `yes` first (default: `104857600`)
- `IMPORT_ENABLED` - Set to `false` to disable the tar.xz import (default: `true`; Titan to `/admin/import` then answers `50`)
- `IMPORT_MAX_SIZE` - Largest uploaded archive in bytes (default: `268435456`, max 2 GiB)
- `IMPORT_MAX_UNPACKED_BYTES` - Largest total unpacked size (default: `1073741824`, max 16 GiB)
- `IMPORT_MAX_FILE_BYTES` - Largest single file inside an archive (default: `268435456`, max 4 GiB)
- `IMPORT_MAX_ENTRIES` - Most entries (files, directories and metadata records) in an archive (default: `100000`, max `1000000`)
- `IMPORT_MAX_RATIO` - Highest allowed unpacked size per compressed byte (default: `200`, max `10000`)
- `IMPORT_TIMEOUT_MS` - Time cap of each pass, analysis and extraction (default: `300000`, max `3600000`)
- `IMPORT_UPLOAD_TIMEOUT_MS` - Total time allowed to receive an import upload; replaces `TITAN_TIMEOUT_MS` for it (default: `600000`, max `3600000`). `TITAN_IDLE_TIMEOUT_MS` still applies
- `IMPORT_STAGE_TTL_MS` - How long an uploaded archive waits for confirmation before it is deleted (default: `1800000`, max `86400000`)
- `IMPORT_KEEP_BACKUPS` - Pre-import backups kept (default: `3`, max `20`)
- `IMPORT_ALLOW_ROUTE_FILES` - Only the literal `true` lets an imported archive write `+name` route files and `.styles`/`.matchers` modules (default: `false`). **Risk: those files are code that the server runs, so enabling this gives remote code execution on the server to anyone holding an administrator certificate (or a stolen one).** Read at startup only. It also needs the applier to be a root administrator and `ADMIN_CODE_EDIT=true`; for any other administrator the route files are skipped as if it were off. Leave it off unless you import your own trusted archives
- `TLS_RELOAD_INTERVAL_MS` - How often the key and certificate files are checked for changes (default: `10000`, min `100`, max `3600000`; `0` disables reloading)
`/admin` is enabled only when at least one valid fingerprint is set; otherwise it answers `50` with a message asking to set `ADMIN_CERT_FINGERPRINTS` (even if `ADMIN_TOKEN` is set). Titan is disabled (`50`) when neither `ADMIN_TOKEN` nor a valid fingerprint is set. Administrators added from `/admin/users` are stored in MongoDB and only count while at least one fingerprint is set in `ADMIN_CERT_FINGERPRINTS`.

### Configuration file
The server reads an optional YAML file from `/etc/gms/config.yml` (override with `CONFIG_FILE`). It is meant to be mounted read-only (`./config:/etc/gms:ro,z`). A sample with comments is in [`config/config.example.yml`](config/config.example.yml).
- **Missing file:** the server behaves exactly as without the feature (a warning is logged only when `CONFIG_FILE` was set explicitly).
- **Invalid file:** startup stops with `Configuration error: config.yml: <key.path>: <reason>` and exit code 1. This covers unreadable files, directories, files over 256 KiB, YAML errors (aliases are limited to 10, duplicate keys are errors), unknown keys (typos do not silently disable a setting), wrong types and out-of-range values. The message never echoes file content.
- **Secrets stay in the environment:** `ADMIN_TOKEN`, `ADMIN_CERT_FINGERPRINTS`, the MongoDB settings and the TLS paths are not accepted in the file.

```yaml
server:                       # every key optional
  domains: [example.org]      # = DOMAINS; `_` = default host (see below)
  port: 1965                  # = PORT
  language: en                # = LANGUAGE
  public_dir: public          # = PUBLIC_DIR
  proxy_protocol: false       # = PROXY: accept an INCOMING PROXY header
  proxy_trusted_sources: [10.0.0.0/8]   # = PROXY_TRUSTED_SOURCES
routes:                       # at most 64, first match wins, in file order
  - host: example.org         # optional: a served domain, `*.example.org` or `*`. Default: all served domains
    path: /blog               # optional path prefix (default "/"), matched on whole segments
    type: files               # files (default) | static | dynamic | proxy
    root: sites/blog          # optional, not for proxy: a subdirectory of public/
```

**Precedence for `server`:** environment variable, then file, then built-in default. A variable counts as set when it is non-empty (`PROXY` when it is defined at all), so `PROXY=false` overrides `proxy_protocol: true`. Existing environment-only deployments are unchanged. `routes` exist only in the file.

**Static and dynamic content.** Without `routes`, requests are served as before: dynamic routes first, then static files from `public/`. A route that matches host and path (`/blog` matches `/blog` and `/blog/x`, not `/blogger`) decides what may answer:
- `files` serves dynamic routes and then static files, `static` only static files, `dynamic` only dynamic routes (`+name` modules and scripts). An unanswered request is `51`.
- `root` makes the route serve `public/<root>/...`: the prefix is replaced by `root` (`/blog/post.gmi` becomes `sites/blog/post.gmi`; `/blog` becomes `sites/blog/`, which serves its `index.gmi`). Without `root` the path is unchanged and `path` only restricts which handler answers. With `root`, `{{path}}` in templates is the rewritten path. `root` and `path` may not contain `..`, reserved names (`+name`, `.styles.*`, `.matchers.*`, `.tmp-titan-*`) or the admin prefix, and are limited to letters, digits and `. _ ~ -`. Routes never expose reserved files and never shadow the admin panel, which is matched first. Titan is not affected by routes.

**Wildcard and catch-all hosts.** `routes[].host` accepts three forms:
| `host` | Matches | Applies to |
|---|---|---|
| `example.org` | that name (case-insensitive) | must be one of the served domains |
| `*.example.org` | exactly one extra label: `a.example.org` yes, `example.org` and `a.b.example.org` no | hosts not in `DOMAINS` |
| `*` | any host | hosts not in `DOMAINS` |
Wildcard and catch-all routes only apply to hosts that are not in `DOMAINS`; listed domains behave exactly as before. A request for an unlisted host is answered by the first matching `*.x` route, otherwise by the first matching `*` route (file order inside each group; the `path` prefix must match too). If no route claims it, the answer is still `53 Proxy request refused`. `*` must be the whole leftmost label; `**`, `a.*`, `*.*.x`, `*x.y`, IP addresses and ports after `*.` are rejected at startup. `DOMAINS` itself stays exact names, and Titan uploads only work on listed domains.
**Security:** a catch-all makes the server answer for any `Host` header, so do not put anything private in `public/` when you use one without a `path`, and prefer scoping it (`path: /public`). The admin panel only answers on listed domains: on an unlisted host a request under the admin prefix gets `53`, never the panel.
#### Default host (`_`)
`domains: [_]` (or `DOMAINS=_`) works like nginx `server_name _`: a request whose host is not a served domain and that no wildcard route claims is answered from `public/` (static files and dynamic routes) instead of `53`. It can be combined with names (`domains: [example.org, _]`, listed names behave as before) and may appear once. `_` is not a host name: it cannot be used as a route `host`.
- **Precedence for an unlisted host:** exact pass-through routes by SNI first, then `*.x` routes, then `*` routes, then the default host, otherwise `53`. Routes keep priority over the default host.
- **Limits:** the admin panel and Titan stay limited to the listed domains. On the default host a request under the admin prefix gets `51`, never the panel. Routes without `host` apply to listed domains only.
- **Security:** with `_` any `Host` header (and any IP address in the URL) is served from `public/`, so keep nothing private there.
- A server that only pass-through proxies needs no `_`: SNI-matched hosts are relayed before anything else.

**Reverse proxy (`type: proxy`).** The server forwards the request to a Gemini server (`gemini://`) that you list in the file and relays the answer. The upstream is the only server reachable, whatever the client sends.

```yaml
  - path: /gemlog
    type: proxy
    upstream: gemini://backend.internal:1965   # required: gemini://host[:port], no credentials, path, query or fragment
    send_proxy_protocol: none     # none (default) | v1 | v2: PROXY header sent TO the upstream
    proxy_fields: [client_ip]     # fields in that header (needs v1/v2); default [client_ip]
    tls_fingerprint: "AB:CD:..."  # SHA-256 pin of the upstream certificate
    tls_insecure: false           # true = no verification (excludes tls_fingerprint)
    timeout_ms: 10000             # connect + response header; 100..60000
    max_response_bytes: 10485760  # 1024..268435456
    idle_timeout_ms: 30000        # max time without bytes from the upstream; 1000..600000
    total_timeout_ms: 120000      # max time for the whole response; 1000..3600000, >= idle_timeout_ms
```
- **Request sent upstream:** `gemini://<upstream host[:port]>/<original path>?<original query>`. If it exceeds 1024 bytes the client gets `59`. Only that line is sent. The client certificate is not forwarded (TLS ends at this server) and the client address reaches the upstream only through `send_proxy_protocol`.
- **Incoming vs outgoing PROXY:** `server.proxy_protocol` (`PROXY`) makes this server accept a PROXY header from a load balancer in front of it. `send_proxy_protocol` makes it send one to the upstream, carrying the real client address (already resolved from the incoming header, if any), source port 0 and the upstream as destination. `proxy_fields` changes what it carries. The header is written before the TLS handshake. An unknown source address gives `PROXY UNKNOWN` (v1) or a LOCAL header (v2).
- **`proxy_fields`:** list (1 to 8 names, no duplicates) of what the PROXY header carries. Without it the header is exactly the one described above (`[client_ip]`). An unselected address is sent as the unspecified address of the upstream's family (`0.0.0.0` or `::`) and an unselected port as 0. TLVs are written in a fixed order (`0x02`, `0x20`, `0xE0`) whatever the list order, and a TLV is left out when its value is unknown (for example no SNI, or no client certificate).

  | Field | Header content | v1 |
  | --- | --- | --- |
  | `client_ip` | source address | yes |
  | `client_port` | real source port of the client | yes |
  | `sni` | `PP2_TYPE_AUTHORITY` `0x02`, lowercase server name sent by the client | no |
  | `tls_version` | `PP2_TYPE_SSL` `0x20` with sub-TLV `0x21` (`TLSv1.3`) | no |
  | `tls_cipher` | `PP2_TYPE_SSL` `0x20` with sub-TLV `0x23` (cipher name) | no |
  | `client_cert_cn` | `PP2_TYPE_SSL` `0x20` with sub-TLV `0x22` (certificate CN, cut at 255 bytes) | no |
  | `client_cert_fingerprint` | custom TLV `0xE0` (application range, not a standard type): SHA-256 of the client certificate as 64 uppercase hex characters, no colons | no |

  With `send_proxy_protocol: v1` only `client_ip` and `client_port` are allowed (v1 has no TLVs). The `0x20` TLV carries `client` flags `0x01` (SSL) plus `0x02` when a client certificate was presented, and `verify` = 1 because this server does not validate client certificates against a CA: the upstream must not treat them as verified. Fingerprint and CN are sent only to the upstream you configured and are never logged. Only list the fields the upstream needs.
- **TLS verification:** by default the upstream certificate is checked against the system CAs, including the host name. Gemini servers are usually self-signed, so pin them: `tls_fingerprint` accepts a connection only if the SHA-256 fingerprint of the certificate presented equals the pin (compared in constant time). This is trust-on-first-use made explicit and is the recommended mode: `openssl s_client -connect host:1965 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`. `tls_insecure: true` turns verification off completely and logs a warning at startup; use it only on a trusted network. No client certificate is presented to the upstream.
- **Limits and errors:** a failure to connect, a TLS or pin failure, a timeout, an invalid answer (it must start with a status `10` to `69`, `<STATUS> <META>\r\n`, at most 1029 bytes) or an unreachable upstream answers `43 Upstream unavailable` without detail. More than 64 requests in flight to upstreams answer `41`. Header wait is `timeout_ms`, an upstream silent for `idle_timeout_ms` (default 30 s) is cut, a whole response is cut after `total_timeout_ms` (default 120 s; raise it for large downloads), and a body larger than `max_response_bytes` is cut (the status line was already sent). A client that disconnects closes the upstream connection.
- **SSRF and loops:** only the listed upstreams can be reached, the client never chooses host or port, and redirects (`3x`) are relayed to the client, never followed. Startup rejects an upstream that is this server (same port and one of your domains or a loopback address). A cycle through two servers that proxy to each other cannot be detected; the cap of 64 upstream requests bounds it, so do not configure one.
- **Logs:** one line per proxied request with host, path (no query), upstream `host:port` and status. The generic `Requested:` line is not written for proxy routes. The query, client certificate details and upstream error text are never logged.

### TLS pass-through (`tls_mode: passthrough`)
A `type: proxy` route with `tls_mode: passthrough` does not terminate TLS. The server reads the TLS ClientHello, takes the SNI (server name) from it and, when a pass-through route matches, relays the raw TLS stream to the upstream. The client then talks TLS to the upstream directly, so the upstream's certificate is what the client sees and the client certificate reaches the upstream untouched. The ClientHello is replayed to the upstream byte for byte.
```yaml
routes:
  - host: "*.capsules.example"          # exact name, *.x or * (required)
    type: proxy
    tls_mode: passthrough
    upstream: gemini://backend.internal:1965
    send_proxy_protocol: v2             # optional PROXY header, written before the ClientHello
    proxy_fields: [client_ip, client_port, sni]
    timeout_ms: 10000                   # connect timeout
    max_request_bytes: 16777216         # client -> upstream, includes the ClientHello; 1024..536870912
    max_response_bytes: 10485760        # upstream -> client
    idle_timeout_ms: 30000              # no bytes for this long closes the connection; 1000..600000
    total_timeout_ms: 120000            # whole connection; 1000..3600000, must be >= idle_timeout_ms
```
- **When to use it:** when another Gemini server must keep its own certificate and see the client certificate, for example capsules for other domains behind one port. Routing is only by host (SNI): there are no path rules, `path`, `root`, `tls_fingerprint` and `tls_insecure` are rejected for a pass-through route, and so are the `proxy_fields` that need a terminated session (`tls_version`, `tls_cipher`, `client_cert_cn`, `client_cert_fingerprint`). `sni`, `client_ip` and `client_port` work.
- **Which connections are relayed:** a host that is in `DOMAINS` always terminates here. Otherwise the best matching host pattern decides: exact name, then `*.x` (exactly one label), then `*`, first in file order inside each group. If that route is pass-through the connection is relayed; if it is a normal route, or nothing matches, TLS is terminated here as usual (unlisted hosts still get `53` unless a wildcard route serves them). A pass-through host cannot be a served domain and cannot be used by another route. No operator certificate is required for a proxy-only server: the server generates a self-signed one at startup for the connections it terminates itself (a non-matching SNI, answered `53` or by the default host). It is never shown for pass-through hosts, which keep the upstream certificate.
- **No or invalid SNI:** a client without SNI (or with an IP address as server name) can only match a `*` route. Without one it is terminated here as before.
- **Incoming PROXY:** with `server.proxy_protocol` the incoming PROXY header is read first (same trust rules), then the ClientHello. The upstream header carries the real client address and port from the incoming header.
- **Errors:** TLS has not started, so there is no Gemini status. An unreachable upstream, a timeout, a cap or an invalid ClientHello just closes the connection. The ClientHello must arrive within 10 s and fit in 20 KiB over at most 8 TLS records, otherwise the connection is closed. Idle connections are cut after `idle_timeout_ms` (default 30 s), a whole connection after `total_timeout_ms` (default 120 s, so a download longer than that needs a larger value), and at most 256 connections peek or relay at once. While any pass-through route exists, every new connection (including ones for terminated hosts) holds one of those 256 slots until its ClientHello is read (up to 10 s), so 256 slow connections can make the server refuse others for that time. When no pass-through route exists the server runs exactly as before.
- **Security:** the upstream is always the one in the file (the client never chooses it) and the proxy-loop check applies. This server cannot inspect or log the relayed traffic; logs have the SNI, upstream and reason, never payload, certificates or fingerprints. The upstream sees the client certificate but this server does not validate it, as everywhere else.
### TLS certificate reload
The server key and certificate live in `/etc/gms/certs` by default (`TLS_KEY` / `TLS_CERT` override each path). When neither file exists at startup the server generates a self-signed ECDSA P-256 certificate (valid 10 years, subject and SAN from `DOMAINS` plus `localhost`, `127.0.0.1`, `::1`), writes the key with mode `0600` and the certificate with `0644`, and logs `No TLS certificate found: generated a self-signed one (key: ..., cert: ..., SHA-256 ..., expires ...)`. Gemini clients trust it on first use only. Keep the directory on a persistent volume so the same pair (and fingerprint) is reused on every start; delete both files to regenerate. If only one of the two files exists the server refuses to start rather than overwrite it. A missing pair is generated only at startup, never during reload.

When the files named by `TLS_KEY` / `TLS_CERT` change, the server loads the new pair without a restart. Connections already open keep working with the certificate they negotiated; new connections get the new one. It works in normal mode (the server's secure context is replaced) and with `PROXY=true` (each connection is built from the current options). An expired or not-yet-valid certificate is still applied (Gemini clients trust on first use) but logs a warning at startup and on reload. Look for `TLS certificate reloaded (expires ..., SHA-256 ...)` in the log; only the public certificate's expiry date and fingerprint are logged, never the key.

- **Detection**: every `TLS_RELOAD_INTERVAL_MS` the server reads both files and compares a SHA-256 digest of their contents. `fs.watch` was not used: it fails on single-file bind mounts and after atomic replacement by `rename` (which is how most tools and `certbot`-style hooks replace files). Reading the paths each time handles in-place edits, rename replacement and symlink swaps. `TLS_RELOAD_INTERVAL_MS=0` turns it off.
- **Validation**: before use, the certificate must parse as X.509, the key must parse (unencrypted) and match the certificate, and Node must accept the pair. Otherwise the previous certificate stays in use and one warning (`TLS certificate change ignored, keeping the previous one: <reason>`) is logged per distinct bad state. The reason never includes key contents.
- **Key and certificate updated at different times**: a changed pair that does not validate is retried 3 times, 1 s apart, without warning, and only then reported. Fixing the second file later is detected as a new change and applied.
- **Startup**: missing files no longer stop the server (a pair is generated, see above); existing but invalid files, an unwritable certificate directory or only one of the two files still do (`TLS error: ...`). File permissions are never modified; keep `server.key` readable only by the server user.
- **Containers**: a bind mount of a single file (`./server.crt:/app/server.crt`) pins the inode seen in the container. Editing the file in place is seen, but replacing it by rename on the host (new inode) is not. Mount the directory that holds the files instead and point `TLS_KEY` / `TLS_CERT` into it:
  ```yaml
  volumes:
    - ./certs:/etc/gms/certs:z
  ```
  When using podman/docker, replace the files in the host directory (for example `mv new.crt certs/server.crt`).

### PROXY Protocol Mode

**Runtime Compatibility**:
- ✅ **Node.js**: Full support for PROXY protocol
- ⚠️ **Bun**: Limited support due to TLSSocket implementation
- ❓ **Deno**: Likely works but untested

**Recommended setup**: Use Node.js when PROXY mode is needed.

When `PROXY=true`, the server accepts PROXY protocol headers and extracts the real client IP, then establishes TLS with full mTLS support.

Flow: `TCP → PROXY header → TLS handshake → Gemini request`

The server:
1. Receives TCP connection
2. Parses PROXY protocol header (v1 or v2) to get real client IP/port
3. Establishes TLS over the socket
4. Processes Gemini requests with client certificate support

Example with HAProxy:

```haproxy
frontend gemini_frontend
    bind *:1965
    mode tcp
    default_backend gemini_backend

backend gemini_backend
    mode tcp
    server gemini1 127.0.0.1:1966 send-proxy-v2
```

Run with Node.js:
```bash
PROXY=true npm run start
```

Or with Docker (already configured):
```bash
docker compose up -d
```

### Docker Compose

The compose file mounts `./config/certs` at `/etc/gms/certs`, writable. Create it with `mkdir -p config/certs` and make it writable by uid 1000 (see [Rootless container](#rootless-container)). On first start the server generates a self-signed pair there and reuses it afterwards; to use your own, put `server.key` and `server.crt` in that directory. The directory is inside `./config` because the container runtime cannot create a mount point below the read-only `./config:/etc/gms:ro` mount (`mkdir /etc/gms/certs: Read-only file system`); if you do not mount `./config`, you can mount `./certs:/etc/gms/certs:z` instead. To enable MongoDB authentication, set `MONGO_USER` and `MONGO_PASS` in an uncommitted `.env` file next to `compose.yml`.

The `compose.yml` file defines:

- MongoDB service with persistent volume
- Gemini server connected to MongoDB
- Private network for secure communication

The `gemini` service is hardened: it runs as a non-root user, with `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]` and `no-new-privileges`. `./config` is mounted at `/etc/gms` read-only for the [configuration file](#configuration-file); put your `config.yml` there (the repository's `config/` folder holds `config.example.yml`; copy it to `config/config.yml`).

### Rootless container
The image never runs as root. `Containerfile` creates `/app/public`, `/etc/gms` and `/etc/gms/certs` (declared as a `VOLUME`, so it is writable even with `read_only: true`, but an anonymous volume is lost with the container: mount a directory or named volume to keep the certificate) owned by the base image's `node` user (uid/gid `1000`) and ends with `USER node`. The server listens on port 1965 (not privileged), so no capability is needed (`cap_drop: [ALL]`).
- **Writes:** the server writes only to `public/` (uploads, edits, the import work folder `public/.tmp-titan-import`) and, for dynamic scripts, to `/tmp`. Backup and import stream through pipes and use nothing else. That is why the root file system can be read-only (`read_only: true`) with a `tmpfs` on `/tmp`. Keep `./public` writable. The only other write is the generated certificate pair, once, in `/etc/gms/certs` on the first start.
- **Bind-mount ownership** is up to you, because the container user is uid 1000:
  - Docker: `chown -R 1000:1000 public config/certs`. A key you provide must be readable by uid 1000 (`chown 1000:1000 config/certs/server.key` or `chmod 644`).
  - Rootless podman: your host user is root inside the user namespace, so uid 1000 is a sub-uid. Either `podman unshare chown -R 1000:1000 public config/certs`, or run with `--userns=keep-id:uid=1000,gid=1000` so your own uid maps to 1000 and no chown is needed.
  - Keep `:z` (SELinux relabel) on every bind mount, as in `compose.yml`. The config directory is mounted read-only (`:ro,z`); the certificate directory must stay writable for the generated pair.
- **Named volumes** inherit the ownership of the image folders, so they work without any chown.
- If you change the user (`user:` in compose), keep `/app/public` writable by it.
- `python3`, `bash`, `zsh`, `tar` and `xz` stay installed for dynamic scripts and backup.

## Titan uploads
The prefix `admin` here and in the sections below is the default of `ADMIN_PATH`; use your value if you changed it.

Titan (`titan://`, same port as Gemini) uploads or replaces files in `public/`.
Request: `titan://host/path;mime=TYPE;size=N;token=TOKEN` + CRLF, followed by exactly `N` bytes.
`size` is required; `mime` and `token` are optional (percent-encode special characters in the token, e.g. `+` as `%2B`) (`mime` is informational: the served type comes from the extension).
Intermediate directories are created. Files are written to a temporary file and renamed, so a failed upload never leaves a partial file.
It also works with `PROXY=true`.

Authentication: a client certificate whose SHA-256 fingerprint is in `ADMIN_CERT_FINGERPRINTS` (or stored from `/admin/users`), or `token=` equal to `ADMIN_TOKEN`.
Capabilities: a certificate also needs the capability of what it uploads, otherwise the answer is `61 Not authorised`. Plain Titan needs `titan.upload`, `/admin/view/<path>` needs `files.write` and `/admin/import` needs `import.apply` (see the role table under Users). The token is not a role: it keeps plain upload only. The capability is checked again just before the file is committed, so a role changed or revoked during a long upload aborts it with `61`.

### Titan and code files
A target with a code name (`+name`, `.styles.*`, `.matchers.*` in any segment, plain or under `/admin/view/`) is accepted only from a certificate whose fingerprint is in `ADMIN_CERT_FINGERPRINTS` (root) while `ADMIN_CODE_EDIT` is on. Stored administrators of any role, the token and a switch set to `false` get `50 Path not allowed` (the attempt is audited as `code-denied`). Titan cannot ask for a confirmation, so a root certificate is the authorisation; successes are audited as `titan-code-write` with the path. `.tmp-titan-*` and `/admin/...` stay forbidden for everyone. The root check is repeated just before the commit.
### Titan on the raw view (`/admin/view/<path>`)
`titan://host/admin/view/<path>` writes `public/<path>`, so a client that edits the raw page over Titan (for example Lagrange) saves the file it is showing. The rules differ from plain Titan:
- Certificate only. `token=` is ignored (and never rate-limited): without a certificate the answer is `60`, with a certificate that is not an administrator `61`. `/admin` must be enabled (otherwise `50`).
- Same confinement and limits as plain Titan (`TITAN_MAX_SIZE`, timeouts, concurrency, atomic write, no symlinks). Route and code files (`+name`, `.styles`, `.matchers`) only for root, see above. A missing file is created. The bytes are written verbatim; `mime` is accepted and ignored.
- Success answers `30 gemini://host/admin/view/<path>`; the audit log records `titan-view-write` with the path.
- `<path>` may not start with `admin` (any case): that content would never be served, so it answers `50`.
- `titan://host/admin/import` and `titan://host/admin/import/<name>.tar.xz` stage a site archive (see Import below). Certificate only, token ignored, size limit `IMPORT_MAX_SIZE`. `<name>` must match `[A-Za-z0-9._-]{1,100}.tar.xz` and is never used on disk.
- Every other Titan path under `admin` (`/admin`, `/admin/files/...`, `/admin/import/<anything else>`, any case such as `/ADMIN/...`) answers `50` and writes nothing.

| Status | Meaning |
|--------|---------|
| `30 gemini://host/path` | Uploaded; redirect to the resource |
| `59` | Malformed request, invalid path, size over `TITAN_MAX_SIZE` (`IMPORT_MAX_SIZE` and a size of 0 on `/admin/import`), body longer/shorter than `size`, import body that does not start with the xz signature |
| `60` / `61` | No credentials / credentials not authorised |
| `50` | Titan disabled, or path not allowed (code names unless root with `ADMIN_CODE_EDIT`, symlinks, directories, any `/admin/*` path other than `/admin/view/<path>`, `/admin/import` and `/admin/import/<name>.tar.xz`; import disabled with `IMPORT_ENABLED=false`) |
| `53` | Domain not allowed |
| `40` | Storage failure or body timeout; on `/admin/import` also an import already running or another upload in progress |
| `44` | Too many uploads in progress, or too many failed tokens from your address |

Examples:

```bash
# Bundled client (token read from the environment, never printed)
TITAN_TOKEN=... node scripts/titan-client.ts titan --host localhost --port 1965 \
  --path /notes/hello.gmi --file ./hello.gmi
# With a client certificate and through a PROXY v2 header
node scripts/titan-client.ts titan --path /img/logo.png --file ./logo.png --mime image/png \
  --cert client.crt --key client.key --proxy v2
# Without a client
{ printf 'titan://localhost/hello.gmi;mime=text/gemini;size=%s;token=%s\r\n' "$(wc -c < hello.gmi)" "$TITAN_TOKEN"; cat hello.gmi; } \
  | openssl s_client -quiet -connect localhost:1965
```

A client certificate fingerprint: `openssl x509 -in client.crt -noout -fingerprint -sha256`.

## Admin panel (/admin)
The URL prefix is `ADMIN_PATH` (default `admin`); every `/admin` below means `/<ADMIN_PATH>`.
A CMS in plain gemtext (no forms: it uses status `10`/`11` input prompts and links). The UI follows `LANGUAGE` (Spanish if it starts with `es`, English otherwise).
- Access is by client certificate only: its SHA-256 fingerprint must be in `ADMIN_CERT_FINGERPRINTS` or stored as an administrator (see Users). There is no login, no token prompt, no session and no session id in any URL (a few action links carry the target of that action, such as a file path, a stored-administrator id or a rejected certificate's fingerprint prefix; none of them grants access). Open `gemini://host/admin`.
- Without a certificate `/admin` answers `60`; with a certificate that is not an administrator, `61`. Many clients create a certificate on their own after a `60` and retry, so the second answer you see is `61`, not a prompt. Without valid fingerprints in `ADMIN_CERT_FINGERPRINTS` `/admin` is disabled (`50`, "set ADMIN_CERT_FINGERPRINTS"); `ADMIN_TOKEN` alone does not enable it.
- `ADMIN_TOKEN` applies to plain Titan only. Titan keeps both methods (token or authorized fingerprint) and the failed-token rate limit (5 wrong tokens in 60 s from one address answer `44`).
- Upgrading from the token-login version: that version stored sessions in the MongoDB collection `admin_sessions`. Nothing uses it any more; remove it with `db.admin_sessions.drop()` if it exists.
- With `PROXY=true` the certificate still comes from the TLS session terminated by this server, so it works the same (the proxy must pass TCP through untouched).
- Routes (two for files, one convention):
  - `files/<dir>/` lists a directory and shows its metadata (modified, counts, sizes). The listing has no "view raw" links; open the file to get them.
  - `files/<file>` shows a file: size, modified, MIME, a preview (text, up to 64 KiB) and actions (replace, append, rename, delete, view raw, open on the site).
  - `view/<path>` is the raw file (linked from the file page only). Text that is valid UTF-8 and up to 1 MiB is sent as `text/plain` with control characters stripped; anything else (binary, other encodings, larger files) is sent byte for byte with its extension MIME (`text/*` or unknown types as `application/octet-stream`).
  - `/admin/raw/...` and `/admin/dl/...` no longer exist and answer `51 Not Found`.
  - `do/<write|append|mkfile|mkdir|mv|rm>/<path>` actions, `comments` (list/delete MongoDB comments), `status` (non-sensitive server info), `backup` (site archive), `import` (tar.xz import), `stats`, `log` (last 100 write actions), `users`, `logs`, `whoami`, `help` (Titan examples and the role table).
- Text typed into a prompt is limited by the 1024-byte Gemini URL (use `\n` for a new line and `\\` for a backslash). Use Titan for longer content and binaries. Deleting requires typing the name; only files and empty directories can be deleted; `mv` never overwrites.
- Layout: every page has a heading, a "signed in" line, breadcrumbs, grouped sections and the same navigation block at the end. Directories are listed first, with a text icon and human-readable sizes. After an action the target page shows a result line (`✔ ...`, driven by a fixed `?done-<action>` redirect query).
- Lagrange: the raw page (`/admin/view/<path>`) can be edited from Lagrange's own Titan editor; saving sends `titan://host/admin/view/<path>` with your client certificate and replaces the file. Lagrange must be using the certificate of an administrator for that site.
- `/admin` takes priority over any `public/admin` content, so a root `admin` entry in `public/` is never served. If one exists (for example left over from an old test), the root listing shows it marked `⚠ shadowed` with a warning, and the warning also appears on `files/admin...` pages. You can still view and delete it, but `write`, `append`, `mkfile`, `mkdir` and `mv` onto `admin...` answer `50`, and Titan on `/admin/view/admin/...` answers `50 Path not allowed`.

### Users (`/admin/users`)
Administrators besides the ones in `ADMIN_CERT_FINGERPRINTS` live in the MongoDB collection `admins` (`label`, `fingerprint` unique, `createdAt`, `createdBy`; at most 50).
- Fingerprints from the environment are shown as `root (env)`; they cannot be removed from the panel and are never stored.
- Add: prompt `<fingerprint> <role> [label]` (colons accepted, the role is required). Duplicates, invalid fingerprints and invalid roles are refused (`59`). Change a role: `do/urole/<id>` asks for `<role>`. Remove: type the label to confirm. Nobody can change or remove their own entry.
- Without MongoDB only the `root (env)` administrators exist. The users page lists them, says so, and shows no add, approve, role or remove links.
- Stored administrators only work while `ADMIN_CERT_FINGERPRINTS` has at least one valid fingerprint, so the system can never end up with zero administrators.
- Every stored administrator has a role (below). Entries stored before roles existed have no `role` field and are read as `admin`; nothing is rewritten in the database.
- Rejected certificates (`61` on `/admin` or on Titan to `/admin/view`) appear in a memory-only list of at most 20 entries, as the first 16 hex characters (64 bits) only, with an "approve" link that asks you to type `<16 hex> <role> [label]`. Approval is never automatic, the typed prefix must equal the listed one, a prefix that matches no entry or more than one entry is refused, and shorter prefixes are not accepted. Neither the full fingerprint nor the prefix is written to the logs: the `/admin/do/uapprove/<prefix>`, `udel/<id>`, `urole/<id>` and `cdel/<id>` segments are logged as `[redacted]` (the add/remove audit lines carry labels only). Caveat: anyone can make a certificate appear in that list, so approve only after checking the prefix with the owner by another channel. (Previously 8 hex / 32 bits; 16 hex was chosen over typing the full 64 because it keeps the prompt short while making a crafted prefix collision infeasible.)
- Roles are fixed in the code. `root` exists only for fingerprints in `ADMIN_CERT_FINGERPRINTS` (compared in constant time) and cannot be stored or assigned; a stored `root` or unknown role value gets no capabilities. Capabilities:

| Capability | Allows |
|------------|--------|
| `files.read` | `files/` listing and pages, raw `view/` |
| `files.write` | `write`, `append`, `mkfile`, `mkdir`; Titan on `/admin/view/<path>` |
| `files.delete` | `rm`, `mv` (rename) |
| `titan.upload` | Plain Titan upload with a certificate |
| `comments.moderate` | `comments` list and delete |
| `stats.view` | `stats` and `status` |
| `logs.view` | `logs` (live, history, find) and the action log `log` |
| `backup.create` | `backup` |
| `import.apply` | `import` (Titan import upload, preview, apply, discard, import backups) |
| `maintenance.toggle` | `maintenance` |
| `users.manage` | `users` and `do/uadd|udel|uapprove|urole` |
| `code.write` | Reserved for `root` (no role but `root` has it) |

| Role | Capabilities |
|------|--------------|
| `root` | all 12 |
| `admin` (default for stored entries) | all except `code.write` |
| `operator` | `files.read`, `stats.view`, `logs.view`, `backup.create`, `import.apply`, `maintenance.toggle` |
| `editor` | `files.read`, `files.write`, `files.delete`, `titan.upload`, `comments.moderate` |
| `viewer` | `files.read`, `stats.view` |

- Without the capability a section or action answers `61 Not authorised` (the capability is not named), and its links are not shown. Every page shows `role: <name>`; `/admin/whoami` lists your role and capabilities (never the fingerprint); `/admin/help` lists the table above.
- Assignment rules, enforced in the service: `root` may assign any stored role and manage any stored entry. A stored administrator with `users.manage` (`admin`) may only assign roles that are a strict subset of its own capabilities and contain neither `users.manage` nor `code.write` (`editor`, `operator`, `viewer`), and may only change or remove entries whose current role also qualifies. Creating, changing or removing an `admin` entry needs `root` (this is stricter than before roles: a stored admin could previously add or remove any admin). `root` can never be assigned.
- Changes apply at once in this process (other instances after `ADMINS_CACHE_TTL_MS`). A live log stream closes within `LOGS_REAUTH_MS` after its role loses `logs.view`.
- The list is cached for `ADMINS_CACHE_TTL_MS`. If MongoDB fails or times out (1.5 s), stored administrators are rejected (`61`) until it recovers; `ADMIN_CERT_FINGERPRINTS` administrators keep working. Adding or removing administrators answers `40` while MongoDB is down.

### Code files (root only)
Only root administrators (fingerprints in `ADMIN_CERT_FINGERPRINTS`, certificate only) may create, edit, append to, rename, move and delete route and code files: `+name.<ext>`, `.styles.*` and `.matchers.*`. Everyone else, stored administrators of every role included, never sees them in listings and cannot read or change them; the switch `ADMIN_CODE_EDIT=false` (config `admin.code_edit`) turns the feature off for root as well. These files run with the server's privileges: `+name` modules are imported on every request when their mtime changes, `.styles.*` when rendering, and `.matchers.*` only at server start (restart to apply). The file page shows this warning.
- Confirmation: `write`, `append` and `mv` on a code name (or a move onto one) need the typed input to start with the base name of the file being changed, then `\n`, then the content or destination, for example `+x.ts\nexport default () => "hi";`. A missing or wrong first line answers `59` and changes nothing. `rm` asks for the file name, with a warning. `mkfile` with a code name does not create anything by itself: for root it redirects (`30`) to the `write` prompt of that name (which asks for the confirmation above); for everyone else, or with the switch off, it answers `50` with a specific message ("only a root administrator" / "code editing is disabled") and audits `code-denied`. Moving a directory that holds code files needs root as well.
- Creating `+x.ts` from the panel (root): in a folder listing choose "New code file (root)" (shown only to root with the switch on) or `do/mkfile/<dir>`, and type just `+x.ts` on one line. The prompt carries the warning that the file runs with the server privileges, and typing the name is the confirmation: the file is created empty (parents included) and audited as `code-write` (path only). It never overwrites: if the file exists the answer is `59 Already exists, not overwritten` and its content is untouched. Fill it afterwards with `write` (`+x.ts\nexport default () => "hi";`) or append. Over Titan: `node scripts/titan-client.ts titan --host HOST --path /+x.ts --file ./x.ts --cert client.crt --key client.key` (no confirmation; the root certificate is the authorisation).
- `tmp.js` versus `+tmp.js`: only names that start with `+` (and `.styles.*`, `.matchers.*`) are code. `tmp.js`, `tmp.mjs`, `tmp.ts`, `tmp.py`, `tmp.sh` or `ejemplo.js` are normal files: any administrator with `files.write` (editor included) creates them with `mkfile`, `write` or Titan, and the server serves them as static files (`application/javascript` for `.js`/`.mjs`) and never executes them. A stored administrator who tries `+tmp.js` gets a `50` whose text says that code files are root only and that `tmp.js` is a normal file.
- Diagnosing a `50`: (1) `/admin/whoami` must say `root` (fingerprint in `ADMIN_CERT_FINGERPRINTS`; stored administrators and the token are never root); (2) `ADMIN_CODE_EDIT` must not be `false`; (3) look for `code-denied` in `/admin/log` (path only). The panel names the cause; Titan always answers `50 Path not allowed`. The help page (`/admin/help`) repeats this for root.
- Audit actions: `code-write`, `code-append`, `code-move`, `code-delete`, `titan-code-write` and `code-denied` (path only, no content, never a fingerprint).
### Maintenance mode (`/admin/maintenance`)
Turns the whole site into a single page, `# 🚧 En mantenimiento 🏗️`, answered as `20 text/gemini` for every path except `/.well-known` (and anything under it), `/robots.txt`, `/favicon.txt` and `/security.txt`, which are served normally so crawler rules, capsule icons, certificate checks and security contacts keep working (only these exact root paths; `/sub/robots.txt` is in maintenance). The mode is switched on and off only from this panel page (`/admin/do/maintenance/on` and `/admin/do/maintenance/off`, each recorded in the admin log): there is no environment variable or config file option. The panel itself and Titan stay available so you can keep working on the site. It lives in memory: restarting the server ends maintenance mode. It covers static, dynamic and proxied (TLS-terminating) routes; pass-through routes are not affected because this server never sees those requests. Clients and crawlers may cache a `20` page, so keep maintenance windows short.
### Statistics (`/admin/stats`)
Text charts for the last 24 hours (default), 7 days (`/admin/stats/7d`) and 30 days (`/admin/stats/30d`); any other period answers `51`. Everything is gemtext with preformatted blocks (Unicode bars `█▉▊▋▌▍▎▏` and sparklines `▁▂▃▄▅▆▇█`) because they work in every client, with no image route or extra dependency.
- Measured per UTC hour: public requests, status codes, errors (status 40 and above, or no reply), bytes sent, size histogram of `20` replies (`<1K`, `<10K`, `<100K`, `<1M`, `<10M`, `>=10M`), Titan uploads and bytes. Per day: the routes answered `20` (path only, never the query; at most 300 distinct per day, the rest go to `(other)`; `51` replies are grouped as `(not found)`) and unique clients. Process: RSS, heap and CPU % sampled every 60 s (last 24 h, kept in memory).
- `/admin` traffic (including Titan writes to `/admin/view`) is counted in one separate counter and left out of the charts. The stats pages themselves are never counted, so reading them does not change the numbers.
- Unique clients are the first 8 bytes of an HMAC-SHA256 of the client address with a random key generated at startup. Only the hashes are kept, in memory, at most 5000 per day (beyond that the page shows "≥"). They are never persisted and no address is ever stored or shown; the keyed hash cannot be matched across restarts. For 7d and 30d the figure is the sum of the daily counts, so a client seen on two days counts twice.
- **Top client addresses:** the page lists the 10 addresses with the most requests (bar chart, same period as the rest; Titan requests count, panel requests do not). These are real IP addresses (the address resolved from the PROXY header when `PROXY` is on), kept only in memory, at most 5000 per day (addresses already tracked keep counting past the cap). They are never written to MongoDB or to logs, and a restart empties the list, so it covers the time since the last start. The unique-client counter above still uses only hashes.
- With MongoDB, hourly counters and the daily route tables (top 100 routes, as `[route, count]` pairs) are written every 60 s to the `stats` collection (TTL index on `hour`, `STATS_RETENTION_DAYS`) and loaded on startup; client hashes are not written, only the daily count. If MongoDB fails, the collector keeps working in memory only (one warning in the log) and retries the pending counters. Without persistence the counters restart from zero.

### Backup (`/admin/backup`)
`/admin/backup` shows file count and size of `public/`, the reserved files, skipped symlinks and the limits, with a link to `/admin/backup/public-YYYY-MM-DD.tar.xz` (UTC date). The download answers `20 application/x-xz`. The name in the URL must match `public-YYYY-MM-DD.tar.xz`, otherwise `51`. It is also linked from the dashboard, the navigation block, the root Files listing and the help page.
- What is included: everything under `public/`, including the reserved `+route` files and `.styles`/`.matchers` modules (the site source code, so keep the archive private). Symlinks are never followed or stored (they are counted on the page) and in-flight uploads (`.tmp-titan-*`) are left out.
- How: the server lists the files with `lstat` and pipes them through the system `tar` and `xz` (fixed arguments, no shell, `PATH` and `LC_ALL=C` as the only environment). Nothing is written to disk; the archive streams to the client with backpressure. The `20` header is sent with the first compressed chunk, so a missing `tar`/`xz` answers `40`. The container image installs both (`apk add ... tar xz` in the `Containerfile`); on a bare host they must be in `PATH`.
- Limits: `BACKUP_MAX_BYTES` (a source above it answers `50`; the compressed output is also capped, and the connection is dropped if exceeded), `BACKUP_TIMEOUT_MS`, and `BACKUP_CONFIRM_BYTES`: above it the first request answers `10` with the size and the download starts after you answer `yes` (anything else is `59`). Trees with more than 100000 entries or deeper than the file limits answer `50`. One backup runs at a time; a second request answers `40`.
- Failure after the header was sent (timeout, cap, tar/xz error) closes the connection without a clean end, so the client sees a truncated download. If the client disconnects, both `tar` and `xz` are killed. Each backup is audited (`backup`) and logged with counts only (no names or fingerprints).
### Import (`/admin/import`)
Imports a `tar.xz` site archive, such as one made by `/admin/backup`, into `public/`. It is certificate only and never deletes anything.
- Flow: 1) upload with Lagrange (Titan to `titan://host/admin/import`) or `node scripts/titan-client.ts titan --path /admin/import --file site.tar.xz --cert client.crt --key client.key`; success answers `30 gemini://host/admin/import`. 2) Open `/admin/import`: the preview shows the short hash (first 8 hex of the archive SHA-256), file and directory counts, how many files are overwritten or created, what is skipped and why, and any conflicts. 3) Choose apply and type `import <sha8>`; anything else answers `59` and changes nothing. The confirmation is tied to that exact upload. 4) The result is shown on the page and redirects to `/admin/import?done-iapply`. No id or secret appears in any URL. "Discard" deletes the waiting archive.
- Accepted content: regular files and directories (ustar, GNU long names, pax headers). Anything else makes the whole archive invalid and nothing is applied: symlinks, hard links, devices, FIFOs, sparse files, unknown entry types, absolute paths, `..`, `.` or empty segments, backslashes, control or bidirectional characters, invalid UTF-8, paths over 512 bytes, names over 255 bytes, depth over 10, duplicate paths, file/directory clashes inside the archive, bad checksums or sizes, extra data after the end of the archive, and truncated tar or xz data.
- Skipped, but the rest still applies (the preview lists them with a reason): reserved route files (`+name`, `.styles.*`, `.matchers.*`, in any path segment), the `admin` folder at the root (any case; `/admin` always wins over it, so it would never be served), and `.tmp-titan-*` temporary files. A skipped directory skips everything below it. With `IMPORT_ALLOW_ROUTE_FILES=true` the reserved route files are applied instead, but only when the administrator who previews and applies is root and `ADMIN_CODE_EDIT` is on (read the risk in the variable list; the page shows a warning only then; the preview is recomputed when the effective permission differs). The root `admin` folder and `.tmp-titan-*` are never applied. Imported `.matchers` modules are loaded at startup, so restart the server to use them.
- Conflicts with the site (an archive file over an existing directory, a directory over a file, a symlink in an existing path) make the archive `blocked`: the preview shows them and apply is refused.
- Limits and bombs: `IMPORT_MAX_SIZE` for the upload (over it answers `59`, as does an empty body), a body that does not start with the xz signature answers `59`, and at most one upload or import runs at a time (`40`). The unpacked limit is `min(IMPORT_MAX_UNPACKED_BYTES, max(16 MiB, compressed size * IMPORT_MAX_RATIO))`. The declared file sizes are added up from the headers and rejected before any data is read; the total decompressed output, each file (`IMPORT_MAX_FILE_BYTES`), the entry count (`IMPORT_MAX_ENTRIES`) and the time of each pass (`IMPORT_TIMEOUT_MS`) are also capped. A violation marks the archive invalid (`TOO_BIG`, `RATIO`, `TOO_MANY`, `TIMEOUT`).
- How: the archive is decompressed by `xz` (fixed arguments, no shell, `PATH` and `LC_ALL=C` only) and read by the server's own tar parser; the system `tar` never extracts. The file is analyzed once (nothing is written) and, on confirmation, extracted again to a staging directory after its SHA-256 is checked against the confirmed one. If the client disconnects during either pass, `xz` is killed and the staging directory is removed.
- Merge only: files in the archive are written over existing ones and nothing is removed. "Replace everything" is not offered because deleting enlarges the damage of a wrong archive, and reserved files could not be restored exactly anyway. A merge plus the automatic backup is reversible.
- Pre-import backup: before the first change the server writes the current site as `tar.xz` (the same format as `/admin/backup`) to `public/.tmp-titan-import/backups/pre-import-YYYYMMDD-HHMMSS.tar.xz` (mode 0600). If the backup fails (over `BACKUP_MAX_BYTES`, timeout, `tar`/`xz` missing, a backup running) the import is refused with `40` and nothing changes. The newest `IMPORT_KEEP_BACKUPS` are kept. The page lists them with download links (`/admin/import/backup/<name>`, `20 application/x-xz`). To revert, import that backup again (merge), or restore it on the server; files that only the import created stay unless you delete them.
- Atomic apply and recovery: every step is written to a journal before it happens. Existing files are moved aside, new ones renamed into place, and any failure rolls everything back (`ROLLED_BACK`). If the server stops in the middle, the next startup replays the journal backwards. After the first rename the apply finishes or rolls back even if the client disconnects.
- Work directory: `public/.tmp-titan-import` (mode 0700, fixed). It is on the same filesystem as `public/`, so renames are atomic. The reserved `.tmp-titan-` prefix keeps it from being served, listed, written by Titan or the panel, or included in backups.
- Expiry and restart: a waiting archive is deleted after `IMPORT_STAGE_TTL_MS` (the page says so and apply answers `40`). Startup removes everything in the work directory except `backups/`, so a waiting archive does not survive a restart.
- Logs and audit: audit actions `import-upload`, `import-preview`, `import-apply`, `import-discard` and `import-failed` (path `-`). Log lines carry counts and error codes only, never entry names, content or fingerprints. Import uploads count as admin traffic in the statistics.
### Logs (`/admin/logs/`)
- `live`: `text/plain` stream with the last 50 lines and then new ones (batched every 250 ms). Limits: `LOGS_LIVE_MAX_CLIENTS` viewers in total and 1 per client address, otherwise `44`; the stream closes after `LOGS_LIVE_MAX_MS`, when the client is too slow, or when the certificate stops being an administrator or its role loses `logs.view` (checked every `LOGS_REAUTH_MS`, 30 s by default). Stop it by closing the connection or cancelling in your client.
- `history/<all|warn|error>/<page>`: 50 lines per page, newest first, up to page 200, with previous/next links. A text filter (case-insensitive substring, up to 64 characters) is passed as the query, or use `find`.
- Storage: stdout is unchanged. Entries also go to an in-memory ring (2000 lines) and, when MongoDB is connected, to the collection `logs` in batches every 2 s (queue capped at 1000, oldest dropped) with a TTL index of 7 days. Without MongoDB, history comes from the ring only.
- Every line is sanitized once when it is ingested: ANSI escapes and control characters become spaces, lines are cut at 500 characters, and `titan://` URLs, query strings, `token=` values, the `ADMIN_TOKEN` value and anything that looks like a certificate fingerprint (64 hex, colon-separated, or any run of 32+ hex digits) are replaced by `[redacted]`. Requests to `/admin/logs` are logged at debug level so viewing logs does not feed the logs.

Security notes: the tar.xz import is certificate only, validates the whole archive before writing, never extracts links or special files, and writes only after you type the confirmation (see Import); all paths are confined to `public/` (traversal, symlinks, `+name` route files and `.styles`/`.matchers` modules are refused); secrets are compared in constant time; tokens and certificate fingerprints are never logged (the admin log records the path, never the query; the full fingerprint is shown only to administrators on the Users page); uploads are size-limited, time-limited and capped at `TITAN_MAX_CONCURRENT` concurrent (2 per client address). Control characters are stripped from file content shown in `/admin/files` and `/admin/view`. Uploads and edits replace the target with a new file that keeps the permission bits of the old one (0644 for new files) and fsync the directory; `append` in `/admin` is serialized per file inside the process, so concurrent appends keep every line. With `PROXY=true` the client address (used for the Titan token rate limit and the per-address caps) comes from the PROXY header, so only expose the port to your trusted proxy and set `PROXY_TRUSTED_SOURCES`.

## Local demo with podman

The demo token is generated on your machine and passed only through the environment; nothing is committed.

```bash
export ADMIN_TOKEN=$(openssl rand -hex 24)   # Titan token; keep it out of git
export ADMIN_CERT_FINGERPRINTS=$(openssl x509 -in client.crt -noout -fingerprint -sha256 | cut -d= -f2)  # /admin access
cp -r public /tmp/gms-public               # the demo writes here, so use a copy
mkdir -p certs && podman unshare chown 1000:1000 certs   # generated certificate is stored here
podman unshare chown -R 1000:1000 /tmp/gms-public   # the image runs as uid 1000 (see Rootless container)
podman build -t gms .
podman network create gms-demo
podman run -d --name gms-demo-mongo --network gms-demo --network-alias mongo -v gms-demo-mongo:/data/db docker.io/library/mongo
podman run -d --name gms-demo --network gms-demo -p 1965:1965 -e DOMAINS=localhost -e MONGO_HOST=mongo:27017 \
  -e ADMIN_TOKEN -e ADMIN_CERT_FINGERPRINTS -v /tmp/gms-public:/app/public:z -v ./certs:/etc/gms/certs:z gms
echo "$ADMIN_TOKEN"                          # use it as token= in Titan; /admin needs --cert client.crt --key client.key
# Stop and clean up
podman rm -f gms-demo gms-demo-mongo && podman network rm gms-demo && podman volume rm gms-demo-mongo
```

Rootless podman: `./certs` must be writable by uid 1000 (`podman unshare chown 1000:1000 certs` as above, or add `--userns=keep-id:uid=1000,gid=1000` to `podman run`). The server generates the certificate on first start and reuses it afterwards; a key you provide must be readable by uid 1000. The import needs no extra volume: its work directory (`.tmp-titan-import`) lives inside the mounted `public/`.

`MONGO_HOST` turns MongoDB on (it stays off unless `MONGO_URL`, `MONGO_HOST` or `MONGO_ENABLED=true` is set); without it only the root fingerprints exist and stored admins with roles cannot be added.

Add `-e PROXY=true` (on another port) to test PROXY mode with `--proxy v1|v2` in `scripts/titan-client.ts`.

## Testing

```bash
npm run typecheck
npm test                      # unit tests; integration tests are skipped without MongoDB
podman run -d --rm --name gms-test-mongo -p 27018:27017 docker.io/library/mongo
TEST_MONGO_URL=mongodb://127.0.0.1:27018 npm test   # also runs the server in normal and PROXY modes (needs openssl)
podman stop gms-test-mongo
```
`tests/integration-static-stream.test.ts` covers static file streaming (64 MiB hash, memory, disconnect, stalled client, truncation, template cap).
`tests/integration-code.test.ts` covers the root-only code files (panel, Titan, import, switch off, every stored role, token).
The tests pass explicit `TLS_KEY` / `TLS_CERT` (generated with `openssl`), so they never touch `/etc/gms/certs`.

### Transfer benchmark
`scripts/bench-transfer.ts` measures large-file throughput (MiB/s), time to first byte, server CPU and memory. It needs no extra packages and runs on Linux (CPU and memory come from `/proc`). It generates a random file in a temp directory, starts real `node src/app.ts` processes and downloads `gemini://localhost/dl/big.bin` in three scenarios: `direct` (static file from `public/`), `passthrough` (a `tls_mode: passthrough` route to a second server) and `proxy` (a normal `type: proxy` route to a second server). Each runs on `loopback` and `throttled`, a built-in TCP throttle that limits download bytes/s and adds a one-way delay (no root or `tc`).
```bash
node scripts/bench-transfer.ts --label baseline --out bench/baseline.json --md bench/baseline.md   # save a baseline
node scripts/bench-transfer.ts --label after --out bench/after.json --compare bench/baseline.json  # re-run and show the change
node scripts/bench-transfer.ts --size-mib 100 --reps 3 --scenarios direct --networks loopback       # quick run
```
Options: `--size-mib` (default 200, max 255 because relays count TLS bytes against the 256 MiB `max_response_bytes` cap), `--throttled-size-mib` (64), `--reps` (5 measured runs), `--warmup` (1 discarded run per cell), `--scenarios`, `--networks`, `--rate-mib` (25) and `--latency-ms` (20) for the throttle, `--out` (JSON), `--md` (markdown table), `--compare` (earlier JSON; the table shows the change of each median), `--keep`, `--verbose`. Results are medians, with min, max and IQR/median (spread) in the JSON; CPU and memory add up every server process in the path (the client is not included). Compare only runs made on the same machine and load.

## Static File Serving

Place your files in the `public/` directory:

- `.gmi` files are processed with Handlebars
- `.hbs` files are also processed as templates
- Other files are served as-is, streamed from disk in 64 KiB chunks with backpressure, so a large file does not sit in memory (memory use is independent of file size; 4 concurrent 64 MiB downloads grew the server by about 40 MiB, against about 445 MiB when files were read whole)
- Templates are rendered in memory, so they have a size cap (`STATIC_TEMPLATE_MAX_BYTES`, default 4 MiB). A `.gmi`/`.hbs` file above it is not rendered: it is streamed as-is (templating tags and comments untouched) and a warning is logged
- The charset of a streamed text file is detected from its first 64 KiB. Files up to that size get the same result as before; for larger ones, invalid bytes beyond the first 64 KiB are not seen
- A transfer is dropped when the client stops reading for `STATIC_IDLE_TIMEOUT_MS` or the whole transfer exceeds `STATIC_MAX_MS`. If the file shrinks while being sent, the connection is dropped instead of ending normally
- Directory index: `index.gmi` or `ìndex.ts`

## Dynamic Routes

Create `+page.<ext>` files in `public/`. A request for `/page` (or
`/page.gmi`) is served by the matching `+page.<ext>` (or `+page.gmi.<ext>`)
file. Two kinds of dynamic routes are supported.
Route files are code: only root administrators can create or edit them from the panel or Titan (see "Code files" under Admin panel); otherwise place them on the server.

### Module routes (`.ts`, `.js`, `.mjs`)

Imported as ES modules; export a handler returning a string or a response
object:

```typescript
export default function (context) {
  return {
    content: "# Dynamic Page\n\nGenerated at runtime",
    statusCode: 20,
    mimeType: "text/gemini"
  };
}
```

The `context` is `{ socket, pathname, input, params }`, where `params` holds the
values captured from dynamic route segments (see below).

### Script routes (`.py`, `.sh`, `.bash`, `.zsh`)

Executed with their interpreter; whatever they print to **stdout** becomes the
response body. Request details are provided as environment variables:

- `GEMINI_PATHNAME` - the requested path
- `GEMINI_INPUT` - the query string (user input), if any
- `GEMINI_REMOTE_ADDR` - the client address
- `GEMINI_CLIENT_CERT` - the client certificate identity, if presented
- `GEMINI_PARAMS` - captured route params as JSON
- `GEMINI_PARAM_<NAME>` - each captured param individually (uppercased)

```python
# public/+index.py
import os
print("# Hello from Python")
print(f"You requested: {os.environ.get('GEMINI_PATHNAME')}")
```

```bash
# public/+status.sh
echo "# Server status"
echo "Uptime: $(uptime)"
```

Scripts run with a timeout, a bounded output buffer, and a minimal environment
(server secrets are not exposed), and are resolved only within `public/`.

#### Setting the response header from a script

By default a script route replies `20 text/gemini`. To control the status code
and meta yourself, make the **first line** of output a Gemini status line
(`<10-69> [meta]`); it is used verbatim as the header and the rest is the body:

```python
# public/+go.py — redirect
print("30 /somewhere-else")
```

```bash
# public/+data.sh — custom content type
printf '20 application/json\r\n'
echo '{"ok": true}'
```

If the first line is not a valid status line, the default header is used and the
whole output is treated as the body.

### Parameterized routes (SvelteKit-style)

Both **directory names** and **route-file names** may use dynamic patterns:

- `[param]` — matches exactly one path segment
- `[[param]]` — optional, matches zero or one segment
- `[...rest]` — catch-all, matches the remaining segments (joined with `/`)
- `[param=matcher]` — any of the above with a validation matcher (e.g.
  `[id=integer]`, `[[lang=lang]]`, `[...path=slug]`)

```
public/
  blog/
    [slug]/
      +index.ts        →  /blog/hello/   ⇒ params.slug = "hello"
  +[...path].py        →  /a/b/c         ⇒ params.path = "a/b/c"
  files/
    [...path]/
      +index.sh        →  /files/x/y/    ⇒ params.path  = "x/y"
  [[lang]]/
    +about.ts          →  /about  and  /en/about  ⇒ params.lang = "" or "en"
  user/
    +[id=integer].ts   →  /user/42  (but not /user/abc)
```

Resolution priority is literal → `[param]` → `[[optional]]` → `[...rest]`.

**Directory vs file — the trailing slash matters.** A request *with* a trailing
slash resolves to a directory route (ending in an index file); *without* one it
resolves to a route file. So `[...path]/` (a directory) is reached by
`/a/b/c/`, while `+[...path].py` (a file) is reached by `/a/b/c`.

#### Matchers

Define matchers in `public/.matchers.ts` (also `.js`/`.mjs`). The default
export maps matcher names to predicates `(value: string) => boolean`:

```typescript
// public/.matchers.ts
export default {
  integer: (value: string) => /^\d+$/.test(value),
  slug: (value: string) => /^[a-z0-9-]+$/.test(value),
  lang: (value: string) => value === '' || /^[a-z]{2}$/.test(value),
};
```

A segment only matches `[x=name]` when the named matcher returns true. Matchers
are loaded once at startup and the file is never served to clients.

## Custom Handlebars Helpers

Define your own helpers without touching the framework by creating
`public/.styles.ts` (also `.js`/`.mjs`). Its default export receives the shared
Handlebars instance:

```typescript
// public/.styles.ts
import type Handlebars from 'handlebars';

export default function (handlebars: typeof Handlebars) {
  handlebars.registerHelper('shout', (text: string) => String(text).toUpperCase());
  handlebars.registerHelper('repeat', (text: string, n: number) => String(text).repeat(n));
}
```

Then use them in any `.gmi`/`.hbs` template: `{{shout "hello"}}`. The file is
loaded once at startup (restart to pick up changes) and is never served to
clients.

Helpers must be synchronous. Read the request context through
`options.data.root` (the last argument of every helper), for example
`options.data.root.path` or `options.data.root.client`. File access inside a
custom helper blocks the server; the built-in disk helpers avoid this by
loading their data before rendering: a helper asks for the data, returns
nothing, and the page is rendered again (up to 5 passes) once the data has been
read asynchronously. The `io` entry of the data frame is internal and not part of
the API.

Built-in helper names (`ansi`, `unicode`, `sortLinks`, `listGmiFiles`,
`breadcrumbs`, `include`, `feed`, `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `and`,
`or`, `not`) can be overridden by `.styles.ts`, because it is loaded after them.

## Contributing

Contributions are welcome! Feel free to:

</content>
</file>

- Add styling functions in `src/utils/styles.ts` and register new Handlebars helpers in `src/templates/handlebars.ts`
- Improve the comments system
- Add new features
- Fix bugs
- Improve security

Create a PR with your changes.

## License

See LICENSE file for details.

## Just Want a Simple Static Server?

No problem! Just serve standard Gemini files and static content in the `public/` directory. The framework works great as a simple static server too.
