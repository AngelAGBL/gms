# gframew

A dead simple gemini server-side framework written in TypeScript with Bun, featuring MongoDB-powered comments system.

## Features

- 🚀 Server-side Gemini protocol implementation
- 📝 Handlebars templating for dynamic content
- 💬 MongoDB-powered comments system with client certificates
- 🎨 Built-in helpers: ansi and unicode styling
- 🐳 Fully containerized with Docker Compose
- 🔒 TLS/SSL support with client certificate authentication
- 🛡️ Built-in security: DoS protection, request size limits, timeouts
- ⚡ Fast and lightweight with Bun runtime

## Quick Start

### Using Docker Compose (Recommended)

The default Containerfile uses Node.js for full PROXY protocol support:

```bash
docker compose up -d
```

This will start:
- Gemini server on port 1965 (with PROXY mode enabled)
- MongoDB for comments storage

View logs:
```bash
docker compose logs -f
```

### Prebuilt image

Every push to `main` (and every `v*` tag) is built by GitHub Actions and
published to the GitHub Container Registry:

```bash
docker pull ghcr.io/angelagbl/gframew:latest
```

Tags include `latest` (default branch), the branch name, the commit SHA, and
semver tags for `v*` releases.

### Development

For development with PROXY support (Node.js):
```bash
npm install
npm run dev
```

For development without PROXY (Bun - faster):
```bash
bun install
bun run dev
```

## Project Structure

```tree
.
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
│   │   └── server.ts      # Server/env configuration
│   ├── protocol/          # Transport layer
│   │   ├── tls.ts         # TLS options
│   │   ├── proxy.ts       # PROXY protocol v1/v2 parsing
│   │   └── connection.ts  # TLS socket + PROXY connection handling
│   ├── handlers/          # Request handling
│   │   ├── request.ts     # Main router
│   │   ├── static.ts      # Static file serving + comments
│   │   ├── dynamic.ts     # Dynamic routes (modules + scripts)
│   │   ├── titan.ts       # Titan uploads
│   │   └── admin.ts       # /admin CMS panel
│   ├── runtime/           # Dynamic route resolution + execution
│   │   ├── routing.ts     # SvelteKit-style route matching
│   │   └── scripts.ts     # Runs .py/.sh/.bash/.zsh routes
│   ├── templates/         # Templating
│   │   └── handlebars.ts  # Built-in + user Handlebars helpers
│   ├── services/          # Business logic
│   │   ├── comments.ts    # Comments management
│   │   ├── auth.ts        # Token/certificate auth, sessions, rate limit, audit log
│   │   └── files.ts       # Safe file operations confined to public/
│   └── utils/             # Pure helpers
│       ├── charset.ts     # Charset detection
│       ├── mime.ts        # MIME type lookup
│       ├── styles.ts      # ANSI + Unicode text styling
│       ├── certificate.ts # Client certificate extraction
│       ├── safe-path.ts   # Path confinement to public/
│       ├── i18n.ts        # Admin UI texts (es/en)
│       └── validation.ts  # Request/domain validation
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

## Handlebars Helpers

### Built-in Helpers

- `{{ansi}}` - ANSI color codes
- `{{unicode}}` - Unicode characters
- `{{date}}` - Current ISO date
- `{{year}}` - Current year
- `{{{comments}}}` - Comments section (when enabled)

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

- `MONGO_URL` - MongoDB connection URL (default: `mongodb://mongo:27017`)
- `MONGO_DB` - Database name (default: `gemini_comments`)
- `LANGUAGE` - Language tag advertised for `text/gemini` responses (default: `en`)
- `LOG_TIMEZONE` - IANA timezone for log timestamps, e.g. `America/Mexico_City` (default: `UTC`, falls back to `TZ`)
- `PROXY` - Enable PROXY protocol mode (default: `false`)
  - Set to `true` to enable PROXY protocol v1 and v2 support
  - When enabled, the server parses PROXY headers then establishes TLS
  - Client certificates (mTLS) are fully supported
- `ADMIN_TOKEN` - Shared secret (min. 16 characters) for Titan uploads and the `/admin` panel. Shorter values are ignored. Generate one with `openssl rand -hex 24`
- `ADMIN_CERT_FINGERPRINTS` - Comma-separated SHA-256 fingerprints of client certificates allowed to use Titan and `/admin` (`AB:CD:...` or plain hex)
- `TITAN_MAX_SIZE` - Maximum Titan upload body in bytes (default: `10485760`, hard cap 512 MiB)
- `TITAN_TIMEOUT_MS` - Total time allowed to receive a Titan body (default: `120000`; idle limit between chunks is 30 s)

If neither `ADMIN_TOKEN` nor a valid fingerprint is set, Titan and `/admin` are disabled (Titan answers `50`, `/admin` answers `51`).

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

The `compose.yml` file defines:

- MongoDB service with persistent volume
- Gemini server connected to MongoDB
- Private network for secure communication

## Titan uploads

Titan (`titan://`, same port as Gemini) uploads or replaces files in `public/`.
Request: `titan://host/path;mime=TYPE;size=N;token=TOKEN` + CRLF, followed by exactly `N` bytes.
`size` is required; `mime` and `token` are optional (percent-encode special characters in the token, e.g. `+` as `%2B`) (`mime` is informational: the served type comes from the extension).
Intermediate directories are created. Files are written to a temporary file and renamed, so a failed upload never leaves a partial file.
It also works with `PROXY=true`.

Authentication: a client certificate whose SHA-256 fingerprint is in `ADMIN_CERT_FINGERPRINTS`, or `token=` equal to `ADMIN_TOKEN`.

| Status | Meaning |
|--------|---------|
| `30 gemini://host/path` | Uploaded; redirect to the resource |
| `59` | Malformed request, invalid path, size over `TITAN_MAX_SIZE`, body longer/shorter than `size` |
| `60` / `61` | No credentials / credentials not authorised |
| `50` | Titan disabled, or path not allowed (`+name` files, `.styles`/`.matchers`, symlinks, directories) |
| `53` | Domain not allowed |
| `40` | Storage failure or body timeout |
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

A CMS in plain gemtext (no forms: it uses status `10`/`11` input prompts and links). The UI follows `LANGUAGE` (Spanish if it starts with `es`, English otherwise).

- A client certificate is always required: without one `/admin` answers `60`.
- With an authorized client certificate (`ADMIN_CERT_FINGERPRINTS`) there is no login and MongoDB is not involved: open `gemini://host/admin`.
- With `ADMIN_TOKEN`, connect with any client certificate; `/admin` asks for the token once (status `11`) and stores a session bound to the SHA-256 fingerprint of that certificate. From then on `/admin/...` is served without any session id in the URL: the session is recognized by the certificate fingerprint on every request. `logout` revokes it. After 5 wrong tokens in 60 s an address is slowed down (`44`). If MongoDB is unavailable, token login and token sessions fail closed (`40`); authorized fingerprints keep working.
- Session storage (collection `admin_sessions`): one document per fingerprint, `_id` = SHA-256 of `gemfw-admin-session:v1:` + fingerprint (the fingerprint itself is not stored), plus `created`, `lastSeen` and `expiresAt`. A TTL index (`admin_sessions_expires_ttl`, `expireAfterSeconds: 0` on `expiresAt`) deletes expired sessions (MongoDB runs its TTL monitor about once a minute; the server also checks `expiresAt` on each request, so an expired session is never accepted). Limits: 30 min idle, 8 h absolute, 50 live sessions. Typing the token again with a certificate that already has a session renews it (new 8 h window) and does not count against the cap; the cap counts live (unexpired) sessions and is checked without a transaction, so concurrent logins can overshoot it by a few. Every request does one MongoDB update (no cache), so logout and expiry take effect immediately.
- Risks of certificate-bound sessions: the certificate becomes the secret. Anyone who uses the same certificate and key (copied file, shared client profile) enters the panel until the session expires or `logout`; a client certificate is not a secret on the wire and this scheme does not prove the token again. If the certificate is lost, regenerated or changed (many clients create a new one per capsule or on expiry), the session is not recognized and you must type the token again. Use a dedicated certificate for the admin and prefer `ADMIN_CERT_FINGERPRINTS` for permanent access. With `PROXY=true` the certificate still comes from the TLS session terminated by this server, so it works the same (the proxy must pass TCP through untouched).

- Routes: `files/<dir>` (list), `raw/<path>` (view and edit a file, e.g. `/admin/raw/index.gmi`), `do/<write|append|mkfile|mkdir|mv|rm>/<path>`, `view/<path>` (unprocessed text), `dl/<path>` (download), `comments` (list/delete MongoDB comments), `status` (non-sensitive server info), `log` (last 100 write actions), `help` (Titan examples), `logout`.
- Text typed into a prompt is limited by the 1024-byte Gemini URL (use `\n` for a new line and `\\` for a backslash). Use Titan for longer content and binaries. Deleting requires typing the name; only files and empty directories can be deleted; `mv` never overwrites.
- Layout: every page has a heading, a "signed in" line, breadcrumbs (files/raw pages), grouped sections (files, comments, state, help) and the same navigation block at the end. Directories are listed first, with a text icon and human-readable sizes. After an action the target page shows a result line (`✔ ...`, driven by a fixed `?done-<action>` redirect query). `/admin/raw/` (root) is the entry point for raw editing and lists the site root.
- View raw: `view/<path>` (linked as "View raw" next to each text file in the listing and in the file page) returns the file as `text/plain` without gemtext interpretation (text files up to 1 MiB; control characters stripped). `raw/<path>` is the editing page (content inside a preformatted block plus actions); `dl/<path>` sends the file with its own MIME type.
- `/admin` takes priority over any `public/admin` content.

Security notes: all paths are confined to `public/` (traversal, symlinks, `+name` route files and `.styles`/`.matchers` modules are refused); secrets are compared in constant time; tokens and certificate fingerprints are never logged (the admin log records the path, never the query); uploads are size-limited, time-limited and capped at 4 concurrent (2 per client address). Control characters are stripped from file content shown in `/admin/raw`. Uploads replace the target with a new file (mode 0644); `append` in `/admin` is not locked, so concurrent appends to the same file can lose one. With `PROXY=true` the client address (used for the token rate limit and the per-address cap) comes from the PROXY header, so only expose the port to your trusted proxy.

## Local demo with podman

The demo token is generated on your machine and passed only through the environment; nothing is committed.

```bash
export ADMIN_TOKEN=$(openssl rand -hex 24)   # this is the demo token; keep it out of git
cp -r public /tmp/gemfw-public               # the demo writes here, so use a copy
podman build -t gframew .
podman network create gemfw-demo
podman run -d --name gemfw-demo-mongo --network gemfw-demo --network-alias mongo -v gemfw-demo-mongo:/data/db docker.io/library/mongo
podman run -d --name gemfw-demo --network gemfw-demo -p 1965:1965 -e DOMAINS=localhost \
  -e ADMIN_TOKEN -v /tmp/gemfw-public:/app/public:z -v ./server.crt:/app/server.crt:z -v ./server.key:/app/server.key:z gframew
echo "$ADMIN_TOKEN"                          # use it as token= in Titan or at the /admin prompt
# Stop and clean up
podman rm -f gemfw-demo gemfw-demo-mongo && podman network rm gemfw-demo && podman volume rm gemfw-demo-mongo
```

Add `-e PROXY=true` (on another port) to test PROXY mode with `--proxy v1|v2` in `scripts/titan-client.ts`.

## Testing

```bash
npm run typecheck
npm test                      # unit tests; integration tests are skipped without MongoDB
podman run -d --rm --name gemfw-test-mongo -p 27018:27017 docker.io/library/mongo
TEST_MONGO_URL=mongodb://127.0.0.1:27018 npm test   # also runs the server in normal and PROXY modes (needs openssl)
podman stop gemfw-test-mongo
```

## Static File Serving

Place your files in the `public/` directory:

- `.gmi` files are processed with Handlebars
- `.hbs` files are also processed as templates
- Other files are served as-is
- Directory index: `index.gmi` or `ìndex.ts`

## Dynamic Routes

Create `+page.<ext>` files in `public/`. A request for `/page` (or
`/page.gmi`) is served by the matching `+page.<ext>` (or `+page.gmi.<ext>`)
file. Two kinds of dynamic routes are supported.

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
