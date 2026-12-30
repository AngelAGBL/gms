import type tls from 'tls';
import logger from '../config/logger.ts';
import { config } from '../config/server.ts';
import { StatusCode } from '../constants.ts';
import { isAllowedDomain } from '../utils/validation.ts';
import { SafePathError, encodePathForUrl, isCodeName, isShadowedPath, resolveSafePath } from '../utils/safe-path.ts';
import { audit, authenticateEffective, checkRate, recordFail } from '../services/auth.ts';
import { recordRejected, resolvePrincipal } from '../services/admins.ts';
import { can, type Capability } from '../services/roles.ts';
import { recordTitan } from '../services/stats.ts';
import { FileError, abortWrite, beginWrite, codeGrantFor, commitWrite } from '../services/files.ts';
import { ImportError, beginUpload } from '../services/import.ts';
import { PUBLIC_ROOT } from '../utils/safe-path.ts';
import type { FileHandle } from 'node:fs/promises';

export interface TitanRequest {
  host: string;
  port: number | null;
  /** Percent-decoded path relative to public/ (no leading slash). */
  rel: string;
  size: number;
  mime?: string;
  token?: string;
}

export type TitanParseResult = { ok: true; request: TitanRequest } | { ok: false; error: string };

const TITAN_LINE =
  /^titan:\/\/([^/?#;:]+)(?::(\d{1,5}))?(\/[^?#;]*)((?:;[^;?#]*)*)$/;
const SIZE_RE = /^(0|[1-9]\d{0,15})$/;
const MIME_RE = /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/;
// Percent-encoded so tokens with `+/=;` etc. can be sent; decoded below.
const TOKEN_RE = /^[A-Za-z0-9._~%-]{1,768}$/;

/**
 * Strictly parses a Titan request line (without CRLF). Does not use `new URL`
 * because non-special schemes resolve dot segments differently.
 */
export function parseTitanLine(line: string): TitanParseResult {
  const m = TITAN_LINE.exec(line);
  if (!m) return { ok: false, error: 'Malformed Titan URL' };
  const [, host, portStr, rawPath, rawParams] = m;
  let port: number | null = null;
  if (portStr !== undefined) {
    port = Number(portStr);
    if (port < 1 || port > 65535) return { ok: false, error: 'Invalid port' };
  }

  if (rawPath.endsWith('/')) return { ok: false, error: 'Path must name a file' };
  const decoded: string[] = [];
  for (const rawSeg of rawPath.slice(1).split('/')) {
    let seg: string;
    try {
      seg = decodeURIComponent(rawSeg);
    } catch {
      return { ok: false, error: 'Invalid percent-encoding' };
    }
    // An encoded slash or backslash must never smuggle extra path structure.
    if (seg === '' || seg.includes('/') || seg.includes('\\')) {
      return { ok: false, error: 'Invalid path' };
    }
    decoded.push(seg);
  }

  const seen = new Set<string>();
  let size: number | null = null;
  let mime: string | undefined;
  let token: string | undefined;
  if (rawParams) {
    for (const param of rawParams.slice(1).split(';')) {
      const eq = param.indexOf('=');
      if (eq <= 0) return { ok: false, error: 'Invalid parameter' };
      const key = param.slice(0, eq);
      const value = param.slice(eq + 1);
      if (seen.has(key)) return { ok: false, error: 'Duplicate parameter' };
      seen.add(key);
      if (key === 'size') {
        if (!SIZE_RE.test(value)) return { ok: false, error: 'Invalid size' };
        size = Number(value);
        if (!Number.isSafeInteger(size)) return { ok: false, error: 'Invalid size' };
      } else if (key === 'mime') {
        if (value.length > 127 || !MIME_RE.test(value)) return { ok: false, error: 'Invalid mime' };
        mime = value;
      } else if (key === 'token') {
        if (!TOKEN_RE.test(value)) return { ok: false, error: 'Invalid token format' };
        try {
          token = decodeURIComponent(value);
        } catch {
          return { ok: false, error: 'Invalid token format' };
        }
        if (token.length > 256) return { ok: false, error: 'Invalid token format' };
      } else {
        return { ok: false, error: 'Unknown parameter' };
      }
    }
  }
  if (size === null) return { ok: false, error: 'Missing size' };
  return {
    ok: true,
    request: { host: host.toLowerCase(), port, rel: decoded.join('/'), size, mime, token },
  };
}

export type TitanPathKind = 'plain' | 'view' | 'import' | 'denied';
const IMPORT_NAME_RE = /^[A-Za-z0-9._-]{1,100}\.tar\.xz$/;

/**
 * Decides what a Titan path means. exactly-cased `<adminPath>/view/<path>` edits `public/<path>` (certificate
 * auth only); exactly-cased `<adminPath>/import[/<name>.tar.xz]` stages a site archive (certificate only);
 * any other path under the admin prefix (case-insensitive) is denied so Titan can never
 * write into the panel namespace; everything else is a plain upload.
 */
export function classifyTitanPath(
  rel: string,
  adminPath: string | null = config.adminPanelDisabled ? null : config.adminPath
): { kind: TitanPathKind; rel: string } {
  const parts = rel.split('/');
  if (adminPath === null || parts[0].toLowerCase() !== adminPath.toLowerCase()) return { kind: 'plain', rel };
  if (parts[0] === adminPath && parts[1] === 'view' && parts.length > 2) return { kind: 'view', rel: parts.slice(2).join('/') };
  if (
    parts[0] === adminPath &&
    parts[1] === 'import' &&
    (parts.length === 2 || (parts.length === 3 && IMPORT_NAME_RE.test(parts[2])))
  ) {
    return { kind: 'import', rel };
  }
  return { kind: 'denied', rel };
}

/** Where an upload body goes: a pending site file or the import staging file. */
interface UploadTarget {
  fh: FileHandle;
  commit(): Promise<void>;
  abort(): Promise<void>;
}

let activeUploads = 0;
/** Max concurrent uploads per client address, so one client cannot hold every slot. */
const MAX_UPLOADS_PER_ADDRESS = 2;
const uploadsByAddress = new Map<string, number>();

/**
 * Handles a Titan upload. `initial` holds body bytes that arrived together
 * with the request line. The socket must already be paused with its
 * request-line listeners removed.
 */
export async function handleTitan(
  socket: tls.TLSSocket,
  line: string,
  initial: Buffer,
  clientAddress: string
): Promise<void> {
  let done = false;
  let slotHeld = false;
  let pending: UploadTarget | null = null;
  /** True for `<adminPath>/view/...` writes: counted as panel traffic in the statistics. */
  let adminWrite = false;
  let idleTimer: NodeJS.Timeout | undefined;
  let totalTimer: NodeJS.Timeout | undefined;

  const release = () => {
    if (slotHeld) {
      slotHeld = false;
      activeUploads--;
      const n = (uploadsByAddress.get(clientAddress) ?? 1) - 1;
      if (n <= 0) uploadsByAddress.delete(clientAddress);
      else uploadsByAddress.set(clientAddress, n);
    }
  };

  const cleanupTimers = () => {
    clearTimeout(idleTimer);
    clearTimeout(totalTimer);
  };

  /** Sends a final status, then drains (and bounds) any remaining input. */
  const reply = (status: number, meta: string) => {
    if (done) return;
    done = true;
    cleanupTimers();
    logger.warn(`Titan rejected (${status}) from ${clientAddress}`);
    recordTitan({ status, address: clientAddress, admin: adminWrite });
    sendAndDrain(status, meta);
  };

  const sendAndDrain = (status: number, meta: string) => {
    release();
    socket.removeAllListeners('data');
    let discarded = 0;
    const kill = setTimeout(() => socket.destroy(), 3000);
    kill.unref();
    socket.on('data', (chunk: Buffer) => {
      discarded += chunk.length;
      if (discarded > 1024 * 1024) socket.destroy();
    });
    socket.once('close', () => clearTimeout(kill));
    try {
      if (socket.writable) socket.write(`${status} ${meta}\r\n`);
      socket.end();
    } catch (error) {
      logger.debug(`Could not write Titan response: ${error}`);
      socket.destroy();
    }
    socket.resume();
  };

  const fail = async (status: number, meta: string) => {
    if (pending) {
      const p = pending;
      pending = null;
      await p.abort();
    }
    reply(status, meta);
  };

  try {
    const parsed = parseTitanLine(line);
    if (!parsed.ok) return reply(StatusCode.BAD_REQUEST, `Bad Request: ${parsed.error}`);
    const req = parsed.request;

    if (!isAllowedDomain(req.host)) {
      return reply(StatusCode.PROXY_REQUEST_REFUSED, 'Proxy request refused');
    }

    const target = classifyTitanPath(req.rel);
    if (target.kind === 'denied') return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
    const isView = target.kind === 'view';
    const isImport = target.kind === 'import';
    // The raw view and the import are panel features: certificate only, the token is never accepted.
    const certOnly = target.kind !== 'plain';
    adminWrite = certOnly;
    // public/<ADMIN_PATH> is never served, so do not create content there.
    if (isView && isShadowedPath(target.rel)) return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
    // The raw view is part of the admin panel: it needs the panel enabled and a certificate.
    if (certOnly && !config.adminPanelEnabled) return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
    if (isImport && !config.import.enabled) return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
    // Authentication (cert fingerprint or token), rate limited on token guesses.
    const token = certOnly ? undefined : req.token;
    if (token !== undefined) {
      const wait = checkRate(clientAddress);
      if (wait > 0) return reply(StatusCode.SLOW_DOWN, String(wait));
    }
    const auth = await authenticateEffective({ socket, token });
    if (!auth.ok) {
      if (auth.reason === 'disabled') return reply(StatusCode.PERMANENT_FAILURE, 'Titan is disabled');
      if (auth.reason === 'no-credentials') {
        return reply(StatusCode.CLIENT_CERTIFICATE_REQUIRED, 'Credentials required');
      }
      if (token !== undefined) recordFail(clientAddress);
      if (certOnly && auth.certPresented) recordRejected(auth.fingerprint);
      return reply(StatusCode.CERTIFICATE_NOT_AUTHORISED, 'Not authorised');
    }
    // Certificate holders need the capability of what they upload; the token keeps plain upload only.
    const needed: Capability = isImport ? 'import.apply' : isView ? 'files.write' : 'titan.upload';
    if (auth.method === 'cert' && !can(auth.principal, needed)) {
      return reply(StatusCode.CERTIFICATE_NOT_AUTHORISED, 'Not authorised');
    }
    // Code names (`+x`, `.styles.*`, `.matchers.*`) are written by a root certificate only, and only
    // while ADMIN_CODE_EDIT is on. A token never qualifies. Titan cannot ask for a confirmation.
    const isCode = !isImport && target.rel.split('/').some(isCodeName);
    const grant = isCode && auth.method === 'cert' ? codeGrantFor(auth.principal) : undefined;
    if (isCode && !grant) {
      audit('code-denied', target.rel, auth.method, clientAddress);
      return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
    }
    const maxSize = isImport ? config.import.maxSize : config.titanMaxSize;
    if (isImport && req.size === 0) return reply(StatusCode.BAD_REQUEST, 'Bad Request: empty archive');
    if (req.size > maxSize) {
      return reply(StatusCode.BAD_REQUEST, `Bad Request: size exceeds limit of ${maxSize}`);
    }

    let rel = '';
    if (!isImport) {
      try {
        rel = (await resolveSafePath(target.rel, { allowCode: grant !== undefined })).rel;
      } catch (error) {
        if (error instanceof SafePathError && error.code === 'FORBIDDEN') {
          return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
        }
        return reply(StatusCode.BAD_REQUEST, 'Bad Request: invalid path');
      }
    }

    if (activeUploads >= config.titanMaxConcurrent || (uploadsByAddress.get(clientAddress) ?? 0) >= MAX_UPLOADS_PER_ADDRESS) {
      return reply(StatusCode.SLOW_DOWN, '5');
    }
    activeUploads++;
    uploadsByAddress.set(clientAddress, (uploadsByAddress.get(clientAddress) ?? 0) + 1);
    slotHeld = true;
    socket.once('close', release);

    try {
      if (isImport) pending = await beginUpload(PUBLIC_ROOT);
      else {
        const w = await beginWrite(rel, grant);
        pending = { fh: w.fh, commit: () => commitWrite(w), abort: () => abortWrite(w) };
      }
    } catch (error) {
      if (error instanceof ImportError) {
        return reply(StatusCode.TEMPORARY_FAILURE, error.code === 'BUSY' ? 'Import in progress' : 'Storage error');
      }
      if (error instanceof FileError) {
        if (error.code === 'BAD_PATH') return reply(StatusCode.BAD_REQUEST, 'Bad Request: invalid path');
        if (error.code === 'IO' || error.code === 'NOT_FOUND') {
          return reply(StatusCode.TEMPORARY_FAILURE, 'Storage error');
        }
        return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
      }
      throw error;
    }

    // --- Receive exactly `size` bytes -------------------------------------
    const write = pending;
    const total = req.size;
    let received = 0;
    let chain: Promise<void> = Promise.resolve();
    let finished = false;

    const finish = async () => {
      if (finished) return;
      finished = true;
      cleanupTimers();
      try {
        await write.fh.sync();
      } catch (error) {
        pending = null;
        await write.abort();
        logger.error(`Titan sync failed: ${error}`);
        return reply(StatusCode.TEMPORARY_FAILURE, 'Storage error');
      }
      // The upload can take a while: the role may have changed or been revoked meanwhile.
      if (auth.method === 'cert') {
        let still = false;
        try {
          const now = await resolvePrincipal(auth.fingerprint);
          still = can(now, needed) && (!isCode || codeGrantFor(now) !== undefined);
        } catch {
          still = false;
        }
        if (!still) {
          pending = null;
          await write.abort();
          return reply(StatusCode.CERTIFICATE_NOT_AUTHORISED, 'Not authorised');
        }
      }
      try {
        pending = null;
        await write.commit();
      } catch (error) {
        pending = null;
        if (error instanceof ImportError) {
          if (error.code === 'NOT_XZ') return reply(StatusCode.BAD_REQUEST, 'Bad Request: not an xz archive');
          logger.error(`Titan import commit failed (${error.code})`);
          return reply(StatusCode.TEMPORARY_FAILURE, error.code === 'BUSY' ? 'Import in progress' : 'Storage error');
        }
        const code = error instanceof FileError ? error.code : 'IO';
        if (code === 'IS_DIR' || code === 'FORBIDDEN') {
          return reply(StatusCode.PERMANENT_FAILURE, 'Path not allowed');
        }
        logger.error(`Titan commit failed: ${error}`);
        return reply(StatusCode.TEMPORARY_FAILURE, 'Storage error');
      }
      if (done) return;
      done = true;
      const portPart = req.port && req.port !== 1965 ? `:${req.port}` : '';
      if (isImport) logger.info(`Titan import upload: ${total} bytes via ${auth.method} from ${clientAddress}`);
      else logger.info(`Titan ${isView ? 'view write' : 'upload'}: ${rel} ${total} bytes via ${auth.method} from ${clientAddress}`);
      recordTitan({ status: StatusCode.REDIRECT_TEMPORARY, bytes: total, address: clientAddress, admin: adminWrite });
      audit(isImport ? 'import-upload' : isCode ? 'titan-code-write' : isView ? 'titan-view-write' : 'titan-upload', isImport ? '-' : rel, auth.method, clientAddress);
      const where = isImport ? `${config.adminPath}/import` : isView ? `${config.adminPath}/view/${encodePathForUrl(rel)}` : encodePathForUrl(rel);
      sendAndDrain(StatusCode.REDIRECT_TEMPORARY, `gemini://${req.host}${portPart}/${where}`);
    };

    const resetIdle = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => void fail(StatusCode.TEMPORARY_FAILURE, 'Timeout'), config.titanIdleTimeoutMs);
    };

    const consume = (chunk: Buffer): Promise<void> => {
      chain = chain.then(async () => {
        if (done || finished) return;
        if (received + chunk.length > total) {
          return fail(StatusCode.BAD_REQUEST, 'Bad Request: body longer than declared size');
        }
        try {
          await write.fh.write(chunk, 0, chunk.length);
        } catch (error) {
          logger.error(`Titan write failed: ${error}`);
          return fail(StatusCode.TEMPORARY_FAILURE, 'Storage error');
        }
        received += chunk.length;
        if (received === total) await finish();
      });
      return chain;
    };

    const onClose = () => {
      cleanupTimers();
      if (!done && !finished) {
        done = true;
        const p = pending;
        pending = null;
        if (p) void p.abort();
        logger.warn(`Titan upload aborted by client ${clientAddress}`);
      }
      release();
    };
    socket.once('close', onClose);
    socket.on('end', () => {
      // Client finished sending before the full body arrived.
      void chain.then(() => {
        if (!finished && !done) return fail(StatusCode.BAD_REQUEST, 'Bad Request: body shorter than declared size');
      });
    });

    totalTimer = setTimeout(
      () => void fail(StatusCode.TEMPORARY_FAILURE, 'Timeout'),
      isImport ? config.import.uploadTimeoutMs : config.titanTimeoutMs
    );
    resetIdle();

    socket.on('data', (chunk: Buffer) => {
      if (done || finished) return;
      resetIdle();
      socket.pause();
      void consume(chunk).then(() => {
        if (!done && !finished && !socket.destroyed) socket.resume();
      });
    });

    if (total === 0 && initial.length === 0) {
      await finish();
      return;
    }
    if (initial.length > 0) await consume(initial);
    if (!done && !finished && !socket.destroyed) socket.resume();
  } catch (error) {
    logger.error(`Titan error: ${error}`);
    await fail(StatusCode.TEMPORARY_FAILURE, 'Server error');
  }
}
