import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import logger from '../config/logger.ts';
import {
  MAX_UPSTREAM_CONCURRENT,
  MAX_UPSTREAM_HEADER,
  MAX_UPSTREAM_REQUEST,
  StatusCode,
  UPSTREAM_IDLE_TIMEOUT_MS,
  UPSTREAM_TOTAL_TIMEOUT_MS,
} from '../constants.ts';
import { normalizeFingerprint } from '../config/common.ts';
import { getConnInfo } from '../protocol/conn-info.ts';
import type { RelayLimits } from '../protocol/passthrough.ts';
import { buildUpstreamProxyHeader } from '../protocol/proxy.ts';
import { sanitizeLabel } from '../utils/safe-path.ts';
import type { SiteRoute } from './site-routes.ts';
export interface UpstreamRequest {
  hostname: string;
  /** Request path without the leading slash, still percent-encoded. */
  pathname: string;
  /** Raw (percent-encoded) query without the `?`. */
  rawQuery: string;
  clientAddress: string;
}
/** The client-side socket as seen by the proxy. */
export type ClientSocket = tls.TLSSocket;
const hostForUrl = (host: string): string => (net.isIPv6(host) ? `[${host}]` : host);
/**
 * Request line sent upstream: the host comes only from the config, never from the client.
 * Returns null when it would exceed 1024 bytes.
 */
export function buildUpstreamRequest(route: SiteRoute, pathname: string, rawQuery: string): string | null {
  const up = route.upstream;
  if (!up) return null;
  const authority = hostForUrl(up.host) + (up.port === 1965 ? '' : `:${up.port}`);
  const url = `gemini://${authority}/${pathname}${rawQuery ? `?${rawQuery}` : ''}`;
  return Buffer.byteLength(url) > MAX_UPSTREAM_REQUEST ? null : `${url}\r\n`;
}
/**
 * True for a complete Gemini status line (`NN<space>meta\r\n` or `NN\r\n`, first digit 1-6)
 * without control characters in the meta.
 */
export function isValidResponseHeader(line: Buffer): boolean {
  if (line.length < 4 || line.length > MAX_UPSTREAM_HEADER) return false;
  const text = line.toString('latin1');
  return /^[1-6][0-9](?: [^\u0000-\u0008\u000A-\u001F\u007F]*)?\r\n$/.test(text);
}
let active = 0;
/** Number of proxied requests in flight (for tests). */
export const activeUpstreams = (): number => active;
function fingerprintMatches(pin: string, actual: string | undefined): boolean {
  const a = Buffer.from((actual ?? '').replace(/:/g, ''), 'hex');
  const b = Buffer.from(pin, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
/**
 * Relays one request to the route's configured upstream and streams the response back.
 * Resolves with the status sent to the client. Never logs the query, client certificate data or
 * upstream error details.
 */
export function proxyToUpstream(
  client: ClientSocket,
  route: SiteRoute,
  req: UpstreamRequest,
  limits: RelayLimits = {}
): Promise<number> {
  const idleMs = limits.idleMs ?? route.idleTimeoutMs ?? UPSTREAM_IDLE_TIMEOUT_MS;
  const totalMs = limits.totalMs ?? route.totalTimeoutMs ?? UPSTREAM_TOTAL_TIMEOUT_MS;
  const up = route.upstream!;
  const label = `${req.hostname}/${sanitizeLabel(req.pathname.slice(0, 200))} -> ${up.host}:${up.port}`;
  const line = buildUpstreamRequest(route, req.pathname, req.rawQuery);
  if (line === null) {
    client.write(`${StatusCode.BAD_REQUEST} Request too long for the upstream\r\n`);
    logger.info(`Proxy ${label}: ${StatusCode.BAD_REQUEST} from ${req.clientAddress}`);
    return Promise.resolve(StatusCode.BAD_REQUEST);
  }
  if (active >= MAX_UPSTREAM_CONCURRENT) {
    client.write(`${StatusCode.SERVER_UNAVAILABLE} Server unavailable\r\n`);
    logger.warn(`Proxy ${label}: ${StatusCode.SERVER_UNAVAILABLE} (too many upstream requests) from ${req.clientAddress}`);
    return Promise.resolve(StatusCode.SERVER_UNAVAILABLE);
  }
  active++;
  return new Promise<number>((resolve) => {
    let status: number = StatusCode.PROXY_ERROR;
    let headerSent = false;
    let finished = false;
    let relayed = 0;
    let errorCode = '';
    let raw: net.Socket | undefined;
    let secure: tls.TLSSocket | undefined;
    const timers: NodeJS.Timeout[] = [];
    const finish = (code?: string) => {
      if (finished) return;
      finished = true;
      if (code && !errorCode) errorCode = code;
      if (!headerSent && !errorCode) errorCode = 'no response';
      for (const t of timers) clearTimeout(t);
      client.off('close', onClientClose);
      secure?.destroy();
      raw?.destroy();
      active--;
      if (!headerSent && !client.destroyed) {
        client.write(`${StatusCode.PROXY_ERROR} Upstream unavailable\r\n`);
        status = StatusCode.PROXY_ERROR;
      }
      if (errorCode) logger.warn(`Proxy ${label}: ${status} (${errorCode}) from ${req.clientAddress}`);
      else logger.info(`Proxy ${label}: ${status} from ${req.clientAddress}`);
      resolve(status);
    };
    const onClientClose = () => finish('client closed');
    client.once('close', onClientClose);
    timers.push(setTimeout(() => finish('total timeout'), totalMs));
    const headerTimer = setTimeout(() => finish('timeout'), route.timeoutMs);
    timers.push(headerTimer);
    raw = net.connect({ host: up.host, port: up.port });
    raw.on('error', (e: NodeJS.ErrnoException) => finish(e.code ?? 'error'));
    raw.once('connect', () => {
      if (route.sendProxyProtocol !== 'none') {
        // Values are sent upstream only: never logged.
        const cert = client.getPeerCertificate();
        const hasCert = !!cert && typeof cert.fingerprint256 === 'string';
        const info = getConnInfo(client);
        raw!.write(
          buildUpstreamProxyHeader(route.sendProxyProtocol, route.proxyFields, {
            clientIp: req.clientAddress,
            clientPort: info?.port ?? 0,
            dst: raw!.remoteAddress ?? up.host,
            dstPort: up.port,
            sni: client.servername || undefined,
            tlsVersion: client.getProtocol() ?? undefined,
            tlsCipher: client.getCipher()?.name,
            certCn: hasCert && typeof cert.subject?.CN === 'string' ? cert.subject.CN : undefined,
            certFingerprint: hasCert ? (normalizeFingerprint(cert.fingerprint256) ?? undefined) : undefined,
          })
        );
      }
      const pinned = route.tlsFingerprint !== undefined;
      secure = tls.connect({
        socket: raw,
        servername: net.isIP(up.host) ? undefined : up.host,
        rejectUnauthorized: !pinned && !route.tlsInsecure,
        minVersion: 'TLSv1.2',
      });
      secure.on('error', (e: NodeJS.ErrnoException) => finish(e.code ?? 'tls error'));
      secure.once('secureConnect', () => {
        if (pinned && !fingerprintMatches(route.tlsFingerprint!, secure!.getPeerCertificate().fingerprint256)) {
          return finish('fingerprint mismatch');
        }
        secure!.write(line);
        let head = Buffer.alloc(0);
        const onData = (chunk: Buffer) => {
          if (finished) return;
          if (!headerSent) {
            head = Buffer.concat([head, chunk]);
            const end = head.indexOf('\r\n');
            if (end === -1) {
              if (head.length >= MAX_UPSTREAM_HEADER) finish('bad header');
              return;
            }
            if (end + 2 > MAX_UPSTREAM_HEADER) return finish('bad header');
            const header = head.subarray(0, end + 2);
            if (!isValidResponseHeader(header)) return finish('bad header');
            clearTimeout(headerTimer);
            status = Number(header.toString('latin1', 0, 2));
            headerSent = true;
            client.write(header);
            const rest = head.subarray(end + 2);
            head = Buffer.alloc(0);
            if (rest.length > 0) return relay(rest);
            return;
          }
          relay(chunk);
        };
        const relay = (data: Buffer) => {
          const room = route.maxResponseBytes - relayed;
          const part = data.length > room ? data.subarray(0, room) : data;
          relayed += part.length;
          if (part.length > 0 && !client.write(part)) {
            secure!.pause();
            client.once('drain', () => secure?.resume());
          }
          if (data.length > room) {
            errorCode = 'response too large';
            finish();
          }
        };
        secure!.on('data', onData);
        secure!.on('end', () => finish());
        secure!.on('close', () => finish());
        secure!.setTimeout(idleMs, () => finish('idle timeout'));
      });
    });
  });
}
