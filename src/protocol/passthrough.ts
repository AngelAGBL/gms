import net from 'node:net';
import logger from '../config/logger.ts';
import { MAX_PASSTHROUGH_CONCURRENT, UPSTREAM_IDLE_TIMEOUT_MS, UPSTREAM_TOTAL_TIMEOUT_MS } from '../constants.ts';
import type { SiteRoute } from '../runtime/site-routes.ts';
import { buildUpstreamProxyHeader } from './proxy.ts';
/** Overrides for the relay timeouts (tests); default is the route's `idle_timeout_ms`/`total_timeout_ms`. */
export interface RelayLimits {
  idleMs?: number;
  totalMs?: number;
}
export interface PassthroughInfo {
  /** Normalized SNI, when the client sent one. */
  sni?: string;
  /** Every byte read from the client so far (the ClientHello), replayed verbatim. */
  hello: Buffer;
  clientAddress: string;
  clientPort: number;
}
let active = 0;
/** Connections peeking at a ClientHello plus relayed ones (for tests). */
export const activePassthroughs = (): number => active;
/** Takes a slot (false when MAX_PASSTHROUGH_CONCURRENT is reached). `relayPassthrough` releases it when it finishes. */
export function acquirePassthroughSlot(): boolean {
  if (active >= MAX_PASSTHROUGH_CONCURRENT) return false;
  active++;
  return true;
}
export function releasePassthroughSlot(): void {
  if (active > 0) active--;
}
/**
 * Relays the raw TLS stream of `client` to the route's upstream. The caller holds a slot from
 * `acquirePassthroughSlot` and has read exactly `info.hello` from the socket. The upstream gets the
 * optional PROXY header, then the hello bytes, then everything else both ways, byte for byte.
 * Failures just close both sockets (no TLS yet, so no Gemini status). Logs never contain payload.
 */
export function relayPassthrough(
  client: net.Socket,
  route: SiteRoute,
  info: PassthroughInfo,
  limits: RelayLimits = {}
): void {
  const idleMs = limits.idleMs ?? route.idleTimeoutMs ?? UPSTREAM_IDLE_TIMEOUT_MS;
  const totalMs = limits.totalMs ?? route.totalTimeoutMs ?? UPSTREAM_TOTAL_TIMEOUT_MS;
  const up = route.upstream!;
  const label = `${info.sni ?? '(no SNI)'} -> ${up.host}:${up.port}`;
  let finished = false;
  let reason = '';
  let toUpstream = 0;
  let toClient = 0;
  const timers: NodeJS.Timeout[] = [];
  const upstream = net.connect({ host: up.host, port: up.port });
  const finish = (why: string) => {
    if (finished) return;
    finished = true;
    reason = why;
    for (const t of timers) clearTimeout(t);
    client.destroy();
    upstream.destroy();
    releasePassthroughSlot();
    logger.info(`Passthrough ${label}: ${reason} from ${info.clientAddress}`);
  };
  client.removeAllListeners('readable');
  client.removeAllListeners('timeout');
  client.removeAllListeners('error');
  client.setTimeout(0);
  client.on('error', (e: NodeJS.ErrnoException) => finish(`client ${e.code ?? 'error'}`));
  client.on('close', () => finish('closed'));
  upstream.on('error', (e: NodeJS.ErrnoException) => finish(`upstream ${e.code ?? 'error'}`));
  upstream.on('close', () => finish('closed'));
  timers.push(setTimeout(() => finish('total timeout'), totalMs));
  const connectTimer = setTimeout(() => finish('connect timeout'), route.timeoutMs);
  timers.push(connectTimer);
  upstream.once('connect', () => {
    clearTimeout(connectTimer);
    if (route.sendProxyProtocol !== 'none') {
      upstream.write(
        buildUpstreamProxyHeader(route.sendProxyProtocol, route.proxyFields, {
          clientIp: info.clientAddress,
          clientPort: info.clientPort,
          dst: upstream.remoteAddress ?? up.host,
          dstPort: up.port,
          sni: info.sni,
        })
      );
    }
    toUpstream = info.hello.length;
    if (toUpstream > route.maxRequestBytes) return finish('request too large');
    upstream.write(info.hello);
    client.on('data', (chunk: Buffer) => {
      toUpstream += chunk.length;
      if (toUpstream > route.maxRequestBytes) return finish('request too large');
      if (!upstream.write(chunk)) {
        client.pause();
        upstream.once('drain', () => client.resume());
      }
    });
    upstream.on('data', (chunk: Buffer) => {
      toClient += chunk.length;
      if (toClient > route.maxResponseBytes) return finish('response too large');
      if (!client.write(chunk)) {
        upstream.pause();
        client.once('drain', () => upstream.resume());
      }
    });
    client.on('end', () => upstream.end());
    upstream.on('end', () => client.end());
    client.setTimeout(idleMs, () => finish('idle timeout'));
    upstream.setTimeout(idleMs, () => finish('idle timeout'));
    client.resume();
  });
}
