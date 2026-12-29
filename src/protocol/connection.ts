import tls from 'tls';
import net from 'net';
import logger from '../config/logger.ts';
import { handleRequest } from '../handlers/request.ts';
import { handleTitan } from '../handlers/titan.ts';
import { validateRequestBuffer } from '../utils/validation.ts';
import { setConnInfo } from './conn-info.ts';
import { parseClientHello } from './client-hello.ts';
import { acquirePassthroughSlot, relayPassthrough, releasePassthroughSlot } from './passthrough.ts';
import { parseProxyV1Header, parseProxyV2Header } from './proxy.ts';
import { getSiteRoutes, selectSniRoute } from '../runtime/site-routes.ts';
import { getTlsOptions } from './tls.ts';
import { config, isTrustedSource } from '../config/server.ts';
import {
  CLIENT_HELLO_TIMEOUT_MS,
  MAX_PROXY_V1_SIZE,
  MAX_PROXY_V2_SIZE,
  MAX_REQUEST_SIZE,
  MIN_VALID_REQUEST_LENGTH,
  PROXY_V1_PREFIX,
  PROXY_V2_SIGNATURE,
  REQUEST_TIMEOUT,
  StatusCode,
  TITAN_PROTOCOL,
} from '../constants.ts';
import type { ProxyInfo } from '../types.ts';

/**
 * Reads a Gemini request from a TLS socket, validating it incrementally, then
 * dispatches the completed request line to the request handler.
 */
export function handleTLSSocket(socket: tls.TLSSocket, clientAddress: string): void {
  let buffer = Buffer.alloc(0);
  let requestComplete = false;
  let validationFailed = false;

  // Stop consuming input once the request is parsed, but DO NOT remove the
  // 'error' handler: a client disconnecting mid-response surfaces as EPIPE/
  // ECONNRESET on the socket, and without a listener it would crash the process.
  const stopReading = () => {
    socket.removeAllListeners('data');
    socket.removeAllListeners('end');
    socket.setTimeout(0);
  };

  const rejectRequest = (message: string) => {
    if (validationFailed || requestComplete) return;
    validationFailed = true;

    logger.warn(`${message} from ${clientAddress}`);

    try {
      if (socket.writable) {
        socket.write(`${StatusCode.BAD_REQUEST} Bad Request: ${message}\r\n`);
      }
    } catch (error) {
      logger.debug(`Could not write error response: ${error}`);
    }

    try {
      if (!socket.destroyed) socket.destroy();
    } catch (error) {
      logger.debug(`Could not destroy socket: ${error}`);
    }

    stopReading();
  };

  socket.on('secureConnect', () => {
    logger.info(`✓ TLS established for ${clientAddress}`);
  });

  socket.on('data', (chunk: Buffer) => {
    if (requestComplete || validationFailed) return;

    buffer = Buffer.concat([buffer, chunk]);

    // Only the first line is text. Titan bodies that follow it are binary, so
    // validate the line bytes alone.
    const crlf = buffer.indexOf('\r\n');
    if (crlf === -1) {
      if (buffer.length > MAX_REQUEST_SIZE) {
        rejectRequest('Request too long');
        return;
      }
      const incompleteError = validateRequestBuffer(buffer);
      if (incompleteError) rejectRequest(incompleteError);
      return;
    }
    if (crlf > MAX_REQUEST_SIZE - 2) {
      rejectRequest('Request too long');
      return;
    }
    const lineBytes = buffer.subarray(0, crlf);
    const validationError = validateRequestBuffer(lineBytes);
    if (validationError) {
      rejectRequest(validationError);
      return;
    }

    const requestLine = lineBytes.toString('utf-8');
    if (requestLine.length < MIN_VALID_REQUEST_LENGTH) {
      rejectRequest('Invalid URL format');
      return;
    }

    const isTitan = requestLine.startsWith(TITAN_PROTOCOL);
    if (!isTitan && buffer.length > MAX_REQUEST_SIZE) {
      rejectRequest('Request too long');
      return;
    }
    requestComplete = true;
    if (isTitan) {
      // Hand over the socket (and any body bytes already read). Pause first so
      // nothing is lost while the handler validates asynchronously; the
      // 'error' listener stays.
      const initial = buffer.subarray(crlf + 2);
      socket.pause();
      socket.removeAllListeners('data');
      socket.removeAllListeners('end');
      socket.setTimeout(0);
      void handleTitan(socket, requestLine, initial, clientAddress);
      return;
    }
    stopReading();
    handleRequest(socket, requestLine, clientAddress);
  });

  socket.on('end', () => {
    if (!requestComplete && !validationFailed && buffer.length > 0) {
      logger.warn(`Client closed connection with incomplete request from ${clientAddress}`);
    }
  });

  socket.setTimeout(REQUEST_TIMEOUT, () => {
    if (!requestComplete && !validationFailed) {
      rejectRequest('Timeout');
    }
  });

  socket.on('error', (error: NodeJS.ErrnoException) => {
    // A client closing the connection mid-response is normal — don't crash.
    if (error.code === 'EPIPE' || error.code === 'ECONNRESET') {
      logger.debug(`Client disconnected (${error.code}) from ${clientAddress}`);
    } else if (!validationFailed && !requestComplete) {
      logger.error(`Socket error from ${clientAddress}: ${error.message}`);
    } else {
      logger.debug(`Socket error from ${clientAddress}: ${error.message}`);
    }
    if (!socket.destroyed) socket.destroy();
  });
}

/** Wraps a raw socket in server-side TLS and hands it to the Gemini request reader. */
function terminateTLS(rawSocket: net.Socket, tlsData: Buffer, address: string, port: number): void {
  // Bytes already read (the PROXY leftover and/or the peeked ClientHello) belong to the handshake.
  if (tlsData.length > 0) {
    rawSocket.unshift(tlsData);
  }
  const tlsSocket = new tls.TLSSocket(rawSocket, {
    isServer: true,
    ...getTlsOptions(),
  });
  // Nudge TLS to consume the buffered handshake bytes.
  if (tlsData.length > 0) {
    setImmediate(() => rawSocket.emit('readable'));
  }
  setConnInfo(tlsSocket, { address, port });
  handleTLSSocket(tlsSocket, address);
}
/**
 * Decides what to do with a raw socket whose PROXY header (if any) is already consumed. `leftover`
 * holds bytes read past it. Without pass-through routes the connection is terminated as always;
 * with them the ClientHello is peeked (bounded, timed) and matched by SNI: relayed raw to the
 * route's upstream, or terminated here with every peeked byte replayed into the TLS handshake.
 */
export function routeConnection(rawSocket: net.Socket, leftover: Buffer, address: string, port: number): void {
  const routes = getSiteRoutes();
  if (!routes.some((r) => r.tlsMode === 'passthrough')) {
    terminateTLS(rawSocket, leftover, address, port);
    return;
  }
  if (!acquirePassthroughSlot()) {
    logger.warn(`Too many pass-through connections, closed ${address}`);
    rawSocket.on('error', () => {});
    rawSocket.destroy();
    return;
  }
  let buffer = leftover;
  let done = false;
  const stop = (): void => {
    done = true;
    clearTimeout(timer);
    rawSocket.off('readable', onReadable);
    rawSocket.off('error', onError);
  };
  const drop = (why: string): void => {
    if (done) return;
    stop();
    releasePassthroughSlot();
    logger.debug(`ClientHello from ${address}: ${why}, connection closed`);
    rawSocket.on('error', () => {});
    rawSocket.destroy();
  };
  const onError = (): void => drop('socket error');
  const timer = setTimeout(() => drop('timeout'), CLIENT_HELLO_TIMEOUT_MS);
  const check = (): boolean => {
    const hello = parseClientHello(buffer);
    if (hello.kind === 'incomplete') return false;
    if (hello.kind === 'invalid') {
      drop(hello.reason);
      return true;
    }
    stop();
    const route = selectSniRoute(routes, config.allowedDomains, hello.sni);
    if (route) {
      relayPassthrough(rawSocket, route, { sni: hello.sni, hello: buffer, clientAddress: address, clientPort: port });
    } else {
      releasePassthroughSlot();
      terminateTLS(rawSocket, buffer, address, port);
    }
    return true;
  };
  function onReadable(): void {
    if (done) return;
    let chunk: Buffer | null;
    while ((chunk = rawSocket.read()) !== null) {
      buffer = Buffer.concat([buffer, chunk]);
      if (check()) return;
    }
  }
  // 'readable' (manual reads) is required for unshift() to work correctly.
  rawSocket.on('readable', onReadable);
  rawSocket.on('error', onError);
  if (leftover.length > 0 && check()) return;
  onReadable();
}
/** Entry point for raw TCP connections (PROXY mode and/or pass-through routes). */
export function handleRawConnection(rawSocket: net.Socket): void {
  if (config.proxyEnabled) {
    handleConnectionWithProxy(rawSocket);
    return;
  }
  routeConnection(rawSocket, Buffer.alloc(0), rawSocket.remoteAddress || 'unknown', rawSocket.remotePort ?? 0);
}
/**
 * Handles a raw TCP connection prefixed with a PROXY protocol header.
 * Parses the header to recover the real client address, then upgrades the
 * connection to TLS and hands it to {@link handleTLSSocket}.
 */
export function handleConnectionWithProxy(rawSocket: net.Socket): void {
  let proxyBuffer = Buffer.alloc(0);
  let proxyParsed = false;
  let realClientAddress = rawSocket.remoteAddress || 'unknown';
  let realClientPort = rawSocket.remotePort ?? 0;
  let connectionClosed = false;
  let proxyHeaderLength = 0;

  // With PROXY_TRUSTED_SOURCES set, only listed sockets may speak PROXY (fail closed).
  const trusted = config.proxyTrustedSources;
  if (trusted && !isTrustedSource(trusted, rawSocket.remoteAddress)) {
    logger.warn('PROXY header from untrusted source, connection closed');
    rawSocket.on('error', () => {});
    rawSocket.destroy();
    return;
  }
  const closeConnection = (message?: string) => {
    if (connectionClosed) return;
    connectionClosed = true;

    if (message) logger.warn(`${message} from ${realClientAddress}`);

    try {
      rawSocket.destroy();
    } catch (error) {
      logger.debug(`Error closing connection: ${error}`);
    }
  };

  /** Attempts to parse a complete PROXY header from the accumulated buffer. */
  const tryParseProxy = (): boolean => {
    let proxyInfo: ProxyInfo | null = null;

    const looksLikeV2 =
      proxyBuffer.length >= PROXY_V2_SIGNATURE.length &&
      proxyBuffer.subarray(0, PROXY_V2_SIGNATURE.length).equals(PROXY_V2_SIGNATURE);
    const looksLikeV1 = proxyBuffer
      .toString('utf-8', 0, Math.min(6, proxyBuffer.length))
      .startsWith(PROXY_V1_PREFIX);

    if (looksLikeV2) {
      const result = parseProxyV2Header(proxyBuffer);
      if (result.headerLength === 0) {
        if (proxyBuffer.length > MAX_PROXY_V2_SIZE) {
          closeConnection('Invalid PROXY v2 header');
          return false;
        }
        return false; // Need more data.
      }
      proxyHeaderLength = result.headerLength;
      proxyInfo = result.info;
    } else if (looksLikeV1) {
      const bufferStr = proxyBuffer.toString('utf-8');
      const crlfIndex = bufferStr.indexOf('\r\n');
      if (crlfIndex === -1) {
        if (proxyBuffer.length > MAX_PROXY_V1_SIZE) {
          closeConnection('Invalid PROXY v1 header');
          return false;
        }
        return false; // Need more data.
      }
      proxyHeaderLength = crlfIndex + 2;
      proxyInfo = parseProxyV1Header(bufferStr.substring(0, crlfIndex));
    } else if (proxyBuffer.length >= 6) {
      closeConnection('Expected PROXY protocol header');
      return false;
    } else {
      return false; // Need more data.
    }

    if (proxyInfo) {
      realClientAddress = proxyInfo.srcAddress;
      realClientPort = proxyInfo.srcPort;
      // The real client is surfaced in the per-request log; keep this at debug.
      logger.debug(`PROXY: Real client ${realClientAddress}:${proxyInfo.srcPort}`);
    }

    return true;
  };

  const upgradeToTLS = () => {
    rawSocket.removeAllListeners('readable');
    rawSocket.removeAllListeners('timeout');
    rawSocket.removeAllListeners('error');
    rawSocket.setTimeout(0);
    // Any bytes after the PROXY header belong to the TLS handshake.
    const tlsData = proxyBuffer.subarray(proxyHeaderLength);
    logger.debug(`PROXY header: ${proxyHeaderLength} bytes, TLS data: ${tlsData.length} bytes`);
    routeConnection(rawSocket, tlsData, realClientAddress, realClientPort);
  };
  const handleReadable = () => {
    if (connectionClosed || proxyParsed) return;

    let chunk: Buffer | null;
    while ((chunk = rawSocket.read()) !== null) {
      proxyBuffer = Buffer.concat([proxyBuffer, chunk]);

      if (tryParseProxy()) {
        proxyParsed = true;
        upgradeToTLS();
        return;
      }
    }
  };

  // 'readable' (manual reads) is required for unshift() to work correctly.
  rawSocket.on('readable', handleReadable);

  rawSocket.setTimeout(REQUEST_TIMEOUT, () => {
    if (!proxyParsed) closeConnection('Timeout waiting for PROXY header');
  });

  rawSocket.on('error', (error) => {
    if (!connectionClosed) {
      logger.error(`Socket error from ${realClientAddress}: ${error.message}`);
      closeConnection();
    }
  });
}
