import tls from 'tls';
import net from 'net';
import logger from './config/logger.ts';
import { config, ConfigError } from './config/server.ts';
import { database } from './config/database.ts';
import { mongoEnabled } from './utils/mongo-url.ts';
import { getTlsOptions, startTlsReloader } from './protocol/tls.ts';
import { handleRawConnection, handleTLSSocket } from './protocol/connection.ts';
import { setConnInfo } from './protocol/conn-info.ts';
import { registerUserHelpers } from './templates/handlebars.ts';
import { sweepTempFiles } from './services/files.ts';
import { recover, startSweeper } from './services/import.ts';
import { PUBLIC_ROOT } from './utils/safe-path.ts';
import { loadMatchers } from './runtime/matchers.ts';
import { setSiteRoutes, validateRoutes } from './runtime/site-routes.ts';
import { attachStatsStore, createMongoStatsStore, flushStats, stats } from './services/stats.ts';
import { attachPersistence, createMongoPersistence, flushLogs } from './services/logs.ts';

// Config-file routes are checked against the final domains, ADMIN_PATH and port before anything starts.
try {
  setSiteRoutes(
    validateRoutes(config.fileRoutes, { domains: config.allowedDomains, adminPath: config.adminPanelDisabled ? null : config.adminPath, port: Number(config.port) })
  );
} catch (error) {
  if (!(error instanceof ConfigError)) throw error;
  console.error(`Configuration error: ${error.message}`);
  process.exit(1);
}
// MongoDB is optional (comments, stored admins, persisted logs and stats). Without it those
// features stay off and logs/stats live in memory only.
if (mongoEnabled(process.env, config.fileMongo)) {
  await database.connect();
  attachPersistence(createMongoPersistence(database.getLogsCollection()));
  stats.start();
  await attachStatsStore(createMongoStatsStore(database.getStatsCollection()));
} else {
  stats.start();
  logger.info('MongoDB: disabled (set MONGO_ENABLED=true, MONGO_HOST or MONGO_URL to enable comments, stored admins and persistence)');
}
// Load developer-defined Handlebars helpers and route matchers, if present.
await registerUserHelpers();
await loadMatchers();

// Bun's TLSSocket has known issues with the manual PROXY-then-TLS upgrade path.
if (config.proxyEnabled && typeof Bun !== 'undefined') {
  logger.warn('⚠️  PROXY mode with Bun has known issues. Consider using Node.js instead');
  logger.warn('⚠️  See README.md for details and alternatives');
}

// In PROXY mode (or with pass-through routes) we accept raw TCP, parse the PROXY header and/or peek
// the ClientHello, then upgrade to TLS; otherwise we terminate TLS directly.
const passthroughRoutes = config.fileRoutes.filter((r) => r.tlsMode === 'passthrough');
const server = config.proxyEnabled || passthroughRoutes.length > 0
  ? net.createServer(handleRawConnection)
  : tls.createServer(getTlsOptions(), (socket) => {
      setConnInfo(socket, { address: socket.remoteAddress || 'unknown', port: socket.remotePort ?? 0 });
      handleTLSSocket(socket, socket.remoteAddress || 'unknown');
    });

server.listen(config.port);
// Reload the certificate when the files change. Normal mode swaps the server's secure context (new
// handshakes only; open connections keep theirs). PROXY mode builds each TLSSocket from
// getTlsOptions(), which the reloader updates, so nothing needs to be applied to the net server.
const tlsReloader = startTlsReloader({
  keyPath: config.tls.keyPath,
  certPath: config.tls.certPath,
  intervalMs: config.tls.reloadIntervalMs,
  apply: (options) => {
    if (server instanceof tls.Server) server.setSecureContext(options);
  },
});
logger.info(
  config.tls.reloadIntervalMs > 0
    ? `TLS certificate reload: checking every ${config.tls.reloadIntervalMs} ms`
    : 'TLS certificate reload: disabled (TLS_RELOAD_INTERVAL_MS=0)'
);
try {
  await recover(PUBLIC_ROOT);
} catch (error) {
  // An unfinished import could not be undone: do not serve a half-merged site.
  logger.error(`Import recovery failed: ${error instanceof Error ? error.message : 'error'}`);
  process.exit(1);
}
startSweeper();
logger.info(`Import: ${config.import.enabled ? 'enabled' : 'disabled'}`);
if (config.import.enabled && config.import.allowRouteFiles) {
  logger.warn('⚠  IMPORT_ALLOW_ROUTE_FILES=true: an imported archive can add route and style code (remote code execution by any admin certificate)');
}
const swept = await sweepTempFiles();
if (swept > 0) logger.info(`Removed ${swept} orphaned Titan temp file(s)`);
logger.info(
  `🚀 Gemini server started on port ${config.port} (PROXY: ${
    config.proxyEnabled ? 'enabled' : 'disabled'
  })`
);

if (config.adminWarnings.tokenTooShort) {
  logger.warn('⚠  ADMIN_TOKEN is shorter than 16 characters and was ignored');
}
if (config.adminWarnings.invalidFingerprints > 0) {
  logger.warn(
    `⚠  ${config.adminWarnings.invalidFingerprints} invalid entr(y/ies) in ADMIN_CERT_FINGERPRINTS ignored`
  );
}
if (config.proxyTrustedSources && config.proxyTrustedSources.invalid > 0) {
  logger.warn(`⚠  ${config.proxyTrustedSources.invalid} invalid entr(y/ies) in PROXY_TRUSTED_SOURCES ignored`);
}
if (config.proxyEnabled && !config.proxyTrustedSources) {
  logger.warn('⚠  PROXY=true without PROXY_TRUSTED_SOURCES: any client can forge its address with a PROXY header');
}
if (config.defaultHost) {
  logger.info(
    `Default host (_): requests for hosts not in ${config.allowedDomains.length > 0 ? config.allowedDomains.join(', ') : 'none'} are served from public/ (admin panel and Titan stay limited to the listed domains)`
  );
}
if (config.configFile.loaded) {
  logger.info(`Config file: ${config.configFile.path} (${config.fileRoutes.length} routes)`);
} else if (config.configFile.explicit) {
  logger.warn(`⚠  CONFIG_FILE ${config.configFile.path} does not exist; using environment variables only`);
}
for (const r of config.fileRoutes) {
  if (r.type === 'proxy' && r.tlsInsecure) {
    logger.warn(`⚠  Proxy route /${r.path} (${r.upstream?.host}:${r.upstream?.port}): tls_insecure is on, the upstream certificate is not verified`);
  }
}
for (const r of passthroughRoutes) {
  logger.info(
    `Pass-through: ${r.host} -> ${r.upstream?.host}:${r.upstream?.port} (PROXY: ${r.sendProxyProtocol}${
      r.sendProxyProtocol === 'none' ? '' : `, fields: ${r.proxyFields.join(',')}`
    })`
  );
}
if (passthroughRoutes.length > 0) {
  logger.info('Pass-through: TLS is not terminated for these hosts; client certificates reach the upstream untouched');
}
if (config.adminPanelDisabled) {
  logger.info(
    `Admin panel: disabled by config (ADMIN_ENABLED / admin.enabled). Titan: ${config.adminEnabled ? 'enabled' : 'disabled'} (token: ${
      config.adminToken ? 'yes' : 'no'
    }, max size: ${config.titanMaxSize} bytes)`
  );
  if (config.adminFingerprints.length > 0) {
    logger.warn('⚠  Admin panel is disabled: ADMIN_CERT_FINGERPRINTS only authorize plain Titan uploads');
  }
} else {
  logger.info(
    `/${config.adminPath}: ${config.adminPanelEnabled ? 'enabled' : 'disabled'} (client certificate only, fingerprints: ${
      config.adminFingerprints.length
    }). Titan: ${config.adminEnabled ? 'enabled' : 'disabled'} (token: ${
      config.adminToken ? 'yes' : 'no'
    }, max size: ${config.titanMaxSize} bytes)`
  );
  if (!config.adminPanelEnabled) {
    logger.warn(
      `⚠  /${config.adminPath} is disabled: set ADMIN_CERT_FINGERPRINTS to enable it${
        config.adminToken ? ` (ADMIN_TOKEN applies to Titan only and never opens /${config.adminPath})` : ''
      }`
    );
  }
}
const shutdown = async (signal: string) => {
  logger.info(`${signal} received, shutting down gracefully...`);

  tlsReloader.stop();
  server.close(() => logger.info('Server closed'));

  try {
    await flushLogs();
    await flushStats();
    await database.disconnect();
    logger.info('Database disconnected');
  } catch (error) {
    logger.error(`Error disconnecting database: ${error}`);
  }

  process.exit(0);
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

process.on('uncaughtException', (error: NodeJS.ErrnoException) => {
  // A client disconnecting mid-write can surface as a benign socket error;
  // never tear the whole server down for that.
  if (error.code === 'EPIPE' || error.code === 'ECONNRESET') {
    logger.warn(`Ignoring benign socket error: ${error.code}`);
    return;
  }
  logger.error(`Uncaught exception: ${error.message}`);
  logger.error(error.stack);
  shutdown('UNCAUGHT_EXCEPTION');
});

process.on('unhandledRejection', (reason, promise) => {
  logger.error(`Unhandled rejection at ${promise}: ${reason}`);
  shutdown('UNHANDLED_REJECTION');
});
