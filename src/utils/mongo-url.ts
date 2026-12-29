/**
 * MongoDB connection URL. `MONGO_URL` wins when set; otherwise it is built from
 * MONGO_HOST (default `mongo:27017`), MONGO_USER and MONGO_PASS. Credentials are
 * percent-encoded and authenticated against the `admin` database.
 */
export function buildMongoUrl(env: Record<string, string | undefined> = process.env): string {
  if (env.MONGO_URL) return env.MONGO_URL;
  const host = env.MONGO_HOST || 'mongo:27017';
  if (!env.MONGO_USER) return `mongodb://${host}`;
  const user = encodeURIComponent(env.MONGO_USER);
  const pass = encodeURIComponent(env.MONGO_PASS ?? '');
  return `mongodb://${user}:${pass}@${host}/?authSource=admin`;
}

/**
 * MongoDB is optional. Precedence: `MONGO_ENABLED=true|false`, then `admin.mongodb` from the config
 * file, then enabled only if `MONGO_URL` or `MONGO_HOST` is set, so a plain start needs no database.
 */
export function mongoEnabled(env: Record<string, string | undefined> = process.env, file?: boolean): boolean {
  const v = env.MONGO_ENABLED?.trim().toLowerCase();
  if (v === 'true') return true;
  if (v === 'false') return false;
  if (file !== undefined) return file;
  return Boolean(env.MONGO_URL || env.MONGO_HOST);
}
