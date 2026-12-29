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
