/** Invalid configuration: reported once at startup without a stack trace. */
export class ConfigError extends Error {}
/** Normalizes a SHA-256 fingerprint to 64 uppercase hex chars, or null if invalid. */
export function normalizeFingerprint(value: string): string | null {
  const hex = value.trim().replace(/:/g, '').toUpperCase();
  return /^[0-9A-F]{64}$/.test(hex) ? hex : null;
}
