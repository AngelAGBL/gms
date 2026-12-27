import { config } from '../config/server.ts';
import { GEMINI_PROTOCOL, TITAN_PROTOCOL } from '../constants.ts';

/**
 * Validates if the domain is allowed (case-insensitive).
 */
export function isAllowedDomain(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return config.allowedDomains.some((d) => d.toLowerCase() === host);
}


/**
 * Validates request buffer for protocol compliance (`gemini://` or `titan://`)
 * @returns null if valid, error message if invalid
 */
export function validateRequestBuffer(buffer: Buffer): string | null {
  let requestStr: string;

  // Try to decode as UTF-8
  try {
    requestStr = buffer.toString('utf-8');
  } catch (error) {
    return 'Invalid encoding';
  }

  // Check for control characters (except space)
  if (/[\x00-\x08\x0B-\x0C\x0E-\x1F\x7F]/.test(requestStr)) {
    return 'Invalid characters';
  }

  // Validate protocol incrementally as data arrives: the text must be a prefix
  // of, or start with, one of the accepted schemes.
  const matchesScheme = (scheme: string) =>
    requestStr.length < scheme.length
      ? scheme.startsWith(requestStr)
      : requestStr.startsWith(scheme);
  if (requestStr.length > 0 && !matchesScheme(GEMINI_PROTOCOL) && !matchesScheme(TITAN_PROTOCOL)) {
    return 'Invalid URL';
  }
  return null; // Valid so far
}