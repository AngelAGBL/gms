/** Selectable fields of the PROXY header sent to a proxy route's upstream (`proxy_fields`). */
export const PROXY_FIELDS = [
  'client_ip',
  'client_port',
  'sni',
  'tls_version',
  'tls_cipher',
  'client_cert_cn',
  'client_cert_fingerprint',
] as const;
export type ProxyField = (typeof PROXY_FIELDS)[number];

/** The only fields a v1 header can carry (v1 has no TLVs). */
export const V1_FIELDS: readonly ProxyField[] = ['client_ip', 'client_port'];

/** Fields that need a terminated TLS session (unknown when TLS is passed through). */
export const TERMINATION_ONLY: readonly ProxyField[] = [
  'tls_version',
  'tls_cipher',
  'client_cert_cn',
  'client_cert_fingerprint',
];

/** Used when a route has no `proxy_fields`: only the client address, as before. */
export const DEFAULT_PROXY_FIELDS: readonly ProxyField[] = ['client_ip'];

/** PROXY v2 TLV types. */
export const PP2_TYPE_AUTHORITY = 0x02;
export const PP2_TYPE_SSL = 0x20;
export const PP2_SUBTYPE_SSL_VERSION = 0x21;
export const PP2_SUBTYPE_SSL_CN = 0x22;
export const PP2_SUBTYPE_SSL_CIPHER = 0x23;
/**
 * 0xE0 is in the range the PROXY v2 spec reserves for application-specific TLVs (0xE0-0xEF). It
 * is not a standard type: gms uses it for the client certificate SHA-256 fingerprint, as 64
 * uppercase hex characters without colons.
 */
export const PP2_TYPE_CUSTOM_CERT_FINGERPRINT = 0xe0;
