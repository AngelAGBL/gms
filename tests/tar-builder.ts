import { spawnSync } from 'node:child_process';

export interface HeaderOpts {
  name?: string;
  /** Raw name bytes (for invalid UTF-8). */
  rawName?: Buffer;
  prefix?: string;
  size?: number | string;
  type?: string;
  linkname?: string;
  /** 'ustar' (default, "ustar\0" + "00"), 'gnu' ("ustar  \0") or 'none'. */
  magic?: 'ustar' | 'gnu' | 'none';
  badChecksum?: boolean;
}

/** One 512-byte tar header with a correct checksum (unless `badChecksum`). */
export function header(o: HeaderOpts): Buffer {
  const b = Buffer.alloc(512);
  if (o.rawName) o.rawName.copy(b, 0);
  else b.write(o.name ?? '', 0, 100, 'utf8');
  b.write('0000644\0', 100, 'latin1');
  b.write('0000000\0', 108, 'latin1');
  b.write('0000000\0', 116, 'latin1');
  const size = typeof o.size === 'string' ? o.size : (o.size ?? 0).toString(8).padStart(11, '0') + '\0';
  b.write(size, 124, 'latin1');
  b.write('00000000000\0', 136, 'latin1');
  b.write(o.type ?? '0', 156, 'latin1');
  b.write(o.linkname ?? '', 157, 100, 'utf8');
  const magic = o.magic ?? 'ustar';
  if (magic === 'ustar') b.write('ustar\u000000', 257, 'latin1');
  else if (magic === 'gnu') b.write('ustar  \0', 257, 'latin1');
  if (o.prefix) b.write(o.prefix, 345, 155, 'utf8');
  b.fill(0x20, 148, 156);
  let sum = 0;
  for (const x of b) sum += x;
  b.write(o.badChecksum ? '0000001\0' : sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
  return b;
}

const pad = (n: number) => Buffer.alloc((512 - (n % 512)) % 512);

/** Header + data + padding. */
export function entry(o: HeaderOpts, data: Buffer = Buffer.alloc(0)): Buffer {
  return Buffer.concat([header({ size: data.length, ...o }), data, pad(data.length)]);
}

export const file = (name: string, content: string | Buffer = '') =>
  entry({ name }, Buffer.isBuffer(content) ? content : Buffer.from(content));
export const dir = (name: string) => entry({ name: name.endsWith('/') ? name : `${name}/`, type: '5' });
export const symlink = (name: string, target: string) => entry({ name, type: '2', linkname: target });
export const hardlink = (name: string, target: string) => entry({ name, type: '1', linkname: target });
export const chardev = (name: string) => entry({ name, type: '3' });
export const blockdev = (name: string) => entry({ name, type: '4' });
export const fifo = (name: string) => entry({ name, type: '6' });

/** GNU `L` long name record; follow it with the entry that uses the name. */
export const gnuLong = (name: string) =>
  entry({ name: '././@LongLink', type: 'L' }, Buffer.concat([Buffer.from(name, 'utf8'), Buffer.from([0])]));

/** pax `x` record built from key/value pairs (length prefixes computed). */
export function pax(records: Record<string, string>, type = 'x'): Buffer {
  const parts: Buffer[] = [];
  for (const [k, v] of Object.entries(records)) {
    const body = Buffer.from(` ${k}=${v}\n`, 'utf8');
    let len = body.length + 1;
    while (String(len).length + body.length !== len) len = String(len).length + body.length;
    parts.push(Buffer.concat([Buffer.from(String(len)), body]));
  }
  return entry({ name: 'PaxHeader', type }, Buffer.concat(parts));
}

export const end = (blocks = 2) => Buffer.alloc(512 * blocks);
export function tar(...parts: Buffer[]): Buffer {
  const used = parts.reduce((n, p) => n + p.length, 0) + 1024;
  return Buffer.concat([...parts, end(), Buffer.alloc((10240 - (used % 10240)) % 10240)]);
}

/** Compresses with the system xz. */
export function xz(input: Buffer): Buffer {
  const r = spawnSync('xz', ['--compress', '--stdout', '-1'], { input, maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error('xz failed');
  return r.stdout;
}
