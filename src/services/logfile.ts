import fs from 'node:fs';
import path from 'node:path';
import { Writable } from 'node:stream';
import { config } from '../config/server.ts';
import { levelName, parseLogLine, redactLogText } from './logs.ts';

// Persistent log file. Like logs.ts this module is imported by the logger: it must never import the
// logger and never log through it (problems go to stderr once). Lines are the redacted text form
// (`<time> <LEVEL> <message>`), so tokens, fingerprints, queries and control characters never reach
// the file. The file rotates by size: gms.log -> gms.log.1 -> ... (oldest dropped).

/** Appending rotating writer. Rotation renames synchronously; writes are asynchronous. */
export class RotatingFile {
  private stream: fs.WriteStream | null = null;
  private size = 0;
  private dead = false;
  readonly file: string;
  private readonly maxBytes: number;
  private readonly maxFiles: number;
  private readonly onError: (message: string) => void;
  constructor(
    file: string,
    maxBytes: number,
    maxFiles: number,
    onError: (message: string) => void = (m) => process.stderr.write(`${m}\n`)
  ) {
    this.file = file;
    this.maxBytes = maxBytes;
    this.maxFiles = maxFiles;
    this.onError = onError;
  }
  /** Creates the directory and opens the file; false (after one warning) when it cannot be written. */
  open(): boolean {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o750 });
      this.stream = this.create();
      this.size = fs.statSync(this.file).size;
      return true;
    } catch (error) {
      this.fail(error);
      return false;
    }
  }
  private create(): fs.WriteStream {
    // Bind the stream to the inode now (not to the path): a later rotation must not redirect it.
    const s = fs.createWriteStream(this.file, { fd: fs.openSync(this.file, 'a', 0o640) });
    s.on('error', (error) => this.fail(error));
    return s;
  }
  private fail(error: unknown): void {
    if (this.dead) return;
    this.dead = true;
    this.stream = null;
    this.onError(`Log file disabled (${this.file}): ${error instanceof Error ? error.message : String(error)}`);
  }
  private rotate(): void {
    const old = this.stream;
    try {
      for (let i = this.maxFiles - 1; i >= 1; i--) {
        const from = `${this.file}.${i}`;
        if (fs.existsSync(from)) fs.renameSync(from, `${this.file}.${i + 1}`);
      }
      // Pending data of the old stream lands in the renamed file (same inode).
      if (this.maxFiles > 0) fs.renameSync(this.file, `${this.file}.1`);
      else fs.truncateSync(this.file, 0);
      const excess = `${this.file}.${this.maxFiles + 1}`;
      if (fs.existsSync(excess)) fs.rmSync(excess);
      this.stream = this.create();
      this.size = 0;
      old?.end();
    } catch (error) {
      this.fail(error);
    }
  }
  write(line: string): void {
    if (this.dead || !this.stream) return;
    const data = line.endsWith('\n') ? line : line + '\n';
    const bytes = Buffer.byteLength(data);
    if (this.size > 0 && this.size + bytes > this.maxBytes) this.rotate();
    if (this.dead || !this.stream) return;
    this.size += bytes;
    this.stream.write(data);
  }
  close(): void {
    this.stream?.end();
    this.stream = null;
  }
}

/** Plain-text line for one pino JSON line (redacted), or null when empty. */
export function fileLine(raw: string): string | null {
  const e = parseLogLine(raw);
  if (!e) return null;
  return `${redactLogText(e.time)} ${levelName(e.level)} ${redactLogText(e.msg)}`;
}

/** Writable for pino.multistream, or null when file logging is off or the file cannot be opened. */
export function createFileSink(): Writable | null {
  if (!config.logFile) return null;
  const file = new RotatingFile(config.logFile, config.logMaxBytes, config.logMaxFiles);
  if (!file.open()) return null;
  return new Writable({
    write(chunk: Buffer | string, _enc, cb) {
      try {
        for (const raw of chunk.toString().split('\n')) {
          const line = fileLine(raw);
          if (line !== null) file.write(line);
        }
      } catch {
        /* never fail the logger */
      }
      cb();
    },
    final(cb) {
      file.close();
      cb();
    },
  });
}
