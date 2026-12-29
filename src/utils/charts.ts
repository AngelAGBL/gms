// Pure text-chart helpers (no I/O). Output is meant for ``` preformatted blocks.
const PARTIAL = ['', '▏', '▎', '▍', '▌', '▋', '▊', '▉'];
const SPARK = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/** Horizontal bar of at most `width` cells for `value` out of `max` (eighth-block resolution). */
export function bar(value: number, max: number, width: number): string {
  if (!(width > 0) || !(max > 0) || !(value > 0)) return '';
  const eighths = Math.min(width * 8, Math.max(1, Math.round((Math.min(value, max) / max) * width * 8)));
  return '█'.repeat(Math.floor(eighths / 8)) + PARTIAL[eighths % 8];
}

/** One character per value, scaled to the largest value (all zero gives the lowest block). */
export function sparkline(values: number[]): string {
  const max = Math.max(0, ...values);
  return values
    .map((v) => (max > 0 && v > 0 ? SPARK[Math.min(7, Math.floor((v / max) * 7))] : SPARK[0]))
    .join('');
}

/** Averages `values` into at most `n` points (returns a copy when already short enough). */
export function downsample(values: number[], n: number): number[] {
  if (values.length <= n) return values.slice();
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const from = Math.floor((i * values.length) / n);
    const to = Math.max(from + 1, Math.floor(((i + 1) * values.length) / n));
    const part = values.slice(from, to);
    out.push(part.reduce((a, b) => a + b, 0) / part.length);
  }
  return out;
}

/** Lines `label  bar value`, labels padded to the longest and bars scaled to the largest value. */
export function barRows(rows: Array<[string, number]>, opts: { width: number }): string[] {
  const labelWidth = Math.max(0, ...rows.map(([l]) => [...l].length));
  const max = Math.max(0, ...rows.map(([, v]) => v));
  const valueWidth = Math.max(0, ...rows.map(([, v]) => String(v).length));
  return rows.map(([label, value]) => {
    const pad = ' '.repeat(labelWidth - [...label].length);
    return `${label}${pad} ${bar(value, max, opts.width).padEnd(opts.width)} ${String(value).padStart(valueWidth)}`;
  });
}
