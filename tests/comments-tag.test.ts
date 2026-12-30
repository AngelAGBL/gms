import { test } from 'node:test';
import assert from 'node:assert/strict';

const { authorTag, formatComments } = await import('../src/services/comments.ts');

const FP1 = '3F9A21' + 'A'.repeat(58);
const FP2 = '7C0B44' + 'A'.repeat(58);

test('authorTag: short stable tag from a valid fingerprint, empty otherwise', () => {
  assert.equal(authorTag(FP1), ' #3F9A21');
  assert.equal(authorTag(undefined), '');
  assert.equal(authorTag('zz'), '');
  assert.equal(authorTag('3f9a21' + 'a'.repeat(58)), '');
});

test('formatComments tells apart equal names and keeps old comments unchanged', () => {
  const t = new Date('2026-01-02T03:04:05Z');
  const out = formatComments([
    { username: 'Ana', comment: 'a', timestamp: t, filePath: 'x.gmi', fingerprint: FP1 },
    { username: 'Ana', comment: 'b', timestamp: t, filePath: 'x.gmi', fingerprint: FP2 },
    { username: 'Ana', comment: 'c', timestamp: t, filePath: 'x.gmi' },
  ]);
  assert.match(out, /👤 Ana #3F9A21 - /);
  assert.match(out, /👤 Ana #7C0B44 - /);
  assert.match(out, /👤 Ana - /);
  assert.ok(!out.includes(FP1), 'the full fingerprint is never rendered publicly');
});
