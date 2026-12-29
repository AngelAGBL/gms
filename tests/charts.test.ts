import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { bar, sparkline, barRows, downsample } from '../src/utils/charts.ts';

describe('charts', () => {
  test('bar scales to width with eighth blocks', () => {
    assert.equal(bar(10, 10, 4), '████');
    assert.equal(bar(5, 10, 4), '██');
    assert.equal(bar(1, 8, 1), '▏');
    assert.equal(bar(4, 8, 1), '▌');
  });
  test('bar handles zero, invalid and over-max values', () => {
    assert.equal(bar(0, 10, 5), '');
    assert.equal(bar(5, 0, 5), '');
    assert.equal(bar(5, 10, 0), '');
    assert.equal(bar(50, 10, 3), '███');
    assert.equal(bar(0.001, 1000, 10), '▏', 'a non-zero value always shows');
  });
  test('sparkline maps min..max to blocks and is flat for zeros', () => {
    assert.equal(sparkline([0, 1, 2, 3, 4, 5, 6, 7]).length, 8);
    assert.equal(sparkline([0, 7]), '▁█');
    assert.equal(sparkline([0, 0, 0]), '▁▁▁');
    assert.equal(sparkline([]), '');
  });
  test('barRows aligns labels and values', () => {
    const rows = barRows([['a', 10], ['long', 5]], { width: 4 });
    assert.deepEqual(rows, ['a    ████ 10', 'long ██    5']);
  });
  test('downsample averages into n points', () => {
    assert.deepEqual(downsample([1, 3, 5, 7], 2), [2, 6]);
    assert.deepEqual(downsample([1, 2], 5), [1, 2]);
  });
});
