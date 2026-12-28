import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isAtLogTail } from '../src/screens/logsModel.ts';
import { rollbackFailedOverride } from '../src/storeModel.ts';
import { isCurrentAsyncOperation } from '../src/backend/mockModel.ts';

test('log tail threshold follows only a viewport that is at its end', () => {
  assert.equal(isAtLogTail(500, 400, 100), true);
  assert.equal(isAtLogTail(500, 359, 100), false);
  assert.equal(isAtLogTail(500, 400, 100, 0), false);
});

test('failed optimistic setting writes roll back only the still-current attempt', () => {
  assert.equal(rollbackFailedOverride('dark', 'dark', false), null);
  assert.equal(rollbackFailedOverride('light', 'dark', false), 'light');
  assert.equal(rollbackFailedOverride('dark', 'dark', true), 'dark');
});

test('a delayed mock operation cannot publish after a newer operation starts', () => {
  assert.equal(isCurrentAsyncOperation(2, 2), true);
  assert.equal(isCurrentAsyncOperation(1, 2), false);
});
