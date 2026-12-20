import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cageRunnerCommand, isValidCageId } from '../src/screens/cageCommands.ts';

test('a CLI entry requires the installed launcher and a literal program name', () => {
  assert.equal(cageRunnerCommand(null, 'work', 'claude'), null);
  const exe = "C:/Tools Alice's/ofvpn-run.exe";
  assert.equal(cageRunnerCommand(exe, 'work', 'claude.cmd'), "& 'C:/Tools Alice''s/ofvpn-run.exe' 'work' -- 'claude.cmd'");
  for (const input of ['a b', 'cmd & echo', '$env:path', 'a;echo', '-c', 'a|b', 'a\nb', "'"]) {
    assert.equal(cageRunnerCommand(exe, 'work', input), null);
  }
});

test('Cage ids are single safe arguments and reserve the probe selector', () => {
  for (const id of ['main', 'dev-1', '9']) assert.ok(isValidCageId(id));
  for (const id of ['probe', '-a', 'a-', 'a b', '0'.repeat(17), 'a;echo']) {
    assert.equal(cageRunnerCommand('runner', id, 'claude'), null);
  }
});
