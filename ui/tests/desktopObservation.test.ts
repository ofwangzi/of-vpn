import { test } from 'node:test';
import assert from 'node:assert/strict';
import { observedApps, sampleBindings } from '../src/screens/desktopObservation.ts';

const binding = { id: 'work', appPath: 'D:/工具/Cursor.exe' };
const app = { processPath: '\\\\?\\d:\\工具\\CURSOR.EXE', chain: 'B → cage-out-work', cageRouteId: 'work' };

test('only an exact full path and an observed outbound selector count as a desktop match', () => {
  const rows = [app, { ...app, processPath: 'D:/Other/Cursor.exe' }, { ...app, processPath: '' },
    { ...app, processPath: 'D:/工具/helper.exe' }, { ...app, processPath: 'Cursor.exe' },
    { ...app, cageRouteId: null, chain: 'main' }, { ...app, cageRouteId: 'work2', chain: 'A → cage-out-work2' },
    { ...app, cageRouteId: null, chain: '' }];
  assert.deepEqual(sampleBindings([binding], rows).get('work'), { matched: 1, elsewhere: 2, unknown: 1 });
  assert.deepEqual(sampleBindings([binding], []).get('work'), { matched: 0, elsewhere: 0, unknown: 0 });
  assert.equal(sampleBindings([{id: 'bad'}], rows).size, 0);
});

test('the list of connected applications deduplicates full paths and omits incomplete and network paths', () => {
  const rows = [app, ...[binding.appPath, 'Cursor.exe', '//share/tool.exe', 'tool', '', 'C:/App/tool.exe']
    .map(processPath => ({ ...app, processPath }))];
  assert.deepEqual(observedApps(rows), ['C:\\App\\tool.exe', 'D:\\工具\\Cursor.exe']);
});
