import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import { setCurrentLocale, tr, trBackendText } from '../src/i18n/index.ts';


test('migrated rule notes have Chinese and English translations', () => {
  assert.equal(tr('rules.importedFromNote', { name: 'airport' }, 'zh-CN'), '导入自 airport');
  assert.equal(tr('rules.importedFromNote', { name: 'airport' }, 'en'), 'Imported from airport');
  const tauri = fs.readFileSync(new URL('../src/backend/tauri.ts', import.meta.url), 'utf8');
  const line = tauri.split('\n').find(l => l.includes("invoke('import_source'")) ?? '';
  assert.ok(line.includes('locale: getLocale()'));
});

test('backup size errors state the limit for each format in both languages', () => {
  try {
    setCurrentLocale('en');
    assert.equal(trBackendText('备份文件超过 8 MB'), 'Backup file exceeds 8 MB.');
    assert.equal(trBackendText('加密备份文件超过 12 MB'), 'Encrypted backup file exceeds 12 MB.');
    assert.match(tr('backup.tooLargeDesc'), /8 MB.*12 MB/);
    setCurrentLocale('zh-CN');
    assert.equal(trBackendText('备份文件超过 8 MB'), '备份文件超过 8 MB');
    assert.equal(trBackendText('加密备份文件超过 12 MB'), '加密备份文件超过 12 MB');
    assert.match(tr('backup.tooLargeDesc'), /8 MB.*12 MB/);
    // English UI must show the specific limit rather than the generic BACKUP_INVALID message.
    const copy = fs.readFileSync(new URL('../src/copy.ts', import.meta.url), 'utf8');
    assert.ok(copy.includes("p.msg === '备份文件超过 8 MB'"));
    assert.ok(copy.includes("p.msg === '加密备份文件超过 12 MB'"));
  } finally {
    setCurrentLocale('zh-CN');
  }
});
