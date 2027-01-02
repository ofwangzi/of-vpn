import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import { setCurrentLocale, tr, trBackendText, trErrorCode } from '../src/i18n/index.ts';
import { userMsg } from '../src/copy.ts';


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
    for (const code of ['BACKUP_INVALID', 'BACKUP_WRITE']) {
      assert.equal(userMsg({ code, msg: '备份文件超过 8 MB' }), 'Backup file exceeds 8 MB.');
      assert.equal(userMsg({ code, msg: '加密备份文件超过 12 MB' }), 'Encrypted backup file exceeds 12 MB.');
    }
    setCurrentLocale('zh-CN');
    assert.equal(trBackendText('备份文件超过 8 MB'), '备份文件超过 8 MB');
    assert.equal(trBackendText('加密备份文件超过 12 MB'), '加密备份文件超过 12 MB');
    assert.match(tr('backup.tooLargeDesc'), /8 MB.*12 MB/);
  } finally {
    setCurrentLocale('zh-CN');
  }
});

test('backup errors distinguish restore rollback, missing data and incompatible files from disk errors', () => {
  const partial = { code: 'BACKUP_WRITE', msg: '恢复失败，部分设置或密钥未能还原，请保留备份文件并重试' };
  try {
    setCurrentLocale('en');
    assert.match(userMsg(partial), /some settings or keys.*keep the backup file.*try again/i);
    assert.match(userMsg(JSON.stringify({ code: 'BACKUP_WRITE', msg: '备份没有恢复，已保留原来的设置和密钥' })), /original settings and keys.*preserved/i);
    assert.match(userMsg({ code: 'BACKUP_WRITE', msg: '本机数据缺失，未导出备份' }), /local data.*missing/i);
    assert.match(userMsg({ code: 'BACKUP_WRITE', msg: '无法读取本机存储，未更改任何备份或设置' }), /could not read local storage/i);
    for (const msg of ['无法生成备份加密参数', '备份加密失败']) {
      assert.match(userMsg({ code: 'BACKUP_WRITE', msg }), /encrypt/i);
    }
    assert.match(userMsg({ code: 'BACKUP_INVALID', msg: '不是 ofVPN 的备份文件' }), /not an ofVPN backup/i);
    for (const format of ['备份格式', '加密备份格式']) {
      assert.match(userMsg({ code: 'BACKUP_INVALID', msg: `这个备份来自更新的 ofVPN（${format} v9），当前版本读不了` }), /newer.*ofVPN.*v9/i);
    }
    assert.equal(userMsg({ code: 'BACKUP_WRITE', msg: 'io error: example' }), trErrorCode('BACKUP_WRITE'));
    setCurrentLocale('zh-CN');
    assert.equal(userMsg(partial), partial.msg);
  } finally {
    setCurrentLocale('zh-CN');
  }
});

test('HTTP subscription toggle copy, risk note, and error guidance stay aligned', () => {
  const zhLabel = tr('settings.allowHttpSubLabel', undefined, 'zh-CN');
  const zhRisk = tr('settings.allowHttpSubRisk', undefined, 'zh-CN');
  assert.equal(zhLabel, '允许未加密的 HTTP 订阅链接');
  assert.match(zhRisk, /篡改/);
  assert.match(zhRisk, /明文/);

  const userErrorRs = fs.readFileSync(new URL('../../crates/ofvpn-core/src/user_error.rs', import.meta.url), 'utf8');
  assert.ok(userErrorRs.includes('设置 → 高级'));
  assert.ok(userErrorRs.includes(zhLabel));

  const enErr = trErrorCode('SUB_URL_NOT_HTTPS', 'en') ?? '';
  assert.match(enErr, /Settings → Advanced/);
  assert.ok(enErr.includes(tr('settings.allowHttpSubLabel', undefined, 'en')));

  const settingsTsx = fs.readFileSync(new URL('../src/screens/Settings.tsx', import.meta.url), 'utf8');
  assert.ok(settingsTsx.includes('allowHttpSubscriptions'));
  assert.ok(settingsTsx.includes('settings.allowHttpSubRisk'));
});

test('HTTPS-to-HTTP downgrade redirect uses dedicated Chinese and English messages without toggle guidance', () => {
  const userErrorRs = fs.readFileSync(new URL('../../crates/ofvpn-core/src/user_error.rs', import.meta.url), 'utf8');
  const match = userErrorRs.match(/code:\s*"SUB_URL_HTTPS_DOWNGRADE",\s*msg:\s*"([^"]+)"/);
  assert.ok(match, 'SUB_URL_HTTPS_DOWNGRADE must exist in user_error.rs');
  const zhMsg = match[1];
  assert.match(zhMsg, /HTTPS/);
  assert.match(zhMsg, /HTTP/);
  assert.doesNotMatch(zhMsg, /设置 → 高级|允许未加密的 HTTP 订阅链接/);

  const enMsg = trErrorCode('SUB_URL_HTTPS_DOWNGRADE', 'en') ?? '';
  assert.match(enMsg, /HTTPS/i);
  assert.match(enMsg, /unencrypted HTTP/i);
  assert.match(enMsg, /blocked/i);
  assert.doesNotMatch(enMsg, /Settings → Advanced|Allow unencrypted HTTP subscription URLs/);
  assert.equal(trBackendText(zhMsg, 'en'), enMsg);

  try {
    setCurrentLocale('zh-CN');
    assert.equal(trErrorCode('SUB_URL_HTTPS_DOWNGRADE'), null);
    assert.equal(trBackendText(zhMsg), zhMsg);
    setCurrentLocale('en');
    assert.equal(trErrorCode('SUB_URL_HTTPS_DOWNGRADE'), enMsg);
    assert.equal(trBackendText(zhMsg), enMsg);
  } finally {
    setCurrentLocale('zh-CN');
  }
});
