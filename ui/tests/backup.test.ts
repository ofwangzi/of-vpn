import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  backupErrorCode,
  ENCRYPTED_BACKUP_FORMAT,
  isEncryptedBackupText,
  isPassphraseRejection,
  MIN_BACKUP_PASSPHRASE_LEN,
  validateExportPassphrase,
} from '../src/screens/backupModel.ts';
import { ERROR_CODE_EN, setCurrentLocale, trBackendText, trErrorCode } from '../src/i18n/index.ts';

test('isEncryptedBackupText distinguishes encrypted envelopes from plaintext and invalid JSON', () => {
  const bom = '\uFEFF';
  assert.equal(isEncryptedBackupText(bom + JSON.stringify({ format: ENCRYPTED_BACKUP_FORMAT, version: 1 })), true);
  assert.equal(isEncryptedBackupText(bom + JSON.stringify({ format: 'ofvpn-backup', version: 1 })), false);
  assert.equal(isEncryptedBackupText(JSON.stringify({ format: ENCRYPTED_BACKUP_FORMAT, version: 1 })), true);
  assert.equal(isEncryptedBackupText(JSON.stringify({ format: 'ofvpn-backup', version: 1 })), false);
  assert.equal(isEncryptedBackupText('not json'), false);
  assert.equal(isEncryptedBackupText('null'), false);
});

test('validateExportPassphrase enforces minimum length, non-blank, and confirmation match', () => {
  assert.equal(MIN_BACKUP_PASSPHRASE_LEN, 8);
  assert.equal(validateExportPassphrase('', ''), 'empty');
  assert.equal(validateExportPassphrase('        ', '        '), 'empty');
  assert.equal(validateExportPassphrase('short', 'short'), 'too_short');
  assert.equal(validateExportPassphrase('demo-pass-1', 'demo-pass-2'), 'mismatch');
  assert.equal(validateExportPassphrase('demo-pass-1', 'demo-pass-1'), null);
  // Unicode characters count by code points
  assert.equal(validateExportPassphrase('安全备份口令测试', '安全备份口令测试'), null);
});

test('backupErrorCode and isPassphraseRejection identify passphrase errors from object and JSON strings', () => {
  assert.equal(backupErrorCode({ code: 'BACKUP_WRONG_PASSPHRASE', msg: 'x' }), 'BACKUP_WRONG_PASSPHRASE');
  assert.equal(backupErrorCode('{"code":"BACKUP_PASSPHRASE_REQUIRED"}'), 'BACKUP_PASSPHRASE_REQUIRED');
  assert.equal(backupErrorCode('plain text'), null);
  assert.equal(isPassphraseRejection({ code: 'BACKUP_WRONG_PASSPHRASE' }), true);
  assert.equal(isPassphraseRejection({ code: 'BACKUP_PASSPHRASE_REQUIRED' }), true);
  assert.equal(isPassphraseRejection({ code: 'BACKUP_INVALID' }), false);
});

test('bilingual error codes for encrypted backups resolve cleanly in en and zh-CN', () => {
  assert.ok(ERROR_CODE_EN.BACKUP_PASSPHRASE_TOO_SHORT);
  assert.ok(ERROR_CODE_EN.BACKUP_PASSPHRASE_REQUIRED);
  assert.ok(ERROR_CODE_EN.BACKUP_WRONG_PASSPHRASE);

  setCurrentLocale('en');
  assert.equal(trErrorCode('BACKUP_WRONG_PASSPHRASE'), ERROR_CODE_EN.BACKUP_WRONG_PASSPHRASE);
  assert.equal(trErrorCode('BACKUP_PASSPHRASE_REQUIRED'), ERROR_CODE_EN.BACKUP_PASSPHRASE_REQUIRED);
  assert.equal(trBackendText('备份口令不正确，或备份文件已损坏'), ERROR_CODE_EN.BACKUP_WRONG_PASSPHRASE);

  setCurrentLocale('zh-CN');
  assert.equal(trErrorCode('BACKUP_WRONG_PASSPHRASE'), null);
  assert.equal(trBackendText('备份口令不正确，或备份文件已损坏'), '备份口令不正确，或备份文件已损坏');
});

test('BackupPanel wires passphrase dialogs for encrypted export and import', () => {
  const src = readFileSync(join(import.meta.dirname, '..', 'src', 'screens', 'Backup.tsx'), 'utf8');
  assert.ok(src.includes('backup-export-passphrase-dialog'), 'export passphrase dialog present');
  assert.ok(src.includes('backup-export-passphrase-confirm'), 'export passphrase confirm input present');
  assert.ok(src.includes('backup-import-passphrase-dialog'), 'import decrypt dialog present');
  assert.ok(src.includes('backup-import-passphrase-error'), 'inline wrong-passphrase alert present');
  assert.ok(src.includes('isEncryptedBackupText(text)'), 'detects encrypted backups before confirm');
  assert.ok(src.includes('throwOnError: true'), 'keeps decrypt dialog open on wrong passphrase');
});
