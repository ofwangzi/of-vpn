export const MIN_BACKUP_PASSPHRASE_LEN = 8;
export const ENCRYPTED_BACKUP_FORMAT = 'ofvpn-backup-encrypted';
export const MAX_BACKUP_FILE_BYTES = 12 * 1024 * 1024;

export type ExportPassphraseError = 'empty' | 'too_short' | 'mismatch';

/** Returns true if the JSON text is a passphrase-encrypted ofVPN backup envelope. */
export function isEncryptedBackupText(text: string): boolean {
  try {
    const parsed = JSON.parse(text.replace(/^\uFEFF/, '')) as { format?: unknown } | null;
    return !!parsed && typeof parsed === 'object' && parsed.format === ENCRYPTED_BACKUP_FORMAT;
  } catch {
    return false;
  }
}

/** Validates the export passphrase + confirmation pair. */
export function validateExportPassphrase(passphrase: string, confirm: string): ExportPassphraseError | null {
  if (!passphrase.trim()) return 'empty';
  if ([...passphrase].length < MIN_BACKUP_PASSPHRASE_LEN) return 'too_short';
  if (passphrase !== confirm) return 'mismatch';
  return null;
}

/** Extracts a structured backend error code from an unknown thrown error. */
export function backupErrorCode(e: unknown): string | null {
  if (e && typeof e === 'object' && 'code' in e && typeof (e as { code?: unknown }).code === 'string') {
    return (e as { code: string }).code;
  }
  if (typeof e === 'string' && e.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(e) as { code?: unknown };
      if (typeof parsed.code === 'string') return parsed.code;
    } catch {
      /* not json */
    }
  }
  return null;
}

export function isPassphraseRejection(e: unknown): boolean {
  const code = backupErrorCode(e);
  return code === 'BACKUP_WRONG_PASSPHRASE' || code === 'BACKUP_PASSPHRASE_REQUIRED';
}
