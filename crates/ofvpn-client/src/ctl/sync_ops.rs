//! File transfers use independent vaults and first-contact merge. A WebDAV
//! transport can reuse the authenticated chain and three-way merge APIs.
//! Never invoke backup import, reload, connection or OS protection hooks here.

use super::{key_body, key_url, mask_url, Ctl, Inner, SecretChange, MAX_IMPORT, RESTORED_WITHOUT_CONTENT};
use crate::{
    backup::{Backup, BackupSecrets},
    manual::{self, ManualRecord, MANUAL_SOURCE},
    settings::{write_atomic, Settings},
    sync::{
        crypto::*,
        restore::{materialize, Candidate, Parsed},
        *,
    },
};
use ofvpn_core::secrets::{keys, Secret};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const STORAGE: SyncError =
    SyncError {
        code: "SYNC_STORAGE_ERROR", en: "Could not read or write local sync data", zh: "无法读写本机同步数据"
    };
const STALE: SyncError = SyncError {
    code: "SYNC_LOCAL_CHANGED",
    en: "The file, local settings or choices changed, preview again",
    zh: "文件、本机设置或冲突选项已变化，请重新预览",
};
const ROLLBACK_FAILED: SyncError = SyncError {
    code: "SYNC_ROLLBACK_FAILED",
    en: "Local restore failed, check storage and the recovery point",
    zh: "本机还原失败，请检查存储和恢复点",
};
const CONFIRM_DELETE: SyncError =
    SyncError {
        code: "SYNC_CONFIRM_MASS_DELETE", en: "Confirm bulk deletion before applying", zh: "请先确认批量删除"
    };

struct Snapshot {
    original: Settings,
    settings: Settings,
    parsed: Parsed,
    manual: Vec<ManualRecord>,
    manual_body: Option<Secret>,
    payload: SyncPayload,
    has_upload_key: bool,
    has_isp_password: bool,
}

/// Only the last successful preview can be applied. Keep its nonce,
/// fingerprints and newly allocated identities in memory, never plaintext.
#[derive(Clone)]
pub(super) struct Approval {
    id: String,
    fingerprint: [u8; 32],
    transaction: [u8; 32],
    ids: Vec<String>,
    resolutions: BTreeMap<String, Resolution>,
}

struct Prepared {
    local: Snapshot,
    candidate: Candidate,
    preview: SyncMergePreview,
    approval: Approval,
    recovery: Backup,
    masked: HashMap<String, String>,
    changes: Vec<SecretChange>,
}

struct Fingerprint(Sha256);

impl std::io::Write for Fingerprint {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fingerprint(file: [u8; 32], local: &Snapshot, recovery: &Backup) -> SyncResult<[u8; 32]> {
    // Hash the pre-migration originals, including the exact manual body and
    // contents of the secret store. No digest of local secrets leaves Ctl.
    let mut hash = Fingerprint(Sha256::new());
    hash.0.update(file);
    serde_json::to_writer(
        &mut hash,
        &(&local.original, &local.parsed, &recovery.secrets, local.has_upload_key, local.has_isp_password),
    )
    .map_err(|_| INVALID_PAYLOAD)?;
    Ok(hash.0.finalize().into())
}

// Include staged cache removals as well. Downloaded bodies are deliberately
// absent from the portable projection and recovery document.
fn transaction_digest(next: &Candidate, changes: &[SecretChange]) -> SyncResult<[u8; 32]> {
    let mut hash = Fingerprint(Sha256::new());
    serde_json::to_writer(&mut hash, &(&next.settings, &next.parsed)).map_err(|_| INVALID_PAYLOAD)?;
    for change in changes {
        let before = change.before.as_ref().map(Secret::expose);
        let after = change.after.as_ref().map(Secret::expose);
        serde_json::to_writer(&mut hash, &(change.big, &change.key, before, after)).map_err(|_| INVALID_PAYLOAD)?;
    }
    Ok(hash.0.finalize().into())
}

fn check_recovery(backup: &Backup) -> SyncResult<()> {
    let _plain = Zeroizing::new(backup.checked_plaintext(false).map_err(|e| {
        if e == crate::backup::PLAINTEXT_TOO_LARGE {
            PAYLOAD_TOO_LARGE
        } else {
            INVALID_PAYLOAD
        }
    })?);
    Ok(())
}

fn read_file(path: &Path) -> SyncResult<(SyncEnvelope, [u8; 32])> {
    let file = File::open(path).map_err(|_| STORAGE)?;
    if !file.metadata().map_err(|_| STORAGE)?.is_file() {
        return Err(STORAGE);
    }
    let mut data = Vec::new();
    file.take(MAX_ENVELOPE_BYTES as u64 + 1).read_to_end(&mut data).map_err(|_| STORAGE)?;
    Ok((SyncEnvelope::parse(&data)?, Sha256::digest(&data).into()))
}

fn can_export_to(path: &Path) -> bool {
    match path.try_exists() {
        Ok(false) => true,
        Ok(true) => read_file(path).is_ok(),
        Err(_) => false,
    }
}

fn read_payload(path: &Path, passphrase: &str) -> SyncResult<(SyncPayload, [u8; 32])> {
    let (env, digest) = read_file(path)?;
    Ok((decrypt_envelope_with_passphrase(&env, passphrase)?, digest))
}

fn manual_body(records: &[ManualRecord]) -> SyncResult<Option<Secret>> {
    if records.is_empty() {
        return Ok(None);
    }
    let text = Secret::new(manual::encode_records(records));
    if text.expose().len() > MAX_IMPORT {
        return Err(PAYLOAD_TOO_LARGE);
    }
    Ok(Some(text))
}

impl Ctl {
    fn sync_secret(&self, big: bool, key: &str) -> SyncResult<Option<Secret>> {
        let store = if big { &self.secrets.big } else { &self.secrets.small };
        store.get(key).map_err(|_| STORAGE)
    }

    /// Take under data_ops, then release inner before parsing and Argon2.
    /// Publication rechecks the original snapshot under inner.
    fn sync_snapshot(
        &self,
        options: SyncExportOptions,
        generate: &mut dyn FnMut() -> SyncResult<String>,
    ) -> SyncResult<Snapshot> {
        let (original, parsed, has_upload_key, has_isp_password) = {
            let g = self.lock();
            (g.settings.clone(), g.parsed.clone(), g.has_upload_key, g.isp_has_password)
        };
        let mut settings = original.clone();
        let body = if let Some(meta) = settings.source(MANUAL_SOURCE) {
            let v = self.sync_secret(true, &key_body(MANUAL_SOURCE))?;
            if v.is_none() && (meta.node_count > 0 || parsed.contains_key(MANUAL_SOURCE)) {
                return Err(STORAGE);
            }
            v
        } else {
            None
        };
        let mut manual = match &body {
            Some(v) => manual::decode_records(v.expose()).map_err(|_| STORAGE)?,
            None => vec![],
        };
        assign_sync_ids(&mut settings, &mut manual, generate)?;
        let remaining = Cell::new(MAX_PLAINTEXT_BYTES);
        let read = |source: &crate::settings::SourceMeta, big: bool, key: &str| {
            let Some(value) = self.sync_secret(big, key)? else {
                return if source.enabled && source.last_error.as_deref() != Some(RESTORED_WITHOUT_CONTENT) {
                    Err(STORAGE)
                } else {
                    Ok(None)
                };
            };
            remaining.set(remaining.get().checked_sub(value.expose().len()).ok_or(PAYLOAD_TOO_LARGE)?);
            Ok(Some(value.into_string()))
        };
        let payload = project_payload(
            &settings,
            &parsed,
            &manual,
            options,
            |s| read(s, false, &key_url(&s.id)),
            |s| read(s, true, &key_body(&s.id)),
        )?;
        payload.validate()?;
        Ok(Snapshot {
            original,
            settings,
            parsed,
            manual,
            manual_body: body,
            payload,
            has_upload_key,
            has_isp_password,
        })
    }

    /// Local-only v1 encrypted backup. This stays usable by the existing
    /// restore flow, even if the sync transport is later unavailable.
    fn recovery_document(
        &self,
        settings: &Settings,
        sources: &[SyncSource],
        manual: Option<&Secret>,
        snapshot: &Snapshot,
    ) -> SyncResult<Backup> {
        let local_key = |key: &str, required: bool| match self.sync_secret(false, key)? {
            Some(v) => Ok(Some(v.into_string())),
            None if required => Err(STORAGE),
            None => Ok(None),
        };
        let mut secrets = BackupSecrets::default();
        secrets.upload_key = local_key(keys::UPLOAD_KEY, snapshot.has_upload_key)?;
        secrets.isp_password = local_key(keys::ISP_PASSWORD, snapshot.has_isp_password)?;
        for (s, meta) in sources.iter().zip(&settings.sources) {
            if let Some(url) = &s.url {
                secrets.urls.insert(meta.id.clone(), url.clone());
            }
            if let Some(body) = &s.body {
                secrets.bodies.insert(meta.id.clone(), body.clone());
            }
        }
        if let Some(body) = manual {
            secrets.bodies.insert(MANUAL_SOURCE.into(), body.expose().to_owned());
        }
        Ok(Backup::new(settings.clone(), secrets))
    }

    fn sync_recovery(&self, doc: &Backup, passphrase: &str) -> SyncResult<PathBuf> {
        let text = doc.to_encrypted_json(passphrase);
        let path = self.paths.config_dir.join("backups").join(format!("ofvpn-sync-recovery-{}.json", new_sync_id()?));
        write_atomic(&path, text.map_err(|_| STORAGE)?.as_bytes()).map_err(|_| STORAGE)?;
        Ok(path)
    }

    fn sync_changes(
        &self,
        snapshot: &Snapshot,
        candidate: &Candidate,
        payload: &SyncPayload,
        manual: Option<Secret>,
    ) -> SyncResult<Vec<SecretChange>> {
        let mut changes = Vec::new();
        let mut stage = |big: bool, key: String, after: Option<Secret>| -> SyncResult<()> {
            let before = self.sync_secret(big, &key)?;
            if before != after {
                changes.push(SecretChange { big, key, before, after });
            }
            Ok(())
        };
        let mut invalidated: Vec<_> = candidate.invalidated.iter().collect();
        invalidated.sort_unstable();
        for id in invalidated {
            if id == MANUAL_SOURCE {
                continue;
            }
            let source = candidate
                .settings
                .source(id)
                .and_then(|s| payload.sources.iter().find(|v| Some(&v.sync_id) == s.sync_id.as_ref()));
            stage(false, key_url(id), source.and_then(|s| s.url.as_ref()).map(Secret::new))?;
            // A changed URL invalidates this device's old downloaded cache.
            // It is read here only to roll back a failed transaction.
            stage(true, key_body(id), source.and_then(|s| s.body.as_ref()).map(Secret::new))?;
        }
        if snapshot.settings.source(MANUAL_SOURCE).is_some() || !candidate.manual.is_empty() {
            if snapshot.manual_body.is_none() && self.sync_secret(true, &key_body(MANUAL_SOURCE))?.is_some() {
                return Err(STORAGE);
            }
            stage(true, key_body(MANUAL_SOURCE), manual)?;
        }
        Ok(changes)
    }

    // Store writes can fail *after* changing the value. Include the failed
    // write in the reverse undo pass. A failed atomic settings replace leaves
    // the original on disk. In-memory publication always happens last.
    fn persist_sync(
        &self,
        g: &Inner,
        snapshot: &Snapshot,
        settings: &Settings,
        changes: &[SecretChange],
        export: Option<(&Path, &[u8])>,
    ) -> SyncResult<()> {
        if g.settings != snapshot.original || g.parsed != snapshot.parsed {
            return Err(STALE);
        }
        let path = self.paths.config_dir.join("settings.json");
        let undo = |slice: &[SecretChange]| {
            let failures = slice.iter().rev().filter(|c| self.write_secret_change(c, true).is_err()).count();
            if failures == 0 {
                STORAGE
            } else {
                ROLLBACK_FAILED
            }
        };
        for (i, c) in changes.iter().enumerate() {
            if self.write_secret_change(c, false).is_err() {
                return Err(undo(&changes[..=i]));
            }
        }
        let changed = settings != &snapshot.original;
        if changed && settings.save(&path).is_err() {
            return Err(undo(changes));
        }
        if let Some((target, bytes)) = export {
            // A first export may just have created settings.json. Recheck
            // here too so the selected path cannot replace a new local file.
            if !can_export_to(target) || write_atomic(target, bytes).is_err() {
                let failure = undo(changes);
                if changed && snapshot.original.save(&path).is_err() {
                    return Err(ROLLBACK_FAILED);
                }
                return Err(failure);
            }
        }
        Ok(())
    }

    pub fn export_sync_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
        options: SyncExportOptions,
    ) -> SyncResult<()> {
        validate_passphrase(passphrase)?;
        let path = path.as_ref();
        // Refuse accidental replacement of settings, a legacy backup, etc.
        if !can_export_to(path) {
            return Err(STORAGE);
        }
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let snapshot = self.sync_snapshot(options, &mut new_sync_id)?;
        let state = SyncLocalState::new()?;
        let key = create_vault_key()?;
        let wrapped = wrap_vault_key(&key, passphrase, &state.vault_id, state.key_generation)?;
        let bytes = encrypt_envelope(&snapshot.payload, &key, wrapped, &state)?.to_bytes()?;
        let mut changes = Vec::new();
        if !snapshot.manual.is_empty() {
            let after = manual_body(&snapshot.manual)?;
            if snapshot.manual_body != after {
                changes.push(SecretChange {
                    big: true,
                    key: key_body(MANUAL_SOURCE),
                    before: snapshot.manual_body.clone(),
                    after,
                });
            }
        }
        let mut g = self.lock();
        self.persist_sync(&g, &snapshot, &snapshot.settings, &changes, Some((path, &bytes)))?;
        g.settings = snapshot.settings;
        Ok(())
    }

    // Both operations authenticate the file, then run this read-only path
    // under data_ops. It stages, validates and sizes the actual transaction.
    fn prepare_sync(
        &self,
        remote: SyncPayload,
        digest: [u8; 32],
        options: &SyncApplyOptions,
        applying: bool,
    ) -> SyncResult<Prepared> {
        let prior = if applying || !options.preview_id.is_empty() {
            Some(self.lock().sync_preview.clone().filter(|p| p.id == options.preview_id).ok_or(STALE)?)
        } else {
            None
        };
        let mut ids = Vec::new();
        let mut generate = || {
            let id = match prior.as_ref().and_then(|p| p.ids.get(ids.len())) {
                Some(id) => id.clone(),
                None if applying => return Err(STALE),
                None => new_sync_id()?,
            };
            ids.push(id.clone());
            Ok(id)
        };
        let mut local = self.sync_snapshot(
            SyncExportOptions { include_secrets: true, include_ui_prefs: remote.ui_prefs.is_some() },
            &mut generate,
        )?;
        let recovery =
            self.recovery_document(&local.original, &local.payload.sources, local.manual_body.as_ref(), &local)?;
        let fingerprint = fingerprint(digest, &local, &recovery)?;
        if prior.as_ref().is_some_and(|p| fingerprint != p.fingerprint) {
            return Err(STALE);
        }
        let plan = merge::merge_records(
            &local.payload,
            remote,
            None,
            local.settings.allow_http_subscriptions,
            options,
            || project::node_index(&local.settings, &local.parsed, &local.manual).into_iter().map(|(_, n)| n).collect(),
            local.parsed.values().flatten().map(|n| &n.kind),
        )?;
        let next = materialize(
            &local.settings,
            &local.parsed,
            std::mem::take(&mut local.manual),
            &local.payload,
            &plan,
            &mut generate,
        )?;
        let mut merged = plan.merged;
        let mut resolutions = options.resolutions.clone();
        // Confirmation alone doesn't change the candidate.
        resolutions.remove("mass_delete");
        if applying && prior.as_ref().is_none_or(|p| resolutions != p.resolutions || ids != p.ids) {
            return Err(STALE);
        }
        check_exportable(&merged.payload)?;
        let manual = manual_body(&next.manual)?;
        let source = |meta: &crate::settings::SourceMeta| {
            merged.payload.sources.iter().find(|s| Some(&s.sync_id) == meta.sync_id.as_ref()).ok_or(INVALID_PAYLOAD)
        };
        // Reproject for a future full export. The committed settings also
        // include local templates, pending references and newly assigned IDs.
        let projected = project_payload(
            &next.settings,
            &next.parsed,
            &next.manual,
            SyncExportOptions { include_secrets: true, include_ui_prefs: true },
            |m| Ok(source(m)?.url.clone()),
            |m| Ok(source(m)?.body.clone()),
        )?;
        check_exportable(&projected)?;
        check_recovery(&recovery)?;
        check_recovery(&self.recovery_document(&next.settings, &projected.sources, manual.as_ref(), &local)?)?;
        next.describe_changes(&local.settings, &merged.payload, &projected, &mut merged.preview);
        merged.preview.update_delete_warning();
        let changes = self.sync_changes(&local, &next, &merged.payload, manual)?;
        let transaction = transaction_digest(&next, &changes)?;
        if applying && prior.as_ref().is_none_or(|p| transaction != p.transaction) {
            return Err(STALE);
        }
        let masked = next
            .settings
            .sources
            .iter()
            .zip(&merged.payload.sources)
            .filter_map(|(m, s)| Some((m.id.clone(), mask_url(s.url.as_deref()?))))
            .collect();
        let id = if applying { options.preview_id.clone() } else { new_sync_id()? };
        merged.preview.preview_id.clone_from(&id);
        let approval = Approval { id, fingerprint, transaction, ids, resolutions };
        Ok(Prepared { local, candidate: next, preview: merged.preview, approval, recovery, masked, changes })
    }

    pub fn preview_sync_file(&self, path: impl AsRef<Path>, passphrase: &str) -> SyncResult<SyncMergePreview> {
        self.preview_sync_file_with_options(path, passphrase, SyncApplyOptions::default())
    }

    /// Re-preview after selecting conflict resolutions. Pass the returned
    /// preview's apply_options() to apply exactly this validated candidate.
    pub fn preview_sync_file_with_options(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
        options: SyncApplyOptions,
    ) -> SyncResult<SyncMergePreview> {
        let (remote, digest) = read_payload(path.as_ref(), passphrase)?;
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let plan = self.prepare_sync(remote, digest, &options, false)?;
        let mut g = self.lock();
        if g.settings != plan.local.original || g.parsed != plan.local.parsed {
            return Err(STALE);
        }
        g.sync_preview = Some(plan.approval);
        Ok(plan.preview)
    }

    pub fn apply_sync_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
        options: SyncApplyOptions,
    ) -> SyncResult<SyncApplyReport> {
        let (remote, digest) = read_payload(path.as_ref(), passphrase)?;
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let Prepared { local, candidate: next, preview, recovery, masked, changes, .. } =
            self.prepare_sync(remote, digest, &options, true)?;
        if preview.mass_delete_warning && options.resolutions.get("mass_delete") != Some(&Resolution::UseRemote) {
            return Err(CONFIRM_DELETE);
        }
        let recovery_path = self.sync_recovery(&recovery, passphrase)?;
        let mut g = self.lock();
        self.persist_sync(&g, &local, &next.settings, &changes, None)?;
        let sources_changed = next.settings.sources != local.settings.sources || next.parsed != local.parsed;
        let routing_changed = sources_changed || next.settings.routing != local.settings.routing;
        let routing_changed_while_connected = g.conn == "on" && routing_changed;
        g.settings = next.settings;
        g.parsed = next.parsed;
        g.masked = masked;
        g.sync_preview = None;
        if routing_changed {
            g.sources_rev += 1;
            g.group_pending.clear();
            g.group_fails.clear();
            g.group_dead.clear();
            g.group_available.clear();
            g.group_current.clear();
            if sources_changed {
                g.delays.clear();
                g.node_delays.clear();
                g.node_exit_ips.clear();
            }
        }
        // The running tunnel and its protection state belong to this device.
        Ok(SyncApplyReport { preview, recovery_path, routing_changed_while_connected })
    }
}
