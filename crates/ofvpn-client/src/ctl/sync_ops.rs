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
use std::{
    cell::Cell,
    collections::HashMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroize;

const STORAGE: SyncError =
    SyncError {
        code: "SYNC_STORAGE_ERROR", en: "Could not read or write local sync data", zh: "无法读写本机同步数据"
    };
const STALE: SyncError = SyncError {
    code: "SYNC_LOCAL_CHANGED",
    en: "Local settings changed, preview again",
    zh: "本机设置已变化，请重新预览",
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

fn read_file(path: &Path) -> SyncResult<SyncEnvelope> {
    let file = File::open(path).map_err(|_| STORAGE)?;
    if !file.metadata().map_err(|_| STORAGE)?.is_file() {
        return Err(STORAGE);
    }
    let mut data = Vec::new();
    file.take(MAX_ENVELOPE_BYTES as u64 + 1).read_to_end(&mut data).map_err(|_| STORAGE)?;
    SyncEnvelope::parse(&data)
}

fn can_export_to(path: &Path) -> bool {
    match path.try_exists() {
        Ok(false) => true,
        Ok(true) => read_file(path).is_ok(),
        Err(_) => false,
    }
}

fn read_payload(path: &Path, passphrase: &str) -> SyncResult<SyncPayload> {
    let payload = decrypt_envelope_with_passphrase(&read_file(path)?, passphrase)?;
    payload.validate()?;
    Ok(payload)
}

fn manual_body(records: &[ManualRecord]) -> SyncResult<Option<Secret>> {
    if records.is_empty() {
        return Ok(None);
    }
    let text = manual::encode_records(records);
    if text.len() > MAX_IMPORT {
        return Err(PAYLOAD_TOO_LARGE);
    }
    Ok(Some(Secret::new(text)))
}

impl Ctl {
    fn sync_secret(&self, big: bool, key: &str) -> SyncResult<Option<Secret>> {
        let store = if big { &self.secrets.big } else { &self.secrets.small };
        store.get(key).map_err(|_| STORAGE)
    }

    /// Take under data_ops, then release inner before parsing and Argon2.
    /// Publication rechecks the original snapshot under inner.
    fn sync_snapshot(&self, options: SyncExportOptions) -> SyncResult<Snapshot> {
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
        ensure_sync_ids(&mut settings, &mut manual)?;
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
            Ok(Some(value.expose().to_owned()))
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
    fn sync_recovery(&self, snapshot: &Snapshot, passphrase: &str) -> SyncResult<PathBuf> {
        let local_key = |key: &str, required: bool| match self.sync_secret(false, key)? {
            Some(v) => Ok(Some(v.expose().to_owned())),
            None if required => Err(STORAGE),
            None => Ok(None),
        };
        let mut secrets = BackupSecrets {
            upload_key: local_key(keys::UPLOAD_KEY, snapshot.has_upload_key)?,
            isp_password: local_key(keys::ISP_PASSWORD, snapshot.has_isp_password)?,
            ..Default::default()
        };
        for (s, meta) in snapshot.payload.sources.iter().zip(&snapshot.settings.sources) {
            if let Some(url) = &s.url {
                secrets.urls.insert(meta.id.clone(), url.clone());
            }
            if let Some(body) = &s.body {
                secrets.bodies.insert(meta.id.clone(), body.clone());
            }
        }
        if let Some(body) = &snapshot.manual_body {
            secrets.bodies.insert(MANUAL_SOURCE.into(), body.expose().to_owned());
        }
        let mut doc = Backup::new(snapshot.original.clone(), secrets);
        let text = doc.to_encrypted_json(passphrase);
        for v in doc.secrets.urls.values_mut().chain(doc.secrets.bodies.values_mut()) {
            v.zeroize();
        }
        doc.secrets.upload_key.zeroize();
        doc.secrets.isp_password.zeroize();
        let path = self.paths.config_dir.join("backups").join(format!("ofvpn-sync-recovery-{}.json", new_sync_id()?));
        write_atomic(&path, text.map_err(|_| STORAGE)?.as_bytes()).map_err(|_| STORAGE)?;
        Ok(path)
    }

    fn sync_changes(
        &self,
        snapshot: &Snapshot,
        candidate: &Candidate,
        payload: &SyncPayload,
    ) -> SyncResult<Vec<SecretChange>> {
        let mut changes = Vec::new();
        let mut stage = |big: bool, key: String, after: Option<Secret>| -> SyncResult<()> {
            let before = self.sync_secret(big, &key)?;
            if before != after {
                changes.push(SecretChange { big, key, before, after });
            }
            Ok(())
        };
        for id in &candidate.invalidated {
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
            stage(true, key_body(MANUAL_SOURCE), manual_body(&candidate.manual)?)?;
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
        let snapshot = self.sync_snapshot(options)?;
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

    pub fn preview_sync_file(&self, path: impl AsRef<Path>, passphrase: &str) -> SyncResult<SyncMergePreview> {
        let remote = read_payload(path.as_ref(), passphrase)?;
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let local = self
            .sync_snapshot(SyncExportOptions { include_secrets: true, include_ui_prefs: remote.ui_prefs.is_some() })?;
        Ok(preview_merge(&local.payload, &remote, None, local.settings.allow_http_subscriptions))
    }

    pub fn apply_sync_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
        options: SyncApplyOptions,
    ) -> SyncResult<SyncApplyReport> {
        let remote = read_payload(path.as_ref(), passphrase)?;
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let local = self
            .sync_snapshot(SyncExportOptions { include_secrets: true, include_ui_prefs: remote.ui_prefs.is_some() })?;
        let merged = merge(&local.payload, &remote, None, local.settings.allow_http_subscriptions, &options);
        if merged.preview.mass_delete_warning && options.resolutions.get("mass_delete") != Some(&Resolution::UseRemote)
        {
            return Err(CONFIRM_DELETE);
        }
        let next = materialize(&local.settings, &local.parsed, &local.payload, &merged)?;
        let changes = self.sync_changes(&local, &next, &merged.payload)?;
        let masked: HashMap<_, _> = next
            .settings
            .sources
            .iter()
            .zip(&merged.payload.sources)
            .filter_map(|(m, s)| Some((m.id.clone(), mask_url(s.url.as_deref()?))))
            .collect();
        let recovery_path = self.sync_recovery(&local, passphrase)?;
        let mut g = self.lock();
        self.persist_sync(&g, &local, &next.settings, &changes, None)?;
        let routing_changed_while_connected = g.conn == "on"
            && (next.settings.sources != local.settings.sources
                || next.settings.routing != local.settings.routing
                || next.parsed != local.parsed);
        g.settings = next.settings;
        g.parsed = next.parsed;
        g.masked = masked;
        // In particular, do not call after_sources_changed or apply_profile:
        // the running tunnel and its protection state belong to this device.
        Ok(SyncApplyReport { preview: merged.preview, recovery_path, routing_changed_while_connected })
    }
}
