//! 配置备份 / 恢复: one JSON file that carries the whole setup (settings, sources, saved
//! profiles) so a reinstall or a second machine does not start from zero.
//!
//! Two things are deliberately not symmetric with `settings.json`:
//!
//! * **Secrets are opt-in and passphrase-encrypted.** Subscription URLs (they embed the user's
//!   token), inline link lists, the upload key and the ISP password are only written when the user
//!   asks for it, and the exported file is then encrypted with a user-chosen passphrase using
//!   Argon2id + XChaCha20-Poly1305 inside a versioned envelope (`ofvpn-backup-encrypted`).
//!   Without secrets the file stays readable JSON safe to keep in a synced folder, and a source
//!   that came back without its URL is restored **disabled** with an explanation instead of
//!   silently failing on refresh. Legacy plaintext backups that contain secrets still import for
//!   backward compatibility.
//! * **Validation is strict, not forgiving.** `Settings::from_value` silently drops a broken
//!   `traffic` / `dns` section, which is right for a file on disk (keep whatever still works) and
//!   wrong for a restore: the user picked this file, so a bad section is reported instead of
//!   half-applied.
//!
//! Versioned: `version` is bumped when the shape changes incompatibly, and a file from a newer
//! build is refused by name rather than partially understood.

use crate::settings::Settings;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ofvpn_core::rules::Routing;
use ofvpn_core::traffic::{DnsSettings, TrafficSettings};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const BACKUP_FORMAT: &str = "ofvpn-backup";
/// Bumped only for a change a reader of the previous version could not handle.
pub const BACKUP_VERSION: u32 = 1;

pub const ENCRYPTED_BACKUP_FORMAT: &str = "ofvpn-backup-encrypted";
pub const ENCRYPTED_BACKUP_VERSION: u32 = 1;
pub const MIN_PASSPHRASE_LEN: usize = 8;

pub const KDF_ARGON2ID: &str = "argon2id";
pub const CIPHER_XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

/// Default Argon2id parameters: 64 MiB memory, 3 iterations, 1 lane.
pub const DEFAULT_ARGON2_M_COST: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Safety bounds enforced when decrypting an untrusted backup file (DoS protection).
const MIN_ARGON2_M_COST: u32 = 8;
const MAX_ARGON2_M_COST: u32 = 262_144; // 256 MiB
const MIN_ARGON2_T_COST: u32 = 1;
const MAX_ARGON2_T_COST: u32 = 16;
const MIN_ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_P_COST: u32 = 8;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const POLY1305_TAG_LEN: usize = 16;
const MAX_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENCRYPTED_BYTES: usize = 12 * 1024 * 1024;

/// Structured failure for parsing/decrypting a backup file so callers can map to stable error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupParseError {
    PassphraseRequired,
    WrongPassphrase,
    Invalid(String),
}

/// KDF parameters stored inside the encrypted backup envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedBackupKdf {
    pub name: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
}

/// Versioned envelope for passphrase-encrypted backups (`ofvpn-backup-encrypted`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedBackupEnvelope {
    pub format: String,
    pub version: u32,
    pub app: String,
    pub at: u64,
    pub kdf: EncryptedBackupKdf,
    pub cipher: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// The parts of the setup that live in the secret store rather than in `settings.json`.
///
/// Empty when the user exported a backup without secrets — which is the default.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct BackupSecrets {
    /// source id -> subscription URL (only sources whose `origin` is `url`)
    pub urls: BTreeMap<String, String>,
    /// source id -> pasted link list / Clash YAML (only sources whose `origin` is `inline`).
    /// A URL source's cached body is not included: it can be fetched again.
    pub bodies: BTreeMap<String, String>,
    pub upload_key: Option<String>,
    pub isp_password: Option<String>,
}

impl BackupSecrets {
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty() && self.bodies.is_empty() && self.upload_key.is_none() && self.isp_password.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    pub format: String,
    pub version: u32,
    /// build that wrote the file — shown when a restore goes wrong, never used for decisions
    pub app: String,
    /// unix seconds
    pub at: u64,
    pub settings: Settings,
    #[serde(default)]
    pub secrets: BackupSecrets,
}

/// What a restore did, so the UI can say it instead of "导入成功".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub sources: usize,
    pub profiles: usize,
    /// subscription URLs / inline lists actually restored
    pub restored_secrets: usize,
    /// sources that came back without a URL and were left disabled
    pub missing_urls: usize,
}

/// What an export wrote.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    pub path: String,
    pub bytes: u64,
    pub sources: usize,
    pub profiles: usize,
    pub with_secrets: bool,
    #[serde(default)]
    pub encrypted: bool,
}

pub fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.trim().is_empty() || passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(format!("备份口令至少需要 {MIN_PASSPHRASE_LEN} 个字符"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_aad(
    format: &str,
    version: u32,
    kdf_name: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    cipher: &str,
    salt: &[u8],
    nonce: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96 + salt.len() + nonce.len());
    let push_bytes = |buf: &mut Vec<u8>, bytes: &[u8]| {
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    };
    push_bytes(&mut aad, format.as_bytes());
    aad.extend_from_slice(&version.to_be_bytes());
    push_bytes(&mut aad, kdf_name.as_bytes());
    aad.extend_from_slice(&m_cost.to_be_bytes());
    aad.extend_from_slice(&t_cost.to_be_bytes());
    aad.extend_from_slice(&p_cost.to_be_bytes());
    push_bytes(&mut aad, cipher.as_bytes());
    push_bytes(&mut aad, salt);
    push_bytes(&mut aad, nonce);
    aad
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN)).map_err(|_| "备份加密参数无效".to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2.hash_password_into(passphrase.as_bytes(), salt, key.as_mut()).map_err(|_| "备份密钥派生失败".to_string())?;
    Ok(key)
}

impl Backup {
    pub fn new(settings: Settings, secrets: BackupSecrets) -> Backup {
        Backup {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            app: env!("CARGO_PKG_VERSION").into(),
            at: crate::ctl::now_s(),
            settings,
            secrets,
        }
    }

    pub fn to_json(&self) -> String {
        // pretty: a backup is something the user may open, diff or hand-edit
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    /// Encrypts the backup into a versioned JSON envelope using Argon2id + XChaCha20-Poly1305.
    pub fn to_encrypted_json(&self, passphrase: &str) -> Result<String, String> {
        self.to_encrypted_json_with_params(
            passphrase,
            DEFAULT_ARGON2_M_COST,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )
    }

    pub(crate) fn to_encrypted_json_with_params(
        &self,
        passphrase: &str,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<String, String> {
        validate_passphrase(passphrase)?;
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let key = derive_key(passphrase, &salt, m_cost, t_cost, p_cost)?;
        let plaintext = Zeroizing::new(serde_json::to_vec(self).map_err(|_| "备份序列化失败".to_string())?);
        let aad = build_aad(
            ENCRYPTED_BACKUP_FORMAT,
            ENCRYPTED_BACKUP_VERSION,
            KDF_ARGON2ID,
            m_cost,
            t_cost,
            p_cost,
            CIPHER_XCHACHA20_POLY1305,
            &salt,
            &nonce_bytes,
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce_bytes), Payload { msg: plaintext.as_ref(), aad: &aad })
            .map_err(|_| "备份加密失败".to_string())?;

        let envelope = EncryptedBackupEnvelope {
            format: ENCRYPTED_BACKUP_FORMAT.into(),
            version: ENCRYPTED_BACKUP_VERSION,
            app: self.app.clone(),
            at: self.at,
            kdf: EncryptedBackupKdf { name: KDF_ARGON2ID.into(), m_cost, t_cost, p_cost, salt: BASE64.encode(salt) },
            cipher: CIPHER_XCHACHA20_POLY1305.into(),
            nonce: BASE64.encode(nonce_bytes),
            ciphertext: BASE64.encode(ciphertext),
        };
        serde_json::to_string_pretty(&envelope).map_err(|_| "加密备份序列化失败".to_string())
    }

    /// Returns true if `text` looks like an encrypted ofVPN backup envelope.
    pub fn is_encrypted(text: &str) -> bool {
        serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.get("format").and_then(Value::as_str).map(|s| s == ENCRYPTED_BACKUP_FORMAT))
            .unwrap_or(false)
    }

    /// Parses either an encrypted backup envelope (using `passphrase`) or a plaintext backup
    /// (both secret-less backups and legacy plaintext backups with secrets).
    pub fn parse_with_passphrase(text: &str, passphrase: Option<&str>) -> Result<Backup, BackupParseError> {
        if text.len() > MAX_ENCRYPTED_BYTES {
            #[derive(Deserialize)]
            struct FormatOnly {
                #[serde(default)]
                format: Value,
            }
            let plaintext =
                serde_json::from_str::<FormatOnly>(text).ok().is_some_and(|f| f.format.as_str() == Some(BACKUP_FORMAT));
            let msg = if plaintext {
                format!("备份文件超过 {} MB", MAX_PLAINTEXT_BYTES / (1024 * 1024))
            } else {
                format!("加密备份文件超过 {} MB", MAX_ENCRYPTED_BYTES / (1024 * 1024))
            };
            return Err(BackupParseError::Invalid(msg));
        }
        let v: Value = serde_json::from_str(text)
            .map_err(|_| BackupParseError::Invalid("这不是一个有效的 JSON 文件".to_string()))?;
        let obj = v.as_object().ok_or_else(|| BackupParseError::Invalid("不是 ofVPN 的备份文件".to_string()))?;
        match obj.get("format").and_then(Value::as_str) {
            Some(BACKUP_FORMAT) => Self::parse(text).map_err(BackupParseError::Invalid),
            Some(ENCRYPTED_BACKUP_FORMAT) => Self::decrypt_and_parse(obj, passphrase),
            _ => Err(BackupParseError::Invalid("不是 ofVPN 的备份文件".into())),
        }
    }

    fn decrypt_and_parse(
        obj: &serde_json::Map<String, Value>,
        passphrase: Option<&str>,
    ) -> Result<Backup, BackupParseError> {
        let version = obj.get("version").and_then(Value::as_u64).unwrap_or(0);
        if version == 0 {
            return Err(BackupParseError::Invalid("备份文件缺少版本号".into()));
        }
        if version > ENCRYPTED_BACKUP_VERSION as u64 {
            return Err(BackupParseError::Invalid(format!(
                "这个备份来自更新的 ofVPN（加密备份格式 v{version}），当前版本读不了"
            )));
        }
        let env: EncryptedBackupEnvelope = serde_json::from_value(Value::Object(obj.clone()))
            .map_err(|_| BackupParseError::Invalid("加密备份格式损坏".into()))?;
        if env.kdf.name != KDF_ARGON2ID {
            return Err(BackupParseError::Invalid(format!("不支持的备份密钥派生算法：{}", env.kdf.name)));
        }
        if env.cipher != CIPHER_XCHACHA20_POLY1305 {
            return Err(BackupParseError::Invalid(format!("不支持的备份加密算法：{}", env.cipher)));
        }
        if !(MIN_ARGON2_M_COST..=MAX_ARGON2_M_COST).contains(&env.kdf.m_cost)
            || !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&env.kdf.t_cost)
            || !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&env.kdf.p_cost)
        {
            return Err(BackupParseError::Invalid("加密备份参数超出安全范围".into()));
        }
        let salt = BASE64
            .decode(env.kdf.salt.trim())
            .map_err(|_| BackupParseError::Invalid("加密备份格式损坏：salt 无效".into()))?;
        if salt.len() != SALT_LEN {
            return Err(BackupParseError::Invalid("加密备份格式损坏：salt 长度无效".into()));
        }
        let nonce_bytes = BASE64
            .decode(env.nonce.trim())
            .map_err(|_| BackupParseError::Invalid("加密备份格式损坏：nonce 无效".into()))?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(BackupParseError::Invalid("加密备份格式损坏：nonce 长度无效".into()));
        }
        let ciphertext = BASE64
            .decode(env.ciphertext.trim())
            .map_err(|_| BackupParseError::Invalid("加密备份格式损坏：密文无效".into()))?;
        if ciphertext.len() < POLY1305_TAG_LEN {
            return Err(BackupParseError::Invalid("加密备份格式损坏：密文不完整".into()));
        }

        let passphrase = match passphrase {
            Some(p) if !p.is_empty() => p,
            _ => return Err(BackupParseError::PassphraseRequired),
        };

        let key = derive_key(passphrase, &salt, env.kdf.m_cost, env.kdf.t_cost, env.kdf.p_cost)
            .map_err(BackupParseError::Invalid)?;
        let aad = build_aad(
            &env.format,
            env.version,
            &env.kdf.name,
            env.kdf.m_cost,
            env.kdf.t_cost,
            env.kdf.p_cost,
            &env.cipher,
            &salt,
            &nonce_bytes,
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(&nonce_bytes), Payload { msg: &ciphertext, aad: &aad })
                .map_err(|_| BackupParseError::WrongPassphrase)?,
        );
        let plain_str = Zeroizing::new(
            String::from_utf8(plaintext.to_vec())
                .map_err(|_| BackupParseError::Invalid("解密后的备份内容不是有效的 UTF-8".into()))?,
        );
        Self::parse(&plain_str).map_err(BackupParseError::Invalid)
    }

    /// Parses and validates a plaintext backup file.
    ///
    /// The error strings are shown to the user as-is, so they say what is wrong with *their* file
    /// ("不是 ofVPN 的备份文件", "来自更新的版本", "第 3 条规则 ...") instead of a serde message.
    pub fn parse(text: &str) -> Result<Backup, String> {
        if text.len() > MAX_PLAINTEXT_BYTES {
            return Err("备份文件超过 8 MB".into());
        }
        let v: Value = serde_json::from_str(text).map_err(|_| "这不是一个有效的 JSON 文件".to_string())?;
        let obj = v.as_object().ok_or_else(|| "不是 ofVPN 的备份文件".to_string())?;
        if obj.get("format").and_then(Value::as_str) != Some(BACKUP_FORMAT) {
            return Err("不是 ofVPN 的备份文件".into());
        }
        let version = obj.get("version").and_then(Value::as_u64).unwrap_or(0);
        if version == 0 {
            return Err("备份文件缺少版本号".into());
        }
        if version > BACKUP_VERSION as u64 {
            return Err(format!("这个备份来自更新的 ofVPN（备份格式 v{version}），当前版本读不了"));
        }
        let raw = obj.get("settings").cloned().unwrap_or(Value::Null);
        if !raw.is_object() {
            return Err("备份内容不完整：没有设置".into());
        }
        // Section by section first: these are the parts a user can plausibly break by hand, and a
        // fixed sentence ("备份内容不完整") would hide which one it was.
        if let Some(t) = raw.get("traffic") {
            let t: TrafficSettings =
                serde_json::from_value(t.clone()).map_err(|_| "接管方式无效：认不出这个值".to_string())?;
            ofvpn_core::traffic::validate_traffic(&t).map_err(|e| format!("接管方式无效：{e}"))?;
        }
        if let Some(d) = raw.get("dns") {
            let d: DnsSettings =
                serde_json::from_value(d.clone()).map_err(|_| "DNS 设置无效：认不出这个值".to_string())?;
            ofvpn_core::traffic::validate_dns(&d).map_err(|e| format!("DNS 设置无效：{e}"))?;
        }
        if let Some(r) = raw.get("routing") {
            let r: Routing = serde_json::from_value(r.clone()).map_err(|_| "分流规则无效：认不出这个表".to_string())?;
            ofvpn_core::rules::validate(&r).map_err(|e| format!("分流规则无效：{e}"))?;
        }
        if let Some(hotkeys) = raw.get("hotkeys") {
            crate::hotkeys::Hotkeys::check_patch(hotkeys).map_err(|_| "备份设置包含无效的选项".to_string())?;
        }
        let mut settings: Settings = serde_json::from_value(raw).map_err(|e| {
            // the rest of the shape is not user-editable; keep the technical text in the log
            log::warn!("backup settings could not be read: {e}");
            "备份内容不完整，可能有字段被改坏了".to_string()
        })?;
        settings.normalize();
        settings = settings.patched(&serde_json::json!({})).map_err(|_| "备份设置包含无效的选项".to_string())?;
        let valid_id = |s: &str| {
            !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        };
        let mut ids = std::collections::HashSet::new();
        if settings.sources.len() > 200
            || settings.sources.iter().any(|m| {
                !valid_id(&m.id) || !ids.insert(m.id.clone()) || !matches!(m.origin.as_str(), "url" | "inline")
            })
        {
            return Err("备份的订阅编号、类型或数量无效".into());
        }
        ids.clear();
        if settings.profiles.len() > crate::settings::MAX_PROFILES {
            return Err("备份里的配置方案太多".into());
        }
        for p in &mut settings.profiles {
            if !valid_id(&p.id)
                || !ids.insert(p.id.clone())
                || p.name.trim().is_empty()
                || p.name.chars().count() > crate::settings::MAX_PROFILE_NAME
            {
                return Err("备份的配置方案编号或名称无效".into());
            }
            ofvpn_core::traffic::validate_traffic(&p.traffic).map_err(|_| "备份的配置方案接管方式无效".to_string())?;
            ofvpn_core::traffic::validate_dns(&p.dns).map_err(|_| "备份的配置方案 DNS 无效".to_string())?;
            ofvpn_core::traffic::validate_split_dns(&p.traffic, &p.dns)?;
            p.traffic.split_tunnel = p.traffic.split_tunnel.take().map(|split| split.normalized()).transpose()?;
            p.dns.real_ip_domains = ofvpn_core::traffic::normalize_real_ip_domains(&p.dns.real_ip_domains)
                .map_err(|_| "备份的配置方案真实 IP 域名无效".to_string())?;
            p.routing =
                ofvpn_core::rules::validate(&p.routing).map_err(|_| "备份的配置方案分流规则无效".to_string())?;
        }
        // 本机运行时状态不随备份迁移：旧内核监听端口、剪贴板去重哈希、上次连接线路与更新检查时间戳。
        settings.last_listen = None;
        settings.clipboard_seen = None;
        settings.last_connected_line = None;
        settings.last_update_check_at = None;
        // 笼端口是本机 loopback 分配结果：换机器后重新分配，避免把别的机器上的端口带过来。
        settings.cage_ports.clear();
        settings.cage_probe_port = None;
        let mut secrets: BackupSecrets = match obj.get("secrets") {
            None => BackupSecrets::default(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| "备份密钥段损坏，未恢复任何内容".to_string())?,
        };
        for (id, url) in &secrets.urls {
            if !settings.sources.iter().any(|s| &s.id == id && s.origin == "url")
                || url.len() > 2560
                || url.trim() != url
                || url.chars().any(char::is_control)
                || url::Url::parse(url).ok().is_none_or(|u| u.scheme() != "https" || u.host_str().is_none())
            {
                return Err("备份中的订阅链接无效或没有对应的订阅".into());
            }
        }
        for (id, body) in &secrets.bodies {
            if !settings.sources.iter().any(|s| &s.id == id && s.origin == "inline")
                || body.len() > crate::ctl::MAX_IMPORT
            {
                return Err("备份中的线路正文太大或没有对应的订阅".into());
            }
            let empty = if id == crate::manual::MANUAL_SOURCE {
                crate::manual::manual_report(body).map_or(true, |r| r.nodes.is_empty())
            } else {
                ofvpn_core::subscription::parse_any(body).map_or(true, |(_, r)| r.nodes.is_empty())
            };
            if empty {
                return Err("备份中的线路正文无法读取".into());
            }
        }
        if secrets.upload_key.as_ref().is_some_and(|s| s.trim().is_empty()) {
            secrets.upload_key = None;
        }
        if secrets.isp_password.as_ref().is_some_and(String::is_empty) {
            secrets.isp_password = None;
        }
        if secrets.upload_key.as_ref().is_some_and(|s| s.len() > 2560)
            || secrets.isp_password.as_ref().is_some_and(|s| s.len() > 2560)
        {
            return Err("备份里的密钥超过凭据存储上限".into());
        }
        Ok(Backup {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            app: obj.get("app").and_then(Value::as_str).unwrap_or_default().to_string(),
            at: obj.get("at").and_then(Value::as_u64).unwrap_or(0),
            settings,
            secrets,
        })
    }
}

/// `20261115-1146` from unix seconds, in UTC. Hand-rolled to keep the dependency list short (the
/// only other date handling in the app is the UI's relative "3 分钟前").
pub fn stamp(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (h, mi) = (rem / 3600, (rem % 3600) / 60);
    // civil-from-days (Howard Hinnant), valid for any date after 1970
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Profile, SourceMeta, OWN};

    const TEST_M_COST: u32 = 1024;
    const TEST_T_COST: u32 = 1;
    const TEST_P_COST: u32 = 1;

    #[test]
    fn malformed_secrets_or_profile_sections_are_refused_before_restore() {
        let mut v = serde_json::to_value(Backup::new(sample(), BackupSecrets::default())).unwrap();
        v["secrets"] = serde_json::json!({"urls":["broken"]});
        assert!(Backup::parse(&v.to_string()).unwrap_err().contains("密钥段损坏"));
        v["secrets"] = Value::Null;
        assert!(Backup::parse(&v.to_string()).is_err());
        v["secrets"] = serde_json::json!({});
        v["settings"]["profiles"][0]["traffic"] = serde_json::json!({"mode":"proxy","proxyPort":1});
        assert!(Backup::parse(&v.to_string()).is_err());
        v["settings"]["profiles"] = serde_json::json!([]);
        v["secrets"] = serde_json::json!({"urls":{"unrelated":"https://example.com/"}});
        assert!(Backup::parse(&v.to_string()).is_err());
    }

    fn sample() -> Settings {
        let mut s = Settings { theme: "dark".into(), ..Settings::default() };
        s.sources.push(SourceMeta {
            id: OWN.into(),
            name: "我的订阅".into(),
            origin: "url".into(),
            ..Default::default()
        });
        s.sources.push(SourceMeta {
            id: "t1".into(),
            name: "朋友的".into(),
            origin: "inline".into(),
            format: "links".into(),
            ..Default::default()
        });
        s.profiles.push(Profile { id: "p1".into(), name: "家里".into(), created_at: 5, ..Default::default() });
        s.last_listen = Some("127.0.0.1:51234".into());
        s.last_connected_line = Some("东京 REALITY".into());
        s.last_update_check_at = Some(1_794_743_160);
        s
    }

    fn sample_secrets() -> BackupSecrets {
        BackupSecrets {
            urls: BTreeMap::from([(OWN.to_string(), "https://sub.example/api?token=demo-tok".into())]),
            bodies: BTreeMap::from([("t1".to_string(), "trojan://dummy@1.2.3.4:443#line".into())]),
            upload_key: Some("demo-key-1".into()),
            isp_password: Some("demo-pw".into()),
        }
    }

    #[test]
    fn a_backup_round_trips_without_secrets() {
        let b = Backup::new(sample(), BackupSecrets::default());
        let text = b.to_json();
        // The latency-test fallback target is a public probe URL, not a secret; anything else
        // that looks like a URL would mean a subscription/token leaked into the backup.
        assert!(
            !text.replace(crate::settings::DEFAULT_NODE_TEST_FALLBACK, "").contains("http"),
            "no URL other than the probe target may appear in a secret-less backup"
        );
        assert!(!Backup::is_encrypted(&text));
        let back = Backup::parse_with_passphrase(&text, None).unwrap();
        assert_eq!(back.settings.theme, "dark");
        assert_eq!(back.settings.sources.len(), 2);
        assert_eq!(back.settings.profiles[0].name, "家里");
        assert!(back.secrets.is_empty());
        assert_eq!(back.format, BACKUP_FORMAT);
        assert_eq!(back.version, BACKUP_VERSION);
    }

    #[test]
    fn legacy_plaintext_backup_with_secrets_still_imports() {
        let secrets = sample_secrets();
        let text = Backup::new(sample(), secrets.clone()).to_json();
        assert!(!Backup::is_encrypted(&text));
        let back = Backup::parse_with_passphrase(&text, None).unwrap();
        assert_eq!(back.secrets, secrets);
        assert!(!back.secrets.is_empty());
    }

    #[test]
    fn encrypted_backup_round_trips_with_default_argon2id_params() {
        let secrets = sample_secrets();
        let backup = Backup::new(sample(), secrets.clone());
        let enc = backup.to_encrypted_json("demo-pass-1").unwrap();
        assert!(Backup::is_encrypted(&enc));
        assert!(!enc.contains("demo-tok"), "subscription token must not appear in plaintext");
        assert!(!enc.contains("trojan://dummy"), "inline body must not appear in plaintext");
        assert!(!enc.contains("demo-key-1"), "upload key must not appear in plaintext");
        assert!(!enc.contains("demo-pw"), "ISP password must not appear in plaintext");

        let env: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        assert_eq!(env.format, ENCRYPTED_BACKUP_FORMAT);
        assert_eq!(env.version, ENCRYPTED_BACKUP_VERSION);
        assert_eq!(env.kdf.name, KDF_ARGON2ID);
        assert_eq!(env.kdf.m_cost, DEFAULT_ARGON2_M_COST);
        assert_eq!(env.kdf.t_cost, DEFAULT_ARGON2_T_COST);
        assert_eq!(env.kdf.p_cost, DEFAULT_ARGON2_P_COST);
        assert_eq!(env.cipher, CIPHER_XCHACHA20_POLY1305);

        let back = Backup::parse_with_passphrase(&enc, Some("demo-pass-1")).unwrap();
        assert_eq!(back.secrets, secrets);
        assert_eq!(back.settings.theme, "dark");
        assert_eq!(back.settings.profiles[0].name, "家里");
    }

    #[test]
    fn encrypted_backup_requires_passphrase_and_rejects_wrong_passphrase() {
        let backup = Backup::new(sample(), sample_secrets());
        let enc = backup.to_encrypted_json_with_params("demo-pass-1", TEST_M_COST, TEST_T_COST, TEST_P_COST).unwrap();

        assert_eq!(Backup::parse_with_passphrase(&enc, None).unwrap_err(), BackupParseError::PassphraseRequired);
        assert_eq!(Backup::parse_with_passphrase(&enc, Some("")).unwrap_err(), BackupParseError::PassphraseRequired);
        assert_eq!(
            Backup::parse_with_passphrase(&enc, Some("demo-pass-2")).unwrap_err(),
            BackupParseError::WrongPassphrase
        );
    }

    #[test]
    fn encrypted_backup_rejects_tampered_ciphertext_and_header() {
        let backup = Backup::new(sample(), sample_secrets());
        let enc = backup.to_encrypted_json_with_params("demo-pass-1", TEST_M_COST, TEST_T_COST, TEST_P_COST).unwrap();

        // Flip a bit in ciphertext
        let mut env: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        let mut ct = BASE64.decode(&env.ciphertext).unwrap();
        ct[0] ^= 0x01;
        env.ciphertext = BASE64.encode(&ct);
        let tampered_ct = serde_json::to_string(&env).unwrap();
        assert_eq!(
            Backup::parse_with_passphrase(&tampered_ct, Some("demo-pass-1")).unwrap_err(),
            BackupParseError::WrongPassphrase
        );

        // Flip a bit in nonce (bound in AAD and AEAD)
        let mut env2: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        let mut nonce = BASE64.decode(&env2.nonce).unwrap();
        nonce[0] ^= 0x80;
        env2.nonce = BASE64.encode(&nonce);
        let tampered_nonce = serde_json::to_string(&env2).unwrap();
        assert_eq!(
            Backup::parse_with_passphrase(&tampered_nonce, Some("demo-pass-1")).unwrap_err(),
            BackupParseError::WrongPassphrase
        );

        // Tamper KDF mCost (changes derived key AND AAD)
        let mut env3: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        env3.kdf.m_cost = TEST_M_COST + 64;
        let tampered_kdf = serde_json::to_string(&env3).unwrap();
        assert_eq!(
            Backup::parse_with_passphrase(&tampered_kdf, Some("demo-pass-1")).unwrap_err(),
            BackupParseError::WrongPassphrase
        );
    }

    #[test]
    fn encrypted_backup_validates_passphrase_length_version_and_bounds() {
        let backup = Backup::new(sample(), sample_secrets());
        assert!(backup.to_encrypted_json("short").is_err());
        assert!(backup.to_encrypted_json("        ").is_err());

        // Missing / future version
        let no_ver = r#"{"format":"ofvpn-backup-encrypted"}"#;
        assert!(matches!(
            Backup::parse_with_passphrase(no_ver, Some("demo-pass-1")),
            Err(BackupParseError::Invalid(m)) if m.contains("版本号")
        ));
        let future = r#"{"format":"ofvpn-backup-encrypted","version":99}"#;
        assert!(matches!(
            Backup::parse_with_passphrase(future, Some("demo-pass-1")),
            Err(BackupParseError::Invalid(m)) if m.contains("更新的 ofVPN")
        ));

        // Unsupported KDF / cipher / out-of-bounds mCost
        let enc = backup.to_encrypted_json_with_params("demo-pass-1", TEST_M_COST, TEST_T_COST, TEST_P_COST).unwrap();
        let mut bad_kdf: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        bad_kdf.kdf.name = "pbkdf2".into();
        assert!(matches!(
            Backup::parse_with_passphrase(&serde_json::to_string(&bad_kdf).unwrap(), Some("demo-pass-1")),
            Err(BackupParseError::Invalid(_))
        ));

        let mut bad_cipher: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        bad_cipher.cipher = "aes-256-gcm".into();
        assert!(matches!(
            Backup::parse_with_passphrase(&serde_json::to_string(&bad_cipher).unwrap(), Some("demo-pass-1")),
            Err(BackupParseError::Invalid(_))
        ));

        let mut huge_mem: EncryptedBackupEnvelope = serde_json::from_str(&enc).unwrap();
        huge_mem.kdf.m_cost = MAX_ARGON2_M_COST + 1;
        assert!(matches!(
            Backup::parse_with_passphrase(&serde_json::to_string(&huge_mem).unwrap(), Some("demo-pass-1")),
            Err(BackupParseError::Invalid(_))
        ));
    }

    #[test]
    fn two_encryptions_use_distinct_random_salt_and_nonce() {
        let backup = Backup::new(sample(), sample_secrets());
        let a: EncryptedBackupEnvelope = serde_json::from_str(
            &backup.to_encrypted_json_with_params("demo-pass-1", TEST_M_COST, TEST_T_COST, TEST_P_COST).unwrap(),
        )
        .unwrap();
        let b: EncryptedBackupEnvelope = serde_json::from_str(
            &backup.to_encrypted_json_with_params("demo-pass-1", TEST_M_COST, TEST_T_COST, TEST_P_COST).unwrap(),
        )
        .unwrap();
        assert_ne!(a.kdf.salt, b.kdf.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    /// Runtime state must not travel: a restored `last_listen` would point at a core that is not
    /// running here, and the UI would try to re-attach to it.
    #[test]
    fn runtime_state_is_not_restored() {
        let back = Backup::parse(&Backup::new(sample(), BackupSecrets::default()).to_json()).unwrap();
        assert_eq!(back.settings.last_listen, None);
        assert_eq!(back.settings.clipboard_seen, None);
        assert_eq!(back.settings.last_connected_line, None);
        assert_eq!(back.settings.last_update_check_at, None);
    }

    #[test]
    fn oversized_backups_report_the_limit_of_their_format() {
        let mut plain = Backup::new(sample(), BackupSecrets::default()).to_json();
        plain.push_str(&" ".repeat(MAX_PLAINTEXT_BYTES + 1 - plain.len()));
        assert_eq!(Backup::parse(&plain).unwrap_err(), "备份文件超过 8 MB");
        assert_eq!(
            Backup::parse_with_passphrase(&plain, None).unwrap_err(),
            BackupParseError::Invalid("备份文件超过 8 MB".into())
        );

        // An encrypted envelope between 8 and 12 MB passes the size check and reaches decryption.
        let mut enc = Backup::new(sample(), sample_secrets())
            .to_encrypted_json_with_params("demo-pass-1", TEST_M_COST, TEST_T_COST, TEST_P_COST)
            .unwrap();
        enc.push_str(&" ".repeat(MAX_PLAINTEXT_BYTES + 1 - enc.len()));
        assert_eq!(Backup::parse_with_passphrase(&enc, None).unwrap_err(), BackupParseError::PassphraseRequired);

        enc.push_str(&" ".repeat(MAX_ENCRYPTED_BYTES + 1 - enc.len()));
        assert_eq!(
            Backup::parse_with_passphrase(&enc, Some("demo-pass-1")).unwrap_err(),
            BackupParseError::Invalid("加密备份文件超过 12 MB".into())
        );
        plain.push_str(&" ".repeat(MAX_ENCRYPTED_BYTES + 1 - plain.len()));
        assert_eq!(
            Backup::parse_with_passphrase(&plain, None).unwrap_err(),
            BackupParseError::Invalid("备份文件超过 8 MB".into())
        );
    }

    #[test]
    fn foreign_and_future_files_are_refused_by_name() {
        assert_eq!(Backup::parse("not json").unwrap_err(), "这不是一个有效的 JSON 文件");
        assert_eq!(Backup::parse(r#"{"theme":"dark"}"#).unwrap_err(), "不是 ofVPN 的备份文件");
        assert_eq!(Backup::parse(r#"{"format":"ofvpn-backup"}"#).unwrap_err(), "备份文件缺少版本号");
        let future = r#"{"format":"ofvpn-backup","version":99,"settings":{}}"#;
        assert!(Backup::parse(future).unwrap_err().contains("更新的 ofVPN"));
        // a settings.json is not a backup, even though its contents are a subset
        let settings_json = serde_json::to_string(&sample()).unwrap();
        assert!(Backup::parse(&settings_json).is_err());
    }

    /// Unlike `Settings::load`, a restore never half-applies: the user picked this file.
    #[test]
    fn a_broken_section_fails_the_whole_restore() {
        let bad = r#"{"format":"ofvpn-backup","version":1,"settings":{
            "traffic":{"mode":"wfp"},"dns":{"remote":"1.2.3.4","cn":"alidns"}}}"#;
        let e = Backup::parse(bad).unwrap_err();
        assert!(e.starts_with("接管方式无效"), "{e}");
        let bad_rule = r#"{"format":"ofvpn-backup","version":1,"settings":{
            "routing":{"rules":[{"id":"r1","kind":"ipCidr","value":"0.0.0.0/0","action":"direct"}]}}}"#;
        let e = Backup::parse(bad_rule).unwrap_err();
        assert!(e.starts_with("分流规则无效"), "{e}");
    }

    /// A file written before profiles / cfLines existed must still restore.
    #[test]
    fn an_older_backup_still_parses() {
        let old = r#"{"format":"ofvpn-backup","version":1,"app":"0.1.0","at":1,
            "settings":{"theme":"light","sources":[{"id":"own","name":"我的订阅","origin":"url"}]}}"#;
        let b = Backup::parse(old).unwrap();
        assert_eq!(b.settings.theme, "light");
        assert_eq!(b.settings.sources.len(), 1);
        assert!(b.settings.profiles.is_empty());
        assert!(b.secrets.is_empty());
        assert_eq!(b.settings.core_version, ofvpn_core::PINNED_SING_BOX_VERSION);
    }

    #[test]
    fn backup_rejects_control_chars_in_urls_and_normalizes_empty_secrets() {
        let mut v = serde_json::to_value(Backup::new(sample(), BackupSecrets::default())).unwrap();
        v["secrets"] = serde_json::json!({
            "urls": { "own": "https://example.com/sub\r\nInjected: 1" }
        });
        assert!(Backup::parse(&v.to_string()).is_err(), "CRLF in subscription URL must be rejected");

        v["secrets"] = serde_json::json!({
            "urls": { "own": " https://example.com/sub " }
        });
        assert!(Backup::parse(&v.to_string()).is_err(), "untrimmed subscription URL must be rejected");

        v["secrets"] = serde_json::json!({
            "uploadKey": "   ",
            "ispPassword": ""
        });
        let parsed = Backup::parse(&v.to_string()).unwrap();
        assert_eq!(parsed.secrets.upload_key, None);
        assert_eq!(parsed.secrets.isp_password, None);
        assert!(parsed.secrets.is_empty());
    }

    #[test]
    fn stamps_are_readable() {
        assert_eq!(stamp(0), "19700101-0000");
        assert_eq!(stamp(1_794_743_160), "20261115-1146");
        assert_eq!(stamp(1_794_743_160 + 86_400), "20261116-1146");
        assert_eq!(stamp(1_794_743_160 + 60), "20261115-1147");
    }
}
